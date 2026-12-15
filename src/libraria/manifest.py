"""Build the Manifest (``_index/manifest.json``) from a Library scan.

The Manifest lists every Reference_Note found by ``scan.scan`` exactly once
(Requirements 5.2, 5.9), in path order, with:

* ``path`` (Library-relative POSIX), the Frontmatter fields named in the
  design's manifest schema, and ``extra`` holding every other Frontmatter key
  (unknown fields are kept, made JSON-safe);
* ``source_normalized`` (``urlnorm.normalize`` of ``source``), ``size_bytes``
  and ``content_hash`` (``sha256:<hex>`` of the file bytes);
* ``attachments``: the number of distinct non-``.md`` files inside the
  Library that the note links to or embeds;
* ``valid`` / ``problems`` from ``schema.validate_frontmatter``. A note with a
  missing, unterminated or unparseable Frontmatter block is still listed,
  with ``valid: false`` and a problem describing the block (Requirement 5.5);
* ``supersedes`` (resolved to a note path when it names one) and
  ``superseded_by`` (computed from the other notes' ``supersedes``) so the
  Query_Tool can return the related note without reading bodies (6.9);
* ``link_status`` / ``last_checked``, ``null`` until ``merge_link_status``
  fills them from ``_index/link-status.json`` by normalized URL (5.11).

``generated_at`` is the only time-dependent value: everything else is a pure
function of the Library contents, so two builds of an unchanged Library are
equal once ``generated_at`` is masked. This module only reads the Library.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import math
import os
import posixpath
import re
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from . import frontmatter as fm_mod
from . import urlnorm
from .atomicio import generated_json
from .config import INDEX_DIRNAME
from .scan import NOTE_SUFFIX, ScanResult, ScanRules, load_rules, scan
from .schema import Problem, Schema, load_schema, validate_frontmatter

__all__ = [
    "CORE_FIELDS",
    "build_manifest",
    "dump_manifest",
    "entry_for_note",
    "jsonable",
    "load_link_status",
    "load_manifest",
    "merge_link_status",
]

SCHEMA_VERSION = 1
HASH_PREFIX = "sha256:"

#: Frontmatter fields copied to the top level of an entry, in output order.
CORE_FIELDS: tuple[str, ...] = (
    "title", "source", "date", "type", "topic", "tags", "lang", "status",
    "summary", "author", "captured_by", "type_confidence", "supersedes",
)
# Every other Frontmatter key, including one that shares a name with a
# computed field (a forbidden ``link_status``, a stale ``content_hash``), is
# kept under ``extra`` so it never overwrites the computed value.

_LIBRARY_PREFIXES = ("~/.hermes/references/", ".hermes/references/", "references/")

# Link targets inside a note body: [text](target), ![alt](target), [[target]], ![[target]].
_MD_LINK_RE = re.compile(r"!?\[[^\]\n]*\]\(\s*(<[^>\n]+>|[^)\s]+)(?:\s+[\"'(][^)\n]*)?\s*\)")
_WIKILINK_RE = re.compile(r"!?\[\[([^\]\n|#]+)(?:[#|][^\]\n]*)?\]\]")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


# --------------------------------------------------------------------------- JSON safety

def jsonable(value: Any) -> Any:
    """Return ``value`` as plain JSON data: dates as ISO strings, keys as strings."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, (_dt.date, _dt.datetime, _dt.time)):
        return value.isoformat()
    if isinstance(value, Mapping):
        return {_key(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((jsonable(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True))
    if isinstance(value, (bytes, bytearray)):
        return "base64:" + base64.b64encode(bytes(value)).decode("ascii")
    return str(value)


def _key(key: Any) -> str:
    if isinstance(key, str):
        return key
    if isinstance(key, (_dt.date, _dt.datetime)):
        return key.isoformat()
    if isinstance(key, bool) or key is None:
        return json.dumps(key)
    return str(key)


def _tags(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple)):
        return [str(jsonable(t)) for t in value if t is not None and not isinstance(t, (dict, list))]
    return []


def _problem(p: Problem) -> dict[str, str]:
    return {"field": p.field, "rule": p.rule, "message": p.message, "suggested_fix": p.suggested_fix}


# --------------------------------------------------------------------------- per-note

def _content_hash(data: bytes) -> str:
    return HASH_PREFIX + hashlib.sha256(data).hexdigest()


def _read_frontmatter(raw: bytes) -> tuple[dict[str, Any] | None, list[dict[str, str]]]:
    """Parse the Frontmatter block; return ``(fm | None, block_problems)``.

    ``fm`` is ``{}`` for a file with no block (so every required field is
    reported missing) and ``None`` when the block cannot be read at all.
    """
    state = fm_mod.block_state(raw)
    if state == "absent":
        return {}, [{
            "field": "frontmatter", "rule": "frontmatter-missing",
            "message": "the note has no frontmatter block",
            "suggested_fix": "start the note with a '---' YAML block of the required fields",
        }]
    if state == "unterminated":
        return None, [{
            "field": "frontmatter", "rule": "frontmatter-unterminated",
            "message": "the frontmatter block opened with '---' is never closed",
            "suggested_fix": "close the frontmatter block with a '---' line",
        }]
    try:
        text, _body = fm_mod.split(raw)
    except fm_mod.FrontmatterError as exc:
        return None, [{
            "field": "frontmatter", "rule": "frontmatter-invalid",
            "message": str(exc), "suggested_fix": "save the note as UTF-8",
        }]
    fm, err = fm_mod.try_parse(text)
    if err is not None:
        return None, [{
            "field": "frontmatter", "rule": "frontmatter-invalid",
            "message": str(err), "suggested_fix": "fix the YAML so it is a mapping of key: value fields",
        }]
    return fm, []


def _body_text(raw: bytes) -> str:
    try:
        _text, body = fm_mod.split(raw)
    except fm_mod.FrontmatterError:
        body = raw
    return body.decode("utf-8", errors="replace")


def _link_targets(body: str) -> list[str]:
    out = [m.group(1).strip("<>").strip() for m in _MD_LINK_RE.finditer(body)]
    out.extend(m.group(1).strip() for m in _WIKILINK_RE.finditer(body))
    return out


def _clean_target(target: str) -> str | None:
    if not target or target.startswith("#") or _SCHEME_RE.match(target) or target.startswith("//"):
        return None
    target = unquote(target.split("#", 1)[0].split("?", 1)[0]).strip()
    return target or None


def _within(root: Path, rel: str) -> str | None:
    """Normalize ``rel`` to a Library-relative POSIX path, or ``None`` if it escapes."""
    norm = posixpath.normpath(rel)
    if norm in (".", "") or norm == ".." or norm.startswith("../") or norm.startswith("/"):
        return None
    return norm


def _is_regular_file(root: Path, rel: str) -> bool:
    try:
        st = os.lstat(root / rel)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _count_attachments(root: Path, note_path: str, body: str) -> int:
    """Count distinct non-``.md`` Library files that ``note_path`` links to or embeds.

    Files under ``_index/`` are generated output, not attachments: counting a
    link to ``_index/manifest.json`` would change once the Indexer has written
    it, so a second run would differ from the first (Property 12).
    """
    note_dir = posixpath.dirname(note_path)
    found: set[str] = set()
    for raw_target in _link_targets(body):
        target = _clean_target(raw_target)
        if target is None:
            continue
        candidates = [posixpath.join(note_dir, target)]
        for prefix in _LIBRARY_PREFIXES:
            if target.startswith(prefix):
                candidates.append(target[len(prefix):])
        if target.startswith("/"):
            try:
                candidates.append(Path(target).relative_to(root).as_posix())
            except ValueError:
                pass
        else:
            candidates.append(target)  # Obsidian-style vault-root link
        for cand in candidates:
            rel = _within(root, cand)
            if rel is None or rel.lower().endswith(NOTE_SUFFIX) or rel.split("/", 1)[0] == INDEX_DIRNAME:
                continue
            if _is_regular_file(root, rel):
                found.add(rel)
                break
    return len(found)


def entry_for_note(root: str | os.PathLike[str], rel_path: str, *, taxonomy: Any = None,
                   schema: Schema | None = None) -> dict[str, Any]:
    """Build one Manifest entry for the note at ``rel_path`` (not yet linked to others)."""
    root = Path(root)
    schema = schema or load_schema(root)
    entry: dict[str, Any] = {"path": rel_path}
    try:
        raw = (root / rel_path).read_bytes()
    except OSError as exc:
        raw = None
        fm: dict[str, Any] | None = None
        problems = [{
            "field": "file", "rule": "unreadable",
            "message": f"cannot read the note: {exc.strerror or exc}",
            "suggested_fix": "check the file's permissions",
        }]
    else:
        fm, problems = _read_frontmatter(raw)
        if fm is not None:
            problems.extend(_problem(p) for p in validate_frontmatter(fm, taxonomy, schema))

    data = fm or {}
    for name in CORE_FIELDS:
        value = data.get(name)
        entry[name] = _tags(value) if name == "tags" else jsonable(value)
    source = data.get("source")
    entry["source_normalized"] = urlnorm.normalize(source) if isinstance(source, str) else None
    entry["size_bytes"] = len(raw) if raw is not None else None
    entry["content_hash"] = _content_hash(raw) if raw is not None else None
    entry["link_status"] = None
    entry["last_checked"] = None
    entry["superseded_by"] = None
    entry["attachments"] = _count_attachments(root, rel_path, _body_text(raw)) if raw is not None else 0
    entry["valid"] = not problems
    entry["problems"] = problems
    entry["extra"] = {
        _key(k): jsonable(v) for k, v in data.items()
        if _key(k) not in CORE_FIELDS
    }
    return entry


# --------------------------------------------------------------------------- supersedes

def _resolve_note_ref(ref: Any, from_path: str, notes: set[str]) -> str | None:
    """Resolve a ``supersedes`` value to a note path in ``notes``, or ``None``."""
    if not isinstance(ref, str):
        return None
    text = ref.strip()
    if text.startswith("[[") and text.endswith("]]"):
        text = text[2:-2].split("|", 1)[0].split("#", 1)[0].strip()
    if not text:
        return None
    bases = [text]
    for prefix in _LIBRARY_PREFIXES:
        if text.startswith(prefix):
            bases.append(text[len(prefix):])
    candidates: list[str] = []
    for base in bases:
        for form in (base, base + NOTE_SUFFIX):
            candidates.append(form)  # Library-relative
            candidates.append(posixpath.join(posixpath.dirname(from_path), form))
    for cand in candidates:
        if cand.startswith("/"):
            continue
        norm = posixpath.normpath(cand)
        if norm in notes and norm != from_path:
            return norm
    return None


def _link_supersedes(entries: list[dict[str, Any]]) -> None:
    paths = {e["path"] for e in entries}
    by_path = {e["path"]: e for e in entries}
    superseders: dict[str, list[str]] = {}
    for e in entries:
        target = _resolve_note_ref(e.get("supersedes"), e["path"], paths)
        if target is not None:
            e["supersedes"] = target
            superseders.setdefault(target, []).append(e["path"])
    for target, sources in superseders.items():
        by_path[target]["superseded_by"] = sorted(sources)[0]


# --------------------------------------------------------------------------- manifest

def _now() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def build_manifest(root: str | os.PathLike[str], *, rules: ScanRules | None = None,
                   taxonomy: Any = None, schema: Schema | None = None,
                   scan_result: ScanResult | None = None,
                   generated_at: _dt.datetime | str | None = None) -> dict[str, Any]:
    """Scan ``root`` and return the Manifest as a JSON-ready dict.

    ``taxonomy`` defaults to the Library's taxonomy (seed fallback, loaded
    non-strict); ``schema`` to the Library's schema. Pass ``scan_result`` to
    reuse a scan already made by the caller.
    """
    root = Path(root)
    if taxonomy is None:
        from .taxonomy import load_taxonomy

        taxonomy = load_taxonomy(root, strict=False)
    schema = schema or load_schema(root)
    result = scan_result if scan_result is not None else scan(root, rules or load_rules(root))

    note_paths = sorted(set(result.notes))
    entries = [entry_for_note(root, p, taxonomy=taxonomy, schema=schema) for p in note_paths]
    _link_supersedes(entries)

    if isinstance(generated_at, _dt.datetime):
        stamp = generated_at.isoformat(timespec="seconds")
    else:
        stamp = generated_at or _now()
    raw_dumps = [d.as_dict() for d in result.raw_dumps]
    # No count of Generated_Files: they are the Indexer's own output, so counting
    # them would make a second run differ from the first (Property 12).
    counts = {
        "notes": len(entries),
        "valid": sum(1 for e in entries if e["valid"]),
        "invalid": sum(1 for e in entries if not e["valid"]),
        "catalog_files": len(result.catalog),
        "raw_dumps": len(raw_dumps),
        "raw_dump_files": sum(d["files"] for d in raw_dumps),
        "attachments": sum(result.attachments.values()),
        "symlinks": len(result.symlinks),
    }
    payload = {
        "schema_version": SCHEMA_VERSION,
        "note_count": len(entries),
        "counts": counts,
        "attachments_by_folder": result.attachments_by_top_folder(),
        "raw_dumps": raw_dumps,
        "scan_errors": sorted(result.errors),
        "notes": entries,
    }
    return generated_json(payload, stamp)


def load_link_status(source: str | os.PathLike[str] | Mapping[str, Any] | None) -> dict[str, Any]:
    """Return the ``urls`` map of a Link_Status_File (path or parsed dict); ``{}`` if absent."""
    if source is None:
        return {}
    if isinstance(source, Mapping):
        data: Any = source
    else:
        path = Path(source)
        if not path.is_file():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
    urls = data.get("urls") if isinstance(data, Mapping) else None
    if not isinstance(urls, Mapping):
        return {}
    out: dict[str, Any] = {}
    for url, record in sorted(urls.items()):
        if isinstance(url, str) and isinstance(record, Mapping):
            out.setdefault(urlnorm.normalize(url), record)
    return out


def merge_link_status(manifest: dict[str, Any],
                      link_status_file: str | os.PathLike[str] | Mapping[str, Any] | None) -> dict[str, Any]:
    """Set each note's ``link_status`` / ``last_checked`` from the Link_Status_File.

    Matching is by ``source_normalized``; notes without a matching record (or
    with ``source: self``) get ``null`` for both. Mutates and returns
    ``manifest``.
    """
    urls = load_link_status(link_status_file)
    for entry in manifest.get("notes", []):
        key = entry.get("source_normalized") or ""
        record = None if key == urlnorm.SELF else urls.get(key)
        if record is None:
            entry["link_status"] = None
            entry["last_checked"] = None
        else:
            entry["link_status"] = jsonable(record.get("link_status"))
            entry["last_checked"] = jsonable(record.get("last_checked"))
    return manifest


def dump_manifest(manifest: Mapping[str, Any]) -> str:
    """Serialise a Manifest with stable formatting (UTF-8, 2-space indent)."""
    return json.dumps(manifest, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def load_manifest(path: str | os.PathLike[str]) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
