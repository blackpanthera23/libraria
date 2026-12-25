"""Read-only audit of a Markdown reference library (``libraria audit``).

    libraria audit [PATH] [--out FILE] [--overwrite] [--json]

``audit(root)`` reads the folder at ``root`` and returns one JSON-safe dict. It
never writes to ``root``, makes no network call and no model call, and never
puts a secret value in the result (only path, line and kind). It does not need
the library to have ``_system/`` or ``_index/``: when they are absent the
repository seed schema and taxonomy are the defaults, and no ``raw_dumps``
rules are applied (the seed rules name folders from one owner's library).

Values listed in ``<root>/_system/secret-allowlist.yaml`` are not reported.

The CLI writes only ``--out``. ``--out`` is refused when it is inside the audited
path or inside a protected config path (``~/.hermes``, ``~/.claude``,
``~/.codex``, ``~/.kiro``, LaunchAgents, any git repo). A ``.md`` suffix writes
a short markdown rendering instead of JSON; without ``--out`` the report goes
to standard output.

The draft profile at the end of the result is a proposal. Nothing applies it.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import itertools
import json
import math
import os
import posixpath
import re
import stat
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml

from . import allowlist as allowlist_mod
from . import frontmatter as fm_mod
from . import secrets as rsecrets
from . import urlnorm
from .config import Config
from .scan import (
    ENTRY_INDEX_NAME,
    FOLDER_CATALOG_NAMES,
    FOLDER_INDEX_NAME,
    ROOT_CATALOG_NAMES,
    ScanRules,
    ScanRulesError,
    parse_rules_file,
    scan,
)
from .schema import SchemaError, load_schema, seed_schema
from .taxonomy import TaxonomyError, load_taxonomy
from .validator import ValidationError, validate_library

AUDIT_VERSION = 1
EXIT_OK = 0
EXIT_ERROR = 2
GUESS = "guess, please confirm"
MAX_TEXT_BYTES = 2 * 1024 * 1024
BODY_SIGNATURE_CHARS = 20_000
LIST_CAP = 200

#: Directories never entered (only their presence is recorded).
PRUNE_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "site-packages"})
TEXT_EXTS = frozenset({".md", ".txt", ".json", ".jsonl", ".ndjson", ".yaml", ".yml", ".toml", ".csv",
                       ".tsv", ".env", ".ini", ".cfg", ".html", ".htm", ".xml", ".log", ".srt", ".vtt"})
DATA_EXTS = frozenset({".txt", ".json", ".jsonl", ".ndjson", ".csv", ".tsv", ".html", ".htm", ".xml",
                       ".log", ".srt", ".vtt"})
CONFIG_MD_NAMES = frozenset({"AGENTS.md", "CLAUDE.md", "GEMINI.md"})
RAW_NAME_RE = re.compile(r"(?i)(^|[-_ ])(raw|dumps?|exports?|scrapes?|scraped|clipper|transcripts?|intake|backups?)([-_ ]|$)")
INDEX_NAME_RE = re.compile(r"(?i)(^|[-_ ])(index|catalog|catalogue|toc|manifest|moc|contents)([-_ .]|$)")

# (file or folder name relative to the audited root or any subfolder, kind, tool or purpose)
TOOL_SIGNS: tuple[tuple[str, str, str], ...] = (
    ("AGENTS.md", "file", "agent instructions file (Codex and other coding agents)"),
    ("CLAUDE.md", "file", "Claude Code project instructions"),
    ("GEMINI.md", "file", "Gemini CLI context file"),
    (".claude", "dir", "Claude Code project settings"),
    (".mcp.json", "file", "MCP servers config (Claude Code project scope)"),
    (".obsidian", "dir", "Obsidian vault"),
    (".cursor", "dir", "Cursor rules or settings"),
    (".cursorrules", "file", "Cursor rules"),
    (".windsurfrules", "file", "Windsurf rules"),
    (".codex", "dir", "Codex CLI"),
    (".kiro", "dir", "Kiro"),
    (".gemini", "dir", "Gemini CLI"),
    (".continue", "dir", "Continue"),
    (".clinerules", "file", "Cline rules"),
    (".roo", "dir", "Roo Code"),
    (".logseq", "dir", "Logseq"),
    ("opencode.json", "file", "opencode"),
    ("copilot-instructions.md", "file", "GitHub Copilot instructions"),
    ("_system", "dir", "libraria-style library schema folder"),
    ("_index", "dir", "libraria-style generated index folder"),
    (".git", "dir", "git repository"),
)
MCP_FILES = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".roo/mcp.json", "mcp.json")

_SPELL_RE = re.compile(r"[^\W_]{3,}", re.UNICODE)
_URL_RE = re.compile(r"""https?://[^\s<>()\[\]"'`]+""", re.IGNORECASE)
_BARE_URL_RE = re.compile(r"""(?<![\w/@.:%-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}/[^\s<>()\[\]"'`]*)""",
                          re.IGNORECASE)
_NOT_TLDS = frozenset({"md", "txt", "json", "png", "jpg", "jpeg", "gif", "webp", "pdf", "yaml", "yml",
                       "csv", "tsv", "mp4", "svg", "html", "js", "py", "ts", "css", "mdx"})
_MD_LINK_RE = re.compile(r"!?\[[^\]\n]*\]\(\s*(<[^>\n]+>|[^)\s]+)")
_WIKI_RE = re.compile(r"!?\[\[([^\]\n|#]+)")
_TICK_RE = re.compile(r"`([^`\n]+\.(?:md|txt|json|tsv))`")
_PATH_RE = re.compile(r"(?<![\w/.:~-])([\w.\-]+(?:/[\w.\- ]*[\w.\-]+)*/[\w.\-]+\.md)\b")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


class AuditError(ValueError):
    pass


# --------------------------------------------------------------------------- helpers


def _slug(text: str) -> str:
    out = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return out or "x"


def _safe_url(url: str) -> str:
    """Mask userinfo, query values and fragment so a token in a URL never reaches the output."""
    url = re.sub(r"//[^/@\s?#]+@", "//…@", url)
    url = re.sub(r"=[^&#\s]*", "=…", url)
    return re.sub(r"#.*$", "#…", url)


def _strip_trailing(url: str) -> str:
    return url.rstrip(".,;:!?*_")


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _hidden(rel: str) -> bool:
    return any(p.startswith(".") for p in rel.split("/"))


def _cap(items: list, n: int = LIST_CAP) -> list:
    return items[:n]


# --------------------------------------------------------------------------- walk


class _Tree:
    """One walk of the audited path: every regular file, every directory, symlinks."""

    def __init__(self, root: Path) -> None:
        self.files: dict[str, int] = {}
        self.dirs: set[str] = set()
        self.symlinks: list[str] = []
        self.pruned: list[str] = []
        self.errors: list[str] = []
        stack = [""]
        while stack:
            rel_dir = stack.pop()
            try:
                with os.scandir(root / rel_dir if rel_dir else root) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                self.errors.append(f"{rel_dir or '.'}: {type(exc).__name__}")
                continue
            for e in entries:
                rel = f"{rel_dir}/{e.name}" if rel_dir else e.name
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    self.symlinks.append(rel)
                elif stat.S_ISDIR(st.st_mode):
                    self.dirs.add(rel)
                    if e.name in PRUNE_DIRS:
                        self.pruned.append(rel)
                    else:
                        stack.append(rel)
                elif stat.S_ISREG(st.st_mode):
                    self.files[rel] = st.st_size


# --------------------------------------------------------------------------- loading defaults


def _load_defaults(root: Path, warnings: list[str]) -> tuple[ScanRules, Any, Any, dict[str, str]]:
    """(scan rules, taxonomy, schema, where each came from). Seed files when the library has none."""
    used: dict[str, str] = {}
    rules_file = root / "_system" / "migration-rules.yaml"
    if rules_file.is_file():
        try:
            rules, used["rules"] = parse_rules_file(rules_file), "library"
        except ScanRulesError as exc:
            warnings.append(f"library migration-rules.yaml unreadable, using none: {exc}")
            rules, used["rules"] = ScanRules(), "none (generic)"
    else:
        rules, used["rules"] = ScanRules(), "none (generic)"
    try:
        taxonomy = load_taxonomy(root, strict=False)
        used["taxonomy"] = "library" if (root / "_system" / "taxonomy.yaml").is_file() else "seed"
    except TaxonomyError as exc:
        warnings.append(f"library taxonomy unreadable, using seed: {str(exc).splitlines()[0]}")
        taxonomy = load_taxonomy(Path("/nonexistent-library"), strict=False)
        used["taxonomy"] = "seed"
    try:
        schema = load_schema(root)
        used["schema"] = "library" if (root / "_system" / "schema.yaml").is_file() else "seed"
    except SchemaError as exc:
        warnings.append(f"library schema unreadable, using seed: {exc}")
        schema, used["schema"] = seed_schema(), "seed"
    return rules, taxonomy, schema, used


# --------------------------------------------------------------------------- per-file pass


class _Pass:
    """Everything that needs the text of a file, collected in one read of each file."""

    def __init__(self, allowlist: allowlist_mod.Allowlist | None = None) -> None:
        self.allowlist = allowlist
        self.secrets: list[dict[str, Any]] = []
        self.secret_values: set[str] = set()
        self.secret_allowlisted = 0
        self.injections: list[dict[str, Any]] = []
        self.urls: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
        self.hashes: dict[str, list[str]] = collections.defaultdict(list)
        self.fm: dict[str, dict[str, Any] | None | str] = {}
        self.stems: dict[str, str] = {}
        self.body: dict[str, str] = {}
        self.texts_read = 0
        self.unreadable: list[str] = []

    def file(self, root: Path, rel: str, size: int, is_note: bool) -> None:
        ext = posixpath.splitext(rel)[1].lower()
        base = posixpath.basename(rel)
        if not is_note and ext not in TEXT_EXTS and base not in (".mcp.json", ".env"):
            return
        if size > MAX_TEXT_BYTES:
            return
        try:
            raw = (root / rel).read_bytes()
        except OSError:
            self.unreadable.append(rel)
            return
        self.texts_read += 1
        text = _decode(raw)
        for m in rsecrets.find(text):
            value = text[m.start:m.end]
            if self.allowlist is not None and self.allowlist.allows(m.kind, value):
                self.secret_allowlisted += 1
                continue
            self.secret_values.add(value)
            self.secrets.append({"path": rel, "line": m.line, "kind": m.kind})
        for name, line in rsecrets.injection_hits(text):
            self.injections.append({"path": rel, "line": line, "pattern": name})
        if not is_note:
            return
        self.hashes[hashlib.sha256(raw).hexdigest()].append(rel)
        try:
            fm_text, body_bytes = fm_mod.split(raw)
        except fm_mod.FrontmatterError:
            fm_text, body_bytes = None, raw
        if fm_text is None:
            self.fm[rel] = "unterminated" if fm_mod.block_state(raw) == "unterminated" else None
        else:
            parsed, err = fm_mod.try_parse(fm_text)
            self.fm[rel] = "unparseable" if err is not None else parsed
        self.body[rel] = _decode(body_bytes)[:BODY_SIGNATURE_CHARS]
        for line_no, line in enumerate(text.split("\n"), 1):
            self._urls(rel, line_no, line)

    def _urls(self, rel: str, line_no: int, line: str) -> None:
        spans: list[tuple[int, int]] = []
        for m in _URL_RE.finditer(line):
            spans.append(m.span())
            self._add_url(rel, line_no, _strip_trailing(m.group(0)))
        for m in _BARE_URL_RE.finditer(line):
            if any(s <= m.start() < e for s, e in spans):
                continue
            host = m.group(1).split("/", 1)[0]
            if host.rsplit(".", 1)[-1].lower() in _NOT_TLDS:
                continue
            self._add_url(rel, line_no, _strip_trailing(m.group(1)))

    def _add_url(self, rel: str, line_no: int, text: str) -> None:
        norm = urlnorm.normalize(text)
        if re.match(r"^https?://", norm):
            self.urls[norm].append({"path": rel, "line": line_no, "text": text})


# --------------------------------------------------------------------------- sections


def _frontmatter_section(notes: list[str], p: _Pass, schema: Any) -> dict[str, Any]:
    required = list(schema.required)
    per: dict[str, int] = collections.Counter()
    state = {"none": 0, "partial": 0, "complete": 0}
    detail = {"unparseable": 0, "unterminated": 0}
    none_paths: list[str] = []
    partial_paths: list[str] = []
    types: collections.Counter[str] = collections.Counter()
    for n in notes:
        fm = p.fm.get(n)
        if fm is None:
            state["none"] += 1
            none_paths.append(n)
            continue
        if fm in ("unparseable", "unterminated"):
            detail[fm] += 1
            state["partial"] += 1
            partial_paths.append(n)
            continue
        present = {k for k, v in fm.items() if v not in (None, "", [], {})}
        for k in present:
            per[k] += 1
        if isinstance(fm.get("type"), str):
            types[fm["type"]] += 1
        if all(r in present for r in required):
            state["complete"] += 1
        else:
            state["partial"] += 1
            partial_paths.append(n)
    total = len(notes)
    known = list(dict.fromkeys(required + list(schema.optional)))
    extra = [k for k, _ in per.most_common() if k not in known][:15]
    fields = {k: {"present": per.get(k, 0), "missing": total - per.get(k, 0),
                  "required": k in required} for k in known + extra}
    return {"notes": total, "required_fields": required, "state": state, "detail": detail,
            "per_field": fields, "types_seen": dict(types.most_common()),
            "none_paths": _cap(none_paths, 500), "partial_paths": _cap(partial_paths, 500)}


def _url_section(p: _Pass) -> dict[str, Any]:
    by_key: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for norm, occ in p.urls.items():
        by_key[urlnorm.duplicate_key(norm)].extend(occ)
    groups = []
    for norm, occ in by_key.items():
        notes = {o["path"] for o in occ}
        if len(notes) < 2:
            continue
        seen = set()
        variants = []
        for o in sorted(occ, key=lambda o: (o["path"], o["line"])):
            key = (o["path"], o["line"], o["text"])
            if key in seen:
                continue
            seen.add(key)
            variants.append({"path": o["path"], "line": o["line"], "text": _safe_url(o["text"])})
        groups.append({"normalized": _safe_url(norm), "notes": len(notes),
                       "distinct_spellings": len({v["text"] for v in variants}), "occurrences": variants})
    groups.sort(key=lambda g: (-g["notes"], g["normalized"]))
    hosts = collections.Counter(re.sub(r"^https?://([^/]+).*$", r"\1", n) for n in p.urls)
    content = sorted(sorted(v) for v in p.hashes.values() if len(v) > 1)
    return {
        "duplicate_url_groups": _cap(groups),
        "duplicate_url_group_count": len(groups),
        "identical_content_groups": _cap([{"paths": g} for g in content]),
        "identical_content_group_count": len(content),
        "external_urls": {"unique_normalized": len(p.urls),
                          "occurrences": sum(len(v) for v in p.urls.values()),
                          "top_hosts": dict(hosts.most_common(15)), "requests_made": 0},
    }


_LINK_MSG_RE = re.compile(r"^link to (.+) points (?:to a file that does not exist|outside)")


def _broken_links(root: Path, rules: ScanRules, taxonomy: Any, schema: Any,
                  warnings: list[str]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    try:
        result = validate_library(root, rules=rules, taxonomy=taxonomy, schema=schema)
    except ValidationError as exc:
        warnings.append(f"validator could not run: {str(exc).splitlines()[0][:200]}")
        return [], {}
    out = []
    for f in result.findings:
        if f.rule != "broken-link":
            continue
        m = _LINK_MSG_RE.match(f.message)
        target = m.group(1).strip("'\"") if m else "?"
        out.append({"path": f.path, "line": f.line, "target": target,
                    "problem": "outside the library" if "outside" in f.message else "missing"})
    out.sort(key=lambda d: (d["path"], d["line"] or 0, d["target"]))
    return out, dict(result.counts_by_rule())


# ---- folder sprawl


def _alias_map(taxonomy: Any) -> dict[str, str]:
    amap: dict[str, str] = {}
    for tag in taxonomy.tags.values():
        for alias in (tag.name, *tag.aliases):
            amap[alias.lower()] = tag.name
    return amap


def _token_forms(text: str, amap: dict[str, str]) -> dict[str, str]:
    """Match tokens (plural ``s`` cut, aliases mapped), each with the word as it was written.

    The token is for matching only (``analysis`` becomes ``analysi``); a label a
    person reads uses the written word.
    """
    out: dict[str, str] = {}
    for w in _SPELL_RE.findall(text.lower()):
        if w.isdigit():
            continue
        t = w[:-1] if len(w) > 4 and w.endswith("s") and not w.endswith("ss") else w
        out.setdefault(amap.get(t, t), w)
    return out


def _tokens(text: str, amap: dict[str, str]) -> set[str]:
    return set(_token_forms(text, amap))


def _sprawl(notes: list[str], p: _Pass, taxonomy: Any, threshold: float = 0.35) -> dict[str, Any]:
    amap = _alias_map(taxonomy)
    by_dir: dict[str, list[str]] = collections.defaultdict(list)
    for n in notes:
        by_dir[n.rpartition("/")[0]].append(n)
    docs: dict[str, list[set[str]]] = {}
    skipped = []
    for d, ps in by_dir.items():
        if not d or len(ps) < 2:
            skipped.append(d or ".")
            continue
        docs[d] = [_tokens(posixpath.basename(n)[:-3] + " " + p.body.get(n, ""), amap) for n in ps]
    sigs: dict[str, set[str]] = {}
    for d, tl in docs.items():
        need = max(2, math.ceil(0.3 * len(tl)))
        c = collections.Counter(t for s in tl for t in s)
        sigs[d] = {t for t, k in c.items() if k >= need}
    if len(sigs) >= 4:
        ff = collections.Counter(t for s in sigs.values() for t in s)
        sigs = {d: {t for t in s if ff[t] / len(sigs) <= 0.5} for d, s in sigs.items()}

    def jac(a: str, b: str) -> float:
        u = sigs[a] | sigs[b]
        return len(sigs[a] & sigs[b]) / len(u) if u else 0.0

    clusters = [[d] for d in sorted(sigs)]
    while True:
        best, pair = threshold, None
        for i, j in itertools.combinations(range(len(clusters)), 2):
            sims = [jac(a, b) for a in clusters[i] for b in clusters[j]]
            mean = sum(sims) / len(sims)
            if mean >= best and (pair is None or mean > best):
                best, pair = mean, (i, j)
        if pair is None:
            break
        i, j = pair
        clusters[i] = sorted(clusters[i] + clusters[j])
        del clusters[j]

    found = []
    type_names = list(taxonomy.types)
    type_by_folder = {td.folder.strip("/"): name for name, td in taxonomy.types.items()
                      if isinstance(td.folder, str) and td.folder.strip("/")}
    for members in clusters:
        if len(members) < 2:
            continue
        found.append(_describe_cluster(members, by_dir, sigs, jac, p, type_names, amap))
    found, kept_apart = _split_typed(found, type_by_folder)
    name_groups = _name_groups(by_dir, amap)
    named, kept_named = _split_typed(_name_clusters(name_groups, found, by_dir, p, type_names), type_by_folder)
    found.extend(named)
    kept_apart.extend(kept_named)
    found.sort(key=lambda c: (-len(c["folders"]), c["folders"][0]["path"]))
    kept_apart.sort(key=lambda c: (-len(c["folders"]), c["folders"][0]["path"]))
    return {"name_groups": name_groups,
            "method": "average-link Jaccard over note-name and body words that recur in a folder "
                      f"(threshold {threshold}); folders with fewer than 2 notes are left to folder-name "
                      "grouping, where folders sharing a name word (teardowns, ig-teardowns ...) "
                      "form a name-based cluster",
            "clusters": found, "kept_apart": kept_apart,
            "folders_compared": len(sigs), "folders_skipped_small": len(skipped)}


def _own_type(folder: dict[str, Any], type_by_folder: dict[str, str]) -> str | None:
    """The taxonomy type a folder already is: the type's own folder, with most notes of that type."""
    t = type_by_folder.get(folder["path"])
    if t and 2 * folder["frontmatter_types"].get(t, 0) > folder["notes"]:
        return t
    return None


def _split_typed(clusters: list[dict[str, Any]],
                 type_by_folder: dict[str, str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Keep each folder that already is another taxonomy type out of its cluster's merge.

    Folders can share vocabulary (content, design and tools notes all talk about
    the same tools) and still each be a valid type of their own. Such a folder is
    marked ``keeps_type`` and is not proposed for the merge. A cluster left with
    fewer than two folders to merge is returned in the second list.
    """
    merge, kept = [], []
    for c in clusters:
        merging = 0
        for f in c["folders"]:
            own = _own_type(f, type_by_folder)
            if own and own != c["suggested_type"]:
                f["keeps_type"] = own
            else:
                merging += 1
        if merging >= 2:
            merge.append(c)
        else:
            c["evidence"] += "; the folders are already their own taxonomy types, so nothing is merged"
            kept.append(c)
    return merge, kept


def _folder_entry(d: str, by_dir: dict[str, list[str]], p: _Pass) -> dict[str, Any]:
    ps = by_dir[d]
    fm_types = collections.Counter(
        p.fm[n]["type"] for n in ps if isinstance(p.fm.get(n), dict) and isinstance(p.fm[n].get("type"), str))
    return {"path": d, "notes": len(ps),
            "examples": [posixpath.basename(n) for n in ps[:3]],
            "frontmatter_types": dict(fm_types)}


def _name_clusters(groups: list[dict[str, Any]], found: list[dict[str, Any]],
                   by_dir: dict[str, list[str]], p: _Pass,
                   type_names: list[str]) -> list[dict[str, Any]]:
    """Name-based clusters for folders the vocabulary clustering left unassigned.

    Catches sprawl spread across small folders (one to four notes each) that
    never reach the vocabulary signatures: folders whose names share a word,
    such as teardowns, ig-teardowns and social-teardowns. A word that names a
    taxonomy type suggests that type; any other word suggests the word itself
    and is marked as needing a decision.
    """
    assigned = {f["path"] for c in found for f in c["folders"]}
    type_by_word: dict[str, str] = {}
    for t in type_names:
        type_by_word[t.lower()] = t
        type_by_word[(t[:-1] if t.endswith("s") else t).lower()] = t
    out: list[dict[str, Any]] = []
    def type_of(g: dict[str, Any]) -> str | None:
        return type_by_word.get(g["word"].lower()) or type_by_word.get(g.get("stem", g["word"]).lower())

    ordered = sorted(groups, key=lambda g: (0 if type_of(g) else 1, -len(g["folders"]), g["word"]))
    for g in ordered:
        members = [d for d in g["folders"] if d not in assigned]
        if len(members) < 2:
            continue
        word = g["word"]
        target = type_of(g)
        if target:
            label = target
            source = f"folder names share the word '{word}', which names a taxonomy type"
            needs_decision = False
        else:
            label = _slug(word)
            source = f"folder names share the word '{word}', which matches no taxonomy type"
            needs_decision = True
        out.append({
            "folders": [_folder_entry(d, by_dir, p) for d in members],
            "notes": sum(len(by_dir[d]) for d in members),
            "similarity": None,
            "shared_vocabulary": [word],
            "note_name_words": [],
            "suggested_type": label,
            "suggestion_basis": source,
            "needs_decision": needs_decision,
            "evidence": (f"{len(members)} folders ({', '.join(members)}) share the folder-name "
                         f"word '{word}'"),
        })
        assigned.update(members)
    return out


def _name_groups(by_dir: dict[str, list[str]], amap: dict[str, str]) -> list[dict[str, Any]]:
    """Folders (even with one note) whose names share a word, such as ig-teardowns and social-teardowns."""
    leaf_forms = {d: {t: w for t, w in _token_forms(d.rsplit("/", 1)[-1].replace("-", " "), amap).items()
                      if len(t) >= 4}
                  for d in by_dir if d and not _hidden(d)}
    by_token: dict[str, list[str]] = collections.defaultdict(list)
    written: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
    for d, forms in leaf_forms.items():
        for t, w in forms.items():
            by_token[t].append(d)
            written[t][w] += 1
    limit = 0.4 * len(leaf_forms) if len(leaf_forms) >= 5 else len(leaf_forms)
    # "word" is the most common spelling in the folder names; "stem" is what matched.
    groups = [{"word": min(written[t].items(), key=lambda kv: (-kv[1], kv[0]))[0], "stem": t,
               "folders": sorted(ds), "notes": sum(len(by_dir[d]) for d in ds)}
              for t, ds in by_token.items() if 2 <= len(ds) <= limit]
    return sorted(groups, key=lambda g: (-len(g["folders"]), g["word"]))


def _describe_cluster(members: list[str], by_dir: dict[str, list[str]], sigs: dict[str, set[str]], jac: Any,
                      p: _Pass, type_names: list[str], amap: dict[str, str]) -> dict[str, Any]:
    pair_sims = [jac(a, b) for a, b in itertools.combinations(members, 2)]
    shared = collections.Counter(t for d in members for t in sigs[d])
    # Lowercased pieces of a secret would get past the exact-match _scrub.
    secret_words = _tokens(" ".join(p.secret_values), amap)
    vocab = [t for t, k in sorted(shared.items(), key=lambda kv: (-kv[1], kv[0]))
             if k >= max(2, math.ceil(len(members) / 2)) and len(t) >= 4 and t not in secret_words][:12]
    stem_tokens = collections.Counter()
    folders = []
    votes: collections.Counter[str] = collections.Counter()
    for d in members:
        ps = by_dir[d]
        fm_types = collections.Counter(
            p.fm[n]["type"] for n in ps if isinstance(p.fm.get(n), dict) and isinstance(p.fm[n].get("type"), str))
        folders.append({"path": d, "notes": len(ps),
                        "examples": [posixpath.basename(n) for n in ps[:3]],
                        "frontmatter_types": dict(fm_types)})
        for t, k in fm_types.items():
            votes[t] += 3 * k
        name_toks = _tokens(d.replace("/", " "), amap)
        for t in type_names:
            single = t[:-1] if t.endswith("s") else t
            if t in name_toks or single in name_toks:
                votes[t] += 2
        per_note = [_tokens(posixpath.basename(n)[:-3], amap) for n in ps]
        for toks in per_note:
            stem_tokens.update(toks)
            for t in type_names:
                single = t[:-1] if t.endswith("s") else t
                if t in toks or single in toks:
                    votes[t] += 1
    name_pattern = [t for t, k in stem_tokens.most_common(30) if k >= 3 and len(t) >= 4][:10]
    if votes:
        label, score = votes.most_common(1)[0]
        source = "frontmatter type or taxonomy type name found in folder and note names"
        needs_decision = False
    else:
        biggest = max(members, key=lambda d: len(by_dir[d]))
        label, source, needs_decision = _slug(biggest.rsplit("/", 1)[-1]), "largest folder name", True
    return {
        "folders": folders,
        "notes": sum(len(by_dir[d]) for d in members),
        "similarity": {"mean": round(sum(pair_sims) / len(pair_sims), 2), "min": round(min(pair_sims), 2)},
        "shared_vocabulary": vocab,
        "note_name_words": name_pattern,
        "suggested_type": label,
        "suggestion_basis": source,
        "needs_decision": needs_decision,
        "evidence": (f"{len(members)} folders ({', '.join(members)}) share {len(vocab)} or more recurring "
                     f"words and note-name patterns; mean pairwise similarity "
                     f"{round(sum(pair_sims) / len(pair_sims), 2)}"),
    }


# ---- raw dumps


def _raw_dump_candidates(tree: _Tree, rules_dumps: list[dict[str, Any]], note_set: set[str]) -> list[dict[str, Any]]:
    stats: dict[str, list[int]] = collections.defaultdict(lambda: [0, 0, 0, 0])  # files, data, md, bytes
    for rel, size in tree.files.items():
        ext = posixpath.splitext(rel)[1].lower()
        parts = rel.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            d = "/".join(parts[:i])
            s = stats[d]
            s[0] += 1
            s[1] += ext in DATA_EXTS
            s[2] += ext == ".md"
            s[3] += size
    found: dict[str, dict[str, Any]] = {}
    for d, (files, data, md, size) in stats.items():
        if _hidden(d) or d.split("/")[-1] in PRUNE_DIRS:
            continue
        reason = None
        if files >= 10 and data / files >= 0.8:
            reason = "mostly small data files (.txt, .json, .csv ...)"
        elif files >= 3 and RAW_NAME_RE.search(d.rsplit("/", 1)[-1]):
            reason = "folder name looks like a raw dump"
        if reason:
            found[d] = {"path": d, "files": files, "md_files": md, "bytes": size, "reason": reason}
    for r in rules_dumps:
        found.setdefault(r["path"], r)
    tops = [d for d in sorted(found) if not any(d.startswith(o + "/") for o in found if o != d)]
    return [found[d] for d in tops]


# ---- stale indexes


def _index_refs(rel: str, text: str) -> list[tuple[int, str, str]]:
    """(line, kind, target) for every path-like reference in an index file."""
    out: list[tuple[int, str, str]] = []
    ext = posixpath.splitext(rel)[1].lower()
    if ext == ".json":
        try:
            data = json.loads(text)
        except ValueError:
            data = None

        def walk(v: Any) -> None:
            if isinstance(v, str):
                if v.endswith(".md") and not _SCHEME_RE.match(v):
                    out.append((0, "path", v))
            elif isinstance(v, dict):
                for k, x in v.items():
                    walk(k)
                    walk(x)
            elif isinstance(v, list):
                for x in v:
                    walk(x)
        walk(data)
        return out
    for n, line in enumerate(text.split("\n"), 1):
        if ext == ".tsv" or ext == ".csv":
            for cell in re.split(r"[\t,]", line):
                cell = cell.strip().strip('"')
                if cell.endswith(".md") and not _SCHEME_RE.match(cell):
                    out.append((n, "path", cell))
            continue
        for m in _MD_LINK_RE.finditer(line):
            t = m.group(1).strip("<>")
            if not _SCHEME_RE.match(t) and not t.startswith("#"):
                out.append((n, "link", t.split("#", 1)[0]))
        for m in _WIKI_RE.finditer(line):
            out.append((n, "wiki", m.group(1).strip()))
        for m in _TICK_RE.finditer(line):
            out.append((n, "path", m.group(1)))
        for m in _PATH_RE.finditer(line):
            out.append((n, "path", m.group(1)))
    return list(dict.fromkeys(out))


def _resolve_ref(kind: str, target: str, index_rel: str, files: set[str], stems: dict[str, list[str]]) -> str | None:
    if not target or target.startswith(("/", "~")):
        return "outside"
    target = unquote(target)
    idir = posixpath.dirname(index_rel)
    if kind == "wiki":
        cand = [target, target + ".md"]
        for c in cand:
            if c in files:
                return c
        hit = stems.get(posixpath.basename(target).lower().removesuffix(".md"))
        return hit[0] if hit else None
    for base in dict.fromkeys((posixpath.join(idir, target), target)):
        norm = posixpath.normpath(base)
        if norm.startswith(".."):
            continue
        if norm in files:
            return norm
        if norm + ".md" in files:
            return norm + ".md"
    return None


def _is_index_like(rel: str, refs: list[tuple[int, str, str, str | None]]) -> bool:
    """A catalog name (INDEX.md and the like) or 5+ path references make a file index-like.

    A note whose name merely contains "catalogue" is an ordinary note.
    """
    base = posixpath.basename(rel)
    catalog_name = base in ((ROOT_CATALOG_NAMES | FOLDER_CATALOG_NAMES)
                            - {"README.md", "AGENTS.md"})
    return catalog_name or len(refs) >= 5


def _stale_indexes(root: Path, tree: _Tree, notes: list[str], rules: ScanRules,
                   generated: set[str]) -> dict[str, Any]:
    files = set(tree.files)
    note_set = set(notes)
    stems: dict[str, list[str]] = collections.defaultdict(list)
    for n in notes:
        stems[posixpath.basename(n)[:-3].lower()].append(n)
    candidates = []
    for rel in sorted(files):
        base = posixpath.basename(rel)
        if _hidden(rel) or rel in generated or rel.startswith("_system/") or rel.startswith("_index/"):
            continue
        if base in (ENTRY_INDEX_NAME, FOLDER_INDEX_NAME) and rel in generated:
            continue
        is_root = "/" not in rel
        named = (base in FOLDER_CATALOG_NAMES or INDEX_NAME_RE.search(base)
                 or (is_root and base in (ROOT_CATALOG_NAMES | rules.root_catalog_names)))
        if named and posixpath.splitext(base)[1].lower() in (".md", ".tsv", ".json", ".csv"):
            candidates.append(rel)
    parsed: dict[str, list[tuple[int, str, str, str | None]]] = {}
    for rel in candidates:
        if tree.files[rel] > MAX_TEXT_BYTES:
            continue
        try:
            text = _decode((root / rel).read_bytes())
        except OSError:
            continue
        parsed[rel] = [(n, k, t, _resolve_ref(k, t, rel, files, stems)) for n, k, t in _index_refs(rel, text)]
    parsed = {rel: refs for rel, refs in parsed.items() if _is_index_like(rel, refs)}
    results = []
    for rel, refs in parsed.items():
        base = posixpath.basename(rel)
        listed = {r for _, _, _, r in refs if r and r != "outside"}
        listed_notes = listed & note_set
        dead = [{"line": n, "target": t} for n, _, t, r in refs if r is None]
        # one level of delegation: a listed index file covers what it lists
        covered = set(listed)
        todo = [x for x in listed if x in parsed]
        seen = set()
        while todo:
            x = todo.pop()
            if x in seen:
                continue
            seen.add(x)
            for _, _, _, r in parsed[x]:
                if r and r != "outside":
                    covered.add(r)
                    if r in parsed:
                        todo.append(r)
        scope_dir = posixpath.dirname(rel)
        # a root index is expected to list every note; a folder index its own direct notes
        expected = notes if not scope_dir else [n for n in notes if posixpath.dirname(n) == scope_dir]
        if base in ("README.md", "AGENTS.md"):
            expected = []
        missing = [n for n in expected if n not in covered and n != rel]
        if len(listed_notes) == 0 and not dead:
            continue
        if dead or missing:
            results.append({
                "path": rel,
                "references": len(refs),
                "dead_references": _cap(dead, 50), "dead_reference_count": len(dead),
                "notes_not_listed_count": len(missing), "notes_not_listed": _cap(missing, 25),
            })
    return {"checked": sorted(parsed), "stale": results,
            "note": "heuristic: a file is index-like when its name is a catalog name (INDEX.md and the like) or it has 5+ path references"}


# ---- tools


def _tool_section(root: Path, tree: _Tree) -> dict[str, Any]:
    det: list[dict[str, Any]] = []
    names = {(n, k): purpose for n, k, purpose in TOOL_SIGNS}
    for rel in sorted(set(tree.files) | tree.dirs):
        parts = rel.split("/")
        if len(parts) > 3:
            continue
        base = parts[-1]
        for (n, kind), purpose in names.items():
            if base != n:
                continue
            if (kind == "dir") != (rel in tree.dirs):
                continue
            det.append({"tool": purpose, "evidence": rel + ("/" if kind == "dir" else ""),
                        "status": GUESS})
    servers = []
    for rel in MCP_FILES:
        if rel not in tree.files or tree.files[rel] > MAX_TEXT_BYTES:
            continue
        try:
            data = json.loads(_decode((root / rel).read_bytes()))
        except (OSError, ValueError):
            servers.append({"file": rel, "names": [], "status": "unparseable JSON"})
            continue
        block = data.get("mcpServers") or data.get("servers") or {} if isinstance(data, dict) else {}
        servers.append({"file": rel, "names": sorted(block) if isinstance(block, dict) else [],
                        "status": GUESS})
    seen_files = {s["file"] for s in servers}
    for rel in sorted(tree.files):
        if rel.endswith("/.mcp.json") and rel not in seen_files and rel.count("/") <= 3:
            servers.append({"file": rel, "names": [], "status": "present, not parsed"})
    return {"detected": det, "mcp_servers": servers,
            "note": "Names only; commands, arguments and environment values are never copied. "
                    "Every row is a guess from a file name, please confirm."}


# ---- draft profile


def _profile(sprawl: dict[str, Any], dumps: list[dict[str, Any]], fm: dict[str, Any], taxonomy: Any,
             by_dir_notes: dict[str, int], root_files: list[str]) -> dict[str, Any]:
    folder_map: dict[str, str] = {}
    decisions = []
    types: dict[str, dict[str, Any]] = {}
    in_cluster = set()
    for c in sprawl["clusters"]:
        target = c["suggested_type"]
        merged = 0
        for f in c["folders"]:
            folder_map[f["path"]] = f.get("keeps_type") or target
            in_cluster.add(f["path"])
            if not f.get("keeps_type"):
                merged += f["notes"]
        types.setdefault(target, {"name": target, "folder": target, "notes_covered": 0,
                                  "source": c["suggestion_basis"]})
        types[target]["notes_covered"] += merged
        if c["needs_decision"]:
            decisions.append(f"name for the type that merges {', '.join(f['path'] for f in c['folders'])}")
    for c in sprawl.get("kept_apart", []):
        for f in c["folders"]:
            if f.get("keeps_type"):
                folder_map[f["path"]] = f["keeps_type"]
                in_cluster.add(f["path"])
    for t, n in fm["types_seen"].items():
        types.setdefault(t, {"name": t, "folder": t, "notes_covered": 0, "source": "frontmatter type values"})
        types[t]["notes_covered"] = max(types[t]["notes_covered"], n)
    unmapped = sorted(d for d in by_dir_notes if d and d not in in_cluster)
    prof = {
        "status": "proposal only, never applied",
        "folder_map": dict(sorted(folder_map.items())),
        "raw_dumps": [{"match": d["path"], "name": _slug(d["path"])} for d in dumps],
        "types": sorted(types.values(), key=lambda t: t["name"]),
        "keep_in_place": sorted(f for f in root_files if f in (ROOT_CATALOG_NAMES | CONFIG_MD_NAMES)),
        "unmapped": unmapped,
        "needs_decision": decisions,
        "possible_merges_by_folder_name": [{"word": g["word"], "folders": g["folders"]}
                                           for g in sprawl["name_groups"]],
    }
    prof["migration_rules_yaml"] = yaml.safe_dump(
        {"version": 1, "raw_root": "raw", "attachments_root": "attachments",
         "folder_map": prof["folder_map"], "raw_dumps": prof["raw_dumps"],
         "keep_in_place": prof["keep_in_place"], "unmapped": unmapped},
        sort_keys=False, allow_unicode=True)
    return prof


# --------------------------------------------------------------------------- main entry


def _scrub(value: Any, secrets_: set[str]) -> Any:
    if isinstance(value, str):
        for s in secrets_:
            if s in value:
                value = value.replace(s, "[REDACTED]")
        return value
    if isinstance(value, list):
        return [_scrub(v, secrets_) for v in value]
    if isinstance(value, dict):
        return {_scrub(k, secrets_): _scrub(v, secrets_) for k, v in value.items()}
    return value


def audit(root: Path) -> dict[str, Any]:
    root = Path(root).expanduser().resolve()
    if not root.is_dir():
        raise AuditError(f"not a directory: {root}")
    warnings: list[str] = []
    rules, taxonomy, schema, used = _load_defaults(root, warnings)
    try:
        allowlist = allowlist_mod.load_allowlist(root)
        used["secret_allowlist"] = "library" if allowlist else "none"
    except allowlist_mod.AllowlistError as exc:
        warnings.append(f"secret allowlist unreadable, ignoring: {exc}")
        allowlist, used["secret_allowlist"] = allowlist_mod.Allowlist(), "none"
    tree = _Tree(root)
    sc = scan(root, rules)
    generated = set(sc.generated)
    notes = [n for n in sc.notes if not _hidden(n) and posixpath.basename(n) not in CONFIG_MD_NAMES]
    note_set = set(notes)
    config_md = sorted(f for f in tree.files if posixpath.basename(f) in CONFIG_MD_NAMES and not _hidden(f))

    p = _Pass(allowlist)
    allowlist_rel = f"_system/{allowlist_mod.ALLOWLIST_FILENAME}"
    for rel in sorted(tree.files):
        if rel == allowlist_rel:
            continue  # the allowlist itself repeats known-safe values
        p.file(root, rel, tree.files[rel], rel in note_set)

    rules_dumps = [d.as_dict() | {"reason": f"migration rules ({d.source})"} for d in sc.raw_dumps]
    rules_dumps = [{"path": d["path"], "files": d["files"], "md_files": d["md_files"], "bytes": d["bytes"],
                    "reason": d["reason"]} for d in rules_dumps]
    dumps = _raw_dump_candidates(tree, rules_dumps, note_set)
    broken, rule_counts = _broken_links(root, rules, taxonomy, schema, warnings)
    fm = _frontmatter_section(notes, p, schema)
    urls = _url_section(p)
    sprawl = _sprawl(notes, p, taxonomy)
    by_dir_notes = collections.Counter(n.rpartition("/")[0] for n in notes)
    folders = [d for d in tree.dirs if not _hidden(d) and posixpath.basename(d) not in PRUNE_DIRS]
    attachments = [f for f in tree.files if not f.endswith(".md") and not _hidden(f)
                   and not any(f.startswith(d["path"] + "/") for d in dumps)]
    secrets_found = sorted(p.secrets, key=lambda s: (s["path"], s["line"], s["kind"]))
    secrets_found = [dict(t) for t in {tuple(s.items()) for s in secrets_found}]
    secrets_found.sort(key=lambda s: (s["path"], s["line"], s["kind"]))
    inj = sorted(p.injections, key=lambda s: (s["path"], s["line"], s["pattern"]))

    report: dict[str, Any] = {
        "audit_version": AUDIT_VERSION,
        "root": str(root),
        "read_only": True,
        "network_requests": 0,
        "defaults_used": used,
        "counts": {
            "notes": len(notes),
            "config_markdown": len(config_md),
            "catalog_markdown": len(sc.catalog),
            "folders": len(folders),
            "folders_with_notes": len([d for d in by_dir_notes if d]),
            "attachments": len(attachments),
            "files_total": len(tree.files),
            "total_bytes": sum(tree.files.values()),
            "raw_dump_candidates": len(dumps),
            "raw_dump_files": sum(d["files"] for d in dumps),
            "symlinks_not_followed": len(tree.symlinks),
        },
        "raw_dump_candidates": dumps,
        "folder_sprawl": sprawl,
        "frontmatter": fm,
        "duplicates": urls,
        "broken_links": {"count": len(broken), "items": _cap(broken, 500)},
        "secrets": {"count": len(secrets_found), "by_kind": dict(collections.Counter(s["kind"] for s in secrets_found)),
                    "items": _cap(secrets_found, 500), "values_included": False,
                    "allowlisted": p.secret_allowlisted,
                    "files_read": p.texts_read},
        "injection_looking_text": {"count": len(inj), "items": _cap(inj, 500)},
        "stale_indexes": _stale_indexes(root, tree, notes, rules, generated),
        "tools": _tool_section(root, tree),
        "validator_findings_by_rule": rule_counts,
        "warnings": warnings + [f"read error: {e}" for e in tree.errors[:20]]
                    + [f"could not read {u}" for u in p.unreadable[:20]],
    }
    report["draft_profile"] = _profile(sprawl, dumps, fm, taxonomy, by_dir_notes,
                                       [f for f in tree.files if "/" not in f])
    return _scrub(report, {s for s in p.secret_values if len(s) >= 6})


# --------------------------------------------------------------------------- rendering


def render_markdown(r: dict[str, Any], *, paths: bool = True) -> str:
    c = r["counts"]
    L = [f"# Library audit: {Path(r['root']).name}", "",
         "Read-only. No network calls. Secret values are never shown. Tool rows are guesses.", "",
         "## Counts", ""]
    L += [f"- notes {c['notes']}, folders {c['folders']}, attachments {c['attachments']}, files {c['files_total']}, "
          f"bytes {c['total_bytes']}",
          f"- raw-dump candidates {c['raw_dump_candidates']} ({c['raw_dump_files']} files)", ""]
    for d in r["raw_dump_candidates"][:20]:
        L.append(f"  - `{d['path']}`: {d['files']} files, {d['bytes']} bytes ({d['reason']})")
    L += ["", "## Folder sprawl", ""]
    for cl in r["folder_sprawl"]["clusters"]:
        how = (f"similarity {cl['similarity']['mean']}" if cl["similarity"] is not None
               else "folder-name match")
        needs = ", needs a decision" if cl.get("needs_decision") else ""
        names = ", ".join(f"`{f['path']}`" + (f" (stays `{f['keeps_type']}`)" if f.get("keeps_type") else "")
                          for f in cl["folders"])
        L.append(f"- {names}: {cl['notes']} notes, looks like `{cl['suggested_type']}` ({how}{needs})")
    for cl in r["folder_sprawl"].get("kept_apart", []):
        L.append(f"- {', '.join('`' + f['path'] + '`' for f in cl['folders'])}: share vocabulary, but each "
                 f"folder is already its own taxonomy type; not merged")
    if not r["folder_sprawl"]["clusters"] and not r["folder_sprawl"].get("kept_apart"):
        L.append("- none found by shared note vocabulary or folder names")
    for g in r["folder_sprawl"]["name_groups"][:15]:
        L.append(f"- folder names share the word `{g['word']}`: {', '.join('`' + f + '`' for f in g['folders'])}")
    fm = r["frontmatter"]
    L += ["", "## Frontmatter", "",
          f"- none {fm['state']['none']}, partial {fm['state']['partial']}, complete {fm['state']['complete']}",
          "- per required field (present / missing): " + ", ".join(
              f"{k} {v['present']}/{v['missing']}" for k, v in fm["per_field"].items() if v["required"])]
    dup = r["duplicates"]
    L += ["", "## Duplicates", "",
          f"- duplicate URL groups {dup['duplicate_url_group_count']}, "
          f"identical-content groups {dup['identical_content_group_count']}"]
    for g in dup["duplicate_url_groups"][:10]:
        L.append(f"  - {g['notes']} notes, {g['distinct_spellings']} spellings: `{g['normalized']}`")
    L += ["", "## Problems", "",
          f"- broken relative links {r['broken_links']['count']}",
          f"- possible secrets {r['secrets']['count']} {r['secrets']['by_kind']}"
          + (f" (allowlisted {r['secrets']['allowlisted']})" if r["secrets"].get("allowlisted") else ""),
          f"- injection-looking text {r['injection_looking_text']['count']}"]
    for s in r["secrets"]["items"][:20]:
        L.append(f"  - secret `{s['path']}` line {s['line']} kind {s['kind']}")
    for s in r["injection_looking_text"]["items"][:20]:
        L.append(f"  - injection `{s['path']}` line {s['line']} pattern {s['pattern']}")
    si = r["stale_indexes"]
    L += ["", "## Stale indexes", "", f"- checked {len(si['checked'])}, stale {len(si['stale'])}"]
    for s in si["stale"][:20]:
        L.append(f"  - `{s['path']}`: {s['dead_reference_count']} dead references, "
                 f"{s['notes_not_listed_count']} notes not listed")
    t = r["tools"]
    L += ["", "## Tools (guess, please confirm)", ""]
    L += [f"- {d['tool']}: `{d['evidence']}`" for d in t["detected"]]
    L += [f"- MCP servers in `{m['file']}`: {', '.join(m['names']) or 'none parsed'}" for m in t["mcp_servers"]]
    pr = r["draft_profile"]
    L += ["", "## Draft profile (proposal only, never applied)", "",
          f"- folder map entries {len(pr['folder_map'])}, raw dumps {len(pr['raw_dumps'])}, "
          f"types {len(pr['types'])}, needs a decision {len(pr['needs_decision'])}", "",
          "```yaml", pr["migration_rules_yaml"].rstrip(), "```", ""]
    if r["warnings"]:
        L += ["## Warnings", ""] + [f"- {w}" for w in r["warnings"]] + [""]
    return "\n".join(L)


# --------------------------------------------------------------------------- CLI


#: Config folders under the home directory that ``--out`` must never point into.
PROTECTED_HOME_DIRS = (".hermes", ".claude", ".codex", ".kiro", "Library/LaunchAgents")


def check_out(out: Path | str, root: Path | str, home: Path | None = None) -> Path:
    """Resolve ``out`` and refuse it when it is inside the audited path, a protected
    config path, or a git repository, or when its folder does not exist."""
    resolved = Path(os.path.realpath(Path(out).expanduser()))
    rroot = Path(os.path.realpath(root))
    if resolved == rroot or rroot in resolved.parents:
        raise AuditError(f"{resolved} is inside the audited path {rroot}")
    home = (home or Path.home()).expanduser()
    for rel in PROTECTED_HOME_DIRS:
        rp = Path(os.path.realpath(home / rel))
        if resolved == rp or rp in resolved.parents:
            raise AuditError(f"{resolved} is inside protected path {rp}")
        if resolved in rp.parents:
            raise AuditError(f"{resolved} contains protected path {rp}")
    probe = resolved
    while True:
        if (probe / ".git").exists():
            raise AuditError(f"{resolved} is inside the git repo {probe}")
        if probe.parent == probe:
            break
        probe = probe.parent
    if not resolved.parent.is_dir():
        raise AuditError(f"output folder does not exist: {resolved.parent}")
    return resolved


def _json_text(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "path", nargs="?", type=Path, default=None,
        help="folder to audit (default: the current directory)",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="print the report as one JSON object instead of Markdown",
    )
    parser.add_argument(
        "--out", type=Path, default=None,
        help="write the report to this file (JSON, or Markdown when the name ends in .md); "
             "refused inside the audited path, a protected config path or a git repo; "
             "without --out the report is printed to standard output",
    )
    parser.add_argument(
        "--overwrite", action="store_true",
        help="replace --out when it already exists (never with --create-only)",
    )


def run(args: argparse.Namespace, cfg: Config) -> int:
    root = args.path if args.path is not None else cfg.library_root
    out = args.out
    try:
        if out is not None:
            out = check_out(out, root)
            if out.exists() and (getattr(args, "create_only", False) or not args.overwrite):
                raise AuditError(f"{out} exists; pass --overwrite to replace it")
        report = audit(root)
    except (AuditError, ValidationError) as exc:
        print(f"libraria audit: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if out is not None:
        payload = render_markdown(report) if out.suffix.lower() == ".md" else _json_text(report)
        try:
            out.write_text(payload, encoding="utf-8")
        except OSError as exc:
            print(f"libraria audit: cannot write {out}: {exc}", file=sys.stderr)
            return EXIT_ERROR
        c = report["counts"]
        print(f"audit: {c['notes']} notes, {c['folders']} folders -> {out}", file=sys.stderr)
    elif getattr(args, "json", False):
        sys.stdout.write(_json_text(report))
    else:
        sys.stdout.write(render_markdown(report) + "\n")
    return EXIT_OK
