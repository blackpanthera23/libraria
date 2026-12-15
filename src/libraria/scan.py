"""Walk the Library and decide which files are Reference_Notes.

The scanner is the single source of truth for "what counts as a note"; the
Manifest, the Validator and the Property 13 invariant (manifest entries ==
notes found by a direct scan) all go through it.

Rules, applied to Library-relative POSIX paths:

* Only regular ``.md`` files can be Reference_Notes. Symlinks are never
  followed and never yielded (they are listed in ``ScanResult.symlinks``).
* A directory is not entered when any path component is in
  ``EXCLUDED_COMPONENTS`` (``.venv``, ``site-packages``, ``node_modules``,
  ``__pycache__``, ``.git``, ``_index``, ``raw``), or when its whole relative
  path matches a ``raw_dumps`` entry of ``migration-rules.yaml`` (Raw_Dumps
  still at their pre-migration location, e.g. ``jejak-edu``,
  ``obsidian-dashboard-*``, ``content-inbox/raw``). ``kdh/`` is its own type
  folder and is never a Raw_Dump: a ``raw_dumps`` entry matching ``kdh`` or
  any folder inside it is ignored, as ``migrate.rules`` ignores it (with a
  warning there), so its notes are scanned like every other kdh note.
* Hand_Written_Catalog files and everything under ``_system/`` are yielded
  with ``catalog=True``: they are scanned for context but are not notes.
* ``ENTRY.md`` at the root and ``_index.md`` at any depth are the Index_Set's
  own file names and are never notes. When they carry the libraria generated
  header they are reported as ``generated``; otherwise as ``catalog``.

Besides the note list, a scan reports a Raw_Dump summary (path, file count,
``.md`` count, total bytes) and a count of non-``.md`` attachments per
directory. The scanner only reads: it calls ``scandir``/``lstat`` and, for
``ENTRY.md`` / ``_index.md``, reads the first bytes to detect the header.
"""
from __future__ import annotations

import fnmatch
import os
import stat
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .atomicio import is_generated
from .config import REPO_ROOT, SYSTEM_DIRNAME

MIGRATION_RULES_FILENAME = "migration-rules.yaml"
SEED_MIGRATION_RULES_PATH = REPO_ROOT / "seed" / SYSTEM_DIRNAME / MIGRATION_RULES_FILENAME

NOTE_SUFFIX = ".md"

#: macOS AppleDouble resource-fork files (extracted from zips) are metadata, not notes.
APPLEDOUBLE_PREFIX = "._"

#: A path with any of these components is never scanned for notes.
EXCLUDED_COMPONENTS: frozenset[str] = frozenset(
    {".venv", "site-packages", "node_modules", "__pycache__", ".git", "_index", "raw"}
)

#: Directories inside a Raw_Dump that are skipped when counting its ``.md`` files.
_VENDOR_COMPONENTS: frozenset[str] = frozenset(
    {".venv", "site-packages", "node_modules", "__pycache__", ".git"}
)

RAW_ROOT_DEFAULT = "raw"

#: The kdh type folder: ``raw_dumps`` entries never apply at or below it.
KDH_FOLDER = "kdh"

#: Hand_Written_Catalog and Library-level documents at the Library root.
ROOT_CATALOG_NAMES: frozenset[str] = frozenset(
    {
        "AGENTS.md",
        "README.md",
        "INDEX.md",
        "MASTER-REFERENCE-CATALOG.md",
        "LINK-INDEX.md",
        "FULL-MANIFEST.tsv",
        "links.json",
        "REPORT.md",
        "inbox.md",
        "archive.md",
    }
)

#: Hand-written folder catalogs, recognised at any depth.
FOLDER_CATALOG_NAMES: frozenset[str] = frozenset(
    {"INDEX.md", "00-INDEX.md", "README.md", "AGENTS.md"}
)

#: Index_Set file names: ``ENTRY.md`` at the root, ``_index.md`` anywhere.
ENTRY_INDEX_NAME = "ENTRY.md"
FOLDER_INDEX_NAME = "_index.md"

KIND_NOTE = "note"
KIND_CATALOG = "catalog"
KIND_GENERATED = "generated"


class ScanRulesError(Exception):
    """Raised when migration-rules.yaml cannot be read or is malformed."""


# --------------------------------------------------------------------------- rules


@dataclass(frozen=True)
class RawDumpRule:
    match: str
    name: str


@dataclass(frozen=True)
class ScanRules:
    raw_root: str = RAW_ROOT_DEFAULT
    raw_dumps: tuple[RawDumpRule, ...] = ()
    root_catalog_names: frozenset[str] = ROOT_CATALOG_NAMES
    folder_catalog_names: frozenset[str] = FOLDER_CATALOG_NAMES
    excluded_components: frozenset[str] = EXCLUDED_COMPONENTS
    path: Path | None = None

    def raw_dump_for(self, rel_dir: str) -> RawDumpRule | None:
        """The ``raw_dumps`` rule whose ``match`` covers exactly this directory."""
        parts = rel_dir.split("/")
        for rule in self.raw_dumps:
            pattern_parts = rule.match.split("/")
            if len(pattern_parts) == len(parts) and all(
                fnmatch.fnmatchcase(p, pat) for p, pat in zip(parts, pattern_parts)
            ):
                return rule
        return None


def migration_rules_path(library_root: str | os.PathLike[str] | None = None) -> Path:
    """The Library's ``_system/migration-rules.yaml`` if present, else the repository seed."""
    if library_root is not None:
        candidate = Path(library_root) / SYSTEM_DIRNAME / MIGRATION_RULES_FILENAME
        if candidate.is_file():
            return candidate
    return SEED_MIGRATION_RULES_PATH


def rules_from_dict(data: Any, path: Path | None = None) -> ScanRules:
    if data is None:
        data = {}
    if not isinstance(data, Mapping):
        raise ScanRulesError(f"migration rules must be a mapping (got {type(data).__name__})")
    raw_root = str(data.get("raw_root") or RAW_ROOT_DEFAULT).strip("/")
    dumps: list[RawDumpRule] = []
    for item in data.get("raw_dumps") or []:
        if isinstance(item, str):
            item = {"match": item}
        if not isinstance(item, Mapping) or not isinstance(item.get("match"), str):
            raise ScanRulesError(f"raw_dumps entry needs a string 'match': {item!r}")
        match = item["match"].strip("/")
        if not match:
            raise ScanRulesError("raw_dumps entry has an empty 'match'")
        name = str(item.get("name") or match.rsplit("/", 1)[-1])
        dumps.append(RawDumpRule(match=match, name=name))
    keep = data.get("keep_in_place") or []
    if not isinstance(keep, list):
        raise ScanRulesError("keep_in_place must be a list")
    root_catalog = ROOT_CATALOG_NAMES | {str(k) for k in keep if "/" not in str(k)}
    return ScanRules(
        raw_root=raw_root,
        raw_dumps=tuple(dumps),
        root_catalog_names=frozenset(root_catalog),
        path=path,
    )


def parse_rules_file(path: str | os.PathLike[str]) -> ScanRules:
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ScanRulesError(f"migration rules not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ScanRulesError(f"migration rules are not valid YAML: {path}: {exc}") from exc
    return rules_from_dict(data, path=path)


def load_rules(library_root: str | os.PathLike[str] | None = None) -> ScanRules:
    return parse_rules_file(migration_rules_path(library_root))


# --------------------------------------------------------------------------- results


@dataclass(frozen=True)
class ScanEntry:
    path: str  # Library-relative POSIX path
    kind: str  # note | catalog | generated
    size_bytes: int

    @property
    def catalog(self) -> bool:
        return self.kind == KIND_CATALOG

    @property
    def generated(self) -> bool:
        return self.kind == KIND_GENERATED


@dataclass(frozen=True)
class RawDump:
    path: str
    name: str
    files: int
    md_files: int
    bytes: int
    source: str  # "rules" (pre-migration location) | "raw-root" | "raw-nested"

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "name": self.name,
            "files": self.files,
            "md_files": self.md_files,
            "bytes": self.bytes,
            "source": self.source,
        }


@dataclass
class ScanResult:
    root: Path
    entries: list[ScanEntry] = field(default_factory=list)
    raw_dumps: list[RawDump] = field(default_factory=list)
    #: non-``.md`` attachment count per containing directory ("." is the root)
    attachments: dict[str, int] = field(default_factory=dict)
    symlinks: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def notes(self) -> list[str]:
        return [e.path for e in self.entries if e.kind == KIND_NOTE]

    @property
    def catalog(self) -> list[str]:
        return [e.path for e in self.entries if e.kind == KIND_CATALOG]

    @property
    def generated(self) -> list[str]:
        return [e.path for e in self.entries if e.kind == KIND_GENERATED]

    @property
    def note_count(self) -> int:
        return sum(1 for e in self.entries if e.kind == KIND_NOTE)

    def attachments_by_top_folder(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for directory, count in self.attachments.items():
            top = directory.split("/", 1)[0]
            out[top] = out.get(top, 0) + count
        return dict(sorted(out.items()))


# --------------------------------------------------------------------------- classification


def _dump_rule(rel_dir: str, rules: ScanRules) -> RawDumpRule | None:
    """The ``raw_dumps`` rule for this directory; ``None`` at or below ``kdh/``."""
    if rel_dir.split("/", 1)[0] == KDH_FOLDER:
        return None
    return rules.raw_dump_for(rel_dir)


def is_excluded_dir(rel_dir: str, rules: ScanRules | None = None) -> bool:
    """True when the directory at ``rel_dir`` (Library-relative) is not scanned for notes."""
    rules = rules or ScanRules()
    if not rel_dir or rel_dir == ".":
        return False
    parts = rel_dir.split("/")
    if any(p in rules.excluded_components for p in parts):
        return True
    if rel_dir == rules.raw_root or rel_dir.startswith(rules.raw_root + "/"):
        return True
    # Check every ancestor, so a dump's subdirectories are excluded too.
    return any(_dump_rule("/".join(parts[: i + 1]), rules) for i in range(len(parts)))


def is_note_candidate(rel_path: str, rules: ScanRules | None = None) -> bool:
    """True when a regular file at ``rel_path`` lies in a scanned directory and ends in ``.md``."""
    if not rel_path.endswith(NOTE_SUFFIX):
        return False
    parent = rel_path.rsplit("/", 1)[0] if "/" in rel_path else ""
    return not is_excluded_dir(parent, rules)


def classify(rel_path: str, rules: ScanRules | None = None, root: Path | None = None) -> str:
    """Kind of a scanned ``.md`` file: ``note``, ``catalog`` or ``generated``.

    ``root`` is needed only to read the header of ``ENTRY.md`` / ``_index.md``;
    without it such files are classified ``catalog``.
    """
    rules = rules or ScanRules()
    parts = rel_path.split("/")
    name = parts[-1]
    if parts[0] == SYSTEM_DIRNAME:
        return KIND_CATALOG
    if (len(parts) == 1 and name == ENTRY_INDEX_NAME) or name == FOLDER_INDEX_NAME:
        if root is not None and is_generated(root / rel_path):
            return KIND_GENERATED
        return KIND_CATALOG
    if len(parts) == 1 and name in rules.root_catalog_names:
        return KIND_CATALOG
    if name in rules.folder_catalog_names:
        return KIND_CATALOG
    return KIND_NOTE


def _is_attachment(rel_path: str, name: str, rules: ScanRules) -> bool:
    if name.endswith(NOTE_SUFFIX) or name.startswith("."):
        return False
    parts = rel_path.split("/")
    if parts[0] == SYSTEM_DIRNAME:
        return False
    if len(parts) == 1 and name in rules.root_catalog_names:
        return False
    return True


# --------------------------------------------------------------------------- walking


def _sorted_entries(path: str, errors: list[str], rel: str) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(path) as it:
            return sorted(it, key=lambda e: e.name)
    except OSError as exc:
        errors.append(f"{rel or '.'}: {type(exc).__name__}: {exc.strerror or exc}")
        return []


def _dump_stats(path: str, rel: str, errors: list[str]) -> tuple[int, int, int]:
    """(file count, ``.md`` count outside vendor dirs, total bytes) of a dump, no symlinks."""
    files = md = total = 0
    stack: list[tuple[str, bool]] = [(path, False)]
    while stack:
        current, in_vendor = stack.pop()
        for entry in _sorted_entries(current, errors, rel):
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                stack.append((entry.path, in_vendor or entry.name in _VENDOR_COMPONENTS))
            elif stat.S_ISREG(st.st_mode):
                files += 1
                total += st.st_size
                if not in_vendor and entry.name.endswith(NOTE_SUFFIX) \
                        and not entry.name.startswith(APPLEDOUBLE_PREFIX):
                    md += 1
    return files, md, total


def _walk(
    root: Path, rules: ScanRules, result: ScanResult | None
) -> Iterator[ScanEntry]:
    """Depth-first walk yielding scanned ``.md`` entries.

    Entries of each directory are visited in name order and a subdirectory is
    entered where it sorts, so output is ordered component by component
    (``a.md``, ``b/x.md``, ``c.md``). Symlinks are never followed, so a
    symlink loop cannot make the walk recurse.

    When ``result`` is given, Raw_Dumps, attachments, symlinks and errors are
    recorded into it as a side effect.
    """
    errors = result.errors if result is not None else []
    # Each frame: (relative dir, iterator over its sorted entries).
    stack: list[tuple[str, Iterator[os.DirEntry[str]]]] = [
        ("", iter(_sorted_entries(str(root), errors, "")))
    ]
    while stack:
        rel_dir, entries = stack[-1]
        entry = next(entries, None)
        if entry is None:
            stack.pop()
            continue
        rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError as exc:
            errors.append(f"{rel}: {type(exc).__name__}: {exc.strerror or exc}")
            continue
        if stat.S_ISLNK(st.st_mode):
            if result is not None:
                result.symlinks.append(rel)
            continue
        if stat.S_ISDIR(st.st_mode):
            if is_excluded_dir(rel, rules):
                if result is not None:
                    _record_dump(entry.path, rel, rules, result)
                continue
            stack.append((rel, iter(_sorted_entries(entry.path, errors, rel))))
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if entry.name.startswith(APPLEDOUBLE_PREFIX):
            continue
        if entry.name.endswith(NOTE_SUFFIX):
            yield ScanEntry(path=rel, kind=classify(rel, rules, root), size_bytes=st.st_size)
        elif result is not None and _is_attachment(rel, entry.name, rules):
            key = rel_dir or "."
            result.attachments[key] = result.attachments.get(key, 0) + 1


def _record_dump(abs_path: str, rel: str, rules: ScanRules, result: ScanResult) -> None:
    """Add Raw_Dump summary rows for an excluded directory, when it is a dump."""
    parts = rel.split("/")
    rule = _dump_rule(rel, rules)
    if rule is not None:
        files, md, total = _dump_stats(abs_path, rel, result.errors)
        result.raw_dumps.append(RawDump(rel, rule.name, files, md, total, "rules"))
        return
    if rel == rules.raw_root:
        # Post-migration home: each child folder is one dump; loose files form one row.
        loose_files = loose_md = loose_bytes = 0
        for entry in _sorted_entries(abs_path, result.errors, rel):
            child = f"{rel}/{entry.name}"
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                files, md, total = _dump_stats(entry.path, child, result.errors)
                result.raw_dumps.append(RawDump(child, entry.name, files, md, total, "raw-root"))
            elif stat.S_ISREG(st.st_mode):
                loose_files += 1
                loose_bytes += st.st_size
                loose_md += entry.name.endswith(NOTE_SUFFIX)
        if loose_files:
            result.raw_dumps.append(
                RawDump(rel, rel, loose_files, loose_md, loose_bytes, "raw-root")
            )
        return
    if parts[-1] == "raw":
        files, md, total = _dump_stats(abs_path, rel, result.errors)
        name = "-".join(parts)
        result.raw_dumps.append(RawDump(rel, name, files, md, total, "raw-nested"))


def walk(
    root: str | os.PathLike[str], rules: ScanRules | None = None
) -> Iterator[ScanEntry]:
    """Yield every scanned ``.md`` file (notes, catalog and generated) in sorted order."""
    root = Path(root)
    yield from _walk(root, rules or load_rules(root), None)


def iter_notes(
    root: str | os.PathLike[str], rules: ScanRules | None = None
) -> Iterator[str]:
    """Yield Reference_Note paths (relative POSIX) in sorted order."""
    for entry in walk(root, rules):
        if entry.kind == KIND_NOTE:
            yield entry.path


def scan(root: str | os.PathLike[str], rules: ScanRules | None = None) -> ScanResult:
    """Full scan: entries plus Raw_Dump summary, attachment counts, symlinks and errors."""
    root = Path(root)
    rules = rules or load_rules(root)
    result = ScanResult(root=root)
    result.entries = list(_walk(root, rules, result))
    result.raw_dumps.sort(key=lambda d: d.path)
    result.attachments = dict(sorted(result.attachments.items()))
    return result


def note_paths(entries: Iterable[ScanEntry]) -> list[str]:
    return [e.path for e in entries if e.kind == KIND_NOTE]
