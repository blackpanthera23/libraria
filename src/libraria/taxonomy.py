"""Load, self-check and query the controlled vocabulary (``taxonomy.yaml``).

The taxonomy is read from ``<library>/_system/taxonomy.yaml`` when that file
exists, otherwise from the repository seed at ``seed/_system/taxonomy.yaml``.

Self-check rules (Requirements 3.1, 3.2, 3.8):

* every type has a ``folder``, and no two types share a folder;
* every Canonical_Tag, type name and System_Tag is in canonical form
  (English lowercase, hyphen-separated: ``^[a-z0-9]+(-[a-z0-9]+)*$``);
* no Alias is shared by two tags;
* no Alias equals another tag's Canonical_Tag.

Aliases and lookups are compared after ``normalize_term`` (case, surrounding
whitespace and ``_``/space-vs-hyphen insensitive).

System_Tags (for example ``untrusted-instructions``) are Canonical_Tags too:
``canonical_tags`` includes them, and ``resolve`` returns them. Callers that
count tags toward the 2-8 limit subtract ``system_tags``. The seed lists
``untrusted-instructions`` both under ``tags`` and ``system_tags``; that is
expected, not a collision.

This module only reads, except ``Taxonomy.record_change`` which appends one
row to the Library's ``_system/changelog.md`` (open mode ``"a"``).
"""
from __future__ import annotations

import datetime as _dt
import difflib
import re
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Iterable, Mapping

import yaml

from . import config

TAXONOMY_FILENAME = "taxonomy.yaml"
DEFAULT_CHANGELOG = "changelog.md"
SEED_SYSTEM_DIR = config.REPO_ROOT / "seed" / config.SYSTEM_DIRNAME

CANONICAL_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
CHANGE_ACTIONS = frozenset({"add", "rename", "merge"})

_SEPARATORS_RE = re.compile(r"[\s_\-]+")


class TaxonomyError(Exception):
    """Raised when the taxonomy cannot be loaded or fails its self-check."""

    def __init__(self, message: str, problems: Iterable["TaxonomyProblem"] = ()):
        self.problems = list(problems)
        if self.problems:
            message = message + ":\n" + "\n".join(f"  - {p}" for p in self.problems)
        super().__init__(message)


@dataclass(frozen=True)
class TaxonomyProblem:
    rule: str
    subject: str
    message: str

    def __str__(self) -> str:
        return f"[{self.rule}] {self.subject}: {self.message}"


@dataclass(frozen=True)
class TypeDef:
    name: str
    folder: str
    purpose: str = ""


@dataclass(frozen=True)
class TagDef:
    name: str
    description: str = ""
    aliases: tuple[str, ...] = ()


def normalize_term(term: Any) -> str | None:
    """Lowercase, trim, and turn runs of whitespace/underscores/hyphens into one hyphen.

    Returns ``None`` for non-strings and for terms that normalize to empty.
    """
    if not isinstance(term, str):
        return None
    norm = _SEPARATORS_RE.sub("-", term.strip().lower()).strip("-")
    return norm or None


@dataclass
class Taxonomy:
    types: Mapping[str, TypeDef]
    tags: Mapping[str, TagDef]
    canonical_tags: frozenset[str]
    system_tags: frozenset[str]
    problems: list[TaxonomyProblem]
    source_path: Path | None = None
    changelog_name: str = DEFAULT_CHANGELOG
    library_root: Path | None = None
    _lookup: dict[str, str] = field(default_factory=dict, repr=False)
    _folder_to_type: dict[str, str] = field(default_factory=dict, repr=False)

    # -- construction -----------------------------------------------------

    @classmethod
    def from_dict(
        cls,
        data: Any,
        *,
        source_path: Path | None = None,
        library_root: Path | None = None,
    ) -> "Taxonomy":
        """Build a Taxonomy from parsed YAML and record (not raise) self-check problems."""
        problems: list[TaxonomyProblem] = []
        if not isinstance(data, Mapping):
            raise TaxonomyError(f"taxonomy must be a mapping, got {type(data).__name__}")

        types = _parse_types(data.get("types"), problems)
        tags = _parse_tags(data.get("tags"), problems)
        system_tags = _parse_system_tags(data.get("system_tags"), problems)

        changelog_name = data.get("changelog", DEFAULT_CHANGELOG)
        if not isinstance(changelog_name, str) or not changelog_name.strip():
            problems.append(TaxonomyProblem("structure", "changelog", "must be a file name"))
            changelog_name = DEFAULT_CHANGELOG

        # Folder uniqueness (one type per folder, Requirement 4.1).
        folder_to_type: dict[str, str] = {}
        for tname, tdef in types.items():
            other = folder_to_type.get(tdef.folder)
            if other is not None:
                problems.append(TaxonomyProblem(
                    "folder-shared", tdef.folder,
                    f"folder is mapped by both types {other!r} and {tname!r}"))
            else:
                folder_to_type[tdef.folder] = tname

        canonical = set(tags) | set(system_tags)
        canonical_norm = {normalize_term(t): t for t in canonical}

        # Lookup: canonical names first, then aliases.
        lookup: dict[str, str] = {}
        for name in canonical:
            lookup[normalize_term(name) or name] = name
        alias_owner: dict[str, str] = {}
        for tname, tdef in tags.items():
            for alias in tdef.aliases:
                key = normalize_term(alias)
                if key is None:
                    problems.append(TaxonomyProblem(
                        "alias-empty", tname, f"alias {alias!r} is empty after normalization"))
                    continue
                target = canonical_norm.get(key)
                if target is not None and target != tname:
                    problems.append(TaxonomyProblem(
                        "alias-equals-canonical", alias,
                        f"alias of {tname!r} equals Canonical_Tag {target!r}"))
                    continue
                owner = alias_owner.get(key)
                if owner is not None and owner != tname:
                    problems.append(TaxonomyProblem(
                        "alias-shared", alias,
                        f"alias belongs to both {owner!r} and {tname!r}"))
                    continue
                alias_owner[key] = tname
                lookup.setdefault(key, tname)

        return cls(
            types=MappingProxyType(types),
            tags=MappingProxyType(tags),
            canonical_tags=frozenset(canonical),
            system_tags=frozenset(system_tags),
            problems=problems,
            source_path=source_path,
            changelog_name=changelog_name.strip(),
            library_root=library_root,
            _lookup=lookup,
            _folder_to_type=folder_to_type,
        )

    # -- queries ----------------------------------------------------------

    @property
    def ok(self) -> bool:
        return not self.problems

    def check(self) -> list[TaxonomyProblem]:
        """Return the self-check problems found at load time (empty when clean)."""
        return list(self.problems)

    def resolve(self, term: Any) -> str | None:
        """Return the Canonical_Tag for a Canonical_Tag or Alias, else ``None``."""
        key = normalize_term(term)
        if key is None:
            return None
        return self._lookup.get(key)

    def is_canonical(self, term: Any) -> bool:
        return isinstance(term, str) and term in self.canonical_tags

    def type_for_folder(self, first_path_component: str) -> str | None:
        """Return the type whose folder is the first component of the given path."""
        if not isinstance(first_path_component, str):
            return None
        first = first_path_component.replace("\\", "/").strip("/").split("/", 1)[0]
        return self._folder_to_type.get(first)

    def folder_for_type(self, type_name: str) -> str | None:
        tdef = self.types.get(type_name) if isinstance(type_name, str) else None
        return tdef.folder if tdef else None

    def nearest_tags(self, term: Any, n: int = 3, cutoff: float = 0.6) -> list[str]:
        """Closest Canonical_Tags to ``term`` (matching canonical names and aliases)."""
        key = normalize_term(term)
        if key is None or n <= 0:
            return []
        candidates = list(self._lookup)
        matches = difflib.get_close_matches(key, candidates, n=len(candidates), cutoff=cutoff)
        result: list[str] = []
        for m in matches:
            tag = self._lookup[m]
            if tag not in result:
                result.append(tag)
            if len(result) >= n:
                break
        return result

    # -- change log -------------------------------------------------------

    @property
    def changelog_path(self) -> Path:
        """The Library's changelog, never the repo seed."""
        root = self.library_root or config.resolve_library_root()
        return root / config.SYSTEM_DIRNAME / self.changelog_name

    def record_change(
        self,
        action: str,
        old_name: str | None,
        new_name: str,
        date: _dt.date | str | None = None,
    ) -> str:
        """Append one ``| date | action | old_name | new_name |`` row to the changelog.

        Append-only: the file is opened with mode ``"a"`` and existing bytes are
        never rewritten. The changelog must already exist (``libraria init``
        creates it with its header). Returns the appended row.
        """
        if action not in CHANGE_ACTIONS:
            raise TaxonomyError(f"action must be one of {sorted(CHANGE_ACTIONS)}, got {action!r}")
        old = "-" if action == "add" and not old_name else old_name
        if not old:
            raise TaxonomyError(f"{action} requires the previous name")
        if date is None:
            date_str = _dt.date.today().isoformat()
        elif isinstance(date, _dt.date):
            date_str = date.isoformat()
        else:
            date_str = _dt.date.fromisoformat(str(date)).isoformat()
        for label, value in (("old_name", old), ("new_name", new_name)):
            if not isinstance(value, str) or not value.strip() or any(c in value for c in "|\r\n"):
                raise TaxonomyError(f"{label} must be a non-empty single-line value without '|'")

        path = self.changelog_path
        if not path.is_file():
            raise TaxonomyError(f"changelog not found at {path}; run `libraria init` first")
        row = f"| {date_str} | {action} | {old.strip()} | {new_name.strip()} |\n"
        needs_newline = False
        with path.open("rb") as fh:
            fh.seek(0, 2)
            if fh.tell() > 0:
                fh.seek(-1, 2)
                needs_newline = fh.read(1) != b"\n"
        with path.open("a", encoding="utf-8", newline="") as fh:
            fh.write(("\n" if needs_newline else "") + row)
        return row


# -- parsing helpers ------------------------------------------------------

def _parse_types(raw: Any, problems: list[TaxonomyProblem]) -> dict[str, TypeDef]:
    types: dict[str, TypeDef] = {}
    if not isinstance(raw, Mapping) or not raw:
        problems.append(TaxonomyProblem("structure", "types", "must be a non-empty mapping"))
        return types
    for name, spec in raw.items():
        name = str(name)
        if not CANONICAL_RE.match(name):
            problems.append(TaxonomyProblem("canonical-form", name, "type name is not lowercase-hyphenated"))
        if not isinstance(spec, Mapping) or not isinstance(spec.get("folder"), str) or not spec["folder"].strip():
            problems.append(TaxonomyProblem("structure", name, "type needs a 'folder' string"))
            continue
        folder = spec["folder"].strip().strip("/")
        if "/" in folder:
            problems.append(TaxonomyProblem("structure", name, f"folder {folder!r} must be a top-level folder"))
        purpose = spec.get("purpose") or ""
        types[name] = TypeDef(name=name, folder=folder, purpose=str(purpose))
    return types


def _parse_tags(raw: Any, problems: list[TaxonomyProblem]) -> dict[str, TagDef]:
    tags: dict[str, TagDef] = {}
    if not isinstance(raw, Mapping) or not raw:
        problems.append(TaxonomyProblem("structure", "tags", "must be a non-empty mapping"))
        return tags
    for name, spec in raw.items():
        name = str(name)
        if not CANONICAL_RE.match(name):
            problems.append(TaxonomyProblem("canonical-form", name, "Canonical_Tag is not lowercase-hyphenated"))
        spec = spec if isinstance(spec, Mapping) else {}
        description = spec.get("description")
        if not isinstance(description, str) or not description.strip():
            problems.append(TaxonomyProblem("structure", name, "tag needs a description"))
            description = ""
        aliases_raw = spec.get("aliases") or []
        if not isinstance(aliases_raw, list):
            problems.append(TaxonomyProblem("structure", name, "aliases must be a list"))
            aliases_raw = []
        aliases = tuple(str(a) for a in aliases_raw)
        tags[name] = TagDef(name=name, description=description, aliases=aliases)
    return tags


def _parse_system_tags(raw: Any, problems: list[TaxonomyProblem]) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        problems.append(TaxonomyProblem("structure", "system_tags", "must be a list"))
        return []
    out: list[str] = []
    for item in raw:
        name = str(item)
        if not CANONICAL_RE.match(name):
            problems.append(TaxonomyProblem("canonical-form", name, "System_Tag is not lowercase-hyphenated"))
        out.append(name)
    return out


# -- loading --------------------------------------------------------------

def taxonomy_path(library_root: Path | None = None) -> Path:
    """``<library>/_system/taxonomy.yaml`` when present, else the repo seed."""
    root = Path(library_root) if library_root is not None else config.resolve_library_root()
    candidate = root / config.SYSTEM_DIRNAME / TAXONOMY_FILENAME
    return candidate if candidate.is_file() else SEED_SYSTEM_DIR / TAXONOMY_FILENAME


def load_taxonomy(library_root: Path | str | None = None, *, strict: bool = True) -> Taxonomy:
    """Load and self-check the taxonomy.

    With ``strict=True`` (default) a failed self-check raises ``TaxonomyError``.
    With ``strict=False`` the problems are available on ``Taxonomy.problems``.
    """
    root = Path(library_root) if library_root is not None else config.resolve_library_root()
    path = taxonomy_path(root)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise TaxonomyError(f"cannot read taxonomy at {path}: {exc}") from exc
    tax = Taxonomy.from_dict(data, source_path=path, library_root=root)
    if strict and tax.problems:
        raise TaxonomyError(f"taxonomy at {path} failed its self-check", tax.problems)
    return tax
