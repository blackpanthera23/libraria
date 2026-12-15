"""Load the frontmatter Schema and validate a note's frontmatter against it.

The Schema lives in ``<library>/_system/schema.yaml``. When the Library has no
copy yet (before ``libraria init``), the repository seed
``seed/_system/schema.yaml`` is used instead. This module only reads files.

``validate_frontmatter(fm, taxonomy)`` returns a list of ``Problem`` records and
never raises for bad note data. The taxonomy argument is duck-typed so this
module does not depend on ``libraria.taxonomy``. It may provide any of:

- ``resolve(term) -> str | None``: alias or canonical tag -> Canonical_Tag
- ``canonical_tags`` or ``tags``: the set (or mapping keyed by) Canonical_Tags
- ``system_tags``: tags that do not count toward the 2-8 tag bound
- ``types`` or ``type_names``: allowed ``type`` values (set, list or mapping),
  or ``folder_for_type(type)`` returning ``None`` for an unknown type

Passing ``taxonomy=None`` skips the vocabulary checks (type membership, tag
canonical form) but still applies every structural rule.
"""

from __future__ import annotations

import datetime as _dt
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .config import REPO_ROOT, SYSTEM_DIRNAME

SCHEMA_FILENAME = "schema.yaml"
SEED_SCHEMA_PATH = REPO_ROOT / "seed" / SYSTEM_DIRNAME / SCHEMA_FILENAME

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_BLANK_LINE_RE = re.compile(r"\n[ \t]*\n")


class SchemaError(Exception):
    """Raised when schema.yaml itself is missing or malformed."""


@dataclass(frozen=True)
class Problem:
    field: str
    rule: str
    suggested_fix: str
    message: str = ""


@dataclass(frozen=True)
class Schema:
    version: int
    required: tuple[str, ...]
    fields: Mapping[str, Mapping[str, Any]]
    optional: Mapping[str, Mapping[str, Any]]
    rules: tuple[Mapping[str, Any], ...]
    path: Path | None = None

    def spec_for(self, name: str) -> Mapping[str, Any] | None:
        if name in self.fields:
            return self.fields[name]
        return self.optional.get(name)

    @property
    def forbidden(self) -> tuple[str, ...]:
        out: list[str] = []
        for rule in self.rules:
            out.extend(rule.get("forbid") or ())
        return tuple(out)


def schema_path(library_root: str | Path | None = None) -> Path:
    """Return the schema.yaml to use: the Library copy if present, else the seed."""
    if library_root is not None:
        candidate = Path(library_root) / SYSTEM_DIRNAME / SCHEMA_FILENAME
        if candidate.is_file():
            return candidate
    return SEED_SCHEMA_PATH


def load_schema(library_root: str | Path | None = None) -> Schema:
    """Load the Schema from the Library's ``_system/`` or the repository seed."""
    return parse_schema_file(schema_path(library_root))


def parse_schema_file(path: str | Path) -> Schema:
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SchemaError(f"schema file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise SchemaError(f"schema file is not valid YAML: {path}: {exc}") from exc
    return schema_from_dict(data, path=path)


def schema_from_dict(data: Any, path: Path | None = None) -> Schema:
    if not isinstance(data, Mapping):
        raise SchemaError(f"schema must be a mapping (got {type(data).__name__})")
    required = data.get("required") or []
    fields = data.get("fields") or {}
    optional = data.get("optional") or {}
    rules = data.get("rules") or []
    if not isinstance(required, list) or not all(isinstance(r, str) for r in required):
        raise SchemaError("schema 'required' must be a list of field names")
    if not isinstance(fields, Mapping) or not isinstance(optional, Mapping):
        raise SchemaError("schema 'fields' and 'optional' must be mappings")
    if not isinstance(rules, list) or not all(isinstance(r, Mapping) for r in rules):
        raise SchemaError("schema 'rules' must be a list of mappings")
    missing_specs = [r for r in required if r not in fields]
    if missing_specs:
        raise SchemaError(f"required fields without a spec: {missing_specs}")
    return Schema(
        version=int(data.get("version", 1)),
        required=tuple(required),
        fields={k: dict(v or {}) for k, v in fields.items()},
        optional={k: dict(v or {}) for k, v in optional.items()},
        rules=tuple(dict(r) for r in rules),
        path=path,
    )


@lru_cache(maxsize=1)
def seed_schema() -> Schema:
    return parse_schema_file(SEED_SCHEMA_PATH)


# --------------------------------------------------------------------------
# Duck-typed taxonomy access


def _as_name_set(value: Any) -> set[str] | None:
    if value is None:
        return None
    if callable(value):
        value = value()
    if isinstance(value, Mapping):
        return {str(k) for k in value.keys()}
    if isinstance(value, (str, bytes)):
        return {str(value)}
    if isinstance(value, Iterable):
        return {str(v) for v in value}
    return None


def _taxonomy_types(taxonomy: Any) -> set[str] | None:
    for attr in ("types", "type_names"):
        names = _as_name_set(getattr(taxonomy, attr, None))
        if names is not None:
            return names
    return None


def _taxonomy_type_ok(taxonomy: Any, value: str) -> bool | None:
    names = _taxonomy_types(taxonomy)
    if names is not None:
        return value in names
    folder_for_type = getattr(taxonomy, "folder_for_type", None)
    if callable(folder_for_type):
        try:
            return folder_for_type(value) is not None
        except (KeyError, ValueError, LookupError):
            return False
    return None


def _taxonomy_canonical(taxonomy: Any) -> set[str] | None:
    for attr in ("canonical_tags", "tags"):
        names = _as_name_set(getattr(taxonomy, attr, None))
        if names is not None:
            return names
    return None


def _system_tags(taxonomy: Any) -> set[str]:
    return _as_name_set(getattr(taxonomy, "system_tags", None)) or set()


def _resolve_tag(taxonomy: Any, tag: str) -> str | None:
    resolve = getattr(taxonomy, "resolve", None)
    if callable(resolve):
        return resolve(tag)
    canonical = _taxonomy_canonical(taxonomy)
    if canonical is not None:
        return tag if tag in canonical else None
    return tag


# --------------------------------------------------------------------------
# Validation


def _is_blank(value: Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _check_date(name: str, value: Any) -> list[Problem]:
    if isinstance(value, _dt.datetime):
        ok = False
    elif isinstance(value, _dt.date):
        ok = True
    elif isinstance(value, str) and _DATE_RE.match(value):
        try:
            _dt.date.fromisoformat(value)
            ok = True
        except ValueError:
            ok = False
    else:
        ok = False
    if ok:
        return []
    return [Problem(name, "date-format", f"set {name} to a calendar date like 2026-11-22",
                    f"{name} must be YYYY-MM-DD, got {value!r}")]


def _check_scalar(name: str, spec: Mapping[str, Any], value: Any,
                  taxonomy: Any) -> list[Problem]:
    kind = spec.get("type")
    if kind == "date":
        return _check_date(name, value)
    if kind == "enum":
        if "values" in spec:
            allowed = [str(v) for v in spec["values"]]
        elif taxonomy is not None and str(spec.get("from", "")).startswith("taxonomy."):
            ok = isinstance(value, str) and _taxonomy_type_ok(taxonomy, value)
            if ok is None:  # taxonomy exposes no type list
                return []
            if ok:
                return []
            known = sorted(_taxonomy_types(taxonomy) or [])
            hint = f"one of: {', '.join(known)}" if known else "a type from the taxonomy"
            return [Problem(name, "enum", f"set {name} to {hint}",
                            f"{name} {value!r} is not a taxonomy type")]
        else:
            return [] if isinstance(value, str) and value.strip() else [
                Problem(name, "type", f"set {name} to a string", f"{name} must be a string")]
        if isinstance(value, str) and value in allowed:
            return []
        return [Problem(name, "enum", f"set {name} to one of: {', '.join(allowed)}",
                        f"{name} {value!r} is not allowed")]
    if kind == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return [Problem(name, "type", f"set {name} to a number",
                            f"{name} must be a number, got {value!r}")]
        lo, hi = spec.get("min"), spec.get("max")
        if (lo is not None and value < lo) or (hi is not None and value > hi):
            return [Problem(name, "range", f"set {name} between {lo} and {hi}",
                            f"{name} {value!r} is out of range")]
        return []
    if kind == "list":
        if not isinstance(value, list):
            return [Problem(name, "type", f"write {name} as a YAML list",
                            f"{name} must be a list")]
        return []
    if kind in ("string", "path"):
        if not isinstance(value, str):
            return [Problem(name, "type", f"set {name} to a string",
                            f"{name} must be a string, got {type(value).__name__}")]
        problems: list[Problem] = []
        min_len = spec.get("min_length")
        if min_len is not None and len(value.strip()) < int(min_len):
            problems.append(Problem(name, "min-length", f"give {name} a non-empty value",
                                    f"{name} is shorter than {min_len} characters"))
        pattern = spec.get("pattern")
        if pattern and not re.match(pattern, value):
            rule = "source-format" if name == "source" else "pattern"
            fix = ("set source to an http(s) URL, or to 'self' for your own writing"
                   if name == "source" else f"make {name} match {pattern}")
            problems.append(Problem(name, rule, fix, f"{name} {value!r} does not match {pattern}"))
        return problems
    return []


def _check_tags(spec: Mapping[str, Any], value: Any, taxonomy: Any) -> list[Problem]:
    if not isinstance(value, list):
        return [Problem("tags", "type", "write tags as a YAML list like [funnel, lead-gen]",
                        "tags must be a list")]
    problems: list[Problem] = []
    system = _system_tags(taxonomy) if taxonomy is not None else set()
    counted: set[str] = set()
    for raw in value:
        if not isinstance(raw, str) or not raw.strip():
            problems.append(Problem("tags", "tag-type", "remove empty or non-text tags",
                                    f"tag {raw!r} is not a non-empty string"))
            continue
        tag = raw.strip()
        if tag in system:
            continue
        if taxonomy is None:
            counted.add(tag)
            continue
        canonical = _resolve_tag(taxonomy, tag)
        if canonical is None:
            problems.append(Problem(
                "tags", "tag-unknown",
                f"move {tag!r} to proposed_tags and add it to _system/tag-review.md",
                f"tag {tag!r} is neither a Canonical_Tag nor an Alias"))
            continue
        if canonical != tag:
            problems.append(Problem("tags", "tag-alias", f"replace {tag!r} with {canonical!r}",
                                    f"tag {tag!r} is an Alias of {canonical!r}"))
        if canonical not in system:
            counted.add(canonical)
    lo, hi = int(spec.get("min", 2)), int(spec.get("max", 8))
    if not lo <= len(counted) <= hi:
        problems.append(Problem(
            "tags", "tag-count",
            f"use between {lo} and {hi} Canonical_Tags (System_Tags not counted)",
            f"found {len(counted)} Canonical_Tags"))
    return problems


def _check_summary(spec: Mapping[str, Any], value: Any) -> list[Problem]:
    if value is None:
        return []
    if not isinstance(value, str):
        return [Problem("summary", "type", "set summary to a text paragraph",
                        "summary must be a string")]
    problems: list[Problem] = []
    text = value.strip()
    max_len = spec.get("max_length")
    if max_len is not None and len(text) > int(max_len):
        problems.append(Problem("summary", "summary-length",
                                f"shorten summary to at most {max_len} characters",
                                f"summary has {len(text)} characters"))
    if spec.get("single_paragraph") and _BLANK_LINE_RE.search(text):
        problems.append(Problem("summary", "summary-single-paragraph",
                                "join summary into one paragraph with no blank lines",
                                "summary has more than one paragraph"))
    return problems


def _rule_applies(when: str, fm: Mapping[str, Any]) -> bool:
    """Evaluate the small ``"<field> in [a, b]"`` condition language."""
    m = re.match(r"^\s*(\w+)\s+in\s+\[(.*)\]\s*$", when or "")
    if not m:
        return False
    name, values = m.group(1), [v.strip().strip("'\"") for v in m.group(2).split(",")]
    return fm.get(name) in values


def validate_frontmatter(fm: Any, taxonomy: Any = None,
                         schema: Schema | None = None) -> list[Problem]:
    """Return every Schema problem in ``fm``; an empty list means valid."""
    schema = schema or seed_schema()
    if not isinstance(fm, Mapping):
        return [Problem("frontmatter", "not-a-mapping",
                        "start the note with a '---' YAML block of key: value fields",
                        "frontmatter is missing or not a mapping")]
    problems: list[Problem] = []

    for name in schema.required:
        if name not in fm or _is_blank(fm.get(name)):
            problems.append(Problem(name, "required", f"add the required field '{name}'",
                                    f"missing required field {name}"))

    for name, value in fm.items():
        spec = schema.spec_for(str(name))
        if spec is None or value is None:
            continue  # unknown fields are preserved, not validated
        if name in schema.required and _is_blank(value):
            continue  # already reported as missing
        if name == "tags":
            problems.extend(_check_tags(spec, value, taxonomy))
        elif name == "summary":
            problems.extend(_check_summary(spec, value))
        else:
            problems.extend(_check_scalar(str(name), spec, value, taxonomy))

    for rule in schema.rules:
        rule_id = str(rule.get("id", "rule"))
        for name in rule.get("forbid") or ():
            if name in fm:
                problems.append(Problem(
                    name, rule_id, f"remove '{name}'; it lives in _index/link-status.json",
                    f"{name} is not allowed in frontmatter"))
        if rule.get("require") and _rule_applies(str(rule.get("when", "")), fm):
            for name in rule["require"]:
                if _is_blank(fm.get(name)):
                    problems.append(Problem(
                        name, rule_id,
                        f"add a {name}, or set status to inbox until one is written",
                        f"status {fm.get('status')!r} requires {name}"))
    return problems


def is_valid(fm: Any, taxonomy: Any = None, schema: Schema | None = None) -> bool:
    return not validate_frontmatter(fm, taxonomy, schema)
