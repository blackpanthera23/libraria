"""Split, parse, dump and compose YAML frontmatter without touching the body.

A note on disk is ``[BOM] "---" EOL <yaml> "---" EOL <body>``. This module
keeps the body bytes exactly as they were and only ever rewrites the YAML.

Public API
----------
``split(raw) -> (frontmatter_text | None, body_bytes)``
    ``frontmatter_text`` is the decoded text between the delimiter lines, or
    ``None`` when the file has no frontmatter block or the block is never
    closed. In both ``None`` cases the body is the whole file. A leading UTF-8
    BOM is treated as an encoding marker, not body: it is never returned in
    ``body_bytes``, so ``compose`` cannot push it into the middle of a file.
    Use ``block_state(raw)`` to tell "absent" from "unterminated".

``parse(text) -> dict``
    Error policy: ``parse`` raises ``FrontmatterError`` (a ``ValueError``)
    for malformed YAML, for a value PyYAML recognises but cannot build (an
    unquoted impossible date such as ``2026-02-30``, ``!!bool maybe``), for
    nesting too deep to load, and for a block that is not a mapping. No
    exception from the YAML loader escapes. Callers that must not raise
    (Indexer, Validator) use
    ``try_parse(text) -> (dict | None, FrontmatterError | None)``.
    The dict keeps every key, known or not, in file order.

``dump(fm, schema=None) -> str``
    Schema fields first in Schema order (required/``fields`` then
    ``optional``), unknown fields after in their original order. Dates are
    plain ``YYYY-MM-DD``; a schema ``date`` field given as an ISO date string
    is written plain too, so Obsidian reads it as a date. Strings are plain
    only when they are a simple word-like token that YAML 1.1 and 1.2 both
    read back as the same string; everything else is double-quoted. Lists of
    scalars use flow style (``[a, b]``), the form Obsidian shows as a list.

``compose(fm, body_bytes, schema=None) -> bytes``
    ``b"---\\n" + dump(fm) + b"---\\n" + body_bytes``, body unchanged.

Rewriting an existing block (``libraria validate --fix``)
    ``canonical(fm, schema)`` is the mapping ``dump`` writes, and
    ``same_values(parse(dump(fm)), canonical(fm))`` holds. ``dump`` keeps
    every value as PyYAML reads it, but not comments, anchors or duplicate
    keys, and it writes PyYAML's YAML 1.1 reading of each value.
    ``rewrite_hazards(text)`` lists what a rewrite of ``text`` would drop or
    change, so a caller can leave such a block alone.
"""
from __future__ import annotations

import bisect
import datetime as _dt
import math
import re
from collections.abc import Mapping
from typing import Any, Literal

import yaml

from .schema import Schema, seed_schema

__all__ = [
    "FrontmatterError",
    "block_state",
    "canonical",
    "compose",
    "dump",
    "parse",
    "rewrite_hazards",
    "same_values",
    "split",
    "try_parse",
]

BOM = b"\xef\xbb\xbf"
DELIMITER = b"---"

# Plain style is used only for these: starts with a letter, then letters,
# digits, '_', '-', '.', '/'. No spaces, colons, '#', commas or brackets.
_PLAIN_SAFE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_\-./]*$")
# Words that YAML 1.1 (PyYAML) or YAML 1.2 (Obsidian) would read as bool/null.
_RESERVED_WORDS = frozenset(
    {"y", "n", "yes", "no", "on", "off", "true", "false", "null", "nil", "none"}
)
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class FrontmatterError(ValueError):
    """Frontmatter could not be parsed or written.

    ``line`` is the 1-based line inside the frontmatter block when known.
    """

    def __init__(self, message: str, line: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.line = line


# --------------------------------------------------------------------------
# split


def _strip_bom(raw: bytes) -> bytes:
    return raw[len(BOM):] if raw.startswith(BOM) else raw


def _is_delimiter_line(line: bytes) -> bool:
    """True for a line that is exactly ``---`` plus optional trailing blanks/EOL."""
    return line.rstrip(b"\r\n").rstrip(b" \t") == DELIMITER


_Located = tuple[Literal["present", "absent", "unterminated"], int, int, int]


def _locate(data: bytes) -> _Located:
    """Find the block in BOM-less bytes.

    Returns ``(state, yaml_start, yaml_end, body_start)``; offsets are only
    meaningful when ``state == "present"``.
    """
    first_nl = data.find(b"\n")
    if first_nl == -1 or not _is_delimiter_line(data[: first_nl + 1]):
        return ("absent", 0, 0, 0)
    pos = first_nl + 1
    while pos < len(data):
        nl = data.find(b"\n", pos)
        end = len(data) if nl == -1 else nl + 1
        if _is_delimiter_line(data[pos:end]):
            return ("present", first_nl + 1, pos, end)
        pos = end
    return ("unterminated", 0, 0, 0)


def block_state(raw: bytes) -> Literal["present", "absent", "unterminated"]:
    """Say whether ``raw`` has a closed frontmatter block, none, or an open one."""
    return _locate(_strip_bom(bytes(raw)))[0]


def split(raw: bytes) -> tuple[str | None, bytes]:
    """Split note bytes into ``(frontmatter_text | None, body_bytes)``.

    The body is the exact bytes after the closing ``---`` line. With no block,
    or an unterminated one, the body is the whole file minus any leading BOM.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError("split() expects bytes")
    data = _strip_bom(bytes(raw))
    state, yaml_start, yaml_end, body_start = _locate(data)
    if state != "present":
        return None, data
    try:
        text = data[yaml_start:yaml_end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FrontmatterError(f"frontmatter is not valid UTF-8: {exc}") from exc
    return text, data[body_start:]


# --------------------------------------------------------------------------
# parse


_SHOWN_VALUE_CHARS = 60


class _ValueLoadError(Exception):
    """A value node PyYAML resolved but could not build, with where it is."""

    def __init__(self, node: yaml.Node, cause: Exception) -> None:
        super().__init__(str(cause))
        self.line = node.start_mark.line + 1
        value = node.value if isinstance(node, yaml.ScalarNode) else None
        if isinstance(value, str) and len(value) > _SHOWN_VALUE_CHARS:
            value = value[:_SHOWN_VALUE_CHARS] + "..."
        self.value = value
        self.detail = str(cause) or type(cause).__name__


class _Loader(yaml.SafeLoader):
    """``SafeLoader`` that says which value it could not build.

    PyYAML's SafeConstructor raises plain Python errors, not ``YAMLError``,
    for some values it recognises but cannot build: an impossible unquoted
    date or UTC offset is a ``ValueError``, ``!!timestamp abc`` an
    ``AttributeError``, ``!!bool maybe`` a ``KeyError``. This loader tags them
    with the node so ``parse`` can name the line. Loading is otherwise the
    same as ``yaml.safe_load``.
    """

    def construct_object(self, node: yaml.Node, deep: bool = False) -> Any:
        try:
            return super().construct_object(node, deep=deep)
        except (yaml.YAMLError, RecursionError, _ValueLoadError):
            raise
        except Exception as exc:  # noqa: BLE001 - any failure here comes from the note's text
            raise _ValueLoadError(node, exc) from exc


def parse(text: str | None) -> dict[str, Any]:
    """Parse frontmatter YAML into an ordered dict; raise ``FrontmatterError``."""
    if text is None or not text.strip():
        return {}
    try:
        data = yaml.load(text, Loader=_Loader)  # noqa: S506 - _Loader is a SafeLoader
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = mark.line + 1 if mark is not None else None
        problem = getattr(exc, "problem", None) or str(exc)
        where = f" at line {line}" if line else ""
        raise FrontmatterError(f"frontmatter is not valid YAML{where}: {problem}", line) from exc
    except _ValueLoadError as exc:
        shown = f" {exc.value!r}" if exc.value is not None else ""
        raise FrontmatterError(
            f"frontmatter value{shown} at line {exc.line} cannot be loaded ({exc.detail}); "
            "correct it or put it in quotes", exc.line) from exc
    except Exception as exc:  # noqa: BLE001 - e.g. RecursionError for nesting too deep to load
        detail = str(exc) or type(exc).__name__
        raise FrontmatterError(f"frontmatter cannot be loaded: {detail}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise FrontmatterError(
            f"frontmatter must be a mapping of key: value fields, got {type(data).__name__}"
        )
    return dict(data)


def try_parse(text: str | None) -> tuple[dict[str, Any] | None, FrontmatterError | None]:
    """Like ``parse`` but never raises: returns ``(fm, None)`` or ``(None, error)``."""
    try:
        return parse(text), None
    except FrontmatterError as exc:
        return None, exc


# --------------------------------------------------------------------------
# dump


class _Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:  # never emit &anchors / *aliases
        return True


def _represent_str(dumper: yaml.SafeDumper, value: str) -> yaml.Node:
    plain = bool(_PLAIN_SAFE_RE.match(value)) and value.lower() not in _RESERVED_WORDS
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=None if plain else '"')


def _represent_list(dumper: yaml.SafeDumper, value: list) -> yaml.Node:
    flow = all(not isinstance(v, (dict, list, tuple)) for v in value)
    return dumper.represent_sequence("tag:yaml.org,2002:seq", value, flow_style=flow)


def _represent_dict(dumper: yaml.SafeDumper, value: dict) -> yaml.Node:
    return dumper.represent_mapping("tag:yaml.org,2002:map", value.items(), flow_style=False)


def _represent_date(dumper: yaml.SafeDumper, value: _dt.date) -> yaml.Node:
    return dumper.represent_scalar("tag:yaml.org,2002:timestamp", value.isoformat())


_Dumper.add_representer(str, _represent_str)
_Dumper.add_representer(list, _represent_list)
_Dumper.add_representer(tuple, _represent_list)
_Dumper.add_representer(dict, _represent_dict)
_Dumper.add_representer(_dt.date, _represent_date)


def _schema_order(schema: Schema) -> list[str]:
    order: list[str] = []
    for name in (*schema.required, *schema.fields, *schema.optional):
        if name not in order:
            order.append(name)
    return order


def _schema_date_fields(schema: Schema) -> set[str]:
    names = set()
    for name in _schema_order(schema):
        spec = schema.spec_for(name) or {}
        if spec.get("type") == "date":
            names.add(name)
    return names


def _ordered(fm: Mapping[Any, Any], schema: Schema) -> dict[Any, Any]:
    out: dict[Any, Any] = {}
    for name in _schema_order(schema):
        if name in fm:
            out[name] = fm[name]
    for key, value in fm.items():
        if key not in out:
            out[key] = value
    for name in _schema_date_fields(schema):
        value = out.get(name)
        if isinstance(value, str) and _ISO_DATE_RE.match(value):
            try:
                out[name] = _dt.date.fromisoformat(value)
            except ValueError:
                pass  # not a real calendar date: keep the string as written
    return out


def dump(fm: Mapping[Any, Any], schema: Schema | None = None) -> str:
    """Emit frontmatter YAML (no ``---`` lines), ending in a newline or empty."""
    if not isinstance(fm, Mapping):
        raise FrontmatterError(f"frontmatter must be a mapping, got {type(fm).__name__}")
    if not fm:
        return ""
    ordered = _ordered(fm, schema or seed_schema())
    try:
        text = yaml.dump(
            ordered,
            Dumper=_Dumper,
            sort_keys=False,
            allow_unicode=True,
            default_flow_style=False,
            width=1_000_000,
        )
    except yaml.YAMLError as exc:
        raise FrontmatterError(f"cannot write frontmatter as YAML: {exc}") from exc
    return text


# --------------------------------------------------------------------------
# compose


def compose(fm: Mapping[Any, Any], body_bytes: bytes, schema: Schema | None = None) -> bytes:
    """Return ``---\\n<yaml>---\\n`` followed by ``body_bytes`` unchanged."""
    if not isinstance(body_bytes, (bytes, bytearray)):
        raise TypeError("compose() expects body bytes")
    return b"---\n" + dump(fm, schema).encode("utf-8") + b"---\n" + bytes(body_bytes)


# --------------------------------------------------------------------------
# rewrite safety


def canonical(fm: Mapping[Any, Any], schema: Schema | None = None) -> dict[Any, Any]:
    """The mapping ``dump`` writes for ``fm``.

    Schema fields come first, and an ISO date string in a schema date field
    becomes a ``date``. Parsing ``dump(fm)`` gives back an equal mapping
    (``same_values``).
    """
    return _ordered(fm, schema or seed_schema())


def same_values(a: Any, b: Any) -> bool:
    """Deep equality that also compares types and treats NaN as equal to NaN.

    ``1`` and ``True``, or a ``date`` and the string of that date, are
    different values here. Mapping key order is ignored.
    """
    if type(a) is not type(b):
        return False
    if isinstance(a, float):
        return a == b or (math.isnan(a) and math.isnan(b))
    if isinstance(a, Mapping):
        return a.keys() == b.keys() and all(same_values(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(same_values(x, y) for x, y in zip(a, b))
    return a == b


_TIMESTAMP_TAG = "tag:yaml.org,2002:timestamp"
_MERGE_TAG = "tag:yaml.org,2002:merge"
# How a YAML 1.2 core-schema reader such as Obsidian resolves a plain scalar.
_CORE_NULL_RE = re.compile(r"^(?:~|null|Null|NULL)?$")
_CORE_BOOL_RE = re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$")
_CORE_INT_RE = re.compile(r"^(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$")
_CORE_FLOAT_RE = re.compile(
    r"^(?:[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?"
    r"|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$"
)
_UNREADABLE = object()


def _core_value(text: str) -> Any:
    try:
        if _CORE_NULL_RE.match(text):
            return None
        if _CORE_BOOL_RE.match(text):
            return text.lower() == "true"
        if _CORE_INT_RE.match(text):
            if text.startswith(("0o", "0x")):
                return int(text[2:], 8 if text[1] == "o" else 16)
            return int(text)
        if _CORE_FLOAT_RE.match(text):
            lowered = text.lower()
            if lowered.endswith((".inf", ".nan")):
                return float(lowered.replace(".", ""))
            return float(text)
    except ValueError:  # e.g. more digits than int() accepts
        return _UNREADABLE
    return text


def _reading(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return f"the number {value!r}"
    if isinstance(value, str):
        return "text"
    return "a value it cannot read"


def _shown(text: str) -> str:
    return repr(text if len(text) <= _SHOWN_VALUE_CHARS else text[:_SHOWN_VALUE_CHARS] + "...")


def _token_hazards(text: str, tokens: list[yaml.Token]) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    spans: list[list[int]] = []  # merged [start, end) ranges covered by tokens
    for tok in sorted(tokens, key=lambda t: (t.start_mark.index, t.end_mark.index)):
        start, end = tok.start_mark.index, tok.end_mark.index
        if spans and start <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], end)
        else:
            spans.append([start, end])
    starts = [s for s, _ in spans]
    comment: int | None = None
    for m in re.finditer("#", text):  # a '#' outside every token starts a comment
        k = bisect.bisect_right(starts, m.start()) - 1
        if k < 0 or m.start() >= spans[k][1]:
            comment = m.start()
            break
    for tok in tokens:
        line = tok.start_mark.line + 1
        if isinstance(tok, yaml.ScalarToken) and tok.style in ("|", ">"):
            # A comment after a block scalar indicator lies inside the token.
            start = tok.start_mark.index
            header_end = text.find("\n", start)
            if "#" in text[start: header_end if header_end != -1 else len(text)]:
                comment = start if comment is None else min(comment, start)
        elif isinstance(tok, yaml.TagToken):
            handle, suffix = tok.value
            tag = f"{handle}{suffix}" if handle else (suffix if suffix == "!" else f"!<{suffix}>")
            out.append((line, f"the explicit YAML tag {tag}, which a rewrite would not keep"))
        elif isinstance(tok, (yaml.AnchorToken, yaml.AliasToken)):
            sign = "&" if isinstance(tok, yaml.AnchorToken) else "*"
            out.append((line, f"the YAML anchor or alias {sign}{tok.value}, which a rewrite "
                              "would expand into copies"))
    if comment is not None:
        out.append((text.count("\n", 0, comment) + 1, "a YAML comment, which a rewrite would drop"))
    return out


def _construct(constructor: yaml.constructor.SafeConstructor, node: yaml.Node) -> Any:
    try:
        return constructor.construct_object(node, deep=True)
    except Exception:  # noqa: BLE001 - reported as a value libraria cannot read
        return _UNREADABLE


def _node_hazards(root: yaml.Node | None) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    constructor = yaml.constructor.SafeConstructor()
    resolver = yaml.resolver.Resolver()
    stack = [root] if root is not None else []
    seen: set[int] = set()
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        line = node.start_mark.line + 1
        if isinstance(node, yaml.MappingNode):
            keys: set[Any] = set()
            for key_node, value_node in node.value:
                stack.extend((key_node, value_node))
                key_line = key_node.start_mark.line + 1
                if key_node.tag == _MERGE_TAG:
                    out.append((key_line, "the YAML merge key <<, which a rewrite would expand"))
                    continue
                if not isinstance(key_node, yaml.ScalarNode):
                    continue
                key = _construct(constructor, key_node)
                try:
                    duplicate = key is not _UNREADABLE and key in keys
                    keys.add(key)
                except TypeError:  # an unhashable key cannot repeat in a dict either
                    duplicate = False
                if duplicate:
                    out.append((key_line, f"the key {_shown(key_node.value)} appears twice, and a "
                                          "rewrite would keep only its last value"))
        elif isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)
        elif (isinstance(node, yaml.ScalarNode) and node.style is None
              and node.tag not in (_TIMESTAMP_TAG, _MERGE_TAG)
              and node.tag == resolver.resolve(yaml.ScalarNode, node.value, (True, False))):
            ours, core = _construct(constructor, node), _core_value(node.value)
            if ours is _UNREADABLE or core is _UNREADABLE or not same_values(ours, core):
                out.append((line, f"{_shown(node.value)} reads as {_reading(ours)} in YAML 1.1 "
                                  f"(libraria) but as {_reading(core)} in YAML 1.2 (Obsidian)"))
    return out


def rewrite_hazards(text: str | None) -> list[tuple[int, str]]:
    """What rewriting the block ``text`` with ``dump`` would drop or change.

    ``dump(parse(text))`` keeps every value as libraria (PyYAML, YAML 1.1)
    reads it, but not everything else in the text. Each hazard is
    ``(line, reason)``, ``line`` 1-based within ``text``, sorted by line:

    * a YAML comment (only the first one is reported): ``dump`` writes none;
    * an explicit tag (``!!str``), an anchor or alias (``&a``, ``*a``) or a
      merge key (``<<``): the rewrite writes the resolved values instead;
    * a key that appears twice in one mapping: only its last value survives;
    * a plain value that YAML 1.1 and YAML 1.2 (the core schema Obsidian
      reads) resolve differently, such as ``yes``, ``0123``, ``1_000``,
      ``1:30`` or ``1e3``: the rewrite would write libraria's reading, so
      Obsidian would then show another value. Dates and timestamps are not
      hazards; ``dump`` writes them in ISO form.

    ``[]`` means a rewrite keeps everything. Call it on text ``parse``
    accepts; text the YAML scanner cannot read is one hazard at line 1.
    """
    if text is None or not text.strip():
        return []
    try:
        tokens = list(yaml.scan(text, Loader=yaml.SafeLoader))
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except Exception as exc:  # noqa: BLE001 - the caller should have parsed it first
        return [(1, f"the YAML cannot be read ({exc})")]
    hazards = _token_hazards(text, tokens) + _node_hazards(root)
    return sorted(hazards, key=lambda h: h[0])
