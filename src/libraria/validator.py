"""``libraria validate``: check every Reference_Note and report each problem.

Without ``--fix`` the Validator reads the Library and writes exactly one file,
the Generated_File ``_index/validation-report.json`` (Requirements 9.1-9.5,
10.3, 10.6); it never opens a note for writing. ``--fix`` (see below) rewrites
only the notes the Maintainer lists in an approval file (Requirements 9.8,
10.9).

Per-note checks (on the Manifest that ``manifest.build_manifest`` builds in
memory; nothing is read from ``_index/``):

* every problem ``schema.validate_frontmatter`` reports, plus a missing,
  unterminated or unparseable frontmatter block: required fields, allowed
  values, ``YYYY-MM-DD`` dates, Canonical_Tag membership (``tag-unknown``,
  ``tag-alias``) and the 2-8 tag count (rule ids as in ``schema.py``);
* ``type-folder-mismatch``: ``type`` is a taxonomy type but not the type of
  the note's first path component, so a note at any depth under ``kdh/`` must
  have ``type: kdh``. When ``type`` is missing or not a taxonomy type, only the
  schema problem is reported, and its fix names the folder's type;
* ``folder-not-in-taxonomy``: the note's first path component maps to no
  type, or the note sits at the Library root. The design matches ``type``
  against the first path component and assumes the migrated layout, so it does
  not cover a note in a legacy folder such as ``social-media/`` or
  ``content-teardowns/``. Such a note gets this separate rule instead of a type
  mismatch: its ``type`` may already be right, and the fix is a move through an
  approved Migration_Plan entry, not a frontmatter edit.

Library-wide checks:

* ``duplicate-source``: two or more notes share an ``http(s)``
  ``source_normalized``. ``source: self`` is never a duplicate;
* ``duplicate-content``: two or more notes share a ``content_hash`` (the
  same bytes). For both duplicate rules, notes with status ``superseded`` or
  ``archived`` are left out: marking the extra copy that way is how a
  duplicate is resolved without deleting a file;
* ``broken-link``: an inline markdown link or image in a note body whose
  relative target does not exist (rules below);
* ``stale-inbox``: ``status: inbox`` and a frontmatter ``date`` more than
  ``STALE_INBOX_DAYS`` (7) days before ``today``. ``date`` is the capture date
  that intake writes and ``_index/recent.md`` sorts by; the design defines no
  other date. A note without a valid ``date`` is not aged (its date problem is
  reported instead). ``today`` defaults to the local date and is injectable;
* ``secret``: a ``secrets.find`` match anywhere in the file, reported with
  path, line number and kind only;
* ``scan-error``: a folder the scanner could not read.

Link rules (``link_targets`` and ``_LinkResolver``):

* Checked: ``[text](target)`` and ``![alt](target)`` outside fenced code
  blocks (```` ``` ```` or ``~~~``) and inline code spans. Link titles,
  balanced parentheses, backslash escapes and ``<path with spaces>``
  destinations are handled; ``#fragment`` and ``?query`` are stripped and
  percent-encoding is decoded.
* Skipped: targets with a URI scheme (``https:``, ``mailto:``, ``obsidian:``
  ...), ``//host`` links, pure ``#anchor`` links, and absolute (``/...``) or
  home (``~/...``) paths, which are not relative links.
* A target resolves when it exists relative to the note's folder or, as
  Obsidian also accepts, relative to the Library root (not for ``./`` and
  ``../`` targets). A target without an extension also resolves to
  ``<target>.md``, and an existing directory counts. A target that leaves the
  Library is reported as broken.
* Obsidian ``[[wikilinks]]`` and ``![[embeds]]`` are not checked. Obsidian
  resolves them by note name anywhere in the vault, not by relative path, so
  they are not the relative links of Requirement 9.4, and emulating that
  lookup would add a second, fuzzy resolution model with false positives.
  The Migrator rewrites them when it moves a file (task 12.2).
* Also not checked: reference-style definitions (``[id]: path``), raw HTML
  ``src``/``href``, and indented code blocks, which are read as text because
  nested list items use the same indentation.

Secret safety: no detected secret value reaches the report or stderr. Every
message and suggested fix is scrubbed before output: each value
``secrets.find`` detected in that note is replaced by ``[REDACTED]``, then the
text goes through ``secrets.redact``. So a schema message that echoes a field
value (``lang '...' is not allowed``) cannot leak one. Paths are shown as is.

Output: the report holds every problem plus counts by rule, category and
folder. stderr gets one ``path[:line]: rule [field]: message; fix: ...`` line
per problem (capped by ``--max-lines``), then a summary with counts per rule
and the folders with the most problems. ``--json`` also prints the report to
stdout.

Exit codes: 0 no problems; 1 problems found; 2 the Validator could not run
(no Library, unreadable schema, taxonomy or rules, or a note whose manifest
entry cannot be built, named in the message) or could not write its report.
Keeping an existing report under ``--create-only`` is not an error.

``--fix --approve-file FILE``:

* Approval file: UTF-8 text with one Library-relative note path per line, as
  ``libraria validate`` prints it (``notes/a.md``). Blank lines and lines whose
  first non-blank character is ``#`` are ignored. A line that is an absolute
  path, leaves the Library or is not a ``.md`` path stops the run before
  anything is written. A listed path that is not a validated note (missing,
  catalog, generated, ``_system``, excluded or a symlink) is skipped.
* The change: each Alias tag becomes its Canonical_Tag, repeated tags are
  dropped (order kept) and the block is rewritten in ``frontmatter.dump``
  form (schema fields first, canonical quoting, flow lists, ISO dates). The
  BOM, the line-ending style, the body bytes and every other value stay as
  they are. Nothing else is fixed: unknown tags, missing fields, wrong
  folders and every other problem are listed for manual review.
* Skipped, with the reason: no frontmatter block, an unterminated or
  unparseable one, a block a rewrite would lose data from
  (``frontmatter.rewrite_hazards``: comments, explicit tags, anchors,
  duplicate keys, values YAML 1.1 and 1.2 read differently), a symlink, a
  hard-linked, read-only or locked file, and a note that changed after
  validation.
* Safety: validation runs first and records each note's hash. Right before
  writing, a note is read again, checked against that hash and planned
  again. Its original bytes are copied, with mode and times, into a new
  ``libraria-validate-fix-<time>`` folder under the backup root
  (``$LIBRARIA_BACKUP_ROOT``, default ``~/.hermes/backups``, refused when it is
  inside the Library), next to a ``fix-record.json``. Then the new bytes go
  to a temp file in the note's folder with the note's mode, and
  ``os.replace`` swaps it in. The first backup or write failure stops the
  run. ``--fix`` cannot be combined with ``--create-only``.
* Output: one ``fix: path: status: change or reason`` line per approved path
  and a count line, then a second validation lists every remaining problem;
  the report gains a ``fix`` section. Exit 0 when no problem remains and every
  approved note was fixed or needed nothing; 1 when problems remain or an
  approved path was skipped; 2 on a usage error, a bad approval file or a
  failure that stopped the run.
"""
from __future__ import annotations

import argparse
import bisect
import contextlib
import dataclasses
import datetime as _dt
import hashlib
import json
import os
import posixpath
import re
import stat
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import unquote

from . import allowlist as allowlist_mod
from . import frontmatter as fm_mod
from . import manifest as manifest_mod
from . import secrets as secrets_mod
from .atomicio import (
    RefusedWrite,
    _fsync_dir,
    _write_all,
    create_new,
    dump_generated_json,
    write_generated,
)
from .config import INDEX_DIRNAME, Config
from .scan import NOTE_SUFFIX, ScanResult, ScanRules, ScanRulesError, load_rules, scan
from .schema import Schema, SchemaError, load_schema
from .taxonomy import Taxonomy, TaxonomyError, load_taxonomy

__all__ = [
    "ApprovalFileError",
    "CATEGORIES",
    "EXIT_ERROR",
    "EXIT_OK",
    "EXIT_PROBLEMS",
    "FIX_STATUSES",
    "Finding",
    "FixOutcome",
    "FixRun",
    "REPORT_PATH",
    "STALE_INBOX_DAYS",
    "ValidationError",
    "ValidationResult",
    "add_arguments",
    "apply_fixes",
    "canonical_tags",
    "entry_findings",
    "format_finding",
    "link_spans",
    "link_targets",
    "plan_fix",
    "plan_fixes",
    "read_approval_file",
    "run",
    "stale_inbox_finding",
    "summary_lines",
    "validate_library",
    "write_report",
]

TOOL = "validate"
REPORT_PATH = f"{INDEX_DIRNAME}/validation-report.json"
REPORT_VERSION = 1
STALE_INBOX_DAYS = 7
RESOLVED_STATUSES = frozenset({"superseded", "archived"})
REDACTED = "[REDACTED]"
TOP_FOLDERS = 10
ROOT_FOLDER = "."
_RELATED_SHOWN = 3

EXIT_OK = 0
EXIT_PROBLEMS = 1
EXIT_ERROR = 2

RULE_TYPE_FOLDER = "type-folder-mismatch"
RULE_FOLDER_NOT_IN_TAXONOMY = "folder-not-in-taxonomy"
RULE_DUPLICATE_SOURCE = "duplicate-source"
RULE_DUPLICATE_CONTENT = "duplicate-content"
RULE_STALE_INBOX = "stale-inbox"
RULE_BROKEN_LINK = "broken-link"
RULE_SECRET = "secret"
RULE_SCAN_ERROR = "scan-error"

CATEGORY_SCHEMA = "schema"
CATEGORY_FOLDER = "folder"
CATEGORY_DUPLICATE = "duplicate"
CATEGORY_INBOX = "inbox"
CATEGORY_LINK = "link"
CATEGORY_SECRET = "secret"
CATEGORY_SCAN = "scan"
#: Report order of the problems of one note.
CATEGORIES: tuple[str, ...] = (
    CATEGORY_SCHEMA, CATEGORY_FOLDER, CATEGORY_DUPLICATE, CATEGORY_INBOX,
    CATEGORY_LINK, CATEGORY_SECRET, CATEGORY_SCAN,
)
_CATEGORY_ORDER = {name: i for i, name in enumerate(CATEGORIES)}
#: Rules the Validator adds; every other rule id comes from the schema check.
_RULE_CATEGORY: dict[str, str] = {
    RULE_TYPE_FOLDER: CATEGORY_FOLDER,
    RULE_FOLDER_NOT_IN_TAXONOMY: CATEGORY_FOLDER,
    RULE_DUPLICATE_SOURCE: CATEGORY_DUPLICATE,
    RULE_DUPLICATE_CONTENT: CATEGORY_DUPLICATE,
    RULE_STALE_INBOX: CATEGORY_INBOX,
    RULE_BROKEN_LINK: CATEGORY_LINK,
    RULE_SECRET: CATEGORY_SECRET,
    RULE_SCAN_ERROR: CATEGORY_SCAN,
}
_PERSONAL_KINDS = frozenset({"nric", "card-number", "phone"})

_HTTP_RE = re.compile(r"^https?://", re.IGNORECASE)
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_ESCAPE_RE = re.compile(r"\\([!-/:-@\[-`{-~])")
_FENCE_RE = re.compile(r"^[ \t]*(?:>[ \t]*)*(`{3,}|~{3,})(.*)$")
_BACKTICKS_RE = re.compile(r"`+")
_BLANK_LINE_RE = re.compile(r"(?=\n[ \t]*\r?\n)")  # zero-width, so adjacent blank lines all count
_LINK_MIDDLE_RE = re.compile(r"\]\(")
_MAX_SCAN = 4096  # longest link text or title searched, so a huge one-line note stays linear
_NOT_NEWLINE_RE = re.compile(r"[^\n]")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SPACES_RE = re.compile(r"\s+")


class ValidationError(Exception):
    """The Validator could not run: no Library, or unreadable schema, taxonomy or rules."""


# --------------------------------------------------------------------------- findings


@dataclass(frozen=True)
class Finding:
    """One problem: where it is, which rule it breaks and how to fix it."""

    path: str  # Library-relative POSIX path (a folder for scan-error)
    rule: str
    message: str
    suggested_fix: str
    field: str | None = None  # frontmatter field, when the problem is about one
    line: int | None = None  # 1-based line in the file, when known
    related: tuple[str, ...] = ()  # the other notes of a duplicate group
    kind: str | None = None  # secret kind for rule "secret"

    @property
    def category(self) -> str:
        return _RULE_CATEGORY.get(self.rule, CATEGORY_SCHEMA)

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "rule": self.rule,
            "category": self.category,
            "field": self.field,
            "line": self.line,
            "message": self.message,
            "suggested_fix": self.suggested_fix,
            "related": list(self.related),
            "kind": self.kind,
        }


def _sort_key(f: Finding) -> tuple[str, int, int]:
    # Stable sort: ties keep their insertion order (schema problems in schema order).
    return (f.path, _CATEGORY_ORDER.get(f.category, len(CATEGORIES)), f.line or 0)


def _folder(path: str) -> str:
    return path.split("/", 1)[0] if "/" in path else ROOT_FOLDER


def _text(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _shown(paths: Sequence[str]) -> str:
    head = ", ".join(paths[:_RELATED_SHOWN])
    rest = len(paths) - _RELATED_SHOWN
    return f"{head} and {rest} more" if rest > 0 else head


# --------------------------------------------------------------------------- per note


def entry_findings(entry: Mapping[str, Any], taxonomy: Taxonomy | None) -> list[Finding]:
    """Schema and folder/type findings for one Manifest entry; reads no file."""
    path = str(entry["path"])
    folder = path.split("/", 1)[0] if "/" in path else None
    folder_type = taxonomy.type_for_folder(folder) if taxonomy is not None and folder else None
    declared = _text(entry.get("type"))
    known = declared is not None and taxonomy is not None and declared in taxonomy.types

    out: list[Finding] = []
    for p in entry.get("problems") or []:
        if not isinstance(p, Mapping):
            continue
        rule, name = str(p.get("rule") or "invalid"), p.get("field")
        fix = str(p.get("suggested_fix") or "")
        if name == "type" and folder_type is not None and rule in ("required", "enum"):
            verb = "add" if rule == "required" else "set"
            fix = f"{verb} type: {folder_type} (the type of folder {folder}/)"
        out.append(Finding(path, rule, str(p.get("message") or rule), fix,
                           field=str(name) if name is not None else None))
    if taxonomy is None:
        return out

    if folder_type is not None:
        if known and declared != folder_type:
            target = taxonomy.folder_for_type(declared)
            out.append(Finding(
                path, RULE_TYPE_FOLDER,
                f"type {declared!r} does not match folder {folder}/, whose type is {folder_type!r}",
                f"set type: {folder_type}, or move the note to {target}/ through an approved "
                "Migration_Plan entry",
                field="type"))
        return out

    where = (f"folder {folder}/ is not a type folder in the taxonomy" if folder
             else "the note is at the Library root, outside every type folder")
    target = taxonomy.folder_for_type(declared) if known else None
    if target:
        fix = (f"move it to {target}/ (the folder of its type {declared!r}) through an approved "
               "entry from `libraria migrate plan`")
    else:
        fix = ("move it into the type folder that fits through an approved entry from "
               "`libraria migrate plan`")
    out.append(Finding(path, RULE_FOLDER_NOT_IN_TAXONOMY, where, fix))
    return out


def _as_date(value: Any) -> _dt.date | None:
    if isinstance(value, _dt.datetime):
        return None
    if isinstance(value, _dt.date):
        return value
    if isinstance(value, str) and _DATE_RE.match(value.strip()):
        try:
            return _dt.date.fromisoformat(value.strip())
        except ValueError:
            return None
    return None


def stale_inbox_finding(entry: Mapping[str, Any], today: _dt.date) -> Finding | None:
    """A ``stale-inbox`` finding when an inbox note's ``date`` is over 7 days before ``today``."""
    if entry.get("status") != "inbox":
        return None
    day = _as_date(entry.get("date"))
    if day is None:
        return None
    age = (today - day).days
    if age <= STALE_INBOX_DAYS:
        return None
    return Finding(
        str(entry["path"]), RULE_STALE_INBOX,
        f"status is inbox and date {day.isoformat()} is {age} days before {today.isoformat()} "
        f"(limit {STALE_INBOX_DAYS} days)",
        "confirm its type and tags, add a summary if it has none, then set status: active "
        "(or archived if it is no longer wanted)",
        field="status")


# --------------------------------------------------------------------------- duplicates


def _duplicate_findings(notes: Sequence[Mapping[str, Any]]) -> tuple[list[Finding], dict[str, list[list[str]]]]:
    by_source: dict[str, list[str]] = {}
    by_hash: dict[str, list[str]] = {}
    for e in notes:
        if e.get("status") in RESOLVED_STATUSES:
            continue
        source = e.get("source_normalized")
        if isinstance(source, str) and _HTTP_RE.match(source):
            by_source.setdefault(source, []).append(str(e["path"]))
        digest = e.get("content_hash")
        if isinstance(digest, str) and digest:
            by_hash.setdefault(digest, []).append(str(e["path"]))

    findings: list[Finding] = []
    groups: dict[str, list[list[str]]] = {"source": [], "content": []}
    specs = (
        ("source", by_source, RULE_DUPLICATE_SOURCE, "source",
         "shares its normalized source with {others}",
         "keep one note; set status: superseded on the others and supersedes: <their path> "
         "on the one you keep"),
        ("content", by_hash, RULE_DUPLICATE_CONTENT, None,
         "has the same bytes as {others}",
         "keep one copy; set status: archived on the other, or remove it yourself after checking "
         "(libraria never deletes files)"),
    )
    for key, mapping, rule, field_name, message, fix in specs:
        for paths in sorted(sorted(p) for p in mapping.values() if len(p) > 1):
            groups[key].append(paths)
            for path in paths:
                others = [p for p in paths if p != path]
                findings.append(Finding(path, rule, message.format(others=_shown(others)), fix,
                                        field=field_name, related=tuple(others)))
    return findings, groups


# --------------------------------------------------------------------------- links


def _code_spans(text: str) -> list[tuple[int, int]]:
    """``(start, end)`` of every inline code span, in linear time.

    A span opens with a backtick run and closes with the next run of the same
    length before a blank line; an opener with no closer is literal text.
    """
    runs = [(m.start(), m.end()) for m in _BACKTICKS_RE.finditer(text)]
    if len(runs) < 2:
        return []
    by_length: dict[int, list[int]] = {}
    for index, (start, end) in enumerate(runs):
        by_length.setdefault(end - start, []).append(index)
    blank_lines = [m.start() for m in _BLANK_LINE_RE.finditer(text)]
    spans: list[tuple[int, int]] = []
    i = 0
    while i < len(runs):
        start, end = runs[i]
        same = by_length[end - start]
        k = bisect.bisect_right(same, i)
        if k < len(same):
            j = same[k]
            b = bisect.bisect_left(blank_lines, end)
            if b == len(blank_lines) or runs[j][0] <= blank_lines[b]:
                spans.append((start, runs[j][1]))
                i = j + 1
                continue
        i += 1
    return spans


def _mask_fences(text: str) -> str:
    """``text`` with fenced code blocks turned into spaces; inline code is kept.

    Length and newlines are kept, so offsets and line numbers still match.
    An unclosed fence runs to the end of the text, as in CommonMark.
    """
    out: list[str] = []
    fence: str | None = None
    for line in text.split("\n"):
        m = _FENCE_RE.match(line.rstrip("\r"))
        if fence is None:
            if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
                fence = m.group(1)
                out.append(" " * len(line))
            else:
                out.append(line)
            continue
        if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not m.group(2).strip():
            fence = None
        out.append(" " * len(line))
    return "\n".join(out)


def _mask_code(text: str) -> str:
    """``text`` with fenced code blocks and inline code spans turned into spaces.

    Length and newlines are kept, so offsets and line numbers still match.
    An unclosed fence runs to the end of the text, as in CommonMark.
    """
    masked = _mask_fences(text)
    if "`" not in masked:
        return masked
    pieces: list[str] = []
    pos = 0
    for start, end in _code_spans(masked):
        pieces.append(masked[pos:start])
        pieces.append(_NOT_NEWLINE_RE.sub(" ", masked[start:end]))
        pos = end
    pieces.append(masked[pos:])
    return "".join(pieces)


def _escaped(text: str, pos: int) -> bool:
    slashes = 0
    while pos - slashes - 1 >= 0 and text[pos - slashes - 1] == "\\":
        slashes += 1
    return slashes % 2 == 1


def _has_opener(text: str, close: int, line_start: int) -> bool:
    """True when an unescaped, still-open ``[`` precedes the ``]`` at ``close`` on its line."""
    depth = 0
    for i in range(close - 1, line_start - 1, -1):
        c = text[i]
        if c not in "[]" or _escaped(text, i):
            continue
        if c == "]":
            depth += 1
        elif depth == 0:
            return True
        else:
            depth -= 1
    return False


def _skip_space(text: str, i: int) -> int:
    """Skip spaces and tabs plus at most one line ending."""
    newline = False
    while i < len(text):
        c = text[i]
        if c in " \t\r":
            i += 1
        elif c == "\n" and not newline:
            newline = True
            i += 1
        else:
            break
    return i


def _destination_span(text: str, pos: int) -> tuple[int, int] | None:
    """Parse ``destination [title] )`` starting at ``pos``; ``None`` when it is not a link.

    Returns the ``(start, end)`` offsets of the destination in ``text``; for a
    ``<...>`` destination they exclude the angle brackets.
    """
    n = len(text)
    i = _skip_space(text, pos)
    if i < n and text[i] == "<":
        j = i + 1
        while j < n and text[j] not in "<>\n":
            j += 2 if text[j] == "\\" else 1
        if j >= n or text[j] != ">":
            return None
        span, end = (i + 1, j), j + 1
    else:
        depth, j = 0, i
        while j < n:
            c = text[j]
            if c == "\\" and j + 1 < n:
                j += 2
                continue
            if c.isspace() or c < " ":
                break
            if c == "(":
                depth += 1
            elif c == ")":
                if depth == 0:
                    break
                depth -= 1
            j += 1
        if depth:
            return None
        span, end = (i, j), j
    k = _skip_space(text, end)
    if k > end and k < n and text[k] in "\"'(":
        closer = ")" if text[k] == "(" else text[k]
        close = text.find(closer, k + 1, k + 1 + _MAX_SCAN)
        if close == -1:
            return None
        k = _skip_space(text, close + 1)
    return span if k < n and text[k] == ")" else None


def _line_starts(text: str) -> list[int]:
    return [0] + [m.end() for m in re.finditer("\n", text)]


def link_spans(body: str) -> list[tuple[int, int, int, str]]:
    """``(line, start, end, destination)`` of every inline link and image in ``body`` outside code.

    ``line`` is 1-based within ``body`` and is the line of the ``](``.
    ``start``/``end`` are the offsets of the destination in ``body`` (inside
    the angle brackets of a ``<...>`` destination). The destination is read
    from ``body`` with code masked, as written (escapes, fragment and query
    still in place). The Migrator (``migrate.refs``) uses the offsets to
    rewrite exactly one occurrence.
    """
    masked = _mask_code(body)
    starts = _line_starts(masked)
    out: list[tuple[int, int, int, str]] = []
    for m in _LINK_MIDDLE_RE.finditer(masked):
        close = m.start()
        if _escaped(masked, close):
            continue
        line = bisect.bisect_right(starts, close)
        if not _has_opener(masked, close, max(starts[line - 1], close - _MAX_SCAN)):
            continue
        span = _destination_span(masked, m.end())
        if span is not None:
            out.append((line, span[0], span[1], masked[span[0]:span[1]]))
    return out


def link_targets(body: str) -> list[tuple[int, str]]:
    """``(line, destination)`` of every inline link and image in ``body`` outside code.

    ``line`` is 1-based within ``body``; the destination is returned as written
    (escapes, fragment and query still in place).
    """
    return [(line, dest) for line, _start, _end, dest in link_spans(body)]


def _relative_target(dest: str) -> str | None:
    """The file part of a relative link destination, or ``None`` when it is not one."""
    dest = _ESCAPE_RE.sub(r"\1", dest).strip()
    if not dest or dest.startswith(("#", "/", "~")) or _SCHEME_RE.match(dest):
        return None
    return dest.split("#", 1)[0].split("?", 1)[0] or None


def _inside(path: str) -> str | None:
    norm = posixpath.normpath(path)
    if norm == ".." or norm.startswith(("../", "/")):
        return None
    return norm


class _LinkResolver:
    """Existence checks for link targets, cached per Library-relative path."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._exists: dict[str, bool] = {}

    def _there(self, rel: str) -> bool:
        hit = self._exists.get(rel)
        if hit is None:
            hit = self._exists[rel] = os.path.exists(os.path.join(self.root, rel))
        return hit

    def problem(self, note_path: str, target: str) -> str | None:
        """``None`` when ``target`` resolves inside the Library, else ``missing`` or ``outside``."""
        note_dir = posixpath.dirname(note_path)
        explicit = target in (".", "..") or target.startswith(("./", "../"))
        inside = False
        for form in dict.fromkeys((unquote(target), target)):
            bases = [posixpath.join(note_dir, form)]
            if note_dir and not explicit:
                bases.append(form)  # Obsidian also resolves links from the vault root
            for base in bases:
                rel = _inside(base)
                if rel is None:
                    continue
                inside = True
                if self._there(rel):
                    return None
                if not posixpath.splitext(rel)[1] and self._there(rel + ".md"):
                    return None
        return "missing" if inside else "outside"


def _broken_link(path: str, line: int, target: str, problem: str) -> Finding:
    if problem == "outside":
        message = f"link to {target!r} points outside the Library"
        fix = "link to a file inside the Library, or use a full https:// URL"
    else:
        message = f"link to {target!r} points to a file that does not exist"
        fix = ("add https:// if this is a web address" if target.lower().startswith("www.")
               else "correct the link path or restore the missing file")
    return Finding(path, RULE_BROKEN_LINK, message, fix, line=line)


def _secret_finding(path: str, match: secrets_mod.SecretMatch) -> Finding:
    if match.kind in _PERSONAL_KINDS:
        fix = (f"remove it or replace it with [REDACTED:{match.kind}]; personal identifiers "
               "do not belong in the Library")
    else:
        fix = (f"remove it or replace it with [REDACTED:{match.kind}], and rotate the credential "
               "if it is live")
    return Finding(path, RULE_SECRET, f"possible {match.kind} (value not shown)", fix,
                   line=match.line, kind=match.kind)


def _text_findings(path: str, raw: bytes, resolver: _LinkResolver,
                   allowlist: allowlist_mod.Allowlist | None = None) -> tuple[list[Finding], list[str]]:
    """Broken-link and secret findings for one note, plus the secret values (for scrubbing)."""
    try:
        _fm_text, body_bytes = fm_mod.split(raw)
    except fm_mod.FrontmatterError:
        body_bytes = raw[len(fm_mod.BOM):] if raw.startswith(fm_mod.BOM) else raw
    offset = raw[: len(raw) - len(body_bytes)].count(b"\n")
    findings: list[Finding] = []
    for line, dest in link_targets(body_bytes.decode("utf-8", errors="replace")):
        target = _relative_target(dest)
        if target is None:
            continue
        problem = resolver.problem(path, target)
        if problem is not None:
            findings.append(_broken_link(path, offset + line, target, problem))

    text = raw.decode("utf-8", errors="replace")
    values: list[str] = []
    for match in secrets_mod.find(text):
        value = text[match.start:match.end]
        if allowlist is not None and allowlist.allows(match.kind, value):
            continue
        findings.append(_secret_finding(path, match))
        values.append(value)
    return findings, values


# --------------------------------------------------------------------------- secret scrubbing


@lru_cache(maxsize=16384)
def _redact(text: str) -> str:
    return secrets_mod.redact(text)[0]


def _scrub(text: str, values: Sequence[str]) -> str:
    for value in sorted(set(values), key=len, reverse=True):
        if value and value in text:
            text = text.replace(value, REDACTED)
    return _redact(text)


def _scrubbed(f: Finding, values: Sequence[str]) -> Finding:
    message, fix = _scrub(f.message, values), _scrub(f.suggested_fix, values)
    if message == f.message and fix == f.suggested_fix:
        return f
    return dataclasses.replace(f, message=message, suggested_fix=fix)


# --------------------------------------------------------------------------- result


@dataclass
class ValidationResult:
    library_root: Path
    today: _dt.date
    generated_at: str
    note_count: int
    invalid_notes: int
    findings: list[Finding]
    duplicate_groups: dict[str, list[list[str]]]
    warnings: list[str] = field(default_factory=list)
    #: ``sha256:<hex>`` of each validated note's bytes, by path; not in the report.
    content_hashes: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.findings

    @property
    def notes_with_problems(self) -> int:
        return len({f.path for f in self.findings if f.rule != RULE_SCAN_ERROR})

    def counts_by_rule(self) -> dict[str, int]:
        return dict(sorted(Counter(f.rule for f in self.findings).items()))

    def counts_by_folder(self) -> dict[str, int]:
        return dict(sorted(Counter(_folder(f.path) for f in self.findings).items()))

    def report(self) -> dict[str, Any]:
        """The report payload (without the generated header)."""
        by_rule = Counter(f.rule for f in self.findings)
        by_category = Counter(f.category for f in self.findings)
        return {
            "tool": TOOL,
            "report_version": REPORT_VERSION,
            "library": str(self.library_root),
            "today": self.today.isoformat(),
            "stale_inbox_days": STALE_INBOX_DAYS,
            "ok": self.ok,
            "counts": {
                "notes": self.note_count,
                "notes_with_problems": self.notes_with_problems,
                "invalid_notes": self.invalid_notes,
                "problems": len(self.findings),
                "duplicate_source_groups": len(self.duplicate_groups.get("source", [])),
                "duplicate_content_groups": len(self.duplicate_groups.get("content", [])),
                "broken_links": by_rule[RULE_BROKEN_LINK],
                "stale_inbox": by_rule[RULE_STALE_INBOX],
                "secret_findings": by_rule[RULE_SECRET],
                "scan_errors": by_rule[RULE_SCAN_ERROR],
            },
            "by_rule": self.counts_by_rule(),
            "by_category": {c: by_category[c] for c in CATEGORIES},
            "by_folder": self.counts_by_folder(),
            "duplicates": self.duplicate_groups,
            "warnings": list(self.warnings),
            "problems": [f.as_dict() for f in self.findings],
        }

    def dumps(self) -> str:
        """The report as Generated_File JSON (``"generated": true`` first)."""
        return dump_generated_json(self.report(), self.generated_at)


def _reference_day(today: _dt.date | str | None) -> _dt.date:
    if today is None:
        return _dt.date.today()
    if isinstance(today, _dt.datetime):
        return today.date()
    if isinstance(today, _dt.date):
        return today
    try:
        return _dt.date.fromisoformat(str(today))
    except ValueError as exc:
        raise ValidationError(f"today must be a YYYY-MM-DD date, got {today!r}") from exc


def _stamp(generated_at: _dt.datetime | str | None) -> str:
    if isinstance(generated_at, _dt.datetime):
        return generated_at.isoformat(timespec="seconds")
    return generated_at or _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _scan_error_finding(error: str) -> Finding:
    where, _, detail = str(error).partition(": ")
    return Finding(where or ROOT_FOLDER, RULE_SCAN_ERROR, f"could not read: {detail or error}",
                   "fix the folder's permissions so its notes can be validated")


def _manifest_failure(root: Path, scan_result: ScanResult, taxonomy: Taxonomy, schema: Schema,
                      exc: Exception) -> str:
    """Name the note whose entry cannot be built, so the error is actionable."""
    detail = _redact(_one_line(f"{type(exc).__name__}: {exc}"))
    for rel in scan_result.notes:
        try:
            manifest_mod.entry_for_note(root, rel, taxonomy=taxonomy, schema=schema)
        except Exception:  # noqa: BLE001 - looking for the note that raised
            return f"cannot build the manifest while reading {rel}: {detail}"
    return f"cannot build the manifest: {detail}"


def validate_library(
    root: str | os.PathLike[str],
    *,
    today: _dt.date | str | None = None,
    taxonomy: Taxonomy | None = None,
    schema: Schema | None = None,
    rules: ScanRules | None = None,
    generated_at: _dt.datetime | str | None = None,
) -> ValidationResult:
    """Validate every Reference_Note under ``root`` in memory. Writes nothing."""
    root = Path(root)
    if not root.is_dir():
        raise ValidationError(f"Library root is not an existing directory: {root}")
    day = _reference_day(today)
    try:
        rules = rules if rules is not None else load_rules(root)
        taxonomy = taxonomy if taxonomy is not None else load_taxonomy(root, strict=False)
        schema = schema if schema is not None else load_schema(root)
    except (ScanRulesError, TaxonomyError, SchemaError) as exc:
        raise ValidationError(str(exc)) from exc

    stamp = _stamp(generated_at)
    scan_result = scan(root, rules)
    try:
        manifest = manifest_mod.build_manifest(root, rules=rules, taxonomy=taxonomy, schema=schema,
                                               scan_result=scan_result, generated_at=stamp)
    except Exception as exc:  # noqa: BLE001 - note content must not end the run in a traceback
        raise ValidationError(_manifest_failure(root, scan_result, taxonomy, schema, exc)) from exc
    notes = manifest["notes"]

    findings: list[Finding] = []
    for entry in notes:
        findings.extend(entry_findings(entry, taxonomy))
        stale = stale_inbox_finding(entry, day)
        if stale is not None:
            findings.append(stale)
    duplicates, groups = _duplicate_findings(notes)
    findings.extend(duplicates)

    resolver = _LinkResolver(root)
    allowlist_warning: str | None = None
    try:
        allowlist = allowlist_mod.load_allowlist(root)
    except allowlist_mod.AllowlistError as exc:
        allowlist = allowlist_mod.Allowlist()
        allowlist_warning = f"secret allowlist: {exc}"
    secret_values: dict[str, list[str]] = {}
    for entry in notes:
        path = str(entry["path"])
        try:
            raw = (root / path).read_bytes()
        except OSError:
            continue  # the entry already carries an "unreadable" problem
        found, values = _text_findings(path, raw, resolver, allowlist)
        findings.extend(found)
        if values:
            secret_values[path] = values
    findings.extend(_scan_error_finding(e) for e in manifest.get("scan_errors") or [])

    findings = [_scrubbed(f, secret_values.get(f.path, ())) for f in findings]
    findings.sort(key=_sort_key)
    warnings = [f"taxonomy self-check: {p}" for p in taxonomy.check()]
    if allowlist_warning:
        warnings.append(allowlist_warning)
    return ValidationResult(
        library_root=root,
        today=day,
        generated_at=stamp,
        note_count=len(notes),
        invalid_notes=sum(1 for e in notes if e.get("valid") is False),
        findings=findings,
        duplicate_groups=groups,
        warnings=warnings,
        content_hashes={str(e["path"]): str(e["content_hash"]) for e in notes
                        if e.get("content_hash")},
    )


# --------------------------------------------------------------------------- report file


def write_report(root: str | os.PathLike[str], data: str, *, create_only: bool = False) -> tuple[str, str | None]:
    """Write ``_index/validation-report.json``; return ``(status, reason)``.

    ``status`` is ``written``, ``kept`` (create-only and the report exists),
    ``refused`` (the target or ``_index`` is not safe to write) or ``failed``
    (an OS error). Only ``write_generated`` writes, so a hand-written file at
    the target is never replaced.
    """
    root = Path(root)
    index_dir = root / INDEX_DIRNAME
    target = root / REPORT_PATH
    if index_dir.is_symlink() or (os.path.lexists(index_dir) and not index_dir.is_dir()):
        return "refused", f"{INDEX_DIRNAME} is a symlink or not a directory"
    exists = os.path.lexists(target)
    if exists and create_only:
        return "kept", "exists and create-only mode is on"
    try:
        index_dir.mkdir(exist_ok=True)
        write_generated(target, data, create_only=create_only or not exists)
    except RefusedWrite as exc:
        return "refused", exc.reason
    except OSError as exc:
        return "failed", f"{type(exc).__name__}: {exc.strerror or exc}"
    return "written", None


# --------------------------------------------------------------------------- text output


def _one_line(value: Any) -> str:
    return _SPACES_RE.sub(" ", _CONTROL_RE.sub(" ", str(value))).strip()


def format_finding(f: Finding) -> str:
    """``path[:line]: rule [field or kind]: message; fix: suggested fix``."""
    where = _one_line(f.path) + (f":{f.line}" if f.line else "")
    detail = f.kind or f.field
    rule = f"{f.rule} [{_one_line(detail)}]" if detail else f.rule
    return f"{where}: {rule}: {_one_line(f.message)}; fix: {_one_line(f.suggested_fix)}"


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def summary_lines(result: ValidationResult) -> list[str]:
    """Per-rule counts and the folders with the most problems."""
    if result.ok:
        return [f"libraria validate: no problems in {_plural(result.note_count, 'note')}"]
    lines = [
        f"libraria validate: {_plural(len(result.findings), 'problem')} in "
        f"{result.notes_with_problems} of {_plural(result.note_count, 'note')}; "
        f"{_plural(result.invalid_notes, 'note')} with frontmatter schema problems",
        "by rule:",
    ]
    by_rule = sorted(result.counts_by_rule().items(), key=lambda kv: (-kv[1], kv[0]))
    width = max(len(rule) for rule, _ in by_rule)
    lines.extend(f"  {rule:<{width}}  {count:>6}" for rule, count in by_rule)
    folders = sorted(result.counts_by_folder().items(), key=lambda kv: (-kv[1], kv[0]))
    shown = [("(library root)" if name == ROOT_FOLDER else name + "/", count)
             for name, count in folders[:TOP_FOLDERS]]
    width = max(len(name) for name, _ in shown)
    lines.append(f"top folders ({min(len(folders), TOP_FOLDERS)} of {len(folders)}):")
    lines.extend(f"  {name:<{width}}  {count:>6}" for name, count in shown)
    return lines


def _print_text(result: ValidationResult, status: str, reason: str | None,
                max_lines: int | None, stream: TextIO) -> None:
    shown = result.findings if max_lines is None else result.findings[:max_lines]
    for f in shown:
        print(format_finding(f), file=stream)
    hidden = len(result.findings) - len(shown)
    if hidden > 0:
        where = REPORT_PATH if status == "written" else "the report (--json)"
        print(f"... {_plural(hidden, 'more problem')} not shown; every problem is in {where}",
              file=stream)
    for line in summary_lines(result):
        print(line, file=stream)
    for warning in result.warnings:
        print(f"libraria validate: warning: {warning}", file=stream)
    if status == "written":
        print(f"report: wrote {REPORT_PATH}", file=stream)
    elif status == "kept":
        print(f"report: kept the existing {REPORT_PATH} ({reason})", file=stream)
    else:
        print(f"report: NOT written to {REPORT_PATH}: {reason}", file=stream)


# --------------------------------------------------------------------------- --fix


BACKUP_DIR_PREFIX = "libraria-validate-fix-"
FIX_RECORD_NAME = "fix-record.json"
STATUS_FIXED = "fixed"
STATUS_UNCHANGED = "unchanged"
STATUS_SKIPPED = "skipped"
STATUS_FAILED = "failed"
FIX_STATUSES: tuple[str, ...] = (STATUS_FIXED, STATUS_UNCHANGED, STATUS_SKIPPED, STATUS_FAILED)
CHANGED_SINCE_VALIDATION = ("it changed after validation; nothing was written, run "
                            "libraria validate --fix again")
NOT_ATTEMPTED = "not attempted: the run stopped after a failure"
_HAZARDS_SHOWN = 3
_LOCK_FLAGS = (getattr(stat, "UF_IMMUTABLE", 0) | getattr(stat, "SF_IMMUTABLE", 0)
               | getattr(stat, "UF_APPEND", 0) | getattr(stat, "SF_APPEND", 0))


class ApprovalFileError(ValidationError):
    """The approval file cannot be read, or one of its lines is not a note path."""


def _approved_path(entry: str) -> tuple[str | None, str | None]:
    if entry.startswith(("/", "~")):
        return None, ("an absolute path; write it relative to the Library, as libraria validate "
                      "prints it")
    norm = posixpath.normpath(entry)
    if norm in (".", "..") or norm.startswith("../"):
        return None, "a path outside the Library"
    if not norm.lower().endswith(NOTE_SUFFIX):
        return None, "not a .md note path"
    return norm, None


def read_approval_file(path: str | os.PathLike[str]) -> list[str]:
    """The note paths an approval file lists, in file order, each once.

    Format: UTF-8 text with one Library-relative POSIX path per line, as
    ``libraria validate`` prints it (``notes/a.md``). Surrounding whitespace is
    ignored, and so are blank lines and lines whose first non-blank character
    is ``#``. A line that is an absolute path, leaves the Library or does not
    end in ``.md`` raises ``ApprovalFileError`` naming every such line, so a
    mistyped file changes nothing.
    """
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ApprovalFileError(
            f"cannot read the approval file {path}: {exc.strerror or exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ApprovalFileError(f"the approval file {path} is not UTF-8 text") from exc
    paths: list[str] = []
    bad: list[str] = []
    for number, line in enumerate(text.splitlines(), 1):
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        rel, problem = _approved_path(entry)
        if rel is None:
            bad.append(f"line {number}: {_one_line(entry)!r} is {problem}")
        elif rel not in paths:
            paths.append(rel)
    if bad:
        raise ApprovalFileError(f"the approval file {path} has lines that are not note paths, "
                                "so nothing was changed:\n  " + "\n  ".join(bad))
    return paths


def canonical_tags(tags: Sequence[Any], taxonomy: Taxonomy) -> list[Any]:
    """``tags`` with each Alias replaced by its Canonical_Tag and repeats dropped, order kept.

    A text tag that resolves to no Canonical_Tag, and an item that is not
    text, stays as it is; the Validator lists those for manual review.
    """
    out: list[Any] = []
    seen: set[str] = set()
    for tag in tags:
        if isinstance(tag, str):
            tag = taxonomy.resolve(tag) or tag
            if tag in seen:
                continue
            seen.add(tag)
        out.append(tag)
    return out


@dataclass(frozen=True)
class FixOutcome:
    """What ``--fix`` did, or plans to do, to one approved path."""

    path: str
    status: str  # one of FIX_STATUSES; from plan_fix, "fixed" means planned, not yet written
    reason: str | None = None
    tags_before: tuple[Any, ...] | None = None  # set only when the tags change
    tags_after: tuple[Any, ...] | None = None
    formatting: bool = False  # the block's text changes beyond the tags
    backup: str | None = None  # where the original bytes were copied
    original: bytes = field(default=b"", repr=False, compare=False)
    new: bytes = field(default=b"", repr=False, compare=False)
    secret_values: tuple[str, ...] = field(default=(), repr=False, compare=False)

    def _clean(self, text: str) -> str:
        return _scrub(text, self.secret_values)

    def _tag_list(self, tags: Sequence[Any]) -> str:
        return "[" + ", ".join(_one_line(self._clean(str(t))) for t in tags) + "]"

    def summary(self) -> str:
        """The change for ``fixed``, else the reason; no detected secret value."""
        if self.status != STATUS_FIXED:
            return _one_line(self._clean(self.reason or ""))
        parts = []
        if self.tags_before is not None:
            parts.append(f"tags {self._tag_list(self.tags_before)} -> "
                         f"{self._tag_list(self.tags_after or ())}")
        if self.formatting:
            parts.append("frontmatter formatting" if parts else "frontmatter formatting only")
        return "; ".join(parts) or "frontmatter rewritten"

    def as_dict(self) -> dict[str, Any]:
        def tags(value: Sequence[Any] | None) -> list[Any] | None:
            if value is None:
                return None
            return [self._clean(t) if isinstance(t, str) else manifest_mod.jsonable(t)
                    for t in value]

        return {
            "path": self.path,
            "status": self.status,
            "reason": self._clean(self.reason) if self.reason else None,
            "tags_before": tags(self.tags_before),
            "tags_after": tags(self.tags_after),
            "formatting": self.formatting,
            "backup": self.backup,
        }


def _hash(data: bytes) -> str:
    return manifest_mod.HASH_PREFIX + hashlib.sha256(data).hexdigest()


def _secret_values(raw: bytes, allowlist: allowlist_mod.Allowlist | None = None) -> tuple[str, ...]:
    text = raw.decode("utf-8", errors="replace")
    return tuple(text[m.start:m.end] for m in secrets_mod.find(text)
                 if allowlist is None or not allowlist.allows(m.kind, text[m.start:m.end]))


def _rewrite(raw: bytes, fm: Mapping[Any, Any], body: bytes, schema: Schema) -> bytes:
    """``frontmatter.compose`` output that keeps the note's BOM and CRLF line ends."""
    composed = fm_mod.compose(fm, body, schema)
    head = composed[: len(composed) - len(body)]
    bom = fm_mod.BOM if raw.startswith(fm_mod.BOM) else b""
    if raw[len(bom):].split(b"\n", 1)[0].endswith(b"\r"):
        head = head.replace(b"\n", b"\r\n")
    return bom + head + body


def _hazard_reason(hazards: Sequence[tuple[int, str]]) -> str:
    # Lines count within the block, as in frontmatter.parse errors.
    shown = "; ".join(f"line {line} of the frontmatter: {reason}"
                      for line, reason in hazards[:_HAZARDS_SHOWN])
    if len(hazards) > _HAZARDS_SHOWN:
        shown += f"; {len(hazards) - _HAZARDS_SHOWN} more"
    return f"a rewrite could drop or change data ({shown}); edit this frontmatter by hand"


def plan_fix(path: str, raw: bytes, taxonomy: Taxonomy, schema: Schema,
             allowlist: allowlist_mod.Allowlist | None = None) -> FixOutcome:
    """What ``--fix`` would write for the note ``path`` whose bytes are ``raw``.

    Reads and writes nothing. The rewrite replaces each Alias tag with its
    Canonical_Tag, drops repeated tags and writes the block in
    ``frontmatter.dump`` form; the BOM, the line-ending style, every other
    value and the body bytes stay as they are. Status ``fixed`` carries the
    planned bytes in ``new``; otherwise the status is ``unchanged`` or
    ``skipped`` with the reason.
    """
    found = _secret_values(raw, allowlist)

    def skip(reason: str) -> FixOutcome:
        return FixOutcome(path, STATUS_SKIPPED, reason, secret_values=found)

    state = fm_mod.block_state(raw)
    if state == "absent":
        return skip("the note has no frontmatter block; adding one is a Migration_Plan step "
                    "(libraria migrate plan)")
    if state == "unterminated":
        return skip("the frontmatter block is never closed; close it with a '---' line by hand")
    try:
        text, body = fm_mod.split(raw)
    except fm_mod.FrontmatterError as exc:
        return skip(f"the frontmatter cannot be read: {exc}")
    data, error = fm_mod.try_parse(text)
    if error is not None or data is None:
        return skip(f"the frontmatter cannot be parsed: {error}")

    fixed = dict(data)
    tags = data.get("tags")
    if isinstance(tags, list):
        fixed["tags"] = canonical_tags(tags, taxonomy)
    try:
        reformatted = _rewrite(raw, data, body, schema)
        new = _rewrite(raw, fixed, body, schema)
    except fm_mod.FrontmatterError as exc:
        return skip(f"the frontmatter cannot be written back: {exc}")
    if new == raw:
        return FixOutcome(path, STATUS_UNCHANGED, "nothing to fix", secret_values=found)
    hazards = fm_mod.rewrite_hazards(text)
    if hazards:
        return skip(_hazard_reason(hazards))
    new_text, new_body = fm_mod.split(new)
    reread, _error = fm_mod.try_parse(new_text)
    if (new_body != body or reread is None
            or not fm_mod.same_values(reread, fm_mod.canonical(fixed, schema))):
        return skip("the rewritten frontmatter would not read back the same; nothing written")
    retagged = isinstance(tags, list) and not fm_mod.same_values(fixed["tags"], tags)
    return FixOutcome(
        path, STATUS_FIXED,
        tags_before=tuple(tags) if retagged else None,
        tags_after=tuple(fixed["tags"]) if retagged else None,
        formatting=reformatted != raw, original=raw, new=new, secret_values=found)


class _Unfixable(Exception):
    """The note must not be rewritten now; ``reason`` says why."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _read_note(root: Path, rel: str) -> tuple[bytes, os.stat_result]:
    """The note's bytes and ``lstat`` result; ``_Unfixable`` when it must not be rewritten."""
    path = root / rel
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise _Unfixable(f"cannot read it: {exc.strerror or exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise _Unfixable("it is a symlink; --fix never writes through a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise _Unfixable("it is not a regular file")
    if os.path.realpath(path) != os.path.join(os.path.realpath(root), *rel.split("/")):
        raise _Unfixable("a folder on its path is a symlink; --fix never writes through a symlink")
    if st.st_nlink > 1:
        raise _Unfixable("it has other hard links, which a rewrite would split from it")
    if not st.st_mode & stat.S_IWUSR:
        raise _Unfixable("it is read-only")
    if getattr(st, "st_flags", 0) & _LOCK_FLAGS:
        raise _Unfixable("it is locked (immutable or append-only flag)")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as fh:
            opened = os.fstat(fh.fileno())
            data = fh.read()
    except OSError as exc:
        raise _Unfixable(f"cannot read it: {exc.strerror or exc}") from exc
    if (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):
        raise _Unfixable(CHANGED_SINCE_VALIDATION)
    return data, st


def _not_a_note(root: Path, rel: str, by_lower: Mapping[str, str]) -> str:
    other = by_lower.get(rel.lower())
    if other is not None:
        return f"the note's path is {other}; list it exactly as libraria validate prints it"
    path = root / rel
    if os.path.islink(path):
        return "it is a symlink; --fix never writes through a symlink"
    if not os.path.lexists(path):
        return "no such note in the Library"
    return ("not a note that libraria validate checks (a catalog, generated, _system or excluded "
            "file); --fix only rewrites notes")


def plan_fixes(root: str | os.PathLike[str], approved: Sequence[str], *,
               expected_hashes: Mapping[str, str], taxonomy: Taxonomy,
               schema: Schema,
               allowlist: allowlist_mod.Allowlist | None = None) -> list[FixOutcome]:
    """``plan_fix`` for each approved path, in order; reads notes, writes nothing.

    ``expected_hashes`` is ``ValidationResult.content_hashes`` of the
    validation run. A path it does not list is not a note and is skipped, and
    so is a note whose bytes no longer have the hash validation saw.
    """
    root = Path(root)
    by_lower = {p.lower(): p for p in expected_hashes}
    out: list[FixOutcome] = []
    for rel in approved:
        expected = expected_hashes.get(rel)
        if expected is None:
            out.append(FixOutcome(rel, STATUS_SKIPPED, _not_a_note(root, rel, by_lower)))
            continue
        try:
            raw, _st = _read_note(root, rel)
        except _Unfixable as exc:
            out.append(FixOutcome(rel, STATUS_SKIPPED, exc.reason))
            continue
        if _hash(raw) != expected:
            out.append(FixOutcome(rel, STATUS_SKIPPED, CHANGED_SINCE_VALIDATION))
            continue
        out.append(plan_fix(rel, raw, taxonomy, schema, allowlist))
    return out


@dataclass
class FixRun:
    """What ``apply_fixes`` did: one outcome per approved path, in approval order."""

    outcomes: list[FixOutcome] = field(default_factory=list)
    backup_dir: Path | None = None  # created only when a note is about to be rewritten
    stopped: str | None = None  # set when a failure stopped the run
    warnings: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        by_status = Counter(o.status for o in self.outcomes)
        return {"approved": len(self.outcomes), **{s: by_status[s] for s in FIX_STATUSES}}

    @property
    def ok(self) -> bool:
        """True when every approved note was fixed or needed no fix."""
        return self.stopped is None and all(
            o.status in (STATUS_FIXED, STATUS_UNCHANGED) for o in self.outcomes)

    def report(self, approve_file: str | os.PathLike[str] | None = None) -> dict[str, Any]:
        return {
            "approve_file": str(approve_file) if approve_file is not None else None,
            "backup_dir": str(self.backup_dir) if self.backup_dir is not None else None,
            "stopped": self.stopped,
            "counts": self.counts(),
            "files": [o.as_dict() for o in self.outcomes],
            "warnings": list(self.warnings),
        }


def _within(path: Path, root: Path) -> bool:
    path, root = Path(os.path.realpath(path)), Path(os.path.realpath(root))
    return path == root or root in path.parents


def _new_backup_dir(backup_root: Path, now: _dt.datetime) -> Path:
    backup_root.mkdir(parents=True, exist_ok=True)
    base = f"{BACKUP_DIR_PREFIX}{now:%Y%m%dT%H%M%S}"
    for n in range(1, 1000):
        candidate = backup_root / (base if n == 1 else f"{base}-{n}")
        try:
            candidate.mkdir()
        except FileExistsError:
            continue
        return candidate
    raise OSError(f"cannot create a new backup folder under {backup_root}")


def _backup_copy(backup_dir: Path, rel: str, data: bytes, st: os.stat_result) -> Path:
    """Copy the original bytes to ``backup_dir/<rel>`` with its mode and times, then verify."""
    dest = backup_dir.joinpath(*rel.split("/"))
    dest.parent.mkdir(parents=True, exist_ok=True)
    create_new(dest, data)
    os.chmod(dest, stat.S_IMODE(st.st_mode))
    os.utime(dest, ns=(st.st_atime_ns, st.st_mtime_ns))
    if dest.read_bytes() != data:
        raise OSError(f"the backup copy {dest} does not match the original")
    return dest


def _replace_note(root: Path, rel: str, expected: bytes, st: os.stat_result, data: bytes) -> None:
    """Put ``data`` in place of the note through a temp file in its folder, keeping its mode.

    The note is read once more right before ``os.replace``; if it is no longer
    the same file with the ``expected`` bytes, nothing is replaced and
    ``_Unfixable`` is raised.
    """
    target = root / rel
    tmp = target.with_name(f"{target.name}.tmp.{os.getpid()}.{os.urandom(4).hex()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            _write_all(fd, data)
        finally:
            os.close(fd)
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        current, now = _read_note(root, rel)
        if current != expected or (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
            raise _Unfixable(CHANGED_SINCE_VALIDATION)
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)  # the temp file this call created; never the note
        raise
    _fsync_dir(target.parent)


def _apply_one(root: Path, plan: FixOutcome, expected: str | None, run: FixRun,
               backup_root: Path, taxonomy: Taxonomy, schema: Schema,
               now: _dt.datetime,
               allowlist: allowlist_mod.Allowlist | None = None) -> FixOutcome:
    try:
        current, st = _read_note(root, plan.path)
    except _Unfixable as exc:
        return dataclasses.replace(plan, status=STATUS_SKIPPED, reason=exc.reason)
    again = (plan_fix(plan.path, current, taxonomy, schema, allowlist)
             if _hash(current) == expected else None)
    if again is None or again.status != STATUS_FIXED or again.new != plan.new:
        return dataclasses.replace(plan, status=STATUS_SKIPPED, reason=CHANGED_SINCE_VALIDATION)
    backup: Path | None = None
    try:
        if run.backup_dir is None:
            run.backup_dir = _new_backup_dir(backup_root, now)
        backup = _backup_copy(run.backup_dir, plan.path, current, st)
        _replace_note(root, plan.path, current, st, plan.new)
        if (root / plan.path).read_bytes() != plan.new:
            raise OSError("the note does not hold the rewritten bytes after the write")
    except _Unfixable as exc:
        return dataclasses.replace(plan, status=STATUS_SKIPPED, reason=exc.reason,
                                   backup=str(backup) if backup else None)
    except (OSError, RefusedWrite) as exc:
        detail = exc.reason if isinstance(exc, RefusedWrite) else (exc.strerror or str(exc))
        kept = f"; the original is in {backup}" if backup else ""
        return dataclasses.replace(plan, status=STATUS_FAILED,
                                   reason=f"{type(exc).__name__}: {detail}{kept}",
                                   backup=str(backup) if backup else None)
    return dataclasses.replace(plan, backup=str(backup))


def _write_fix_record(run: FixRun, root: Path, now: _dt.datetime) -> None:
    files = [{
        "path": o.path,
        "status": o.status,
        "backup": Path(o.backup).relative_to(run.backup_dir).as_posix(),
        "sha256_before": _hash(o.original),
        "sha256_after": _hash(o.new) if o.status == STATUS_FIXED else None,
    } for o in run.outcomes if o.backup]
    record = {
        "tool": "libraria validate --fix",
        "library": str(root),
        "created_at": now.astimezone().isoformat(timespec="seconds"),
        "restore": "to undo a fix, copy the file from this folder back to the same path "
                   "under the Library",
        "files": files,
    }
    try:
        create_new(run.backup_dir / FIX_RECORD_NAME,
                   json.dumps(record, ensure_ascii=False, indent=2) + "\n")
    except (OSError, RefusedWrite) as exc:
        run.warnings.append(f"could not write {FIX_RECORD_NAME} in {run.backup_dir}: {exc}")


def apply_fixes(root: str | os.PathLike[str], plans: Sequence[FixOutcome], *,
                expected_hashes: Mapping[str, str], backup_root: str | os.PathLike[str],
                taxonomy: Taxonomy, schema: Schema,
                now: _dt.datetime | None = None,
                allowlist: allowlist_mod.Allowlist | None = None) -> FixRun:
    """Write each planned rewrite (status ``fixed``); pass the other plans through.

    For each planned note, right before writing: read it again, check it still
    has the hash validation saw and plan it again (the same bytes must come
    out), copy the original into a new ``libraria-validate-fix-<time>`` folder
    under ``backup_root``, then replace the note through a temp file in its own
    folder with the same mode. A note that changed meanwhile is skipped. The
    first backup or write failure stops the run; later notes are not
    attempted. ``fix-record.json`` in the backup folder lists each copy with
    its hash before and after.
    """
    root, backup_root = Path(root), Path(backup_root)
    if _within(backup_root, root):
        raise ValidationError(f"the backup root {backup_root} is inside the Library {root}; "
                              "set LIBRARIA_BACKUP_ROOT to a folder outside it")
    now = now or _dt.datetime.now()
    run = FixRun()
    for plan in plans:
        if plan.status != STATUS_FIXED:
            run.outcomes.append(plan)
        elif run.stopped is not None:
            run.outcomes.append(dataclasses.replace(plan, status=STATUS_SKIPPED,
                                                    reason=NOT_ATTEMPTED))
        else:
            outcome = _apply_one(root, plan, expected_hashes.get(plan.path), run, backup_root,
                                 taxonomy, schema, now, allowlist)
            run.outcomes.append(outcome)
            if outcome.status == STATUS_FAILED:
                run.stopped = f"{outcome.path}: {outcome.summary()}"
    if run.backup_dir is not None:
        _write_fix_record(run, root, now)
    return run


def _print_fix(run: FixRun, approve_file: str | os.PathLike[str], stream: TextIO) -> None:
    if not run.outcomes:
        print(f"fix: {approve_file} lists no notes; nothing changed", file=stream)
        return
    for o in run.outcomes:
        print(f"fix: {_one_line(o.path)}: {o.status}: {o.summary()}", file=stream)
    counts = run.counts()
    done = ", ".join(f"{counts[s]} {s}" for s in FIX_STATUSES if counts[s])
    where = (f"originals copied to {run.backup_dir}" if run.backup_dir is not None
             else "no note was changed")
    print(f"fix: {done} of {_plural(counts['approved'], 'approved note')}; {where}", file=stream)
    if run.stopped is not None:
        print(f"fix: stopped after a failure ({run.stopped}); later notes were not attempted",
              file=stream)
    for warning in run.warnings:
        print(f"fix: warning: {warning}", file=stream)


def _fix_usage_error(args: argparse.Namespace) -> str | None:
    if not getattr(args, "fix", False):
        return "--approve-file only applies with --fix"
    if getattr(args, "approve_file", None) is None:
        return "--fix needs --approve-file FILE, the list of notes you approve for rewriting"
    if getattr(args, "create_only", False):
        return "--fix rewrites the approved notes, so it cannot run with --create-only"
    return None


def _run_fix(args: argparse.Namespace, cfg: Config) -> int:
    problem = _fix_usage_error(args)
    if problem is not None:
        print(f"libraria validate: {problem}", file=sys.stderr)
        return EXIT_ERROR
    root, approve_file = cfg.library_root, args.approve_file
    today = getattr(args, "today", None)
    try:
        approved = read_approval_file(approve_file)
        before = validate_library(root, today=today)
        taxonomy = load_taxonomy(root, strict=False)
        schema = load_schema(root)
        try:
            allowlist = allowlist_mod.load_allowlist(root)
        except allowlist_mod.AllowlistError as exc:
            allowlist = allowlist_mod.Allowlist()
            print(f"libraria validate: warning: secret allowlist: {exc}", file=sys.stderr)
        plans = plan_fixes(root, approved, expected_hashes=before.content_hashes,
                           taxonomy=taxonomy, schema=schema, allowlist=allowlist)
        fixes = apply_fixes(root, plans, expected_hashes=before.content_hashes,
                            backup_root=cfg.backup_root, taxonomy=taxonomy, schema=schema,
                            allowlist=allowlist)
    except (ValidationError, TaxonomyError, SchemaError) as exc:
        print(f"libraria validate: {exc}", file=sys.stderr)
        return EXIT_ERROR
    _print_fix(fixes, approve_file, sys.stderr)  # before re-validating, so changes always show

    try:
        after = validate_library(root, today=today)
    except ValidationError as exc:
        print(f"libraria validate: {exc}", file=sys.stderr)
        return EXIT_ERROR
    payload = after.report()
    payload["fix"] = fixes.report(approve_file)
    data = dump_generated_json(payload, after.generated_at)
    status, reason = write_report(root, data)
    if getattr(args, "json", False):
        sys.stdout.write(data)
    if not after.ok:
        print("remaining problems for manual review (--fix changes only Alias tags and "
              "frontmatter formatting):", file=sys.stderr)
    _print_text(after, status, reason, getattr(args, "max_lines", None), sys.stderr)
    if status in ("refused", "failed") or fixes.stopped is not None:
        return EXIT_ERROR
    return EXIT_OK if after.ok and fixes.ok else EXIT_PROBLEMS


# --------------------------------------------------------------------------- CLI


def _non_negative_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from None
    if value < 0:
        raise argparse.ArgumentTypeError(f"must be 0 or more, got {value}")
    return value


def _iso_day(text: str) -> _dt.date:
    try:
        return _dt.date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a YYYY-MM-DD date: {text!r}") from None


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--max-lines", type=_non_negative_int, default=None, metavar="N",
        help="print at most N problem lines to stderr before the summary (0: summary only); "
             "the report always lists every problem",
    )
    parser.add_argument(
        "--today", type=_iso_day, default=None, metavar="YYYY-MM-DD",
        help=f"reference date for the {STALE_INBOX_DAYS}-day stale-inbox check (default: today)",
    )
    parser.add_argument(
        "--fix", action="store_true", default=False,
        help="rewrite only the notes listed in --approve-file: replace Alias tags with their "
             "Canonical_Tag, drop repeated tags and reformat the frontmatter; the body stays "
             "byte for byte and each original is first copied to a new folder under "
             "$LIBRARIA_BACKUP_ROOT (default ~/.hermes/backups); every other problem is listed "
             "for manual review",
    )
    parser.add_argument(
        "--approve-file", metavar="FILE", default=None,
        help="with --fix: UTF-8 text file with one Library-relative note path per line, as "
             "libraria validate prints it; blank lines and lines starting with '#' are ignored",
    )


def run(args: argparse.Namespace, cfg: Config) -> int:
    if getattr(args, "fix", False) or getattr(args, "approve_file", None) is not None:
        return _run_fix(args, cfg)
    try:
        result = validate_library(cfg.library_root, today=getattr(args, "today", None))
    except ValidationError as exc:
        print(f"libraria validate: {exc}", file=sys.stderr)
        return EXIT_ERROR
    data = result.dumps()
    status, reason = write_report(cfg.library_root, data,
                                  create_only=bool(getattr(args, "create_only", False)))
    if getattr(args, "json", False):
        sys.stdout.write(data)
    _print_text(result, status, reason, getattr(args, "max_lines", None), sys.stderr)
    if status in ("refused", "failed"):
        return EXIT_ERROR
    return EXIT_OK if result.ok else EXIT_PROBLEMS
