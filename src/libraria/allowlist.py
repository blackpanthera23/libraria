"""Allowlist for secret findings that are known-safe (public contacts, project numbers).

``<library>/_system/secret-allowlist.yaml`` lists values the Maintainer has
judged safe, so ``libraria validate`` and ``libraria audit`` stop reporting them:

    version: 1
    entries:
      - kind: phone
        value: "+60 3-8737 7899"
        reason: "MPKj public phone"

``kind`` is a secret kind from ``secrets.find`` (for example ``phone``) or
``*`` for any kind. Matching is by normalized value: phone numbers compare by
digits with a leading ``60`` rewritten to ``0`` (so ``+60 17-549 7593`` and
``017-549 7593`` are the same number); every other kind compares the stripped,
lower-cased value. A missing file is an empty allowlist. The file never
contains a real credential; it only repeats values that are already public in
the notes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

ALLOWLIST_FILENAME = "secret-allowlist.yaml"
SYSTEM_DIRNAME = "_system"


class AllowlistError(ValueError):
    """The allowlist file exists but cannot be read or is malformed."""


def _normalize(kind: str, value: str) -> str:
    text = str(value).strip()
    if kind == "phone":
        digits = re.sub(r"\D", "", text)
        if digits.startswith("60") and len(digits) >= 10:
            digits = "0" + digits[2:]
        return digits
    return text.lower()


@dataclass(frozen=True)
class AllowEntry:
    kind: str
    value: str  # stripped original; normalized at match time for the detected kind
    reason: str = ""


@dataclass(frozen=True)
class Allowlist:
    entries: tuple[AllowEntry, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.entries)

    def allows(self, kind: str, value: str) -> bool:
        """True when the detected ``kind`` and ``value`` match an allowlist entry."""
        normalized = _normalize(kind, value)
        if not normalized:
            return False
        return any(
            (e.kind == "*" or e.kind == kind) and _normalize(kind, e.value) == normalized
            for e in self.entries
        )


def allowlist_path(root: str | Path) -> Path:
    return Path(root) / SYSTEM_DIRNAME / ALLOWLIST_FILENAME


def parse_allowlist(text: str) -> Allowlist:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise AllowlistError(f"secret allowlist is not valid YAML: {exc}") from exc
    if data is None:
        return Allowlist()
    if not isinstance(data, dict):
        raise AllowlistError("secret allowlist must be a mapping with an 'entries' list")
    raw_entries = data.get("entries") or []
    if not isinstance(raw_entries, list):
        raise AllowlistError("secret allowlist 'entries' must be a list")
    entries: list[AllowEntry] = []
    for i, item in enumerate(raw_entries, 1):
        if not isinstance(item, dict) or "value" not in item:
            raise AllowlistError(f"secret allowlist entry {i} needs a 'value'")
        kind = str(item.get("kind") or "*").strip()
        value = str(item["value"])
        entries.append(AllowEntry(kind=kind, value=value.strip(),
                                  reason=str(item.get("reason") or "")))
    return Allowlist(tuple(entries))


def load_allowlist(root: str | Path) -> Allowlist:
    """Load ``<root>/_system/secret-allowlist.yaml``; a missing file is empty."""
    path = allowlist_path(root)
    if not path.is_file():
        return Allowlist()
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AllowlistError(f"cannot read {path}: {exc}") from exc
    return parse_allowlist(text)
