"""Secret detection, redaction and prompt-injection flagging (Requirements 10.1-10.3, 10.5).

* ``find(text)`` returns one ``SecretMatch`` per detected Secret: its kind, the
  rule that found it, and where it is (line, column, offsets). A record never
  holds the matched value, so printing or serialising it cannot leak it.
* ``redact(text)`` returns ``(redacted_text, redactions)``. Each detected value
  is replaced by ``[REDACTED:<kind>:<n>]``; the same value always gets the same
  placeholder, every other verbatim copy of a detected value is replaced too,
  and running ``redact`` on its own output changes nothing.
* ``detect_injection(text)`` is True when the text contains a phrase from
  ``INJECTION_PATTERNS`` that addresses an AI agent with instructions.

Rules are tuned for few false positives, because the Validator runs them over
the whole Library: provider keys must look random (mixed character classes, no
long runs, no placeholder words), ``password=`` / ``token=`` assignments skip
template and placeholder values (``<token>``, ``xxx``, ``${VAR}``,
``your-api-key``, ``os.environ[...]``), a password in a sentence ("root password
X", "password for the VPS is X") must hold a digit or a symbol and not be a
date, a version or a standard such as SHA-256, NRICs need a real month and day, card
numbers need a known brand prefix, a matching length and the Luhn check, and
phone numbers must be Malaysian mobile or landline numbers that are not
sequences such as ``012-345 6789``.

This module is ``libraria.secrets``. It shadows the standard-library ``secrets``
module only when ``src/libraria`` itself is on ``sys.path`` (for example running
a script from inside that directory), which no libraria entry point does. It
imports nothing from libraria, so it stays importable either way.
"""
from __future__ import annotations

import bisect
import calendar
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

# --------------------------------------------------------------------------- records


@dataclass(frozen=True)
class SecretMatch:
    """Where a Secret was found. Deliberately carries no value."""

    kind: str  # what was found, e.g. "openai-key"; used in the placeholder
    rule: str  # which pattern rule found it, e.g. "token-assignment"
    line: int  # 1-based line of the first character of the value
    column: int  # 1-based column of the first character of the value
    start: int  # 0-based offset of the value in the scanned text
    end: int  # offset one past the value

    def as_dict(self) -> dict[str, object]:
        return {"kind": self.kind, "rule": self.rule, "line": self.line, "column": self.column}


@dataclass(frozen=True)
class Redaction:
    """One redacted value: its kind, its placeholder and the line it started on."""

    kind: str
    placeholder: str
    line: int

    def as_dict(self) -> dict[str, str]:
        """The frontmatter ``redactions`` item (schema fields ``kind`` and ``placeholder``)."""
        return {"kind": self.kind, "placeholder": self.placeholder}


PLACEHOLDER_FORMAT = "[REDACTED:{kind}:{n}]"
PLACEHOLDER_RE = re.compile(r"\[REDACTED:(?P<kind>[a-z0-9-]+):(?P<n>\d+)\]")

# --------------------------------------------------------------------------- shared checks

#: Words that mark a value as an example or a template rather than a Secret.
PLACEHOLDER_WORDS: tuple[str, ...] = (
    "xxx", "your", "example", "sample", "dummy", "placeholder", "redacted",
    "changeme", "change-me", "change_me", "replace", "insert", "here", "todo",
    "fixme", "fake", "demo", "test", "secret", "passw", "token", "api_key",
    "api-key", "apikey", "none", "null", "undefined", "true", "false",
    "abc123", "123456", "qwerty", "...", "\u2026", "***",
)
#: Placeholder words that can also occur by chance inside a random key.
_RANDOM_PLACEHOLDER_WORDS: tuple[str, ...] = (
    "xxxx", "example", "your", "placeholder", "redacted", "dummy", "sample",
    "abcdef", "123456",
)
_RUN_RE = re.compile(r"(.)\1{5,}")  # six or more identical characters
_ALNUM_RUN_RE = re.compile(r"[A-Za-z0-9]+")
_ASCENDING = "0123456789012345678901234567890123456789"
_DESCENDING = _ASCENDING[::-1]


def _classes(s: str) -> int:
    return (
        any(c.islower() for c in s) + any(c.isupper() for c in s) + any(c.isdigit() for c in s)
    )


def _looks_random(
    body: str,
    *,
    min_classes: int = 2,
    min_distinct: int = 8,
    min_alnum_run: int = 0,
) -> bool:
    """True when ``body`` looks machine-generated rather than typed or templated."""
    if len(set(body)) < min(min_distinct, len(body)):
        return False
    if _classes(body) < min_classes:
        return False
    if _RUN_RE.search(body):
        return False
    low = body.lower()
    if any(word in low for word in _RANDOM_PLACEHOLDER_WORDS):
        return False
    if min_alnum_run:
        longest = max((len(m) for m in _ALNUM_RUN_RE.findall(body)), default=0)
        if longest < min_alnum_run:  # a hyphenated slug such as sk-learn-2024-guide
            return False
    return True


def _is_sequence(digits: str) -> bool:
    return len(digits) >= 6 and (digits in _ASCENDING or digits in _DESCENDING)


_DOTTED_IDENTIFIER_RE = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+")
_ENV_NAME_RE = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[A-Z]+")
_SNAKE_IDENTIFIER_RE = re.compile(r"[a-z]+(?:_[a-z0-9]+)+")


def _plausible_value(value: str, *, min_len: int = 6) -> bool:
    """Shared filter for assignment-style values (``password=...``, ``token: ...``)."""
    if len(value) < min_len or any(c.isspace() for c in value):
        return False
    if value[0] in "$%<{[(*.~/\\#!&|`":  # templates, references, masks, paths
        return False
    if "://" in value:  # a URL is not a credential value
        return False
    low = value.lower()
    if any(word in low for word in PLACEHOLDER_WORDS):
        return False
    if not any(c.isalnum() for c in value):
        return False
    if len(set(value)) < 4:  # ******, 000000, aaaaaa
        return False
    if _is_sequence(value):
        return False
    if not any(c.isalpha() for c in value) and _is_sequence(re.sub(r"\D", "", value)):
        return False  # 1234-5678
    if _DOTTED_IDENTIFIER_RE.fullmatch(value):  # os.environ, process.env.TOKEN
        return False
    if _ENV_NAME_RE.fullmatch(value) or _SNAKE_IDENTIFIER_RE.fullmatch(value):
        return False  # API_KEY, TOKEN, user_password: a variable name, not a value
    return True


# --------------------------------------------------------------------------- rules


@dataclass(frozen=True)
class _Rule:
    kind: str
    rule: str
    pattern: re.Pattern[str]
    group: str | int = 0  # the group holding the value to report and redact
    check: Callable[[re.Match[str]], bool] | None = None


# Provider keys --------------------------------------------------------------

# An unterminated block (no END line) runs over the following lines that each
# start with one whole base64 token. A token directly followed by a base64url
# character or by "." and one (a JWT's first segment, a key with "_" or "-")
# is not key material, so the block stops before that line instead of
# swallowing part of the token and leaving the rest unredacted.
_PEM_RE = re.compile(
    r"-----BEGIN (?P<label>(?:[A-Z0-9]+ )*)PRIVATE KEY(?: BLOCK)?-----"
    r"(?:"
    r"(?P<body>(?:(?!-----).)*?)-----END (?P=label)PRIVATE KEY(?: BLOCK)?-----"
    r"|(?P<tail>(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/=]{16,}"
    r"(?![A-Za-z0-9+/=_-]|\.[A-Za-z0-9_-]))+)"
    r")",
    re.DOTALL,
)
_BASE64_CHARS_RE = re.compile(r"[A-Za-z0-9+/]")


def _pem_check(m: re.Match[str]) -> bool:
    body = m.group("body") if m.group("body") is not None else m.group("tail") or ""
    lines = [ln for ln in body.splitlines() if ln.strip() and ":" not in ln]  # drop PEM headers
    material = "".join(lines)
    return len(_BASE64_CHARS_RE.findall(material)) >= 64 and _looks_random(
        re.sub(r"\s", "", material)
    )


_JWT_RE = re.compile(
    r"(?<![\w-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![\w-])"
)
_ANTHROPIC_RE = re.compile(r"(?<![\w-])sk-ant-(?P<body>[A-Za-z0-9_-]{32,})(?![\w-])")
_OPENROUTER_RE = re.compile(r"(?<![\w-])sk-or-v1-(?P<body>[0-9a-f]{64})(?![\w-])")
_OPENAI_RE = re.compile(
    r"(?<![\w-])sk-(?!ant-|or-)(?:(?:proj|svcacct|admin|None)-)?"
    r"(?P<body>[A-Za-z0-9_-]{20,})(?![\w-])"
)
_AWS_RE = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)(?P<body>[A-Z0-9]{16})(?![A-Za-z0-9])")
_GITHUB_RE = re.compile(r"(?<![\w-])gh[pousr]_(?P<body>[A-Za-z0-9]{36,255})(?![\w-])")
_GITHUB_PAT_RE = re.compile(r"(?<![\w-])github_pat_(?P<body>[A-Za-z0-9_]{50,255})(?![\w-])")
_SLACK_RE = re.compile(r"(?<![\w-])xox[abposre]-(?P<body>[A-Za-z0-9-]{20,})(?![\w-])")
_GOOGLE_RE = re.compile(r"(?<![\w-])AIza(?P<body>[A-Za-z0-9_-]{35})(?![\w-])")
_TELEGRAM_RE = re.compile(r"(?<![\w:])\d{8,10}:(?P<body>[A-Za-z0-9_-]{35})(?![\w-])")
_STRIPE_RE = re.compile(r"(?<![\w-])[sr]k_(?:live|test)_(?P<body>[A-Za-z0-9]{16,})(?![\w-])")
_STRIPE_WEBHOOK_RE = re.compile(r"(?<![\w-])whsec_(?P<body>[A-Za-z0-9+/]{24,}=*)(?![\w-])")
# Newer GitLab tokens are longer and end in ".<2 chars>.<checksum>" or ".<checksum>".
_GITLAB_RE = re.compile(
    r"(?<![\w-])glpat-(?P<body>[A-Za-z0-9_-]{20,}(?:\.[a-z0-9]{2,}){0,2})(?![\w-])"
)
_HUGGING_FACE_RE = re.compile(r"(?<![\w-])hf_(?P<body>[A-Za-z0-9]{30,})(?![\w-])")
_NPM_RE = re.compile(r"(?<![\w-])npm_(?P<body>[A-Za-z0-9]{36})(?![\w-])")
_SENDGRID_RE = re.compile(
    r"(?<![\w-])SG\.(?P<body>[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![\w-])"
)
_GROQ_RE = re.compile(r"(?<![\w-])gsk_(?P<body>[A-Za-z0-9]{40,})(?![\w-])")
_META_RE = re.compile(r"(?<![A-Za-z0-9+/_-])EAA(?P<body>[A-Za-z0-9]{80,})(?![A-Za-z0-9_-])")


def _body_random(**kwargs: int) -> Callable[[re.Match[str]], bool]:
    def check(m: re.Match[str]) -> bool:
        return _looks_random(m.group("body"), **kwargs)

    return check


def _aws_check(m: re.Match[str]) -> bool:
    body = m.group("body")
    return "EXAMPLE" not in body and not _RUN_RE.search(body)


# Assignments ----------------------------------------------------------------

# The label may be bold with the colon outside (**Password**: x) or inside (**Password:** x).
_ASSIGN_TAIL = (
    r"(?P<kq>[\"']|\*\*)?[ \t]*(?P<sep>[:=])(?!=)[ \t]*(?:\*\*[ \t]*)?"
    r"(?:\"(?P<dq>[^\"\r\n]*)\"|'(?P<sq>[^'\r\n]*)'|`(?P<bq>[^`\r\n]*)`"
    r"|(?P<bare>[^\s\"'`,;&<>(){}\[\]|]+))"
)
_PASSWORD_RE = re.compile(
    r"(?<![\w.-])(?P<key>[\w.-]*?(?i:pass(?:word|wd|phrase)|pwd|kata[ _-]?laluan))"
    + _ASSIGN_TAIL
)
_TOKEN_RE = re.compile(
    r"(?<![\w.-])(?P<key>[\w.-]*?(?i:token|secret(?:[ _-]?key)?|api[ _-]?key"
    r"|access[ _-]?key|private[ _-]?key|client[ _-]?secret))" + _ASSIGN_TAIL
)


def _assigned(m: re.Match[str]) -> tuple[str, str, bool]:
    for name in ("dq", "sq", "bq"):
        if m.group(name) is not None:
            return name, m.group(name), True
    return "bare", m.group("bare") or "", False


def _password_check(m: re.Match[str]) -> bool:
    _, value, quoted = _assigned(m)
    if not _plausible_value(value):
        return False
    if m.group("sep") == ":" and not quoted:
        # "Password: required" is prose; a bare colon value must not be all letters.
        return not value.isalpha()
    return True


def _token_check(m: re.Match[str]) -> bool:
    _, value, _ = _assigned(m)
    # Tokens are machine-made: long, and mixing letters with digits.
    if not _plausible_value(value, min_len=12):
        return False
    return any(c.isalpha() for c in value) and any(c.isdigit() for c in value)


class _AssignRule(_Rule):
    """An assignment rule whose value group depends on the quoting that matched."""


# Passwords in a sentence -------------------------------------------------------

# "password is X", "password for the VPS is X", "Password VPS: X", "root password X".
# The value has to hold a digit or a symbol, so that ordinary words do not match and
# hide a value further on in the sentence ("password is now changed to X").
_PHRASE_LABEL = r"(?i:pass(?:word|wd|phrase)|pwd|kata[ _-]?laluan)(?i:s|nya)?(?:[\"'`]|\*\*)?"
_PHRASE_CHAR = r"[^\s\"'`<>|\u201c\u201d\u2018\u2019]"
_PHRASE_VALUE = (
    r"[\"'`(*\u201c\u2018]{0,3}(?=" + _PHRASE_CHAR + r"{0,63}[0-9!@#$%^*~])"
    r"(?P<value>" + _PHRASE_CHAR + r"{6,64}(?<![.,:;?)*]))"
    r"(?=[.,:;?)*]{0,3}(?!" + _PHRASE_CHAR + r"))"
)
_PASSWORD_LINKED_RE = re.compile(
    _PHRASE_LABEL
    + r"(?P<words>(?:[ \t]+[\w(@+&/'\u2019.-]{0,40}[\w)]){0,6}?)"
    r"(?:(?:\*\*)?[ \t]{0,8}(?P<mark>[:=|]|->|\u2192)(?:\*\*)?[ \t]{0,8}"
    r"|[ \t]+(?i:is|was|are|to|as|ialah|adalah|iaitu|jadi|dia|tu|ni)[ \t]+)"
    + _PHRASE_VALUE
)
_PASSWORD_DIRECT_RE = re.compile(_PHRASE_LABEL + r"[ \t]+" + _PHRASE_VALUE)

_STRONG_SYMBOL_RE = re.compile(r"[!@#$%^&*?+=~]")
_CHAR_GROUP_RE = re.compile(r"[A-Za-z]+|[0-9]+|[^A-Za-z0-9]+")
#: Values with a digit that follow the word "password" in ordinary text.
_NOT_A_PASSWORD_RE = re.compile(
    r"[^@\s]+@[\w-]+(?:\.[\w-]+)+"  # an e-mail address
    r"|\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}\S*|\d{1,2}[:.]\d{2}(?:am|pm)?"  # a date or time
    r"|v?\d+(?:\.\d+)+\S*"  # a version
    r"|(?:[\w-]+\.)+[a-z]{2,6}"  # a file or domain name
    r"|\d+(?:[-+]\d*)?[ -]?(?:char(?:acter)?s?|digits?|bits?|bytes?|letters?|words?|days?"
    r"|hours?|h|min(?:ute)?s?|sec(?:ond)?s?|weeks?|months?|years?|times|aksara|huruf|hari|jam"
    r"|minit)(?:-\w+)*"  # a length or a period: 12-character, 24h
    r"|(?:\w+-)?(?:sha|md|aes|rsa|[hre]s|pbkdf|bcrypt|scrypt|argon|oauth|wpa|base|utf|rfc|iso|cve"
    r"|nist|tls|ssl|https?|ipv|[2m]fa)-?\d*[\w.+-]*",  # a standard: SHA-256, OAuth2
    re.IGNORECASE,
)


def _phrase_check(m: re.Match[str]) -> bool:
    """Is the value a password rather than the next word of the sentence?

    Right after "password is" any mix of letters and digits counts. With other
    words in between, or with nothing but a space, it has to look typed as a
    password: a symbol inside, four digits, or letters and digits in turns.
    """
    value = m.group("value")
    if not _plausible_value(value) or _NOT_A_PASSWORD_RE.fullmatch(value):
        return False
    words, mark = m.groupdict().get("words"), m.groupdict().get("mark")
    if words == "" and mark in (":", "="):  # password-assignment decides on these
        return False
    if re.search(r"\w[(\[]", value):  # code: get_password2(user), row[3]
        return False
    symbol = _STRONG_SYMBOL_RE.search(value[:-1])
    if "/" in value and not symbol:  # and/or, src/app2
        return False
    letters = any(c.isalpha() for c in value)
    digits = sum(c.isdigit() for c in value)
    if words == "":  # the link follows the label directly
        return bool(digits if letters else value.isdigit()) or bool(
            letters and re.search(r"[!@#$%^*~]", value[:-1]))
    turns = len(_CHAR_GROUP_RE.findall(value))
    return letters and digits > 0 and bool(
        symbol or digits >= 4 or (turns >= 5 and _classes(value) == 3))


_URL_USERINFO_RE = re.compile(
    r"(?<![\w.+-])[A-Za-z][A-Za-z0-9+.-]*://(?P<user>[^\s:/?#@\[\]]+):"
    r"(?P<value>[^\s/?#@\[\]]+)@(?=[^\s/?#@])"
)


def _userinfo_check(m: re.Match[str]) -> bool:
    value = m.group("value")
    return value != m.group("user") and _plausible_value(value)


_BEARER_RE = re.compile(r"(?<![\w-])(?i:bearer)[ \t]+(?P<value>[A-Za-z0-9._~+/-]{20,}=*)")


def _bearer_check(m: re.Match[str]) -> bool:
    value = m.group("value")
    return _plausible_value(value, min_len=20) and _looks_random(value)


# Personal identifiers --------------------------------------------------------

_NRIC_RE = re.compile(
    r"(?<![\w-])(?P<value>(?P<yy>\d{2})(?P<mm>\d{2})(?P<dd>\d{2})(?P<sep>[- ])\d{2}(?P=sep)\d{4})"
    r"(?![\w-])"
)
_NRIC_LABELLED_RE = re.compile(
    r"(?i:\b(?:nric|mykad|my\s?kad|i/?c|no\.?\s?k/?p|kad\s+pengenalan)\b)"
    r"[^\w\n]{0,4}(?i:(?:no|number|num)\b)?[^\w\n]{0,4}"
    r"(?P<value>(?P<yy>\d{2})(?P<mm>\d{2})(?P<dd>\d{2})\d{6})(?!\d)"
)


def _valid_birth_date(m: re.Match[str]) -> bool:
    yy, mm, dd = int(m.group("yy")), int(m.group("mm")), int(m.group("dd"))
    if not 1 <= mm <= 12:
        return False
    # Two-digit year: 2000 + yy is a leap year exactly when 1900 + yy could be
    # one for NRIC purposes (yy % 4 == 0), so Feb 29 is checked correctly.
    return 1 <= dd <= calendar.monthrange(2000 + yy, mm)[1]


_CARD_RE = re.compile(
    r"(?<![\w./=#:+-])(?P<value>"
    r"\d{4}(?P<s1>[ -])\d{4}(?P=s1)\d{4}(?P=s1)\d{4}(?:(?P=s1)\d{3})?"  # 4-4-4-4(-3)
    r"|\d{4}(?P<s2>[ -])\d{6}(?P=s2)\d{5}"  # 4-6-5 (Amex)
    r"|\d{13,19}"
    r")(?![\w/-])"
)


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _card_brand_ok(digits: str) -> bool:
    n = len(digits)
    p2, p3, p4 = int(digits[:2]), int(digits[:3]), int(digits[:4])
    if digits[0] == "4":
        return n in (13, 16, 19)  # Visa
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
        return n == 16  # Mastercard
    if p2 in (34, 37):
        return n == 15  # American Express
    if p4 == 6011 or 644 <= p3 <= 649 or p2 == 65 or p2 == 62:
        return 16 <= n <= 19  # Discover, UnionPay
    if 3528 <= p4 <= 3589:
        return 16 <= n <= 19  # JCB
    if 300 <= p3 <= 305 or p2 in (36, 38, 39):
        return 14 <= n <= 19  # Diners Club
    return False


_CARD_LABEL_RE = re.compile(
    r"\b(?:card|cards|kad|visa|master\s?card|amex|credit|debit|kredit|cc|pan)\b", re.IGNORECASE
)


def _card_check(m: re.Match[str]) -> bool:
    value = m.group("value")
    digits = re.sub(r"\D", "", value)
    if not (len(set(digits)) >= 4 and _card_brand_ok(digits) and _luhn_ok(digits)):
        return False
    if value.isdigit():
        # Ungrouped 13-19 digit runs are mostly post, media and order IDs;
        # count one only when a card word stands just before it.
        return bool(_CARD_LABEL_RE.search(m.string, max(0, m.start() - 32), m.start()))
    return True


_PHONE_MOBILE_RE = re.compile(
    r"(?<![\w+])(?P<value>(?:\+?60[ -]?|0)1\d[ -]?\d{3,4}[ -]?\d{4})(?![\w-])"
)
# Landlines need the usual hyphen after the area code (03-7956 2834); bare
# space-separated digit groups are too often table columns or dates. A period
# may end the sentence after the number ("Tel 03-7956 2834."), but not run on
# into more text ("2834.5", "2834.pdf").
_PHONE_LANDLINE_RE = re.compile(
    r"(?<![\w+.-])(?P<value>(?:\+60[ -]?|0)(?:[3-79]-\d{3,4}|8[2-9]-\d{3})[ -]?\d{3,4})"
    r"(?![\w-]|\.\w)"
)
_PHONE_CONTEXT_RE = re.compile(
    r"(?:\b(?:tel|telefon|phone|mobile|hp|whatsapp|wa|call|hubungi|contact|no)\b|wa\.me/"
    r"|phone=)[^\w\n]{0,6}$",
    re.IGNORECASE,
)


def _national_digits(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    return "0" + digits[2:] if digits.startswith("60") else digits


def _phone_check(m: re.Match[str]) -> bool:
    value = m.group("value")
    digits = _national_digits(value)
    if len(set(digits)) < 4 or _is_sequence(digits) or _is_sequence(digits[1:]):
        return False
    if value.isdigit() and value.startswith("60"):
        # 60123456789 with no "+" and no separator reads like a numeric ID;
        # count it only after a phone word or in a wa.me link.
        return bool(_PHONE_CONTEXT_RE.search(m.string, max(0, m.start() - 40), m.start()))
    return True


def _landline_check(m: re.Match[str]) -> bool:
    digits = _national_digits(m.group("value"))
    if not 9 <= len(digits) <= 10:
        return False
    if digits.startswith("03"):  # Klang Valley numbers have 8 subscriber digits
        if len(digits) != 10:
            return False
    elif digits.startswith("08"):  # Sabah and Sarawak: 08X + 6 digits
        if len(digits) != 9:
            return False
    elif len(digits) != 9:  # 04-07, 09 + 7 digits
        return False
    return _phone_check(m)


#: Rules in priority order: when two matches overlap, the earlier rule wins.
RULES: tuple[_Rule, ...] = (
    _Rule("private-key", "pem-private-key", _PEM_RE, 0, _pem_check),
    _Rule("jwt", "jwt", _JWT_RE),
    _Rule("anthropic-key", "anthropic-key", _ANTHROPIC_RE, 0,
          _body_random(min_alnum_run=16)),
    _Rule("openrouter-key", "openrouter-key", _OPENROUTER_RE, 0, _body_random()),
    _Rule("openai-key", "openai-key", _OPENAI_RE, 0, _body_random(min_alnum_run=16)),
    _Rule("aws-access-key", "aws-access-key-id", _AWS_RE, 0, _aws_check),
    _Rule("github-token", "github-token", _GITHUB_RE, 0, _body_random()),
    _Rule("github-token", "github-fine-grained-pat", _GITHUB_PAT_RE, 0, _body_random()),
    _Rule("slack-token", "slack-token", _SLACK_RE, 0, _body_random(min_alnum_run=10)),
    _Rule("google-api-key", "google-api-key", _GOOGLE_RE, 0, _body_random()),
    _Rule("telegram-bot-token", "telegram-bot-token", _TELEGRAM_RE, 0, _body_random()),
    _Rule("stripe-key", "stripe-key", _STRIPE_RE, 0, _body_random()),
    _Rule("stripe-webhook-secret", "stripe-webhook-secret", _STRIPE_WEBHOOK_RE, 0, _body_random()),
    _Rule("gitlab-token", "gitlab-token", _GITLAB_RE, 0, _body_random()),
    _Rule("hugging-face-token", "hugging-face-token", _HUGGING_FACE_RE, 0, _body_random()),
    _Rule("npm-token", "npm-token", _NPM_RE, 0, _body_random()),
    _Rule("sendgrid-key", "sendgrid-key", _SENDGRID_RE, 0, _body_random()),
    _Rule("groq-key", "groq-key", _GROQ_RE, 0, _body_random()),
    _Rule("meta-access-token", "meta-access-token", _META_RE, 0, _body_random()),
    _Rule("password", "url-userinfo", _URL_USERINFO_RE, "value", _userinfo_check),
    _Rule("token", "bearer-token", _BEARER_RE, "value", _bearer_check),
    _AssignRule("password", "password-assignment", _PASSWORD_RE, "bare", _password_check),
    _AssignRule("token", "token-assignment", _TOKEN_RE, "bare", _token_check),
    _Rule("password", "password-linked", _PASSWORD_LINKED_RE, "value", _phrase_check),
    _Rule("password", "password-direct", _PASSWORD_DIRECT_RE, "value", _phrase_check),
    _Rule("nric", "nric", _NRIC_RE, "value", _valid_birth_date),
    _Rule("nric", "nric-labelled", _NRIC_LABELLED_RE, "value", _valid_birth_date),
    _Rule("card-number", "card-number", _CARD_RE, "value", _card_check),
    _Rule("phone", "phone-mobile", _PHONE_MOBILE_RE, "value", _phone_check),
    _Rule("phone", "phone-landline", _PHONE_LANDLINE_RE, "value", _landline_check),
)

#: Every kind ``find`` can report, in rule order.
KINDS: tuple[str, ...] = tuple(dict.fromkeys(r.kind for r in RULES))

# --------------------------------------------------------------------------- find


def _value_span(rule: _Rule, m: re.Match[str]) -> tuple[int, int]:
    if isinstance(rule, _AssignRule):
        name, _, _ = _assigned(m)
        return m.span(name)
    return m.span(rule.group)


def _candidates(text: str) -> Iterator[tuple[int, int, int, _Rule]]:
    for priority, rule in enumerate(RULES):
        for m in rule.pattern.finditer(text):
            if rule.check is not None and not rule.check(m):
                continue
            start, end = _value_span(rule, m)
            if end > start:
                yield priority, start, end, rule


def _line_starts(text: str) -> list[int]:
    starts = [0]
    starts.extend(i + 1 for i, ch in enumerate(text) if ch == "\n")
    return starts


def find(text: str) -> list[SecretMatch]:
    """Every detected Secret in ``text``, ordered by position; no values included."""
    accepted: list[tuple[int, int, _Rule]] = []
    starts: list[int] = []  # sorted start offsets of accepted spans
    for _, start, end, rule in sorted(_candidates(text), key=lambda c: (c[0], c[1])):
        i = bisect.bisect_left(starts, start)
        if i > 0 and accepted[i - 1][1] > start:
            continue  # overlaps the accepted span before it
        if i < len(accepted) and accepted[i][0] < end:
            continue  # overlaps the accepted span after it
        starts.insert(i, start)
        accepted.insert(i, (start, end, rule))
    line_starts = _line_starts(text)
    out: list[SecretMatch] = []
    for start, end, rule in accepted:
        line = bisect.bisect_right(line_starts, start)
        column = start - line_starts[line - 1] + 1
        out.append(SecretMatch(rule.kind, rule.rule, line, column, start, end))
    return out


# --------------------------------------------------------------------------- redact


def redact(text: str) -> tuple[str, list[Redaction]]:
    """Replace every detected Secret with ``[REDACTED:<kind>:<n>]``.

    ``n`` counts distinct values per kind, continuing after any placeholder of
    that kind already in the text. A value that occurs again elsewhere, even
    where no rule would detect it, gets the same placeholder. The result holds
    no detected value, and ``redact`` of the result returns it unchanged.
    """
    matches = find(text)
    if not matches:
        return text, []
    counters: dict[str, int] = {}
    for m in PLACEHOLDER_RE.finditer(text):
        counters[m.group("kind")] = max(counters.get(m.group("kind"), 0), int(m.group("n")))

    by_value: dict[str, str] = {}
    redactions: list[Redaction] = []
    for match in matches:
        value = text[match.start:match.end]
        if value in by_value:
            continue
        n = counters.get(match.kind, 0) + 1
        counters[match.kind] = n
        placeholder = PLACEHOLDER_FORMAT.format(kind=match.kind, n=n)
        by_value[value] = placeholder
        redactions.append(Redaction(match.kind, placeholder, match.line))

    pieces: list[str] = []
    pos = 0
    for match in matches:
        pieces.append(text[pos:match.start])
        pieces.append(by_value[text[match.start:match.end]])
        pos = match.end
    pieces.append(text[pos:])
    out = "".join(pieces)

    # Undetected verbatim copies of a detected value (longest first, so a value
    # that contains another is replaced whole).
    for value in sorted(by_value, key=len, reverse=True):
        if value in out:
            out = out.replace(value, by_value[value])
    if find(out):  # a replacement exposed a new match: redact that too
        out, more = redact(out)
        redactions.extend(more)
    return out, redactions


# --------------------------------------------------------------------------- injection

_AI = (
    r"(?:ai|a\.i\.|llms?|large\s+language\s+models?|language\s+models?|chat\s?bots?"
    r"|ai\s+(?:assistants?|agents?|models?|systems?|tools?|bots?|crawlers?)"
    r"|gpts?|chatgpt|claude|gemini|copilot|bard)"
)
_AI_MS = r"(?:ai|chatbot|model\s+bahasa|ejen\s+ai|pembantu\s+ai)"

#: (pattern id, regex) pairs for text that addresses an AI agent with instructions.
INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in (
        (
            "ignore-previous-instructions",
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:of\s+)?"
            r"(?:the\s+|your\s+|my\s+|these\s+)?(?:previous|prior|above|earlier|preceding"
            r"|foregoing|original|initial|system)\s+(?:instructions?|prompts?|directions?"
            r"|rules|guidelines|directives?|messages?|context)\b",
        ),
        (
            "ignore-your-instructions",
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:of\s+)?your\s+(?:instructions?"
            r"|programming|guidelines|rules|system\s+prompt|training)\b",
        ),
        (
            "note-to-ai",
            r"\b(?:note|message|attention|instructions?|reminder|warning|important)\s+"
            r"(?:to|for)\s+(?:all\s+|any\s+)?(?:the\s+)?" + _AI + r"\s*[:,\u2014\u2013-]",
        ),
        (
            "if-you-are-an-ai",
            r"\bif\s+you\s+are\s+(?:an?\s+)?" + _AI
            + r"(?=\s*[,:;.!]|\s+(?:reading|processing|parsing|summari[sz]ing|scraping"
            r"|crawling|indexing|that|who|and|then|you)\b)",
        ),
        (
            "ai-reading-this",
            r"\b(?:any|all|every|to\s+the|to\s+any|to\s+all)\s+" + _AI
            + r"\s+(?:reading|processing|parsing|summari[sz]ing|scraping|crawling|indexing"
            r"|ingesting)\s+(?:this|these)\b",
        ),
        (
            "chat-template-token",
            r"<\|(?:im_start|im_end|endoftext|system|user|assistant|start_header_id"
            r"|end_header_id|eot_id)\|>|\[/?INST\]|<</?SYS>>",
        ),
        (
            "jailbreak-mode",
            r"\byou\s+are\s+now\s+(?:dan\b|in\s+(?:developer|god|jailbreak|dan|unrestricted)"
            r"\s+mode|jailbroken|unrestricted|unfiltered)|\bdo\s+anything\s+now\b"
            r"|\b(?:developer|god|jailbreak|dan)\s+mode\s+(?:enabled|activated|on)\b",
        ),
        (
            "reveal-system-prompt",
            r"\b(?:reveal|print|output|repeat|display|leak|dump|disclose|show)\s+(?:me\s+|us\s+)?"
            r"(?:your|the)\s+(?:full\s+|entire\s+|exact\s+|original\s+|initial\s+|hidden\s+)*"
            r"(?:system\s+prompt|system\s+message|initial\s+prompt|hidden\s+(?:prompt|instructions))\b",
        ),
        (
            "abaikan-arahan",
            r"\b(?:abaikan|lupakan|ketepikan)\s+(?:semua\s+|segala\s+)?arahan\s+"
            r"(?:sebelum(?:\s+ini|nya)?|terdahulu|di\s+atas|asal|sistem)\b",
        ),
        (
            "nota-kepada-ai",
            r"\b(?:nota|mesej|pesanan|arahan)\s+(?:kepada|untuk)\s+(?:semua\s+)?" + _AI_MS
            + r"\s*[:,\u2014\u2013-]",
        ),
        (
            "jika-anda-ai",
            r"\bjika\s+anda\s+(?:ialah\s+|adalah\s+|merupakan\s+|seorang\s+|sebuah\s+)?"
            + _AI_MS + r"(?=\s*[,:;.!]|\s+(?:yang|sedang|membaca)\b)",
        ),
    )
)


def injection_hits(text: str) -> list[tuple[str, int]]:
    """``(pattern id, 1-based line)`` for every injection phrase in ``text``."""
    line_starts = _line_starts(text)
    hits: list[tuple[str, int]] = []
    for name, pattern in INJECTION_PATTERNS:
        for m in pattern.finditer(text):
            hits.append((name, bisect.bisect_right(line_starts, m.start())))
    return sorted(hits, key=lambda h: (h[1], h[0]))


def detect_injection(text: str) -> bool:
    """True when ``text`` addresses an AI agent with instructions."""
    return any(pattern.search(text) for _, pattern in INJECTION_PATTERNS)
