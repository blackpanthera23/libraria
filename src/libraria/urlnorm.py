"""Canonical URL form for duplicate detection (Requirements 1.7, 6.4).

``normalize`` maps every spelling of the same source to one string, so the
Intake_CLI can spot a duplicate and the Link_Checker can key its status file
by URL. The rules for ``http``/``https`` URLs:

* lowercase the scheme and host, and strip a trailing dot from the host;
* drop userinfo (``user:pass@``), the fragment and a default port
  (80 for http, 443 for https);
* remove tracking query parameters (``utm_*`` plus ``TRACKING_PARAMS``), then
  sort the remaining parameters; their raw text is kept as-is;
* remove trailing slashes from a non-root path; an empty path becomes ``/``.

A scheme-less input that starts with a host name (``github.com/x/y``,
``www.instagram.com/p/...``, ``//cdn.example.com/a``) is treated as https.
``self`` and anything that is not recognisably an http(s) URL pass through
with only surrounding whitespace removed (and a lowercased scheme, if any).

``normalize`` is idempotent: ``normalize(normalize(u)) == normalize(u)``.

``duplicate_key`` is looser and only for grouping likely duplicates in a
report: it also ignores ``http`` vs ``https``, a leading ``www.`` and the
different link forms of one YouTube video. Those can in theory be different
pages, so it is never used as a stored key.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qs, unquote_plus, urlsplit

SELF = "self"

#: Exact query-parameter names (compared lowercased) that only track the
#: click or the sharer and never change which page is served. Any name that
#: starts with one of ``TRACKING_PREFIXES`` is also dropped.
TRACKING_PARAMS: frozenset[str] = frozenset(
    {
        # ad-platform click ids
        "fbclid",
        "gclid",
        "gclsrc",
        "dclid",
        "gbraid",
        "wbraid",
        "msclkid",
        "yclid",
        "twclid",
        "ttclid",
        "li_fat_id",
        "rb_clickid",
        "s_cid",
        # share-sheet ids (Instagram, Threads, YouTube, Spotify)
        "igsh",
        "igshid",
        "si",
        # email and analytics
        "mc_cid",
        "mc_eid",
        "_ga",
        "_gl",
        "_hsenc",
        "_hsmi",
        "mkt_tok",
        "oly_anon_id",
        "oly_enc_id",
        "vero_id",
        "ref_src",
    }
)
TRACKING_PREFIXES: tuple[str, ...] = ("utm_", "hsa_")

_DEFAULT_PORTS = {"http": "80", "https": "443"}

_HTTP_RE = re.compile(r"^https?://", re.IGNORECASE)
# A bare host name at the start of a scheme-less string: at least one dotted
# label followed by an alphabetic TLD (or ``localhost``), an optional port,
# then the end or a path/query/fragment delimiter.
_BARE_HOST_RE = re.compile(
    r"^(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}|localhost)\.?"
    r"(?::\d*)?(?:[/?#]|$)",
    re.IGNORECASE,
)
_OTHER_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.-]*):", re.IGNORECASE)

_YOUTUBE_HOSTS = frozenset(
    {"youtube.com", "m.youtube.com", "music.youtube.com", "youtube-nocookie.com"}
)
_YOUTUBE_ID_RE = re.compile(r"[A-Za-z0-9_-]{11}")
_YOUTUBE_PATH_RE = re.compile(r"/(?:embed|live|shorts|v)/([^/]+)")
# Embed endpoints that happen to have the length of a video id.
_YOUTUBE_NOT_IDS = frozenset({"videoseries", "live_stream"})


def is_tracking_param(name: str) -> bool:
    """True when a query-parameter name is a tracking parameter."""
    key = unquote_plus(name).lower()
    return key in TRACKING_PARAMS or key.startswith(TRACKING_PREFIXES)


def normalize(url: str) -> str:
    """Return the canonical form of ``url`` (see module docstring)."""
    text = url.strip()
    if text == SELF or not text:
        return text
    if text.startswith("//"):
        text = "https:" + text
    elif not _HTTP_RE.match(text) and _BARE_HOST_RE.match(text):
        text = "https://" + text
    if _HTTP_RE.match(text):
        result = _normalize_http(text)
        # Dropping a query or trailing slash can expose trailing whitespace
        # ("http://a.com/x /?utm_x=1"); go again so the result is a fixed
        # point. Terminates because the string gets strictly shorter.
        if result != result.rstrip():
            return normalize(result)
        return result
    scheme = _OTHER_SCHEME_RE.match(text)
    if scheme:
        return scheme.group(1).lower() + text[scheme.end(1):]
    return text


def duplicate_key(url: str) -> str:
    """Return a key that likely-duplicate URLs share (see module docstring)."""
    norm = normalize(url)
    if not _HTTP_RE.match(norm):
        return norm
    try:
        parts = urlsplit(norm)
    except ValueError:
        return norm
    host = parts.netloc
    if host.startswith("www.") and "." in host[4:]:
        host = host[4:]
    video = _youtube_id(host, parts.path, parts.query)
    if video:
        return f"https://youtube.com/watch?v={video}"
    # With an explicit port, http and https are different services.
    has_port = re.search(r":\d+$", host) is not None
    scheme = parts.scheme if has_port else "https"
    return f"{scheme}://{host}{parts.path}" + (f"?{parts.query}" if parts.query else "")


def _youtube_id(host: str, path: str, query: str) -> str | None:
    """The video id of a YouTube link; None for channels, playlists and the rest."""
    if host == "youtu.be":
        candidate = path[1:]
    elif host not in _YOUTUBE_HOSTS:
        return None
    elif path == "/watch":
        candidate = parse_qs(query).get("v", [""])[0]
    else:
        m = _YOUTUBE_PATH_RE.fullmatch(path)
        candidate = m.group(1) if m else ""
    if candidate in _YOUTUBE_NOT_IDS or not _YOUTUBE_ID_RE.fullmatch(candidate):
        return None
    return candidate


def _normalize_http(text: str) -> str:
    try:
        parts = urlsplit(text)
    except ValueError:  # e.g. an unbalanced IPv6 bracket
        return text
    scheme = parts.scheme.lower()
    netloc = _normalize_netloc(parts.netloc, scheme)
    path = parts.path.rstrip("/") or "/"
    query = _normalize_query(parts.query)
    return f"{scheme}://{netloc}{path}" + (f"?{query}" if query else "")


def _normalize_netloc(netloc: str, scheme: str) -> str:
    hostport = netloc.rpartition("@")[2]  # drop userinfo
    if hostport.startswith("["):  # IPv6 literal
        end = hostport.find("]")
        if end == -1:
            return hostport.lower()
        host, rest = hostport[: end + 1], hostport[end + 1:]
        if rest.startswith(":"):
            port = rest[1:]
        else:
            host, port = host + rest, ""
    else:
        host, _, port = hostport.partition(":")
        host = host.rstrip(".")
    host = host.lower()
    if port.isascii() and port.isdigit():
        port = str(int(port))
    if not port or port == _DEFAULT_PORTS.get(scheme):
        return host
    return f"{host}:{port}"


def _normalize_query(query: str) -> str:
    kept = [
        piece
        for piece in query.split("&")
        if piece and not is_tracking_param(piece.partition("=")[0])
    ]
    return "&".join(sorted(kept))
