"""Tests for URL normalization and duplicate grouping."""
from __future__ import annotations

from pathlib import Path

import pytest

from libraria import audit as audit_mod
from libraria.urlnorm import duplicate_key, normalize

VIDEO = "https://youtube.com/watch?v=dQw4w9WgXcQ"


@pytest.mark.parametrize("a, b", [
    ("https://www.instagram.com/p/abc/?utm_source=x", "https://instagram.com/p/abc"),
    ("http://example.com/a", "https://example.com/a"),
    ("http://www.example.com:80/a/", "example.com/a"),
])
def test_same_page_shares_a_key(a: str, b: str) -> None:
    assert duplicate_key(a) == duplicate_key(b)


@pytest.mark.parametrize("url", [
    "https://youtu.be/dQw4w9WgXcQ?si=share",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s",
    "http://m.youtube.com/watch?list=PL1&v=dQw4w9WgXcQ",
    "https://youtube.com/shorts/dQw4w9WgXcQ",
    "https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ",
])
def test_youtube_forms_share_a_key(url: str) -> None:
    assert duplicate_key(url) == VIDEO


@pytest.mark.parametrize("a, b", [
    ("https://example.com/a", "https://example.com/b"),
    ("https://example.com/a?id=1", "https://example.com/a?id=2"),
    ("https://blog.example.com/a", "https://example.com/a"),
    ("http://example.com:8080/a", "https://example.com:8080/a"),
    ("https://www.com/a", "https://com/a"),
    ("https://youtu.be/dQw4w9WgXcQ", "https://youtu.be/dqw4w9wgxcq"),
    ("https://youtube.com/embed/videoseries?list=PL1", "https://youtube.com/embed/videoseries?list=PL2"),
    ("https://youtube.com/@one", "https://youtube.com/@two"),
])
def test_different_pages_keep_different_keys(a: str, b: str) -> None:
    assert duplicate_key(a) != duplicate_key(b)


@pytest.mark.parametrize("url", ["self", "", "mailto:a@example.com", VIDEO, "http://[bad/a"])
def test_duplicate_key_is_idempotent(url: str) -> None:
    assert duplicate_key(duplicate_key(url)) == duplicate_key(url)


def test_normalize_stays_strict() -> None:
    """The manifest joins on ``normalize``, so it must not merge these."""
    assert normalize("http://www.example.com/a") == "http://www.example.com/a"


def test_audit_groups_url_variants(tmp_path: Path) -> None:
    (tmp_path / "a.md").write_text("https://www.instagram.com/p/abc/?utm_source=x\n", encoding="utf-8")
    (tmp_path / "b.md").write_text("http://instagram.com/p/abc\n", encoding="utf-8")
    (tmp_path / "c.md").write_text("https://instagram.com/p/other\n", encoding="utf-8")
    dup = audit_mod.audit(tmp_path)["duplicates"]
    assert dup["duplicate_url_group_count"] == 1
    group = dup["duplicate_url_groups"][0]
    assert {o["path"] for o in group["occurrences"]} == {"a.md", "b.md"}
    assert group["distinct_spellings"] == 2
    assert dup["external_urls"]["unique_normalized"] == 3
