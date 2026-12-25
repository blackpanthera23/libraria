"""Folder sprawl and the draft profile: what is proposed for a merge, and how it is labelled."""
from __future__ import annotations

from pathlib import Path

from libraria import audit as audit_mod

SHARED = "claude agent workflow prompt template pipeline automation dashboard"


def _write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _note(title: str, type_: str, body: str) -> str:
    return (
        "---\n"
        f'title: "{title}"\n'
        "source: self\n"
        "date: 2026-11-20\n"
        f"type: {type_}\n"
        "tags: [note, idea]\n"
        "lang: en\n"
        "status: active\n"
        'summary: "One short English summary."\n'
        "---\n" + body
    )


def test_type_folders_sharing_vocabulary_are_not_merged(tmp_path: Path) -> None:
    # research, projects and content are seed taxonomy types, and every note in
    # each folder already carries that type. Shared words must not merge them.
    vault = tmp_path / "vault"
    sizes = {"research": 3, "projects": 5, "content": 4}
    for folder, n in sizes.items():
        for i in range(n):
            _write(vault, f"{folder}/{folder}-{i}.md", _note(f"{folder} {i}", folder, f"{SHARED}\n"))
    report = audit_mod.audit(vault)

    sprawl = report["folder_sprawl"]
    merged = {f["path"] for c in sprawl["clusters"] for f in c["folders"] if not f.get("keeps_type")}
    assert merged.isdisjoint(sizes), sprawl["clusters"]
    kept = {f["path"] for c in sprawl["kept_apart"] for f in c["folders"]}
    assert set(sizes) <= kept

    folder_map = report["draft_profile"]["folder_map"]
    for folder in sizes:
        assert folder_map.get(folder, folder) == folder


def test_untyped_folder_still_merges_next_to_a_type_folder(tmp_path: Path) -> None:
    # A folder that is not a taxonomy type is still proposed for the merge.
    vault = tmp_path / "vault"
    for i in range(4):
        _write(vault, f"research/r-{i}.md", _note(f"r {i}", "research", f"{SHARED}\n"))
        _write(vault, f"ai-radar/a-{i}.md", _note(f"a {i}", "research", f"{SHARED}\n"))
    report = audit_mod.audit(vault)

    assert report["draft_profile"]["folder_map"].get("ai-radar") == "research"
    assert report["draft_profile"]["folder_map"].get("research") == "research"


def test_name_group_label_is_the_written_word_not_the_stem(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    for folder in ("campaign-analysis", "rea-analysis", "revops", "team-revops",
                   "alpha", "bravo", "charlie", "delta", "echo", "foxtrot"):
        _write(vault, f"{folder}/one.md", _note(folder, "notes", f"{folder} body\n"))
    report = audit_mod.audit(vault)

    words = {g["word"] for g in report["folder_sprawl"]["name_groups"]}
    assert {"analysis", "revops"} <= words
    assert not words & {"analysi", "revop"}
    labels = {c["suggested_type"] for c in report["folder_sprawl"]["clusters"]}
    assert not labels & {"analysi", "revop"}
    assert "analysi" not in report["draft_profile"]["folder_map"].values()
