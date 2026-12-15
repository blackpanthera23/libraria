"""Safe file writes for libraria.

Two write paths exist, and nothing else in libraria should write into the Library:

* ``write_generated`` replaces a Generated_File atomically. It writes the new
  bytes to ``<name>.tmp.<pid>`` in the same directory and ``os.replace``s it
  into place, so a reader never sees a half-written file and a crash leaves the
  previous version intact (Requirement 5.8). It refuses to replace any file
  that is not itself a Generated_File (Requirements 5.7, 10.9).
* ``create_new`` creates a brand-new file with ``O_CREAT | O_EXCL`` and refuses
  if anything already exists at the path.

A Generated_File is recognised by its content, never by its location:

* markdown (and any other text): the first line starts with
  ``<!-- generated: libraria``;
* JSON: the top-level value is an object with ``"generated": true``.
"""
from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

MARKDOWN_MARKER = "<!-- generated: libraria"
_MARKER_BYTES = MARKDOWN_MARKER.encode("utf-8")
_FILE_MODE = 0o644


class RefusedWrite(Exception):
    """Raised when a write would overwrite or clobber a file libraria must not touch."""

    def __init__(self, path: os.PathLike[str] | str, reason: str) -> None:
        self.path = Path(path)
        self.reason = reason
        super().__init__(f"refused to write {self.path}: {reason}")


# --------------------------------------------------------------------------- headers


def _timestamp(generated_at: datetime | str) -> str:
    if isinstance(generated_at, datetime):
        return generated_at.isoformat(timespec="seconds")
    return str(generated_at)


def generated_header(tool: str, generated_at: datetime | str) -> str:
    """Return the first line of a generated markdown file (no trailing newline)."""
    ts = _timestamp(generated_at)
    for label, value in (("tool", tool), ("generated_at", ts)):
        if not value or "\n" in value or "\r" in value or "-->" in value:
            raise ValueError(f"invalid {label} for generated header: {value!r}")
    return f"{MARKDOWN_MARKER} {tool} — do not edit by hand. generated_at: {ts} -->"


def generated_json(payload: dict[str, Any], generated_at: datetime | str | None = None) -> dict[str, Any]:
    """Return a copy of ``payload`` with ``"generated": true`` (and ``generated_at``) first."""
    head: dict[str, Any] = {"generated": True}
    if generated_at is not None:
        head["generated_at"] = _timestamp(generated_at)
    rest = {k: v for k, v in payload.items() if k not in head}
    return {**head, **rest}


def dump_generated_json(payload: dict[str, Any], generated_at: datetime | str | None = None) -> str:
    """Serialise ``payload`` as a Generated_File JSON document with stable formatting."""
    return json.dumps(generated_json(payload, generated_at), ensure_ascii=False, indent=2) + "\n"


# --------------------------------------------------------------------------- detection


def _bytes_are_generated(data: bytes) -> bool:
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if data.startswith(_MARKER_BYTES):
        return True
    if data.lstrip()[:1] == b"{":
        try:
            obj = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return False
        return isinstance(obj, dict) and obj.get("generated") is True
    return False


def is_generated(path: os.PathLike[str] | str) -> bool:
    """True when ``path`` is a regular file (not a symlink) carrying the generated header."""
    p = Path(path)
    try:
        if p.is_symlink() or not p.is_file():
            return False
        with open(p, "rb") as fh:
            head = fh.read(len(_MARKER_BYTES) + 3)
            if _bytes_are_generated(head):
                return True
            # Only a JSON object can still qualify; read the rest only then.
            if head.removeprefix(b"\xef\xbb\xbf").lstrip()[:1] != b"{":
                return False
            return _bytes_are_generated(head + fh.read())
    except OSError:
        return False


# --------------------------------------------------------------------------- writes


def _to_bytes(data: str | bytes) -> bytes:
    return data.encode("utf-8") if isinstance(data, str) else bytes(data)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]
    os.fsync(fd)


def _fsync_dir(directory: Path) -> None:
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def write_generated(
    path: os.PathLike[str] | str,
    data: str | bytes,
    create_only: bool = False,
) -> Path:
    """Atomically write a Generated_File at ``path``.

    Raises ``RefusedWrite`` when the target exists and is not a Generated_File,
    when ``create_only`` is set and the target exists at all, or when ``data``
    does not itself carry the generated header (so the result could not be
    safely regenerated later). The parent directory must already exist.
    """
    target = Path(path)
    payload = _to_bytes(data)
    if not _bytes_are_generated(payload):
        raise RefusedWrite(target, "content does not carry the generated header")

    if os.path.lexists(target):
        if create_only:
            raise RefusedWrite(target, "target exists and create-only mode is on")
        if not is_generated(target):
            raise RefusedWrite(target, "target exists and is not a generated file")

    tmp = target.with_name(f"{target.name}.tmp.{os.getpid()}")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _FILE_MODE)
    except FileExistsError as exc:
        raise RefusedWrite(tmp, "temporary file already exists") from exc

    try:
        try:
            _write_all(fd, payload)
        finally:
            os.close(fd)
        if create_only:
            # os.link fails if the target appeared since the check: no clobber race.
            try:
                os.link(tmp, target)
            except FileExistsError as exc:
                raise RefusedWrite(target, "target exists and create-only mode is on") from exc
            os.unlink(tmp)
        else:
            # Re-check right before the swap to narrow the window for a
            # hand-written file appearing at the target.
            if os.path.lexists(target) and not is_generated(target):
                raise RefusedWrite(target, "target exists and is not a generated file")
            os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    _fsync_dir(target.parent)
    return target


def create_new(path: os.PathLike[str] | str, data: str | bytes) -> Path:
    """Create a brand-new file at ``path``; refuse if anything already exists there.

    Uses ``O_CREAT | O_EXCL``, which also refuses dangling symlinks. If the
    write fails after the file was created, the partial file (which this call
    created) is removed so no half-written note is left behind.
    """
    target = Path(path)
    payload = _to_bytes(data)
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _FILE_MODE)
    except FileExistsError as exc:
        raise RefusedWrite(target, "a file already exists at this path") from exc
    try:
        try:
            _write_all(fd, payload)
        finally:
            os.close(fd)
    except BaseException:
        try:
            os.unlink(target)
        except FileNotFoundError:
            pass
        raise
    _fsync_dir(target.parent)
    return target
