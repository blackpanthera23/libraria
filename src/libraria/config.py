"""Resolve the Library root and the paths derived from it.

This module only computes paths. It never creates, reads or writes anything
on disk.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ENV_LIBRARY = "LIBRARIA_LIBRARY"
ENV_VAR_DIR = "LIBRARIA_VAR_DIR"
ENV_BACKUP_ROOT = "LIBRARIA_BACKUP_ROOT"

# src/libraria/config.py -> package root holds seed/_system for installed wheels.
REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_VAR_DIR = REPO_ROOT / "var"

SYSTEM_DIRNAME = "_system"
INDEX_DIRNAME = "_index"


class ConfigError(Exception):
    """Raised when the configuration cannot be resolved safely."""


@dataclass(frozen=True)
class Config:
    library_root: Path
    system_dir: Path
    index_dir: Path
    var_dir: Path
    backup_root: Path


def _resolve(path: str | os.PathLike[str]) -> Path:
    # strict=False: never requires the path to exist, never creates it.
    return Path(path).expanduser().resolve(strict=False)


def resolve_library_root(cli_value: str | os.PathLike[str] | None = None) -> Path:
    """Return the resolved Library root; defaults to the current directory."""
    if cli_value:
        return _resolve(cli_value)
    if os.environ.get(ENV_LIBRARY):
        return _resolve(os.environ[ENV_LIBRARY])
    return Path.cwd().resolve()


def load_config(cli_library: str | os.PathLike[str] | None = None) -> Config:
    """Build a Config. Computes paths only; touches nothing on disk."""
    root = resolve_library_root(cli_library)
    var_dir = _resolve(os.environ[ENV_VAR_DIR]) if os.environ.get(ENV_VAR_DIR) else DEFAULT_VAR_DIR
    backup_root = (_resolve(os.environ[ENV_BACKUP_ROOT])
                   if os.environ.get(ENV_BACKUP_ROOT) else root / ".libraria-backups")
    return Config(library_root=root, system_dir=root / SYSTEM_DIRNAME,
                  index_dir=root / INDEX_DIRNAME, var_dir=var_dir, backup_root=backup_root)
