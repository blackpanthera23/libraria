"""`libraria` command-line entry point."""
from __future__ import annotations

import argparse
import sys
from typing import Sequence

from . import __version__, audit
from .config import load_config


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="libraria",
        description="Read-only audit for Markdown reference libraries.",
    )
    parser.add_argument("--version", action="version", version=f"libraria {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    ap = sub.add_parser(
        "audit",
        help="read-only audit of a Markdown library: folder sprawl, frontmatter, duplicate URLs, "
             "broken links, secrets (values never shown), hidden instructions, stale indexes, "
             "tool configs and a draft profile; never writes inside the audited folder",
    )
    audit.add_arguments(ap)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "audit":
        parser.print_help(sys.stderr)
        return 2
    cfg = load_config(args.path)
    args.create_only = False
    return int(audit.run(args, cfg) or 0)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
