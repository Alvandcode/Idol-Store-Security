"""CLI: ``alvand-store-scan`` — the stable command interface for Idol Store.

Usage:
    alvand-store-scan file <path> [--db PATH]
    alvand-store-scan github-release <owner/repo> [--asset NAME] [--db PATH]
    alvand-store-scan github-repo <owner/repo> [--ref REF] [--db PATH]

Output: one JSON document (adapter contract, schema version 1).
Exit codes: 0 completed · 3 incomplete/cancelled · 1 failed · 2 usage.
"""

from __future__ import annotations

import argparse
import json
import sys

from alvand_engine.config import Config

from . import targets
from .contract import (
    EXIT_FAILED,
    EXIT_INCOMPLETE,
    EXIT_USAGE,
    TARGET_KINDS,
    exit_code_for,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="alvand-store-scan",
        description="Idol Store adapter for the ALVAND Security Engine",
    )
    sub = parser.add_subparsers(dest="kind", required=True)

    p_file = sub.add_parser("file", help="scan a local file")
    p_file.add_argument("reference", help="path of the file to scan")
    p_file.add_argument("--db", default=None, help="local intelligence database")
    p_file.set_defaults(handler=lambda a: targets.scan_file(a.reference, Config(db_path=a.db)))

    p_rel = sub.add_parser("github-release", help="scan a GitHub release asset")
    p_rel.add_argument("reference", help="owner/repo")
    p_rel.add_argument("--asset", default=None, help="exact asset file name")
    p_rel.add_argument("--db", default=None, help="local intelligence database")
    p_rel.set_defaults(
        handler=lambda a: targets.scan_github_release(
            a.reference, Config(db_path=a.db), asset_name=a.asset
        )
    )

    p_repo = sub.add_parser("github-repo", help="scan a repository snapshot")
    p_repo.add_argument("reference", help="owner/repo")
    p_repo.add_argument("--ref", default=None, help="git ref (default HEAD)")
    p_repo.add_argument("--db", default=None, help="local intelligence database")
    p_repo.set_defaults(
        handler=lambda a: targets.scan_github_repo(
            a.reference, Config(db_path=a.db), ref=a.ref
        )
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.kind not in TARGET_KINDS:
        return EXIT_USAGE
    try:
        result = args.handler(args)
    except Exception as exc:  # noqa: BLE001 — adapter must always answer JSON
        from .contract import error_response

        result = error_response(
            {"kind": args.kind, "reference": str(getattr(args, "reference", ""))},
            "adapter_error",
            str(exc)[:300],
        )
    print(json.dumps(result, indent=2))
    return exit_code_for(result)
