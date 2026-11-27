"""Stable adapter contract (schema version 1).

Idol Store must be able to rely on this exact shape forever; breaking
changes require a new schema version.

Wrapper = adapter metadata + the engine's standard scan report, unchanged.
The wrapper never mutates engine fields and never reinterprets statuses.
"""

from __future__ import annotations

from typing import Any

SCHEMA_VERSION = 1
ADAPTER_NAME = "idol-store-security"

#: Target kinds the adapter accepts (documented in README).
TARGET_KINDS = ("file", "github-release", "github-repo")

#: Exit codes: 0 completed, 3 incomplete/cancelled, 1 failed, 2 usage.
EXIT_COMPLETED = 0
EXIT_INCOMPLETE = 3
EXIT_FAILED = 1
EXIT_USAGE = 2


def wrap_report(engine_report: dict[str, Any], target: dict[str, Any]) -> dict[str, Any]:
    """Wrap an engine report in the adapter contract (engine report is
    embedded verbatim under ``scan``). All target metadata is preserved."""
    target_out = dict(target)
    target_out.setdefault("kind", "")
    target_out.setdefault("reference", "")
    target_out.setdefault("resolved_url", None)
    target_out.setdefault("downloaded_file", None)
    return {
        "adapter_schema_version": SCHEMA_VERSION,
        "adapter": ADAPTER_NAME,
        "target": target_out,
        "scan": engine_report,
    }


def exit_code_for(report: dict[str, Any]) -> int:
    """Map the scan status to the documented exit codes."""
    status = report.get("scan", {}).get("status")
    if status == "COMPLETED":
        return EXIT_COMPLETED
    if status in ("SCAN_INCOMPLETE", "CANCELLED"):
        return EXIT_INCOMPLETE
    return EXIT_FAILED


def error_response(target: dict[str, Any], code: str, message: str) -> dict[str, Any]:
    """A structured failure that is NOT a scan report (e.g. download failed
    before scanning). Status/scan fields stay absent — never fabricated."""
    return {
        "adapter_schema_version": SCHEMA_VERSION,
        "adapter": ADAPTER_NAME,
        "target": {
            "kind": target["kind"],
            "reference": target.get("reference", ""),
            "resolved_url": target.get("resolved_url"),
            "downloaded_file": None,
        },
        "scan": None,
        "error": {"code": code, "message": message},
    }
