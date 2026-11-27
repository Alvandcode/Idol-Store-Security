"""Contract tests: wrapper shape, exit codes, error responses."""

from __future__ import annotations

from idol_store_security.contract import (
    error_response,
    exit_code_for,
    wrap_report,
)

ENGINE_REPORT = {
    "schema_version": 1,
    "scan_id": "abc",
    "file": {"name": "x.apk", "sha256": "a" * 64, "size": 5, "type": "zip"},
    "status": "COMPLETED",
    "classification": "NO_KNOWN_MATCH",
    "risk_score": 0,
    "confidence": "medium",
    "engines_used": [],
    "evidence": [],
    "warnings": [],
    "database_version": None,
    "started_at": "2026-01-01T00:00:00Z",
    "completed_at": "2026-01-01T00:00:01Z",
    "duration_ms": 1000,
}


def test_wrapper_embeds_engine_report_verbatim():
    wrapped = wrap_report(ENGINE_REPORT, {"kind": "file", "reference": "x.apk"})
    assert wrapped["adapter_schema_version"] == 1
    assert wrapped["adapter"] == "idol-store-security"
    assert wrapped["scan"] == ENGINE_REPORT  # unchanged object
    assert wrapped["target"]["kind"] == "file"


def test_exit_codes_map_honestly():
    for status, expected in (
        ("COMPLETED", 0),
        ("SCAN_INCOMPLETE", 3),
        ("CANCELLED", 3),
        ("SCAN_FAILED", 1),
    ):
        wrapped = {"scan": {"status": status}}
        assert exit_code_for(wrapped) == expected


def test_error_response_has_no_fabricated_scan():
    resp = error_response(
        {"kind": "github-release", "reference": "a/b", "resolved_url": None},
        "download_failed",
        "release not found",
    )
    assert resp["scan"] is None
    assert resp["error"]["code"] == "download_failed"
    assert resp["target"]["downloaded_file"] is None
