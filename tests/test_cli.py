"""CLI tests (network-free)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from idol_store_security.cli import main


def test_cli_scan_local_file(sample_file: Path, intel_db, capsys):
    code = main(["file", str(sample_file), "--db", intel_db])
    assert code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["adapter_schema_version"] == 1
    assert result["scan"]["status"] == "COMPLETED"


def test_cli_scan_missing_file(sample_file: Path, intel_db, capsys):
    code = main(["file", str(sample_file.parent / "nope.bin"), "--db", intel_db])
    assert code == 1
    result = json.loads(capsys.readouterr().out)
    assert result["scan"]["status"] == "SCAN_FAILED"


def test_cli_usage_error():
    with pytest.raises(SystemExit):
        main(["unknown-kind", "x"])
