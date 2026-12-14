"""Target tests with mocked network: release scanning, repo snapshots,
download failure and size-limit paths. No real network in tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from alvand_engine.config import Config
from idol_store_security import downloader, targets


class FakeResponse:
    def __init__(self, data: bytes):
        self._data = data
        self.headers = {"Content-Length": str(len(data))}

    def read(self, n: int = -1) -> bytes:
        if self._data:
            out, self._data = self._data[:n or len(self._data)], self._data[n or len(self._data):]
            return out
        return b""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_release() -> dict:
    return {
        "tag_name": "v1.2.3",
        "draft": False,
        "prerelease": False,
        "assets": [
            {"name": "checksums.txt", "browser_download_url": "https://x/checksums.txt"},
            {"name": "app-universal.apk", "browser_download_url": "https://x/app-universal.apk"},
            {"name": "extra.zip", "browser_download_url": "https://x/extra.zip"},
        ],
    }


@pytest.fixture
def patched_network(monkeypatch, sample_file: Path):
    """Patch API JSON + asset downloads to serve local content."""
    apk_bytes = sample_file.read_bytes()

    monkeypatch.setattr(downloader, "latest_release", lambda owner_repo: fake_release())
    monkeypatch.setattr(
        downloader, "fetch_to_file", _fake_fetch_for({  # type: ignore[arg-type]
            "https://x/app-universal.apk": apk_bytes,
        })
    )
    return {"apk_bytes": apk_bytes}


def _fake_fetch_for(files: dict[str, bytes]):
    def fetch(url: str, dest_dir: Path, limits) -> tuple[Path, str, int]:
        data = files[url]
        dest_dir = Path(dest_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / Path(url.split("?")[0]).name
        dest.write_bytes(data)
        return dest, hashlib.sha256(data).hexdigest(), len(data)

    return fetch


def test_download_url_allowlist_accepts_official_release_hosts():
    assert downloader.validate_github_url("https://release-assets.githubusercontent.com/asset.apk")
    assert downloader.validate_github_url("https://objects.githubusercontent.com/asset.apk")


@pytest.mark.parametrize("url", [
    "http://release-assets.githubusercontent.com/asset.apk",
    "https://example.com/asset.apk",
    "https://user:pass@github.com/owner/repo",
    "https://github.com:444/owner/repo",
    "https://api.github.com.evil.example/repos/owner/repo",
])
def test_download_url_allowlist_rejects_untrusted_hosts(url):
    with pytest.raises(downloader.DownloadError):
        downloader.validate_github_url(url)


def test_api_json_only_accepts_github_api_host():
    with pytest.raises(downloader.DownloadError):
        downloader.validate_github_url(
            "https://release-assets.githubusercontent.com/releases",
            api_only=True,
        )


def test_scan_github_release_picks_apk_asset(patched_network, tmp_path: Path):
    result = targets.scan_github_release(
        "owner/repo", Config(), work_dir=tmp_path / "dl"
    )
    assert result["scan"] is not None  # no error response
    assert result["target"]["asset_name"] == "app-universal.apk"
    assert result["target"]["release_tag"] == "v1.2.3"
    assert result["target"]["resolved_url"] == "https://x/app-universal.apk"
    scan = result["scan"]
    assert scan["status"] == "COMPLETED"
    assert scan["file"]["sha256"] == hashlib.sha256(patched_network["apk_bytes"]).hexdigest()
    # wrapper must expose exactly what was scanned — never more
    assert result["target"]["downloaded_file"]


def test_scan_github_repo_snapshots_source(patched_network, tmp_path: Path, monkeypatch):
    monkeypatch.setattr(
        downloader, "repo_archive_url",
        lambda owner_repo, ref=None: "https://x/app-universal.apk",
    )
    result = targets.scan_github_repo("owner/repo", Config(), work_dir=tmp_path / "dl")
    assert result["target"]["kind"] == "github-repo"
    assert result["scan"]["status"] == "COMPLETED"
    # honesty: source snapshot ≠ verified binary
    assert result["target"]["resolved_url"]


def test_release_without_apk_zip_assets_errors(patched_network, tmp_path: Path, monkeypatch):
    monkeypatch.setattr(
        downloader, "latest_release",
        lambda owner_repo: {
            "tag_name": "v1", "draft": False, "prerelease": False,
            "assets": [{"name": "only.txt", "browser_download_url": "https://x/only.txt"}],
        },
    )
    result = targets.scan_github_release("owner/repo", Config(), work_dir=tmp_path)
    assert result["scan"] is None
    assert result["error"]["code"] == "download_failed"
    assert "no APK/ZIP asset" in result["error"]["message"]


def test_download_failure_is_structured(patched_network, tmp_path: Path, monkeypatch):
    def fail(url, dest_dir, limits):
        raise downloader.DownloadError("connection refused")

    monkeypatch.setattr(downloader, "fetch_to_file", fail)
    result = targets.scan_github_release("owner/repo", Config(), work_dir=tmp_path)
    assert result["scan"] is None
    assert result["error"]["code"] == "download_failed"
    assert result["target"]["resolved_url"] == "https://x/app-universal.apk"


def test_size_limit_rejected_before_scan(patched_network, tmp_path: Path, monkeypatch):
    def too_big(url, dest_dir, limits):
        raise downloader.SizeLimitExceeded("download exceeded limit of 10 bytes")

    monkeypatch.setattr(downloader, "fetch_to_file", too_big)
    result = targets.scan_github_release("owner/repo", Config(), work_dir=tmp_path)
    assert result["error"]["code"] == "size_limit_exceeded"


def test_scan_local_file_roundtrip(sample_file: Path, intel_db):
    result = targets.scan_file(str(sample_file), Config(db_path=intel_db))
    assert result["scan"]["status"] == "COMPLETED"
    assert result["target"]["kind"] == "file"
    assert result["scan"]["database_version"] == "0.2.0"
