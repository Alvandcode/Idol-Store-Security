"""Target resolution: turn a store reference into a downloaded file + scan.

IMPORTANT honesty rule (from the engine's project contract): scanning a
repository's SOURCE does not verify that a published BINARY was built from
that source. The adapter records exactly what was scanned in the wrapper's
``target`` block — Idol Store must show that information.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from alvand_engine.config import Config
from alvand_engine.scanner import Scanner

from . import downloader
from .contract import error_response, wrap_report


def scan_file(reference: str, config: Config) -> dict:
    """Scan a local file path directly (no download)."""
    target = {"kind": "file", "reference": reference}
    report = Scanner(config).scan(reference)
    target["downloaded_file"] = str(Path(reference).resolve())
    return wrap_report(report, target)


def scan_github_release(
    reference: str,
    config: Config,
    *,
    asset_name: str | None = None,
    limits: downloader.DownloadLimits | None = None,
    work_dir: Path | None = None,
) -> dict:
    """Download a release asset (default: first APK/ZIP) and scan it."""
    target: dict = {"kind": "github-release", "reference": reference}
    limits = limits or downloader.DownloadLimits()
    try:
        release = downloader.latest_release(reference)
        asset = downloader.pick_asset(release, asset_name)
        url = asset["browser_download_url"]
        target["resolved_url"] = url
        target["release_tag"] = release.get("tag_name", "")
        target["asset_name"] = asset.get("name", "")
        tmp = work_dir or Path(tempfile.mkdtemp(prefix="alvand-idol-"))
        path, sha, size = downloader.fetch_to_file(url, tmp, limits)
        target["downloaded_file"] = str(path)
        target["sha256"] = sha
        target["size_bytes"] = size
    except downloader.SizeLimitExceeded as exc:
        return error_response(target, "size_limit_exceeded", str(exc))
    except downloader.DownloadError as exc:
        return error_response(target, "download_failed", str(exc))

    report = Scanner(config).scan(path)
    return wrap_report(report, target)


def scan_github_repo(
    reference: str,
    config: Config,
    *,
    ref: str | None = None,
    limits: downloader.DownloadLimits | None = None,
    work_dir: Path | None = None,
) -> dict:
    """Download a repository snapshot (tarball) and scan the archive.

    This analyzes SOURCE CODE SNAPSHOT content only; it does not and cannot
    verify release binaries built elsewhere.
    """
    target: dict = {"kind": "github-repo", "reference": reference}
    limits = limits or downloader.DownloadLimits()
    try:
        url = downloader.repo_archive_url(reference, ref)
        target["resolved_url"] = url
        tmp = work_dir or Path(tempfile.mkdtemp(prefix="alvand-idol-"))
        path, sha, size = downloader.fetch_to_file(url, tmp, limits)
        target["downloaded_file"] = str(path)
        target["sha256"] = sha
        target["size_bytes"] = size
    except downloader.SizeLimitExceeded as exc:
        return error_response(target, "size_limit_exceeded", str(exc))
    except downloader.DownloadError as exc:
        return error_response(target, "download_failed", str(exc))

    report = Scanner(config).scan(path)
    return wrap_report(report, target)
