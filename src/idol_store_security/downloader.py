"""GitHub download helpers with strict, non-negotiable resource limits.

Everything downloaded is treated as untrusted data: size-capped streams,
read-only storage, no extraction, no execution. GitHub API access uses the
unauthenticated endpoints with a conservative call pattern; no tokens are
required and none are requested by default.
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path


class DownloadError(Exception):
    """Raised for any download/network failure with a safe, loggable message."""


class SizeLimitExceeded(DownloadError):
    """The resource exceeds the configured maximum size."""


_ALLOWED_GITHUB_HOSTS = frozenset({
    "api.github.com",
    "github.com",
    "codeload.github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
})


def validate_github_url(url: str, *, api_only: bool = False) -> str:
    """Reject non-GitHub destinations before a request or redirect is followed."""
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise DownloadError("malformed GitHub URL") from exc
    host = (parsed.hostname or "").lower()
    allowed = {"api.github.com"} if api_only else _ALLOWED_GITHUB_HOSTS
    if (
        parsed.scheme != "https"
        or host not in allowed
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or parsed.fragment
    ):
        raise DownloadError(f"blocked non-GitHub URL: {host or 'invalid host'}")
    return url


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Revalidate every redirect so GitHub links cannot become an SSRF vector."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_github_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _github_opener():
    return urllib.request.build_opener(_SafeGitHubRedirectHandler())


@dataclass
class DownloadLimits:
    max_size_bytes: int = 500 * 1024 * 1024  # 500 MiB
    timeout_s: int = 300
    max_redirects: int = 5


def fetch_to_file(url: str, dest_dir: Path, limits: DownloadLimits) -> tuple[Path, str, int]:
    """Stream ``url`` into ``dest_dir`` enforcing the size limit.

    Returns (path, sha256, size). Partial downloads are removed on failure —
    a truncated file must never be handed to the scanner as if complete.
    """
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = Path(url.split("?")[0]).name or "downloaded-file"
    dest = dest_dir / name

    validate_github_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": "alvand-idol-store-security"})
    try:
        with _github_opener().open(req, timeout=limits.timeout_s) as resp:
            declared = resp.headers.get("Content-Length")
            if declared and int(declared) > limits.max_size_bytes:
                raise SizeLimitExceeded(
                    f"declared size {declared} exceeds limit {limits.max_size_bytes}"
                )
            digest = hashlib.sha256()
            size = 0
            with dest.open("wb") as fh:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > limits.max_size_bytes:
                        raise SizeLimitExceeded(
                            f"download exceeded limit of {limits.max_size_bytes} bytes"
                        )
                    digest.update(chunk)
                    fh.write(chunk)
    except SizeLimitExceeded:
        dest.unlink(missing_ok=True)
        raise
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        dest.unlink(missing_ok=True)
        raise DownloadError(f"download failed for {url}: {exc}") from exc

    if size == 0:
        dest.unlink(missing_ok=True)
        raise DownloadError(f"downloaded file is empty: {url}")
    return dest, digest.hexdigest(), size


def get_json(url: str, timeout_s: int = 30) -> dict:
    """GET a JSON document (GitHub API). Raises DownloadError on failure."""
    validate_github_url(url, api_only=True)
    req = urllib.request.Request(
        url, headers={"User-Agent": "alvand-idol-store-security", "Accept": "application/vnd.github+json"}
    )
    try:
        with _github_opener().open(req, timeout=timeout_s) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, json.JSONDecodeError, TimeoutError) as exc:
        raise DownloadError(f"request failed for {url}: {exc}") from exc


def latest_release(owner_repo: str) -> dict:
    """Latest stable (non-prerelease, non-draft) release of a repository."""
    releases = get_json(f"https://api.github.com/repos/{owner_repo}/releases")
    if not isinstance(releases, list):
        raise DownloadError(f"unexpected releases response for {owner_repo}")
    for release in releases:  # GitHub returns newest first
        if release.get("draft") or release.get("prerelease"):
            continue
        return release
    raise DownloadError(f"no stable release found for {owner_repo}")


def pick_asset(release: dict, asset_name: str | None = None) -> dict:
    """Pick a release asset: by exact name, else the first APK/ZIP."""
    assets = release.get("assets") or []
    if asset_name:
        for asset in assets:
            if asset.get("name") == asset_name:
                return asset
        raise DownloadError(f"asset {asset_name!r} not found in release {release.get('tag_name')!r}")
    for asset in assets:
        name = (asset.get("name") or "").lower()
        if name.endswith((".apk", ".zip")):
            return asset
    raise DownloadError(
        f"no APK/ZIP asset in release {release.get('tag_name')!r}; "
        "pass an explicit --asset name to scan another file"
    )


def repo_archive_url(owner_repo: str, ref: str | None = None) -> str:
    """codeload tarball URL for a repository snapshot."""
    base = f"https://codeload.github.com/{owner_repo}/tar.gz"
    return f"{base}/{ref}" if ref else f"{base}/HEAD"
