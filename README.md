# Idol-Store-Security

Adapter that integrates **Idol Store** with the [ALVAND Security Engine](https://github.com/Alvandcode/ALVAND-Security-Engine).

**A thin adapter, by design.** It never duplicates the engine: it resolves a
store target, downloads it with strict limits, and runs the engine, returning
the engine's standard JSON report inside a stable wrapper contract.

<div dir="rtl">

آداپتور اتصال Idol Store به موتور امنیتی ALVAND. هیچ منطق اسکنی را تکرار
نمی‌کند — فقط هدف را دانلود (با محدودیت سخت‌گیرانه) و به موتور می‌دهد و
گزارش JSON استاندارد موتور را در قالب پایدار برمی‌گرداند.

</div>

## Install

```bash
pip install -e "path/to/ALVAND-Security-Engine/core/python"   # engine first
pip install -e .[dev]                                          # then adapter
```

## Usage

```bash
# scan a local APK/ZIP/file
alvand-store-scan file C:\path\to\app.apk --db C:\path\intel.sqlite

# scan the latest stable GitHub release asset (first APK/ZIP found)
alvand-store-scan github-release owner/repo

# scan a specific asset by name
alvand-store-scan github-release owner/repo --asset app-universal.apk

# scan a repository source snapshot (tarball)
alvand-store-scan github-repo owner/repo --ref main
```

Output: one JSON document (adapter contract, schema version 1):

```json
{
  "adapter_schema_version": 1,
  "adapter": "idol-store-security",
  "target": {
    "kind": "github-release",
    "reference": "owner/repo",
    "resolved_url": "https://…/app-universal.apk",
    "downloaded_file": "…",
    "release_tag": "v1.2.3",
    "asset_name": "app-universal.apk",
    "sha256": "…"
  },
  "scan": { "…engine's standard report, verbatim…" }
}
```

Exit codes: `0` COMPLETED · `3` SCAN_INCOMPLETE/CANCELLED · `1` failed ·
`2` usage error.

## What Idol Store must display

- `scan.status` — distinguish COMPLETED from SCAN_INCOMPLETE/CANCELLED/FAILED
- `scan.classification`, `scan.risk_score`, `scan.confidence`
- `scan.evidence`, `scan.warnings`
- `scan.database_version` and the scan timestamp
- `target.release_tag` / `target.asset_name` / `target.sha256` — exactly what was scanned

## Honesty rules

- `NO_KNOWN_MATCH` is **not** "clean"; show the warning as-is.
- Scanning a repository's **source** does not verify a release **binary** was
  built from it — the adapter records exactly which file was scanned.
- Download failures produce `error` responses with `scan: null` — never a
  fabricated scan report.
- Downloads are size-capped (default 500 MiB), streamed, never extracted,
  never executed.
- GitHub API is unauthenticated; rate limits are respected by design
  (one release lookup + one asset download per scan).

## Status

Phase 7 scope implemented: local file, GitHub release asset, GitHub repo
snapshot. APK *deep* analysis (Androguard) is an engine-side Phase 4 group 2
item and is honestly reported as unavailable until integrated.

## License

GPL-3.0-only — see [LICENSE](LICENSE).
