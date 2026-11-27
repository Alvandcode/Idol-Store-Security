# PROJECT STATUS

- **Project:** Idol-Store-Security (adapter)
- **Version:** 0.1.0
- **Phase:** 7 — Idol Store Integration (core scope complete)
- **License:** GPL-3.0
- **Depends on:** ALVAND-Security-Engine (pip package `alvand-engine`)

## Completed

- Adapter contract schema v1 (stable wrapper + verbatim engine report)
- Targets: local file, GitHub release asset (auto-pick APK/ZIP or by name),
  GitHub repository snapshot (tarball)
- Downloads: streamed, size-capped (500 MiB default), never extracted/executed
- Structured error responses (download_failed / size_limit_exceeded) with
  `scan: null` — no fabricated reports
- CLI `alvand-store-scan` with documented exit codes
- Tests: 12 (network-free, mocked GitHub)

## Not implemented (honest)

- APK deep analysis (engine-side Phase 4 group 2: Androguard)
- Dependency/source deep analysis on repo snapshots (Semgrep/OSV pending)
- Real-network integration tests (mocked only so far)

## Last successful tests

- `python -m pytest` — 12 passed

## Next step

Wire Idol Store (Kotlin app) to call this adapter; then engine Phase 4
group 2 to add APK deep analysis behind the same contract.
