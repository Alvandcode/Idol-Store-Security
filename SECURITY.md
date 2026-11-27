# Security Policy

- Downloads are streamed with a hard size cap; truncated/partial downloads
  are deleted and never scanned as if complete.
- Downloaded files are never extracted or executed by the adapter.
- Errors are structured; the adapter never fabricates a scan result.
- The adapter performs no authentication and stores no secrets.
- Report vulnerabilities privately via GitHub Security Advisories.
