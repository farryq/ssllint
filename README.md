# ssllint

Zero-dependency local **TLS/SSL & Certificate Security Auditor** — catches Node `rejectUnauthorized: false`, Python `verify=False`, Go `InsecureSkipVerify: true`, legacy `TLSv1`/`TLSv1.1`, weak ciphers, `curl -k`, committed private keys, and `sslmode=disable` in CI.

## Quick Start

```bash
npx @farryq/ssllint --demo
npx @farryq/ssllint . --sarif > ssllint.sarif
```

## License
MIT

## CI Baseline Diffing & PR Markdown (v0.2.0)

```bash
# Snapshot existing findings once
npx @farryq/ssllint . --save-baseline .ssllint-baseline.json

# Fail PRs only on newly introduced issues + emit Markdown summary
npx @farryq/ssllint . --baseline .ssllint-baseline.json --fail-on high --markdown
```

Supports optional `.ssllintrc.json` config (`ignoreRules`, `failOn`, `baseline`).

## Inline Suppression & GitHub Action (v0.3.0)

Silence vetted exceptions right at the line of code:
```text
// ssllint-disable-next-line RULE_ID
# ssllint-disable-line
```

Write reports cleanly to disk with `--output report.sarif`, or use directly in GitHub Actions:
```yaml
- uses: farryq/ssllint@v0.3.0
  with:
    path: .
    fail-on: high
    sarif-file: ssllint.sarif
```
