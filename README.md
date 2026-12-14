# ssllint

Zero-dependency local **TLS/SSL & Certificate Security Auditor** — catches Node `rejectUnauthorized: false`, Python `verify=False`, Go `InsecureSkipVerify: true`, legacy `TLSv1`/`TLSv1.1`, weak ciphers, `curl -k`, committed private keys, and `sslmode=disable` in CI.

## Quick Start

```bash
npx @farryq/ssllint --demo
npx @farryq/ssllint . --sarif > ssllint.sarif
```

## License
MIT
