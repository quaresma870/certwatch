# 🔒 certwatch

TLS certificate lifecycle & Certificate Transparency monitoring.

---

## ⚠️ Authorization required for `scan`

**`certwatch scan` will not run without a validated `authorization.yml`.**
`check-ct-log` queries a public, third-party CT log search service
(crt.sh) rather than the domain's own infrastructure, so it doesn't need
one. Same tamper-evident audit log design as the sibling
[voipaudit](https://github.com/quaresma870/voipaudit) and
[camara-audit](https://github.com/quaresma870/camara-audit) repos.

## Status

Early, actively developed. v0.1 covers:

- **`cert_health`** (recon tier, live scan) — certificate expiry status,
  and legacy TLS 1.0/1.1 protocol support detection (deliberately offers
  only the legacy version and checks whether the handshake completes —
  the same approach real TLS scanners like testssl.sh/sslyze use).
- **`check-ct-log`** — lists every Certificate Transparency log entry for
  a domain via crt.sh's real, public API, useful for spotting
  certificates issued for your domain that you didn't request.

Tested against a real mock TLS server — including a genuinely expired
certificate and a genuinely legacy-protocol-permissive server, not
simulated or assumed.

**A real, environment-specific finding worth knowing about:** modern
OpenSSL 3.x builds refuse to negotiate TLS < 1.2 by default (SECLEVEL
policy) regardless of what a client requests — `check_legacy_protocol_support`
works around this with an explicit `SECLEVEL=0` cipher-string override,
confirmed necessary by reproducing a real false-negative (a
deliberately-permissive test server being incorrectly reported as
TLS-1.2-only) before adding the fix. See `core/tls_inspect.py`.

See [ROADMAP.md](ROADMAP.md) for what's planned next.

## Installation

```bash
git clone https://github.com/quaresma870/certwatch.git
cd certwatch
pip install .
```

## Quickstart

```bash
certwatch init
# fill in authorization.yml, get sign-off, then:
certwatch validate-scope

certwatch scan example.com
certwatch scan internal.example.com:8443 --insecure  # self-signed/internal CA

# No authorization.yml needed for this one:
certwatch check-ct-log example.com
```

## Project structure

```
certwatch/
├── certwatch/
│   ├── cli.py                    # init, validate-scope, scan, check-ct-log
│   ├── core/
│   │   ├── authorization.py / engagement.py / audit_log.py / rate_limit.py
│   │   ├── tls_inspect.py        # certificate details + legacy protocol probing
│   │   ├── ct_log.py             # crt.sh Certificate Transparency queries
│   │   └── models.py
│   ├── plugins/
│   │   ├── base.py
│   │   └── cert_health.py
│   └── reports/terminal.py
├── tests/
│   ├── fixtures/mock_server/server.py   # a real TLS server, for tests only
│   └── test_certwatch.py
└── .github/workflows/ci.yml
```

## CI

Builds the real wheel, installs it in a clean venv, and runs every
documented command against a real mock TLS server — the same "build it,
run it for real" method used throughout this portfolio.

---

## License

MIT — see [LICENSE](LICENSE).
