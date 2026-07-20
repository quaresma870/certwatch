# Changelog

All notable changes to this project are documented here. See the
[README](README.md) for current features and usage.

### v0.1.0
- feat: **initial release** — TLS certificate lifecycle & Certificate Transparency monitoring CLI.
  Authorization/scope model and hash-chained tamper-evident audit logging adapted directly from
  the sibling voipaudit/camara-audit repos' already-audited patterns.
- feat: **`cert_health`** (recon tier) — certificate expiry status and legacy TLS 1.0/1.1 protocol
  detection. Found and fixed a real bug while building this: modern OpenSSL 3.x refuses to
  negotiate TLS < 1.2 by default regardless of client/server minimum_version settings, which would
  have silently made legacy-protocol detection always report a false negative — fixed with an
  explicit SECLEVEL=0 cipher-string override, confirmed necessary by reproducing the false negative
  against a real, deliberately-permissive test server first.
- feat: **`check-ct-log`** — Certificate Transparency log listing via crt.sh's real, public API.
  No authorization.yml needed (third-party service, not the domain's own infrastructure).
- test: 24 tests, including a real expired certificate (CRITICAL path) and a real legacy-protocol-
  permissive mock server (HIGH path), both built with the cryptography library and openssl
  directly, not mocked dates/flags.
