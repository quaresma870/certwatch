# Roadmap

## Shipped

### v0.1.0
- Authorization/scope model, hash-chained tamper-evident audit log
  (adapted from the sibling voipaudit/camara-audit repos).
- `cert_health` (recon) — certificate expiry, legacy TLS 1.0/1.1
  protocol support detection (with a real, necessary SECLEVEL=0
  workaround for modern OpenSSL 3.x builds — see README).
- `check-ct-log` — Certificate Transparency log listing via crt.sh, no
  authorization.yml needed (queries a third-party service, not the
  domain's own infrastructure).
- CI: builds the real wheel, installs it in a clean venv, runs every
  documented command against a real mock TLS server.

## Next

### Unauthorized-issuance detection
`check-ct-log` currently just lists entries — the natural next step is
comparing the issuer list against an allow-list the user configures (the
CAs they actually use) and flagging any entry from an unexpected issuer,
which is the actual "was a certificate for my domain issued without my
knowledge" question this data can answer, not just raw listing.

### Weak cipher suite detection
`cert_health` currently reports the negotiated protocol version and
checks for legacy protocol support, but doesn't yet probe for weak
*cipher* support specifically (RC4, 3DES, NULL ciphers, export-grade) the
way it does for protocol versions — same SECLEVEL-override technique
would likely be needed here too.

### Multi-domain batch scanning + persistence
A `--file domains.txt` bulk-scan mode and a `--db` flag to persist
results over time (matching the sibling repos' SQLite-history pattern),
so certificate expiry trends and CT log changes can be tracked across
scheduled runs, not just single point-in-time snapshots.

### Scheduled monitoring + alerting
A `schedule` command (cron-style) with webhook alerting on new findings
— particularly valuable for the CT log monitoring use case, where the
whole point is noticing a NEW, unexpected certificate shortly after it's
issued, not just when someone happens to run a manual check.
