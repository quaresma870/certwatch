"""
Certificate health check — expiry status and legacy TLS protocol support.

Deliberately recon-tier: every check here is a normal (or deliberately
weaker-offered, for the legacy-protocol probe) TLS handshake, the same
risk level as visiting the site in a browser — no exploitation, no
credential guessing.
"""

from __future__ import annotations

from typing import Any

from certwatch.core.models import Finding, FindingCategory, Severity
from certwatch.core.tls_inspect import (
    CertConnectionError,
    check_legacy_protocol_support,
    get_certificate_info,
)
from certwatch.plugins.base import BasePlugin

_EXPIRY_WARNING_DAYS = 30


class CertHealthModule(BasePlugin):
    name = "cert_health"
    category = "recon"

    def __init__(self, engagement, timeout: float = 10.0, verify: bool = True, check_legacy: bool = True):
        super().__init__(engagement)
        self.timeout = timeout
        self.verify = verify
        self.check_legacy = check_legacy

    def scan(self, target: str, **kwargs: Any) -> list[Finding]:
        host, port = _split_host_port(target)
        self.engagement.authorize_action(self.name, host, "tls_cert_probe", category=self.category)

        findings: list[Finding] = []
        try:
            info = get_certificate_info(host, port, timeout=self.timeout, verify=self.verify)
        except CertConnectionError as exc:
            return [Finding(
                module=self.name,
                title="Could not establish a TLS connection",
                severity=Severity.HIGH if self.verify else Severity.INFO,
                category=FindingCategory.RECON,
                target=target,
                description=str(exc),
                remediation="If this is a certificate trust issue (verify=True default), confirm "
                             "whether that's expected (internal CA / self-signed target -> rerun "
                             "with --insecure) or a real problem with the deployed certificate chain."
                             if self.verify else "",
            )]

        findings.extend(self._expiry_findings(target, host, port, info))

        if self.check_legacy:
            findings.extend(self._legacy_protocol_findings(target, host, port))

        return findings

    def _expiry_findings(self, target: str, host: str, port: int, info) -> list[Finding]:
        if info.is_expired:
            return [Finding(
                module=self.name,
                title="Certificate has expired",
                severity=Severity.CRITICAL,
                category=FindingCategory.RECON,
                target=target,
                description=f"{host}:{port}'s certificate (subject: {info.subject}) expired "
                             f"{-info.days_until_expiry} day(s) ago ({info.not_after.isoformat()}).",
                evidence=f"not_after={info.not_after.isoformat()}",
                remediation="Renew the certificate. An expired certificate doesn't stop traffic "
                             "for every client — some silently accept it, meaning nobody may have "
                             "noticed yet.",
            )]
        if info.days_until_expiry <= _EXPIRY_WARNING_DAYS:
            return [Finding(
                module=self.name,
                title="Certificate expiring soon",
                severity=Severity.MEDIUM,
                category=FindingCategory.RECON,
                target=target,
                description=f"{host}:{port}'s certificate expires in {info.days_until_expiry} "
                             f"day(s) ({info.not_after.isoformat()}).",
                evidence=f"not_after={info.not_after.isoformat()}",
            )]
        return [Finding(
            module=self.name,
            title="Certificate validity OK",
            severity=Severity.INFO,
            category=FindingCategory.RECON,
            target=target,
            description=f"{host}:{port}'s certificate is valid for {info.days_until_expiry} "
                         f"more day(s) (subject: {info.subject}, {info.negotiated_protocol}).",
        )]

    def _legacy_protocol_findings(self, target: str, host: str, port: int) -> list[Finding]:
        results = check_legacy_protocol_support(host, port, timeout=self.timeout)
        supported = [name for name, is_supported in results.items() if is_supported]
        if supported:
            return [Finding(
                module=self.name,
                title=f"Legacy TLS protocol(s) still accepted: {', '.join(supported)}",
                severity=Severity.HIGH,
                category=FindingCategory.RECON,
                target=target,
                description=f"{host}:{port} completed a handshake using {', '.join(supported)} — "
                             f"both are formally deprecated (RFC 8996, March 2021). A server "
                             f"accepting them is running a meaningfully weaker configuration than "
                             f"the current baseline (TLS 1.2 minimum, TLS 1.3 preferred).",
                evidence=str(results),
                remediation="Disable TLS 1.0/1.1 support in the server's TLS configuration, "
                             "leaving only TLS 1.2+.",
            )]
        return [Finding(
            module=self.name,
            title="No legacy TLS protocol support detected",
            severity=Severity.INFO,
            category=FindingCategory.RECON,
            target=target,
            description=f"{host}:{port} did not accept a handshake offering only TLS 1.0 or 1.1.",
        )]


def _split_host_port(target: str) -> tuple[str, int]:
    t = target.strip()
    for scheme in ("https://", "http://"):
        if t.startswith(scheme):
            t = t[len(scheme):]
            break
    t = t.split("/", 1)[0]
    if ":" in t:
        host, _, port_str = t.rpartition(":")
        if port_str.isdigit():
            return host, int(port_str)
    return t, 443
