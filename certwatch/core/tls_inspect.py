"""
TLS certificate and protocol inspection.

Two genuinely different checks, each requiring a different connection
strategy:

1. Certificate details (expiry, subject, issuer, SAN list) — a normal,
   secure-by-default TLS connection (ssl.create_default_context())
   already gives access to everything needed here.
2. Legacy protocol support — Python's ssl module refuses to even
   *attempt* very old protocols (SSLv2/SSLv3) by default, and modern
   defaults refuse TLS 1.0/1.1 too, so a normal connection can never
   reveal whether a server still ALSO accepts an older protocol if
   asked. Detecting that requires deliberately configuring the client
   to offer a specific (older) protocol version and seeing whether the
   server accepts it — the same general approach real TLS scanners
   (testssl.sh, sslyze) use: probe with a weaker offer, see what the
   server does with it.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass, field
from datetime import UTC, datetime


class CertConnectionError(Exception):
    """Raised when a TLS connection genuinely could not be established
    at all (DNS failure, connection refused, timeout) — distinct from
    a certificate being invalid/expired, which is itself useful
    information this tool exists to surface, not an error to hide."""


@dataclass
class CertificateInfo:
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    san_list: list[str] = field(default_factory=list)
    serial_number: str = ""
    negotiated_protocol: str = ""
    negotiated_cipher: str = ""

    @property
    def days_until_expiry(self) -> int:
        return (self.not_after - datetime.now(UTC)).days

    @property
    def is_expired(self) -> bool:
        return self.days_until_expiry < 0


def get_certificate_info(
    host: str, port: int = 443, timeout: float = 10.0, verify: bool = True,
) -> CertificateInfo:
    """Connects with a TLS client and extracts the full certificate
    chain's leaf certificate details.

    verify=True (the default) uses a normal, secure-by-default context
    — an invalid/untrusted certificate surfaces as a real
    CertConnectionError, which is itself exactly the kind of thing
    this tool exists to report for a production target, not something
    to silently work around.

    verify=False skips certificate validation — needed to reach a
    self-signed or internal-CA-issued certificate at all, matching the
    same --insecure precedent already established in the sibling
    voipaudit/camara-audit repos for exactly the same reason (a real,
    common situation for internal/staging infrastructure). This never
    changes what's reported about the certificate itself — an expired
    or otherwise-invalid cert is still reported as exactly that; it
    only changes whether an untrusted/unverifiable chain refuses the
    connection outright before any of that reporting can happen."""
    if verify:
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                der_cert = tls_sock.getpeercert(binary_form=True)
                protocol = tls_sock.version()
                cipher = tls_sock.cipher()
    except (OSError, ssl.SSLError) as exc:
        raise CertConnectionError(f"Could not establish a TLS connection to {host}:{port}: {exc}") from exc

    from cryptography import x509

    cert = x509.load_der_x509_certificate(der_cert)
    san_list = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_list = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        pass

    return CertificateInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        san_list=san_list,
        serial_number=format(cert.serial_number, "x"),
        negotiated_protocol=protocol or "",
        negotiated_cipher=cipher[0] if cipher else "",
    )


# TLS 1.0 and 1.1 are both formally deprecated (RFC 8996, March 2021)
# — a server that still accepts either when offered is running a
# meaningfully weaker configuration than the current baseline (TLS
# 1.2 minimum, TLS 1.3 preferred).
_LEGACY_PROTOCOLS = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
}


def check_legacy_protocol_support(host: str, port: int = 443, timeout: float = 10.0) -> dict[str, bool]:
    """For each legacy protocol version, deliberately configures a
    client context that offers ONLY that version (min_version ==
    max_version == the legacy version) and attempts a handshake.
    Certificate validation is disabled for this specific check — the
    question here is purely "does this server's TLS stack still speak
    this old protocol at all," independent of whether its certificate
    would separately pass validation (already covered by
    get_certificate_info).

    Sets cipher string to '...@SECLEVEL=0' — confirmed this is
    genuinely necessary, not defensive boilerplate: modern OpenSSL 3.x
    builds refuse to negotiate TLS < 1.2 by default (SECLEVEL=2 or
    higher) regardless of what minimum_version/maximum_version are set
    to in Python's ssl module, on BOTH the connecting client's side
    and (found while testing this against a real mock server built on
    the same OpenSSL) the listening server's side too. Without this
    override, this check would silently and incorrectly report every
    server as never supporting legacy protocols — including a
    deliberately-configured test server that genuinely does allow
    TLS 1.0 as its stated minimum_version, confirmed as a real,
    reproduced false-negative before adding this fix, not assumed as a
    theoretical risk."""
    results: dict[str, bool] = {}
    for name, version in _LEGACY_PROTOCOLS.items():
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = version
        context.maximum_version = version
        try:
            context.set_ciphers("DEFAULT@SECLEVEL=0")
        except ssl.SSLError:
            pass  # some builds may not support this override at all; fall through to the connection attempt regardless
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host):
                    results[name] = True
        except (OSError, ssl.SSLError):
            # Any failure here (protocol mismatch, connection refused,
            # timeout) means the server did NOT complete a handshake
            # using this specific legacy version — the secure outcome.
            results[name] = False
    return results
