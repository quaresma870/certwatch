from __future__ import annotations

import datetime
import ssl
from pathlib import Path

import pytest

from certwatch.core.authorization import AuthorizationError, load_authorization
from certwatch.core.engagement import Engagement, ScopeViolation
from certwatch.core.tls_inspect import (
    CertConnectionError,
    check_legacy_protocol_support,
    get_certificate_info,
)
from tests.fixtures.mock_server.server import start_mock_tls_server


def _write_auth_yaml(path: Path, **overrides) -> None:
    now = datetime.datetime.now(datetime.UTC)
    defaults = {
        "engagement_id": "test-2026-q1",
        "authorized_by": "Jane Doe",
        "authorized_contact_email": "jane@example.com",
        "client": "Example Corp",
        "scope": {
            "targets": ["127.0.0.1"],
            "excluded_targets": [],
            "allowed_categories": ["recon"],
        },
        "window": {
            "start": (now - datetime.timedelta(hours=1)).isoformat(),
            "end": (now + datetime.timedelta(days=1)).isoformat(),
        },
        "confirmation_phrase": "I confirm authorization for test-2026-q1",
    }
    defaults.update(overrides)
    import yaml
    path.write_text(yaml.safe_dump(defaults))


class TestTLSInspect:
    """Tested against the real mock TLS server, including a genuinely
    expired certificate for the CRITICAL detection path and a real
    legacy-protocol-permissive server for the HIGH detection path."""

    def test_extracts_real_certificate_info(self):
        server = start_mock_tls_server()
        try:
            info = get_certificate_info("127.0.0.1", server.port, verify=False)
            assert "mock-certwatch.test" in info.subject
            assert "mock-certwatch.test" in info.san_list
            assert "alt.mock-certwatch.test" in info.san_list
            assert info.days_until_expiry > 3000  # 10-year test cert
            assert info.is_expired is False
            assert info.negotiated_protocol.startswith("TLSv1")
        finally:
            server.stop()

    def test_verify_true_rejects_self_signed_cert(self):
        server = start_mock_tls_server()
        try:
            with pytest.raises(CertConnectionError):
                get_certificate_info("127.0.0.1", server.port, verify=True)
        finally:
            server.stop()

    def test_connection_refused_raises_cert_connection_error(self):
        import socket

        closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        with pytest.raises(CertConnectionError):
            get_certificate_info("127.0.0.1", port, verify=False, timeout=2.0)

    def test_expired_certificate_detected(self, tmp_path):
        """A real, deliberately-crafted expired certificate — not a
        mocked date."""
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expired.test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC))
            .not_valid_after(datetime.datetime(2020, 2, 1, tzinfo=datetime.UTC))
            .sign(key, hashes.SHA256())
        )
        cert_path = tmp_path / "expired_cert.pem"
        key_path = tmp_path / "expired_key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))

        server = start_mock_tls_server(cert_path=cert_path, key_path=key_path)
        try:
            info = get_certificate_info("127.0.0.1", server.port, verify=False)
            assert info.is_expired is True
            assert info.days_until_expiry < 0
        finally:
            server.stop()

    def test_modern_server_reports_no_legacy_protocol_support(self):
        server = start_mock_tls_server(minimum_version=ssl.TLSVersion.TLSv1_2)
        try:
            results = check_legacy_protocol_support("127.0.0.1", server.port)
            assert results["TLSv1.0"] is False
            assert results["TLSv1.1"] is False
        finally:
            server.stop()

    def test_legacy_permissive_server_detected(self):
        """Regression test for a real bug found while building this:
        modern OpenSSL 3.x refuses to negotiate TLS < 1.2 by default
        (SECLEVEL policy) regardless of minimum_version/maximum_version
        settings, on both client and server sides — without the
        SECLEVEL=0 override, this check would silently and incorrectly
        report every server as never supporting legacy protocols, even
        a deliberately-configured one that genuinely does."""
        server = start_mock_tls_server(minimum_version=ssl.TLSVersion.TLSv1)
        try:
            results = check_legacy_protocol_support("127.0.0.1", server.port)
            assert results["TLSv1.0"] is True
        finally:
            server.stop()


class TestAuthorization:
    def test_valid_file_loads(self, tmp_path):
        path = tmp_path / "authorization.yml"
        _write_auth_yaml(path)
        auth = load_authorization(path)
        assert auth.is_within_window()

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(AuthorizationError, match="not found"):
            load_authorization(tmp_path / "nope.yml")

    @pytest.mark.parametrize("target,in_scope", [
        ("127.0.0.1", True),
        ("127.0.0.1:8443", True),
        ("https://127.0.0.1/", True),
        ("10.0.0.5", False),
    ])
    def test_scope_matching(self, tmp_path, target, in_scope):
        path = tmp_path / "authorization.yml"
        _write_auth_yaml(path)
        auth = load_authorization(path)
        assert auth.is_in_scope(target) is in_scope


class TestEngagementGate:
    def _engagement(self, tmp_path, **overrides) -> Engagement:
        path = tmp_path / "authorization.yml"
        _write_auth_yaml(path, **overrides)
        return Engagement.load(path, tmp_path / "test.audit.jsonl")

    def test_in_scope_action_allowed(self, tmp_path):
        eng = self._engagement(tmp_path)
        eng.authorize_action("cert_health", "127.0.0.1", "tls_cert_probe", category="recon")

    def test_out_of_scope_refused(self, tmp_path):
        eng = self._engagement(tmp_path)
        with pytest.raises(ScopeViolation, match="scope"):
            eng.authorize_action("cert_health", "10.0.0.99", "probe", category="recon")

    def test_audit_log_integrity_holds(self, tmp_path):
        from certwatch.core.audit_log import verify_log_integrity

        eng = self._engagement(tmp_path)
        eng.authorize_action("cert_health", "127.0.0.1", "probe", category="recon")
        valid, _broken, count = verify_log_integrity(tmp_path / "test.audit.jsonl")
        assert valid is True
        assert count == 1


class TestCertHealthPlugin:
    def _engagement(self, tmp_path) -> Engagement:
        path = tmp_path / "authorization.yml"
        _write_auth_yaml(path)
        return Engagement.load(path, tmp_path / "test.audit.jsonl")

    def test_healthy_target_reports_info_only(self, tmp_path):
        from certwatch.plugins.cert_health import CertHealthModule

        server = start_mock_tls_server(minimum_version=ssl.TLSVersion.TLSv1_2)
        try:
            eng = self._engagement(tmp_path)
            result = CertHealthModule(eng, timeout=5.0, verify=False).run(f"127.0.0.1:{server.port}")
            assert result.error is None
            assert not any(f.severity.value in ("CRITICAL", "HIGH") for f in result.findings)
        finally:
            server.stop()

    def test_legacy_protocol_flagged_high(self, tmp_path):
        from certwatch.plugins.cert_health import CertHealthModule

        server = start_mock_tls_server(minimum_version=ssl.TLSVersion.TLSv1)
        try:
            eng = self._engagement(tmp_path)
            result = CertHealthModule(eng, timeout=5.0, verify=False).run(f"127.0.0.1:{server.port}")
            assert result.error is None
            assert any(f.severity.value == "HIGH" and "Legacy" in f.title for f in result.findings)
        finally:
            server.stop()

    def test_out_of_scope_target_produces_module_error(self, tmp_path):
        from certwatch.plugins.cert_health import CertHealthModule

        eng = self._engagement(tmp_path)
        result = CertHealthModule(eng, timeout=5.0).run("10.0.0.99")
        assert result.error is not None
        assert "scope" in result.error.lower()

    def test_repeated_scans_of_same_target_all_succeed(self, tmp_path):
        """Confirms the mock server's TLS shutdown sequence (unwrap()
        before close(), applied from the start per the camara-audit
        lesson) holds up across multiple real connections, not just one."""
        from certwatch.plugins.cert_health import CertHealthModule

        server = start_mock_tls_server()
        try:
            eng = self._engagement(tmp_path)
            for _ in range(3):
                result = CertHealthModule(eng, timeout=5.0, verify=False).run(f"127.0.0.1:{server.port}")
                assert result.error is None
                assert len(result.findings) == 2
        finally:
            server.stop()


class TestCTLogQuery:
    """crt.sh is a real, external, third-party service — unit tests
    here use an injected fake session (mocking only the HTTP
    transport, not the parsing/error-handling logic itself) so the
    test suite doesn't depend on real network access or crt.sh's
    availability. The request-building/response-parsing code is
    exactly the same code path a real query would use."""

    def test_parses_real_shaped_response(self):
        from certwatch.core.ct_log import query_ct_log

        class FakeResponse:
            status_code = 200
            def json(self):
                return [
                    {"id": 123, "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
                     "common_name": "example.com", "not_before": "2026-01-01T00:00:00",
                     "not_after": "2026-04-01T00:00:00", "serial_number": "abc123"},
                ]

        class FakeSession:
            def get(self, url, params, timeout):
                assert params["q"] == "example.com"
                assert params["output"] == "json"
                return FakeResponse()

        entries = query_ct_log("example.com", session=FakeSession())
        assert len(entries) == 1
        assert entries[0].common_name == "example.com"
        assert "Let's Encrypt" in entries[0].issuer_name

    def test_non_200_raises_ct_log_query_error(self):
        from certwatch.core.ct_log import CTLogQueryError, query_ct_log

        class FakeResponse:
            status_code = 503

        class FakeSession:
            def get(self, url, params, timeout):
                return FakeResponse()

        with pytest.raises(CTLogQueryError, match="503"):
            query_ct_log("example.com", session=FakeSession())

    def test_malformed_json_raises_ct_log_query_error(self):
        from certwatch.core.ct_log import CTLogQueryError, query_ct_log

        class FakeResponse:
            status_code = 200
            def json(self):
                raise ValueError("not json")

        class FakeSession:
            def get(self, url, params, timeout):
                return FakeResponse()

        with pytest.raises(CTLogQueryError, match="not valid JSON"):
            query_ct_log("example.com", session=FakeSession())

    def test_network_error_raises_ct_log_query_error(self):
        import requests

        from certwatch.core.ct_log import CTLogQueryError, query_ct_log

        class FakeSession:
            def get(self, url, params, timeout):
                raise requests.exceptions.ConnectionError("simulated")

        with pytest.raises(CTLogQueryError, match="Could not reach"):
            query_ct_log("example.com", session=FakeSession())

    def test_malformed_individual_entry_skipped_not_fatal(self):
        from certwatch.core.ct_log import query_ct_log

        class FakeResponse:
            status_code = 200
            def json(self):
                return [
                    {"missing_id_field": True},
                    {"id": 1, "issuer_name": "X", "common_name": "example.com",
                     "not_before": "", "not_after": "", "serial_number": ""},
                ]

        class FakeSession:
            def get(self, url, params, timeout):
                return FakeResponse()

        entries = query_ct_log("example.com", session=FakeSession())
        assert len(entries) == 1  # the malformed entry was skipped, not fatal
