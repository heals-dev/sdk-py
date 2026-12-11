"""The TLS profile: ML-KEM-1024 or nothing, and plaintext only on loopback."""

from __future__ import annotations

import asyncio
import ipaddress
import ssl
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import wait_until
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import heals
from heals import _tls


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(
    subject: str,
    key: ec.EllipticCurvePrivateKey,
    issuer: str,
    issuer_key: ec.EllipticCurvePrivateKey,
    *,
    ca: bool = False,
    sans: list[x509.GeneralName] | None = None,
) -> x509.Certificate:
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if ca:
        usage = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        )
        builder = builder.add_extension(usage, critical=True)
        builder = builder.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
    else:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return builder.sign(issuer_key, hashes.SHA384())


class Pki:
    """A throwaway P-384 CA, a healer certificate for localhost and a probe's."""

    def __init__(self, root: Path, healer_uris: tuple[str, ...] = (_tls.HEALER_ID,)) -> None:
        self.root = root
        ca_key = ec.generate_private_key(ec.SECP384R1())
        ca = _cert("heals test CA", ca_key, "heals test CA", ca_key, ca=True)
        self.ca = self._write("ca.crt", ca)
        sans: list[x509.GeneralName] = [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            *(x509.UniformResourceIdentifier(u) for u in healer_uris),
        ]
        self.server_cert, self.server_key = self._leaf("healer", ca_key, sans)
        self.client_cert, self.client_key = self._leaf("patient-payments", ca_key, None)

    def _leaf(
        self, name: str, ca_key: ec.EllipticCurvePrivateKey, sans: list[x509.GeneralName] | None
    ) -> tuple[Path, Path]:
        key = ec.generate_private_key(ec.SECP384R1())
        cert = self._write(f"{name}.crt", _cert(name, key, "heals test CA", ca_key, sans=sans))
        key_path = self.root / f"{name}.key"
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        return cert, key_path

    def _write(self, name: str, cert: x509.Certificate) -> Path:
        path = self.root / name
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return path

    def server(self, groups: str) -> ssl.SSLContext:
        """A healer's TLS 1.3 context that offers only these groups."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_groups(groups)
        ctx.load_cert_chain(self.server_cert, self.server_key)
        ctx.load_verify_locations(cafile=self.ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.set_alpn_protocols(["h2"])
        return ctx

    def client(self, healer_id: str = _tls.HEALER_ID) -> ssl.SSLContext:
        return heals.client_tls(self.client_cert, self.client_key, self.ca, healer_id)


@pytest.fixture
def pki(tmp_path: Path) -> Pki:
    return Pki(tmp_path)


def _handshake(port: int, ctx: ssl.SSLContext, server_hostname: str = "localhost") -> str:
    """Connects with ctx and gives the negotiated key exchange group."""

    async def go() -> str:
        _, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=ctx, server_hostname=server_hostname
        )
        try:
            return str(writer.get_extra_info("ssl_object").group())
        finally:
            writer.close()

    return asyncio.run(go())


def test_the_client_context_offers_only_the_profile(pki: Pki) -> None:
    ctx = pki.client()
    assert ctx.minimum_version == ctx.maximum_version == ssl.TLSVersion.TLSv1_3
    assert [c["name"] for c in ctx.get_ciphers() if c["protocol"] == "TLSv1.3"] == [
        "TLS_AES_256_GCM_SHA384"
    ]
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname


def test_a_healer_offering_only_mlkem1024_is_reached(pki: Pki, serve) -> None:
    s = serve("ack", tls=pki.server("MLKEM1024"))
    assert _handshake(s.port, pki.client()) == "MLKEM1024"

    probe = heals.Probe(
        heals.Config(
            patient="payments",
            healer=f"127.0.0.1:{s.port}",
            credentials=pki.client(),
            server_name="localhost",
            min_backoff=0.05,
        )
    )
    probe.start()
    try:
        assert s.healer.next("hello").hello.probe_kind == "sdk-py"
        wait_until(lambda: probe.status().state == "ready")
    finally:
        probe.stop()


def test_the_hybrid_is_preferred(pki: Pki, serve) -> None:
    s = serve("ack", tls=pki.server("SecP384r1MLKEM1024:MLKEM1024:secp384r1"))
    assert _handshake(s.port, pki.client()) == "SecP384r1MLKEM1024"


def test_a_healer_offering_only_p384_is_refused(pki: Pki, serve) -> None:
    s = serve("ack", tls=pki.server("secp384r1"))
    # No shared group: the healer aborts the handshake (an alert, or a reset).
    with pytest.raises((ssl.SSLError, ConnectionResetError)):
        _handshake(s.port, pki.client())

    probe = heals.Probe(
        heals.Config(
            patient="payments",
            healer=f"127.0.0.1:{s.port}",
            credentials=pki.client(),
            server_name="localhost",
            min_backoff=0.05,
            max_backoff=0.1,
        )
    )
    probe.start()
    try:
        time.sleep(0.5)
        assert probe.status().state != "ready"
        assert s.healer.got.empty(), "no Hello crosses a classical key exchange"
    finally:
        probe.stop()


def test_a_python_without_the_groups_gets_a_clear_error(monkeypatch) -> None:
    class Old:
        pass

    with pytest.raises(heals.HealsError, match=r"Python 3\.15 or later with OpenSSL 3\.5"):
        _tls.restrict(Old())  # type: ignore[arg-type]

    monkeypatch.setattr(_tls, "GROUPS", "NoSuchGroup")
    with pytest.raises(heals.HealsError, match="refused NoSuchGroup"):
        _tls.restrict(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))


def test_plaintext_only_to_loopback() -> None:
    for healer in ("10.0.0.7:7443", "healer.internal:7443", "[2001:db8::1]:7443"):
        with pytest.raises(heals.HealsError, match="plaintext"):
            heals.Probe(heals.Config(patient="p", healer=healer))
    for healer in ("localhost:7443", "127.0.0.1:7443", "127.9.0.1:7443", "[::1]:7443"):
        heals.Probe(heals.Config(patient="p", healer=healer))
    for healer in ("nohost", ":7443", "h:port", "h:0", "h:70000"):
        with pytest.raises(heals.HealsError, match="host:port"):
            heals.Probe(heals.Config(patient="p", healer=healer))


def test_tls_may_go_anywhere(pki: Pki) -> None:
    heals.Probe(heals.Config(patient="p", healer="10.0.0.7:7443", credentials=pki.client()))


@pytest.mark.parametrize("uris", [(), ("spiffe://heals.dev/patient/checkout",)])
def test_a_server_without_the_healer_identity_is_refused(tmp_path: Path, serve, uris) -> None:
    # The same CA and the right host name are not enough.
    pki = Pki(tmp_path, healer_uris=uris)
    s = serve("ack", tls=pki.server("MLKEM1024"))
    with pytest.raises(ssl.SSLCertVerificationError, match="does not name"):
        _handshake(s.port, pki.client())

    probe = heals.Probe(
        heals.Config(
            patient="payments",
            healer=f"127.0.0.1:{s.port}",
            credentials=pki.client(),
            server_name="localhost",
            min_backoff=0.05,
            max_backoff=0.1,
        )
    )
    probe.start()
    try:
        time.sleep(0.5)
        assert probe.status().state != "ready"
        assert s.healer.got.empty(), "no Hello to a server that is not the healer"
    finally:
        probe.stop()


def test_the_host_name_is_still_checked(pki: Pki, serve) -> None:
    s = serve("ack", tls=pki.server("MLKEM1024"))
    with pytest.raises(ssl.SSLCertVerificationError, match=r"Hostname mismatch|doesn.t match"):
        _handshake(s.port, pki.client(), server_hostname="elsewhere.example")


def test_another_healer_identity_can_be_required(tmp_path: Path, serve) -> None:
    pki = Pki(tmp_path, healer_uris=("spiffe://example.org/healer",))
    s = serve("ack", tls=pki.server("MLKEM1024"))
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(s.port, pki.client())
    assert _handshake(s.port, pki.client("spiffe://example.org/healer")) == "MLKEM1024"


def test_uris_reads_only_uri_names() -> None:
    cert = {"subjectAltName": (("DNS", "localhost"), ("URI", "spiffe://x/healer"))}
    assert _tls.uris(cert) == ["spiffe://x/healer"]
    assert _tls.uris(None) == []
    assert _tls.uris({"subjectAltName": "bad"}) == []
