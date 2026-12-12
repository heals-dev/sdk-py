"""The probe's TLS profile and where plaintext is allowed.

The heals healer speaks TLS 1.3 with AES-256-GCM and a CNSA 2.0 key
exchange. This probe offers only ML-KEM-1024: the hybrid P-384 + ML-KEM-1024
group first, then pure ML-KEM-1024, and never a classical group, so a link
that comes up is post-quantum. The standard ``ssl`` module can set groups
from Python 3.15, and OpenSSL knows ML-KEM from 3.5; with less, building the
context fails rather than settling for P-384.

Beyond the CA chain and the host name, the healer's certificate must carry
its identity as a URI SAN (``spiffe://heals.dev/healer`` by default), so no
other certificate from the same CA can pose as the healer. The standard
``ssl`` module has no verify callback, so the context's ``sslobject_class``
checks the peer's URI SANs as soon as the handshake completes, before
anything is sent.

With a CRL file (``crl_file``), the same check also refuses a healer
certificate its issuer has revoked. The file is read again at every
handshake, so replacing it takes effect at the next connection. It fails
closed: a CRL that can't be read, isn't signed by the certificate's issuer,
or is past its next update refuses the healer. The file may hold several
CRLs (PEM blocks): each intermediate CA in the verified chain whose issuer
has a CRL there is checked against it too, so an intermediate revoked by
the CA above it is refused (one whose issuer has none there is not).
"""

from __future__ import annotations

import ipaddress
import itertools
import re
import socket
import ssl
import sys
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from cryptography import x509

from ._types import HealsError

#: The key exchange groups offered, in order of preference (OpenSSL names).
GROUPS = "SecP384r1MLKEM1024:MLKEM1024"
#: The identity a healer's certificate carries, as a URI SAN.
HEALER_ID = "spiffe://heals.dev/healer"
#: The one TLS 1.3 cipher suite offered.
CIPHERSUITE = "TLS_AES_256_GCM_SHA384"

_REQUIREMENT = (
    "heals: the probe's TLS needs ML-KEM-1024 key exchange "
    "(Python 3.15 or later with OpenSSL 3.5 or later)"
)


def client_context(
    cert_file: str | Path,
    key_file: str | Path,
    ca_file: str | Path,
    healer_id: str = HEALER_ID,
    crl_file: str | Path | None = None,
) -> ssl.SSLContext:
    """Mutual TLS 1.3 to the healer, pinned to ca_file and healer_id,
    ML-KEM-1024 only; with crl_file, a revoked healer certificate is
    refused (see the module notes)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    restrict(ctx)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.load_verify_locations(cafile=str(ca_file))
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    ctx.set_alpn_protocols(["h2"])
    ctx.sslobject_class = healer_object(healer_id, crl_file)
    return ctx


def uris(peercert: Mapping[str, Any] | None) -> list[str]:
    """The URI SANs of a certificate as ssl's getpeercert() returns it."""
    names = (peercert or {}).get("subjectAltName", ())
    if not isinstance(names, tuple):
        return []
    return [str(v) for k, v in names if k == "URI"]


def healer_object(expected: str, crl_file: str | Path | None = None) -> type[ssl.SSLObject]:
    """An SSLObject class that fails the handshake unless the server's
    certificate names expected as a URI SAN and, with crl_file, isn't
    revoked."""

    class HealerObject(ssl.SSLObject):
        def do_handshake(self) -> None:
            super().do_handshake()
            if expected not in uris(self.getpeercert()):
                msg = f"heals: the server certificate does not name {expected}"
                raise ssl.SSLCertVerificationError(msg)
            if crl_file is not None:
                chain = [_der(c) for c in self.get_verified_chain()]
                if why := revoked(crl_file, chain):
                    msg = f"heals: the server certificate: {why}"
                    raise ssl.SSLCertVerificationError(msg)

    return HealerObject


def _der(cert: Any) -> bytes:
    """A certificate of get_verified_chain as DER (an _ssl.Certificate, or
    bytes already)."""
    if isinstance(cert, bytes):
        return cert
    return ssl.PEM_cert_to_DER_cert(cert.public_bytes())


_PEM_CRL = re.compile(rb"-----BEGIN X509 CRL-----.+?-----END X509 CRL-----", re.DOTALL)


def _read_crls(crl_file: str | Path) -> list[x509.CertificateRevocationList]:
    """The CRLs in crl_file: PEM blocks, or else one DER CRL."""
    data = Path(crl_file).read_bytes()
    if not data.lstrip().startswith(b"-----"):
        return [x509.load_der_x509_crl(data)]
    blocks = _PEM_CRL.findall(data)
    if not blocks:
        msg = "no X509 CRL block"
        raise ValueError(msg)
    return [x509.load_pem_x509_crl(b) for b in blocks]


def revoked(crl_file: str | Path, chain: list[bytes]) -> str | None:
    """Why chain (DER, leaf first, as verified) can't be taken under the
    CRLs in crl_file (PEM or DER), or None when it can. The leaf needs a CRL
    from its issuer; each intermediate below the last (pinned) certificate
    is checked against its issuer's CRL when the file holds one. A CRL used
    must be signed by that issuer, not past its next update, and must not
    list the certificate."""
    try:
        crls = _read_crls(crl_file)
        certs = [x509.load_der_x509_certificate(c) for c in chain]
    except (OSError, ValueError) as err:
        return f"CRL {crl_file} can't be read: {err}"
    if not certs:
        return "no verified chain"
    pairs = list(itertools.pairwise(certs)) or [(certs[0], certs[0])]
    for i, (cert, issuer) in enumerate(pairs):
        crl = next((c for c in crls if c.issuer == issuer.subject), None)
        if crl is None:
            if i == 0:
                return f"CRL {crl_file} is not from the certificate's issuer"
            continue
        try:
            signed = crl.is_signature_valid(cast("Any", issuer.public_key()))
        except TypeError, ValueError:
            signed = False
        if not signed:
            return f"CRL {crl_file} is not signed by the certificate's issuer"
        next_update = crl.next_update_utc
        if next_update is not None and next_update < datetime.now(UTC):
            return f"CRL {crl_file} is past its next update"
        if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
            return (
                "revoked" if i == 0 else f"intermediate CA {cert.subject.rfc4514_string()} revoked"
            )
    return None


def restrict(ctx: ssl.SSLContext) -> None:
    """Limits ctx to the profile's cipher suite and groups, or raises
    HealsError saying what this Python lacks."""
    set_groups = getattr(ctx, "set_groups", None)
    if set_groups is None:
        msg = f"{_REQUIREMENT}; this is Python {_python()} with {ssl.OPENSSL_VERSION}"
        raise HealsError(msg)
    try:
        ctx.set_ciphersuites(CIPHERSUITE)
        set_groups(GROUPS)
    except ssl.SSLError as err:
        msg = f"{_REQUIREMENT}; {ssl.OPENSSL_VERSION} refused {GROUPS}: {err}"
        raise HealsError(msg) from err


def split_addr(addr: str) -> tuple[str, int]:
    """host:port, or [v6]:port, as (host, port)."""
    host, sep, port = addr.rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536:
        msg = f"heals: Config.healer must be host:port, not {addr!r}"
        raise HealsError(msg)
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host, int(port)


def is_loopback(host: str) -> bool:
    """Whether host names this machine: a 127.0.0.0/8 or ::1 address, or a
    name whose every address is one of those."""
    return plaintext_target(host) is not None


def plaintext_target(host: str, resolve: Callable[[str], list[str]] | None = None) -> str | None:
    """The address to dial for a plaintext healer: a loopback IP as given, or
    the loopback address a name resolves to (every address it resolves to
    must be loopback). None for anything else."""
    try:
        return host if ipaddress.ip_address(host).is_loopback else None
    except ValueError:
        pass
    try:
        addrs = [ipaddress.ip_address(ip) for ip in (resolve or _resolve)(host)]
    except ValueError:
        return None
    if addrs and all(a.is_loopback for a in addrs):
        return str(addrs[0])
    return None


def _resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    return list(dict.fromkeys(str(info[4][0]).split("%", 1)[0] for info in infos))


def join_addr(host: str, port: int) -> str:
    """host:port, with an IPv6 address in brackets."""
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _python() -> str:
    return ".".join(str(n) for n in sys.version_info[:3])
