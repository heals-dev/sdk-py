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
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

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
) -> ssl.SSLContext:
    """Mutual TLS 1.3 to the healer, pinned to ca_file and healer_id,
    ML-KEM-1024 only."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    restrict(ctx)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.load_verify_locations(cafile=str(ca_file))
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    ctx.set_alpn_protocols(["h2"])
    ctx.sslobject_class = healer_object(healer_id)
    return ctx


def uris(peercert: Mapping[str, Any] | None) -> list[str]:
    """The URI SANs of a certificate as ssl's getpeercert() returns it."""
    names = (peercert or {}).get("subjectAltName", ())
    if not isinstance(names, tuple):
        return []
    return [str(v) for k, v in names if k == "URI"]


def healer_object(expected: str) -> type[ssl.SSLObject]:
    """An SSLObject class that fails the handshake unless the server's
    certificate names expected as a URI SAN."""

    class HealerObject(ssl.SSLObject):
        def do_handshake(self) -> None:
            super().do_handshake()
            if expected not in uris(self.getpeercert()):
                msg = f"heals: the server certificate does not name {expected}"
                raise ssl.SSLCertVerificationError(msg)

    return HealerObject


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
