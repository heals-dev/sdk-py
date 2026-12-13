"""The heals probe for Python services.

Register the remedies your service allows, report what goes wrong, and the
healer can run those remedies for you: signed by the healer, checked here
first::

    import heals

    probe = heals.Probe(heals.Config(
        patient="payments",
        healer="healer.internal:7443",
        credentials=heals.client_tls("probe.crt", "probe.key", "ca.crt"),
        healer_keys=["/etc/heals/healer.pub.json"],
    ))
    probe.remedy(heals.Remedy(
        name="quarantine_message",
        level=2,
        description="Move the message at the head of the queue to the dead-letter list.",
        apply=lambda params: queue.quarantine_head(),
        rollback=lambda message: queue.restore(message),
    ))
    probe.start()
    probe.crash("consumer", "payments", err)

The probe dials out to the healer (the service opens no port) over gRPC
(grpclib) with mutual TLS 1.3 and ML-KEM-1024 key exchange, streams signals
with delivery acknowledgements, and runs a treatment step only after
the admission checks every heals probe runs, in the same order: a valid
signature from a pinned healer key, this patient, not expired, not
replayed, a registered remedy, the kill switch off, within the rate limit,
and the remedy's own validation.
"""

from __future__ import annotations

import math
import secrets
import ssl
import threading
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from google.protobuf.struct_pb2 import Struct
from google.protobuf.timestamp_pb2 import Timestamp

from . import _admission, _tls
from ._fingerprint import fingerprint
from ._link import MAX_SIGNAL_BYTES, PROTOCOL_VERSION, Link
from ._pb import probe_pb2 as pb
from ._smoke import smoke_noop
from ._text import clean, describe
from ._treat import Executor
from ._types import BlastRadius, Domain, HealsError, Params, Remedy, Reversibility, Signal

__all__ = [
    "PROTOCOL_VERSION",
    "VERSION",
    "BlastRadius",
    "Config",
    "Domain",
    "HealsError",
    "Params",
    "Probe",
    "Remedy",
    "Reversibility",
    "Signal",
    "Status",
    "client_tls",
    "fingerprint",
    "smoke_noop",
]

#: Version of this SDK, sent in Hello.
VERSION = "0.1.0"

_SEVERITIES = ("debug", "info", "warning", "error", "critical")

#: The deepest signal data may nest: the data object is level 1, and each
#: object or list in it one more. Deeper data is refused (HealsError).
MAX_DATA_DEPTH = 16


@dataclass
class Config:
    """How the probe reaches the healer and what it allows."""

    patient: str  # the service's patient name
    healer: str  # host:port of the healer
    #: Mutual TLS from client_tls. None means plaintext, allowed only to a
    #: healer on loopback (localhost, 127.0.0.0/8, ::1).
    credentials: ssl.SSLContext | None = None
    #: The name in the healer's certificate, when ``healer`` is an IP address.
    server_name: str | None = None
    #: Public key files of the healer to pin; without them no treatment runs.
    healer_keys: Iterable[str | Path] = ()
    #: Ed25519 is refused unless listed here; the default is ML-DSA-87 and ECDSA P-384.
    allowed_algorithms: tuple[str, ...] = _admission.DEFAULT_ALLOWED
    kill_switch: bool = False  # start with treatments refused
    max_treatments_per_minute: int = 6  # 0 refuses every step (rate_limited)
    remedy_timeout: float = 10.0  # seconds, for one remedy
    #: Treatments running or waiting at once; more are refused as rate_limited.
    max_treatments_in_flight: int = 4
    # Link tuning.
    flush_every: float = 0.5
    max_buffer: int = 1000
    max_pending: int = 64
    min_backoff: float = 0.5
    max_backoff: float = 30.0


@dataclass(frozen=True)
class Status:
    """The link's state: disconnected, connecting or ready."""

    state: str
    session: str
    buffered: int
    pending: int  # batches waiting for an acknowledgement


class Probe:
    """One service's connection to heals."""

    def __init__(self, config: Config) -> None:
        if not config.patient or not config.healer:
            msg = "heals: Config.patient and Config.healer are required"
            raise HealsError(msg)
        host, port = _tls.split_addr(config.healer)
        dial = config.healer
        if config.credentials is None:
            # Plaintext only to this machine. A name is resolved once, every
            # address must be loopback, and the link dials that address.
            target = _tls.plaintext_target(host)
            if target is None:
                msg = (
                    f"heals: plaintext to {config.healer} refused; use client_tls, "
                    "or a healer on loopback (127.0.0.0/8, ::1, or a name that "
                    "resolves only to them)"
                )
                raise HealsError(msg)
            dial = _tls.join_addr(target, port)
        self._cfg = config
        try:
            self._keys = _admission.read_pinned(config.healer_keys)
        except ValueError as err:
            msg = f"heals: healer keys: {err}"
            raise HealsError(msg) from err
        self._lock = threading.Lock()
        self._remedies: dict[str, Remedy] = {}
        self._started = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._executor: Executor | None = None
        self._link = Link(
            addr=dial,
            patient=config.patient,
            probe_kind="sdk-py",
            probe_version=VERSION,
            tls=config.credentials,
            server_name=config.server_name,
            remedies=self._descriptors,
            treat=self._treat,
            undelivered=self._undelivered,
            max_buffer=config.max_buffer,
            flush_every=config.flush_every,
            min_backoff=config.min_backoff,
            max_backoff=config.max_backoff,
            max_pending=config.max_pending,
            max_in_flight=config.max_treatments_in_flight,
        )

    def remedy(self, remedy: Remedy) -> None:
        """Registers a remedy the healer may ask for. Register them all before
        start(): the list goes to the healer in Hello."""
        try:
            remedy.check()
        except ValueError as err:
            raise HealsError(str(err)) from err
        with self._lock:
            if self._started:
                msg = "heals: register remedies before start()"
                raise HealsError(msg)
            if remedy.name in self._remedies:
                msg = f"heals: remedy {remedy.name!r} registered twice"
                raise HealsError(msg)
            self._remedies[remedy.name] = remedy

    def start(self) -> None:
        """Connects to the healer in a background thread and keeps reconnecting
        until stop(). Signals reported before the link is up are buffered."""
        with self._lock:
            if self._started:
                return
            self._started = True
            self._executor = Executor(
                patient=self._cfg.patient,
                keys=self._keys,
                remedies=dict(self._remedies),
                kill_switch=self._cfg.kill_switch,
                per_minute=self._cfg.max_treatments_per_minute,
                timeout=self._cfg.remedy_timeout,
                allowed=self._cfg.allowed_algorithms,
            )
            self._thread = threading.Thread(
                target=self._link.run, args=(self._stop,), daemon=True, name="heals-link"
            )
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Closes the link."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)

    def set_kill_switch(self, on: bool) -> None:
        """With it on, no treatment from the healer runs here, whatever its signature."""
        with self._lock:
            self._cfg.kill_switch = on
            if self._executor is not None:
                self._executor.set_kill_switch(on)

    def status(self) -> Status:
        s = self._link.stats()
        return Status(state=s.status, session=s.session, buffered=s.buffered, pending=s.pending)

    def signal(
        self,
        kind: str,
        source: str,
        subject: str = "",
        severity: str = "error",
        data: Mapping[str, Any] | None = None,
        *,
        at: datetime | None = None,
    ) -> None:
        """Reports something that went wrong. Repeats with the same kind,
        source and subject become one incident."""
        self.report(
            Signal(
                kind=kind,
                source=source,
                subject=subject,
                severity=severity,
                data=dict(data or {}),
                at=at,
            )
        )

    def crash(self, source: str, subject: str = "", error: BaseException | None = None) -> None:
        """Reports a crash of source about subject, with the error's text as the
        reason (cut to 200 characters; an error whose text can't be rendered
        gives its type name)."""
        reason = "" if error is None else describe(error)
        self.signal("crash", source, subject, "error", {"reason": reason})

    def report(self, signal: Signal) -> None:
        """Reports a Signal. Raises HealsError, and only that, for a signal
        that can't be sent: no kind or source, an unknown severity, or data
        that isn't JSON-like (other values, numbers out of a double's range,
        nesting deeper than MAX_DATA_DEPTH). A signal over MAX_SIGNAL_BYTES
        encoded is dropped and counted."""
        wired = self._wire(signal)
        if wired is None:
            self._link.drop()
        else:
            self._link.enqueue(wired)

    def _wire(self, s: Signal) -> pb.Signal | None:
        """The signal as sent; None when it surely encodes to more than
        MAX_SIGNAL_BYTES (its data, kind, source and subject counted): it
        would be dropped, so it isn't converted at all."""
        if not s.kind or not s.source:
            msg = "heals: a signal needs a kind and a source"
            raise HealsError(msg)
        if s.severity not in _SEVERITIES:
            msg = f"heals: unknown severity {s.severity!r}"
            raise HealsError(msg)
        data = Struct()
        budget = _Budget(MAX_SIGNAL_BYTES)
        try:
            # The texts go in the signal too: a signal surely too large is
            # dropped before any of it is copied.
            budget.spend(len(s.kind) + min(len(s.source), 200) + min(len(s.subject), 200))
            data.update(_clean(s.data, 1, budget))
        except _TooLargeError:
            return None
        except Exception as err:  # one documented error for bad data
            msg = f"heals: signal data must be JSON-like: {describe(err)}"
            raise HealsError(msg) from err
        at = Timestamp()
        try:
            at.FromDatetime(s.at or datetime.now(UTC))
        except OverflowError, ValueError:
            # Outside years 1 to 9999 in UTC (an aware time at the edge of
            # datetime's range): what a Timestamp can't hold goes as now.
            at.FromDatetime(datetime.now(UTC))
        # Protobuf strings must be valid UTF-8: a lone surrogate would make
        # every batch it sits in fail to encode. Bad characters, and NUL,
        # become U+FFFD.
        source, subject = _text(s.source, 200), _text(s.subject, 200)
        kind = _text(s.kind, len(s.kind))
        return pb.Signal(
            id=secrets.token_hex(16),
            source=source,
            type="heals.signal." + kind[:200],
            subject=subject,
            time=at,
            data=data,
            patient=self._cfg.patient,
            severity=cast("pb.Severity", pb.Severity.Value("SEVERITY_" + s.severity.upper())),
            fingerprint=fingerprint(self._cfg.patient, kind, source, subject),
        )

    def _descriptors(self) -> list[pb.RemedyDescriptor]:
        with self._lock:
            return [self._remedies[n].descriptor() for n in sorted(self._remedies)]

    def _undelivered(self, results: list[pb.TreatmentResult]) -> None:
        executor = self._executor
        if executor is not None:
            executor.undelivered_many(results)

    def _treat(
        self, envelope: pb.SignedEnvelope, session: str, live: Callable[[], bool]
    ) -> pb.TreatmentResult:
        executor = self._executor
        if executor is None:  # pragma: no cover - start() sets it before the link runs
            return pb.TreatmentResult(
                outcome=pb.OUTCOME_REJECTED, reject_reason=pb.REJECT_REASON_UNKNOWN_REMEDY
            )
        return executor.handle(envelope, session, live)


def client_tls(
    cert_file: str | Path,
    key_file: str | Path,
    ca_file: str | Path,
    healer_id: str = _tls.HEALER_ID,
    crl_file: str | Path | None = None,
) -> ssl.SSLContext:
    """Mutual TLS to the healer: this probe's certificate and key, and the CA
    that pins the healer. The healer's certificate must also match the host
    name and carry healer_id (``spiffe://heals.dev/healer``) as a URI SAN.
    TLS 1.3 only, AES-256-GCM, and ML-KEM-1024 key exchange only (the P-384 +
    ML-KEM-1024 hybrid, then pure ML-KEM-1024): CNSA 2.0. Raises HealsError
    when this Python can't offer that (it needs Python 3.15+ with OpenSSL
    3.5+); it never falls back to P-384."""
    return _tls.client_context(cert_file, key_file, ca_file, healer_id, crl_file)


def _text(value: str, limit: int) -> str:
    """value as valid UTF-8 text without NUL (lone surrogates and NUL become
    U+FFFD), cut to limit characters."""
    return clean(value, limit)


class _TooLargeError(Exception):
    """Signal data that surely encodes to more than its budget."""


class _Budget:
    """What signal data may still take encoded, counted as a lower bound: at
    least 2 bytes for every value, and every key and string its length. Data
    far too large to send then costs about MAX_SIGNAL_BYTES / 2 steps to
    refuse, not a full copy and conversion."""

    def __init__(self, left: int) -> None:
        self.left = left

    def spend(self, n: int) -> None:
        self.left -= n
        if self.left < 0:
            raise _TooLargeError


def _clean(value: Any, depth: int, budget: _Budget) -> Any:
    """Every string in value (dict keys and values, at any depth) made valid
    UTF-8 and bounded, and a NaN or infinite float made its proto3 JSON
    spelling ("NaN", "Infinity", "-Infinity"): neither JSON nor the healer
    takes them as numbers. Anything else is left as it is. value is at nesting
    level depth; past MAX_DATA_DEPTH it is refused (ValueError). Past the
    budget it is refused too (_TooLargeError); a container's share is spent
    before it is copied."""
    if isinstance(value, str):
        text = _text(value, 1000)
        budget.spend(len(text))
        return text
    if isinstance(value, float) and not math.isfinite(value):
        return "NaN" if math.isnan(value) else ("Infinity" if value > 0 else "-Infinity")
    if isinstance(value, Mapping | list | tuple) and depth > MAX_DATA_DEPTH:
        msg = f"nested deeper than {MAX_DATA_DEPTH} levels"
        raise ValueError(msg)
    if isinstance(value, Mapping):
        budget.spend(2 * len(value))
        return {_key(k, budget): _clean(v, depth + 1, budget) for k, v in value.items()}
    if isinstance(value, list | tuple):
        budget.spend(2 * len(value))
        return [_clean(v, depth + 1, budget) for v in value]
    return value


def _key(k: Any, budget: _Budget) -> Any:
    """A data key, cleaned as _clean does, its length spent."""
    if not isinstance(k, str):
        return k
    text = _text(k, 200)
    budget.spend(len(text))
    return text
