"""The checks a probe runs on a signed treatment step before running anything.

The order is fixed by the protocol and is the same in every heals probe; the
first failure wins and nothing runs:

    bad_signature -> patient_mismatch -> expired -> replay -> unknown_remedy ->
    kill_switch -> rate_limited -> invalid_params

The shared conformance vectors pin the behaviour across languages.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
from google.protobuf.message import DecodeError

from ._pb import probe_pb2 as pb

MLDSA87 = "ml-dsa-87"
ECDSA_P384 = "ecdsa-p384-sha384"
ED25519 = "ed25519"
ALGORITHMS = (MLDSA87, ECDSA_P384, ED25519)

#: CNSA-approved only; Ed25519 must be allowed explicitly.
DEFAULT_ALLOWED: tuple[str, ...] = (MLDSA87, ECDSA_P384)

#: How far clocks may disagree: a step is still accepted this long after
#: expires_at, and may be issued this far in the future.
SKEW = timedelta(seconds=30)

#: The longest a step may be valid, from issued_at to expires_at. With
#: Context.store_started_at it keeps every admissible step inside the life of
#: the probe's in-memory nonce store, so a restart can't readmit a step that
#: already ran.
MAX_LIFETIME = timedelta(seconds=300)


class Reason(StrEnum):
    """Why a step was refused, in the order the checks run."""

    BAD_SIGNATURE = "bad_signature"
    PATIENT_MISMATCH = "patient_mismatch"
    EXPIRED = "expired"
    REPLAY = "replay"
    UNKNOWN_REMEDY = "unknown_remedy"
    KILL_SWITCH = "kill_switch"
    RATE_LIMITED = "rate_limited"
    INVALID_PARAMS = "invalid_params"

    def spends_nonce(self) -> bool:
        """Whether a step refused for this reason uses up its nonce, so the
        same envelope is a replay from then on: every refusal past the
        signature, patient, expiry and session checks. An admitted step always
        does (see spends_nonce)."""
        return self in _SPENDS_NONCE

    def wire(self) -> pb.RejectReason:
        """The RejectReason enum value on the wire."""
        return cast("pb.RejectReason", pb.RejectReason.Value("REJECT_REASON_" + self.value.upper()))


_SPENDS_NONCE = frozenset(
    {Reason.UNKNOWN_REMEDY, Reason.KILL_SWITCH, Reason.RATE_LIMITED, Reason.INVALID_PARAMS}
)


def spends_nonce(step: pb.TreatmentStep | None, reason: Reason | None) -> bool:
    """Whether admit's outcome uses up the step's nonce: an admitted step, or
    one refused past the session check. A step refused for a passing reason
    (the kill switch, a rate limit, its params) can't be sent again and run
    later in the session."""
    return step is not None and (reason is None or reason.spends_nonce())


@dataclass(frozen=True)
class Key:
    """A pinned healer key: its algorithm and raw public key."""

    algorithm: str
    public: bytes


@dataclass(frozen=True)
class Context:
    """The probe's own state, passed in so the checks stay pure."""

    keys: Mapping[str, Key]
    patient: str
    now: datetime
    seen_nonce: Callable[[bytes], bool]
    registered: Callable[[str], bool]
    kill_switch: bool
    within_limits: Callable[[pb.TreatmentStep], bool]
    validate: Callable[[pb.TreatmentStep], None]  # raises to refuse
    allowed_algorithms: Iterable[str] = DEFAULT_ALLOWED
    #: When the probe's nonce store was created. A step issued before it is
    #: expired: the store can't know whether it already ran. No skew applies,
    #: so a restart soon after a step was issued can't readmit it. Every probe
    #: sets it; None sets no bound.
    store_started_at: datetime | None = None
    #: The probe's current session (Welcome.session_id). A step issued for
    #: another session, or for none, is a replay: a restart or reconnect starts
    #: a new session, so a captured step can't run again, whatever its times
    #: say (protocol 1.3). Empty admits nothing.
    session_id: str = ""
    #: The latest expires_at of a step whose nonce the probe has forgotten.
    #: A step that expires at or before it is a replay: its nonce may be one
    #: of those forgotten, whatever the probe's clock says now. None sets no
    #: bound.
    forgotten_until: datetime | None = None


def admit(
    envelope: pb.SignedEnvelope, ctx: Context
) -> tuple[pb.TreatmentStep | None, Reason | None]:
    """Runs every check in order: the decoded step, and None when it may run."""
    step = verify(envelope, ctx.keys, ctx.allowed_algorithms)
    if step is None:
        return None, Reason.BAD_SIGNATURE
    checks: tuple[tuple[Callable[[], bool], Reason], ...] = (
        (lambda: step.patient == ctx.patient, Reason.PATIENT_MISMATCH),
        (lambda: _fresh(step, ctx.now, ctx.store_started_at), Reason.EXPIRED),
        (lambda: bool(ctx.session_id) and step.session_id == ctx.session_id, Reason.REPLAY),
        (lambda: not ctx.seen_nonce(step.nonce), Reason.REPLAY),
        (lambda: not _forgotten(step, ctx.forgotten_until), Reason.REPLAY),
        (lambda: ctx.registered(step.remedy), Reason.UNKNOWN_REMEDY),
        (lambda: not ctx.kill_switch, Reason.KILL_SWITCH),
        (lambda: ctx.within_limits(step), Reason.RATE_LIMITED),
        (lambda: _valid(ctx, step), Reason.INVALID_PARAMS),
    )
    for ok, reason in checks:
        if not ok():
            return step, reason
    return step, None


def verify(
    envelope: pb.SignedEnvelope,
    keys: Mapping[str, Key],
    allowed: Iterable[str] = DEFAULT_ALLOWED,
) -> pb.TreatmentStep | None:
    """The step, if the envelope names its pinned key's algorithm, that
    algorithm is allowed, and the signature verifies over the payload."""
    key = keys.get(envelope.key_id)
    if key is None or envelope.algorithm != key.algorithm or key.algorithm not in set(allowed):
        return None
    if not _signature_valid(key, envelope.payload, envelope.signature):
        return None
    step = pb.TreatmentStep()
    try:
        step.ParseFromString(envelope.payload)
    except DecodeError:
        return None
    return step


def _signature_valid(key: Key, payload: bytes, signature: bytes) -> bool:
    try:
        if key.algorithm == MLDSA87:
            mldsa.MLDSA87PublicKey.from_public_bytes(key.public).verify(signature, payload)
        elif key.algorithm == ECDSA_P384:
            pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), key.public)
            pub.verify(signature, payload, ec.ECDSA(hashes.SHA384()))
        elif key.algorithm == ED25519:
            ed25519.Ed25519PublicKey.from_public_bytes(key.public).verify(signature, payload)
        else:
            return False
    except InvalidSignature, ValueError, TypeError:
        return False
    return True


def _fresh(step: pb.TreatmentStep, now: datetime, store_started: datetime | None) -> bool:
    if not step.HasField("expires_at") or not step.HasField("issued_at"):
        return False
    # A time a datetime can't hold, or can't hold plus SKEW, is not fresh.
    try:
        issued = step.issued_at.ToDatetime(tzinfo=UTC)
        expires = step.expires_at.ToDatetime(tzinfo=UTC)
        return (
            now <= expires + SKEW
            and issued <= now + SKEW
            and expires - issued <= MAX_LIFETIME
            and (store_started is None or issued >= store_started)
        )
    except OverflowError, ValueError:
        return False


def _forgotten(step: pb.TreatmentStep, until: datetime | None) -> bool:
    return until is not None and step.expires_at.ToDatetime(tzinfo=UTC) <= until


def _valid(ctx: Context, step: pb.TreatmentStep) -> bool:
    try:
        ctx.validate(step)
    except Exception:  # noqa: BLE001 - any refusal by the remedy means invalid params
        return False
    return True


def read_pinned(paths: Iterable[str | Path]) -> dict[str, Key]:
    """Reads the healer's public key files ({"key_id", "algorithm", "public"},
    base64 key), the format of heals' key files."""
    keys: dict[str, Key] = {}
    for path in paths:
        try:
            data = json.loads(Path(path).read_text())
        except (OSError, ValueError) as err:
            msg = f"{path}: {err}"
            raise ValueError(msg) from err
        algorithm, key_id = data.get("algorithm"), data.get("key_id")
        if algorithm not in ALGORITHMS:
            msg = f"{path}: unknown algorithm {algorithm!r}"
            raise ValueError(msg)
        try:
            public = base64.b64decode(data.get("public", ""), validate=True)
        except (binascii.Error, ValueError) as err:
            msg = f"{path}: bad public key"
            raise ValueError(msg) from err
        if not key_id or not public:
            msg = f"{path}: missing key id or public key"
            raise ValueError(msg)
        keys[key_id] = Key(algorithm=algorithm, public=public)
    return keys
