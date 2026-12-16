"""Admits and runs signed treatment steps, one at a time.

Each remedy has a deadline (Config.remedy_timeout). A remedy is never started
once its deadline has passed. An async remedy is cancelled at its deadline;
what it did before may stay, so it counts as a change (no older step is
rolled back here over it). A sync remedy can't be: Python can't stop a running thread, so one that
overruns is reported FAILED, with an undo_ref, and keeps its thread until it
returns; if it still completes, its undo is kept under that ref (or rolled
back here at once when that result was undelivered, unless another step
applied after it started). At most
``max_overrunning`` such threads are left behind; while that many are still
running, further remedies fail without starting. Prefer async
remedies for anything that might hang. A remedy's ``validate`` runs the same
way, within the deadline. The kill switch has no lock to wait for, so it can
be set while a step runs. An undo is used up when its rollback starts.

Undo values are bounded: at most ``MAX_UNDO`` are kept, each for at most
``UNDO_TTL``. Past either bound the oldest is forgotten, and a rollback of a
forgotten ref is refused (``invalid_params``, as for any unknown undo_ref).

A remedy's error text goes out valid UTF-8 and cut to 200 characters; an
error whose text can't be rendered is reported by its type name, and is
still a failure. Anything that goes wrong after a remedy started is FAILED,
never REJECTED. A thread that can't be started fails the step ("could not
start"); a rollback that never started (no thread, earlier remedies still
running past their deadline, or its deadline passed before it got going)
keeps its undo.

Refusals are logged sampled: the first, then every 100th, with the count.
After ``MAX_BAD_SIGNATURES`` steps in a minute refused for a bad signature,
or with a valid one but for another patient, expired or replayed, further
steps are refused ``rate_limited`` without checking their signature, until
the minute has passed: a peer without the signing key can't keep the probe
verifying, not even by replaying one step it captured.

A step applied whose result never reached the healer (its session ended
first; see ``undelivered``) is rolled back here, when its remedy can be
undone and the kill switch is off: the healer takes a result only on the
session it sent the step on, marks the step unknown and freezes the
patient, and without the undo_ref it can't roll back itself. With a healer
of protocol 1.4 or later the link keeps such a result and sends it again
after the reconnect instead; only one given up unsent comes here.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from google.protobuf import json_format

from . import _admission as adm
from ._logtext import quoted
from ._pb import probe_pb2 as pb
from ._text import describe
from ._types import Params, Remedy, Reversibility

log = logging.getLogger("heals")

#: The most undo values kept; the oldest is forgotten first.
MAX_UNDO = 1000
#: How long an undo value is kept. The healer rolls back within its settle
#: window, minutes after the apply.
UNDO_TTL = timedelta(hours=24)
#: How long a spent nonce is kept, in seconds (monotonic): past the longest a
#: step may be valid, and the skew either side of it.
NONCE_KEPT = (adm.MAX_LIFETIME + 2 * adm.SKEW).total_seconds()
#: Bad signatures in a minute past which steps are refused unchecked.
MAX_BAD_SIGNATURES = 10
#: Refusals that cost a signature check and run nothing: a bad signature, and
#: a valid one on a step for another patient, expired or replayed (one old
#: signed step sent again and again). They count towards MAX_BAD_SIGNATURES.
_COSTLY = frozenset(
    {adm.Reason.BAD_SIGNATURE, adm.Reason.PATIENT_MISMATCH, adm.Reason.EXPIRED, adm.Reason.REPLAY}
)


class _StartError(Exception):
    """A remedy never started (no thread, too many overrunning, or its
    deadline passed first): nothing ran."""


_NOT_STARTED = "deadline exceeded before the remedy started"
_OVERRAN = "overran deadline"
_DEADLINE = "deadline exceeded"


@dataclass
class _Undo:
    remedy: str
    undo: Any
    at: float  # when it was kept, monotonic
    seq: int = 0  # the order of the changes (see Executor._seq): highest is newest


@dataclass
class _Late:
    """A sync remedy that overran and may still complete."""

    start: int  # its own seq, taken as it overran: changes above came after it
    undelivered: bool = False  # its result never went out: undone as it lands


class Executor:
    """The probe's side of treatments: admission, then the remedy with a deadline.

    A remedy that raises or overruns its deadline is reported as failed and
    never takes the service down (see the module notes on deadlines).
    """

    def __init__(
        self,
        *,
        patient: str,
        keys: Mapping[str, adm.Key],
        remedies: Mapping[str, Remedy],
        kill_switch: bool = False,
        per_minute: int = 6,
        timeout: float = 10.0,
        allowed: tuple[str, ...] = adm.DEFAULT_ALLOWED,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        monotonic: Callable[[], float] = time.monotonic,
        max_overrunning: int = 4,
        max_undo: int = MAX_UNDO,
        undo_ttl: timedelta = UNDO_TTL,
    ) -> None:
        self._patient = patient
        self._keys = keys
        self._remedies = remedies
        # The kill switch has no lock of its own to wait for: it can be set
        # while a step validates or runs (which holds _lock).
        self._kill = threading.Event()
        if kill_switch:
            self._kill.set()
        # 0 refuses every step (rate_limited): an owner's choice, not a default.
        self._per_minute = max(per_minute, 0)
        self._timeout = timeout if timeout > 0 else 10.0
        self._allowed = allowed
        # The wall clock is read only to judge a step's times against the
        # healer's. Everything the executor keeps (nonces, the rate windows,
        # undo values) ages by the monotonic clock, so a wall clock stepped
        # forward or back (NTP, a VM resume) leaves no lasting state behind.
        self._now = now
        self._monotonic = monotonic
        self._lock = threading.Lock()
        # Spent nonces: when each was seen (monotonic) and its step's expiry.
        # One is forgotten NONCE_KEPT after it was seen, by when its step has
        # expired whatever the clocks say; _forgotten_until then keeps the
        # latest expiry forgotten, and a step that expires at or before it is
        # a replay (adm.Context.forgotten_until). That expiry is the healer's,
        # signed: no reading of this host's clock can make a forgotten step
        # fresh again.
        self._nonces: dict[bytes, tuple[float, datetime]] = {}
        self._forgotten_until: datetime | None = None
        # When the store started (monotonic): steps issued before it are
        # refused, so a restart (an empty store) can't readmit a step that
        # already ran. Its wall time is worked out for each step from the
        # time elapsed since, so a clock that was wrong at start and is
        # corrected later doesn't keep refusing every step.
        self._started = monotonic()
        self._recent: list[float] = []
        # When steps with a bad signature came, within the last minute.
        self._bad: list[float] = []
        self._refused = 0
        # Oldest first (insertion order), bounded by count and age.
        self._undo: dict[str, _Undo] = {}
        # Counts the changes made here: each apply kept or overrun takes the
        # next (its undo's seq, or its _Late start), and each rollback the
        # healer asked for takes one too. An undo is run here only on a state
        # no change has touched since its apply.
        self._seq = 0
        # Sync remedies that overran and may still complete, by undo ref:
        # once their (FAILED) result was undelivered, the undo is rolled back
        # here as it lands instead of kept, unless anything changed after it
        # started.
        self._late: dict[str, _Late] = {}
        self._max_undo = max_undo if max_undo > 0 else MAX_UNDO
        self._undo_ttl = undo_ttl if undo_ttl > timedelta(0) else UNDO_TTL
        self._max_overrunning = max_overrunning if max_overrunning > 0 else 4
        self._running = 0  # remedy threads alive, under _run_lock
        self._run_lock = threading.Lock()

    def set_kill_switch(self, on: bool) -> None:
        if on:
            self._kill.set()
        else:
            self._kill.clear()

    def handle(
        self,
        envelope: pb.SignedEnvelope,
        session: str,
        live: Callable[[], bool] = lambda: True,
    ) -> pb.TreatmentResult:
        """Admits and runs one step that arrived on the link session `session`
        (Welcome's; a step issued for any other session is a replay). Always
        answers with a result.

        `live` says whether that session still is: a step still queued (waiting
        for another step to finish) when its session ends is refused as a
        replay, without running, since its result and undo_ref could no longer
        reach the healer."""
        with self._lock:
            if not live():
                return self._refuse(envelope, None, adm.Reason.REPLAY, "its session ended")
            now = self._now()
            mono = self._monotonic()
            self._prune(mono)
            # A flood of bad signatures is refused without checking each one.
            if len(self._bad) >= MAX_BAD_SIGNATURES:
                return self._refuse(
                    envelope, None, adm.Reason.RATE_LIMITED, "too many bad signatures"
                )
            params: dict[str, Any] = {}

            def validate(step: pb.TreatmentStep) -> None:
                params.update(json_format.MessageToDict(step.params))
                self._validate(step, params)

            step, reason = adm.admit(
                envelope,
                adm.Context(
                    keys=self._keys,
                    patient=self._patient,
                    now=now,
                    seen_nonce=lambda n: n in self._nonces,
                    registered=lambda name: name in self._remedies,
                    kill_switch=self._kill.is_set(),
                    within_limits=lambda _s: len(self._recent) < self._per_minute,
                    validate=validate,
                    allowed_algorithms=self._allowed,
                    store_started_at=now - timedelta(seconds=mono - self._started),
                    session_id=session,
                    forgotten_until=self._forgotten_until,
                ),
            )
            # A step refused past the session check spends its nonce as well:
            # sent again later in the session, it is a replay, not a second chance.
            if step is not None and adm.spends_nonce(step, reason):
                self._nonces[step.nonce] = (mono, step.expires_at.ToDatetime(tzinfo=UTC))
            if reason is not None or step is None:
                reason = reason or adm.Reason.BAD_SIGNATURE
                if reason in _COSTLY:
                    self._bad.append(mono)
                elif reason == adm.Reason.INVALID_PARAMS:
                    # Refused by validation, which comes after the rate limit
                    # and may run the remedy's own validate: it counts as a
                    # step, so refused ones can't repeat it without limit.
                    self._recent.append(mono)
                return self._refuse(envelope, step, reason)
            self._recent.append(mono)
            # Validation may have taken a while: the switch is read again
            # right before the remedy (or rollback) runs.
            if self._kill.is_set():
                return self._refuse(envelope, step, adm.Reason.KILL_SWITCH)
            # So may the session have ended.
            if not live():
                return self._refuse(envelope, step, adm.Reason.REPLAY, "its session ended")
            try:
                result = self._run(step, params)
            except Exception as err:  # noqa: BLE001 - the remedy may have run: failed, not refused
                result = pb.TreatmentResult(
                    treatment_id=step.treatment_id,
                    step_index=step.step_index,
                    outcome=pb.OUTCOME_FAILED,
                    detail=describe(err),
                )
            log.info(
                "heals: treatment %s step %d %s %s: %s",
                quoted(step.treatment_id),
                step.step_index,
                pb.Action.Name(step.action),
                quoted(step.remedy),
                pb.Outcome.Name(result.outcome),
            )
            return result

    def _refuse(
        self,
        envelope: pb.SignedEnvelope,
        step: pb.TreatmentStep | None,
        reason: adm.Reason,
        why: str = "",
    ) -> pb.TreatmentResult:
        """A REJECTED result, logged sampled: the first refusal, then every
        100th, so a peer can't flood the log."""
        self._refused += 1
        if self._refused == 1 or self._refused % 100 == 0:
            log.warning(
                "heals: treatment refused: %s%s (%d refused so far)",
                reason,
                f" ({why})" if why else "",
                self._refused,
            )
        return rejected(envelope, step, reason)

    def undelivered(self, result: pb.TreatmentResult) -> None:
        """A step applied here whose result never reached the healer: rolled
        back now, when its remedy can be undone and the kill switch is off.
        The healer can't: it never learned the undo_ref."""
        self.undelivered_many([result])

    def undelivered_many(self, results: Sequence[pb.TreatmentResult]) -> None:
        """Several undelivered results (those a session left behind), rolled
        back as undelivered does, newest apply first and under one hold of
        the lock: each undo restores the state its apply found, so undoing
        an older step first would let a newer undo bring its effect back.

        One is not rolled back (it is logged) once a step from outside the
        batch has applied after it, such as one from the next session that
        ran first, or one that started after it overran and may still
        complete, or the healer has rolled back another step since: its
        undo would overwrite that change. Nor is one
        older than a step of the batch that wasn't rolled back (forward
        only, or its rollback failed): that step's effect stays. The healer
        marks an undelivered step unknown and freezes the patient."""
        refs = [r.undo_ref for r in results if r.outcome == pb.OUTCOME_APPLIED and r.undo_ref]
        overran = [r.undo_ref for r in results if r.outcome == pb.OUTCOME_FAILED and r.undo_ref]
        if not refs and not overran:
            return
        with self._lock:
            for ref in overran:
                if ref in self._late:
                    # Still running: rolled back here if it completes.
                    self._late[ref].undelivered = True
                    log.warning(
                        "heals: undelivered step overran; rolled back if it completes: %s", ref
                    )
                elif ref in self._undo:
                    refs.append(ref)  # it completed meanwhile
            refs.sort(key=lambda ref: self._undo[ref].seq if ref in self._undo else 0, reverse=True)
            ours = {self._undo[ref].seq for ref in refs if ref in self._undo}
            stays = False  # a newer step of the batch was not rolled back
            for ref in refs:
                kept = self._undo.get(ref)
                if stays:
                    log.warning(
                        "heals: undo_ref %s not rolled back here: a newer one stays applied", ref
                    )
                elif kept is not None and self._newer_apply(kept.seq, ours):
                    log.warning(
                        "heals: undo_ref %s not rolled back here: a newer step has applied "
                        "or been rolled back since",
                        ref,
                    )
                    stays = True
                elif kept is not None and any(
                    late.start >= kept.seq for late in self._late.values()
                ):
                    log.warning(
                        "heals: undo_ref %s not rolled back here: a newer step that overran "
                        "may still complete",
                        ref,
                    )
                    stays = True
                else:
                    stays = not self._roll_back_here(ref)

    def _newer_apply(self, seq: int, ours: set[int]) -> bool:
        """Whether a step applied after the one with seq, other than those in
        ours (the batch being rolled back): undoing it now would restore the
        state from before it over that newer step's effect, which the healer
        holds as applied. Every apply takes the next seq, so one whose undo
        is no longer kept counts too. Under the lock."""
        return self._seq - seq > sum(1 for s in ours if s > seq)

    def _roll_back_here(self, ref: str) -> bool:
        """The local rollback of an undelivered step; whether it rolled the
        step back. Under the lock."""
        kept = self._undo.get(ref)
        remedy = self._remedies.get(kept.remedy) if kept else None
        if kept is None or remedy is None or remedy.rollback is None:
            log.warning("heals: undo_ref %s can't be rolled back here", ref)
            return False
        if remedy.reversibility == Reversibility.FORWARD_ONLY:
            log.warning("heals: undo_ref %s is forward only; not rolled back", ref)
            return False
        if self._kill.is_set():
            log.warning("heals: undo_ref %s not rolled back: kill switch on", ref)
            return False
        rollback, undo_value = remedy.rollback, kept.undo
        del self._undo[ref]
        try:
            err, _ = self._deadline(lambda left: self._call(rollback, undo_value, left))
        except _StartError as failed:
            self._undo[ref] = kept
            err = str(failed)
        if err is None:
            log.warning("heals: undo_ref %s rolled back locally", ref)
            return True
        log.warning("heals: undo_ref %s: local rollback failed: %s", ref, quoted(err))
        return False

    def _validate(self, step: pb.TreatmentStep, params: Params) -> None:
        remedy = self._remedies[step.remedy]
        if step.action == pb.ACTION_APPLY:
            if remedy.validate is not None:
                # Within the deadline, in a thread of its own like the remedy:
                # a hung validate fails the step instead of holding the probe.
                check = remedy.validate
                try:
                    err, _ = self._deadline(lambda left: self._call(check, params, left))
                except _StartError as failed:
                    err = str(failed)
                if err is not None:
                    raise ValueError(err)
            return
        if step.action == pb.ACTION_ROLLBACK:
            undo = self._undo.get(step.undo_ref)
            if undo is None or undo.remedy != step.remedy:
                msg = "unknown undo_ref"
                raise ValueError(msg)
            return
        msg = "unknown action"
        raise ValueError(msg)

    def _run(self, step: pb.TreatmentStep, params: Params) -> pb.TreatmentResult:
        remedy = self._remedies[step.remedy]
        started = time.monotonic()
        result = pb.TreatmentResult(treatment_id=step.treatment_id, step_index=step.step_index)
        if step.action == pb.ACTION_ROLLBACK:
            ref = step.undo_ref
            result.undo_ref = ref
            if remedy.rollback is None or remedy.reversibility == Reversibility.FORWARD_ONLY:
                result.outcome, result.detail = pb.OUTCOME_FAILED, "forward_only"
            else:
                rollback = remedy.rollback
                # The undo is used up when its rollback starts, whatever the
                # outcome: one that fails or overruns can't run a second time.
                kept = self._undo.pop(ref)
                try:
                    err, _ = self._deadline(lambda left: self._call(rollback, kept.undo, left))
                    # A change too: an older step undone under a newer one
                    # changes the state the newer one's undo would restore.
                    self._seq += 1
                except _StartError as failed:
                    # It never started: the undo stays for another try.
                    self._undo[ref] = kept
                    err = str(failed)
                if err is None:
                    result.outcome = pb.OUTCOME_ROLLED_BACK
                else:
                    result.outcome, result.detail = pb.OUTCOME_FAILED, err
        else:
            # The undo ref is chosen up front: a sync remedy that overruns is
            # reported FAILED with it, and if it still completes, its undo is
            # kept under it (see _keep_late), so it can still be rolled back.
            ref = secrets.token_hex(16)
            name = step.remedy
            try:
                err, undo = self._deadline(
                    lambda left: self._call(remedy.apply, params, left),
                    # A coroutine is cancelled at its deadline: it can't land.
                    late=None
                    if inspect.iscoroutinefunction(remedy.apply)
                    else lambda u: self._keep_late(ref, name, u),
                )
            except _StartError as failed:
                err, undo = str(failed), None
            if err is None:
                self._keep(ref, name, undo)
                result.outcome, result.undo_ref = pb.OUTCOME_APPLIED, ref
            elif err == _OVERRAN:
                # Its own seq: another apply that overruns after it, with
                # nothing kept between, is still newer.
                self._seq += 1
                self._late[ref] = _Late(self._seq)
                result.outcome, result.undo_ref = pb.OUTCOME_FAILED, ref
                result.detail = (
                    f"overran deadline; if it still completes, undo_ref {ref} rolls it back"
                )
            elif err == _DEADLINE:
                # Cancelled at its deadline (a coroutine): what it did before,
                # or handed to a thread, may stay. A change, so no older step
                # is rolled back here over it.
                self._seq += 1
                result.outcome, result.detail = pb.OUTCOME_FAILED, err
            else:
                result.outcome, result.detail = pb.OUTCOME_FAILED, err
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    def _keep(self, ref: str, remedy: str, undo: Any, seq: int | None = None) -> None:
        """Keeps an undo under ref, forgetting the oldest past max_undo: the
        newest change, or under seq (an apply that overran). Under the
        lock."""
        while len(self._undo) >= self._max_undo:
            del self._undo[min(self._undo, key=lambda r: self._undo[r].seq)]
        if seq is None:
            self._seq += 1
            seq = self._seq
        self._undo[ref] = _Undo(remedy=remedy, undo=undo, at=self._monotonic(), seq=seq)

    def _keep_late(self, ref: str, remedy: str, undo: Any) -> None:
        """A remedy reported FAILED for overrunning has completed after all:
        its undo is kept under the ref that result carried, so the healer can
        roll it back; or, when that result was undelivered, it is rolled back
        here at once.

        Unless anything changed after it started (another step applied or
        overran, or the healer rolled one back): the undo is kept in the
        order the apply started, older than those changes (so
        undelivered_many sees them as newer too), and never rolled back
        here, which would overwrite them."""
        with self._lock:
            late = self._late.pop(ref, None)
            self._keep(ref, remedy, undo, None if late is None else late.start)
            if late is not None and self._seq != late.start:
                log.warning(
                    "heals: remedy %s completed after its deadline, after a newer step "
                    "applied or was rolled back; its undo is kept as undo_ref %s, "
                    "not rolled back here",
                    quoted(remedy),
                    ref,
                )
                return
            if late is not None and late.undelivered:
                self._roll_back_here(ref)
                return
        log.warning(
            "heals: remedy %s completed after its deadline; its undo is kept as undo_ref %s",
            quoted(remedy),
            ref,
        )

    def _deadline(
        self, fn: Callable[[float], Any], late: Callable[[Any], None] | None = None
    ) -> tuple[str | None, Any]:
        """Runs fn(seconds left) in a thread of its own, within the deadline:
        (error text or None, value). With late, fn that overran (it started,
        and its thread still runs) is _OVERRAN, and late gets its value if it
        still returns one. Raises _StartError when fn never started:
        its thread can't be started, earlier remedies still run past their
        deadline, or the deadline passed before the thread got going (then fn
        is never started)."""
        deadline = time.monotonic() + self._timeout
        with self._run_lock:
            if self._running >= self._max_overrunning:
                raise _StartError("earlier remedies still running past their deadline")
            self._running += 1
        finished = threading.Event()
        box: dict[str, Any] = {}
        # Whether fn started, or the caller gave up on it first: decided once,
        # under gate, so a caller that says "never started" is right.
        gate = threading.Lock()
        state = {"started": False, "abandoned": False, "done": False, "late": False}

        def work() -> None:
            try:
                with gate:
                    left = deadline - time.monotonic()
                    if state["abandoned"] or left <= 0:
                        box["not_started"] = True
                        return
                    state["started"] = True
                box["value"] = fn(left)
            except TimeoutError:
                box["err"] = _DEADLINE
            except BaseException as err:  # noqa: BLE001 - any failure of a remedy is reported, never raised
                # BaseException too: a remedy that exits with SystemExit,
                # KeyboardInterrupt, GeneratorExit or a CancelledError from an
                # await of its own has failed, not succeeded. This runs in a
                # worker thread, so re-raising would only end that thread.
                # describe never raises: an error whose text can't be
                # rendered is its type name, and still a failure.
                box["err"] = describe(err)
            finally:
                with self._run_lock:
                    self._running -= 1
                finished.set()
                with gate:
                    state["done"] = True
                    landed = state["late"] and "value" in box
            if landed and late is not None:
                late(box["value"])

        try:
            _spawn(work)
        except Exception as err:  # at the thread limit: nothing ran
            with self._run_lock:
                self._running -= 1
            raise _StartError("could not start: " + describe(err)) from err
        if not finished.wait(self._timeout):
            with gate:
                if not state["started"]:
                    state["abandoned"] = True
                    raise _StartError(_NOT_STARTED)
                if not state["done"]:
                    state["late"] = True
                    return (_OVERRAN if late is not None else _DEADLINE), None
        if "not_started" in box:
            raise _StartError(_NOT_STARTED)
        if "err" in box:
            return box["err"], None
        if "value" not in box:
            return "remedy ended without a result", None
        return None, box["value"]

    @staticmethod
    def _call(fn: Callable[..., Any], arg: Any, left: float) -> Any:
        """Calls a remedy; a coroutine gets the time left and is cancelled then."""
        value = fn(arg)
        if inspect.isawaitable(value):
            return asyncio.run(_within(value, left))
        return value

    def _prune(self, now: float) -> None:
        """Forgets what has aged out, by the monotonic clock (now)."""
        kept: dict[bytes, tuple[float, datetime]] = {}
        for nonce, (seen, expires) in self._nonces.items():
            if now - seen <= NONCE_KEPT:
                kept[nonce] = (seen, expires)
            elif self._forgotten_until is None or expires > self._forgotten_until:
                self._forgotten_until = expires
        self._nonces = kept
        self._recent = [t for t in self._recent if now - t < 60]
        self._bad = [t for t in self._bad if now - t < 60]
        ttl = self._undo_ttl.total_seconds()
        self._undo = {r: u for r, u in self._undo.items() if now - u.at < ttl}


async def _within(value: Any, left: float) -> Any:
    async with asyncio.timeout(left):
        return await value


def _spawn(work: Callable[[], None]) -> None:
    """Starts work in a daemon thread, so a hung remedy never holds the
    process open at exit."""
    threading.Thread(target=work, daemon=True, name="heals-remedy").start()


def rejected(
    envelope: pb.SignedEnvelope, step: pb.TreatmentStep | None, reason: adm.Reason
) -> pb.TreatmentResult:
    """A REJECTED result, naming the step. Without a verified step its ids
    come from the unverified payload, read by label (they only name the
    answer)."""
    treatment_id, step_index = (
        (step.treatment_id, step.step_index) if step is not None else label(envelope.payload)
    )
    return pb.TreatmentResult(
        treatment_id=treatment_id,
        step_index=step_index,
        outcome=pb.OUTCOME_REJECTED,
        reject_reason=reason.wire(),
    )


#: The most fields label reads. A TreatmentStep has about a dozen, its ids
#: first; a payload of thousands of tiny fields can't make a refusal walk
#: them all in Python.
MAX_LABEL_FIELDS = 32


def label(payload: bytes) -> tuple[str, int]:
    """The treatment_id (field 1) and step_index (field 2) of an unverified
    TreatmentStep payload, read off the wire: every other field is skipped
    by its wire type, never decoded, so a peer without the signing key can't
    make a refusal cost a parse of its params. ("", 0) when the payload is
    not well formed; only the first MAX_LABEL_FIELDS fields are read, and
    past them the label is what those gave."""
    treatment_id, step_index = b"", 0
    i, n = 0, len(payload)
    try:
        for _ in range(MAX_LABEL_FIELDS):
            if i >= n:
                break
            tag, i = _varint(payload, i)
            field, wire = tag >> 3, tag & 7
            if wire == 0:
                value, i = _varint(payload, i)
                if field == 2:
                    step_index = value & 0xFFFFFFFF
            elif wire == 2:
                size, i = _varint(payload, i)
                if i + size > n:
                    return "", 0
                if field == 1:
                    treatment_id = payload[i : i + size]
                i += size
            elif wire in (1, 5):
                i += 8 if wire == 1 else 4
                if i > n:
                    return "", 0
            else:
                return "", 0
        return treatment_id.decode(), step_index
    except IndexError, UnicodeDecodeError:
        return "", 0


def _varint(data: bytes, i: int) -> tuple[int, int]:
    """The varint at data[i] and the index past it; IndexError when it is
    cut short or longer than 10 bytes."""
    value = 0
    for shift in range(0, 70, 7):
        b = data[i]
        i += 1
        value |= (b & 0x7F) << shift
        if b < 0x80:
            return value, i
    raise IndexError
