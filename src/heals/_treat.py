"""Admits and runs signed treatment steps, one at a time.

Each remedy has a deadline (Config.remedy_timeout). A remedy is never started
once its deadline has passed. An async remedy is cancelled at its deadline. A
sync remedy can't be: Python can't stop a running thread, so one that
overruns is reported FAILED "deadline exceeded" and keeps its thread until it
returns. At most ``max_overrunning`` such threads are left behind; while that
many are still running, further remedies fail without starting. Prefer async
remedies for anything that might hang. A remedy's ``validate`` runs the same
way, within the deadline. The kill switch has no lock to wait for, so it can
be set while a step runs. An undo is used up when its rollback starts.

Undo values are bounded: at most ``MAX_UNDO`` are kept, each for at most
``UNDO_TTL``. Past either bound the oldest is forgotten, and a rollback of a
forgotten ref is refused (``invalid_params``, as for any unknown undo_ref).
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import secrets
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from google.protobuf import json_format
from google.protobuf.message import DecodeError

from . import _admission as adm
from ._logtext import quoted
from ._pb import probe_pb2 as pb
from ._types import Params, Remedy, Reversibility

log = logging.getLogger("heals")

#: The most undo values kept; the oldest is forgotten first.
MAX_UNDO = 1000
#: How long an undo value is kept. The healer rolls back within its settle
#: window, minutes after the apply.
UNDO_TTL = timedelta(hours=24)


@dataclass
class _Undo:
    remedy: str
    undo: Any
    at: datetime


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
        self._per_minute = per_minute if per_minute > 0 else 6
        self._timeout = timeout if timeout > 0 else 10.0
        self._allowed = allowed
        self._now = now
        self._lock = threading.Lock()
        self._nonces: dict[bytes, datetime] = {}
        # Steps issued before the store started are refused, so a restart (an
        # empty store) can't readmit a step that already ran.
        self._started = now()
        self._recent: list[datetime] = []
        # Oldest first (insertion order), bounded by count and age.
        self._undo: dict[str, _Undo] = {}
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
                log.warning("heals: treatment refused: its session ended")
                return rejected(envelope, None, adm.Reason.REPLAY)
            now = self._now()
            self._prune(now)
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
                    store_started_at=self._started,
                    session_id=session,
                ),
            )
            # A step refused past the session check spends its nonce as well:
            # sent again later in the session, it is a replay, not a second chance.
            if step is not None and adm.spends_nonce(step, reason):
                self._nonces[step.nonce] = step.expires_at.ToDatetime(tzinfo=UTC) + adm.SKEW
            if reason is not None or step is None:
                log.warning("heals: treatment refused: %s", reason)
                return rejected(envelope, step, reason or adm.Reason.BAD_SIGNATURE)
            self._recent.append(now)
            # Validation may have taken a while: the switch is read again
            # right before the remedy (or rollback) runs.
            if self._kill.is_set():
                log.warning("heals: treatment refused: %s", adm.Reason.KILL_SWITCH)
                return rejected(envelope, step, adm.Reason.KILL_SWITCH)
            # So may the session have ended.
            if not live():
                log.warning("heals: treatment refused: its session ended")
                return rejected(envelope, step, adm.Reason.REPLAY)
            result = self._run(step, params)
            log.info(
                "heals: treatment %s step %d %s %s: %s",
                quoted(step.treatment_id),
                step.step_index,
                pb.Action.Name(step.action),
                quoted(step.remedy),
                pb.Outcome.Name(result.outcome),
            )
            return result

    def _validate(self, step: pb.TreatmentStep, params: Params) -> None:
        remedy = self._remedies[step.remedy]
        if step.action == pb.ACTION_APPLY:
            if remedy.validate is not None:
                # Within the deadline, in a thread of its own like the remedy:
                # a hung validate fails the step instead of holding the probe.
                check = remedy.validate
                err, _ = self._deadline(lambda left: self._call(check, params, left))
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
                undo_value = self._undo.pop(ref).undo
                err, _ = self._deadline(lambda left: self._call(rollback, undo_value, left))
                if err is None:
                    result.outcome = pb.OUTCOME_ROLLED_BACK
                else:
                    result.outcome, result.detail = pb.OUTCOME_FAILED, err
        else:
            err, undo = self._deadline(lambda left: self._call(remedy.apply, params, left))
            if err is None:
                ref = secrets.token_hex(16)
                while len(self._undo) >= self._max_undo:
                    del self._undo[next(iter(self._undo))]
                self._undo[ref] = _Undo(remedy=step.remedy, undo=undo, at=self._now())
                result.outcome, result.undo_ref = pb.OUTCOME_APPLIED, ref
            else:
                result.outcome, result.detail = pb.OUTCOME_FAILED, err
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    def _deadline(self, fn: Callable[[float], Any]) -> tuple[str | None, Any]:
        """Runs fn(seconds left) in a thread of its own, within the deadline:
        (error text or None, value). fn is not started once the deadline has
        passed."""
        deadline = time.monotonic() + self._timeout
        with self._run_lock:
            if self._running >= self._max_overrunning:
                return "earlier remedies still running past their deadline", None
            self._running += 1
        finished = threading.Event()
        box: dict[str, Any] = {}

        def work() -> None:
            try:
                left = deadline - time.monotonic()
                if left <= 0:
                    box["err"] = "deadline exceeded before the remedy started"
                    return
                box["value"] = fn(left)
            except TimeoutError:
                box["err"] = "deadline exceeded"
            except BaseException as err:  # noqa: BLE001 - any failure of a remedy is reported, never raised
                # BaseException too: a remedy that exits with SystemExit,
                # KeyboardInterrupt, GeneratorExit or a CancelledError from an
                # await of its own has failed, not succeeded. This runs in a
                # worker thread, so re-raising would only end that thread.
                box["err"] = _short(f"{type(err).__name__}: {err}")
            finally:
                with self._run_lock:
                    self._running -= 1
                finished.set()

        _spawn(work)
        if not finished.wait(self._timeout):
            return "deadline exceeded", None
        if "err" in box:
            return box["err"], None
        return None, box.get("value")

    @staticmethod
    def _call(fn: Callable[..., Any], arg: Any, left: float) -> Any:
        """Calls a remedy; a coroutine gets the time left and is cancelled then."""
        value = fn(arg)
        if inspect.isawaitable(value):
            return asyncio.run(_within(value, left))
        return value

    def _prune(self, now: datetime) -> None:
        self._nonces = {n: until for n, until in self._nonces.items() if until >= now}
        self._recent = [t for t in self._recent if now - t < timedelta(minutes=1)]
        self._undo = {r: u for r, u in self._undo.items() if now - u.at < self._undo_ttl}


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
    """A REJECTED result, naming the step when the payload can be read."""
    if step is None:
        step = pb.TreatmentStep()
        try:
            step.ParseFromString(envelope.payload)
        except DecodeError:
            step = pb.TreatmentStep()
    return pb.TreatmentResult(
        treatment_id=step.treatment_id,
        step_index=step.step_index,
        outcome=pb.OUTCOME_REJECTED,
        reject_reason=reason.wire(),
    )


def _short(text: str) -> str:
    return text[:200]
