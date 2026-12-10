"""Admits and runs signed treatment steps, one at a time."""

from __future__ import annotations

import asyncio
import inspect
import logging
import secrets
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from google.protobuf import json_format
from google.protobuf.message import DecodeError

from . import _admission as adm
from ._pb import probe_pb2 as pb
from ._types import Params, Remedy, Reversibility

log = logging.getLogger("heals")


@dataclass
class _Undo:
    remedy: str
    undo: Any


class Executor:
    """The probe's side of treatments: admission, then the remedy with a deadline.

    A remedy that raises or overruns its deadline is reported as failed and
    never takes the service down. Python can't stop a running thread, so an
    overrunning remedy keeps its worker thread until it returns.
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
    ) -> None:
        self._patient = patient
        self._keys = keys
        self._remedies = remedies
        self._kill = kill_switch
        self._per_minute = per_minute if per_minute > 0 else 6
        self._timeout = timeout if timeout > 0 else 10.0
        self._allowed = allowed
        self._now = now
        self._lock = threading.Lock()
        self._nonces: dict[bytes, datetime] = {}
        self._recent: list[datetime] = []
        self._undo: dict[str, _Undo] = {}
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="heals-remedy")

    def set_kill_switch(self, on: bool) -> None:
        with self._lock:
            self._kill = on

    def handle(self, envelope: pb.SignedEnvelope) -> pb.TreatmentResult:
        """Admits and runs one step; always answers with a result."""
        with self._lock:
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
                    kill_switch=self._kill,
                    within_limits=lambda _s: len(self._recent) < self._per_minute,
                    validate=validate,
                    allowed_algorithms=self._allowed,
                ),
            )
            if reason is not None or step is None:
                log.warning("heals: treatment refused: %s", reason)
                return _rejected(envelope, step, reason or adm.Reason.BAD_SIGNATURE)
            self._nonces[step.nonce] = step.expires_at.ToDatetime(tzinfo=UTC) + adm.SKEW
            self._recent.append(now)
            result = self._run(step, params)
            log.info(
                "heals: treatment %s step %d %s %s: %s",
                step.treatment_id,
                step.step_index,
                pb.Action.Name(step.action),
                step.remedy,
                pb.Outcome.Name(result.outcome),
            )
            return result

    def _validate(self, step: pb.TreatmentStep, params: Params) -> None:
        remedy = self._remedies[step.remedy]
        if step.action == pb.ACTION_APPLY:
            if remedy.validate is not None:
                self._call(remedy.validate, params)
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
                err, _ = self._deadline(lambda: self._call(rollback, self._undo[ref].undo))
                if err is None:
                    result.outcome = pb.OUTCOME_ROLLED_BACK
                    del self._undo[ref]
                else:
                    result.outcome, result.detail = pb.OUTCOME_FAILED, err
        else:
            err, undo = self._deadline(lambda: self._call(remedy.apply, params))
            if err is None:
                ref = secrets.token_hex(16)
                self._undo[ref] = _Undo(remedy=step.remedy, undo=undo)
                result.outcome, result.undo_ref = pb.OUTCOME_APPLIED, ref
            else:
                result.outcome, result.detail = pb.OUTCOME_FAILED, err
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    def _deadline(self, fn: Callable[[], Any]) -> tuple[str | None, Any]:
        """Runs fn in a worker with the deadline: (error text or None, value)."""
        future = self._pool.submit(fn)
        try:
            return None, future.result(timeout=self._timeout)
        except FutureTimeout:
            return "deadline exceeded", None
        except Exception as err:  # noqa: BLE001 - any failure of a remedy is reported, never raised
            return _short(f"{type(err).__name__}: {err}"), None

    @staticmethod
    def _call(fn: Callable[..., Any], arg: Any) -> Any:
        if inspect.iscoroutinefunction(fn):
            return asyncio.run(fn(arg))
        value = fn(arg)
        if inspect.isawaitable(value):
            return asyncio.run(_await(value))
        return value

    def _prune(self, now: datetime) -> None:
        self._nonces = {n: until for n, until in self._nonces.items() if until >= now}
        self._recent = [t for t in self._recent if now - t < timedelta(minutes=1)]


async def _await(value: Any) -> Any:
    return await value


def _rejected(
    envelope: pb.SignedEnvelope, step: pb.TreatmentStep | None, reason: adm.Reason
) -> pb.TreatmentResult:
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
