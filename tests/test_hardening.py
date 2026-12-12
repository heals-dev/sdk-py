"""Bounds and failure paths: undelivered results, bounded replies, fair
flushes, poison batches, signal data, error text, thread starts, sampled
refusal logs and the bad-signature limit."""

from __future__ import annotations

import asyncio
import logging
import threading
import types
from datetime import UTC, datetime, timedelta
from typing import Any

import h2.config
import h2.connection
import pytest
from conftest import Signer, wait_until
from cryptography.hazmat.primitives.asymmetric import mldsa
from google.protobuf.struct_pb2 import Struct

import heals
from heals import _admission as adm
from heals import _link
from heals import _treat as heals_treat
from heals._link import Link
from heals._pb import probe_pb2 as pb
from heals._treat import Executor


def link_for(**kw: Any) -> Link:
    return Link(addr="127.0.0.1:1", patient="p", probe_kind="sdk-py", probe_version="0", **kw)


def nested(levels: int) -> dict[str, Any]:
    """A dict nested `levels` deep: {"a": {"a": ... {}}}."""
    d: dict[str, Any] = {}
    for _ in range(levels - 1):
        d = {"a": d}
    return d


class UnprintableError(Exception):
    def __str__(self) -> str:
        raise ValueError("can't render")


def executor(signer: Signer, remedies: dict[str, heals.Remedy], **kw: Any) -> Executor:
    return Executor(
        patient="payments",
        keys=adm.read_pinned([signer.path]),
        remedies=remedies,
        per_minute=kw.pop("per_minute", 1000),
        timeout=kw.pop("timeout", 1.0),
        **kw,
    )


def counter() -> tuple[list[int], heals.Remedy]:
    state = [0]

    def apply(_p: heals.Params) -> int:
        state[0] += 1
        return 1

    def rollback(by: int) -> None:
        state[0] -= by

    return state, heals.Remedy(name="bump", description="d", apply=apply, rollback=rollback)


# ---- Receive limit ----------------------------------------------------------


def test_a_message_over_64_kib_ends_the_session(serve) -> None:
    assert _link.MAX_RECV_BYTES == 64 << 10
    s = serve("large")
    p = heals.Probe(heals.Config(patient="payments", healer=s.addr, min_backoff=0.02))
    p.start()
    try:
        s.healer.next("hello", 15)
        s.healer.next("hello", 15)
    finally:
        p.stop()


# ---- Undelivered results ----------------------------------------------------


def test_a_result_finished_after_its_session_ended_is_handed_on() -> None:
    """The session ends while the step runs: the result can't go out, so it
    is handed to the undelivered path (which rolls an applied step back)."""
    started, after = threading.Event(), threading.Event()
    lost: list[pb.TreatmentResult] = []

    def treat(_envelope: pb.SignedEnvelope, _session: str, _live: Any) -> pb.TreatmentResult:
        started.set()
        after.wait(5)
        return pb.TreatmentResult(treatment_id="t1", outcome=pb.OUTCOME_APPLIED, undo_ref="u1")

    link = link_for(treat=treat, undelivered=lost.extend)
    request = pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=pb.SignedEnvelope()))

    class Call:
        sent = False

        async def recv_message(self) -> pb.HealerMessage | None:
            if not self.sent:
                self.sent = True
                return request
            while not started.is_set():
                await asyncio.sleep(0.01)
            return None

        async def send_message(self, _msg: pb.ProbeMessage) -> None:
            return None

    async def run() -> None:
        welcome = pb.Welcome(session_id="s-1", heartbeat_seconds=60)
        await link._serve(Call(), welcome, asyncio.Queue())  # type: ignore[arg-type]

    asyncio.run(run())
    after.set()
    wait_until(lambda: lost)
    assert lost[0].undo_ref == "u1"
    wait_until(lambda: link.stats().treating == 0)


def test_a_result_queued_but_not_sent_when_its_session_ends_is_handed_on() -> None:
    lost: list[pb.TreatmentResult] = []
    stuck = asyncio.Event()

    def treat(_envelope: pb.SignedEnvelope, _session: str, _live: Any) -> pb.TreatmentResult:
        return pb.TreatmentResult(treatment_id="t1", outcome=pb.OUTCOME_APPLIED, undo_ref="u2")

    link = link_for(treat=treat, undelivered=lost.extend, flush_every=60)
    request = pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=pb.SignedEnvelope()))
    out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()

    class Call:
        sent = False

        async def recv_message(self) -> pb.HealerMessage | None:
            if not self.sent:
                self.sent = True
                return request
            # The result is queued behind the stuck send.
            while not any(m.WhichOneof("body") == "treatment_result" for m in out._queue):  # type: ignore[attr-defined]
                await asyncio.sleep(0.01)
            return None

        async def send_message(self, _msg: pb.ProbeMessage) -> None:
            await stuck.wait()  # the healer stopped reading

    async def run() -> None:
        out.put_nowait(pb.ProbeMessage(heartbeat=pb.Heartbeat()))
        welcome = pb.Welcome(session_id="s-1", heartbeat_seconds=60)
        await link._serve(Call(), welcome, out)  # type: ignore[arg-type]

    asyncio.run(run())
    wait_until(lambda: lost)
    assert lost[0].undo_ref == "u2"


def test_an_undelivered_applied_step_is_rolled_back_here(signer) -> None:
    state, bump = counter()
    ex = executor(signer, {"bump": bump})
    result = ex.handle(signer.sign(), "s-1")
    assert (result.outcome, state[0]) == (pb.OUTCOME_APPLIED, 1)
    ex.undelivered(result)
    assert state[0] == 0
    # The undo is used up: a rollback the healer might still send is refused.
    back = ex.handle(signer.sign(action=pb.ACTION_ROLLBACK, undo_ref=result.undo_ref), "s-1")
    assert back.reject_reason == pb.REJECT_REASON_INVALID_PARAMS


def test_an_undelivered_step_is_not_rolled_back_with_the_kill_switch_on(signer) -> None:
    state, bump = counter()
    ex = executor(signer, {"bump": bump})
    result = ex.handle(signer.sign(), "s-1")
    ex.set_kill_switch(True)
    ex.undelivered(result)
    assert state[0] == 1


def test_a_result_whose_send_failed_is_logged_not_rolled_back(caplog) -> None:
    lost: list[pb.TreatmentResult] = []
    link = link_for(undelivered=lost.extend)

    class Broken:
        async def send_message(self, _msg: pb.ProbeMessage) -> None:
            raise ConnectionError("reset")

    async def run() -> None:
        out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
        r = pb.TreatmentResult(treatment_id="t1", outcome=pb.OUTCOME_APPLIED, undo_ref="u3")
        out.put_nowait(pb.ProbeMessage(treatment_result=r))
        await link._send(Broken(), out)  # type: ignore[arg-type]

    with caplog.at_level(logging.WARNING, "heals"), pytest.raises(ConnectionError):
        asyncio.run(run())
    assert "u3" in caplog.text
    assert not lost


# ---- Bounded replies, results first, fair flush -----------------------------


def test_replies_waiting_to_go_out_are_bounded() -> None:
    """A healer that sends treatments but stops reading: the in-flight slots
    stay taken until each result is queued, so no more work starts."""
    calls: list[int] = []

    def treat(_envelope: pb.SignedEnvelope, _session: str, _live: Any) -> pb.TreatmentResult:
        calls.append(1)
        return pb.TreatmentResult(treatment_id="x" * 1000, outcome=pb.OUTCOME_REJECTED)

    link = link_for(treat=treat, max_in_flight=2)
    request = pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=pb.SignedEnvelope()))

    class Call:
        async def recv_message(self) -> pb.HealerMessage | None:
            await asyncio.sleep(0.001)
            return request

        async def send_message(self, _msg: pb.ProbeMessage) -> None:
            await asyncio.Event().wait()

    async def run() -> None:
        welcome = pb.Welcome(session_id="s-1", heartbeat_seconds=60)
        serve = asyncio.create_task(link._serve(Call(), welcome, asyncio.Queue(1)))  # type: ignore[arg-type]
        await asyncio.sleep(0.5)
        serve.cancel()
        await asyncio.gather(serve, return_exceptions=True)

    asyncio.run(run())
    # Two running, then one result in the stuck send and one in the queue
    # free two slots once; after that every slot waits on the full queue.
    assert len(calls) <= 4


def test_results_and_heartbeats_go_out_before_signals() -> None:
    """Results and heartbeats keep their order among themselves (a heartbeat
    confirms the results sent before it), ahead of the batches."""
    out = _link._Outbound(8)
    out.put_nowait(pb.ProbeMessage(signals=pb.SignalBatch()))
    out.put_nowait(pb.ProbeMessage(heartbeat=pb.Heartbeat()))
    out.put_nowait(pb.ProbeMessage(treatment_result=pb.TreatmentResult(treatment_id="t")))
    assert out.qsize() == 3
    assert not _link._results_queued(_only_heartbeat())
    assert out.get_nowait().WhichOneof("body") == "heartbeat"
    assert out.get_nowait().WhichOneof("body") == "treatment_result"
    assert out.get_nowait().WhichOneof("body") == "signals"
    assert out.full() is False


def _only_heartbeat() -> asyncio.Queue[pb.ProbeMessage]:
    out = _link._Outbound(8)
    out.put_nowait(pb.ProbeMessage(heartbeat=pb.Heartbeat()))
    return out


def test_a_long_flush_does_not_hold_back_heartbeats() -> None:
    """A flush that takes longer than the heartbeat interval (a healer that
    reads slowly) doesn't hold the heartbeat back until its last batch."""
    link = link_for(flush_every=0.05)
    n = 30  # about 4.5 s to send, at 150 ms a message
    for i in range(n):
        link.enqueue(pb.Signal(id=str(i)))
    welcome = pb.Welcome(max_batch_size=1, heartbeat_seconds=1)
    seen: list[str] = []

    async def run() -> None:
        out = _link._Outbound(2)
        tick = asyncio.create_task(link._tick(welcome, out))
        try:
            while seen.count("signals") < n and "heartbeat" not in seen:
                async with asyncio.timeout(30):
                    msg = await out.get()
                seen.append(msg.WhichOneof("body") or "")
                await asyncio.sleep(0.15)
        finally:
            tick.cancel()

    asyncio.run(run())
    # Due after 1 s, about the 7th message: well before the flush's middle.
    assert "heartbeat" in seen, f"the first heartbeat came after all {n} batches"
    assert seen.index("heartbeat") <= n // 2, seen


def test_a_flush_sends_only_what_was_buffered_when_it_started() -> None:
    """Signals that keep coming can't keep one flush going for good."""
    link = link_for()
    for i in range(5):
        link.enqueue(pb.Signal(id=str(i)))

    class Refilling(asyncio.Queue[pb.ProbeMessage]):
        async def put(self, item: pb.ProbeMessage) -> None:
            if self.qsize() < 50:  # bounded, so a flush that never ends shows up
                link.enqueue(pb.Signal(id="more"))
            await super().put(item)

    out = Refilling()

    async def run() -> None:
        await asyncio.wait_for(link._flush(out, 1), 2)

    asyncio.run(run())
    assert out.qsize() == 5
    assert link.stats().buffered == 5


# ---- Poison batches and signal data -----------------------------------------


def test_a_signal_that_nests_too_deep_for_its_batch_is_dropped() -> None:
    """Data nested just within protobuf's depth limit on its own is past it
    inside a batch: dropped when buffered, never kept to fail every session."""
    data = heals_struct(nested(34))
    deep = pb.Signal(id="deep", data=data)
    deep.SerializeToString()  # fine on its own
    link = link_for()
    link.enqueue(deep)
    link.enqueue(pb.Signal(id="ok"))
    assert link.stats().dropped == 1
    out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
    asyncio.run(link._flush(out, 500))
    batch = out.get_nowait().signals
    assert [s.id for s in batch.signals] == ["ok"]


def heals_struct(value: dict[str, Any]) -> Struct:
    s = Struct()
    s.update(value)
    return s


def test_a_batch_that_cant_be_encoded_is_dropped_not_sent(monkeypatch) -> None:
    link = link_for()
    link._acks = True
    link.enqueue(pb.Signal(id="a"))
    real = pb.ProbeMessage

    def failing(**kw: Any) -> Any:
        if "signals" in kw:
            raise ValueError("can't encode")
        return real(**kw)

    monkeypatch.setattr(_link.pb, "ProbeMessage", failing)
    out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
    asyncio.run(link._flush(out, 500))
    monkeypatch.setattr(_link.pb, "ProbeMessage", real)
    assert out.empty()
    assert link.stats().pending == 0
    assert link.stats().dropped == 1


def test_signal_data_is_bounded_in_depth_and_errors_are_heals_errors() -> None:
    p = heals.Probe(heals.Config(patient="payments", healer="127.0.0.1:1"))
    p.signal("crash", "w", data=nested(16))
    for data in (
        nested(17),
        {"l": [[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]},
        nested(5000),
        {"n": 10**400},
        {"x": object()},
    ):
        with pytest.raises(heals.HealsError):
            p.signal("crash", "w", data=data)
    assert p.status().buffered == 1


def test_nul_in_signal_text_becomes_a_replacement_character() -> None:
    p = heals.Probe(heals.Config(patient="payments", healer="127.0.0.1:1"))
    p.signal("cr\x00sh", "w\x00", "s\x00", data={"k\x00": ["v\x00", {"n": "\x00"}]})
    sig = pb.Signal.FromString(p._link._buf[-1])
    assert "\x00" not in sig.type + sig.source + sig.subject
    assert sig.source == "w�"
    assert "k�" in sig.data
    assert sig.data["k�"][0] == "v�"
    assert sig.data["k�"][1]["n"] == "�"


SENDS = 5  # MAX_BATCH_SENDS, the same in every heals SDK


def test_a_pending_batch_is_given_up_after_max_sends() -> None:
    assert _link.MAX_BATCH_SENDS == SENDS
    link = link_for()
    link._acks = True
    link.enqueue(pb.Signal(id="poison"))
    out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
    asyncio.run(link._flush(out, 500))  # send 1
    for _ in range(SENDS - 1):  # sends 2 to 5, after reconnects
        asyncio.run(link._resend_pending(out))
    assert out.qsize() == SENDS
    assert link.stats().pending == 1
    asyncio.run(link._resend_pending(out))  # a 6th send: given up instead
    assert out.qsize() == SENDS
    assert link.stats().pending == 0
    assert link.stats().dropped == 1


def test_retries_count_towards_max_sends() -> None:
    link = link_for()
    link._acks = True
    link.enqueue(pb.Signal(id="poison"))
    out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
    asyncio.run(link._flush(out, 500))
    batch_id = out.get_nowait().signals.batch_id
    for _ in range(SENDS):
        link._ack(pb.BatchAck(batch_id=batch_id, retry=True))
        asyncio.run(link._resend_retries(out))
    assert link.stats().pending == 0
    assert link.stats().dropped == 1


# ---- Error text ---------------------------------------------------------------


def test_a_lone_surrogate_in_a_remedy_error_is_still_a_failure(signer) -> None:
    def boom(_p: heals.Params) -> None:
        raise RuntimeError("bad \ud800 data")

    ex = executor(
        signer, {"boom": heals.Remedy(name="boom", description="d", apply=boom, rollback=print)}
    )
    result = ex.handle(signer.sign(remedy="boom"), "s-1")
    assert result.outcome == pb.OUTCOME_FAILED
    assert result.detail.startswith("RuntimeError: bad \ufffd")
    assert "\ud800" not in result.detail
    result.SerializeToString()


def test_an_error_whose_text_cant_be_rendered_is_a_failure_not_success(signer) -> None:
    def boom(_p: heals.Params) -> None:
        raise UnprintableError

    def refuse(_p: heals.Params) -> None:
        raise UnprintableError

    remedies = {
        "boom": heals.Remedy(name="boom", description="d", apply=boom, rollback=boom),
        "check": heals.Remedy(
            name="check", description="d", apply=lambda _p: 1, rollback=print, validate=refuse
        ),
    }
    ex = executor(signer, remedies)
    result = ex.handle(signer.sign(remedy="boom"), "s-1")
    assert (result.outcome, result.detail) == (pb.OUTCOME_FAILED, "UnprintableError")
    refused = ex.handle(signer.sign(remedy="check"), "s-1")
    assert refused.reject_reason == pb.REJECT_REASON_INVALID_PARAMS


def test_crash_with_an_error_that_cant_be_rendered_still_reports() -> None:
    p = heals.Probe(heals.Config(patient="payments", healer="127.0.0.1:1"))
    p.crash("w", "s", UnprintableError())
    assert pb.Signal.FromString(p._link._buf[-1]).data["reason"] == "UnprintableError"


def test_an_exception_after_the_remedy_started_is_failed_not_rejected(signer, monkeypatch) -> None:
    _, bump = counter()
    ex = executor(signer, {"bump": bump})

    def broken(*_a: Any) -> Any:
        raise RuntimeError("after the remedy")

    monkeypatch.setattr(ex, "_run", broken)
    result = ex.handle(signer.sign(), "s-1")
    assert (result.outcome, result.treatment_id) == (pb.OUTCOME_FAILED, "t1")


# ---- Thread starts ------------------------------------------------------------


def test_a_treatment_thread_that_cant_start_frees_its_slot(monkeypatch) -> None:
    class NoThread:
        def __init__(self, *_a: Any, **_k: Any) -> None:
            pass

        def start(self) -> None:
            raise RuntimeError("can't start new thread")

    link = link_for(treat=lambda *_a: pb.TreatmentResult(), max_in_flight=1)
    monkeypatch.setattr(_link, "threading", types.SimpleNamespace(Thread=NoThread))
    request = pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=pb.SignedEnvelope()))

    class Call:
        n = 0

        async def recv_message(self) -> pb.HealerMessage | None:
            self.n += 1
            return request if self.n <= 2 else None

    out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
    asyncio.run(link._read(Call(), out, set(), "s-1"))  # type: ignore[arg-type]
    assert link.stats().treating == 0
    reasons = [out.get_nowait().treatment_result.reject_reason for _ in range(2)]
    assert reasons == [pb.REJECT_REASON_RATE_LIMITED] * 2


def test_a_remedy_thread_that_cant_start_fails_and_frees_its_slot(signer, monkeypatch) -> None:
    state, bump = counter()
    ex = executor(signer, {"bump": bump}, max_overrunning=1)
    applied = ex.handle(signer.sign(), "s-1")

    def no_thread(_work: Any) -> None:
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(heals_treat, "_spawn", no_thread)
    result = ex.handle(signer.sign(), "s-1")
    assert result.outcome == pb.OUTCOME_FAILED
    assert result.detail.startswith("could not start")
    assert ex._running == 0
    rollback = signer.sign(action=pb.ACTION_ROLLBACK, undo_ref=applied.undo_ref)
    assert ex.handle(rollback, "s-1").outcome == pb.OUTCOME_FAILED
    monkeypatch.undo()
    # The rollback never started: its undo is still there.
    again = signer.sign(action=pb.ACTION_ROLLBACK, undo_ref=applied.undo_ref)
    assert ex.handle(again, "s-1").outcome == pb.OUTCOME_ROLLED_BACK
    assert state[0] == 0


# ---- Refusals: sampled logs, the bad-signature limit ---------------------------


def test_refusals_are_logged_sampled(signer, caplog) -> None:
    _, bump = counter()
    ex = executor(signer, {"bump": bump})
    env = signer.sign(patient="checkout")
    with caplog.at_level(logging.WARNING, "heals"):
        for _ in range(250):
            ex.handle(env, "s-1")
    refused = [r for r in caplog.records if "refused" in r.getMessage()]
    assert len(refused) == 3  # the 1st, 100th and 200th


def test_busy_refusals_are_logged_sampled(caplog, monkeypatch) -> None:
    link = link_for()
    monkeypatch.setattr(link, "_admit_in_flight", lambda: False)
    request = pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=pb.SignedEnvelope()))

    class Call:
        n = 0

        async def recv_message(self) -> pb.HealerMessage | None:
            self.n += 1
            return request if self.n <= 150 else None

    with caplog.at_level(logging.WARNING, "heals"):
        asyncio.run(link._read(Call(), asyncio.Queue(), set(), "s-1"))  # type: ignore[arg-type]
    assert len([r for r in caplog.records if "in flight" in r.getMessage()]) == 2


def test_after_max_bad_signatures_steps_are_refused_unchecked(signer, monkeypatch) -> None:
    now = [datetime.now(UTC)]
    mono = [0.0]
    state, bump = counter()
    ex = executor(signer, {"bump": bump}, now=lambda: now[0], monotonic=lambda: mono[0])
    other = mldsa.MLDSA87PrivateKey.generate()
    for _ in range(heals_treat.MAX_BAD_SIGNATURES):
        bad = ex.handle(signer.envelope(signer.step(), key=other), "s-1")
        assert bad.reject_reason == pb.REJECT_REASON_BAD_SIGNATURE
    checked: list[int] = []
    verify = adm.verify
    monkeypatch.setattr(adm, "verify", lambda *a: checked.append(1) or verify(*a))
    good = signer.sign()
    assert ex.handle(good, "s-1").reject_reason == pb.REJECT_REASON_RATE_LIMITED
    assert not checked
    assert state[0] == 0
    now[0] += timedelta(minutes=1, seconds=1)
    mono[0] += 61
    assert ex.handle(
        signer.sign(issued=now[0], expires=now[0] + timedelta(seconds=60)), "s-1"
    ).outcome == (pb.OUTCOME_APPLIED)


def test_a_rate_limit_of_zero_refuses_every_step(signer) -> None:
    """max_treatments_per_minute = 0 is honoured, not replaced by a default."""
    state, bump = counter()
    p = heals.Probe(
        heals.Config(
            patient="payments",
            healer="127.0.0.1:1",
            healer_keys=[signer.path],
            max_treatments_per_minute=0,
        )
    )
    p.remedy(bump)
    p.start()
    try:
        ex = p._executor
        assert ex is not None
        assert ex.handle(signer.sign(), "s-1").reject_reason == pb.REJECT_REASON_RATE_LIMITED
    finally:
        p.stop()
    assert state[0] == 0


class Clocks:
    """A wall clock and a monotonic one, moved by hand."""

    def __init__(self) -> None:
        self.wall = datetime.now(UTC)
        self.mono = 1000.0

    def advance(self, seconds: float) -> None:
        self.wall += timedelta(seconds=seconds)
        self.mono += seconds

    def executor(self, signer: Signer, remedies: dict[str, heals.Remedy]) -> Executor:
        return executor(signer, remedies, now=lambda: self.wall, monotonic=lambda: self.mono)

    def sign(self, signer: Signer, **kw: Any) -> pb.SignedEnvelope:
        """A step issued now by a healer whose clock is right."""
        return signer.sign(issued=self.wall, expires=self.wall + timedelta(seconds=60), **kw)


def test_a_clock_stepped_back_does_not_readmit_a_forgotten_nonce(signer) -> None:
    """A wall clock stepped back past the time a nonce was forgotten at doesn't
    make its step fresh again: a forgotten nonce leaves its step's expiry as
    a floor, and a step that expires at or before it is a replay."""
    clocks = Clocks()
    state, bump = counter()
    ex = clocks.executor(signer, {"bump": bump})
    start = clocks.wall
    env = clocks.sign(signer)
    assert ex.handle(env, "s-1").outcome == pb.OUTCOME_APPLIED
    # Later, past the step's expiry, any step makes the executor forget its
    # nonce; then the clock steps back.
    clocks.advance(600)
    ex.handle(pb.SignedEnvelope(key_id="nobody"), "s-1")
    assert not ex._nonces
    clocks.wall = start
    assert ex.handle(env, "s-1").reject_reason == pb.REJECT_REASON_REPLAY
    assert state[0] == 1


def test_a_clock_stepped_back_keeps_nonces_however_far(signer) -> None:
    """Nonces age by the monotonic clock: a wall clock stepped back doesn't
    keep them longer, nor one stepped forward forget them sooner."""
    clocks = Clocks()
    state, bump = counter()
    ex = clocks.executor(signer, {"bump": bump})
    env = clocks.sign(signer)
    assert ex.handle(env, "s-1").outcome == pb.OUTCOME_APPLIED
    clocks.wall += timedelta(days=365)
    ex.handle(pb.SignedEnvelope(key_id="nobody"), "s-1")
    assert len(ex._nonces) == 1
    clocks.wall -= timedelta(days=365)
    assert ex.handle(env, "s-1").reject_reason == pb.REJECT_REASON_REPLAY
    assert state[0] == 1


def test_a_clock_jumped_forward_and_corrected_does_not_lock_treatments_out(signer) -> None:
    """The audit's case (F-45df5249af): one step handled while the wall clock
    was far ahead used to set a time the executor never went back from, so
    every later step was expired, then rate limited."""
    clocks = Clocks()
    state, bump = counter()
    ex = clocks.executor(signer, {"bump": bump})
    clocks.wall += timedelta(days=1)  # spoofed NTP
    for _ in range(heals_treat.MAX_BAD_SIGNATURES):
        ex.handle(signer.sign(), "s-1")  # dated by the healer's right clock
    clocks.wall -= timedelta(days=1)  # corrected
    clocks.advance(61)  # the bad-signature window passes
    assert ex.handle(clocks.sign(signer), "s-1").outcome == pb.OUTCOME_APPLIED
    assert state[0] == 1


def test_a_probe_started_with_the_clock_ahead_admits_steps_once_corrected(signer) -> None:
    """The audit's case (X-8169e1c420): the start time was one wall-clock
    reading, so a clock ahead at start refused every step until real time
    passed it."""
    clocks = Clocks()
    right = clocks.wall
    clocks.wall += timedelta(days=1)  # ahead while the probe starts
    state, bump = counter()
    ex = clocks.executor(signer, {"bump": bump})
    clocks.wall = right
    clocks.advance(5)
    assert ex.handle(clocks.sign(signer), "s-1").outcome == pb.OUTCOME_APPLIED
    # A step issued before the start is still refused.
    old = signer.sign(issued=clocks.wall - timedelta(seconds=10))
    assert ex.handle(old, "s-1").reject_reason == pb.REJECT_REASON_EXPIRED
    assert state[0] == 1


def test_a_rollback_refused_for_overrunning_remedies_keeps_its_undo(signer) -> None:
    state, bump = counter()
    release = threading.Event()
    hang = heals.Remedy(
        name="hang",
        description="d",
        apply=lambda _p: release.wait(5),
        reversibility=heals.Reversibility.FORWARD_ONLY,
    )
    ex = executor(signer, {"bump": bump, "hang": hang}, max_overrunning=1, timeout=0.1)
    applied = ex.handle(signer.sign(), "s-1")
    assert ex.handle(signer.sign(remedy="hang"), "s-1").detail.startswith("overran deadline")
    rollback = signer.sign(action=pb.ACTION_ROLLBACK, undo_ref=applied.undo_ref)
    refused = ex.handle(rollback, "s-1")
    assert refused.detail == "earlier remedies still running past their deadline"
    ex.undelivered(applied)  # refused the same way
    assert state[0] == 1
    release.set()
    wait_until(lambda: ex._running == 0)
    # Neither rollback started: the undo is still there.
    again = signer.sign(action=pb.ACTION_ROLLBACK, undo_ref=applied.undo_ref)
    assert ex.handle(again, "s-1").outcome == pb.OUTCOME_ROLLED_BACK
    assert state[0] == 0


def sent_ids(out: asyncio.Queue[pb.ProbeMessage]) -> list[int]:
    ids = []
    while not out.empty():
        ids.append(out.get_nowait().signals.batch_id)
    return ids


def test_a_reconnect_sends_the_oldest_batch_alone_until_it_is_acknowledged() -> None:
    """The audit's case (sdk-rs F-008e1d5f08): every reconnect sent the whole
    backlog again, counting only the oldest, so a healer that ends each
    session got up to max_pending batches each time, and a batch behind the
    oldest was sent far more than MAX_BATCH_SENDS times. Now only the oldest
    goes, every send counts, and the rest follow its ack."""
    link = link_for()
    link._acks = True
    out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
    for i in range(3):
        link.enqueue(pb.Signal(id=f"s{i}"))
        asyncio.run(link._flush(out, 500))
    assert sent_ids(out) == [1, 2, 3]
    for _ in range(SENDS - 1):  # the healer ends every session on batch 1
        asyncio.run(link._resend_pending(out))
        assert sent_ids(out) == [1]
    assert link._sends == {1: SENDS, 2: 1, 3: 1}
    # The 5th reconnect gives batch 1 up; batch 2 takes its turn, alone.
    asyncio.run(link._resend_pending(out))
    assert sent_ids(out) == [2]
    assert link.stats().dropped == 1
    # Its ack releases the rest, sent (and counted) at the next flush.
    link._ack(pb.BatchAck(batch_id=2))
    asyncio.run(link._send_released(out))
    assert sent_ids(out) == [3]
    assert link._sends == {3: 2}
    # An ack with retry doesn't release them.
    asyncio.run(link._resend_pending(out))
    link._ack(pb.BatchAck(batch_id=3, retry=True))
    assert link._released == []


def test_the_backoff_starts_over_only_after_a_stable_session() -> None:
    """A session that ended soon after Welcome backs off like a failure."""
    link = link_for(min_backoff=0.5, max_backoff=30)
    assert link._retry("brief", 4.0) == (4.0, 8.0)
    assert link._retry("ready", 4.0) == (0.5, 1.0)


def test_a_session_up_less_than_max_backoff_is_brief(monkeypatch) -> None:
    clock = [0.0]
    link = link_for(clock=lambda: clock[0])

    class Call:
        async def send_message(self, _msg: pb.ProbeMessage) -> None:
            pass

    class Open:
        async def __aenter__(self) -> Call:
            return Call()

        async def __aexit__(self, *_: object) -> None:
            pass

    class Stub:
        def __init__(self, _channel: object) -> None:
            self.Connect = types.SimpleNamespace(open=Open)

    async def welcome(_call: object) -> pb.Welcome:
        return pb.Welcome(session_id=session)

    async def serve(*_: object) -> None:
        clock[0] += up[0]

    up = [0.0]
    session = (b"\x01" * 16).hex() + ".x"
    monkeypatch.setattr(_link, "ProbeLinkStub", Stub)
    monkeypatch.setattr(_link, "bound_receive", lambda *_: None)
    monkeypatch.setattr(_link, "bound_frames", lambda *_: None)
    monkeypatch.setattr(_link.os, "urandom", lambda n: b"\x01" * n)
    monkeypatch.setattr(link, "_channel", lambda: types.SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(link, "_await_welcome", welcome)
    monkeypatch.setattr(link, "_serve", serve)
    # Stable once up max_backoff (30 s here), the rule of every heals SDK.
    for seconds, outcome in ((1.0, "brief"), (10.0, "brief"), (29.9, "brief"), (30.0, "ready")):
        up[0] = seconds
        assert asyncio.run(link._run_session()) == outcome


def test_a_flood_cant_push_an_unacknowledged_batch_out_of_pending() -> None:
    """While the healer doesn't acknowledge, a flood of one signal fills
    the buffer, not pending: the batch of another incident still waits for
    its ack (and its redeliveries) after any number of flushes."""
    link = link_for(max_pending=4, max_buffer=10)
    link._acks = True
    out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
    link.enqueue(pb.Signal(id="crit", fingerprint="db-down"))
    asyncio.run(link._flush(out, 500))
    for i in range(200):
        link.enqueue(pb.Signal(id=f"n{i}", fingerprint="noisy"))
        asyncio.run(link._flush(out, 500))
    assert 1 in link._pending
    assert len(link._pending) == 4
    assert link.stats().buffered == 10
    # Its ack makes room: the buffered signals go at the next flush.
    link._ack(pb.BatchAck(batch_id=1))
    asyncio.run(link._flush(out, 500))
    assert len(link._pending) == 4
    assert link.stats().buffered == 0


def test_a_log_handler_that_reports_signals_cant_deadlock_a_give_up() -> None:
    """A batch is given up while the link's lock is held; its warning is
    written after, so a handler that reports the warning as a signal works."""
    link = link_for(max_pending=1)
    link._acks = True

    class Report(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            link.enqueue(pb.Signal(id="log", type=record.getMessage()[:50]))

    handler = Report()
    logging.getLogger("heals").addHandler(handler)
    try:
        out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()

        def run() -> None:
            link.enqueue(pb.Signal(id="s0"))
            asyncio.run(link._flush(out, 1))
            for _ in range(SENDS + 1):  # the batch is given up after its sends
                asyncio.run(link._resend_pending(out))

        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(5)
        assert not t.is_alive(), "giving up a batch deadlocked on the link's lock"
    finally:
        logging.getLogger("heals").removeHandler(handler)
    assert link.stats().buffered >= 1  # the handler's signal


def test_a_flood_of_one_signal_pushes_out_its_own_repeats_not_other_signals() -> None:
    """When the buffer is full the oldest signal of the fingerprint with the
    most buffered goes, so a critical signal outlives a flood of another."""
    link = link_for(max_buffer=10)
    link.enqueue(pb.Signal(id="crit", fingerprint="db-down", severity=pb.SEVERITY_CRITICAL))
    for i in range(100):
        link.enqueue(pb.Signal(id=f"n{i}", fingerprint="noisy"))
    ids = [pb.Signal.FromString(b).id for b in link._buf]
    assert ids == ["crit"] + [f"n{i}" for i in range(91, 100)]
    assert link.stats().dropped == 91
    # Tied (one each): the oldest overall goes, as before.
    link = link_for(max_buffer=3)
    for fp in "abcd":
        link.enqueue(pb.Signal(id=fp, fingerprint=fp))
    assert [pb.Signal.FromString(b).id for b in link._buf] == ["b", "c", "d"]
    # Taking a batch keeps the counts in step with the buffer.
    batch, taken = link._take(2)
    assert (len(batch), taken) == (2, 2)
    assert link._per_fp == {"d": 1}
    assert link._fps == ["d"]
    assert link._per_src == {"\x00": 1}
    assert link._srcs == ["\x00"]


def test_a_flood_with_varying_subjects_pushes_out_only_its_own_kind_and_source() -> None:
    """A flood whose subject varies gives each signal its own fingerprint:
    the buffer then drops from the kind and source with the most signals,
    so other incidents waiting outlive it."""
    link = link_for(max_buffer=10)

    def sig(id: str, kind: str, source: str) -> pb.Signal:
        return pb.Signal(id=id, type=kind, source=source, fingerprint=id)

    link.enqueue(sig("crit", "heals.signal.crash", "payments"))
    link.enqueue(sig("other", "heals.signal.error", "orders"))
    link.enqueue(sig("same-source", "heals.signal.error", "api"))
    for i in range(100):
        link.enqueue(sig(f"n{i}", "heals.signal.crash", "api"))
    ids = [pb.Signal.FromString(b).id for b in link._buf]
    assert ids == ["crit", "other", "same-source"] + [f"n{i}" for i in range(93, 100)]
    assert link.stats().dropped == 93
    link._take(100)
    assert not link._per_fp
    assert not link._per_src
    assert not link._srcs


def test_buffered_and_pending_signals_are_kept_encoded() -> None:
    """Compact data (a long list of booleans) takes many times its encoded
    size once decoded: the buffer and pending batches keep the encoding, so
    what they hold is bounded by bytes, not by count alone."""
    link = link_for()
    link._acks = True
    data = Struct()
    data.update({"flags": [True] * 10_000})
    link.enqueue(pb.Signal(id="compact", data=data))
    assert all(isinstance(b, bytes) for b in link._buf)
    assert sum(len(b) for b in link._buf) < 64 << 10
    out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
    asyncio.run(link._flush(out, 500))
    sent = out.get_nowait().signals
    assert list(sent.signals[0].data["flags"])[:2] == [True, True]
    (kept,) = link._pending.values()
    assert isinstance(kept.encoded, bytes)
    # Resent after a reconnect, decoded again from the encoding.
    asyncio.run(link._resend_pending(out))
    assert out.get_nowait().signals == sent


def test_a_resend_decodes_one_batch_at_a_time() -> None:
    """While the queue to the healer is full, the batches behind the one
    waiting are still held encoded: one acknowledged meanwhile is not sent."""
    link = link_for()
    link._acks = True
    sent: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
    for i in range(3):
        link.enqueue(pb.Signal(id=f"s{i}"))
        asyncio.run(link._flush(sent, 500))
    assert link.stats().pending == 3

    async def run() -> list[int]:
        out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue(1)
        out.put_nowait(pb.ProbeMessage(heartbeat=pb.Heartbeat()))  # full: stalled
        resend = asyncio.create_task(link._resend_pending(out))
        while not out._putters:  # type: ignore[attr-defined]
            await asyncio.sleep(0)  # until it waits to queue batch 1
        for batch_id in (2, 3):
            link._ack(pb.BatchAck(batch_id=batch_id))
        ids = []
        while not resend.done() or not out.empty():
            msg = await out.get()
            if msg.WhichOneof("body") == "signals":
                ids.append(msg.signals.batch_id)
        await resend
        return ids

    assert asyncio.run(run()) == [1]


def test_the_queue_to_the_healer_holds_signal_batches_encoded() -> None:
    out = _link._Outbound(8)
    batch = pb.ProbeMessage(signals=pb.SignalBatch(signals=[pb.Signal(id="a")], batch_id=7))
    out.put_nowait(batch)
    out.put_nowait(pb.ProbeMessage(heartbeat=pb.Heartbeat()))
    assert isinstance(out._queue[0], bytes)
    assert out.get_nowait().WhichOneof("body") == "heartbeat"  # goes first
    assert out.get_nowait() == batch


def test_a_step_running_when_its_session_ends_is_handed_on_with_the_queued_ones() -> None:
    """The session ends with result a queued and step b still running: once b
    finishes, both are handed on in one call, so they are rolled back newest
    first."""
    applied = [pb.TreatmentResult(treatment_id=t, outcome=pb.OUTCOME_APPLIED) for t in "ab"]
    left = _link._Leftover()
    left.start()  # b runs
    assert left.close([applied[0]]) == []
    assert left.finish(applied[1]) == applied
    # With nothing running, the session's end hands on at once.
    left = _link._Leftover()
    assert left.close([applied[0]]) == [applied[0]]
    left.start()  # a step that ran past the end: handed on by itself
    assert left.finish(applied[1]) == [applied[1]]


def test_a_link_hands_on_a_running_step_with_the_queued_results_in_one_call() -> None:
    """Through the link's treatment path: a's result is queued, b still runs
    when the session ends, and both reach undelivered together once b ends."""
    calls: list[list[str]] = []
    handed = threading.Event()
    release_b = threading.Event()

    def undelivered(results: list[pb.TreatmentResult]) -> None:
        calls.append([r.treatment_id for r in results])
        handed.set()

    def treat(env: pb.SignedEnvelope, _session: str, _live: Any) -> pb.TreatmentResult:
        if env.key_id == "b":
            release_b.wait(10)
        return pb.TreatmentResult(treatment_id=env.key_id, outcome=pb.OUTCOME_APPLIED)

    link = link_for(treat=treat, undelivered=undelivered)

    async def run() -> None:
        out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
        treatments: set[asyncio.Task[Any]] = set()
        left = _link._Leftover()
        link._live.add("s")
        link._start_treatment(pb.SignedEnvelope(key_id="a"), "s", out, treatments, left)
        queued = await out.get()  # a's result
        link._admit_in_flight()
        link._start_treatment(pb.SignedEnvelope(key_id="b"), "s", out, treatments, left)
        link._live.discard("s")  # the session ends while b runs
        assert left.close([queued.treatment_result]) == []
        release_b.set()
        await asyncio.to_thread(handed.wait, 10)

    link._admit_in_flight()
    asyncio.run(run())
    assert calls == [["a", "b"]]


def test_undelivered_steps_are_rolled_back_newest_first(signer) -> None:
    """Two applies of the same state, both undelivered: each undo restores
    what its apply found, so only newest-first ends in the original state,
    whatever order they are handed on in."""
    state = ["original"]

    def apply(params: heals.Params) -> str:
        before, state[0] = state[0], params["to"]
        return before

    def rollback(before: str) -> None:
        state[0] = before

    setter = heals.Remedy(name="set", description="d", apply=apply, rollback=rollback)
    ex = executor(signer, {"set": setter})
    a = ex.handle(signer.sign(remedy="set", params={"to": "a"}), "s-1")
    b = ex.handle(signer.sign(remedy="set", params={"to": "b"}), "s-1")
    assert state[0] == "b"
    ex.undelivered_many([a, b])  # handed on oldest first
    assert state[0] == "original"


def test_an_undelivered_step_is_not_rolled_back_over_a_newer_apply(signer, caplog) -> None:
    """The audit's case (sdk-rs F-500a3e991b): step A's session ends while it
    runs, step B of the next session gets the lock first and applies, then
    A's leftover result is handed on. Undoing A would restore the state from
    before A over B's effect, which the healer holds as applied: A is left,
    and logged. A newer step of the same batch is still rolled back."""
    state = ["original"]

    def apply(params: heals.Params) -> str:
        before, state[0] = state[0], params["to"]
        return before

    def rollback(before: str) -> None:
        state[0] = before

    setter = heals.Remedy(name="set", description="d", apply=apply, rollback=rollback)
    ex = executor(signer, {"set": setter})
    a1 = ex.handle(signer.sign(remedy="set", params={"to": "a1"}), "s-1")
    b = ex.handle(signer.sign(remedy="set", params={"to": "b"}, session_id="s-2"), "s-2")
    a2 = ex.handle(signer.sign(remedy="set", params={"to": "a2"}), "s-1")
    with caplog.at_level(logging.WARNING, "heals"):
        ex.undelivered_many([a1, a2])
    assert state[0] == "b"  # a2 undone; a1 left under b
    assert "a newer step has applied or been rolled back since" in caplog.text
    # Once the healer rolls b back, nothing newer stands over a1.
    back = ex.handle(
        signer.sign(remedy="set", action=pb.ACTION_ROLLBACK, undo_ref=b.undo_ref, session_id="s-2"),
        "s-2",
    )
    assert back.outcome == pb.OUTCOME_ROLLED_BACK
    assert state[0] == "a1"


def test_a_replayed_signed_step_counts_towards_the_verify_limit(signer, monkeypatch) -> None:
    """One validly signed step sent again and again is refused as a replay
    after a full signature check each time; those refusals close the gate
    like bad signatures, so the probe stops verifying."""
    _, bump = counter()
    ex = executor(signer, {"bump": bump})
    env = signer.sign()
    assert ex.handle(env, "s-1").outcome == pb.OUTCOME_APPLIED
    for _ in range(heals_treat.MAX_BAD_SIGNATURES):
        assert ex.handle(env, "s-1").reject_reason == pb.REJECT_REASON_REPLAY
    checked: list[int] = []
    verify = adm.verify
    monkeypatch.setattr(adm, "verify", lambda *a: checked.append(1) or verify(*a))
    assert ex.handle(env, "s-1").reject_reason == pb.REJECT_REASON_RATE_LIMITED
    assert ex.handle(signer.sign(patient="other"), "s-1").reject_reason == (
        pb.REJECT_REASON_RATE_LIMITED
    )
    assert not checked


def test_steps_refused_by_validate_count_towards_the_rate_limit(signer) -> None:
    calls: list[int] = []

    def validate(_p: heals.Params) -> None:
        calls.append(1)
        raise ValueError("no")

    picky = heals.Remedy(
        name="picky", description="d", apply=print, rollback=print, validate=validate
    )
    ex = executor(signer, {"picky": picky}, per_minute=3)
    for _ in range(3):
        refused = ex.handle(signer.sign(remedy="picky"), "s-1")
        assert refused.reject_reason == pb.REJECT_REASON_INVALID_PARAMS
    limited = ex.handle(signer.sign(remedy="picky"), "s-1")
    assert limited.reject_reason == pb.REJECT_REASON_RATE_LIMITED
    assert len(calls) == 3


def slow_bump(release: threading.Event) -> tuple[list[int], heals.Remedy]:
    state = [0]

    def apply(_p: heals.Params) -> int:
        release.wait(5)
        state[0] += 1
        return 1

    def rollback(by: int) -> None:
        state[0] -= by

    return state, heals.Remedy(name="bump", description="d", apply=apply, rollback=rollback)


def test_a_sync_remedy_that_overran_keeps_its_undo_if_it_completes(signer) -> None:
    release = threading.Event()
    state, bump = slow_bump(release)
    ex = executor(signer, {"bump": bump}, timeout=0.1)
    failed = ex.handle(signer.sign(), "s-1")
    assert failed.outcome == pb.OUTCOME_FAILED
    assert failed.undo_ref
    assert failed.undo_ref in failed.detail
    release.set()
    wait_until(lambda: failed.undo_ref in ex._undo)
    assert state[0] == 1
    back = ex.handle(signer.sign(action=pb.ACTION_ROLLBACK, undo_ref=failed.undo_ref), "s-1")
    assert back.outcome == pb.OUTCOME_ROLLED_BACK
    assert state[0] == 0


def test_an_undelivered_overrun_is_rolled_back_as_it_lands(signer) -> None:
    release = threading.Event()
    state, bump = slow_bump(release)
    ex = executor(signer, {"bump": bump}, timeout=0.1)
    failed = ex.handle(signer.sign(), "s-1")
    lost: list[pb.TreatmentResult] = []
    link_for(undelivered=lost.extend)._lost([failed])
    assert lost == [failed]  # the link hands it on
    ex.undelivered_many(lost)
    release.set()
    wait_until(lambda: not ex._late)
    with ex._lock:  # the rollback runs under it
        assert state[0] == 0
    assert failed.undo_ref not in ex._undo


def overrun_then_newer(signer, caplog, undelivered_first: bool) -> tuple[list[int], Executor]:
    """A overruns and its result is undelivered; B applies while A still
    runs; then A lands (before or after the undelivered call)."""
    release = threading.Event()
    slow, bump = slow_bump(release)
    other, fast = counter()
    fast = heals.Remedy(name="fast", description="d", apply=fast.apply, rollback=fast.rollback)
    ex = executor(signer, {"bump": bump, "fast": fast}, timeout=0.1)
    a = ex.handle(signer.sign(), "s-1")
    assert a.outcome == pb.OUTCOME_FAILED
    if undelivered_first:
        ex.undelivered_many([a])
    assert ex.handle(signer.sign(remedy="fast"), "s-1").outcome == pb.OUTCOME_APPLIED
    with caplog.at_level(logging.WARNING, "heals"):
        release.set()
        wait_until(lambda: a.undo_ref in ex._undo)
        if not undelivered_first:
            ex.undelivered_many([a])
    assert other == [1]
    return slow, ex


def test_a_late_overrun_is_not_rolled_back_over_a_newer_apply(signer, caplog) -> None:
    """The undelivered overrun A lands after B applied: undoing A would bring
    back the state from before A over B, so it is kept, and logged."""
    slow, ex = overrun_then_newer(signer, caplog, undelivered_first=True)
    with ex._lock:
        assert slow == [1]
    assert "after a newer step applied" in caplog.text


def test_an_overrun_that_lands_before_its_undelivered_call_is_not_newest(signer, caplog) -> None:
    """A lands after B but before the session's leftovers are handed on: it
    is ordered by when it started, so the newer-apply check still sees B."""
    slow, ex = overrun_then_newer(signer, caplog, undelivered_first=False)
    with ex._lock:
        assert slow == [1]
    assert "a newer step has applied or been rolled back since" in caplog.text


def test_an_undelivered_step_is_not_rolled_back_under_a_newer_overrun(signer) -> None:
    """The audit's case (sdk-rs F-ae198a556c): X applies, then A starts,
    reads the state X left, and overruns; both are handed on while A still
    runs. Undoing X now would let A's late undo bring X's effect back: X is
    left (its undo kept), and A is rolled back as it lands."""
    state = ["original"]
    release = threading.Event()

    def apply(params: heals.Params) -> str:
        before = state[0]
        if params["to"] == "a":
            release.wait(5)
        state[0] = params["to"]
        return before

    def rollback(before: str) -> None:
        state[0] = before

    setter = heals.Remedy(name="set", description="d", apply=apply, rollback=rollback)
    ex = executor(signer, {"set": setter}, timeout=0.1)
    x = ex.handle(signer.sign(remedy="set", params={"to": "x"}), "s-1")
    a = ex.handle(signer.sign(remedy="set", params={"to": "a"}), "s-1")
    assert a.outcome == pb.OUTCOME_FAILED
    ex.undelivered_many([x, a])
    assert x.undo_ref in ex._undo, "rolled back while a newer apply still ran"
    release.set()
    wait_until(lambda: not ex._late)
    with ex._lock:
        assert state[0] == "x"


def test_an_undelivered_step_is_not_rolled_back_over_a_cancelled_apply(signer) -> None:
    """A coroutine remedy cancelled at its deadline may have changed the
    state before it was: an older undelivered step is not rolled back over
    it (the case of sdk-rs F-74339e2d69, a forward-only apply aborted)."""
    state = ["original"]

    def apply(params: heals.Params) -> str:
        before = state[0]
        state[0] = params["to"]
        return before

    def rollback(before: str) -> None:
        state[0] = before

    async def stuck(params: heals.Params) -> None:
        state[0] = "stuck"
        await asyncio.sleep(10)

    setter = heals.Remedy(name="set", description="d", apply=apply, rollback=rollback)
    forward = heals.Remedy(name="stuck", description="d", apply=stuck)
    ex = executor(signer, {"set": setter, "stuck": forward}, timeout=0.1)
    x = ex.handle(signer.sign(remedy="set", params={"to": "x"}), "s-1")
    f = ex.handle(signer.sign(remedy="stuck", params={}), "s-1")
    assert (f.outcome, f.detail) == (pb.OUTCOME_FAILED, "deadline exceeded")
    ex.undelivered_many([x, f])
    assert state[0] == "stuck", "X was undone over F"
    assert x.undo_ref in ex._undo


def gated_setter() -> tuple[list[str], dict[str, threading.Event], heals.Remedy]:
    """A remedy "set" that reads the state, waits for the event of its
    value if there is one, then sets it; its undo is the value it read."""
    state = ["original"]
    gates: dict[str, threading.Event] = {}

    def apply(params: heals.Params) -> str:
        before = state[0]
        if params["to"] in gates:
            gates[params["to"]].wait(5)
        state[0] = params["to"]
        return before

    def rollback(before: str) -> None:
        state[0] = before

    return state, gates, heals.Remedy(name="set", description="d", apply=apply, rollback=rollback)


def test_a_late_undelivered_step_is_not_rolled_back_under_a_newer_overrun(signer) -> None:
    """The audit's case (run 23, sdk-rs F-5ff6a74d11): A and B both overrun,
    with nothing kept between them. A, undelivered, lands while B still
    runs: it is not rolled back under B; its undo is kept."""
    state, gates, setter = gated_setter()
    gates["a"], gates["b"] = threading.Event(), threading.Event()
    ex = executor(signer, {"set": setter}, timeout=0.1)
    a = ex.handle(signer.sign(remedy="set", params={"to": "a"}), "s-1")
    b = ex.handle(signer.sign(remedy="set", params={"to": "b"}), "s-1")
    assert a.outcome == b.outcome == pb.OUTCOME_FAILED
    ex.undelivered_many([a])
    gates["a"].set()
    wait_until(lambda: a.undo_ref in ex._undo or len(ex._late) < 2)
    with ex._lock:
        assert state[0] == "a", "A was undone under B"
        assert a.undo_ref in ex._undo
    gates["b"].set()
    wait_until(lambda: not ex._late)


def test_an_undelivered_step_is_not_rolled_back_after_an_older_one_was(signer) -> None:
    """The audit's case (run 23, sdk-rs X-4481b25e05): the healer rolls back
    an older step X after A applied; A, undelivered, is then not rolled back
    here, which would bring X's effect back. The same for a step that
    overran and lands after such a rollback."""
    state, gates, setter = gated_setter()
    ex = executor(signer, {"set": setter}, timeout=0.1)

    def roll_back(ref: str) -> None:
        env = signer.sign(remedy="set", action=pb.ACTION_ROLLBACK, undo_ref=ref)
        assert ex.handle(env, "s-1").outcome == pb.OUTCOME_ROLLED_BACK

    x = ex.handle(signer.sign(remedy="set", params={"to": "x"}), "s-1")
    a = ex.handle(signer.sign(remedy="set", params={"to": "a"}), "s-1")
    roll_back(x.undo_ref)
    assert state[0] == "original"
    ex.undelivered_many([a])
    assert state[0] == "original", "X's effect came back"
    y = ex.handle(signer.sign(remedy="set", params={"to": "y"}), "s-1")
    gates["late"] = threading.Event()
    late = ex.handle(signer.sign(remedy="set", params={"to": "late"}), "s-1")
    assert late.outcome == pb.OUTCOME_FAILED
    ex.undelivered_many([late])
    roll_back(y.undo_ref)
    gates["late"].set()
    wait_until(lambda: not ex._late)
    with ex._lock:
        assert state[0] == "late", "Y's effect came back"


def test_an_undelivered_step_is_not_rolled_back_under_one_that_stays(signer) -> None:
    """The audit's case (sdk-rs X-acc39590c3): once a newer step of the
    batch can't be rolled back (forward only here), an older one is not
    rolled back under its effect."""
    state = ["original"]

    def apply(params: heals.Params) -> str:
        before, state[0] = state[0], params["to"]
        return before

    def rollback(before: str) -> None:
        state[0] = before

    setter = heals.Remedy(name="set", description="d", apply=apply, rollback=rollback)
    force = heals.Remedy(
        name="force",
        description="d",
        apply=apply,
        rollback=rollback,
        reversibility=heals.Reversibility.FORWARD_ONLY,
    )
    ex = executor(signer, {"set": setter, "force": force})
    x = ex.handle(signer.sign(remedy="set", params={"to": "x"}), "s-1")
    b = ex.handle(signer.sign(remedy="force", params={"to": "b"}), "s-1")
    ex.undelivered_many([x, b])
    assert state[0] == "b"
    assert x.undo_ref in ex._undo


# ---- Unverified payloads and a flooding healer ---------------------------------


def test_a_refusal_labels_an_unverified_step_without_parsing_it(signer, monkeypatch) -> None:
    """A step refused before its signature is checked is named from its
    payload read by label: its params are never parsed."""
    step = signer.step(treatment_id="t-9", step_index=7, params={"a": list(range(500))})
    parsed: list[int] = []
    real = pb.TreatmentStep.ParseFromString
    monkeypatch.setattr(
        pb.TreatmentStep, "ParseFromString", lambda *a: parsed.append(1) or real(*a)
    )
    env = pb.SignedEnvelope(payload=step.SerializeToString())
    r = heals_treat.rejected(env, None, adm.Reason.RATE_LIMITED)
    assert (r.treatment_id, r.step_index) == ("t-9", 7)
    assert not parsed


def test_label_reads_what_a_parse_reads_and_nothing_from_a_malformed_payload(signer) -> None:
    step = signer.step(treatment_id="tid", step_index=2**32 - 1)
    payload = step.SerializeToString()
    assert heals_treat.label(payload) == ("tid", 2**32 - 1)
    # A later occurrence wins, as in a parse; fixed-size fields are skipped.
    extra = pb.TreatmentStep(treatment_id="again", step_index=3).SerializeToString()
    assert heals_treat.label(payload + extra) == ("again", 3)
    assert heals_treat.label(b"\x0d\x01\x02\x03\x04\x10\x05") == ("", 5)  # fixed32 then field 2
    assert heals_treat.label(b"\x09" + bytes(8) + b"\x0a\x01x") == ("x", 0)  # fixed64
    for bad in (
        payload[:-1],  # cut short
        b"\x0a\x05ab",  # length past the end
        b"\x08" + b"\xff" * 11,  # varint too long
        b"\x0b",  # a group
        b"\x0a\x01\xff",  # treatment_id not UTF-8
        b"\x0d\x01",  # fixed32 cut short
    ):
        assert heals_treat.label(bad) == ("", 0), bad


def test_label_reads_at_most_32_fields(signer, monkeypatch) -> None:
    """A 64 KiB payload of two-byte fields is not walked field by field:
    label stops after MAX_LABEL_FIELDS, with the ids read by then."""
    assert heals_treat.MAX_LABEL_FIELDS == 32
    head = pb.TreatmentStep(treatment_id="t-1", step_index=4).SerializeToString()
    filler = b"\x18\x01" * (32 << 10)  # field 3 as a varint, over and over
    reads: list[int] = []
    real = heals_treat._varint
    monkeypatch.setattr(heals_treat, "_varint", lambda d, i: reads.append(1) or real(d, i))
    assert heals_treat.label(head + filler) == ("t-1", 4)
    assert len(reads) <= 2 * heals_treat.MAX_LABEL_FIELDS
    # Past the bound a later field 1 is not read.
    assert heals_treat.label(filler[:64] + head) == ("", 0)


def test_a_healer_flooding_the_link_ends_the_session() -> None:
    """More than MAX_HEALER_MESSAGES_PER_MINUTE messages in a minute end the
    session; the same number spread over minutes doesn't."""
    clock = [0.0]
    limit = _link.MAX_HEALER_MESSAGES_PER_MINUTE

    def run(step: float, n: int) -> None:
        link = link_for(clock=lambda: clock[0])
        beat = pb.HealerMessage(heartbeat=pb.Heartbeat())

        class Call:
            sent = 0

            async def recv_message(self) -> pb.HealerMessage | None:
                self.sent += 1
                clock[0] += step
                return beat if self.sent <= n else None

        asyncio.run(link._read(Call(), asyncio.Queue(), set(), "s-1"))  # type: ignore[arg-type]

    run(60 / limit, 3 * limit)  # within the rate: fine
    with pytest.raises(_link._FloodedError):
        run(0, limit + 1)


def test_the_healer_message_budget_carries_over_into_the_next_session() -> None:
    """Ending the stream and reconnecting doesn't start a new count: two
    sessions in one minute share MAX_HEALER_MESSAGES_PER_MINUTE."""
    clock = [0.0]
    limit = _link.MAX_HEALER_MESSAGES_PER_MINUTE
    link = link_for(clock=lambda: clock[0])
    beat = pb.HealerMessage(heartbeat=pb.Heartbeat())

    def session(n: int) -> None:
        class Call:
            sent = 0

            async def recv_message(self) -> pb.HealerMessage | None:
                self.sent += 1
                return beat if self.sent <= n else None

        asyncio.run(link._read(Call(), asyncio.Queue(), set(), "s-1"))  # type: ignore[arg-type]

    session(limit // 2 + 1)  # ends normally
    with pytest.raises(_link._FloodedError):
        session(limit // 2 + 1)
    clock[0] += 60  # a new minute: a new budget
    session(limit)


def test_a_flood_of_tiny_http2_frames_drops_the_connection() -> None:
    """Frames are counted as they are parsed, before any message is whole:
    past MAX_HEALER_FRAMES_PER_MINUTE the connection is dropped unprocessed
    and the session counts as flooded."""
    clock = [0.0]
    link = link_for(clock=lambda: clock[0])
    aborted: list[bool] = []

    class Transport:
        def abort(self) -> None:
            aborted.append(True)

    class Connection:
        _transport = Transport()

        def feed(self, data: bytes) -> list[object]:
            return [object()] * len(data)  # one event (frame) per byte

    connection = Connection()
    _link.bound_frames(connection, link._frames_allowed)  # type: ignore[arg-type]
    limit = _link.MAX_HEALER_FRAMES_PER_MINUTE
    assert len(connection.feed(b"x" * limit)) == limit
    assert not aborted
    assert connection.feed(b"x") == []
    assert aborted
    assert link._frames_flooded
    # The frames count with the messages, across sessions, by the minute.
    assert not link._counted(messages=1)
    clock[0] += 60
    assert link._counted(messages=1, frames=10)


def test_frames_that_make_no_h2_event_count_towards_the_budget() -> None:
    """h2 parses an ALTSVC, or a RST_STREAM on a stream never opened, and
    makes no event of it: frames are counted by their headers, so a flood
    of those is dropped too."""
    link = link_for(clock=lambda: 0.0)
    aborted: list[bool] = []
    h2conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    h2conn.initiate_connection()
    h2conn.send_headers(
        1, [(":method", "POST"), (":path", "/x"), (":scheme", "http"), (":authority", "h")]
    )
    connection = types.SimpleNamespace(
        feed=h2conn.receive_data,
        _transport=types.SimpleNamespace(abort=lambda: aborted.append(True)),
    )
    _link.bound_frames(connection, link._frames_allowed)  # type: ignore[arg-type]
    # SETTINGS (empty), then RST_STREAM on stream 2, never opened.
    settings = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    rst = b"\x00\x00\x04\x03\x00\x00\x00\x00\x02" + b"\x00\x00\x00\x00"
    assert connection.feed(settings)
    assert connection.feed(rst * 10) == []  # no events
    assert link._frames == 11
    # Frames split across reads anywhere are counted once each, and every
    # read at least once: 7 frames in 19 reads of 5 bytes.
    data = rst * 7
    for i in range(0, len(data), 5):
        connection.feed(data[i : i + 5])
    assert link._frames == 11 + 19
    limit = _link.MAX_HEALER_FRAMES_PER_MINUTE
    connection.feed(rst * (limit - 30 + 1))
    assert aborted
    assert link._frames_flooded


def test_a_frame_sent_in_tiny_pieces_costs_a_unit_per_piece(monkeypatch) -> None:
    """A read that only continues a frame's payload is parsed too (h2 reads
    the buffered header again): each read counts as at least one frame, so
    a 16 KiB DATA frame sent a byte at a time spends the budget."""
    monkeypatch.setattr(_link, "MAX_HEALER_FRAMES_PER_MINUTE", 100)
    link = link_for(clock=lambda: 0.0)
    fed: list[bytes] = []
    aborted: list[bool] = []
    connection = types.SimpleNamespace(
        feed=lambda data: fed.append(data) or [],
        _transport=types.SimpleNamespace(abort=lambda: aborted.append(True)),
    )
    _link.bound_frames(connection, link._frames_allowed)  # type: ignore[arg-type]
    # The header of a 16 KiB DATA frame on stream 1, then its payload.
    connection.feed(b"\x00\x40\x00\x00\x00\x00\x00\x00\x01")
    for _ in range(200):
        connection.feed(b"\x00")
    assert aborted
    assert link._frames_flooded
    assert len(fed) == 100  # the header and 99 pieces; the rest unparsed


def test_acks_for_the_probes_own_batches_are_not_counted() -> None:
    """The healer acks each batch: a flood of signals that makes more than
    MAX_HEALER_MESSAGES_PER_MINUTE batches in a minute must not end an
    honest healer's session. An ack that answers no send counts."""
    limit = _link.MAX_HEALER_MESSAGES_PER_MINUTE
    link = link_for(clock=lambda: 0.0)
    link._acks = True
    n = limit + 100

    def read(acks: list[pb.BatchAck]) -> None:
        left = list(acks)

        class Call:
            async def recv_message(self) -> pb.HealerMessage | None:
                return pb.HealerMessage(batch_ack=left.pop(0)) if left else None

        asyncio.run(link._read(Call(), asyncio.Queue(), set(), "s-1"))  # type: ignore[arg-type]

    for i in range(n):  # sent and answered as they go
        link._keep(pb.SignalBatch(signals=[pb.Signal(id=f"t{i}")]))
        read([pb.BatchAck(batch_id=link._next_batch - 1)])
    assert link._heard == 0
    # Repeats, retries of a batch not sent again, and unknown ids count.
    link._keep(pb.SignalBatch(signals=[pb.Signal(id="last")]))
    last = link._next_batch - 1
    read([pb.BatchAck(batch_id=last, retry=True)])
    assert link._heard == 0
    with pytest.raises(_link._FloodedError):
        read(
            [pb.BatchAck(batch_id=last, retry=True)] * (limit // 2)
            + [pb.BatchAck(batch_id=10**9)] * (limit // 2 + 1)
        )


def test_a_real_session_over_the_frame_budget_ends_flooded(serve, monkeypatch) -> None:
    """bound_frames is wired into the session on grpclib's real connection."""
    monkeypatch.setattr(_link, "MAX_HEALER_FRAMES_PER_MINUTE", 3)
    server = serve("ack")
    link = Link(addr=server.addr, patient="p", probe_kind="sdk-py", probe_version="0")

    async def run() -> str:
        async with asyncio.timeout(10):
            return await link._run_session()

    assert asyncio.run(run()) == "flooded"


def test_frames_are_counted_from_the_moment_the_connection_is_made(monkeypatch) -> None:
    """The channel's connection counts the healer's frames as soon as it is
    made, before the Hello is sent: a peer that holds up the Hello (no
    stream window, say) can't send frames uncounted meanwhile."""
    monkeypatch.setattr(_link, "MAX_HEALER_FRAMES_PER_MINUTE", 50)
    link = link_for()
    aborted: list[bool] = []

    class Transport:
        def get_extra_info(self, _name: str) -> None:
            return None

        def write(self, _data: bytes) -> None:
            pass

        def is_closing(self) -> bool:
            return False

        def abort(self) -> None:
            aborted.append(True)

    ping = b"\x00\x00\x08\x06\x00\x00\x00\x00\x00" + b"\x00" * 8

    async def run() -> None:
        channel = link._channel()
        protocol = channel._protocol_factory()
        protocol.connection_made(Transport())  # type: ignore[arg-type]
        protocol.data_received(ping * 100)
        channel.close()

    asyncio.run(run())
    assert aborted
    assert link._frames_flooded


def test_the_heartbeat_interval_from_welcome_is_bounded(monkeypatch) -> None:
    """A Welcome asking for 2**32 - 1 s can't switch off the heartbeats or
    the silence check: both use at most MAX_HEARTBEAT_SECONDS."""
    huge = pb.Welcome(session_id="s-1", heartbeat_seconds=2**32 - 1)
    assert _link._heartbeat_every(huge) == _link.MAX_HEARTBEAT_SECONDS == 60
    assert _link._heartbeat_every(pb.Welcome(heartbeat_seconds=0)) == 1
    assert _link._heartbeat_every(pb.Welcome(heartbeat_seconds=5)) == 5
    link = link_for()
    idles: list[float | None] = []

    async def read(*_: object, idle: float | None = None, **__: object) -> None:
        idles.append(idle)

    monkeypatch.setattr(link, "_read", read)
    asyncio.run(link._serve(object(), huge, asyncio.Queue()))  # type: ignore[arg-type]
    assert idles == [_link.IDLE_HEARTBEATS * 60]


def test_a_session_drops_its_connection_instead_of_closing_it(monkeypatch) -> None:
    """At the end of a session the transport is aborted: a graceful close
    would keep, and wait to write, whatever it still holds for a healer that
    stopped reading."""
    link = link_for()
    calls: list[str] = []
    transport = types.SimpleNamespace(abort=lambda: calls.append("abort"))

    class Open:
        async def __aenter__(self) -> object:
            link._transports.append(transport)  # type: ignore[arg-type]
            raise ConnectionError("gone")

        async def __aexit__(self, *_: object) -> None:
            pass

    class Stub:
        def __init__(self, _channel: object) -> None:
            self.Connect = types.SimpleNamespace(open=Open)

    channel = types.SimpleNamespace(close=lambda: calls.append("close"))
    monkeypatch.setattr(_link, "ProbeLinkStub", Stub)
    monkeypatch.setattr(link, "_channel", lambda: channel)
    assert asyncio.run(link._run_session()) == "failed"
    assert calls == ["abort", "close"]


class _HeldTransport(asyncio.Transport):
    """A transport whose peer stopped reading: what is written stays."""

    def __init__(self) -> None:
        super().__init__()
        self.held = b""
        self.closed = False
        self.aborted = False

    def get_extra_info(self, _name: str, default: object = None) -> object:
        return default

    def write(self, data: bytes | bytearray | memoryview) -> None:
        self.held += bytes(data)

    def is_closing(self) -> bool:
        return self.closed or self.aborted

    def close(self) -> None:
        self.closed = True  # a close keeps self.held until it is written

    def abort(self) -> None:
        self.aborted, self.held = True, b""


@pytest.mark.parametrize("ending", ["goaway", "protocol_error"])
def test_a_connection_grpclib_closed_is_still_dropped(monkeypatch, ending: str) -> None:
    """On GOAWAY, or a frame it can't take, grpclib closes the transport and
    forgets it; the session still aborts it at its end, so what the close
    would wait to write to a healer that stopped reading isn't kept."""
    link = link_for()
    transport = _HeldTransport()
    settings = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    ping = b"\x00\x00\x08\x06\x00\x00\x00\x00\x00" + b"\x00" * 8
    goaway = b"\x00\x00\x08\x07\x00\x00\x00\x00\x00" + b"\x00" * 8
    # A DATA frame on stream 0 is a connection error.
    bad = b"\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x00"
    channels: list[Any] = []

    class Open:
        async def __aenter__(self) -> object:
            channel = channels[0]
            protocol = channel._protocol_factory()
            protocol.connection_made(transport)
            protocol.data_received(settings + ping * 10)
            assert transport.held  # the answers wait to be written
            protocol.data_received(goaway if ending == "goaway" else bad)
            assert transport.closed
            assert getattr(protocol.connection, "_transport", None) is None
            raise ConnectionError("gone")

        async def __aexit__(self, *_: object) -> None:
            pass

    class Stub:
        def __init__(self, channel: object) -> None:
            channels.append(channel)
            self.Connect = types.SimpleNamespace(open=Open)

    monkeypatch.setattr(_link, "ProbeLinkStub", Stub)
    assert asyncio.run(link._run_session()) == "failed"
    assert transport.aborted
    assert transport.held == b""


def _settings(ids: range) -> bytes:
    payload = b"".join(i.to_bytes(2, "big") + (1).to_bytes(4, "big") for i in ids)
    return len(payload).to_bytes(3, "big") + b"\x04\x00\x00\x00\x00\x00" + payload


def _settings_connection(link: Link) -> tuple[Any, list[bytes], list[bool]]:
    fed: list[bytes] = []
    aborted: list[bool] = []
    h2conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
    h2conn.initiate_connection()

    def feed(data: bytes) -> list[Any]:
        fed.append(data)
        return h2conn.receive_data(data)

    connection = types.SimpleNamespace(
        feed=feed, _transport=types.SimpleNamespace(abort=lambda: aborted.append(True))
    )
    _link.bound_frames(connection, link._frames_allowed)  # type: ignore[arg-type]
    return connection, fed, aborted


def test_settings_frames_of_many_ids_drop_the_connection_unparsed() -> None:
    """h2 keeps every setting id it is sent, unknown ones too, and walks
    them all on each later SETTINGS frame: one with more settings than a
    healer sends drops the connection before h2 parses (and keeps) it."""
    link = link_for(clock=lambda: 0.0)
    connection, fed, aborted = _settings_connection(link)
    most = _link.MAX_HEALER_SETTINGS_PER_FRAME
    assert connection.feed(_settings(range(0x100, 0x100 + most)))
    assert not aborted
    many = _settings(range(0x200, 0x200 + most + 1))
    assert connection.feed(many[:20]) == []  # dropped on the header alone
    assert aborted
    assert len(fed) == 1


def test_more_settings_frames_than_a_healer_sends_drop_the_connection() -> None:
    """A healer sends a SETTINGS frame at the start and seldom another: past
    MAX_HEALER_SETTINGS_FRAMES on one connection (ACKs aside) it is dropped
    before h2 parses the frame, so few ids each can't add up either."""
    link = link_for(clock=lambda: 0.0)
    connection, fed, aborted = _settings_connection(link)
    ack = b"\x00\x00\x00\x04\x01\x00\x00\x00\x00"
    connection.feed(ack)  # the ack of the probe's own SETTINGS
    for i in range(_link.MAX_HEALER_SETTINGS_FRAMES):
        assert connection.feed(_settings(range(0x100 + i, 0x101 + i)))
    assert not aborted
    assert connection.feed(_settings(range(0x300, 0x301))) == []
    assert aborted
    assert len(fed) == 1 + _link.MAX_HEALER_SETTINGS_FRAMES


def test_the_read_that_spends_the_frame_budget_is_not_parsed(monkeypatch) -> None:
    """Frames are counted from their headers before h2 parses them: the
    read that goes past the budget is dropped whole, not parsed first."""
    monkeypatch.setattr(_link, "MAX_HEALER_FRAMES_PER_MINUTE", 10)
    link = link_for(clock=lambda: 0.0)
    connection, fed, aborted = _settings_connection(link)
    ping = b"\x00\x00\x08\x06\x00\x00\x00\x00\x00" + b"\x00" * 8
    assert connection.feed(ping * 10)
    assert connection.feed(ping * 5) == []
    assert aborted
    assert link._frames_flooded
    assert len(fed) == 1


def test_a_session_ends_at_its_maximum_age_and_counts_as_stable(serve, caplog) -> None:
    """However well the healer answers, a session ends after max_session_age
    so the next handshake checks its certificate (and CRL) again; it ended
    normally, so the reconnect doesn't back off."""
    server = serve("ack")
    link = Link(
        addr=server.addr, patient="p", probe_kind="sdk-py", probe_version="0", max_backoff=0.2
    )
    link.max_session_age = 0.5

    async def run() -> str:
        async with asyncio.timeout(10):
            return await link._run_session()

    with caplog.at_level(logging.INFO, "heals"):
        assert asyncio.run(run()) == "ready"
    assert "reconnecting to check the healer again" in caplog.text


def test_a_session_past_its_age_waits_for_its_step_and_its_confirmation() -> None:
    """The age never cuts a step off: the session ends only once the step's
    result went out and a heartbeat answer confirmed it."""
    release = threading.Event()
    lost: list[pb.TreatmentResult] = []

    def treat(_envelope: pb.SignedEnvelope, _session: str, _live: Any) -> pb.TreatmentResult:
        release.wait(5)
        return pb.TreatmentResult(treatment_id="t1", outcome=pb.OUTCOME_APPLIED, undo_ref="u9")

    link = link_for(treat=treat, undelivered=lost.extend)
    link.max_session_age, link.session_age_grace = 0.05, 30.0
    request = pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=pb.SignedEnvelope()))
    sent: list[str] = []

    class Call:
        def __init__(self) -> None:
            self.answers: asyncio.Queue[pb.HealerMessage] = asyncio.Queue()
            self.answers.put_nowait(request)

        async def recv_message(self) -> pb.HealerMessage | None:
            return await self.answers.get()

        async def send_message(self, msg: pb.ProbeMessage) -> None:
            kind = msg.WhichOneof("body")
            sent.append(kind)
            if kind == "heartbeat":
                self.answers.put_nowait(pb.HealerMessage(heartbeat=pb.Heartbeat()))

    async def run() -> None:
        welcome = pb.Welcome(session_id="s-1", heartbeat_seconds=1)
        serve = asyncio.create_task(link._serve(Call(), welcome, _link._Outbound(16)))  # type: ignore[arg-type]
        await asyncio.sleep(0.5)  # well past its age, the step still runs
        assert not serve.done()
        release.set()
        async with asyncio.timeout(10):
            await serve

    asyncio.run(run())
    result_at = sent.index("treatment_result")
    assert "heartbeat" in sent[result_at:]  # confirmed before the end
    assert not lost


def test_a_step_that_never_finishes_holds_the_session_only_until_age_and_grace() -> None:
    """A peer can't keep a session open past its age by keeping a step
    running: it ends at the latest session_age_grace after the age."""
    release = threading.Event()

    def treat(_envelope: pb.SignedEnvelope, _session: str, _live: Any) -> pb.TreatmentResult:
        release.wait(10)
        return pb.TreatmentResult(treatment_id="t1", outcome=pb.OUTCOME_REJECTED)

    link = link_for(treat=treat)
    link.max_session_age, link.session_age_grace = 0.05, 0.2
    request = pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=pb.SignedEnvelope()))

    class Call:
        def __init__(self) -> None:
            self.answers: asyncio.Queue[pb.HealerMessage] = asyncio.Queue()
            self.answers.put_nowait(request)

        async def recv_message(self) -> pb.HealerMessage | None:
            return await self.answers.get()

        async def send_message(self, msg: pb.ProbeMessage) -> None:
            if msg.WhichOneof("body") == "heartbeat":
                self.answers.put_nowait(pb.HealerMessage(heartbeat=pb.Heartbeat()))

    async def run() -> None:
        welcome = pb.Welcome(session_id="s-1", heartbeat_seconds=1)
        async with asyncio.timeout(5):
            await link._serve(Call(), welcome, _link._Outbound(16))  # type: ignore[arg-type]

    try:
        asyncio.run(run())  # without the bound: TimeoutError
    finally:
        release.set()


def test_after_a_flood_the_link_waits_the_longest_backoff() -> None:
    link = link_for(min_backoff=0.5, max_backoff=30)
    assert link._retry("flooded", 0.5) == (30, 1.0)
    assert link._retry("refused", 0.5) == (30, 1.0)
    assert link._retry("failed", 0.5) == (0.5, 1.0)
