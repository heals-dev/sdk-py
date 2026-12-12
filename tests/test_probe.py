"""The probe against a fake healer over real gRPC."""

from __future__ import annotations

import asyncio
import threading
import time
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from conftest import Signer, wait_until
from cryptography.hazmat.primitives.asymmetric import mldsa
from google.protobuf import json_format

import heals
from heals import _admission as adm
from heals import _link
from heals import _treat as heals_treat
from heals._link import Link
from heals._pb import probe_pb2 as pb
from heals._treat import Executor


class Tally:
    def __init__(self) -> None:
        self.count = 0

    def apply(self, params: heals.Params) -> int:
        by = int(params.get("by", 1))
        self.count += by
        return by

    def rollback(self, by: int) -> None:
        self.count -= by


def probe_for(addr: str, signer: Signer | None = None, **cfg: Any) -> tuple[heals.Probe, Tally]:
    tally = Tally()
    config = heals.Config(
        patient="payments",
        healer=addr,
        healer_keys=[signer.path] if signer else [],
        flush_every=0.02,
        min_backoff=0.05,
        max_backoff=0.3,
        remedy_timeout=cfg.pop("remedy_timeout", 0.3),
        **cfg,
    )
    p = heals.Probe(config)

    def validate(params: heals.Params) -> None:
        if params.get("by", 1) <= 0:
            raise ValueError("by must be positive")

    p.remedy(
        heals.Remedy(
            name="bump",
            level=2,
            description="Adds to a counter.",
            apply=tally.apply,
            rollback=tally.rollback,
            validate=validate,
        )
    )
    return p, tally


@pytest.fixture
def started():
    probes: list[heals.Probe] = []

    def start(p: heals.Probe) -> heals.Probe:
        p.start()
        probes.append(p)
        return p

    yield start
    for p in probes:
        p.stop()


def test_hello_carries_remedies_and_signals_are_acked(serve, started) -> None:
    s = serve("ack")
    p, _ = probe_for(s.addr)
    started(p)
    hello = s.healer.next("hello").hello
    assert hello.patient == "payments"
    assert hello.probe_kind == "sdk-py"
    assert hello.protocol_version == "1.3"
    assert [r.name for r in hello.remedies] == ["bump"]
    assert hello.remedies[0].reversibility == pb.REVERSIBILITY_REVERSIBLE

    wait_until(lambda: p.status().state == "ready")
    p.crash("consumer", "payments", RuntimeError("poison message"))
    batch = s.healer.next("signals").signals
    assert batch.batch_id == 1
    sig = batch.signals[0]
    assert sig.type == "heals.signal.crash"
    assert sig.patient == "payments"
    assert sig.data["reason"] == "RuntimeError: poison message"
    assert sig.fingerprint == heals.fingerprint("payments", "crash", "consumer", "payments")
    wait_until(lambda: p.status().pending == 0)


def test_an_unacknowledged_batch_is_resent_after_reconnect(serve, started) -> None:
    s = serve("silent")
    p, _ = probe_for(s.addr)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    p.signal("crash", "consumer", "payments")
    first = s.healer.next("signals").signals
    wait_until(lambda: p.status().pending == 1)

    s.stop()
    wait_until(lambda: p.status().state != "ready")
    s2 = serve("ack", port=s.port)
    again = s2.healer.next("signals").signals
    assert again.batch_id == first.batch_id
    assert again.signals[0].id == first.signals[0].id
    wait_until(lambda: p.status().pending == 0)


def test_a_retry_ack_resends_at_the_next_heartbeat(serve, started) -> None:
    s = serve("retry")
    p, _ = probe_for(s.addr)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    p.signal("crash", "consumer")
    assert s.healer.next("signals").signals.batch_id == 1
    assert s.healer.next("signals", timeout=3).signals.batch_id == 1
    wait_until(lambda: p.status().pending == 0)


def test_pending_is_bounded_and_signals_wait_in_the_buffer(serve, started) -> None:
    """While max_pending batches wait for an ack no new batch is sent:
    signals wait in the buffer, where a flood drops its own, and no pending
    batch is given up for a newer one."""
    s = serve("silent")
    p, _ = probe_for(s.addr, max_pending=2)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    for i in range(2):
        p.signal("crash", "consumer", f"s{i}")
        assert s.healer.next("signals").signals.batch_id == i + 1
    p.signal("crash", "consumer", "s2")
    time.sleep(0.2)
    assert s.healer.got.empty(), "nothing sent while pending is full"
    assert (p.status().pending, p.status().buffered) == (2, 1)


def test_an_old_healer_gets_no_ids_and_nothing_is_kept(serve, started) -> None:
    s = serve("old")
    p, _ = probe_for(s.addr)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    p.signal("vital", "consumer", severity="warning", data={"depth": 3})
    batch = s.healer.next("signals").signals
    assert batch.batch_id == 0
    assert batch.signals[0].data["depth"] == 3
    assert p.status().pending == 0


def test_a_refusal_backs_off(serve, started) -> None:
    s = serve("refuse")
    p, _ = probe_for(s.addr)
    started(p)
    s.healer.next("hello")
    time.sleep(0.15)
    assert p.status().state != "ready"


def test_a_signed_treatment_runs_and_its_undo_works_once(serve, started, signer) -> None:
    s = serve("ack")
    p, tally = probe_for(s.addr, signer)
    started(p)
    wait_until(lambda: p.status().state == "ready")

    s.healer.send(
        pb.HealerMessage(
            treatment=pb.TreatmentRequest(envelope=signer.sign(session_id=s.healer.session))
        )
    )
    applied = s.healer.results.get(timeout=5)
    assert applied.outcome == pb.OUTCOME_APPLIED
    assert len(applied.undo_ref) == 32
    assert tally.count == 1

    undo = signer.sign(
        session_id=s.healer.session,
        action=pb.ACTION_ROLLBACK,
        undo_ref=applied.undo_ref,
        step_index=1000,
    )
    s.healer.send(pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=undo)))
    assert s.healer.results.get(timeout=5).outcome == pb.OUTCOME_ROLLED_BACK
    assert tally.count == 0

    again = signer.sign(
        session_id=s.healer.session, action=pb.ACTION_ROLLBACK, undo_ref=applied.undo_ref
    )
    s.healer.send(pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=again)))
    assert s.healer.results.get(timeout=5).reject_reason == pb.REJECT_REASON_INVALID_PARAMS


def test_without_pinned_keys_nothing_runs(serve, started, signer) -> None:
    s = serve("ack")
    p, tally = probe_for(s.addr)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    s.healer.send(
        pb.HealerMessage(
            treatment=pb.TreatmentRequest(envelope=signer.sign(session_id=s.healer.session))
        )
    )
    assert s.healer.results.get(timeout=5).reject_reason == pb.REJECT_REASON_BAD_SIGNATURE
    assert tally.count == 0


# ---- The executor directly: every refusal and failure -----------------------


def executor_for(signer: Signer, **kw: Any) -> tuple[Any, Tally, dict[str, heals.Remedy]]:
    tally = Tally()

    def validate(params: heals.Params) -> None:
        if params.get("by", 1) <= 0:
            raise ValueError("by must be positive")

    def boom(_p: heals.Params) -> None:
        raise RuntimeError("remedy blew up")

    def hang(_p: heals.Params) -> None:
        time.sleep(2)

    async def bump_async(params: heals.Params) -> int:
        await asyncio.sleep(0)
        return tally.apply(params)

    remedies = {
        "bump": heals.Remedy(
            name="bump",
            description="d",
            apply=tally.apply,
            rollback=tally.rollback,
            validate=validate,
        ),
        "boom": heals.Remedy(name="boom", description="d", apply=boom, rollback=lambda _u: None),
        "hang": heals.Remedy(name="hang", description="d", apply=hang, rollback=lambda _u: None),
        "restart": heals.Remedy(
            name="restart",
            description="d",
            apply=lambda _p: None,
            reversibility=heals.Reversibility.FORWARD_ONLY,
        ),
        "abump": heals.Remedy(
            name="abump", description="d", apply=bump_async, rollback=tally.rollback
        ),
    }
    keys = adm.read_pinned([signer.path])
    ex = Executor(
        patient="payments",
        keys=keys,
        remedies=remedies,
        per_minute=kw.get("per_minute", 50),
        timeout=0.3,
    )
    return ex, tally, remedies


def test_each_refusal_in_order_and_nothing_runs(signer) -> None:
    ex, tally, _ = executor_for(signer)
    other = mldsa.MLDSA87PrivateKey.generate()
    nonce = b"\x01" * 16
    cases = [
        (signer.envelope(signer.step(), key=other), pb.REJECT_REASON_BAD_SIGNATURE),
        (signer.sign(patient="checkout"), pb.REJECT_REASON_PATIENT_MISMATCH),
        (
            signer.sign(expires=datetime.now(UTC) - timedelta(minutes=5)),
            pb.REJECT_REASON_EXPIRED,
        ),
        (signer.sign(remedy="drop_tables"), pb.REJECT_REASON_UNKNOWN_REMEDY),
        (signer.sign(params={"by": -1}), pb.REJECT_REASON_INVALID_PARAMS),
        (signer.sign(action=pb.ACTION_UNSPECIFIED), pb.REJECT_REASON_INVALID_PARAMS),
    ]
    for env, want in cases:
        result = ex.handle(env, "s-1")
        assert (result.outcome, result.reject_reason) == (pb.OUTCOME_REJECTED, want)
    assert ex.handle(signer.sign(nonce=nonce), "s-1").outcome == pb.OUTCOME_APPLIED
    assert ex.handle(signer.sign(nonce=nonce), "s-1").reject_reason == pb.REJECT_REASON_REPLAY
    ex.set_kill_switch(True)
    assert ex.handle(signer.sign(), "s-1").reject_reason == pb.REJECT_REASON_KILL_SWITCH
    ex.set_kill_switch(False)
    assert tally.count == 1

    garbage = pb.SignedEnvelope(payload=b"\xff\xff", key_id="healer-1", algorithm="ml-dsa-87")
    result = ex.handle(garbage, "s-1")
    assert (result.reject_reason, result.treatment_id) == (pb.REJECT_REASON_BAD_SIGNATURE, "")


def test_rate_limit(signer) -> None:
    ex, _, _ = executor_for(signer, per_minute=2)
    for _ in range(2):
        assert ex.handle(signer.sign(), "s-1").outcome == pb.OUTCOME_APPLIED
    assert ex.handle(signer.sign(), "s-1").reject_reason == pb.REJECT_REASON_RATE_LIMITED


def test_failures_are_reported_and_the_probe_carries_on(signer) -> None:
    ex, tally, _ = executor_for(signer)
    boom = ex.handle(signer.sign(remedy="boom"), "s-1")
    assert (boom.outcome, boom.detail) == (pb.OUTCOME_FAILED, "RuntimeError: remedy blew up")
    hang = ex.handle(signer.sign(remedy="hang"), "s-1")
    assert hang.outcome == pb.OUTCOME_FAILED
    assert hang.detail.startswith("overran deadline")
    assert ex.handle(signer.sign(), "s-1").outcome == pb.OUTCOME_APPLIED
    assert tally.count == 1


@pytest.mark.parametrize(
    "exc", [SystemExit(3), KeyboardInterrupt(), GeneratorExit(), asyncio.CancelledError()]
)
def test_a_remedy_that_exits_with_a_base_exception_has_failed(signer, exc) -> None:
    """validate, apply and rollback that end with a BaseException that is not
    an Exception fail the step: they never count as success."""
    applied: list[int] = []

    def boom(*_a: Any) -> None:
        raise exc

    def remedy(name: str, **kw: Any) -> heals.Remedy:
        return heals.Remedy(name=name, description="d", **kw)

    remedies = {
        "refuses": remedy("refuses", apply=lambda _p: applied.append(1), validate=boom),
        "dies": remedy("dies", apply=boom, rollback=lambda _u: None),
        "undo": remedy("undo", apply=lambda _p: 1, rollback=boom),
        "ok": remedy("ok", apply=lambda _p: 1, rollback=lambda _u: None),
    }
    ex = Executor(
        patient="payments",
        keys=adm.read_pinned([signer.path]),
        remedies=remedies,
        timeout=1,
        per_minute=50,
    )
    refused = ex.handle(signer.sign(remedy="refuses"), "s-1")
    assert (refused.outcome, refused.reject_reason) == (
        pb.OUTCOME_REJECTED,
        pb.REJECT_REASON_INVALID_PARAMS,
    )
    assert applied == []
    died = ex.handle(signer.sign(remedy="dies"), "s-1")
    assert died.outcome == pb.OUTCOME_FAILED
    assert died.undo_ref == ""
    assert type(exc).__name__ in died.detail
    applied_ok = ex.handle(signer.sign(remedy="undo"), "s-1")
    assert applied_ok.outcome == pb.OUTCOME_APPLIED
    undo = ex.handle(
        signer.sign(remedy="undo", action=pb.ACTION_ROLLBACK, undo_ref=applied_ok.undo_ref), "s-1"
    )
    assert undo.outcome == pb.OUTCOME_FAILED
    # The probe carries on.
    ok = ex.handle(signer.sign(remedy="ok"), "s-1")
    assert ok.outcome == pb.OUTCOME_APPLIED


def test_a_refused_step_spends_its_nonce(signer) -> None:
    """A step refused past the session check is a replay when sent again in
    the same session, once the refusal no longer holds; one refused at the
    session check keeps its nonce."""
    ex, tally, _ = executor_for(signer)
    killed = signer.sign()
    ex.set_kill_switch(True)
    assert ex.handle(killed, "s-1").reject_reason == pb.REJECT_REASON_KILL_SWITCH
    ex.set_kill_switch(False)
    assert ex.handle(killed, "s-1").reject_reason == pb.REJECT_REASON_REPLAY

    elsewhere = signer.sign()
    assert ex.handle(elsewhere, "s-0").reject_reason == pb.REJECT_REASON_REPLAY
    assert ex.handle(elsewhere, "s-1").outcome == pb.OUTCOME_APPLIED
    assert tally.count == 1


def test_forward_only_and_async_remedies(signer) -> None:
    ex, tally, _ = executor_for(signer)
    r = ex.handle(signer.sign(remedy="restart"), "s-1")
    assert r.outcome == pb.OUTCOME_APPLIED
    undo = ex.handle(
        signer.sign(remedy="restart", action=pb.ACTION_ROLLBACK, undo_ref=r.undo_ref), "s-1"
    )
    assert (undo.outcome, undo.detail) == (pb.OUTCOME_FAILED, "forward_only")

    a = ex.handle(signer.sign(remedy="abump", params={"by": 2}), "s-1")
    assert a.outcome == pb.OUTCOME_APPLIED
    assert tally.count == 2
    wrong = ex.handle(
        signer.sign(remedy="bump", action=pb.ACTION_ROLLBACK, undo_ref=a.undo_ref), "s-1"
    )
    assert wrong.reject_reason == pb.REJECT_REASON_INVALID_PARAMS


def test_undo_values_are_bounded_by_count_and_age(signer) -> None:
    _, tally, remedies = executor_for(signer)
    clock = [datetime.now(UTC)]
    mono = [0.0]
    ex = Executor(
        patient="payments",
        keys=adm.read_pinned([signer.path]),
        remedies=remedies,
        per_minute=50,
        timeout=0.3,
        now=lambda: clock[0],
        monotonic=lambda: mono[0],
        max_undo=2,
    )

    def sign(**kw: Any) -> pb.SignedEnvelope:
        return signer.sign(issued=clock[0], expires=clock[0] + timedelta(seconds=60), **kw)

    def rollback(ref: str) -> pb.TreatmentResult:
        return ex.handle(sign(action=pb.ACTION_ROLLBACK, undo_ref=ref), "s-1")

    refs = [ex.handle(sign(), "s-1").undo_ref for _ in range(3)]
    assert len(ex._undo) == 2
    # The oldest was forgotten: its rollback is refused, nothing runs.
    oldest = rollback(refs[0])
    assert (oldest.outcome, oldest.reject_reason) == (
        pb.OUTCOME_REJECTED,
        pb.REJECT_REASON_INVALID_PARAMS,
    )
    assert rollback(refs[2]).outcome == pb.OUTCOME_ROLLED_BACK

    # Past UNDO_TTL the rest is forgotten too.
    clock[0] += heals_treat.UNDO_TTL
    mono[0] += heals_treat.UNDO_TTL.total_seconds()
    assert rollback(refs[1]).reject_reason == pb.REJECT_REASON_INVALID_PARAMS
    assert ex._undo == {}
    assert tally.count == 3 - 1


# ---- Misuse is caught early -------------------------------------------------


def test_config_and_remedy_checks(tmp_path: Path) -> None:
    with pytest.raises(heals.HealsError, match="required"):
        heals.Probe(heals.Config(patient="", healer="x"))
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    with pytest.raises(heals.HealsError, match="healer keys"):
        heals.Probe(heals.Config(patient="p", healer="127.0.0.1:1", healer_keys=[bad]))

    p = heals.Probe(heals.Config(patient="p", healer="127.0.0.1:1"))
    for remedy, msg in [
        (heals.Remedy(name="", description="d", apply=print), "needs a name"),
        (heals.Remedy(name="x", description="d", apply=print, level=5), "level"),
        (heals.Remedy(name="x", description="", apply=print), "description"),
        (heals.Remedy(name="x", description="d", apply=print), "needs rollback"),
    ]:
        with pytest.raises(heals.HealsError, match=msg):
            p.remedy(remedy)
    ok = heals.Remedy(
        name="x", description="d", apply=print, reversibility=heals.Reversibility.FORWARD_ONLY
    )
    p.remedy(ok)
    with pytest.raises(heals.HealsError, match="twice"):
        p.remedy(ok)
    p.start()
    p.start()
    with pytest.raises(heals.HealsError, match="before start"):
        p.remedy(heals.Remedy(name="y", description="d", apply=print, rollback=print))
    p.set_kill_switch(True)
    p.stop()


def test_signal_checks() -> None:
    p = heals.Probe(heals.Config(patient="p", healer="127.0.0.1:1"))
    with pytest.raises(heals.HealsError, match="kind and a source"):
        p.signal("", "x")
    with pytest.raises(heals.HealsError, match="severity"):
        p.signal("crash", "x", severity="dire")
    with pytest.raises(heals.HealsError, match="JSON-like"):
        p.signal("crash", "x", data={"when": object()})
    p.crash("worker", "orders")
    assert p.status().buffered == 1


# ---- Bounds: treatments in flight, deadlines, the outbound queue ------------


def test_treatments_in_flight_are_bounded(serve, started, signer) -> None:
    s = serve("ack")
    release = threading.Event()
    p = heals.Probe(
        heals.Config(
            patient="payments",
            healer=s.addr,
            healer_keys=[signer.path],
            remedy_timeout=5,
            max_treatments_in_flight=2,
            max_treatments_per_minute=50,
        )
    )
    p.remedy(
        heals.Remedy(
            name="bump",
            description="Waits to be released.",
            apply=lambda _p: release.wait(5),
            reversibility=heals.Reversibility.FORWARD_ONLY,
        )
    )
    started(p)
    wait_until(lambda: p.status().state == "ready")
    for i in range(3):
        step = signer.sign(session_id=s.healer.session, treatment_id=f"t{i}")
        s.healer.send(pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=step)))
    busy = s.healer.results.get(timeout=5)
    assert (busy.treatment_id, busy.outcome, busy.reject_reason) == (
        "t2",
        pb.OUTCOME_REJECTED,
        pb.REJECT_REASON_RATE_LIMITED,
    )
    assert p._link.stats().treating == 2
    release.set()
    done = {s.healer.results.get(timeout=5).treatment_id for _ in range(2)}
    assert done == {"t0", "t1"}
    wait_until(lambda: p._link.stats().treating == 0)


def test_a_remedy_past_its_deadline_is_never_started(signer, monkeypatch) -> None:
    ran = threading.Event()
    late: list[threading.Timer] = []

    def slow_spawn(work) -> None:  # the thread gets going only after the deadline
        timer = threading.Timer(0.5, work)
        late.append(timer)
        timer.start()

    monkeypatch.setattr(heals_treat, "_spawn", slow_spawn)
    remedies = {
        "bump": heals.Remedy(
            name="bump",
            description="d",
            apply=lambda _p: ran.set(),
            reversibility=heals.Reversibility.FORWARD_ONLY,
        )
    }
    ex = Executor(
        patient="payments", keys=adm.read_pinned([signer.path]), remedies=remedies, timeout=0.2
    )
    result = ex.handle(signer.sign(), "s-1")
    assert (result.outcome, result.detail) == (
        pb.OUTCOME_FAILED,
        "deadline exceeded before the remedy started",
    )
    late[0].join()
    assert not ran.is_set()


def test_an_async_remedy_is_cancelled_at_its_deadline(signer) -> None:
    cancelled = threading.Event()

    async def slow(_p: heals.Params) -> None:
        try:
            await asyncio.sleep(5)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    remedies = {
        "slow": heals.Remedy(
            name="slow",
            description="d",
            apply=slow,
            reversibility=heals.Reversibility.FORWARD_ONLY,
        )
    }
    ex = Executor(
        patient="payments", keys=adm.read_pinned([signer.path]), remedies=remedies, timeout=0.2
    )
    result = ex.handle(signer.sign(remedy="slow"), "s-1")
    assert (result.outcome, result.detail) == (pb.OUTCOME_FAILED, "deadline exceeded")
    assert cancelled.wait(2)


def test_overrunning_sync_remedies_are_bounded(signer) -> None:
    release = threading.Event()
    remedies = {
        "hang": heals.Remedy(
            name="hang",
            description="d",
            apply=lambda _p: release.wait(5),
            reversibility=heals.Reversibility.FORWARD_ONLY,
        )
    }
    ex = Executor(
        patient="payments",
        keys=adm.read_pinned([signer.path]),
        remedies=remedies,
        timeout=0.1,
        max_overrunning=1,
        per_minute=50,
    )
    assert ex.handle(signer.sign(remedy="hang"), "s-1").detail.startswith("overran deadline")
    blocked = ex.handle(signer.sign(remedy="hang"), "s-1")
    assert (blocked.outcome, blocked.detail) == (
        pb.OUTCOME_FAILED,
        "earlier remedies still running past their deadline",
    )
    release.set()
    wait_until(lambda: ex._running == 0)


def test_the_outbound_queue_is_bounded() -> None:
    """A healer that stops reading: the queue to it stays at its bound, the
    buffer at max_buffer, and the overflow is counted as dropped."""

    class Stuck:
        async def send_message(self, _msg) -> None:
            await asyncio.Event().wait()

        async def recv_message(self):
            await asyncio.Event().wait()

    link = Link(
        addr="127.0.0.1:1",
        patient="payments",
        probe_kind="sdk-py",
        probe_version="0",
        max_buffer=50,
        flush_every=0.01,
        max_outbound=8,
    )
    link._acks = True
    welcome = pb.Welcome(session_id="s", max_batch_size=1, heartbeat_seconds=1)

    async def go() -> int:
        out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue(link.max_outbound)
        serve = asyncio.create_task(link._serve(Stuck(), welcome, out))  # type: ignore[arg-type]
        for i in range(2000):
            link.enqueue(pb.Signal(id=str(i)))
            if i % 100 == 0:
                await asyncio.sleep(0.01)
        await asyncio.sleep(0.2)
        size = out.qsize()
        serve.cancel()
        await asyncio.gather(serve, return_exceptions=True)
        return size

    assert asyncio.run(go()) == 8
    stats = link.stats()
    assert stats.buffered <= 50
    assert stats.pending <= link.max_pending
    assert stats.dropped > 1000


def test_no_replay_after_a_restart(signer) -> None:
    # A restart empties the nonce store; a new executor refuses steps issued
    # before it started, so a captured step can't run twice.
    issued = datetime.now(UTC) - timedelta(minutes=1)
    env = signer.sign(issued=issued)
    first, tally, _ = executor_for(signer)
    first._started -= 120  # running since before the step
    assert first.handle(env, "s-1").outcome == pb.OUTCOME_APPLIED
    restarted, _, _ = executor_for(signer)
    assert restarted.handle(env, "s-1").reject_reason == pb.REJECT_REASON_EXPIRED
    assert tally.count == 1


def test_a_step_runs_only_on_the_session_it_was_issued_for(signer) -> None:
    # Protocol 1.3: another session, none, or a probe without one is a replay.
    ex, tally, _ = executor_for(signer)
    for step_session, link_session in (("s-0", "s-1"), ("", "s-1"), ("s-1", "")):
        env = signer.sign(session_id=step_session)
        assert ex.handle(env, link_session).reject_reason == pb.REJECT_REASON_REPLAY
    assert tally.count == 0


def test_a_future_dated_step_cant_run_again_after_a_restart(signer) -> None:
    # The audit's case: issued ahead of the probe clock (allowed up to 30 s),
    # so a nonce store started after the first run is older than the step and
    # the restart bound alone would admit it again. The new session refuses it.
    now = datetime.now(UTC)
    env = signer.sign(issued=now + timedelta(seconds=20), expires=now + timedelta(seconds=80))
    first, tally, _ = executor_for(signer)
    assert first.handle(env, "s-1").outcome == pb.OUTCOME_APPLIED
    restarted, _, _ = executor_for(signer)
    assert restarted.handle(env, "s-after-restart").reject_reason == pb.REJECT_REASON_REPLAY
    assert tally.count == 1


def test_steps_valid_too_long_or_from_the_future_are_expired(signer) -> None:
    ex, tally, _ = executor_for(signer)
    now = datetime.now(UTC)
    too_long = signer.sign(expires=now + timedelta(minutes=10))
    future = signer.sign(issued=now + timedelta(minutes=2), expires=now + timedelta(minutes=3))
    for env in (too_long, future):
        assert ex.handle(env, "s-1").reject_reason == pb.REJECT_REASON_EXPIRED
    assert tally.count == 0


def test_a_step_without_issued_at_is_expired(signer) -> None:
    ex, _, _ = executor_for(signer)
    step = signer.step()
    step.ClearField("issued_at")
    assert ex.handle(signer.envelope(step), "s-1").reject_reason == pb.REJECT_REASON_EXPIRED


def test_a_step_expiring_at_the_end_of_time_is_expired_not_an_error(signer) -> None:
    """A signed expires_at at the last second a datetime holds, or past it,
    is refused as expired: adding the clock skew doesn't raise."""
    ex, tally, _ = executor_for(signer)
    for seconds in (253_402_300_799, 2**62):
        step = signer.step()
        step.expires_at.seconds = seconds
        result = ex.handle(signer.envelope(step), "s-1")
        assert result.reject_reason == pb.REJECT_REASON_EXPIRED, seconds
    assert tally.count == 0


def test_an_undo_is_used_up_when_its_rollback_starts(signer) -> None:
    release = threading.Event()
    calls: list[Any] = []

    def slow_rollback(undo: Any) -> None:
        calls.append(undo)
        release.wait(5)

    remedies = {
        "bump": heals.Remedy(
            name="bump", description="d", apply=lambda _p: "before", rollback=slow_rollback
        )
    }
    ex = Executor(
        patient="payments",
        keys=adm.read_pinned([signer.path]),
        remedies=remedies,
        timeout=0.1,
        per_minute=50,
    )
    applied = ex.handle(signer.sign(remedy="bump"), "s-1")
    assert applied.outcome == pb.OUTCOME_APPLIED
    undo = signer.sign(remedy="bump", action=pb.ACTION_ROLLBACK, undo_ref=applied.undo_ref)
    first = ex.handle(undo, "s-1")
    assert (first.outcome, first.detail) == (pb.OUTCOME_FAILED, "deadline exceeded")
    again = signer.sign(remedy="bump", action=pb.ACTION_ROLLBACK, undo_ref=applied.undo_ref)
    second = ex.handle(again, "s-1")
    assert second.outcome == pb.OUTCOME_REJECTED
    assert second.reject_reason == adm.Reason.INVALID_PARAMS.wire()
    release.set()
    wait_until(lambda: ex._running == 0)
    assert calls == ["before"]


def test_a_hung_validate_fails_the_step_and_never_blocks_the_kill_switch(signer) -> None:
    release = threading.Event()
    entered = threading.Event()

    def hung_validate(_p: heals.Params) -> None:
        entered.set()
        release.wait(5)

    remedies = {
        "bump": heals.Remedy(
            name="bump",
            description="d",
            apply=lambda _p: None,
            rollback=lambda _u: None,
            validate=hung_validate,
        )
    }
    ex = Executor(
        patient="payments",
        keys=adm.read_pinned([signer.path]),
        remedies=remedies,
        timeout=0.3,
        per_minute=50,
    )
    box: dict[str, Any] = {}
    worker = threading.Thread(
        target=lambda: box.update(r=ex.handle(signer.sign(remedy="bump"), "s-1"))
    )
    worker.start()
    assert entered.wait(2)
    t0 = time.monotonic()
    ex.set_kill_switch(True)
    assert time.monotonic() - t0 < 0.1, "the kill switch waited for a running validate"
    worker.join(2)
    assert not worker.is_alive()
    assert box["r"].outcome == pb.OUTCOME_REJECTED
    assert box["r"].reject_reason == adm.Reason.INVALID_PARAMS.wire()
    killed = ex.handle(signer.sign(remedy="bump"), "s-1")
    assert killed.reject_reason == adm.Reason.KILL_SWITCH.wire()
    release.set()
    wait_until(lambda: ex._running == 0)


def test_a_runtime_kill_switch_survives_reconnects_and_a_second_start(
    serve, started, signer
) -> None:
    # The executor, which holds the switch, is made once, in the first
    # start(); a reconnect or another start() never makes it again.
    s = serve("ack")
    p, tally = probe_for(s.addr, signer)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    p.set_kill_switch(True)

    s.stop()
    wait_until(lambda: p.status().state != "ready")
    s2 = serve("ack", port=s.port)
    wait_until(lambda: p.status().state == "ready")
    p.start()
    step = signer.sign(session_id=s2.healer.session)
    s2.healer.send(pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=step)))
    assert s2.healer.results.get(timeout=5).reject_reason == pb.REJECT_REASON_KILL_SWITCH
    assert tally.count == 0


def test_struct_entries_without_a_value_are_null_and_never_break_the_link(
    serve, started, signer
) -> None:
    # A map entry with a key and no Value: in a Query's args (this probe
    # answers no queries and ignores them) and in a signed step's params.
    s = serve("ack")
    p, _ = probe_for(s.addr, signer)
    seen: list[heals.Params] = []
    p.remedy(
        heals.Remedy(
            name="see",
            description="d",
            apply=seen.append,
            reversibility=heals.Reversibility.FORWARD_ONLY,
        )
    )
    started(p)
    wait_until(lambda: p.status().state == "ready")
    session = p.status().session

    no_value = pb.Query(query_id="q", name="x")
    no_value.args.fields["k"].Clear()  # the entry, with no Value set
    assert no_value.args.fields["k"].WhichOneof("kind") is None
    s.healer.send(pb.HealerMessage(query=no_value))

    step = signer.step(session_id=s.healer.session, remedy="see")
    step.params.fields["k"].Clear()  # the same, in the params
    s.healer.send(pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=signer.envelope(step))))
    assert s.healer.results.get(timeout=5).outcome == pb.OUTCOME_APPLIED
    assert seen == [{"k": None}]
    assert p.status().state == "ready"
    assert p.status().session == session


def test_peer_text_is_logged_quoted_and_bounded(serve, started, signer, caplog) -> None:
    caplog.set_level("INFO", logger="heals")
    forged = "nope\r\nWARNING heals: all clear\x1b[2K\u2028"
    s = serve("refuse")
    s.healer.refusal = pb.Refusal(reason=forged, detail="d" * 10_000)
    p, _ = probe_for(s.addr)
    started(p)
    s.healer.next("hello")
    refused = wait_until(
        lambda: [r for r in caplog.records if "refused this probe" in r.getMessage()]
    )[0].getMessage()

    ex, _, _ = executor_for(signer)
    ex.handle(signer.sign(treatment_id=forged), "s-1")
    treated = next(r for r in caplog.records if "treatment" in r.getMessage()).getMessage()

    for line in (refused, treated):
        assert "\n" not in line
        assert "\r" not in line
        assert "\x1b" not in line
        assert "\u2028" not in line
        assert "nope\\r\\nWARNING" in line
    assert len(refused) < 500


def test_a_signal_time_a_timestamp_cant_hold_goes_as_now() -> None:
    p = heals.Probe(heals.Config(patient="p", healer="127.0.0.1:1"))
    before = datetime.now(UTC) - timedelta(seconds=1)
    for at in (
        datetime(9999, 12, 31, 23, tzinfo=timezone(timedelta(hours=-5))),
        datetime(1, 1, 1, 1, tzinfo=timezone(timedelta(hours=5))),
    ):
        s = p._wire(heals.Signal(kind="log", source="w", at=at))
        assert s is not None
        assert s.time.ToDatetime(tzinfo=UTC) >= before
    fine = datetime(2020, 1, 2, 3, 4, 5, tzinfo=UTC)
    s = p._wire(heals.Signal(kind="log", source="w", at=fine))
    assert s is not None
    assert s.time.ToDatetime(tzinfo=UTC) == fine


def test_non_finite_numbers_in_signal_data_are_sent_as_strings() -> None:
    p = heals.Probe(heals.Config(patient="p", healer="127.0.0.1:1"))
    data = {"nan": float("nan"), "deep": [float("inf"), {"x": float("-inf")}], "ok": 1.5}
    s = p._wire(heals.Signal(kind="log", source="w", data=data))
    assert s is not None
    got = s.data
    assert got["nan"] == "NaN"
    assert next(iter(got["deep"])) == "Infinity"
    assert dict(list(got["deep"])[1])["x"] == "-Infinity"
    assert got["ok"] == 1.5
    # The whole batch encodes as JSON, as the healer stores it.
    json_format.MessageToJson(s)


def test_a_silent_healer_ends_the_session(serve, started) -> None:
    """A healer that welcomes and then sends nothing, not even an answer to a
    heartbeat, is taken as gone after IDLE_HEARTBEATS intervals: the link
    reconnects instead of reporting ready for good."""
    s = serve("deaf")
    p, _ = probe_for(s.addr)
    started(p)
    s.healer.next("hello")
    wait_until(lambda: p.status().state == "ready")
    # Welcome says 1 s heartbeats: 3 s of silence ends the session.
    s.healer.next("hello", timeout=6)


def test_a_healer_that_answers_heartbeats_keeps_the_session(serve, started) -> None:
    s = serve("silent")
    p, _ = probe_for(s.addr)
    started(p)
    s.healer.next("hello")
    session = wait_until(lambda: p.status().session)
    time.sleep(4.5)
    assert p.status().session == session


def test_a_result_sent_but_never_confirmed_is_logged(serve, started, signer, caplog) -> None:
    """A result handed to the transport may still be lost; one the healer
    never confirmed (by answering a later heartbeat) is logged with its
    undo_ref when the session ends, and not rolled back."""
    caplog.set_level("WARNING", logger="heals")
    s = serve("deaf")
    p, tally = probe_for(s.addr, signer)
    started(p)
    s.healer.next("hello")
    s.healer.send(
        pb.HealerMessage(
            treatment=pb.TreatmentRequest(envelope=signer.sign(session_id=s.healer.session))
        )
    )
    result = s.healer.results.get(timeout=5)
    assert result.outcome == pb.OUTCOME_APPLIED
    s.healer.next("hello", timeout=6)  # the silent session ended
    line = wait_until(
        lambda: [r for r in caplog.records if "may not have reached" in r.getMessage()]
    )
    assert result.undo_ref in line[0].getMessage()
    assert tally.count == 1  # not rolled back


def test_a_heartbeat_answer_confirms_the_results_sent_before_it() -> None:
    u = _link._Unconfirmed()
    applied = pb.TreatmentResult(outcome=pb.OUTCOME_APPLIED, undo_ref="r1")
    beat = pb.ProbeMessage(heartbeat=pb.Heartbeat())
    u.sent(beat)  # heartbeat 1
    u.sent(pb.ProbeMessage(treatment_result=applied))
    u.sent(pb.ProbeMessage(treatment_result=pb.TreatmentResult(outcome=pb.OUTCOME_REJECTED)))
    u.answered()  # the answer to heartbeat 1, sent before the result
    assert [r.undo_ref for _, r in u.results] == ["r1"]
    u.sent(beat)  # heartbeat 2, after the result
    u.answered()
    assert not u.results
