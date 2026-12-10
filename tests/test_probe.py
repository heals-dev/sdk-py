"""The probe against a fake healer over real gRPC."""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import Signer, wait_until
from cryptography.hazmat.primitives.asymmetric import mldsa

import heals
from heals import _admission as adm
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
    assert hello.protocol_version == "1.2"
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


def test_pending_is_bounded_and_the_oldest_reported_dropped(serve, started) -> None:
    s = serve("silent")
    p, _ = probe_for(s.addr, max_pending=2)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    for i in range(3):
        p.signal("crash", "consumer", f"s{i}")
        assert s.healer.next("signals").signals.batch_id == i + 1
    # The oldest batch was given up; its signal is reported once, in a batch
    # that is not itself kept (so a silent healer can't make it churn).
    report = s.healer.next("signals").signals
    assert (report.batch_id, report.dropped, len(report.signals)) == (0, 1, 0)
    wait_until(lambda: p.status().pending == 2)
    time.sleep(0.2)
    assert s.healer.got.empty(), "no churn while the healer stays silent"
    p.signal("crash", "consumer", "s3")
    assert s.healer.next("signals").signals.batch_id == 4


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

    s.healer.send(pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=signer.sign())))
    applied = s.healer.results.get(timeout=5)
    assert applied.outcome == pb.OUTCOME_APPLIED
    assert len(applied.undo_ref) == 32
    assert tally.count == 1

    undo = signer.sign(action=pb.ACTION_ROLLBACK, undo_ref=applied.undo_ref, step_index=1000)
    s.healer.send(pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=undo)))
    assert s.healer.results.get(timeout=5).outcome == pb.OUTCOME_ROLLED_BACK
    assert tally.count == 0

    again = signer.sign(action=pb.ACTION_ROLLBACK, undo_ref=applied.undo_ref)
    s.healer.send(pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=again)))
    assert s.healer.results.get(timeout=5).reject_reason == pb.REJECT_REASON_INVALID_PARAMS


def test_without_pinned_keys_nothing_runs(serve, started, signer) -> None:
    s = serve("ack")
    p, tally = probe_for(s.addr)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    s.healer.send(pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=signer.sign())))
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
        result = ex.handle(env)
        assert (result.outcome, result.reject_reason) == (pb.OUTCOME_REJECTED, want)
    assert ex.handle(signer.sign(nonce=nonce)).outcome == pb.OUTCOME_APPLIED
    assert ex.handle(signer.sign(nonce=nonce)).reject_reason == pb.REJECT_REASON_REPLAY
    ex.set_kill_switch(True)
    assert ex.handle(signer.sign()).reject_reason == pb.REJECT_REASON_KILL_SWITCH
    ex.set_kill_switch(False)
    assert tally.count == 1

    garbage = pb.SignedEnvelope(payload=b"\xff\xff", key_id="healer-1", algorithm="ml-dsa-87")
    result = ex.handle(garbage)
    assert (result.reject_reason, result.treatment_id) == (pb.REJECT_REASON_BAD_SIGNATURE, "")


def test_rate_limit(signer) -> None:
    ex, _, _ = executor_for(signer, per_minute=2)
    for _ in range(2):
        assert ex.handle(signer.sign()).outcome == pb.OUTCOME_APPLIED
    assert ex.handle(signer.sign()).reject_reason == pb.REJECT_REASON_RATE_LIMITED


def test_failures_are_reported_and_the_probe_carries_on(signer) -> None:
    ex, tally, _ = executor_for(signer)
    boom = ex.handle(signer.sign(remedy="boom"))
    assert (boom.outcome, boom.detail) == (pb.OUTCOME_FAILED, "RuntimeError: remedy blew up")
    hang = ex.handle(signer.sign(remedy="hang"))
    assert (hang.outcome, hang.detail) == (pb.OUTCOME_FAILED, "deadline exceeded")
    assert ex.handle(signer.sign()).outcome == pb.OUTCOME_APPLIED
    assert tally.count == 1


def test_forward_only_and_async_remedies(signer) -> None:
    ex, tally, _ = executor_for(signer)
    r = ex.handle(signer.sign(remedy="restart"))
    assert r.outcome == pb.OUTCOME_APPLIED
    undo = ex.handle(signer.sign(remedy="restart", action=pb.ACTION_ROLLBACK, undo_ref=r.undo_ref))
    assert (undo.outcome, undo.detail) == (pb.OUTCOME_FAILED, "forward_only")

    a = ex.handle(signer.sign(remedy="abump", params={"by": 2}))
    assert a.outcome == pb.OUTCOME_APPLIED
    assert tally.count == 2
    wrong = ex.handle(signer.sign(remedy="bump", action=pb.ACTION_ROLLBACK, undo_ref=a.undo_ref))
    assert wrong.reject_reason == pb.REJECT_REASON_INVALID_PARAMS


# ---- Misuse is caught early -------------------------------------------------


def test_config_and_remedy_checks(tmp_path: Path) -> None:
    with pytest.raises(heals.HealsError, match="required"):
        heals.Probe(heals.Config(patient="", healer="x"))
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    with pytest.raises(heals.HealsError, match="healer keys"):
        heals.Probe(heals.Config(patient="p", healer="x", healer_keys=[bad]))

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


def test_client_tls(tmp_path: Path) -> None:
    for name in ("c.pem", "k.pem", "ca.pem"):
        (tmp_path / name).write_bytes(b"-----BEGIN CERTIFICATE-----\n")
    creds = heals.client_tls(tmp_path / "c.pem", tmp_path / "k.pem", tmp_path / "ca.pem")
    assert creds is not None
