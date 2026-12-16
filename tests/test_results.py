"""Treatment results after a reconnect (protocol 1.4): each result names its
session, and with a 1.4 healer it is kept until acknowledged and sent again
after a reconnect."""

from __future__ import annotations

import threading
import time

import pytest
from conftest import wait_until
from test_probe import probe_for

import heals
from heals import _link
from heals._link import Link
from heals._pb import probe_pb2 as pb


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


def treat(s, signer, **kw) -> None:
    kw.setdefault("session_id", s.healer.session)
    envelope = signer.sign(**kw)
    s.healer.send(pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=envelope)))


def after_hello(s) -> list[pb.ProbeMessage]:
    """What the healer got after Hello, heartbeats aside, until a signal
    batch (or 5 s)."""
    s.healer.next("hello")
    got: list[pb.ProbeMessage] = []
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        msg = s.healer.got.get(timeout=5)
        if msg.WhichOneof("body") == "heartbeat":
            continue
        got.append(msg)
        if msg.WhichOneof("body") == "signals":
            break
    return got


@pytest.mark.parametrize("version", ["1.3", "1.4"])
def test_every_result_names_the_session_its_step_came_on(serve, started, signer, version) -> None:
    s = serve("ack", version=version)
    p, _ = probe_for(s.addr, signer)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    treat(s, signer)
    applied = s.healer.results.get(timeout=5)
    assert applied.outcome == pb.OUTCOME_APPLIED
    assert applied.session_id == s.healer.session
    # A refusal too: a step signed for another session.
    treat(s, signer, treatment_id="t2", session_id="another")
    refused = s.healer.results.get(timeout=5)
    assert refused.outcome == pb.OUTCOME_REJECTED
    assert refused.session_id == s.healer.session


def test_a_result_is_kept_until_its_ack(serve, started, signer) -> None:
    s = serve("ack", version="1.4")
    s.healer.ack_results = False
    p, _ = probe_for(s.addr, signer)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    treat(s, signer)
    result = s.healer.results.get(timeout=5)
    links: Link = p._link
    assert len(links._results) == 1
    time.sleep(0.2)
    assert len(links._results) == 1, "kept while unacknowledged"
    ack = pb.ResultAck(treatment_id=result.treatment_id, step_index=result.step_index)
    s.healer.send(pb.HealerMessage(result_ack=ack))
    wait_until(lambda: len(links._results) == 0)


def test_kept_results_go_again_after_a_reconnect_before_any_batch(serve, started, signer) -> None:
    s = serve("silent", version="1.4")
    s.healer.ack_results = False
    p, tally = probe_for(s.addr, signer)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    old = s.healer.session
    treat(s, signer)
    treat(s, signer, step_index=1)
    first = [s.healer.results.get(timeout=5) for _ in range(2)]
    p.signal("crash", "consumer", "payments")
    s.healer.next("signals")
    wait_until(lambda: p.status().pending == 1)

    s.stop()
    wait_until(lambda: p.status().state != "ready")
    s2 = serve("ack", port=s.port, version="1.4")
    got = after_hello(s2)
    kinds = [m.WhichOneof("body") for m in got]
    assert kinds == ["treatment_result", "treatment_result", "signals"]
    again = [m.treatment_result for m in got[:2]]
    assert again == first, "sent again unchanged, oldest first"
    assert all(r.session_id == old for r in again)
    assert s2.healer.session != old
    wait_until(lambda: len(p._link._results) == 0 and p.status().pending == 0)
    assert tally.count == 2  # nothing rolled back


@pytest.mark.parametrize("finish", ["while_down", "on_the_next_session"])
def test_a_result_that_finishes_after_its_session_ended_is_sent_later(
    serve, started, signer, finish
) -> None:
    s = serve("ack", version="1.4")
    p, tally = probe_for(s.addr, signer, remedy_timeout=10)
    entered, release = threading.Event(), threading.Event()
    undone: list[int] = []

    def slow(params: heals.Params) -> int:
        entered.set()
        release.wait(10)
        return 7

    p.remedy(
        heals.Remedy(name="slow", level=2, description="Waits.", apply=slow, rollback=undone.append)
    )
    started(p)
    wait_until(lambda: p.status().state == "ready")
    old = s.healer.session
    treat(s, signer, remedy="slow")
    assert entered.wait(5)

    s.stop()
    wait_until(lambda: p.status().state != "ready")
    if finish == "while_down":
        release.set()
        wait_until(lambda: len(p._link._results) == 1)
    s2 = serve("ack", port=s.port, version="1.4")
    if finish == "on_the_next_session":
        wait_until(lambda: p.status().state == "ready")
        release.set()
    result = s2.healer.results.get(timeout=5)
    assert result.outcome == pb.OUTCOME_APPLIED
    assert result.session_id == old
    wait_until(lambda: len(p._link._results) == 0)
    time.sleep(0.1)
    assert not undone, "a kept result is not rolled back here"
    assert tally.count == 0


def test_nothing_is_kept_with_a_1_3_healer(serve, started, signer) -> None:
    s = serve("ack", version="1.3")
    p, _ = probe_for(s.addr, signer)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    treat(s, signer)
    assert s.healer.results.get(timeout=5).outcome == pb.OUTCOME_APPLIED
    time.sleep(0.1)
    assert not p._link._results.on
    assert len(p._link._results) == 0


def test_versions_that_acknowledge_results() -> None:
    keeps = _link._keeps_results
    for version in ("1.4", "1.5", "1.10", "1.4.1"):
        assert keeps(version), version
    for version in ("1.3", "1.2", "", "2.0", "1", "1.x"):
        assert not keeps(version), version


def result(i: int, outcome: int = pb.OUTCOME_APPLIED) -> pb.TreatmentResult:
    return pb.TreatmentResult(
        treatment_id=f"t{i}", step_index=0, outcome=outcome, undo_ref=f"r{i}", session_id="s"
    )


def test_at_most_16_are_kept_the_oldest_given_up() -> None:
    now = [0.0]
    kept = _link._Results(lambda: now[0])
    assert kept.keep(result(0)) == (False, []), "nothing kept while off"
    kept.start()
    for i in range(16):
        assert kept.keep(result(i)) == (True, [])
    ok, gone = kept.keep(result(16))
    assert ok
    assert [g.result().treatment_id for g in gone] == ["t0"]
    again, _ = kept.due()
    assert [r.treatment_id for r in again] == [f"t{i}" for i in range(1, 17)]
    # The same step again leaves the first kept.
    assert kept.keep(result(1, pb.OUTCOME_REJECTED)) == (True, [])
    assert kept.due()[0][0].outcome == pb.OUTCOME_APPLIED
    assert kept.ack(pb.ResultAck(treatment_id="t1"))
    assert not kept.ack(pb.ResultAck(treatment_id="t1"))
    assert len(kept) == 15
    assert len(kept.stop()) == 15
    assert len(kept) == 0


def test_none_is_kept_10_minutes() -> None:
    now = [0.0]
    kept = _link._Results(lambda: now[0])
    kept.start()
    kept.keep(result(0))
    now[0] = 300.0
    kept.keep(result(1))
    now[0] = _link.KEPT_RESULT_AGE
    again, gone = kept.due()  # checked before they go again
    assert [g.result().treatment_id for g in gone] == ["t0"]
    assert [r.treatment_id for r in again] == ["t1"]
    now[0] = 300.0 + _link.KEPT_RESULT_AGE
    ok, gone = kept.keep(result(2))  # and as one is kept
    assert ok
    assert [g.result().treatment_id for g in gone] == ["t1"]
    assert len(kept) == 1


def test_a_result_given_up_unsent_is_rolled_back_here_one_sent_is_not(caplog) -> None:
    caplog.set_level("WARNING", logger="heals")
    now = [0.0]
    lost: list[pb.TreatmentResult] = []
    link = Link(
        addr="127.0.0.1:1",
        patient="p",
        probe_kind="sdk-py",
        probe_version="0",
        undelivered=lost.extend,
        clock=lambda: now[0],
    )
    link._results.start()
    assert link._keep_result(result(0))
    assert link._keep_result(result(1))
    link._results.sent(result(1))
    now[0] = _link.KEPT_RESULT_AGE
    assert link._keep_result(result(2))
    wait_until(lambda: lost)
    assert [r.undo_ref for r in lost] == ["r0"]
    given_up = [r for r in caplog.records if "given up" in r.getMessage()]
    assert len(given_up) == 2
    # A Welcome from an older healer gives up the rest: never sent, so rolled back.
    lost.clear()
    link._give_up_results(link._results.stop(), "the healer no longer acknowledges results")
    wait_until(lambda: lost)
    assert [r.undo_ref for r in lost] == ["r2"]
    assert not link._keep_result(result(3))


def test_a_welcome_from_an_older_healer_gives_up_what_was_kept(
    serve, started, signer, caplog
) -> None:
    caplog.set_level("WARNING", logger="heals")
    s = serve("ack", version="1.4")
    s.healer.ack_results = False
    p, tally = probe_for(s.addr, signer)
    started(p)
    wait_until(lambda: p.status().state == "ready")
    treat(s, signer)
    assert s.healer.results.get(timeout=5).outcome == pb.OUTCOME_APPLIED
    assert len(p._link._results) == 1

    s.stop()
    wait_until(lambda: p.status().state != "ready")
    s2 = serve("ack", port=s.port, version="1.3")
    s2.healer.next("hello")
    wait_until(lambda: p.status().state == "ready")
    wait_until(lambda: not p._link._results.on)
    assert len(p._link._results) == 0
    assert any("no longer acknowledges" in r.getMessage() for r in caplog.records)
    time.sleep(0.2)
    assert s2.healer.results.empty(), "not sent to a 1.3 healer"
    assert tally.count == 1, "it was sent: logged, not rolled back"
