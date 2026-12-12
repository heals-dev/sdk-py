"""The link's bounds: the session belongs to the connection, deadlines,
the receive limit, plaintext name resolution, batch sizes, clean text and
the kill switch read again before a remedy runs."""

from __future__ import annotations

import asyncio
import threading
import time
import tracemalloc
from typing import Any

import pytest
from conftest import wait_until

import heals
from heals import _admission as adm
from heals import _link, _tls
from heals._link import Link, own_session
from heals._logtext import MAX_LOGGED, quoted
from heals._pb import probe_pb2 as pb
from heals._treat import Executor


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


def hellos(healer: Any, n: int, timeout: float = 15.0) -> list[pb.Hello]:
    return [healer.next("hello", timeout).hello for _ in range(n)]


def test_a_session_id_belongs_to_the_connection_whose_nonce_it_starts_with() -> None:
    nonce = bytes(range(16))
    assert own_session(nonce.hex() + ".abc", nonce)
    assert not own_session(nonce.hex() + "abc", nonce)
    assert not own_session(bytes(16).hex() + ".abc", nonce)
    assert not own_session("s-1", nonce)
    assert not own_session(nonce.hex() + ".abc", nonce[:8])


def test_a_welcome_for_another_connection_is_dropped(serve, started) -> None:
    s = serve("foreign")
    p = heals.Probe(heals.Config(patient="payments", healer=s.addr, min_backoff=0.02))
    started(p)
    first, second = hellos(s.healer, 2)
    wait_until(lambda: p.status().state != "ready")
    assert len(first.probe_nonce) == 16
    assert first.probe_nonce != second.probe_nonce
    assert p.status().state != "ready"


def test_no_welcome_in_time_reconnects(serve, started, monkeypatch) -> None:
    monkeypatch.setattr(_link, "WELCOME_TIMEOUT", 0.2)
    s = serve("mute")
    p = heals.Probe(heals.Config(patient="payments", healer=s.addr, min_backoff=0.02))
    started(p)
    hellos(s.healer, 2, timeout=5)


def test_a_message_over_the_receive_limit_ends_the_session(serve, started) -> None:
    s = serve("huge")
    p = heals.Probe(heals.Config(patient="payments", healer=s.addr, min_backoff=0.02))
    started(p)
    hellos(s.healer, 2)


def test_plaintext_only_to_loopback_after_resolving(monkeypatch) -> None:
    def to(*ips: str):
        return lambda _host: list(ips)

    assert _tls.plaintext_target("127.0.0.2", to("10.0.0.1")) == "127.0.0.2"
    assert _tls.plaintext_target("::1") == "::1"
    assert _tls.plaintext_target("healer.test", to("127.0.0.1")) == "127.0.0.1"
    assert _tls.plaintext_target("healer.test", to("::1")) == "::1"
    assert _tls.plaintext_target("10.0.0.1") is None
    assert _tls.plaintext_target("localhost", to("10.0.0.1")) is None
    assert _tls.plaintext_target("healer.test", to("127.0.0.1", "10.0.0.1")) is None
    assert _tls.plaintext_target("healer.test", to()) is None
    assert _tls.plaintext_target("healer.test", to("not an ip")) is None

    monkeypatch.setattr(_tls, "_resolve", to("10.0.0.1"))
    with pytest.raises(heals.HealsError, match="plaintext"):
        heals.Probe(heals.Config(patient="payments", healer="localhost:7443"))
    monkeypatch.setattr(_tls, "_resolve", to("::1"))
    p = heals.Probe(heals.Config(patient="payments", healer="localhost:7443"))
    assert p._link.addr == "[::1]:7443"


def test_batches_are_bounded_in_bytes() -> None:
    link = Link(addr="127.0.0.1:1", patient="p", probe_kind="sdk-py", probe_version="0")
    link.enqueue(pb.Signal(id="big", source="a" * (_link.MAX_SIGNAL_BYTES + 1)))
    for i in range(20):
        link.enqueue(pb.Signal(id=str(i), source="a" * (60 << 10)))
    out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
    asyncio.run(link._flush(out, 500))
    batches = []
    while not out.empty():
        batches.append(out.get_nowait().signals)
    assert batches[0].dropped == 1
    assert all(b.ByteSize() <= _link.MAX_BATCH_BYTES + 1024 for b in batches)
    assert len(batches) > 1
    assert sum(len(b.signals) for b in batches) == 20


def test_an_unencodable_signal_is_dropped_not_sent() -> None:
    class Unencodable:
        def SerializeToString(self) -> bytes:  # noqa: N802 - protobuf's name
            raise ValueError("can't encode")

    link = Link(addr="127.0.0.1:1", patient="p", probe_kind="sdk-py", probe_version="0")
    link.enqueue(Unencodable())  # type: ignore[arg-type]
    link.enqueue(pb.Signal(id="ok"))
    out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
    asyncio.run(link._flush(out, 500))
    batch = out.get_nowait().signals
    assert [s.id for s in batch.signals] == ["ok"]
    assert batch.dropped == 1


def test_text_is_made_valid_utf8_and_bounded() -> None:
    p = heals.Probe(heals.Config(patient="payments", healer="127.0.0.1:1"))
    surrogate = "ok\udcff"
    p.signal(
        "crash",
        surrogate,
        surrogate,
        data={surrogate: [surrogate, {"n": surrogate}], "long": "x" * 5000, "n": 1},
    )
    sig = pb.Signal.FromString(p._link._buf[-1])
    raw = sig.SerializeToString()
    assert raw
    assert "\ufffd" in sig.source
    assert "\udcff" not in sig.source
    assert len(sig.data["long"]) == 1000
    assert sig.data["n"] == 1


def test_the_kill_switch_is_read_again_before_the_remedy_runs(signer) -> None:
    ran = []
    ex: Executor

    def validate(_p: heals.Params) -> None:
        ex.set_kill_switch(True)

    remedy = heals.Remedy(
        name="bump",
        description="Turns the kill switch on while it is validated.",
        apply=lambda _p: ran.append(1),
        validate=validate,
        reversibility=heals.Reversibility.FORWARD_ONLY,
    )
    keys = adm.read_pinned([signer.path])
    ex = Executor(patient="payments", keys=keys, remedies={"bump": remedy})
    result = ex.handle(signer.sign(), "s-1")
    assert result.reject_reason == pb.REJECT_REASON_KILL_SWITCH
    assert not ran


def test_a_queued_step_whose_session_ended_does_not_run(signer) -> None:
    """A step waiting for the executor when its session ends is refused, never
    run: its result and undo_ref could no longer reach the healer."""
    release = threading.Event()
    ran: list[int] = []
    hold = heals.Remedy(
        name="hold",
        description="Holds the executor until released.",
        apply=lambda _p: release.wait(5),
        reversibility=heals.Reversibility.FORWARD_ONLY,
    )
    bump = heals.Remedy(
        name="bump",
        description="Counts its runs.",
        apply=lambda _p: ran.append(1),
        reversibility=heals.Reversibility.FORWARD_ONLY,
    )
    keys = adm.read_pinned([signer.path])
    ex = Executor(patient="payments", keys=keys, remedies={"hold": hold, "bump": bump})
    session_live = threading.Event()
    session_live.set()

    held = threading.Thread(
        target=ex.handle, args=(signer.sign(remedy="hold"), "s-1", session_live.is_set)
    )
    held.start()
    time.sleep(0.05)  # "hold" holds the executor
    queued: list[pb.TreatmentResult] = []
    waiting = threading.Thread(
        target=lambda: queued.append(
            ex.handle(signer.sign(remedy="bump"), "s-1", session_live.is_set)
        )
    )
    waiting.start()
    time.sleep(0.05)  # "bump" waits for the executor

    session_live.clear()
    release.set()
    held.join(5)
    waiting.join(5)
    assert queued[0].reject_reason == pb.REJECT_REASON_REPLAY
    assert not ran


def test_a_treatment_learns_when_its_session_ends() -> None:
    """The link tells a treatment whether its session's stream is still served."""
    started, after = threading.Event(), threading.Event()
    seen: list[bool] = []

    def treat(_envelope: pb.SignedEnvelope, _session: str, live: Any) -> pb.TreatmentResult:
        seen.append(live())
        started.set()
        after.wait(5)
        seen.append(live())
        return pb.TreatmentResult(outcome=pb.OUTCOME_APPLIED)

    link = Link(
        addr="127.0.0.1:1", patient="p", probe_kind="python", probe_version="0", treat=treat
    )
    request = pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=pb.SignedEnvelope()))

    class Call:
        sent = False

        async def recv_message(self) -> pb.HealerMessage | None:
            if not self.sent:
                self.sent = True
                return request
            for _ in range(500):
                if started.is_set():
                    break
                await asyncio.sleep(0.01)
            return None

        async def send_message(self, _msg: pb.ProbeMessage) -> None:
            return None

    async def run() -> None:
        out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
        welcome = pb.Welcome(session_id="s-1", heartbeat_seconds=60)
        await link._serve(Call(), welcome, out)  # type: ignore[arg-type]

    asyncio.run(run())
    after.set()
    wait_until(lambda: len(seen) == 2)
    assert seen == [True, False]


def test_a_session_cancelled_before_a_treatment_starts_frees_its_slot() -> None:
    """The session ends (its tasks are cancelled) in the same loop step in
    which a treatment arrived: the slot must still come back."""
    treated: list[str] = []

    def treat(_envelope: pb.SignedEnvelope, session: str, _live: object) -> pb.TreatmentResult:
        treated.append(session)
        return pb.TreatmentResult(outcome=pb.OUTCOME_APPLIED)

    link = Link(
        addr="127.0.0.1:1",
        patient="p",
        probe_kind="python",
        probe_version="0",
        treat=treat,
        max_in_flight=1,
    )
    treatments: set[asyncio.Task[None]] = set()
    request = pb.HealerMessage(treatment=pb.TreatmentRequest(envelope=pb.SignedEnvelope()))

    class Call:
        sent = False

        async def recv_message(self) -> pb.HealerMessage | None:
            if not self.sent:
                self.sent = True
                return request
            # Cancelled before the treatment task has run a single step.
            for task in treatments:
                task.cancel()
            return None

    async def run() -> None:
        out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
        await link._read(Call(), out, treatments, "s-1")  # type: ignore[arg-type]
        await asyncio.gather(*treatments, return_exceptions=True)

    asyncio.run(run())
    wait_until(lambda: link.stats().treating == 0)
    assert treated == ["s-1"]


def test_peer_text_for_logs_is_escaped_and_cut() -> None:
    assert quoted("ok") == "'ok'"
    assert quoted("a\r\nb\x00\u2028") == r"'a\r\nb\x00\u2028'"
    assert quoted(ValueError("x\ny")) == r"'x\ny'"
    assert len(quoted("a" * 10_000)) <= MAX_LOGGED + 3
    assert len(quoted("\x00" * 10_000)) <= MAX_LOGGED + 3
    assert quoted("\x00" * 10_000).endswith("...")


def test_an_oversized_signal_is_dropped_when_buffered_not_held() -> None:
    link = Link(addr="127.0.0.1:1", patient="p", probe_kind="sdk-py", probe_version="0")
    link.enqueue(pb.Signal(id="big", source="a" * (_link.MAX_SIGNAL_BYTES + 1)))
    link.enqueue(pb.Signal(id="ok"))
    stats = link.stats()
    assert stats.buffered == 1
    assert stats.dropped == 1
    out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue()
    asyncio.run(link._flush(out, 500))
    batch = out.get_nowait().signals
    assert [s.id for s in batch.signals] == ["ok"]
    assert batch.dropped == 1


def test_signal_data_far_too_large_is_dropped_before_it_is_converted() -> None:
    """Data that can't fit in MAX_SIGNAL_BYTES is dropped and counted without
    being copied or built into a Struct: a huge input costs the caller little.
    Data just under the limit still goes."""
    p = heals.Probe(heals.Config(patient="p", healer="127.0.0.1:1"))
    huge = {"l": [None] * 1_000_000}
    tracemalloc.start()
    try:
        p.signal("log", "w", data=huge)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 1 << 20, f"{peak} bytes for a signal that is dropped"
    stats = p._link.stats()
    assert (stats.buffered, stats.dropped) == (0, 1)
    near = {"s": "x" * 1000, "l": ["y" * 900] * 60, "n": [None] * 500}
    s = p._wire(heals.Signal(kind="log", source="w", data=near))
    assert s is not None
    assert s.ByteSize() <= _link.MAX_SIGNAL_BYTES


def test_a_kind_far_too_large_is_dropped_before_it_is_copied() -> None:
    """The kind, source and subject are charged to the signal's budget too
    (the kind goes whole into the fingerprint): one far too large is
    dropped before any text is copied."""
    p = heals.Probe(heals.Config(patient="p", healer="127.0.0.1:1"))
    copied: list[int] = []

    class Text(str):
        __slots__ = ()

        def encode(self, *a: Any, **kw: Any) -> bytes:
            copied.append(len(self))
            return super().encode(*a, **kw)

    kind = Text("k" * (_link.MAX_SIGNAL_BYTES + 1))
    assert p._wire(heals.Signal(kind=kind, source="w")) is None
    assert not copied


def test_a_long_string_is_cut_before_it_is_cleaned() -> None:
    """Text is cut to its bound before it is made valid UTF-8: a long string
    in the data costs no more than the part that is kept."""
    seen: list[int] = []

    class Text(str):
        __slots__ = ()

        def encode(self, *a: Any, **kw: Any) -> bytes:
            seen.append(len(self))
            return super().encode(*a, **kw)

    p = heals.Probe(heals.Config(patient="p", healer="127.0.0.1:1"))
    s = p._wire(heals.Signal(kind="log", source="w", data={"s": Text("z" * 50_000)}))
    assert s is not None
    assert s.data["s"] == "z" * 1000
    assert not seen  # the cut is a plain str: the long one was never encoded


def test_a_full_batch_is_at_most_max_batch_bytes_as_sent() -> None:
    """Each signal's tag and length, the batch's own fields and the
    ProbeMessage around it count towards MAX_BATCH_BYTES too."""
    link = Link(
        addr="127.0.0.1:1", patient="p", probe_kind="sdk-py", probe_version="0", max_buffer=1000
    )
    s = pb.Signal(id="x")
    s.subject = "a" * (2100 - s.ByteSize() - 3)
    assert s.ByteSize() == 2100
    for _ in range(600):
        link.enqueue(s)
    with link._lock:
        batch, _ = link._take(1000)
    assert len(batch) > 400
    msg = pb.ProbeMessage(
        signals=pb.SignalBatch(signals=batch, dropped=2**64 - 1, batch_id=2**64 - 1)
    )
    assert msg.ByteSize() <= _link.MAX_BATCH_BYTES
    assert [_link._varint_size(n) for n in (0, 127, 128, 2**64 - 1)] == [1, 1, 2, 10]


def test_a_send_that_stalls_ends_the_session(monkeypatch) -> None:
    """A healer that withholds flow-control window: the send never finishes.
    The session ends at the send deadline, and the link reconnects."""
    monkeypatch.setattr(_link, "SEND_TIMEOUT", 0.1)

    class Stalled:
        async def send_message(self, _msg: pb.ProbeMessage) -> None:
            await asyncio.Event().wait()

        async def recv_message(self) -> pb.HealerMessage | None:
            await asyncio.Event().wait()
            return None

    link = Link(addr="127.0.0.1:1", patient="p", probe_kind="sdk-py", probe_version="0")
    welcome = pb.Welcome(session_id="s", max_batch_size=1, heartbeat_seconds=1)

    async def go() -> None:
        out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue(link.max_outbound)
        out.put_nowait(pb.ProbeMessage(heartbeat=pb.Heartbeat()))
        await asyncio.wait_for(link._serve(Stalled(), welcome, out), 5)  # type: ignore[arg-type]

    started = time.monotonic()
    with pytest.raises(TimeoutError):
        asyncio.run(go())
    assert time.monotonic() - started < 2
