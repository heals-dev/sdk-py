"""One patient's connection to the healer, over the heals probe protocol.

The link runs on its own asyncio event loop (in the probe's background
thread) and speaks gRPC with grpclib over the standard ``ssl`` module: dial
out, Hello, wait for Welcome, then signal batches and heartbeats. A bounded
buffer holds signals while the healer is unreachable; when it is full the
oldest are dropped and counted, and the count goes out with the next batch.

Delivery: a healer that speaks protocol 1.2 says so in Welcome and then
acknowledges batches. Each batch carries a batch_id and stays pending until
its BatchAck; after a reconnect pending batches are sent again, oldest
first; an ack with retry sends the batch again at the next heartbeat. The
healer ignores signals it already has. Pending batches are bounded: past the
bound the oldest is given up and reported as dropped. They live in memory.

Everything for the healer goes through one bounded queue to one sender, so
a slow healer pushes back on the batching (signals then wait, bounded, in
the buffer) instead of growing the queue.

Each connection's Hello carries 16 fresh random bytes (probe_nonce); a
Welcome whose session id doesn't start with their hex and a "." is not for
this connection, and the link drops it and reconnects. So a session id, and
every step signed for it, belongs to one connection, whoever answers as the
healer. Connecting (TCP and TLS) and the Welcome each have a deadline, a
message from the healer may be at most MAX_RECV_BYTES, and a batch carries at
most MAX_BATCH_BYTES (a signal over MAX_SIGNAL_BYTES, or one that can't be
encoded, is dropped and counted, as it is buffered). A message to the healer
that can't be sent within SEND_TIMEOUT (a healer that stops reading, or
withholds HTTP/2 flow-control window) ends the session: the link reconnects
after a backoff. Text from the healer is logged quoted and cut short.

Treatment requests run in a thread each, at most ``max_in_flight`` at a
time; a request beyond that is answered REJECTED rate_limited at once.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import random
import ssl
import threading
import time
from collections.abc import Callable, Coroutine, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from google.protobuf.timestamp_pb2 import Timestamp
from grpclib.client import Channel, Stream
from grpclib.config import Configuration
from grpclib.exceptions import ProtocolError

from . import _admission as adm
from ._logtext import quoted
from ._pb import probe_pb2 as pb
from ._pb.probe_grpc import ProbeLinkStub
from ._tls import split_addr
from ._treat import rejected

log = logging.getLogger("heals")

#: The probe protocol version this link speaks.
PROTOCOL_VERSION = "1.3"

#: How long connecting (TCP and TLS) may take.
CONNECT_TIMEOUT = 10.0
#: How long a healer has to answer Hello.
WELCOME_TIMEOUT = 10.0
#: How long one message to the healer may take to send; past it, reconnect.
SEND_TIMEOUT = 30.0
#: The largest message the healer may send.
MAX_RECV_BYTES = 4 << 20
#: A signal larger than this once encoded is dropped and counted.
MAX_SIGNAL_BYTES = 64 << 10
#: The most a batch carries, encoded.
MAX_BATCH_BYTES = 1 << 20

_Call = Stream[pb.ProbeMessage, pb.HealerMessage]


@dataclass(frozen=True)
class Stats:
    """A snapshot of the link."""

    status: str  # disconnected, connecting or ready
    session: str
    buffered: int
    dropped: int
    sent: int
    pending: int  # batches awaiting an ack
    treating: int  # treatments in flight


class _RefusedError(Exception):
    pass


class Link:
    """Streams one patient's signals and serves the healer's treatments."""

    def __init__(
        self,
        *,
        addr: str,
        patient: str,
        probe_kind: str,
        probe_version: str,
        tls: ssl.SSLContext | None = None,
        server_name: str | None = None,
        remedies: Callable[[], Sequence[pb.RemedyDescriptor]] = list,
        treat: Callable[[pb.SignedEnvelope, str, Callable[[], bool]], pb.TreatmentResult]
        | None = None,
        max_buffer: int = 1000,
        flush_every: float = 0.5,
        min_backoff: float = 0.5,
        max_backoff: float = 30.0,
        max_pending: int = 64,
        max_in_flight: int = 4,
        max_outbound: int = 16,
    ) -> None:
        self.addr = addr
        self.host, self.port = split_addr(addr)
        self.patient = patient
        self.probe_kind = probe_kind
        self.probe_version = probe_version
        self._tls = tls
        self._server_name = server_name
        self._remedies = remedies
        self._treat = treat
        self.max_buffer = max_buffer if max_buffer > 0 else 1000
        self.flush_every = flush_every if flush_every > 0 else 0.5
        self.min_backoff = min_backoff if min_backoff > 0 else 0.5
        self.max_backoff = max_backoff if max_backoff > 0 else 30.0
        self.max_pending = max_pending if max_pending > 0 else 64
        self.max_in_flight = max_in_flight if max_in_flight > 0 else 4
        self.max_outbound = max_outbound if max_outbound > 0 else 16

        self._lock = threading.Lock()
        self._buf: list[pb.Signal] = []
        self._dropped = 0
        self._status = "disconnected"
        self._session = ""
        self._sent = 0
        self._acks = False
        self._next_batch = 1
        self._pending: dict[int, pb.SignalBatch] = {}
        self._resend: set[int] = set()
        self._in_flight = 0
        # Sessions whose stream is being served: a treatment is told whether
        # its session still is, so one queued past its end is never run.
        self._live: set[str] = set()

    def enqueue(self, signal: pb.Signal) -> None:
        """Buffers a signal, dropping the oldest when the buffer is full. A
        signal over MAX_SIGNAL_BYTES encoded, or one that can't be encoded, is
        dropped and counted at once, so the buffer never holds one while the
        healer is unreachable. Safe from any thread."""
        if _encoded_size(signal) > MAX_SIGNAL_BYTES:
            with self._lock:
                self._dropped += 1
            return
        with self._lock:
            self._buf.append(signal)
            over = len(self._buf) - self.max_buffer
            if over > 0:
                del self._buf[:over]
                self._dropped += over

    def stats(self) -> Stats:
        with self._lock:
            return Stats(
                status=self._status,
                session=self._session,
                buffered=len(self._buf),
                dropped=self._dropped,
                sent=self._sent,
                pending=len(self._pending),
                treating=self._in_flight,
            )

    def run(self, stop: threading.Event) -> None:
        """Connects and keeps reconnecting until stop is set. Blocks; the probe
        runs it in a background thread."""
        asyncio.run(self._run(stop))

    async def _run(self, stop: threading.Event) -> None:
        stopped = asyncio.Event()
        watch = asyncio.create_task(_watch(stop, stopped))
        backoff = self.min_backoff
        try:
            while not stopped.is_set():
                outcome = await _unless(stopped, self._run_session())
                self._set_status("disconnected", "")
                if outcome is None:
                    return
                if outcome == "ready":
                    backoff = self.min_backoff
                wait = self.max_backoff if outcome == "refused" else backoff
                log.debug("heals: healer link down, retrying in %.1fs", wait)
                jitter = random.uniform(0, wait / 4)  # noqa: S311 - jitter, not security
                await _unless(stopped, asyncio.sleep(wait + jitter))
                backoff = min(backoff * 2, self.max_backoff)
        finally:
            watch.cancel()

    def _channel(self) -> Channel:
        config = Configuration(ssl_target_name_override=self._server_name)
        return Channel(self.host, self.port, ssl=self._tls, config=config)

    async def _run_session(self) -> str:
        """One connection: 'refused', 'ready' (it got that far) or 'failed'."""
        self._set_status("connecting", "")
        channel = self._channel()
        reached = "failed"
        try:
            async with ProbeLinkStub(channel).Connect.open() as call:
                nonce = os.urandom(16)
                hello = pb.Hello(
                    patient=self.patient,
                    probe_kind=self.probe_kind,
                    probe_version=self.probe_version,
                    protocol_version=PROTOCOL_VERSION,
                    remedies=list(self._remedies()),
                    probe_nonce=nonce,
                )
                # The first send connects (TCP and TLS).
                async with asyncio.timeout(CONNECT_TIMEOUT):
                    await call.send_message(pb.ProbeMessage(hello=hello))
                bound_receive(call, MAX_RECV_BYTES)
                async with asyncio.timeout(WELCOME_TIMEOUT):
                    welcome = await self._await_welcome(call)
                if welcome is None:
                    return "failed"
                if not own_session(welcome.session_id, nonce):
                    log.warning(
                        "heals: Welcome session %s isn't for this connection; reconnecting",
                        quoted(welcome.session_id),
                    )
                    return "failed"
                reached = "ready"
                self._set_status("ready", welcome.session_id)
                with self._lock:
                    self._acks = _acknowledges(welcome.protocol_version)
                out: asyncio.Queue[pb.ProbeMessage] = asyncio.Queue(self.max_outbound)
                await self._serve(call, welcome, out)
        except _RefusedError:
            return "refused"
        except Exception as err:  # noqa: BLE001 - any failure of the link means: reconnect
            log.debug("heals: healer link: %s: %s", type(err).__name__, quoted(err))
        finally:
            channel.close()
        return reached

    async def _await_welcome(self, call: _Call) -> pb.Welcome | None:
        first = await call.recv_message()
        if first is None:
            return None
        kind = first.WhichOneof("body")
        if kind == "refusal":
            log.warning(
                "heals: healer refused this probe: %s (%s)",
                quoted(first.refusal.reason),
                quoted(first.refusal.detail),
            )
            raise _RefusedError
        if kind == "welcome":
            return first.welcome
        return None

    async def _serve(
        self, call: _Call, welcome: pb.Welcome, out: asyncio.Queue[pb.ProbeMessage]
    ) -> None:
        """Until the stream ends: one sender, one reader, one clock."""
        treatments: set[asyncio.Task[None]] = set()
        with self._lock:
            self._live.add(welcome.session_id)
        tasks = [
            asyncio.create_task(self._send(call, out)),
            asyncio.create_task(self._read(call, out, treatments, welcome.session_id)),
            asyncio.create_task(self._tick(welcome, out)),
        ]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                if err := task.exception():
                    raise err
        finally:
            with self._lock:
                self._live.discard(welcome.session_id)
            for task in (*tasks, *treatments):
                task.cancel()
            await asyncio.gather(*tasks, *treatments, return_exceptions=True)

    @staticmethod
    async def _send(call: _Call, out: asyncio.Queue[pb.ProbeMessage]) -> None:
        while True:
            msg = await out.get()
            async with asyncio.timeout(SEND_TIMEOUT):
                await call.send_message(msg)

    async def _read(
        self,
        call: _Call,
        out: asyncio.Queue[pb.ProbeMessage],
        treatments: set[asyncio.Task[None]],
        session: str,
    ) -> None:
        while (msg := await call.recv_message()) is not None:
            kind = msg.WhichOneof("body")
            if kind == "batch_ack":
                self._ack(msg.batch_ack)
            elif kind == "treatment":
                envelope = msg.treatment.envelope
                if not self._admit_in_flight():
                    log.warning("heals: %d treatments in flight; refused", self.max_in_flight)
                    busy = rejected(envelope, None, adm.Reason.RATE_LIMITED)
                    await out.put(pb.ProbeMessage(treatment_result=busy))
                    continue
                # The worker thread starts here, not in the task: a task
                # cancelled before its first step never runs its body, and
                # the thread is what frees the in-flight slot.
                done = self._start_treatment(envelope, session)
                task = asyncio.create_task(self._reply(done, out))
                treatments.add(task)
                task.add_done_callback(treatments.discard)

    async def _tick(self, welcome: pb.Welcome, out: asyncio.Queue[pb.ProbeMessage]) -> None:
        """Pending batches again, then a flush every flush_every and a
        heartbeat (with retries) every heartbeat_seconds."""
        await self._resend_pending(out)
        max_batch = welcome.max_batch_size or 500
        beat_every = float(max(welcome.heartbeat_seconds, 1))
        next_flush = time.monotonic() + self.flush_every
        next_beat = time.monotonic() + beat_every
        while True:
            await asyncio.sleep(max(0.0, min(next_flush, next_beat) - time.monotonic()))
            now = time.monotonic()
            if now >= next_flush:
                await self._flush(out, max_batch)
                next_flush = time.monotonic() + self.flush_every
            if now >= next_beat:
                await out.put(pb.ProbeMessage(heartbeat=pb.Heartbeat(at=_now())))
                await self._resend_retries(out)
                next_beat = now + beat_every

    def _admit_in_flight(self) -> bool:
        with self._lock:
            if self._in_flight >= self.max_in_flight:
                return False
            self._in_flight += 1
            return True

    def _start_treatment(
        self, envelope: pb.SignedEnvelope, session: str
    ) -> asyncio.Future[pb.TreatmentResult]:
        """Starts one treatment, which arrived on `session` (Welcome's), in a
        thread of its own, which holds its in-flight slot until it returns
        (a cancelled session does not free it, and can't leak it either: the
        thread is started before anything can be cancelled)."""
        loop = asyncio.get_running_loop()
        done: asyncio.Future[pb.TreatmentResult] = loop.create_future()

        def work() -> None:
            try:
                result = self._treat_one(envelope, session)
            except Exception as err:  # noqa: BLE001 - reported, never raised
                log.warning("heals: treatment failed: %s", quoted(err))
                result = rejected(envelope, None, adm.Reason.INVALID_PARAMS)
            finally:
                with self._lock:
                    self._in_flight -= 1
            with contextlib.suppress(RuntimeError):  # the loop is gone: the link stopped
                loop.call_soon_threadsafe(_settle, done, result)

        threading.Thread(target=work, daemon=True, name="heals-treatment").start()
        return done

    @staticmethod
    async def _reply(
        done: asyncio.Future[pb.TreatmentResult], out: asyncio.Queue[pb.ProbeMessage]
    ) -> None:
        await out.put(pb.ProbeMessage(treatment_result=await done))

    def _treat_one(self, envelope: pb.SignedEnvelope, session: str) -> pb.TreatmentResult:
        if self._treat is None:
            return pb.TreatmentResult(
                outcome=pb.OUTCOME_REJECTED, reject_reason=pb.REJECT_REASON_UNKNOWN_REMEDY
            )
        return self._treat(envelope, session, lambda: self._is_live(session))

    def _is_live(self, session: str) -> bool:
        """Whether `session`'s stream is still served, so a result can reach
        the healer."""
        with self._lock:
            return session in self._live

    async def _flush(self, out: asyncio.Queue[pb.ProbeMessage], max_batch: int) -> None:
        while True:
            with self._lock:
                batch = self._take(max_batch)
                dropped, self._dropped = self._dropped, 0
            if not batch and not dropped:
                return
            sb = pb.SignalBatch(signals=batch, dropped=dropped)
            self._keep(sb)
            await out.put(pb.ProbeMessage(signals=sb))
            with self._lock:
                self._sent += len(batch)

    def _take(self, max_batch: int) -> list[pb.Signal]:
        """The next batch, under the lock: at most max_batch signals and
        MAX_BATCH_BYTES encoded. A signal over MAX_SIGNAL_BYTES, or one that
        can't be encoded, is dropped and counted."""
        batch: list[pb.Signal] = []
        size = taken = 0
        for signal in self._buf:
            if len(batch) >= max_batch:
                break
            n = _encoded_size(signal)
            if n > MAX_SIGNAL_BYTES:
                self._dropped += 1
                taken += 1
                continue
            if batch and size + n > MAX_BATCH_BYTES:
                break
            batch.append(signal)
            size += n
            taken += 1
        del self._buf[:taken]
        return batch

    def _keep(self, sb: pb.SignalBatch) -> None:
        """Gives the batch an id and holds it until acknowledged. Past the bound
        the oldest is given up; its signals are reported as dropped later.

        A batch that only reports a dropped count is sent once, without an id:
        keeping it would let a silent healer churn forever, each given-up batch
        producing another count-only batch that pushes out the next."""
        with self._lock:
            if not self._acks or not sb.signals:
                return
            sb.batch_id = self._next_batch
            self._next_batch += 1
            self._pending[sb.batch_id] = sb
            if len(self._pending) > self.max_pending:
                oldest = min(self._pending)
                gone = self._pending.pop(oldest)
                self._resend.discard(oldest)
                self._dropped += len(gone.signals) + gone.dropped
                log.warning(
                    "heals: no ack for batch %d; %d signals dropped", oldest, len(gone.signals)
                )

    def _ack(self, ack: pb.BatchAck) -> None:
        with self._lock:
            if ack.batch_id not in self._pending:
                return
            if ack.retry:
                self._resend.add(ack.batch_id)
                return
            del self._pending[ack.batch_id]
            self._resend.discard(ack.batch_id)

    async def _resend_pending(self, out: asyncio.Queue[pb.ProbeMessage]) -> None:
        """After Welcome: every pending batch again, oldest first. A healer that
        no longer acknowledges gets them once, without ids."""
        with self._lock:
            batches = [self._pending[i] for i in sorted(self._pending)]
            if not self._acks:
                batches = [pb.SignalBatch(signals=b.signals, dropped=b.dropped) for b in batches]
                self._pending.clear()
            self._resend.clear()
        for b in batches:
            await out.put(pb.ProbeMessage(signals=b))

    async def _resend_retries(self, out: asyncio.Queue[pb.ProbeMessage]) -> None:
        with self._lock:
            batches = [self._pending[i] for i in sorted(self._resend) if i in self._pending]
            self._resend.clear()
        for b in batches:
            await out.put(pb.ProbeMessage(signals=b))

    def _set_status(self, status: str, session: str) -> None:
        with self._lock:
            self._status, self._session = status, session


async def _watch(stop: threading.Event, stopped: asyncio.Event) -> None:
    """Carries the probe's thread-safe stop into the loop."""
    while not stop.is_set():
        await asyncio.sleep(0.05)
    stopped.set()


async def _unless[T](stopped: asyncio.Event, work: Coroutine[Any, Any, T]) -> T | None:
    """Awaits work unless stopped is set first; then cancels it and gives None."""
    task = asyncio.create_task(work)
    halt = asyncio.create_task(stopped.wait())
    try:
        await asyncio.wait([task, halt], return_when=asyncio.FIRST_COMPLETED)
    finally:
        halt.cancel()
    if task.done():
        return task.result()
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    return None


def _settle(done: asyncio.Future[pb.TreatmentResult], result: pb.TreatmentResult) -> None:
    if not done.done():
        done.set_result(result)


def _encoded_size(signal: pb.Signal) -> int:
    """The signal's encoded size; over MAX_SIGNAL_BYTES when it can't be encoded."""
    try:
        return len(signal.SerializeToString())
    except Exception:  # noqa: BLE001 - an unencodable signal is dropped, never sent
        return MAX_SIGNAL_BYTES + 1


def own_session(session: str, nonce: bytes) -> bool:
    """Whether a Welcome's session id belongs to the connection whose Hello
    carried nonce: it starts with the nonce's hex and a "."."""
    return len(nonce) == 16 and session.startswith(nonce.hex() + ".")


def bound_receive(call: _Call, limit: int) -> None:
    """Refuses any message from the healer over limit bytes before it is read.

    grpclib reads a message's 5-byte prefix, then buffers as many bytes as the
    prefix says, with no limit of its own. This wraps the stream's reads (after
    the call's first send opened it) so a length over the limit ends the
    session at once instead."""
    # grpclib has no public hook for this.
    stream = call._stream
    read = stream.recv_data

    async def recv_data(size: int) -> bytes:
        if size > limit:
            msg = f"message of {size} bytes from the healer, over the {limit}-byte limit"
            raise ProtocolError(msg)
        return await read(size)

    stream.recv_data = recv_data  # type: ignore[method-assign]


def _acknowledges(version: str) -> bool:
    """A healer that announces a compatible version in Welcome acknowledges
    batches (1.2+; 1.1 healers leave it empty)."""
    major = PROTOCOL_VERSION.split(".", 1)[0]
    return bool(version) and version.startswith(major + ".")


def _now() -> Timestamp:
    ts = Timestamp()
    ts.FromDatetime(datetime.now(UTC))
    return ts
