"""One patient's connection to the healer, over the heals probe protocol.

Dial out, Hello, wait for Welcome, then signal batches and heartbeats. A
bounded buffer holds signals while the healer is unreachable; when it is
full the oldest are dropped and counted, and the count goes out with the
next batch.

Delivery: a healer that speaks protocol 1.2 says so in Welcome and then
acknowledges batches. Each batch carries a batch_id and stays pending until
its BatchAck; after a reconnect pending batches are sent again, oldest
first; an ack with retry sends the batch again at the next heartbeat. The
healer ignores signals it already has. Pending batches are bounded: past the
bound the oldest is given up and reported as dropped. They live in memory.

Treatment requests are handed to ``treat`` in their own thread, and the
result goes back on the stream.
"""

from __future__ import annotations

import logging
import queue
import random
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

import grpc
from google.protobuf.timestamp_pb2 import Timestamp

from ._pb import probe_pb2 as pb
from ._pb import probe_pb2_grpc as pb_grpc

log = logging.getLogger("heals")

#: The probe protocol version this link speaks.
PROTOCOL_VERSION = "1.2"


@dataclass(frozen=True)
class Stats:
    """A snapshot of the link."""

    status: str  # disconnected, connecting or ready
    session: str
    buffered: int
    dropped: int
    sent: int
    pending: int  # batches awaiting an ack


@dataclass(frozen=True)
class _Closed:
    error: Exception | None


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
        credentials: grpc.ChannelCredentials | None = None,
        server_name: str | None = None,
        remedies: Callable[[], Sequence[pb.RemedyDescriptor]] = list,
        treat: Callable[[pb.SignedEnvelope], pb.TreatmentResult] | None = None,
        max_buffer: int = 1000,
        flush_every: float = 0.5,
        min_backoff: float = 0.5,
        max_backoff: float = 30.0,
        max_pending: int = 64,
    ) -> None:
        self.addr = addr
        self.patient = patient
        self.probe_kind = probe_kind
        self.probe_version = probe_version
        self._creds = credentials
        self._server_name = server_name
        self._remedies = remedies
        self._treat = treat
        self.max_buffer = max_buffer if max_buffer > 0 else 1000
        self.flush_every = flush_every if flush_every > 0 else 0.5
        self.min_backoff = min_backoff if min_backoff > 0 else 0.5
        self.max_backoff = max_backoff if max_backoff > 0 else 30.0
        self.max_pending = max_pending if max_pending > 0 else 64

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

    def enqueue(self, signal: pb.Signal) -> None:
        """Buffers a signal, dropping the oldest when the buffer is full."""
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
            )

    def run(self, stop: threading.Event) -> None:
        """Connects and keeps reconnecting until stop is set."""
        backoff = self.min_backoff
        while not stop.is_set():
            outcome = self._run_session(stop)
            self._set_status("disconnected", "")
            if stop.is_set():
                return
            if outcome == "ready":
                backoff = self.min_backoff
            wait = self.max_backoff if outcome == "refused" else backoff
            log.debug("heals: healer link down, retrying in %.1fs", wait)
            stop.wait(wait + random.uniform(0, wait / 4))  # noqa: S311 - jitter, not security
            backoff = min(backoff * 2, self.max_backoff)

    def _channel(self) -> grpc.Channel:
        options: list[tuple[str, str | int]] = []
        if self._server_name:
            options.append(("grpc.ssl_target_name_override", self._server_name))
        if self._creds is not None:
            return grpc.secure_channel(self.addr, self._creds, options=options)
        return grpc.insecure_channel(self.addr, options=options)

    def _run_session(self, stop: threading.Event) -> str:
        """One connection: 'refused', 'ready' (it got that far) or 'failed'."""
        self._set_status("connecting", "")
        out: queue.Queue[pb.ProbeMessage | None] = queue.Queue()
        inbox: queue.Queue[pb.HealerMessage | _Closed] = queue.Queue()
        channel = self._channel()
        call = None
        reached = "failed"
        try:
            stub = pb_grpc.ProbeLinkStub(channel)  # type: ignore[no-untyped-call]
            call = stub.Connect(_requests(out))
            threading.Thread(target=_read, args=(call, inbox), daemon=True).start()
            hello = pb.Hello(
                patient=self.patient,
                probe_kind=self.probe_kind,
                probe_version=self.probe_version,
                protocol_version=PROTOCOL_VERSION,
                remedies=list(self._remedies()),
            )
            out.put(pb.ProbeMessage(hello=hello))
            welcome = self._await_welcome(inbox, stop)
            if welcome is None:
                return "failed"
            reached = "ready"
            self._set_status("ready", welcome.session_id)
            with self._lock:
                self._acks = _acknowledges(welcome.protocol_version)
            self._resend_pending(out)
            self._serve(welcome, out, inbox, stop)
        except _RefusedError:
            return "refused"
        finally:
            out.put(None)
            if call is not None:
                call.cancel()
            channel.close()
        return reached

    def _await_welcome(
        self, inbox: queue.Queue[pb.HealerMessage | _Closed], stop: threading.Event
    ) -> pb.Welcome | None:
        while not stop.is_set():
            try:
                first = inbox.get(timeout=0.2)
            except queue.Empty:
                continue
            if isinstance(first, _Closed):
                return None
            kind = first.WhichOneof("body")
            if kind == "refusal":
                log.warning(
                    "heals: healer refused this probe: %s (%s)",
                    first.refusal.reason,
                    first.refusal.detail,
                )
                raise _RefusedError
            if kind == "welcome":
                return first.welcome
            return None
        return None

    def _serve(
        self,
        welcome: pb.Welcome,
        out: queue.Queue[pb.ProbeMessage | None],
        inbox: queue.Queue[pb.HealerMessage | _Closed],
        stop: threading.Event,
    ) -> None:
        max_batch = welcome.max_batch_size or 500
        beat_every = float(max(welcome.heartbeat_seconds, 1))
        next_flush = time.monotonic() + self.flush_every
        next_beat = time.monotonic() + beat_every
        while not stop.is_set():
            wait = max(0.0, min(next_flush, next_beat) - time.monotonic())
            try:
                msg = inbox.get(timeout=min(wait, 0.2))
            except queue.Empty:
                msg = None
            if isinstance(msg, _Closed):
                return
            if msg is not None:
                self._handle(msg, out)
            now = time.monotonic()
            if now >= next_flush:
                self._flush(out, max_batch)
                next_flush = now + self.flush_every
            if now >= next_beat:
                out.put(pb.ProbeMessage(heartbeat=pb.Heartbeat(at=_now())))
                self._resend_retries(out)
                next_beat = now + beat_every

    def _handle(self, msg: pb.HealerMessage, out: queue.Queue[pb.ProbeMessage | None]) -> None:
        kind = msg.WhichOneof("body")
        if kind == "batch_ack":
            self._ack(msg.batch_ack)
        elif kind == "treatment":
            envelope = msg.treatment.envelope

            def treat() -> None:
                out.put(pb.ProbeMessage(treatment_result=self._treat_one(envelope)))

            threading.Thread(target=treat, daemon=True, name="heals-treatment").start()

    def _treat_one(self, envelope: pb.SignedEnvelope) -> pb.TreatmentResult:
        if self._treat is None:
            return pb.TreatmentResult(
                outcome=pb.OUTCOME_REJECTED, reject_reason=pb.REJECT_REASON_UNKNOWN_REMEDY
            )
        return self._treat(envelope)

    def _flush(self, out: queue.Queue[pb.ProbeMessage | None], max_batch: int) -> None:
        while True:
            with self._lock:
                batch = self._buf[:max_batch]
                del self._buf[:max_batch]
                dropped, self._dropped = self._dropped, 0
            if not batch and not dropped:
                return
            sb = pb.SignalBatch(signals=batch, dropped=dropped)
            self._keep(sb)
            out.put(pb.ProbeMessage(signals=sb))
            with self._lock:
                self._sent += len(batch)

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

    def _resend_pending(self, out: queue.Queue[pb.ProbeMessage | None]) -> None:
        """After Welcome: every pending batch again, oldest first. A healer that
        no longer acknowledges gets them once, without ids."""
        with self._lock:
            batches = [self._pending[i] for i in sorted(self._pending)]
            if not self._acks:
                batches = [pb.SignalBatch(signals=b.signals, dropped=b.dropped) for b in batches]
                self._pending.clear()
            self._resend.clear()
        for b in batches:
            out.put(pb.ProbeMessage(signals=b))

    def _resend_retries(self, out: queue.Queue[pb.ProbeMessage | None]) -> None:
        with self._lock:
            batches = [self._pending[i] for i in sorted(self._resend) if i in self._pending]
            self._resend.clear()
        for b in batches:
            out.put(pb.ProbeMessage(signals=b))

    def _set_status(self, status: str, session: str) -> None:
        with self._lock:
            self._status, self._session = status, session


def _requests(out: queue.Queue[pb.ProbeMessage | None]) -> Iterator[pb.ProbeMessage]:
    """The request stream: everything put on ``out``, until None."""
    while True:
        msg = out.get()
        if msg is None:
            return
        yield msg


def _read(call: Iterator[pb.HealerMessage], inbox: queue.Queue[pb.HealerMessage | _Closed]) -> None:
    try:
        for msg in call:
            inbox.put(msg)
        inbox.put(_Closed(None))
    except grpc.RpcError as err:
        inbox.put(_Closed(err))


def _acknowledges(version: str) -> bool:
    """A healer that announces a compatible version in Welcome acknowledges
    batches (1.2+; 1.1 healers leave it empty)."""
    major = PROTOCOL_VERSION.split(".", 1)[0]
    return bool(version) and version.startswith(major + ".")


def _now() -> Timestamp:
    ts = Timestamp()
    ts.FromDatetime(datetime.now(UTC))
    return ts
