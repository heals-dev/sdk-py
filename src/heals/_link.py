"""One patient's connection to the healer, over the heals probe protocol.

The link runs on its own asyncio event loop (in the probe's background
thread) and speaks gRPC with grpclib over the standard ``ssl`` module: dial
out, Hello, wait for Welcome, then signal batches and heartbeats. A bounded
buffer holds signals while the healer is unreachable; when it is full the
oldest signal of the fingerprint with the most buffered, within the kind
and source with the most, is dropped and counted (so one noisy signal can't
push out the others), and the count goes
out with the next batch.

Delivery: a healer that speaks protocol 1.2 says so in Welcome and then
acknowledges batches. Each batch carries a batch_id and stays pending until
its BatchAck; after a reconnect pending batches are sent again, oldest
first: the oldest alone, and the rest once the healer acknowledges it; an
ack with retry sends the batch again at the next heartbeat. The healer
ignores signals it already has. Pending batches are bounded: at the bound
no new batch is sent, and signals wait in the buffer, where a flood drops
its own repeats; a batch sent MAX_BATCH_SENDS times without an ack is given
up and reported as dropped (one the healer can't take must not
block the link for good). Every send counts. They live in memory.

The backoff between connections starts over only after a session that
stayed up max_backoff seconds after its Welcome (the same rule in every heals
SDK): a healer that ends every session sooner gets reconnects backing off
to max_backoff, never more often than one per max_backoff, not one every
half second.

Everything for the healer goes through one bounded queue to one sender, so
a slow healer pushes back on the batching (signals then wait, bounded, in
the buffer) instead of growing the queue. Treatment results and heartbeats
go out first, the heartbeats on their own clock, not after a flush or a
resend, and one flush sends at most the signals buffered when it started,
so a flood of signals can't hold back results and heartbeats.

Each connection's Hello carries 16 fresh random bytes (probe_nonce); a
Welcome whose session id doesn't start with their hex and a "." is not for
this connection, and the link drops it and reconnects. So a session id, and
every step signed for it, belongs to one connection, whoever answers as the
healer. Connecting (TCP and TLS) and the Welcome each have a deadline, a
message from the healer may be at most MAX_RECV_BYTES, the healer may send at
most MAX_HEALER_MESSAGES_PER_MINUTE and MAX_HEALER_FRAMES_PER_MINUTE HTTP/2
frames (counted on the link, across reconnects; past either the session
ends and the link reconnects after the longest backoff), and a batch carries at
most MAX_BATCH_BYTES (a signal over MAX_SIGNAL_BYTES, or one that can't be
encoded, is dropped and counted, as it is buffered). A message to the healer
that can't be sent within SEND_TIMEOUT (a healer that stops reading, or
withholds HTTP/2 flow-control window) ends the session: the link reconnects
after a backoff. So does a healer silent for IDLE_HEARTBEATS heartbeat
intervals: it answers every heartbeat, so one that sends nothing at all is
gone, and the link says so instead of reporting ready. Text from the healer
is logged quoted and cut short.

Treatment requests run in a thread each, at most ``max_in_flight`` at a
time; a request beyond that is answered REJECTED rate_limited at once. A
treatment holds its slot until its result is in the outbound queue, so
results waiting to go out are bounded too, and a full queue stops the
reading.

A result can only reach the healer on the session its step came on: the
healer takes it from no other. One that didn't go out before its session
ended (the session ended while the step ran, or before the queued result
was sent) is logged with its undo_ref, and an applied step is rolled back
here (see ``Executor.undelivered``). A result whose send failed may have
reached the healer: it is logged, and not rolled back. So is a result that
was sent but not yet confirmed when the session ended: a send completes when
the bytes are handed to the transport, not when the healer has them, and the
healer's answer to the next heartbeat is what confirms them (_Unconfirmed).

Results after a reconnect: a healer that speaks protocol 1.4 says so in
Welcome and then acknowledges every result (ResultAck, by treatment_id and
step_index). Each result carries the session its step came on (session_id).
With such a healer the link keeps each result it sent, or couldn't send
because the stream was down, until its ack (_Results), instead of the above:
after a reconnect, right after Welcome and before any batch, it sends them
all again, oldest first, unchanged (session_id still names the old session).
A result that finishes while a later session is up goes out on that one. At
most MAX_KEPT_RESULTS are kept, none longer than KEPT_RESULT_AGE seconds;
past either the oldest is given up: logged, and rolled back here if it was
never sent at all, as above. They live in memory. With an older healer
nothing is kept, and a Welcome from one gives up what was.
"""

from __future__ import annotations

import asyncio
import collections
import concurrent.futures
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
from typing import Any, cast

from google.protobuf.timestamp_pb2 import Timestamp
from grpclib.client import Channel, Stream
from grpclib.config import Configuration
from grpclib.exceptions import ProtocolError
from grpclib.protocol import Connection, H2Protocol

from . import _admission as adm
from ._logtext import quoted
from ._pb import probe_pb2 as pb
from ._pb.probe_grpc import ProbeLinkStub
from ._tls import split_addr
from ._treat import rejected

log = logging.getLogger("heals")

#: The probe protocol version this link speaks.
PROTOCOL_VERSION = "1.4"

#: How long connecting (TCP and TLS) may take.
CONNECT_TIMEOUT = 10.0
#: How long a healer has to answer Hello.
WELCOME_TIMEOUT = 10.0
#: How long one message to the healer may take to send; past it, reconnect.
SEND_TIMEOUT = 30.0
#: The largest message the healer may send. Its treatment steps are a few
#: KiB; this bounds what one unverified message can make the probe decode.
MAX_RECV_BYTES = 64 << 10
#: A signal larger than this once encoded is dropped and counted.
MAX_SIGNAL_BYTES = 64 << 10
#: The most a batch carries, encoded.
MAX_BATCH_BYTES = 1 << 20
#: How many times a batch is sent without an ack before it is given up.
MAX_BATCH_SENDS = 5
#: Heartbeat intervals without any message from the healer after which the
#: session is taken as lost. The healer answers every heartbeat, so a live
#: healer is never silent that long.
IDLE_HEARTBEATS = 3
#: The longest heartbeat interval taken from Welcome, in seconds. The healer
#: sets it, but the peer it bounds can't switch the silence check off (or
#: stop the heartbeats that keep the send timeout watching a healer that
#: stopped reading) by asking for 2**32 - 1.
MAX_HEARTBEAT_SECONDS = 60
#: The most messages the healer may send in a minute (counted in fixed
#: windows on the monotonic clock, on the link: a new session doesn't start
#: a new count). A healer sends about one message per heartbeat and per
#: batch, and its treatment requests are rate limited; past this the session
#: ends and the reconnect waits the longest backoff, so a peer that floods
#: the link without the signing key can't keep the service busy decoding.
#: The first ack after each send of a pending batch is not counted: it
#: answers the probe's own send, so the probe's sends (a flood of signals
#: sends many batches) set how many come, and it costs a set lookup.
MAX_HEALER_MESSAGES_PER_MINUTE = 1000
#: The most HTTP/2 frames (DATA, PING, SETTINGS, ...) the healer may send in
#: a minute, counted the same way, by their headers as they arrive (or by
#: the h2 events they make, if more), so a frame h2 parses without an event
#: counts too. Each read from the socket counts as at least one, so a frame
#: sent in tiny pieces costs a unit per piece, as each is parsed. A message of up to 64 KiB is
#: a few frames; one cut into tiny DATA frames, or a stream of PINGs, is
#: many, each parsed here in Python: past this the connection is dropped as
#: a flood.
MAX_HEALER_FRAMES_PER_MINUTE = 20_000
#: The most SETTINGS frames (ACKs aside) the healer may send on one
#: connection, and the most settings one may carry. A healer sends one at
#: the start and seldom another; h2 keeps every setting id it is sent, also
#: unknown ones, for the life of the connection and walks them all on each
#: later SETTINGS frame, so without these few frames of many ids would make
#: each frame of the budget above cost a walk over thousands. Past either the
#: connection is dropped before h2 parses the frame.
MAX_HEALER_SETTINGS_FRAMES = 16
MAX_HEALER_SETTINGS_PER_FRAME = 16
#: The longest a session lasts, in seconds, less up to 10% of random jitter
#: per session. The healer's certificate is checked (chain, expiry, and the
#: CRL when one is given) only at the handshake: ending each session after
#: this, and reconnecting, applies a revocation or an expiry to a session
#: that was already open, however well its peer answers. It ends at the
#: first moment none of its steps runs and none of its results waits to go
#: out or to be confirmed, so no treatment is cut off by it; but at the
#: latest a tenth of the age later whatever is in flight, so a peer can't
#: hold it open by keeping steps running or results unconfirmed.
MAX_SESSION_AGE = 3600.0
#: Results sent but not yet confirmed (see _Unconfirmed) kept per session.
MAX_UNCONFIRMED = 64
#: The most treatment results kept until the healer acknowledges them (1.4).
MAX_KEPT_RESULTS = 16
#: How long a result is kept at most, in seconds since it was first kept (1.4).
KEPT_RESULT_AGE = 600.0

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


class _FloodedError(Exception):
    """The healer sent more than MAX_HEALER_MESSAGES_PER_MINUTE messages, or
    MAX_HEALER_FRAMES_PER_MINUTE frames."""


class _Outbound(asyncio.Queue[pb.ProbeMessage]):
    """The bounded queue to the healer: treatment results and heartbeats go
    out before everything else, in the order they were put (a heartbeat
    confirms the results sent before it; see _Unconfirmed). Signal batches
    wait in it encoded, and are decoded as they are taken: decoded, compact
    data can take many times its encoded size, so a full queue holds bytes,
    not a backlog of decoded batches."""

    def _init(self, maxsize: int) -> None:
        self._queue: collections.deque[pb.ProbeMessage | bytes] = collections.deque()
        self._first: collections.deque[pb.ProbeMessage] = collections.deque()

    def _put(self, item: pb.ProbeMessage) -> None:
        kind = item.WhichOneof("body")
        if kind in ("treatment_result", "heartbeat"):
            self._first.append(item)
        elif kind == "signals":
            self._queue.append(item.SerializeToString())
        else:
            self._queue.append(item)

    def _get(self) -> pb.ProbeMessage:
        if self._first:
            return self._first.popleft()
        item = self._queue.popleft()
        return pb.ProbeMessage.FromString(item) if isinstance(item, bytes) else item

    def qsize(self) -> int:
        return len(self._first) + len(self._queue)

    def empty(self) -> bool:
        return not self._first and not self._queue


class _Leftover:
    """One session's results that never went out. Once the session has
    ended, what is left is handed on by the last of its treatments to finish
    (or by the session's end when none runs), all together: so a step still
    running when the session ended is rolled back with the results queued
    before it, newest first, not after them."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._running = 0
        self._closed = False
        self._results: list[pb.TreatmentResult] = []

    def start(self) -> None:
        """A treatment of the session starts; finish ends it."""
        with self._lock:
            self._running += 1

    def finish(self, lost: pb.TreatmentResult | None) -> list[pb.TreatmentResult]:
        """A treatment ends, with its result if it didn't go out: what is left
        over, if the session has ended and this was the last treatment."""
        with self._lock:
            self._running -= 1
            if lost is not None:
                self._results.append(lost)
            return self._take()

    def close(self, lost: list[pb.TreatmentResult]) -> list[pb.TreatmentResult]:
        """The session ends with lost queued: what is left over, unless a
        treatment is still running (then the last to finish takes it)."""
        with self._lock:
            self._closed = True
            self._results.extend(lost)
            return self._take()

    def running(self) -> int:
        """How many of the session's treatments are still running."""
        with self._lock:
            return self._running

    def _take(self) -> list[pb.TreatmentResult]:
        if not self._closed or self._running > 0:
            return []
        results, self._results = self._results, []
        return results


class _Unconfirmed:
    """One session's treatment results that went out but may not have been
    read. The healer reads the stream in order and answers every heartbeat,
    so its k-th answer proves our k-th heartbeat, and everything sent before
    it, was read: a result is confirmed by the answer to the first heartbeat
    sent after it. At most MAX_UNCONFIRMED are kept; the oldest is forgotten."""

    def __init__(self) -> None:
        self.beats_sent = 0
        self.beats_answered = 0
        self.results: collections.deque[tuple[int, pb.TreatmentResult]] = collections.deque(
            maxlen=MAX_UNCONFIRMED
        )

    def sent(self, msg: pb.ProbeMessage) -> None:
        kind = msg.WhichOneof("body")
        if kind == "heartbeat":
            self.beats_sent += 1
        elif kind == "treatment_result" and msg.treatment_result.outcome != pb.OUTCOME_REJECTED:
            self.results.append((self.beats_sent + 1, msg.treatment_result))

    def answered(self) -> None:
        self.beats_answered += 1
        while self.results and self.results[0][0] <= self.beats_answered:
            self.results.popleft()


@dataclass
class _KeptResult:
    """A result kept until its ack, encoded (so what is sent again is what
    was sent), with when it was first kept and whether it ever went out."""

    encoded: bytes
    since: float
    sent: bool = False

    def result(self) -> pb.TreatmentResult:
        return pb.TreatmentResult.FromString(self.encoded)


class _Results:
    """Treatment results kept until the healer acknowledges them (protocol
    1.4), oldest first, by treatment_id and step_index. Only while on: a
    Welcome from a 1.4 healer turns it on, one from an older healer off,
    giving up all it held. At most MAX_KEPT_RESULTS, none older than
    KEPT_RESULT_AGE seconds since first kept (checked as one is kept and
    before they are sent again); past either the oldest is given up. What is
    given up is handed back, to be dealt with outside the lock. Safe from
    any thread."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self._lock = threading.Lock()
        self._clock = clock
        self._on = False
        self._kept: collections.OrderedDict[tuple[str, int], _KeptResult] = (
            collections.OrderedDict()
        )

    @property
    def on(self) -> bool:
        with self._lock:
            return self._on

    def start(self) -> None:
        with self._lock:
            self._on = True

    def stop(self) -> list[_KeptResult]:
        """Keeps nothing from now on: everything kept, given up."""
        with self._lock:
            self._on = False
            gone = list(self._kept.values())
            self._kept.clear()
            return gone

    def keep(self, result: pb.TreatmentResult) -> tuple[bool, list[_KeptResult]]:
        """Keeps result until its ack: whether it is kept (False while off),
        and what was given up for it. A second result for the same step
        leaves the first kept (the ack names only the step) and counts as
        kept: it goes out once."""
        with self._lock:
            if not self._on:
                return False, []
            gone = self._expired()
            key = (result.treatment_id, result.step_index)
            if key not in self._kept:
                self._kept[key] = _KeptResult(result.SerializeToString(), self._clock())
            while len(self._kept) > MAX_KEPT_RESULTS:
                gone.append(self._kept.popitem(last=False)[1])
            return True, gone

    def sent(self, result: pb.TreatmentResult) -> None:
        """result went out (it may yet be lost)."""
        with self._lock:
            kept = self._kept.get((result.treatment_id, result.step_index))
            if kept is not None:
                kept.sent = True

    def holds(self, result: pb.TreatmentResult) -> bool:
        with self._lock:
            return (result.treatment_id, result.step_index) in self._kept

    def ack(self, ack: pb.ResultAck) -> bool:
        """Takes a ResultAck: whether it answered a kept result (then
        forgotten)."""
        with self._lock:
            return self._kept.pop((ack.treatment_id, ack.step_index), None) is not None

    def due(self) -> tuple[list[pb.TreatmentResult], list[_KeptResult]]:
        """What to send again after a reconnect, oldest first, and what was
        given up for its age."""
        with self._lock:
            gone = self._expired()
            return [k.result() for k in self._kept.values()], gone

    def __len__(self) -> int:
        with self._lock:
            return len(self._kept)

    def _expired(self) -> list[_KeptResult]:
        """Gives up those kept KEPT_RESULT_AGE or longer. Under the lock."""
        now = self._clock()
        gone = []
        while self._kept:
            key, oldest = next(iter(self._kept.items()))
            if now - oldest.since < KEPT_RESULT_AGE:
                break
            del self._kept[key]
            gone.append(oldest)
        return gone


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
        undelivered: Callable[[list[pb.TreatmentResult]], None] | None = None,
        max_buffer: int = 1000,
        flush_every: float = 0.5,
        min_backoff: float = 0.5,
        max_backoff: float = 30.0,
        max_pending: int = 64,
        max_in_flight: int = 4,
        max_outbound: int = 16,
        clock: Callable[[], float] = time.monotonic,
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
        self._undelivered = undelivered
        self.max_buffer = max_buffer if max_buffer > 0 else 1000
        self.flush_every = flush_every if flush_every > 0 else 0.5
        self.min_backoff = min_backoff if min_backoff > 0 else 0.5
        self.max_backoff = max_backoff if max_backoff > 0 else 30.0
        self.max_pending = max_pending if max_pending > 0 else 64
        self.max_in_flight = max_in_flight if max_in_flight > 0 else 4
        self.max_outbound = max_outbound if max_outbound > 0 else 16
        self._clock = clock
        #: MAX_SESSION_AGE, and how long past it a session may wait for
        #: what is in flight (a tenth of it); attributes so tests can shorten
        #: them.
        self.max_session_age = MAX_SESSION_AGE
        self.session_age_grace = MAX_SESSION_AGE / 10

        self._lock = threading.Lock()
        # Signals and pending batches are kept encoded, so what they hold is
        # bounded by max_buffer * MAX_SIGNAL_BYTES and max_pending *
        # MAX_BATCH_BYTES; they are decoded only to be sent.
        self._buf: list[bytes] = []
        # The fingerprint, and the kind and source, of each buffered signal
        # (same order), and how many of each are buffered: the buffer drops
        # from the largest fingerprint of the largest kind and source.
        self._fps: list[str] = []
        self._srcs: list[str] = []
        self._per_fp: collections.Counter[str] = collections.Counter()
        self._per_src: collections.Counter[str] = collections.Counter()
        self._dropped = 0
        self._status = "disconnected"
        self._session = ""
        self._sent = 0
        self._acks = False
        self._next_batch = 1
        self._pending: dict[int, _Kept] = {}
        self._resend: set[int] = set()
        self._sends: dict[int, int] = {}  # sends of each pending batch
        # Pending batches sent and not yet answered by an ack: the first ack
        # after a send isn't counted as the healer's message (see _read).
        self._asked: set[int] = set()
        # After a reconnect: the oldest pending batch, sent alone, and the
        # ones held back until the healer acknowledges it (see _resend_pending).
        self._held: tuple[int, list[int]] | None = None
        # Batches released by that ack, sent at the next flush.
        self._released: list[int] = []
        # Batches given up, to be logged once the lock is released.
        self._given_up: list[tuple[str, int, int]] = []
        self._in_flight = 0
        self._refused = 0
        # Sessions whose stream is being served: a treatment is told whether
        # its session still is, so one queued past its end is never run.
        self._live: set[str] = set()
        # What the healer sent this minute (see _counted): kept on the link,
        # so ending a session and reconnecting doesn't reset it. Only the
        # link's event loop touches it.
        self._window = clock()
        self._heard = 0
        self._frames = 0
        self._frames_flooded = False
        # The transports of this session's channel (see _channel, _abort).
        self._transports: list[asyncio.Transport] = []
        # Results kept until the healer acknowledges them (1.4; see _Results),
        # and the queue and treatments of the session up while they are kept,
        # for a result that finishes after its own session ended. Only the
        # link's event loop touches _now.
        self._results = _Results(clock)
        self._now: tuple[asyncio.Queue[pb.ProbeMessage], set[asyncio.Task[Any]]] | None = None

    def enqueue(self, signal: pb.Signal) -> None:
        """Buffers a signal; when the buffer is full, the oldest signal of the
        fingerprint with the most buffered, within the kind and source with
        the most, is dropped (of those tied, the oldest), so a flood of one
        signal (say, an error any client can trigger) pushes out its own
        repeats, not other incidents, and one whose subject varies (a
        client's input in it) only signals of its own kind and source. A
        signal over MAX_SIGNAL_BYTES encoded, or one that can't be encoded, is
        dropped and counted at once, so the buffer never holds one while the
        healer is unreachable. It is kept encoded: decoded, compact data can
        take many times its encoded size. Safe from any thread."""
        encoded = _encode(signal)
        if encoded is None:
            with self._lock:
                self._dropped += 1
            return
        with self._lock:
            self._buf.append(encoded)
            src = f"{signal.type}\x00{signal.source}"
            self._fps.append(signal.fingerprint)
            self._srcs.append(src)
            self._per_fp[signal.fingerprint] += 1
            self._per_src[src] += 1
            while len(self._buf) > self.max_buffer:
                self._drop_one()

    def _drop_one(self) -> None:
        """Drops the oldest buffered signal of the fingerprint with the most
        buffered, within the kind and source with the most (of those tied,
        the oldest), and counts it. Under the lock."""
        most = max(self._per_src.values())
        src = next(s for s in self._srcs if self._per_src[s] == most)
        top = max(self._per_fp[fp] for fp, s in zip(self._fps, self._srcs, strict=True) if s == src)
        i = next(
            i
            for i, (fp, s) in enumerate(zip(self._fps, self._srcs, strict=True))
            if s == src and self._per_fp[fp] == top
        )
        self._forget(self._fps[i], src)
        del self._buf[i], self._fps[i], self._srcs[i]
        self._dropped += 1

    def _forget(self, fp: str, src: str) -> None:
        """One fewer signal of fp, and of src, buffered. Under the lock."""
        self._per_fp[fp] -= 1
        if not self._per_fp[fp]:
            del self._per_fp[fp]
        self._per_src[src] -= 1
        if not self._per_src[src]:
            del self._per_src[src]

    def drop(self) -> None:
        """Counts a signal dropped before it was encoded (its data surely
        encodes to more than MAX_SIGNAL_BYTES). Safe from any thread."""
        with self._lock:
            self._dropped += 1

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
                wait, backoff = self._retry(outcome, backoff)
                log.debug("heals: healer link down, retrying in %.1fs", wait)
                jitter = random.uniform(0, wait / 4)  # noqa: S311 - jitter, not security
                await _unless(stopped, asyncio.sleep(wait + jitter))
        finally:
            watch.cancel()

    def _retry(self, outcome: str, backoff: float) -> tuple[float, float]:
        """After a session that ended with outcome: how long to wait before
        the next (jitter aside), and the backoff after that one."""
        if outcome == "ready":
            backoff = self.min_backoff
        wait = self.max_backoff if outcome in ("refused", "flooded") else backoff
        return wait, min(backoff * 2, self.max_backoff)

    def _channel(self) -> Channel:
        """A channel whose connection counts the healer's frames from the
        moment it is made (bound_frames), before the first send returns:
        a peer that holds up the Hello (no stream window, say) can't send
        frames uncounted meanwhile."""
        config = Configuration(ssl_target_name_override=self._server_name)
        channel = Channel(self.host, self.port, ssl=self._tls, config=config)
        make = channel._protocol_factory

        def counted() -> H2Protocol:
            protocol = make()
            made = protocol.connection_made

            def connection_made(transport: asyncio.BaseTransport) -> None:
                # Kept here for _abort: grpclib forgets the transport when it
                # closes it (on GOAWAY, or a protocol error).
                self._transports.append(cast(asyncio.Transport, transport))
                made(transport)
                bound_frames(protocol.connection, self._frames_allowed)

            protocol.connection_made = connection_made  # type: ignore[method-assign]
            return protocol

        channel._protocol_factory = counted  # type: ignore[method-assign]
        return channel

    async def _run_session(self) -> str:
        """One connection: 'refused', 'flooded', 'ready' (it got that far and
        stayed up max_backoff seconds), 'brief' (it got that far, for less)
        or 'failed'."""
        self._set_status("connecting", "")
        self._frames_flooded = False
        self._transports = []
        channel = self._channel()
        reached = "failed"
        welcomed = 0.0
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
                reached, welcomed = "ready", self._clock()
                self._set_status("ready", welcome.session_id)
                with self._lock:
                    self._acks = _acknowledges(welcome.protocol_version)
                if _keeps_results(welcome.protocol_version):
                    self._results.start()
                elif gone := self._results.stop():
                    self._give_up_results(gone, "the healer no longer acknowledges results")
                out: asyncio.Queue[pb.ProbeMessage] = _Outbound(self.max_outbound)
                await self._serve(call, welcome, out)
        except _RefusedError:
            return "refused"
        except _FloodedError:
            log.warning(
                "heals: the healer sent more than %d messages in a minute; reconnecting later",
                MAX_HEALER_MESSAGES_PER_MINUTE,
            )
            return "flooded"
        except Exception as err:  # noqa: BLE001 - any failure of the link means: reconnect
            if self._frames_flooded:
                log.warning(
                    "heals: the healer sent more than %d HTTP/2 frames in a minute; "
                    "reconnecting later",
                    MAX_HEALER_FRAMES_PER_MINUTE,
                )
                return "flooded"
            log.debug("heals: healer link: %s: %s", type(err).__name__, quoted(err))
        finally:
            # Dropped, not closed: a close waits to write what the transport
            # still holds (say, answers to PINGs of a healer that stopped
            # reading), and keeps it in memory meanwhile. Also one grpclib
            # already closed (on GOAWAY, or a protocol error): that close
            # waits the same way.
            _abort(self._transports)
            channel.close()
        # Stable once up max_backoff: a healer that ends sessions sooner can't
        # make the probe reconnect more often than the longest backoff would.
        if reached == "ready" and self._clock() - welcomed < self.max_backoff:
            return "brief"  # backs off like a failure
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
        treatments: set[asyncio.Task[Any]] = set()
        unconfirmed = _Unconfirmed()
        leftover = _Leftover()
        # With a 1.4 healer every result of the session is kept until its ack
        # (_Results): one not sent, or not confirmed, is not lost.
        keeps = self._results.on
        with self._lock:
            self._live.add(welcome.session_id)
        if keeps:
            self._now = (out, treatments)
        tasks = [
            asyncio.create_task(self._send(call, out, unconfirmed)),
            asyncio.create_task(
                self._read(
                    call,
                    out,
                    treatments,
                    welcome.session_id,
                    unconfirmed=unconfirmed,
                    idle=IDLE_HEARTBEATS * _heartbeat_every(welcome),
                    leftover=leftover,
                )
            ),
            asyncio.create_task(self._tick(welcome, out)),
            asyncio.create_task(self._age_out(out, unconfirmed, leftover)),
        ]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                if err := task.exception():
                    raise err
        finally:
            with self._lock:
                self._live.discard(welcome.session_id)
            if self._now is not None and self._now[0] is out:
                self._now = None
            for task in (*tasks, *treatments):
                task.cancel()
            await asyncio.gather(*tasks, *treatments, return_exceptions=True)
            # With a 1.4 healer they are kept until acknowledged, and sent
            # again after the reconnect (or given up, and dealt with, by
            # _Results' bounds): nothing here is lost.
            lost = []
            if not keeps:
                # Results sent but not confirmed may not have been read:
                # logged, not rolled back (the healer may have them).
                for _, r in unconfirmed.results:
                    log.warning(
                        "heals: treatment result may not have reached the healer: "
                        "treatment %s step %d %s undo_ref %s",
                        quoted(r.treatment_id),
                        r.step_index,
                        pb.Outcome.Name(r.outcome),
                        r.undo_ref,
                    )
                # Results queued but never sent can't reach the healer now:
                # all handed on in one call, with those of treatments still
                # running (by the last to finish), so they are rolled back
                # newest first.
                while not out.empty():
                    msg = out.get_nowait()
                    if msg.WhichOneof("body") == "treatment_result":
                        lost.append(msg.treatment_result)
            if left := leftover.close(lost):
                self._lost_soon(left)

    async def _age_out(
        self,
        out: asyncio.Queue[pb.ProbeMessage],
        unconfirmed: _Unconfirmed,
        leftover: _Leftover,
    ) -> None:
        """Returns, which ends the session, once it is MAX_SESSION_AGE old (less
        jitter) and none of its steps runs, none of its results is queued and
        every result it sent is confirmed, or at the latest session_age_grace
        later whatever is in flight: the reconnect checks the healer's
        certificate again."""
        age = self.max_session_age * (1 - random.uniform(0, 0.1))  # noqa: S311 - jitter
        await asyncio.sleep(age)
        give_up = time.monotonic() + self.session_age_grace
        while leftover.running() or _results_queued(out) or unconfirmed.results:
            if time.monotonic() >= give_up:
                log.warning(
                    "heals: session is past its age and its grace with work in flight; ending it"
                )
                return
            await asyncio.sleep(min(self.flush_every, 1.0))
        log.info("heals: session is %.3gs old; reconnecting to check the healer again", age)

    async def _send(
        self,
        call: _Call,
        out: asyncio.Queue[pb.ProbeMessage],
        unconfirmed: _Unconfirmed | None = None,
    ) -> None:
        while True:
            msg = await out.get()
            try:
                async with asyncio.timeout(SEND_TIMEOUT):
                    await call.send_message(msg)
                if unconfirmed is not None:
                    unconfirmed.sent(msg)
                if msg.WhichOneof("body") == "treatment_result":
                    self._results.sent(msg.treatment_result)
            except BaseException:
                if msg.WhichOneof("body") == "treatment_result" and not self._results.holds(
                    msg.treatment_result
                ):
                    r = msg.treatment_result
                    log.warning(
                        "heals: treatment result may not have reached the healer: "
                        "treatment %s step %d %s undo_ref %s",
                        quoted(r.treatment_id),
                        r.step_index,
                        pb.Outcome.Name(r.outcome),
                        r.undo_ref,
                    )
                raise

    async def _read(
        self,
        call: _Call,
        out: asyncio.Queue[pb.ProbeMessage],
        treatments: set[asyncio.Task[Any]],
        session: str,
        *,
        unconfirmed: _Unconfirmed | None = None,
        idle: float | None = None,
        leftover: _Leftover | None = None,
    ) -> None:
        """Reads until the stream ends; a healer silent for idle seconds (no
        message of any kind) ends the session, so a dead peer is noticed, and
        so does one that sends more than MAX_HEALER_MESSAGES_PER_MINUTE
        (_FloodedError), counted on the link across sessions (_counted)."""
        while True:
            try:
                async with asyncio.timeout(idle):
                    msg = await call.recv_message()
            except TimeoutError:
                why = f"nothing from the healer in {idle:.0f}s"
                raise ConnectionError(why) from None
            if msg is None:
                return
            kind = msg.WhichOneof("body")
            # An ack that answers a batch the probe sent is not counted (see
            # MAX_HEALER_MESSAGES_PER_MINUTE): a flood of signals must not
            # end an honest healer's session.
            # So is one that answers a result kept (1.4): each is answered once.
            answered = (kind == "batch_ack" and self._ack(msg.batch_ack)) or (
                kind == "result_ack" and self._results.ack(msg.result_ack)
            )
            if not answered and not self._counted(messages=1):
                raise _FloodedError
            if kind == "heartbeat" and unconfirmed is not None:
                unconfirmed.answered()
            elif kind == "treatment":
                envelope = msg.treatment.envelope
                if not self._admit_in_flight():
                    with self._lock:
                        self._refused += 1
                        n = self._refused
                    if n == 1 or n % 100 == 0:
                        log.warning(
                            "heals: %d treatments in flight; refused (%d so far)",
                            self.max_in_flight,
                            n,
                        )
                    busy = rejected(envelope, None, adm.Reason.RATE_LIMITED)
                    await self._put_result(out, busy, session)
                    continue
                try:
                    self._start_treatment(envelope, session, out, treatments, leftover)
                except Exception as err:  # noqa: BLE001 - at the thread limit: nothing ran
                    self._release()
                    log.warning("heals: treatment refused: %s", quoted(err))
                    busy = rejected(envelope, None, adm.Reason.RATE_LIMITED)
                    await self._put_result(out, busy, session)

    async def _tick(self, welcome: pb.Welcome, out: asyncio.Queue[pb.ProbeMessage]) -> None:
        """Pending batches again, then a flush every flush_every and, on its
        own clock, a heartbeat every heartbeat_seconds: a flush or a resend
        that takes long (a slow healer) doesn't hold the heartbeats back.
        Kept results (1.4) go again first of all, before any batch."""
        await self._resend_results(out)
        await self._resend_pending(out)
        await asyncio.gather(
            self._flushes(out, welcome.max_batch_size or 500),
            self._beats(out, _heartbeat_every(welcome)),
        )

    async def _flushes(self, out: asyncio.Queue[pb.ProbeMessage], max_batch: int) -> None:
        while True:
            await asyncio.sleep(self.flush_every)
            await self._send_released(out)
            await self._flush(out, max_batch)

    async def _beats(self, out: asyncio.Queue[pb.ProbeMessage], every: float) -> None:
        """A heartbeat every `every` seconds, then the retries asked for."""
        next_beat = time.monotonic() + every
        while True:
            await asyncio.sleep(max(0.0, next_beat - time.monotonic()))
            next_beat = time.monotonic() + every
            await out.put(pb.ProbeMessage(heartbeat=pb.Heartbeat(at=_now())))
            await self._resend_retries(out)

    def _counted(self, *, messages: int = 0, frames: int = 0) -> bool:
        """Counts what the healer sent in this minute's window (fixed windows
        on the monotonic clock, kept on the link, so a healer can't reset its
        budget by ending the session): False once either budget is spent."""
        now = self._clock()
        if now - self._window >= 60:
            self._window, self._heard, self._frames = now, 0, 0
        self._heard += messages
        self._frames += frames
        return (
            self._heard <= MAX_HEALER_MESSAGES_PER_MINUTE
            and self._frames <= MAX_HEALER_FRAMES_PER_MINUTE
        )

    def _frames_allowed(self, frames: int) -> bool:
        """bound_frames' check: False (and the session marked flooded) once
        the healer has sent too many frames this minute."""
        if self._counted(frames=frames):
            return True
        self._frames_flooded = True
        return False

    def _admit_in_flight(self) -> bool:
        with self._lock:
            if self._in_flight >= self.max_in_flight:
                return False
            self._in_flight += 1
            return True

    def _release(self) -> None:
        with self._lock:
            self._in_flight -= 1

    def _start_treatment(
        self,
        envelope: pb.SignedEnvelope,
        session: str,
        out: asyncio.Queue[pb.ProbeMessage],
        treatments: set[asyncio.Task[Any]],
        leftover: _Leftover | None = None,
    ) -> None:
        """Starts one treatment, which arrived on `session` (Welcome's), in a
        thread of its own. The thread holds the in-flight slot until the
        result is in the outbound queue, or handed on as undelivered: a
        cancelled session can't leak it, and results waiting to go out stay
        bounded. A result that didn't go out is handed on with the rest the
        session left over (see _Leftover), unless it is kept for the healer
        to acknowledge (1.4; see _Results). Raises when the thread can't be
        started."""
        loop = asyncio.get_running_loop()
        left_over = leftover
        if left_over is None:  # on its own: its result is handed on alone
            left_over = _Leftover()
            left_over.close([])

        def work() -> None:
            try:
                try:
                    result = self._treat_one(envelope, session)
                except Exception as err:  # noqa: BLE001 - reported, never raised
                    log.warning("heals: treatment failed: %s", quoted(err))
                    result = rejected(envelope, None, adm.Reason.INVALID_PARAMS)
                result.session_id = session
                kept = self._keep_result(result)
                delivered = self._hand_over(
                    loop, self._deliver(result, session, out, treatments, kept=kept)
                )
                if left := left_over.finish(None if delivered or kept else result):
                    self._lost(left)
            finally:
                self._release()

        left_over.start()
        try:
            threading.Thread(target=work, daemon=True, name="heals-treatment").start()
        except BaseException:
            left_over.finish(None)
            raise

    async def _deliver(
        self,
        result: pb.TreatmentResult,
        session: str,
        out: asyncio.Queue[pb.ProbeMessage],
        treatments: set[asyncio.Task[Any]],
        *,
        kept: bool = False,
    ) -> bool:
        """Puts a result in its session's outbound queue: False when that
        session has ended (or ends while it waits). A kept one (1.4) whose
        session has ended goes in the queue of the session up now, if any."""
        if not self._is_live(session):
            if not kept or self._now is None:
                return False
            out, treatments = self._now
        task = asyncio.current_task()
        if task is not None:
            treatments.add(task)
            task.add_done_callback(treatments.discard)
        await out.put(pb.ProbeMessage(treatment_result=result))
        return True

    @staticmethod
    def _hand_over(loop: asyncio.AbstractEventLoop, deliver: Coroutine[Any, Any, bool]) -> bool:
        """Runs deliver on the link's loop from a worker thread: whether the
        result was queued."""
        try:
            done = asyncio.run_coroutine_threadsafe(deliver, loop)
        except RuntimeError:  # the loop is gone: the link stopped
            deliver.close()
            return False
        while True:
            try:
                return done.result(timeout=1.0)
            except TimeoutError:
                if loop.is_closed():
                    return False
            except concurrent.futures.CancelledError, asyncio.CancelledError:
                return False

    async def _put_result(
        self, out: asyncio.Queue[pb.ProbeMessage], result: pb.TreatmentResult, session: str
    ) -> None:
        """Queues a result for a step that came on session, kept first when
        the healer acknowledges results (1.4)."""
        result.session_id = session
        self._keep_result(result)
        await out.put(pb.ProbeMessage(treatment_result=result))

    def _keep_result(self, result: pb.TreatmentResult) -> bool:
        """Keeps result until its ack, when the healer acknowledges results
        (1.4): whether it is kept."""
        kept, gone = self._results.keep(result)
        if gone:
            self._give_up_results(gone, "no ack for treatment result")
        return kept

    async def _resend_results(self, out: asyncio.Queue[pb.ProbeMessage]) -> None:
        """After Welcome: every kept result again, oldest first, unchanged."""
        again, gone = self._results.due()
        if gone:
            self._give_up_results(gone, "no ack for treatment result")
        for result in again:
            await out.put(pb.ProbeMessage(treatment_result=result))

    def _give_up_results(self, gone: list[_KeptResult], why: str) -> None:
        """Kept results given up: logged; those that never went out are
        handed on as undelivered (an applied step is rolled back here). Never
        under a lock."""
        never_sent = []
        for kept in gone:
            r = kept.result()
            log.warning(
                "heals: %s; given up: treatment %s step %d %s undo_ref %s",
                why,
                quoted(r.treatment_id),
                r.step_index,
                pb.Outcome.Name(r.outcome),
                r.undo_ref,
            )
            if not kept.sent:
                never_sent.append(r)
        if never_sent:
            self._lost_soon(never_sent)

    def _lost(self, results: list[pb.TreatmentResult]) -> None:
        """Results that never went out on their session: logged, and the
        applied steps handed on together, to be rolled back here."""
        applied = []
        for result in results:
            if result.outcome == pb.OUTCOME_REJECTED:
                log.debug("heals: refusal not delivered: its session ended")
                continue
            log.warning(
                "heals: treatment result not delivered: its session ended: "
                "treatment %s step %d %s undo_ref %s",
                quoted(result.treatment_id),
                result.step_index,
                pb.Outcome.Name(result.outcome),
                result.undo_ref,
            )
            if result.outcome == pb.OUTCOME_APPLIED or (
                result.outcome == pb.OUTCOME_FAILED and result.undo_ref
            ):
                applied.append(result)  # a FAILED one with a ref overran
        if applied and self._undelivered is not None:
            self._undelivered(applied)

    def _lost_soon(self, results: list[pb.TreatmentResult]) -> None:
        """_lost off the event loop, in one thread: a rollback may take its
        deadline."""
        if all(r.outcome != pb.OUTCOME_APPLIED and not r.undo_ref for r in results):
            self._lost(results)  # only logged: nothing to roll back
            return
        try:
            threading.Thread(
                target=self._lost, args=(results,), daemon=True, name="heals-undelivered"
            ).start()
        except Exception as err:  # noqa: BLE001 - at the thread limit: logged at least
            for result in results:
                log.warning(
                    "heals: treatment result not delivered: treatment %s undo_ref %s (%s)",
                    quoted(result.treatment_id),
                    result.undo_ref,
                    quoted(err),
                )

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
        """Sends at most the signals buffered when it starts, then returns:
        signals that keep coming can't keep it, and the heartbeats after it,
        going for good. While max_pending batches wait for an ack it sends
        none: the signals wait in the buffer, where a flood drops its own
        (enqueue), instead of pushing out the oldest pending batch, whatever
        incident it holds."""
        with self._lock:
            budget = len(self._buf)
        first = True
        while first or budget > 0:
            first = False
            with self._lock:
                if self._acks and len(self._pending) >= self.max_pending:
                    return
                batch, taken = self._take(max_batch, budget)
                dropped, self._dropped = self._dropped, 0
            budget -= taken
            if not batch and not dropped:
                return
            sb = pb.SignalBatch(signals=batch, dropped=dropped)
            try:
                pb.ProbeMessage(signals=sb).SerializeToString()
            except Exception:  # noqa: BLE001 - a batch that can't be encoded is dropped, never sent
                with self._lock:
                    self._dropped += len(batch) + dropped
                log.warning("heals: a batch of %d signals can't be encoded; dropped", len(batch))
                continue
            self._keep(sb)
            await out.put(pb.ProbeMessage(signals=sb))
            with self._lock:
                self._sent += len(batch)

    def _take(self, max_batch: int, limit: int | None = None) -> tuple[list[pb.Signal], int]:
        """The next batch, under the lock: at most max_batch signals and
        MAX_BATCH_BYTES as sent, framing included (each signal's tag and
        length, and _BATCH_FRAMING), from the first limit buffered (all by
        default), and how many it took off the buffer, decoded. A signal over
        MAX_SIGNAL_BYTES is dropped and counted."""
        batch: list[pb.Signal] = []
        size, taken = _BATCH_FRAMING, 0
        for encoded in self._buf:
            if len(batch) >= max_batch or (limit is not None and taken >= limit):
                break
            n = len(encoded)
            if n > MAX_SIGNAL_BYTES:
                self._dropped += 1
                taken += 1
                continue
            framed = 1 + _varint_size(n) + n  # the field's tag and length too
            if batch and size + framed > MAX_BATCH_BYTES:
                break
            batch.append(pb.Signal.FromString(encoded))
            size += framed
            taken += 1
        for fp, src in zip(self._fps[:taken], self._srcs[:taken], strict=True):
            self._forget(fp, src)
        del self._buf[:taken], self._fps[:taken], self._srcs[:taken]
        return batch, taken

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
            self._pending[sb.batch_id] = _Kept(sb.SerializeToString(), len(sb.signals), sb.dropped)
            self._sends[sb.batch_id] = 1
            self._asked.add(sb.batch_id)
            if len(self._pending) > self.max_pending:
                self._give_up(min(self._pending), "no ack for batch")
        self._warn_given_up()

    def _give_up(self, batch_id: int, why: str) -> None:
        """Drops a pending batch and counts its signals. Under the lock, so
        the warning only waits in _given_up: a logging handler may report a
        signal, and enqueue takes the same lock (see _warn_given_up)."""
        gone = self._pending.pop(batch_id)
        self._release_held(batch_id)
        self._resend.discard(batch_id)
        self._sends.pop(batch_id, None)
        self._asked.discard(batch_id)
        self._dropped += gone.signals + gone.dropped
        self._given_up.append((why, batch_id, gone.signals))

    def _warn_given_up(self) -> None:
        """Logs the batches given up so far. Never under the lock."""
        with self._lock:
            gone, self._given_up = self._given_up, []
        for why, batch_id, n in gone:
            log.warning("heals: %s %d; %d signals dropped", why, batch_id, n)

    def _again(self, ids: list[int]) -> list[int]:
        """The pending batches of ids to send once more, each counted; one
        already sent MAX_BATCH_SENDS times is given up instead. Under the
        lock."""
        again = []
        for i in ids:
            if self._sends.get(i, 0) >= MAX_BATCH_SENDS:
                self._give_up(i, f"no ack after {MAX_BATCH_SENDS} sends for batch")
                continue
            self._sends[i] = self._sends.get(i, 0) + 1
            self._asked.add(i)
            again.append(i)
        return again

    async def _send_pending(self, out: asyncio.Queue[pb.ProbeMessage], ids: list[int]) -> None:
        """Sends the pending batches of ids, in order, each decoded just before
        it is queued, so the backlog is never decoded at once. One acknowledged
        or given up meanwhile is skipped."""
        for i in ids:
            with self._lock:
                kept = self._pending.get(i)
            if kept is not None:
                await out.put(pb.ProbeMessage(signals=kept.batch()))

    def _ack(self, ack: pb.BatchAck) -> bool:
        """Takes a BatchAck: whether it answers a send of a pending batch,
        the first ack since that send. The probe's sends bound how many such
        acks come, so they are not counted as the healer's messages."""
        with self._lock:
            if ack.batch_id not in self._pending:
                return False
            answered = ack.batch_id in self._asked
            self._asked.discard(ack.batch_id)
            if ack.retry:
                self._resend.add(ack.batch_id)
                return answered
            del self._pending[ack.batch_id]
            self._release_held(ack.batch_id)
            self._resend.discard(ack.batch_id)
            self._sends.pop(ack.batch_id, None)
            return answered

    def _release_held(self, batch_id: int) -> None:
        """batch_id is acknowledged or given up: if it is the oldest sent alone
        after a reconnect, the batches held behind it go at the next flush.
        Under the lock."""
        if self._held is not None and self._held[0] == batch_id:
            self._released, self._held = self._held[1], None

    async def _resend_pending(self, out: asyncio.Queue[pb.ProbeMessage]) -> None:
        """After Welcome: the pending batches again. A healer that no longer
        acknowledges gets them all once, without ids.

        Only the oldest goes at once; the rest are held back until the healer
        acknowledges it (then each goes at the next flush; see _release_held). A
        healer that ends the stream on a batch it can't take does so on the
        oldest it hasn't acknowledged: so a reconnect costs it one batch, not
        the whole backlog, and every send counts towards MAX_BATCH_SENDS
        without giving up batches it never read. One given up moves the turn
        on to the next."""
        unacked: list[_Kept] = []
        with self._lock:
            self._held, self._released = None, []
            if self._acks:
                ids = sorted(self._pending)
                while ids and not self._again(ids[:1]):
                    ids.pop(0)  # sent MAX_BATCH_SENDS times: given up
                if ids:
                    self._held = (ids[0], ids[1:])
                ids = ids[:1]
            else:
                ids = []
                unacked = [self._pending[i] for i in sorted(self._pending)]
                self._pending.clear()
                self._sends.clear()
                self._asked.clear()
            self._resend.clear()
        self._warn_given_up()
        await self._send_pending(out, ids)
        for kept in unacked:
            b = kept.batch()
            b.ClearField("batch_id")
            await out.put(pb.ProbeMessage(signals=b))

    async def _send_released(self, out: asyncio.Queue[pb.ProbeMessage]) -> None:
        """The batches held back after a reconnect, once the oldest was
        acknowledged: each counted as one more send."""
        with self._lock:
            ids = self._again([i for i in self._released if i in self._pending])
            self._released = []
        self._warn_given_up()
        await self._send_pending(out, ids)

    async def _resend_retries(self, out: asyncio.Queue[pb.ProbeMessage]) -> None:
        with self._lock:
            ids = self._again([i for i in sorted(self._resend) if i in self._pending])
            self._resend.clear()
        self._warn_given_up()
        await self._send_pending(out, ids)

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


#: Room kept in a batch for its own fields (dropped, batch_id) and the
#: ProbeMessage around it: each a tag, a length or a varint of at most 10 bytes.
_BATCH_FRAMING = 32


def _varint_size(n: int) -> int:
    """How many bytes n takes as a protobuf varint."""
    return max(1, (n.bit_length() + 6) // 7)


def _encode(signal: pb.Signal) -> bytes | None:
    """The signal encoded; None when it is over MAX_SIGNAL_BYTES or can't be
    encoded. It is checked as it is sent, inside a batch inside a message:
    data that nests just within protobuf's depth limit on its own is past it
    there."""
    try:
        pb.ProbeMessage(signals=pb.SignalBatch(signals=[signal])).SerializeToString()
        encoded = signal.SerializeToString()
    except Exception:  # noqa: BLE001 - an unencodable signal is dropped, never sent
        return None
    return encoded if len(encoded) <= MAX_SIGNAL_BYTES else None


@dataclass(frozen=True)
class _Kept:
    """A pending batch, encoded, with what giving it up reports."""

    encoded: bytes
    signals: int
    dropped: int

    def batch(self) -> pb.SignalBatch:
        return pb.SignalBatch.FromString(self.encoded)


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


class _FrameCounter:
    """Counts the HTTP/2 frames in a byte stream read in pieces: each has a
    9-byte header whose first 3 bytes are the length of the payload that
    follows, then its type and flags. Also notes, from their headers, the
    SETTINGS frames (ACKs aside) and the most settings one carried."""

    def __init__(self) -> None:
        self._head = b""  # a header's bytes read so far
        self._skip = 0  # payload bytes of the last frame still to come
        self.settings = 0  # SETTINGS frames, ACKs aside
        self.most_settings = 0  # the most settings (6 bytes each) one carried

    def count(self, data: bytes) -> int:
        """How many frames start in data."""
        n, i = 0, 0
        while True:
            step = min(self._skip, len(data) - i)
            i, self._skip = i + step, self._skip - step
            if self._skip:
                return n
            need = 9 - len(self._head)
            self._head += data[i : i + need]
            i += need
            if len(self._head) < 9:
                return n
            self._skip = int.from_bytes(self._head[:3], "big")
            if self._head[3] == 0x4 and not self._head[4] & 0x1:  # SETTINGS, not ACK
                self.settings += 1
                self.most_settings = max(self.most_settings, -(-self._skip // 6))
            self._head = b""
            n += 1


def bound_frames(connection: Connection, allowed: Callable[[int], bool]) -> None:
    """Counts the HTTP/2 frames the healer sends on connection: each
    read from the socket is counted, by the frame headers in it or the
    events h2 makes of it if more, and allowed is told how many; once it
    says no, the connection is dropped before they are processed (as it
    is, before h2 keeps them, on more SETTINGS frames or settings than a
    healer sends: MAX_HEALER_SETTINGS_FRAMES, MAX_HEALER_SETTINGS_PER_FRAME,
    counted on the connection). Messages
    are counted only once whole, so without this one message cut into
    thousands of one-byte DATA frames, or a stream of PINGs, would cost the
    service a frame parse each and count for nothing; frames are counted by
    their headers, not only by events, since h2 makes none of some (an
    ALTSVC, a RST_STREAM on a stream never opened)."""
    # grpclib has no public hook for this either.
    feed = connection.feed
    frames = _FrameCounter()

    def counted_feed(data: bytes) -> list[Any]:
        # Every read counts as at least one frame: one that only continues a
        # frame's payload is parsed too (h2 reads the buffered header again),
        # so a frame sent in one-byte pieces can't cost a parse per piece
        # uncounted.
        n = max(frames.count(data), 1)
        if (
            frames.settings > MAX_HEALER_SETTINGS_FRAMES
            or frames.most_settings > MAX_HEALER_SETTINGS_PER_FRAME
            or not allowed(n)
        ):
            connection._transport.abort()
            return []
        events = feed(data)
        # Events past the frames count too (counted once h2 made them).
        if len(events) > n and not allowed(len(events) - n):
            connection._transport.abort()
            return []
        return events

    connection.feed = counted_feed  # type: ignore[method-assign]


def _abort(transports: list[asyncio.Transport]) -> None:
    """Drops the connections at once, unsent data and all, also ones already
    closed (a close keeps what it hasn't written until it has)."""
    for transport in transports:
        transport.abort()


def _results_queued(out: asyncio.Queue[pb.ProbeMessage]) -> bool:
    """Whether a treatment result waits in out (an _Outbound keeps them
    apart, ahead of everything else)."""
    if isinstance(out, _Outbound):
        return any(m.WhichOneof("body") == "treatment_result" for m in out._first)
    return any(m.WhichOneof("body") == "treatment_result" for m in out._queue)  # type: ignore[attr-defined]


def _heartbeat_every(welcome: pb.Welcome) -> float:
    """The heartbeat interval Welcome asks for, within 1 and
    MAX_HEARTBEAT_SECONDS seconds."""
    return float(min(max(welcome.heartbeat_seconds, 1), MAX_HEARTBEAT_SECONDS))


def _acknowledges(version: str) -> bool:
    """A healer that announces a compatible version in Welcome acknowledges
    batches (1.2+; 1.1 healers leave it empty)."""
    major = PROTOCOL_VERSION.split(".", 1)[0]
    return bool(version) and version.startswith(major + ".")


def _keeps_results(version: str) -> bool:
    """A healer that announces 1.4 or later (of our major version) in Welcome
    acknowledges results, so they are kept until it does."""
    major = PROTOCOL_VERSION.split(".", 1)[0]
    parts = version.split(".")
    if len(parts) < 2 or parts[0] != major or not parts[1].isdigit():
        return False
    return int(parts[1]) >= 4


def _now() -> Timestamp:
    ts = Timestamp()
    ts.FromDatetime(datetime.now(UTC))
    return ts
