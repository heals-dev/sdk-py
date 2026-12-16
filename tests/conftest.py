"""A fake healer over real gRPC (grpclib), and signing helpers."""

from __future__ import annotations

import asyncio
import base64
import json
import queue
import secrets
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa
from google.protobuf.struct_pb2 import Struct
from google.protobuf.timestamp_pb2 import Timestamp
from grpclib.server import Server as GrpcServer

from heals._pb import probe_pb2 as pb
from heals._pb.probe_grpc import ProbeLinkBase


def wait_until(fn: Callable[[], Any], timeout: float = 5.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(0.02)
    pytest.fail("condition not met in time")


class FakeHealer(ProbeLinkBase):
    """mode: "ack" acknowledges batches, "silent" doesn't, "refuse" refuses Hello,
        "old" welcomes like a 1.1 healer (no acks), "retry" asks once for a retry,
        "foreign" welcomes with a session id for another connection, "mute" never
        answers Hello, "huge" sends a message over the probe's receive limit,
    "large" one of 100 KiB, under the old 4 MiB limit but over the 64 KiB one,
    "deaf" welcomes and then never sends anything (not even heartbeats).
    Every other mode answers each heartbeat, as the healer does.

    version is what Welcome announces (but "old" announces nothing); from 1.4
    every result is acknowledged (ResultAck) while ack_results is set."""

    def __init__(self, mode: str = "ack", version: str = "1.3") -> None:
        self.mode = mode
        self.version = version
        self.ack_results = True
        self.got: queue.Queue[pb.ProbeMessage] = queue.Queue()
        self.results: queue.Queue[pb.TreatmentResult] = queue.Queue()
        self._out: asyncio.Queue[pb.HealerMessage | None] | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._retried = False
        #: What "refuse" mode answers Hello with.
        self.refusal = pb.Refusal(reason="nope", detail="test")
        #: The session id of the last Welcome: the hex of the probe's nonce, ".", "s-1".
        self.session = ""

    async def Connect(self, stream) -> None:  # noqa: N802 - gRPC method name
        out: asyncio.Queue[pb.HealerMessage | None] = asyncio.Queue()
        self._loop, self._out = asyncio.get_running_loop(), out

        async def read() -> None:
            async for msg in stream:
                self._on(msg, out)
            out.put_nowait(None)

        reader = asyncio.create_task(read())
        try:
            while (msg := await out.get()) is not None:
                await stream.send_message(msg)
        finally:
            reader.cancel()

    def _on(self, msg: pb.ProbeMessage, out: asyncio.Queue[pb.HealerMessage | None]) -> None:
        self.got.put(msg)
        kind = msg.WhichOneof("body")
        if kind == "hello":
            if self.mode == "refuse":
                out.put_nowait(pb.HealerMessage(refusal=self.refusal))
                out.put_nowait(None)
                return
            if self.mode == "mute":
                return
            version = "" if self.mode == "old" else self.version
            self.session = msg.hello.probe_nonce.hex() + ".s-1"
            if self.mode == "foreign":
                self.session = "00" * 16 + ".stolen"
            welcome = pb.Welcome(
                session_id=self.session,
                max_batch_size=1,
                heartbeat_seconds=1,
                protocol_version=version,
            )
            out.put_nowait(pb.HealerMessage(welcome=welcome))
            if self.mode in ("huge", "large"):
                size = (4 << 20) if self.mode == "huge" else (100 << 10)
                big = pb.Query(query_id="q", name="x" * size)
                out.put_nowait(pb.HealerMessage(query=big))
        elif kind == "signals" and self.mode in ("ack", "retry"):
            retry = self.mode == "retry" and not self._retried
            self._retried = self._retried or retry
            ack = pb.BatchAck(batch_id=msg.signals.batch_id, retry=retry)
            out.put_nowait(pb.HealerMessage(batch_ack=ack))
        elif kind == "treatment_result":
            self.results.put(msg.treatment_result)
            if self.version >= "1.4" and self.mode != "old" and self.ack_results:
                r = msg.treatment_result
                ack = pb.ResultAck(treatment_id=r.treatment_id, step_index=r.step_index)
                out.put_nowait(pb.HealerMessage(result_ack=ack))
        elif kind == "heartbeat" and self.mode != "deaf":
            out.put_nowait(pb.HealerMessage(heartbeat=pb.Heartbeat(at=msg.heartbeat.at)))

    def send(self, msg: pb.HealerMessage) -> None:
        wait_until(lambda: self._out is not None)
        assert self._loop is not None
        assert self._out is not None
        self._loop.call_soon_threadsafe(self._out.put_nowait, msg)

    def next(self, kind: str, timeout: float = 5.0) -> pb.ProbeMessage:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                msg = self.got.get(timeout=0.1)
            except queue.Empty:
                continue
            if msg.WhichOneof("body") == kind:
                return msg
        pytest.fail(f"no {kind} message")


class Server:
    """A grpclib server on its own event loop, in a thread of its own."""

    def __init__(
        self, healer: FakeHealer, port: int = 0, tls: ssl.SSLContext | None = None
    ) -> None:
        self.healer = healer
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        self.server: GrpcServer | None = None
        self.stopped = False
        self.port = self._call(self._start(port, tls))

    def _call(self, coro: Any) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout=5)

    async def _start(self, port: int, tls: ssl.SSLContext | None) -> int:
        self.server = GrpcServer([self.healer])
        await self.server.start("127.0.0.1", port, ssl=tls)
        return self.server._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

    async def _stop(self) -> None:
        assert self.server is not None
        self.server.close()
        # asyncio's wait_closed waits for every connection: drop the probe's.
        self.server._server.close_clients()  # type: ignore[union-attr]
        await self.server.wait_closed()

    @property
    def addr(self) -> str:
        return f"127.0.0.1:{self.port}"

    def stop(self) -> None:
        if self.stopped:
            return
        self.stopped = True
        self._call(self._stop())
        self.loop.call_soon_threadsafe(self.loop.stop)


@pytest.fixture
def serve():
    servers: list[Server] = []

    def start(
        mode: str = "ack", port: int = 0, tls: ssl.SSLContext | None = None, version: str = "1.3"
    ) -> Server:
        s = Server(FakeHealer(mode, version), port, tls)
        servers.append(s)
        return s

    yield start
    for s in servers:
        s.stop()


class Signer:
    """The healer's side: an ML-DSA-87 key, its pinned key file, signed steps."""

    def __init__(self, tmp: Path, key_id: str = "healer-1") -> None:
        self.key = mldsa.MLDSA87PrivateKey.generate()
        self.key_id = key_id
        self.path = tmp / f"{key_id}.pub.json"
        public = base64.b64encode(self.key.public_key().public_bytes_raw()).decode()
        self.path.write_text(
            json.dumps({"key_id": key_id, "algorithm": "ml-dsa-87", "public": public})
        )

    def step(self, **overrides: Any) -> pb.TreatmentStep:
        now = datetime.now(UTC)
        params = Struct()
        params.update(overrides.pop("params", {}))
        issued, expires = Timestamp(), Timestamp()
        issued.FromDatetime(overrides.pop("issued", now))
        expires.FromDatetime(overrides.pop("expires", now + timedelta(seconds=60)))
        fields: dict[str, Any] = {
            "treatment_id": "t1",
            "step_index": 0,
            "patient": "payments",
            "action": pb.ACTION_APPLY,
            "remedy": "bump",
            "nonce": secrets.token_bytes(16),
            # The fake healer's Welcome names session "s-1" (protocol 1.3).
            "session_id": "s-1",
        }
        fields.update(overrides)
        return pb.TreatmentStep(params=params, issued_at=issued, expires_at=expires, **fields)

    def envelope(self, step: pb.TreatmentStep, key: Any = None) -> pb.SignedEnvelope:
        payload = step.SerializeToString()
        signature = (key or self.key).sign(payload)
        return pb.SignedEnvelope(
            payload=payload, key_id=self.key_id, signature=signature, algorithm="ml-dsa-87"
        )

    def sign(self, **overrides: Any) -> pb.SignedEnvelope:
        return self.envelope(self.step(**overrides))


@pytest.fixture
def signer(tmp_path: Path) -> Signer:
    return Signer(tmp_path)


def treatments_of(healer: FakeHealer) -> Iterator[pb.TreatmentResult]:
    while True:
        yield healer.results.get(timeout=5)
