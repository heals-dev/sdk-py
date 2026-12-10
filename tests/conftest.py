"""A fake healer over real gRPC, and signing helpers."""

from __future__ import annotations

import base64
import json
import queue
import secrets
import threading
import time
from collections.abc import Callable, Iterator
from concurrent import futures
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import grpc
import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa
from google.protobuf.struct_pb2 import Struct
from google.protobuf.timestamp_pb2 import Timestamp

from heals._pb import probe_pb2 as pb
from heals._pb import probe_pb2_grpc as pb_grpc


def wait_until(fn: Callable[[], Any], timeout: float = 5.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(0.02)
    pytest.fail("condition not met in time")


class FakeHealer(pb_grpc.ProbeLinkServicer):
    """mode: "ack" acknowledges batches, "silent" doesn't, "refuse" refuses Hello,
    "old" welcomes like a 1.1 healer (no acks), "retry" asks once for a retry."""

    def __init__(self, mode: str = "ack") -> None:
        self.mode = mode
        self.got: queue.Queue[pb.ProbeMessage] = queue.Queue()
        self.results: queue.Queue[pb.TreatmentResult] = queue.Queue()
        self._out: queue.Queue[pb.HealerMessage | None] | None = None
        self._retried = False

    def Connect(self, request_iterator, context):  # noqa: N802 - gRPC method name
        out: queue.Queue[pb.HealerMessage | None] = queue.Queue()
        self._out = out

        def read() -> None:
            try:
                for msg in request_iterator:
                    self._on(msg, out)
            except grpc.RpcError:
                pass
            out.put(None)

        threading.Thread(target=read, daemon=True).start()
        while True:
            msg = out.get()
            if msg is None:
                return
            yield msg

    def _on(self, msg: pb.ProbeMessage, out: queue.Queue[pb.HealerMessage | None]) -> None:
        self.got.put(msg)
        kind = msg.WhichOneof("body")
        if kind == "hello":
            if self.mode == "refuse":
                out.put(pb.HealerMessage(refusal=pb.Refusal(reason="nope", detail="test")))
                out.put(None)
                return
            version = "" if self.mode == "old" else "1.2"
            welcome = pb.Welcome(
                session_id="s-1", max_batch_size=1, heartbeat_seconds=1, protocol_version=version
            )
            out.put(pb.HealerMessage(welcome=welcome))
        elif kind == "signals" and self.mode in ("ack", "retry"):
            retry = self.mode == "retry" and not self._retried
            self._retried = self._retried or retry
            ack = pb.BatchAck(batch_id=msg.signals.batch_id, retry=retry)
            out.put(pb.HealerMessage(batch_ack=ack))
        elif kind == "treatment_result":
            self.results.put(msg.treatment_result)

    def send(self, msg: pb.HealerMessage) -> None:
        wait_until(lambda: self._out is not None)
        assert self._out is not None
        self._out.put(msg)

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
    def __init__(self, healer: FakeHealer, port: int = 0) -> None:
        self.healer = healer
        self.server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
        pb_grpc.add_ProbeLinkServicer_to_server(healer, self.server)
        self.port = self.server.add_insecure_port(f"127.0.0.1:{port}")
        self.server.start()

    @property
    def addr(self) -> str:
        return f"127.0.0.1:{self.port}"

    def stop(self) -> None:
        self.server.stop(0).wait()


@pytest.fixture
def serve():
    servers: list[Server] = []

    def start(mode: str = "ack", port: int = 0) -> Server:
        s = Server(FakeHealer(mode), port)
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
        issued.FromDatetime(now)
        expires.FromDatetime(overrides.pop("expires", now + timedelta(seconds=60)))
        fields: dict[str, Any] = {
            "treatment_id": "t1",
            "step_index": 0,
            "patient": "payments",
            "action": pb.ACTION_APPLY,
            "remedy": "bump",
            "nonce": secrets.token_bytes(16),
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
