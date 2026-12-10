"""payments: a tiny service for the heals polyglot playground (standard library only).

Its FAULT environment variable makes it misbehave, so heals has something to heal:

    FAULT=queue_stuck  a poison message sits at the head of the payment queue; the
                       consumer fails on it every time it tries
    (unset)            consume payments normally

With HEALS_HEALER set, payments runs the heals Python SDK: the consumer reports
each failure as a crash signal, and the service registers one remedy,
quarantine_message, which moves the head of the queue to a dead-letter list.
It is reversible: the undo puts the message back. HEALS_HEALER_KEY pins the
healer's public key; without it the probe reports but runs nothing.

    GET /healthz   ok
    GET /status    queue depth, dead letters, processed count
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import heals

log = logging.getLogger("payments")


class PoisonMessageError(Exception):
    pass


class Queue:
    """The payment queue, and its dead-letter list."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.items: deque[dict[str, Any]] = deque()
        self.dead: list[dict[str, Any]] = []
        self.processed = 0

    def push(self, item: dict[str, Any]) -> None:
        with self.lock:
            self.items.append(item)

    def consume_one(self) -> None:
        with self.lock:
            if not self.items:
                return
            head = self.items[0]
            if head.get("poison"):
                msg = f"cannot decode payment {head['id']}"
                raise PoisonMessageError(msg)
            self.items.popleft()
            self.processed += 1

    def quarantine_head(self, _params: heals.Params) -> dict[str, Any] | None:
        with self.lock:
            if not self.items:
                return None
            head = self.items.popleft()
            self.dead.append(head)
            log.info("heals: quarantined %s", head["id"])
            return head

    def restore(self, item: dict[str, Any] | None) -> None:
        if item is None:
            return
        with self.lock:
            self.dead.remove(item)
            self.items.appendleft(item)
            log.info("heals: restored %s", item["id"])

    def status(self) -> dict[str, int]:
        with self.lock:
            return {"depth": len(self.items), "dead": len(self.dead), "processed": self.processed}


def traffic(q: Queue) -> None:
    n = 0
    while True:
        n += 1
        q.push({"id": f"pay_{n}", "amount": 10})
        time.sleep(0.5)


def consumer(q: Queue, probe: heals.Probe | None) -> None:
    while True:
        try:
            q.consume_one()
        except PoisonMessageError as err:
            log.warning("consumer: %s", err)
            if probe is not None:
                probe.crash("payments-consumer", "payments", err)
            time.sleep(0.5)
        time.sleep(0.05)


def start_probe(q: Queue) -> heals.Probe | None:
    addr = os.environ.get("HEALS_HEALER")
    if not addr:
        return None
    key = os.environ.get("HEALS_HEALER_KEY")
    probe = heals.Probe(
        heals.Config(patient="payments", healer=addr, healer_keys=[key] if key else [])
    )
    probe.remedy(
        heals.Remedy(
            name="quarantine_message",
            level=2,
            description="Move the payment at the head of the queue to the dead-letter list.",
            apply=q.quarantine_head,
            rollback=q.restore,
        )
    )
    probe.start()
    return probe


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    q = Queue()
    if os.environ.get("FAULT") == "queue_stuck":
        q.push({"id": "poison_1", "amount": 0, "poison": True})
    probe = start_probe(q)
    threading.Thread(target=traffic, args=(q,), daemon=True).start()
    threading.Thread(target=consumer, args=(q, probe), daemon=True).start()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/healthz":
                body = b"ok\n"
            elif self.path == "/status":
                body = json.dumps(q.status()).encode() + b"\n"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            return

    port = int(os.environ.get("PORT", "18081"))
    log.info("payments on :%d, fault=%r", port, os.environ.get("FAULT", ""))
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
