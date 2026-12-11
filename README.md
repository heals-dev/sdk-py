# heals Python SDK

The heals probe for Python services. Register the remedies your service
allows, report what goes wrong, and the healer can run those remedies for you:
signed by the healer, checked here first.

```python
import heals

probe = heals.Probe(
    heals.Config(
        patient="payments",
        healer="healer.internal:7443",
        credentials=heals.client_tls("probe.crt", "probe.key", "ca.crt"),
        healer_keys=["/etc/heals/healer.pub.json"],
    )
)

probe.remedy(
    heals.Remedy(
        name="quarantine_message",
        level=2,
        reversibility=heals.Reversibility.REVERSIBLE,
        description="Move the payment at the head of the queue to the dead-letter list.",
        apply=lambda params: queue.quarantine_head(),
        rollback=lambda message: queue.restore(message),
    )
)

probe.start()

# Report what goes wrong; repeats of the same kind, source and subject
# become one incident.
probe.crash("consumer", "payments", err)
probe.signal("vital", "consumer", "queue", severity="warning", data={"depth": 120})
```

Install (not published yet; the name `heals` is reserved for it):

```sh
uv add heals        # or: pip install heals
```

Python 3.13 or later. Dependencies: grpcio, protobuf, cryptography.

## What the probe does

- **Dials out.** The service opens no port. Mutual TLS with `client_tls`;
  without credentials the link is plaintext, which the healer accepts only on
  loopback.
- **Signals are delivered.** Batches carry ids and are kept until the healer
  acknowledges them (protocol 1.2), then sent again after a reconnect. At most
  64 batches wait; past that the oldest is given up and reported as dropped.
- **Treatments are checked here first**, in the order every heals probe uses:
  a valid signature from a pinned healer key (ML-DSA-87 or ECDSA P-384;
  Ed25519 only if you add it to `allowed_algorithms`), this patient, not
  expired (30 s of clock skew allowed), not replayed, a registered remedy, the
  kill switch off (`probe.set_kill_switch`), within the rate limit (6 a minute),
  and the remedy's own `validate`.
- **A remedy runs with a deadline** (10 s by default) in a worker thread. A
  remedy that raises or overruns is reported to the healer as failed; it never
  takes the service down. Undo data stays here; the healer only holds an opaque
  reference, which works once.
- **Params arrive as JSON:** string keys, strings, booleans, numbers as `float`.
- Remedies may be plain functions or coroutine functions.

Without `healer_keys` the probe reports signals but runs nothing.

## Known limits

- **TLS key exchange.** grpcio brings its own TLS library (BoringSSL), whose
  key-exchange groups can't be configured from Python and don't include the
  hybrid P-384 + ML-KEM-1024 group heals prefers. Against the heals healer,
  which offers only that hybrid group and P-384, the link is expected to
  negotiate TLS 1.3 with P-384 (classical). Signatures on treatments are still
  ML-DSA-87.
- **An overrunning remedy keeps its thread.** Python can't stop a running
  thread; the probe reports the remedy as failed at its deadline and moves on,
  but the thread runs until the remedy returns. Four remedies can run at once.
- **Pending batches live in memory**, so a restart of the service loses those
  not yet acknowledged.

## Example

`examples/payments` is a small standard-library service whose consumer fails
on a poison payment (`FAULT=queue_stuck`); it reports each failure and
registers `quarantine_message`. Its README shows how to run it against a dev
healer and the runbook the healer needs.

## In this repository

| Path | What |
|---|---|
| `src/heals/__init__.py` | The public API: `Probe`, `Config`, `Remedy`, `Signal`, the enums, `client_tls` |
| `src/heals/_admission.py` | The admission checks and the healer key files |
| `src/heals/_link.py` | The probe link: Hello, batches and acknowledgements, heartbeats, reconnects |
| `src/heals/_treat.py` | Treatments: admission, then the remedy with a deadline |
| `src/heals/_pb/` | Code generated from `proto/` by `gen.sh` (committed) |
| `proto/` | A copy of the heals protocol definition |
| `tests/testdata/vectors.json` | The shared conformance vectors every heals probe must pass |
| `examples/payments` | The example service |

The protocol is defined in heals-dev/app (`protocol/`); `tools/sync-sdks.sh`
there copies the definition and the vectors into each SDK repository.

## Development

```sh
uv sync --all-groups
tools/ci.sh          # format, lint, strict types, tests (90% coverage floor), pip-audit
./gen.sh             # after the protocol changes
```

Toolchain: Python 3.15.3 (`.python-version`, `.tool-versions`), uv.
