<img src="assets/python-logo.svg" alt="Python" width="64" height="64">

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

Python 3.15 or later, built with OpenSSL 3.5 or later. Dependencies:
grpclib (gRPC over the standard `ssl` module), protobuf, cryptography.

## What the probe does

- **Dials out.** The service opens no port. The link is gRPC over HTTP/2
  (grpclib on asyncio, in the probe's own thread) with the standard `ssl`
  module.
- **TLS is CNSA 2.0.** `client_tls` gives mutual TLS 1.3 with
  AES-256-GCM, pinned to your CA, and offers only ML-KEM-1024 key exchange:
  the hybrid P-384 + ML-KEM-1024 group first, then pure ML-KEM-1024. It never
  falls back to a classical group: a healer that offers neither is refused,
  and a Python or OpenSSL that can't set these groups makes `client_tls` raise
  `HealsError` instead of building a weaker context. Set `server_name` when
  `healer` is an IP address.
- **The healer's identity is checked.** Its certificate must chain to your CA,
  match the host name, and carry the URI SAN `spiffe://heals.dev/healer`
  (`client_tls(..., healer_id=...)` names another), so no other certificate
  from the same CA can pose as the healer. Nothing is sent before that check.
  With `client_tls(..., crl_file=...)` a healer certificate its CA has
  revoked is refused too. The CRL (PEM or DER) is read at every handshake,
  so replacing the file takes effect at the next connection. A CRL that
  can't be read, isn't signed by the certificate's issuer, or is past its
  next update refuses the healer: it fails closed. The file may hold more
  CRLs (PEM blocks): each intermediate CA in the healer's chain whose
  issuer has a CRL there is checked against it, so an intermediate revoked
  by the CA above it is refused. The certificate (and
  CRL) is checked only at the handshake, so a session lasts at most an
  hour (less up to 10% jitter) and then reconnects: a revocation or an
  expiry reaches a session already open within the hour, however well its
  peer answers. The session ends at the first moment none of its steps
  runs and none of its results waits to go out or be confirmed, at the
  latest 10% of the age later whatever is in flight, and the reconnect
  doesn't back off.
- **Plaintext only on loopback.** Without `credentials` the healer must be a
  `127.0.0.0/8` or `::1` address, or a name whose every address is one of
  those (the probe then dials that address); anything else is refused when
  the `Probe` is built.
- **The session is this connection's.** Each Hello carries 16 fresh random
  bytes, and the probe drops a Welcome whose session id doesn't start with
  their hex: a step signed for one connection never runs on another, whoever
  answers as the healer. Connecting (TCP and TLS) and the Welcome each have a
  10 s deadline, a message from the healer may be at most 64 KiB (its
  treatment steps are a few KiB; the bound keeps what one unverified
  message makes the probe decode small), the healer may send at most 1000
  messages and 20 000 HTTP/2 frames a minute, counted across reconnects
  (past that the session ends and the probe reconnects after the longest
  backoff; frames are counted before they are parsed, and every read from
  the socket counts as at least one, so a frame sent in tiny pieces costs
  one per piece; the first ack after each send of a batch answers the
  probe's own send and isn't counted, so a flood of signals can't end an
  honest healer's session), at most 16 SETTINGS
  frames of at most 16 settings each on one connection (h2 keeps every
  setting id, so more would make each later frame cost more; past that the
  connection is dropped unparsed), a step refused before its signature is
  checked is named by reading only its ids off the wire (at most its
  first 32 fields), never its params,
  and one
  that can't be sent to the healer within 30 s (a healer that stops reading)
  ends the session, so the probe reconnects. Text from the healer (a refusal,
  a session id, a treatment id) is logged quoted and cut to 200 characters,
  so it can't forge log lines.
- **Signals are delivered.** Batches carry ids and are kept until the healer
  acknowledges them (protocol 1.2 and later; this SDK speaks 1.4), then sent again after a reconnect. At most
  64 batches wait; while that many do, no new batch is sent and signals wait
  in the buffer (where a flood drops its own repeats), so a flood can't push
  another incident's batch out. A batch sent 5 times without an ack is given
  up and reported as dropped, so one the healer can't take never blocks the
  link for good. After a reconnect the oldest pending
  batch goes alone and the rest follow once the healer acknowledges it, so
  the batches behind one the healer can't take are neither given up with it
  nor sent again on every reconnect; every send counts. The backoff between
  connections (0.5 s doubling to `max_backoff`, 30 s by default, with up to
  25% jitter) starts over only after a session that stayed up `max_backoff`
  after its Welcome, the same rule in every heals SDK: a healer that ends
  each session sooner gets reconnects at most once per `max_backoff`, not
  twice a second. Everything for the healer goes through one
  bounded queue to one sender, so a slow healer holds signals in the bounded
  buffer (`max_buffer`) rather than growing memory. When the buffer is
  full, the oldest signal of the fingerprint with the most buffered,
  within the kind and source with the most, is dropped and counted, so a
  flood of one signal (an error any client can trigger) pushes out its own
  repeats, not other incidents, and one whose subject varies (a client's
  input in it) only signals of its own kind and source. Keep a client's
  input out of the kind and source. Buffered signals and
  pending batches are kept encoded, so they hold at most `max_buffer` times
  64 KiB and `max_pending` times 1 MiB, however compact the data; batches
  wait to go out encoded too, and are decoded one at a time as they are sent. The healer answers
  every heartbeat, so a healer silent for three heartbeat intervals is taken
  as gone: the session ends and the link reconnects, instead of reporting
  ready while nothing arrives. The interval is the healer's, but at most
  60 s, so it can't switch that check off; and a session's connection is
  dropped, not closed, when it ends, also one the HTTP/2 library already
  closed (on GOAWAY, or a protocol error), so nothing waits in memory for a
  healer that stopped reading. Treatment results and heartbeats go out
  before signals, heartbeats on their own clock (not after a flush or a
  resend), and one flush sends at most the signals buffered when it
  started, so a flood of signals can't hold back results and heartbeats. A
  batch carries at most 1 MiB; a signal over 64 KiB encoded, or one that
  can't be encoded inside its batch, is dropped and counted as it is
  reported, so none is held while the healer is unreachable. Text is made
  valid UTF-8 (a lone surrogate becomes U+FFFD), NUL becomes U+FFFD, and text
  is bounded, so one bad string can't stop the link. Signal data may nest 16
  levels deep (the data object is level 1); deeper data, numbers out of a
  double's range and anything not JSON-like raise `HealsError`, the only
  error `signal()` and `report()` raise for bad data. A NaN or infinite
  float in the data is sent as the string "NaN", "Infinity" or "-Infinity"
  (their proto3 JSON spelling), so one such value can't spoil a batch.
- **Treatments are checked here first**, in the order every heals probe uses:
  a valid signature from a pinned healer key (ML-DSA-87 or ECDSA P-384;
  Ed25519 only if you add it to `allowed_algorithms`), this patient, not
  expired (30 s of clock skew allowed; a step issued more than 30 s in the
  future, valid for more than 300 s, or issued before this probe started is
  expired too), issued for this link's session and not replayed (every step
  names the session it was issued for; a restart or reconnect starts a new
  one, so a captured step can't run again, and a step still queued when its
  session ends is refused, never run; the nonces of steps run are kept by
  the monotonic clock, and a step that expires no later than one forgotten
  is a replay, so a wall clock stepped forward or back neither readmits a
  step nor locks treatments out once it is corrected), a registered remedy, the
  kill switch off (`probe.set_kill_switch`, which never waits for a running
  step, and is read again right before the remedy runs), within the rate limit (6 a minute), and the remedy's own `validate`,
  which runs within the same deadline as the remedy. A step refused by
  validation counts towards the rate limit too. Refusals are logged
  sampled (the first, then every 100th, with the count). After 10 steps in
  a minute refused for a bad signature, or with a valid one but for another
  patient, expired or replayed, further steps are refused `rate_limited`
  without checking their signature until the minute has passed.
- **Treatments in flight are bounded** (`max_treatments_in_flight`, 4 by
  default); a request beyond that is answered REJECTED `rate_limited` at once.
  A treatment keeps its slot until its result is queued for the healer, so
  results waiting to go out are bounded too, and a healer that stops reading
  stops the probe reading. Steps run one at a time. A treatment thread that
  can't be started is refused `rate_limited`; nothing ran.
- **A result that can't reach the healer is not lost silently.** The healer
  takes a step's result only on the session it sent the step on; if that
  session ends before the result goes out (while the step runs, or before
  the queued result is sent), the probe logs it with its undo_ref, and rolls
  an applied step back here when its remedy can be undone and the kill
  switch is off: the healer marks the step unknown and freezes the patient
  for a person to look at, and without the undo_ref it can't roll back
  itself. Several left behind by one session are rolled back newest first,
  so an older step's effect can't come back, and none is rolled back once
  a step from outside them (say, from the next session) has applied after
  it, or one started after it overran and may still complete, or the
  healer has rolled back another step since: its undo would overwrite that
  change. Nor is one older than a step left
  behind with it that couldn't be rolled back (forward only, or its
  rollback failed). A result whose send failed may have reached the healer: it is
  logged, not rolled back. So is a result that was sent but not yet
  confirmed when its session ended: a send is complete once the transport
  has it, not the healer, and the healer's answer to the next heartbeat is
  what confirms it. Results are not sent again after a reconnect.
- **A remedy runs with a deadline** (10 s by default) in a thread of its own. A
  remedy that raises or overruns is reported to the healer as failed; it never
  takes the service down. Its error text goes out valid UTF-8 and cut to 200
  characters; an error whose text can't be rendered is reported by its type
  name, and anything that goes wrong once a remedy has started is a failure,
  never a refusal. A remedy thread that can't be started fails the step, and
  a rollback that never started (no thread, four overrunning remedies still
  running, or its deadline passed first) keeps its undo. A remedy is never started once its deadline has
  passed, and a coroutine remedy is cancelled at its deadline (what it did
  before may stay, so it counts as a change: no older step is rolled back
  here over it). Undo data
  stays here; the healer only holds an opaque reference, which is used up
  when its rollback starts, so even a rollback that fails or overruns never
  runs twice. At most 1000 undo values are kept, each for at most 24 hours;
  past either bound the oldest is forgotten, and a rollback of a forgotten
  reference is refused (`invalid_params`).
- **Params arrive as JSON:** string keys, strings, booleans, numbers as `float`.
- Remedies may be plain functions or coroutine functions. Prefer coroutines
  for anything that might hang: they can be cancelled, threads can't.

Without `healer_keys` the probe reports signals but runs nothing.

**`heals doctor --smoke`.** To let the healer's operator check the whole
path with a real heal that changes nothing, offer the no-op remedy:

```python
probe.remedy(heals.smoke_noop())
```

`smoke_noop` has the descriptor every heals probe gives it (level 0,
reversible, domain `OPS`, blast radius `PROCESS`), takes no params, and does
nothing, nor does its undo. The healer proposes it only through its
built-in `heals/smoke` runbook, which only its own smoke signal triggers
(`heals doctor --rpc ... --smoke --patient payments`).

## Known limits

- **An overrunning sync remedy keeps its thread.** Python can't stop a running
  thread; the probe reports the remedy as failed at its deadline and moves on,
  but the thread runs until the remedy returns. The failure carries an
  undo_ref: if the remedy still completes, its undo is kept under it, so the
  healer can roll it back (or, when that result never reached the healer, it
  is rolled back here as it lands, unless another step applied or overran,
  or the healer rolled one back, after it started: then it is kept and
  logged, since its undo would overwrite that change). While four such threads are
  still running, further remedies fail without starting.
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
| `src/heals/__init__.py` | The public API: `Probe`, `Config`, `Remedy`, `Signal`, the enums, `client_tls`, `smoke_noop` (`_smoke.py`) |
| `src/heals/_admission.py` | The admission checks and the healer key files |
| `src/heals/_link.py` | The probe link: Hello, batches and acknowledgements, heartbeats, reconnects |
| `src/heals/_logtext.py` | Text from the healer, quoted and bounded for logs |
| `src/heals/_tls.py` | The TLS profile (TLS 1.3, AES-256-GCM, ML-KEM-1024) and the loopback rule |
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

Toolchain: Python 3.15.3 (`.python-version`, `.tool-versions`), uv, and protoc
(35.1 or later) for `gen.sh`.
