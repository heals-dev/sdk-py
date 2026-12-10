# payments

A small service (standard library only) for the heals polyglot playground. With
`FAULT=queue_stuck` a poison payment sits at the head of its queue and the
consumer fails on it; through the heals SDK it reports each failure and
registers `quarantine_message` (reversible).

Against a dev healer (heals-dev/app: `tools/dev/healer.sh`, which writes its
key to `tools/dev/keys/healer.pub.json`):

```sh
FAULT=queue_stuck HEALS_HEALER=127.0.0.1:7443 \
  HEALS_HEALER_KEY=../app/tools/dev/keys/healer.pub.json \
  uv run python examples/payments/main.py
curl localhost:18081/status    # depth falls and processed grows once healed
```

The healer needs a runbook for it (`apps/healer/config/config.exs`):

```elixir
%{
  name: "payments/poison_message",
  patient: "payments",
  kind: "crash",
  source: "payments-consumer",
  reason: "A poison payment blocks the queue: quarantine it.",
  steps: [%{remedy: "quarantine_message", params: %{}}]
}
```
