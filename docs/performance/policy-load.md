# Policy analysis load budget

Policy replay and analysis run in the same process as the requests a gateway
serves. Their queues, slots, deadlines and sizes are bounded
([replay](../policy-replay.md#bounds), [analysis](../policy-analysis.md#running-an-analysis)).
`scripts/policy-load-budget.mjs` measures what those bounds are for: that the
heaviest load the gateway admits does not slow the requests beside it.

| What the load may add | Budget |
| --- | --- |
| p95 latency of a proxied request | 10 ms |
| p99 latency of a proxied request | 25 ms |
| Peak resident memory | 256 MiB |

The p99 figure is the aggregate rule of the
[HA state model](../architecture/ha-state-model.md#6-blocking-budgets), applied
here to a standalone gateway: 25 ms is the most any control-plane work may add
to a request. The budgets are absolute. A change that cannot meet one is
redesigned; the number is not raised.

## What is measured

One release gateway runs over a loopback upstream with JWT authentication, a
SQLite audit store and the default audit durability. Its audit store is filled
to 100,000 records, the most one replay reads. The script then offers 200
authenticated requests a second for 20 seconds three times: alone, under load,
and alone again.

Under load, every slot stays occupied:

- one replay running and three queued behind it, each under two projections;
- two analyses running, each over a 1,900-rule candidate, 1.8 million of the
  analyzer's 2 million comparisons;
- one more caller of each kind, whose `429` shows the bound was reached.

Requests are sent when they are due, however the gateway is doing, and are
timed from that moment, so a stall counts against every request it held up.
The added latency is the loaded run less the slower of the two quiet runs. Peak
memory is the kernel's high-water mark, reset before the load starts, so a short
peak counts too.

The script also fails when any request was not answered `200`, when readiness
was lost, when a replay failed, or when the load did not reach its bounds: an
idle run cannot pass.

## When the machine is the problem

A shared runner can be slower than anything this measures, and comparing two
slow runs can then fail a good gateway or pass a bad one. So the script checks
the machine before the gateway starts and again after it has stopped:

- the same request rate, to a server that only commits one small SQLite
  transaction and answers: at most 10 ms at p99;
- one thread a core that only reads the clock: at most 10% of the cores' time
  lost to something else, the host's other tenants included.

A run between checks that did not both hold is void, whatever it found. The
script waits a minute and tries again, three times in all, and then exits `3`
with a problem that starts with `inconclusive`. That fails the job too: a
budget that was not measured has not been met. Run it again; do not read it as
a regression, and do not raise a budget for it.

The quiet runs have a limit of their own, 25 ms at p99. When they exceed it on
a machine that passed both checks, the run fails with exit code `1`: something
slowed the gateway without any load.

The nightly job keeps the gateway's files in memory (`TMPDIR=/dev/shm`). The
disks of GitHub's runners vary too much to measure on: on 25 December 2026 one
commit passed and failed within the hour, and a checkpoint took up to 274 ms with
no gateway running. The budgets are for what the load costs in processor time
and in waiting for locks, which a memory-backed store still shows. **It does not
show a change that waits for the disk more often.** To look for one, run the
script on a real disk, with the last build that passed and the new one in turns,
several times each, on one idle machine.

For such a run the script also times sixty SQLite checkpoints of 1,000 pages,
about as many a second as the gateway's audit store makes, and reports them as
`checkpoint`. They have no limit and decide nothing. A failed run repeats the
slowest in `notes`.

The report holds every figure above, under `machine` and `voided`.

## Run it

```sh
cargo build --release -p gateway --locked
node scripts/policy-load-budget.mjs --gateway target/release/gateway --output policy-load.json
```

It needs Linux, for the gateway's memory figures, and the Node version in
`build-tools.json`. The `policy-load` job of
[`nightly-performance.yml`](../../.github/workflows/nightly-performance.yml)
runs it every night and keeps its report for 90 days. It is not a pull request
check: latency on a shared runner is too noisy to block a merge on.

## Limits

- Standalone mode only. A cluster replica runs one replay at a time too, but
  reads PostgreSQL and writes checkpoints there.
- The upstream and the load generator share the machine with the gateway.
- A machine with fewer cores than the four this was set on leaves less room:
  the load alone keeps three threads busy.
