# Async & Reactive Code

Concurrency that stays correct under load, timeouts, and partial failure.

## Inputs needed
- Language/runtime and async model, I/O profile (network, disk, queues), throughput and latency targets, existing blocking code in the path

## Workflow
1. Map where time is spent waiting: network calls, database, queues. Async only helps waiting, not CPU work.
2. Keep CPU-heavy work off the event loop or async executor; hand it to a worker pool with a bounded queue.
3. Bound everything: concurrency limits, queue sizes, connection pools, and per-call timeouts with cancellation that actually propagates.
4. Apply backpressure end to end so a slow consumer slows producers instead of exhausting memory.
5. Handle errors per task: no swallowed exceptions, no fire-and-forget without a supervisor that logs and restarts.
6. Test under load and under failure: slow dependencies, dropped connections, and cancellation mid-flight.

## Checks before delivery
- [ ] No blocking call sits on the async path (verified by profiling or lint rules).
- [ ] Every await has a timeout; every queue and pool is bounded.
- [ ] Cancellation leaves no half-written state.
- [ ] Load test shows latency and error rate at target concurrency.

## Output format
1. Summary: concurrency model in 3 lines or fewer.
2. Diagram or list: tasks, pools, queues, and their limits.
3. Timeout and retry policy per dependency.
4. Proof: load test numbers and failure-injection results.
5. Next step: one clear action for the owner.

## Guardrails
- Unbounded concurrency is a denial-of-service against your own dependencies.
- Retries need backoff, jitter, and a cap; never retry non-idempotent writes blindly.
- Shared mutable state across tasks needs synchronization or single-owner design.
