# Kafka / Event Systems

Events that other services can trust: ordered where it matters, replayable, and safe to consume twice.

## Inputs needed
- Producers and consumers, event types and volumes, ordering needs, delivery guarantees required, retention and replay expectations

## Workflow
1. Name events as facts in past tense (OrderPlaced, PaymentCaptured) with a schema in a registry and a versioning rule.
2. Choose partition keys for the ordering you actually need, usually the entity ID, and check the key spread for hot partitions.
3. Publish with the transactional outbox pattern when the event must match a database write; never dual-write and hope.
4. Make consumers idempotent: store processed event IDs or design handlers so a redelivery changes nothing.
5. Set retention for replay, and plan schema evolution as additive-only with compatibility checks in CI.
6. Handle poison messages: bounded retries, then a dead-letter topic with an alert and a replay procedure.

## Checks before delivery
- [ ] Duplicate delivery tested; consumer state unchanged on redelivery.
- [ ] Consumer lag monitored with alerts before it becomes user-visible.
- [ ] Schema change passes compatibility check against the previous version.
- [ ] Replay from an old offset rebuilds correct state in a test environment.

## Output format
1. Summary: topics and guarantees in 3 lines or fewer.
2. Topic catalogue: name, key, partitions, retention, schema version.
3. Producer and consumer contracts, including idempotency design.
4. Failure playbook: lag, poison message, broker loss.
5. Proof: throughput and lag numbers under load.

## Guardrails
- Events are facts, not commands; do not hide RPC inside a topic.
- Never put secrets or unnecessary personal data in event payloads.
- Exactly-once claims need the mechanism named, or the design assumes at-least-once.
