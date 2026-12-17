# Redis Caching Patterns

Cache to remove load and latency, without serving stale data that breaks trust.

## Inputs needed
- Hot read paths and their query cost, data change frequency, staleness tolerance per data type, memory budget, existing Redis topology

## Workflow
1. Measure first: rank queries by total time and call count; cache only what is hot and expensive.
2. Pick the pattern per data type: cache-aside for most reads, write-through where reads must be fresh, TTL-only for data that can age out.
3. Design keys with a namespace, version, and entity ID; set a TTL on everything, with jitter so keys do not expire in a stampede.
4. Prevent stampedes: request coalescing or a short lock so one worker rebuilds a hot key while others wait or serve stale briefly.
5. Invalidate on write for data users just changed; never let a user see their own edit disappear.
6. Watch memory: maxmemory policy chosen deliberately, big keys hunted down, hit ratio and evictions on a dashboard.

## Checks before delivery
- [ ] Hit ratio and p95 latency measured before and after.
- [ ] Every key has a TTL; no unbounded growth.
- [ ] Cache loss (flush or restart) degrades speed, not correctness.
- [ ] Stale-read window documented per data type.

## Output format
1. Summary: what is cached and why, in 3 lines or fewer.
2. Key catalogue: pattern, TTL, invalidation trigger, staleness bound.
3. Load test or production numbers: hit ratio, latency change, DB load change.
4. Failure behaviour: what happens when Redis is down.
5. Next step: one clear action for the owner.

## Guardrails
- Never cache per-user private data under a shared key.
- The database stays the source of truth; cache is disposable.
- No caching of authorization decisions without a revocation path.
