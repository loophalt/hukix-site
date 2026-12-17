# Microservices / Service Mesh

Split services only where boundaries pay for themselves, then run the mesh with discipline.

## Inputs needed
- Current architecture and pain points, team structure, deployment platform, traffic patterns between components, data ownership today

## Workflow
1. Justify each service boundary by independent scaling, deployment, or team ownership; otherwise keep the monolith and modularize inside it.
2. Give each service its own data store and a published contract; no shared tables across services.
3. Standardize the platform concerns in the mesh: mTLS, retries with budgets, timeouts, circuit breaking, and traffic shifting for canary releases.
4. Design for partial failure: every cross-service call has a timeout, a fallback or a queued retry, and a defined degraded behaviour.
5. Keep distributed transactions rare: prefer sagas with compensating actions, and write the compensation before the happy path ships.
6. Make local development and debugging real: one command to run the stack, trace IDs across every hop.

## Checks before delivery
- [ ] Killing any single service degrades, not cascades (tested, not assumed).
- [ ] Retry budgets prevent retry storms under dependency failure.
- [ ] Canary deploy and rollback exercised end to end.
- [ ] Each service has an owner, an SLO, and a dashboard.

## Output format
1. Summary: service map in 3 lines or fewer.
2. Boundary rationale per service and its data ownership.
3. Mesh policy: mTLS, timeouts, retries, circuit breakers, traffic rules.
4. Failure matrix: dependency down, expected behaviour.
5. Proof: chaos or kill-test results and deploy timings.

## Guardrails
- No distributed monolith: services that must deploy together are one service.
- The mesh is not a substitute for correct timeouts and idempotency in code.
- New service needs an owner before it needs code.
