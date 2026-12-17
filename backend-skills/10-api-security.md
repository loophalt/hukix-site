# API Security

Close the holes attackers actually use: broken access control, weak validation, business-logic abuse, and SSRF.

## Inputs needed
- API surface (routes, methods, auth), roles and ownership rules, data sensitivity per resource, rate-limit and abuse history

## Workflow
1. Inventory every endpoint and mark its auth, role, and ownership checks; unmarked endpoints are findings.
2. Test broken object-level authorization: swap IDs between users on every read and write; the server, never the client, decides ownership.
3. Validate all input server-side against a schema: types, ranges, lengths, and allowed fields; reject unknown fields on writes to stop mass assignment.
4. Hunt business-logic abuse: negative quantities, price tampering, coupon stacking, race conditions on balances, and workflow steps skipped out of order.
5. Block SSRF: allowlist outbound hosts, resolve and check IPs against private ranges, disable redirects to internal addresses, and time out fast.
6. Add rate limits and quotas per identity and per expensive operation, with alerts on abuse patterns.

## Checks before delivery
- [ ] Cross-user ID swap tests pass on every resource endpoint.
- [ ] Fuzzed and oversized inputs rejected without 500s or stack traces.
- [ ] SSRF probes to metadata and internal addresses blocked and logged.
- [ ] Rate limits verified under scripted abuse, legitimate traffic unaffected.

## Output format
1. Summary: surface reviewed and headline risk in 3 lines or fewer.
2. Findings table: issue, evidence (request/response), impact, severity.
3. Fixes in priority order: exact change, where, expected effect.
4. Proof: retest results showing each finding closed.
5. Next step: one clear action for the owner.

## Guardrails
- Testing only on systems the owner authorized, with scope agreed in writing.
- No real user data exfiltrated as "proof"; use test accounts.
- Secrets found during review are rotated, not just reported.
