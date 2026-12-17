# OWASP / Zero Trust

Assume breach, verify every request, and give every identity the least access that works.

## Inputs needed
- System map (services, data stores, trust boundaries), identity providers, sensitive data inventory, compliance requirements

## Workflow
1. Draw trust boundaries: every place data crosses from less trusted to more trusted gets authentication, authorization, and validation.
2. Walk the OWASP Top 10 against the actual system: broken access control, injection, crypto failures, insecure design, misconfiguration, vulnerable components, auth failures, integrity failures, logging gaps, SSRF.
3. Give services their own identities with short-lived credentials (mTLS or workload identity); no shared static secrets between services.
4. Segment the network so a compromised service can reach only what it needs, and deny by default.
5. Encrypt in transit everywhere and at rest for sensitive data, with keys managed outside the application.
6. Log security events centrally with alerting: auth failures, privilege changes, unusual data access.

## Checks before delivery
- [ ] Every endpoint and service-to-service call authenticates and authorizes; tested with negative cases.
- [ ] Dependency and container scans run in CI with a fix SLA by severity.
- [ ] No secret in code, images, or logs; rotation tested.
- [ ] A simulated compromised service cannot reach unrelated data stores.

## Output format
1. Summary: trust model in 3 lines or fewer.
2. Boundary map with controls at each crossing.
3. OWASP checklist with evidence per item, not just ticks.
4. Findings in priority order: risk, evidence, exact fix.
5. Proof: scan reports and negative-test results.

## Guardrails
- Never roll your own cryptography or session handling.
- Security through obscurity is not a control; name the real control.
- Findings are reported honestly with severity, never hidden to ship faster.
