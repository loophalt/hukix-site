# OpenTelemetry Observability

Traces, metrics, and logs that answer "what broke, for whom, since when" in minutes.

## Inputs needed
- Services and runtimes, current logging/metrics setup, SLOs or user-facing journeys, telemetry backend and budget

## Workflow
1. Instrument with OpenTelemetry SDKs and auto-instrumentation first; add manual spans around business operations that matter.
2. Propagate trace context across HTTP, queues, and background jobs so one request is one trace end to end.
3. Define metrics from user journeys: request rate, errors, duration (RED) per service, plus saturation for queues and pools.
4. Emit structured logs with trace and span IDs attached; no log line without the IDs that join it to a trace.
5. Sample deliberately: head sampling for volume, tail sampling to keep errors and slow traces, with the cost modelled.
6. Build alerts on SLO burn rate, not raw thresholds, and link every alert to the dashboard and runbook that resolves it.

## Checks before delivery
- [ ] A single user request can be followed across all services in one trace.
- [ ] Dashboards show RED metrics per service with deploy markers.
- [ ] Alert fires in a drill and the runbook resolves it.
- [ ] Telemetry cost measured and within budget at peak traffic.

## Output format
1. Summary: coverage in 3 lines or fewer.
2. Instrumentation map: services, signals, sampling policy.
3. SLO definitions and alert rules with burn-rate windows.
4. Proof: example trace, dashboard screenshots or links, drill result.
5. Next step: one clear action for the owner.

## Guardrails
- Never log secrets, tokens, or unnecessary personal data; scrub at the collector.
- High-cardinality labels (user IDs, request IDs) stay out of metrics.
- Observability data is for diagnosis, not user surveillance.
