"""Domain guidance for Datenschutz (GDPR), read-only discipline, and multi-SaaS incident investigation on GCP.

### Datenschutz & PII Discipline

- Never disable `redact=True` when sharing output with an LLM, notebook artifact, ticket, or Slack/email.
- Keep `redact_ips=True` unless actively investigating an abuse/DDoS incident inside a restricted local terminal.
- Never paste raw `protoPayload` or `jsonPayload` from customer-facing logs without verifying PII redaction ran.
- Treat any non-EU resource (`eu_residency`) or missing Pub/Sub `messageStoragePolicy` as a release blocker for EU SaaS data.
- Treat `0.0.0.0/0` on Cloud SQL, disabled `publicAccessPrevention` on GCS, or missing Cloud Armor on external LBs as CRITICAL/HIGH.

### Shared-Project Multi-SaaS Hygiene

- Always scope investigations with `product='<saas>'` (or `namespace='<ns>'`) first to avoid cross-product noise.
- Run `await products()` periodically to catch `_unlabeled_` resources that break cost, privacy, and ownership boundaries.
- Prefer short time windows (`hours=1` or `hours=2`) first, then widen only when correlating slow regressions.

### Recommended Incident Triage Workflow

1. Run `await investigate(product='<saas>', hours=2)` for a single parallel snapshot (error signatures, slow traces, traffic 5xx/p95, resources).
2. Pick a failing `trace_id` from `errors()` or `error_traces()` and inspect `await trace(trace_id)` to see the exact slow/failing span waterfall.
3. Correlate with `await metrics('run_latencies', product=...)` or `await metrics('sql_cpu', product=...)`.
4. Run `await health(product='<saas>')` before closing an incident to confirm SLOs, uptime, and Datenschutz checks are green.
"""
