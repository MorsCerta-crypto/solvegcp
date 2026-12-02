# solvegcp

An **Answer.AI-style** (`solvemail` + `ghapi` v2 + `fastcore` + `pyskills`), **async-first**, **strictly read-only**, and **privacy-safe (Datenschutz / GDPR)** Python & CLI helper to inspect multi-SaaS platforms on Google Cloud.

Designed for platforms running multiple SaaS products across **few shared GCP projects separated by labels and GKE namespaces**, covering:

- **Cloud Run, GKE & Ingress/Gateway, Cloud Load Balancing & Cloud Armor, Cloud SQL, Cloud Storage, Pub/Sub**
- **Cloud Asset Inventory** (project-spanning discovery of all active GCP resources & SaaS product slices)
- **Cloud Logging, Cloud Monitoring (metrics, SLOs, uptime, alerts), Cloud Trace (span waterfalls), HTTP Traffic**
- **Datenschutz & Security Audits**: EU Data Residency, Public Exposure, CMEK/TLS Encryption, Data Access Audit Logs, VPC Service Controls
- **Availability & HA Audits**: Cloud SQL `REGIONAL` HA/Backups/PITR, GKE regional clusters, Cloud Run cold-start & readiness, SLOs, Uptime, Alerts
- **Automatic PII & Secret Redaction** (enabled by default for Jupyter/Solveit notebooks and LLM/agent contexts)

---

## Install

```bash
pip install -e .
# With dev tools (fastship, pytest, respx, fastaistyle, pyskills):
pip install -e ".[dev]"
```

Authentication uses standard Google Application Default Credentials (`gcloud auth application-default login`), optional Service Account impersonation (`impersonate_sa=...`), or an explicit `token` / `SOLVEGCP_TOKEN` — strictly requesting **read-only OAuth scopes**.

---

## Quick Start (`solvemail` style — top-level helpers)

```python
from solvegcp import *

# Async-first (default, works natively with top-level await in Jupyter / Solveit)
init(projects=['plat-prod', 'plat-shared-net'], product='billing', label_key='product')

# Discover all SaaS products & namespaces across your shared projects
await products()

# One-call platform / SaaS health dashboard (Availability + Datenschutz + Errors + Traces + Traffic)
await health()

# One-call incident investigation bundle for a SaaS product
inv = await investigate(product='billing', hours=2)
inv.error_signatures
inv.slow_traces[0]          # renders a span waterfall table in Jupyter / Solveit!

# Granular observability (PII & secrets are redacted automatically)
await errors(hours=1)
await log_summary(hours=6)
await slow_traces(min_ms=500)
await traffic(hours=1)
await metrics('run_latencies', hours=2)
await slos()
await resources()

# Datenschutz & Availability audits
await privacy_audit()
await availability_audit()
```

### Sync mode (for scripts)

```python
from solvegcp import *
init(projects=['plat-prod'], product='crm', sync=True)

report = privacy_audit()
errs = errors(hours=1)
```

---

## Discoverable Client (`ghapi` v2 style)

```python
from solvegcp.all import GcpApi

gcp = GcpApi(projects=['plat-prod', 'plat-shared-net'], product='billing')
gcp               # displays all 8 groups (zero network calls!)
gcp.logs          # displays all log operations with signatures & docstrings
gcp.privacy       # displays all Datenschutz checks

# Scoped copy for another SaaS product without re-authenticating
crm = gcp.scope(product='crm', namespace='crm-prod')
await crm.availability.health()
await crm.traces.slow(min_ms=400)
await crm.traffic.backends()
```

---

## CLI (`ghapi` style)

```bash
# List all discoverable operations and short aliases
solvegcp list-ops

# Unified health report (Markdown) or JSON for CI/CD gates
solvegcp health --projects plat-prod --product billing
solvegcp privacy --projects plat-prod --as-json

# ghapi-style group.operation invocation with extra parameters after `--`
solvegcp logs.errors --projects plat-prod --product billing -- --hours 4 --limit 30
solvegcp traces.slow --projects plat-prod --product billing -- --min-ms 800
```

---

## Datenschutz & Security Guarantees

1. **Strictly Read-Only**: `assert_read_only()` blocks every `PUT`, `PATCH`, `DELETE`, and any non-whitelisted `POST` with `ReadOnlyViolation`. Only `GET`, `HEAD`, and read-only GCP query endpoints (`entries:list`, `searchAllResources`, `getIamPolicy`, etc.) are permitted.
2. **Automatic PII & Secret Redaction**: Emails, IBANs, credit cards (Luhn-verified), phone numbers, IP addresses, JWTs, Bearer tokens, GCP API keys, private keys, and sensitive query parameters/headers are scrubbed before reaching notebooks or LLMs. Operational telemetry (trace IDs, span IDs, status codes, latencies, resource names) stays intact.
3. **Answer.AI `pyskills` Native**: Registered under `[project.entry-points.pyskills]` (`solvegcp.skill` + `solvegcp.guidance`) so AI agents can call `list_pyskills()`, `doc(solvegcp.skill)`, and `doc(solvegcp.guidance)` directly.

---

## Testing & Style Check

```bash
ship-test
ship-docs
chkstyle --show-rule solvegcp tests
```
