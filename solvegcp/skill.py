"""Read-only, privacy-safe GCP inspection for multi-SaaS platforms: logs, monitoring, traces, traffic, assets, Datenschutz & HA audits.

Use `solvegcp` to inspect shared GCP projects where SaaS products are separated by labels/namespaces, without risking mutations or PII leaks. For Datenschutz, PII handling, and incident triage judgement: MUST read `doc(solvegcp.guidance)`.

### Quick start

- Top-level (`solvemail` style): `from solvegcp import *`; `init(projects=['plat-prod'], product='billing')`
- Client object (`ghapi` style): `gcp = GcpApi(projects=['plat-prod'], product='billing')`
- Async by default (`await errors()`, `await gcp.logs.errors()`); pass `sync=True` for sync scripts.
- Strictly read-only (`ReadOnlyViolation` blocks mutating verbs) and PII/secret redaction is ON by default.

### Core groups & top-level helpers

- `gcp.projects` / `projects()`, `products()`, `enabled_services()`: discover active projects and SaaS product slices.
- `gcp.resources` / `resources()`, `assets()`, `services()`, `clusters()`, `databases()`, `buckets()`, `topics()`: Cloud Asset Inventory + Cloud Run, GKE, Cloud SQL, GCS, Pub/Sub.
- `gcp.logs` / `logs()`, `errors()`, `audit_logs()`, `http_logs()`, `log_summary()`: Cloud Logging scoped by `product`/`namespace`.
- `gcp.monitoring` / `metrics()`, `metric_presets()`, `slos()`, `uptime()`, `alerts()`: Cloud Monitoring time series, SLOs, uptime, alerts.
- `gcp.traces` / `traces()`, `slow_traces()`, `error_traces()`, `trace(id)`: Cloud Trace latency breakdown & span waterfalls.
- `gcp.traffic` / `traffic()`, `backends()`, `url_maps()`, `armor_policies()`, `ingress()`: LB, Cloud Armor, GKE Ingress/Gateway, HTTP 4xx/5xx/p95 summaries.
- `gcp.privacy` / `privacy_audit()`, `eu_residency()`, `public_exposure()`, `encryption_audit()`, `audit_logs_check()`, `vpc_sc()`: GDPR/Datenschutz checks.
- `gcp.availability` / `availability_audit()`, `ha_findings()`, `health()`, `investigate(product)`: HA checks, health dashboard, incident bundle.
"""

from . import (GcpApi, init, client, projects, products, resources, assets, services, clusters, databases, buckets, topics, logs, errors,
    audit_logs, http_logs, log_summary, metrics, metric_presets, slos, uptime, alerts, traces, trace, slow_traces, error_traces, traffic,
    backends, url_maps, armor_policies, ingress, privacy_audit, eu_residency, public_exposure, encryption_audit, audit_logs_check, vpc_sc,
    availability_audit, ha_findings, health, investigate, redact)

__all__ = ['GcpApi', 'init', 'client', 'projects', 'products', 'resources', 'assets', 'services', 'clusters', 'databases', 'buckets', 'topics',
    'logs', 'errors', 'audit_logs', 'http_logs', 'log_summary', 'metrics', 'metric_presets', 'slos', 'uptime', 'alerts', 'traces', 'trace',
    'slow_traces', 'error_traces', 'traffic', 'backends', 'url_maps', 'armor_policies', 'ingress', 'privacy_audit', 'eu_residency',
    'public_exposure', 'encryption_audit', 'audit_logs_check', 'vpc_sc', 'availability_audit', 'ha_findings', 'health', 'investigate', 'redact']

__docs__ = {'Core': ['solvegcp.client', 'solvegcp.models', 'solvegcp.redact'], 'Discovery & Inventory': ['solvegcp.projects', 'solvegcp.resources'],
    'Observability': ['solvegcp.logs', 'solvegcp.monitoring', 'solvegcp.traces', 'solvegcp.traffic'],
    'Datenschutz & Availability': ['solvegcp.privacy', 'solvegcp.availability', 'solvegcp.guidance']}

try:
    from pyskills import allow
    allow(GcpApi, init, client, projects, products, resources, assets, services, clusters, databases, buckets, topics, logs, errors,
        audit_logs, http_logs, log_summary, metrics, metric_presets, slos, uptime, alerts, traces, trace, slow_traces, error_traces,
        traffic, backends, url_maps, armor_policies, ingress, privacy_audit, eu_residency, public_exposure, encryption_audit,
        audit_logs_check, vpc_sc, availability_audit, ha_findings, health, investigate, redact)
except ImportError: pass
