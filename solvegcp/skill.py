"""Read-only, privacy-safe GCP inspection for multi-SaaS platforms: projects, billing, Artifact Registry, IAM/WIF, resources, secrets metadata, logs, monitoring, traces, traffic, Datenschutz and HA audits.

Inspect shared GCP projects split by labels/namespaces without mutation risk or PII leaks. Datenschutz, PII handling, incident triage: `doc(solvegcp.guidance)`.

### Quick start

- top-level: `from solvegcp import *`; `init(projects=['plat-prod'], product='billing')`
- client: `gcp = GcpApi(projects=['plat-prod'], product='billing')`
- async default (`await errors()`, `await gcp.logs.errors()`); sync scripts: `sync=True`
- guards: strictly read-only (`ReadOnlyViolation` blocks mutating verbs); redaction ON (`*.gserviceaccount.com` kept as infra IDs; secret payloads never read)

### Groups and helpers

- `gcp.projects`: `projects()`, `products()`, `enabled_services()`, `billing_accounts()`, `project_billing()`, `budgets()`, `quotas()`
- `gcp.artifacts`: `artifact_repos()`, `artifact_packages(project, repo)`, `artifact_versions(project, repo, pkg)`
- `gcp.iam`: `service_accounts()`, `sa_policy(project, email)`, `wif_pools()`, `wif_providers(project, pool)`
- `gcp.resources`: `resources()`, `assets()`, `services()`, `clusters()`, `databases()`, `buckets()`, `topics()`, `secrets()` (metadata only)
- `gcp.logs`: `logs()`, `errors()`, `audit_logs()`, `http_logs()`, `log_summary()`
- `gcp.monitoring`: `metrics()`, `metric_presets()`, `slos()`, `uptime()`, `alerts()`
- `gcp.traces`: `traces()`, `slow_traces()`, `error_traces()`, `trace(id)`
- `gcp.traffic`: `traffic()`, `backends()`, `url_maps()`, `armor_policies()`, `ingress()`
- `gcp.privacy`: `privacy_audit()`, `eu_residency()`, `public_exposure()`, `encryption_audit()`, `audit_logs_check()`, `vpc_sc()`
- `gcp.availability`: `availability_audit()`, `ha_findings()`, `health()`, `investigate(product)`
"""

from . import (GcpApi, init, client, projects, products, enabled_services, billing_accounts, project_billing, budgets, quotas, resources, assets,
    services, clusters, databases, buckets, topics, secrets, artifact_repos, artifact_packages, artifact_versions, service_accounts,
    sa_policy, wif_pools, wif_providers, logs, errors, audit_logs, http_logs, log_summary, metrics, metric_presets, slos, uptime,
    alerts, traces, trace, slow_traces, error_traces, traffic, backends, url_maps, armor_policies, ingress, privacy_audit,
    eu_residency, public_exposure, encryption_audit, audit_logs_check, vpc_sc, availability_audit, ha_findings, health, investigate, redact)

__all__ = ['GcpApi', 'init', 'client', 'projects', 'products', 'enabled_services', 'billing_accounts', 'project_billing', 'budgets', 'quotas',
    'resources', 'assets', 'services', 'clusters', 'databases', 'buckets', 'topics', 'secrets', 'artifact_repos',
    'artifact_packages', 'artifact_versions', 'service_accounts', 'sa_policy', 'wif_pools', 'wif_providers', 'logs', 'errors',
    'audit_logs', 'http_logs', 'log_summary', 'metrics', 'metric_presets', 'slos', 'uptime', 'alerts', 'traces', 'trace',
    'slow_traces', 'error_traces', 'traffic', 'backends', 'url_maps', 'armor_policies', 'ingress', 'privacy_audit', 'eu_residency',
    'public_exposure', 'encryption_audit', 'audit_logs_check', 'vpc_sc', 'availability_audit', 'ha_findings', 'health', 'investigate', 'redact']

__docs__ = {'Core': ['solvegcp.client', 'solvegcp.models', 'solvegcp.redact'],
    'Discovery & Platform': ['solvegcp.projects', 'solvegcp.resources', 'solvegcp.artifacts', 'solvegcp.iam'],
    'Observability': ['solvegcp.logs', 'solvegcp.monitoring', 'solvegcp.traces', 'solvegcp.traffic'],
    'Datenschutz & Availability': ['solvegcp.privacy', 'solvegcp.availability', 'solvegcp.guidance']}

try:
    from pyskills import allow
    allow(GcpApi, init, client, projects, products, enabled_services, billing_accounts, project_billing, budgets, quotas, resources, assets,
        services, clusters, databases, buckets, topics, secrets, artifact_repos, artifact_packages, artifact_versions,
        service_accounts, sa_policy, wif_pools, wif_providers, logs, errors, audit_logs, http_logs, log_summary, metrics,
        metric_presets, slos, uptime, alerts, traces, trace, slow_traces, error_traces, traffic, backends, url_maps,
        armor_policies, ingress, privacy_audit, eu_residency, public_exposure, encryption_audit, audit_logs_check, vpc_sc,
        availability_audit, ha_findings, health, investigate, redact)
except ImportError: pass
