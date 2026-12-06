"Answer.AI-style async-first, strictly read-only, privacy-safe GCP inspection helper for multi-SaaS platforms."
# - order: 1
# - title: Top-level API

import inspect
from .client import GcpApi, GcpError, EU_REGIONS, run_sync
from ._auth import ReadOnlyViolation
from .redact import Redactor, redact
from .models import (ResultList, Project, ProductSummary, Resource, LogEntry, TimeSeries, Span, Trace,
    SloStatus, UptimeCheck, AlertPolicy, TrafficSummary, Finding, AuditReport, HealthReport)
from . import projects as _projects, resources as _resources, logs as _logs
from . import monitoring as _monitoring, traces as _traces, traffic as _traffic
from . import privacy as _privacy, availability as _availability
from . import artifacts as _artifacts, iam as _iam

__version__ = "0.1.2"

__all__ = [
    'GcpApi', 'GcpError', 'ReadOnlyViolation', 'Redactor', 'redact', 'EU_REGIONS', 'init', 'client',
    'projects', 'project', 'products', 'enabled_services',
    'resources', 'assets', 'services', 'clusters', 'databases', 'buckets', 'topics', 'secrets',
    'billing_accounts', 'project_billing', 'budgets', 'quotas', 'artifact_repos', 'artifact_packages', 'artifact_versions',
    'service_accounts', 'sa_policy', 'wif_pools', 'wif_providers',
    'logs', 'errors', 'audit_logs', 'http_logs', 'log_summary',
    'metrics', 'metric_presets', 'slos', 'uptime', 'alerts',
    'traces', 'trace', 'slow_traces', 'error_traces',
    'traffic', 'backends', 'url_maps', 'armor_policies', 'ingress',
    'privacy_audit', 'eu_residency', 'public_exposure', 'encryption_audit', 'audit_logs_check', 'vpc_sc',
    'availability_audit', 'ha_findings', 'health', 'investigate',
    'ResultList', 'Project', 'ProductSummary', 'Resource', 'LogEntry', 'TimeSeries',
    'Span', 'Trace', 'SloStatus', 'UptimeCheck', 'AlertPolicy', 'TrafficSummary',
    'Finding', 'AuditReport', 'HealthReport']

_DEFAULT_API = None

def init(projects=None, product: str = None, namespace: str = None, label_key: str = 'product', env: str = None,
    sync: bool = False, redact: bool = True, redact_ips: bool = True, eu_regions=None, token: str = None,
    credentials=None, impersonate_sa: str = None, quota_project: str = None, timeout: float = 30.0, transport=None) -> GcpApi:
    "Initialize the default GcpApi client used by top-level solvemail-style helper functions."
    global _DEFAULT_API
    _DEFAULT_API = GcpApi(projects=projects, product=product, namespace=namespace, label_key=label_key, env=env, sync=sync, redact=redact,
        redact_ips=redact_ips, eu_regions=eu_regions, token=token, credentials=credentials, impersonate_sa=impersonate_sa,
        quota_project=quota_project, timeout=timeout, transport=transport)
    return _DEFAULT_API

def client() -> GcpApi:
    "Return the active default GcpApi client, creating one from environment defaults if needed."
    global _DEFAULT_API
    if _DEFAULT_API is None: _DEFAULT_API = GcpApi()
    return _DEFAULT_API

def _top(fn, name: str = None):
    "Create a top-level solvemail-style wrapper that respects the active client's async/sync mode."
    def _fn(*args, **kwargs):
        api = client()
        coro = fn(api, *args, **kwargs)
        return run_sync(coro) if api.sync else coro
    sig = inspect.signature(fn)
    _fn.__name__ = name or fn.__name__
    _fn.__doc__ = fn.__doc__
    _fn.__signature__ = sig.replace(parameters=list(sig.parameters.values())[1:])
    return _fn

projects = _top(_projects.list_projects, 'projects')
project = _top(_projects.get_project, 'project')
products = _top(_projects.discover_products, 'products')
enabled_services = _top(_projects.enabled_services, 'enabled_services')

resources = _top(_resources.all_resources, 'resources')
assets = _top(_resources.search_assets, 'assets')
services = _top(_resources.cloud_run_services, 'services')
clusters = _top(_resources.gke_clusters, 'clusters')
databases = _top(_resources.cloud_sql_instances, 'databases')
buckets = _top(_resources.gcs_buckets, 'buckets')
topics = _top(_resources.pubsub_topics, 'topics')

logs = _top(_logs.query_logs, 'logs')
errors = _top(_logs.error_logs, 'errors')
audit_logs = _top(_logs.audit_logs, 'audit_logs')
http_logs = _top(_logs.http_logs, 'http_logs')
log_summary = _top(_logs.log_summary, 'log_summary')

metrics = _top(_monitoring.time_series, 'metrics')
metric_presets = _top(_monitoring.metric_presets, 'metric_presets')
slos = _top(_monitoring.slos, 'slos')
uptime = _top(_monitoring.uptime_checks, 'uptime')
alerts = _top(_monitoring.alert_policies, 'alerts')

traces = _top(_traces.list_traces, 'traces')
trace = _top(_traces.get_trace, 'trace')
slow_traces = _top(_traces.slow_traces, 'slow_traces')
error_traces = _top(_traces.error_traces, 'error_traces')

traffic = _top(_traffic.traffic_summary, 'traffic')
backends = _top(_traffic.backend_services, 'backends')
url_maps = _top(_traffic.url_maps, 'url_maps')
armor_policies = _top(_traffic.armor_policies, 'armor_policies')
ingress = _top(_traffic.ingress_gateways, 'ingress')

privacy_audit = _top(_privacy.privacy_audit, 'privacy_audit')
eu_residency = _top(_privacy.eu_residency, 'eu_residency')
public_exposure = _top(_privacy.public_exposure, 'public_exposure')
encryption_audit = _top(_privacy.encryption_audit, 'encryption_audit')
audit_logs_check = _top(_privacy.audit_logs_check, 'audit_logs_check')
vpc_sc = _top(_privacy.vpc_sc_perimeters, 'vpc_sc')

availability_audit = _top(_availability.availability_audit, 'availability_audit')
ha_findings = _top(_availability.ha_findings, 'ha_findings')
health = _top(_availability.health, 'health')
investigate = _top(_availability.investigate, 'investigate')

billing_accounts = _top(_projects.billing_accounts, 'billing_accounts')
project_billing = _top(_projects.project_billing, 'project_billing')
budgets = _top(_projects.billing_budgets, 'budgets')
quotas = _top(_projects.quota_preferences, 'quotas')
secrets = _top(_resources.secret_metadata, 'secrets')

artifact_repos = _top(_artifacts.repositories, 'artifact_repos')
artifact_packages = _top(_artifacts.packages, 'artifact_packages')
artifact_versions = _top(_artifacts.versions, 'artifact_versions')

service_accounts = _top(_iam.service_accounts, 'service_accounts')
sa_policy = _top(_iam.sa_iam_policy, 'sa_policy')
wif_pools = _top(_iam.wif_pools, 'wif_pools')
wif_providers = _top(_iam.wif_providers, 'wif_providers')
