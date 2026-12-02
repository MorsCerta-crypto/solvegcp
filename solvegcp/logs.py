"Cloud Logging search, error triage, audit logs, and HTTP request log helpers (auto-redacted)."
# - order: 7
# - title: Cloud Logging

from collections import Counter
from .client import iso_ago
from .models import LogEntry, ResultList
from ._display import md_badge, trunc

__all__ = ['build_log_filter', 'query_logs', 'error_logs', 'audit_logs', 'http_logs', 'log_summary', 'GROUP_OPS']

_LOG_URL = 'https://logging.googleapis.com/v2/entries:list'

_LOG_COLS = [('Time', lambda r: str(r.get('timestamp', ''))[11:19]), ('Sev', lambda r: md_badge(r.get('severity', 'INFO'))), ('Project', 'project'),
    ('Product', lambda r: r.get('product') or '-'), ('Resource', lambda r: r.get('service') or r.get('namespace') or r.get('resource_type', '')),
    ('Message', lambda r: trunc(r.get('message', ''), 90))]

def _extract_msg(e: dict) -> str:
    if e.get('textPayload'): return str(e['textPayload'])
    jp = e.get('jsonPayload')
    if isinstance(jp, dict):
        for k in ('message', 'msg', 'error', 'summary', 'event'):
            if jp.get(k): return str(jp[k])
        return str(jp)[:240]
    pp = e.get('protoPayload')
    if isinstance(pp, dict):
        m = pp.get('methodName', '')
        s = (pp.get('status') or {}).get('message', '')
        rn = pp.get('resourceName', '')
        return f'{m} {rn} {s}'.strip()
    hr = e.get('httpRequest')
    if isinstance(hr, dict):
        return f"{hr.get('requestMethod', '')} {hr.get('requestUrl', '')} -> {hr.get('status', '')} ({hr.get('latency', '')})"
    return ''

def _to_entry(e: dict, api) -> LogEntry:
    res = e.get('resource') or {}
    rl = res.get('labels') or {}
    lbls = e.get('labels') or {}
    merged = {**rl, **lbls}
    pid = rl.get('project_id') or (e.get('logName', '').split('/')[1] if '/' in e.get('logName', '') else '')
    ns = rl.get('namespace_name', '')
    svc = rl.get('service_name') or rl.get('container_name') or rl.get('database_id', '')
    trace_full = e.get('trace', '')
    trace_id = trace_full.split('/')[-1] if trace_full else ''
    return LogEntry(timestamp=e.get('timestamp', ''), severity=e.get('severity', 'DEFAULT'), project=pid, resource_type=res.get('type', ''),
        service=svc, namespace=ns, product=api.extract_product(merged, ns, svc), trace_id=trace_id, span_id=e.get('spanId', ''),
        message=_extract_msg(e), http_request=e.get('httpRequest'), labels=lbls, raw=e)

def build_log_filter(api, query: str = None, product: str = None, namespace: str = None, service: str = None, severity: str = None,
    resource_type: str = None, trace_id: str = None, hours: float = 1.0, log_name_contains: str = None) -> str:
    "Construct a Cloud Logging filter expression with SaaS product/namespace scoping."
    parts = []
    if hours: parts.append(f'timestamp >= "{iso_ago(hours=hours)}"')
    if severity: parts.append(f'severity >= {severity.upper()}')
    if resource_type: parts.append(f'resource.type = "{resource_type}"')
    if service: parts.append(f'(resource.labels.service_name = "{service}" OR resource.labels.container_name = "{service}")')
    prod = None if product == '' else api.resolve_product(product)
    ns = api.resolve_namespace(namespace, product=prod)
    if prod:
        parts.append(f'(labels.{api.label_key} = "{prod}" OR resource.labels.namespace_name = "{ns or prod}" OR resource.labels.service_name : "{prod}")')
    elif ns: parts.append(f'resource.labels.namespace_name = "{ns}"')
    if trace_id: parts.append(f'trace : "{trace_id}"')
    if log_name_contains: parts.append(f'logName : "{log_name_contains}"')
    if query: parts.append(f'({query})')
    return ' AND '.join(parts)

async def query_logs(api, query: str = None, projects=None, product: str = None, namespace: str = None, service: str = None,
    severity: str = None, resource_type: str = None, trace_id: str = None, hours: float = 1.0, limit: int = 50,
    order: str = 'timestamp desc', redact: bool = None) -> ResultList:
    "Query Cloud Logging across shared GCP projects with automatic PII/secret redaction."
    projs = api.resolve_projects(projects)
    if not projs: projs = [p.project_id for p in await api._discover_project_ids()]
    if not projs: return ResultList([], cols=_LOG_COLS, title='Cloud Logs', warnings=['No GCP projects configured.'])
    flt = build_log_filter(api, query=query, product=product, namespace=namespace, service=service,
        severity=severity, resource_type=resource_type, trace_id=trace_id, hours=hours)
    body = dict(resourceNames=[f'projects/{p}' for p in projs], filter=flt, orderBy=order, pageSize=min(limit, 1000))
    raws = await api.paginate('POST', _LOG_URL, 'entries', json=body, max_items=limit, redact=redact)
    entries = [_to_entry(e, api) for e in raws]
    return ResultList(entries, cols=_LOG_COLS, title=f'Cloud Logs (last {hours:g}h)', redacted=api.redactor.count)

async def error_logs(api, projects=None, product: str = None, namespace: str = None, service: str = None,
    hours: float = 1.0, limit: int = 50, query: str = None) -> ResultList:
    "Fetch ERROR and higher severity logs scoped by product/namespace."
    res = await query_logs(api, query=query, projects=projects, product=product, namespace=namespace,
        service=service, severity='ERROR', hours=hours, limit=limit)
    res._title = f'Error Logs (last {hours:g}h)'
    return res

async def audit_logs(api, projects=None, product: str = None, hours: float = 24.0,
    kind: str = None, limit: int = 50) -> ResultList:
    "Fetch Cloud Audit Logs (activity, data_access, system_event, policy) for Datenschutz/compliance review."
    log_part = f'cloudaudit.googleapis.com%2F{kind}' if kind else 'cloudaudit.googleapis.com'
    q = f'logName : "{log_part}"'
    res = await query_logs(api, query=q, projects=projects, product=product, hours=hours, limit=limit)
    res._title = f'Cloud Audit Logs ({kind or "all"}, last {hours:g}h)'
    return res

async def http_logs(api, projects=None, product: str = None, status_min: int = None,
    hours: float = 1.0, limit: int = 50) -> ResultList:
    "Fetch HTTP request logs (Cloud Load Balancer, Cloud Run, GKE Ingress)."
    q = f'httpRequest.status >= {status_min}' if status_min else 'httpRequest.requestMethod != ""'
    res = await query_logs(api, query=q, projects=projects, product=product, hours=hours, limit=limit)
    res._title = f'HTTP Request Logs (last {hours:g}h)'
    return res

async def log_summary(api, projects=None, product: str = None, hours: float = 6.0, limit: int = 200) -> ResultList:
    "Aggregate recent ERROR logs by (project, product, service, message fingerprint) for fast triage."
    errs = await error_logs(api, projects=projects, product=product, hours=hours, limit=limit)
    cnt = Counter()
    for e in errs: cnt[(e.project, e.product or '-', e.service or e.resource_type, trunc(e.message, 80))] += 1
    rows = [dict(count=c, project=k[0], product=k[1], service=k[2], message=k[3]) for k, c in cnt.most_common(30)]
    cols = [('Count', 'count'), ('Project', 'project'), ('Product', 'product'), ('Service', 'service'), ('Message', 'message')]
    return ResultList(rows, cols=cols, title=f'Top Error Signatures (last {hours:g}h)', warnings=errs._warnings, redacted=api.redactor.count)

GROUP_OPS = dict(query=query_logs, errors=error_logs, audit=audit_logs, http=http_logs, summary=log_summary)
