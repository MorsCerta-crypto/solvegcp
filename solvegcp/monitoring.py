"Cloud Monitoring metrics, SLOs/error budgets, uptime checks, and alerting policies."
# - order: 8
# - title: Cloud Monitoring & SLOs

from .client import iso_ago
from .models import TimeSeries, SloStatus, UptimeCheck, AlertPolicy, ResultList
from ._display import md_badge, fmt_pct

__all__ = ['time_series', 'metric_presets', 'slos', 'uptime_checks', 'alert_policies', 'GROUP_OPS', 'METRIC_PRESETS']

_MON_BASE = 'https://monitoring.googleapis.com/v3'

METRIC_PRESETS = dict(run_requests='run.googleapis.com/request_count', run_latencies='run.googleapis.com/request_latencies',
    run_cpu='run.googleapis.com/container/cpu/utilizations', run_memory='run.googleapis.com/container/memory/utilizations',
    lb_requests='loadbalancing.googleapis.com/https/request_count', lb_latencies='loadbalancing.googleapis.com/https/total_latencies',
    lb_backend_latencies='loadbalancing.googleapis.com/https/backend_latencies', gke_cpu='kubernetes.io/container/cpu/core_usage_time',
    gke_memory='kubernetes.io/container/memory/used_bytes', gke_restarts='kubernetes.io/container/restart_count',
    sql_cpu='cloudsql.googleapis.com/database/cpu/utilization', sql_connections='cloudsql.googleapis.com/database/network/connections',
    sql_disk='cloudsql.googleapis.com/database/disk/utilization')

def _point_val(pt: dict) -> float | None:
    v = pt.get('value') or {}
    for k in ('doubleValue', 'int64Value'):
        if k in v: return float(v[k])
    if 'distributionValue' in v: return float((v['distributionValue'] or {}).get('mean', 0.0))
    return None


def _series_rows(api, raws, pid, mtype, prod, ns):
    out = []
    for ts in raws:
        ml = (ts.get('metric') or {}).get('labels') or {}
        rl = (ts.get('resource') or {}).get('labels') or {}
        ul = ((ts.get('metadata') or {}).get('userLabels')) or {}
        merged = {**rl, **ml, **ul}
        svc = rl.get('service_name') or rl.get('backend_target_name') or rl.get('database_id') or rl.get('container_name', '')
        r_ns = rl.get('namespace_name', '')
        if prod and not api.matches_product(merged, name=svc, namespace=r_ns, product=prod): continue
        if not prod and ns and r_ns and r_ns != ns: continue
        vals = [v for p in (ts.get('points') or []) if (v := _point_val(p)) is not None]
        out.append(TimeSeries(metric=mtype, project=pid, resource_type=(ts.get('resource') or {}).get('type', ''), service=svc,
            namespace=r_ns, product=api.extract_product(merged, r_ns, svc), labels=merged, latest=round(vals[0], 4) if vals else None,
            avg=round(sum(vals) / len(vals), 4) if vals else None, max=round(max(vals), 4) if vals else None, points=len(vals), raw=ts))
    return out

async def time_series(api, metric: str, projects=None, product: str = None, namespace: str = None, extra_filter: str = None,
    hours: float = 1.0, align_seconds: int = 60, aligner: str = 'ALIGN_MEAN', max_series: int = 100) -> ResultList:
    "Query Cloud Monitoring time series by metric type or preset name (e.g. 'run_requests', 'lb_requests')."
    mtype = METRIC_PRESETS.get(metric, metric)
    prod = None if product == '' else api.resolve_product(product)
    ns = api.resolve_namespace(namespace, product=prod)
    start, end = iso_ago(hours=hours), iso_ago(hours=0)
    async def _one(pid):
        f_parts = [f'metric.type = "{mtype}"']
        if extra_filter: f_parts.append(extra_filter)
        params = {'filter': ' AND '.join(f_parts), 'interval.startTime': start, 'interval.endTime': end,
            'aggregation.alignmentPeriod': f'{align_seconds}s', 'aggregation.perSeriesAligner': aligner}
        raws = await api.paginate('GET', f'{_MON_BASE}/projects/{pid}/timeSeries', 'timeSeries',
            params=params, max_items=max_series)
        return _series_rows(api, raws, pid, mtype, prod, ns)
    items, warns = await api.fanout(projects, _one)
    cols = [('Project', 'project'), ('Product', lambda r: r.get('product') or '-'),
        ('Service', 'service'), ('Latest', 'latest'), ('Avg', 'avg'), ('Max', 'max'), ('Points', 'points')]
    return ResultList(items, cols=cols, title=f'Metric: {mtype} (last {hours:g}h)', warnings=warns)

async def metric_presets(api) -> ResultList:
    "List built-in metric preset names for Cloud Run, Load Balancer, GKE, and Cloud SQL."
    rows = [dict(preset=k, metric_type=v) for k, v in METRIC_PRESETS.items()]
    return ResultList(rows, cols=[('Preset', 'preset'), ('Metric Type', 'metric_type')], title='Monitoring Metric Presets')

async def slos(api, projects=None, product: str = None) -> ResultList:
    "Inspect Cloud Monitoring Services and SLO targets across projects."
    prod = None if product == '' else api.resolve_product(product)
    async def _one(pid):
        svcs = await api.paginate('GET', f'{_MON_BASE}/projects/{pid}/services', 'services', allow_404=True)
        out = []
        for s in svcs:
            sname = s.get('name', '')
            disp = s.get('displayName') or sname.split('/')[-1]
            lbls = s.get('userLabels') or {}
            if prod and not api.matches_product(lbls, name=disp, product=prod): continue
            slo_raws = await api.paginate('GET', f'{_MON_BASE}/{sname}/serviceLevelObjectives', 'serviceLevelObjectives', allow_404=True)
            for sl in slo_raws:
                goal = sl.get('goal')
                out.append(SloStatus(project=pid, service=disp, product=api.extract_product(lbls, '', disp), slo_name=sl.get('name', ''),
                    slo=sl.get('displayName') or sl.get('name', '').split('/')[-1], goal=goal, rolling_period=sl.get('rollingPeriod', ''),
                    calendar_period=sl.get('calendarPeriod', ''), status='OK' if goal else 'WARN', raw=sl))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('Project', 'project'), ('Service', 'service'), ('Product', lambda r: r.get('product') or '-'),
        ('SLO', 'slo'), ('Goal', lambda r: fmt_pct(r.goal)), ('Window', lambda r: r.rolling_period or r.calendar_period or '-')]
    return ResultList(items, cols=cols, title='Service Level Objectives (SLOs)', warnings=warns)

async def uptime_checks(api, projects=None, product: str = None) -> ResultList:
    "List Cloud Monitoring Uptime Check configurations."
    prod = None if product == '' else api.resolve_product(product)
    async def _one(pid):
        raws = await api.paginate('GET', f'{_MON_BASE}/projects/{pid}/uptimeCheckConfigs', 'uptimeCheckConfigs', allow_404=True)
        out = []
        for r in raws:
            disp = r.get('displayName') or r.get('name', '').split('/')[-1]
            lbls = r.get('userLabels') or {}
            if prod and not api.matches_product(lbls, name=disp, product=prod): continue
            mr = (r.get('monitoredResource') or {}).get('labels') or {}
            http = r.get('httpCheck') or {}
            out.append(UptimeCheck(project=pid, name=disp, product=api.extract_product(lbls, '', disp), host=mr.get('host', ''),
                path=http.get('path', '/'), use_ssl=bool(http.get('useSsl', True)), period=r.get('period', ''),
                timeout=r.get('timeout', ''), regions=r.get('selectedRegions') or ['GLOBAL'], raw=r))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('Check', 'name'), ('Project', 'project'), ('Host', 'host'), ('Path', 'path'),
        ('Period', 'period'), ('Regions', lambda r: ', '.join(r.regions))]
    return ResultList(items, cols=cols, title='Uptime Checks', warnings=warns)

async def alert_policies(api, projects=None, product: str = None, enabled_only: bool = False) -> ResultList:
    "List Cloud Monitoring Alert Policies."
    prod = None if product == '' else api.resolve_product(product)
    async def _one(pid):
        raws = await api.paginate('GET', f'{_MON_BASE}/projects/{pid}/alertPolicies', 'alertPolicies', allow_404=True)
        out = []
        for r in raws:
            disp = r.get('displayName') or r.get('name', '').split('/')[-1]
            lbls = r.get('userLabels') or {}
            en = bool(r.get('enabled', True))
            if enabled_only and not en: continue
            if prod and not api.matches_product(lbls, name=disp, product=prod): continue
            out.append(AlertPolicy(project=pid, name=disp, enabled=en, product=api.extract_product(lbls, '', disp),
                conditions=len(r.get('conditions') or []), channels=len(r.get('notificationChannels') or []),
                combiner=r.get('combiner', ''), raw=r))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('Policy', 'name'), ('Project', 'project'), ('Product', lambda r: r.get('product') or '-'),
        ('Enabled', lambda r: md_badge('OK' if r.enabled else 'WARN')), ('Conditions', 'conditions'), ('Channels', 'channels')]
    return ResultList(items, cols=cols, title='Alert Policies', warnings=warns)

GROUP_OPS = dict(metrics=time_series, presets=metric_presets, slos=slos, uptime=uptime_checks, alerts=alert_policies)
