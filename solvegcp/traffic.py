"Load Balancers, Backend Services, Cloud Armor policies, GKE Ingress/Gateway, and HTTP traffic summaries."
# - order: 10
# - title: Load Balancing & HTTP Traffic

from collections import defaultdict
from .models import Resource, TrafficSummary, ResultList
from .logs import http_logs
from .resources import search_assets
from ._display import fmt_ms, fmt_pct

__all__ = ['backend_services', 'url_maps', 'armor_policies', 'ingress_gateways', 'traffic_summary', 'GROUP_OPS']

_COMP_BASE = 'https://compute.googleapis.com/compute/v1'

async def backend_services(api, projects=None, product: str = None) -> ResultList:
    "List Compute/LB Backend Services with Cloud Armor policy, CDN, IAP, and health check attachment."
    prod = None if product == '' else api.resolve_product(product)
    async def _one(pid):
        data = await api.get(f'{_COMP_BASE}/projects/{pid}/aggregated/backendServices', allow_404=True)
        out = []
        for scope_name, entry in (data.get('items') or {}).items():
            loc = scope_name.split('/')[-1]
            for b in entry.get('backendServices', []) or []:
                name = b.get('name', '')
                lbls = b.get('labels') or {}
                if prod and not api.matches_product(lbls, name=name, product=prod): continue
                sec = (b.get('securityPolicy') or '').split('/')[-1]
                out.append(Resource(kind='BackendService', name=name, project=pid, location=loc, state='ACTIVE', labels=lbls,
                    product=api.extract_product(lbls, '', name), protocol=b.get('protocol', ''), scheme=b.get('loadBalancingScheme', ''),
                    security_policy=sec, enable_cdn=bool(b.get('enableCDN')), iap_enabled=bool((b.get('iap') or {}).get('enabled')),
                    health_checks=[h.split('/')[-1] for h in (b.get('healthChecks') or [])],
                    log_enabled=bool((b.get('logConfig') or {}).get('enable')), raw=b))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('Backend', 'name'), ('Project', 'project'), ('Scheme', 'scheme'), ('Protocol', 'protocol'),
        ('CloudArmor', lambda r: r.security_policy or 'NONE'), ('IAP', 'iap_enabled'), ('Logging', 'log_enabled')]
    return ResultList(items, cols=cols, title='Load Balancer Backend Services', warnings=warns)

async def url_maps(api, projects=None, product: str = None) -> ResultList:
    "List Load Balancer URL Maps and host routing rules."
    prod = None if product == '' else api.resolve_product(product)
    async def _one(pid):
        data = await api.get(f'{_COMP_BASE}/projects/{pid}/aggregated/urlMaps', allow_404=True)
        out = []
        for scope_name, entry in (data.get('items') or {}).items():
            loc = scope_name.split('/')[-1]
            for u in entry.get('urlMaps', []) or []:
                name = u.get('name', '')
                hosts = [h for hr in (u.get('hostRules') or []) for h in (hr.get('hosts') or [])]
                if prod and not api.matches_product({}, name=f"{name} {' '.join(hosts)}", product=prod): continue
                out.append(Resource(kind='UrlMap', name=name, project=pid, location=loc, state='ACTIVE', product=api.extract_product({}, '', name),
                    hosts=hosts, default_service=(u.get('defaultService') or '').split('/')[-1], raw=u))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('URL Map', 'name'), ('Project', 'project'), ('Location', 'location'),
        ('Hosts', lambda r: ', '.join(r.hosts[:4]) or '*'), ('Default Backend', 'default_service')]
    return ResultList(items, cols=cols, title='Load Balancer URL Maps', warnings=warns)

async def armor_policies(api, projects=None) -> ResultList:
    "List Cloud Armor security policies (WAF / DDoS / rate limiting rules)."
    async def _one(pid):
        raws = await api.paginate('GET', f'{_COMP_BASE}/projects/{pid}/global/securityPolicies', 'items', allow_404=True)
        out = []
        for p in raws:
            rules = p.get('rules') or []
            ddos = ((p.get('adaptiveProtectionConfig') or {}).get('layer7DdosDefenseConfig') or {}).get('enable', False)
            out.append(Resource(kind='CloudArmorPolicy', name=p.get('name', ''), project=pid, location='global', state='ACTIVE',
                policy_type=p.get('type', 'CLOUD_ARMOR'), rule_count=len(rules), adaptive_ddos=bool(ddos),
                description=p.get('description', ''), raw=p))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('Policy', 'name'), ('Project', 'project'), ('Type', 'policy_type'),
        ('Rules', 'rule_count'), ('Adaptive DDoS', 'adaptive_ddos')]
    return ResultList(items, cols=cols, title='Cloud Armor Security Policies', warnings=warns)

async def ingress_gateways(api, projects=None, product: str = None) -> ResultList:
    "Discover GKE Ingress and Gateway API resources via Cloud Asset Inventory."
    types = ['networking.k8s.io/Ingress', 'gateway.networking.k8s.io/Gateway', 'gateway.networking.k8s.io/HTTPRoute']
    res = await search_assets(api, projects=projects, product=product, asset_types=types)
    res._title = 'GKE Ingress & Gateway Resources'
    return res

def _parse_latency_ms(val) -> float | None:
    if not val: return None
    s = str(val).strip()
    if s.endswith('s'):
        try: return float(s[:-1]) * 1000.0
        except ValueError: return None
    return None

async def traffic_summary(api, projects=None, product: str = None, hours: float = 1.0, limit: int = 300) -> ResultList:
    "Summarize HTTP traffic volume, 4xx/5xx error rates, and p95 latency per (project, product)."
    entries = await http_logs(api, projects=projects, product=product, hours=hours, limit=limit)
    groups = defaultdict(lambda: dict(requests=0, ok_2xx=0, err_4xx=0, err_5xx=0, lats=[]))
    for e in entries:
        hr = e.get('http_request') or {}
        st = int(hr.get('status') or 0)
        key = (e.project, e.product or e.service or '_unlabeled_')
        g = groups[key]
        g['requests'] += 1
        if 200 <= st < 400: g['ok_2xx'] += 1
        elif 400 <= st < 500: g['err_4xx'] += 1
        elif st >= 500: g['err_5xx'] += 1
        lat = _parse_latency_ms(hr.get('latency'))
        if lat is not None: g['lats'].append(lat)
    rows = []
    for (pid, prod), g in sorted(groups.items(), key=lambda kv: -kv[1]['requests']):
        lats = sorted(g['lats'])
        p95 = lats[int(0.95 * (len(lats) - 1))] if lats else None
        req = g['requests'] or 1
        rows.append(TrafficSummary(project=pid, product=prod, requests=g['requests'], ok_2xx=g['ok_2xx'], error_4xx=g['err_4xx'],
            error_5xx=g['err_5xx'], error_rate=round(g['err_5xx'] / req, 4), p95_ms=round(p95, 1) if p95 is not None else None))
    cols = [('Project', 'project'), ('Product', 'product'), ('Requests', 'requests'), ('4xx', 'error_4xx'), ('5xx', 'error_5xx'),
        ('5xx Rate', lambda r: fmt_pct(r.error_rate)), ('p95', lambda r: fmt_ms(r.p95_ms))]
    return ResultList(rows, cols=cols, title=f'HTTP Traffic Summary (last {hours:g}h)', warnings=entries._warnings, redacted=api.redactor.count)

GROUP_OPS = dict(backends=backend_services, url_maps=url_maps, armor=armor_policies, ingress=ingress_gateways, summary=traffic_summary)
