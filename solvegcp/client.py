"Async-first, strictly read-only GCP client with ghapi-style discoverable groups and multi-project fan-out."
# - order: 2
# - title: GCP API Client

import asyncio, inspect, os
from datetime import datetime, timedelta, timezone
import httpx
from fastcore.basics import store_attr
from fastcore.foundation import L
from ._auth import GcpAuth, assert_read_only
from ._display import md_table
from .redact import Redactor

__all__ = ['GcpApi', 'GcpError', 'EndpointGroup', 'EU_REGIONS', 'iso_ago', 'run_sync']

EU_REGIONS = frozenset({'eu', 'eur4', 'eur5', 'eur7', 'eur8', 'europe', 'europe-west1', 'europe-west3', 'europe-west4', 'europe-west6',
    'europe-west8', 'europe-west9', 'europe-west10', 'europe-west12', 'europe-north1', 'europe-north2', 'europe-central2',
    'europe-southwest1'})

class GcpError(RuntimeError):
    "Structured error returned by a Google Cloud REST API."
    def __init__(self, status: int, message: str, url: str = '', detail=None):
        super().__init__(f'GCP API {status} ({url}): {message}')
        store_attr()

def iso_ago(hours: float = None, minutes: float = None, days: float = None) -> str:
    "Return an RFC3339 UTC timestamp offset into the past."
    delta = timedelta(hours=hours or 0, minutes=minutes or 0, days=days or 0)
    return (datetime.now(timezone.utc) - delta).strftime('%Y-%m-%dT%H:%M:%SZ')

def run_sync(coro):
    "Run a coroutine synchronously; works from scripts and safely reports running-loop conflicts."
    try: loop = asyncio.get_running_loop()
    except RuntimeError: loop = None
    if loop and loop.is_running():
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex: return ex.submit(asyncio.run, coro).result()
    return asyncio.run(coro)

def _sync_wrap(fn):
    "Wrap an async callable so calling it executes synchronously when GcpApi(sync=True)."
    def _wrapped(*args, **kwargs):
        res = fn(*args, **kwargs)
        return run_sync(res) if inspect.isawaitable(res) else res
    _wrapped.__name__, _wrapped.__doc__ = fn.__name__, fn.__doc__
    _wrapped.__signature__ = inspect.signature(fn)
    return _wrapped

class EndpointGroup:
    "Discoverable ghapi-style group of related GCP inspection operations."
    def __init__(self, api, name: str, doc: str = ''):
        self._api, self._name, self.__doc__ = api, name, doc
        self._ops = {}

    def register(self, fn, name: str = None):
        "Bind an operation function to this group (auto-wrapped for sync mode if enabled)."
        op_name = name or fn.__name__
        async def _bound(*args, **kwargs): return await fn(self._api, *args, **kwargs)
        sig = inspect.signature(fn)
        params = list(sig.parameters.values())[1:]
        _bound.__name__, _bound.__doc__ = op_name, fn.__doc__
        _bound.__signature__ = sig.replace(parameters=params)
        target = _sync_wrap(_bound) if self._api.sync else _bound
        self._ops[op_name] = target
        setattr(self, op_name, target)
        return target

    def _op_rows(self):
        rows = []
        for k, fn in sorted(self._ops.items()):
            doc = (fn.__doc__ or '').strip().splitlines()[0] if fn.__doc__ else ''
            rows.append(dict(op=f'{self._name}.{k}{inspect.signature(fn)}', doc=doc))
        return rows

    def __dir__(self): return sorted(self._ops.keys())

    def __repr__(self):
        hdr = f'GcpGroup({self._name}): {self.__doc__}'
        lines = [f"  {r['op']}: {r['doc']}" for r in self._op_rows()]
        return '\n'.join([hdr] + lines)

    def _repr_markdown_(self):
        return md_table(self._op_rows(), [('Operation', 'op'), ('Description', 'doc')], title=f'gcp.{self._name} — {self.__doc__}')

class GcpApi:
    "Async-first, strictly read-only GCP client for multi-SaaS platforms (sync=True supported)."
    def __init__(self, projects=None, product: str = None, namespace: str = None, label_key: str = 'product', env: str = None,
        sync: bool = False, redact: bool = True, redact_ips: bool = True, eu_regions=None, token: str = None,
        credentials=None, impersonate_sa: str = None, quota_project: str = None, timeout: float = 30.0,
        max_concurrency: int = 12, transport=None):
        projs = self._parse_projects(projects)
        self.project_ids = L(projs)
        self.product, self.namespace, self.label_key, self.env = product, namespace, label_key, env
        self.sync, self.redact_enabled, self.timeout, self.max_concurrency = sync, redact, timeout, max_concurrency
        self.eu_regions = frozenset(eu_regions) if eu_regions else EU_REGIONS
        self.auth = GcpAuth(token=token, credentials=credentials, impersonate_sa=impersonate_sa, quota_project=quota_project)
        self.redactor = Redactor(enabled=redact, redact_ips=redact_ips)
        self._transport = transport
        self._client = None
        self._groups = {}
        self._register_builtin_groups()

    @staticmethod
    def _parse_projects(projects) -> list:
        if projects is None:
            env_p = os.environ.get('SOLVEGCP_PROJECTS') or os.environ.get('GOOGLE_CLOUD_PROJECTS') or os.environ.get('GOOGLE_CLOUD_PROJECT')
            if not env_p: return []
            return [p.strip() for p in env_p.split(',') if p.strip()]
        if isinstance(projects, str): return [p.strip() for p in projects.split(',') if p.strip()]
        return [str(p).strip() for p in projects if str(p).strip()]

    def _register_builtin_groups(self):
        import importlib
        specs = [('projects', 'Discover accessible GCP projects, IAM audit configs, and SaaS products/namespaces.'),  # chkstyle: ignore-node
            ('resources', 'Inspect Cloud Asset Inventory, Cloud Run, GKE, Cloud SQL, GCS, and Pub/Sub.'),
            ('artifacts', 'Inspect Artifact Registry Python/Docker repositories, packages, and versions.'),
            ('iam', 'Inspect IAM service accounts, SA IAM policies, and Workload Identity Federation.'),
            ('logs', 'Query Cloud Logging entries, errors, audit logs, and HTTP request logs (auto-redacted).'),
            ('monitoring', 'Inspect metrics, SLOs, error budgets, uptime checks, and alert policies.'),
            ('traces', 'Inspect Cloud Trace latencies, slow/error traces, and span waterfalls.'),
            ('traffic', 'Inspect Load Balancers, Backend Services, Cloud Armor, GKE Ingress/Gateway, and HTTP traffic.'),
            ('privacy', 'Datenschutz & Security audits: EU residency, public exposure, CMEK, VPC-SC, audit logs.'),
            ('availability', 'Availability & HA audits: SLOs, uptime, SQL/GKE/Run resilience, health & investigation.')]
        for gname, gdoc in specs:
            mod = importlib.import_module(f'solvegcp.{gname}')
            grp = EndpointGroup(self, gname, gdoc)
            for op_name, fn in mod.GROUP_OPS.items(): grp.register(fn, op_name)
            self._groups[gname] = grp
            setattr(self, gname, grp)

    def _http(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed: self._client = httpx.AsyncClient(timeout=self.timeout, transport=self._transport)
        return self._client

    async def aclose(self):
        "Close the underlying async HTTP client."
        if self._client and not self._client.is_closed: await self._client.aclose()

    async def __aenter__(self): return self
    async def __aexit__(self, *args): await self.aclose()

    def resolve_projects(self, projects=None) -> L:
        "Resolve explicit projects override or fall back to client defaults."
        if projects is not None: return L(self._parse_projects(projects))
        return L(self.project_ids)

    def resolve_product(self, product=None) -> str | None:
        "Resolve explicit product override or client default."
        return self.product if product is None else product

    def resolve_namespace(self, namespace=None, product=None) -> str | None:
        "Resolve GKE namespace override, defaulting to client namespace or product name."
        if namespace is not None: return namespace
        if self.namespace is not None: return self.namespace
        return self.resolve_product(product)

    def scope(self, projects=None, product: str = None, namespace: str = None, env: str = None) -> 'GcpApi':
        "Return a lightweight scoped GcpApi sharing auth, redactor, and transport."
        cp = GcpApi(projects=self.resolve_projects(projects), product=self.resolve_product(product),
            namespace=namespace if namespace is not None else self.namespace, label_key=self.label_key,
            env=self.env if env is None else env, sync=self.sync, redact=self.redact_enabled, redact_ips=self.redactor.redact_ips,
            eu_regions=self.eu_regions, timeout=self.timeout, max_concurrency=self.max_concurrency, transport=self._transport)
        cp.auth, cp.redactor, cp._client = self.auth, self.redactor, self._client
        return cp

    def matches_product(self, labels: dict = None, name: str = '', namespace: str = '', product: str = None) -> bool:
        "Check whether a GCP resource matches the active SaaS product/env filter."
        prod = self.resolve_product(product)
        lbls = labels or {}
        if self.env and lbls.get('env', lbls.get('environment')) not in (None, self.env): return False
        if not prod: return True
        p = prod.lower()
        for k in (self.label_key, 'product', 'app', 'service', 'saas', 'app.kubernetes.io/part-of'):
            if str(lbls.get(k, '')).lower() == p: return True
        if namespace and namespace.lower() == p: return True
        low = (name or '').lower()
        return p in low.split('/')[-1]

    def extract_product(self, labels: dict = None, namespace: str = '', name: str = '') -> str | None:
        "Infer the SaaS product label/namespace from resource metadata."
        lbls = labels or {}
        for k in (self.label_key, 'product', 'saas', 'app', 'service', 'app.kubernetes.io/part-of'):
            if lbls.get(k): return str(lbls[k])
        if namespace and namespace not in ('default', 'kube-system', 'kube-public', 'gke-system', 'gmp-system'): return namespace
        return None

    async def request(self, method: str, url: str, params: dict = None, json: dict = None,
        redact: bool = None, allow_404: bool = False) -> dict:
        "Execute a strictly read-only GCP REST API call with optional automatic PII redaction."
        assert_read_only(method, url)
        hdrs = self.auth.headers()
        resp = await self._http().request(method.upper(), url, params=params, json=json, headers=hdrs)
        if allow_404 and resp.status_code == 404: return {}
        if resp.status_code >= 400:
            try: err = resp.json().get('error', {})
            except Exception: err = dict(message=resp.text[:300])
            msg = err.get('message', resp.text[:300]) if isinstance(err, dict) else str(err)
            raise GcpError(resp.status_code, msg, url=url, detail=err)
        data = resp.json() if resp.content else {}
        do_redact = self.redact_enabled if redact is None else redact
        return self.redactor.scrub(data) if do_redact else data

    async def get(self, url: str, params: dict = None, redact: bool = None, allow_404: bool = False) -> dict:
        "Perform a read-only HTTP GET request."
        return await self.request('GET', url, params=params, redact=redact, allow_404=allow_404)

    async def post_query(self, url: str, json: dict = None, params: dict = None, redact: bool = None, allow_404: bool = False) -> dict:
        "Perform a strictly whitelisted read-only GCP query POST request."
        return await self.request('POST', url, params=params, json=json, redact=redact, allow_404=allow_404)

    async def paginate(self, method: str, url: str, items_key: str, params: dict = None, json: dict = None,
        max_items: int = 200, redact: bool = None, allow_404: bool = False) -> L:
        "Iterate GCP nextPageToken pagination up to max_items."
        out, tok = [], None
        base_params, base_json = dict(params or {}), dict(json or {})
        while len(out) < max_items:
            p, j = dict(base_params), dict(base_json)
            if tok:
                if method.upper() == 'GET': p['pageToken'] = tok
                else: j['pageToken'] = tok
            data = await self.request(method, url, params=p or None, json=j or None, redact=redact, allow_404=allow_404)
            batch = data.get(items_key, []) or []
            out.extend(batch)
            tok = data.get('nextPageToken')
            if not tok or not batch: break
        return L(out[:max_items])

    async def fanout(self, projects, fn) -> tuple[L, list[str]]:
        "Run an async per-project query in parallel across shared projects, capturing non-fatal warnings."
        projs = self.resolve_projects(projects)
        if not projs: projs = L([p.project_id for p in await self._discover_project_ids()])
        if not projs: return L(), ['No GCP projects configured. Pass projects=[...] or call init(projects=[...]).']
        sem = asyncio.Semaphore(self.max_concurrency)
        warnings = []
        async def _run(pid):
            async with sem:
                try: return await fn(pid)
                except GcpError as e:
                    warnings.append(f'{pid}: HTTP {e.status} ({e.message[:100]})')
                    return []
                except Exception as e:
                    warnings.append(f'{pid}: {type(e).__name__}: {str(e)[:100]}')
                    return []
        results = await asyncio.gather(*[_run(p) for p in projs])
        flat = L()
        for r in results:
            if isinstance(r, list): flat.extend(r)
            elif r is not None: flat.append(r)
        return flat, warnings

    async def _discover_project_ids(self):
        from .projects import list_projects
        return await list_projects(self, active_only=True)

    def __dir__(self): return sorted(list(self._groups.keys()) + ['project_ids', 'product', 'namespace', 'scope', 'aclose'])

    def __repr__(self):
        mode = 'sync' if self.sync else 'async'
        red = 'ON' if self.redact_enabled else 'OFF'
        hdr = f'GcpApi(projects={list(self.project_ids)}, product={self.product!r}, mode={mode}, read_only=True, redact={red})'
        lines = [f'  {k:14s} {g.__doc__}' for k, g in self._groups.items()]
        return '\n'.join([hdr] + lines)

    def _repr_markdown_(self):
        rows = [dict(group=f'gcp.{k}', description=g.__doc__, ops=len(g._ops)) for k, g in self._groups.items()]
        foot = f"Projects: {', '.join(self.project_ids) or 'auto'} | Product: {self.product or 'ALL'} | Read-Only: ON | PII Redaction: {'ON' if self.redact_enabled else 'OFF'}"
        return md_table(rows, [('Group', 'group'), ('Description', 'description'), ('Ops', 'ops')], title='GcpApi Groups', footer=foot)
