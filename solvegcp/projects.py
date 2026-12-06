"GCP project discovery, IAM audit config inspection, and multi-SaaS product/namespace catalog."
# - order: 5
# - title: Projects & Products

from collections import defaultdict
from .models import Project, ProductSummary, ResultList

__all__ = ['list_projects', 'get_project', 'iam_policy', 'enabled_services', 'discover_products', 'billing_accounts', 'project_billing', 'billing_budgets', 'quota_preferences', 'GROUP_OPS']

_CRM_BASE = 'https://cloudresourcemanager.googleapis.com/v3'
_SU_BASE = 'https://serviceusage.googleapis.com/v1'
_BILL_BASE = 'https://cloudbilling.googleapis.com/v1'
_BUDGET_BASE = 'https://billingbudgets.googleapis.com/v1'
_QUOTA_BASE = 'https://cloudquotas.googleapis.com/v1'

def _to_project(raw: dict) -> Project:
    pid = raw.get('projectId') or (raw.get('name', '').split('/')[-1])
    return Project(project_id=pid, name=raw.get('displayName', pid), state=raw.get('state', 'ACTIVE'), parent=raw.get('parent', ''),
        labels=raw.get('labels', {}), created=raw.get('createTime', ''), raw=raw)

async def list_projects(api, query: str = None, active_only: bool = True, max_items: int = 100) -> ResultList:
    "List accessible GCP projects via Cloud Resource Manager v3."
    q = query or ('state:ACTIVE' if active_only else None)
    params = {'query': q} if q else {}
    raws = await api.paginate('GET', f'{_CRM_BASE}/projects:search', 'projects', params=params, max_items=max_items)
    items = [_to_project(r) for r in raws if not active_only or r.get('state', 'ACTIVE') == 'ACTIVE']
    cols = [('Project ID', 'project_id'), ('Name', 'name'), ('State', 'state'), ('Parent', 'parent'), ('Labels', 'labels')]
    return ResultList(items, cols=cols, title='GCP Projects')

async def get_project(api, project_id: str) -> Project:
    "Fetch detailed metadata for a single GCP project."
    raw = await api.get(f'{_CRM_BASE}/projects/{project_id}')
    return _to_project(raw)

async def iam_policy(api, project_id: str) -> dict:
    "Read project IAM policy including bindings and Data Access auditConfigs (read-only)."
    return await api.post_query(f'{_CRM_BASE}/projects/{project_id}:getIamPolicy', json={'options': {'requestedPolicyVersion': 3}})

async def enabled_services(api, projects=None, max_items: int = 200) -> ResultList:
    "List enabled GCP APIs per project via Service Usage API."
    async def _one(pid):
        raws = await api.paginate('GET', f'{_SU_BASE}/projects/{pid}/services', 'services',
            params={'filter': 'state:ENABLED'}, max_items=max_items)
        return [dict(project=pid, service=r.get('config', {}).get('name', r.get('name', '').split('/')[-1]),
            title=r.get('config', {}).get('title', ''), state=r.get('state', 'ENABLED')) for r in raws]
    items, warns = await api.fanout(projects, _one)
    cols = [('Project', 'project'), ('Service', 'service'), ('Title', 'title'), ('State', 'state')]
    return ResultList(items, cols=cols, title='Enabled GCP Services', warnings=warns)

async def discover_products(api, projects=None) -> ResultList:
    "Discover all SaaS products separated by labels/namespaces across shared GCP projects."
    from .resources import search_assets
    assets = await search_assets(api, projects=projects, product='', max_items=500)
    buckets = defaultdict(lambda: dict(projects=set(), resources=0, services=set(), namespaces=set(), regions=set()))
    for a in assets:
        prod = a.get('product') or '_unlabeled_'
        b = buckets[prod]
        b['projects'].add(a.get('project', ''))
        b['resources'] += 1
        if a.get('location'): b['regions'].add(a.get('location'))
        if a.get('namespace'): b['namespaces'].add(a.get('namespace'))
        if 'run.googleapis.com' in a.get('kind', '') or 'Service' in a.get('kind', ''): b['services'].add(a.get('name', ''))
    rows = []
    for prod, b in sorted(buckets.items(), key=lambda kv: (kv[0] == '_unlabeled_', -kv[1]['resources'])):
        rows.append(ProductSummary(product=prod, projects=sorted(b['projects']), resources=b['resources'], services=sorted(b['services']),
            namespaces=sorted(b['namespaces']), regions=sorted(b['regions'])))
    cols = [('Product', 'product'), ('Projects', lambda r: ', '.join(r.projects)), ('Resources', 'resources'),
        ('Namespaces', lambda r: ', '.join(r.namespaces) or '-'), ('Regions', lambda r: ', '.join(r.regions))]
    return ResultList(rows, cols=cols, title='Discovered SaaS Products (by Labels / Namespaces)', warnings=assets._warnings)

async def billing_accounts(api, open_only: bool = False, max_items: int = 100) -> ResultList:
    "List accessible Cloud Billing accounts."
    raws = await api.paginate('GET', f'{_BILL_BASE}/billingAccounts', 'billingAccounts', max_items=max_items)
    rows = [dict(account_id=r.get('name', '').split('/')[-1], display_name=r.get('displayName', ''),
        open=bool(r.get('open')), currency=r.get('currencyCode', ''), master=r.get('masterBillingAccount', ''))
        for r in raws if not open_only or r.get('open')]
    cols = [('Account ID', 'account_id'), ('Display Name', 'display_name'), ('Open', 'open'), ('Currency', 'currency')]
    return ResultList(rows, cols=cols, title='Cloud Billing Accounts')

async def project_billing(api, projects=None) -> ResultList:
    "Inspect Cloud Billing linkage and enabled state per project."
    async def _one(pid):
        r = await api.get(f'{_BILL_BASE}/projects/{pid}/billingInfo', allow_404=True)
        if not r: return []
        return [dict(project=pid, billing_enabled=bool(r.get('billingEnabled')),
            billing_account=(r.get('billingAccountName') or '').split('/')[-1] or '-')]
    items, warns = await api.fanout(projects, _one)
    cols = [('Project', 'project'), ('Billing Enabled', 'billing_enabled'), ('Billing Account', 'billing_account')]
    return ResultList(items, cols=cols, title='Project Billing Info', warnings=warns)

async def billing_budgets(api, billing_account: str = None, max_items: int = 100) -> ResultList:
    "List Cloud Billing budgets, thresholds, and Pub/Sub alert topics (auto-discovers open accounts)."
    accts = [billing_account] if billing_account else [a['account_id'] for a in await billing_accounts(api, open_only=True)]
    rows = []
    for acct in accts:
        raws = await api.paginate('GET', f'{_BUDGET_BASE}/billingAccounts/{acct}/budgets', 'budgets', max_items=max_items, allow_404=True)
        for r in raws:
            amt = (r.get('amount') or {}).get('specifiedAmount') or {}
            ths = ', '.join(f"{int(round(t.get('thresholdPercent', 0) * 100))}% ({t.get('spendBasis', 'CURRENT_SPEND')})"
                for t in r.get('thresholdRules') or [])
            topic = ((r.get('notificationsRule') or {}).get('pubsubTopic') or '').split('/')[-1] or '-'
            rows.append(dict(name=r.get('displayName', ''), billing_account=acct,
                amount=f"{amt.get('units', '?')} {amt.get('currencyCode', '')}".strip(),
                period=(r.get('budgetFilter') or {}).get('calendarPeriod', 'MONTH'), thresholds=ths or '-', pubsub_topic=topic))
    cols = [('Budget', 'name'), ('Account', 'billing_account'), ('Limit', 'amount'), ('Period', 'period'),
        ('Thresholds', 'thresholds'), ('Pub/Sub', 'pubsub_topic')]
    return ResultList(rows, cols=cols, title='Cloud Billing Budgets')

async def quota_preferences(api, projects=None, max_items: int = 200) -> ResultList:
    "List configured Cloud Quotas caps/overrides across projects."
    async def _one(pid):
        raws = await api.paginate('GET', f'{_QUOTA_BASE}/projects/{pid}/locations/global/quotaPreferences',
            'quotaPreferences', max_items=max_items, allow_404=True)
        return [dict(project=pid, service=r.get('service', ''), quota_id=r.get('quotaId', ''),
            preferred=(r.get('quotaConfig') or {}).get('preferredValue', ''),
            granted=(r.get('quotaConfig') or {}).get('grantedValue', ''), dimensions=r.get('dimensions') or {}) for r in raws]
    items, warns = await api.fanout(projects, _one)
    cols = [('Project', 'project'), ('Service', 'service'), ('Quota ID', 'quota_id'), ('Preferred', 'preferred'), ('Granted', 'granted')]
    return ResultList(items, cols=cols, title='Cloud Quota Overrides', warnings=warns)

GROUP_OPS = dict(list=list_projects, get=get_project, iam_policy=iam_policy, enabled_services=enabled_services, products=discover_products,
    billing_accounts=billing_accounts, billing=project_billing, budgets=billing_budgets, quotas=quota_preferences)
