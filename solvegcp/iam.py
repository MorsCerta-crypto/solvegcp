"Read-only IAM inspectors for service accounts, IAM policies, and Workload Identity Federation."
# - order: 8
# - title: IAM & Workload Identity

from .models import Resource, ResultList

__all__ = ['service_accounts', 'sa_iam_policy', 'wif_pools', 'wif_providers', 'GROUP_OPS']

_IAM_BASE = 'https://iam.googleapis.com/v1'

async def service_accounts(api, projects=None, max_items: int = 200) -> ResultList:
    "List IAM service accounts across projects."
    async def _one(pid):
        raws = await api.paginate('GET', f'{_IAM_BASE}/projects/{pid}/serviceAccounts', 'accounts', max_items=max_items, allow_404=True)
        return [Resource(kind='ServiceAccount', name=r.get('email', '').split('@')[0], email=r.get('email', ''),
            display_name=r.get('displayName', ''), project=pid, location='global', disabled=bool(r.get('disabled')),
            state='DISABLED' if r.get('disabled') else 'ACTIVE', raw=r) for r in raws]
    items, warns = await api.fanout(projects, _one)
    cols = [('Email', 'email'), ('Display Name', 'display_name'), ('Project', 'project'), ('State', 'state')]
    return ResultList(items, cols=cols, title='IAM Service Accounts', warnings=warns)

async def sa_iam_policy(api, project_id: str, email: str) -> ResultList:
    "Read IAM policy bindings on a service account (e.g. Workload Identity impersonation bindings)."
    data = await api.post_query(f'{_IAM_BASE}/projects/{project_id}/serviceAccounts/{email}:getIamPolicy',
        json={'options': {'requestedPolicyVersion': 3}})
    rows = [dict(role=b.get('role', ''), member=m, condition=(b.get('condition') or {}).get('expression', ''))
        for b in data.get('bindings', []) or [] for m in b.get('members', []) or []]
    cols = [('Role', 'role'), ('Member', 'member'), ('Condition', lambda r: r.get('condition') or '-')]
    return ResultList(rows, cols=cols, title=f'Service Account IAM Policy: {email}')

async def wif_pools(api, projects=None, location: str = 'global', show_deleted: bool = False) -> ResultList:
    "List Workload Identity Pools across projects."
    async def _one(pid):
        params = {'showDeleted': 'true'} if show_deleted else None
        raws = await api.paginate('GET', f'{_IAM_BASE}/projects/{pid}/locations/{location}/workloadIdentityPools',
            'workloadIdentityPools', params=params, allow_404=True)
        return [Resource(kind='WifPool', name=r.get('name', '').split('/')[-1], full_name=r.get('name', ''),
            display_name=r.get('displayName', ''), project=pid, location=location,
            disabled=bool(r.get('disabled')), state=r.get('state', 'ACTIVE'), raw=r) for r in raws]
    items, warns = await api.fanout(projects, _one)
    cols = [('Pool', 'name'), ('Project', 'project'), ('Display Name', 'display_name'), ('State', 'state'), ('Disabled', 'disabled')]
    return ResultList(items, cols=cols, title='Workload Identity Pools', warnings=warns)

async def wif_providers(api, project_id: str, pool: str, location: str = 'global', show_deleted: bool = False) -> ResultList:
    "List OIDC/AWS providers inside a Workload Identity Pool."
    params = {'showDeleted': 'true'} if show_deleted else None
    url = f'{_IAM_BASE}/projects/{project_id}/locations/{location}/workloadIdentityPools/{pool}/providers'
    raws = await api.paginate('GET', url, 'workloadIdentityPoolProviders', params=params, allow_404=True)
    items = [Resource(kind='WifProvider', name=r.get('name', '').split('/')[-1], full_name=r.get('name', ''), project=project_id,
        location=location, pool=pool, issuer_uri=(r.get('oidc') or {}).get('issuerUri', ''), attribute_condition=r.get('attributeCondition', ''),
        disabled=bool(r.get('disabled')), state=r.get('state', 'ACTIVE'), raw=r) for r in raws]
    cols = [('Provider', 'name'), ('Pool', 'pool'), ('Issuer', 'issuer_uri'), ('Condition', 'attribute_condition'), ('State', 'state')]
    return ResultList(items, cols=cols, title=f'Workload Identity Providers ({project_id}/{pool})')

GROUP_OPS = dict(service_accounts=service_accounts, sa_policy=sa_iam_policy, wif_pools=wif_pools, wif_providers=wif_providers)
