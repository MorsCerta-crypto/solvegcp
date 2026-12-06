"Tests for GcpApi async/sync modes, discoverability, read-only enforcement, scoping, and solvemail top-level API."

import pytest, solvegcp
from solvegcp import GcpApi, ReadOnlyViolation

def test_discoverability_makes_zero_network_calls():
    api = GcpApi(projects=['plat-prod'], product='billing', token='tok')
    txt = repr(api)
    assert 'logs' in txt and 'privacy' in txt and 'availability' in txt
    assert 'read_only=True' in txt and 'redact=ON' in txt
    assert 'logs.errors' in repr(api.logs)
    assert 'privacy.audit' in repr(api.privacy)
    assert 'GcpApi Groups' in api._repr_markdown_()
    assert 'gcp.logs' in api.logs._repr_markdown_()

async def test_client_blocks_mutating_requests(gcp):
    with pytest.raises(ReadOnlyViolation):
        await gcp.request('DELETE', 'https://run.googleapis.com/v2/projects/plat-prod/locations/eu/services/x')
    with pytest.raises(ReadOnlyViolation):
        await gcp.request('POST', 'https://cloudresourcemanager.googleapis.com/v3/projects/plat-prod:setIamPolicy', json={})

def test_sync_mode_client_and_top_level(mock_gcp):
    api = solvegcp.init(projects=['plat-prod'], product='billing', sync=True, token='test-token')
    assert api.sync is True
    svcs = solvegcp.services()
    assert len(svcs) == 1
    assert svcs[0].name == 'billing-api'
    projs = api.projects.list()
    assert len(projs) == 2

async def test_scope_switches_product_cleanly(gcp):
    billing = gcp.scope(product='billing')
    crm = gcp.scope(product='crm')
    b_svcs = await billing.resources.run()
    c_svcs = await crm.resources.run()
    assert [s.name for s in b_svcs] == ['billing-api']
    assert [s.name for s in c_svcs] == ['crm-worker']
    await gcp.aclose()

def test_auth_refreshes_with_httpx_and_picks_up_quota_project(monkeypatch):
    from solvegcp._auth import GcpAuth, _HttpxRequest
    class _FakeCreds:
        valid, token, quota_project_id, req = False, None, 'ease-artifacts', None
        def refresh(self, request): self.req, self.token, self.valid = request, 'refreshed-tok', True
    fake = _FakeCreds()
    monkeypatch.setattr('google.auth.default', lambda scopes=None: (fake, None))
    hdrs = GcpAuth().headers()
    assert isinstance(fake.req, _HttpxRequest)
    assert hdrs['Authorization'] == 'Bearer refreshed-tok' and hdrs['x-goog-user-project'] == 'ease-artifacts'

async def test_platform_ops_artifacts_iam_billing_secrets(gcp):
    repos = await gcp.artifacts.repos()
    assert len(repos) == 1 and repos[0].name == 'py-repo' and repos[0].format == 'PYTHON'
    pkgs = await gcp.artifacts.packages('plat-prod', 'py-repo')
    vers = await gcp.artifacts.versions('plat-prod', 'py-repo', 'demo-pkg')
    assert [p.name for p in pkgs] == ['demo-pkg'] and [v.name for v in vers] == ['1.0.0']
    sas = await gcp.iam.service_accounts()
    pol = await gcp.iam.sa_policy('plat-prod', sas[0].email)
    pools = await gcp.iam.wif_pools()
    provs = await gcp.iam.wif_providers('plat-prod', 'gh')
    assert sas[0].email == 'ci-reader@plat-prod.iam.gserviceaccount.com' and pol[0]['role'] == 'roles/iam.workloadIdentityUser'
    assert pools[0].name == 'gh' and provs[0].name == 'gha'
    accts, bill = await gcp.projects.billing_accounts(), await gcp.projects.billing()
    secs = await gcp.resources.secrets()
    assert accts[0]['open'] is True and bill[0]['billing_enabled'] is True
    assert secs[0].name == 'billing-dsn' and secs[0].location == 'europe-west3' and bool(secs[0].kms_key)
    budgs, qts = await gcp.projects.budgets(), await gcp.projects.quotas()
    assert budgs[0]['amount'] == '50 EUR' and budgs[0]['pubsub_topic'] == 'billing-alerts'
    assert qts[0]['service'] == 'aiplatform.googleapis.com' and qts[0]['granted'] == '60'
    await gcp.aclose()
