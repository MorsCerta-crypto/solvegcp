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
