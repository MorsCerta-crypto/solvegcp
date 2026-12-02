"Tests for projects, resources, logs, monitoring, traces, and traffic helpers."

import solvegcp

async def test_projects_and_product_discovery(gcp):
    projs = await gcp.projects.list()
    assert len(projs) == 2
    assert projs[0].project_id == 'plat-prod'
    prods = await gcp.projects.products()
    names = [p.product for p in prods]
    assert 'billing' in names and 'crm' in names and '_unlabeled_' in names
    svcs = await gcp.projects.enabled_services()
    assert svcs[0]['service'] == 'run.googleapis.com'
    await gcp.aclose()

async def test_resources_inventory_and_product_filtering(gcp):
    all_r = await gcp.resources.all()
    assert len(all_r) == 10
    billing_r = await gcp.resources.all(product='billing')
    assert len(billing_r) == 5
    assert all(r.product == 'billing' for r in billing_r)
    assets = await gcp.resources.assets(product='crm')
    assert len(assets) == 1 and assets[0].namespace == 'crm'
    await gcp.aclose()

async def test_logs_auto_redacts_pii_and_secrets(gcp):
    errs = await gcp.logs.errors(product='billing')
    assert len(errs) == 2
    msg = errs[0].message
    assert 'alice@example.com' not in msg
    assert '[REDACTED:EMAIL]' in msg
    assert 'DE89370400440532013000' not in msg
    assert 'secret_tok_99' not in msg
    assert '203.0.113.42' not in msg
    assert errs[0].trace_id == 'abc123def4567890'
    sigs = await gcp.logs.summary(product='billing')
    assert len(sigs) >= 1
    await gcp.aclose()

async def test_monitoring_metrics_slos_uptime_alerts(gcp):
    ts = await gcp.monitoring.metrics('run_latencies', product='billing')
    assert len(ts) == 1 and ts[0].max == 120.5
    s = await gcp.monitoring.slos(product='billing')
    assert len(s) == 1 and s[0].goal == 0.999
    up = await gcp.monitoring.uptime(product='billing')
    assert len(up) == 1 and up[0].host == 'billing.example.eu'
    al = await gcp.monitoring.alerts(product='billing')
    assert len(al) == 1 and al[0].enabled is True
    await gcp.aclose()

async def test_traces_and_waterfall_display(gcp):
    slow = await gcp.traces.slow(min_ms=500, product='billing')
    assert len(slow) == 1
    tr = slow[0]
    assert tr.duration_ms == 850.0 and tr.has_error is True and tr.span_count == 2
    assert 'alice@example.com' not in str(tr.spans[0].labels)
    md = tr._repr_markdown_()
    assert 'POST /api/billing/charge' in md and 'SQL INSERT invoices' in md
    fetched = await gcp.traces.get('abc123def4567890')
    assert fetched.trace_id == 'abc123def4567890'
    await gcp.aclose()

async def test_traffic_backends_armor_and_summary(gcp):
    bks = await gcp.traffic.backends()
    assert len(bks) == 2
    arm = await gcp.traffic.armor()
    assert len(arm) == 1 and arm[0].adaptive_ddos is True
    um = await gcp.traffic.url_maps()
    assert len(um) == 1 and 'billing.example.eu' in um[0].hosts
    summ = await gcp.traffic.summary(product='billing')
    assert len(summ) == 1
    assert summ[0].requests == 2 and summ[0].error_5xx == 1 and summ[0].error_rate == 0.5
    await gcp.aclose()

async def test_solvemail_top_level_async_helpers(mock_gcp):
    solvegcp.init(projects=['plat-prod'], product='billing', token='test-token')
    res = await solvegcp.errors()
    assert len(res) == 2
    assert 'alice@example.com' not in res[0].message
    await solvegcp.client().aclose()
