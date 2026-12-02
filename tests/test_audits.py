"Tests for Datenschutz (GDPR) privacy audits, HA/availability audits, health(), and investigate()."

async def test_privacy_audit_separates_clean_eu_product_from_risky_product(gcp):
    billing_rep = await gcp.privacy.audit(product='billing')
    crm_rep = await gcp.privacy.audit(product='crm')

    billing_checks = {f.check for f in billing_rep.findings}
    assert 'eu_residency' not in billing_checks
    assert 'sql_open_world' not in billing_checks
    assert 'cmek_missing' not in billing_checks
    assert 'data_access_audit_logs' in billing_checks

    crm_checks = {f.check for f in crm_rep.findings}
    assert 'eu_residency' in crm_checks
    assert 'sql_open_world' in crm_checks
    assert 'sql_require_ssl' in crm_checks
    assert 'gcs_public_prevention' in crm_checks
    assert 'gke_private_nodes' in crm_checks
    assert 'lb_missing_armor' in crm_checks
    assert crm_rep.status == 'FAIL'
    assert billing_rep.score > crm_rep.score
    assert 'Datenschutz & Security Audit' in crm_rep._repr_markdown_()
    await gcp.aclose()

async def test_availability_audit_detects_ha_and_backup_gaps(gcp):
    billing_av = await gcp.availability.audit(product='billing')
    crm_av = await gcp.availability.audit(product='crm')

    assert billing_av.status == 'PASS' and billing_av.score == 100
    crm_checks = {f.check for f in crm_av.findings}
    assert 'sql_ha_regional' in crm_checks
    assert 'sql_backup_pitr' in crm_checks
    assert 'gke_regional' in crm_checks
    assert 'run_unhealthy' in crm_checks
    assert 'missing_slos' in crm_checks
    assert 'missing_uptime_checks' in crm_checks
    assert 'missing_alerts' in crm_checks
    assert crm_av.status == 'FAIL'
    await gcp.aclose()

async def test_health_and_investigate_bundle(gcp):
    h = await gcp.availability.health(product='billing')
    assert h.product == 'billing'
    assert h.slo_count == 1
    assert h.error_logs == 2
    assert h.slow_traces == 1
    assert 'Platform Health' in h._repr_markdown_()

    inv = await gcp.availability.investigate(product='billing', hours=2)
    assert inv.product == 'billing'
    assert len(inv.errors) == 2
    assert len(inv.slow_traces) == 1
    assert len(inv.resources) == 5
    await gcp.aclose()
