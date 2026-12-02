"Availability & HA resilience audits, unified platform health report, and SaaS incident investigation."
# - order: 12
# - title: Availability, HA & Incident Triage

import asyncio
from fastcore.basics import AttrDict
from .models import Finding, AuditReport, HealthReport, ResultList
from .resources import cloud_run_services, gke_clusters, cloud_sql_instances, gcs_buckets
from .monitoring import slos, uptime_checks, alert_policies
from .logs import error_logs, log_summary
from .traces import slow_traces
from .traffic import traffic_summary
from .privacy import privacy_audit

__all__ = ['ha_findings', 'availability_audit', 'health', 'investigate', 'GROUP_OPS']

async def ha_findings(api, projects=None, product: str = None) -> ResultList:
    "Audit High Availability, backup/PITR, regional redundancy, SLOs, uptime checks, and alerting."
    run_r, gke_r, sql_r, gcs_r, slo_r, up_r, al_r = await asyncio.gather(cloud_run_services(api, projects=projects, product=product),
        gke_clusters(api, projects=projects, product=product), cloud_sql_instances(api, projects=projects, product=product),
        gcs_buckets(api, projects=projects, product=product), slos(api, projects=projects, product=product),
        uptime_checks(api, projects=projects, product=product), alert_policies(api, projects=projects, product=product, enabled_only=True))
    findings = []
    for s in sql_r:
        if s.availability_type != 'REGIONAL':
            findings.append(Finding(severity='CRITICAL', category='availability', check='sql_ha_regional', resource=f'CloudSQL/{s.name}',
                project=s.project, product=s.get('product'), message=f'Cloud SQL is {s.availability_type} (single zone, no automatic failover).',
                remediation='Enable availabilityType=REGIONAL for automatic multi-zone failover.'))
        if not s.backup_enabled or not s.pitr_enabled:
            findings.append(Finding(severity='HIGH', category='availability', check='sql_backup_pitr', resource=f'CloudSQL/{s.name}',
                project=s.project, product=s.get('product'), message=f'Cloud SQL backup={s.backup_enabled}, PITR={s.pitr_enabled}.',
                remediation='Enable automated daily backups and Point-in-Time Recovery (PITR).'))
        if not s.deletion_protection:
            findings.append(Finding(severity='MEDIUM', category='availability', check='sql_deletion_protection', resource=f'CloudSQL/{s.name}',
                project=s.project, product=s.get('product'), message='Cloud SQL deletionProtectionEnabled is False.',
                remediation='Enable deletionProtectionEnabled on production databases.'))
    for c in gke_r:
        if not c.regional:
            findings.append(Finding(severity='HIGH', category='availability', check='gke_regional', resource=f'GKECluster/{c.name}', project=c.project,
                product=c.get('product'), message=f'GKE cluster {c.name} is zonal ({c.location}) — control plane outage on zone failure.',
                remediation='Use a regional GKE cluster spanning 3 zones in an EU region.'))
    for r in run_r:
        if r.state not in ('CONDITION_SUCCEEDED', 'READY', 'True'):
            findings.append(Finding(severity='CRITICAL', category='availability', check='run_unhealthy', resource=f'CloudRun/{r.name}',
                project=r.project, product=r.get('product'), message=f'Cloud Run service Ready state is {r.state}.',
                remediation='Inspect latest revision logs and deployment errors.'))
        if (r.min_instances or 0) < 1:
            findings.append(Finding(severity='LOW', category='availability', check='run_cold_start', resource=f'CloudRun/{r.name}',
                project=r.project, product=r.get('product'), message='Cloud Run minInstanceCount is 0 (cold starts on traffic spikes).',
                remediation='Set minInstanceCount >= 1 for latency-critical SaaS endpoints.'))
    for b in gcs_r:
        if not b.versioning:
            findings.append(Finding(severity='LOW', category='availability', check='gcs_versioning', resource=f'GCSBucket/{b.name}',
                project=b.project, product=b.get('product'), message='GCS bucket object versioning is disabled.',
                remediation='Enable object versioning or soft-delete retention for accidental overwrite recovery.'))
    if not len(slo_r):
        findings.append(Finding(severity='MEDIUM', category='availability', check='missing_slos', resource='CloudMonitoring/SLOs',
            project=','.join(api.resolve_projects(projects)), product=api.resolve_product(product),
            message='No Service Level Objectives (SLOs) defined for the selected scope.',
            remediation='Define availability & latency SLOs (e.g. 99.9%) with burn-rate alerts.'))
    if not len(up_r):
        findings.append(Finding(severity='HIGH', category='availability', check='missing_uptime_checks', resource='CloudMonitoring/Uptime',
            project=','.join(api.resolve_projects(projects)), product=api.resolve_product(product),
            message='No external Uptime Checks configured for the selected scope.',
            remediation='Add multi-region HTTPS uptime checks for every SaaS customer-facing endpoint.'))
    if not len(al_r):
        findings.append(Finding(severity='HIGH', category='availability', check='missing_alerts', resource='CloudMonitoring/Alerts',
            project=','.join(api.resolve_projects(projects)), product=api.resolve_product(product),
            message='No enabled Alert Policies found for the selected scope.',
            remediation='Configure burn-rate, 5xx spike, and database health alerts with paging channels.'))
    findings.sort(key=lambda f: dict(CRITICAL=0, HIGH=1, MEDIUM=2, LOW=3).get(f.severity, 9))
    return ResultList(findings, title='Availability & HA Findings')

async def availability_audit(api, projects=None, product: str = None) -> AuditReport:
    "Run a scored High Availability, backup, SLO, uptime, and alerting audit."
    projs = list(api.resolve_projects(projects))
    findings = await ha_findings(api, projects=projects, product=product)
    penalties = dict(CRITICAL=25, HIGH=15, MEDIUM=7, LOW=3)
    score = max(0, 100 - sum(penalties.get(f.severity, 0) for f in findings))
    fails = sum(1 for f in findings if f.severity in ('CRITICAL', 'HIGH'))
    warns = sum(1 for f in findings if f.severity in ('MEDIUM', 'LOW'))
    status = 'FAIL' if (any(f.severity == 'CRITICAL' for f in findings) or score < 60) else ('WARN' if score < 85 else 'PASS')
    return AuditReport(kind='availability', title='Availability & Resilience Audit', status=status, score=score, projects=projs,
        product=api.resolve_product(product), passed=max(0, 8 - len({f.check for f in findings})), warnings=warns, failures=fails,
        findings=list(findings))

async def health(api, projects=None, product: str = None, hours: float = 1.0) -> HealthReport:
    "Unified platform/SaaS health dashboard combining Availability, Datenschutz, Errors, Traces, and Traffic."
    avail_r, priv_r, errs_r, slow_r, traf_r, slo_r = await asyncio.gather(availability_audit(api, projects=projects, product=product),
        privacy_audit(api, projects=projects, product=product), error_logs(api, projects=projects, product=product, hours=hours, limit=50),
        slow_traces(api, projects=projects, product=product, hours=hours, limit=20),
        traffic_summary(api, projects=projects, product=product, hours=hours, limit=200), slos(api, projects=projects, product=product))
    tot_req = sum(t.requests for t in traf_r) or 0
    tot_5xx = sum(t.error_5xx for t in traf_r) or 0
    err_rate = round(tot_5xx / tot_req, 4) if tot_req else 0.0
    combined_f = sorted(list(avail_r.findings) + list(priv_r.findings),
        key=lambda f: dict(CRITICAL=0, HIGH=1, MEDIUM=2, LOW=3).get(f.severity, 9))
    if avail_r.status == 'FAIL' or priv_r.status == 'FAIL' or err_rate > 0.05: status = 'CRITICAL'
    elif avail_r.status == 'WARN' or priv_r.status == 'WARN' or len(errs_r) > 0 or err_rate > 0.01: status = 'DEGRADED'
    else: status = 'HEALTHY'
    return HealthReport(status=status, projects=list(api.resolve_projects(projects)), product=api.resolve_product(product),
        window=f'{hours:g}h', availability_score=avail_r.score, availability_status=avail_r.status, privacy_score=priv_r.score,
        privacy_status=priv_r.status, error_logs=len(errs_r), slow_traces=len(slow_r), error_rate_5xx=err_rate, slo_count=len(slo_r),
        top_findings=combined_f[:15], availability=avail_r, privacy=priv_r, traffic=traf_r, errors=errs_r, traces=slow_r)

async def investigate(api, product: str = None, projects=None, hours: float = 2.0) -> AttrDict:
    "One-call SaaS incident triage bundle: error signatures, recent errors, slow traces, traffic, and resources."
    from .resources import all_resources
    sigs, errs, trs, traf, res = await asyncio.gather(log_summary(api, projects=projects, product=product, hours=hours),
        error_logs(api, projects=projects, product=product, hours=hours, limit=25),
        slow_traces(api, projects=projects, product=product, hours=hours, limit=15),
        traffic_summary(api, projects=projects, product=product, hours=hours), all_resources(api, projects=projects, product=product))
    return AttrDict(product=api.resolve_product(product), projects=list(api.resolve_projects(projects)), window=f'{hours:g}h',
        error_signatures=sigs, errors=errs, slow_traces=trs, traffic=traf, resources=res)

GROUP_OPS = dict(ha=ha_findings, audit=availability_audit, health=health, investigate=investigate)
