"Datenschutz (GDPR) & Security compliance checks: EU residency, public exposure, CMEK, VPC-SC, and Audit Logs."
# - order: 11
# - title: Datenschutz & Security Audits

import asyncio
from .models import Finding, AuditReport, ResultList
from .resources import cloud_run_services, gke_clusters, cloud_sql_instances, gcs_buckets, pubsub_topics, search_assets
from .traffic import backend_services
from .projects import iam_policy

__all__ = ['eu_residency', 'public_exposure', 'encryption_audit', 'audit_logs_check', 'vpc_sc_perimeters', 'privacy_audit', 'GROUP_OPS']

_ACM_BASE = 'https://accesscontextmanager.googleapis.com/v1'

def _is_eu(loc: str, eu_regions: frozenset) -> bool:
    if not loc: return False
    low = loc.lower().strip()
    if low in ('global',): return True
    if low in eu_regions: return True
    base = '-'.join(low.split('-')[:2])
    return base in eu_regions

def _score(findings: list, total_checks: int) -> tuple[int, str]:
    penalties = dict(CRITICAL=25, HIGH=15, MEDIUM=7, LOW=3)
    deduct = sum(penalties.get(f.severity, 0) for f in findings)
    score = max(0, 100 - deduct)
    if any(f.severity == 'CRITICAL' for f in findings) or score < 60: st = 'FAIL'
    elif any(f.severity in ('HIGH', 'MEDIUM') for f in findings) or score < 85: st = 'WARN'
    else: st = 'PASS'
    return score, st

async def eu_residency(api, projects=None, product: str = None) -> ResultList:
    "Verify all SaaS compute, database, storage, and messaging resources reside strictly in approved EU regions."
    run_r, gke_r, sql_r, gcs_r, ps_r = await asyncio.gather(cloud_run_services(api, projects=projects, product=product),
        gke_clusters(api, projects=projects, product=product), cloud_sql_instances(api, projects=projects, product=product),
        gcs_buckets(api, projects=projects, product=product), pubsub_topics(api, projects=projects, product=product))
    findings = []
    for r in list(run_r) + list(gke_r) + list(sql_r) + list(gcs_r):
        if not _is_eu(r.location, api.eu_regions):
            findings.append(Finding(severity='CRITICAL', category='datenschutz', check='eu_residency', resource=f'{r.kind}/{r.name}',
                project=r.project, product=r.get('product'), message=f'Resource located outside allowed EU regions: {r.location}',
                remediation='Migrate resource to an approved EU region (e.g. europe-west3 / europe-west4).'))
    for t in ps_r:
        regs = t.get('allowed_regions') or []
        if not regs:
            findings.append(Finding(severity='HIGH', category='datenschutz', check='eu_residency', resource=f'PubSubTopic/{t.name}',
                project=t.project, product=t.get('product'), message='Pub/Sub topic has no messageStoragePolicy region restriction.',
                remediation='Set messageStoragePolicy.allowedPersistenceRegions to EU regions only.'))
        elif any(not _is_eu(rg, api.eu_regions) for rg in regs):
            findings.append(Finding(severity='CRITICAL', category='datenschutz', check='eu_residency', resource=f'PubSubTopic/{t.name}',
                project=t.project, product=t.get('product'), message=f'Pub/Sub topic allows non-EU persistence regions: {", ".join(regs)}',
                remediation='Restrict allowedPersistenceRegions strictly to approved EU regions.'))
    return ResultList(findings, title='EU Data Residency Findings')

async def public_exposure(api, projects=None, product: str = None) -> ResultList:
    "Detect public exposure risks across Cloud SQL, GCS, GKE, Cloud Run, and Load Balancers."
    run_r, gke_r, sql_r, gcs_r, lb_r = await asyncio.gather(cloud_run_services(api, projects=projects, product=product),
        gke_clusters(api, projects=projects, product=product), cloud_sql_instances(api, projects=projects, product=product),
        gcs_buckets(api, projects=projects, product=product), backend_services(api, projects=projects, product=product))
    findings = []
    for s in sql_r:
        if s.open_to_world:
            findings.append(Finding(severity='CRITICAL', category='security', check='sql_open_world', resource=f'CloudSQL/{s.name}',
                project=s.project, product=s.get('product'), message='Cloud SQL allows 0.0.0.0/0 in authorizedNetworks.',
                remediation='Remove 0.0.0.0/0 and enforce Private IP + Cloud SQL Auth Proxy.'))
        elif s.public_ip:
            findings.append(Finding(severity='HIGH', category='security', check='sql_public_ip', resource=f'CloudSQL/{s.name}',
                project=s.project, product=s.get('product'), message='Cloud SQL has a public IPv4 address enabled.',
                remediation='Disable ipv4Enabled and connect over Private Services Access / VPC.'))
    for b in gcs_r:
        if b.public_access_prevention != 'enforced':
            findings.append(Finding(severity='HIGH', category='datenschutz', check='gcs_public_prevention', resource=f'GCSBucket/{b.name}',
                project=b.project, product=b.get('product'),
                message=f'Bucket publicAccessPrevention is {b.public_access_prevention!r} (not enforced).',
                remediation='Enable publicAccessPrevention=enforced on buckets holding SaaS/customer data.'))
        if not b.uniform_access:
            findings.append(Finding(severity='MEDIUM', category='security', check='gcs_uniform_access', resource=f'GCSBucket/{b.name}',
                project=b.project, product=b.get('product'), message='Uniform Bucket-Level Access is disabled (legacy object ACLs active).',
                remediation='Enable uniformBucketLevelAccess for predictable IAM enforcement.'))
    for c in gke_r:
        if not c.private_nodes:
            findings.append(Finding(severity='HIGH', category='security', check='gke_private_nodes', resource=f'GKECluster/{c.name}',
                project=c.project, product=c.get('product'), message='GKE cluster nodes have public IP addresses.',
                remediation='Enable privateClusterConfig.enablePrivateNodes.'))
        if not c.private_endpoint and not c.master_authorized_networks:
            findings.append(Finding(severity='HIGH', category='security', check='gke_public_control_plane', resource=f'GKECluster/{c.name}',
                project=c.project, product=c.get('product'), message='GKE control plane is publicly reachable without Master Authorized Networks.',
                remediation='Enable private endpoint or restrict masterAuthorizedNetworksConfig.'))
    for r in run_r:
        if r.ingress == 'INGRESS_TRAFFIC_ALL' and not r.vpc_access:
            findings.append(Finding(severity='MEDIUM', category='security', check='run_direct_ingress', resource=f'CloudRun/{r.name}',
                project=r.project, product=r.get('product'), message='Cloud Run allows direct public ingress without LB-only restriction.',
                remediation='Use INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER behind Cloud Armor.'))
    for b in lb_r:
        if b.scheme.startswith('EXTERNAL') and not b.security_policy:
            findings.append(Finding(severity='HIGH', category='security', check='lb_missing_armor', resource=f'BackendService/{b.name}',
                project=b.project, product=b.get('product'), message='External Load Balancer backend has no Cloud Armor WAF/DDoS policy attached.',
                remediation='Attach a Cloud Armor security policy with OWASP + rate-limiting rules.'))
    return ResultList(findings, title='Public Exposure Findings')

async def encryption_audit(api, projects=None, product: str = None) -> ResultList:
    "Check CMEK (Customer-Managed Encryption Keys) and TLS enforcement across SQL, GCS, GKE, and Pub/Sub."
    gke_r, sql_r, gcs_r, ps_r = await asyncio.gather(gke_clusters(api, projects=projects, product=product),
        cloud_sql_instances(api, projects=projects, product=product), gcs_buckets(api, projects=projects, product=product),
        pubsub_topics(api, projects=projects, product=product))
    findings = []
    for s in sql_r:
        if not s.require_ssl:
            findings.append(Finding(severity='HIGH', category='datenschutz', check='sql_require_ssl', resource=f'CloudSQL/{s.name}',
                project=s.project, product=s.get('product'), message='Cloud SQL does not enforce encrypted TLS/SSL connections.',
                remediation='Set sslMode=ENCRYPTED_ONLY / requireSsl=True.'))
        if not s.kms_key:
            findings.append(Finding(severity='MEDIUM', category='datenschutz', check='cmek_missing', resource=f'CloudSQL/{s.name}',
                project=s.project, product=s.get('product'), message='Cloud SQL uses Google-managed key instead of CMEK.',
                remediation='Configure diskEncryptionConfiguration.kmsKeyName in EU Cloud KMS.'))
    for b in gcs_r:
        if not b.kms_key:
            findings.append(Finding(severity='MEDIUM', category='datenschutz', check='cmek_missing', resource=f'GCSBucket/{b.name}',
                project=b.project, product=b.get('product'), message='GCS bucket has no default CMEK configured.',
                remediation='Set encryption.defaultKmsKeyName to an EU Cloud KMS key.'))
    for c in gke_r:
        if c.database_encryption != 'ENCRYPTED':
            findings.append(Finding(severity='MEDIUM', category='datenschutz', check='gke_etcd_cmek', resource=f'GKECluster/{c.name}',
                project=c.project, product=c.get('product'), message='GKE application-layer Secrets encryption (etcd CMEK) is not enabled.',
                remediation='Enable databaseEncryption with an EU Cloud KMS key.'))
    for t in ps_r:
        if not t.kms_key:
            findings.append(Finding(severity='LOW', category='datenschutz', check='cmek_missing', resource=f'PubSubTopic/{t.name}',
                project=t.project, product=t.get('product'), message='Pub/Sub topic has no CMEK configured.',
                remediation='Set kmsKeyName on topics carrying personal data.'))
    return ResultList(findings, title='Encryption & CMEK Findings')

async def audit_logs_check(api, projects=None) -> ResultList:
    "Verify Cloud Audit Logs (DATA_READ, DATA_WRITE, ADMIN_READ) are configured in project IAM."
    async def _one(pid):
        pol = await iam_policy(api, pid)
        cfgs = pol.get('auditConfigs') or []
        covered = set()
        for c in cfgs:
            svc = c.get('service', '')
            if svc in ('allServices', 'cloudsql.googleapis.com', 'storage.googleapis.com'):
                for lc in (c.get('auditLogConfigs') or []): covered.add(lc.get('logType'))
        missing = {'ADMIN_READ', 'DATA_READ', 'DATA_WRITE'} - covered
        if not missing: return []
        return [Finding(severity='HIGH', category='datenschutz', check='data_access_audit_logs', resource=f'Project/{pid}', project=pid,
            product=None, message=f'Missing Data Access audit log types: {", ".join(sorted(missing))}',
            remediation='Enable allServices ADMIN_READ, DATA_READ, DATA_WRITE in project IAM auditConfigs.')]
    items, warns = await api.fanout(projects, _one)
    return ResultList(items, title='Data Access Audit Log Findings', warnings=warns)

async def vpc_sc_perimeters(api, policy_name: str = None, projects=None) -> ResultList:
    "Inspect VPC Service Controls perimeters (by policy_name or discovered via Cloud Asset Inventory)."
    if policy_name:
        pol = policy_name if policy_name.startswith('accessPolicies/') else f'accessPolicies/{policy_name}'
        raws = await api.paginate('GET', f'{_ACM_BASE}/{pol}/servicePerimeters', 'servicePerimeters', allow_404=True)
        rows = [dict(name=p.get('title') or p.get('name', '').split('/')[-1], perimeter_type=p.get('perimeterType', 'PERIMETER_TYPE_REGULAR'),
            resources=len((p.get('status') or {}).get('resources') or []), restricted_services=len((p.get('status') or {}).get('restrictedServices') or []),
            dry_run=bool(p.get('useExplicitDryRunSpec'))) for p in raws]
        cols = [('Perimeter', 'name'), ('Type', 'perimeter_type'), ('Projects', 'resources'),
            ('Restricted Services', 'restricted_services'), ('Dry Run', 'dry_run')]
        return ResultList(rows, cols=cols, title='VPC Service Controls Perimeters')
    res = await search_assets(api, projects=projects, product='', asset_types=['accesscontextmanager.googleapis.com/ServicePerimeter'])
    res._title = 'VPC Service Controls Perimeters (Asset Inventory)'
    return res

async def privacy_audit(api, projects=None, product: str = None) -> AuditReport:
    "Run full Datenschutz & Security compliance audit across EU residency, public exposure, CMEK, and audit logs."
    projs = list(api.resolve_projects(projects))
    kw = dict(projects=projects, product=product)
    eu_f, pub_f, enc_f, aud_f = await asyncio.gather(eu_residency(api, **kw), public_exposure(api, **kw), encryption_audit(api, **kw),
        audit_logs_check(api, projects=projects))
    all_f = sorted(list(eu_f) + list(pub_f) + list(enc_f) + list(aud_f),
        key=lambda f: dict(CRITICAL=0, HIGH=1, MEDIUM=2, LOW=3).get(f.severity, 9))
    score, status = _score(all_f, 4)
    fails = sum(1 for f in all_f if f.severity in ('CRITICAL', 'HIGH'))
    warns = sum(1 for f in all_f if f.severity in ('MEDIUM', 'LOW'))
    return AuditReport(kind='privacy', title='Datenschutz & Security Audit', status=status, score=score, projects=projs,
        product=api.resolve_product(product), passed=max(0, 4 - len({f.check for f in all_f})), warnings=warns, failures=fails,
        findings=all_f)

GROUP_OPS = dict(eu_residency=eu_residency, public_exposure=public_exposure, encryption=encryption_audit, audit_logs=audit_logs_check,
    vpc_sc=vpc_sc_perimeters, audit=privacy_audit)
