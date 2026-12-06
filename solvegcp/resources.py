"Cloud Asset Inventory and service-specific inspectors for Cloud Run, GKE, Cloud SQL, GCS, and Pub/Sub."
# - order: 6
# - title: Cloud Resources & Assets

from .models import Resource, ResultList

__all__ = [
    'search_assets', 'cloud_run_services', 'gke_clusters', 'cloud_sql_instances',
    'gcs_buckets', 'pubsub_topics', 'secret_metadata', 'all_resources', 'GROUP_OPS']

_ASSET_BASE = 'https://cloudasset.googleapis.com/v1'
_RUN_BASE = 'https://run.googleapis.com/v2'
_GKE_BASE = 'https://container.googleapis.com/v1'
_SQL_BASE = 'https://sqladmin.googleapis.com/v1'
_GCS_BASE = 'https://storage.googleapis.com/storage/v1'
_PS_BASE = 'https://pubsub.googleapis.com/v1'
_SM_BASE = 'https://secretmanager.googleapis.com/v1'

_RES_COLS = [('Kind', 'kind'), ('Name', 'name'), ('Project', 'project'), ('Location', 'location'),
    ('Product', lambda r: r.get('product') or '-'), ('State', 'state')]

def _short_kind(asset_type: str) -> str: return asset_type.split('/')[-1] if asset_type else 'Resource'

async def search_assets(api, projects=None, query: str = None, asset_types: list = None,
    product: str = None, max_items: int = 300) -> ResultList:
    "Search all active GCP resources via Cloud Asset Inventory across shared projects."
    prod = None if product == '' else api.resolve_product(product)
    async def _one(pid):
        params = {}
        q_parts = []
        if query: q_parts.append(query)
        if prod: q_parts.append(f'(labels.{api.label_key}:{prod} OR name:{prod})')
        if q_parts: params['query'] = ' AND '.join(q_parts)
        if asset_types: params['assetTypes'] = asset_types
        raws = await api.paginate('GET', f'{_ASSET_BASE}/projects/{pid}:searchAllResources', 'results',
            params=params, max_items=max_items)
        out = []
        for r in raws:
            lbls = r.get('labels') or {}
            add = r.get('additionalAttributes') or {}
            ns = add.get('namespaceName') or lbls.get('namespace', '')
            name = r.get('displayName') or r.get('name', '').split('/')[-1]
            if prod and not api.matches_product(lbls, name=name, namespace=ns, product=prod): continue
            out.append(Resource(kind=_short_kind(r.get('assetType', '')), asset_type=r.get('assetType', ''), name=name,
                full_name=r.get('name', ''), project=pid, location=r.get('location', 'global'), state=r.get('state', 'ACTIVE'), labels=lbls,
                namespace=ns, product=api.extract_product(lbls, ns, name), kms_keys=r.get('kmsKeys') or [],
                network_tags=r.get('networkTags') or [], raw=r))
        return out
    items, warns = await api.fanout(projects, _one)
    return ResultList(items, cols=_RES_COLS, title='Cloud Asset Inventory', warnings=warns, redacted=api.redactor.count)

async def cloud_run_services(api, projects=None, location: str = '-', product: str = None) -> ResultList:
    "List Cloud Run v2 services with ingress, min/max scaling, revision health, and CMEK details."
    prod = None if product == '' else api.resolve_product(product)
    async def _one(pid):
        raws = await api.paginate('GET', f'{_RUN_BASE}/projects/{pid}/locations/{location}/services', 'services')
        out = []
        for r in raws:
            full = r.get('name', '')
            parts = full.split('/')
            loc = parts[3] if len(parts) > 3 else location
            name = parts[-1]
            lbls = r.get('labels') or {}
            if prod and not api.matches_product(lbls, name=name, product=prod): continue
            tmpl = r.get('template') or {}
            scaling = tmpl.get('scaling') or {}
            conds = r.get('conditions') or []
            ready = next((c.get('state') for c in conds if c.get('type') == 'Ready'), 'UNKNOWN')
            out.append(Resource(kind='CloudRunService', name=name, full_name=full, project=pid, location=loc, state=ready, labels=lbls,
                product=api.extract_product(lbls, '', name), uri=r.get('uri', ''), ingress=r.get('ingress', ''), vpc_access=bool(tmpl.get('vpcAccess')),
                min_instances=scaling.get('minInstanceCount', 0), max_instances=scaling.get('maxInstanceCount', 0), encryption_key=tmpl.get('encryptionKey', ''),
                service_account=tmpl.get('serviceAccount', ''), latest_revision=r.get('latestReadyRevision', '').split('/')[-1], traffic=r.get('traffic', []), raw=r))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('Service', 'name'), ('Project', 'project'), ('Location', 'location'), ('Product', lambda r: r.get('product') or '-'),
        ('Ingress', 'ingress'), ('Min/Max', lambda r: f'{r.min_instances}/{r.max_instances}'), ('State', 'state')]
    return ResultList(items, cols=cols, title='Cloud Run Services', warnings=warns)

async def gke_clusters(api, projects=None, location: str = '-', product: str = None) -> ResultList:
    "List GKE clusters with regional/zonal topology, private cluster config, Shielded/Workload Identity, and CMEK."
    prod = None if product == '' else api.resolve_product(product)
    async def _one(pid):
        data = await api.get(f'{_GKE_BASE}/projects/{pid}/locations/{location}/clusters', allow_404=True)
        out = []
        for c in data.get('clusters', []) or []:
            name = c.get('name', '')
            lbls = c.get('resourceLabels') or {}
            if prod and not api.matches_product(lbls, name=name, product=prod): continue
            loc = c.get('location', '')
            is_regional = len(loc.split('-')) == 2
            priv = c.get('privateClusterConfig') or {}
            db_enc = c.get('databaseEncryption') or {}
            wl = c.get('workloadIdentityConfig') or {}
            out.append(Resource(kind='GKECluster', name=name, project=pid, location=loc, state=c.get('status', 'UNKNOWN'), labels=lbls,
                product=api.extract_product(lbls, '', name), regional=is_regional, autopilot=bool((c.get('autopilot') or {}).get('enabled')),
                private_nodes=bool(priv.get('enablePrivateNodes')), private_endpoint=bool(priv.get('enablePrivateEndpoint')),
                master_authorized_networks=bool((c.get('masterAuthorizedNetworksConfig') or {}).get('enabled')),
                workload_identity=bool(wl.get('workloadPool')), database_encryption=db_enc.get('state', 'DECRYPTED'),
                kms_key=db_enc.get('keyName', ''), node_count=c.get('currentNodeCount', 0), version=c.get('currentMasterVersion', ''), raw=c))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('Cluster', 'name'), ('Project', 'project'), ('Location', 'location'),
        ('Regional', 'regional'), ('Private', 'private_nodes'), ('Nodes', 'node_count'), ('State', 'state')]
    return ResultList(items, cols=cols, title='GKE Clusters', warnings=warns)

async def cloud_sql_instances(api, projects=None, product: str = None) -> ResultList:
    "List Cloud SQL instances with HA (REGIONAL/ZONAL), backups, PITR, SSL, public IP, and CMEK details."
    prod = None if product == '' else api.resolve_product(product)
    async def _one(pid):
        data = await api.get(f'{_SQL_BASE}/projects/{pid}/instances', allow_404=True)
        out = []
        for r in data.get('items', []) or []:
            name = r.get('name', '')
            st = r.get('settings') or {}
            lbls = st.get('userLabels') or {}
            if prod and not api.matches_product(lbls, name=name, product=prod): continue
            ip_cfg = st.get('ipConfiguration') or {}
            bkp = st.get('backupConfiguration') or {}
            auth_nets = ip_cfg.get('authorizedNetworks') or []
            out.append(Resource(kind='CloudSQL', name=name, project=pid, location=r.get('region', ''), state=r.get('state', 'UNKNOWN'), labels=lbls,
                product=api.extract_product(lbls, '', name), db_version=r.get('databaseVersion', ''), availability_type=st.get('availabilityType', 'ZONAL'),
                backup_enabled=bool(bkp.get('enabled')), pitr_enabled=bool(bkp.get('pointInTimeRecoveryEnabled')), public_ip=bool(ip_cfg.get('ipv4Enabled')),
                open_to_world=any(n.get('value') == '0.0.0.0/0' for n in auth_nets), kms_key=(r.get('diskEncryptionConfiguration') or {}).get('kmsKeyName', ''),
                require_ssl=bool(ip_cfg.get('requireSsl') or ip_cfg.get('sslMode') == 'ENCRYPTED_ONLY'),
                deletion_protection=bool(st.get('deletionProtectionEnabled')), raw=r))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('Instance', 'name'), ('Project', 'project'), ('Region', 'location'), ('HA', 'availability_type'),
        ('Backup/PITR', lambda r: f'{r.backup_enabled}/{r.pitr_enabled}'), ('PublicIP', 'public_ip'), ('State', 'state')]
    return ResultList(items, cols=cols, title='Cloud SQL Instances', warnings=warns)

async def gcs_buckets(api, projects=None, product: str = None) -> ResultList:
    "List Cloud Storage buckets with location, uniform access, public access prevention, CMEK, and versioning."
    prod = None if product == '' else api.resolve_product(product)
    async def _one(pid):
        raws = await api.paginate('GET', f'{_GCS_BASE}/b', 'items', params={'project': pid, 'projection': 'full'}, allow_404=True)
        out = []
        for r in raws:
            name = r.get('name', '')
            lbls = r.get('labels') or {}
            if prod and not api.matches_product(lbls, name=name, product=prod): continue
            iam_cfg = r.get('iamConfiguration') or {}
            ubla = (iam_cfg.get('uniformBucketLevelAccess') or {}).get('enabled', False)
            pap = iam_cfg.get('publicAccessPrevention', 'inherited')
            kms = (r.get('encryption') or {}).get('defaultKmsKeyName', '')
            out.append(Resource(kind='GCSBucket', name=name, project=pid, location=(r.get('location', '')).lower(), state='ACTIVE',
                labels=lbls, product=api.extract_product(lbls, '', name), storage_class=r.get('storageClass', ''),
                uniform_access=bool(ubla), public_access_prevention=pap, kms_key=kms,
                versioning=bool((r.get('versioning') or {}).get('enabled')), raw=r))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('Bucket', 'name'), ('Project', 'project'), ('Location', 'location'), ('Product', lambda r: r.get('product') or '-'),
        ('UniformIAM', 'uniform_access'), ('PAP', 'public_access_prevention'), ('CMEK', lambda r: bool(r.kms_key))]
    return ResultList(items, cols=cols, title='Cloud Storage Buckets', warnings=warns)

async def pubsub_topics(api, projects=None, product: str = None) -> ResultList:
    "List Pub/Sub topics with message storage region policy and CMEK configuration."
    prod = None if product == '' else api.resolve_product(product)
    async def _one(pid):
        raws = await api.paginate('GET', f'{_PS_BASE}/projects/{pid}/topics', 'topics', allow_404=True)
        out = []
        for r in raws:
            full = r.get('name', '')
            name = full.split('/')[-1]
            lbls = r.get('labels') or {}
            if prod and not api.matches_product(lbls, name=name, product=prod): continue
            msp = (r.get('messageStoragePolicy') or {}).get('allowedPersistenceRegions') or []
            out.append(Resource(kind='PubSubTopic', name=name, full_name=full, project=pid,
                location=','.join(msp) if msp else 'unrestricted', state='ACTIVE', labels=lbls, product=api.extract_product(lbls, '', name),
                allowed_regions=msp, kms_key=r.get('kmsKeyName', ''), raw=r))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('Topic', 'name'), ('Project', 'project'), ('Allowed Regions', 'location'),
        ('Product', lambda r: r.get('product') or '-'), ('CMEK', lambda r: bool(r.kms_key))]
    return ResultList(items, cols=cols, title='Pub/Sub Topics', warnings=warns)

async def all_resources(api, projects=None, product: str = None) -> ResultList:
    "Fetch a unified inventory across Cloud Run, GKE, Cloud SQL, GCS, and Pub/Sub in parallel."
    import asyncio
    res = await asyncio.gather(cloud_run_services(api, projects=projects, product=product),
        gke_clusters(api, projects=projects, product=product), cloud_sql_instances(api, projects=projects, product=product),
        gcs_buckets(api, projects=projects, product=product), pubsub_topics(api, projects=projects, product=product))
    items, warns = [], []
    for r in res:
        items.extend(r)
        warns.extend(r._warnings)
    return ResultList(items, cols=_RES_COLS, title='All Platform Resources', warnings=warns, redacted=api.redactor.count)

async def secret_metadata(api, projects=None, product: str = None, max_items: int = 200) -> ResultList:
    "List Secret Manager secret metadata (replication regions, CMEK, labels; never secret payloads)."
    prod = None if product == '' else api.resolve_product(product)
    async def _one(pid):
        raws = await api.paginate('GET', f'{_SM_BASE}/projects/{pid}/secrets', 'secrets', max_items=max_items, allow_404=True)
        out = []
        for r in raws:
            name, lbls = r.get('name', '').split('/')[-1], r.get('labels') or {}
            if prod and not api.matches_product(lbls, name=name, product=prod): continue
            repl = r.get('replication') or {}
            um = (repl.get('userManaged') or {}).get('replicas') or []
            locs = [x.get('location', '') for x in um if x.get('location')]
            kms = next(((x.get('customerManagedEncryption') or {}).get('kmsKeyName', '') for x in um if x.get('customerManagedEncryption')),
                ((repl.get('automatic') or {}).get('customerManagedEncryption') or {}).get('kmsKeyName', ''))
            out.append(Resource(kind='Secret', name=name, full_name=r.get('name', ''), project=pid,
                location=','.join(locs) if locs else 'automatic', replication='user_managed' if um else 'automatic',
                labels=lbls, product=api.extract_product(lbls, '', name), kms_key=kms, state='ACTIVE', raw=r))
        return out
    items, warns = await api.fanout(projects, _one)
    cols = [('Secret', 'name'), ('Project', 'project'), ('Replication', 'replication'), ('Locations', 'location'),
        ('Product', lambda r: r.get('product') or '-'), ('CMEK', lambda r: bool(r.kms_key))]
    return ResultList(items, cols=cols, title='Secret Manager Metadata (No Payloads)', warnings=warns)

GROUP_OPS = dict(assets=search_assets, run=cloud_run_services, gke=gke_clusters, sql=cloud_sql_instances, buckets=gcs_buckets,
    pubsub=pubsub_topics, secrets=secret_metadata, all=all_resources)
