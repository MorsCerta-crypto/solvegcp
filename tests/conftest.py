"Shared pytest fixtures and realistic multi-SaaS GCP REST API mock routes."

import pytest, respx, httpx
from solvegcp import GcpApi

@pytest.fixture
def mock_gcp():
    "Respx router mocking realistic multi-SaaS GCP REST APIs across shared projects."
    with respx.mock(assert_all_called=False) as router:
        def _get(url, data): router.get(url).mock(return_value=httpx.Response(200, json=data))
        def _post(url, data): router.post(url).mock(return_value=httpx.Response(200, json=data))

        _get('https://cloudresourcemanager.googleapis.com/v3/projects:search', dict(projects=[
            dict(projectId='plat-prod', displayName='Platform Prod', state='ACTIVE', parent='folders/123', labels=dict(env='prod')),
            dict(projectId='plat-shared', displayName='Platform Shared Net', state='ACTIVE', parent='folders/123', labels=dict(env='prod'))]))

        _get('https://cloudresourcemanager.googleapis.com/v3/projects/plat-prod',
            dict(projectId='plat-prod', displayName='Platform Prod', state='ACTIVE', labels=dict(env='prod')))

        _post('https://cloudresourcemanager.googleapis.com/v3/projects/plat-prod:getIamPolicy',
            dict(auditConfigs=[dict(service='allServices', auditLogConfigs=[dict(logType='ADMIN_READ'), dict(logType='DATA_READ')])]))

        _get('https://serviceusage.googleapis.com/v1/projects/plat-prod/services', dict(services=[
            dict(name='projects/1/services/run.googleapis.com', state='ENABLED', config=dict(name='run.googleapis.com', title='Cloud Run API'))]))

        a1 = dict(assetType='run.googleapis.com/Service', displayName='billing-api', location='europe-west3', state='ACTIVE',
            name='//run.googleapis.com/projects/plat-prod/locations/europe-west3/services/billing-api', labels=dict(product='billing', env='prod'))
        a2 = dict(assetType='networking.k8s.io/Ingress', displayName='crm-ingress', location='europe-west3', state='ACTIVE', labels=dict(product='crm'),
            name='//container.googleapis.com/projects/plat-prod/locations/europe-west3/clusters/main/k8s/namespaces/crm/ingresses/crm-ingress',
            additionalAttributes=dict(namespaceName='crm'))
        a3 = dict(assetType='storage.googleapis.com/Bucket', displayName='orphan-bucket',
            name='//storage.googleapis.com/orphan-bucket', location='us-central1', state='ACTIVE')
        _get('https://cloudasset.googleapis.com/v1/projects/plat-prod:searchAllResources', dict(results=[a1, a2, a3]))

        run_1 = dict(name='projects/plat-prod/locations/europe-west3/services/billing-api', uri='https://billing-api.run.app',
            ingress='INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER', labels=dict(product='billing', env='prod'),
            conditions=[dict(type='Ready', state='CONDITION_SUCCEEDED')], template=dict(scaling=dict(minInstanceCount=2, maxInstanceCount=20),
                vpcAccess=dict(connector='c'), encryptionKey='projects/plat-prod/locations/europe-west3/keyRings/r/cryptoKeys/k'))
        run_2 = dict(name='projects/plat-prod/locations/us-east1/services/crm-worker', uri='https://crm-worker.run.app',
            ingress='INGRESS_TRAFFIC_ALL', labels=dict(product='crm', env='prod'), conditions=[dict(type='Ready', state='CONDITION_FAILED')],
            template=dict(scaling=dict(minInstanceCount=0, maxInstanceCount=10)))
        _get('https://run.googleapis.com/v2/projects/plat-prod/locations/-/services', dict(services=[run_1, run_2]))

        gke_1 = dict(name='eu-main', location='europe-west3', status='RUNNING', currentNodeCount=6, resourceLabels=dict(product='billing'),
            privateClusterConfig=dict(enablePrivateNodes=True, enablePrivateEndpoint=True),
            databaseEncryption=dict(state='ENCRYPTED', keyName='projects/p/keyRings/r/cryptoKeys/k'),
            workloadIdentityConfig=dict(workloadPool='plat-prod.svc.id.goog'))
        gke_2 = dict(name='zonal-crm', location='europe-west3-a', status='RUNNING', currentNodeCount=3, resourceLabels=dict(product='crm'),
            privateClusterConfig=dict(enablePrivateNodes=False), databaseEncryption=dict(state='DECRYPTED'))
        _get('https://container.googleapis.com/v1/projects/plat-prod/locations/-/clusters', dict(clusters=[gke_1, gke_2]))

        sql_1 = dict(name='billing-pg', region='europe-west3', state='RUNNABLE', databaseVersion='POSTGRES_16',
            diskEncryptionConfiguration=dict(kmsKeyName='projects/p/locations/europe-west3/keyRings/r/cryptoKeys/k'),
            settings=dict(availabilityType='REGIONAL', deletionProtectionEnabled=True, userLabels=dict(product='billing'),
                backupConfiguration=dict(enabled=True, pointInTimeRecoveryEnabled=True), ipConfiguration=dict(ipv4Enabled=False, requireSsl=True)))
        sql_2 = dict(name='crm-pg', region='us-central1', state='RUNNABLE', databaseVersion='POSTGRES_16',
            settings=dict(availabilityType='ZONAL', deletionProtectionEnabled=False, userLabels=dict(product='crm'),
                backupConfiguration=dict(enabled=False, pointInTimeRecoveryEnabled=False),
                ipConfiguration=dict(ipv4Enabled=True, requireSsl=False, authorizedNetworks=[dict(value='0.0.0.0/0')])))
        _get('https://sqladmin.googleapis.com/v1/projects/plat-prod/instances', dict(items=[sql_1, sql_2]))

        _get('https://storage.googleapis.com/storage/v1/b', dict(items=[
            dict(name='billing-invoices-eu', location='EUROPE-WEST3', storageClass='STANDARD', labels=dict(product='billing'),
                versioning=dict(enabled=True), encryption=dict(defaultKmsKeyName='projects/p/keyRings/r/cryptoKeys/k'),
                iamConfiguration=dict(uniformBucketLevelAccess=dict(enabled=True), publicAccessPrevention='enforced')),
            dict(name='crm-exports-us', location='US', storageClass='STANDARD', labels=dict(product='crm'), versioning=dict(enabled=False),
                iamConfiguration=dict(uniformBucketLevelAccess=dict(enabled=False), publicAccessPrevention='inherited'))]))

        _get('https://pubsub.googleapis.com/v1/projects/plat-prod/topics', dict(topics=[
            dict(name='projects/plat-prod/topics/billing-events', labels=dict(product='billing'), kmsKeyName='projects/p/keyRings/r/cryptoKeys/k',
                messageStoragePolicy=dict(allowedPersistenceRegions=['europe-west3', 'europe-west4'])),
            dict(name='projects/plat-prod/topics/crm-events', labels=dict(product='crm'))]))

        _post('https://logging.googleapis.com/v2/entries:list', dict(entries=[
            dict(timestamp='2026-12-02T12:00:00Z', severity='ERROR', logName='projects/plat-prod/logs/run.googleapis.com%2Fstderr',
                trace='projects/plat-prod/traces/abc123def4567890', labels=dict(product='billing'),
                resource=dict(type='cloud_run_revision', labels=dict(project_id='plat-prod', service_name='billing-api')),
                textPayload='Payment failed for alice@example.com IBAN DE89370400440532013000 Bearer secret_tok_99 from 203.0.113.42',
                httpRequest=dict(requestMethod='POST', requestUrl='https://api.example.com/pay?token=supersecret', status=500, latency='0.820s')),
            dict(timestamp='2026-12-02T12:01:00Z', severity='INFO', logName='projects/plat-prod/logs/requests', labels=dict(product='billing'),
                resource=dict(type='http_load_balancer', labels=dict(project_id='plat-prod', service_name='billing-api')),
                httpRequest=dict(requestMethod='GET', requestUrl='https://api.example.com/health', status=200, latency='0.045s'))]))

        _get('https://monitoring.googleapis.com/v3/projects/plat-prod/timeSeries', dict(timeSeries=[
            dict(metric=dict(type='run.googleapis.com/request_latencies', labels=dict(response_code_class='2xx')),
                resource=dict(type='cloud_run_revision', labels=dict(service_name='billing-api')), metadata=dict(userLabels=dict(product='billing')),
                points=[dict(value=dict(doubleValue=120.5)), dict(value=dict(doubleValue=80.0))])]))

        _get('https://monitoring.googleapis.com/v3/projects/plat-prod/services', dict(services=[
            dict(name='projects/plat-prod/services/billing-svc', displayName='billing-api', userLabels=dict(product='billing'))]))

        _get('https://monitoring.googleapis.com/v3/projects/plat-prod/services/billing-svc/serviceLevelObjectives', dict(serviceLevelObjectives=[
            dict(name='projects/plat-prod/services/billing-svc/serviceLevelObjectives/avail-999',
                displayName='99.9% Availability', goal=0.999, rollingPeriod='2592000s')]))

        _get('https://monitoring.googleapis.com/v3/projects/plat-prod/uptimeCheckConfigs', dict(uptimeCheckConfigs=[
            dict(name='projects/plat-prod/uptimeCheckConfigs/u1', displayName='billing-eu-uptime', userLabels=dict(product='billing'),
                period='60s', timeout='10s', selectedRegions=['EUROPE'], monitoredResource=dict(labels=dict(host='billing.example.eu')),
                httpCheck=dict(path='/healthz', useSsl=True))]))

        _get('https://monitoring.googleapis.com/v3/projects/plat-prod/alertPolicies', dict(alertPolicies=[
            dict(name='projects/plat-prod/alertPolicies/a1', displayName='billing-5xx-burn', enabled=True, userLabels=dict(product='billing'),
                conditions=[dict(displayName='5xx > 1%')], notificationChannels=['ch/1'])]))

        s1 = dict(spanId='1', name='POST /api/billing/charge', startTime='2026-12-02T12:00:00.000Z', endTime='2026-12-02T12:00:00.850Z',
            labels={'product': 'billing', '/http/status_code': '500', 'user_email': 'alice@example.com'})
        s2 = dict(spanId='2', parentSpanId='1', name='SQL INSERT invoices', startTime='2026-12-02T12:00:00.100Z',
            endTime='2026-12-02T12:00:00.780Z', labels={'error': 'deadlock detected'})
        trace_obj = dict(traceId='abc123def4567890', spans=[s1, s2])

        _get('https://cloudtrace.googleapis.com/v1/projects/plat-prod/traces', dict(traces=[trace_obj]))
        _get('https://cloudtrace.googleapis.com/v1/projects/plat-prod/traces/abc123def4567890', trace_obj)

        _get('https://compute.googleapis.com/compute/v1/projects/plat-prod/aggregated/backendServices', dict(items={'global': dict(backendServices=[
            dict(name='billing-backend', protocol='HTTPS', loadBalancingScheme='EXTERNAL_MANAGED', logConfig=dict(enable=True), iap=dict(enabled=False),
                securityPolicy='projects/plat-prod/global/securityPolicies/eu-waf', healthChecks=['hc/1']),
            dict(name='crm-backend', protocol='HTTPS', loadBalancingScheme='EXTERNAL_MANAGED', logConfig=dict(enable=False), healthChecks=['hc/2'])])}))

        _get('https://compute.googleapis.com/compute/v1/projects/plat-prod/aggregated/urlMaps', dict(items={'global': dict(urlMaps=[
            dict(name='saas-lb-map', defaultService='projects/p/global/backendServices/billing-backend',
                hostRules=[dict(hosts=['billing.example.eu', 'crm.example.eu'])])])}))

        _get('https://compute.googleapis.com/compute/v1/projects/plat-prod/global/securityPolicies', dict(items=[
            dict(name='eu-waf', type='CLOUD_ARMOR', rules=[dict(priority=100), dict(priority=2147483647)],
                adaptiveProtectionConfig=dict(layer7DdosDefenseConfig=dict(enable=True)))]))

        _get('https://artifactregistry.googleapis.com/v1/projects/plat-prod/locations', dict(locations=[dict(locationId='europe-west3')]))
        _get('https://artifactregistry.googleapis.com/v1/projects/plat-prod/locations/europe-west3/repositories', dict(repositories=[
            dict(name='projects/plat-prod/locations/europe-west3/repositories/py-repo', format='PYTHON', mode='STANDARD_REPOSITORY',
                sizeBytes='2097152', registryUri='europe-west3-python.pkg.dev/plat-prod/py-repo')]))
        _get('https://artifactregistry.googleapis.com/v1/projects/plat-prod/locations/europe-west3/repositories/py-repo/packages',
            dict(packages=[dict(name='projects/plat-prod/locations/europe-west3/repositories/py-repo/packages/demo-pkg', updateTime='2026-12-01T00:00:00Z')]))
        _get('https://artifactregistry.googleapis.com/v1/projects/plat-prod/locations/europe-west3/repositories/py-repo/packages/demo-pkg/versions',
            dict(versions=[dict(name='projects/plat-prod/locations/europe-west3/repositories/py-repo/packages/demo-pkg/versions/1.0.0', updateTime='2026-12-01T00:00:00Z')]))
        _get('https://iam.googleapis.com/v1/projects/plat-prod/serviceAccounts', dict(accounts=[
            dict(email='ci-reader@plat-prod.iam.gserviceaccount.com', displayName='CI Reader', disabled=False)]))
        _post('https://iam.googleapis.com/v1/projects/plat-prod/serviceAccounts/ci-reader@plat-prod.iam.gserviceaccount.com:getIamPolicy',
            dict(bindings=[dict(role='roles/iam.workloadIdentityUser', members=['principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/gh/attribute.repository_owner/demo'])]))
        _get('https://iam.googleapis.com/v1/projects/plat-prod/locations/global/workloadIdentityPools', dict(workloadIdentityPools=[
            dict(name='projects/1/locations/global/workloadIdentityPools/gh', displayName='GitHub', state='ACTIVE', disabled=False)]))
        _get('https://iam.googleapis.com/v1/projects/plat-prod/locations/global/workloadIdentityPools/gh/providers', dict(workloadIdentityPoolProviders=[
            dict(name='projects/1/locations/global/workloadIdentityPools/gh/providers/gha', state='ACTIVE',
                oidc=dict(issuerUri='https://token.actions.githubusercontent.com'), attributeCondition="assertion.repository_owner == 'demo'")]))
        _get('https://cloudbilling.googleapis.com/v1/billingAccounts', dict(billingAccounts=[
            dict(name='billingAccounts/01A2B3-C4D5E6-F78901', displayName='Demo Billing', open=True, currencyCode='EUR')]))
        _get('https://cloudbilling.googleapis.com/v1/projects/plat-prod/billingInfo',
            dict(projectId='plat-prod', billingEnabled=True, billingAccountName='billingAccounts/01A2B3-C4D5E6-F78901'))
        _get('https://billingbudgets.googleapis.com/v1/billingAccounts/01A2B3-C4D5E6-F78901/budgets', dict(budgets=[
            dict(displayName='Demo 50 EUR', amount=dict(specifiedAmount=dict(currencyCode='EUR', units='50')),
                budgetFilter=dict(calendarPeriod='MONTH'), thresholdRules=[dict(thresholdPercent=0.5, spendBasis='CURRENT_SPEND')],
                notificationsRule=dict(pubsubTopic='projects/plat-prod/topics/billing-alerts'))]))
        _get('https://cloudquotas.googleapis.com/v1/projects/plat-prod/locations/global/quotaPreferences', dict(quotaPreferences=[
            dict(service='aiplatform.googleapis.com', quotaId='OnlinePredictionRequestsPerMinute',
                quotaConfig=dict(preferredValue='60', grantedValue='60'), dimensions=dict(region='europe-west3'))]))
        _get('https://secretmanager.googleapis.com/v1/projects/plat-prod/secrets', dict(secrets=[
            dict(name='projects/plat-prod/secrets/billing-dsn', labels=dict(product='billing'),
                replication=dict(userManaged=dict(replicas=[dict(location='europe-west3', customerManagedEncryption=dict(kmsKeyName='k/1'))])))]))

        yield router

@pytest.fixture
def gcp(mock_gcp):
    "Async GcpApi pointed at mocked plat-prod."
    return GcpApi(projects=['plat-prod'], token='test-token')
