"Tests for PII/secret redaction and strict read-only HTTP guard."

import pytest
from solvegcp.redact import Redactor, redact
from solvegcp._auth import ReadOnlyViolation, assert_read_only

def test_redact_pii_and_secrets():
    txt = """User alice.smith@firma.de paid via DE89370400440532013000 from 198.51.100.7
using Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig123456789012
and url https://app.eu/cb?token=abc123&ok=1 phone +49 30 12345678"""
    out = redact(txt)
    assert 'alice.smith@firma.de' not in out
    assert '[REDACTED:EMAIL]' in out
    assert 'DE89370400440532013000' not in out
    assert '[REDACTED:IBAN]' in out
    assert '198.51.100.7' not in out
    assert '[REDACTED:IP]' in out
    assert 'eyJhbGciOiJIUzI1NiJ9' not in out
    assert 'abc123' not in out
    assert 'ok=1' in out
    assert '+49 30 12345678' not in out

def test_redact_dict_keys_and_preserves_operational_fields():
    r = Redactor()
    data = dict(trace='projects/plat-prod/traces/abc123def4567890', status=500, authorization='Bearer secret',
        headers={'x-api-key': 'k_123', 'content-type': 'application/json'}, user_email='bob@example.org',
        nested=[dict(remote_ip='10.20.30.40', service='billing-api')])
    out = r.scrub(data)
    assert out['trace'] == 'projects/plat-prod/traces/abc123def4567890'
    assert out['status'] == 500
    assert out['authorization'] == '[REDACTED:AUTHORIZATION]'
    assert out['headers']['x-api-key'] == '[REDACTED:X-API-KEY]'
    assert out['headers']['content-type'] == 'application/json'
    assert out['user_email'] == '[REDACTED:USER_EMAIL]'
    assert out['nested'][0]['remote_ip'] == '[REDACTED:REMOTE_IP]'
    assert out['nested'][0]['service'] == 'billing-api'
    assert r.count >= 4

def test_redact_preserves_localhost_and_non_luhn_numbers():
    out = redact('Host 127.0.0.1 trace_id=1234567890123456')
    assert '127.0.0.1' in out
    assert '1234567890123456' in out

def test_redact_preserves_gcp_service_account_emails():
    sa = 'ci-reader@plat-prod.iam.gserviceaccount.com'
    out = redact(dict(email=sa, user_email='alice@example.com', member=f'serviceAccount:{sa}'))
    assert out['email'] == sa and out['member'] == f'serviceAccount:{sa}'
    assert out['user_email'] == '[REDACTED:USER_EMAIL]'

def test_read_only_guard_allows_only_safe_requests():
    assert_read_only('GET', 'https://run.googleapis.com/v2/projects/p/locations/-/services')
    assert_read_only('POST', 'https://logging.googleapis.com/v2/entries:list')
    assert_read_only('POST', 'https://cloudresourcemanager.googleapis.com/v3/projects/p:getIamPolicy')
    assert_read_only('POST', 'https://monitoring.googleapis.com/v3/projects/p/timeSeries:query')

    for method, url in [
        ('DELETE', 'https://storage.googleapis.com/storage/v1/b/my-bucket'),
        ('PATCH', 'https://run.googleapis.com/v2/projects/p/locations/eu/services/s'),
        ('PUT', 'https://sqladmin.googleapis.com/v1/projects/p/instances/db'),
        ('POST', 'https://cloudresourcemanager.googleapis.com/v3/projects/p:setIamPolicy'),
        ('POST', 'https://run.googleapis.com/v2/projects/p/locations/eu/services')]:
        with pytest.raises(ReadOnlyViolation): assert_read_only(method, url)
