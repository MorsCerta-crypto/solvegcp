"Read-only Google Cloud authentication and strict HTTP method/endpoint guard."

import os, re
from urllib.parse import urlparse
from fastcore.basics import store_attr

__all__ = ['ReadOnlyViolation', 'GcpAuth', 'READ_ONLY_SCOPES', 'assert_read_only']

READ_ONLY_SCOPES = ('https://www.googleapis.com/auth/cloud-platform.read-only', 'https://www.googleapis.com/auth/logging.read',
    'https://www.googleapis.com/auth/monitoring.read', 'https://www.googleapis.com/auth/trace.readonly')

_ALLOWED_POST_SUFFIXES = (':list', ':query', ':searchAllResources', ':searchAllIamPolicies', ':getIamPolicy', ':testIamPermissions', ':analyzeIamPolicy', ':fetch')

_ALLOWED_POST_RE = re.compile(r'/(?:entries:list|timeSeries:query|assets:searchAllResources|[^/]+:(?:list|query|searchAllResources|searchAllIamPolicies|getIamPolicy|testIamPermissions|analyzeIamPolicy))$')

class ReadOnlyViolation(PermissionError):
    "Raised when an operation attempts a mutating HTTP request against GCP."

def assert_read_only(method: str, url: str):
    "Strictly allow only GET/HEAD or explicitly whitelisted GCP read-only query POST endpoints."
    m = method.upper()
    if m in ('GET', 'HEAD'): return
    if m == 'POST':
        path = urlparse(url).path
        if any(path.endswith(s) for s in _ALLOWED_POST_SUFFIXES) or _ALLOWED_POST_RE.search(path): return
    raise ReadOnlyViolation(f'Blocked non-read-only request: {m} {url}. solvegcp is strictly read-only.')

class _HttpxResponse:
    def __init__(self, r): self.status, self.headers, self.data = r.status_code, r.headers, r.content

class _HttpxRequest:
    "Minimal google.auth.transport.Request backed by httpx so solvegcp needs no requests dependency."
    def __call__(self, url, method='GET', body=None, headers=None, timeout=None, **kwargs):
        import httpx
        from google.auth import exceptions
        try: return _HttpxResponse(httpx.request(method, url, content=body, headers=headers, timeout=timeout or 30.0))
        except Exception as e: raise exceptions.TransportError(e) from e

class GcpAuth:
    "Resolves read-only GCP bearer tokens via explicit token, ADC, service account, or impersonation."
    def __init__(self, token: str = None, credentials=None, impersonate_sa: str = None,
        quota_project: str = None, scopes: tuple = READ_ONLY_SCOPES):
        store_attr()
        self._creds = credentials

    def _load_creds(self):
        if self._creds is not None: return self._creds
        import google.auth
        creds, default_proj = google.auth.default(scopes=list(self.scopes))
        if not self.quota_project: self.quota_project = default_proj or getattr(creds, 'quota_project_id', None)
        if self.impersonate_sa:
            from google.auth import impersonated_credentials
            creds = impersonated_credentials.Credentials(source_credentials=creds, target_principal=self.impersonate_sa,
                target_scopes=list(self.scopes), lifetime=3600)
        self._creds = creds
        return creds

    def get_token(self) -> str:
        "Return a valid OAuth2 access token, refreshing credentials when expired."
        if self.token: return self.token
        env_tok = os.environ.get('SOLVEGCP_TOKEN') or os.environ.get('GCP_ACCESS_TOKEN')
        if env_tok: return env_tok
        creds = self._load_creds()
        if not creds.valid: creds.refresh(_HttpxRequest())
        return creds.token

    def headers(self, extra: dict = None) -> dict:
        "Build authorization and optional quota-project headers."
        h = {'Authorization': f'Bearer {self.get_token()}', 'Accept': 'application/json'}
        qp = self.quota_project or os.environ.get('GOOGLE_CLOUD_QUOTA_PROJECT')
        if qp: h['x-goog-user-project'] = qp
        if extra: h.update(extra)
        return h
