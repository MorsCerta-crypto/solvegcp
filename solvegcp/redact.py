"Automatic PII and secret redaction for privacy-safe GCP inspection in notebooks and LLM contexts."
# - order: 4
# - title: PII & Secret Redaction

import re
from fastcore.basics import store_attr

__all__ = ['Redactor', 'default_redactor', 'redact', 'SENSITIVE_KEYS']

SENSITIVE_KEYS = frozenset({'authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'x-api-key', 'x-auth-token', 'x-goog-api-key',
    'password', 'passwd', 'pwd', 'secret', 'client_secret', 'access_token', 'refresh_token', 'id_token', 'private_key', 'api_key', 'apikey',
    'token', 'session_id', 'sessionid', 'jwt', 'bearer', 'credit_card', 'card_number', 'cvv', 'iban', 'ssn', 'tax_id', 'steuer_id', 'email',
    'user_email', 'phone', 'phone_number', 'mobile', 'ip', 'remote_ip', 'client_ip', 'x-forwarded-for'})

_PATTERNS = [('PRIVATE_KEY', re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----')),  # chkstyle: ignore-node
    ('JWT', re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b')),
    ('BEARER', re.compile(r'(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*')),
    ('GCP_KEY', re.compile(r'\bAIza[0-9A-Za-z\-_]{35}\b')),
    ('SECRET_PARAM', re.compile(r'(?i)([?&](?:token|access_token|id_token|api_key|apikey|key|secret|password|passwd|auth|email|iban|phone)=)[^&\s"\']+')),
    ('EMAIL', re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')),
    ('IBAN', re.compile(r'\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b')),
    ('CARD', re.compile(r'\b(?:\d[ -]*?){13,19}\b')),
    ('PHONE', re.compile(r'(?<!\w)\+\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,5}(?!\w)'))]

_IP_PATTERNS = [('IPV4', re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b')),
    ('IPV6', re.compile(r'\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b'))]

_SAFE_IPS = frozenset({'127.0.0.1', '0.0.0.0', '::1'})

def _is_gcp_sa(val) -> bool: return isinstance(val, str) and val.lower().endswith('.gserviceaccount.com')

def _luhn_ok(val: str) -> bool:
    "Check Luhn checksum to avoid false-positive card redactions on timestamps or GCP IDs."
    digits = [int(c) for c in val if c.isdigit()]
    if not (13 <= len(digits) <= 19): return False
    s = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9: d -= 9
        s += d
    return s % 10 == 0

class Redactor:
    "Recursive PII and secret redactor preserving GCP IDs, trace IDs, and operational telemetry."
    def __init__(self, enabled: bool = True, redact_ips: bool = True, extra_patterns: list = None,
        extra_keys: set = None, allow_keys: set = None):
        store_attr()
        self.count = 0
        norm = lambda ks: {k.lower().replace('-', '_') for k in ks}
        self._keys = (norm(SENSITIVE_KEYS) | norm(extra_keys or set())) - norm(allow_keys or set())
        self._pats = list(_PATTERNS) + (list(_IP_PATTERNS) if redact_ips else []) + list(extra_patterns or [])

    def reset_count(self):
        "Reset redaction counter."
        self.count = 0

    def _apply_rule(self, s: str, tag: str, rx) -> str:
        def _repl(m):
            if tag == 'CARD' and not _luhn_ok(m.group(0)): return m.group(0)
            if tag in ('IPV4', 'IPV6') and m.group(0) in _SAFE_IPS: return m.group(0)
            if tag == 'EMAIL' and _is_gcp_sa(m.group(0)): return m.group(0)
            self.count += 1
            if tag == 'BEARER': return f'{m.group(1)}[REDACTED:TOKEN]'
            if tag == 'SECRET_PARAM': return f'{m.group(1)}[REDACTED]'
            return '[REDACTED:IP]' if tag in ('IPV4', 'IPV6') else f'[REDACTED:{tag}]'
        return rx.sub(_repl, s)

    def _sub_str(self, s: str) -> str:
        if not self.enabled or not s: return s
        for tag, rx in self._pats: s = self._apply_rule(s, tag, rx)
        return s

    def scrub(self, obj, key: str = None):
        "Recursively scrub strings, dicts, and lists in-place-safe (returns new structure)."
        if not self.enabled or obj is None: return obj
        if key and key.lower().replace('-', '_') in self._keys:
            if isinstance(obj, str) and obj.startswith('[REDACTED'): return obj
            if key.lower() == 'email' and _is_gcp_sa(obj): return obj
            if obj not in ('', None):
                self.count += 1
                return f'[REDACTED:{key.upper()}]'
            return obj
        if isinstance(obj, str): return self._sub_str(obj)
        if isinstance(obj, dict): return {k: self.scrub(v, key=str(k)) for k, v in obj.items()}
        if isinstance(obj, list): return [self.scrub(v) for v in obj]
        if isinstance(obj, tuple): return tuple(self.scrub(v) for v in obj)
        return obj

    def __call__(self, obj): return self.scrub(obj)

def default_redactor(enabled: bool = True, redact_ips: bool = True) -> Redactor:
    "Create a standard GDPR/DSGVO-safe Redactor."
    return Redactor(enabled=enabled, redact_ips=redact_ips)

def redact(obj, redact_ips: bool = True):
    "One-shot redact of a string, dict, or list using the default redactor."
    return Redactor(enabled=True, redact_ips=redact_ips).scrub(obj)
