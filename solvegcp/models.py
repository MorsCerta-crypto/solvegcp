"Fastcore AttrDict and L domain models with rich Jupyter/Solveit Markdown display."
# - order: 3
# - title: Result Models

from fastcore.basics import AttrDict
from fastcore.foundation import L
from ._display import md_table, md_badge, fmt_ms, fmt_pct, trunc, render_waterfall

__all__ = [
    'ResultList', 'Project', 'ProductSummary', 'Resource', 'LogEntry', 'TimeSeries',
    'Span', 'Trace', 'SloStatus', 'UptimeCheck', 'AlertPolicy', 'TrafficSummary',
    'Finding', 'AuditReport', 'HealthReport']

class ResultList(L):
    "Fastcore L collection with Markdown table rendering in Jupyter/Solveit and optional warnings/redaction metadata."
    def __init__(self, items=None, cols=None, title=None, warnings=None, redacted=0):
        super().__init__(items or [])
        self._cols, self._title, self._warnings, self.redacted = cols, title, list(warnings or []), redacted

    def _repr_markdown_(self):
        foot_parts = []
        if self.redacted: foot_parts.append(f'PII/Secret redaction active ({self.redacted} replacements)')
        if self._warnings: foot_parts.append(f'Warnings: {"; ".join(self._warnings[:3])}')
        foot = ' | '.join(foot_parts) or None
        if self._cols: return md_table(list(self), self._cols, title=self._title, footer=foot)
        if not len(self): return f'### {self._title}\n\n_No items found._' if self._title else '_No items found._'
        first = self[0]
        keys = list(first.keys())[:7] if isinstance(first, dict) else []
        cols = [(k, k) for k in keys]
        return md_table(list(self), cols, title=self._title, footer=foot) if cols else repr(self)

    def to_dicts(self) -> list: return [dict(x) if isinstance(x, dict) else x for x in self]

class _Model(AttrDict):
    "Base AttrDict with clean repr and Markdown rendering."
    _summary_fields = ()

    def __repr__(self):
        if not self._summary_fields: return super().__repr__()
        vals = ', '.join(f'{k}={self.get(k)!r}' for k in self._summary_fields if self.get(k) is not None)
        return f'{self.__class__.__name__}({vals})'

    def _repr_markdown_(self):
        rows = [dict(field=k, value=v) for k, v in self.items() if not str(k).startswith('_') and k != 'raw']
        return md_table(rows, [('Field', 'field'), ('Value', 'value')], title=self.__class__.__name__)

class Project(_Model):
    "GCP project metadata."
    _summary_fields = ('project_id', 'name', 'state', 'labels')

class ProductSummary(_Model):
    "Discovered SaaS product/namespace slice inside shared GCP projects."
    _summary_fields = ('product', 'projects', 'resources', 'services', 'namespaces')

class Resource(_Model):
    "Unified GCP resource (Cloud Asset, Cloud Run, GKE, Cloud SQL, GCS, Pub/Sub, LB)."
    _summary_fields = ('kind', 'name', 'project', 'location', 'product', 'state')

class LogEntry(_Model):
    "Redacted Cloud Logging entry."
    _summary_fields = ('timestamp', 'severity', 'project', 'product', 'resource_type', 'message')

    def _repr_markdown_(self):
        badge = md_badge(self.get('severity', 'INFO'))
        hdr = f"#### {badge} `{self.get('timestamp', '')}` — `{self.get('project', '')}` / `{self.get('product') or '-'}`"
        meta = f"- **Resource:** `{self.get('resource_type', '')}` `{self.get('service') or self.get('namespace') or ''}`"
        tr = f"\n- **Trace:** `{self.get('trace_id')}`" if self.get('trace_id') else ''
        msg = f"\n\n```\n{self.get('message', '')}\n```"
        return f'{hdr}\n{meta}{tr}{msg}'

class TimeSeries(_Model):
    "Cloud Monitoring time series with computed summary stats."
    _summary_fields = ('metric', 'project', 'product', 'latest', 'avg', 'max', 'points')

class Span(_Model):
    "Single Cloud Trace span."
    _summary_fields = ('name', 'duration_ms', 'offset_ms', 'status', 'is_error')

class Trace(_Model):
    "Distributed Cloud Trace with span waterfall rendering."
    _summary_fields = ('trace_id', 'project', 'root_span', 'duration_ms', 'span_count', 'has_error')

    def _repr_markdown_(self):
        st = md_badge('ERROR') if self.get('has_error') else md_badge('OK')
        hdr = f"### Trace `{self.get('trace_id', '')}` {st}\n"
        meta = f"**Project:** `{self.get('project', '')}` | **Root:** `{self.get('root_span', '')}` | **Duration:** `{fmt_ms(self.get('duration_ms'))}` | **Spans:** `{self.get('span_count', 0)}`\n\n"
        return hdr + meta + render_waterfall(self.get('spans', []), self.get('duration_ms', 0))

class SloStatus(_Model):
    "Cloud Monitoring SLO status and error budget snapshot."
    _summary_fields = ('service', 'slo', 'goal', 'compliance', 'budget_remaining', 'status')

class UptimeCheck(_Model):
    "Cloud Monitoring uptime check configuration."
    _summary_fields = ('name', 'project', 'host', 'path', 'period', 'regions')

class AlertPolicy(_Model):
    "Cloud Monitoring alert policy."
    _summary_fields = ('name', 'project', 'enabled', 'conditions', 'product')

class TrafficSummary(_Model):
    "Aggregated HTTP/LB/Cloud Armor traffic summary."
    _summary_fields = ('project', 'product', 'requests', 'error_5xx', 'error_4xx', 'error_rate', 'p95_ms')

class Finding(_Model):
    "Single Datenschutz, Security, or Availability audit finding."
    _summary_fields = ('severity', 'category', 'check', 'resource', 'project', 'product', 'message')

class AuditReport(_Model):
    "Structured Datenschutz or Availability compliance report."
    _summary_fields = ('kind', 'status', 'score', 'passed', 'warnings', 'failures')

    def _repr_markdown_(self):
        hdr = f"### {self.get('title', 'Audit Report')} — {md_badge(self.get('status', 'INFO'))} (Score: **{self.get('score', 0)}/100**)\n"
        projs = ', '.join(self.get('projects', []))
        stats = f"**Projects:** `{projs}` | **Product:** `{self.get('product') or 'ALL'}` | **Pass:** {self.get('passed', 0)} | **Warn:** {self.get('warnings', 0)} | **Fail:** {self.get('failures', 0)}\n\n"
        cols = [('Severity', lambda f: md_badge(f.get('severity', 'INFO'))), ('Check', 'check'), ('Project', 'project'),
            ('Product', lambda f: f.get('product') or '-'), ('Resource', lambda f: trunc(f.get('resource', ''), 40)),
            ('Detail', lambda f: trunc(f.get('message', ''), 70)), ('Remediation', lambda f: trunc(f.get('remediation', ''), 50))]
        tbl = md_table(self.get('findings', []), cols, max_rows=50)
        return hdr + stats + tbl

class HealthReport(_Model):
    "Combined platform/product health overview across Availability, Traffic, Errors, Traces, and Privacy."
    _summary_fields = ('status', 'projects', 'product', 'error_logs', 'slow_traces', 'privacy_score', 'availability_score')

    def _repr_markdown_(self):
        hdr = f"## Platform Health — {md_badge(self.get('status', 'INFO'))}\n"
        scope = f"**Projects:** `{', '.join(self.get('projects', []))}` | **Product:** `{self.get('product') or 'ALL'}` | **Window:** `{self.get('window', '1h')}`\n\n"
        kpis = [
            dict(area='Availability Score', value=f"{self.get('availability_score', '-')}/100", status=md_badge(self.get('availability_status', 'INFO'))),
            dict(area='Privacy / Datenschutz Score', value=f"{self.get('privacy_score', '-')}/100", status=md_badge(self.get('privacy_status', 'INFO'))),
            dict(area='Recent Errors (Logs)', value=str(self.get('error_logs', 0)), status=md_badge('ERROR' if self.get('error_logs', 0) > 0 else 'OK')),
            dict(area='Slow / Error Traces', value=str(self.get('slow_traces', 0)), status=md_badge('WARN' if self.get('slow_traces', 0) > 0 else 'OK')),
            dict(area='HTTP 5xx Rate', value=fmt_pct(self.get('error_rate_5xx', 0)), status=md_badge('ERROR' if (self.get('error_rate_5xx') or 0) > 0.01 else 'OK')),
            dict(area='SLOs Tracked', value=str(self.get('slo_count', 0)), status=md_badge('OK' if self.get('slo_count', 0) > 0 else 'WARN'))]
        tbl = md_table(kpis, [('Area', 'area'), ('Value', 'value'), ('Status', 'status')])
        findings = self.get('top_findings', [])
        if not findings: return hdr + scope + tbl
        f_cols = [('Severity', lambda f: md_badge(f.get('severity'))), ('Check', 'check'), ('Resource', 'resource'), ('Detail', 'message')]
        return hdr + scope + tbl + '\n\n' + md_table(findings, f_cols, title='Top Findings', max_rows=15)
