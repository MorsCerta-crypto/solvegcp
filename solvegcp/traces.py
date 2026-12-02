"Cloud Trace inspection: list traces, filter slow/error traces, and render span waterfalls."
# - order: 9
# - title: Cloud Trace

from datetime import datetime
from .client import iso_ago
from .models import Span, Trace, ResultList
from ._display import fmt_ms, md_badge

__all__ = ['list_traces', 'get_trace', 'slow_traces', 'error_traces', 'GROUP_OPS']

_TRACE_BASE = 'https://cloudtrace.googleapis.com/v1'

_TRACE_COLS = [('Trace ID', lambda r: str(r.get('trace_id', ''))[:16]), ('Project', 'project'),
    ('Product', lambda r: r.get('product') or '-'), ('Root Span', 'root_span'), ('Duration', lambda r: fmt_ms(r.get('duration_ms'))),
    ('Spans', 'span_count'), ('Status', lambda r: md_badge('ERROR' if r.get('has_error') else 'OK'))]

def _parse_ts(ts: str) -> float:
    if not ts: return 0.0
    try: return datetime.fromisoformat(ts.replace('Z', '+00:00')).timestamp() * 1000.0
    except ValueError: return 0.0

def _parse_trace(raw: dict, project: str, api) -> Trace:
    raw_spans = raw.get('spans') or []
    starts = [_parse_ts(s.get('startTime', '')) for s in raw_spans if s.get('startTime')]
    ends = [_parse_ts(s.get('endTime', '')) for s in raw_spans if s.get('endTime')]
    t0 = min(starts) if starts else 0.0
    t1 = max(ends) if ends else t0
    dur = max(0.0, t1 - t0)
    spans, has_err, root, merged_lbls = [], False, '', {}
    for s in sorted(raw_spans, key=lambda x: x.get('startTime', '')):
        st, en = _parse_ts(s.get('startTime', '')), _parse_ts(s.get('endTime', ''))
        lbls = s.get('labels') or {}
        merged_lbls.update(lbls)
        code = str(lbls.get('/http/status_code') or lbls.get('http.status_code') or lbls.get('g.co/r/status') or '')
        err_flag = bool(lbls.get('error') or lbls.get('/error/message') or (code.isdigit() and int(code) >= 500))
        if err_flag: has_err = True
        if not s.get('parentSpanId') and not root: root = s.get('name', '')
        spans.append(Span(span_id=s.get('spanId', ''), parent_id=s.get('parentSpanId', ''), name=s.get('name', ''),
            offset_ms=round(max(0.0, st - t0), 2), duration_ms=round(max(0.0, en - st), 2), status=code or ('ERROR' if err_flag else 'OK'),
            is_error=err_flag, labels=lbls))
    if not root and spans: root = spans[0].name
    ns = merged_lbls.get('k8s.namespace.name') or merged_lbls.get('namespace', '')
    return Trace(trace_id=raw.get('traceId', ''), project=project, root_span=root, duration_ms=round(dur, 2), span_count=len(spans),
        has_error=has_err, product=api.extract_product(merged_lbls, ns, root), spans=spans, raw=raw)

async def list_traces(api, projects=None, product: str = None, filter_expr: str = None, min_ms: float = None,
    hours: float = 1.0, limit: int = 30, view: str = 'COMPLETE') -> ResultList:
    "List Cloud Traces with span latency breakdown, optional product filter, and min_ms threshold."
    prod = None if product == '' else api.resolve_product(product)
    start, end = iso_ago(hours=hours), iso_ago(hours=0)
    async def _one(pid):
        params = dict(startTime=start, endTime=end, view=view, pageSize=min(limit, 100))
        f_parts = []
        if filter_expr: f_parts.append(filter_expr)
        if min_ms: f_parts.append(f'latency:{int(min_ms)}ms')
        if f_parts: params['filter'] = ' '.join(f_parts)
        raws = await api.paginate('GET', f'{_TRACE_BASE}/projects/{pid}/traces', 'traces',
            params=params, max_items=limit, allow_404=True)
        out = []
        for r in raws:
            tr = _parse_trace(r, pid, api)
            if min_ms and tr.duration_ms < min_ms: continue
            if prod and not api.matches_product(tr.spans[0].labels if tr.spans else {}, name=tr.root_span, namespace=tr.product or '', product=prod):
                continue
            out.append(tr)
        return out
    items, warns = await api.fanout(projects, _one)
    items.sort(key=lambda t: t.duration_ms, reverse=True)
    return ResultList(items[:limit], cols=_TRACE_COLS, title=f'Cloud Traces (last {hours:g}h)', warnings=warns, redacted=api.redactor.count)

async def get_trace(api, trace_id: str, project: str = None) -> Trace:
    "Fetch a single Cloud Trace by trace_id with full span waterfall."
    pid = project or (api.project_ids[0] if api.project_ids else None)
    if not pid: raise ValueError('Specify project= or configure projects in init().')
    raw = await api.get(f'{_TRACE_BASE}/projects/{pid}/traces/{trace_id}')
    return _parse_trace(raw, pid, api)

async def slow_traces(api, min_ms: float = 500.0, projects=None, product: str = None,
    hours: float = 1.0, limit: int = 20) -> ResultList:
    "Find slow distributed traces exceeding min_ms (default 500ms)."
    res = await list_traces(api, projects=projects, product=product, min_ms=min_ms, hours=hours, limit=limit)
    res._title = f'Slow Traces >= {min_ms:g}ms (last {hours:g}h)'
    return res

async def error_traces(api, projects=None, product: str = None, hours: float = 1.0, limit: int = 20) -> ResultList:
    "Find traces containing at least one failing (5xx / error) span."
    res = await list_traces(api, projects=projects, product=product, hours=hours, limit=max(limit * 3, 50))
    errs = [t for t in res if t.has_error][:limit]
    return ResultList(errs, cols=_TRACE_COLS, title=f'Error Traces (last {hours:g}h)', warnings=res._warnings, redacted=api.redactor.count)

GROUP_OPS = dict(list=list_traces, get=get_trace, slow=slow_traces, errors=error_traces)
