"Rich Markdown (Jupyter/Solveit) and ANSI terminal rendering helpers."

from fastcore.style import S

__all__ = ['md_table', 'md_badge', 'ansi_status', 'trunc', 'fmt_ms', 'fmt_pct', 'render_waterfall']

_BADGES = dict(PASS='🟢 PASS', OK='🟢 OK', HEALTHY='🟢 HEALTHY', WARN='🟡 WARN', DEGRADED='🟡 DEGRADED', MEDIUM='🟡 MEDIUM', HIGH='🟠 HIGH',
    FAIL='🔴 FAIL', CRITICAL='🔴 CRITICAL', ERROR='🔴 ERROR', INFO='🔵 INFO')

def trunc(val, n: int = 80) -> str:
    "Single-line truncated string safe for Markdown cells."
    s = '' if val is None else str(val).replace('\n', ' ').replace('|', '\\|').strip()
    return s if len(s) <= n else s[:n - 1] + '…'

def fmt_ms(ms) -> str:
    "Format milliseconds cleanly."
    if ms is None: return '-'
    if ms >= 1000: return f'{ms / 1000:.2f}s'
    return f'{ms:.1f}ms'

def fmt_pct(val) -> str:
    "Format a 0..1 or 0..100 ratio as percentage."
    if val is None: return '-'
    pct = val * 100 if 0 <= val <= 1 else val
    return f'{pct:.2f}%'

def md_badge(status: str) -> str:
    "Render a status or severity as an emoji badge for Markdown."
    return _BADGES.get(str(status).upper(), str(status))

def ansi_status(status: str) -> str:
    "Colorize status text for CLI output using fastcore.style.S."
    st = str(status).upper()
    if st in ('PASS', 'OK', 'HEALTHY', 'ACTIVE', 'RUNNING'): return S.green.bold(st)
    if st in ('WARN', 'WARNING', 'DEGRADED', 'MEDIUM'): return S.yellow.bold(st)
    if st in ('FAIL', 'CRITICAL', 'ERROR', 'HIGH', 'EMERGENCY', 'ALERT'): return S.red.bold(st)
    return S.cyan(st)

def md_table(rows: list, cols: list, max_rows: int = 30, title: str = None, footer: str = None) -> str:
    "Render rows of dicts/objects as a GitHub-flavored Markdown table."
    parts = []
    if title: parts.append(f'### {title}\n')
    if not rows:
        parts.append('_No items found._')
        if footer: parts.append(f'\n_{footer}_')
        return '\n'.join(parts)
    hdr = '| ' + ' | '.join(c for c, _ in cols) + ' |'
    sep = '| ' + ' | '.join('---' for _ in cols) + ' |'
    lines = [hdr, sep]
    shown = rows[:max_rows]
    for r in shown:
        vals = [trunc(fn(r) if callable(fn) else (r.get(fn, '') if isinstance(r, dict) else getattr(r, fn, ''))) for _, fn in cols]
        lines.append('| ' + ' | '.join(vals) + ' |')
    parts.append('\n'.join(lines))
    if len(rows) > max_rows: parts.append(f'\n_Showing {max_rows} of {len(rows)} items._')
    if footer: parts.append(f'\n_{footer}_')
    return '\n'.join(parts)

def render_waterfall(spans: list, total_ms: float, width: int = 28) -> str:
    "Render trace spans as a compact Markdown waterfall table."
    if not spans: return '_No spans._'
    tot = max(total_ms or 1.0, 0.1)
    lines = ['| Span | Offset | Duration | Timeline | Status |', '| --- | ---: | ---: | --- | --- |']
    for sp in spans[:40]:
        off = sp.get('offset_ms', 0.0) or 0.0
        dur = sp.get('duration_ms', 0.0) or 0.0
        start = min(width - 1, max(0, int((off / tot) * width)))
        bar_len = max(1, min(width - start, int(round((dur / tot) * width))))
        bar = '.' * start + '#' * bar_len + '.' * max(0, width - start - bar_len)
        st = md_badge('ERROR') if sp.get('is_error') else md_badge('OK')
        lines.append(f"| `{trunc(sp.get('name', ''), 42)}` | {fmt_ms(off)} | {fmt_ms(dur)} | `{bar}` | {st} |")
    if len(spans) > 40: lines.append(f'\n_Showing 40 of {len(spans)} spans._')
    return '\n'.join(lines)
