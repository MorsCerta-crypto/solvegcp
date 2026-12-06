"ghapi-style command-line interface for solvegcp using fastcore.script."
# - order: 13
# - title: Command-Line Interface

import asyncio, inspect, json, sys
from fastcore.script import anno_parser
from fastcore.style import S
from .client import GcpApi
from .models import ResultList

__all__ = ['main', 'run_cli', 'ALIASES']

ALIASES = dict(projects='projects.list', products='projects.products', resources='resources.all', assets='resources.assets',
    services='resources.run', clusters='resources.gke', databases='resources.sql', buckets='resources.buckets', topics='resources.pubsub',
    logs='logs.query', errors='logs.errors', audit_logs='logs.audit', http_logs='logs.http', log_summary='logs.summary',
    metrics='monitoring.metrics', slos='monitoring.slos', uptime='monitoring.uptime', alerts='monitoring.alerts', traces='traces.list',
    slow_traces='traces.slow', error_traces='traces.errors', traffic='traffic.summary', backends='traffic.backends', armor='traffic.armor',
    ingress='traffic.ingress', privacy='privacy.audit', eu_residency='privacy.eu_residency', public_exposure='privacy.public_exposure',
    encryption='privacy.encryption', availability='availability.audit', ha='availability.ha', health='availability.health',
    investigate='availability.investigate', billing_accounts='projects.billing_accounts', billing='projects.billing', budgets='projects.budgets', quotas='projects.quotas',
    secrets='resources.secrets', artifacts='artifacts.repos', packages='artifacts.packages', versions='artifacts.versions',
    service_accounts='iam.service_accounts', sa_policy='iam.sa_policy', wif_pools='iam.wif_pools', wif_providers='iam.wif_providers')

def _coerce(val: str):
    if val.lower() in ('true', 'yes'): return True
    if val.lower() in ('false', 'no'): return False
    try: return int(val)
    except ValueError: pass
    try: return float(val)
    except ValueError: return val

def _parse_extra(extra: list[str]) -> tuple[list, dict]:
    pos, kw = [], {}
    i = 0
    while i < len(extra):
        tok = extra[i]
        if tok.startswith('--'):
            k = tok[2:].replace('-', '_')
            if '=' in k:
                k, v = k.split('=', 1)
                kw[k] = _coerce(v)
            elif i + 1 < len(extra) and not extra[i + 1].startswith('--'):
                kw[k] = _coerce(extra[i + 1])
                i += 1
            else: kw[k] = True
        else: pos.append(_coerce(tok))
        i += 1
    return pos, kw

def _to_jsonable(obj):
    if isinstance(obj, ResultList): return [_to_jsonable(x) for x in obj]
    if isinstance(obj, dict): return {k: _to_jsonable(v) for k, v in obj.items() if k != 'raw'}
    if isinstance(obj, (list, tuple)): return [_to_jsonable(x) for x in obj]
    return obj

def _format_output(res, as_json: bool = False) -> str:
    if as_json: return json.dumps(_to_jsonable(res), indent=2, default=str)
    if hasattr(res, '_repr_markdown_'): return res._repr_markdown_()
    if isinstance(res, dict): return json.dumps(_to_jsonable(res), indent=2, default=str)
    return str(res)

def _resolve_op(api: GcpApi, op: str):
    target = ALIASES.get(op, op)
    if '.' not in target:
        if target in api._groups: return api._groups[target], None
        raise ValueError(f"Unknown operation '{op}'. Run `solvegcp list-ops` to inspect available commands.")
    gname, oname = target.split('.', 1)
    grp = api._groups.get(gname)
    if not grp or oname not in grp._ops:
        raise ValueError(f"Unknown operation '{target}'. Run `solvegcp list-ops` to inspect available commands.")
    return grp, grp._ops[oname]

def _list_ops_text(api: GcpApi) -> str:
    lines = [S.bold('Available solvegcp operations (use `group.op` or short alias):'), '']
    for gname, grp in api._groups.items():
        lines.append(S.cyan.bold(f'[{gname}]') + f' {grp.__doc__}')
        for oname, fn in sorted(grp._ops.items()):
            doc = (fn.__doc__ or '').strip().splitlines()[0]
            lines.append(f'  {gname}.{oname}{inspect.signature(fn)} — {doc}')
    lines.append('')
    lines.append(S.bold('Short aliases: ') + ', '.join(sorted(ALIASES.keys())))
    return '\n'.join(lines)

async def run_cli(op: str, extra: list[str] = None, projects: str = None, product: str = None, namespace: str = None,
    label_key: str = 'product', as_json: bool = False, no_redact: bool = False, api: GcpApi = None) -> str:
    "Execute a solvegcp CLI operation and return formatted Markdown or JSON output."
    client = api or GcpApi(projects=projects, product=product, namespace=namespace, label_key=label_key, redact=not no_redact)
    try:
        if op in ('list-ops', 'ops', 'help'): return _list_ops_text(client)
        grp, fn = _resolve_op(client, op)
        if fn is None: return grp._repr_markdown_() if not as_json else json.dumps(grp._op_rows(), indent=2)
        pos, kw = _parse_extra(extra or [])
        res = await fn(*pos, **kw)
        return _format_output(res, as_json=as_json)
    finally:
        if api is None: await client.aclose()

def _cli_spec(
    op: str,  # Operation (`health`, `privacy`, `logs.errors`, `list-ops`, ...)
    projects: str = None,  # Comma-separated GCP project IDs
    product: str = None,  # SaaS product label/namespace filter
    namespace: str = None,  # GKE namespace override
    label_key: str = 'product',  # Resource label key separating SaaS products
    as_json: bool = False,  # Emit JSON output instead of Markdown
    no_redact: bool = False):  # Disable PII/secret redaction (secure local use only)
    "Read-only, privacy-safe GCP inspection CLI for multi-SaaS platforms."

def main(argv: list[str] = None):
    "Console script entry point supporting `solvegcp <op> [flags] [-- op-args]`."
    raw = list(sys.argv[1:] if argv is None else argv)
    extra = []
    if '--' in raw:
        idx = raw.index('--')
        raw, extra = raw[:idx], raw[idx + 1:]
    if not raw: raw = ['list-ops']
    args = anno_parser(_cli_spec, prog='solvegcp').parse_args(raw)
    print(asyncio.run(run_cli(args.op, extra=extra, projects=args.projects, product=args.product,
        namespace=args.namespace, label_key=args.label_key, as_json=args.as_json, no_redact=args.no_redact)))
