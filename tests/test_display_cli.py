"Tests for CLI execution, Markdown/JSON formatting, and Answer.AI pyskills integration."

import json, pyskills, solvegcp.skill as skill_mod, solvegcp.guidance as guidance_mod
from solvegcp.cli import run_cli

async def test_cli_list_ops_markdown_and_json(gcp):
    ops_txt = await run_cli('list-ops', api=gcp)
    assert 'logs.errors' in ops_txt and 'privacy.audit' in ops_txt

    md_out = await run_cli('health', api=gcp)
    assert 'Platform Health' in md_out

    js_out = await run_cli('resources.run', extra=['--product', 'billing'], as_json=True, api=gcp)
    parsed = json.loads(js_out)
    assert len(parsed) == 1 and parsed[0]['name'] == 'billing-api'

    grp_md = await run_cli('privacy', api=gcp)
    assert 'Datenschutz & Security Audit' in grp_md
    await gcp.aclose()

def test_pyskills_discovery_and_docs():
    skills = pyskills.list_pyskills()
    assert 'solvegcp.skill' in skills
    assert 'read-only' in skills['solvegcp.skill'].lower()
    skill_doc = pyskills.doc(skill_mod)
    assert 'solvegcp.guidance' in skill_doc
    assert 'privacy_audit' in skill_doc
    guid_doc = pyskills.doc(guidance_mod)
    assert 'Datenschutz' in guid_doc
    assert 'investigate' in guid_doc
