from pathlib import Path
from cms_837i_cgs import evaluate_cms_837i
from workflow import process_batch

SAMPLES = Path(__file__).resolve().parents[2] / 'samples'

def get(name): return (SAMPLES / name).read_text()

def test_cms_guideline_passing_sample():
    result = evaluate_cms_837i(get('institutional_837_cms_cgs_pass.edi'))
    assert result['status'] == 'PASS_WITH_LIMITATIONS', [f for f in result['findings'] if f['status']=='FAIL']
    assert any(f['ruleId']=='CMS837I.TR3.COMPLETE' and f['status']=='NOT_EVALUATED' for f in result['findings'])

def test_cms_guideline_failing_sample_findings_by_scope():
    result = process_batch(get('institutional_837_cms_cgs_fail.edi'), '837I', payer_profile='cms-837i-cgs')
    assert result['status']=='REJECTED_PREFLIGHT'
    assert result['decision']['status']=='INVALID'
    assert any(f['ruleId']=='CMS837I.2400.SV202' and f['level']=='LINE' for f in result['findings'])
    assert any(f['ruleId']=='CMS837I.2000B.SBR02' for f in result['findings'])

def test_generic_profile_preserves_previous_behaviour():
    result = process_batch(get('institutional_837.edi'),'837I',payer_profile='generic')
    assert result['cms837iCompanionChecks'] is None

def test_cms_sample_workflow_passes_with_limitations():
    result = process_batch(get('institutional_837_cms_cgs_pass.edi'),'837I',payer_profile='cms-837i-cgs')
    assert result['status']=='PREFLIGHT_PASS_INCOMPLETE'
    assert result['cms837iCompanionChecks']['profile']=='cms-837i-cgs'
