from pathlib import Path
from cms_837p_cgs import evaluate_cms_837p
from workflow import process_batch

SAMPLES=Path(__file__).resolve().parents[2]/'samples'
def sample(name): return (SAMPLES/name).read_text()

def failures(result): return [x for x in result['findings'] if x['status']=='FAIL']

def test_passes_selected_837p_rules_and_reports_unverified_areas():
    result=evaluate_cms_837p(sample('professional_837_cms_cgs_pass.edi'))
    assert result['status']=='PASS_WITH_LIMITATIONS', failures(result)
    assert any(f['ruleId']=='CMS837P.TR3.COMPLETE' and f['status']=='NOT_EVALUATED' for f in result['findings'])

def test_failure_sample_exposes_all_levels_and_reject_decision():
    result=process_batch(sample('professional_837_cms_cgs_fail.edi'),'837P',payer_profile='cms-837p-cgs')
    assert result['status']=='REJECTED_PREFLIGHT'
    assert result['decision']['status']=='INVALID'
    f=failures(result)
    assert any(x['ruleId']=='CMS837P.ISA03' and x['level']=='INTERCHANGE' for x in f)
    assert any(x['ruleId']=='CMS837P.2300.CLM02.BALANCE' and x['level']=='CLAIM' for x in f)
    assert any(x['ruleId']=='CMS837P.2400.SV104' and x['level']=='LINE' for x in f)

def test_workflow_passing_with_cms_profile():
    result=process_batch(sample('professional_837_cms_cgs_pass.edi'),'837P',payer_profile='cms-837p-cgs')
    assert result['status']=='PREFLIGHT_PASS_INCOMPLETE',failures(result)
    assert result['cms837pCompanionChecks']['profile']=='cms-837p-cgs'
    assert result['cms837iCompanionChecks'] is None

def test_other_profiles_unchanged():
    assert process_batch(sample('professional_837.edi'),'837P',payer_profile='demo-professional')['cms837pCompanionChecks'] is None
    assert process_batch(sample('institutional_837_cms_cgs_pass.edi'),'837I',payer_profile='cms-837i-cgs')['cms837pCompanionChecks'] is None

def test_frequency_and_admission_situational():
    edi=sample('professional_837_cms_cgs_pass.edi')
    edi=edi.replace('11:B:1','11:B:7').replace('SV1*HC:99213*100*UN*1','SV1*HC:99213*100*UN*1*21')
    found={f['ruleId'] for f in failures(evaluate_cms_837p(edi))}
    assert {'CMS837P.2300.CLM05-3','CMS837P.2300.DTP435'} <= found

def test_anesthesia_units_and_drug_edits():
    edi=sample('professional_837_cms_cgs_pass.edi').replace('HC:99213*100*UN*1','HC:99213:AA*100*UN*1')
    f={x['ruleId'] for x in failures(evaluate_cms_837p(edi))}
    assert 'CMS837P.2400.SV103' in f
    edi=sample('professional_837_cms_cgs_pass.edi').replace('DTP*472*D8*20261020~','LIN**N4*123~\nCTP****0~\nDTP*472*D8*20261020~',1)
    f={x['ruleId'] for x in failures(evaluate_cms_837p(edi))}
    assert {'CMS837P.2410.LIN03','CMS837P.2410.CTP04'}<=f

def test_j1_requires_prescription_reference():
    edi=sample('professional_837_cms_cgs_pass.edi').replace('HC:99213*100','HC:99213:J1*100')
    assert 'CMS837P.2410.REF.XZ' in {x['ruleId'] for x in failures(evaluate_cms_837p(edi))}
    edi=edi.replace('SV1*HC:99213:J1*100*UN*1***1~','SV1*HC:99213:J1*100*UN*1***1~\nREF*XZ*RX123~')
    assert 'CMS837P.2410.REF.XZ' not in {x['ruleId'] for x in failures(evaluate_cms_837p(edi))}
