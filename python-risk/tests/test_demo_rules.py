from pathlib import Path
from demo_rules import evaluate_demo_rules
from workflow import process_batch
SAMPLES = Path(__file__).resolve().parents[2] / 'samples'

def test_institutional_selected_rules_execute():
    edi=(SAMPLES/'institutional_837.edi').read_text()
    result=process_batch(edi,'837I')
    assert result['demoSnipChecks']['coverage']['4']['status']=='DEMO_EXECUTED'
    assert result['events'][2]['status']=='DEMO_CHECKS_EXECUTED'
    assert any(f['ruleId']=='DEMO.I.CLAIM.CL1' and f['status']=='PASS' for f in result['demoSnipChecks']['findings']) is False

def test_missing_cl1_rejected():
    edi=(SAMPLES/'institutional_837.edi').read_text()
    assert 'CL1*' in edi
    result=process_batch(edi.replace('CL1*1*1*01~',''),'837I')
    assert result['status']=='REJECTED_PREFLIGHT'
    assert any(f['ruleId']=='DEMO.I.CLAIM.CL1' and f['status']=='FAIL' for f in result['demoSnipChecks']['findings'])

def test_missing_statement_date_rejected():
    edi=(SAMPLES/'institutional_837.edi').read_text()
    edi=edi.replace('DTP*434*RD8*20261009-20261010~','')
    result=evaluate_demo_rules(edi,'837I')
    assert any(f['ruleId']=='DEMO.I.CLAIM.STATEMENT_DATES' and f['status']=='FAIL' for f in result['findings'])

def test_bad_revenue_code_rejected():
    edi=(SAMPLES/'institutional_837.edi').read_text().replace('SV2*0450*','SV2*ABC*')
    result=evaluate_demo_rules(edi,'837I')
    assert any(f['ruleId']=='DEMO.CODE.REVENUE_FORMAT' and f['status']=='FAIL' for f in result['findings'])

def test_noncertification_clear():
    result=evaluate_demo_rules((SAMPLES/'institutional_837.edi').read_text(),'837I')
    assert result['coverage']['6']['status']=='NOT_EVALUATED'
    assert result['coverage']['7']['status']=='NOT_EVALUATED'
    assert 'NOT certified' in result['notice']
