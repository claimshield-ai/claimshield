from pathlib import Path
from workflow import process_batch
SAMPLES=Path(__file__).resolve().parents[2]/'samples'

def test_professional_demo_pass():
    result=process_batch((SAMPLES/'professional_837.edi').read_text(),'837P',payer_profile='demo-professional')
    assert result['status']=='PREFLIGHT_PASS_INCOMPLETE', result
    assert result['demoSnipChecks']['coverage']['6']['status']=='DEMO_EXECUTED'
    assert result['demoSnipChecks']['coverage']['7']['status']=='DEMO_EXECUTED'
    assert all(f['status']!='FAIL' for f in result['demoSnipChecks']['findings'])

def test_professional_demo_fail():
    result=process_batch((SAMPLES/'professional_837_demo_fail.edi').read_text(),'837P',payer_profile='demo-professional')
    assert result['status']=='REJECTED_PREFLIGHT'
    failed={f['ruleId'] for f in result['demoSnipChecks']['findings'] if f['status']=='FAIL'}
    assert {'DEMO.PAYER.POS_11','DEMO.PARTNER.SENDER_MATCH','DEMO.REL.DIAGNOSIS_POINTER'} <= failed

def test_default_profile_not_payer_certified():
    result=process_batch((SAMPLES/'professional_837.edi').read_text(),'837P',payer_profile='generic')
    assert result['demoSnipChecks']['coverage']['6']['status']=='NOT_EVALUATED'
    assert result['demoSnipChecks']['coverage']['7']['status']=='NOT_EVALUATED'
