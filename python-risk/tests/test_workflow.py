from pathlib import Path
from workflow import process_batch

SAMPLES = Path(__file__).resolve().parents[2] / 'samples'

def test_institutional_has_workflow_and_no_real_handoff():
    result = process_batch((SAMPLES/'institutional_837.edi').read_text(), '837I', simulate_handoff=True)
    assert result['claimType'] == '837I'
    assert result['claims']
    assert result['events']
    assert result['acknowledgements']['999'] == 'NOT_GENERATED'

def test_missing_service_lines_rejected():
    edi = (SAMPLES/'institutional_837.edi').read_text()
    edi = edi.replace('SV2*0450*HC:99284*2000*UN*1~','').replace('SV2*0300*HC:80053*500*UN*1~','')
    result = process_batch(edi, '837I')
    assert result['status'] == 'REJECTED_PREFLIGHT'

def test_duplicate_warns():
    edi = (SAMPLES/'institutional_837.edi').read_text()
    result = process_batch(edi, '837I', prior_claim_ids=['INSTCLM001'])
    assert any(f['ruleId']=='CLINICAL.DUPLICATE' for c in result['claims'] for f in c['findings'])
