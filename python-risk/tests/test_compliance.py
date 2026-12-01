import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from compliance import assess_837

SAMPLE = (Path(__file__).resolve().parents[2] / 'samples' / 'synthetic_837.edi').read_text().strip()

def test_basic_demo_is_not_certified():
    report = assess_837(SAMPLE, service_date='2026-10-14')
    assert report['certification'] is False
    assert report['summary']['NOT_EVALUATED'] >= 3
    assert report['claimType'] == '837P'

def test_bad_control_number():
    report = assess_837(SAMPLE.replace('SE*5*0001', 'SE*5*9999'))
    assert any(f['ruleId'] == 'X12.STSE.CONTROL' and f['status'] == 'FAIL' for f in report['findings'])

def test_wrong_implementation_version():
    report = assess_837(SAMPLE, claim_type='837I')
    assert any(f['ruleId'] == 'X12.IMPLEMENTATION' and f['status'] == 'FAIL' for f in report['findings'])

def test_invalid_service_date():
    report = assess_837(SAMPLE, service_date='2026-99-01')
    assert any(f['ruleId'] == 'ICD10.DATE' and f['status'] == 'FAIL' for f in report['findings'])

def test_invalid_diagnosis_code():
    report = assess_837(SAMPLE, diagnosis_codes=['bad!'])
    assert any(f['ruleId'] == 'ICD10.FORMAT' and f['status'] == 'FAIL' for f in report['findings'])

def test_no_phi_echo():
    report = assess_837(SAMPLE + 'SECRET_PERSON_NAME')
    assert 'SECRET_PERSON_NAME' not in str(report)
