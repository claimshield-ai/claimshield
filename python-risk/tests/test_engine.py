import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from engine import evaluate, parse_837

def test_missing_isa():
    assert evaluate('ST*837*0001~')['decision']['action']=='REJECT'

def test_valid_claim(sample):
    r=evaluate(sample)
    assert r['validation']['status']=='PASSED'
    assert r['decision']['action']=='ACCEPT'

def test_duplicate_quarantine(sample):
    r=evaluate(sample,['CLAIM0001'])
    assert r['decision']['action']=='QUARANTINE'
    assert 'DUPLICATE_CLAIM_ID' in r['riskAssessment']['signals']

def test_bad_count(sample):
    r=evaluate(sample.replace('SE*5*0001','SE*6*0001'))
    assert 'SE01 segment count mismatch' in r['validation']['errors']

import pytest
@pytest.fixture
def sample():
    return (Path(__file__).resolve().parents[2]/'samples'/'synthetic_837.edi').read_text().strip()
