from pathlib import Path
from workflow import process_batch
SAMPLES=Path(__file__).resolve().parents[2]/'samples'

def test_failing_demo_exposes_scoped_reasons():
    edi=(SAMPLES/'professional_837_demo_fail.edi').read_text()
    result=process_batch(edi,'837P',payer_profile='demo-professional')
    assert result['status']=='REJECTED_PREFLIGHT'
    assert result['validation']['status']=='INVALID'
    assert result['decision']['action']=='REJECT'
    assert result['decision']['failureCount']>0
    assert {'INTERCHANGE','CLAIM','LINE'} <= {f['level'] for f in result['findings'] if f['status']=='FAIL'}
    assert 'DEMO.PAYER.POS_11' in {f['ruleId'] for f in result['findings']}

def test_passing_demo_shows_not_certified():
    edi=(SAMPLES/'professional_837.edi').read_text()
    result=process_batch(edi,'837P',payer_profile='demo-professional')
    assert result['validation']['status']=='VALID_WITH_LIMITATIONS'
    assert result['decision']['failureCount']==0
