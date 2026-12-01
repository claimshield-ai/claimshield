import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from investigation import normalize_event, correlate, counterfactual, make_bundle, verify_bundle
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from api import app
from datetime import datetime, timezone

def sample(**attrs):
    return normalize_event({'tenantId':'t1','eventType':'API_ACCESS','timestamp':'2026-10-10T12:00:00Z','principalId':'service1','resourceId':'claims-api','attributes':{'claimId':'C1',**attrs}})
def test_normalize_stable(): assert sample(apiCallCount=101)['eventId']==sample(apiCallCount=101)['eventId']
def test_cross_tenant_isolation():
    e=sample(apiCallCount=101); other={**e,'tenantId':'t2'}
    i=correlate([e,other],{'tenantId':'t1','transactionId':'C1','decision':{'action':'QUARANTINE'}})
    assert len(i['linkedEvents'])==1 and i['cloudThreat']['score']>.3
def test_tamper_detection():
    i=correlate([sample(apiCallCount=101)],{'tenantId':'t1','transactionId':'C1','decision':{'action':'QUARANTINE'}})
    key=Ed25519PrivateKey.generate(); b=make_bundle(i,key); assert verify_bundle(b)
    b['payload']['explanation']['score']=0.01
    assert not verify_bundle(b)
def test_counterfactual_requires_authorization():
    i=correlate([sample(apiCallCount=101)],{'tenantId':'t1','transactionId':'C1','decision':{}})
    import pytest
    with pytest.raises(ValueError): counterfactual(i,{'removeSignal':'high_api_velocity'})
    assert counterfactual(i,{'removeSignal':'high_api_velocity','authorized':True})['after']<i['cloudThreat']['score']
def test_http_integration():
    c=TestClient(app)
    event=c.post('/api/v1/telemetry/events',json={'tenantId':'integration','eventType':'API_ACCESS','timestamp':'2026-10-10T12:00:00Z','principalId':'s','resourceId':'claims-api','attributes':{'claimId':'CI1','apiCallCount':150}})
    assert event.status_code==200
    incident=c.post('/api/v1/incidents/correlate',json={'tenantId':'integration','transactionId':'CI1','decision':{'action':'QUARANTINE'}}).json()
    assert len(incident['linkedEvents'])==1
    assert c.get('/api/v1/explanations/'+incident['incidentId']).status_code==200
    bundle=c.post('/api/v1/evidence/'+incident['incidentId']+'/bundles').json()
    assert c.post('/api/v1/evidence/'+bundle['bundleId']+'/verify').json()['valid']
    assert len(c.get('/api/v1/incidents/'+incident['incidentId']+'/timeline').json())==1
