import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from api import app

client = TestClient(app)

def test_client_scenarios_complete():
    for scenario in ('compromised-api', 'legitimate', 'credential-abuse'):
        res = client.post('/api/v1/demo/run/'+scenario)
        assert res.status_code == 200, res.text
        data = res.json()
        assert data['claim']['transactionId']
        assert data['incident']['linkedEvents']
        assert data['verification']['valid'] is True
        assert client.post('/api/v1/evidence/'+data['evidence']['bundleId']+'/verify').json()['valid']
        tamper = client.post('/api/v1/demo/verify-tamper/'+data['evidence']['bundleId']).json()
        assert tamper == {'originalValid':True,'tamperedValid':False,'explanation':'Changing signed evidence invalidates the public-key signature and Merkle proof.'}

def test_unknown_scenario():
    assert client.post('/api/v1/demo/run/unknown').status_code == 404

def test_legitimate_has_lower_cloud_risk():
    safe = client.post('/api/v1/demo/run/legitimate').json()
    risky = client.post('/api/v1/demo/run/compromised-api').json()
    assert safe['incident']['cloudThreat']['score'] < risky['incident']['cloudThreat']['score']
