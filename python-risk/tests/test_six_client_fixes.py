import base64
import copy
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from api import app, PUBLIC_KEY, BUNDLES
from investigation import make_bundle, verify_bundle, bundle_hash, correlate, normalize_event
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

client = TestClient(app)

def test_duplicate_scenario_uses_actual_sample_claim_id():
    result = client.post('/api/v1/demo/run/compromised-api').json()
    assert result['claim']['transactionId'] == result['scenario']['priorClaimIds'][0]
    assert 'DUPLICATE_CLAIM_ID' in result['claim']['riskAssessment']['signals']
    assert result['claim']['decision']['action'] == 'QUARANTINE'
    assert result['claim']['riskAssessment']['score'] == 0.75
    assert result['incident']['transactionId'] == result['claim']['transactionId']
    assert result['incident']['linkedEvents'][0]['attributes']['claimId'] == result['claim']['transactionId']

def test_external_verification_needs_only_bundle_and_public_key():
    data = client.post('/api/v1/demo/run/compromised-api').json()
    bundle = data['evidence']
    pub = client.get('/api/v1/evidence/public-key').json()
    assert verify_bundle(bundle, base64.b64decode(pub['publicKey']))
    wrong_key=Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    assert not verify_bundle(bundle, wrong_key)
    assert bundle['verificationAlgorithm'] == 'Ed25519'
    assert 'secret' not in str(bundle).lower()

def test_merkle_payload_content_changes_are_detected():
    data = client.post('/api/v1/demo/run/compromised-api').json()
    b=copy.deepcopy(data['evidence'])
    assert verify_bundle(b)
    b['payload']['evidence']['linkedEvents'][0]['attributes']['apiCallCount']=0
    assert not verify_bundle(b)

def test_chain_links_two_bundles_from_same_tenant():
    a=client.post('/api/v1/demo/run/legitimate').json()['evidence']
    b=client.post('/api/v1/demo/run/credential-abuse').json()['evidence']
    assert b['payload']['previousBundleHash'] == bundle_hash(a)
    assert verify_bundle(b, public_key=PUBLIC_KEY, previous_bundle=a)
    assert client.post('/api/v1/evidence/'+b['bundleId']+'/verify').json()['chainValid']
    broken=copy.deepcopy(a);broken['signature']='INVALID'
    assert not verify_bundle(b, public_key=PUBLIC_KEY, previous_bundle=broken)

def test_claims_screen_no_undefined_setter_and_real_identity():
    ui=Path(__file__).resolve().parents[2].joinpath('frontend/src/main.jsx').read_text()
    assert 'setResult(' not in ui
    assert "priorClaimIds:['CLAIM0001']" not in ui
    assert "claimId:'CLAIM0001'" not in ui
    assert 'setIncident(linked)' in ui
    assert 'View linked investigation' in ui

def test_dotnet_gateway_has_routes():
    program=Path(__file__).resolve().parents[2].joinpath('backend/ClaimShield.Api/Program.cs').read_text()
    for endpoint in ('/api/v1/workflow/837/process','/api/v1/compliance/837/evaluate',
                     '/api/v1/samples/837','/api/v1/samples/837/file/{filename}',
                     '/api/v1/evidence/public-key'):
        assert endpoint in program
