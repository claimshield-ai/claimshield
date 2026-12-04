from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel, Field
from typing import Literal
from engine import evaluate
from compliance import assess_837
from workflow import process_batch
from dedup import Registry
from investigation import normalize_event, correlate, counterfactual, make_bundle, verify_bundle, bundle_hash
from pathlib import Path
import copy
import os
import re
import threading
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

SAMPLES_DIR = Path(os.environ.get('CLAIMSHIELD_SAMPLES_DIR', str(Path(__file__).resolve().parents[1] / 'samples'))).resolve()
SAMPLE_TYPES = {'837P': 'professional_837.edi', '837I': 'institutional_837.edi', '837D': 'dental_837.edi'}

def sample_text(claim_type: str) -> str:
    filename = SAMPLE_TYPES.get(claim_type)
    if not filename:
        raise HTTPException(404, 'Unknown sample claim type')
    path = SAMPLES_DIR / filename
    if not path.is_file():
        raise HTTPException(404, f'Sample unavailable: {filename}')
    return path.read_text(encoding='utf-8-sig')

app = FastAPI(title='ClaimShield AI - Synthetic PoC',version='0.2.0')
class Transaction(BaseModel):
    edi: str
    tenantId: str = 'demo-payer'
    priorClaimIds: list[str] = Field(default_factory=list)
class ComplianceRequest(BaseModel):
    edi: str
    claimType: str | None = None
    serviceDate: str | None = None
    diagnosisCodes: list[str] = Field(default_factory=list)
    payerProfile: str = "generic"

def _sample_entries():
    """Enumerate only flat, named .edi files under the configured samples directory."""
    entries = []
    if not SAMPLES_DIR.is_dir():
        return entries
    for path in sorted(SAMPLES_DIR.iterdir(), key=lambda p: p.name.lower()):
        if not path.is_file() or path.suffix.lower() != '.edi' or path.is_symlink():
            continue
        if not path.resolve().is_relative_to(SAMPLES_DIR):
            continue
        # Determine type from transaction implementation version first; fallback to filename.
        head = path.read_text(encoding='utf-8-sig', errors='replace')[:12000]
        version = re.search(r'ST\*837\*[^*~]+\*(005010X22[234]A[12])', head)
        kind = {'005010X222A1':'837P','005010X223A2':'837I','005010X224A2':'837D'}.get(version.group(1)) if version else None
        if kind is None:
            lower = path.name.lower()
            kind = ('837I' if 'institutional' in lower or '837i' in lower else
                    '837D' if 'dental' in lower or '837d' in lower else
                    '837P' if 'professional' in lower or '837p' in lower else None)
        entries.append({'claimType':kind,'filename':path.name,'available':True})
    return entries

@app.get('/api/v1/samples/837')
def list_837_samples(response: Response):
    response.headers['Cache-Control'] = 'no-store'
    return _sample_entries()

@app.get('/api/v1/samples/837/file/{filename}')
def get_837_sample_file(filename: str, response: Response):
    response.headers['Cache-Control'] = 'no-store'
    # Allow only an actual enumerated file; never accept paths or arbitrary files.
    if filename not in {entry['filename'] for entry in _sample_entries()}:
        raise HTTPException(404, 'EDI sample not found')
    entry = next(e for e in _sample_entries() if e['filename'] == filename)
    return {'filename':filename,'claimType':entry['claimType'],
            'edi':(SAMPLES_DIR / filename).read_text(encoding='utf-8-sig')}

@app.get('/api/v1/samples/837/{claim_type}')
def get_837_sample(claim_type: str, response: Response):
    response.headers['Cache-Control'] = 'no-store'
    return {'claimType': claim_type, 'filename': SAMPLE_TYPES.get(claim_type), 'edi': sample_text(claim_type)}

@app.post("/api/v1/compliance/837/evaluate")
def compliance_evaluate(request: ComplianceRequest):
    if request.claimType is not None and request.claimType not in ("837P", "837I"):
        raise HTTPException(422, "claimType must be 837P or 837I")
    return assess_837(request.edi, request.claimType, request.serviceDate, request.diagnosisCodes, payer_profile=request.payerProfile)

class WorkflowRequest(BaseModel):
    edi: str
    claimType: str | None = None
    serviceDate: str | None = None
    payerProfile: str = 'generic'
    maxCharge: float | None = Field(default=None, ge=0)
    priorClaimIds: list[str] = Field(default_factory=list)
    simulateHandoff: bool = False
    tenantId: str = 'demo-payer'
    # off: no registry access. check: flag duplicates only. record: flag duplicates and,
    # if the file is not rejected, store it so later copies are caught.
    duplicateCheck: Literal['off', 'check', 'record'] = 'off'

_REGISTRY = None
_REGISTRY_LOCK = threading.Lock()

def duplicate_registry() -> Registry:
    """Opened on first use, so requests with duplicateCheck 'off' never touch the disk."""
    global _REGISTRY
    with _REGISTRY_LOCK:
        if _REGISTRY is None:
            _REGISTRY = Registry(os.environ.get('CLAIMSHIELD_DEDUP_DB', 'claimshield-dedup.sqlite'))
        return _REGISTRY

@app.post('/api/v1/workflow/837/process')
def workflow_process(request: WorkflowRequest):
    if request.claimType not in (None, '837P', '837I'):
        raise HTTPException(422, 'Current workflow supports 837P and 837I; dental is not implemented')
    args = (request.edi, request.claimType, request.serviceDate, request.payerProfile,
            request.maxCharge, request.priorClaimIds, request.simulateHandoff)
    try:
        if request.duplicateCheck == 'off':
            return process_batch(*args)
        write = request.duplicateCheck == 'record'
        with duplicate_registry().session(request.tenantId, write=write) as session:
            result = process_batch(*args, duplicate_lookup=session)
            check = result['duplicateCheck']
            check['mode'] = request.duplicateCheck
            if write and result['decision']['action'] != 'REJECT':
                session.record(check['interchange'], result['payloadSha256'], result['claims'])
                check['recorded'] = True
            return result
    except ValueError as exc:
        raise HTTPException(422, str(exc))

class Telemetry(BaseModel):
    tenantId:str; eventType:str; timestamp:str; principalId:str; resourceId:str
    attributes:dict = Field(default_factory=dict)
class IncidentRequest(BaseModel):
    tenantId:str; transactionId:str|None=None; decision:dict=Field(default_factory=dict)
class WhatIf(BaseModel):
    removeSignal:str; authorized:bool=False

EVENTS={}; INCIDENTS={}; BUNDLES={}
# Software-only demonstration key: generated once per API process. Public key is
# published for external, secret-free verification. Persist keys in a protected
# key store for production; this PoC intentionally makes no hardware claims.
SIGNING_KEY = Ed25519PrivateKey.generate()
PUBLIC_KEY = SIGNING_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
BUNDLE_LOCK = threading.Lock()
LATEST_BUNDLE_BY_TENANT = {}
BUNDLE_HASH_INDEX = {}

def record_bundle(incident):
    with BUNDLE_LOCK:
        tenant = incident['tenantId']
        previous = LATEST_BUNDLE_BY_TENANT.get(tenant)
        bundle = make_bundle(copy.deepcopy(incident), SIGNING_KEY,
                             previous_hash=bundle_hash(previous) if previous else None)
        BUNDLES[bundle['bundleId']] = bundle
        BUNDLE_HASH_INDEX[bundle_hash(bundle)] = bundle['bundleId']
        LATEST_BUNDLE_BY_TENANT[tenant] = bundle
        return bundle

def verification_result(bundle):
    previous_hash = bundle['payload']['previousBundleHash']
    previous_id = BUNDLE_HASH_INDEX.get(previous_hash) if previous_hash else None
    previous_bundle = BUNDLES.get(previous_id) if previous_id else None
    content_valid = verify_bundle(bundle, public_key=PUBLIC_KEY)
    chain_valid = (previous_hash is None or
                   (previous_bundle is not None and
                    verify_bundle(bundle, public_key=PUBLIC_KEY, previous_bundle=previous_bundle)))
    return {'valid': content_valid and chain_valid,
            'contentValid': content_valid, 'chainValid': chain_valid,
            'previousBundleId': previous_id, 'mode': 'Ed25519-PUBLIC-KEY',
            'publicKeyFingerprint': bundle['publicKeyFingerprint']}

@app.get('/api/v1/evidence/public-key')
def evidence_public_key():
    import hashlib
    return {'algorithm': 'Ed25519', 'publicKey': base64.b64encode(PUBLIC_KEY).decode('ascii'),
            'publicKeyFingerprint': hashlib.sha256(PUBLIC_KEY).hexdigest()}

@app.get('/health')
def health(): return {'status':'ok','version':'0.2.0'}
@app.post('/api/v1/transactions/evaluate')
def assess(request:Transaction): return evaluate(request.edi,request.priorClaimIds,request.tenantId)
@app.post('/api/v1/telemetry/events')
def ingest(request:Telemetry):
    try: event=normalize_event(request.model_dump())
    except ValueError as exc: raise HTTPException(422,str(exc))
    EVENTS[event['eventId']]=event
    return event
@app.get('/api/v1/telemetry/events')
def list_events(tenantId:str): return [e for e in EVENTS.values() if e['tenantId']==tenantId]
@app.post('/api/v1/incidents/correlate')
def incident(request:IncidentRequest):
    decision={'tenantId':request.tenantId,'transactionId':request.transactionId,'decision':request.decision}
    result=correlate(list(EVENTS.values()),decision)
    INCIDENTS[result['incidentId']]=result
    return result
@app.get('/api/v1/incidents/{incident_id}')
def get_incident(incident_id:str):
    if incident_id not in INCIDENTS: raise HTTPException(404,'Incident not found')
    return INCIDENTS[incident_id]
@app.get('/api/v1/incidents/{incident_id}/timeline')
def timeline(incident_id:str):
    i=get_incident(incident_id)
    return sorted(i['linkedEvents'],key=lambda e:e['timestamp'])
@app.get('/api/v1/explanations/{incident_id}')
def explanation(incident_id:str): return get_incident(incident_id)['cloudThreat']
@app.post('/api/v1/counterfactuals/{incident_id}/simulate')
def simulate(incident_id:str,request:WhatIf):
    try: return counterfactual(get_incident(incident_id),request.model_dump())
    except ValueError as exc: raise HTTPException(422,str(exc))
@app.post('/api/v1/evidence/{incident_id}/bundles')
def create_bundle(incident_id:str):
    return record_bundle(get_incident(incident_id))
@app.get('/api/v1/evidence/{bundle_id}')
def get_bundle(bundle_id:str):
    if bundle_id not in BUNDLES: raise HTTPException(404,'Bundle not found')
    return BUNDLES[bundle_id]
@app.post('/api/v1/evidence/{bundle_id}/verify')
def verify(bundle_id:str): return verification_result(get_bundle(bundle_id))


# A single, repeatable, synthetic client presentation journey.
# Read on every request, so an updated sample is never frozen at module import.
# The guided scenario uses the professional sample by default.
DEMO_SCENARIOS = {
    'compromised-api': {
        'label': 'Compromised API credential + duplicate claim',
        'duplicateCurrentClaim': True,
        'signals': {'apiCallCount': 165, 'failedLogins': 7, 'unusualRegion': True},
        'story': 'Unusual API access is correlated with a repeated synthetic claim identifier.'
    },
    'legitimate': {
        'label': 'Legitimate healthcare claim',
        'prior': [],
        'signals': {'apiCallCount': 8, 'failedLogins': 0, 'unusualRegion': False},
        'story': 'Normal activity illustrates the lower-risk processing path.'
    },
    'credential-abuse': {
        'label': 'Cloud credential abuse without duplicate claim',
        'prior': [],
        'signals': {'apiCallCount': 180, 'failedLogins': 9, 'unusualRegion': True, 'permissionChange': True},
        'story': 'Cloud threat indicators may be severe even when the claim is not a duplicate.'
    }
}

@app.get('/api/v1/demo/scenarios')
def demo_scenarios():
    return [{'id': key, 'label': value['label'], 'story': value['story']} for key, value in DEMO_SCENARIOS.items()]

@app.post('/api/v1/demo/run/{scenario_id}')
def run_demo(scenario_id: str):
    if scenario_id not in DEMO_SCENARIOS:
        raise HTTPException(404, 'Unknown synthetic scenario')
    scenario = DEMO_SCENARIOS[scenario_id]
    tenant = 'client-demo-synthetic'
    edi_payload = sample_text('837P')
    claim_match = re.search(r'(?:^|~)\s*CLM\*([^*~]+)', edi_payload)
    if not claim_match:
        raise HTTPException(422, 'Professional sample has no CLM01 claim identifier')
    current_claim_id = claim_match.group(1)
    prior_ids = [current_claim_id] if scenario.get('duplicateCurrentClaim') else scenario.get('prior', [])
    assessed = evaluate(edi_payload, prior_ids, tenant)
    event = normalize_event({
        'tenantId': tenant, 'eventType': 'API_ACCESS',
        'timestamp': '2026-10-10T12:00:00Z',
        'principalId': 'synthetic-provider-api', 'resourceId': 'claims-ingress',
        'attributes': {'claimId': assessed['transactionId'], **scenario['signals']}
    })
    incident = correlate([event], {
        'tenantId': tenant, 'transactionId': assessed['transactionId'],
        'decision': assessed['decision']
    })
    bundle = record_bundle(incident)
    verification = verification_result(bundle)
    EVENTS[event['eventId']] = event
    INCIDENTS[incident['incidentId']] = incident
    return {'scenario': {'id': scenario_id, 'priorClaimIds': prior_ids, **scenario}, 'claim': assessed,
            'incident': incident, 'evidence': bundle, 'verification': verification,
            'demoOnly': True,
            'limitations': ['Synthetic data', 'Rule-based scoring, not trained AI',
                            'Ed25519 software-only demo signing, not hardware-rooted; independently pin public key',
                            'Quarantine is a recommendation, not enforced routing']}

@app.post('/api/v1/demo/verify-tamper/{bundle_id}')
def verify_tamper(bundle_id: str):
    original = get_bundle(bundle_id)
    altered = copy.deepcopy(original)
    altered['payload']['explanation']['score'] = 0.0
    return {'originalValid': verify_bundle(original, PUBLIC_KEY),
            'tamperedValid': verify_bundle(altered, PUBLIC_KEY),
            'explanation': 'Changing signed evidence invalidates the public-key signature and Merkle proof.'}
