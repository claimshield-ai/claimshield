"""Synthetic-only, deterministic investigation pipeline; no PHI or production security claims."""
from __future__ import annotations
import hashlib, json, base64, copy
from datetime import datetime, timezone
from typing import Any
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

def canonical(x): return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
def digest(x): return hashlib.sha256(canonical(x)).hexdigest()
def normalize_event(raw:dict)->dict:
    required=('tenantId','eventType','timestamp','principalId','resourceId')
    missing=[x for x in required if not raw.get(x)]
    if missing: raise ValueError('Missing telemetry fields: '+', '.join(missing))
    ts=datetime.fromisoformat(raw['timestamp'].replace('Z','+00:00'))
    if ts.tzinfo is None: raise ValueError('timestamp must have timezone')
    event={k:raw[k] for k in required}
    event['timestamp']=ts.astimezone(timezone.utc).isoformat()
    event['attributes']={k:v for k,v in raw.get('attributes',{}).items() if k in ('claimId','ipCategory','apiCallCount','failedLogins','unusualRegion','permissionChange','transactionId')}
    event['eventId']=digest(event)[:24]
    return event

def threat_score(events:list[dict])->dict:
    reasons=[]; contributions={}
    if any(e['attributes'].get('unusualRegion') for e in events): contributions['unusual_region']=0.30
    if any(e['attributes'].get('apiCallCount',0)>100 for e in events): contributions['high_api_velocity']=0.35
    if any(e['attributes'].get('failedLogins',0)>=5 for e in events): contributions['failed_logins']=0.20
    if any(e['attributes'].get('permissionChange') for e in events): contributions['permission_change']=0.25
    score=round(min(0.99,0.05+sum(contributions.values())),3)
    return {'score':score,'label':'HIGH' if score>=0.7 else 'MEDIUM' if score>=0.3 else 'LOW','featureContributions':contributions,'modelId':'transparent-rule-demo-v0.2','explanation':'Risk indicators: '+(', '.join(contributions) or 'none')+'. This is a rule-based demonstration, not SHAP/LIME.'}

def correlate(events:list[dict], decision:dict)->dict:
    tenant=decision.get('tenantId'); claim=decision.get('transactionId')
    matched=[e for e in events if e['tenantId']==tenant and (e['attributes'].get('claimId')==claim or e['attributes'].get('transactionId')==claim)]
    risk=threat_score(matched)
    return {'incidentId':'INC-'+digest({'tenant':tenant,'claim':claim,'events':[e['eventId'] for e in matched]})[:12].upper(),'tenantId':tenant,'transactionId':claim,'linkedEvents':matched,'cloudThreat':risk,'claimDecision':decision.get('decision',{}),'correlationBasis':'explicit tenant and claim identifier match; not causal proof'}

def counterfactual(incident:dict, change:dict)->dict:
    allowed={'high_api_velocity','unusual_region','failed_logins','permission_change'}
    key=change.get('removeSignal')
    if key not in allowed: raise ValueError('Unsupported counterfactual')
    if not change.get('authorized',False): raise ValueError('Counterfactual requires authorized policy feasibility confirmation')
    before=incident['cloudThreat']['score']; delta=incident['cloudThreat']['featureContributions'].get(key,0)
    return {'removedSignal':key,'before':before,'after':round(max(0.05,before-delta),3),'feasibility':'caller-attested only; no permission-graph solver','simulationOnly':True}

def merkle_nodes(incident:dict)->dict:
    leaves=[{'type':'event','ref':e['eventId'],'hash':digest(e)} for e in incident['linkedEvents']]
    leaves.extend([{'type':'risk','ref':'risk','hash':digest(incident['cloudThreat'])},{'type':'decision','ref':'decision','hash':digest(incident['claimDecision'])}])
    # Ordered deterministic binary Merkle tree, duplicates last leaf on odd levels.
    level=[bytes.fromhex(n['hash']) for n in leaves]
    if not level: level=[hashlib.sha256(b'empty').digest()]
    while len(level)>1:
        if len(level)%2: level.append(level[-1])
        level=[hashlib.sha256(b'\x01'+level[i]+level[i+1]).digest() for i in range(0,len(level),2)]
    return {'leaves':leaves,'root':level[0].hex()}

def bundle_hash(bundle: dict) -> str:
    """Digest of the *complete* preceding signed bundle, not merely its payload."""
    return digest(bundle)


def make_bundle(incident: dict, signing_key: Ed25519PrivateKey, previous_hash: str | None = None) -> dict:
    """Produce a self-contained, publicly verifiable synthetic evidence bundle."""
    evidence = {'linkedEvents': copy.deepcopy(incident['linkedEvents']),
                'claimDecision': copy.deepcopy(incident['claimDecision'])}
    provenance = merkle_nodes(incident)
    payload = {'schemaVersion': '0.3-ed25519-demo', 'incidentId': incident['incidentId'],
               'tenantId': incident['tenantId'], 'transactionId': incident['transactionId'],
               'evidence': evidence, 'provenance': provenance,
               'explanation': copy.deepcopy(incident['cloudThreat']),
               'previousBundleHash': previous_hash,
               'issuedAt': datetime.now(timezone.utc).isoformat(),
               'signingMode': 'ED25519-SOFTWARE-DEMO'}
    public_key = signing_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    signature = signing_key.sign(canonical(payload))
    return {'bundleId': 'EVB-' + digest(payload)[:16].upper(), 'payload': payload,
            'signature': base64.b64encode(signature).decode('ascii'),
            'publicKey': base64.b64encode(public_key).decode('ascii'),
            'publicKeyFingerprint': hashlib.sha256(public_key).hexdigest(),
            'verificationAlgorithm': 'Ed25519'}


def verify_bundle(bundle: dict, public_key: bytes | None = None,
                  previous_bundle: dict | None = None) -> bool:
    """No server secret needed. Pin public_key externally for trusted attribution.

    A bundle's embedded key proves consistency, not signer identity. When a
    predecessor is supplied, check the exact chain link and its signature.
    """
    try:
        payload = bundle['payload']
        key_bytes = base64.b64decode(bundle['publicKey'], validate=True)
        if len(key_bytes) != 32 or (public_key is not None and key_bytes != public_key):
            return False
        if bundle['publicKeyFingerprint'] != hashlib.sha256(key_bytes).hexdigest():
            return False
        Ed25519PublicKey.from_public_bytes(key_bytes).verify(
            base64.b64decode(bundle['signature'], validate=True), canonical(payload))
        if bundle['bundleId'] != 'EVB-' + digest(payload)[:16].upper():
            return False
        e = payload['evidence']
        reconstructed = {'linkedEvents': e['linkedEvents'],
                         'claimDecision': e['claimDecision'],
                         'cloudThreat': payload['explanation']}
        if merkle_nodes(reconstructed) != payload['provenance']:
            return False
        if previous_bundle is not None:
            if not verify_bundle(previous_bundle, public_key=public_key):
                return False
            if previous_bundle['payload']['tenantId'] != payload['tenantId']:
                return False
            if bundle_hash(previous_bundle) != payload['previousBundleHash']:
                return False
        elif payload['previousBundleHash'] is not None:
            # Verify signature and contents; continuity must be checked separately.
            if not isinstance(payload['previousBundleHash'], str) or len(payload['previousBundleHash']) != 64:
                return False
        return True
    except (KeyError, TypeError, ValueError, InvalidSignature, IndexError):
        return False
