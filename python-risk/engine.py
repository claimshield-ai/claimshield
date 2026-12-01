import hashlib
import json
from datetime import datetime, timezone

REQUIRED = ('ISA','GS','ST','BHT','NM1','CLM','SE','GE','IEA')

def parse_837(raw: str):
    raw = raw.strip()
    if not raw.startswith('ISA') or len(raw) < 106:
        return {'segments': [], 'errors': ['ISA envelope missing or too short']}
    element = raw[3]
    segment_delimiter = raw[105]
    segments = [s.strip() for s in raw.split(segment_delimiter) if s.strip()]
    parsed = [{'tag': s.split(element)[0], 'elements': s.split(element)} for s in segments]
    errors = []
    tags = [s['tag'] for s in parsed]
    for tag in REQUIRED:
        if tag not in tags:
            errors.append(f'Missing required segment: {tag}')
    if 'ST' in tags and 'SE' in tags:
        st = next(s for s in parsed if s['tag']=='ST')['elements']
        se = next(s for s in parsed if s['tag']=='SE')['elements']
        if len(st)>2 and len(se)>2 and st[2]!=se[2]:
            errors.append('ST02 and SE02 control numbers differ')
        if len(se)>1:
            start, end = tags.index('ST'), tags.index('SE')
            if end < start or not se[1].isdigit() or int(se[1]) != end-start+1:
                errors.append('SE01 segment count mismatch')
    if 'ST' in tags:
        st = next(s for s in parsed if s['tag']=='ST')['elements']
        if len(st)<2 or st[1]!='837':
            errors.append('Not an X12 837 transaction')
    return {'segments': parsed, 'errors': errors}

def evaluate(raw: str, history=None, tenant='demo-payer'):
    history = history or []
    result = parse_837(raw)
    claim = next((s['elements'] for s in result['segments'] if s['tag']=='CLM'), [])
    claim_id = claim[1] if len(claim)>1 else None
    amount = None
    if len(claim)>2:
        try: amount=float(claim[2])
        except ValueError: result['errors'].append('CLM02 amount invalid')
    duplicate = bool(claim_id and claim_id in history)
    high_amount = bool(amount is not None and amount > 10000)
    score = min(0.99, 0.1 + (0.65 if duplicate else 0) + (0.2 if high_amount else 0))
    signals = (["DUPLICATE_CLAIM_ID"] if duplicate else []) + (["HIGH_CLAIM_AMOUNT"] if high_amount else [])
    if result['errors']: action='REJECT'
    elif score>=0.7: action='QUARANTINE'
    elif score>=0.3: action='REVIEW'
    else: action='ACCEPT'
    digest = hashlib.sha256(json.dumps({'tenant':tenant,'ruleVersion':'demo-0.1','modelVersion':'heuristic-0.1','action':action},sort_keys=True).encode()).hexdigest()
    return {'transactionId': claim_id, 'tenantId':tenant, 'validation':{'status':'FAILED' if result['errors'] else 'PASSED','errors':result['errors']}, 'riskAssessment':{'score':round(score,3),'signals':signals,'modelVersion':'heuristic-0.1'},'decision':{'action':action},'audit':{'contextDigest':digest,'timestamp':datetime.now(timezone.utc).isoformat()},'segmentCount':len(result['segments'])}
