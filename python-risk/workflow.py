"""Edifecs-inspired synthetic intake workflow; not an Edifecs implementation or TR3 certification."""
from __future__ import annotations
from hashlib import sha256
from decimal import Decimal, InvalidOperation
from compliance import assess_837
from demo_rules import evaluate_demo_rules
from cms_837i_cgs import evaluate_cms_837i
from cms_837p_cgs import evaluate_cms_837p
from dedup import claim_fingerprints, interchange_key, REPLACEMENT_CODES

STAGES = ('Original Claim Received', 'HIPAA Preflight (SNIP categories 1–5)',
          'Extended Checks (SNIP categories 6–7)', 'Business Rules Applied',
          'Transformation to Adjudication Format', 'Submitted to Adjudication System',
          'Completed / End State')

def process_batch(edi: str, claim_type: str | None = None, service_date: str | None = None,
                  payer_profile: str = 'generic', max_charge: float | None = None,
                  prior_claim_ids: list[str] | None = None, simulate_handoff: bool = False,
                  duplicate_lookup=None):
    """Return structured preflight, claim/line findings, event trail and demo mapping.

    duplicate_lookup, when given, is a dedup.Session: the file is checked against
    previously received interchanges and claim fingerprints.

    Does NOT produce standards-compliant 999/TA1/277CA or send claims to a payer.
    """
    if len(edi) > 2_000_000:
        raise ValueError('Demo payload exceeds 2 MB limit')
    preflight = assess_837(edi, claim_type, service_date, payer_profile=payer_profile)
    kind = preflight.get('claimType') or claim_type
    demo_checks = evaluate_demo_rules(edi, kind, payer_profile)
    cms_checks = evaluate_cms_837i(edi) if kind == '837I' and payer_profile == 'cms-837i-cgs' else None
    cms_p_checks = evaluate_cms_837p(edi) if kind == '837P' and payer_profile == 'cms-837p-cgs' else None
    delimiter = edi[3] if edi.startswith('ISA') and len(edi) >= 106 else '*'
    terminator = edi[105] if edi.startswith('ISA') and len(edi) >= 106 else '~'
    parts = [(i, s.strip().split(delimiter)) for i,s in enumerate(edi.split(terminator)) if s.strip()]
    claims, current, line = [], None, None
    for pos, seg in parts:
        tag = seg[0]
        if tag == 'CLM':
            current = {'claimIndex': len(claims)+1, 'claimId': seg[1] if len(seg)>1 else '',
                       'charge': seg[2] if len(seg)>2 else '', 'lines': [], 'findings': []}
            claims.append(current)
            line = None
        elif current is not None and tag == 'LX':
            line = {'lineIndex': len(current['lines'])+1, 'lx': seg[1] if len(seg)>1 else '',
                    'segment': None, 'charge': None, 'findings': []}
            current['lines'].append(line)
        elif current is not None and tag in ('SV1','SV2','SV3'):
            if line is None:
                line = {'lineIndex': len(current['lines'])+1, 'lx': None, 'segment': None,
                        'charge': None, 'findings': []}
                current['lines'].append(line)
                line['findings'].append({'ruleId':'LINE.LX', 'status':'FAIL', 'message':'Missing LX preceding service line'})
            line['segment'] = tag
            amount_index = 2 if tag in ('SV1','SV3') else 3
            line['charge'] = seg[amount_index] if len(seg)>amount_index else None
    expected = {'837P':'SV1','837I':'SV2','837D':'SV3'}.get(kind)
    prior = set(prior_claim_ids or [])
    for claim in claims:
        def add_claim(rule, status, message): claim['findings'].append({'ruleId':rule,'status':status,'message':message})
        if not claim['claimId']: add_claim('CLAIM.ID','FAIL','Missing CLM01')
        if claim['claimId'] in prior: add_claim('CLINICAL.DUPLICATE','FAIL','Claim ID matches an ID entered in Prior Claim IDs; possible duplicate submission')
        if not claim['lines']: add_claim('CLAIM.LINES','FAIL','No service lines')
        try:
            total = Decimal(claim['charge'])
            if total < 0: raise InvalidOperation()
        except (InvalidOperation, TypeError):
            total = None
            add_claim('CLAIM.CHARGE','FAIL','Invalid CLM02 charge')
        if max_charge is not None and total is not None and total > Decimal(str(max_charge)):
            add_claim('BUSINESS.MAX_CHARGE','FAIL','Claim exceeds configured demo charge threshold')
        sum_lines = Decimal('0')
        valid_lines = True
        for l in claim['lines']:
            def add_line(rule,status,message): l['findings'].append({'ruleId':rule,'status':status,'message':message})
            if l['segment'] != expected:
                add_line('LINE.TYPE','FAIL',f'Expected {expected or "supported claim type"} service segment')
            if l['lx'] is None or not l['lx'].isdigit(): add_line('LINE.LX','FAIL','Missing or invalid LX01')
            try:
                amount = Decimal(l['charge'])
                if amount < 0: raise InvalidOperation()
                sum_lines += amount
            except (InvalidOperation, TypeError):
                valid_lines = False
                add_line('LINE.CHARGE','FAIL','Missing or invalid line charge')
        if total is not None and valid_lines and claim['lines'] and total != sum_lines:
            add_claim('CLAIM.LINE_TOTAL','FAIL','CLM02 does not equal sum of service line charges')
    fingerprints = claim_fingerprints(edi, kind)
    for claim, fp in zip(claims, fingerprints):
        claim['fingerprint'] = fp['fingerprint']
    duplicate_check = {'mode': 'off'}
    duplicate_findings = []
    if duplicate_lookup is not None:
        key = interchange_key(edi)
        seen = duplicate_lookup.interchange_seen(key) if key else False
        if key is None:
            duplicate_findings.append({'ruleId':'X12.DUPLICATE.INTERCHANGE','status':'NOT_EVALUATED',
                                       'message':'No ISA13 control number; interchange duplicate check not applied'})
        elif seen:
            duplicate_findings.append({'ruleId':'X12.DUPLICATE.INTERCHANGE','status':'FAIL',
                                       'message':f"Interchange already received: sender {key['senderId']}, receiver {key['receiverId']}, ISA13 {key['controlNumber']}"})
        else:
            duplicate_findings.append({'ruleId':'X12.DUPLICATE.INTERCHANGE','status':'PASS',
                                       'message':'Interchange control number not previously received'})
        prior_claims = duplicate_lookup.prior_claims([fp['fingerprint'] for fp in fingerprints])
        first_in_file, duplicates = {}, 0
        for claim, fp in zip(claims, fingerprints):
            fingerprint = fp['fingerprint']
            if fp['frequencyCode'] in REPLACEMENT_CODES:
                claim['findings'].append({'ruleId':'CLAIM.DUPLICATE.EXACT','status':'NOT_EVALUATED',
                                          'message':f"Frequency code {fp['frequencyCode']} (replacement or void); duplicate check not applied"})
            elif fingerprint in prior_claims:
                duplicates += 1
                match = prior_claims[fingerprint]
                claim['findings'].append({'ruleId':'CLAIM.DUPLICATE.EXACT','status':'FAIL',
                                          'message':f"Exact duplicate of claim {match['claimId']} already received in interchange {match['controlNumber']}"})
            elif fingerprint in first_in_file:
                duplicates += 1
                earlier = first_in_file[fingerprint]
                claim['findings'].append({'ruleId':'CLAIM.DUPLICATE.EXACT','status':'FAIL',
                                          'message':f"Exact duplicate of claim {earlier['claimId']} (claim {earlier['claimIndex']}) earlier in this file"})
            first_in_file.setdefault(fingerprint, claim)
        duplicate_check = {'mode': 'check', 'interchange': key, 'duplicateInterchange': seen,
                           'duplicateClaims': duplicates, 'recorded': False}
    failed = demo_checks['status'] == 'FAIL' or preflight['status'] == 'FAIL' or any(f['status']=='FAIL' for c in claims for f in c['findings']) or any(f['status']=='FAIL' for c in claims for l in c['lines'] for f in l['findings'])
    # Consolidate all executed checks into one traceable decision; never confuse
    # a basic transaction scorer with the full workflow validation result.
    findings = []
    def collect(items, default_level):
        for f in items:
            item = dict(f)
            item.setdefault('level', default_level)
            item.setdefault('claimIndex', None)
            item.setdefault('lineIndex', None)
            item.setdefault('segmentIndex', None)
            item.setdefault('severity', 'ERROR' if item.get('status') == 'FAIL' else 'INFO')
            findings.append(item)
    collect(preflight.get('findings', []), 'INTERCHANGE')
    collect(demo_checks.get('findings', []), 'INTERCHANGE')
    if cms_checks: collect(cms_checks.get('findings', []), 'INTERCHANGE')
    if cms_p_checks: collect(cms_p_checks.get('findings', []), 'INTERCHANGE')
    collect(duplicate_findings, 'INTERCHANGE')
    for c in claims:
        for f in c['findings']:
            collect([dict(f, claimIndex=c['claimIndex'], claimId=c['claimId'])], 'CLAIM')
        for line_item in c['lines']:
            for f in line_item['findings']:
                collect([dict(f, claimIndex=c['claimIndex'], claimId=c['claimId'],
                              lineIndex=line_item['lineIndex'])], 'LINE')
    # Determine status from actual failure findings (including envelope and payer demo rules).
    failed = any(f.get('status') == 'FAIL' for f in findings)
    failures = [f for f in findings if f.get('status') == 'FAIL']
    validation = {'status': 'INVALID' if failed else 'VALID_WITH_LIMITATIONS',
                  'reason': '; '.join(f.get('message', '') for f in failures[:5]) if failed
                  else 'Executed demo checks passed; licensed TR3 and official payer rules not evaluated',
                  'failureCount': len(failures),
                  'findings': findings,
                  'summary': {'FAIL':len(failures),
                              'WARN':sum(f.get('status')=='WARN' for f in findings),
                              'PASS':sum(f.get('status')=='PASS' for f in findings),
                              'NOT_EVALUATED':sum(f.get('status')=='NOT_EVALUATED' for f in findings)}}
    decision = {'action': 'REJECT' if failed else 'PREFLIGHT_PASS_INCOMPLETE',
                'status': validation['status'], 'reason': validation['reason'],
                'failureCount': len(failures)}
    events = [{'stage':STAGES[0],'status':'COMPLETED'}]
    events.append({'stage':STAGES[1],'status':'FAILED' if preflight['status']=='FAIL' else 'DEMO_CHECKS_EXECUTED',
                   'detail':'Envelope, syntax and selected claim/line checks executed; full licensed TR3 not evaluated'})
    events.append({'stage':STAGES[2],'status':'FAILED' if demo_checks['status']=='FAIL' or (cms_checks and cms_checks['status']=='FAIL') or (cms_p_checks and cms_p_checks['status']=='FAIL') else 'DEMO_CHECKS_EXECUTED',
                   'detail':'Selected CMS/CGS 837I public companion-guide rules executed; full TR3/code sets not evaluated' if cms_checks else 'Selected CMS/CGS 837P public companion-guide rules executed; full TR3/code sets not evaluated' if cms_p_checks else 'Selected relational/situational checks executed; official code sets and licensed TR3 not evaluated'})
    events.append({'stage':STAGES[3],'status':'FAILED' if failed else 'COMPLETED',
                   'detail':'Demo charge and duplicate-ID checks only'})
    mapped = [] if failed else [{'claimId':c['claimId'],'claimType':kind,'totalCharge':c['charge'],
                                  'serviceLines':[{'line':l['lx'],'segment':l['segment'],'charge':l['charge']} for l in c['lines']]}
                                 for c in claims]
    events.append({'stage':STAGES[4], 'status':'BLOCKED' if failed else 'DEMO_MAPPED'})
    events.append({'stage':STAGES[5], 'status':'BLOCKED' if failed else ('SIMULATED' if simulate_handoff else 'NOT_SUBMITTED')})
    events.append({'stage':'Rejection Acknowledgement Sent (if errors)', 'status':'NOT_SENT',
                   'detail':'TA1/999/277CA are not generated; only an acknowledgement recommendation is returned'})
    events.append({'stage':STAGES[6], 'status':'REQUIRES_CORRECTION' if failed else 'PREFLIGHT_COMPLETE'})
    return {'workflowVersion':'claimshield-edifecs-inspired-poc-0.3', 'claimType':kind,
            'status':'REJECTED_PREFLIGHT' if failed else 'PREFLIGHT_PASS_INCOMPLETE',
            'payloadSha256':sha256(edi.encode()).hexdigest(), 'validation':validation, 'decision':decision, 'findings':findings, 'preflight':preflight, 'demoSnipChecks':demo_checks, 'cms837iCompanionChecks':cms_checks, 'cms837pCompanionChecks':cms_p_checks,
            'claims':claims, 'mappedClaims':mapped, 'events':events, 'duplicateCheck':duplicate_check,
            'acknowledgements':{'TA1':'NOT_GENERATED','999':'NOT_GENERATED','277CA':'NOT_GENERATED',
                                'recommendation':'Investigate validation errors and generate standards-conformant acknowledgements using a certified EDI component'},
            'notice':'Independent demo inspired by common EDI workflow patterns. Selected SNIP-like relational and situational rules execute; not affiliated with Edifecs, not licensed TR3 or certified SNIP 1–7, no actual adjudication.'}
