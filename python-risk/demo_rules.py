"""Transparent, original demonstration rules. NOT a licensed TR3 or certified SNIP engine."""
from __future__ import annotations
from decimal import Decimal, InvalidOperation
from datetime import datetime
import re


def evaluate_demo_rules(edi: str, kind: str | None, payer_profile: str = 'generic') -> dict:
    if not edi.startswith('ISA') or len(edi) < 106:
        return {'status':'NOT_EVALUATED','findings':[], 'coverage':{}, 'notice':'Cannot parse interchange'}
    sep, end = edi[3], edi[105]
    segments = [(i, s.strip().split(sep)) for i,s in enumerate(edi.split(end)) if s.strip()]
    findings = []
    def add(rule, category, level, status, message, idx=None, line=None, claim=None):
        findings.append({'ruleId':rule,'snipCategory':category,'level':level,'status':status,
                         'severity':'ERROR' if status=='FAIL' else 'WARNING' if status=='WARN' else 'INFO',
                         'message':message,'segmentIndex':idx,'claimIndex':claim,'lineIndex':line,
                         'source':'ClaimShield public demonstration rule (not licensed X12 TR3)'})
    claims = []
    current = None
    line = None
    for idx, s in segments:
        tag = s[0]
        if tag == 'CLM':
            current = {'index':len(claims)+1,'clm':s,'segments':[],'lines':[]}
            claims.append(current)
            line = None
        if current is not None and tag not in ('SE','GE','IEA','ST','GS','ISA'):
            current['segments'].append((idx,s))
            if tag=='LX':
                line={'index':len(current['lines'])+1,'segments':[(idx,s)]}
                current['lines'].append(line)
            elif line is not None:
                line['segments'].append((idx,s))
    for c in claims:
        n = c['index']; segs = c['segments']; clm = c['clm']
        tags = {s[0] for _,s in segs}
        if 'HI' not in tags:
            add('DEMO.CLAIM.DIAGNOSIS_PRESENT',2,'CLAIM','FAIL','HI diagnosis segment absent (demo rule)',claim=n)
        if kind=='837I':
            if 'CL1' not in tags:
                add('DEMO.I.CLAIM.CL1',4,'CLAIM','FAIL','Institutional demo requires CL1 admission information',claim=n)
            if not any(s[0]=='DTP' and len(s)>1 and s[1]=='434' for _,s in segs):
                add('DEMO.I.CLAIM.STATEMENT_DATES',4,'CLAIM','FAIL','Institutional demo requires DTP*434 statement dates',claim=n)
        if kind=='837P' and 'HI' in tags:
            add('DEMO.P.CLAIM.DIAGNOSIS',4,'CLAIM','PASS','Professional claim diagnosis segment present',claim=n)
        hi_codes=[]
        for idx,s in segs:
            if s[0]=='HI':
                for v in s[1:]:
                    bits=v.split(':')
                    if len(bits)>1 and bits[0] in ('ABK','ABF'):
                        code=bits[1].replace('.','').upper()
                        hi_codes.append(code)
                        if not re.fullmatch(r'[A-TV-Z][0-9][0-9AB][0-9A-Z]{0,4}',code):
                            add('DEMO.CODE.ICD10_FORMAT',5,'CLAIM','FAIL','Diagnosis code does not match basic ICD-10-CM pattern',idx,claim=n)
                        else:
                            add('DEMO.CODE.ICD10_FORMAT',5,'CLAIM','PASS','Diagnosis code matches basic format; existence NOT verified',idx,claim=n)
        for l in c['lines']:
            ln=l['index']; ss=l['segments']; sv=[(idx,s) for idx,s in ss if s[0] in ('SV1','SV2','SV3')]
            if not sv: continue
            idx,s=sv[0]
            expected={'837P':'SV1','837I':'SV2'}.get(kind)
            if expected and s[0]!=expected:
                add('DEMO.REL.LINE_TYPE',3,'LINE','FAIL',f'{kind} expects {expected}, found {s[0]}',idx,ln,n)
            else:
                add('DEMO.REL.LINE_TYPE',3,'LINE','PASS','Service segment agrees with claim type',idx,ln,n)
            if not any(x[0]=='DTP' and len(x)>1 and x[1]=='472' for _,x in ss):
                add('DEMO.SITUATIONAL.SERVICE_DATE',4,'LINE','WARN','No DTP*472 service date on line; applicability depends on TR3/payer',idx,ln,n)
            else:
                add('DEMO.SITUATIONAL.SERVICE_DATE',4,'LINE','PASS','Service date segment supplied',idx,ln,n)
            if s[0]=='SV1':
                codefield=s[1] if len(s)>1 else ''
                if not codefield.startswith('HC:') or not codefield[3:]:
                    add('DEMO.CODE.PROCEDURE_FORMAT',5,'LINE','FAIL','Professional demo expects SV101 with HC:procedure',idx,ln,n)
                else:
                    add('DEMO.CODE.PROCEDURE_FORMAT',5,'LINE','PASS','Procedure qualifier present; CPT/HCPCS membership NOT verified',idx,ln,n)
            if s[0]=='SV2':
                rev=s[1] if len(s)>1 else ''
                if not re.fullmatch(r'[0-9]{4}',rev):
                    add('DEMO.CODE.REVENUE_FORMAT',5,'LINE','FAIL','Institutional SV201 revenue code must be four digits',idx,ln,n)
                else:
                    add('DEMO.CODE.REVENUE_FORMAT',5,'LINE','PASS','Revenue code format valid; membership NOT verified',idx,ln,n)
            if s[0]=='SV1' and len(s)>7 and s[7]:
                pointers=s[7].split(':')
                if not hi_codes:
                    add('DEMO.REL.DIAGNOSIS_POINTER',3,'LINE','FAIL','Diagnosis pointers provided but no supported HI diagnosis found',idx,ln,n)
                elif any(not p.isdigit() or int(p)<1 or int(p)>len(hi_codes) for p in pointers):
                    add('DEMO.REL.DIAGNOSIS_POINTER',3,'LINE','FAIL','SV107 diagnosis pointer is outside extracted diagnosis list',idx,ln,n)
                else:
                    add('DEMO.REL.DIAGNOSIS_POINTER',3,'LINE','PASS','Diagnosis pointers resolve within extracted diagnosis list',idx,ln,n)
    # Demonstration-only SNIP-like category 6: an explicitly configured payer profile.
    # These are illustrative policies, not Medicare coverage determinations.
    if kind == '837P' and payer_profile == 'demo-professional':
        for c in claims:
            n = c['index']; clm = c['clm']
            pos = clm[5].split(':')[0] if len(clm)>5 else ''
            add('DEMO.PAYER.POS_11',6,'CLAIM','PASS' if pos=='11' else 'FAIL',
                'Demo payer policy: office place of service 11 required' if pos=='11' else 'Demo payer policy: expected place of service 11',claim=n)
            try:
                amount = Decimal(clm[2])
                ok = amount <= Decimal('500')
            except (InvalidOperation, IndexError):
                ok = False
            add('DEMO.PAYER.MAX_CHARGE',6,'CLAIM','PASS' if ok else 'FAIL',
                'Demo payer maximum claim charge 500 checked',claim=n)
    # Demonstration-only SNIP-like category 7: partner envelope alignment.
    if kind == '837P' and payer_profile == 'demo-professional':
        isa = next((s for _,s in segments if s[0]=='ISA'),None)
        gs = next((s for _,s in segments if s[0]=='GS'),None)
        if isa and gs and len(isa)>8 and len(gs)>3:
            sender_ok = isa[6].strip()==gs[2].strip()
            receiver_ok = isa[8].strip()==gs[3].strip()
            add('DEMO.PARTNER.SENDER_MATCH',7,'INTERCHANGE','PASS' if sender_ok else 'FAIL',
                'GS02 matches ISA06' if sender_ok else 'GS02 does not match ISA06')
            add('DEMO.PARTNER.RECEIVER_MATCH',7,'INTERCHANGE','PASS' if receiver_ok else 'FAIL',
                'GS03 matches ISA08' if receiver_ok else 'GS03 does not match ISA08')
        else:
            add('DEMO.PARTNER.ENVELOPE',7,'INTERCHANGE','FAIL','Cannot evaluate partner envelope alignment')
    coverage = {
        '1': {'status':'PARTIAL','scope':'Envelope and basic syntax handled by existing preflight; not full TR3'},
        '2': {'status':'PARTIAL','scope':'Demo required diagnosis and claim/line presence; not full TR3'},
        '3': {'status':'DEMO_EXECUTED','scope':'Claim-line balancing in workflow; service type and diagnosis-pointer relations'},
        '4': {'status':'DEMO_EXECUTED','scope':'Selected 837I CL1/DTP434 and service-date situations'},
        '5': {'status':'FORMAT_ONLY','scope':'ICD-10, procedure qualifier and revenue format; no authoritative membership'},
        '6': {'status':'DEMO_EXECUTED' if kind=='837P' and payer_profile=='demo-professional' else 'NOT_EVALUATED','scope':'Demo payer POS/charge policy only when demo-professional profile selected; no real benefit coverage dataset'},
        '7': {'status':'DEMO_EXECUTED' if kind=='837P' and payer_profile=='demo-professional' else 'NOT_EVALUATED','scope':'Demo sender/receiver alignment only when demo-professional profile selected; no actual companion guide'},
    }
    status='FAIL' if any(f['status']=='FAIL' for f in findings) else 'DEMO_CHECKS_PASSED'
    return {'status':status,'findings':findings,'coverage':coverage,
            'summary':{x:sum(f['status']==x for f in findings) for x in ('PASS','FAIL','WARN')},
            'notice':'Original demo subset only; SNIP categories 1-7 and HIPAA TR3 compliance are NOT certified.'}
