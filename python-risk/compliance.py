"""ClaimShield compliance preflight: public checks, NOT licensed X12 TR3 certification.

Rules intentionally report NOT_EVALUATED for standards/payer edits we cannot prove.
No raw PHI is returned in findings.
"""
from __future__ import annotations
from datetime import date
from hashlib import sha256
import re

PROFILES = {'837P': '005010X222A1', '837I': '005010X223A2'}
RULESET = 'cms-hipaa-preflight-2026.10.1'


def _finding(code, status, severity, message, source, *, location=None):
    item = dict(ruleId=code, status=status, severity=severity, message=message, authority=source)
    if location is not None:
        item['segmentIndex'] = location
    return item


def assess_837(edi: str, claim_type: str | None = None, service_date: str | None = None,
               diagnosis_codes: list[str] | None = None, valid_icd10_codes: list[str] | None = None,
               payer_profile: str = 'generic') -> dict:
    findings = []
    add = lambda *args, **kwargs: findings.append(_finding(*args, **kwargs))
    digest = sha256(edi.encode('utf-8')).hexdigest()
    if not edi.startswith('ISA') or len(edi) < 106:
        add('X12.ISA', 'FAIL', 'ERROR', 'ISA interchange header missing or shorter than 106 characters', 'X12 envelope')
        return _report(None, findings, digest, payer_profile)
    element, terminator = edi[3], edi[105]
    if element in ('\n', '\r', ' ', '') or terminator in ('\n', '\r', '') or element == terminator:
        add('X12.DELIMITERS', 'FAIL', 'ERROR', 'Invalid or conflicting ISA element/segment separators', 'X12 envelope')
        return _report(None, findings, digest, payer_profile)
    segments = [part.strip() for part in edi.split(terminator) if part.strip()]
    parsed = [seg.split(element) for seg in segments]
    tags = [parts[0] for parts in parsed]
    def first(tag):
        return next((s for s in parsed if s[0] == tag), None)
    for tag in ('ISA', 'GS', 'ST', 'BHT', 'CLM', 'SE', 'GE', 'IEA'):
        if tag not in tags:
            add(f'X12.REQUIRED.{tag}', 'FAIL', 'ERROR', f'Missing {tag} segment', 'X12 envelope / basic 837 structure')
    isa, gs, st, se, ge, iea = (first(t) for t in ('ISA','GS','ST','SE','GE','IEA'))
    if st:
        if len(st) < 2 or st[1] != '837':
            add('X12.ST01', 'FAIL', 'ERROR', 'ST01 must be 837', 'X12 837 transaction')
        st03 = st[3] if len(st) > 3 else ''
        inferred = next((k for k,v in PROFILES.items() if v == st03), None)
        kind = claim_type or inferred
        if kind not in PROFILES:
            add('X12.IMPLEMENTATION', 'FAIL', 'ERROR', 'Cannot identify supported 837P/837I implementation version', 'CMS 5010')
        elif st03 != PROFILES[kind]:
            add('X12.IMPLEMENTATION', 'FAIL', 'ERROR', f'{kind} requires ST03={PROFILES[kind]}', 'CMS 5010')
        else:
            add('X12.IMPLEMENTATION', 'PASS', 'INFO', f'{kind} implementation identifier matches CMS 5010 baseline', 'CMS 5010')
        if gs and (len(gs)<2 or gs[1] != 'HC'):
            add('X12.GS01', 'FAIL', 'ERROR', 'GS01 must be HC for health care claim', 'X12 functional group')
        if st and se:
            start, end = tags.index('ST'), tags.index('SE')
            if end < start or len(se)<2 or not se[1].isdigit() or int(se[1]) != end-start+1:
                add('X12.SE01', 'FAIL', 'ERROR', 'SE01 transaction segment count mismatch', 'X12 envelope')
            if len(st)<3 or len(se)<3 or st[2] != se[2]:
                add('X12.STSE.CONTROL', 'FAIL', 'ERROR', 'ST02 and SE02 do not match', 'X12 envelope')
        if gs and ge and (len(gs)<7 or len(ge)<3 or gs[6] != ge[2]):
            add('X12.GSGE.CONTROL', 'FAIL', 'ERROR', 'GS06 and GE02 do not match', 'X12 envelope')
        if isa and iea and (len(isa)<14 or len(iea)<3 or isa[13] != iea[2]):
            add('X12.ISAIEA.CONTROL', 'FAIL', 'ERROR', 'ISA13 and IEA02 do not match', 'X12 envelope')
        if ge and len(ge)>1 and ge[1].isdigit():
            if int(ge[1]) != tags.count('ST'):
                add('X12.GE01', 'FAIL', 'ERROR', 'GE01 does not match ST transaction count', 'X12 envelope')
        if iea and len(iea)>1 and iea[1].isdigit():
            if int(iea[1]) != tags.count('GS'):
                add('X12.IEA01', 'FAIL', 'ERROR', 'IEA01 does not match GS group count', 'X12 envelope')
        for idx, seg in enumerate(parsed):
            if seg[0] == 'CLM':
                if len(seg)<3 or not seg[1]:
                    add('837.CLM01', 'FAIL', 'ERROR', 'Claim submitter identifier missing', '837 basic claim structure', location=idx)
                try:
                    if float(seg[2]) < 0: raise ValueError()
                except (ValueError, IndexError):
                    add('837.CLM02', 'FAIL', 'ERROR', 'Claim total charge is missing or invalid', '837 basic claim structure', location=idx)
        if kind in PROFILES:
            expected = 'SV1' if kind == '837P' else 'SV2'
            if expected not in tags:
                add('837.SERVICE.LINE', 'WARN', 'WARNING', f'No {expected} service line found; verify claim structure against licensed TR3', '837 claim structure')
    else:
        kind = claim_type
    if service_date:
        try:
            when = date.fromisoformat(service_date)
            if when >= date(2026,10,1):
                add('ICD10.FY2027', 'PASS', 'INFO', 'FY2027 ICD-10-CM code-set period selected for this date', 'CMS FY2027 ICD-10')
            else:
                add('ICD10.DATE', 'PASS', 'INFO', 'Service date precedes FY2027; select the appropriate earlier code-set release', 'CMS ICD-10')
        except ValueError:
            add('ICD10.DATE', 'FAIL', 'ERROR', 'serviceDate must be YYYY-MM-DD', 'CMS ICD-10')
    else:
        add('ICD10.DATE', 'NOT_EVALUATED', 'INFO', 'Service/discharge date not supplied; code-set effective date cannot be confirmed', 'CMS ICD-10')
    if diagnosis_codes:
        for code in diagnosis_codes:
            if not re.fullmatch(r'[A-TV-Z][0-9][0-9AB](?:\.?[0-9A-Z]{1,4})?', code.upper()):
                add('ICD10.FORMAT', 'FAIL', 'ERROR', 'Diagnosis code has invalid ICD-10-CM format', 'CMS ICD-10-CM')
            elif valid_icd10_codes is None:
                add('ICD10.MEMBERSHIP', 'NOT_EVALUATED', 'INFO', 'Code existence/billability cannot be verified without an official effective-date code-set', 'CMS ICD-10-CM')
            elif code.upper().replace('.','') not in {c.upper().replace('.','') for c in valid_icd10_codes}:
                add('ICD10.MEMBERSHIP', 'FAIL', 'ERROR', 'Diagnosis code not present in supplied reference code-set', 'CMS ICD-10-CM')
    add('X12.TR3', 'NOT_EVALUATED', 'INFO', 'Full loop, situational, syntax and semantic validation requires licensed X12 837 TR3 implementation', 'ASC X12 TR3')
    add('CMS.PAYER', 'NOT_EVALUATED', 'INFO', f'{payer_profile} payer/MAC companion-guide edits have not been executed', 'CMS Medicare FFS companion guides')
    add('HIPAA.SECURITY', 'NOT_EVALUATED', 'INFO', 'Application HIPAA Security Rule compliance cannot be certified from an EDI payload', '45 CFR 164 Subpart C')
    return _report(kind, findings, digest, payer_profile)


def _report(kind, findings, digest, payer_profile):
    failed = any(f['status'] == 'FAIL' for f in findings)
    return {
        'ruleSetVersion': RULESET,
        'claimType': kind,
        'payerProfile': payer_profile,
        'status': 'FAIL' if failed else 'PREFLIGHT_PASS_INCOMPLETE',
        'summary': {s: sum(f['status'] == s for f in findings) for s in ('PASS','FAIL','WARN','NOT_EVALUATED')},
        'findings': findings,
        'payloadSha256': digest,
        'certification': False,
        'notice': 'Partial public-rule preflight only; not X12 TR3 certification, Medicare adjudication, or HIPAA compliance attestation.'
    }
