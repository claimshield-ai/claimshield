"""Selected public CMS/CGS August 2026 837I companion-guide checks (v10.0).
Not a replacement for the licensed ASC X12 005010X223A2 TR3, code-set verification,
trading partner enrollment or real CMS acceptance testing.
"""
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
import re

PROFILE = 'cms-837i-cgs'
AUTHORITY = 'CMS/CGS Medicare FFS 837I Companion Guide v10.0 (August 2026)'
RECEIVERS = {'15201', '15101', '15004'}

def evaluate_cms_837i(edi: str, *, as_of: date | None = None) -> dict:
    as_of = as_of or date.today()
    findings = []
    def add(rule, status, message, idx=None, claim=None, line=None, loop=None):
        findings.append({'ruleId':'CMS837I.' + rule,'status':status,
                         'severity':'ERROR' if status=='FAIL' else 'WARNING' if status=='WARN' else 'INFO',
                         'level':'LINE' if line is not None else 'CLAIM' if claim is not None else 'INTERCHANGE',
                         'message':message,'segmentIndex':idx,'claimIndex':claim,'lineIndex':line,
                         'loopId':loop,'authority':AUTHORITY})
    if not edi.startswith('ISA') or len(edi)<106:
        add('ISA', 'FAIL','Cannot parse ISA interchange header')
        return {'status':'FAIL','findings':findings,'profile':PROFILE,'coverage':'SELECTED_PUBLIC_COMPANION_GUIDE_RULES'}
    sep, end, comp = edi[3], edi[105], edi[104]
    segments = [(i,s.strip().split(sep)) for i,s in enumerate(edi.split(end)) if s.strip()]
    def val(s, ix): return s[ix] if s is not None and len(s)>ix else ''
    def dec(x):
        try: return Decimal(x)
        except (InvalidOperation, ValueError, TypeError): return None
    def valid_d8(x):
        try: return datetime.strptime(x,'%Y%m%d').date()
        except (ValueError,TypeError): return None
    def first(tag): return next(((i,s) for i,s in segments if s[0]==tag),(None,None))
    isa_idx,isa=first('ISA'); gs_idx,gs=first('GS'); st_idx,st=first('ST'); bht_idx,bht=first('BHT')
    for field,actual,expected in [('ISA01',val(isa,1),'00'),('ISA03',val(isa,3),'00'),('ISA14',val(isa,14),'1'),('GS08',val(gs,8),'005010X223A2'),('BHT02',val(bht,2),'00'),('BHT06',val(bht,6),'CH')]:
        if actual!=expected: add(field,'FAIL',f'{field} must be {expected}; received {actual or "(missing)"}',{'ISA':isa_idx,'GS':gs_idx,'BHT':bht_idx}[field[:3]])
    if val(isa,2)!=' '*10: add('ISA02','FAIL','ISA02 must contain exactly ten blanks',isa_idx)
    if val(isa,4)!=' '*10: add('ISA04','WARN','ISA04 ordinarily contains ten blanks; guide says security information is ignored',isa_idx)
    for field,actual in [('ISA05',val(isa,5)),('ISA07',val(isa,7))]:
        if actual not in ('28','ZZ'): add(field,'FAIL',f'{field} must be 28 or ZZ',isa_idx)
    if val(isa,6).strip()!=val(gs,2).strip(): add('SENDER.GS','FAIL','ISA06 and GS02 submitter identifiers differ',gs_idx)
    if val(isa,8).strip()!=val(gs,3).strip(): add('RECEIVER.GS','FAIL','ISA08 and GS03 receiver identifiers differ',gs_idx)
    if val(isa,8).strip() not in RECEIVERS: add('RECEIVER.MAC','FAIL','ISA08 must be configured MAC contract number (15201, 15101, or 15004)',isa_idx)
    if val(gs,4):
        d=valid_d8(val(gs,4))
        if not d or d>as_of: add('GS04','FAIL','GS04 must be valid and not in future',gs_idx)
    if not val(st,2) or not val(st,2).isdigit() or int(val(st,2))<=0: add('ST02','FAIL','ST02 must be positive numeric',st_idx)
    seen=set()
    for idx,s in segments:
        if s[0]=='ST':
            if val(s,2) in seen: add('ST02.UNIQUE','FAIL','ST02 must be unique in transmission',idx)
            seen.add(val(s,2))
        if s[0]=='SE' and (not val(s,2).isdigit() or int(val(s,2))<=0): add('SE02','FAIL','SE02 must be greater than zero',idx)
        if s[0]=='HL' and val(s,3)=='23': add('2000C','FAIL','Medicare requires subscriber and patient to be the same; 2000C patient HL not accepted',idx)
        if s[0]=='CUR': add('2000A.CUR','FAIL','Foreign currency CUR segment is not accepted by Medicare',idx)
    # Analyze hierarchical context to avoid treating every NM1, REF, SBR, or N4 alike.
    loop=None; claim=None; line=None; sub_seq=None; other_sbr=[]; other_amt_d=False; claim_lines=[]; claim_total=None; claim_index=0; prior_nm1=None; current_line=[]
    def finish_claim():
        if claim is None:return
        if sub_seq=='S' and not other_amt_d: add('2320.AMT.D','FAIL','Secondary Medicare claim requires 2320 AMT*D amount',claim,claim_index,loop='2320')
        if len(other_sbr)!=len(set(other_sbr)): add('2320.SBR01.UNIQUE','FAIL','Each 2320 SBR01 payer responsibility must be different',claim,claim_index,loop='2320')
        if sub_seq=='P' and claim_total is not None and claim_lines and sum(claim_lines)!=claim_total:
            add('CLM02.BALANCE','FAIL','Primary Medicare CLM02 must equal sum of SV203 amounts',claim,claim_index,loop='2300')
        if len(claim_lines)>449: add('2400.LINE_LIMIT','FAIL','Claim exceeds 449 service lines',claim,claim_index,loop='2400')
    for idx,s in segments:
        tag=s[0]
        if tag=='HL':
            if val(s,3)=='22': loop='2000B'; sub_seq=None
            elif val(s,3)=='20': loop='2000A'
        elif tag=='NM1':
            entity=val(s,1)
            entity_loops={'41':'1000A','40':'1000B','85':'2010AA','IL':'2010BA','PR':'2010BB','71':'2310A','72':'2310B','ZZ':'2310C','82':'2310D','77':'2310E','DN':'2310F'}
            if entity in entity_loops: loop=entity_loops[entity]
            prior_nm1=entity
            if entity=='41' and val(s,9).strip()!=val(isa,6).strip(): add('1000A.SUBMITTER','FAIL','1000A NM109 must match ISA06 and GS02',idx,loop=loop)
            if entity=='40' and val(s,9).strip()!=val(isa,8).strip(): add('1000B.RECEIVER','FAIL','1000B NM109 must match ISA08 and GS03',idx,loop=loop)
            if entity=='IL':
                if val(s,2)!='1': add('2010BA.NM102','FAIL','Subscriber entity type NM102 must be 1',idx,loop=loop)
                if val(s,8)!='MI': add('2010BA.NM108','FAIL','Subscriber qualifier NM108 must be MI',idx,loop=loop)
                mbi=val(s,9)
                if not re.fullmatch(r'[1-9][AC-HJ-NP-RT-Y][AC-HJ-NP-RT-Y0-9][0-9][AC-HJ-NP-RT-Y][AC-HJ-NP-RT-Y0-9][0-9][AC-HJ-NP-RT-Y][AC-HJ-NP-RT-Y][0-9][0-9]',mbi):
                    add('2010BA.MBI','FAIL','Subscriber MBI must match CMS 11-position Medicare Beneficiary Identifier format',idx,loop=loop)
            if entity=='PR' and val(s,8)!='PI': add('2010BB.NM108','FAIL','Payer identification qualifier NM108 must be PI',idx,loop=loop)
            if entity in ('41','IL','71','72','ZZ','82','DN') and val(s,5) and not re.match('[A-Za-z]',val(s,5)):
                add('NM105','FAIL','When NM105 is supplied, it must begin with an alphabetic character',idx,claim_index if claim is not None else None,loop=loop)
        elif tag=='N4' and loop in ('2010AA','2310E'):
            zipc=val(s,3)
            if re.fullmatch(r'\d{5}',zipc): add(loop+'.ZIP4','FAIL','CMS guide calls for 9998 extension when ZIP+4 absent',idx,claim_index if claim is not None else None,loop=loop)
        elif tag=='SBR':
            if claim is None:
                sub_seq=val(s,1); loop='2000B'
                if sub_seq not in ('P','S','T'): add('2000B.SBR01','FAIL','SBR01 must be P, S, or T',idx,loop=loop)
                if val(s,2)!='18': add('2000B.SBR02','FAIL','SBR02 must be 18',idx,loop=loop)
                if val(s,9)!='MA': add('2000B.SBR09','FAIL','SBR09 must be MA for Medicare 837I',idx,loop=loop)
            else:
                loop='2320'; other_sbr.append(val(s,1))
                if val(s,9) in ('MA','MB'): add('2320.SBR09','FAIL','Other payer SBR09 must not be MA or MB',idx,claim_index,loop=loop)
        elif tag=='DMG' and loop=='2010BA':
            d=valid_d8(val(s,2))
            if d and d>as_of: add('2010BA.DOB','FAIL','Subscriber birth date must not be future',idx,loop=loop)
        elif tag=='REF':
            if loop=='2010BA' and val(s,1)=='SY': add('2010BA.REF.SY','FAIL','Subscriber secondary ID REF*SY is not accepted',idx,loop=loop)
            if loop=='2010BB': add('2010BB.REF','FAIL','Payer secondary ID REF is not accepted',idx,loop=loop)
            if loop=='2310F': add('2310F.REF','FAIL','Referring provider REF not accepted for non-VA contractor',idx,claim_index,loop=loop)
        elif tag=='CLM':
            finish_claim(); claim=idx; claim_index+=1; line=None; claim_lines=[]; other_sbr=[]; other_amt_d=False; loop='2300'
            claim_total=dec(val(s,2))
            if len(val(s,1))>20: add('CLM01.TRUNCATION','WARN','Medicare stores/returns only first 20 characters of CLM01',idx,claim_index,loop=loop)
        elif tag=='CN1' and claim is not None: add('2300.CN1','FAIL','CN1 contract segment is not accepted by Medicare',idx,claim_index,loop='2300')
        elif tag=='LX' and claim is not None:
            loop='2400'; line=int(val(s,1)) if val(s,1).isdigit() else None
            if line is None or line<1 or line>449: add('2400.LX01','FAIL','LX01 must be integer 1–449',idx,claim_index,line if line is not None else 0,loop)
        elif tag=='SV2' and claim is not None:
            loop='2400'; fee=dec(val(s,3)); qty=dec(val(s,5)); qual=val(s,2).split(comp)[0]
            if qual not in ('HC','HP'): add('2400.SV202','FAIL','SV202-1 must be HC or HP',idx,claim_index,line,loop)
            if fee is None or fee<=0 or -fee.as_tuple().exponent>2: add('2400.SV203','FAIL','SV203 charge must be positive with at most two decimal places',idx,claim_index,line,loop)
            else: claim_lines.append(fee)
            if qty is None or qty<=0 or qty>Decimal('999999.9') or -qty.as_tuple().exponent>1: add('2400.SV205','FAIL','SV205 must be >0 and <=999999.9 with at most one decimal place',idx,claim_index,line,loop)
        elif tag=='LIN' and claim is not None:
            loop='2410'
            if not re.fullmatch(r'\d{11}',val(s,3)): add('2410.LIN03','FAIL','Drug NDC LIN03 must have exactly 11 digits',idx,claim_index,line,loop)
        elif tag=='CTP' and claim is not None and loop=='2410':
            qty=dec(val(s,4))
            if qty is None or qty<=0 or qty>Decimal('9999999.999') or -qty.as_tuple().exponent>3: add('2410.CTP04','FAIL','Drug unit count CTP04 must be >0 and <=9999999.999, up to 3 decimals',idx,claim_index,line,loop)
        elif tag=='PWK' and claim is not None and val(s,2) not in ('BM','FX','FT','EL'): add('2300.PWK02','FAIL','PWK02 must be BM, FX, FT, or EL',idx,claim_index,loop='2300')
        elif tag=='AMT' and loop=='2320' and val(s,1)=='D':other_amt_d=True
        elif tag=='CAS' and loop=='2320' and sub_seq=='P': add('2320.CAS','FAIL','2320 CAS must not be submitted when Medicare is primary',idx,claim_index,loop=loop)
        elif tag=='DTP' and claim is not None:
            qualifier=val(s,1); fmt=val(s,2); raw=val(s,3)
            if fmt=='D8' and qualifier in ('472','435','096','050','573'):
                d=valid_d8(raw)
                if d and d>as_of: add('DATE.FUTURE','FAIL',f'DTP {qualifier} date must not be future, subject to guide exceptions',idx,claim_index,line,loop)
        if tag=='SE':finish_claim(); claim=None; line=None
    finish_claim()
    add('TRADING_PARTNER.ENROLLMENT','NOT_EVALUATED','Authorized submitter-to-provider enrollment relationship requires CMS/CGS external registration data')
    add('CODESET.MEMBERSHIP','NOT_EVALUATED','ICD-10, HCPCS, revenue and provider code-set membership require effective-date authoritative reference files')
    add('TR3.COMPLETE','NOT_EVALUATED','Full 005010X223A2 implementation-guide editing requires licensed TR3 rules')
    return {'status':'FAIL' if any(f['status']=='FAIL' for f in findings) else 'PASS_WITH_LIMITATIONS',
            'profile':PROFILE,'guideVersion':'10.0','findings':findings,'coverage':'SELECTED_PUBLIC_COMPANION_GUIDE_RULES'}
