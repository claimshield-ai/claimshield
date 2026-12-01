"""Selected CMS/CGS Medicare FFS 837P public companion-guide v10.0 (Aug 2026) edits.

Not ASC X12 005010X222A1 TR3 conformance, code-set membership, enrollment
verification, MAC connectivity or certified CMS acceptance testing.
"""
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
import re

PROFILE = 'cms-837p-cgs'
AUTHORITY = 'CMS/CGS Medicare FFS 837P Companion Guide v10.0 (August 2026)'
MAC_CODES = {'15202', '15102', '15004', '15201', '15101'}
MBI = re.compile(r'[1-9][AC-HJ-NP-RT-Y][AC-HJ-NP-RT-Y0-9][0-9][AC-HJ-NP-RT-Y][AC-HJ-NP-RT-Y0-9][0-9][AC-HJ-NP-RT-Y][AC-HJ-NP-RT-Y][0-9][0-9]')
ANESTHESIA = {'AA', 'AD', 'QK', 'QS', 'QX', 'QY', 'QZ'}
NON_FUTURE_DTP = {'431','454','453','439','484','455','471','304','435','096','050','573','472','607','463'}


def evaluate_cms_837p(edi: str, *, as_of: date | None = None, line_of_business: str = 'part-b') -> dict:
    as_of = as_of or date.today()
    findings = []
    def add(rule, status, message, idx=None, claim=None, line=None, loop=None):
        findings.append({'ruleId':'CMS837P.' + rule, 'status':status,
                         'severity':'ERROR' if status=='FAIL' else 'WARNING' if status=='WARN' else 'INFO',
                         'level':'LINE' if line is not None else 'CLAIM' if claim is not None else 'INTERCHANGE',
                         'message':message,'segmentIndex':idx,'claimIndex':claim,'lineIndex':line,
                         'loopId':loop,'authority':AUTHORITY})
    if not edi.startswith('ISA') or len(edi)<106:
        add('ISA','FAIL','Cannot parse ISA envelope')
        return {'status':'FAIL','profile':PROFILE,'guideVersion':'10.0','findings':findings,'coverage':'SELECTED_PUBLIC_COMPANION_GUIDE_RULES'}
    sep, term, comp = edi[3], edi[105], edi[104]
    segments = [(i,s.strip().split(sep)) for i,s in enumerate(edi.split(term)) if s.strip()]
    def val(s,i): return s[i] if s is not None and len(s)>i else ''
    def dec(s):
        try: return Decimal(s)
        except (InvalidOperation,TypeError,ValueError): return None
    def parse_date(s):
        try: return datetime.strptime(s,'%Y%m%d').date()
        except (ValueError,TypeError): return None
    def first(tag): return next(((i,s) for i,s in segments if s[0]==tag),(None,None))
    isa_i,isa=first('ISA'); gs_i,gs=first('GS'); st_i,st=first('ST'); bht_i,bht=first('BHT')
    for field,actual,expected,idx in [('ISA01',val(isa,1),'00',isa_i),('ISA03',val(isa,3),'00',isa_i),
                                      ('ISA14',val(isa,14),'1',isa_i),('GS08',val(gs,8),'005010X222A1',gs_i),
                                      ('BHT02',val(bht,2),'00',bht_i),('BHT06',val(bht,6),'CH',bht_i)]:
        if actual != expected: add(field,'FAIL',f'{field} must equal {expected}; received {actual or "(missing)"}',idx)
    if val(isa,2)!=' '*10: add('ISA02','FAIL','ISA02 must contain ten blanks',isa_i)
    if val(isa,5) not in ('27','ZZ'): add('ISA05','FAIL','ISA05 must be 27 or ZZ for 837P CGS',isa_i)
    if val(isa,7) not in ('27','ZZ'): add('ISA07','FAIL','ISA07 must be 27 or ZZ for 837P CGS',isa_i)
    if val(isa,6).strip()!=val(gs,2).strip(): add('SENDER.GS','FAIL','ISA06 must match GS02',gs_i)
    if val(isa,8).strip()!=val(gs,3).strip(): add('RECEIVER.GS','FAIL','ISA08 must match GS03',gs_i)
    if val(isa,8).strip() not in MAC_CODES: add('RECEIVER.MAC','FAIL','Receiver must use a CGS MAC contract number in the guide',isa_i)
    if val(gs,4) and (not parse_date(val(gs,4)) or parse_date(val(gs,4))>as_of): add('GS04','FAIL','GS04 must not be future date',gs_i)
    seen_st=set()
    for idx,s in segments:
        if s[0]=='ST':
            if val(s,2) in seen_st: add('ST02.UNIQUE','FAIL','ST02 must be unique within the interchange',idx)
            seen_st.add(val(s,2))
            if val(s,3)!='005010X222A1': add('ST03','FAIL','ST03 must identify Professional 005010X222A1',idx)
        if s[0]=='HL' and val(s,3)=='23': add('2000C','FAIL','Medicare requires subscriber to be patient; patient HL 2000C not allowed',idx)
        if s[0]=='CUR': add('2000A.CUR','FAIL','Foreign currency CUR segment not accepted',idx)
    if sum(1 for _,s in segments if s[0]=='GS')>1: add('GS.MULTIPLE','FAIL','CGS requires one GS-GE functional group per ISA-IEA',gs_i)
    # Keep the segment loop context so claim, line and interchange findings remain traceable.
    loop=None; claim=None; claim_ix=0; line=None; primary=None; total=None; charges=[]; other_sbr=[]; other_amt_d=False
    claim_dates=set(); pos_requiring_admit=False; line_modifiers=set(); line_ref_xz=False; line_index=None
    def close_line():
        if claim is not None and line is not None and 'J1' in line_modifiers and not line_ref_xz:
            add('2410.REF.XZ','FAIL','Modifier J1 on SV1 requires REF*XZ in the same service line',line,claim_ix,line_index,'2410')
    def close_claim():
        if claim is None: return
        close_line()
        if primary=='P' and total is not None and charges and sum(charges)!=total:
            add('2300.CLM02.BALANCE','FAIL','Primary Medicare CLM02 must equal sum of SV102 line charges',claim,claim_ix,loop='2300')
        if primary=='S':
            if 'P' not in other_sbr: add('2320.SBR.P','FAIL','Secondary claim needs a 2320 SBR with SBR01=P',claim,claim_ix,loop='2320')
            if not other_amt_d: add('2320.AMT.D','FAIL','Secondary claim requires 2320 AMT*D amount',claim,claim_ix,loop='2320')
        if pos_requiring_admit and '435' not in claim_dates:
            add('2300.DTP435','FAIL','Service-line POS 21, 51, or 61 requires claim-level DTP*435',claim,claim_ix,loop='2300')
    for idx,s in segments:
        tag=s[0]
        if tag=='HL':
            if val(s,3)=='20': loop='2000A'
            if val(s,3)=='22':
                loop='2000B'
                if val(s,4)!='0': add('2000B.HL04','FAIL','Subscriber HL04 must be 0',idx)
        elif tag=='NM1':
            ent=val(s,1)
            mapping={'41':'1000A','40':'1000B','85':'2010AA','IL':'2010BA','PR':'2010BB',
                     'DN':'2310A','82':'2310B','77':'2310C','DQ':'2310D'}
            if ent in mapping: loop=mapping[ent]
            if ent=='41' and val(s,9).strip()!=val(isa,6).strip(): add('1000A.NM109','FAIL','Submitter NM109 must match ISA06 and GS02',idx,loop=loop)
            if ent=='40' and val(s,9).strip()!=val(isa,8).strip(): add('1000B.NM109','FAIL','Receiver NM109 must match ISA08 and GS03',idx,loop=loop)
            if ent=='IL':
                if val(s,2)!='1': add('2010BA.NM102','FAIL','Subscriber NM102 must equal 1',idx,loop=loop)
                if val(s,8)!='MI': add('2010BA.NM108','FAIL','Subscriber NM108 must equal MI',idx,loop=loop)
                if not MBI.fullmatch(val(s,9)): add('2010BA.MBI','FAIL','Subscriber NM109 must meet 11-character MBI format',idx,loop=loop)
            if ent=='PR' and val(s,8)!='PI': add('2010BB.NM108','FAIL','Payer NM108 must equal PI',idx,loop=loop)
            if ent in ('41','IL','85','DN','82','DQ') and val(s,5) and not re.match(r'[A-Za-z]',val(s,5)):
                add('NM105','FAIL','When supplied, NM105 must start with a letter',idx,claim_ix if claim is not None else None,loop=loop)
        elif tag=='N4' and loop in ('2010AA','2310C','2420C'):
            if re.fullmatch(r'[0-9]{5}',val(s,3)):
                add(loop+'.ZIP4','FAIL','When ZIP+4 absent, guide instructs use of 9998 extension',idx,claim_ix if claim else None,line_index if loop=='2420C' else None,loop)
        elif tag=='SBR':
            if claim is None:
                loop='2000B'; primary=val(s,1)
                if primary not in ('P','S'): add('2000B.SBR01','FAIL','SBR01 must equal P or S',idx,loop=loop)
                if val(s,2)!='18': add('2000B.SBR02','FAIL','SBR02 must equal 18',idx,loop=loop)
                if val(s,9)!='MB': add('2000B.SBR09','FAIL','SBR09 must equal MB for Medicare Professional',idx,loop=loop)
            else:
                loop='2320';other_sbr.append(val(s,1))
                if val(s,9) in ('MA','MB'): add('2320.SBR09','FAIL','Other payer SBR09 must not equal MA or MB',idx,claim_ix,loop=loop)
        elif tag=='REF':
            if loop=='2010AA': add('2010AA.REF','FAIL','Billing-provider REF not accepted by non-VA CGS',idx,loop=loop)
            if loop=='2010BA' and val(s,1)=='SY': add('2010BA.REF.SY','FAIL','Subscriber REF*SY not accepted',idx,loop=loop)
            if loop=='2010BB': add('2010BB.REF','FAIL','Payer secondary REF not accepted',idx,loop=loop)
            if claim is not None and line is not None and val(s,1)=='XZ': line_ref_xz=True
        elif tag=='DMG' and loop=='2010BA':
            dt=parse_date(val(s,2))
            if dt and dt>as_of: add('2010BA.DMG02','FAIL','Subscriber DOB cannot be future',idx,loop=loop)
        elif tag=='CLM':
            close_claim(); claim=idx;claim_ix+=1;line=None;line_index=None;charges=[];other_sbr=[];other_amt_d=False;claim_dates=set();pos_requiring_admit=False;loop='2300'
            total=dec(val(s,2))
            if len(val(s,1))>20: add('2300.CLM01','WARN','Only first 20 characters of CLM01 are stored/returned by Medicare',idx,claim_ix,loop=loop)
            if total is None or total<0 or total>Decimal('99999.99') or -total.as_tuple().exponent>2: add('2300.CLM02','FAIL','CLM02 must be 0 through 99999.99 with at most 2 decimals',idx,claim_ix,loop=loop)
            frequency=val(s,5).split(comp)[2] if len(val(s,5).split(comp))>2 else ''
            if frequency!='1': add('2300.CLM05-3','FAIL','CLM05-3 must equal 1 (original)',idx,claim_ix,loop=loop)
        elif tag=='CN1' and claim is not None: add(('2400' if line is not None else '2300')+'.CN1','FAIL','CN1 contract information not accepted',idx,claim_ix,line_index if line is not None else None,loop)
        elif tag=='HCP' and line is not None: add('2400.HCP','FAIL','HCP line pricing/repricing segment not accepted',idx,claim_ix,line_index,loop)
        elif tag=='LX' and claim is not None:
            close_line();line=idx;line_index=int(val(s,1)) if val(s,1).isdigit() else 0;line_modifiers=set();line_ref_xz=False;loop='2400'
        elif tag=='SV1' and claim is not None:
            loop='2400'; procedure=val(s,1).split(comp);line_modifiers=set(procedure[2:6]); pos=val(s,5)
            if procedure[0]!='HC': add('2400.SV101','FAIL','SV101-1 must be HC',idx,claim_ix,line_index or 0,loop)
            fee=dec(val(s,2))
            if fee is None or fee<=0 or fee>Decimal('99999.99') or -fee.as_tuple().exponent>2: add('2400.SV102','FAIL','SV102 must be positive, at most 99999.99, and at most 2 decimals',idx,claim_ix,line_index or 0,loop)
            else: charges.append(fee)
            unit=val(s,3); qty=dec(val(s,4)); expected='MJ' if line_modifiers & ANESTHESIA else 'UN'
            if unit!=expected: add('2400.SV103','FAIL',f'SV103 must be {expected} for these modifiers',idx,claim_ix,line_index or 0,loop)
            if qty is None or qty<=0 or qty>Decimal('9999.9') or -qty.as_tuple().exponent>1: add('2400.SV104','FAIL','SV104 must be >0 and <=9999.9 with <=1 decimal',idx,claim_ix,line_index or 0,loop)
            if pos in ('21','51','61'): pos_requiring_admit=True
        elif tag=='LIN' and line is not None:
            loop='2410'
            if val(s,2)!='N4': add('2410.LIN02','FAIL','NDC qualifier LIN02 must equal N4',idx,claim_ix,line_index,loop)
            if not re.fullmatch(r'[0-9]{11}',val(s,3)): add('2410.LIN03','FAIL','NDC LIN03 must have exactly 11 digits',idx,claim_ix,line_index,loop)
        elif tag=='CTP' and line is not None and loop=='2410':
            qty=dec(val(s,4))
            if qty is None or qty<=0 or qty>Decimal('9999999.999') or -qty.as_tuple().exponent>3: add('2410.CTP04','FAIL','NDC units CTP04 must be >0 and <=9999999.999 with <=3 decimals',idx,claim_ix,line_index,loop)
        elif tag=='PWK' and claim is not None and val(s,2) not in ('BM','FX','EL','FT'):
            add('PWK02','FAIL','PWK02 attachment transport must be BM, FX, EL or FT',idx,claim_ix,line_index if line else None,loop)
        elif tag=='CAS' and claim is not None and loop=='2320' and primary=='P': add('2320.CAS','FAIL','CAS in 2320 is disallowed when Medicare is primary',idx,claim_ix,loop=loop)
        elif tag=='AMT' and loop=='2320' and val(s,1)=='D': other_amt_d=True
        elif tag=='DTP' and claim is not None:
            qual=val(s,1);fmt=val(s,2);raw=val(s,3)
            if line is None: claim_dates.add(qual)
            if fmt=='D8' and qual in NON_FUTURE_DTP:
                dt=parse_date(raw)
                if dt and dt>as_of: add('DTP.FUTURE','FAIL',f'DTP*{qual} date must not be future',idx,claim_ix,line_index if line else None,loop)
        elif tag=='SE': close_claim();claim=None;line=None
    close_claim()
    add('TRADING_PARTNER.ENROLLMENT','NOT_EVALUATED','Approved submitter/provider and NPI enrollment relationship requires CGS registry data')
    add('CODESET.MEMBERSHIP','NOT_EVALUATED','ICD-10, CPT/HCPCS, NDC, NPI registry and effective-date code-set membership need authoritative datasets')
    add('TR3.COMPLETE','NOT_EVALUATED','Full X12 005010X222A1 TR3/situational compliance requires licensed rules')
    if line_of_business=='part-b':
        add('DME.SPECIALIZED','NOT_EVALUATED','DME-specific CMN/FRM, modifiers and equipment classification require separate DME profile and catalogs')
    return {'status':'FAIL' if any(x['status']=='FAIL' for x in findings) else 'PASS_WITH_LIMITATIONS',
            'profile':PROFILE,'guideVersion':'10.0','findings':findings,'coverage':'SELECTED_PUBLIC_COMPANION_GUIDE_RULES'}
