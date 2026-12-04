from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import api
from dedup import claim_fingerprints, interchange_key
from workflow import process_batch

SAMPLES = Path(__file__).resolve().parents[2] / 'samples'
PROFESSIONAL = (SAMPLES / 'professional_837.edi').read_text(encoding='utf-8-sig')
INSTITUTIONAL = (SAMPLES / 'institutional_837.edi').read_text(encoding='utf-8-sig')

# The Go engine asserts the same values (go-risk/internal/risk/dedup_test.go).
GOLDEN = {'professional': '5bcd755b8d54ba4cdb14665d322136495c9bfc7d61123901a1a5aeb9f3690f17',
          'institutional': '7b05492da644e3a4590fbaab9453e245d74e75efd52a7659cb971630279e9897'}


def fingerprint(edi, kind='837P'):
    return claim_fingerprints(edi, kind)[0]['fingerprint']


def new_interchange(edi, control):
    """Same claims, new ISA13/IEA02: a resend under a new envelope."""
    return edi.replace('*000000001*', f'*{control}*').replace('IEA*1*000000001', f'IEA*1*{control}')


def test_golden_fingerprints_match_go_engine():
    assert fingerprint(PROFESSIONAL) == GOLDEN['professional']
    assert fingerprint(INSTITUTIONAL, '837I') == GOLDEN['institutional']


def test_fingerprint_ignores_claim_id_line_order_and_number_format():
    base = fingerprint(PROFESSIONAL)
    assert fingerprint(PROFESSIONAL.replace('CLM*PROFCLM001*', 'CLM*NEWPCN999*')) == base
    assert fingerprint(PROFESSIONAL.replace('SV1*HC:99213*100*', 'SV1*HC:99213*100.00*')
                       .replace('CLM*PROFCLM001*150*', 'CLM*PROFCLM001*150.0*')) == base
    line1 = 'LX*1~\nSV1*HC:99213*100*UN*1***1~\nDTP*472*D8*20261020~\n'
    line2 = 'LX*2~\nSV1*HC:93000*50*UN*1***1~\nDTP*472*D8*20261020~\n'
    assert line1 + line2 in PROFESSIONAL
    assert fingerprint(PROFESSIONAL.replace(line1 + line2, line2 + line1)) == base


@pytest.mark.parametrize('old,new', [
    ('HC:99213', 'HC:99214'),                  # procedure code
    ('HC:99213', 'HC:99213:25'),               # modifier
    ('MI*MEM000001', 'MI*MEM000009'),          # member
    ('XX*1234567893~\nN3', 'XX*1999999984~\nN3'),  # billing NPI
    ('DTP*472*D8*20261020~\nLX*2', 'DTP*472*D8*20261021~\nLX*2'),  # service date
    (':93000*50*UN*1*', ':93000*50*UN*2*'),    # units
])
def test_fingerprint_changes_with_key_fields(old, new):
    assert PROFESSIONAL.count(old) == 1
    assert fingerprint(PROFESSIONAL.replace(old, new)) != fingerprint(PROFESSIONAL)


def test_interchange_key():
    assert interchange_key(PROFESSIONAL) == {'senderId': 'ZZ:SENDERID', 'receiverId': 'ZZ:RECEIVERID',
                                             'controlNumber': '000000001'}
    assert interchange_key('not x12') is None


def test_off_by_default_and_fingerprint_reported():
    result = process_batch(PROFESSIONAL, '837P')
    assert result['duplicateCheck'] == {'mode': 'off'}
    assert result['claims'][0]['fingerprint'] == GOLDEN['professional']
    assert not any(f['ruleId'].startswith(('X12.DUPLICATE', 'CLAIM.DUPLICATE')) for f in result['findings'])


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv('CLAIMSHIELD_DEDUP_DB', str(tmp_path / 'dedup.sqlite'))
    monkeypatch.setattr(api, '_REGISTRY', None)
    yield TestClient(api.app)
    monkeypatch.setattr(api, '_REGISTRY', None)


def process(client, edi, mode, tenant='tenant-a', **extra):
    response = client.post('/api/v1/workflow/837/process',
                           json={'edi': edi, 'claimType': '837P', 'duplicateCheck': mode, 'tenantId': tenant, **extra})
    assert response.status_code == 200, response.text
    return response.json()


def failed_rules(result):
    return {f['ruleId'] for f in result['findings'] if f['status'] == 'FAIL'}


def test_record_then_resend_is_rejected(client):
    first = process(client, PROFESSIONAL, 'record')
    assert first['decision']['action'] == 'PREFLIGHT_PASS_INCOMPLETE'
    assert first['duplicateCheck'] == {'mode': 'record', 'interchange': interchange_key(PROFESSIONAL),
                                       'duplicateInterchange': False, 'duplicateClaims': 0, 'recorded': True}
    again = process(client, PROFESSIONAL, 'check')
    assert again['decision']['action'] == 'REJECT'
    assert {'X12.DUPLICATE.INTERCHANGE', 'CLAIM.DUPLICATE.EXACT'} <= failed_rules(again)
    claim_finding = next(f for f in again['findings'] if f['ruleId'] == 'CLAIM.DUPLICATE.EXACT')
    assert claim_finding['level'] == 'CLAIM' and 'PROFCLM001' in claim_finding['message']
    assert '000000001' in claim_finding['message']


def test_same_claims_under_new_envelope_and_new_claim_id(client):
    process(client, PROFESSIONAL, 'record')
    resend = new_interchange(PROFESSIONAL, '000000777').replace('CLM*PROFCLM001*', 'CLM*PROFCLM002*')
    result = process(client, resend, 'check')
    assert failed_rules(result) == {'CLAIM.DUPLICATE.EXACT'}
    assert result['duplicateCheck']['duplicateClaims'] == 1


def test_check_mode_does_not_record(client):
    assert process(client, PROFESSIONAL, 'check')['duplicateCheck']['recorded'] is False
    assert 'X12.DUPLICATE.INTERCHANGE' not in failed_rules(process(client, PROFESSIONAL, 'check'))


def test_rejected_file_is_not_recorded(client):
    rejected = process(client, PROFESSIONAL, 'record', maxCharge=1)
    assert rejected['decision']['action'] == 'REJECT' and rejected['duplicateCheck']['recorded'] is False
    assert not failed_rules(process(client, PROFESSIONAL, 'check')) & {'X12.DUPLICATE.INTERCHANGE', 'CLAIM.DUPLICATE.EXACT'}


def test_tenants_are_isolated(client):
    process(client, PROFESSIONAL, 'record', tenant='tenant-a')
    other = process(client, PROFESSIONAL, 'check', tenant='tenant-b')
    assert other['duplicateCheck']['duplicateInterchange'] is False
    assert other['decision']['action'] == 'PREFLIGHT_PASS_INCOMPLETE'


def test_replacement_claim_is_not_flagged(client):
    process(client, PROFESSIONAL, 'record')
    replacement = new_interchange(PROFESSIONAL, '000000778').replace('*11:B:1*', '*11:B:7*')
    result = process(client, replacement, 'check')
    assert 'CLAIM.DUPLICATE.EXACT' not in failed_rules(result)
    assert any(f['ruleId'] == 'CLAIM.DUPLICATE.EXACT' and f['status'] == 'NOT_EVALUATED' for f in result['findings'])


def test_duplicate_within_one_file(client):
    start = PROFESSIONAL.index('CLM*PROFCLM001')
    end = PROFESSIONAL.index('SE*')
    claim = PROFESSIONAL[start:end]
    doubled = PROFESSIONAL[:end] + claim.replace('PROFCLM001', 'PROFCLM001B') + PROFESSIONAL[end:]
    result = process(client, doubled, 'check')
    messages = [f['message'] for f in result['findings'] if f['ruleId'] == 'CLAIM.DUPLICATE.EXACT']
    assert messages == ['Exact duplicate of claim PROFCLM001 (claim 1) earlier in this file']


def test_invalid_mode_is_422(client):
    response = client.post('/api/v1/workflow/837/process', json={'edi': 'x', 'duplicateCheck': 'maybe'})
    assert response.status_code == 422
