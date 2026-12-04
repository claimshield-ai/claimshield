"""Exact duplicate detection for X12 837 files (phase 1).

Two checks, both answered by an indexed lookup so they stay fast with millions of claims:

* Interchange: the same sender, receiver and ISA13 control number was already received.
* Claim: a claim with the same keyed content was already received, or appears earlier
  in the same file.

A claim's fingerprint is an HMAC-SHA-256 over a canonical form of its key fields: billing
provider NPI, subscriber member ID, patient name and date of birth, service dates, procedure
and revenue codes, sorted modifiers, units and charges. CLM01 is deliberately left out,
because resubmitted duplicates often carry a new patient control number. Service lines are
sorted, so reordering lines does not hide a duplicate. Only the HMAC is stored, so the
registry holds no PHI.

The registry is a SQLite file. Phase 3 attaches sqlite-vec to the same file for
near-duplicate search: claim_fingerprint keeps a rowid so a vec0 table can share it.
"""
from __future__ import annotations

import hmac
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256

FINGERPRINT_VERSION = 'claim-fp-v1'
DEFAULT_KEY = 'claimshield-demo-dedup-key'   # demo only: set CLAIMSHIELD_DEDUP_KEY elsewhere
REPLACEMENT_CODES = ('7', '8')               # CLM05-3 replacement / void: a legitimate resubmission
DIGITS = '0123456789'


def _envelope(edi: str):
    if edi.startswith('ISA') and len(edi) >= 106:
        return edi[3], edi[104], edi[105]
    return '*', ':', '~'


def _segments(edi: str):
    element, _, terminator = _envelope(edi)
    return [s.strip().split(element) for s in edi.split(terminator) if s.strip()]


def _val(seg, i):
    return seg[i] if len(seg) > i else ''


def _number(value: str) -> str:
    """Canonical decimal text: '150', '150.00' and '0150.0' all become '150'."""
    s = value.strip()
    whole, _, frac = s.partition('.')
    if (whole or frac) and all(c in DIGITS for c in whole + frac):
        whole = whole.lstrip('0') or '0'
        frac = frac.rstrip('0')
        return whole + ('.' + frac if frac else '')
    return s


def _canonical(value) -> str:
    return json.dumps(value, separators=(',', ':'), ensure_ascii=False)


def _hmac(text: str) -> str:
    key = os.environ.get('CLAIMSHIELD_DEDUP_KEY', DEFAULT_KEY).encode()
    return hmac.new(key, text.encode(), sha256).hexdigest()


def interchange_key(edi: str):
    """Sender, receiver and ISA13 of the interchange, or None when there is no usable ISA."""
    for seg in _segments(edi):
        if seg[0] != 'ISA':
            continue
        control = _val(seg, 13).strip()
        if not control:
            return None
        return {'senderId': _val(seg, 5).strip() + ':' + _val(seg, 6).strip(),
                'receiverId': _val(seg, 7).strip() + ':' + _val(seg, 8).strip(),
                'controlNumber': control}
    return None


def _service_line(tag, seg, component):
    if tag == 'SV2':
        revenue, procedure, charge, units = _val(seg, 1), _val(seg, 2), _val(seg, 3), _val(seg, 5)
    else:
        units_index = 4 if tag == 'SV1' else 6
        revenue, procedure, charge, units = '', _val(seg, 1), _val(seg, 2), _val(seg, units_index)
    parts = procedure.split(component)
    modifiers = sorted(m for m in parts[2:6] if m)
    return {'date': '', 'revenue': revenue, 'qualifier': parts[0], 'code': _val(parts, 1),
            'modifiers': modifiers, 'units': _number(units), 'charge': _number(charge)}


def claim_fingerprints(edi: str, claim_type: str | None):
    """One {'fingerprint', 'frequencyCode'} per CLM segment, in file order."""
    _, component, _ = _envelope(edi)
    context = {'npi': '', 'member': '', 'patient': '', 'dob': ''}
    claims, claim, line = [], None, None
    for seg in _segments(edi):
        tag = seg[0]
        if tag == 'HL':
            level = _val(seg, 3)
            if level == '20':
                context = {'npi': '', 'member': '', 'patient': '', 'dob': ''}
            elif level == '22':
                context.update(member='', patient='', dob='')
            elif level == '23':
                context.update(patient='', dob='')
            claim = line = None
        elif tag == 'NM1' and claim is None:
            qualifier = _val(seg, 1)
            if qualifier == '85':
                context['npi'] = _val(seg, 9)
            elif qualifier == 'IL':
                context['member'] = _val(seg, 9)
            elif qualifier == 'QC':
                context['patient'] = _val(seg, 3) + '^' + _val(seg, 4)
        elif tag == 'DMG' and claim is None:
            context['dob'] = _val(seg, 2)
        elif tag == 'CLM':
            claim = {'context': dict(context), 'total': _number(_val(seg, 2)),
                     'frequency': _val(_val(seg, 5).split(component), 2), 'date': '', 'lines': []}
            claims.append(claim)
            line = None
        elif claim is not None and tag == 'LX':
            line = None
        elif claim is not None and tag in ('SV1', 'SV2', 'SV3'):
            line = _service_line(tag, seg, component)
            claim['lines'].append(line)
        elif claim is not None and tag == 'DTP' and _val(seg, 1) in ('472', '434'):
            if line is None:
                claim['date'] = _val(seg, 3)
            elif _val(seg, 1) == '472':
                line['date'] = _val(seg, 3)
    out = []
    for c in claims:
        lines = sorted(_canonical([l['date'] or c['date'], l['revenue'], l['qualifier'], l['code'],
                                   l['modifiers'], l['units'], l['charge']]) for l in c['lines'])
        ctx = c['context']
        canonical = _canonical([FINGERPRINT_VERSION, claim_type or '', ctx['npi'], ctx['member'],
                                ctx['patient'], ctx['dob'], c['date'], c['total'], lines])
        out.append({'fingerprint': _hmac(canonical), 'frequencyCode': c['frequency']})
    return out


SCHEMA = """
CREATE TABLE IF NOT EXISTS interchange_registry (
    tenant_id      TEXT NOT NULL,
    sender_id      TEXT NOT NULL,
    receiver_id    TEXT NOT NULL,
    control_number TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    received_at    TEXT NOT NULL,
    PRIMARY KEY (tenant_id, sender_id, receiver_id, control_number)
);
CREATE TABLE IF NOT EXISTS claim_fingerprint (
    id             INTEGER PRIMARY KEY,
    tenant_id      TEXT NOT NULL,
    fingerprint    TEXT NOT NULL,
    claim_id       TEXT NOT NULL,
    control_number TEXT NOT NULL,
    first_seen_at  TEXT NOT NULL,
    UNIQUE (tenant_id, fingerprint)
);
"""
LOOKUP_CHUNK = 500   # stays well under SQLite's bound-parameter limit


class Session:
    """Registry access for one tenant, inside one request."""

    def __init__(self, db: sqlite3.Connection, tenant: str):
        self.db, self.tenant = db, tenant

    def interchange_seen(self, key) -> bool:
        row = self.db.execute(
            'SELECT 1 FROM interchange_registry WHERE tenant_id=? AND sender_id=? AND receiver_id=? AND control_number=?',
            (self.tenant, key['senderId'], key['receiverId'], key['controlNumber'])).fetchone()
        return row is not None

    def prior_claims(self, fingerprints):
        found = {}
        unique = sorted(set(fingerprints))
        for i in range(0, len(unique), LOOKUP_CHUNK):
            chunk = unique[i:i + LOOKUP_CHUNK]
            marks = ','.join('?' * len(chunk))
            for fp, claim_id, control in self.db.execute(
                    f'SELECT fingerprint, claim_id, control_number FROM claim_fingerprint '
                    f'WHERE tenant_id=? AND fingerprint IN ({marks})', (self.tenant, *chunk)):
                found[fp] = {'claimId': claim_id, 'controlNumber': control}
        return found

    def record(self, key, payload_sha256, claims):
        now = datetime.now(timezone.utc).isoformat()
        control = key['controlNumber'] if key else ''
        if key:
            self.db.execute('INSERT OR IGNORE INTO interchange_registry VALUES (?,?,?,?,?,?)',
                            (self.tenant, key['senderId'], key['receiverId'], control, payload_sha256, now))
        self.db.executemany(
            'INSERT OR IGNORE INTO claim_fingerprint (tenant_id, fingerprint, claim_id, control_number, first_seen_at) '
            'VALUES (?,?,?,?,?)',
            [(self.tenant, c['fingerprint'], c['claimId'], control, now) for c in claims])


class Registry:
    def __init__(self, path: str):
        self.path = path
        db = self._connect()
        try:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript(SCHEMA)
        finally:
            db.close()

    def _connect(self):
        return sqlite3.connect(self.path, timeout=30, isolation_level=None, check_same_thread=False)

    @contextmanager
    def session(self, tenant: str, write: bool):
        """A write session holds SQLite's write lock from lookup to record, so two copies
        of the same file sent at once cannot both pass."""
        db = self._connect()
        try:
            if write:
                db.execute('BEGIN IMMEDIATE')
            try:
                yield Session(db, tenant)
            except BaseException:
                if write:
                    db.execute('ROLLBACK')
                raise
            if write:
                db.execute('COMMIT')
        finally:
            db.close()
