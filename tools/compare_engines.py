#!/usr/bin/env python3
"""Check that the Python and Go ClaimShield engines return identical results.

Both services must be running, for example:
    python-risk:  uvicorn api:app --port 8000
    go-risk:      go run ./cmd/claimshield-risk          (listens on 8001)

Usage:
    python tools/compare_engines.py [--python URL] [--go URL] [--mutations N]

Sends the same requests to both engines (every sample under several claim types and
payer profiles, seeded random mutations of the samples, telemetry, validation errors
and the guided demo) and compares status codes and JSON bodies. Fields that are
legitimately per-run (timestamps, signatures, per-process keys) are excluded.
Go evidence bundles are additionally verified with the Python verifier.
Exit code 0 means no differences were found.
"""
import argparse
import base64
import copy
import json
import random
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'python-risk'))

PROFILES = ('generic', 'demo-professional', 'cms-837p-cgs', 'cms-837i-cgs')
CLAIM_TYPES = (None, '837P', '837I')


def request(base, method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method=method,
                                 headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=30) as res:
            return res.status, json.loads(res.read() or b'null')
    except urllib.error.HTTPError as err:
        raw = err.read()
        try:
            return err.code, json.loads(raw)
        except ValueError:
            return err.code, raw.decode(errors='replace')


def first_difference(a, b, path='$'):
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(set(a) | set(b)):
            if key not in a or key not in b:
                return f'{path}.{key}: only in {"python" if key in a else "go"}'
            found = first_difference(a[key], b[key], f'{path}.{key}')
            if found:
                return found
        return None
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            return f'{path}: length {len(a)} (python) != {len(b)} (go)'
        for i, (x, y) in enumerate(zip(a, b)):
            found = first_difference(x, y, f'{path}[{i}]')
            if found:
                return found
        return None
    if a != b or type(a) is bool and type(b) is not bool or type(b) is bool and type(a) is not bool:
        return f'{path}: {a!r} (python) != {b!r} (go)'
    return None


def strip_volatile(value, keys):
    value = copy.deepcopy(value)
    for dotted in keys:
        node = value
        *parents, leaf = dotted.split('.')
        for p in parents:
            node = node.get(p) if isinstance(node, dict) else None
        if isinstance(node, dict):
            node.pop(leaf, None)
    return value


def compare_validation_detail(a, b):
    """FastAPI validation errors carry pydantic-specific extras; compare status and shape only."""
    if isinstance(a, dict) and isinstance(b, dict) and isinstance(a.get('detail'), list):
        return isinstance(b.get('detail'), list)
    return None


class Comparer:
    def __init__(self, py, go):
        self.py, self.go = py, go
        self.checks = 0
        self.failures = []

    def same(self, label, method, path, body=None, volatile=()):
        self.checks += 1
        ps, pb = request(self.py, method, path, body)
        gs, gb = request(self.go, method, path, body)
        if ps != gs:
            self.failures.append(f'{label}: status {ps} (python) != {gs} (go); python={str(pb)[:200]} go={str(gb)[:200]}')
            return pb, gb
        shape_only = compare_validation_detail(pb, gb) if ps == 422 else None
        if shape_only is not None:
            if not shape_only:
                self.failures.append(f'{label}: 422 detail shape differs')
            return pb, gb
        diff = first_difference(strip_volatile(pb, volatile), strip_volatile(gb, volatile))
        if diff:
            self.failures.append(f'{label}: {diff}')
        return pb, gb


def mutate(edi, rng):
    """Small structural or value edits that push the rules down unusual paths."""
    term = edi[105] if edi.startswith('ISA') and len(edi) >= 106 else '~'
    sep = edi[3] if edi.startswith('ISA') and len(edi) >= 106 else '*'
    segments = edi.split(term)
    choice = rng.randrange(9)
    i = rng.randrange(len(segments))
    if choice == 0 and len(segments) > 1:
        del segments[i]
    elif choice == 1:
        segments.insert(i, segments[rng.randrange(len(segments))])
    else:
        parts = segments[i].split(sep)
        j = rng.randrange(len(parts))
        replacement = rng.choice(['', '0', '-5', '1.234', '99999.999', 'ABC', '20991231', '20260230',
                                  'MB', 'MA', 'P', 'S', 'HC:99213:AA', 'HC:99213:J1', '21', '00',
                                  '1E2', ' 12 ', 'NaN', '005010X223A2', '005010X222A1', 'IL', 'XZ',
                                  '0450', 'ABK:J209', 'ABK:BAD!', '1:2:9', '12345', '1' * 25, 'é'])
        parts[j] = replacement
        segments[i] = sep.join(parts)
    return term.join(segments)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--python', default='http://127.0.0.1:8000')
    parser.add_argument('--go', default='http://127.0.0.1:8001')
    parser.add_argument('--samples', type=Path, default=ROOT / 'samples')
    parser.add_argument('--mutations', type=int, default=150, help='random mutations per sample file')
    parser.add_argument('--seed', type=int, default=837)
    args = parser.parse_args()
    c = Comparer(args.python.rstrip('/'), args.go.rstrip('/'))
    rng = random.Random(args.seed)

    c.same('samples list', 'GET', '/api/v1/samples/837')
    for kind in ('837P', '837I', '837D', 'bogus'):
        c.same(f'sample {kind}', 'GET', f'/api/v1/samples/837/{kind}')
    c.same('scenarios', 'GET', '/api/v1/demo/scenarios')

    samples = sorted(args.samples.glob('*.edi'))
    for path in samples:
        edi = path.read_text(encoding='utf-8-sig')
        c.same(f'sample file {path.name}', 'GET', f'/api/v1/samples/837/file/{path.name}')
        variants = [('original', edi), ('stripped', edi.strip())]
        variants += [(f'mutation {n}', mutate(edi, rng)) for n in range(args.mutations)]
        for label, text in variants:
            for kind in CLAIM_TYPES:
                profile = rng.choice(PROFILES) if label.startswith('mutation') else None
                for prof in ([profile] if profile else PROFILES):
                    body = {'edi': text, 'claimType': kind, 'payerProfile': prof,
                            'serviceDate': rng.choice([None, '2026-10-14', '2025-01-01', '20261014', 'bad']),
                            'priorClaimIds': rng.choice([[], ['CLAIM0001', 'INSTCLM001']]),
                            'maxCharge': rng.choice([None, 0, 250, 500.5, 100000]),
                            'simulateHandoff': rng.choice([True, False])}
                    c.same(f'workflow {path.name} {label} {kind} {prof}', 'POST', '/api/v1/workflow/837/process', body)
                comp = {'edi': text, 'claimType': kind, 'serviceDate': rng.choice([None, '2026-10-14', 'bad']),
                        'diagnosisCodes': rng.choice([[], ['J20.9'], ['bad!', 'E11.9', 'U07.1']]),
                        'payerProfile': rng.choice(PROFILES)}
                c.same(f'compliance {path.name} {label} {kind}', 'POST', '/api/v1/compliance/837/evaluate', comp)
            c.same(f'transaction {path.name} {label}', 'POST', '/api/v1/transactions/evaluate',
                   {'edi': text, 'tenantId': rng.choice(['demo-payer', 'tenant-é']),
                    'priorClaimIds': rng.choice([[], ['CLAIM0001']])}, volatile=('audit.timestamp',))

    # Duplicate registry: each engine keeps its own registry, so give each run a fresh
    # tenant and replay the same sequence (record, resend, new envelope, rejected file).
    run = f'{random.getrandbits(48):012x}'
    professional = (args.samples / 'professional_837.edi').read_text(encoding='utf-8-sig')
    new_envelope = professional.replace('*000000001*', '*000000777*').replace('IEA*1*000000001', 'IEA*1*000000777')
    steps = [('record', professional, {}), ('check', professional, {}), ('check', new_envelope, {}),
             ('record', new_envelope, {'maxCharge': 1}), ('record', professional.replace('MEM000001', 'MEM000002'), {}),
             ('check', 'not x12', {}), ('bogus', professional, {})]
    for n, (mode, text, extra) in enumerate(steps):
        c.checks += 1
        results = []
        for engine, base in (('python', c.py), ('go', c.go)):
            body = {'edi': text, 'claimType': '837P', 'duplicateCheck': mode,
                    'tenantId': f'dedup-{run}-{engine}', **extra}
            results.append(request(base, 'POST', '/api/v1/workflow/837/process', body))
        (ps, pb), (gs, gb) = results
        if ps != gs:
            c.failures.append(f'duplicate step {n} {mode}: status {ps} (python) != {gs} (go)')
        elif ps != 422:
            diff = first_difference(pb, gb)
            if diff:
                c.failures.append(f'duplicate step {n} {mode}: {diff}')

    tenant = 'parity-tenant'
    for n, ts in enumerate(['2026-10-10T12:00:00Z', '2026-10-10T12:00:00.5+02:00', '2026-10-10 08:30:00-0500']):
        event = {'tenantId': tenant, 'eventType': 'API_ACCESS', 'timestamp': ts, 'principalId': 'svc',
                 'resourceId': 'claims-api', 'attributes': {'claimId': 'PAR1', 'apiCallCount': 100 + n * 50,
                                                            'failedLogins': 4 + n, 'unusualRegion': n == 1,
                                                            'permissionChange': n == 2, 'ignored': 'x'}}
        c.same(f'telemetry {ts}', 'POST', '/api/v1/telemetry/events', event)
    c.same('list events', 'GET', f'/api/v1/telemetry/events?tenantId={tenant}')
    incident, _ = c.same('correlate', 'POST', '/api/v1/incidents/correlate',
                         {'tenantId': tenant, 'transactionId': 'PAR1', 'decision': {'action': 'REVIEW'}})
    if isinstance(incident, dict) and 'incidentId' in incident:
        iid = incident['incidentId']
        c.same('incident', 'GET', f'/api/v1/incidents/{iid}')
        c.same('timeline', 'GET', f'/api/v1/incidents/{iid}/timeline')
        c.same('explanation', 'GET', f'/api/v1/explanations/{iid}')
        for signal in ('high_api_velocity', 'unusual_region', 'failed_logins', 'permission_change', 'nope'):
            for authorized in (True, False):
                c.same(f'what-if {signal} {authorized}', 'POST', f'/api/v1/counterfactuals/{iid}/simulate',
                       {'removeSignal': signal, 'authorized': authorized})

    for label, method, path, body in [
        ('missing edi', 'POST', '/api/v1/compliance/837/evaluate', {}),
        ('dental compliance', 'POST', '/api/v1/compliance/837/evaluate', {'edi': 'x', 'claimType': '837D'}),
        ('dental workflow', 'POST', '/api/v1/workflow/837/process', {'edi': 'x', 'claimType': '837D'}),
        ('negative max charge', 'POST', '/api/v1/workflow/837/process', {'edi': 'x', 'maxCharge': -1}),
        ('naive timestamp', 'POST', '/api/v1/telemetry/events',
         {'tenantId': 't', 'eventType': 'e', 'timestamp': '2026-10-10T12:00:00', 'principalId': 'p', 'resourceId': 'r'}),
        ('empty principal', 'POST', '/api/v1/telemetry/events',
         {'tenantId': 't', 'eventType': 'e', 'timestamp': '2026-10-10T12:00:00Z', 'principalId': '', 'resourceId': 'r'}),
        ('unknown incident', 'GET', '/api/v1/incidents/INC-NOPE', None),
        ('unknown bundle', 'GET', '/api/v1/evidence/EVB-NOPE', None),
        ('unknown scenario', 'POST', '/api/v1/demo/run/nope', None),
        ('events without tenant', 'GET', '/api/v1/telemetry/events', None),
    ]:
        c.same(label, method, path, body)

    try:
        from investigation import verify_bundle, bundle_hash
    except ImportError as exc:
        verify_bundle = None
        print(f'NOTE: Python verifier unavailable ({exc}); skipping cross-engine signature checks')
    go_key = base64.b64decode(request(c.go, 'GET', '/api/v1/evidence/public-key')[1]['publicKey'])
    previous = None
    for scenario in ('legitimate', 'compromised-api', 'credential-abuse'):
        py, go = c.same(f'demo {scenario}', 'POST', f'/api/v1/demo/run/{scenario}', volatile=(
            'claim.audit.timestamp', 'evidence', 'verification.publicKeyFingerprint', 'verification.previousBundleId'))
        if verify_bundle and isinstance(go, dict):
            c.checks += 1
            bundle = go['evidence']
            if not verify_bundle(bundle, public_key=go_key, previous_bundle=previous):
                c.failures.append(f'demo {scenario}: Go evidence bundle fails Python verification')
            if previous is not None and bundle['payload']['previousBundleHash'] != bundle_hash(previous):
                c.failures.append(f'demo {scenario}: Go bundle chain hash differs from Python bundle_hash')
            previous = bundle
            tamper = request(c.go, 'POST', f'/api/v1/demo/verify-tamper/{bundle["bundleId"]}')[1]
            if tamper != {'originalValid': True, 'tamperedValid': False,
                          'explanation': 'Changing signed evidence invalidates the public-key signature and Merkle proof.'}:
                c.failures.append(f'demo {scenario}: Go tamper proof result {tamper}')

    print(f'{c.checks} comparisons, {len(c.failures)} differences')
    for failure in c.failures[:25]:
        print('  DIFF', failure)
    if len(c.failures) > 25:
        print(f'  ... and {len(c.failures) - 25} more')
    return 1 if c.failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
