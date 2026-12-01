from fastapi.testclient import TestClient
import api

client = TestClient(api.app)

def test_list_samples():
    response = client.get('/api/v1/samples/837')
    assert response.status_code == 200
    assert any(x['claimType'] == '837I' and x['available'] for x in response.json())

def test_institutional_payload():
    response = client.get('/api/v1/samples/837/837I')
    assert response.status_code == 200
    assert '005010X223A2' in response.json()['edi']
    assert response.headers['cache-control'] == 'no-store'

def test_sample_is_reloaded_each_request(tmp_path, monkeypatch):
    monkeypatch.setattr(api, 'SAMPLES_DIR', tmp_path)
    file = tmp_path / 'professional_837.edi'
    file.write_text('CLM*ONE~')
    assert client.get('/api/v1/samples/837/837P').json()['edi'] == 'CLM*ONE~'
    file.write_text('CLM*TWO~')
    assert client.get('/api/v1/samples/837/837P').json()['edi'] == 'CLM*TWO~'

def test_unknown_and_missing_samples(tmp_path, monkeypatch):
    monkeypatch.setattr(api, 'SAMPLES_DIR', tmp_path)
    assert client.get('/api/v1/samples/837/837P').status_code == 404
    assert client.get('/api/v1/samples/837/other').status_code == 404
