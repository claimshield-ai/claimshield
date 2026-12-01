from fastapi.testclient import TestClient
import api
client=TestClient(api.app)

def test_dropdown_lists_all_files(tmp_path, monkeypatch):
    monkeypatch.setattr(api,'SAMPLES_DIR',tmp_path)
    (tmp_path/'professional_837.edi').write_text('ST*837*0001*005010X222A1~')
    (tmp_path/'professional_837_demo_fail.edi').write_text('ST*837*0001*005010X222A1~')
    (tmp_path/'institutional_837.edi').write_text('ST*837*0001*005010X223A2~')
    (tmp_path/'notes.txt').write_text('not an EDI file')
    rows=client.get('/api/v1/samples/837').json()
    assert len(rows)==3
    assert {r['claimType'] for r in rows}=={'837P','837I'}
    assert client.get('/api/v1/samples/837/file/professional_837_demo_fail.edi').status_code==200
    assert client.get('/api/v1/samples/837/file/notes.txt').status_code==404

def test_selected_file_updates_without_rebuild(tmp_path, monkeypatch):
    monkeypatch.setattr(api,'SAMPLES_DIR',tmp_path)
    f=tmp_path/'professional_837.edi'
    f.write_text('ST*837*0001*005010X222A1~CLM*FIRST~')
    assert 'FIRST' in client.get('/api/v1/samples/837/file/professional_837.edi').json()['edi']
    f.write_text('ST*837*0001*005010X222A1~CLM*SECOND~')
    assert 'SECOND' in client.get('/api/v1/samples/837/file/professional_837.edi').json()['edi']
