import pytest
from fastapi.testclient import TestClient
import app as lab
@pytest.fixture
def client(tmp_path,monkeypatch):
    monkeypatch.setattr(lab,'DB',tmp_path/'test.db'); return TestClient(lab.app,base_url=lab.ORIGIN)
def headers(): return {'Authorization':'Bearer '+lab.TOKEN,'Origin':lab.ORIGIN}
@pytest.mark.parametrize('scenario',lab.SCENARIOS)
def test_fail_fix(client,scenario):
    for mode,result in [('vulnerable','FAIL'),('protected','PASS')]:
        r=client.post('/api/runs',headers=headers(),json={'scenario':scenario,'mode':mode}); assert r.status_code==201,r.text; assert r.json()['result']==result
    assert len(client.get('/api/runs',headers=headers()).json())==2

def test_auth(client): assert client.get('/api/runs').status_code==401

def test_origin(client): assert client.post('/api/runs',headers={**headers(),'Origin':'https://evil.example'},json={'scenario':'duplicate','mode':'protected'}).status_code==403

def test_schema(client): assert client.post('/api/runs',headers=headers(),json={'scenario':'duplicate','mode':'protected','url':'http://evil.example'}).status_code==422

def test_host(client): assert client.get('/',headers={'host':'evil.example'}).status_code==400

def test_size(client): assert client.post('/api/runs',headers={**headers(),'Content-Type':'application/json'},content='x'*2049).status_code==413

def test_headers(client): assert "frame-ancestors 'none'" in client.get('/').headers['content-security-policy']

@pytest.mark.parametrize('path,method,extra,body,status',[
    ('/api/runs','GET',{},None,401),
    ('/api/runs','POST',{'Authorization':'Bearer wrong'},None,401),
    ('/api/runs','POST',{'Origin':'null'},None,403),
    ('/api/runs','POST',{'Origin':'https://evil.example'},None,403),
    ('/api/runs','POST',{'Content-Type':'text/plain'},'{}',415),
    ('/api/runs','POST',{'Content-Type':'application/json'},'x'*2049,413),
    ('/api/runs','POST',{'Content-Type':'application/json'},'{',422),
    ('/missing','GET',{},None,404),
    ('/','GET',{'Host':'evil.example'},None,400),
])
def test_rejection_headers(client,path,method,extra,body,status):
    h=headers() if method=='POST' else {}
    h.update(extra)
    r=client.request(method,path,headers=h,content=body)
    assert r.status_code==status,r.text
    assert r.headers['cache-control']=='no-store'
    assert r.headers['x-frame-options']=='DENY'
    assert r.headers['x-content-type-options']=='nosniff'

@pytest.mark.parametrize('path',['/docs','/redoc','/openapi.json','/assets/app.py','/assets/%2e%2e%2fapp.py','/data/lab.db','/.env'])
def test_private_paths(client,path):
    assert client.get(path).status_code in (404,422)

@pytest.mark.parametrize('value',["<script>alert(1)</script>","' OR 1=1 --",'http://127.0.0.1:22','unknown'])
def test_payload_rejection(client,value):
    r=client.post('/api/runs',headers=headers(),json={'scenario':value,'mode':'protected'})
    assert r.status_code==422
    assert client.get('/api/runs',headers=headers()).json()==[]

def test_rate_limit_before_execution(client,monkeypatch):
    for _ in range(20):
        assert client.post('/api/runs',headers=headers(),json={'scenario':'duplicate','mode':'protected'}).status_code==201
    def forbidden(*args): pytest.fail('Experiment executed after limit')
    monkeypatch.setattr(lab,'experiment',forbidden)
    assert client.post('/api/runs',headers=headers(),json={'scenario':'duplicate','mode':'protected'}).status_code==429

def test_db_permissions(client):
    client.get('/api/runs',headers=headers())
    assert lab.DB.stat().st_mode & 0o777 == 0o600

def test_no_cors(client):
    r=client.options('/api/runs',headers={'Origin':'https://evil.example','Access-Control-Request-Method':'POST'})
    assert r.status_code==401
    assert 'access-control-allow-origin' not in r.headers

def test_evidence_consistency(client):
    r=client.post('/api/runs',headers=headers(),json={'scenario':'duplicate','mode':'vulnerable'}).json()
    assert r['evidence']['potential_duplicate_charge_cents']==149900
    assert r['evidence']['events'][-1]['payments']==2
    assert client.get('/api/runs',headers=headers()).json()[0]==r
