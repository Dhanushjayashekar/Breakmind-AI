import time
import pytest
from fastapi.testclient import TestClient
import app as lab
import cloud

@pytest.fixture
def cloud_client(monkeypatch):
    monkeypatch.setattr(lab,'CLOUD',True)
    monkeypatch.setattr(lab,'AUDIENCE','test-audience')
    return TestClient(lab.app,base_url=lab.ORIGIN)

def test_cloud_does_not_accept_local_token(cloud_client,monkeypatch):
    def reject(*args): raise ValueError('bad signature')
    monkeypatch.setattr(lab,'verify_iap',reject)
    r=cloud_client.get('/api/runs',headers={'Authorization':'Bearer '+lab.TOKEN,'X-Goog-Authenticated-User-Id':'forged'})
    assert r.status_code==401
    assert r.headers['strict-transport-security']=='max-age=31536000'

def test_cloud_origin(cloud_client,monkeypatch):
    monkeypatch.setattr(lab,'verify_iap',lambda *args:'user-a')
    assert cloud_client.post('/api/runs',headers={'Origin':'https://bad.example'},json={'scenario':'duplicate','mode':'protected'}).status_code==403

@pytest.mark.parametrize('change',[{}, {'aud':'wrong'}, {'iss':'wrong'}, {'exp':1}, {'sub':''}])
def test_signed_claims(monkeypatch,change):
    jwt=pytest.importorskip('jwt')
    ec=pytest.importorskip('cryptography.hazmat.primitives.asymmetric.ec')
    from types import SimpleNamespace
    private=ec.generate_private_key(ec.SECP256R1())
    monkeypatch.setattr(cloud,'keys',lambda:SimpleNamespace(get_signing_key_from_jwt=lambda _:SimpleNamespace(key=private.public_key())))
    claims={'sub':'user-a','aud':'test','iss':'https://cloud.google.com/iap','iat':int(time.time()),'exp':int(time.time())+60,**change}
    token=jwt.encode(claims,private,algorithm='ES256')
    if change:
        with pytest.raises((ValueError,jwt.PyJWTError)): cloud.verify_iap(token,'test')
    else:
        assert cloud.verify_iap(token,'test')=='user-a'
        other=ec.generate_private_key(ec.SECP256R1())
        with pytest.raises(jwt.PyJWTError): cloud.verify_iap(jwt.encode(claims,other,algorithm='ES256'),'test')
