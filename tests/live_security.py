"""Bounded HTTP security regression against a temporary loopback instance only."""
import os, sys, tempfile, subprocess, time, secrets, socket
from pathlib import Path
import httpx
ROOT=Path(__file__).resolve().parents[1]

def main():
    with tempfile.TemporaryDirectory() as tmp:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
        origin=f'http://127.0.0.1:{port}'; token=secrets.token_urlsafe(32)
        env={**os.environ,'BREAKMIND_DB':str(Path(tmp)/'lab.db'),'BREAKMIND_TOKEN':token,'BREAKMIND_ORIGIN':origin}
        cmd=[sys.executable,'-m','uvicorn','app:app','--host','127.0.0.1','--port',str(port),'--no-proxy-headers','--limit-concurrency','32']
        proc=subprocess.Popen(cmd,cwd=ROOT,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            with httpx.Client(base_url=origin,timeout=3,trust_env=False) as c:
                for _ in range(60):
                    try:
                        if c.get('/').status_code==200: break
                    except httpx.TransportError: time.sleep(.1)
                else: raise RuntimeError('Server not ready')
                auth={'Authorization':'Bearer '+token,'Origin':origin}; payload={'scenario':'duplicate','mode':'protected'}; count=0
                def verify(name,r,status):
                    nonlocal count
                    assert r.status_code==status,(name,r.status_code,r.text)
                    assert r.headers.get('cache-control')=='no-store',name
                    assert r.headers.get('x-frame-options')=='DENY',name
                    assert "frame-ancestors 'none'" in r.headers.get('content-security-policy',''),name
                    print('PASS',name,status); count+=1
                verify('dashboard',c.get('/'),200)
                verify('missing token',c.get('/api/runs'),401)
                verify('wrong token',c.get('/api/runs',headers={'Authorization':'Bearer wrong'}),401)
                verify('bad host',c.get('/',headers={'Host':'evil.example'}),400)
                verify('cross origin',c.post('/api/runs',headers={**auth,'Origin':'https://evil.example'},json=payload),403)
                verify('missing origin',c.post('/api/runs',headers={'Authorization':'Bearer '+token},json=payload),403)
                verify('wrong media type',c.post('/api/runs',headers=auth,content='{}'),415)
                verify('oversized body',c.post('/api/runs',headers={**auth,'Content-Type':'application/json'},content='x'*2049),413)
                verify('oversized chunked body',c.post('/api/runs',headers={**auth,'Content-Type':'application/json'},content=iter([b'x'*1024,b'x'*1025])),413)
                verify('malformed JSON',c.post('/api/runs',headers={**auth,'Content-Type':'application/json'},content='{'),422)
                for name,value in [('SQL injection',"' OR 1=1 --"),('script injection','<script>alert(1)</script>'),('URL target','http://127.0.0.1:22')]:
                    verify(name,c.post('/api/runs',headers=auth,json={**payload,'scenario':value}),422)
                verify('extra URL field',c.post('/api/runs',headers=auth,json={**payload,'url':'http://127.0.0.1:22'}),422)
                for path in ['/docs','/openapi.json','/.env','/data/lab.db','/assets/%2e%2e%2fapp.py']:
                    verify('private '+path,c.get(path),404)
                r=c.options('/api/runs',headers={'Origin':'https://evil.example','Access-Control-Request-Method':'POST'});verify('CORS preflight',r,401);assert 'access-control-allow-origin' not in r.headers
                assert c.get('/api/runs',headers=auth).json()==[]
                for scenario in ['duplicate','disconnect','race','gateway','latency']:
                    for mode,result in [('vulnerable','FAIL'),('protected','PASS')]:
                        r=c.post('/api/runs',headers=auth,json={'scenario':scenario,'mode':mode}); verify(scenario+' '+mode,r,201);assert r.json()['result']==result
                assert len(c.get('/api/runs',headers=auth).json())==10
                for _ in range(10): assert c.post('/api/runs',headers=auth,json=payload).status_code==201
                verify('rate limit',c.post('/api/runs',headers=auth,json=payload),429)
                assert len(c.get('/api/runs',headers=auth).json())==20
                assert (Path(tmp)/'lab.db').stat().st_mode & 0o777 == 0o600
                print(f'{count} live HTTP checks passed; persistence and permissions verified.')
        finally:
            proc.terminate(); proc.wait(timeout=10)
if __name__=='__main__': main()
