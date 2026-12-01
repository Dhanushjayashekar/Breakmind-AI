"""Local-only resilience lab. No arbitrary network targets or executable input."""
import os, sqlite3, secrets, hmac, json, time, logging
from urllib.parse import urlsplit
from starlette.concurrency import run_in_threadpool
from cloud import verify_iap
from pathlib import Path
from contextlib import contextmanager
from typing import Literal
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict
from starlette.middleware.trustedhost import TrustedHostMiddleware

ROOT=Path(__file__).parent
DB=Path(os.getenv('BREAKMIND_DB',str(ROOT/'data'/'lab.db')))
TOKEN=os.getenv('BREAKMIND_TOKEN') or secrets.token_urlsafe(32)
if len(TOKEN)<32 or not TOKEN.isascii() or not TOKEN.isprintable() or any(ch.isspace() for ch in TOKEN):
    raise RuntimeError('BREAKMIND_TOKEN must be at least 32 printable non-space ASCII characters; use secrets.token_urlsafe(32)')
ORIGIN=os.getenv('BREAKMIND_ORIGIN','http://127.0.0.1:8000')
CLOUD=os.getenv('BREAKMIND_MODE','local')=='cloud'
DSN=os.getenv('DATABASE_URL','')
AUDIENCE=os.getenv('IAP_AUDIENCE','')
if os.getenv('K_SERVICE') and not CLOUD: raise RuntimeError('Cloud Run requires cloud mode')
if CLOUD and (not DSN or not AUDIENCE or urlsplit(ORIGIN).scheme!='https' or not urlsplit(ORIGIN).hostname):
    raise RuntimeError('Cloud mode requires DATABASE_URL, IAP_AUDIENCE and HTTPS origin')
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
app.add_middleware(TrustedHostMiddleware,allowed_hosts=[urlsplit(ORIGIN).hostname] if CLOUD else ['127.0.0.1','localhost'])
SCENARIOS={'duplicate':'Duplicate payment','disconnect':'Interrupted checkout','race':'Inventory race','gateway':'Gateway outage','latency':'Delayed response'}
@contextmanager
def db():
    if CLOUD:
        import psycopg
        from psycopg.rows import dict_row
        with psycopg.connect(DSN,connect_timeout=5,row_factory=dict_row) as c:
            yield c
        return
    DB.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    # Restrict new database files before SQLite opens them.
    fd=os.open(DB,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try: os.fchmod(fd,0o600)
    finally: os.close(fd)
    c=sqlite3.connect(DB,timeout=5); c.row_factory=sqlite3.Row
    try:
        c.execute('PRAGMA foreign_keys=ON')
        c.execute('CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, created INTEGER, scenario TEXT, mode TEXT, result TEXT, evidence TEXT)')
        yield c; c.commit()
    finally: c.close()

@app.middleware('http')
async def guard(req:Request,call_next):
    if req.url.path.startswith('/api/') or req.url.path=='/api':
        if CLOUD:
            try:
                req.state.owner=await run_in_threadpool(verify_iap,req.headers.get('x-goog-iap-jwt-assertion',''),AUDIENCE)
            except Exception:
                return JSONResponse({'error':'Unauthorized'},401)
        elif not hmac.compare_digest(req.headers.get('authorization','').encode(),('Bearer '+TOKEN).encode()):
            return JSONResponse({'error':'Unauthorized'},401)
        if req.method!='GET':
            if req.headers.get('origin')!=ORIGIN: return JSONResponse({'error':'Origin rejected'},403)
            if req.headers.get('content-type','').split(';')[0]!='application/json': return JSONResponse({'error':'JSON required'},415)
            body=bytearray()
            async for chunk in req.stream():
                if len(body)+len(chunk)>2048: return JSONResponse({'error':'Body too large'},413)
                body.extend(chunk)
            req._body=bytes(body)
    return await call_next(req)

@app.middleware('http')
async def security_headers(req:Request,call_next):
    res=await call_next(req)
    for k,v in {'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cache-Control':'no-store','X-Frame-Options':'DENY','Permissions-Policy':'camera=(), microphone=(), geolocation=()'}.items(): res.headers[k]=v
    if CLOUD: res.headers['Strict-Transport-Security']='max-age=31536000'
    return res

class Run(BaseModel):
    model_config=ConfigDict(extra='forbid')
    scenario:Literal['duplicate','disconnect','race','gateway','latency']
    mode:Literal['vulnerable','protected']

# Each experiment uses a fresh isolated database and executes actual SQL mutations.
def experiment(scenario,mode):
    c=sqlite3.connect(':memory:'); c.row_factory=sqlite3.Row
    c.executescript('CREATE TABLE orders(id TEXT PRIMARY KEY, status TEXT); CREATE TABLE payments(id INTEGER PRIMARY KEY, order_id TEXT, cents INTEGER); CREATE TABLE inventory(stock INTEGER); INSERT INTO inventory VALUES(1);')
    events=[]; safe=mode=='protected'
    def event(label): events.append({'step':label,'payments':c.execute('SELECT count(*) FROM payments').fetchone()[0],'orders':c.execute("SELECT count(*) FROM orders WHERE status='confirmed'").fetchone()[0],'stock':c.execute('SELECT stock FROM inventory').fetchone()[0]})
    def pay(key):
        if safe and c.execute('SELECT 1 FROM payments WHERE order_id=?',(key,)).fetchone(): return
        c.execute('INSERT INTO payments(order_id,cents) VALUES(?,149900)',(key,))
    def confirm(key): c.execute("INSERT OR IGNORE INTO orders VALUES(?, 'confirmed')",(key,))
    def purchase(key):
        if safe:
            if not c.execute('UPDATE inventory SET stock=stock-1 WHERE stock>0').rowcount: return
        else: c.execute('UPDATE inventory SET stock=stock-1')
        pay(key); confirm(key)
    event('Initial state')
    if scenario in ('duplicate','latency'):
        pay('a'); confirm('a'); event('First checkout committed'); pay('a'); confirm('a'); event('Retry processed')
    elif scenario=='disconnect':
        pay('a'); event('Connection interrupted after charge')
        if safe: confirm('a')
        event('Recovery attempted')
    elif scenario=='race':
        # Deliberate stale-read interleaving, not a concurrent load benchmark.
        available=c.execute('SELECT stock FROM inventory').fetchone()[0]; event('Two requests observed stock '+str(available)); purchase('a'); purchase('b'); event('Both purchase attempts completed')
    elif scenario=='gateway':
        event('Gateway rejected charge')
        if not safe: confirm('a')
        event('Checkout handled gateway failure')
    checks=[]
    def check(name,actual,expected): checks.append({'rule':name,'actual':actual,'expected':expected,'passed':actual==expected})
    check('Duplicate charges',c.execute('SELECT coalesce(sum(n-1),0) FROM (SELECT count(*) n FROM payments GROUP BY order_id HAVING n>1)').fetchone()[0],0)
    check('Payments without confirmed orders',c.execute("SELECT count(*) FROM payments p LEFT JOIN orders o ON p.order_id=o.id WHERE o.id IS NULL OR o.status!='confirmed'").fetchone()[0],0)
    check('Confirmed orders without payment',c.execute("SELECT count(*) FROM orders o WHERE o.status='confirmed' AND NOT EXISTS(SELECT 1 FROM payments p WHERE p.order_id=o.id)").fetchone()[0],0)
    check('Negative stock units',max(0,-c.execute('SELECT stock FROM inventory').fetchone()[0]),0)
    c.close()
    return {'events':events,'checks':checks,'result':'PASS' if all(x['passed'] for x in checks) else 'FAIL','potential_duplicate_charge_cents':checks[0]['actual']*149900}

@app.get('/healthz')
def health(): return {'status':'ok'}
@app.get('/config')
def config(): return {'cloud':CLOUD}
@app.get('/')
def home(): return FileResponse(ROOT/'static/index.html')
@app.get('/assets/{name}')
def asset(name:Literal['app.js','style.css']): return FileResponse(ROOT/'static'/name)
@app.get('/api/runs')
def runs(req:Request):
    if CLOUD:
        with db() as c: rows=c.execute('SELECT id, created, scenario, mode, result, evidence FROM runs WHERE owner=%s ORDER BY created DESC,id DESC LIMIT 100',(req.state.owner,)).fetchall()
        return [{**r,'evidence':json.loads(r['evidence'])} for r in rows]
    with db() as c: rows=c.execute('SELECT * FROM runs ORDER BY created DESC,rowid DESC LIMIT 100').fetchall()
    return [{**dict(r),'evidence':json.loads(r['evidence'])} for r in rows]
@app.post('/api/runs',status_code=201)
def run(data:Run,req:Request):
    rid=secrets.token_hex(12); created=int(time.time())
    with db() as c:
        if CLOUD:
            owner=req.state.owner
            # Transaction lock serializes per-user rate checks across instances.
            c.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(owner,))
            if c.execute('SELECT count(*) AS n FROM runs WHERE owner=%s AND created>%s',(owner,created-60)).fetchone()['n']>=20: raise HTTPException(429,'Experiment limit reached')
            evidence=experiment(data.scenario,data.mode)
            c.execute('INSERT INTO runs(id,owner,created,scenario,mode,result,evidence) VALUES(%s,%s,%s,%s,%s,%s,%s)',(rid,owner,created,data.scenario,data.mode,evidence['result'],json.dumps(evidence)))
            logging.getLogger('uvicorn.error').info('experiment recorded id=%s result=%s',rid,evidence['result'])
            return {'id':rid,'created':created,'scenario':data.scenario,'mode':data.mode,'result':evidence['result'],'evidence':evidence}
        c.execute('BEGIN IMMEDIATE')
        if c.execute('SELECT count(*) FROM runs WHERE created>?',(created-60,)).fetchone()[0]>=20: raise HTTPException(429,'Experiment limit reached')
        evidence=experiment(data.scenario,data.mode)
        c.execute('INSERT INTO runs VALUES(?,?,?,?,?,?)',(rid,created,data.scenario,data.mode,evidence['result'],json.dumps(evidence)))
    return {'id':rid,'created':created,'scenario':data.scenario,'mode':data.mode,'result':evidence['result'],'evidence':evidence}

if __name__=='__main__':
    import uvicorn
    if CLOUD: raise RuntimeError('Use container entrypoint for cloud mode')
    print('Local dashboard: '+ORIGIN+'\nSession token: '+TOKEN,flush=True)
    uvicorn.run(app,host='127.0.0.1',port=8000,access_log=False,proxy_headers=False,limit_concurrency=32,timeout_keep_alive=5)
