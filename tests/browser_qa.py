"""Run real Chromium QA on a fresh local instance; screenshots contain synthetic data only."""
import os, sys, tempfile, subprocess, time, secrets, socket
from pathlib import Path
import httpx
from playwright.sync_api import sync_playwright, expect
ROOT=Path(__file__).resolve().parents[1]

def main():
    output=ROOT/'qa-artifacts'; output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
        origin=f'http://127.0.0.1:{port}'; token=secrets.token_urlsafe(32)
        env={**os.environ,'BREAKMIND_DB':str(Path(tmp)/'lab.db'),'BREAKMIND_TOKEN':token,'BREAKMIND_ORIGIN':origin}
        proc=subprocess.Popen([sys.executable,'-m','uvicorn','app:app','--host','127.0.0.1','--port',str(port),'--no-proxy-headers'],cwd=ROOT,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(60):
                try:
                    if httpx.get(origin,timeout=.3,trust_env=False).status_code==200: break
                except httpx.TransportError: time.sleep(.1)
            else: raise RuntimeError('Server not ready')
            with sync_playwright() as w:
                launch={}
                if os.getenv('BREAKMIND_CHROMIUM'): launch['executable_path']=os.environ['BREAKMIND_CHROMIUM']
                browser=w.chromium.launch(**launch)
                errors=[]
                page=browser.new_page(viewport={'width':1440,'height':1000})
                page.on('pageerror',lambda error:errors.append(str(error)))
                page.goto(origin)
                expect(page.locator('#workspace')).to_be_hidden()
                page.locator('#token').fill('wrong-token'); page.get_by_role('button',name='Connect').click()
                expect(page.locator('#message')).to_contain_text('401')
                page.locator('#token').fill(token); page.get_by_role('button',name='Connect').click()
                expect(page.locator('#workspace')).to_be_visible()
                expect(page.locator('#token')).to_have_value('')
                assert page.evaluate('localStorage.length === 0 && sessionStorage.length === 0')
                for scenario in ['duplicate','disconnect','race','gateway','latency']:
                    for mode,result in [('vulnerable','FAIL'),('protected','PASS')]:
                        page.locator('#scenario').select_option(scenario); page.locator('#mode').select_option(mode)
                        with page.expect_response(lambda r:r.url.endswith('/api/runs') and r.request.method=='POST') as posted:
                            page.get_by_role('button',name='Run experiment').click()
                        assert posted.value.status==201
                        expect(page.locator('#summary')).to_contain_text(f'{mode} / {result}')
                        expect(page.locator('#execute')).to_be_enabled()
                        expect(page.locator('#checks .entry')).to_have_count(4)
                        if scenario=='duplicate': page.screenshot(path=output/f'duplicate-{mode}.png',full_page=True)
                expect(page.locator('#total')).to_have_text('10'); expect(page.locator('#passed')).to_have_text('5');expect(page.locator('#failed')).to_have_text('5')
                page.locator('#history button').last.click(); expect(page.locator('#summary')).to_contain_text('vulnerable / FAIL')
                page.screenshot(path=output/'desktop-dashboard.png',full_page=True)
                page.reload(); expect(page.locator('#workspace')).to_be_hidden();page.locator('#token').fill(token);page.get_by_role('button',name='Connect').click();expect(page.locator('#total')).to_have_text('10')
                for width in (375,390,768):
                    page.set_viewport_size({'width':width,'height':812})
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'),f'Page overflow at {width}px'
                    expect(page.locator('#execute')).to_be_visible()
                page.set_viewport_size({'width':375,'height':812}); page.locator('#history button').first.click();page.screenshot(path=output/'mobile-dashboard.png',full_page=True)
                assert not errors,errors
                browser.close()
            print('PASS: login, 10 experiment runs, metrics, history, persistence, responsive layout, and browser errors.')
        finally:
            proc.terminate();proc.wait(timeout=10)
if __name__=='__main__':main()
