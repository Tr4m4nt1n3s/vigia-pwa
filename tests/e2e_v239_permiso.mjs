import {chromium} from 'playwright';
import {startServer} from './static-server.mjs';
import assert from 'node:assert/strict';
import path from 'node:path';
const srv=await startServer(path.resolve(process.argv[2]||'.'));
const base='http://127.0.0.1:'+srv.address().port+'/';
let browser;
try {
  browser=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{});
  for(const width of [390,1440]) for(const aceptar of [false,true]){
    const p=await browser.newPage({viewport:{width,height:900},serviceWorkers:'block'});
    try {
      p.setDefaultTimeout(5000);
      const requests=[],errors=[];
      p.on('pageerror',e=>errors.push(e.message));
      await p.route(u=>!u.href.startsWith(base),route=>{
        const req=route.request(),u=new URL(req.url());
        requests.push({host:u.hostname,op:'op' in req.headers()});
        if(u.hostname!=='cloudflare-dns.com')return route.abort();
        const Answer=u.searchParams.get('type')==='A'?[{type:1,data:'93.184.216.34'}]:[];
        return route.fulfill({contentType:'application/dns-json',headers:{'access-control-allow-origin':'*'},body:JSON.stringify({Status:0,Answer})});
      });
      await p.addInitScript(()=>{localStorage.setItem("vigia_onboarding_done","1");localStorage.setItem("vigia_onboarding_seen","1")});
      await p.goto(base);
      await p.evaluate(()=>{
        document.querySelector('.symptom-card[data-route="sms"]').click();
        document.getElementById('sms-text').value='Aviso de prueba http://banco-seguro.example.top/login';
        document.getElementById('sms-analyze-btn').click();
      });
      const root=p.locator('#sms-results'), status=root.locator('.vg-consulta p'),btn=root.locator('.url-intel-btn');
      await status.waitFor({state:'attached'});
      await btn.evaluate(t=>{
        document.querySelector('.mode-switch-btn[data-mode="avanzado"]').click();
        for(let d=t.closest('details');d;d=d.parentElement.closest('details'))d.open=true;
      });
      await btn.click();
      const permiso=p.getByText('Permitir solo esta consulta',{exact:true});
      await permiso.waitFor();
      assert.equal(requests.length,0);
      if(aceptar)await permiso.click();else await p.keyboard.press('Escape');
      await p.locator('#sms-results .url-intel-btn:not([aria-busy])').first().waitFor({state:'attached'});
      assert.equal(await permiso.isVisible(),false);
      const resumen=await status.textContent();
      if(aceptar){
        assert(requests.some(r=>r.host==='cloudflare-dns.com'));
        assert(requests.some(r=>r.host==='rdap.org'));
        assert(requests.every(r=>!r.op));
        assert.match(resumen,/1 de 3 .*RDAP.*Organización de la IP/);
        const cob=await p.evaluate(()=>{const u=document.querySelector('#sms-results .url-intel-btn').dataset.reportUid;const c=assessFindings(reportStore[u].findings,'url').coverage.checks;return Object.fromEntries(c.map(x=>[x.id,x.state]));});
        assert.equal(cob['url.ipgeo'],'failed'); assert.equal(cob['url.dns'],'completed');
        await p.setViewportSize({width:p.viewportSize().width<1024?1440:390,height:900});
        await p.locator('#sms-results '+(await p.evaluate(()=>innerWidth>=1024)?'.vg-side':'.vg-main')+' .vg-consultas').first().waitFor({state:'attached'});
        const n=requests.length;
        await root.getByRole('button',{name:'Ver detalles',exact:true}).click();
        const det=root.locator('.vg-resp');
        assert(await det.locator('summary').evaluate(e=>e===document.activeElement));
        assert.match(await det.innerText(),/Sin respuesta/);
        await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="basico"]').click());
        await root.locator('.vg-compartir').click();
        if(process.env.OUT) await p.screenshot({path:path.join(process.env.OUT,"permiso-"+p.viewportSize().width+".png")});
        const preview=await p.locator('.vg-vista p').first().textContent();
        assert(preview.includes(resumen));
        assert.doesNotMatch(preview,/example\.top|93\.184\.216\.34/);
        assert.equal(requests.length,n);
      }else{
        assert.equal(requests.length,0);
        assert.match(resumen,/sin consultas externas/);
      }
      assert.deepEqual(errors,[]);
      console.log('PASS',width,aceptar?'un permiso':'cancelar',requests.length,'peticiones interceptadas',resumen);
    }finally{await p.close()}
  }
}finally{await browser?.close();srv.close()}
