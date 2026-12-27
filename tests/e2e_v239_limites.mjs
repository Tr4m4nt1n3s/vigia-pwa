import {chromium} from 'playwright';
import {startServer} from './static-server.mjs';
import assert from 'node:assert/strict';
import path from 'node:path';
const srv=await startServer(path.resolve(process.argv[2]||'.'));
const base='http://127.0.0.1:'+srv.address().port+'/';
let browser;
try {
  browser=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{});
  for(const width of [390]) for(const caso of ["solo-local","bloqueo","cancelar","sin-red"]){
    const p=await browser.newPage({viewport:{width,height:900},serviceWorkers:'block'});
    try {
      p.setDefaultTimeout(5000);
      const requests=[],errors=[];
      p.on('pageerror',e=>errors.push(e.message));
      let soltar;const espera=new Promise(resolve=>{soltar=resolve});
      await p.route(u=>!u.href.startsWith(base),async route=>{
        const req=route.request(),u=new URL(req.url());
        requests.push({host:u.hostname,op:'op' in req.headers()});
        if(caso==='cancelar')await espera;
        if(caso==='sin-red')return route.abort('internetdisconnected');
        if(u.hostname!=='cloudflare-dns.com')return route.abort();
        const Answer=u.searchParams.get('type')==='A'?[{type:1,data:'93.184.216.34'}]:[];
        return route.fulfill({contentType:'application/dns-json',headers:{'access-control-allow-origin':'*'},body:JSON.stringify({Status:0,Answer})});
      });
      await p.addInitScript(()=>{localStorage.setItem("vigia_onboarding_done","1");localStorage.setItem("vigia_onboarding_seen","1")});
      if(caso==='solo-local')await p.addInitScript(()=>localStorage.setItem('vigia_local_only','1'));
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
      const permiso=p.getByText('Permitir solo esta consulta',{exact:true});
      const fin=()=>p.waitForFunction(()=>!document.querySelector('#sms-results .url-intel-btn').hasAttribute('aria-busy'));
      if(caso==='solo-local'){
        if(await btn.isVisible() && await btn.isEnabled()){await btn.click();await fin()}
        assert.equal(await permiso.isVisible(),false);
        assert.equal(requests.length,0);
      }else if(caso==='bloqueo'){
        await btn.click();
        await p.getByText('Bloquear este servicio',{exact:true}).click();
        await fin();await btn.click();await fin();
        assert.equal(await permiso.isVisible(),false);assert.equal(requests.length,0);
      }else if(caso==='cancelar'){
        await btn.click();
        const inicio=p.waitForRequest(r=>r.url().includes('cloudflare-dns.com'));
        await permiso.click();await inicio;
        await root.getByRole('button',{name:'Cancelar esta consulta'}).click();
        soltar();await fin();
        await p.waitForTimeout(300);
        assert(requests.length>0&&requests.every(r=>r.host==='cloudflare-dns.com'));
        assert.equal(await permiso.isVisible(),false);
        assert.equal(await root.locator('.vg-resp').count(),0);
        assert.match(await status.textContent(),/cancelada tras iniciar/i);
        assert.doesNotMatch(await status.textContent(),/sin consultas externas/i);
        await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="basico"]').click());
        assert(await status.isVisible());
        assert.equal(await root.locator('.vg-sin:visible').count(),0);
        await root.locator('.vg-compartir').click();
        assert.match(await p.locator('.vg-vista').innerText(),/cancelada tras iniciar/i);
      }else{
        await btn.click();await permiso.click();await fin();
        assert(requests.length>0);assert.match(await status.textContent(),/0 de/);
      }
      assert.deepEqual(errors,[]);
      console.log('PASS',caso,requests.length,await status.textContent());
    }finally{await p.close()}
  }
}finally{await browser?.close();srv.close()}
