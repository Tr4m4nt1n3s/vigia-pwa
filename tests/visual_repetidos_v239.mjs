import {chromium} from 'playwright';
import {startServer} from './static-server.mjs';
import assert from 'node:assert/strict';
import path from 'node:path';
const srv=await startServer(path.resolve(process.argv[2]||'.')),base='http://127.0.0.1:'+srv.address().port+'/';
let browser;
try{
 browser=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{});
 for(const width of [320,1440]){
  const p=await browser.newPage({viewport:{width,height:900},serviceWorkers:'block'});
  const errores=[],requests=[];
  p.setDefaultTimeout(5000);
  p.on('pageerror',e=>errores.push(e.message));
  await p.route(u=>!u.href.startsWith(base),r=>{requests.push(r.request().url());return r.abort()});
  await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')});
  await p.goto(base);
  const sms='Consulta https://example.org o http://banco-seguro.example.top/login o http://banco-seguro.example.top/login';
  await p.evaluate(s=>{document.body.classList.add("text-xlarge");document.querySelector('.symptom-card[data-route="sms"]').click();document.getElementById('sms-text').value=s;document.getElementById('sms-analyze-btn').click()},sms);
  const root=p.locator('#sms-results');
  await root.locator('.vg-grid').first().waitFor();

  for(const mode of ['basico','avanzado']){
    await p.evaluate(m=>document.querySelector('.mode-switch-btn[data-mode="'+m+'"]').click(),mode);
    await root.evaluate(r=>r.querySelectorAll('details').forEach(d=>d.open=true));
    await p.evaluate(()=>document.fonts.ready);
    console.log(width,mode,await root.evaluate(r=>({numeros:[...r.querySelectorAll('.vg-consulta p')].map(p=>p.textContent.split(':')[0]),alertas:[...r.querySelectorAll('.vg-aviso')].map(p=>p.textContent),marcas:r.querySelectorAll('mark').length,ancho:document.documentElement.scrollWidth,ventana:innerWidth})));
    await p.screenshot({path:process.env.OUT+'/repetido-'+width+'-'+mode+'.png',fullPage:true});
  }
  assert.deepEqual(errores,[]);assert.deepEqual(requests,[]);await p.close();
 }
}finally{await browser?.close();srv.close()}
