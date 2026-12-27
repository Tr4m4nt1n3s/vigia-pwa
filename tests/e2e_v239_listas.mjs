import {chromium} from 'playwright';
import {startServer} from './static-server.mjs';
import assert from 'node:assert/strict';
import path from 'node:path';
const srv=await startServer(path.resolve(process.argv[2]||'.')),base='http://127.0.0.1:'+srv.address().port+'/';
let browser;
try{
 browser=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{});
 for(const width of [390,1440]){
  const p=await browser.newPage({viewport:{width,height:900},serviceWorkers:'block'});
  const errores=[],requests=[];
  p.setDefaultTimeout(5000);
  p.on('pageerror',e=>errores.push(e.message));
  await p.route(u=>!u.href.startsWith(base),r=>{requests.push(r.request().url());return r.abort()});
  await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')});
  await p.goto(base);
  const sms='Consulta https://example.org o http://banco-seguro.example.top/login o https://example.com';
  await p.evaluate(s=>{document.querySelector('.symptom-card[data-route="sms"]').click();document.getElementById('sms-text').value=s;document.getElementById('sms-analyze-btn').click()},sms);
  const root=p.locator('#sms-results');
  await root.locator('.vg-grid').first().waitFor();
  assert.deepEqual((await root.locator('.vg-consulta p').allTextContents()).map(t=>t.split(':')[0]),['Enlace 1 de 3','Enlace 2 de 3','Enlace 3 de 3']);
  assert.match(await root.locator('.vg-aviso').textContent(),/^Enlace 2 de 3/);
  assert.deepEqual(await root.locator('mark').allTextContents(),['http://banco-seguro.example.top/login']);
  const detalle=root.getByText('Ver las señales en el SMS',{exact:true});
  await detalle.press('Enter');
  assert(await root.locator('mark').isVisible());
  assert.equal(await root.locator('.analyzed-subject-value').first().textContent(),sms);
  await root.evaluate(r=>r.querySelectorAll('details').forEach(d=>d.open=true));
  assert.equal(await root.locator('.export-json-btn:visible,.export-pdf-btn:visible').count(),0);
  console.log('PASS',width,'3 enlaces, aviso y marca en el segundo, original y exportaciones');
  await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="avanzado"]').click());
  for(const n of [0,3,8,9,24]){
   await p.evaluate(n=>{
    document.getElementById('prueba-lista')?.remove();
    const card=document.createElement('div');card.className='card';card.id='prueba-lista';
    card.innerHTML='<div class="verdict hz"></div><ul class="factors-list">'+Array.from({length:n},(_,i)=>'<li data-basis="Local"><span class="f-title-text">Señal '+(i+1)+'</span><span class="f-desc">Prueba</span></li>').join('')+'</ul>';
    document.getElementById('sms-results').append(card);
   },n);
   const card=root.locator('#prueba-lista'), d=card.locator('.vg-fold').first();
   await d.waitFor(); if(!await d.evaluate(e=>e.open))await d.locator('summary').click();
   const filas=card.locator(width>=1024?'.vg-tabla tbody tr:visible':'.factors-list > li:visible');
   const mas=card.locator('.vg-mas');
   assert.equal(await filas.count(),Math.min(n,8));
   assert.equal(await mas.count(),Number(n>8));
   if(n>8){
    await mas.press('Enter');
    await p.waitForFunction(()=>document.activeElement?.textContent.startsWith('Señal 9'));
    assert.equal(await filas.count(),n);
    assert(await filas.nth(8).evaluate(e=>e.contains(document.activeElement)));
   }
   console.log('PASS',width,'lista sintética',n);
  }
  assert.deepEqual(errores,[]);assert.deepEqual(requests,[]);await p.close();
 }
}finally{await browser?.close();srv.close()}
