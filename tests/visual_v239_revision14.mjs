import {chromium} from 'playwright';
import {startServer} from './static-server.mjs';
import {mkdirSync} from 'node:fs';
import assert from 'node:assert/strict';
const dir=process.env.OUT||'/tmp/vigia14';mkdirSync(dir,{recursive:true});
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/';
const b=await chromium.launch({executablePath:process.env.CHROME});
const antes=process.env.ANTES==='1';
try{
for(const route of ['url','email','sms']){
const p=await b.newPage({serviceWorkers:'block'});p.setDefaultTimeout(5000);
const ext=[],err=[];p.on('pageerror',e=>err.push(e.message));
await p.route(u=>!u.href.startsWith(base),r=>{ext.push(r.request().url());return r.abort()});
await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')});
await p.goto(base+'#'+route);
const root=p.locator('#'+route+'-results'),url='http://paypa1-secure.example.top/login/verify?account=1';
const set=(key,v)=>p.evaluate(([key,v])=>document.querySelector('.mode-switch-btn[data-'+key+'="'+v+'"]').click(),[key,v]);
for(const [width,theme,mode] of [[1440,'claro','basico'],[1440,'claro','avanzado'],[390,'claro','basico'],[390,'oscuro','avanzado'],[320,'oscuro','basico'],[768,'claro','avanzado'],[1024,'oscuro','basico'],[1920,'claro','avanzado']]){
 await p.setViewportSize({width,height:900});await set('mode',mode);await set('theme',theme);
 if(route==='url'){await p.fill('#url-input',url);await p.click('#url-analyze-btn')}
 if(route==='email'){await p.locator('#eml-text').evaluate(t=>{if(t.closest('details'))t.closest('details').open=true});await p.fill('#eml-text','From: Banco <aviso@example.org>\nTo: Bea <bea@example.org>\nSubject: URGENTE Cuenta bloqueada\n\nVerifica tu cuenta ahora '+url);await p.click('#eml-analyze-btn')}
 if(route==='sms'){await p.evaluate(url=>{document.getElementById('sms-text').value='Tu cuenta ha sido bloqueada. Verifica ahora en '+url;document.getElementById('sms-analyze-btn').click()},url)}
 await root.locator('.vg-grid').first().waitFor();await p.evaluate(()=>document.fonts.ready);
 const tag=[route,width,theme,mode].join('-');
 const info=await root.evaluate(r=>[r.offsetHeight,document.documentElement.scrollWidth-innerWidth,r.querySelectorAll('button:enabled').length,[...r.querySelectorAll('button')].filter(n=>n.getClientRects().length).length]);
 console.log(tag,...info);
 if([1440,390,320].includes(width))await root.screenshot({path:dir+'/'+tag+'.png',animations:'disabled'});
 if(!antes){
 assert(info[1]<=0,tag);
 if(route==='email'){
   const scope=await root.locator('.vg-scope').first().textContent();
   assert.match(scope,/Completada · local · Enlaces y adjuntos/);
   assert.equal(await root.locator('.email-auth-btn:visible').count(),0);
   assert.equal(await root.locator('.vg-auth-alerta').count(),0);
 }
 assert.equal(await root.locator('.ir-open-from-result:visible').count(),1);
 if(mode==='basico'){
   const share=root.locator('.vg-compartir:visible');
   await share.press('Enter');const dialog=p.locator('dialog.vg-vista');
   await dialog.waitFor();
   assert.doesNotMatch(await dialog.innerText(),/paypa1-secure|account=1|aviso@example/i);
   if(route==='email')assert.match(await dialog.innerText(),/Completada · local · Enlaces y adjuntos/);
   await p.keyboard.press('Escape');await dialog.waitFor({state:'hidden'});
   await p.waitForFunction(()=>document.activeElement?.classList.contains('vg-compartir'));
 }
 if(route!=='sms'){
 const target=root.locator('.vg-opciones:visible > summary').first();
 await target.press('Enter');assert(await target.evaluate(n=>n.parentElement.open));await target.press('Space');assert(await target.evaluate(n=>!n.parentElement.open));
 }
 }
}
if(!antes&&route==='email'){
 for(const [res,aviso] of [['fail',1],['pass',0]]){
  await p.locator('#eml-text').evaluate(t=>{if(t.closest('details'))t.closest('details').open=true});
  await p.fill('#eml-text','Authentication-Results: mx.example.org; spf='+res+'; dmarc='+res+'\nFrom: Banco <aviso@example.org>\nSubject: Prueba\n\nHola '+url);await p.click('#eml-analyze-btn');await root.locator('.vg-grid').first().waitFor();
  const a=root.locator('.vg-auth-alerta:visible');assert.equal(await a.count(),aviso,'aviso '+res);
  if(aviso)assert.match(await a.textContent(),/SPF: fail · DMARC: fail.*no lo ha verificado/i);
 }
}
if(!antes){await root.locator('.ir-open-from-result:visible').press('Enter');await p.locator('#panel-incidente.active').waitFor();}
assert.deepEqual(ext,[]);assert.deepEqual(err,[]);await p.close();
}
console.log('PASS');
}finally{await b.close();srv.close()}
