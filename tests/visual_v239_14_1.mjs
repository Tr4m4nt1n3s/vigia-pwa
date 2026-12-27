import {chromium} from 'playwright';
import {startServer} from './static-server.mjs';
import {mkdirSync} from 'node:fs';
import assert from 'node:assert/strict';
const dir=process.env.OUT||'/tmp/vigia14';mkdirSync(dir,{recursive:true});
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/';
const b=await chromium.launch({executablePath:process.env.CHROME});
const antes=process.env.ANTES==='1';
try{
 const p=await b.newPage({viewport:{width:320,height:900},serviceWorkers:'block'});p.setDefaultTimeout(10000);
 const errors=[],external=[];
 p.on('pageerror',e=>errors.push(e.message));
 await p.route(u=>!u.href.startsWith(base),r=>{external.push(r.request().url());return r.abort()});
 await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')});
 const set=(k,v)=>p.evaluate(([k,v])=>document.querySelector('.mode-switch-btn[data-'+k+'="'+v+'"]').click(),[k,v]);
 const url='http://banco-seguro.example.top/login';
 await p.goto(base+'#email');await set('textsize','xgrande');
 for(const theme of ['claro','oscuro']){
 await set('theme',theme);await set('mode','basico');
 await p.locator('#eml-text').evaluate(t=>{if(t.closest('details'))t.closest('details').open=true});
 await p.fill('#eml-text','Authentication-Results: mx.example.org; spf=fail; dmarc=fail\nFrom: Banco <aviso@example.org>\nSubject: URGENTE Cuenta bloqueada\n\nVerifica tu cuenta ahora '+url);
 await p.click('#eml-analyze-btn');
 const root=p.locator('#email-results'),alert=root.locator('.vg-auth-alerta'),danger=root.locator('.vg-aviso.es-peligro').first();
 await alert.waitFor();await danger.hover();
 const color=await danger.evaluate(e=>{const s=document.createElement('span');s.style.color='var(--danger)';e.append(s);const v=getComputedStyle(s).color;s.remove();return [getComputedStyle(e).color,v]});
 console.log(theme,color);if(!antes)assert.equal(color[0],color[1]);
 await danger.screenshot({path:dir+'/aviso-'+theme+'.png',animations:'disabled'});
 await alert.screenshot({path:dir+'/correo-'+theme+'.png'});
 if(!antes)assert.doesNotMatch(await alert.innerText(),/SPF|DMARC/);
 await set('mode','avanzado');assert.match(await alert.innerText(),/SPF: fail/);
 await root.locator('.vg-correo>summary').press('Enter');
 const row=root.locator('[data-auth-layers] .hdr-row').first();
 const width=await row.locator('.hdr-val').evaluate(e=>e.clientWidth);
 console.log('ancho',width);
 if(!antes)assert(width>190);
 await row.screenshot({path:dir+'/tabla-'+theme+'.png'});
 assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 }
 await p.goto(base+'#archivos/qr');await set('mode','basico');await set('theme','claro');await set('textsize','normal');
 for (const value of [url,'Texto de ejemplo']){
 await p.evaluate(v=>{document.querySelector('#archivos-results').innerHTML=renderQrOutcome(v,'Prueba')},value);
 const card=p.locator('#archivos-results>.card').first();const advice=card.locator('.vg-accion').first();await advice.waitFor();
 const txt=await advice.innerText();console.log(txt);
 if(!antes){assert.doesNotMatch(txt,/archivo|macros|antivirus/i);assert.match(txt,value===url?/enlace/i:/QR/)}
 if(value===url)await card.locator('.verdict').first().screenshot({path:dir+'/qr.png'});
 }
 for(const [v,re] of [['SMSTO:25555:ALTA premium, envia tu codigo ya',/No aceptes/],['Texto de ejemplo',/Revisa qué propone/]]){
  const t=await p.evaluate(v=>{const h=document.querySelector('#archivos-results');h.innerHTML=renderQrOutcome(v,'Prueba');return h.querySelector('.result-summary-box > :first-child').textContent},v);if(!antes)assert.match(t,re);
 }
 for(const u of ['http://paypa1-secure.example.top','http://paypa1-secure.example.top/login/verify?account=1']){
  const f=await p.evaluate(u=>analyzeSingleUrl(u).findings.find(x=>x.id==='url.no_brand_impersonation'),u);
  if(!antes){assert.equal(f.title,'Vigía no detectó una imitación en las comprobaciones realizadas');assert.match(f.desc,/no confirma la identidad/);assert.doesNotMatch(f.title+f.desc,/No imita/);}
 }
 await p.goto(base+'#sms/text');await p.evaluate(()=>{document.querySelector('#phone-input').value='+34910000000';document.querySelector('#phone-analyze-btn').click()});
 const help=p.locator('#sms-results .ir-open-from-result').first();await help.waitFor({state:'attached'});console.log(await help.textContent());if(!antes)assert.match(await help.textContent(),/respondí/);
 assert.deepEqual(errors,[]);assert.deepEqual(external,[]);console.log('PASS');
}finally{await b.close();srv.close()}
