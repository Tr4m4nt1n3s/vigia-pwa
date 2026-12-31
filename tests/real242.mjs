// Historial v242 y brújula: datos ficticios, capturas y comprobaciones básicas.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import fs from 'node:fs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||'/tmp/v242'
fs.mkdirSync(out,{recursive:true})
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let fallos=0;const ok=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)fallos++}
try{
for(const mode of ['basico','avanzado'])for(const w of [390,320,768,1440]){
const p=await b.newPage({viewport:{width:w,height:850},serviceWorkers:'block'});p.setDefaultTimeout(5000)
 await p.addInitScript(()=>{const t=Date.now();localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1');localStorage.setItem('vigia_history',JSON.stringify([{kind:'url',subject:'tienda.example',score:40,ts:t,tags:{domain:'tienda.example'}},{kind:'archivo',subject:'horarios.pdf',score:0,ts:t-864e5,enlaces:{domains:['qr.example'],level:'bajo',score:0}}]))})
await p.addInitScript(m=>localStorage.vigia_result_mode=m,mode)
await p.goto(base+'#inicio');await p.locator('.home-shortcut[data-tab=historial]').click();await p.locator('#panel-historial').waitFor()
await p.waitForTimeout(500)
console.log(mode,w,'inicial',await p.locator('#panel-historial [role=tab][aria-selected=true]').innerText())
await p.click('#historial-tab-anteriores')
for(const tema of ['light','dark']){
if(tema==='dark'){await p.click('#theme-toggle-btn');await p.waitForTimeout(480)}
const hero=p.locator('#panel-historial .vg-hero')
console.log(mode,w,tema, await p.evaluate(()=>{let a=document.querySelector('#panel-historial .vg-hero'),i=document.querySelector('#history-search'),r=document.querySelector('#history-list .history-item');return [document.body.classList.contains('theme-dark'),getComputedStyle(a).backgroundImage,i.clientWidth,Math.round(r.getBoundingClientRect().top),document.documentElement.scrollWidth]}))
await p.screenshot({path:out+'/hist'+mode+w+tema+'.png',fullPage:true})
await p.goto(base+'#analizar');await p.waitForTimeout(400)
await p.locator('#panel-analizar .vg-hero').screenshot({path:out+'/bru'+mode+w+tema+'.png'})
await p.goto(base+'#historial');await p.click('#historial-tab-anteriores')
}
await p.close()
}
}finally{await b.close();srv.close()}
