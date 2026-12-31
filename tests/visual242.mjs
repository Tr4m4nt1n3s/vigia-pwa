// Historial v242 y brújula: datos ficticios, capturas y comprobaciones básicas.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import fs from 'node:fs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||'/tmp/v242'
fs.mkdirSync(out,{recursive:true})
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let fallos=0;const ok=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)fallos++}
try{for(const w of [320,390,768,1440])for(const tema of ['light','dark']){
 const p=await b.newPage({viewport:{width:w,height:900},colorScheme:tema,serviceWorkers:'block'});const err=[];p.on('pageerror',e=>err.push(e.message));p.setDefaultTimeout(8000)
 await p.addInitScript(()=>{const t=Date.now();localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1');localStorage.setItem('vigia_history',JSON.stringify([{kind:'url',subject:'tienda.example',score:40,ts:t,tags:{domain:'tienda.example'}},{kind:'archivo',subject:'horarios.pdf',score:0,ts:t-864e5,enlaces:{domains:['qr.example'],level:'bajo',score:0}}]))})
 await p.goto(base+'#historial');await p.locator('[data-tab="historial"][data-submode="anteriores"]').first().evaluate(e=>e.click()).catch(()=>{})
 await p.evaluate(()=>{const x=document.getElementById('historial-tab-anteriores');x&&x.click()})
 const n=()=>p.locator('#history-list .history-item').count(),antes=await p.evaluate(()=>localStorage.vigia_history)
 ok(w+tema+' filas',await n()===2)
 await p.fill('#history-search','qr.example');ok(w+tema+' dominio de documento',await n()===1)
 await p.click('#history-reset');await p.click('[data-hist-fecha="ayer"]');ok(w+tema+' ayer',await n()===1)
 await p.click('[data-hist-fecha=""]');await p.locator('#history-list summary').first().click()
 await p.screenshot({path:`${out}/historial-${w}-${tema}.png`,fullPage:true})
 ok(w+tema+' sin escrituras',antes===await p.evaluate(()=>localStorage.vigia_history))
 ok(w+tema+' sin desbordamiento',await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
 await p.goto(base+'#analizar');await p.reload();await p.evaluate(d=>{document.documentElement.classList.toggle('theme-dark',d);document.body.classList.toggle('theme-dark',d);scrollTo(0,0)},tema==='dark');await p.waitForTimeout(600);await p.screenshot({path:`${out}/brujula-${w}-${tema}.png`})
 ok(w+tema+' sin errores',!err.length);await p.close()
}}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
