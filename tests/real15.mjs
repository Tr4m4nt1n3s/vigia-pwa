import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {execFileSync} from 'node:child_process'
import fs from 'node:fs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||(await import('node:fs')).mkdtempSync((await import('node:os')).tmpdir()+'/vg-')
fs.mkdirSync(out,{recursive:true})
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
try{for(const mode of ['avanzado','basico']){
const p=await b.newPage({viewport:{width:390,height:900},serviceWorkers:'block'});p.setDefaultTimeout(5000)
await p.route(/^https?:/,r=>r.request().url().startsWith(base)?r.continue():r.abort())
await p.addInitScript(m=>{if(!localStorage.vigia_onboarding_done)Object.assign(localStorage,{vigia_private_mode:'0',vigia_color_theme:'oscuro',vigia_result_mode:m,vigia_onboarding_done:'1',vigia_onboarding_seen:'1'});Object.defineProperty(navigator,'share',{value:async({text})=>window.received=text})},mode)
await p.goto(base+'#archivos/doc')
await p.setInputFiles('#doc-file','tests/cruce/muestras/doble13.xlsx')
await p.click('#doc-analyze-btn')
const v=p.locator('#archivos-results .verdict.hz:not(.hz-mini):visible').first()
await p.locator('#archivos-results .vg-avisos').first().waitFor()
await p.evaluate(()=>document.fonts.ready)
await p.waitForTimeout(1000)
const saved=await p.evaluate(()=>JSON.parse(localStorage.vigia_history))
if(saved.length!==1||saved[0].enlaces.domains[1]!=='example.org')throw Error('Datos de partida inesperados')
for(const scenario of ['segundo','desactivado','antiguo','sin-historial','parcial','privado-previo']){
await p.evaluate(({saved,scenario})=>{
 localStorage.vigia_history=JSON.stringify(scenario==='sin-historial'?[]:saved)
 if(scenario==='antiguo'){delete saved[0].enlaces;saved[0].tags.domain='example.org';localStorage.vigia_history=JSON.stringify(saved)}
 localStorage.vigia_cross_correlation=scenario==='desactivado'?'0':'1'
 localStorage.vigia_private_mode=['sin-historial','privado-previo'].includes(scenario)?'1':'0'
},{saved,scenario})
await p.goto(base+'#url');await p.reload()
await p.fill('#url-input','https://'+(scenario==='parcial'?'otro.':'')+'example.org/prueba')
await p.click('#url-analyze-btn')
await p.locator('#url-results .verdict').first().waitFor()
await p.waitForTimeout(300)
const r=await p.evaluate(()=>{const h=JSON.parse(localStorage.vigia_history),t=document.querySelector('#url-results').textContent;return {n:h.length,coincide:t.includes('doble13.xlsx'),resumen:computeIntel(h).crossModuleDomainMatches.length,kind:h.map(x=>x.kind)}})
console.log(mode,scenario,r)
if(scenario!=='privado-previo'&&(r.coincide!==['segundo','antiguo'].includes(scenario)||r.n!==(scenario==='sin-historial'?0:2)))process.exitCode=1
if(scenario==='privado-previo'&&(r.n!==1||r.coincide!==false))process.exitCode=1
}
await p.close()
}}finally{await b.close();srv.close()}
