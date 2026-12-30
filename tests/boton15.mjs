import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {execFileSync} from 'node:child_process'
import fs from 'node:fs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||'prueba-doc'
fs.mkdirSync(out,{recursive:true})
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
try{for(const mode of ['avanzado','basico']){
const p=await b.newPage({viewport:{width:390,height:900},serviceWorkers:'block'});p.setDefaultTimeout(5000)
await p.route(/^https?:/,r=>r.request().url().startsWith(base)?r.continue():r.abort())
await p.addInitScript(m=>{Object.assign(localStorage,{vigia_private_mode:'0',vigia_color_theme:'oscuro',vigia_result_mode:m,vigia_onboarding_done:'1',vigia_onboarding_seen:'1'});Object.defineProperty(navigator,'share',{value:async({text})=>window.received=text})},mode)
await p.goto(base+'#archivos/doc')
await p.setInputFiles('#doc-file','tests/cruce/muestras/caso-1--1.xlsx')
await p.click('#doc-analyze-btn')
const v=p.locator('#archivos-results .verdict.hz:not(.hz-mini):visible').first()
await p.locator('#archivos-results .vg-avisos').first().waitFor()
await p.evaluate(()=>document.fonts.ready)
await p.waitForTimeout(1000)
const btn=p.locator('#archivos-results .vg-aviso').first()
const name=(await btn.innerText()).trim()
await v.screenshot({path:out+'/'+mode+'.png'})
await btn.click()
const focused=await p.evaluate(()=>document.activeElement.matches('.verdict.hz'))
console.log(mode,name,focused)
if(!focused||name!==(mode==='basico'?'Ver por qué conviene revisarlo':'Enlace incluido · Conviene revisarlo · Ver análisis →'))process.exitCode=1
await p.close()
}}finally{await b.close();srv.close()}
