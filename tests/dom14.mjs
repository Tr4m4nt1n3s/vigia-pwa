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
await p.setInputFiles('#doc-file','tests/cruce/muestras/doble13.xlsx')
await p.click('#doc-analyze-btn')
const v=p.locator('#archivos-results .verdict.hz:not(.hz-mini):visible').first()
await p.locator('#archivos-results .vg-avisos').first().waitFor()
await p.evaluate(()=>document.fonts.ready)
await p.waitForTimeout(1000)
const result=await p.evaluate(()=>{
 const hist=JSON.parse(localStorage.vigia_history)
 const domains=hist[0].enlaces.domains
 if(hist.length!==1||domains.length<2)throw Error('Muestra incompleta')
 const check=(d,kind='url')=>{let f=[];checkDomainBrandCorrelation(d,null,kind,f);return f.some(x=>x.id==='correlation.domain_seen_before')}
 localStorage.vigia_cross_correlation='1'
 const active=domains.map(d=>check(d)),same=domains.map(d=>check(d,'archivo')),other=check('otro.test')
 const matches=domains.map(domain=>computeIntel([...hist,{kind:'url',subject:domain,tags:{domain},score:0,ts:Date.now()}]).crossModuleDomainMatches.length)
 localStorage.vigia_cross_correlation='0'
 const disabled=domains.map(d=>check(d))
 return {domains,active,same,other,matches,disabled}
})
console.log(mode,result)
if(!result.active.every(Boolean)||result.same.some(Boolean)||result.other||result.disabled.some(Boolean)||!result.matches.every(n=>n===1))process.exitCode=1
await p.close()
}}finally{await b.close();srv.close()}
