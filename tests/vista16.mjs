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
const check=(x,t)=>{console.log(mode,x?'PASS':'FAIL',t);if(!x)process.exitCode=1}
const labels=()=>p.locator('#archivos-results .vg-avisos .vg-aviso:visible').allInnerTexts()
for(let i=0;i<3;i++){
 const advanced=await p.locator('body').evaluate(e=>e.classList.contains('mode-avanzado'))
 check(advanced===((mode==='avanzado')===(i%2===0)),'Modo esperado '+i)
 const a=await labels()
 check(a.some(l=>l.includes('8 de 9'))&&a.some(l=>l.includes('9 de 9')),a.join(' | '))
 if(i<2)await p.locator('#archivos-results .result-mode-quick-toggle:visible').first().click()
}
await p.goto(base+'#ajustes/privacidad')
const toggle=p.locator('#cross-correlation-toggle')
await toggle.waitFor()
await toggle.scrollIntoViewIfNeeded()
await toggle.check()
await p.screenshot({path:out+'/ajustes-'+mode+'.png'})
await p.goto(base+'#url')
await p.fill('#url-input','https://example.org/prueba')
await p.click('#url-analyze-btn')
await p.locator('#url-results .verdict').first().waitFor()
await p.goto(base+'#historial')
const summary=p.locator('#dash-intel-card summary')
if(await summary.isVisible()){
if(!await p.locator('#dash-intel-card').evaluate(e=>e.open))await summary.click()
const w=p.locator('#dash-intel-grid > *').filter({hasText:'Mismo dominio en más de un módulo'}).first()
await w.waitFor()
await w.screenshot({path:out+'/widget-'+mode+'.png'})
check((await w.innerText()).includes('example.org'),await w.innerText())
}else check(false,'Resumen plegable no visible')
await p.close()
}}finally{await b.close();srv.close()}
