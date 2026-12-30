import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {execFileSync} from 'node:child_process'
import fs from 'node:fs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||(await import('node:fs')).mkdtempSync((await import('node:os')).tmpdir()+'/vg-')
fs.mkdirSync(out,{recursive:true})
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
try{for(const mode of ['avanzado']){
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
const check=(x,t)=>{console.log(mode,x?'PASS':'FAIL',t);if(!x)process.exitCode=1}
const nav=async(hash)=>{await p.goto(base+'#'+hash);await p.waitForTimeout(300)}
const pref=async()=>p.evaluate(()=>[crossCorrelationPreferred(),crossModuleCorrelationEnabled(),JSON.parse(localStorage.vigia_history).length])
const data=()=>p.evaluate(()=>{let e=document.querySelector('#url-results');return {nombre:e.textContent.includes('doble13.xlsx'),contenido:e.childElementCount,visible:!!e.offsetWidth}})
const analyze=async()=>{await nav('url');await p.fill('#url-input','https://example.org/prueba');await p.click('#url-analyze-btn');await p.locator('#url-results .verdict').first().waitFor();await p.waitForTimeout(300);return (await data()).nombre}
const toggle=async(x)=>{await nav('ajustes/privacidad');await p.locator('#private-mode-toggle').setChecked(x);await p.waitForTimeout(250)}
await nav('ajustes/privacidad');await p.check('#cross-correlation-toggle')
check(await analyze(),'referencia con permiso')
for(const pause of [false,true]){
if(pause)await toggle(true)
console.log('tras activar',await data(),await pref())
await nav('url')
let stale=await data()
console.log('al volver',stale)
if(!pause)check(saved.length>=1&&(await pref())[2]>=2,'hay dos análisis antes de pausar')
if(pause)check(await p.evaluate(()=>!Object.values(reportStore).some(r=>(r.findings||[]).some(f=>/^correlation\./.test(f.id||'')))&&!document.querySelector('#url-results .vg-informe')&&!document.querySelector('#url-results').textContent.includes('doble13')),'tras pausar, ni informe ni nombre disponibles')

console.log(await p.locator('#url-results').evaluate(e=>Array.from(e.querySelectorAll('*')).filter(n=>n.childElementCount===0&&n.textContent.includes('doble13')).map(n=>[n.tagName,n.className,n.offsetWidth,n.parentNode.className,n.closest('details')?.className])))
await p.evaluate(()=>document.querySelectorAll('#url-results details').forEach(x=>x.open=true))
await p.waitForTimeout(300)
const r=p.locator('#url-results')
console.log('texto tras abrir detalles',(await r.innerText()).includes('doble13.xlsx'))
const zone=r.locator('.vg-informe').first()
if(await zone.isVisible()){
const fmt=zone.locator('select').last();console.log(await fmt.locator('option').allTextContents())
for(let i of [0,2]){
await fmt.selectOption({index:i})
const pending=p.waitForEvent('download');await zone.locator('button').first().click();await p.waitForTimeout(300)
const dlg=p.locator('dialog[open] button');if(await dlg.count())await dlg.last().click()
const f=await (await pending).path()
const d=i===2?fs.readFileSync(f,'utf8'):execFileSync('pdftotext',['-layout',f,'-']).toString()
const name='enmascarado-'+(pause?'pausa':'activo')+(i===2?'.json':'.pdf')
fs.copyFileSync(f,out+'/'+name)
const leak=d.includes('doble13.xlsx')
console.log(leak?'FAIL':'PASS',name,'nombre de archivo previo',leak)
if(leak)process.exitCode=1
}}
}
await p.close()
}}finally{await b.close();srv.close()}
