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
await p.setInputFiles('#doc-file',{name:'Informe Ágata (revisión 2).xlsx',mimeType:'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',buffer:fs.readFileSync('tests/cruce/muestras/doble13.xlsx')})
await p.click('#doc-analyze-btn')
const v=p.locator('#archivos-results .verdict.hz:not(.hz-mini):visible').first()
await p.locator('#archivos-results .vg-avisos').first().waitFor()
await p.evaluate(()=>document.fonts.ready)
await p.waitForTimeout(1000)
const saved=await p.evaluate(()=>JSON.parse(localStorage.vigia_history))
const check=(x,t)=>{console.log(mode,x?'PASS':'FAIL',t);if(!x)process.exitCode=1}
const nav=async(hash)=>{await p.goto(base+'#'+hash);await p.waitForTimeout(300)}
const pref=async()=>p.evaluate(()=>[crossCorrelationPreferred(),crossModuleCorrelationEnabled(),JSON.parse(localStorage.vigia_history).length])
const data=()=>p.evaluate(()=>{let e=document.querySelector('#url-results');return {nombre:e.textContent.includes('Ágata'),contenido:e.childElementCount,visible:!!e.offsetWidth}})
const analyze=async()=>{await nav('url');await p.fill('#url-input','https://example.org/prueba');await p.click('#url-analyze-btn');await p.locator('#url-results .verdict').first().waitFor();await p.waitForTimeout(300);return (await data()).nombre}
const toggle=async(x)=>{await nav('ajustes/privacidad');await p.locator('#private-mode-toggle').setChecked(x);await p.waitForTimeout(250)}
await nav('ajustes/privacidad');await p.check('#cross-correlation-toggle')
check(await analyze(),'referencia con permiso')

const extra=await p.evaluate(()=>{
 const r=Object.values(reportStore).find(x=>x.findings.some(f=>f.id==='correlation.domain_seen_before'))
 const hist=JSON.parse(localStorage.vigia_history)
 const old=hist.find(h=>h.kind==='archivo')
 old.tags.brand='Marca de prueba'
 localStorage.vigia_history=JSON.stringify(hist)
 const f=[]
 checkDomainBrandCorrelation(null,'Marca de prueba','url',f)
 checkHashCorrelation(old.hash,f)
 const covered=[...r.findings,...f].filter(x=>x.id?.startsWith('correlation.')&&x.desc.includes('Ágata')).map(x=>x.id)
 r.findings.push(...f)
 return covered
})
check(new Set(extra).size===3,extra.join(','))
const zone=p.locator('#url-results .vg-informe').first()
await zone.waitFor()
let total=0
const fmt=zone.locator('select').last();console.log(await fmt.locator('option').allTextContents())
for(let i of [0,1,2,3]){
await fmt.selectOption({index:i})
const pending=p.waitForEvent('download');await zone.locator('button').first().click();await p.waitForTimeout(300)
const dlg=p.locator('dialog[open] button');if(await dlg.count())await dlg.last().click()
const f=await (await pending).path()
const d=i>=2?fs.readFileSync(f,'utf8'):execFileSync('pdftotext',['-layout',f,'-']).toString()

const masked=i%2===0
fs.copyFileSync(f,out+'/'+i+(i<2?'.pdf':'.json'))
const nameFound=/agata/i.test(d.normalize('NFD').replace(/[\u0300-\u036f]/g,''))
const generic=(d.match(/Coincidencia con un análisis anterior/gi)||[]).length
console.log(i,{nameFound,generic})
check(masked?(!nameFound&&generic===3):nameFound,'contenido de variante '+i)
total++
}
check(total===4,'4 informes')
await nav('ajustes/privacidad')
await p.uncheck('#cross-correlation-toggle')
await p.check('#private-mode-toggle')
await nav('url')
console.log('tras desactivar primero avisos y después guardar',await data(),await pref())
check(!(await data()).nombre,'sin nombre al pausar tras apagar avisos')
await p.close()
}}finally{await b.close();srv.close()}
