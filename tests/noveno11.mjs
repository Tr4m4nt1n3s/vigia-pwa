import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {execFileSync} from 'node:child_process'
import fs from 'node:fs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||'prueba-doc'
fs.mkdirSync(out,{recursive:true})
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let errors=0
try{for(const mode of ['avanzado','basico']){
const p=await b.newPage({viewport:{width:390,height:900},serviceWorkers:'block'});p.setDefaultTimeout(5000)
await p.route(/^https?:/,r=>r.request().url().startsWith(base)?r.continue():r.abort())
await p.addInitScript(m=>{Object.assign(localStorage,{vigia_private_mode:'0',vigia_color_theme:'oscuro',vigia_result_mode:m,vigia_onboarding_done:'1',vigia_onboarding_seen:'1'});Object.defineProperty(navigator,'share',{value:async({text})=>window.received=text})},mode)
await p.goto(base+'#archivos/doc')
await p.setInputFiles('#doc-file','tests/cruce/muestras/nueve.xlsx')
await p.click('#doc-analyze-btn')
const v=p.locator('#archivos-results .verdict.hz:not(.hz-mini):visible').first()
await v.waitFor()
await p.evaluate(()=>document.fonts.ready)
await p.waitForTimeout(1000)
console.log(mode,'historial',await p.evaluate(()=>localStorage.vigia_history))
console.log('antes',await v.boundingBox())
await v.evaluate(n=>n.scrollIntoView({block:'center',behavior:'instant'}))
await p.waitForTimeout(250)
console.log('centrado',await v.boundingBox(),await v.evaluate(n=>[n.scrollHeight,n.clientHeight,n.scrollWidth,n.clientWidth]))
await p.screenshot({path:out+'/'+mode+'.png'})
const text=await v.innerText()
console.log('titular',text)
if(!/peligro|crítico/i.test(text)||/abrirlo con normalidad|no vemos señales preocupantes/i.test(await v.locator('.verdict-headline').innerText())||/abrirlo con normalidad/.test(text)){errors++;console.log('FAIL titular o recomendación',mode)}
if(mode==='basico'){
 await p.click('#archivos-results .vg-compartir')
 const preview=await p.locator('.vg-resumen').innerText()
 console.log('vista',preview)
 if(!/peligro|crítico/i.test(preview)){errors++;console.log('FAIL aviso en vista previa')}
}
console.log('tarjetas',await p.locator('#archivos-results .hz-mini').count())
await p.close()
}}finally{await b.close();srv.close()}
console.log({errors});process.exitCode=errors?1:0
