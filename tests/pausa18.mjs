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
const check=(x,t)=>{console.log(mode,x?'PASS':'FAIL',t);if(!x)process.exitCode=1}
const nav=async(hash)=>{await p.goto(base+'#'+hash);await p.waitForTimeout(300)}
const pref=async()=>p.evaluate(()=>[crossCorrelationPreferred(),crossModuleCorrelationEnabled(),JSON.parse(localStorage.vigia_history).length])
const data=()=>p.evaluate(()=>{let e=document.querySelector('#url-results');return {nombre:e.textContent.includes('doble13.xlsx'),contenido:e.childElementCount,visible:!!e.offsetWidth}})
const analyze=async()=>{await nav('url');await p.fill('#url-input','https://example.org/prueba');await p.click('#url-analyze-btn');await p.locator('#url-results .verdict').first().waitFor();await p.waitForTimeout(300);return (await data()).nombre}
const toggle=async(x)=>{await nav('ajustes/privacidad');await p.locator('#private-mode-toggle').setChecked(x);await p.waitForTimeout(250)}
await nav('ajustes/privacidad');await p.check('#cross-correlation-toggle')
check(await analyze(),'referencia con permiso')
await toggle(true)
console.log('tras activar',await data(),await pref())
await nav('url')
let stale=await data()
console.log('al volver',stale)
const ref=p.locator('#url-results').getByText(/doble13\.xlsx/).first()
console.log('nombre visible sin desplegar', await ref.isVisible())
if(await ref.count()){
 for(const det of await ref.locator('xpath=ancestor::details').all())if(!await det.evaluate(e=>e.open)&&await det.isVisible())await det.locator(':scope > summary').click()
 console.log('nombre visible tras desplegar',await ref.isVisible())
 if(await ref.isVisible()){await ref.scrollIntoViewIfNeeded();await p.screenshot({path:out+'/pausa-'+mode+'.png'})}
}
check(!stale.nombre,'sin nombre en resultado al volver')
await p.reload()
check((await pref()).join()==='true,false,2','preferencia en pausa tras recarga')
check(!await analyze()&&(await pref())[2]===2,'sin coincidencia ni entrada nueva')
await toggle(false);await p.reload()
check((await pref()).join()==='true,true,2','reactivación tras recargar')
check(await analyze(),'coincidencia restaurada')
await toggle(true);await p.uncheck('#cross-correlation-toggle');await toggle(false);await p.reload()
check((await pref()).slice(0,2).join()==='false,false'&&!await analyze(),'preferencia apagada se mantiene')
await p.close()
}}finally{await b.close();srv.close()}
