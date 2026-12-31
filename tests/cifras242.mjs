// Vacío, sin coincidencias, historial desactivado, teclado y coste del buscador con 300 registros.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{}),p=await b.newPage({viewport:{width:390,height:850},serviceWorkers:'block'});p.setDefaultTimeout(8000)
import assert from 'node:assert/strict'
try{
 await p.goto(base)
 const t=Date.now(),h=[80,41,12,0,85].map((score,i)=>({kind:'url',subject:'cifra'+i+'.example',score,ts:t-(i===4?345600000:0),coverage:i===1?'partial':'complete'}))
 await p.evaluate(h=>Object.assign(localStorage,{vigia_history:JSON.stringify(h),vigia_private_mode:'0',vigia_onboarding_seen:'1',vigia_onboarding_done:'1'}),h)
 await p.goto(base+'#historial');await p.reload()
 for(const mode of ['basico','avanzado']){
 await p.evaluate(m=>setResultMode(m),mode)
 for(const [key,n] of [['todos',4],['nivel',2],['cobertura',1]]){
 await p.click("#historial-tab-anteriores")
 await p.evaluate(()=>document.querySelector('#history-reset').click())
 await p.click('[data-hist-fecha="7d"]')
 await p.fill('#history-search','cifra')
 await p.evaluate(()=>{const s=document.querySelector('#history-filter-fecha');s.value='hoy';s.dispatchEvent(new Event('change'))})
 await p.click('#historial-tab-resumen')
 const b=p.locator('.bit-stats [data-ov="'+key+'"]')
 assert.equal(await b.locator('strong').innerText(),String(n))
 await b.press('Enter')
 assert.equal(await p.locator('#history-list details').count(),n)
 assert.equal(await p.inputValue('#history-search'),'cifra')
 assert.equal(await p.inputValue('#history-filter-fecha'),'hoy')
 assert.deepEqual(await p.evaluate(()=>JSON.parse(localStorage.vigia_history)),h)
 console.log('PASS',mode,key,n)
 }}
}finally{await b.close();srv.close()}
