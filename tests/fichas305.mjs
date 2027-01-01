import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import assert from 'node:assert/strict'
import {mkdirSync} from 'node:fs'
const root=process.env.OUT||'/tmp/fichas305'
mkdirSync(root,{recursive:true})
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
try{
const p=await b.newPage({serviceWorkers:'block'});p.setDefaultTimeout(5000)
const doc={kind:'archivo',subject:'Factura.pdf',coverage:'complete',score:0,limitations:0,ts:Date.now(),enlaces:{level:'critico',score:61,domains:['primero.example','segundo.example']}}
const qr={kind:'archivo',origin:'qr',subject:'QR: https://ejemplo.test/sign',tags:{domain:'ejemplo.test'},coverage:'complete',score:41,limitations:0,ts:Date.now()-1}
await p.goto(base)
await p.evaluate(()=>Object.assign(localStorage,{vigia_onboarding_seen:'1',vigia_onboarding_done:'1',vigia_private_mode:'0'}))
await p.goto(base+'#historial')
for(const data of [[doc],[doc,qr]]){
const orig=JSON.stringify(data)
await p.evaluate(h=>localStorage.setItem('vigia_history',h),orig)
await p.reload();await p.click('#historial-tab-anteriores')
assert.equal(await p.locator('#history-count').innerText(),data.length===1?'1 análisis guardado':'2 análisis guardados')
if(data.length===1)continue
for(const mode of ['basico','avanzado'])for(const theme of ['claro','oscuro']){
await p.evaluate(([m,t])=>{setResultMode(m);setColorTheme(t)},[mode,theme])
for(const width of [320,390,1312]){
await p.setViewportSize({width,height:850})
const rows=p.locator('#history-list details.history-item')
assert.equal(await rows.count(),2)
for(let i=0;i<2;i++){
const r=rows.nth(i)
if(!await r.evaluate(e=>e.open))await r.locator('summary').click()
const txt=await r.innerText()
assert.equal((txt.match(/Revisión completa/g)||[]).length,1,txt)
if(i===0){
assert.match(txt,/No abras los enlaces/)
assert.equal(txt.includes('segundo.example'),mode==='avanzado')
assert.equal(txt.includes('61/100'),mode==='avanzado')
}else{assert.match(txt,/ejemplo\.test/);assert.doesNotMatch(txt,/\/sign/);assert.match(txt,/No abras esta dirección/)}
assert.equal(await r.locator('a').count(),0)
}
assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
assert.equal(await p.evaluate(()=>localStorage.getItem('vigia_history')),orig)
await p.locator('#historial-lista-block').screenshot({path:root+'/'+[mode,theme,width].join('-')+'.png',animations:'disabled'})
console.log('PASS',mode,theme,width)
}
}}
// El historial solo guarda los metadatos. No se visita el destino.
const alias={...qr,score:80,subject:'QR: https://banco-ficticio.example@198.51.100.7',tags:{domain:'198.51.100.7'}}
const cases=[alias,{...qr,score:9},{...qr,score:80,tags:{},subject:'QR: texto'},{...qr,origin:undefined,score:80,subject:'QR: antiguo'}]
for(const [i,row] of cases.entries()){
const orig=JSON.stringify([row])
await p.evaluate(h=>localStorage.setItem('vigia_history',h),orig)
await p.reload();await p.click('#historial-tab-anteriores')
for(const mode of ['basico','avanzado']){
await p.evaluate(m=>setResultMode(m),mode)
const r=p.locator('#history-list details.history-item').first()
if(!await r.evaluate(e=>e.open))await r.locator('summary').click()
const txt=await r.innerText()
assert.equal(txt.includes('No abras esta dirección'),i===0,txt)
if(i===0){
assert.match(txt,/198\.51\.100\.7/)
assert.match(txt,/Riesgo crítico/)
assert.doesNotMatch(txt,/banco-ficticio|antes de continuar/)
assert.equal(await r.locator('a').count(),0)
await r.screenshot({path:root+'/critico-'+mode+'.png',animations:'disabled'})
}
assert.equal(await p.evaluate(()=>localStorage.getItem('vigia_history')),orig)
console.log('PASS control QR',i,mode)
}}
}finally{await b.close();srv.close()}
