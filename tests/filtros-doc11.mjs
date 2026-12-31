import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import fs from 'node:fs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||'filtros'
fs.mkdirSync(out,{recursive:true})
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let failures=0
try{for(const priv of ['0','1'])for(const mode of ['basico','avanzado']){
const p=await b.newPage({viewport:{width:mode==='basico'?390:1440,height:900},serviceWorkers:'block'});p.setDefaultTimeout(5000)
await p.route(/^https?:/,r=>r.request().url().startsWith(base)?r.continue():r.abort())
await p.addInitScript(([m,v])=>{Object.assign(localStorage,{vigia_private_mode:v,vigia_color_theme:m==='basico'?'claro':'oscuro',vigia_result_mode:m,vigia_onboarding_done:'1',vigia_onboarding_seen:'1'})},[mode,priv])
await p.goto(base+'#archivos/doc')
await p.setInputFiles('#doc-file','tests/cruce/muestras/marca.xlsx')
await p.click('#doc-analyze-btn')
await p.locator('#archivos-results .vg-avisos').first().waitFor()
const history=()=>p.evaluate(()=>JSON.parse(localStorage.vigia_history||'[]'))
const check=(ok,name)=>{if(!ok)failures++;console.log(ok?'PASS':'FAIL',mode,priv,name)}
const h=await history()
check(h.length===(priv==='1'?0:1),'entradas')
await p.evaluate(m=>document.querySelector('.mode-switch-btn[data-mode="'+m+'"]').click(),mode==='basico'?'avanzado':'basico')
check(JSON.stringify(h)===JSON.stringify(await history()),'historial tras cambio de modo')
if(priv==='0'){
await p.goto(base+'#historial')
await p.click('#historial-tab-anteriores')
await p.locator('#history-filters > summary').click()
await p.selectOption('#history-filter-tipo','archivo')
for(const k of ['','critico','ninguno']){
await p.selectOption('#history-filter-nivel',k)
const t=await p.locator('#history-list').innerText()
console.log(k,JSON.stringify(t.slice(0,250)))
check(t.includes('marca.xlsx')===(k!=='ninguno'),'archivo bajo filtro '+(k||'todos'))
await p.locator('#historial-lista-block').screenshot({path:out+'/'+mode+'-inicial-'+(k||'todos')+'.png'})
}}
await p.close()
}}finally{await b.close();srv.close()}
process.exitCode=failures?1:0
