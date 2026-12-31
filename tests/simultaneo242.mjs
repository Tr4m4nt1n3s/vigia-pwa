// Orden de lectura y borrado seguro del Historial. Solo datos ficticios.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let fallos=0;const ok=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)fallos++}
const t=Date.now(),datos=[10,80].map(score=>({id:'r-'+score,kind:'url',subject:'igual.example',score,ts:t}))
try{for(const [w,h] of [[390,850]]){
 const ctx=await b.newContext({viewport:{width:w,height:h},serviceWorkers:'block'});const p=await ctx.newPage();p.setDefaultTimeout(6000)
 await p.goto(base);await p.evaluate(d=>{localStorage.vigia_onboarding_done='1';localStorage.vigia_onboarding_seen='1';localStorage.vigia_history=JSON.stringify(d)},datos)
 await p.goto(base+'#historial');await p.reload();await p.evaluate(()=>document.getElementById('historial-tab-anteriores').click())
 const guardado=()=>p.evaluate(()=>JSON.parse(localStorage.vigia_history||'[]')),filas=p.locator('#history-list details')
 const abrirSegundo=async()=>{await filas.nth(1).locator('summary').click();await filas.nth(1).locator('.history-del').click()}
 await abrirSegundo()
 const otra=await p.context().newPage()
 await otra.goto(base+'manifest.json')
 await otra.evaluate(()=>{let l=JSON.parse(localStorage.vigia_history);l[1].score=90;localStorage.vigia_history=JSON.stringify(l)})
 await p.bringToFront();await p.click('#history-confirm-yes')
 ok('Conserva una ficha modificada con igual ID durante la confirmación',(await guardado()).some(h=>h.score===90))
 await p.click('#history-clear-btn')
 await otra.evaluate(()=>{let l=JSON.parse(localStorage.vigia_history);l.push({...l[0],id:'nueva'});localStorage.vigia_history=JSON.stringify(l)})
 await p.click('#history-confirm-yes')
 ok('No borra el historial si llegó un análisis durante la confirmación',(await guardado()).some(h=>h.id==='nueva'))
 await p.close()
}}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
