// Orden de lectura y borrado seguro del Historial. Solo datos ficticios.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let fallos=0;const ok=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)fallos++}
const t=Date.now(),datos=[10,80].map(score=>({kind:'url',subject:'igual.example',score,ts:t}))
try{for(const [w,h] of [[320,850],[390,850],[1440,900]]){
 const p=await b.newPage({viewport:{width:w,height:h},serviceWorkers:'block'});p.setDefaultTimeout(6000)
 await p.goto(base);await p.evaluate(d=>{localStorage.vigia_onboarding_done='1';localStorage.vigia_onboarding_seen='1';localStorage.vigia_history=JSON.stringify(d)},datos)
 await p.goto(base+'#historial');await p.reload();await p.evaluate(()=>document.getElementById('historial-tab-anteriores').click())
 const guardado=()=>p.evaluate(()=>JSON.parse(localStorage.vigia_history||'[]')),filas=p.locator('#history-list details')
 await p.evaluate(()=>scrollTo(0,0))
 const y=await p.locator('#history-list .h-verdict').first().boundingBox();console.log('INFO',w,'fin del primer dictamen y=',Math.round(y.y+y.height),'de',h)
 if(process.env.OUT)await p.screenshot({path:`${process.env.OUT}/lista-${w}.png`})
 const abrirSegundo=async()=>{await filas.nth(1).locator('summary').click();await filas.nth(1).locator('.history-del').click()}
 await abrirSegundo();await p.keyboard.press('Escape');ok(w+' cancelar no borra',(await guardado()).length===2)
 ok(w+' foco restaurado',await p.evaluate(()=>document.activeElement.classList.contains('history-del')))
 await filas.nth(1).locator('.history-del').click();await p.click('#history-confirm-yes')
 ok(w+' borra solo el segundo',JSON.stringify(await guardado())===JSON.stringify([datos[0]]))
 await filas.first().locator('summary').click();await filas.first().locator('.history-del').click()
 await p.evaluate(()=>{const l=JSON.parse(localStorage.vigia_history);l[0].score=99;localStorage.vigia_history=JSON.stringify(l)})
 await p.click('#history-confirm-yes');ok(w+' cambio en otra pestaña cancela',(await guardado())[0]?.score===99)
 await p.click('#history-clear-btn');await p.click('#history-confirm-no');ok(w+' cancelar borrado total',(await guardado()).length===1)
 await p.click('#history-clear-btn');await p.click('#history-confirm-yes');ok(w+' borrado total',(await guardado()).length===0)
 ok(w+' sin desbordamiento',await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await p.close()
}}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
