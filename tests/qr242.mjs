// QR real (imagen ficticia) y documento con dos dominios, por el flujo de la app. Más texto muy grande y patrones a 320 px.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{}),p=await b.newPage({viewport:{width:320,height:850},serviceWorkers:'block'});p.setDefaultTimeout(8000)
let fallos=0;const ok=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)fallos++}
const hist=()=>p.evaluate(()=>JSON.parse(localStorage.vigia_history||'[]'))
const ir=async()=>{await p.evaluate(()=>{location.hash='historial'});await p.evaluate(()=>document.getElementById('historial-tab-anteriores').click())}
try{
 await p.goto(base);await p.evaluate(()=>Object.assign(localStorage,{vigia_onboarding_seen:'1',vigia_onboarding_done:'1',vigia_private_mode:'0',vigia_history:JSON.stringify([{kind:'archivo',subject:'QR: antiguo.example',score:0,ts:Date.now()-1000}])}));await p.reload()
 await p.setInputFiles('#qr-file','tests/qr242.png');await p.evaluate(()=>document.getElementById('qr-analyze-btn').click())
 await p.waitForFunction(()=>JSON.parse(localStorage.vigia_history).length===2)
 ok('QR nuevo con origen',(await hist())[0].origin==='qr')
 await p.setInputFiles('#doc-file','tests/dos242.pdf');await p.evaluate(()=>document.getElementById('doc-analyze-btn').click())
 await p.waitForFunction(()=>JSON.parse(localStorage.vigia_history).length===3)
 console.log('INFO enlaces',JSON.stringify((await hist())[0].enlaces?.domains))
 await ir();const n=()=>p.locator('#history-list details').count()
 const filtro=v=>p.evaluate(v=>{const s=document.getElementById('history-filter-tipo');s.value=v;s.dispatchEvent(new Event('change'))},v)
 await filtro('qr');ok('filtro QR solo el nuevo',await n()===1)
 await filtro('archivo');ok('el antiguo sigue como Archivo',await n()===2)
 await filtro('')
 for(const d of ['uno-ficticio.example','dos-ficticio.example']){await p.fill('#history-search',d);ok('búsqueda '+d,await n()===1)}
 await p.fill('#history-search','')
 // paginación
 await p.evaluate(()=>{const t=Date.now();localStorage.vigia_history=JSON.stringify(Array.from({length:21},(_,i)=>({id:'p'+i,kind:'url',subject:'pag'+i+'.example',score:0,ts:t-i*1000})))});await p.reload();await ir()
 ok('primera página 20',await n()===20);ok('total completo',(await p.innerText('#history-count')).includes('21'))
 await p.locator('[data-page="1"]').press('Enter');ok('segunda página 1',await n()===1)
 await p.locator('#history-list summary').click();await p.click('.history-del');await p.click('#history-confirm-yes')
 ok('al borrar el último vuelve a la anterior',await n()===20&&await p.evaluate(()=>document.activeElement.id)==='history-count')
 // texto muy grande y patrones abiertos
 await p.evaluate(()=>{document.body.classList.add('text-xlarge','mode-avanzado');document.getElementById('historial-tab-resumen').click();document.getElementById('dash-intel-card').open=true})
 ok('320 texto muy grande sin desbordamiento',await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
 if(process.env.OUT)await p.screenshot({path:process.env.OUT+'/resumen-320-grande.png',fullPage:true})
}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
