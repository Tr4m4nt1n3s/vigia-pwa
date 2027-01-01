// Vacío, sin coincidencias, historial desactivado, teclado y coste del buscador con 300 registros.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{}),p=await b.newPage({viewport:{width:390,height:850},serviceWorkers:'block'});p.setDefaultTimeout(8000)
let fallos=0;const ok=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)fallos++}
const abrir=async d=>{await p.evaluate(d=>Object.assign(localStorage,{vigia_onboarding_seen:'1',vigia_onboarding_done:'1',vigia_private_mode:d.priv,vigia_history:JSON.stringify(d.h)}),d);await p.goto(base+'#historial');await p.reload();await p.evaluate(()=>document.getElementById('historial-tab-anteriores').click())}
const lista=()=>p.innerText('#history-list')
try{
 await p.goto(base)
 await abrir({priv:'0',h:[]});ok('vacío',(await lista()).includes('Aún no hay análisis guardados'))
 await abrir({priv:'1',h:[]});ok('desactivado sin registros',(await lista()).includes('desactivado'))
 const t=Date.now(),h=Array.from({length:300},(_,i)=>({id:'e'+i,kind:'url',subject:'d'+(i%30)+'.example',score:i%90,ts:t-i*1000,tags:{domain:'d'+(i%30)+'.example'}}))
 await abrir({priv:'1',h});ok('desactivado con anteriores',await p.isVisible('#history-off-note'))
 await abrir({priv:'0',h});await p.fill('#history-search','nada-coincide');ok('sin coincidencias',(await lista()).includes('No hay coincidencias'))
 await p.locator('#history-reset').press('Enter');ok('limpiar con teclado',await p.locator('#history-list details').count()===20)
 await p.locator('#history-filters > summary').press('Enter');ok('filtros con teclado',await p.isVisible('#history-filter-tipo'))
 await p.locator('#history-list summary').first().press('Enter');ok('ficha con teclado',await p.locator('#history-list details').first().getAttribute('open')!==null)
 const ms=await p.evaluate(()=>{const i=document.getElementById('history-search');const a=performance.now();for(const c of ['d','d1','d1.','d1.e','d1.ex']){i.value=c;i.dispatchEvent(new Event('input'))}return (performance.now()-a)/5})
 console.log('INFO ms por pulsación con 300 registros',ms.toFixed(1))
}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
