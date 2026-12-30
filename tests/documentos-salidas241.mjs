import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let fallos=0
try{
 for(const [name,mal] of [['marca.xlsx',true],['normal.xlsx',false]]){
  const p=await b.newPage({serviceWorkers:'block'})
  await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')})
  await p.goto(base+'#archivos/doc');await p.setInputFiles('#doc-file','tests/cruce/muestras/'+name);await p.locator('#doc-analyze-btn').click()
  await p.locator('#archivos-results [data-uid]').first().waitFor({state:'attached'})
  const r=await p.evaluate(()=>{const h=JSON.parse(localStorage.getItem('vigia_history')||'[]'),src=[...document.querySelectorAll('#archivos-results [data-uid]')].map(e=>reportStore[e.dataset.uid]).find(x=>x?.kind==='documento');
   return {h,titulo:src.title,riesgo:src.linkedRisk}})
  const ok=r.h.length===1&&r.h[0].kind==='archivo'&&(mal?/peligroso/.test(r.titulo)&&r.riesgo?.level==='critico'&&r.h[0].enlaces?.level==='critico':!/peligroso/.test(r.titulo))
  if(!ok)fallos++
  console.log(ok?'PASS':'FAIL',name,'entradas',r.h.length,r.titulo)
  await p.close()
 }
}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
