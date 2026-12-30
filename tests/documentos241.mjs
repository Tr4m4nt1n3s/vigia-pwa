import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{}),O=process.env.SHOTS
let fallos=0
try{
 for(const name of ['marca.pptx','marca.xlsx','marca1.pdf','marcavisible.docx','normal.pptx'])for(const mode of ['basico','avanzado'])for(const w of [390,1440]){
  const p=await b.newPage({serviceWorkers:'block',viewport:{width:w,height:900},colorScheme:w===390?'light':'dark'})
  await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')})
  await p.goto(base+'#archivos/doc')
  await p.evaluate(m=>document.querySelector('.mode-switch-btn[data-mode="'+m+'"]')?.click(),mode)
  await p.setInputFiles('#doc-file','tests/cruce/muestras/'+name);await p.locator('#doc-analyze-btn').click()
  const v=p.locator('.card>.verdict.hz').first();await v.waitFor();await p.waitForTimeout(600)
  const t=await v.innerText(),mal=name.startsWith('marca')
  const ok=mal?/enlace peligroso/.test(t)&&!/con normalidad|No hace falta ninguna acción/.test(t):!/enlace peligroso/.test(t)
  if(!ok){fallos++;console.log('FAIL',name,mode,w,t.slice(0,160))}else console.log('PASS',name,mode,w)
  if(O&&name==='marca.xlsx')await p.screenshot({path:O+'/'+mode+'-'+w+'.png'})
  await p.close()
 }
}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
