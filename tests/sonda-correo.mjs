// Copiar a tests/ junto a static-server.mjs. Ejecutar node tests/sonda-correo.mjs desde la raíz.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
let browser
try {
 browser=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
 for(const modo of ['basico','avanzado']){
  const p=await browser.newPage({serviceWorkers:'block',viewport:{width:390,height:840}})
  const requests=[]
  await p.route(u=>!u.href.startsWith(base),r=>{requests.push(r.request().url());return r.abort()})
  await p.addInitScript(()=>{localStorage.setItem('vigia_private_mode','0');localStorage.setItem('vigia_onboarding_seen','1');localStorage.setItem('vigia_onboarding_done','1')})
  await p.goto(base)
  await p.evaluate(m=>{document.querySelector('.mode-switch-btn[data-mode="'+m+'"]').click();document.querySelector('.symptom-card[data-route="email"]').click()},modo)
  if(!await p.locator('#eml-text').isVisible())await p.click('#hz-eml-source summary')
  await p.fill('#eml-text','Hola, mira esto https://www.example.com/a')
  await p.click('#eml-analyze-btn')
  await p.waitForSelector('#email-results .vg-limite')
  if(modo==='basico'){await p.locator('#email-results .vg-compartir').click();console.log(await p.locator('.vg-resumen').innerText())}
  const mail=await p.evaluate(()=>JSON.parse(localStorage.getItem('vigia_history')||'[]').find(h=>h.kind==='email'))
  const ok=mail&&mail.coverage==='partial'&&mail.limitations>0&&!requests.length
  console.log(modo,mail,'Peticiones externas',requests.length,ok?'PASS':'FAIL · cobertura parcial pendiente')
  if(!ok)process.exitCode=1
  await p.close()
 }
}finally{await browser?.close();srv.close()}
