import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {fileURLToPath} from 'node:url'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let fallos=0
try{
 for(const privado of ['0','1']){
  const p=await b.newPage({serviceWorkers:'block'})
  await p.route(u=>!u.href.startsWith(base)&&/^https?:/.test(u.protocol),r=>r.abort())
  await p.addInitScript(v=>{localStorage.setItem('vigia_private_mode',v);localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')},privado)
  await p.goto(base+'#archivos/qr')
  await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="basico"]').click())
  await p.setInputFiles('#qr-file',fileURLToPath(new URL('./qr241/q0.png',import.meta.url)))
  await p.click('#qr-analyze-btn')
  await p.locator('#archivos-results .export-pdf-btn').first().waitFor({state:'attached'})
  for(const m of ['basico','avanzado','basico']) {
   const button=p.locator('.mode-switch-btn[data-mode="'+m+'"]')
   await button.evaluate(b=>b.click())
   await p.waitForSelector('.mode-switch-btn.active[data-mode="'+m+'"]',{state:'attached',timeout:3000})
  const h=await p.evaluate(()=>JSON.parse(localStorage.getItem('vigia_history')||'[]'))
  const ok=privado==='1'?h.length===0:h.length===1&&h[0].kind==='archivo'&&h[0].subject.startsWith('QR: ')&&h[0].tags?.domain==='example.com'
  if(!ok)fallos++
  console.log(m,ok?'PASS':'FAIL',privado==='1'?'Sin historial':'una entrada QR',JSON.stringify(h.map(e=>[e.kind,e.subject,e.tags])))
  }
  await p.close()
 }
}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
