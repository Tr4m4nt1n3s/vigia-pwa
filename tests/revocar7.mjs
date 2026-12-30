// Recorrido de consultas desde un QR con proveedor interceptado: nada sale a la red real.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {fileURLToPath} from 'node:url'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
const img=n=>fileURLToPath(new URL('./qr241/'+n+'.png',import.meta.url)),wait=ms=>new Promise(r=>setTimeout(r,ms))
let fallos=0
const check=(ok,t,d='')=>{if(!ok)fallos++;console.log(ok?'PASS':'FAIL',t,d)}
async function analizar(p,n){await p.setInputFiles('#qr-file',img(n));await p.click('#qr-analyze-btn');await p.locator('#archivos-results .ce-run-btn').first().waitFor({state:'attached'})}
try{
 for(const caso of ['cancelada']){
  const p=await b.newPage({serviceWorkers:'block'});p.setDefaultTimeout(8000)
  const enviadas=[],retenidas=[]
  await p.route(u=>!u.href.startsWith(base)&&/^https?:/.test(u.protocol),r=>{enviadas.push(new URL(r.request().url()).host);retenidas.push(r)})
  await p.addInitScript(l=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1');localStorage.setItem('vigia_local_only',l)},caso==='solo-local'?'1':'0')
  try{
   await p.goto(base+'#archivos/qr');await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="basico"]').click())
   await analizar(p,'q0')
   await p.locator('#archivos-results .only-basico .ce-run-btn').first().click()
   await wait(500)
   const permiso=n=>p.getByRole('button',{name:n,exact:true})
   if(caso==='solo-local'){check(enviadas.length===0,'Solo local: cero solicitudes')}
   else if(caso==='denegado'){await permiso('Cancelar').click();await wait(700);check(enviadas.length===0,'permiso denegado: cero solicitudes')}
   else{
    await permiso('Permitir solo esta consulta').click();await wait(900)
    check(enviadas.length>0,caso+': solicitud enviada',[...new Set(enviadas)].join(','))
    if(caso==='cancelada'){
 await p.click('#nav-tab-ajustes')
 const revoke=p.locator('[data-pc="revoke-all"]')
 await revoke.evaluate(e=>{for(let a=e.parentElement;a;a=a.parentElement)if(a.tagName==='DETAILS')a.open=true})
 await revoke.click()
 await p.goBack()
 await wait(550)
 console.log('URL',p.url())
 }
    else await analizar(p,'q4')
    for(const r of retenidas)await r.fulfill({status:200,contentType:'application/json',headers:{'access-control-allow-origin':'*'},body:'{"results":[],"total":0,"Status":0}'}).catch(()=>{})
    await wait(1200)
    console.log('Tras volver', await p.locator('#archivos-results').innerText().then(s=>s.slice(0,200)),await p.locator('#archivos-results .vg-compartir').count(),await p.locator('#archivos-results .ce-out').allTextContents())
    if(!await p.locator('#archivos-results .vg-compartir').first().isVisible()){console.log('Sin resumen visible al volver');await p.close();continue}
    await p.locator('#archivos-results .vg-compartir').first().click()
    const vista=await p.locator('.vg-resumen').first().innerText()
    console.log(vista)
    await p.keyboard.press('Escape')
    check(!/no has solicitado|sin consultas externas realizadas/i.test(vista),'resumen tras revocar')
    const uid=await p.locator('#archivos-results [data-ce-uid]').first().getAttribute('data-ce-uid')
    const r=await p.evaluate(u=>({n:ceIncluded(u).length,t:document.querySelector('#archivos-results .ce-out')?.innerText||''}),uid)
    if(caso==='tardia')check(r.n===0&&!r.t.trim(),'respuesta tardía: no se atribuye al QR nuevo',r.t.slice(0,80))
    else check(r.n===0&&!/no se ha consultado/.test(r.t)&&/pudo recibirla/.test(r.t),'cancelada tras el envío: sin evidencia adjunta',r.t.replace(/\s+/g,' ').slice(0,220))
   }
  }catch(e){check(false,caso,e.message.split('\n')[0])}
  await p.close()
 }
}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
