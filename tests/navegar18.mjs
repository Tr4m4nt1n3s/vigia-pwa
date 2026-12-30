// Salidas de un QR tras consulta interceptada (completa, parcial, cancelada). Ninguna solicitud sale a la red.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {execFileSync} from 'node:child_process'
import fs from 'node:fs'
import {tmpdir} from 'node:os'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||fs.mkdtempSync(tmpdir()+'/vg-qr-')
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{}),wait=ms=>new Promise(r=>setTimeout(r,ms))
let fallos=0
try{
 for(const caso of ['navegar','revocarUI']){
  const p=await b.newPage({serviceWorkers:'block',acceptDownloads:true});p.setDefaultTimeout(9000)
  const retenidas=[];let n=0
  const responder=(r)=>r.fulfill({status:caso==='parcial'&&n++%2?500:200,contentType:'application/json',headers:{'access-control-allow-origin':'*'},body:'{"results":[],"total":0,"Status":0}'}).catch(()=>{})
  await p.route(u=>!u.href.startsWith(base)&&/^https?:/.test(u.protocol),r=>['navegar','revocarUI'].includes(caso)?retenidas.push(r):responder(r))
  await p.addInitScript(()=>{Object.defineProperty(navigator,'share',{value:async({text})=>window.received=text});localStorage.vigia_private_mode='0';localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')})
  try{
   await p.goto(base+'#archivos/qr');await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="basico"]').click())
   await p.setInputFiles('#qr-file','tests/qr241/q0.png');await p.click('#qr-analyze-btn')
   await p.locator('#archivos-results .only-basico .ce-run-btn').first().click()
   await p.getByRole('button',{name:'Permitir solo esta consulta',exact:true}).click();await wait(900)
   if(caso==='cancelada'){if(!retenidas.length)throw Error('sin solicitud');await p.evaluate(()=>privRevokeAllGrants('cancelled'));for(const r of retenidas)await responder(r)}
   if(true){if(!retenidas.length)throw Error('Sin solicitud retenida')
    await p.goto(base+'#ajustes/privacidad')
    const rev=p.locator('[data-pc="revoke-all"]')
    for(const det of await rev.locator('xpath=ancestor::details').all())if(!await det.evaluate(e=>e.open))await det.locator(':scope > summary').click()
    console.log(caso,'antes',await p.evaluate(()=>[document.querySelector('#archivos-results').childElementCount,typeof _privOps==='undefined'?null:_privOps.size]))
    if(caso==='revocarUI')await rev.click()
    await wait(180)
    console.log(caso,'después',await p.evaluate(()=>[document.querySelector('#archivos-results').childElementCount,typeof _privOps==='undefined'?null:_privOps.size]))
    await p.goto(base+'#archivos/qr')
    for(const r of retenidas)await responder(r)}
   await wait(1500)
   fs.writeFileSync(out+'/'+caso+'-pantalla.txt',await p.locator('#archivos-results').innerText())
   fs.writeFileSync(out+'/'+caso+'-historial.json',await p.evaluate(()=>localStorage.getItem('vigia_history')))
   const h=await p.evaluate(()=>JSON.parse(localStorage.vigia_history))
   if(h.length!==1||h[0].kind!=='archivo')throw Error('Historial incoherente')
   if(true){console.log(caso,'botones al volver',await p.locator('#archivos-results .vg-compartir:visible').count());await p.close();continue}
   await p.locator('#archivos-results').screenshot({path:out+'/'+caso+'.png'})
   const btn=p.locator('#archivos-results .vg-compartir:visible').first()
   console.log(caso,'botones',await btn.count())
   await btn.click()
   const text=await p.locator('.vg-resumen').innerText()
   console.log(caso,text)
   fs.writeFileSync(out+'/'+caso+'-resumen.txt',text)
   await p.getByRole('button',{name:'Compartir',exact:true}).click()
   await p.waitForFunction(()=>window.received!==undefined)
   console.log('compartido',await p.evaluate(()=>window.received))
   const compartido=await p.evaluate(()=>window.received)
   if([text,compartido,await p.locator('#archivos-results').innerText()].some(t=>/no has solicitado|sin consultas externas realizadas/i.test(t))){fallos++;console.log('FAIL',caso,'se niega la consulta ya solicitada')}
   if(/example\.com/.test(compartido)){fallos++;console.log('FAIL',caso,'dirección en resumen')}
   await p.goto(base+'#historial')
   await p.click('#historial-tab-anteriores')
   console.log('historial',await p.locator('#history-list').innerText())
  }catch(e){fallos++;console.log('FAIL',caso,e.message.split('\n')[0])}
  await p.close()
 }
}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
