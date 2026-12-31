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
for(const caso of ['cancelada']){
  const p=await b.newPage({serviceWorkers:'block',acceptDownloads:true});p.setDefaultTimeout(9000)
  let segundo=false;const retenidas=[];let n=0
  const responder=(r)=>r.fulfill({status:caso==='parcial'&&n++%2?500:200,contentType:'application/json',headers:{'access-control-allow-origin':'*'},body:'{"results":[],"total":0,"Status":0}'}).catch(()=>{})
  await p.route(u=>!u.href.startsWith(base)&&/^https?:/.test(u.protocol),r=>segundo?retenidas.push(r):responder(r))
  await p.addInitScript(()=>{Object.defineProperty(navigator,'share',{value:async({text})=>window.received=text});localStorage.vigia_private_mode='0';localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')})
  try{
   await p.goto(base+'#archivos/qr');await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="basico"]').click())
   await p.setInputFiles('#qr-file','tests/qr241/q0.png');await p.click('#qr-analyze-btn')
   await p.locator('#archivos-results .only-basico .ce-run-btn').first().click()
   await p.getByRole('button',{name:'Permitir solo esta consulta',exact:true}).click();await wait(900)
const evidencia=()=>p.evaluate(()=>JSON.stringify(Object.values(ceStore).flatMap(b=>Object.values(b).map(x=>[x.evidence.provider,x.evidence.status,x.evidence.queriedAt]))))
const previa=await evidencia()
console.log('Evidencias iniciales',previa)
if(previa==='[]')throw Error('Falta la primera consulta')
await p.clock.setFixedTime(new Date(Date.now()+11*60000))
segundo=true
await p.locator('#archivos-results .only-basico .ce-run-btn').first().click()
await p.getByRole('button',{name:'Permitir solo esta consulta',exact:true}).click()
await wait(700)
if(!retenidas.length) throw Error('Sin solicitud en curso')
const c=p.getByRole('button',{name:/cancelar/i})
console.log('Retenidas',retenidas.length,'botones',await c.allTextContents(),await p.locator('button:visible').allTextContents().then(x=>x.filter(s=>/consul|revoc|cancel|detener/i.test(s))))
if(await c.count()===1){
 await c.click()
 for(const r of retenidas) await responder(r)
 await wait(900)
 console.log('Evidencias tras cancelar',await evidencia())
 if(previa!==await evidencia())throw Error('Cambió la evidencia anterior')
 const t=await p.locator('#archivos-results').innerText()
 console.log(t.split('\n').filter(l=>/cancel|consulta|proveedor/i.test(l)))
 await p.locator('#archivos-results .vg-compartir:visible').first().click()
 const resumen=await p.locator('.vg-resumen').innerText()
 console.log(resumen)
 for(const texto of [t,resumen])if(!(/cancel/i.test(texto)&&/pudo recibir/i.test(texto)&&/anterior|reintento|último intento/i.test(texto))||/no has solicitado consultas externas/i.test(texto))throw Error('Cancelación incoherente tras iniciar el envío')
 await p.keyboard.press('Escape')
 segundo=false
 await p.locator('#archivos-results .only-basico .ce-run-btn').first().click()
 await p.getByRole('button',{name:'Permitir solo esta consulta',exact:true}).click()
 await wait(1300)
 if(previa===await evidencia())throw Error('El nuevo intento no actualizó las respuestas')
 await p.locator('#archivos-results .vg-compartir:visible').first().click()
 const final=await p.locator('.vg-resumen').innerText()
 console.log('Tras completar otro intento',final)
 if(/cancelaste|resultado anterior/i.test(final)||!/respondieron las dos fuentes/i.test(final)) throw Error('Se conserva el aviso incorrectamente')
 if(!/cancel/i.test(t)) throw Error('Falta el aviso de cancelación')
}else throw Error('No hay control de cancelación único')
}finally{await p.close()}
}
}finally{await b.close();srv.close()}
