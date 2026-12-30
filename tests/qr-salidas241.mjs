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
 for(const caso of ['completa','parcial','cancelada']){
  const p=await b.newPage({serviceWorkers:'block',acceptDownloads:true});p.setDefaultTimeout(9000)
  const retenidas=[];let n=0
  const responder=(r)=>r.fulfill({status:caso==='parcial'&&n++%2?500:200,contentType:'application/json',headers:{'access-control-allow-origin':'*'},body:'{"results":[],"total":0,"Status":0}'}).catch(()=>{})
  await p.route(u=>!u.href.startsWith(base)&&/^https?:/.test(u.protocol),r=>caso==='cancelada'?retenidas.push(r):responder(r))
  await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')})
  try{
   await p.goto(base+'#archivos/qr');await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="basico"]').click())
   await p.setInputFiles('#qr-file','tests/qr241/q0.png');await p.click('#qr-analyze-btn')
   await p.locator('#archivos-results .only-basico .ce-run-btn').first().click()
   await p.getByRole('button',{name:'Permitir solo esta consulta',exact:true}).click();await wait(900)
   if(caso==='cancelada'){await p.evaluate(()=>privRevokeAllGrants('cancelled'));for(const r of retenidas)await responder(r)}
   await wait(1500)
   fs.writeFileSync(out+'/'+caso+'-pantalla.txt',await p.locator('#archivos-results').innerText())
   fs.writeFileSync(out+'/'+caso+'-historial.json',await p.evaluate(()=>localStorage.getItem('vigia_history')))
   await p.evaluate(()=>document.querySelectorAll('#archivos-results .ce-include').forEach(c=>{if(!c.checked)c.click()}))
   const zone=p.locator('#archivos-results .vg-informe').first(),obj=zone.locator('select').first(),fmt=zone.locator('select').nth(1)
   const objetos=await obj.locator('option').count();let evidencias=0
   for(let i=0;i<objetos;i++){
   await obj.selectOption({index:i},{force:true})
   const formatos=await fmt.locator('option').allTextContents()
   for(let j=0;j<formatos.length;j++){
    await fmt.selectOption({index:j},{force:true})
    const pending=p.waitForEvent('download');await zone.locator('button').first().evaluate(e=>e.click());await wait(400)
    const dlg=p.locator('dialog[open] button');if(await dlg.count())await dlg.last().click()
    const file=await(await pending).path(),json=/JSON/i.test(formatos[j])
    const body=json?fs.readFileSync(file,'utf8'):execFileSync('pdftotext',['-layout',file,'-']).toString()
    fs.writeFileSync(out+'/'+caso+'-'+i+'-'+j+(json?'.json':'.txt'),body)
    const enmasc=json?JSON.parse(body).anonymized:/enmascarad/i.test(formatos[j])
    if(json)evidencias+=(body.match(/"provider"/g)||[]).length
    const fuga=enmasc&&i===0&&body.includes('example.com'),falso=caso==='cancelada'&&/no se ha consultado/i.test(body)
    if(fuga||falso)fallos++
    console.log(fuga||falso?'FAIL':'PASS',caso,'objeto',i,formatos[j],fuga?'contenido del QR en copia enmascarada':falso?'dice no consultado':'')
   }
   }
   if(caso!=='cancelada'&&!evidencias){fallos++;console.log('FAIL',caso,'ningún informe lleva la evidencia consultada')}
   else console.log('PASS',caso,'menciones de proveedor en JSON',evidencias)
  }catch(e){fallos++;console.log('FAIL',caso,e.message.split('\n')[0])}
  await p.close()
 }
}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
