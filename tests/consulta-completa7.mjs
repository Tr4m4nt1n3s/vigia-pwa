import {execFileSync} from 'node:child_process';import fs from 'node:fs';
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
 for(const n of ['q3','q0']){
 const p=await b.newPage({serviceWorkers:'block'});p.setDefaultTimeout(4500)
 await p.route(u=>!u.href.startsWith(base)&&/^https?:/.test(u.protocol),r=>r.fulfill({status:200,contentType:'application/json',headers:{'access-control-allow-origin':'*'},body:'{"results":[],"total":0,"Status":0}'}))
 await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_seen','1')})
 try{
 const out='#archivos-results',mode=m=>p.evaluate(v=>document.querySelector('.mode-switch-btn[data-mode="'+v+'"]').click(),m)
 await p.goto(base+'#archivos/qr');await mode('basico');await analizar(p,n)
 const btn=p.locator(out+' .only-basico .ce-run-btn').first()
 await btn.evaluate(e=>{for(let a=e.parentElement;a;a=a.parentElement)if(a.tagName==='DETAILS')a.open=true})
 await btn.click()
 await p.getByRole('button',{name:'Permitir solo esta consulta',exact:true}).click()
 await p.locator(out+' .ce-include').first().waitFor({state:'attached'})
 await wait(350)
 console.log(n,await p.locator(out+' .ce-out').first().innerText())
 await mode('avanzado')
 const boxes=p.locator(out+' .ce-include')
 for(const e of await boxes.all()){await e.evaluate(e=>{for(let a=e.parentElement;a;a=a.parentElement)if(a.tagName==='DETAILS')a.open=true});await e.check()}
 const uid=await boxes.first().getAttribute('data-ce-uid')
 const ev=await p.evaluate(u=>ceIncluded(u),uid)
 check(ev.length>0,n+' evidencia seleccionada',ev.map(e=>[e.provider,e.status,e.indicator]))
 await mode('basico')
 await p.locator(out+' .vg-compartir').first().click()
 const text=await p.locator('.vg-resumen').first().innerText()
 console.log('RESUMEN',text)
 check(!ev.some(e=>e.indicator&&text.includes(e.indicator)),n+' resumen sin dominio')
 check(!/no has solicitado|sin consultas externas realizadas/i.test(text),n+' resumen coherente tras consultar')
 await p.keyboard.press('Escape');await mode('avanzado')
 const zone=p.locator(out+' .vg-informe').first(),fmt=zone.locator('select').nth(1)
 if(n==='q0')await zone.locator('select').first().selectOption({index:1})
 for(const op of await fmt.locator('option').evaluateAll(a=>a.map(x=>({v:x.value,label:x.textContent})))){
 if(!/PDF|JSON/i.test(op.label))continue
 await fmt.selectOption(op.v)
 const pending=p.waitForEvent('download',{timeout:8000});await zone.locator('button').first().click();await p.waitForTimeout(350)
 const dlg=p.locator('dialog[open] button');if(await dlg.count())await dlg.last().click()
 const file=await (await pending).path()
 const json=/JSON/i.test(op.label)
 let body=json?fs.readFileSync(file,'utf8'):execFileSync('pdftotext',['-layout',file,'-']).toString()

 const masked=/enmascarad/i.test(op.label),hasDomain=ev.some(e=>e.indicator&&body.includes(e.indicator))
 const proof=json?JSON.parse(body).external_evidence:body.split('\n').filter(l=>/Cloudflare|urlscan|indicador omitido|evidencia externa/i.test(l))
 console.log(n,op.label,hasDomain,JSON.stringify(proof)?.slice(0,320))
 check(proof?.length>0,n+' evidencia presente '+op.label)
 if(masked&&n==='q3')check(!hasDomain,'QR enmascarado sin indicador')
 }
 }catch(e){check(false,n,e.message.slice(0,350))}
 await p.close()
 }
}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
