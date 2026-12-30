import {execFileSync} from 'node:child_process';import fs from 'node:fs';
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {fileURLToPath} from 'node:url'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
let b
try{
 b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
 for(const id of ['q0','q1','q2','q3','q4','q5']){
 const p=await b.newPage({viewport:{width:390,height:844},serviceWorkers:'block'});p.setDefaultTimeout(4800)
 const ext=[],errors=[];p.on('pageerror',e=>errors.push(e.message))
 try{
 await p.route(u=>!u.href.startsWith(base)&&/^https?:/.test(u.protocol),r=>{ext.push(r.request().url());return r.abort()})
 await p.addInitScript(()=>{localStorage.setItem('vigia_private_mode','0');localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')})
 const manual=id.startsWith('manual'),img=id==='imagen',prefix=manual?'app':img?'image':'qr',out=manual?'#apps-results':'#archivos-results',type=manual?'Aplicación':img?'Archivo':'Código QR'
 await p.goto(base+'#'+(manual?'apps/manual':img?'archivos/image':'archivos/qr'))
 const mode=m=>p.evaluate(v=>document.querySelector('.mode-switch-btn[data-mode="'+v+'"]').click(),m)
 await mode('basico')
 if(manual)await p.fill('#app-name','Ejemplo ficticio')
 else await p.setInputFiles('#'+prefix+'-file',img||id==='ilegible'?'icons/favicon-128.png':fileURLToPath(new URL('./qr241/'+id+'.png',import.meta.url)))
 if(id==='manualperm'){await mode('avanzado');await p.locator('#perm-chips label').first().click();if(!await p.locator('#perm-chips input').first().isChecked())throw Error('Permiso no marcado')}
 await p.click('#'+prefix+'-analyze-btn')
 if(id==='ilegible'){await p.locator(out).getByText(/ningún código QR legible/i).waitFor();console.log(id,'aviso visible');continue}
 if(id==='manualperm')await mode('basico');await p.locator(out+' .vg-compartir').first().click()
 const text=await p.locator('.vg-resumen').first().innerText()
 await p.keyboard.press('Escape')
 await mode('avanzado')
 const selector=p.locator(out+' .vg-informe select').first()
 await selector.waitFor()
 const options=await selector.locator('option').allTextContents()
 console.log(id,JSON.stringify(text),options)
 console.log('historial',await p.evaluate(()=>localStorage.getItem('vigia_history')))
 const zone=p.locator(out+' .vg-informe').first(),fmt=zone.locator('select').nth(1)
 const opts=await fmt.locator('option').allTextContents()
 const expected=['PDF con datos enmascarados (recomendado)','Exportar a PDF','JSON con datos enmascarados (recomendado)','Exportar JSON (IOC)']
 if(opts.length!==4||!expected.every(x=>opts.includes(x)))throw Error('Variantes: '+opts.join(' / '))
 for(const op of await fmt.locator('option').evaluateAll(a=>a.map(x=>({v:x.value,label:x.textContent})))){
 if(!/PDF|JSON/i.test(op.label))continue
 await fmt.selectOption(op.v)
 const pending=p.waitForEvent('download',{timeout:8000});await zone.locator('button').first().click();await p.waitForTimeout(350)
 const dlg=p.locator('dialog[open] button');if(await dlg.count())await dlg.last().click()
 const file=await (await pending).path()
 const json=/JSON/i.test(op.label)
 let body=json?fs.readFileSync(file,'utf8'):execFileSync('pdftotext',['-layout',file,'-']).toString()
 const cls=['Enlace','Texto plano','Número de teléfono','Dirección de correo','Enlace','Texto plano'][+id[1]]
 const link=cls==='Enlace'
 const check=(ok,name)=>{if(!ok){console.log('FAIL',id,op.label,name);process.exitCode=1}}
 const label='Contenido del código QR · '+cls
 check(text.includes(label),'clase en resumen')
 if(json){
 const j=JSON.parse(body),a=j.assessment.coverage.checks
 check(j.report.kind==='qr','tipo')
 for (const [k,v,scope] of [['qr.read','completed','local'],['qr.link',link?'completed':'not_applicable','local'],['qr.reputation','not_requested','external']]){
 const r=a.filter(c=>c.id===k)
 check(r.length===1&&r[0].state===v&&r[0].scope===scope,k+JSON.stringify(r))
 }
 }else check(body.replace(/\s+/g,' ').includes(label),'clase en PDF')
 if(id==='q5')for(const val of ['Alba Ejemplo','LUNA-XZ92'])check(body.includes(val)!==/enmascarad/i.test(op.label),'datos en copia')
 console.log('Revisado',id,op.label)

 }
 if(!text.includes(type)||options[0]!==type)throw Error('Revisar etiqueta esperada '+type)
 if(manual&&/manifiesto|firma y/i.test(text)){console.log('FAIL · alcance de binario en declaración manual');process.exitCode=1}
 if(id.startsWith('q')&&/estructura y contenido del archivo/i.test(text)){console.log('FAIL · alcance genérico de archivo en QR');process.exitCode=1}
 }catch(e){console.log('FAIL',id,e.message.slice(0,220), (await p.locator('main').innerText()).slice(-180));process.exitCode=1}
 finally{if(ext.length||errors.length){console.log('FAIL',id,'red',ext.length,errors);process.exitCode=1}await p.close()}
 }
}finally{await b?.close();srv.close()}
