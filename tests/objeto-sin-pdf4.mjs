import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {fileURLToPath} from 'node:url'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
let b
try{
 b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
 for(const id of ['q0','manual']){
 const p=await b.newPage({viewport:{width:390,height:844},serviceWorkers:'block'});p.setDefaultTimeout(4800)
 const ext=[],errors=[];p.on('pageerror',e=>errors.push(e.message))
 try{
 await p.route(u=>!u.href.startsWith(base)&&/^https?:/.test(u.protocol),r=>{ext.push(r.request().url());return r.abort()})
 await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')})
 const manual=id==='manual',img=id==='imagen',prefix=manual?'app':img?'image':'qr',out=manual?'#apps-results':'#archivos-results',type=manual?'Aplicación':img?'Archivo':'Código QR'
 // Simular una plantilla sin botón PDF al construir las tarjetas, manteniendo JSON.
 await p.addInitScript(()=>{
 const d=Object.getOwnPropertyDescriptor(Element.prototype,'innerHTML')
 Object.defineProperty(Element.prototype,'innerHTML',{...d,set(v){d.set.call(this,v);this.querySelectorAll('button.export-pdf-btn').forEach(el=>el.remove())}})
 })
 await p.goto(base+'#'+(manual?'apps/manual':img?'archivos/image':'archivos/qr'))
 const mode=m=>p.evaluate(v=>document.querySelector('.mode-switch-btn[data-mode="'+v+'"]').click(),m)
 await mode('basico')
 if(manual)await p.fill('#app-name','Ejemplo ficticio')
 else await p.setInputFiles('#'+prefix+'-file',img||id==='ilegible'?'icons/favicon-128.png':fileURLToPath(new URL('./qr241/'+id+'.png',import.meta.url)))
 await p.click('#'+prefix+'-analyze-btn')
 if(id==='ilegible'){await p.locator(out).getByText(/ningún código QR legible/i).waitFor();console.log(id,'aviso visible');continue}
 await p.locator(out+' .vg-compartir').first().click()
 if(await p.locator(out+" .export-pdf-btn").count())throw Error("Simulación PDF incompleta")
 const text=await p.locator('.vg-resumen').first().innerText()
 await p.keyboard.press('Escape')
 await mode('avanzado')
 const selector=p.locator(out+' .vg-informe select').first()
 await selector.waitFor()
 const options=await selector.locator('option').allTextContents()
 console.log(id,JSON.stringify(text),options)
 if(!text.includes(type)||options[0]!==type)throw Error('Revisar etiqueta esperada '+type)
 if(manual&&/manifiesto|firma y/i.test(text)){console.log('FAIL · alcance de binario en declaración manual');process.exitCode=1}
 if(id.startsWith('q')&&/estructura y contenido del archivo/i.test(text)){console.log('FAIL · alcance genérico de archivo en QR');process.exitCode=1}
 }catch(e){console.log('FAIL',id,e.message.slice(0,220), (await p.locator('main').innerText()).slice(-180));process.exitCode=1}
 finally{if(ext.length||errors.length){console.log('FAIL',id,'red',ext.length,errors);process.exitCode=1}await p.close()}
 }
}finally{await b?.close();srv.close()}
