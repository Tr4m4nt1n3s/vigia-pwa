import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {fileURLToPath} from 'node:url'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
let b
try{
 b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
 for(const width of [390,1440])for(const id of ['q4']){
 const p=await b.newPage({viewport:{width,height:844},serviceWorkers:'block'});p.setDefaultTimeout(4800)
 const ext=[],errors=[];p.on('pageerror',e=>errors.push(e.message))
 try{
 await p.route(u=>!u.href.startsWith(base)&&/^https?:/.test(u.protocol),r=>{ext.push(r.request().url());return r.abort()})
 await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')})
 const manual=id==='manual',img=id==='imagen',prefix=manual?'app':img?'image':'qr',out=manual?'#apps-results':'#archivos-results',type=manual?'Aplicación':img?'Archivo':'Código QR'
 await p.goto(base+'#'+(manual?'apps/manual':img?'archivos/image':'archivos/qr'))
 const mode=m=>p.evaluate(v=>document.querySelector('.mode-switch-btn[data-mode="'+v+'"]').click(),m)
 await mode('basico')
 if(manual)await p.fill('#app-name','Ejemplo ficticio')
 else await p.setInputFiles('#'+prefix+'-file',img||id==='ilegible'?'icons/favicon-128.png':fileURLToPath(new URL('./qr241/'+id+'.png',import.meta.url)))
 await p.click('#'+prefix+'-analyze-btn')
 if(id==='ilegible'){await p.locator(out).getByText(/ningún código QR legible/i).waitFor();console.log(id,'aviso visible');continue}

 await p.locator(out+' .vg-compartir').first().waitFor()
 const assert=(cond,t)=>{if(!cond){console.log('FAIL',width,id,t);process.exitCode=1}}
 for(const m of ['basico','avanzado']){
 await mode(m)
 await p.waitForSelector('.mode-switch-btn.active[data-mode="'+m+'"]',{state:'attached'})
 await p.waitForTimeout(140)
 const root=p.locator(out)
 const total=await root.locator('.verdict.hz:not(.hz-mini):visible').count()
 const content=await root.innerText()
 await root.screenshot({path:"../aud6/capturas/qr-"+width+"-"+m+".png"});console.log(content.slice(0,480))
 console.log(width,id,m,total, 'faros')
 assert(total===1,'un faro')
 assert(!/reputación conocida/i.test(content),'atribución de reputación sin consulta')
 assert(!await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth+1),'ancho')
 if(m==='basico'){
 const buttons=root.locator('.vg-compartir:visible')
 assert(await buttons.count()===1,'un resumen')
 await buttons.first().click()
 const t=await p.locator('.vg-resumen').first().innerText()
 console.log(t)
 assert(t.includes('Código QR'),'objeto QR')
 if(id==='q4')assert(/peligro|no (lo )?abras/i.test(t),'peligro en resumen')
 await p.keyboard.press('Escape')
 }else{
 const box=root.locator('.vg-informe:visible')
 assert(await box.count()===1,'selector único')
 const items=await box.first().locator('select').first().locator('option').allTextContents()
 console.log(items)
 assert(items.length===2&&items[0]==='Código QR'&&items[1].startsWith('Enlace'),'QR y enlace')
 }
 }
 }catch(e){console.log('FAIL',id,e.message.slice(0,220), (await p.locator('main').innerText()).slice(-180));process.exitCode=1}
 finally{if(ext.length||errors.length){console.log('FAIL',id,'red',ext.length,errors);process.exitCode=1}await p.close()}
 }
}finally{await b?.close();srv.close()}
