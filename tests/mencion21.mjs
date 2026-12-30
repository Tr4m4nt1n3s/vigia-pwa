import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {strict as assert} from 'node:assert'
const srv=await startServer(process.cwd())
const base='http://127.0.0.1:'+srv.address().port+'/'
let browser
try{
 browser=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
 const issues=[]
 for(const [mode,width] of [['basico',320],['avanzado',390]])for(const file of ['mencion','demo']){
  const p=await browser.newPage({viewport:{width,height:760},serviceWorkers:'block'})
  try{
   p.setDefaultTimeout(12000)
   p.on('pageerror',e=>issues.push(e.message))
   await p.route(/^https?:/,r=>r.request().url().startsWith(base)?r.continue():r.abort())
   await p.addInitScript(mode=>Object.assign(localStorage,{vigia_private_mode:'1',vigia_result_mode:mode,vigia_onboarding_done:'1',vigia_onboarding_seen:'1'}),mode)
   await p.goto(base+'#archivos/doc')
   await p.setInputFiles('#doc-file','tests/muestras20/'+file+'.pdf')
   await p.click('#doc-analyze-btn')
   const result=p.locator('#archivos-results')
   await result.locator('.verdict').first().waitFor({state:'visible'})
   const text=await result.innerText()
   const first=text.split(/ARCHIVO ANALIZADO/i)[0].slice(0,600)
   console.log(mode,file,first.slice(0,75))
   const expect=(ok,reason)=>{if(!ok) issues.push(mode+' '+file+' '+reason)}
   expect(!await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth),'desbordamiento horizontal')
   if(file==='demo'){
    expect(/cifrad|contraseña|protegid/i.test(first),'no explica la protección en el resumen')
    expect(/parcial|limitad|no (se )?(ha podido|pudimos|hemos podido|puede|podemos|pude|puedo)|no disponible|no analizado|faltan datos/i.test(first),'falta indicar límites de lectura')
    expect(!/puedes abrirlo con normalidad|no hace falta ninguna acción especial|no vemos señales preocupantes/i.test(first),'tranquilidad injustificada')
   }else{
    expect(!/cifrad|requiere contraseña|protegido con contraseña/i.test(first),'falso aviso de cifrado')
    expect(/mencion\.pdf/i.test(text),'falta el nombre de control')
   }
  }finally{await p.close()}
 }
 console.log(issues)
 assert.deepEqual(issues,[])
}finally{await browser?.close();srv.close()}
