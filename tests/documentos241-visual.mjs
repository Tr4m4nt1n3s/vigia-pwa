// Ejecutar desde la raíz con este archivo en tests/. Usa los ejemplos de cruce del parcial 9.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import assert from 'node:assert/strict'
import fs from 'node:fs'
const server=await startServer(process.cwd())
const base='http://127.0.0.1:'+server.address().port+'/'
let browser, failures=0, total=0
try{
 browser=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
 if(process.env.SHOTS) fs.mkdirSync(process.env.SHOTS,{recursive:true})
 for(const theme of ['oscuro','claro'])for(const mode of ['basico','avanzado'])for(const width of [390,1440]){
  const id=[theme,mode,width].join('-')
  const p=await browser.newPage({serviceWorkers:'block',viewport:{width,height:900}})
  try{
   await p.addInitScript(({theme,mode})=>{
    localStorage.setItem('vigia_color_theme',theme)
    localStorage.setItem('vigia_result_mode',mode)
    for(const k of ['done','seen'])localStorage.setItem('vigia_onboarding_'+k,'1')
   },{theme,mode})
   await p.goto(base+'#archivos/doc')
   assert.equal(await p.evaluate(()=>document.body.classList.contains('theme-dark')),theme==='oscuro')
   assert.equal(await p.locator('.mode-switch-btn.active[data-mode="'+mode+'"]').count()>0,true,'modo')
   await p.setInputFiles('#doc-file','tests/cruce/muestras/marca.xlsx')
   await p.locator('#doc-analyze-btn').click({timeout:4000})
   const root=p.locator('#archivos-results'), v=root.locator('.verdict.hz:not(.hz-mini):visible')
   await root.locator('.vg-avisos').first().waitFor({timeout:6000})
   await p.evaluate(()=>document.fonts.ready)
   assert.equal(await v.count(),1,'faros')
   const text=await v.innerText()
   assert.match(text,/El documento contiene un enlace peligroso/)
   assert.equal((text.match(/No abras (?:ese|el) enlace/gi)||[]).length,1,'recomendación única')
   if(mode==='avanzado')assert.match(text,/Archivo \(sin contar el enlace\):\s*0 de 100/)
   else assert.match(await root.innerText(),/Sobre el archivo, aparte del enlace/)
   assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'ancho')
   if(process.env.SHOTS)await p.screenshot({path:process.env.SHOTS+'/'+id+'.png'})
   console.log('PASS',id)
  }catch(e){failures++;console.log('FAIL',id,e.message.slice(0,140))}
  finally{total++;await p.close()}
 }
}finally{await browser?.close();server.close()}
console.log({failures,total})
process.exitCode=Number(failures>0)
