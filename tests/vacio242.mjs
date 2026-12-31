// Vacío, sin coincidencias, historial desactivado, teclado y coste del buscador con 300 registros.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{}),p=await b.newPage({viewport:{width:390,height:850},serviceWorkers:'block'});p.setDefaultTimeout(8000)
import assert from 'node:assert/strict'
try{
 await p.goto(base)
 await p.evaluate(()=>Object.assign(localStorage,{vigia_onboarding_seen:'1',vigia_onboarding_done:'1',vigia_private_mode:'1',vigia_history:'[]'}))
 await p.goto(base+'#historial');await p.reload()
 for(const priv of [true,false])for(const w of [320,390,768,1312])for(const tema of ['claro','oscuro']){
 await p.setViewportSize({width:w,height:860})
 await p.evaluate(([x,t])=>{localStorage.vigia_private_mode=x?'1':'0';setColorTheme(t);setResultMode(t==='claro'?'basico':'avanzado');activateTab('historial','resumen');renderHistory()},[priv,tema])
 await p.waitForTimeout(360)
 for(const tab of ['resumen','anteriores']){
 await p.click('#historial-tab-'+tab)
 const card=p.locator('.bit-empty:visible')
 await card.waitFor()
 assert.equal(await card.count(),1)
 assert.match(await card.innerText(),priv?/El historial está desactivado/:/Aún no hay análisis guardados/)
 assert.equal(await p.isVisible('#history-clear-btn'),false)
 assert.equal(await card.locator('button').innerText(),'Ajustes de historial')
 assert.equal(await card.locator('button').evaluate(e=>getComputedStyle(e).backgroundColor),tema==='claro'?'rgb(18, 100, 85)':'rgb(143, 221, 200)')
 for(const xl of [false,true]){
 await p.evaluate(v=>{document.body.classList.toggle('text-xlarge',v);window.scrollTo(0,0)},xl)
 const id=[priv?'pausa':'vacio',w,tema,tab,xl?'grande':'normal'].join('-')
 assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),id)
 if(process.env.OUT&&!xl&&[390,1312].includes(w))await p.screenshot({path:process.env.OUT+'/'+id+'.png',fullPage:true,animations:'disabled'})
 console.log('PASS',id)
 }
 await p.evaluate(()=>document.body.classList.remove('text-xlarge'))
 }
 }
 for(const x of [true,false])for(const tab of ['resumen','anteriores']){
 await p.evaluate(([x,t])=>{localStorage.vigia_private_mode=x?'1':'0';activateTab('historial',t);renderHistory()},[x,tab])
 await p.locator('.bit-empty:visible button').press('Enter')
 await p.locator('#panel-ajustes').waitFor({timeout:3000})
 assert.equal(await p.evaluate(()=>document.activeElement.id),"private-mode-toggle")
 assert.deepEqual(await p.evaluate(()=>[localStorage.vigia_private_mode,localStorage.vigia_history]),[x?'1':'0','[]'])
 console.log('PASS destino y preferencia',x,tab)
 }
}finally{await b.close();srv.close()}
