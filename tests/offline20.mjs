// Sin conexión tras una primera visita: la app recarga, analiza en local y no sale a la red. Incluye un envío heredado de Compartir.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let fallos=0
const check=(ok,t,d='')=>{if(!ok)fallos++;console.log(ok?'PASS':'FAIL',t,d)}
try{
 const ctx=await b.newContext(),p=await ctx.newPage();p.setDefaultTimeout(15000)
 const externas=[];ctx.on('request',r=>{if(/^https?:/.test(r.url())&&!r.url().startsWith(base))externas.push(r.url())})
 await ctx.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')})
 await p.goto(base);await p.evaluate(()=>navigator.serviceWorker.ready);await p.reload()
 check(await p.evaluate(()=>!!navigator.serviceWorker.controller),'el service worker controla la página')
 let enviados=0;await new Promise(r=>srv.close(r)).catch(()=>{})
 await ctx.setOffline(true)
 await p.reload();check(await p.locator('.mode-switch-btn').count()>0,'recarga sin conexión')
 await p.goto(base+'#url');await p.fill('#url-input','https://example.org/prueba');await p.click('#url-analyze-btn')
 await p.locator('#url-results .verdict').first().waitFor({state:'attached'});check(true,'análisis de URL sin conexión')
 await p.goto(base+'#archivos/doc');await p.setInputFiles('#doc-file','tests/cruce/muestras/marca.xlsx');await p.locator('#doc-analyze-btn').click()
 await p.locator('#archivos-results .verdict').first().waitFor({state:'attached'});check(/enlace peligroso/.test(await p.locator('#archivos-results').innerText()),'documento sin conexión')
 await p.evaluate(()=>{const f=document.createElement('form');f.method='POST';f.action='share-target';const i=document.createElement('input');i.name='text';i.value='texto heredado';f.append(i);document.body.append(f);f.submit()})
 await p.waitForTimeout(2000)
 check((await p.locator('.mode-switch-btn').count())>0,'envío heredado de Compartir atendido sin red',p.url().replace(base,'/'))
 check(externas.length===0,'ninguna solicitud externa',externas.slice(0,2).join(' '))
}catch(e){check(false,'recorrido',e.message.split('\n')[0])}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
