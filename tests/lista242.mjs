// Orden de lectura y borrado seguro del Historial. Solo datos ficticios.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let fallos=0;const ok=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)fallos++}
const t=Date.now(),datos=[10,80].map(score=>({kind:'url',subject:'igual.example',score,ts:t}))
const dir=process.env.OUT||'/tmp/lista242'
;(await import('node:fs')).mkdirSync(dir,{recursive:true})
try{for(const width of [320,390,768,1440]){
const p=await b.newPage({viewport:{width,height:850},serviceWorkers:'block'});p.setDefaultTimeout(5800)
await p.addInitScript(datos=>Object.assign(localStorage,{vigia_history:JSON.stringify(datos),vigia_onboarding_seen:'1',vigia_onboarding_done:'1',vigia_private_mode:'1'}),[...datos,{kind:'archivo',subject:'Informe '+ 'abc'.repeat(38)+'.pdf',ts:t-86400000,score:0,coverage:'partial'}])
await p.goto(base+'#inicio')
await p.locator('.home-shortcut[data-tab=historial]').click()
await p.locator('#history-list summary').first().waitFor()
for(const mode of ['basico','avanzado']){
 await p.evaluate(m=>document.querySelector('.mode-switch-btn[data-mode="'+m+'"]').click(),mode)
 for(const dark of [false,true]){
 if(await p.evaluate(()=>document.body.classList.contains('theme-dark'))!==dark)await p.click('#theme-toggle-btn')
 await p.waitForTimeout(425)
 for(const xl of [false,true]){
 const k=[width,mode,dark?'oscuro':'claro',xl?'grande':'normal'].join('-')
 await p.evaluate(x=>{document.body.classList.toggle('text-xlarge',x);window.scrollTo(0,0)},xl)
 await p.evaluate(()=>document.fonts.ready)
 const r=await p.evaluate(()=>[document.documentElement.scrollWidth-innerWidth,Math.round(document.querySelector('#history-list .h-verdict').getBoundingClientRect().bottom),document.body.classList.contains('theme-dark'),document.body.classList.contains('mode-avanzado')])
 ok(k+' '+r.join(','),r[0]===0&&r[2]===dark&&r[3]===(mode==='avanzado')&&(xl||r[1]<=850))
 await p.screenshot({path:dir+'/'+k+'.png',fullPage:true,animations:'disabled'})
 }
 await p.evaluate(()=>document.body.classList.remove('text-xlarge'))
 }
}
await p.close()
}}finally{await b.close();srv.close()}
process.exitCode=fallos?1:0
