// Resumen B/C: cada cifra abre su subconjunto. Datos ficticios.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{}),out=process.env.OUT
let fallos=0;const ok=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)fallos++}
const t=Date.now(),datos=[['url',80],['url',0],['archivo',40],['email',0]].map(([kind,score],i)=>({kind,score,subject:'ficticio'+i+'.example',ts:t-i,coverage:i?'complete':'partial'}))
try{for(const w of [320,390,1440])for(const modo of ['basico','avanzado']){
 const p=await b.newPage({viewport:{width:w,height:850},serviceWorkers:'block'});p.setDefaultTimeout(6000);const id=w+' '+modo
 await p.goto(base);await p.evaluate(d=>{localStorage.vigia_onboarding_done='1';localStorage.vigia_onboarding_seen='1';localStorage.vigia_history=JSON.stringify(d)},datos)
 await p.goto(base+'#historial');await p.reload();await p.evaluate(m=>{document.body.classList.toggle('mode-avanzado',m==='avanzado');document.getElementById('historial-tab-resumen').click()},modo)
 const antes=await p.evaluate(()=>localStorage.vigia_history)
 ok(id+' tabla según modo',await p.locator('#history-overview table').isVisible()===(modo==='avanzado'))
 ok(id+' total',(await p.locator('#history-overview h3').innerText())==='4 de 4 análisis')
 ok(id+' sin desbordamiento',await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
 if(out)await p.screenshot({path:`${out}/resumen-${w}-${modo}.png`,fullPage:true})
 const cifras=p.locator('#history-overview .vg-num:visible'),total=await cifras.count()
 for(let i=0;i<total;i++){
  const c=cifras.nth(i),n=Number(await c.innerText()),que=await c.getAttribute('data-ov')+':'+await c.getAttribute('data-val')
  await c.focus();await p.keyboard.press('Enter');ok(id+' '+que,await p.locator('#history-list details').count()===n)
  await p.click('#history-reset');await p.evaluate(()=>document.getElementById('historial-tab-resumen').click())
 }
 ok(id+' recientes sin borrado inerte',await p.locator('#dash-recent-list .history-del').count()===0&&await p.locator('#dash-recent-list ul > li').count()===4)
 ok(id+' sin escrituras',antes===await p.evaluate(()=>localStorage.vigia_history))
 await p.evaluate(()=>{localStorage.vigia_history='{roto'});await p.reload();await p.evaluate(()=>document.getElementById('historial-tab-resumen').click())
 ok(id+' ilegible avisado e intacto',(await p.locator('#history-overview').innerText()).includes('No se puede leer')&&await p.evaluate(()=>localStorage.vigia_history)==='{roto')
 await p.close()
}}finally{await b.close();srv.close()}
process.exit(fallos?1:0)
