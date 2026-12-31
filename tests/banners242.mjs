// Historial v242 y brújula: datos ficticios, capturas y comprobaciones básicas.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import fs from 'node:fs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||'/tmp/v242'
fs.mkdirSync(out,{recursive:true})
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let fallos=0;const ok=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)fallos++}
try{
for(const w of [390,320,768,1440]){
const p=await b.newPage({viewport:{width:w,height:930},serviceWorkers:'block'});p.setDefaultTimeout(5000)
await p.addInitScript(()=>Object.assign(localStorage,{vigia_onboarding_done:'1',vigia_onboarding_seen:'1'}))
await p.goto(base+'#historial')
await p.evaluate(()=>document.fonts.ready)
await p.addStyleTag({content:'* { transition:none !important }'}).catch(()=>{})
for(const theme of ['light','dark']){
if(theme==='dark'){await p.click('#theme-toggle-btn');await p.waitForTimeout(420)}
for(const [hash,id] of [['historial','historial'],['analizar','analizar']]){
await p.goto(base+'#'+hash)
const hero=p.locator('#panel-'+id+' .vg-hero')
await hero.waitFor();await p.waitForTimeout(180)
for(const big of [false,true]){
await p.evaluate(big=>document.body.classList.toggle('text-xlarge',big),big)
const k=id+'-'+w+'-'+theme+(big?'-xl':'')
const info=await hero.evaluate(e=>{
 const rect=a=>a.getBoundingClientRect(),b=rect(e),s=rect(e.querySelector('svg'))
 const collision=[...e.querySelectorAll('h2,p,button')].some(a=>{let r=rect(a);return r.right>s.left+1&&r.top<s.bottom-1&&r.bottom>s.top+1})
 return [document.body.classList.contains('theme-dark'),e.scrollWidth-e.clientWidth,Math.round(s.right-b.right),collision,document.documentElement.scrollWidth-innerWidth]
})
ok(k+' '+info.join(','),info[0]===(theme==='dark')&&info[1]<=1&&info[2]<=1&&!info[3]&&info[4]<=0)
await hero.screenshot({path:out+'/'+k+'.png',animations:'disabled'})
}
await p.evaluate(()=>document.body.classList.remove('text-xlarge'))
}
}
await p.close()
}
}finally{await b.close();srv.close()}
process.exitCode=fallos?1:0
