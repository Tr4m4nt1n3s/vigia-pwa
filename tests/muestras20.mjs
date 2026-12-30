import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {execFileSync} from 'node:child_process'
import fs from 'node:fs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||(await import('node:fs')).mkdtempSync((await import('node:os')).tmpdir()+'/vg-')
fs.mkdirSync(out,{recursive:true})
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
try{
for(const [mode,width] of [['basico',320],['avanzado',390]])for(const [ext,route,field,btn=field] of [['pdf','archivos/doc','doc'],['zip','archivos/archive','archive'],['eml','email','eml'],['apk','apps/file','app','appfile'],['ipa','apps/file','app','appfile']]){
if(process.env.FILTRO&&!new RegExp(process.env.FILTRO).test(ext))continue; const p=await b.newPage({viewport:{width,height:760},serviceWorkers:'block'});p.setDefaultTimeout(7500)
const errors=[]
p.on('pageerror',e=>errors.push(e.message))
await p.route(/^https?:/,r=>r.request().url().startsWith(base)?r.continue():r.abort())
await p.addInitScript(mode=>Object.assign(localStorage,{vigia_private_mode:'1',vigia_result_mode:mode,vigia_onboarding_done:'1',vigia_onboarding_seen:'1'}),mode)
try{
await p.goto(base+'#'+route)
await p.setInputFiles('#'+field+'-file','tests/muestras20/demo.'+ext)
await p.click('#'+btn+'-analyze-btn')
const r=p.locator('#'+route.split('/')[0]+'-results')
await r.locator('.verdict').first().waitFor({state:'visible'})
const t=await r.innerText()
fs.writeFileSync(out+'/'+ext+width+'.txt',t)
const delta=await p.evaluate(()=>document.documentElement.scrollWidth-innerWidth)
console.log(ext,width,delta,t.length,t.slice(0,85),errors)
if(delta>0||errors.length||!t.trim())process.exitCode=1
if(t)await r.screenshot({path:out+'/'+ext+width+'.png'})
}catch(e){console.error(ext,width,e.message.slice(0,185));process.exitCode=1}
finally{await p.close()}
}
}finally{await b.close();srv.close()}
