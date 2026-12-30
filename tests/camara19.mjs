import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {execFileSync} from 'node:child_process'
import fs from 'node:fs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||(await import('node:fs')).mkdtempSync((await import('node:os')).tmpdir()+'/vg-')
fs.mkdirSync(out,{recursive:true})
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
try{
for(const [mode,width] of [['basico',320],['avanzado',390]])for(const cause of ['NotAllowedError','NotFoundError','sinAPI']){
const p=await b.newPage({viewport:{width,height:760},serviceWorkers:'block'});p.setDefaultTimeout(6000)
await p.route(/^https?:/,r=>r.request().url().startsWith(base)?r.continue():r.abort())
await p.addInitScript(({mode,cause})=>{
 Object.assign(localStorage,{vigia_private_mode:'1',vigia_result_mode:mode,vigia_onboarding_done:'1',vigia_onboarding_seen:'1'})
 Object.defineProperty(navigator,'mediaDevices',{configurable:true,value:cause==='sinAPI'?undefined:{getUserMedia:async()=>{throw new DOMException('prueba',cause)}}})
},{mode,cause})
await p.goto(base+'#archivos/qr')
await p.click('#qr-live-btn')
const r=p.locator('#archivos-results')
await r.getByText(cause==='NotAllowedError'?'Permiso de cámara denegado.':'Cámara no disponible',{exact:true}).waitFor()
await r.scrollIntoViewIfNeeded()
await p.screenshot({path:out+'/'+mode+'-'+cause+'.png'})
const ok=await p.locator('#qr-live-btn').isEnabled()&&await p.locator('#qr-live-wrap').isHidden()&&await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)
await p.setInputFiles('#qr-file','tests/qr241/q0.png');await p.click('#qr-analyze-btn')
await r.locator('.verdict.hz').first().waitFor()
console.log(mode,cause,ok?'PASS':'FAIL','imagen posterior leída')
if(!ok)process.exitCode=1
await p.close()
}
}finally{await b.close();srv.close()}
