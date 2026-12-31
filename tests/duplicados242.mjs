// Historial v242 y brújula: datos ficticios, capturas y comprobaciones básicas.
import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import fs from 'node:fs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||'/tmp/v242'
fs.mkdirSync(out,{recursive:true})
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let fallos=0;const ok=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)fallos++}
try{
const p=await b.newPage({viewport:{width:390,height:850},serviceWorkers:'block'});p.setDefaultTimeout(5000)
await p.addInitScript(()=>{const t=Date.now();Object.assign(localStorage,{vigia_onboarding_done:'1',vigia_onboarding_seen:'1',vigia_history:JSON.stringify([15,40].map(score=>({kind:'url',subject:'igual.example',ts:t,score})))})})
await p.goto(base+'#historial')
await p.click('#historial-tab-anteriores')
await p.locator('#history-list summary').first().click()
const ids=()=>p.locator('#history-list details').evaluateAll(ds=>ds.map(d=>d.open))
console.log('antes',await ids())
await p.fill('#history-search','igual')
console.log('después',await ids())
ok('solo se mantiene abierta la ficha elegida',JSON.stringify(await ids())==='[true,false]')
}finally{await b.close();srv.close()}
process.exitCode=fallos?1:0
