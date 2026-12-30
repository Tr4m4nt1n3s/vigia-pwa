import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
let ok=false
try{
 const p=await b.newPage({serviceWorkers:'block'})
 await p.route(u=>!u.href.startsWith(base)&&/^https?:/.test(u.protocol),r=>r.abort())
 await p.goto(base)
 const r=await p.evaluate(()=>{
  const m='LUNA-XZ92'
  window.ceIncluded=()=>[{provider:'x',indicatorType:'domain',indicator:m+'.example',queryType:'q',status:'partial',reason:m,observedAt:null,queriedAt:1,coverage:{state:'partial',notes:[m]},limitations:[m],findings:[{id:'a',sev:'med',title:m}],reportUrl:'https://example.com/'+m}]
  return {anon:JSON.stringify(ceAttachEvidence('u',{kind:'qr'},true)),full:JSON.stringify(ceAttachEvidence('u',{kind:'qr'},false))}
 })
 ok=!r.anon.includes('LUNA-XZ92')&&r.anon.includes('"partial"')&&r.full.includes('LUNA-XZ92')
 console.log(ok?'PASS':'FAIL','evidencia externa parcial en QR enmascarado')
}finally{await b.close();srv.close()}
process.exit(ok?0:1)
