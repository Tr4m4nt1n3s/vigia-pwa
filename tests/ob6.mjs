import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {fileURLToPath} from 'node:url'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch({executablePath:process.env.CHROME})
try{for(const [width,height] of [[1440,900],[390,844],[320,568],[844,390]]){
 const p=await b.newPage({viewport:{width,height},serviceWorkers:'block'});p.setDefaultTimeout(2800)
 await p.route(u=>!u.href.startsWith(base)&&/^https?:/.test(u.protocol),r=>r.abort())
 await p.goto(base+'#inicio')
 await p.locator('#onboarding-next-btn').waitFor()
 for(let n=1;n<4;n++){await p.waitForTimeout(330);console.log(width,n,await p.locator('.onboarding-modal').evaluate(e=>[e.offsetHeight,e.scrollHeight,Math.round(e.querySelector('#onboarding-next-btn').getBoundingClientRect().top)]));if(n<3)await p.click('#onboarding-next-btn')}
 await p.close()
}}finally{await b.close();srv.close()}
