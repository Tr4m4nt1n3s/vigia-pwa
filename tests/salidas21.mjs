import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import {execFileSync} from 'node:child_process'
import fs from 'node:fs'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/',out=process.env.OUT||(await import('node:fs')).mkdtempSync((await import('node:os')).tmpdir()+'/vg-')
fs.mkdirSync(out,{recursive:true})
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
try{for(const mode of ['avanzado','basico']){
const p=await b.newPage({viewport:{width:390,height:900},serviceWorkers:'block'});p.setDefaultTimeout(5000)
await p.route(/^https?:/,r=>r.request().url().startsWith(base)?r.continue():r.abort())
await p.addInitScript(m=>{Object.assign(localStorage,{vigia_private_mode:'0',vigia_color_theme:'oscuro',vigia_result_mode:m,vigia_onboarding_done:'1',vigia_onboarding_seen:'1'});Object.defineProperty(navigator,'share',{value:async({text})=>window.received=text})},mode)
await p.goto(base+'#archivos/doc')
await p.setInputFiles('#doc-file',{name:'Informe Alba 21.pdf',mimeType:'application/pdf',buffer:fs.readFileSync('tests/muestras20/demo.pdf')})
await p.click('#doc-analyze-btn')
await p.locator('#archivos-results .verdict').first().waitFor()
fs.writeFileSync(out+'/'+mode+'.json',await p.evaluate(()=>localStorage.vigia_history||'[]'))
if(mode==='basico'){
 await p.click('#archivos-results .vg-compartir')
 fs.writeFileSync(out+'/vista.txt',await p.locator('.vg-resumen').innerText())
 await p.locator('dialog[open]').getByRole('button',{name:'Compartir',exact:true}).click()
 fs.writeFileSync(out+'/share.txt',await p.evaluate(()=>window.received))
}else{
 const zone=p.locator('#archivos-results .vg-informe').first(),fmt=zone.locator('select').last()
 const labels=await fmt.locator('option').allTextContents()
 console.log(labels)
 for(let j=0;j<labels.length;j++){
 const label=labels[j]
 await fmt.selectOption({index:j})
 const pending=p.waitForEvent('download',{timeout:8500});await zone.locator('button').first().click();await p.waitForTimeout(400)
 const dlg=p.locator('dialog[open] button');if(await dlg.count())await dlg.last().click()
 const file=await (await pending).path(),json=/JSON/i.test(label)
 const body=json?fs.readFileSync(file,'utf8'):execFileSync('pdftotext',['-layout',file,'-']).toString()
 fs.copyFileSync(file,out+'/'+j+(json?'.json':'.pdf'))
 fs.writeFileSync(out+'/'+j+'.txt',body)
 }
}
await p.goto(base+'#historial')
await p.locator('#panel-historial').waitFor()
await p.waitForTimeout(600)
fs.writeFileSync(out+"/hist-"+mode+".txt",await p.locator("#panel-historial").innerText())
await p.screenshot({path:out+'/historial-'+mode+'.png',fullPage:true})
await p.close()
}}finally{await b.close();srv.close()}
