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
await p.setInputFiles('#doc-file','tests/cruce/muestras/doble13.xlsx')
await p.click('#doc-analyze-btn')
const v=p.locator('#archivos-results .verdict.hz:not(.hz-mini):visible').first()
await p.locator('#archivos-results .vg-avisos').first().waitFor()
await p.evaluate(()=>document.fonts.ready)
await p.waitForTimeout(1000)
console.log(mode,'historial',await p.evaluate(()=>localStorage.vigia_history))
console.log('avisos',await v.innerText(),await p.locator('#archivos-results [data-pos]').evaluateAll(nodes=>nodes.map(n=>[n.dataset.pos,n.dataset.total])))
console.log('antes',await v.boundingBox())
await v.evaluate(n=>n.scrollIntoView({block:'center',behavior:'instant'}))
await p.waitForTimeout(250)
console.log('centrado',await v.boundingBox(),await v.evaluate(n=>[n.scrollHeight,n.clientHeight,n.scrollWidth,n.clientWidth]))
await p.screenshot({path:out+'/'+mode+'.png'})
if(mode==='basico'){
 await p.click('#archivos-results .vg-compartir')
 console.log('vista',await p.locator('.vg-resumen').innerText())
 await p.locator('dialog[open]').getByRole('button',{name:'Compartir',exact:true}).click()
 console.log('simulación',await p.evaluate(()=>window.received))
}else{
 const zone=p.locator('#archivos-results .vg-informe').first(),obj=zone.locator('select').first(),fmt=zone.locator('select').nth(1)
 console.log(await obj.locator('option').allTextContents())
 for(let i=0;i<3;i++){
 await obj.selectOption({index:i})
 for(const j of [0,2]){
 await fmt.selectOption({index:j});const label=await fmt.locator('option').nth(j).textContent()
 const pending=p.waitForEvent('download',{timeout:8500});await zone.locator('button').first().click();await p.waitForTimeout(400)
 const dlg=p.locator('dialog[open] button');if(await dlg.count())await dlg.last().click()
 const file=await (await pending).path(),json=/JSON/i.test(label)
 const body=json?fs.readFileSync(file,'utf8'):execFileSync('pdftotext',['-layout',file,'-']).toString()
 if(i>0){
 const ref='enlace '+(i+7)+' de 9 distintos del documento',score=i===1?61:51
 const data=json?JSON.parse(body):null
 if(!body.replace(/\s+/g,' ').includes(ref)||/doble13|\/login|\/segunda/i.test(body)||
 (json?(!data.anonymized||data.report.score.value!==score):!body.includes(score+'/100')))throw Error('Revisar '+ref+' '+label)
 console.log('PASS',ref,label,score)
 }
 if(json)JSON.parse(body)
 else fs.copyFileSync(file,out+'/'+i+'-'+j+'.pdf')
 fs.writeFileSync(out+'/'+i+'-'+j+(json?'.json':'.txt'),body)
 console.log(i,j,label,json?JSON.parse(body).report.score.value:body.match(/.*[0-9]+\/100.*/)?.[0])
 }
 }
}
await p.goto(base+'#historial')
await p.locator('#panel-historial').waitFor()
await p.waitForTimeout(600)
console.log('Historial visible',await p.locator('#panel-historial').innerText())
await p.screenshot({path:out+'/historial-'+mode+'.png',fullPage:true})
await p.close()
}}finally{await b.close();srv.close()}
