import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import assert from 'node:assert/strict'
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
try{
const p=await b.newPage({serviceWorkers:'block',reducedMotion:'reduce'});p.setDefaultTimeout(4000)
p.on('pageerror',e=>console.log('ERROR',e.message))
await p.goto(base)
await p.evaluate(()=>Object.assign(localStorage,{vigia_onboarding_seen:'1',vigia_onboarding_done:'1'}))
await p.goto(base+'#incidente');await p.reload();await p.waitForSelector('.sv-tile')
for(const mode of ['basico','avanzado'])for(const theme of ['claro','oscuro']){
await p.evaluate(([m,t])=>{setResultMode(m);setColorTheme(t)},[mode,theme])
for(const width of [320,390,768,1440]){
await p.setViewportSize({width,height:850})
for(const large of [false,true]){
await p.evaluate(l=>document.body.classList.toggle('text-xlarge',l),large)
await p.evaluate(()=>document.fonts.ready)
const overflow=await p.evaluate(()=>document.documentElement.scrollWidth-innerWidth)
console.log(mode,theme,width,large,overflow)
if(overflow>0)process.exitCode=1
if(!large&&[390,1440].includes(width))await p.locator('#panel-incidente').screenshot({path:process.env.OUT+'/'+mode+'-'+theme+'-'+width+'.png'})
}}}
await p.evaluate(()=>{document.body.classList.remove('text-xlarge');setResultMode('basico');setColorTheme('claro')})
await p.setViewportSize({width:390,height:850})
await p.click('.sv-tile[data-theme="1"]');await p.check('[name=ir-act][value=card]');await p.click('#ir-show-btn')
await p.waitForSelector('#ir-plan-title')
console.log('foco plan',await p.evaluate(()=>document.activeElement.id))
await p.locator('#ir-results').screenshot({path:process.env.OUT+'/plan.png'})
if(await p.isVisible('#sv-edit'))await p.click('#sv-edit')
await p.uncheck('[name=ir-act][value=card]')
const stale=await p.isVisible('#ir-plan-title')
console.log('Plan anterior visible tras desmarcar todo',stale)
assert.equal(stale,false)
await p.check('[name=ir-act][value=card]');await p.click('#sv-back')
await p.click('.sv-tile[data-theme="3"]');await p.check('[name=ir-act][value=install]')
await p.evaluate(()=>setResultMode('avanzado'))
await p.waitForSelector('.sv-group[open]')
assert.equal(await p.locator('.sv-group[open]').count(),6)
assert.equal(await p.locator('[name=ir-act]:checked').count(),2)
await p.click('#ir-show-btn');await p.click('#ir-reset-btn')
assert.equal(await p.locator('[name=ir-act]:checked').count(),0)
console.log('PASS cambio de modo, dos temas y reinicio')
}finally{await b.close();srv.close()}
