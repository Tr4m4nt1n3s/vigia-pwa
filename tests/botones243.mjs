import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
import assert from 'node:assert/strict'
import {mkdirSync} from 'node:fs'
const root=process.env.OUT
if(root)mkdirSync(root,{recursive:true})
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/'
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{})
try{
const p=await b.newPage({serviceWorkers:'block',reducedMotion:'reduce'});p.setDefaultTimeout(5000)
const errors=[]
p.on('pageerror',e=>errors.push(e.message))
await p.goto(base)
await p.evaluate(()=>Object.assign(localStorage,{vigia_onboarding_seen:'1',vigia_onboarding_done:'1'}))
await p.goto(base+'#incidente');await p.reload();await p.waitForSelector('.sv-tile')
for(const mode of ['basico','avanzado'])for(const theme of ['claro','oscuro']){
await p.evaluate(([m,t])=>{setResultMode(m);setColorTheme(t)},[mode,theme])
for(const width of [320,390,768,1440])for(const large of [false,true]){
await p.setViewportSize({width,height:850})
await p.evaluate(l=>document.body.classList.toggle('text-xlarge',l),large)
const check=async id=>{
 const [h,x,r,col,weight]=await p.locator('#'+id).evaluate(e=>{
  const c=getComputedStyle(e),d=e.getBoundingClientRect()
  return [d.height,d.left>=0 && d.right<=innerWidth && e.scrollWidth<=e.clientWidth+1,c.borderRadius,c.color,c.fontWeight]
 })
 assert.ok(h>=44 && x,id+' '+width)
 assert.equal(r,'13px');assert.equal(weight,'700')
 assert.equal(col,theme==='claro'?'rgb(16, 100, 84)':'rgb(147, 229, 209)')
}
const shot=async label=>{
 if(root && mode==='basico' && ((!large && [390,1440].includes(width)) || (large && width===320)))
 await p.locator('#panel-incidente .sv-actions:visible').screenshot({path:root+'/'+[label,theme,width].join('-')+'.png',animations:'disabled'})
}
if(mode==='basico'){await p.click('.sv-tile[data-theme="1"]');await check('sv-back')}
const card=p.locator('[name=ir-act][value=card]')
await card.check();await check('ir-clear-btn');await shot('formulario')
await p.click('#ir-show-btn');await check('sv-edit');await check('ir-reset-btn');await shot('plan')
await p.focus('#sv-edit');await p.keyboard.press('Enter');assert.ok(await card.isChecked())
await p.click('#ir-show-btn');await p.click('#ir-reset-btn')
assert.equal(await p.locator('[name=ir-act]:checked').count(),0)
console.log('PASS',mode,theme,width,large?'grande':'normal')
}}
assert.deepEqual(errors,[])
}finally{await b.close();srv.close()}
