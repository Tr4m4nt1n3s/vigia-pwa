import {chromium} from 'playwright'
import {startServer} from './static-server.mjs'
const srv=await startServer(process.cwd()), base='http://127.0.0.1:'+srv.address().port+'/',b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{}),p=await b.newPage({serviceWorkers:'block'})
p.setDefaultTimeout(4500)
const t=Date.now(),ayer=new Date();ayer.setDate(ayer.getDate()-1);ayer.setHours(12)
const datos=[80,0,0,0,20,20,0,0].map((score,i)=>({kind:['url','sms','archivo','email'][i%4],subject:(i<4?'hoy':'ayer')+i+'.example',ts:(i<4?t:+ayer)-i,score,coverage:i%4===2?'partial':'complete'}))
try{
await p.goto(base);await p.evaluate(d=>Object.assign(localStorage,{vigia_history:JSON.stringify(d),vigia_onboarding_seen:'1',vigia_onboarding_done:'1'}),datos)
await p.goto(base+'#historial');await p.reload();await p.click('#historial-tab-resumen')
await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="avanzado"]').click())
const insist=(name,ok)=>{console.log(ok?'PASS':'FAIL', name); if(!ok)process.exitCode=1}
const original=await p.evaluate(()=>localStorage.vigia_history)
await p.click('[data-hist-fecha=ayer]')
console.log('Ayer',await p.innerText('#history-overview h3'),'recientes',await p.locator('#dash-recent-list ul > li').count(),'hoy visible',await p.isVisible('#dash-today-block'),'botones sin nombre descriptivo',await p.locator('#history-overview .vg-num:not([aria-label])').count())
insist('Cuatro registros de ayer',await p.innerText('#history-overview h3')==='4 de 8 análisis')
insist('Recientes sigue Ayer',await p.locator('#dash-recent-list ul > li').count()===4 && !(await p.innerText('#dash-recent-list')).includes('hoy0.example'))
insist('Sin tarjetas de hoy',!await p.isVisible('#dash-today-block'))
insist('Nombre con contexto',await p.locator('#history-overview .vg-num:not([aria-label])').count()===0)
await p.locator('#history-overview [data-ov=nivel]').first().press('Enter')
console.log('esperados 2',await p.locator('#history-list details').count(),'foco',await p.evaluate(()=>document.activeElement.id))
insist('Dos registros al pulsar Intro y foco en recuento',await p.locator('#history-list details').count()===2 && await p.evaluate(()=>document.activeElement.id==='history-count'))
await p.click('#historial-tab-resumen')
await p.click('[data-ov=reset]')
insist('Quitar filtros recupera los ocho y devuelve el foco',await p.innerText('#history-overview h3')==='8 de 8 análisis' && await p.evaluate(()=>document.activeElement.matches('#history-overview h3')))
insist('Sin cambio de datos',original===await p.evaluate(()=>localStorage.vigia_history))
}finally{await b.close();srv.close()}
