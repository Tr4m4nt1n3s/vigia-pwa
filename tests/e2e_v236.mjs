// v236: diálogos, teclado, invitación y reflujo (Chromium emulado).
import {chromium} from 'playwright';
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path';
const root=path.resolve(process.argv[2]||'.');
const types={'.js':'text/javascript','.html':'text/html','.css':'text/css','.json':'application/json','.svg':'image/svg+xml'};
const srv=http.createServer((q,r)=>{let f=path.join(root,q.url.split(/[?#]/)[0]);if(f.endsWith('/')||f===root)f=path.join(f,'index.html');
  fs.readFile(f,(e,d)=>{r.writeHead(e?404:200,{'content-type':types[path.extname(f)]||'application/octet-stream'});r.end(d);});}).listen(0);
let fails=0;const ok=(c,m)=>{console.log((c?'PASS ':'FAIL ')+m);if(!c)fails++;};
const b=await chromium.launch(process.env.CHROME ? {executablePath:process.env.CHROME} : {}), url=`http://localhost:${srv.address().port}/`;
for(const [w,h] of [[320,568],[390,844],[844,390],[1280,800]]){
  const p=await (await b.newContext({viewport:{width:w,height:h},serviceWorkers:'block'})).newPage(), tag=`[${w}x${h}] `;
  await p.goto(url);await p.waitForSelector('.onboarding-modal');
  for(let i=1;i<=3;i++){
    ok(await p.evaluate(()=>document.activeElement.classList.contains('ob-title')&&document.querySelector('.onboarding-modal').scrollTop===0),tag+'paso '+i+': foco en título y scroll 0');
    let inside=true;
    for(const k of ['Shift+Tab','Shift+Tab','Shift+Tab','Tab','Tab','Tab','Tab']){await p.keyboard.press(k);inside&&=await p.evaluate(()=>!!document.activeElement.closest('.onboarding-modal'));}
    ok(inside,tag+'paso '+i+': el foco no sale');
    if(i<3)await p.click('#onboarding-next-btn');
  }
  await p.keyboard.press('Escape');
  ok(await p.evaluate(()=>!document.querySelector('.onboarding-modal')&&![...document.body.children].some(e=>e.inert)),tag+'Escape cierra y libera el fondo');
  const r=await p.evaluate(()=>{const has=()=>!!document.getElementById('install-banner');let now=1e12;Date.now=()=>now;
    maybeShowInstallBanner();const a=has();activateTab('ajustes');activateTab('inicio');const c=has();
    document.getElementById('install-banner-snooze').click();const t=now+7*864e5;
    now=t-1;presentInstallInvite();const d=has();now=t;presentInstallInvite();const e=has();
    document.getElementById('install-banner-close').click();presentInstallInvite();return [a,c,d,e,has()];});
  ok(JSON.stringify(r)==='[false,true,false,true,false]',tag+'invitación: en Inicio, 7 días exactos y descarte ('+r+')');
  ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),tag+'sin desplazamiento horizontal');
}
{ // La bienvenida automática no puede tapar ni inhabilitar un diálogo ya abierto.
  const p=await (await b.newContext({serviceWorkers:'block'})).newPage();
  await p.addInitScript(()=>document.addEventListener('DOMContentLoaded',()=>{const d=document.createElement('div');d.className='vg-modal-overlay';d.id='previo';document.body.appendChild(d);},{capture:true}));
  await p.goto(url);await p.waitForTimeout(900);
  ok(await p.evaluate(()=>!document.getElementById('previo').inert&&!document.querySelector('.onboarding-modal')&&!localStorage.getItem('vigia_onboarding_seen')),'bienvenida: no interrumpe otro diálogo y queda para la próxima visita');
}
await b.close();srv.close();process.exit(fails?1:0);
