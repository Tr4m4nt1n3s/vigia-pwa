// v237: Inicio Faro, cabecera y rutas panel/submodo. Con SHOTS=dir guarda capturas.
import path from 'node:path'; import { startServer } from './static-server.mjs'; import assert from 'node:assert';
import { chromium } from 'playwright';
const root = path.resolve(process.argv[2] || '.'), shots = process.env.SHOTS;
const srv = await startServer(root);
const url = `http://127.0.0.1:${srv.address().port}/`, br = await chromium.launch(process.env.CHROME ? {executablePath:process.env.CHROME} : {}); let fail = 0;
async function open(w,h,store={},hash=''){
  const ctx = await br.newContext({ viewport:{width:w,height:h} });
  await ctx.addInitScript(s=>{ if(sessionStorage.seeded) return; sessionStorage.seeded=1; localStorage.setItem('vigia_onboarding_done','1'); localStorage.setItem('vigia_onboarding_seen','1'); for(const k in s) localStorage.setItem(k,s[k]); }, store);
  const p = await ctx.newPage(); await p.goto(url+hash); await p.waitForTimeout(500);
  const skip = p.locator('.onboarding-modal button', { hasText:/saltar|omitir|cerrar|entendido/i }); if(await skip.count()) await skip.first().click();
  return p;
}
const only = process.env.SOLO;
async function t(name,fn){ if(only && !name.startsWith(only)) return; if(process.env.SIN && name.startsWith(process.env.SIN)) return; try{ await fn(); console.log('PASS '+name); }catch(e){ fail++; console.log('FAIL '+name+': '+e.message.split('\n')[0]); } }
const wide = p => p.evaluate(()=>document.documentElement.scrollWidth > innerWidth);
const hash = p => p.evaluate(()=>location.hash), active = p => p.evaluate(()=>document.querySelector('section.panel.active').id);
for(const [w,h] of [[390,844],[1280,800]]) for(const mode of ['basico','avanzado']) for(const theme of ['claro','oscuro']){
  await t(`vista ${w} ${mode} ${theme}`, async()=>{ const p = await open(w,h,{vigia_result_mode:mode,vigia_color_theme:theme});
    assert.equal(await wide(p), false); assert.equal(await p.locator('.tech-cell:visible').count(), mode==='avanzado'?6:0);
    if(shots) await p.screenshot({path:`${shots}/${w}-${mode}-${theme}.png`}); await p.context().close(); });
}
// Geometría real: el mar ocupa todo el ancho y la torre (linterna y antena) cabe entera sin deformarse.
const geo = p => p.evaluate(async()=>{ const bg=document.querySelector('.faro-bg'), cs=getComputedStyle(bg,'::before'), r=bg.getBoundingClientRect();
  const urls=[...cs.backgroundImage.matchAll(/url\("([^"]+)"\)/g)].map(m=>m[1]);
  const imgs=await Promise.all(urls.map(async u=>{const i=new Image(); i.src=u; await i.decode(); return i;}));
  const [tw,mar]=cs.backgroundSize.split(', '), art=bg.firstChild.offsetHeight;
  const t=[...document.querySelectorAll('.faro-title')].find(e=>e.offsetParent).getBoundingClientRect();
  return { w:r.width, vw:document.documentElement.clientWidth, h:r.height, art, mar, tw, towerW:art*imgs[0].naturalWidth/imgs[0].naturalHeight, titleTop:t.top+scrollY, head:document.querySelector('.vg-head').getBoundingClientRect().bottom+scrollY, title:t.right }; });
for(const w of [320,340,341,360,389,390,391,400,401,430,479,480,481,600,680,681,768,844,1024,1280,1440,1920,2560]) for(const mode of ['basico','avanzado']){
  await t(`geometría ${w} ${mode}`, async()=>{ const p = await open(w, w===844?390:900, {vigia_result_mode:mode}); await p.evaluate(()=>document.fonts.ready); const g = await geo(p);
    assert.equal(await wide(p), false, 'desbordamiento'); assert.ok(Math.abs(g.w-g.vw)<1,'ancho de la superficie');
    assert.ok(g.mar.startsWith('100% '),'mar '+g.mar); assert.ok(g.tw.startsWith('auto '),'torre '+g.tw);
    assert.ok(g.art <= g.h+1, `torre cortada ${g.art}>${g.h}`); assert.ok(g.towerW <= 401 && g.towerW <= g.w, 'torre '+g.towerW);
    assert.ok(g.titleTop >= g.head-1, 'título bajo la cabecera'); assert.ok(g.title <= g.w - g.towerW*0.45, `título sobre la torre ${g.title} / ${g.w-g.towerW}`);
    await p.context().close(); });
}
await t('fundido día/noche de 200 ms sin mover la geometría', async()=>{ const p = await open(390,844); const a = await geo(p);
  assert.equal(await p.evaluate(()=>getComputedStyle(document.querySelector('.faro-bg'),'::after').transitionDuration),'0.2s');
  await p.click('#theme-toggle-btn'); await p.waitForTimeout(500); const b = await geo(p); assert.equal(b.h,a.h); await p.context().close(); });
// Unión mar–contenido: borde del primer control o panel exterior menos borde inferior del fondo.
const sep = p => p.evaluate(async()=>{ await document.fonts.ready; await Promise.all(document.getElementById('panel-inicio').getAnimations().map(a=>a.finished.catch(()=>{})));
  const bg=document.querySelector('.faro-bg').getBoundingClientRect(), vis=e=>e&&e.offsetParent;
  const inside = !document.body.classList.contains('mode-avanzado') && innerWidth>=761;
  const els=[...document.querySelectorAll('#faro-help,#tech-panel,'+(inside?'#faro-help':'.faro-cta'))].filter(vis);
  return Math.round((Math.min(...els.map(e=>e.getBoundingClientRect().top))-bg.bottom)*10)/10; });
const want = (w,h,mode) => (mode==='basico' && w>=761) ? (h<=500?18:24) : 20;
const rows = [];
for(const [w,h] of [[320,568],[390,844],[430,932],[680,900],[681,900],[760,900],[761,900],[768,1024],[844,390],[1024,768],[1280,800],[1912,997],[1920,1080],[2560,1440]])
 for(const mode of ['basico','avanzado']) for(const theme of ['claro','oscuro']) for(const flags of [false,true]){
  if(flags && w!==320 && w<1912) continue;
  await t(`separación ${w}x${h} ${mode} ${theme}${flags?' indicadores':''}`, async()=>{
    const p = await open(w,h,{vigia_result_mode:mode,vigia_color_theme:theme,...(flags?{vigia_private_mode:'1',vigia_local_only:'1'}:{})});
    if(w===320) await p.evaluate(()=>document.body.classList.add('text-xlarge'));
    await p.waitForTimeout(150); const d = await sep(p); rows.push(`| ${w}×${h} | ${mode} | ${theme} | ${w===320?'1,25':'1'} | ${flags?'sí':'no'} | ${d} |`);
    assert.ok(Math.abs(d-want(w,h,mode))<=1, `mide ${d}, esperado ${want(w,h,mode)}`); await p.context().close(); });
}
await t('separación estable al volver, cambiar modo, tema y tamaño, y durante la entrada', async()=>{ const p = await open(1280,800);
  const ok = async(n)=>{ await p.waitForTimeout(150); const d = await sep(p), s = await p.evaluate(()=>innerWidth), m = await p.evaluate(()=>document.body.classList.contains('mode-avanzado')?'avanzado':'basico'); assert.ok(Math.abs(d-want(s,800,m))<=1, n+' '+d); };
  await p.click('#faro-help'); await p.goBack();
  assert.ok(await p.evaluate(()=>document.querySelector('#faro-help').getBoundingClientRect().top >= document.querySelector('.faro-bg').getBoundingClientRect().bottom-1), 'solape en la entrada');
  await ok('volver'); await p.click('#theme-toggle-btn'); await ok('tema');
  await p.evaluate(()=>document.body.classList.add('mode-avanzado')); await ok('modo'); await p.setViewportSize({width:700,height:800}); await ok('tamaño'); await p.context().close(); });
await t('cabecera: dos filas en 768 y Tab igual al orden visual', async()=>{
  for(const [w,two] of [[768,true],[1280,false]]){ const p = await open(w,900);
    const r = await p.evaluate(()=>{ const q=s=>document.querySelector(s).getBoundingClientRect(); return { b:q('.brand'), t:q('#theme-toggle-btn'), n:q('.nav-wrap'), domAfter:!!(document.querySelector('.nav-wrap').compareDocumentPosition(document.querySelector('#theme-toggle-btn'))&4) }; });
    assert.equal(r.n.top >= r.b.bottom-1, two, 'filas '+w); assert.equal(r.domAfter, !two, 'orden '+w); assert.ok(r.t.width>=44 && r.t.height>=44); await p.context().close(); } });
if(shots) (await import('node:fs')).writeFileSync(shots+'/mediciones.md', '| Tamaño | Modo | Tema | Escala | Indicadores | Separación (px) |\n|---|---|---|---|---|---|\n'+rows.join('\n')+'\n');
await t('320×568, letra muy grande y dos indicadores', async()=>{ const p = await open(320,568,{vigia_result_mode:'avanzado',vigia_private_mode:'1',vigia_local_only:'1',vigia_text_size:'xlarge'});
  await p.evaluate(()=>document.body.classList.add('text-xlarge')); await p.waitForTimeout(200); assert.equal(await wide(p), false);
  assert.equal(await p.evaluate(()=>document.getElementById('faro-help').nextElementSibling.className.includes('tech-wrap')), true);
  if(shots) await p.screenshot({path:`${shots}/320-letra-grande.png`, fullPage:true}); await p.context().close(); });
await t('incidente en una pulsación', async()=>{ const p = await open(390,844); await p.click('#faro-help'); assert.equal(await active(p),'panel-incidente'); await p.context().close(); });
await t('seis destinos, Enter/Espacio, Atrás con foco', async()=>{ const p = await open(390,844,{vigia_result_mode:'avanzado'});
  const want = ['#url','#sms/text','#email','#archivos/image','#apps','#archivos/qr'];
  for(let i=0;i<6;i++){ const c = p.locator('.tech-cell').nth(i); await c.focus(); await p.keyboard.press(i%2?'Space':'Enter'); await p.waitForTimeout(150);
    assert.equal(await hash(p), want[i]); await p.goBack(); await p.waitForTimeout(150); assert.equal(await active(p),'panel-inicio');
    assert.equal(await c.evaluate(e=>e===document.activeElement), true, 'foco '+i); }
  if(shots){ await p.locator('.tech-cell').first().focus(); await p.keyboard.press('Tab'); await p.screenshot({path:`${shots}/foco-celda.png`}); await p.click('#nav-toggle-btn'); await p.screenshot({path:`${shots}/menu-abierto.png`}); }
  await p.context().close(); });
await t('recarga en QR y hashes antiguos o desconocidos', async()=>{ const p = await open(390,844,{},'#archivos/qr'); await p.reload(); await p.waitForTimeout(500);
  assert.equal(await hash(p),'#archivos/qr'); assert.equal(await p.evaluate(()=>[...document.querySelectorAll('video')].some(v=>v.srcObject)), false);
  for(const h of ['url','sms','email','archivos']){ await p.goto(url+'#'+h); await p.waitForTimeout(200); assert.equal(await active(p),'panel-'+h); }
  await p.goto(url+'?x=1#nada'); await p.waitForTimeout(400); assert.equal(await active(p),'panel-inicio'); await p.context().close(); });
await t('movimiento reducido sin transición y sin conexión', async()=>{ const p = await open(390,844,{vigia_no_motion:'1'});
  assert.equal(await p.evaluate(()=>getComputedStyle(document.querySelector('.faro-bg'),'::after').transitionDuration), '0s');
  const sw = await p.evaluate(()=>Promise.race([navigator.serviceWorker.ready.then(()=>true), new Promise(r=>setTimeout(()=>r(false),8000))])); assert.ok(sw,'el Service Worker no llegó a activarse'); await p.waitForTimeout(1500); await p.context().setOffline(true); await p.reload(); await p.waitForTimeout(500);
  assert.equal(await p.evaluate(async()=>(await fetch('assets/faro/torre-movil-sencillo-dia.svg')).ok), true); await p.context().close(); });
await t('sin conexión: las 16 capas y el cambio de modo y tema', async()=>{ const p = await open(390,844);
  await p.evaluate(()=>navigator.serviceWorker.ready); await p.waitForTimeout(1500); await p.context().setOffline(true); await p.reload(); await p.waitForTimeout(500);
  const bad = await p.evaluate(async()=>{ const out=[]; for(const c of ['torre','mar']) for(const d of ['movil','escritorio']) for(const m of ['sencillo','tecnico']) for(const x of ['dia','noche']){ const u=`assets/faro/${c}-${d}-${m}-${x}.svg`; if(!(await fetch(u).then(r=>r.ok,()=>false))) out.push(u); } return out; });
  assert.deepEqual(bad, []); await p.click('#theme-toggle-btn'); await p.evaluate(()=>document.body.classList.add('mode-avanzado')); await p.waitForTimeout(500);
  const g = await geo(p); assert.ok(g.art <= g.h+1); await p.context().close(); });
await br.close(); srv.close(); process.exit(fail?1:0);
