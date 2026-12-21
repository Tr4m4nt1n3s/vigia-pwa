// v237: Inicio Faro, cabecera y rutas panel/submodo. Con SHOTS=dir guarda capturas.
import path from 'node:path'; import { startServer } from './static-server.mjs'; import assert from 'node:assert';
import { chromium } from 'playwright';
const root = path.resolve(process.argv[2] || '.'), shots = process.env.SHOTS;
const srv = await startServer(root);
const url = `http://127.0.0.1:${srv.address().port}/`, br = await chromium.launch(); let fail = 0;
async function open(w,h,store={},hash=''){
  const ctx = await br.newContext({ viewport:{width:w,height:h} });
  await ctx.addInitScript(s=>{ if(sessionStorage.seeded) return; sessionStorage.seeded=1; localStorage.setItem('vigia_onboarding_done','1'); localStorage.setItem('vigia_onboarding_seen','1'); for(const k in s) localStorage.setItem(k,s[k]); }, store);
  const p = await ctx.newPage(); await p.goto(url+hash); await p.waitForTimeout(500);
  const skip = p.locator('.onboarding-modal button', { hasText:/saltar|omitir|cerrar|entendido/i }); if(await skip.count()) await skip.first().click();
  return p;
}
async function t(name,fn){ try{ await fn(); console.log('PASS '+name); }catch(e){ fail++; console.log('FAIL '+name+': '+e.message.split('\n')[0]); } }
const wide = p => p.evaluate(()=>document.documentElement.scrollWidth > innerWidth);
const hash = p => p.evaluate(()=>location.hash), active = p => p.evaluate(()=>document.querySelector('section.panel.active').id);
for(const [w,h] of [[390,844],[1280,800]]) for(const mode of ['basico','avanzado']) for(const theme of ['claro','oscuro']){
  await t(`vista ${w} ${mode} ${theme}`, async()=>{ const p = await open(w,h,{vigia_result_mode:mode,vigia_color_theme:theme});
    assert.equal(await wide(p), false); assert.equal(await p.locator('.tech-cell:visible').count(), mode==='avanzado'?6:0);
    if(shots) await p.screenshot({path:`${shots}/${w}-${mode}-${theme}.png`}); await p.context().close(); });
}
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
  assert.equal(await p.evaluate(()=>getComputedStyle(document.querySelector('.faro-scene'),'::after').transitionDuration), '0s');
  const sw = await p.evaluate(()=>Promise.race([navigator.serviceWorker.ready.then(()=>true), new Promise(r=>setTimeout(()=>r(false),8000))])); assert.ok(sw,'el Service Worker no llegó a activarse'); await p.waitForTimeout(1500); await p.context().setOffline(true); await p.reload(); await p.waitForTimeout(500);
  assert.equal(await p.evaluate(async()=>(await fetch('assets/faro/faro-movil-sencillo-dia.svg')).ok), true); await p.context().close(); });
await br.close(); srv.close(); process.exit(fail?1:0);
