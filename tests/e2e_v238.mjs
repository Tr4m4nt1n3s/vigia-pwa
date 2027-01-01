// v238: Comprobar agrupado, formularios Horizonte, orden de Inicio Técnico, pegado, errores, cámara, sin conexión. SHOTS=dir guarda capturas.
import fs from 'node:fs'; import path from 'node:path'; import assert from 'node:assert';
import { startServer } from './static-server.mjs'; import { chromium } from 'playwright';
const root = path.resolve(process.argv[2] || '.'), shots = process.env.SHOTS; if(shots) fs.mkdirSync(shots, { recursive:true });
const srv = await startServer(root), url = `http://127.0.0.1:${srv.address().port}/`, br = await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{});
let fail = 0, total = 0; const errors = [], external = [];
/* Sincronización determinista: se espera al estado de la interfaz, no a un tiempo fijo. */
const frames = p => p.evaluate(async () => { await document.fonts.ready; await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))); });
const step = async (p, how) => { const from = p.url(); await p[how](); await p.waitForFunction(u => location.href !== u, from); await frames(p); };   // Atrás/Adelante
const go = async (p, hash) => { await p.evaluate(async h => { if(location.hash.slice(1) !== h){ const changed = new Promise(r => addEventListener('hashchange', r, { once:true })); location.hash = h; await changed; } }, hash); await frames(p); };
const ready = async p => { await p.waitForFunction(() => document.querySelector('.hz-layout') && document.querySelector('section.panel.active')); await frames(p); };
const animated = p => p.evaluate(() => Promise.all(document.getAnimations().filter(a => a.effect.getTiming().iterations !== Infinity).map(a => a.finished.catch(() => {}))));
const onPanel = async (p, id) => { await p.waitForFunction(i => document.querySelector('section.panel.active')?.id === i, id); await frames(p); };
/* Recorre tamaños × vistas dentro de la página (sin un viaje a Playwright por paso) y devuelve un estado por combinación. */
const sweep = (p, fn, sizes, views, resize) => p.evaluate(async ({ fn, sizes, views, resize }) => {
  await document.fonts.ready;
  const frames = () => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))), out = [];
  for(const size of sizes) for(const view of views){
    document.body.classList.remove('text-large','text-xlarge'); if(size) document.body.classList.add(size);
    if(location.hash.slice(1) !== view){ const changed = new Promise(r => addEventListener('hashchange', r, { once:true })); location.hash = view; await changed; }
    scrollTo(0, 0); if(resize) dispatchEvent(new Event('resize')); await frames();
    out.push({ size, view, r: window[fn]() });
  }
  return out;
}, { fn, sizes, views, resize });
async function open(w, h, { theme='claro', mode='basico', size, hash='#analizar', sw='block', init } = {}){
  const ctx = await br.newContext({ viewport:{ width:w, height:h }, serviceWorkers:sw });
  await ctx.addInitScript(s => { localStorage.setItem('vigia_onboarding_done','1'); localStorage.setItem('vigia_onboarding_seen','1'); localStorage.setItem('vigia_color_theme',s.theme); localStorage.setItem('vigia_result_mode',s.mode); }, { theme, mode });
  if(init) await ctx.addInitScript(init);
  const p = await ctx.newPage(); p.on('pageerror', e => errors.push(e.message)); p.on('request', r => { if(!r.url().startsWith(url) && !/^(data|blob):/.test(r.url())) external.push(r.url()); });
  await p.goto(url + hash); await ready(p);
  if(size) await p.evaluate(s => document.body.classList.add(s), size);
  return p;
}
const ONLY = process.env.ONLY ? new RegExp(process.env.ONLY, 'i') : null;
const GROUPS = { 'cabecera-solapes':/^cabecera sin superposiciones/, 'cabecera-identica':/^cabecera global/, 'resto':/^(?!cabecera sin superposiciones|cabecera global)/ };
const GRUPO = process.env.GRUPO; if(GRUPO && !GROUPS[GRUPO]) throw new Error('GRUPO desconocido: ' + GRUPO);
const EVERY_GROUP = /^sin (errores de página|peticiones externas)/;   // vigilan lo ocurrido en su propio proceso: van en todos los grupos
let ran = 0;   // permite ejecutar por tandas
async function t(name, fn){
  if(!EVERY_GROUP.test(name)){
    if(Object.values(GROUPS).filter(r => r.test(name)).length !== 1) throw new Error('caso sin grupo único: ' + name);
    if((GRUPO && !GROUPS[GRUPO].test(name)) || (ONLY && !ONLY.test(name))) return;
    ran++;
  }
  total++; try{ await fn(); console.log('PASS ' + name); }catch(e){ fail++; console.log('FAIL ' + name + ': ' + e.message.split('\n').slice(0,3).join(' ')); } }
const done = p => p.context().close();
const shot = async (p, name) => { if(shots) await p.screenshot({ path:path.join(shots, name + '.png'), fullPage:true }); };
const ROUTES = ['sms/text','email','url','archivos/qr','archivos/image','apps'];
const sel = k => { const [r,s] = k.split('/'); return `#analizar-grid [data-route="${r}"]` + (s ? `[data-submode="${s}"]` : ''); };

await t('orden de Comprobar (por familias) y de Inicio Técnico', async () => {
  const p = await open(390, 844, { mode:'avanzado' });
  const order = s => p.$$eval(s, a => a.map(b => b.dataset.route + (b.dataset.submode ? '/' + b.dataset.submode : '')));
  assert.deepEqual(await order('#analizar-grid [data-short]'), ROUTES);
  assert.deepEqual(await order('#tech-panel .tech-cell'), ['url','sms/text','email','archivos/image','apps','archivos/qr']);
  await done(p);
});
for(const k of ROUTES) await t(`destino ${k}, atrás y retorno del foco`, async () => {
  const p = await open(390, 844); await p.focus(sel(k)); await p.keyboard.press('Enter'); const [r] = k.split('/'); await onPanel(p, 'panel-' + r);
  assert.equal(await p.evaluate(() => document.querySelector('section.panel.active').id), 'panel-' + r);
  if(k === 'archivos/qr') assert.equal(await p.textContent('#panel-archivos .hz-head h2'), 'Código QR');
  await p.click(`#panel-${r} .contextual-back-btn`); await onPanel(p, 'panel-analizar');
  assert.equal(await p.evaluate(s => document.activeElement === document.querySelector(s), sel(k)), true); await done(p);
});
await t('Salvavidas desde Comprobar con teclado', async () => {
  const p = await open(390,844);
  assert.equal(await p.locator('#hz-doubt-btn,#hz-doubt-text').count(),0);
  assert.equal(await p.locator('#analizar-grid > :first-child').getAttribute('data-route'),'incidente');
  await p.focus(sel('incidente')); await p.keyboard.press('Enter'); await onPanel(p,'panel-incidente');
  assert.equal(await p.locator('.sv-tile:visible').count(),6);
  await p.focus('.sv-tile[data-theme="1"]'); await p.keyboard.press('Enter');
  assert.equal(await p.evaluate(()=>document.activeElement.matches('.sv-group summary')),true);
  await p.focus('#sv-back'); await p.keyboard.press('Enter');
  assert.equal(await p.evaluate(()=>document.activeElement.dataset.theme),'1');
  await p.click('#panel-incidente .contextual-back-btn'); await onPanel(p,'panel-analizar'); await done(p);
});
await t('selector de método: cambia bloque, ayuda y ruta; conserva lo escrito', async () => {
  const p = await open(1280, 850, { hash:'#email' });
  await p.fill('#sender-addr', 'x').catch(()=>{}); await p.selectOption('#hz-method-email', 'sender'); await p.fill('#sender-addr', 'aviso@tienda.example');
  assert.equal(await p.textContent('#panel-email .hz-help-method'), 'Solo el remitente'); assert.equal(await p.evaluate(() => location.hash), '#email/sender');
  await p.selectOption('#hz-method-email', 'eml'); await p.selectOption('#hz-method-email', 'sender'); assert.equal(await p.inputValue('#sender-addr'), 'aviso@tienda.example');
  await go(p, 'apps/netlog'); assert.equal(await p.inputValue('#hz-method-apps'), 'netlog'); await done(p);
});
await t('SMS: campo vacío con error asociado; datos ficticios llegan a resultados', async () => {
  const p = await open(390, 844, { hash:'#sms' }); await p.click('#sms-analyze-btn');
  assert.equal(await p.getAttribute('#sms-text','aria-invalid'), 'true'); assert.equal(await p.getAttribute('#sms-text','aria-describedby'), 'sms-text-error'); assert.equal(await p.isVisible('#sms-text-error'), true);
  await shot(p, '20-sms-vacio-390'); await p.fill('#sms-text', 'Su paquete esta retenido, pague en http://correos-tasas.tk/abc'); assert.equal(await p.getAttribute('#sms-text','aria-invalid'), null);
  await p.click('#sms-analyze-btn'); await p.waitForSelector('#sms-results .verdict'); await shot(p, '21-sms-resultado-390'); await done(p);
});
await t('pegar: solo al pulsar, teléfono con + y espacios', async () => {
  const p = await open(390, 844, { hash:'#sms/phone', init:() => { window.__reads = 0; Object.defineProperty(navigator,'clipboard',{ configurable:true, value:{ readText:async () => { window.__reads++; return '+34  600 000 000\n'; } } }); } });
  assert.equal(await p.evaluate(() => window.__reads), 0); await p.click('[data-paste="phone-input"]');
  assert.equal(await p.inputValue('#phone-input'), '+34 600 000 000'); assert.equal(await p.getAttribute('#phone-input','type'), 'tel'); await done(p);
});
const clip = text => `window.__reads=0; window.__clip=${JSON.stringify(text)}; Object.defineProperty(navigator,'clipboard',{configurable:true,value:{readText:async()=>{window.__reads++; if(window.__clip===null) throw new DOMException('no','NotAllowedError'); return window.__clip;}}});`;
const stored = p => p.evaluate(() => JSON.stringify([Object.entries(localStorage).sort(), Object.entries(sessionStorage).sort()]));
const PASTE = [['#sms','sms-text','Texto ya escrito'],['#sms/phone','phone-input','+34 600 000 000'],['#url','url-input','https://tienda.example/pedido']];
for(const [hash, id, prev] of PASTE){
  for(const [label, value, msg] of [['denegado', null, /No se pudo pegar/], ['vacío', '', /No hay texto/]]) await t(`pegar ${label} en ${id}: conserva el contenido, sin marcarlo inválido`, async () => {
    const p = await open(390, 844, { hash, init:clip(value) }); await p.fill('#' + id, prev); await p.click(`[data-paste="${id}"]`);
    assert.match(await p.textContent(`#${id}-paste-msg`), msg); assert.match(await p.textContent(`#${id}-paste-msg`), /teclado|menú/);
    assert.equal(await p.inputValue('#' + id), prev); assert.equal(await p.getAttribute('#' + id, 'aria-invalid'), null);
    assert.equal(await p.getAttribute(`[data-paste="${id}"]`, 'aria-describedby'), id + '-paste-msg'); assert.equal(await p.getAttribute(`#${id}-paste-msg`, 'role'), 'status');
    if(label === 'denegado') await shot(p, `40-pegar-denegado-${id}`); await done(p);
  });
}
await t('sin lecturas automáticas: carga, cambio de método, foco, escritura, teclado y análisis', async () => {
  const p = await open(390, 844, { hash:'#sms', init:clip('no debe leerse') });
  for(const h of ['sms/phone','url','email','analizar','sms/text']){ await go(p, h); }
  await p.focus('#sms-text'); await p.keyboard.type('hola'); await p.keyboard.press('Control+V'); await p.click('#sms-analyze-btn'); await p.waitForSelector('#sms-results > *');
  assert.equal(await p.evaluate(() => window.__reads), 0); await done(p);
});
for(const [hash, id] of [['#sms','sms-text'], ['#url','url-input']]) await t(`pegar en ${id}: respeta cursor y selección parcial`, async () => {
  const p = await open(390, 844, { hash, init:clip('NUEVO') });
  await p.fill('#' + id, 'uno dos tres'); await p.$eval('#' + id, e => e.setSelectionRange(4, 4)); await p.click(`[data-paste="${id}"]`); assert.equal(await p.inputValue('#' + id), 'uno NUEVOdos tres');
  await p.fill('#' + id, 'uno dos tres'); await p.$eval('#' + id, e => e.setSelectionRange(4, 7)); await p.click(`[data-paste="${id}"]`); assert.equal(await p.inputValue('#' + id), 'uno NUEVO tres');
  assert.deepEqual(await p.$eval('#' + id, e => [e.selectionStart, e.selectionEnd]), [9, 9]); await done(p);
});
await t('pegar en teléfono: no concatena números', async () => {
  const p = await open(390, 844, { hash:'#sms/phone', init:clip('+34 611 111 111') }), btn = '[data-paste="phone-input"]', val = () => p.inputValue('#phone-input');
  await p.fill('#phone-input', '+34 600 000 000'); await p.click(btn); assert.equal(await val(), '+34 600 000 000'); assert.match(await p.textContent('#phone-input-paste-msg'), /Selecciónalo/);
  await p.$eval('#phone-input', e => e.select()); await p.click(btn); assert.equal(await val(), '+34 611 111 111'); assert.equal(await p.textContent('#phone-input-paste-msg'), '');
  for(const many of ['600000000\n700000000', '600000000 700000000', '+34600000000 +34700000000']){ await p.fill('#phone-input', ''); await p.evaluate(v => { window.__clip = v; }, many); await p.click(btn); assert.equal(await val(), '', many); assert.match(await p.textContent('#phone-input-paste-msg'), /más de un número/); }
  await p.fill('#phone-input', '+34 600 000 000'); await p.$eval('#phone-input', e => e.setSelectionRange(12, 15)); await p.evaluate(() => { window.__clip = '999'; }); await p.click(btn); assert.equal(await val(), '+34 600 000 999'); await done(p);
});
await t('pegar no analiza, no guarda ni registra el contenido', async () => {
  const p = await open(390, 844, { hash:'#sms', init:clip('SECRETO-ficticio http://ejemplo.tk') }), logs = []; p.on('console', m => logs.push(m.text()));
  const before = await stored(p); await p.click('[data-paste="sms-text"]'); await p.waitForFunction(() => document.getElementById('sms-text').value.includes('SECRETO')); await p.waitForTimeout(400);   // ventana acotada para comprobar que NO ocurre nada más
  assert.equal(await stored(p), before); assert.equal((await p.textContent('#sms-results')).trim(), ''); assert.ok(!logs.some(l => l.includes('SECRETO'))); await done(p);
});
await t('pegado manual con el teclado: sigue disponible y no usa la API del portapapeles', async () => {
  const p = await open(390, 844, { hash:'#url', init:clip(null) });
  await p.fill('#url-input', 'https://tienda.example'); await p.$eval('#url-input', e => { e.focus(); e.select(); }); await p.keyboard.press('Control+C');
  await p.fill('#url-input', ''); await p.focus('#url-input'); await p.keyboard.press('Control+V');
  assert.equal(await p.inputValue('#url-input'), 'https://tienda.example'); assert.equal(await p.evaluate(() => window.__reads), 0); await done(p);
});
await t('errores: limpiar no borra un aria-describedby previo', async () => {
  const p = await open(390, 844, { hash:'#sms' }); await p.$eval('#sms-text', e => e.setAttribute('aria-describedby', 'share-status'));
  await p.click('#sms-analyze-btn'); assert.equal(await p.getAttribute('#sms-text','aria-describedby'), 'share-status sms-text-error');
  await p.fill('#sms-text', 'x'); assert.equal(await p.getAttribute('#sms-text','aria-describedby'), 'share-status'); await p.click('#sms-clear-btn'); assert.equal(await p.getAttribute('#sms-text','aria-describedby'), 'share-status'); await done(p);
});
await t('archivo: el nombre aparece en la tarjeta y Limpiar lo quita', async () => {
  const p = await open(390, 844, { hash:'#archivos/doc' }); await p.setInputFiles('#doc-file', { name:'ficticio.pdf', mimeType:'application/pdf', buffer:Buffer.from('%PDF-1.4\n%%EOF') });
  assert.equal(await p.textContent('#doc-file-name'), 'ficticio.pdf'); await p.click('#doc-clear-btn'); await p.waitForFunction(() => !document.getElementById('doc-file-name').textContent); assert.equal(await p.textContent('#doc-file-name'), ''); await done(p);
});
for(const [name, label] of [['NotAllowedError', /Permiso de cámara denegado/], ['NotFoundError', /Cámara no disponible/]]) await t('cámara: ' + name, async () => {
  const p = await open(390, 844, { hash:'#archivos/qr', init:`window.__gum=0; Object.defineProperty(navigator,'mediaDevices',{configurable:true,value:{getUserMedia:async()=>{window.__gum++; throw new DOMException('x','${name}');}}});` });
  assert.equal(await p.evaluate(() => window.__gum), 0); await p.click('#qr-live-btn'); await p.waitForFunction(() => /[Cc]ámara/.test(document.getElementById('archivos-results').textContent));
  assert.match(await p.textContent('#archivos-results'), label); await shot(p, '23-camara-' + name); await done(p);
});
const VIEWS = ['analizar','sms','sms/phone','email','email/shot','email/sender','url','url/ip','url/dns','archivos/qr','archivos/image','archivos/exe','archivos/archive','archivos/doc','apps','apps/file','apps/store','apps/netlog'];
for(const [w,h] of [[320,640],[390,844],[430,932],[768,1024],[844,390],[1024,768],[1280,850],[1912,1000]]) for(const size of [undefined,'text-xlarge']) await t(`sin desplazamiento horizontal y controles ≥44 px · ${w}×${h}${size?' · Muy grande':''}`, async () => {
  const p = await open(w, h, { size, mode: size ? 'avanzado' : 'basico' }), bad = [];
  for(const v of VIEWS){ await go(p, v);
    const r = await p.evaluate(() => ({ wide: document.documentElement.scrollWidth - innerWidth,
      small: [...document.querySelectorAll('section.panel.active :is(button,select,input,textarea,summary,.hz-input + label)')].filter(e => !e.matches('.hz-input,[type=checkbox],[type=radio]') && e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden').map(e => { const b = e.getBoundingClientRect(); return b.width < 43.5 || b.height < 43.5 ? (e.id || e.textContent.trim().slice(0,30)) + ` ${Math.round(b.width)}×${Math.round(b.height)}` : null; }).filter(Boolean) }));
    if(r.wide > 0 || r.small.length) bad.push([v, r]); }
  if(bad.length) console.log('DETALLE', JSON.stringify(bad.map(([v,r])=>[v,r.wide,r.small]))); assert.deepEqual(bad, []); await done(p);
});
await t('contraste AA del texto en ambos temas y modos', async () => {
  const bad = [];
  for(const theme of ['claro','oscuro']) for(const mode of ['basico','avanzado']){
    const p = await open(1280, 850, { theme, mode });
    for(const v of VIEWS){ await go(p, v);
      bad.push(...await p.evaluate(tag => {
        const rgb = s => (s.match(/[\d.]+/g) || []).map(Number), lum = c => { const [r,g,b] = c.map(x => { x/=255; return x <= .04045 ? x/12.92 : ((x+.055)/1.055)**2.4; }); return .2126*r+.7152*g+.0722*b; };
        const bg = e => { for(; e; e = e.parentElement){ const s = getComputedStyle(e); if(e.matches('.hz-help-art,.hz-head') && s.backgroundImage !== 'none') return [14,101,91]; const c = rgb(s.backgroundColor); if(c.length && (c.length < 4 || c[3] > .5)) return c.slice(0,3); } return [255,255,255]; };
        return [...document.querySelectorAll('section.panel.active :is(h2,h3,p,label,button,summary,span,small)')].filter(e => e.getClientRects().length && !e.closest('.vg-sr') && [...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim())).map(e => { const a = lum(rgb(getComputedStyle(e).color).slice(0,3)), b = lum(bg(e)), r = (Math.max(a,b)+.05)/(Math.min(a,b)+.05); return r < 4.5 ? `${tag} ${e.textContent.trim().slice(0,30)} ${r.toFixed(2)}` : null; }).filter(Boolean);
      }, `${theme}/${mode}/${v}`)); }
    await done(p); }
  if(bad.length) console.log('DETALLE', JSON.stringify([...new Set(bad)].slice(0,30))); assert.equal(bad.length, 0);
});
await t('sin conexión: recarga con Service Worker y recursos v238 en caché', async () => {
  const p = await open(1280, 850, { sw:'allow', hash:'#sms' }); await p.evaluate(() => navigator.serviceWorker.ready); await p.waitForFunction(async () => { const k = []; for(const n of await caches.keys()) for(const r of await (await caches.open(n)).keys()) k.push(r.url); return ['js/ui/horizonte.js','assets/faro/ondas-noche.svg'].every(f => k.some(u => u.endsWith(f))); }); await p.reload(); await ready(p);
  await p.context().setOffline(true); await p.reload(); await ready(p);
  assert.equal(await p.isVisible('#hz-method-email') || await p.isVisible('#panel-sms .hz-help-art'), true);
  const keys = await p.evaluate(async () => { const out = []; for(const n of await caches.keys()) for(const r of await (await caches.open(n)).keys()) out.push(r.url); return out; });
  for(const f of ['js/ui/horizonte.js','assets/faro/ondas-dia.svg','assets/faro/ondas-noche.svg']) assert.ok(keys.some(k => k.endsWith(f)), f); await done(p);
});
if(shots){
  for(const [w,h,d] of [[390,844,'movil'],[1280,850,'escritorio']]) for(const theme of ['claro','oscuro']) for(const mode of ['basico','avanzado']){
    const p = await open(w, h, { theme, mode }); const tag = `${d}-${theme}-${mode === 'basico' ? 'sencillo' : 'tecnico'}`;
    await shot(p, `01-comprobar-${tag}`); await p.click(sel('incidente')); await onPanel(p,'panel-incidente'); await shot(p, `02-salvavidas-${tag}`); await go(p,'analizar');
    for(const v of ['sms','sms/phone','email','url','archivos/qr','archivos/doc','apps']){ await go(p, v); await animated(p); await p.evaluate(() => document.activeElement.blur()); await shot(p, `10-${v.replace('/','-')}-${tag}`); }
    await done(p); }
  for(const [w,h,size,n] of [[320,640,'text-xlarge','30-320-muy-grande'],[844,390,undefined,'31-horizontal'],[640,425,undefined,'32-equivalente-zoom-200'],[1912,1000,undefined,'33-1912']]){
    const p = await open(w, h, { size, hash:'#email' }); await p.click('#panel-email .hz-help-toggle').catch(()=>{}); await shot(p, n + '-correo'); await done(p); }
}
/* Cabecera global: rectángulos reales (el texto se mide con Range, no por la caja). */
const overlaps = () => {
  const textRect = e => { const r = document.createRange(); r.selectNodeContents(e); return r.getBoundingClientRect(); };
  const items = [['marca', document.querySelector('.brand-mark')], ['nombre', document.querySelector('.brand h1'), true], ['modo', document.querySelector('.mode-badge')],
    ['tema', document.getElementById('theme-toggle-btn')], ['menú', document.getElementById('nav-toggle-btn')], ...['private-mode-chip','local-only-chip'].map(i => [i, document.getElementById(i)])]
    .filter(([, e]) => e.getClientRects().length).map(([n, e, text]) => [n, text ? textRect(e) : e.getBoundingClientRect()]);
  const bad = [];
  items.forEach(([n, a], i) => { if(a.left < -0.5 || a.right > innerWidth + 0.5 || !a.width) bad.push('fuera:' + n); for(const [m, b] of items.slice(i + 1)) if(Math.min(a.right, b.right) - Math.max(a.left, b.left) > 0.5 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 0.5) bad.push(n + '×' + m); });
  if(document.documentElement.scrollWidth > innerWidth) bad.push('desplazamiento horizontal');
  const menu = document.getElementById('nav-toggle-btn'); if(menu.getClientRects().length && !/sección actual \S/.test(menu.getAttribute('aria-label'))) bad.push('menú sin nombre');
  return { bad, names: items.map(x => x[0]) };
};
for(const w of [320,360,375,390,430,768]) await t(`cabecera sin superposiciones a ${w} px (modos, temas, tamaños, indicadores)`, async () => {
  const bad = []; let combos = 0;
  for(const mode of ['basico','avanzado']) for(const theme of ['claro','oscuro']) for(const [priv, local] of [[0,0],[1,0],[0,1],[1,1]]){
    const p = await open(w, 800, { mode, theme, init:`window.__ov=${overlaps}; localStorage.setItem('vigia_private_mode','${priv}'); localStorage.setItem('vigia_local_only','${local}');` });
    for(const { size, view, r } of await sweep(p, '__ov', ['', 'text-large', 'text-xlarge'], ['inicio','analizar','historial','guia','ajustes','contacto','sms'], true)){
      combos++;
      if(priv && !r.names.includes('private-mode-chip') || local && !r.names.includes('local-only-chip')) r.bad.push('falta indicador');
      if(!['marca','nombre','modo','tema'].every(n => r.names.includes(n))) r.bad.push('falta elemento');
      if(r.bad.length) bad.push(`${mode}/${theme}/${priv}${local}/${size || 'normal'}/${view}: ${r.bad}`);
    }
    if(shots && mode === 'basico' && priv && local && (w === 320 || (theme === 'claro' && [390,768].includes(w)))){ await go(p, 'analizar'); await animated(p); await p.screenshot({ path:path.join(shots, `50-cabecera-${w}-${theme}.png`) }); }
    await done(p);
  }
  if(bad.length) console.log(`DETALLE ${w}: ${bad.length}/${combos}`, bad.slice(0,6));
  assert.equal(combos, 336); assert.equal(bad.length, 0);
});
/* ---------- Cabecera Faro global y menú ---------- */
const NAV_VIEWS = ['inicio','analizar','sms','historial','guia','ajustes','contacto','email'];
const headerState = () => {
  const vis = e => e && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
  const box = e => { const r = e.getBoundingClientRect(); return [r.x, r.y + scrollY, r.width, r.height].map(Math.round); };
  const style = e => { const s = getComputedStyle(e); return [s.color, s.backgroundColor, s.borderRadius, s.borderBottomWidth, s.fontSize, s.fontWeight, s.fontFamily].join('|'); };
  const tabs = [...document.querySelectorAll('#nav-tabs-list [role="tab"]')], mobile = innerWidth <= 680, bad = [];
  const parts = ['.brand-mark','.brand h1','.mode-badge','#theme-toggle-btn', mobile ? '#nav-toggle-btn' : '#nav-tabs-list'].map(s => document.querySelector(s));
  if(!parts.every(vis)) bad.push('falta elemento');
  const toggle = document.getElementById('nav-toggle-btn');
  if(mobile){
    if(tabs.some(vis)) bad.push('menú cerrado con opciones visibles');
    if(vis(document.querySelector('.nav-toggle-label'))) bad.push('nombre de sección visible');
    if(toggle.getAttribute('aria-expanded') !== 'false') bad.push('aria-expanded');
  } else {
    if(vis(toggle)) bad.push('botón de menú en escritorio');
    const rects = tabs.map(x => x.getBoundingClientRect());
    tabs.forEach((x, i) => { const a = rects[i]; if(!vis(x) || a.left < -.5 || a.right > innerWidth + .5 || x.scrollWidth > x.clientWidth + 1) bad.push('recortada:' + x.id);
      if(vis(x.querySelector('.tab-icon'))) bad.push('icono:' + x.id);
      for(const b of [...rects.slice(i + 1), ...['.brand','#theme-toggle-btn'].map(s => document.querySelector(s).getBoundingClientRect())]) if(Math.min(a.right,b.right) - Math.max(a.left,b.left) > .5 && Math.min(a.bottom,b.bottom) - Math.max(a.top,b.top) > .5) bad.push('solapa:' + x.id); });
    const list = document.getElementById('nav-tabs-list'); if(list.scrollWidth > list.clientWidth + 1) bad.push('desplazamiento en pestañas');
  }
  for(const e of [toggle, document.getElementById('theme-toggle-btn'), ...tabs].filter(vis)){ const r = e.getBoundingClientRect(); if(r.width < 43.5 || r.height < 43.5) bad.push('<44:' + e.id); }
  const selected = tabs.find(x => x.getAttribute('aria-selected') === 'true'), other = tabs.find(x => x !== selected);
  return { bad, selected: selected.dataset.tab, sig: JSON.stringify({ boxes: parts.map(box), tabs: mobile ? [] : tabs.map(box), h1: style(parts[1]), badge: style(parts[2]), theme: style(parts[3]), on: mobile ? '' : style(selected), off: mobile ? '' : style(other) }) };
};
for(const w of [320,360,375,390,430,680,681,768,1024,1280,1440,1920]) await t(`cabecera global idéntica a Inicio a ${w} px (modos, temas, tamaños, indicadores)`, async () => {
  const bad = []; let combos = 0;
  for(const mode of ['basico','avanzado']) for(const theme of ['claro','oscuro']) for(const [priv, local] of [[0,0],[1,0],[0,1],[1,1]]){
    const p = await open(w, 800, { mode, theme, hash:'#inicio', init:`window.__hs=${headerState}; localStorage.setItem('vigia_private_mode','${priv}'); localStorage.setItem('vigia_local_only','${local}');` });
    await p.evaluate(() => { const s = new CSSStyleSheet(); s.replaceSync('*,*::before,*::after{transition:none!important}'); document.adoptedStyleSheets = [...document.adoptedStyleSheets, s]; });   // medir el estado final, no a mitad de la transición
    let ref;
    for(const { size, view, r } of await sweep(p, '__hs', ['', 'text-large', 'text-xlarge'], NAV_VIEWS, false)){
      combos++;
      const expected = ['sms','email'].includes(view) ? 'analizar' : view;
      if(r.selected !== expected) r.bad.push('activa:' + r.selected);
      if(view === 'inicio') ref = r.sig; else if(r.sig !== ref){ const a = JSON.parse(ref), b = JSON.parse(r.sig); r.bad.push('distinta de Inicio: ' + Object.keys(a).filter(k => JSON.stringify(a[k]) !== JSON.stringify(b[k])).map(k => `${k} ${JSON.stringify(a[k])}→${JSON.stringify(b[k])}`).join('; ').slice(0,300)); }
      if(r.bad.length) bad.push(`${mode}/${theme}/${priv}${local}/${size || 'normal'}/${view}: ${r.bad}`);
    }
    await done(p);
  }
  if(bad.length) console.log(`DETALLE ${w}: ${bad.length}/${combos}`, bad.slice(0,5));
  assert.equal(combos, 384); assert.equal(bad.length, 0);
});
const active = p => p.evaluate(() => document.activeElement.id);
const menuOpen = p => p.isVisible('#nav-tab-contacto');
for(const theme of ['claro','oscuro']) await t(`menú móvil con teclado: cerrado, abrir, flechas, Escape, Intro (${theme})`, async () => {
  const p = await open(390, 844, { theme, hash:'#historial' }), seen = [];
  for(let i = 0; i < 60; i++){ await p.keyboard.press('Tab'); seen.push(await active(p)); }
  assert.deepEqual(seen.filter(x => x.startsWith('nav-tab-')), []); assert.equal(await menuOpen(p), false);
  assert.equal(await p.getByRole('tab', { name:'Contacto' }).count(), 0);
  await p.focus('#nav-toggle-btn'); await p.keyboard.press('Enter');
  assert.equal(await p.getAttribute('#nav-toggle-btn','aria-expanded'), 'true'); assert.equal(await p.getAttribute('#nav-toggle-btn','aria-controls'), 'nav-tabs-list'); assert.equal(await active(p), 'nav-tab-historial');
  await p.keyboard.press('ArrowRight'); assert.equal(await active(p), 'nav-tab-guia'); assert.equal(await menuOpen(p), true);
  assert.notEqual(await p.$eval('#nav-tab-guia', e => getComputedStyle(e).outlineStyle), 'none');
  await p.keyboard.press('ArrowLeft'); await p.keyboard.press('End'); assert.equal(await active(p), 'nav-tab-contacto');
  await p.keyboard.press('Shift+Tab'); assert.equal(await active(p), 'nav-tab-historial'); await p.keyboard.press('Tab');   // una sola parada de tabulación; Escape cierra también desde fuera
  await p.keyboard.press('Escape'); assert.equal(await menuOpen(p), false); assert.equal(await active(p), 'nav-toggle-btn'); assert.equal(await p.getAttribute('#nav-toggle-btn','aria-expanded'), 'false');
  await p.keyboard.press('Enter'); await p.keyboard.press('ArrowRight'); await p.keyboard.press('Enter'); await onPanel(p, 'panel-guia');
  assert.equal(await p.evaluate(() => location.hash), '#guia'); assert.equal(await menuOpen(p), false);
  assert.equal(await p.evaluate(() => { const a = document.activeElement; return a !== document.body && a.getClientRects().length > 0; }), true);
  assert.match(await p.getAttribute('#nav-toggle-btn','aria-label'), /sección actual Aprender/); await done(p);
});
await t('menú: cambio de orientación y de móvil a escritorio', async () => {
  const p = await open(390, 844, { hash:'#ajustes' });
  await p.focus('#nav-toggle-btn'); await p.keyboard.press('Enter');
  await p.setViewportSize({ width:844, height:390 }); await p.waitForFunction(() => document.getElementById('nav-toggle-btn').getAttribute('aria-expanded') === 'false'); await frames(p);
  assert.equal(await p.isVisible('#nav-toggle-btn'), false); assert.equal(await menuOpen(p), true); assert.equal(await p.getAttribute('#nav-toggle-btn','aria-expanded'), 'false');
  await p.focus('#nav-tab-ajustes'); await p.setViewportSize({ width:390, height:844 }); await p.waitForFunction(() => document.activeElement.id === 'nav-toggle-btn'); await frames(p);
  assert.equal(await menuOpen(p), false); assert.equal(await active(p), 'nav-toggle-btn');
  await p.setViewportSize({ width:1280, height:850 }); await p.waitForFunction(() => document.activeElement.id === 'nav-tab-ajustes'); await frames(p); assert.equal(await active(p), 'nav-tab-ajustes');
  await p.keyboard.press('ArrowRight'); await onPanel(p, 'panel-contacto'); assert.equal(await p.evaluate(() => location.hash), '#contacto'); await done(p);
});
for(const [w,h] of [[320,568],[390,844],[680,400]]) await t(`menú abierto con texto Muy grande a ${w}×${h}: todas las opciones enteras`, async () => {
  const p = await open(w, h, { size:'text-xlarge', hash:'#historial' }); await p.click('#nav-toggle-btn');
  for(const id of ['inicio','analizar','historial','guia','ajustes','contacto']){
    const tab = p.locator('#nav-tab-' + id); await tab.scrollIntoViewIfNeeded(); const b = await tab.boundingBox();
    assert.ok(b && b.x >= 0 && b.x + b.width <= w && b.y >= 0 && b.y + b.height <= h + 1, id);
    assert.equal(await tab.evaluate(e => { const r = document.createRange(); r.selectNodeContents(e.lastChild); return e.scrollWidth <= e.clientWidth + 1 && r.getClientRects().length === 1; }), true, id + ' partido');
  }
  if(shots) await p.screenshot({ path:path.join(shots, `60-menu-muy-grande-${w}.png`) }); await done(p);
});
await t('menú: movimiento reducido sin transiciones', async () => {
  const p = await open(390, 844); await p.emulateMedia({ reducedMotion:'reduce' }); await p.click('#nav-toggle-btn');
  assert.equal(await p.$eval('.nav-wrap', e => getComputedStyle(e).transitionDuration), '0s'); await done(p);
});
await t('Atrás y Adelante, resultados e incidente conservan cabecera y sección activa', async () => {
  const p = await open(1280, 850, { hash:'#inicio' }), sel = () => p.$eval('#nav-tabs-list [aria-selected="true"]', e => e.dataset.tab);
  const top = () => p.$eval('.brand', e => { const r = e.getBoundingClientRect(); return [Math.round(r.x), Math.round(r.y + scrollY)]; });
  const ref = await top();
  await p.click('#nav-tab-analizar'); await p.click('#analizar-grid [data-route="url"]'); await p.fill('#url-input','https://tienda.example/pedido'); await p.click('#url-analyze-btn'); await p.waitForSelector('#url-results .verdict');
  assert.equal(await sel(), 'analizar'); assert.deepEqual(await top(), ref);
  await step(p, 'goBack'); assert.equal(await sel(), 'analizar'); await step(p, 'goForward'); assert.equal(await sel(), 'analizar');
  await p.click('#nav-tab-analizar'); await p.click('#analizar-grid [data-route="incidente"]'); await onPanel(p, 'panel-incidente'); assert.deepEqual(await top(), ref);
  assert.equal(await p.evaluate(headerState).then(r => r.bad.join()), ''); await done(p);
});
if(shots) for(const [w,h,n] of [[1280,850,'escritorio'],[390,844,'movil'],[768,1024,'768'],[320,640,'320-muy-grande']]) await t('capturas comparativas ' + n, async () => {
  for(const theme of ['claro','oscuro']){
    const p = await open(w, h, { theme, hash:'#inicio', size: w === 320 ? 'text-xlarge' : undefined });
    for(const v of ['inicio','analizar','sms','historial','guia','ajustes','contacto']){ await go(p, v); await p.evaluate(() => scrollTo(0,0)); await animated(p); await p.evaluate(() => document.activeElement.blur()); await p.screenshot({ path:path.join(shots, `70-${n}-${theme}-${v}.png`) }); }
    if(w <= 680){ await go(p, 'inicio'); await animated(p); await p.screenshot({ path:path.join(shots, `80-${n}-${theme}-menu-cerrado.png`) }); await p.click('#nav-toggle-btn'); await animated(p); await p.screenshot({ path:path.join(shots, `80-${n}-${theme}-menu-abierto.png`) }); }
    await done(p);
  }
});
/* ---------- Accesos directos, Compartir y teclado ---------- */
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8'));
for(const s of manifest.shortcuts) await t(`acceso directo ${s.url}: módulo, cabecera y sección activa`, async () => {
  const hash = s.url.slice(s.url.indexOf('#')), p = await open(390, 844, { hash }); await onPanel(p, 'panel-' + hash.slice(1));
  assert.equal(await p.$eval('#nav-tabs-list [aria-selected="true"]', e => e.dataset.tab), 'analizar');
  assert.equal(await p.isVisible(`#panel-${hash.slice(1)} .hz-head h2`), true); assert.equal((await p.evaluate(headerState)).bad.join(), ''); await done(p);
});
async function esperarControl(p){
  const end = Date.now() + 10000;
  while (Date.now() < end) {
    if (await p.evaluate(() => Boolean(navigator.serviceWorker.controller))) return;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error("Sin controlador de servicio tras 10 s");
}
async function share(fields, w = 390){
  const p = await open(w, 844, { sw:'allow', hash:'#inicio' }); await p.evaluate(() => navigator.serviceWorker.ready); await esperarControl(p);
  await p.goto(url + 'manifest.json');   // página del mismo origen sin CSP desde la que enviar el POST, como hace el sistema
  await p.evaluate(f => { const form = document.createElement('form'); form.method = 'POST'; form.action = 'share-target'; for(const [k, v] of Object.entries(f)){ const i = document.createElement('textarea'); i.name = k; i.value = v; form.append(i); } document.body.append(form); form.submit(); }, fields);
  await p.waitForSelector('.hz-layout', { state:'attached' }); return p;
}
await t('Compartir un mensaje: llega a SMS y se analiza', async () => {
  const p = await share({ text:'Su paquete esta retenido, pague en http://correos-tasas.tk/abc' }); await p.waitForSelector('#sms-results .verdict');
  assert.match(await p.inputValue('#sms-text'), /correos-tasas/); assert.ok(!p.url().includes('correos-tasas')); await done(p);
});
await t('Compartir un enlace: llega a Enlace y se analiza', async () => {
  const p = await share({ url:'https://tienda.example/pedido' }); await p.waitForSelector('#url-results .verdict');
  assert.equal(await p.inputValue('#url-input'), 'https://tienda.example/pedido'); await done(p);
});
await t('Compartir un número: pregunta antes de analizar, con cuadro visible y manejable con teclado', async () => {
  const p = await share({ text:'+34 600 000 000' }); await p.waitForSelector('#share-choice');
  const look = await p.$eval('#share-choice', e => { const s = getComputedStyle(e); return { border:parseFloat(s.borderTopWidth), padding:parseFloat(s.paddingTop), bg:s.backgroundColor !== 'rgba(0, 0, 0, 0)' || s.backgroundImage !== 'none' }; });
  assert.ok(look.border >= 1 && look.padding >= 8 && look.bg, JSON.stringify(look));
  assert.equal((await p.textContent('#sms-results')).trim(), ''); await shot(p, '90-compartir-elegir-390');
  await p.focus('#share-choice button'); await p.keyboard.press('Enter'); await p.waitForSelector('#sms-results .verdict'); assert.equal(await p.inputValue('#phone-input'), '+34 600 000 000'); await done(p);
});
await t('Compartir sin contenido: aviso claro y sin análisis', async () => {
  const p = await share({ title:'x' }); await p.waitForFunction(() => /No se ha recibido/.test(document.getElementById('share-status').textContent));
  assert.equal(await p.isVisible('#share-status'), true); await done(p);
});
await t('selector de método manejable con teclado', async () => {
  const p = await open(1280, 850, { hash:'#email' }); await p.focus('#hz-method-email'); await p.keyboard.press('ArrowDown'); await p.waitForFunction(() => location.hash === '#email/shot');
  assert.equal(await p.textContent('#panel-email .hz-help-method'), 'Captura de pantalla'); assert.equal(await p.evaluate(() => document.activeElement.id), 'hz-method-email'); await done(p);
});
/* ---------- Teclado (opción C), accesos directos y Compartir ---------- */
const mac = `Object.defineProperty(navigator,'platform',{configurable:true,get:()=>'MacIntel'}); Object.defineProperty(navigator,'userAgentData',{configurable:true,get:()=>undefined});`;
const MULTI = [['#url','url-input','url-analyze-btn'],['#url/ip','ip-input','ip-analyze-btn'],['#sms','sms-text','sms-analyze-btn'],['#email','eml-text','eml-analyze-btn'],['#apps/netlog','netlog-text','netlog-analyze-btn']];
const SINGLE = [['#sms/phone','phone-input','phone-analyze-btn'],['#sms','sms-sender','sms-analyze-btn'],['#email/sender','sender-addr','sender-analyze-btn'],['#apps','app-name','app-analyze-btn'],['#apps/store','store-query','store-analyze-btn']];
const count = (p, btn) => p.evaluate(b => { window.__n = 0; document.getElementById(b).addEventListener('click', e => { window.__n++; e.stopImmediatePropagation(); }, true); }, btn);
const clicks = p => p.evaluate(() => window.__n);
const openField = async (p, id) => { await p.evaluate(i => { const d = document.getElementById(i).closest('details'); if(d) d.open = true; }, id); await p.focus('#' + id); };
for(const [os, key, other, init, label] of [['Windows/Linux','Control','Meta',undefined,['Ctrl','']], ['macOS','Meta','Control',mac,['⌘','']]]) for(const mode of ['basico','avanzado']) await t(`teclado ${os} en multilínea (${mode})`, async () => {
  for(const [hash, id, btn] of MULTI){
    const p = await open(1280, 850, { hash, mode, init }); await openField(p, id); await count(p, btn);
    await p.keyboard.type('uno'); await p.keyboard.press('Enter'); await p.keyboard.type('dos'); await p.keyboard.press('Shift+Enter'); await p.keyboard.type('tres');
    assert.equal(await p.inputValue('#' + id), 'uno\ndos\ntres', id); await p.keyboard.press(other + '+Enter'); await p.keyboard.press(key + '+Alt+Enter'); assert.equal(await clicks(p), 0, id);
    await p.keyboard.press(key + '+Enter'); assert.equal(await clicks(p), 1, id);
    assert.deepEqual(await p.$$eval(`#${btn} .vg-kbd kbd`, k => k.map(x => x.textContent)), label, btn); assert.deepEqual(await p.$eval(`#${btn} .vg-kbd`, w => [...w.children].map(c => c.tagName + (c.getAttribute('aria-hidden') === 'true' ? ':oculto' : '') + ':' + (c.tagName === 'SPAN' ? c.textContent : ''))), ['KBD:','SPAN:oculto:+','KBD:'], btn); assert.equal(await p.$eval(`#${btn} .vg-kbd kbd:last-child use`, u => u.getAttribute('href')), '#icon-return'); assert.equal(await p.getAttribute('#' + btn, 'aria-keyshortcuts'), key + '+Enter'); await done(p);
  }
});
await t('teclado en campos de una línea: Intro, Ctrl+Intro y ⌘+Intro', async () => {
  for(const [hash, id, btn] of SINGLE) for(const combo of ['Enter','Control+Enter','Meta+Enter']){
    const p = await open(1280, 850, { hash }); await openField(p, id); await count(p, btn); await p.fill('#' + id, 'dato ficticio'); await p.focus('#' + id);
    await p.keyboard.press(combo); assert.equal(await clicks(p), 1, id + ' ' + combo);
    if(btn !== 'sms-analyze-btn') assert.deepEqual(await p.$eval(`#${btn} .vg-kbd`, w => [w.querySelectorAll('kbd').length, w.querySelectorAll('.vg-kbd-plus').length]), [1, 0], btn); await done(p);
  }
});
await t('teclado: repetición, composición, evento cancelado, deshabilitado, diálogo, panel oculto y pulsación doble', async () => {
  const p = await open(1280, 850, { hash:'#sms/phone' }); await count(p, 'phone-analyze-btn'); await p.fill('#phone-input', '+34 600 000 000');
  const fire = extra => p.evaluate(x => { const e = new KeyboardEvent('keydown', Object.assign({ key:'Enter', bubbles:true, cancelable:true }, x)); if(x.cancelled) e.preventDefault(); document.getElementById('phone-input').dispatchEvent(e); }, extra);
  for(const x of [{ repeat:true }, { isComposing:true }, { cancelled:true }, { shiftKey:true }, { altKey:true }]){ await fire(x); assert.equal(await clicks(p), 0, JSON.stringify(x)); }
  for(const attr of ['disabled','aria-disabled','aria-busy']){ await p.$eval('#phone-analyze-btn', (b, a) => b.setAttribute(a, 'true'), attr); await fire({}); assert.equal(await clicks(p), 0, attr); await p.$eval('#phone-analyze-btn', (b, a) => b.removeAttribute(a), attr); }
  await p.evaluate(() => { const d = document.createElement('div'); d.id = 'x'; d.setAttribute('aria-modal','true'); d.textContent = 'Confirmar'; document.body.append(d); }); await fire({}); assert.equal(await clicks(p), 0, 'diálogo'); await p.$eval('#x', e => e.remove());
  await fire({}); await fire({}); assert.equal(await clicks(p), 1, 'doble');
  await go(p, 'url'); await fire({}); assert.equal(await clicks(p), 1, 'panel oculto'); await done(p);
});
await t('teclado: Solo local y Sin historial se respetan, sin consultas externas', async () => {
  const p = await open(1280, 850, { hash:'#url', init:`localStorage.setItem('vigia_local_only','1'); localStorage.setItem('vigia_private_mode','1');` }), before = external.length;
  await p.fill('#url-input', 'https://tienda.example/ficticio-teclado'); await p.keyboard.press('Control+Enter'); await p.waitForSelector('#url-results .verdict');
  assert.equal(external.length, before); assert.equal(await p.evaluate(() => JSON.stringify(localStorage).includes('ficticio-teclado')), false); await done(p);
});
await t('indicaciones de atajo: ocultas en móvil, sin desbordar en escritorio en ambos temas', async () => {
  for(const [w, theme, size] of [[390,'claro'],[681,'claro','text-xlarge'],[1024,'oscuro','text-xlarge'],[1280,'oscuro']]){
    const p = await open(w, 850, { theme, size, hash:'#sms' });
    for(const v of ['sms','sms/phone','email','email/sender','url','url/ip','apps','apps/netlog']){ await go(p, v);
      const bad = await p.evaluate(() => [...document.querySelectorAll('section.panel.active .btn')].filter(b => b.querySelector('.vg-kbd') && b.getClientRects().length).map(b => { const k = b.querySelector('kbd'), shown = k.getClientRects().length > 0; return (innerWidth <= 680 && shown) || b.scrollWidth > b.clientWidth + 1 || b.getBoundingClientRect().height < 43.5 || (shown && k.getBoundingClientRect().right > b.getBoundingClientRect().right) ? b.id : null; }).filter(Boolean));
      assert.deepEqual(bad, [], `${w} ${theme} ${v}`); }
    if(shots && w === 1280) for(const v of ['sms/text','sms/phone','url','email']){ await go(p, v); await animated(p); await p.screenshot({ path:path.join(shots, `95-atajos-${v.replace('/','-')}.png`) }); }
    await done(p);
  }
});
await t('accesos directos: iconos declarados, existentes y con el tamaño indicado', async () => {
  assert.equal(manifest.shortcuts.length, 4);
  for(const s of manifest.shortcuts){ assert.equal(s.icons.length, 2, s.name); for(const i of s.icons){ const b = fs.readFileSync(path.join(root, i.src)); assert.equal(b.readUInt32BE(16) + 'x' + b.readUInt32BE(20), i.sizes, i.src); } }
});
await t('accesos directos: mandan sobre la pantalla de inicio preferida, la última sección y el modo', async () => {
  for(const mode of ['basico','avanzado']) for(const s of manifest.shortcuts){
    const hash = s.url.slice(s.url.indexOf('#')), p = await open(390, 844, { mode, hash:'#historial', init:`localStorage.setItem('vigia-start-pref','historial');` });
    await p.goto(url + s.url.slice(2)); await ready(p); await onPanel(p, 'panel-' + hash.slice(1)); await done(p);
  }
});
for(const [name, fields, check] of [
  ['varias direcciones', { text:'https://uno.example/a\nhttps://dos.example/b' }, async p => { await p.waitForSelector('#share-choice'); assert.equal((await p.textContent('#url-results')).trim(), ''); await p.click('#share-choice button'); await p.locator('#url-results > .card:visible .verdict:visible').nth(1).waitFor(); assert.equal(await p.locator('#url-results > .card:visible .verdict:visible').count(),2); assert.match(await p.inputValue('#url-input'), /uno\.example[\s\S]*dos\.example/); }],
  ['mensaje con enlace', { text:'Mira esto', url:'https://tienda.example/x' }, async p => { await p.waitForSelector('#sms-results .verdict'); assert.equal(await p.inputValue('#sms-text'), 'Mira esto https://tienda.example/x'); }],
  ['contenido muy largo', { text:'aviso ficticio '.repeat(2000) }, async p => { await p.waitForSelector('#sms-results [data-share-notice]'); assert.equal((await p.inputValue('#sms-text')).length <= 20000, true); assert.match(await p.textContent('#sms-results [data-share-notice]'), /Cobertura parcial/); }],
  ['cuerpo por encima del máximo', { text:'a'.repeat(300000) }, async p => { await p.waitForFunction(() => /demasiado grande/.test(document.getElementById('share-status').textContent)); }],
]) await t('Compartir ' + name, async () => { const p = await share(fields); await check(p); assert.ok(!p.url().includes('example') && !p.url().includes('aviso')); await done(p); });
await t('Compartir con Solo local y Sin historial: sin consultas externas ni contenido guardado', async () => {
  const p = await open(390, 844, { sw:'allow', hash:'#inicio', init:`localStorage.setItem('vigia_local_only','1'); localStorage.setItem('vigia_private_mode','1');` }), out = [];
  p.context().on('request', r => { if(!r.url().startsWith(url)) out.push(r.url()); });
  await p.evaluate(() => navigator.serviceWorker.ready); await esperarControl(p);
  const open2 = await p.context().newPage(); await open2.goto(url + 'manifest.json');   // la app ya está abierta en p
  await open2.evaluate(() => { const f = document.createElement('form'); f.method = 'POST'; f.action = 'share-target'; const i = document.createElement('input'); i.name = 'url'; i.value = 'https://tienda.example/ficticio-compartido'; f.append(i); document.body.append(f); f.submit(); });
  await open2.waitForSelector('#url-results .verdict'); assert.deepEqual(out, []);
  assert.equal(await open2.evaluate(() => JSON.stringify([localStorage, sessionStorage]).includes('ficticio-compartido')), false);
  assert.equal(await p.inputValue('#url-input'), '', 'la ventana ya abierta no se toca'); await done(p);
});
/* ---------- Flechas SVG ---------- */
await t('flechas: sin caracteres tipográficos como icono, ocultas al árbol de accesibilidad', async () => {
  const p = await open(1280, 850, { hash:'#inicio' });
  const bad = await p.evaluate(() => [...document.querySelectorAll('button, a[href], summary')].filter(e => /[→←↵‹›➜]/.test(e.textContent.trim())).map(e => e.id || e.textContent.trim().slice(0,40)));
  if(bad.length) console.log('DETALLE', JSON.stringify(bad)); assert.deepEqual(bad, []);
  assert.equal(await p.$$eval('svg.vg-arrow', a => a.every(s => s.getAttribute('aria-hidden') === 'true' || s.closest('[aria-hidden="true"]'))), true);
  for(const name of ['Comprobar algo']) assert.equal(await p.getByRole('button', { name, exact:true }).count(), 1, name);
  await done(p);
});
for(const w of [320,360,375,390,412,430,480,768,1024,1280,1920]) await t(`flechas y título de Inicio a ${w} px (modos, temas, tamaños, indicadores)`, async () => {
  for(const mode of ['basico','avanzado']) for(const theme of ['claro','oscuro']) for(const flags of ['0','1']){
    const p = await open(w, 850, { mode, theme, hash:'#inicio', init:`localStorage.setItem('vigia_private_mode','${flags}'); localStorage.setItem('vigia_local_only','${flags}');` });
    for(const size of ['', 'text-large', 'text-xlarge']){
      await p.evaluate(s => { document.body.classList.remove('text-large','text-xlarge'); if(s) document.body.classList.add(s); }, size); await frames(p);
      const r = await p.evaluate(() => {
        const bad = [], seen = [], vis = e => e.getClientRects().length > 0;
        for(const [sel, min, max] of [['.vg-arrow--cta',22,24],['.vg-arrow--help',20,22],['#panel-inicio .sc-arrow',18,20],['#panel-inicio .vg-arrow--text',16,18]]) for(const s of document.querySelectorAll(sel)){
          if(!vis(s)) continue; seen.push(sel); const b = s.getBoundingClientRect(); if(b.width < min - .5 || b.width > max + .5 || Math.abs(b.width - b.height) > .5) bad.push(sel + ' ' + b.width + '×' + b.height);
          if(sel === '.vg-arrow--cta'){ const c = s.parentElement.getBoundingClientRect(); if(Math.abs(c.width - 38) > .5 || Math.abs(c.height - 38) > .5) bad.push('círculo ' + c.width);
            if(Math.abs((b.x + b.width/2) - (c.x + c.width/2)) > .5 || Math.abs((b.y + b.height/2) - (c.y + c.height/2)) > .5) bad.push('descentrada');
            const g = s.querySelector('use').getBBox(); if(Math.abs(g.x + g.width/2 - b.width/2) > .6 || Math.abs(g.y + g.height/2 - b.height/2) > .6) bad.push('trazo descentrado ' + [g.x,g.y,g.width,g.height].map(Math.round)); }
        }
        const h = [...document.querySelectorAll('.faro-title')].find(vis); if(h && h.scrollWidth > h.clientWidth) bad.push('título desbordado');
        if(document.documentElement.scrollWidth > innerWidth) bad.push('desplazamiento horizontal');
        return { bad, seen };
      });
      assert.deepEqual(r.bad, [], `${mode}/${theme}/${flags}/${size || 'normal'}`);
      if(mode === 'basico') assert.ok(r.seen.includes('.vg-arrow--cta')); assert.ok(r.seen.includes('.vg-arrow--help'), 'ayuda ' + mode);
    }
    if(shots && mode === 'basico' && flags === '0' && [320,412,1280].includes(w)){ await p.evaluate(() => document.body.classList.remove('text-large','text-xlarge')); await animated(p); await p.screenshot({ path:path.join(shots, `96-flechas-${w}-${theme}.png`) }); }
    await done(p);
  }
});
/* ---------- Cierre v238 ---------- */
const TITLE_LINES = () => { const h = [...document.querySelectorAll('.faro-title')].find(e => e.getClientRects().length), lines = new Map(), walk = document.createTreeWalker(h, NodeFilter.SHOW_TEXT); let n;
  while((n = walk.nextNode())) for(const m of n.textContent.matchAll(/\S+/g)){ const r = document.createRange(); r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length); const y = Math.round(r.getBoundingClientRect().top / 10); lines.set(y, (lines.get(y) ? lines.get(y) + ' ' : '') + m[0]); }
  return { lines:[...lines.values()], wrap:getComputedStyle(h).textWrap, size:parseFloat(getComputedStyle(h).fontSize), over:h.scrollWidth > h.clientWidth || document.documentElement.scrollWidth > innerWidth, br:!!h.querySelector('br') }; };
for(const w of [320,390,412,760,761,768]) await t(`título de Inicio a ${w} px: balance solo desde 761, sin saltos fijos ni letra menor`, async () => {
  for(const mode of ['basico','avanzado']) for(const theme of ['claro','oscuro']) for(const flags of ['0','1']){
    const p = await open(w, 850, { mode, theme, hash:'#inicio', init:`localStorage.setItem('vigia_private_mode','${flags}'); localStorage.setItem('vigia_local_only','${flags}');` });
    for(const size of ['', 'text-xlarge']){
      await p.evaluate(s => { document.body.classList.remove('text-xlarge'); if(s) document.body.classList.add(s); }, size); await frames(p);
      const r = await p.evaluate(TITLE_LINES), tag = `${mode}/${theme}/${flags}/${size || 'normal'}`;
      assert.equal(r.wrap, w >= 761 ? 'balance' : 'wrap', tag); assert.equal(r.over || r.br, false, tag);
      const natural = await p.evaluate(() => { const h = [...document.querySelectorAll('.faro-title')].find(e => e.getClientRects().length); h.style.textWrap = 'wrap'; const s = parseFloat(getComputedStyle(h).fontSize); h.style.textWrap = ''; return s; });
      assert.equal(r.size, natural, tag);
      if(w === 390 && mode === 'basico' && !size) assert.deepEqual(r.lines, ['¿Has recibido','algo','sospechoso?'], tag);
      if(shots && theme === 'claro' && flags === '0'){
        const name = `55-titulo-${w}-${mode}-${size || 'normal'}`;
        await p.evaluate(() => { [...document.querySelectorAll('.faro-title')].forEach(h => h.style.textWrap = 'balance'); }); await animated(p); await p.screenshot({ path:path.join(shots, name + '-antes.png') });
        await p.evaluate(() => { [...document.querySelectorAll('.faro-title')].forEach(h => h.style.textWrap = ''); }); await animated(p); await p.screenshot({ path:path.join(shots, name + '-despues.png') });
      }
    }
    await done(p);
  }
});
for(const hash of ['#sms/text','#url']) for(const theme of ['claro','oscuro']) await t(`«Compartir desde el móvil» en ${hash} (${theme}): desplegable en escritorio, una sola capa en móvil`, async () => {
  const id = hash.slice(1).split('/')[0], root = `#panel-${id} .hz-share`, btn = root + ' button', text = root + ' p';
  const p = await open(1280, 850, { theme, hash }); assert.equal(await p.isVisible(btn), true); assert.equal(await p.isVisible(text), false); assert.equal(await p.getAttribute(btn, 'aria-expanded'), 'false');
  let reached = false; await p.focus(`#panel-${id} .hz-main textarea`); for(let i = 0; i < 40 && !reached; i++){ await p.keyboard.press('Tab'); reached = await p.evaluate(s => document.activeElement === document.querySelector(s), btn); } assert.equal(reached, true, 'alcanzable con Tab');
  assert.notEqual(await p.$eval(btn, e => getComputedStyle(e).outlineStyle), 'none');
  await p.keyboard.press('Enter'); assert.equal(await p.getAttribute(btn, 'aria-expanded'), 'true'); assert.equal(await p.isVisible(text), true); assert.match(await p.textContent(text), /sin abrirlo/);
  assert.equal(await p.evaluate(s => document.activeElement === document.querySelector(s), btn), true); if(shots) await p.screenshot({ path:path.join(shots, `56-compartir-abierto-${id}-${theme}.png`) });
  await p.keyboard.press('Space'); assert.equal(await p.isVisible(text), false);
  if(id === 'sms'){ await go(p, 'sms/phone'); assert.equal(await p.isVisible(root), false); }
  await p.setViewportSize({ width:390, height:844 }); await go(p, hash.slice(1)); await p.click(`#panel-${id} .hz-help-toggle`);
  assert.equal(await p.isVisible(btn), false); assert.equal(await p.isVisible(root + ' h4'), true); assert.equal(await p.isVisible(text), true);
  assert.equal(await p.$$eval(`#panel-${id} .hz-help :is(button,summary)`, a => a.filter(e => e.getClientRects().length).length), 1, 'una sola capa');
  if(shots) await p.screenshot({ path:path.join(shots, `57-compartir-movil-${id}-${theme}.png`), fullPage:true }); await done(p);
});
await t('SMS recibido en la misma ventana: el analizador no hereda el remitente anterior (directo y tras elegir)', async () => {
  const p = await open(1280, 850, { hash:'#sms/text' });
  await p.evaluate(() => { window.__calls = []; const real = window.analyzeSmsText; window.analyzeSmsText = (sender, text) => { window.__calls.push([sender, text]); return real(sender, text); }; });
  await p.fill('#sms-sender', 'Remitente Ficticio'); await p.fill('#sms-text', 'borrador');
  await go(p, 'sms/phone'); await go(p, 'sms/text'); assert.equal(await p.inputValue('#sms-sender'), 'Remitente Ficticio', 'cambiar de método conserva el borrador'); assert.equal(await p.inputValue('#sms-text'), 'borrador');
  await p.evaluate(() => handleSharedPayload({ title:'', text:'Mensaje ficticio nuevo', url:'' }, 'post')); await p.waitForFunction(() => window.__calls.length === 1);
  assert.deepEqual(await p.evaluate(() => window.__calls[0]), ['', 'Mensaje ficticio nuevo']); assert.equal(await p.inputValue('#sms-sender'), '');
  await p.fill('#sms-sender', 'Otro Ficticio');
  await p.evaluate(() => handleSharedPayload({ title:'', text:'https://uno.example/a\nhttps://dos.example/b', url:'' }, 'post')); await p.waitForSelector('#share-choice');
  assert.equal(await p.inputValue('#sms-sender'), 'Otro Ficticio', 'nada se borra antes de elegir');
  await p.getByRole('button', { name:'Analizar como mensaje' }).click(); await p.waitForFunction(() => window.__calls.length === 2);
  assert.equal(await p.evaluate(() => window.__calls[1][0]), ''); await done(p);
});
await t('teclado: la firma recordada se libera a los 800 ms y al limpiar, sin que un temporizador antiguo borre la nueva', async () => {
  const p = await open(1280, 850, { hash:'#sms/text' }); await count(p, 'sms-analyze-btn'); await p.clock.install({ time:0 }); await p.clock.pauseAt(60_000);   // reloj detenido: solo avanza con runFor
  const press = () => p.press('#sms-text', 'Control+Enter'), size = () => p.evaluate(() => vgLastRun.size);
  await p.fill('#sms-text', 'uno'); await press(); await press(); assert.equal(await clicks(p), 1); await p.clock.runFor(799); await press(); assert.equal(await clicks(p), 1);
  await p.clock.runFor(2); assert.equal(await size(), 0); await press(); assert.equal(await clicks(p), 2);
  await p.fill('#sms-sender', 'Ficticio'); await press(); assert.equal(await clicks(p), 3, 'otro campo del formulario cambiado');
  await p.click('#sms-clear-btn'); assert.equal(await size(), 0); await p.fill('#sms-text', 'uno'); await press(); assert.equal(await clicks(p), 4, 'tras limpiar');
  await p.clock.runFor(500); await p.fill('#sms-text', 'dos'); await press(); assert.equal(await clicks(p), 5);
  await p.clock.runFor(400); assert.equal(await size(), 1, 'el temporizador anterior no borra la entrada nueva'); await press(); assert.equal(await clicks(p), 5);
  await p.clock.runFor(401); assert.equal(await size(), 0); await done(p);
});
await t('sin errores de página', () => assert.deepEqual(errors, []));
await t('sin peticiones externas', () => assert.deepEqual(external, []));
if(!ran){ fail++; console.log('FAIL grupo vacío: ' + (GRUPO || process.env.ONLY)); }
await br.close(); srv.close(); console.log(`${total} casos, ${fail} fallos`); process.exit(fail ? 1 : 0);
