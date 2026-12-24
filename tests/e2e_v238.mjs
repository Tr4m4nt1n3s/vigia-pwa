// v238: Comprobar agrupado, formularios Horizonte, orden de Inicio Técnico, pegado, errores, cámara, sin conexión. SHOTS=dir guarda capturas.
import fs from 'node:fs'; import path from 'node:path'; import assert from 'node:assert';
import { startServer } from './static-server.mjs'; import { chromium } from 'playwright';
const root = path.resolve(process.argv[2] || '.'), shots = process.env.SHOTS; if(shots) fs.mkdirSync(shots, { recursive:true });
const srv = await startServer(root), url = `http://127.0.0.1:${srv.address().port}/`, br = await chromium.launch();
let fail = 0, total = 0; const errors = [], external = [];
async function open(w, h, { theme='claro', mode='basico', size, hash='#analizar', sw='block', init } = {}){
  const ctx = await br.newContext({ viewport:{ width:w, height:h }, serviceWorkers:sw });
  await ctx.addInitScript(s => { localStorage.setItem('vigia_onboarding_done','1'); localStorage.setItem('vigia_onboarding_seen','1'); localStorage.setItem('vigia_color_theme',s.theme); localStorage.setItem('vigia_result_mode',s.mode); }, { theme, mode });
  if(init) await ctx.addInitScript(init);
  const p = await ctx.newPage(); p.on('pageerror', e => errors.push(e.message)); p.on('request', r => { if(!r.url().startsWith(url) && !/^(data|blob):/.test(r.url())) external.push(r.url()); });
  await p.goto(url + hash); await p.waitForTimeout(300);
  if(size) await p.evaluate(s => document.body.classList.add(s), size);
  return p;
}
const ONLY = process.env.ONLY ? new RegExp(process.env.ONLY, 'i') : null;   // permite ejecutar por tandas
async function t(name, fn){ if(ONLY && !ONLY.test(name)) return; total++; try{ await fn(); console.log('PASS ' + name); }catch(e){ fail++; console.log('FAIL ' + name + ': ' + e.message.split('\n').slice(0,3).join(' ')); } }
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
  const p = await open(390, 844); await p.focus(sel(k)); await p.keyboard.press('Enter'); await p.waitForTimeout(150);
  const [r] = k.split('/'); assert.equal(await p.evaluate(() => document.querySelector('section.panel.active').id), 'panel-' + r);
  if(k === 'archivos/qr') assert.equal(await p.textContent('#panel-archivos .hz-head h2'), 'Código QR');
  await p.click(`#panel-${r} .contextual-back-btn`); await p.waitForTimeout(150);
  assert.equal(await p.evaluate(s => document.activeElement === document.querySelector(s), sel(k)), true); await done(p);
});
await t('ayuda «¿Mensaje o enlace?»: cerrada al entrar, teclado, foco estable', async () => {
  const p = await open(390, 844); assert.equal(await p.isVisible('#hz-doubt-text'), false);
  await p.focus('#hz-doubt-btn'); await p.keyboard.press('Enter'); assert.equal(await p.isVisible('#hz-doubt-text'), true);
  assert.equal(await p.getAttribute('#hz-doubt-btn','aria-expanded'), 'true'); assert.equal(await p.evaluate(() => document.activeElement.id), 'hz-doubt-btn');
  await p.click(sel('url')); await p.click('#panel-url .contextual-back-btn'); await p.waitForTimeout(100); assert.equal(await p.isVisible('#hz-doubt-text'), false); await done(p);
});
await t('selector de método: cambia bloque, ayuda y ruta; conserva lo escrito', async () => {
  const p = await open(1280, 850, { hash:'#email' });
  await p.fill('#sender-addr', 'x').catch(()=>{}); await p.selectOption('#hz-method-email', 'sender'); await p.fill('#sender-addr', 'aviso@tienda.example');
  assert.equal(await p.textContent('#panel-email .hz-help-method'), 'Solo el remitente'); assert.equal(await p.evaluate(() => location.hash), '#email/sender');
  await p.selectOption('#hz-method-email', 'eml'); await p.selectOption('#hz-method-email', 'sender'); assert.equal(await p.inputValue('#sender-addr'), 'aviso@tienda.example');
  await p.goto(url + '#apps/netlog'); await p.waitForTimeout(200); assert.equal(await p.inputValue('#hz-method-apps'), 'netlog'); await done(p);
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
  for(const h of ['sms/phone','url','email','analizar','sms/text']){ await p.evaluate(h => { location.hash = h; }, h); await p.waitForTimeout(80); }
  await p.focus('#sms-text'); await p.keyboard.type('hola'); await p.keyboard.press('Control+V'); await p.click('#sms-analyze-btn'); await p.waitForTimeout(200);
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
  const before = await stored(p); await p.click('[data-paste="sms-text"]'); await p.waitForTimeout(400);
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
  assert.equal(await p.textContent('#doc-file-name'), 'ficticio.pdf'); await p.click('#doc-clear-btn'); await p.waitForTimeout(100); assert.equal(await p.textContent('#doc-file-name'), ''); await done(p);
});
for(const [name, label] of [['NotAllowedError', /Permiso de cámara denegado/], ['NotFoundError', /Cámara no disponible/]]) await t('cámara: ' + name, async () => {
  const p = await open(390, 844, { hash:'#archivos/qr', init:`window.__gum=0; Object.defineProperty(navigator,'mediaDevices',{configurable:true,value:{getUserMedia:async()=>{window.__gum++; throw new DOMException('x','${name}');}}});` });
  assert.equal(await p.evaluate(() => window.__gum), 0); await p.click('#qr-live-btn'); await p.waitForFunction(() => /[Cc]ámara/.test(document.getElementById('archivos-results').textContent));
  assert.match(await p.textContent('#archivos-results'), label); await shot(p, '23-camara-' + name); await done(p);
});
const VIEWS = ['analizar','sms','sms/phone','email','email/shot','email/sender','url','url/ip','url/dns','archivos/qr','archivos/image','archivos/exe','archivos/archive','archivos/doc','apps','apps/file','apps/store','apps/netlog'];
for(const [w,h] of [[320,640],[390,844],[430,932],[768,1024],[844,390],[1024,768],[1280,850],[1912,1000]]) for(const size of [undefined,'text-xlarge']) await t(`sin desplazamiento horizontal y controles ≥44 px · ${w}×${h}${size?' · Muy grande':''}`, async () => {
  const p = await open(w, h, { size, mode: size ? 'avanzado' : 'basico' }), bad = [];
  for(const v of VIEWS){ await p.evaluate(v => { location.hash = v; }, v); await p.waitForTimeout(60);
    const r = await p.evaluate(() => ({ wide: document.documentElement.scrollWidth - innerWidth,
      small: [...document.querySelectorAll('section.panel.active :is(button,select,input,textarea,summary,.hz-input + label)')].filter(e => !e.matches('.hz-input,[type=checkbox],[type=radio]') && e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden').map(e => { const b = e.getBoundingClientRect(); return b.width < 43.5 || b.height < 43.5 ? (e.id || e.textContent.trim().slice(0,30)) + ` ${Math.round(b.width)}×${Math.round(b.height)}` : null; }).filter(Boolean) }));
    if(r.wide > 0 || r.small.length) bad.push([v, r]); }
  if(bad.length) console.log('DETALLE', JSON.stringify(bad.map(([v,r])=>[v,r.wide,r.small]))); assert.deepEqual(bad, []); await done(p);
});
await t('contraste AA del texto en ambos temas y modos', async () => {
  const bad = [];
  for(const theme of ['claro','oscuro']) for(const mode of ['basico','avanzado']){
    const p = await open(1280, 850, { theme, mode });
    for(const v of VIEWS){ await p.evaluate(v => { location.hash = v; }, v); await p.waitForTimeout(60);
      bad.push(...await p.evaluate(tag => {
        const rgb = s => (s.match(/[\d.]+/g) || []).map(Number), lum = c => { const [r,g,b] = c.map(x => { x/=255; return x <= .04045 ? x/12.92 : ((x+.055)/1.055)**2.4; }); return .2126*r+.7152*g+.0722*b; };
        const bg = e => { for(; e; e = e.parentElement){ const s = getComputedStyle(e); if(e.matches('.hz-help-art,.hz-head') && s.backgroundImage !== 'none') return [14,101,91]; const c = rgb(s.backgroundColor); if(c.length && (c.length < 4 || c[3] > .5)) return c.slice(0,3); } return [255,255,255]; };
        return [...document.querySelectorAll('section.panel.active :is(h2,h3,p,label,button,summary,span,small)')].filter(e => e.getClientRects().length && !e.closest('.vg-sr') && [...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim())).map(e => { const a = lum(rgb(getComputedStyle(e).color).slice(0,3)), b = lum(bg(e)), r = (Math.max(a,b)+.05)/(Math.min(a,b)+.05); return r < 4.5 ? `${tag} ${e.textContent.trim().slice(0,30)} ${r.toFixed(2)}` : null; }).filter(Boolean);
      }, `${theme}/${mode}/${v}`)); }
    await done(p); }
  if(bad.length) console.log('DETALLE', JSON.stringify([...new Set(bad)].slice(0,30))); assert.equal(bad.length, 0);
});
await t('sin conexión: recarga con Service Worker y recursos v238 en caché', async () => {
  const p = await open(1280, 850, { sw:'allow', hash:'#sms' }); await p.evaluate(() => navigator.serviceWorker.ready); await p.waitForTimeout(1500); await p.reload(); await p.waitForTimeout(800);
  await p.context().setOffline(true); await p.reload(); await p.waitForTimeout(800);
  assert.equal(await p.isVisible('#hz-method-email') || await p.isVisible('#panel-sms .hz-help-art'), true);
  const keys = await p.evaluate(async () => { const out = []; for(const n of await caches.keys()) for(const r of await (await caches.open(n)).keys()) out.push(r.url); return out; });
  for(const f of ['js/ui/horizonte.js','assets/faro/ondas-dia.svg','assets/faro/ondas-noche.svg']) assert.ok(keys.some(k => k.endsWith(f)), f); await done(p);
});
if(shots){
  for(const [w,h,d] of [[390,844,'movil'],[1280,850,'escritorio']]) for(const theme of ['claro','oscuro']) for(const mode of ['basico','avanzado']){
    const p = await open(w, h, { theme, mode }); const tag = `${d}-${theme}-${mode === 'basico' ? 'sencillo' : 'tecnico'}`;
    await shot(p, `01-comprobar-cerrada-${tag}`); await p.click('#hz-doubt-btn'); await shot(p, `02-comprobar-abierta-${tag}`);
    for(const v of ['sms','sms/phone','email','url','archivos/qr','archivos/doc','apps']){ await p.evaluate(v => { location.hash = v; }, v); await p.waitForTimeout(120); await p.evaluate(() => document.activeElement.blur()); await shot(p, `10-${v.replace('/','-')}-${tag}`); }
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
    const p = await open(w, 800, { mode, theme, init:`localStorage.setItem('vigia_private_mode','${priv}'); localStorage.setItem('vigia_local_only','${local}');` });
    for(const size of ['', 'text-large', 'text-xlarge']) for(const view of ['inicio','analizar','historial','guia','ajustes','contacto','sms']){
      await p.evaluate(([s, v]) => { document.body.classList.remove('text-large','text-xlarge'); if(s) document.body.classList.add(s); location.hash = v; dispatchEvent(new Event('resize')); }, [size, view]); await p.waitForTimeout(25);
      const r = await p.evaluate(overlaps); combos++;
      if(priv && !r.names.includes('private-mode-chip') || local && !r.names.includes('local-only-chip')) r.bad.push('falta indicador');
      if(!['marca','nombre','modo','tema'].every(n => r.names.includes(n))) r.bad.push('falta elemento');
      if(r.bad.length) bad.push(`${mode}/${theme}/${priv}${local}/${size || 'normal'}/${view}: ${r.bad}`);
      if(shots && mode === 'basico' && priv && local && size === 'text-xlarge' && view === 'analizar' && (w === 320 || (theme === 'claro' && [390,768].includes(w)))) { await p.waitForTimeout(700); await p.screenshot({ path:path.join(shots, `50-cabecera-${w}-${theme}.png`) }); }
    }
    await done(p);
  }
  if(bad.length) console.log(`DETALLE ${w}: ${bad.length}/${combos}`, bad.slice(0,6));
  assert.equal(bad.length, 0);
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
    const p = await open(w, 800, { mode, theme, hash:'#inicio', init:`localStorage.setItem('vigia_private_mode','${priv}'); localStorage.setItem('vigia_local_only','${local}');` });
    await p.evaluate(() => { const s = new CSSStyleSheet(); s.replaceSync('*,*::before,*::after{transition:none!important}'); document.adoptedStyleSheets = [...document.adoptedStyleSheets, s]; });   // medir el estado final, no a mitad de la transición
    for(const size of ['', 'text-large', 'text-xlarge']){
      let ref;
      for(const view of NAV_VIEWS){
        await p.evaluate(([s, v]) => { document.body.classList.remove('text-large','text-xlarge'); if(s) document.body.classList.add(s); location.hash = v; scrollTo(0, 0); }, [size, view]); await p.waitForTimeout(40);
        const r = await p.evaluate(headerState); combos++;
        const expected = ['sms','email'].includes(view) ? 'analizar' : view;
        if(r.selected !== expected) r.bad.push('activa:' + r.selected);
        if(view === 'inicio') ref = r.sig; else if(r.sig !== ref){ const a = JSON.parse(ref), b = JSON.parse(r.sig); r.bad.push('distinta de Inicio: ' + Object.keys(a).filter(k => JSON.stringify(a[k]) !== JSON.stringify(b[k])).map(k => `${k} ${JSON.stringify(a[k])}→${JSON.stringify(b[k])}`).join('; ').slice(0,300)); }
        if(r.bad.length) bad.push(`${mode}/${theme}/${priv}${local}/${size || 'normal'}/${view}: ${r.bad}`);
      }
    }
    await done(p);
  }
  if(bad.length) console.log(`DETALLE ${w}: ${bad.length}/${combos}`, bad.slice(0,5));
  assert.equal(bad.length, 0);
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
  await p.keyboard.press('Enter'); await p.keyboard.press('ArrowRight'); await p.keyboard.press('Enter'); await p.waitForTimeout(150);
  assert.equal(await p.evaluate(() => location.hash), '#guia'); assert.equal(await menuOpen(p), false);
  assert.equal(await p.evaluate(() => { const a = document.activeElement; return a !== document.body && a.getClientRects().length > 0; }), true);
  assert.match(await p.getAttribute('#nav-toggle-btn','aria-label'), /sección actual Aprender/); await done(p);
});
await t('menú: cambio de orientación y de móvil a escritorio', async () => {
  const p = await open(390, 844, { hash:'#ajustes' });
  await p.focus('#nav-toggle-btn'); await p.keyboard.press('Enter');
  await p.setViewportSize({ width:844, height:390 }); await p.waitForTimeout(250);
  assert.equal(await p.isVisible('#nav-toggle-btn'), false); assert.equal(await menuOpen(p), true); assert.equal(await p.getAttribute('#nav-toggle-btn','aria-expanded'), 'false');
  await p.focus('#nav-tab-ajustes'); await p.setViewportSize({ width:390, height:844 }); await p.waitForTimeout(250);
  assert.equal(await menuOpen(p), false); assert.equal(await active(p), 'nav-toggle-btn');
  await p.setViewportSize({ width:1280, height:850 }); await p.waitForTimeout(250); assert.equal(await active(p), 'nav-tab-ajustes');
  await p.keyboard.press('ArrowRight'); await p.waitForTimeout(100); assert.equal(await p.evaluate(() => location.hash), '#contacto'); await done(p);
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
  await p.goBack(); await p.waitForTimeout(150); assert.equal(await sel(), 'analizar'); await p.goForward(); await p.waitForTimeout(150); assert.equal(await sel(), 'analizar');
  await p.click('#nav-tab-analizar'); await p.click('#analizar-grid [data-route="incidente"]'); await p.waitForTimeout(150); assert.deepEqual(await top(), ref);
  assert.equal(await p.evaluate(headerState).then(r => r.bad.join()), ''); await done(p);
});
if(shots) for(const [w,h,n] of [[1280,850,'escritorio'],[390,844,'movil'],[768,1024,'768'],[320,640,'320-muy-grande']]) await t('capturas comparativas ' + n, async () => {
  for(const theme of ['claro','oscuro']){
    const p = await open(w, h, { theme, hash:'#inicio', size: w === 320 ? 'text-xlarge' : undefined });
    for(const v of ['inicio','analizar','sms','historial','guia','ajustes','contacto']){ await p.evaluate(v => { location.hash = v; scrollTo(0,0); }, v); await p.waitForTimeout(700); await p.evaluate(() => document.activeElement.blur()); await p.screenshot({ path:path.join(shots, `70-${n}-${theme}-${v}.png`) }); }
    if(w <= 680){ await p.evaluate(() => { location.hash = 'inicio'; }); await p.waitForTimeout(500); await p.screenshot({ path:path.join(shots, `80-${n}-${theme}-menu-cerrado.png`) }); await p.click('#nav-toggle-btn'); await p.waitForTimeout(300); await p.screenshot({ path:path.join(shots, `80-${n}-${theme}-menu-abierto.png`) }); }
    await done(p);
  }
});
await t('sin errores de página', () => assert.deepEqual(errors, []));
await t('sin peticiones externas', () => assert.deepEqual(external, []));
await br.close(); srv.close(); console.log(`${total} casos, ${fail} fallos`); process.exit(fail ? 1 : 0);
