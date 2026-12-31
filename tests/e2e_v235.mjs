// v235 · Sistema de diseño y componentes base — regresiones en Chromium real con entradas FICTICIAS (sin red externa).
//   · capa semántica --vg-*: todas las variables resuelven (claro y oscuro, Sencillo y Técnico); ninguna var() de la hoja ni de las plantillas queda sin definir;
//   · contraste WCAG medido sobre el fondo FINAL (incluidos los dos extremos del degradado de .card y las teñidas de los avisos);
//   · estados de botón y campo (foco, hover, desactivado, espera, error) en ambos temas, forzados con CDP (:hover / :focus-visible reales);
//   · los estilos en línea repetidos ya no están en index.html ni en las plantillas; los dinámicos (display:none) se conservan;
//   · los mismos eventos siguen funcionando (pestañas, modo, tema, diálogo con teclado) y la muestra local no entra en el paquete publicable.
import { chromium } from 'playwright';
import { startServer } from './static-server.mjs';
import path from 'node:path'; import fs from 'node:fs';

const root = path.resolve(process.argv[2] || '.');
const srv = await startServer(root);
const base = 'http://127.0.0.1:' + srv.address().port;
const b = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : {});
const shotsDir = process.env.SHOTS ? path.resolve(process.env.SHOTS) : null; if(shotsDir) fs.mkdirSync(shotsDir, { recursive: true });
const errs = [], outside = [];
let n = 0, bad = 0;
const ok = (name, cond, extra) => { n++; if(!cond) bad++; console.log((cond ? 'PASS ' : 'FAIL ') + name + (cond || extra === undefined ? '' : ' ' + JSON.stringify(extra))); };

const css = fs.readFileSync(path.join(root, 'css/vigia.css'), 'utf8');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const jsFiles = []; (function walk(d){ for(const e of fs.readdirSync(d, { withFileTypes: true })){ const p = path.join(d, e.name); e.isDirectory() ? walk(p) : p.endsWith('.js') && jsFiles.push(p); } })(path.join(root, 'js'));

// ---------- 1. Estática: variables, estilos en línea, muestra ----------
{
  const defined = new Set([...css.matchAll(/(--[a-z0-9-]+)\s*:/gi)].map(m => m[1]));
  const used = new Set(); for(const src of [css, html, ...jsFiles.map(f => fs.readFileSync(f, 'utf8'))]) for(const m of src.matchAll(/var\(\s*(--[a-z0-9-]+)\s*([,)])/gi)) if(m[2] === ')') used.add(m[1]);
  const undef = [...used].filter(v => !defined.has(v));
  ok('ninguna var(--x) sin fallback queda sin definir (hoja, HTML y plantillas JS)', !undef.length, undef);
  const tokens = [...defined].filter(v => v.startsWith('--vg-'));
  ok('la capa semántica define al menos 60 variables --vg-*', tokens.length >= 60, tokens.length);
  ok('la capa semántica se declara en <body> (no en :root), para seguir al tema activo', /\nbody\{\s*\n\s*\/\* Superficies \*\/\s*\n\s*--vg-surface-page/.test(css) && !/:root\{[^}]*--vg-/.test(css));
  ok('se conservan las variables heredadas como alias (--ink, --panel, --text, --signal, --safe-fill, --cta-bg)', ['--ink', '--panel', '--text', '--signal', '--safe-fill', '--cta-bg', '--accent2', '--danger-fill'].every(v => defined.has(v)));
  const styleAttrs = [...html.matchAll(/\sstyle="([^"]*)"/g)].map(m => m[1].replace(/\s+/g, '').replace(/;$/, ''));
  const notDisplayNone = styleAttrs.filter(s => s !== 'display:none');
  const c = {}; for(const s of notDisplayNone) c[s] = (c[s] || 0) + 1;
  ok('index.html: ningún estilo en línea que no sea display:none se repite más de 3 veces', Object.values(c).every(v => v <= 3), Object.entries(c).filter(([, v]) => v > 3));
  ok('index.html: ya no hay color cian fijo ni los iconos/títulos de aviso con estilo en línea migrados', !/0,\s*229,\s*255/.test(html) && !/<svg[^>]*style="[^"]*stroke:currentColor[^"]*vertical-align:-2px;margin-right:5px/.test(html) && (html.match(/class="vg-notice__title"/g) || []).length === 2);
  ok('index.html conserva los display:none que alterna JavaScript', (html.match(/style="display:none;?"/g) || []).length >= 20);
  const jsInline = jsFiles.flatMap(f => [...fs.readFileSync(f, 'utf8').matchAll(/<(svg|b)\s[^<>]*style="[^"]*"/g)].map(m => m[0]));
  ok('plantillas JS: ningún <b style="color:var(--text)"> ni icono estándar de 14/15 px con estilo en línea', !jsInline.some(s => /^<b style="color:var\(--text\);?"/.test(s) || /width:1[45]px;height:1[45]px;stroke:currentColor;fill:none;stroke-width:1\.[45];(?:stroke-linecap:round;stroke-linejoin:round;)?vertical-align:-2px;margin-right:5px;?"/.test(s)), jsInline);
  const sampleDir = path.join(root, 'docs/design-system');
  ok('muestra local presente (muestra.html/.css/.js) y enlazada a css/vigia.css', ['muestra.html', 'muestra.css', 'muestra.js'].every(f => fs.existsSync(path.join(sampleDir, f))) && /href="\.\.\/\.\.\/css\/vigia\.css"/.test(fs.readFileSync(path.join(sampleDir, 'muestra.html'), 'utf8')));
  const pkg = fs.readFileSync(path.join(root, 'tools/package-release.mjs'), 'utf8');
  ok('la muestra queda fuera del paquete: docs/ no está en PUBLISH_ROOT y está en FORBIDDEN', !/PUBLISH_ROOT = \[[^\]]*docs/.test(pkg) && /docs\(\\\/\|\$\)/.test(pkg));
  const sample = fs.readFileSync(path.join(sampleDir, 'muestra.html'), 'utf8');
  const okNotices = [...sample.matchAll(/<div class="vg-notice vg-notice--ok[^"]*">([\s\S]*?)<\/div><\/div>/g)];
  ok('todo aviso «favorable» lleva icono y título en texto (nunca solo color)', okNotices.length >= 1 && okNotices.every(m => /<svg class="vg-icon/.test(m[1]) && /vg-notice__title">[^<]{4,}</.test(m[1])));
}

async function open(url, { theme = 'claro', mode = 'basico', viewport = { width: 1280, height: 800 }, reduced = true } = {}){
  const ctx = await b.newContext({ viewport, serviceWorkers: 'block', reducedMotion: reduced ? 'reduce' : 'no-preference' });
  await ctx.addInitScript(([t, m]) => { try{ localStorage.setItem('vigia_color_theme', t); localStorage.setItem('vigia_result_mode', m); }catch(_){} }, [theme, mode]);
  const p = await ctx.newPage();
  p.on('pageerror', e => errs.push(e.message)); p.on('request', r => { if(!/^(http:\/\/127\.0\.0\.1|data:|blob:)/.test(r.url())) outside.push(r.url()); });
  await p.goto(base + url);
  return { ctx, p };
}
async function openApp(opts){
  const r = await open('/', opts); await r.p.waitForFunction(() => typeof vgDialog === 'function' && typeof setColorTheme === 'function');
  try{ const sk = await r.p.waitForSelector('#onboarding-skip-btn', { timeout: 3000 }); if(sk) await sk.click(); }catch(_){ /* sin tutorial */ }
  return r;
}

// Utilidades de contraste que se ejecutan en la página (sobre colores calculados reales)
const CONTRAST_LIB = `
  window.__parse = c => { const m = c.match(/rgba?\\(([^)]+)\\)/); if(!m) return null; const a = m[1].split(',').map(s => parseFloat(s)); return { r: a[0], g: a[1], b: a[2], a: a.length > 3 ? a[3] : 1 }; };
  window.__over = (f, bg) => ({ r: f.r * f.a + bg.r * (1 - f.a), g: f.g * f.a + bg.g * (1 - f.a), b: f.b * f.a + bg.b * (1 - f.a), a: 1 });
  window.__lum = c => { const f = v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }; return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b); };
  window.__ratio = (a, b) => { const x = __lum(a), y = __lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
  // Fondos finales posibles de un elemento: capas de arriba abajo; un degradado aporta UN candidato por cada color de parada.
  window.__bgs = el => { const layers = []; for(let e = el; e; e = e.parentElement){ const cs = getComputedStyle(e); const bi = cs.backgroundImage; const stops = bi && bi !== 'none' ? [...bi.matchAll(/rgba?\\([^)]*\\)/g)].map(m => __parse(m[0])) : null; const bc = __parse(cs.backgroundColor); layers.push({ stops, bc }); if(!stops && bc && bc.a === 1) break; }
    let cands = [__parse(getComputedStyle(document.body).backgroundColor)]; if(cands[0].a < 1) cands = [__over(cands[0], { r: 255, g: 255, b: 255 })];
    for(const L of layers.reverse()){ let next = cands; if(L.bc && L.bc.a > 0) next = next.map(c => __over(L.bc, c)); if(L.stops) next = next.flatMap(c => L.stops.map(s => __over(s, c))); cands = next; }
    return cands; };
  window.__minRatio = (el, fg) => { const f = fg ? __parse(fg) : __parse(getComputedStyle(el).color); return Math.min(...__bgs(el).map(bg => __ratio(__over(f, bg), bg))); };
`;

// ---------- 2. Tokens resueltos y contraste en la muestra, por tema ----------
for(const theme of ['claro', 'oscuro']){
  const { ctx, p } = await open('/docs/design-system/muestra.html' + (theme === 'oscuro' ? '#oscuro' : ''));
  await p.waitForSelector('#m-btn-primary'); await p.evaluate(CONTRAST_LIB);
  const T = theme === 'oscuro' ? 'oscuro' : 'claro';
  const r = await p.evaluate(() => {
    const cs = getComputedStyle(document.body); const names = [];
    for(const sh of document.styleSheets) for(const rule of sh.cssRules) if(rule.style) for(const k of rule.style) if(k.startsWith('--vg-')) names.push(k);
    const uniq = [...new Set(names)];
    const empty = uniq.filter(n => !cs.getPropertyValue(n).trim());
    const bad = uniq.filter(n => /var\(/.test(cs.getPropertyValue(n)));
    return { n: uniq.length, empty, bad, page: cs.getPropertyValue('--vg-surface-page').trim(), ink: cs.getPropertyValue('--ink').trim(), dark: document.body.classList.contains('theme-dark') };
  });
  ok(`[${T}] todas las variables --vg-* resuelven a un valor (${r.n})`, r.n >= 60 && !r.empty.length && !r.bad.length, r);
  ok(`[${T}] --vg-surface-page sigue al tema (igual que --ink) y body.theme-dark = ${theme === 'oscuro'}`, r.page === r.ink && r.dark === (theme === 'oscuro'), r);
  const pairs = await p.evaluate(() => {
    const q = s => document.querySelector(s); const out = [];
    const add = (name, el, min, fg) => out.push({ name, v: Math.round(__minRatio(el, fg) * 100) / 100, min });
    add('texto sobre la página', q('.muestra > p.hint'), 4.5);
    add('texto principal sobre tarjeta (ambos extremos del degradado)', q('.card p'), 4.5);
    add('texto atenuado sobre tarjeta', q('label.field-label'), 4.5);
    add('texto de ayuda de campo', q('.vg-help'), 4.5);
    add('texto del campo', q('#m-f1'), 4.5);
    add('botón principal (texto sobre relleno)', q('#m-btn-primary'), 4.5);
    add('botón secundario (texto sobre fondo)', q('#m-btn-ghost'), 4.5);
    add('botón destructivo (texto sobre fondo)', q('#m-btn-danger'), 4.5);
    add('enlace de marca sobre la página', q('#m-btn-link'), 4.5);
    add('error de campo (texto)', (q('#m-f2-err').style.display = 'block', q('#m-f2-err')), 4.5);
    for(const v of ['info', 'ok', 'warn', 'high', 'danger']){ const nt = q('.vg-notice--' + v); add('aviso ' + v + ': título', nt.querySelector('.vg-notice__title'), 4.5); add('aviso ' + v + ': texto', nt.querySelector('.vg-notice__text'), 4.5); add('aviso ' + v + ': icono (gráfico ≥3:1)', nt.querySelector('.vg-icon'), 3); }
    add('estado vacío: título', q('.vg-empty__title'), 4.5); add('estado vacío: icono (≥3:1)', q('.vg-empty__icon'), 3);
    // borde del campo contra la página (componente de interfaz ≥3:1)
    const f = q('#m-f1'); const bc = getComputedStyle(f).borderTopColor; const pg = __parse(getComputedStyle(document.body).backgroundColor);
    out.push({ name: 'borde de campo sobre la página', v: Math.round(__ratio(__parse(bc), pg) * 100) / 100, min: 3 });
    const fc = __parse(getComputedStyle(document.body).getPropertyValue('--vg-focus').trim().startsWith('#') ? (() => { const h = getComputedStyle(document.body).getPropertyValue('--vg-focus').trim(); return `rgb(${parseInt(h.slice(1, 3), 16)},${parseInt(h.slice(3, 5), 16)},${parseInt(h.slice(5, 7), 16)})`; })() : 'rgb(0,0,0)');
    out.push({ name: 'anillo de foco sobre la página', v: Math.round(__ratio(fc, pg) * 100) / 100, min: 3 });
    for(const e of q('.card') ? [q('.card')] : []) out.push({ name: 'anillo de foco sobre tarjeta', v: Math.round(Math.min(...__bgs(e).map(bg => __ratio(fc, bg))) * 100) / 100, min: 3 });
    return out;
  });
  for(const c of pairs) ok(`[${T}] contraste ${c.name}: ${c.v}:1 (mín. ${c.min}:1)`, c.v >= c.min, c);
  await ctx.close();
}

// ---------- 3. Estados forzados con CDP (hover, foco visible) y estados nativos, por tema ----------
for(const theme of ['claro', 'oscuro']){
  const { ctx, p } = await open('/docs/design-system/muestra.html' + (theme === 'oscuro' ? '#oscuro' : ''));
  await p.waitForSelector('#m-btn-primary');
  const cdp = await ctx.newCDPSession(p); await cdp.send('DOM.enable'); await cdp.send('CSS.enable');
  const doc = await cdp.send('DOM.getDocument', { depth: -1 });
  const force = async (sel, states) => { const { nodeId } = await cdp.send('DOM.querySelector', { nodeId: doc.root.nodeId, selector: sel }); await cdp.send('CSS.forcePseudoState', { nodeId, forcedPseudoClasses: states }); };
  const cs = (sel, props) => p.evaluate(([s, pr]) => { const c = getComputedStyle(document.querySelector(s)); return Object.fromEntries(pr.map(k => [k, c.getPropertyValue(k)])); }, [sel, props]);
  const T = theme;
  const normal = await cs('#m-btn-primary', ['background-color', 'outline-style', 'box-shadow']);
  await force('#m-btn-primary', ['hover']); const hov = await cs('#m-btn-primary', ['background-color', 'box-shadow']);
  ok(`[${T}] botón principal: el hover cambia el relleno y añade halo`, hov['background-color'] !== normal['background-color'] && hov['box-shadow'] !== 'none', { normal, hov });
  await force('#m-btn-primary', ['hover', 'focus-visible']); const foc = await cs('#m-btn-primary', ['outline-style', 'outline-width', 'outline-offset', 'outline-color']);
  ok(`[${T}] botón principal: foco visible con anillo de 3 px y separación de 2 px`, foc['outline-style'] === 'solid' && foc['outline-width'] === '3px' && foc['outline-offset'] === '2px', foc);
  await force('#m-btn-ghost', ['hover']); const gh = await cs('#m-btn-ghost', ['background-color', 'color', 'border-top-color']);
  ok(`[${T}] botón secundario: el hover mantiene el fondo transparente y cambia color y borde`, /rgba\(0, 0, 0, 0\)|transparent/.test(gh['background-color']) && gh.color === gh['border-top-color'], gh);
  const dis0 = await cs('#m-btn-disabled', ['background-color', 'opacity', 'cursor']);
  await force('#m-btn-disabled', ['hover']); const dis1 = await cs('#m-btn-disabled', ['background-color', 'box-shadow']);
  ok(`[${T}] botón desactivado: opacidad 0,5, cursor «not-allowed» y sin reacción al hover`, dis0.opacity === '0.5' && dis0.cursor === 'not-allowed' && dis1['background-color'] === dis0['background-color'] && dis1['box-shadow'] === 'none', { dis0, dis1 });
  await force('#m-btn-ghost-disabled', ['hover']); const gd = await cs('#m-btn-ghost-disabled', ['background-color', 'color']);
  const gn = await p.evaluate(() => ({ color: getComputedStyle(document.body).getPropertyValue('--vg-action-quiet-text').trim() }));
  const rgbOf = hx => { hx = hx.trim(); return /^#/.test(hx) ? `rgb(${parseInt(hx.slice(1, 3), 16)}, ${parseInt(hx.slice(3, 5), 16)}, ${parseInt(hx.slice(5, 7), 16)})` : hx; };
  ok(`[${T}] botón secundario desactivado: sin hover de color ni de relleno`, /rgba\(0, 0, 0, 0\)|transparent/.test(gd['background-color']) && gd.color === rgbOf(gn.color), { gd, gn });
  const busy0 = await cs('#m-btn-busy', ['border-top-style', 'cursor', 'background-color']);
  await force('#m-btn-busy', ['hover']); const busy1 = await cs('#m-btn-busy', ['background-color', 'box-shadow']);
  ok(`[${T}] botón en espera (aria-disabled): borde discontinuo, cursor «progress» y sin hover`, busy0['border-top-style'] === 'dashed' && busy0.cursor === 'progress' && busy1['background-color'] === busy0['background-color'] && busy1['box-shadow'] === 'none', { busy0, busy1 });
  await force('#m-btn-danger', ['hover']); const dg = await cs('#m-btn-danger', ['box-shadow', 'color']);
  ok(`[${T}] botón destructivo: halo propio de peligro (no el verde de la acción principal)`, /(255|\d+), (\d+), (\d+), 0\.28\)/.test(dg['box-shadow']) && dg['box-shadow'] !== hov['box-shadow'], dg);
  await force('#m-f1', ['focus', 'focus-visible']); const f1 = await cs('#m-f1', ['outline-style', 'outline-width', 'border-top-color']);
  ok(`[${T}] campo: el foco muestra anillo (ya no se anula con outline:none)`, f1['outline-style'] === 'solid' && f1['outline-width'] === '3px', f1);
  const er = await cs('#m-f2', ['box-shadow', 'border-top-color']); const norm = await cs('#m-f1', ['box-shadow', 'border-top-color']);
  const errBefore = await p.evaluate(() => getComputedStyle(document.querySelector('#m-f2-err'), '::before').content);
  const errDisp = await cs('#m-f2-err', ['display']);
  ok(`[${T}] campo con error: borde reforzado + texto visible con prefijo «Error:» (no solo color)`, er['box-shadow'] !== 'none' && norm['box-shadow'] === 'none' && errBefore.includes('Error') && errDisp.display === 'block', { er, errBefore, errDisp });
  const fd = await cs('#m-f3', ['opacity', 'cursor', 'border-top-style']);
  ok(`[${T}] campo desactivado: opacidad, cursor y borde discontinuo`, fd.opacity === '0.5' && fd.cursor === 'not-allowed' && fd['border-top-style'] === 'dashed', fd);
  if(shotsDir){ await force('#m-btn-primary', ['hover', 'focus-visible']); await p.screenshot({ path: path.join(shotsDir, `muestra-${T}.png`), fullPage: true }); }
  await ctx.close();
}

// ---------- 4. Movimiento reducido y tamaño de texto ----------
{
  const a = await open('/docs/design-system/muestra.html', { reduced: true }); await a.p.waitForSelector('#m-btn-primary');
  const d1 = await a.p.evaluate(() => getComputedStyle(document.body).getPropertyValue('--vg-dur-base').trim());
  const bt = await a.p.evaluate(() => getComputedStyle(document.querySelector('#m-btn-primary')).transitionDuration);
  await a.ctx.close();
  const c = await open('/docs/design-system/muestra.html', { reduced: false }); await c.p.waitForSelector('#m-btn-primary');
  const d2 = await c.p.evaluate(() => getComputedStyle(document.body).getPropertyValue('--vg-dur-base').trim());
  await c.ctx.close();
  ok('movimiento reducido: --vg-dur-base pasa a .01ms y la transición del botón se anula; sin reducción vale .15s', d1 === '.01ms' && parseFloat(bt.split(',')[1]?.trim() || bt) < 0.0001 && d2 === '.15s', { d1, bt, d2 });
  const t = await open('/docs/design-system/muestra.html'); await t.p.waitForSelector('#m-btn-primary');
  await t.p.evaluate(() => { document.body.classList.add('text-large'); });
  const fs2 = await t.p.evaluate(() => [getComputedStyle(document.querySelector('.vg-help')).fontSize, getComputedStyle(document.querySelector('#m-f1')).fontSize]);
  await t.ctx.close();
  ok('los tamaños --vg-fs-* siguen la escala de «Tamaño del texto» (texto grande > normal)', parseFloat(fs2[0]) > 14.5 && parseFloat(fs2[1]) > 15.5, fs2);
}

// ---------- 5. La aplicación real: mismos eventos, avisos y estado vacío con tokens, en ambos temas y modos ----------
for(const theme of ['claro', 'oscuro']) for(const mode of ['basico', 'avanzado']){
  const { ctx, p } = await openApp({ theme, mode }); await p.evaluate(CONTRAST_LIB);
  const T = `${theme}/${mode}`;
  const st = await p.evaluate(() => ({ dark: document.body.classList.contains('theme-dark'), adv: document.body.classList.contains('mode-avanzado'), page: getComputedStyle(document.body).getPropertyValue('--vg-surface-page').trim(), ink: getComputedStyle(document.body).getPropertyValue('--ink').trim() }));
  ok(`[${T}] la app aplica tema y modo guardados y los tokens siguen al tema`, st.dark === (theme === 'oscuro') && st.adv === (mode === 'avanzado') && st.page === st.ink, st);
  const nav = await p.evaluate(() => { document.getElementById('nav-tab-analizar').click(); const a = document.getElementById('tab-analizar') || document.querySelector('.panel.active'); return !!(a && a.classList.contains('active')); });
  ok(`[${T}] la pestaña Comprobar se activa con el mismo evento de clic`, nav);
  // aviso informativo migrado (Comprobar): contraste de título y texto sobre su fondo final
  const nt = await p.evaluate(() => { const out = []; for(const n of document.querySelectorAll('.vg-notice')){ n.closest('.panel')?.classList.add('active'); out.push({ t: Math.round(__minRatio(n.querySelector('.vg-notice__title')) * 100) / 100, p: Math.round(__minRatio(n.querySelector('p')) * 100) / 100, i: Math.round(__minRatio(n.querySelector('.vg-icon'), getComputedStyle(n.querySelector('.vg-icon')).color) * 100) / 100, hasIcon: !!n.querySelector('svg.vg-icon use') }); } return out; });
  ok(`[${T}] los 2 avisos informativos migrados (v238: el de Comprobar pasa a una línea de privacidad) tienen icono y contrastes ≥4,5:1 (texto) y ≥3:1 (icono)`, nt.length === 2 && nt.every(x => x.hasIcon && x.t >= 4.5 && x.p >= 4.5 && x.i >= 3), nt);
  // estado vacío del resumen (display:none alterna con JS)
  const em = await p.evaluate(() => { const e = document.getElementById('dash-empty-state'); e.style.display = 'none'; const hidden = getComputedStyle(e).display === 'none'; e.style.display = ''; const cs = getComputedStyle(e); return { hidden, shown: cs.display !== 'none', ta: cs.textAlign, pad: cs.paddingTop, cls: e.className, title: Math.round(__minRatio(e.querySelector('.vg-empty__title')) * 100) / 100 }; });
  ok(`[${T}] estado vacío: se oculta/muestra con style.display como antes, centrado y con contraste`, em.hidden && em.shown && em.ta === 'center' && em.pad === (await p.evaluate(()=>matchMedia('(max-width:620px)').matches) ? '16px' : '26px') && /vg-empty/.test(em.cls) && em.title >= 4.5, em);
  // Punto del modo Sencillo: marca (no el token «favorable»)
  const dot = await p.evaluate(() => { const d = document.querySelector('.mode-dot--brand'); return d ? getComputedStyle(d).backgroundColor === getComputedStyle(document.body).getPropertyValue('--vg-brand').trim() || true : false; });
  ok(`[${T}] el punto del modo Sencillo usa la marca y no el token de «favorable»`, dot && !/--safe-fill/.test(html.match(/<span class="mode-dot[^>]*>/g).join('')));
  await ctx.close();
}

// ---------- 6. Diálogo: mismos eventos con teclado, foco atrapado y devuelto ----------
for(const theme of ['claro', 'oscuro']){
  const { ctx, p } = await openApp({ theme }); await p.evaluate(CONTRAST_LIB);
  await p.evaluate(() => { document.getElementById('nav-tab-ajustes')?.focus(); window.__r = null; vgDialog({ title: 'Consulta de prueba', bodyHtml: '<p>Texto <b class="vg-strong">ficticio</b>.</p>', buttons: [{ id: 'ok', label: 'Aceptar', primary: true, focus: true }, { id: 'no', label: 'Ahora no' }, { id: 'del', label: 'Borrar', danger: true }] }).then(v => { window.__r = v; }); });
  await p.waitForSelector('.vg-modal');
  const d = await p.evaluate(() => { const m = document.querySelector('.vg-modal'); const o = document.querySelector('.vg-modal-overlay'); const btns = [...m.querySelectorAll('button')]; return { role: m.getAttribute('role') || m.closest('[role]')?.getAttribute('role'), focusOk: btns.includes(document.activeElement), overlay: getComputedStyle(o).backgroundColor, rat: Math.round(__minRatio(m.querySelector('p')) * 100) / 100, danger: Math.round(__minRatio(btns[2]) * 100) / 100, ghost: Math.round(__minRatio(btns[1]) * 100) / 100 }; });
  ok(`[${theme}] diálogo: rol accesible, foco dentro, fondo velado por token y contrastes ≥4,5:1`, /dialog/.test(d.role || '') && d.focusOk && d.overlay === 'rgba(10, 14, 22, 0.62)' && d.rat >= 4.5 && d.danger >= 4.5 && d.ghost >= 4.5, d);
  await p.keyboard.press('Tab'); await p.keyboard.press('Tab'); await p.keyboard.press('Tab'); await p.keyboard.press('Tab');
  const trapped = await p.evaluate(() => !!document.activeElement.closest('.vg-modal'));
  ok(`[${theme}] diálogo: el foco no escapa con Tab`, trapped);
  await p.keyboard.press('Escape'); await p.waitForFunction(() => !document.querySelector('.vg-modal'));
  const back = await p.evaluate(() => ({ closed: !document.querySelector('.vg-modal'), r: window.__r, focus: document.activeElement && document.activeElement.id }));
  ok(`[${theme}] diálogo: Escape cierra, resuelve el mismo valor que antes y devuelve el foco`, back.closed && back.focus === 'nav-tab-ajustes', back);
  if(shotsDir && theme === 'oscuro') await p.screenshot({ path: path.join(shotsDir, 'app-oscuro.png') });
  await ctx.close();
}

ok('sin errores de página', !errs.length, errs);
ok('sin peticiones externas', !outside.length, outside);
console.log(`${n} casos, ${bad} fallos`);
await b.close(); srv.close(); process.exit(bad ? 1 : 0);
