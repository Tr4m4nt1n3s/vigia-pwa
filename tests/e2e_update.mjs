// A01 — actualización, integridad y offline del Service Worker REAL en Chromium. Parte de la versión anterior (commit fijado) y genera la siguiente, sintética.
import { chromium } from 'playwright';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import { spawnSync } from 'node:child_process';
import { startServer } from './static-server.mjs';
const root = path.resolve(process.argv[2] || '.');
const BASE = process.env.PREV_COMMIT || 'a3d2071e96d190353262c76932844c7e1f6721cf';   // v225 publicada (por defecto). v231: run-all.mjs lo repite con PREV_COMMIT = v230 publicada
const buildOf = text => text.match(/const VIGIA_BUILD = '(v\d+)'/)[1];
const CUR = buildOf(fs.readFileSync(path.join(root, 'js/analyzers/files.js'), 'utf8'));
const NEXT = 'v' + (Number(CUR.slice(1)) + 1);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vigia-e2e-'));
const sh = (cmd, args, opts) => { const r = spawnSync(cmd, args, { encoding:'utf8', ...opts }); if(r.status !== 0) throw new Error(cmd + ' ' + args.join(' ') + ': ' + r.stderr); return r; };

let prevDir = process.env.PREV_DIR;
if(!prevDir){ prevDir = path.join(tmp, 'prev'); fs.mkdirSync(prevDir); const tar = path.join(tmp, 'prev.tar');
  const has = d => sh('git', ['-C', root, 'ls-tree', '--name-only', BASE, d]).stdout.trim() !== '';
  sh('git', ['-C', root, 'archive', '-o', tar, BASE, 'index.html', 'sw.js', 'manifest.json', 'js', 'css', 'fonts', 'icons', 'vendor', ...['assets'].filter(has)]); sh('tar', ['xf', tar, '-C', prevDir]); }
const PREV = buildOf(fs.readFileSync(path.join(prevDir, 'js/analyzers/files.js'), 'utf8'));
// versión siguiente sintética: nueva versión, HTML y CSS distintos.
const next = path.join(tmp, 'next');
for(const f of ['index.html', 'sw.js', 'manifest.json', 'js', 'css', 'fonts', 'icons', 'vendor', 'assets', 'tools']) fs.cpSync(path.join(root, f), path.join(next, f), { recursive:true });
const edit = (f, fn) => fs.writeFileSync(path.join(next, f), fn(fs.readFileSync(path.join(next, f), 'utf8')));
for(const f of fs.readdirSync(path.join(next, 'js'), { recursive:true }).filter(f => f.endsWith('.js'))) edit('js/' + f, s => s.replace(`@${CUR}')`, `@${NEXT}')`).replace(`const VIGIA_BUILD = '${CUR}'`, `const VIGIA_BUILD = '${NEXT}'`));
edit('sw.js', s => s.replace(`'vigia-shell-${CUR}'`, `'vigia-shell-${NEXT}'`));
edit('index.html', s => s.replace('<head>', '<head>\n<meta name="x-marker" content="next">'));
edit('css/vigia.css', s => s + '\n/* next */\n');
sh('node', [path.join(next, 'tools/build.mjs'), '--write', next]);

let fail = 0; const chk = (name, cond, extra) => { console.log((cond ? 'PASS ' : 'FAIL ') + name + (cond || extra === undefined ? '' : ' ' + JSON.stringify(extra))); if(!cond) fail++; };
const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : {});

async function session(dir){
  const server = await startServer(dir);
  const context = await browser.newContext();
  await context.addInitScript(() => { try{ localStorage.setItem('vigia_install_dismissed', '1'); localStorage.setItem('vigia_onboarding_seen', '1'); }catch(_){} });
  const url = `http://127.0.0.1:${server.address().port}/`;
  const errors = [];
  const open = async () => { const p = await context.newPage(); p.on('pageerror', e => errors.push(e.message)); await p.goto(url); return p; };
  return { server, context, url, errors, open, close: async () => { await context.close(); server.closeAllConnections(); server.close(); } };
}
const controlled = async p => {
  const end = Date.now() + 30000;
  while (Date.now() < end) {
    if (await p.evaluate(() => Boolean(navigator.serviceWorker.controller) && typeof analyzeSingleUrl === "function")) return;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error("Sin controlador de servicio o sin analyzeSingleUrl tras 30 s");
};
const info = p => p.evaluate(async () => ({
  build: VIGIA_BUILD, parts: (self.__vigiaParts || []).length, mixed: (self.__vigiaParts || []).filter(x => !x.endsWith('@' + VIGIA_BUILD)),
  marker: !!document.querySelector('meta[name="x-marker"]'), caches: (await caches.keys()).sort() }));
/* Búsqueda de actualización observada. Se registran hora, resultado de update(), estados, cambios y errores; nunca datos ni cuerpos.
   El plazo total es único y acotado. retry (solo en la recuperación) permite como máximo UNA búsqueda más, y solo si la primera terminó
   sin candidata y sin instalación en curso. Los rechazos de update() ya no se silencian: forman parte del resultado. */
const DEADLINE_MS = 30_000, QUIET_MS = 1_000;
const observeUpdate = (p, step, { retry = false } = {}) => p.evaluate(async ({ retry, deadlineMs, quietMs }) => {
  const reg = await navigator.serviceWorker.getRegistration();
  const t0 = performance.now(), events = [], errors = [], watched = new Map();
  let wake = () => {}, lastEvent = t0, attempts = 0, settled = false;
  const snap = () => ({ installing: reg.installing?.state || null, waiting: reg.waiting?.state || null, active: reg.active?.state || null });
  const log = (what, extra) => { lastEvent = performance.now(); events.push({ hora: new Date().toISOString(), ms: Math.round(lastEvent - t0), what, ...extra, ...snap() }); wake(); };
  const watch = w => {
    if(!w || watched.has(w)) return;
    const change = () => log('statechange', { state: w.state }), error = e => { errors.push('worker: ' + (e.message || 'error')); log('error del worker'); };
    w.addEventListener('statechange', change); w.addEventListener('error', error); watched.set(w, [change, error]);
  };
  const found = () => { watch(reg.installing); log('updatefound'); };
  reg.addEventListener('updatefound', found);
  const search = () => {
    attempts++; settled = false; log('update() llamado', { intento: attempts });
    reg.update().then(() => { settled = true; log('update() resuelto', { intento: attempts }); },
      e => { settled = true; errors.push('update(): ' + e.name + ': ' + e.message); log('update() rechazado', { intento: attempts }); });
  };
  try{
    log('inicio'); watch(reg.installing); search();
    while(!reg.waiting && performance.now() - t0 < deadlineMs){
      watch(reg.installing);
      if(settled && !reg.installing && performance.now() - lastEvent >= quietMs){
        if(!retry || attempts > 1 || errors.length) break;
        log('primer intento sin candidata: segunda búsqueda'); search();
      }
      await new Promise(r => { wake = r; setTimeout(r, 100); });
    }
    log('fin');
  } finally {
    reg.removeEventListener('updatefound', found);
    for(const [w, [change, error]] of watched){ w.removeEventListener('statechange', change); w.removeEventListener('error', error); }
  }
  return { waiting: !!reg.waiting, installing: !!reg.installing, attempts, errors, events };
}, { retry, deadlineMs: DEADLINE_MS, quietMs: QUIET_MS }).then(r => {
  const trace = { paso: step, ...r };
  if(process.env.UPDATE_TRACE) fs.appendFileSync(process.env.UPDATE_TRACE, JSON.stringify(trace) + '\n');
  console.log(`TRAZA ${step}: intentos=${r.attempts} waiting=${r.waiting} installing=${r.installing} errores=${r.errors.length} eventos=${r.events.map(e => e.what + (e.state ? ':' + e.state : '') + '@' + e.ms).join(' | ')}`);
  return { waiting: r.waiting, installing: r.installing, attempts: r.attempts, errors: r.errors };
});
// nº de partes de cada compilación: los <script src> de su index.html (v231: antes fijo en 17 para la anterior, lo que impedía partir de v230)
const scriptCount = dir => (fs.readFileSync(path.join(dir, 'index.html'), 'utf8').replace(/<!--[\s\S]*?-->/g, '').match(/<script\b[^>]*\bsrc=/g) || []).length;
const PREV_PARTS = scriptCount(prevDir), CUR_PARTS = scriptCount(root);
const coherent = (i, build) => i.build === build && i.parts === (build === PREV ? PREV_PARTS : CUR_PARTS) && i.mixed.length === 0;
const acceptUpdate = async p => { await p.click('#update-banner .btn'); await p.getByRole('button', { name:'Actualizar y recargar' }).click(); };

// 1) Primera instalación y modo offline
{
  const s = await session(root); const p = await s.open(); await controlled(p);
  const want = (await import('node:fs')).readFileSync(path.join(root, 'sw.js'), 'utf8').match(/BUILD_ID = '(\w+)'/)[1];
  // Inventario independiente de sw.js. Comprobar también las rutas para detectar sustituciones.
  const expected = [
    "",
    "assets/faro/mar-escritorio-sencillo-dia.svg",
    "assets/faro/mar-escritorio-sencillo-noche.svg",
    "assets/faro/mar-escritorio-tecnico-dia.svg",
    "assets/faro/mar-escritorio-tecnico-noche.svg",
    "assets/faro/mar-movil-sencillo-dia.svg",
    "assets/faro/mar-movil-sencillo-noche.svg",
    "assets/faro/mar-movil-tecnico-dia.svg",
    "assets/faro/mar-movil-tecnico-noche.svg",
    "assets/faro/ondas-dia.svg",
    "assets/faro/ondas-noche.svg",
    "assets/faro/resultado-despejado-dia.svg",
    "assets/faro/resultado-despejado-noche.svg",
    "assets/faro/resultado-parcial-dia.svg",
    "assets/faro/resultado-parcial-noche.svg",
    "assets/faro/resultado-peligro-dia.svg",
    "assets/faro/resultado-peligro-noche.svg",
    "assets/faro/resultado-precaucion-dia.svg",
    "assets/faro/resultado-precaucion-noche.svg",
    "assets/faro/resultado-sin-datos-dia.svg",
    "assets/faro/resultado-sin-datos-noche.svg",
    "assets/faro/torre-escritorio-sencillo-dia.svg",
    "assets/faro/torre-escritorio-sencillo-noche.svg",
    "assets/faro/torre-escritorio-tecnico-dia.svg",
    "assets/faro/torre-escritorio-tecnico-noche.svg",
    "assets/faro/torre-movil-sencillo-dia.svg",
    "assets/faro/torre-movil-sencillo-noche.svg",
    "assets/faro/torre-movil-tecnico-dia.svg",
    "assets/faro/torre-movil-tecnico-noche.svg",
    "css/vigia.css",
    "fonts/AtkinsonHyperlegibleNext-Bold.woff2",
    "fonts/AtkinsonHyperlegibleNext-Medium.woff2",
    "fonts/AtkinsonHyperlegibleNext-Regular.woff2",
    "fonts/AtkinsonHyperlegibleNext-SemiBold.woff2",
    "icons/favicon-16.png",
    "icons/favicon-32.png",
    "icons/favicon.ico",
    "icons/favicon.svg",
    "icons/icon-192.png",
    "icons/icon-512.png",
    "icons/shortcut-correo-192.png",
    "icons/shortcut-correo-96.png",
    "icons/shortcut-documento-192.png",
    "icons/shortcut-documento-96.png",
    "icons/shortcut-enlace-192.png",
    "icons/shortcut-enlace-96.png",
    "icons/shortcut-sms-192.png",
    "icons/shortcut-sms-96.png",
    "js/analyzers/app.js",
    "js/analyzers/email.js",
    "js/analyzers/files.js",
    "js/analyzers/sms.js",
    "js/analyzers/url.js",
    "js/boot/antiframe.js",
    "js/core/platform.js",
    "js/core/runs.js",
    "js/core/utils-scoring.js",
    "js/modules/export.js",
    "js/privacy/privacy-center.js",
    "js/ui/contact.js",
    "js/ui/guide.js",
    "js/ui/horizonte.js",
    "js/ui/incident-response.js",
    "js/ui/install-guide.js",
    "js/ui/keyboard.js",
    "js/ui/navigation.js",
    "js/ui/pwa.js",
    "js/ui/pwned-passwords.js",
    "js/ui/resultados.js",
"assets/faro/mar-despejado-dia.svg",
"assets/faro/torre-despejado-dia.svg",
"assets/faro/mar-despejado-noche.svg",
"assets/faro/torre-despejado-noche.svg",
"assets/faro/mar-precaucion-dia.svg",
"assets/faro/torre-precaucion-dia.svg",
"assets/faro/mar-precaucion-noche.svg",
"assets/faro/torre-precaucion-noche.svg",
"assets/faro/mar-peligro-dia.svg",
"assets/faro/torre-peligro-dia.svg",
"assets/faro/mar-peligro-noche.svg",
"assets/faro/torre-peligro-noche.svg",
"assets/faro/mar-parcial-dia.svg",
"assets/faro/torre-parcial-dia.svg",
"assets/faro/mar-parcial-noche.svg",
"assets/faro/torre-parcial-noche.svg",
"assets/faro/mar-sin-datos-dia.svg",
"assets/faro/torre-sin-datos-dia.svg",
"assets/faro/mar-sin-datos-noche.svg",
"assets/salvavidas/salvavidas.svg",
"assets/salvavidas/tema-1.svg",
"assets/salvavidas/tema-2.svg",
"assets/salvavidas/tema-3.svg",
"assets/salvavidas/tema-4.svg",
"assets/salvavidas/tema-5.svg",
"assets/salvavidas/tema-6.svg",
"assets/faro/torre-sin-datos-noche.svg",

    "manifest.json",
    "vendor/jsQR.js",
    "vendor/jspdf-4.2.1.umd.min.js",
    "vendor/jszip.min.js"
  ];
  const st = await p.evaluate(async () => {
    const n = (await caches.keys())[0];
    const scope = (await navigator.serviceWorker.ready).scope;
    const urls = (await (await caches.open(n)).keys()).map(req => req.url);
    return { n, scope, urls };
  });
  chk(`instalación nueva: caché ${CUR} ligada al contenido`, st.n.startsWith(`vigia-shell-${CUR}.` + want + '@'), st.n);
  const wanted = expected.map(rel => new URL(rel, st.scope).href);
  const missing = wanted.filter(url => !st.urls.includes(url));
  const unexpected = st.urls.filter(url => !wanted.includes(url));
  chk('instalación nueva: 62 recursos de v238, 10 paisajes y 20 capas y módulo de resultados de v239',
    st.urls.length === expected.length && !missing.length && !unexpected.length,
    { keys: st.urls.length, missing, unexpected });
  s.server.state.down = true;
  await p.reload(); await controlled(p); const i = await info(p);
  chk(`offline: recarga coherente ${CUR}`, coherent(i, `${CUR}`), i);
  const off = await p.evaluate(async () => ({ ids: analyzeSingleUrl('https://spoo.me/Correos10').findings.map(f => f.id),
    libs: await Promise.all(['vendor/jspdf-4.2.1.umd.min.js', 'vendor/jszip.min.js', 'vendor/jsQR.js', 'manifest.json'].map(u => fetch(u).then(r => r.ok, () => false))) }));
  chk('offline: el motor analiza', off.ids.includes('url.destination_unknown'), off.ids);
  chk('offline: librerías locales y manifest disponibles', off.libs.every(Boolean), off.libs);
  const p2 = await s.context.newPage(); await p2.goto(s.url + 'index.html?x=1'); await controlled(p2);
  chk('offline: index.html con consulta usa el documento guardado', coherent(await info(p2), `${CUR}`));
  chk('sin errores de página (instalación/offline)', !s.errors.length, s.errors); await s.close();
}
// 2) v224 → v225
{
  const s = await session(prevDir); const p = await s.open(); await controlled(p);
  chk(`punto de partida ${PREV}`, coherent(await info(p), `${PREV}`));
  await p.evaluate(() => localStorage.setItem('vigia_e2e_keep', 'dato'));
  s.server.state.root = root;
  const u = await observeUpdate(p, `${PREV}→${CUR}`); chk(`${PREV}→${CUR}: la versión nueva queda en espera`, u.waiting && !u.errors.length, u);
  await p.reload(); await controlled(p); let i = await info(p);
  chk(`${PREV}→${CUR}: antes de aceptar sigue ${PREV} sin mezcla`, coherent(i, `${PREV}`), i);
  await p.locator('#update-banner .btn').waitFor();
  await Promise.all([p.waitForEvent('load'), acceptUpdate(p)]); await controlled(p); i = await info(p);
  chk(`${PREV}→${CUR}: tras aceptar, todo ${CUR}`, coherent(i, `${CUR}`), i);
  chk(`${PREV}→${CUR}: solo queda la caché ${CUR}`, i.caches.length === 1 && i.caches[0].startsWith(`vigia-shell-${CUR}.`), i.caches);
  chk(`${PREV}→${CUR}: se conserva localStorage`, await p.evaluate(() => localStorage.getItem('vigia_e2e_keep') === 'dato'));
  s.server.state.down = true; await p.reload(); await controlled(p);
  chk(`${PREV}→${CUR}: offline después de actualizar`, coherent(await info(p), `${CUR}`));
  chk(`sin errores de página (${PREV}→${CUR})`, !s.errors.length, s.errors); await s.close();
}
// 3) Rollout interrumpido v225 → v226
{
  const s = await session(root); const p = await s.open(); await controlled(p);
  s.server.state.root = next;
  const target = 'js/analyzers/sms.js';
  const cases = {
    'parte 404': rel => rel === target ? { status:404 } : null,
    'parte aún antigua (hash)': rel => rel === target ? { body: fs.readFileSync(path.join(root, target)) } : null,
    'HTML aún antiguo': rel => rel === '' ? { type:'text/html', body: fs.readFileSync(path.join(root, 'index.html')) } : null,
    'MIME incorrecto': rel => rel === target ? { type:'text/html', body: fs.readFileSync(path.join(next, target)) } : null,
    'error 503': rel => rel === target ? { status:503 } : null,
    'vendor de otra compilación': rel => rel === 'vendor/jsQR.js' ? { body:'/* otro */' } : null
  };
  for(const [name, override] of Object.entries(cases)){
    s.server.state.override = override;
    const u = await observeUpdate(p, `negativo: ${name}`); await p.reload(); await controlled(p); const i = await info(p);
    chk(`rollout interrumpido (${name}): sigue ${CUR}, sin candidata`, !u.waiting && !u.installing && !u.errors.length && coherent(i, `${CUR}`) && !i.marker && i.caches.length === 1, { u, i });
    // Deja terminar, con el defecto aún servido, la búsqueda que lanza la recarga (js/ui/pwa.js).
    const s2 = await p.evaluate(async () => { const r = await navigator.serviceWorker.getRegistration(); const fin = Date.now() + 30000; let error = null;
      await Promise.race([r.update(), new Promise((_, no) => setTimeout(() => no(new Error('plazo de update()')), 30000))]).catch(e => { error = String(e); });
      while(r.installing && Date.now() < fin) await new Promise(ok => setTimeout(ok, 100));
      return { error, installing: !!r.installing, waiting: !!r.waiting }; });
    if(s2.error) console.log(`update() rechazado al cerrar (${name}): ${s2.error}`);
    chk(`rollout interrumpido (${name}): al salir no queda candidata`, !s2.error && !s2.installing && !s2.waiting, s2);
  }
  s.server.state.override = null;
  const u = await observeUpdate(p, `recuperación ${CUR}→${NEXT}`, { retry:true }); chk('rollout completado: ahora sí queda en espera', u.waiting && !u.errors.length, u);
  console.log('RECUPERACIÓN: ' + (!u.waiting || u.errors.length ? 'fallida' : u.attempts > 1 ? 'con segunda búsqueda' : 'a la primera'));
  s.server.state.down = true; await p.reload(); await controlled(p); let i = await info(p);
  chk(`offline con actualización en espera: ${CUR} coherente`, coherent(i, `${CUR}`) && !i.marker, i);
  chk('sin errores de página (rollout)', !s.errors.length, s.errors); await s.close();
}
// 4) HTML publicado sin cambiar sw.js (escenario exacto de A01)
{
  const s = await session(root); const p = await s.open(); await controlled(p);
  s.server.state.override = rel => rel === '' ? { type:'text/html', body: fs.readFileSync(path.join(next, 'index.html')) } : null;
  await p.reload(); await controlled(p); await p.reload(); await controlled(p); const i = await info(p);
  chk('A01: HTML nuevo en la red no sustituye ni pisa el de la versión activa', coherent(i, `${CUR}`) && !i.marker, i);
  s.server.state.override = null; s.server.state.root = next;
  // entrada desalojada de la caché + servidor ya en otra compilación → no se entrega
  const served = await p.evaluate(async () => { const c = await caches.open((await caches.keys())[0]);
    await c.delete(new URL('css/vigia.css', location.href).href); return fetch('css/vigia.css').then(r => r.status, () => 'rechazado'); });
  chk('entrada desalojada: un archivo de otra compilación se rechaza', served === 'rechazado', served);
  await s.close();
}
// 5) Dos ventanas
{
  const s = await session(root); const a = await s.open(); await controlled(a); const b = await s.open(); await controlled(b);
  s.server.state.root = next;
  const u = await observeUpdate(b, 'dos ventanas'); chk('dos ventanas: versión en espera', u.waiting && !u.errors.length, u);
  await a.evaluate(() => { const d = document.createElement('div'); d.className = 'spinner'; d.id = 'fake-busy'; document.querySelector('.panel').appendChild(d); });
  await b.locator('#update-banner .btn').waitFor(); await acceptUpdate(b);
  const refused = await b.getByText('Hay un análisis en otra ventana').waitFor({ timeout:8000 }).then(() => true, () => false);
  chk('dos ventanas: se rechaza actualizar mientras la otra analiza', refused);
  chk(`dos ventanas: ambas siguen en ${CUR}`, coherent(await info(a), `${CUR}`) && coherent(await info(b), `${CUR}`));
  await b.getByRole('button', { name:'Entendido' }).click();
  await a.evaluate(() => document.getElementById('fake-busy').remove());
  await b.evaluate(() => vigiaShowUpdateBanner());
  await Promise.all([b.waitForEvent('load'), acceptUpdate(b)]); await controlled(b);
  const ib = await info(b); chk(`dos ventanas: la que actualiza queda en ${NEXT}`, coherent(ib, `${NEXT}`) && ib.marker, ib);
  await a.getByText('Vigía se ha actualizado en otra ventana').first().waitFor({ timeout:8000 }).catch(() => {});
  chk('dos ventanas: la otra avisa y no se recarga sola', (await a.locator('#update-banner').count()) === 1 && (await a.evaluate(() => VIGIA_BUILD)) === `${CUR}`);
  await a.reload(); await controlled(a); chk(`dos ventanas: al recargar, ${NEXT} coherente`, coherent(await info(a), `${NEXT}`));
  chk('sin errores de página (dos ventanas)', !s.errors.length, s.errors); await s.close();
}
// 6) Primera instalación contra un despliegue a medias
{
  const s = await session(root);
  s.server.state.override = rel => rel === 'js/ui/guide.js' ? { body:`(self.__vigiaParts=self.__vigiaParts||[]).push("ui/guide@${PREV}");` } : null;
  const p = await s.open();
  await p.waitForTimeout(3000);
  const st = await p.evaluate(async () => ({ controlled: !!navigator.serviceWorker.controller, caches: await caches.keys() }));
  chk('primera instalación a medias: no se activa ni deja caché', !st.controlled && st.caches.length === 0, st);
  await s.close();
}
await browser.close(); fs.rmSync(tmp, { recursive:true, force:true });
console.log(fail ? `${fail} FALLOS` : 'TODO OK'); process.exit(fail ? 1 : 0);
