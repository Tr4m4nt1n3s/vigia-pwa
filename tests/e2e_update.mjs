// A01 — actualización, integridad y offline del Service Worker REAL en Chromium. Parte de v224 (commit fijado) y genera una v226 sintética.
import { chromium } from 'playwright';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import { spawnSync } from 'node:child_process';
import { startServer } from './static-server.mjs';
const root = path.resolve(process.argv[2] || '.');
const BASE = 'f01bd9b81074cd0932e21979f6ed2b5237d133ca';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vigia-e2e-'));
const sh = (cmd, args, opts) => { const r = spawnSync(cmd, args, { encoding:'utf8', ...opts }); if(r.status !== 0) throw new Error(cmd + ' ' + args.join(' ') + ': ' + r.stderr); return r; };

let v224 = process.env.V224_DIR;
if(!v224){ v224 = path.join(tmp, 'v224'); fs.mkdirSync(v224); const tar = path.join(tmp, 'v224.tar');
  sh('git', ['-C', root, 'archive', '-o', tar, BASE, 'index.html', 'sw.js', 'manifest.json', 'js', 'css', 'fonts', 'icons', 'vendor']); sh('tar', ['xf', tar, '-C', v224]); }
// v226 sintética: nueva versión, HTML y CSS distintos.
const next = path.join(tmp, 'next');
for(const f of ['index.html', 'sw.js', 'manifest.json', 'js', 'css', 'fonts', 'icons', 'vendor', 'tools']) fs.cpSync(path.join(root, f), path.join(next, f), { recursive:true });
const edit = (f, fn) => fs.writeFileSync(path.join(next, f), fn(fs.readFileSync(path.join(next, f), 'utf8')));
for(const f of fs.readdirSync(path.join(next, 'js'), { recursive:true }).filter(f => f.endsWith('.js'))) edit('js/' + f, s => s.replace("@v225')", "@v226')").replace("const VIGIA_BUILD = 'v225'", "const VIGIA_BUILD = 'v226'"));
edit('sw.js', s => s.replace("'vigia-shell-v225'", "'vigia-shell-v226'"));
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
const controlled = p => p.waitForFunction(() => navigator.serviceWorker.controller && typeof analyzeSingleUrl === 'function');
const info = p => p.evaluate(async () => ({
  build: VIGIA_BUILD, parts: (self.__vigiaParts || []).length, mixed: (self.__vigiaParts || []).filter(x => !x.endsWith('@' + VIGIA_BUILD)),
  marker: !!document.querySelector('meta[name="x-marker"]'), caches: (await caches.keys()).sort() }));
const update = p => p.evaluate(async () => {
  const reg = await navigator.serviceWorker.getRegistration();
  try{ await reg.update(); }catch(_){}
  for(let i = 0; i < 200 && reg.installing; i++) await new Promise(r => setTimeout(r, 100));
  return { waiting: !!reg.waiting, installing: !!reg.installing };
});
const coherent = (i, build) => i.build === build && i.parts === 17 && i.mixed.length === 0;
const acceptUpdate = async p => { await p.click('#update-banner .btn'); await p.getByRole('button', { name:'Actualizar y recargar' }).click(); };

// 1) Primera instalación y modo offline
{
  const s = await session(root); const p = await s.open(); await controlled(p);
  const want = (await import('node:fs')).readFileSync(path.join(root, 'sw.js'), 'utf8').match(/BUILD_ID = '(\w+)'/)[1];
  const st = await p.evaluate(async () => { const n = (await caches.keys())[0]; return { n, keys: (await (await caches.open(n)).keys()).length }; });
  chk('instalación nueva: caché v225 ligada al contenido', st.n.startsWith('vigia-shell-v225.' + want + '@'), st);
  chk('instalación nueva: documento, partes y opcionales guardados (33)', st.keys === 33, st);
  s.server.state.down = true;
  await p.reload(); await controlled(p); const i = await info(p);
  chk('offline: recarga coherente v225', coherent(i, 'v225'), i);
  const off = await p.evaluate(async () => ({ ids: analyzeSingleUrl('https://spoo.me/Correos10').findings.map(f => f.id),
    libs: await Promise.all(['vendor/jspdf-4.2.1.umd.min.js', 'vendor/jszip.min.js', 'vendor/jsQR.js', 'manifest.json'].map(u => fetch(u).then(r => r.ok, () => false))) }));
  chk('offline: el motor analiza', off.ids.includes('url.destination_unknown'), off.ids);
  chk('offline: librerías locales y manifest disponibles', off.libs.every(Boolean), off.libs);
  const p2 = await s.context.newPage(); await p2.goto(s.url + 'index.html?x=1'); await controlled(p2);
  chk('offline: index.html con consulta usa el documento guardado', coherent(await info(p2), 'v225'));
  chk('sin errores de página (instalación/offline)', !s.errors.length, s.errors); await s.close();
}
// 2) v224 → v225
{
  const s = await session(v224); const p = await s.open(); await controlled(p);
  chk('punto de partida v224', coherent(await info(p), 'v224'));
  await p.evaluate(() => localStorage.setItem('vigia_e2e_keep', 'dato'));
  s.server.state.root = root;
  const u = await update(p); chk('v224→v225: la versión nueva queda en espera', u.waiting, u);
  await p.reload(); await controlled(p); let i = await info(p);
  chk('v224→v225: antes de aceptar sigue v224 sin mezcla', coherent(i, 'v224'), i);
  await p.locator('#update-banner .btn').waitFor();
  await Promise.all([p.waitForEvent('load'), acceptUpdate(p)]); await controlled(p); i = await info(p);
  chk('v224→v225: tras aceptar, todo v225', coherent(i, 'v225'), i);
  chk('v224→v225: solo queda la caché v225', i.caches.length === 1 && i.caches[0].startsWith('vigia-shell-v225.'), i.caches);
  chk('v224→v225: se conserva localStorage', await p.evaluate(() => localStorage.getItem('vigia_e2e_keep') === 'dato'));
  s.server.state.down = true; await p.reload(); await controlled(p);
  chk('v224→v225: offline después de actualizar', coherent(await info(p), 'v225'));
  chk('sin errores de página (v224→v225)', !s.errors.length, s.errors); await s.close();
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
    const u = await update(p); await p.reload(); await controlled(p); const i = await info(p);
    chk(`rollout interrumpido (${name}): sigue v225, sin candidata`, !u.waiting && coherent(i, 'v225') && !i.marker && i.caches.length === 1, { u, i });
  }
  s.server.state.override = null;
  const u = await update(p); chk('rollout completado: ahora sí queda en espera', u.waiting, u);
  s.server.state.down = true; await p.reload(); await controlled(p); let i = await info(p);
  chk('offline con actualización en espera: v225 coherente', coherent(i, 'v225') && !i.marker, i);
  chk('sin errores de página (rollout)', !s.errors.length, s.errors); await s.close();
}
// 4) HTML publicado sin cambiar sw.js (escenario exacto de A01)
{
  const s = await session(root); const p = await s.open(); await controlled(p);
  s.server.state.override = rel => rel === '' ? { type:'text/html', body: fs.readFileSync(path.join(next, 'index.html')) } : null;
  await p.reload(); await controlled(p); await p.reload(); await controlled(p); const i = await info(p);
  chk('A01: HTML nuevo en la red no sustituye ni pisa el de la versión activa', coherent(i, 'v225') && !i.marker, i);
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
  const u = await update(b); chk('dos ventanas: versión en espera', u.waiting, u);
  await a.evaluate(() => { const d = document.createElement('div'); d.className = 'spinner'; d.id = 'fake-busy'; document.querySelector('.panel').appendChild(d); });
  await b.locator('#update-banner .btn').waitFor(); await acceptUpdate(b);
  const refused = await b.getByText('Hay un análisis en otra ventana').waitFor({ timeout:8000 }).then(() => true, () => false);
  chk('dos ventanas: se rechaza actualizar mientras la otra analiza', refused);
  chk('dos ventanas: ambas siguen en v225', coherent(await info(a), 'v225') && coherent(await info(b), 'v225'));
  await b.getByRole('button', { name:'Entendido' }).click();
  await a.evaluate(() => document.getElementById('fake-busy').remove());
  await b.evaluate(() => vigiaShowUpdateBanner());
  await Promise.all([b.waitForEvent('load'), acceptUpdate(b)]); await controlled(b);
  const ib = await info(b); chk('dos ventanas: la que actualiza queda en v226', coherent(ib, 'v226') && ib.marker, ib);
  await a.getByText('Vigía se ha actualizado en otra ventana').first().waitFor({ timeout:8000 }).catch(() => {});
  chk('dos ventanas: la otra avisa y no se recarga sola', (await a.locator('#update-banner').count()) === 1 && (await a.evaluate(() => VIGIA_BUILD)) === 'v225');
  await a.reload(); await controlled(a); chk('dos ventanas: al recargar, v226 coherente', coherent(await info(a), 'v226'));
  chk('sin errores de página (dos ventanas)', !s.errors.length, s.errors); await s.close();
}
// 6) Primera instalación contra un despliegue a medias
{
  const s = await session(root);
  s.server.state.override = rel => rel === 'js/ui/guide.js' ? { body:'(self.__vigiaParts=self.__vigiaParts||[]).push("ui/guide@v224");' } : null;
  const p = await s.open();
  await p.waitForTimeout(3000);
  const st = await p.evaluate(async () => ({ controlled: !!navigator.serviceWorker.controller, caches: await caches.keys() }));
  chk('primera instalación a medias: no se activa ni deja caché', !st.controlled && st.caches.length === 0, st);
  await s.close();
}
await browser.close(); fs.rmSync(tmp, { recursive:true, force:true });
console.log(fail ? `${fail} FALLOS` : 'TODO OK'); process.exit(fail ? 1 : 0);
