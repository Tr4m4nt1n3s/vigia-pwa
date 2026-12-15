// Actualización v222 → v223 (primera versión modular) con Service Worker real: comportamiento medido, no supuesto.
// Uso: node tests/e2e_upgrade.mjs <dir v222> <dir v223>
import { chromium } from 'playwright';
import { startServer } from './static-server.mjs';
import path from 'node:path';
const [d222, d223] = [path.resolve(process.argv[2]), path.resolve(process.argv[3])];
const b = await chromium.launch();
let fail = 0; const chk = (n, ok, extra) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (ok ? '' : '  → ' + JSON.stringify(extra))); if(!ok) fail++; };
const ctx = await b.newContext(); const p = await ctx.newPage();
await p.addInitScript(() => { try{ localStorage.setItem('vigia_onboarding_seen','1'); }catch(e){} });
const base = 'http://127.0.0.1:8351/';
let srv = await startServer(d222, 8351);
await p.goto(base + 'index.html'); await p.evaluate(() => navigator.serviceWorker.ready); await p.reload(); await p.waitForTimeout(800);
chk('base: v222 instalada y activa', await p.evaluate(() => VIGIA_BUILD === 'v222' && !!navigator.serviceWorker.controller), null);
srv.close(); srv = await startServer(d223, 8351);              // se «publica» v223
await p.reload(); await p.waitForTimeout(2500);
const online = await p.evaluate(async () => { const r = await navigator.serviceWorker.getRegistration(); return { build: VIGIA_BUILD, parts: (self.__vigiaParts || []).length, waiting: !!(r && r.waiting), installing: !!(r && r.installing), active: !!(r && r.active) }; });
chk('con conexión: el worker v222 sirve la página v223 y los js (red) sin romper nada', online.build === 'v223' && online.parts === 17, online);
chk('el worker v223 queda instalado y EN ESPERA (sin skipWaiting automático)', online.waiting === true, online);
// Riesgo residual declarado: sin conexión ANTES de aceptar la actualización
await ctx.setOffline(true); await p.reload().catch(() => {}); await p.waitForTimeout(800);
const offBefore = await p.evaluate(() => ({ parts: (self.__vigiaParts || []).length })).catch(() => ({ parts: -1 }));
console.log('INFO sin conexión ANTES de aceptar la actualización: partes cargadas =', offBefore.parts, offBefore.parts === 17 ? '(funciona)' : '(NO funciona: riesgo residual documentado)');
await ctx.setOffline(false);
// Aceptar la actualización (mismo mensaje que usa la app)
await p.goto(base + 'index.html'); await p.waitForTimeout(800);
await p.evaluate(async () => { const r = await navigator.serviceWorker.getRegistration(); if(r.waiting) r.waiting.postMessage({ type:'vigia-skip-waiting' }); });
await p.waitForFunction(async () => { const r = await navigator.serviceWorker.getRegistration(); return !r.waiting && r.active && r.active.state === 'activated'; }, null, { timeout: 15000 });
await p.reload(); await p.waitForTimeout(1000);
await ctx.setOffline(true); await p.reload(); await p.waitForTimeout(1000);
const offAfter = await p.evaluate(() => ({ build: VIGIA_BUILD, parts: (self.__vigiaParts || []).length }));
chk('tras aceptar la actualización: v223 arranca completa sin conexión', offAfter.build === 'v223' && offAfter.parts === 17, offAfter);
await b.close(); srv.close();
console.log(fail ? `${fail} FALLOS` : 'TODO OK'); process.exit(fail ? 1 : 0);
