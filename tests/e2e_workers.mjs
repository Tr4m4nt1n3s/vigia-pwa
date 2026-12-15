// Pruebas del aislamiento acotado de tareas pesadas (v223) en Chromium real: cobertura, tiempo agotado, cancelación, cola y memoria acumulada.
// Uso: node tests/e2e_workers.mjs <dir de la versión nueva>
import { chromium } from 'playwright';
import { startServer } from './static-server.mjs';
import path from 'node:path';
const dir = path.resolve(process.argv[2]);
const srv = await startServer(dir, 8311);
const b = await chromium.launch();
let fail = 0; const chk = (n, ok, extra) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (ok ? '' : '  → ' + JSON.stringify(extra))); if(!ok) fail++; };
async function fresh(){
  const ctx = await b.newContext({ serviceWorkers:'block' }); const p = await ctx.newPage();
  await p.addInitScript(() => { try{ localStorage.setItem('vigia_onboarding_seen','1'); }catch(e){} });
  await p.goto('http://127.0.0.1:8311/index.html'); await p.waitForFunction(() => typeof extractStringsAsync === 'function');
  return { ctx, p };
}
const mk = `
  window.__mk = (len, tag) => { const u = new Uint8Array(len); const w = (off, s) => { for(let i=0;i<s.length;i++) u[off+i] = s.charCodeAt(i); }; w(1000, 'MARCA_INICIO_' + tag); w(len - 200, 'MARCA_FINAL_' + tag); return u; };
  window.__fakeWorker = (mode) => { window.__RealWorker = window.__RealWorker || window.Worker;
    window.Worker = class { constructor(){ this.terminated = false; window.__fakeStarted = (window.__fakeStarted||0) + 1; if(mode === 'error') setTimeout(() => this.onerror && this.onerror({ message:'fallo simulado' }), 0); } postMessage(){} terminate(){ this.terminated = true; window.__fakeTerminated = (window.__fakeTerminated||0) + 1; } }; };
  window.__restoreWorker = () => { if(window.__RealWorker) window.Worker = window.__RealWorker; };
`;
// 1) worker real: mismo resultado que la versión síncrona
{ const { ctx, p } = await fresh(); await p.evaluate(mk);
  const r = await p.evaluate(async () => { const u = window.__mk(1024*1024, 'A'); const a = await extractStringsAsync(u, 6); const s = extractStrings(u, 6); return { eq: JSON.stringify(a) === JSON.stringify(s), cov: a.vigiaCoverage, n: a.length, started: VigiaCore.workers.stats().started, enumerable: Object.keys(a).some(k => /vigia/.test(k)) }; });
  chk('worker real: resultado idéntico al síncrono y cobertura completa', r.eq && r.cov === 'complete' && r.n >= 2 && r.started === 1 && !r.enumerable, r);
  const small = await p.evaluate(async () => { const a = await extractStringsAsync(window.__mk(1000 + 300, 'S'), 6); return { cov: a.vigiaCoverage, started: VigiaCore.workers.stats().started }; });
  chk('entrada pequeña: sin worker, cobertura completa', small.cov === 'complete' && small.started === 1, small); await ctx.close(); }
// 2) sin Worker disponible: se calcula en el hilo principal pero ACOTADO
{ const { ctx, p } = await fresh(); await p.evaluate(mk);
  const r = await p.evaluate(async () => { window.Worker = undefined; const a = await extractStringsAsync(window.__mk(1024*1024, 'U'), 6); const g = await extractStringsAsync(window.__mk(3*1024*1024, 'G'), 6); return { a: a.vigiaCoverage, aReason: a.vigiaCoverageReason, aEnd: a.some(s => s.includes('MARCA_FINAL_U')), g: g.vigiaCoverage, gStart: g.some(s => s.includes('MARCA_INICIO_G')), gEnd: g.some(s => s.includes('MARCA_FINAL_G')), st: VigiaCore.workers.stats() }; });
  chk('sin Worker, 1 MB: completa en hilo principal (≤ 2 MB)', r.a === 'complete' && r.aEnd && r.aReason === 'unavailable', r);
  chk('sin Worker, 3 MB: PARCIAL (solo prefijo de 2 MB), no lo procesa entero', r.g === 'partial' && r.gStart && !r.gEnd && r.st.partial === 1, r); await ctx.close(); }
// 3) el worker falla: NO se repite la tarea completa en el hilo principal
{ const { ctx, p } = await fresh(); await p.evaluate(mk);
  const r = await p.evaluate(async () => { window.__fakeWorker('error'); const a = await extractStringsAsync(window.__mk(1024*1024, 'E'), 6); return { cov: a.vigiaCoverage, why: a.vigiaCoverageReason, start: a.some(s => s.includes('MARCA_INICIO_E')), end: a.some(s => s.includes('MARCA_FINAL_E')), st: VigiaCore.workers.stats(), term: window.__fakeTerminated }; });
  chk('worker con error: cobertura PARCIAL (prefijo 256 KB), sin reproceso completo', r.cov === 'partial' && r.why === 'error' && r.start && !r.end && r.st.fallback === 1 && r.term === 1, r); await ctx.close(); }
// 4) tiempo agotado (reloj simulado)
{ const { ctx, p } = await fresh(); await p.evaluate(mk); await p.clock.install();
  await p.evaluate(() => { window.__fakeWorker('silent'); window.__pr = extractStringsAsync(window.__mk(1024*1024, 'T'), 6).then(a => { window.__res = { cov: a.vigiaCoverage, why: a.vigiaCoverageReason, end: a.some(s => s.includes('MARCA_FINAL_T')) }; }); });
  await p.clock.runFor(61000); await p.waitForFunction(() => window.__res);
  const r = await p.evaluate(() => ({ res: window.__res, st: VigiaCore.workers.stats(), term: window.__fakeTerminated }));
  chk('tiempo agotado a los 60 s: worker terminado y cobertura PARCIAL, sin repetir todo', r.res.cov === 'partial' && r.res.why === 'timeout' && !r.res.end && r.st.timeouts === 1 && r.term === 1, r); await ctx.close(); }
// 5) cancelación (como «borrar sesión») también de lo que espera en cola; nada se calcula tras cancelar
{ const { ctx, p } = await fresh(); await p.evaluate(mk);
  const r = await p.evaluate(async () => { window.__fakeWorker('silent'); const ps = [1,2,3].map(i => extractStringsAsync(window.__mk(1024*1024, 'C' + i), 6));
    await new Promise(r => setTimeout(r, 50));
    const mid = { started: VigiaCore.workers.stats().started, queued: VigiaCore.workers.stats().queued, pending: _vigiaWorkerCancels.size, inProgress: vigiaAnalysisInProgress() };
    [..._vigiaWorkerCancels].forEach(c => c()); const res = await Promise.all(ps);
    return { mid, cov: res.map(a => a.vigiaCoverage), len: res.map(a => a.length), after: { pending: _vigiaWorkerCancels.size, active: _vigiaWorkerActive, bytes: _vigiaWorkerInflightBytes, st: VigiaCore.workers.stats() } }; });
  chk('concurrencia máx. 2: el tercero espera en cola', r.mid.started === 2 && r.mid.queued === 1 && r.mid.pending === 3 && r.mid.inProgress === true, r.mid);
  chk('cancelar sesión: los 3 acaban «cancelled», vacíos, sin recursos retenidos', r.cov.every(c => c === 'cancelled') && r.len.every(n => n === 0) && r.after.pending === 0 && r.after.active === 0 && r.after.bytes === 0 && r.after.st.cancelled === 3, r.after); await ctx.close(); }
// 6) memoria acumulada: dos tareas de 33 MB no corren a la vez aunque haya hueco de concurrencia
{ const { ctx, p } = await fresh(); await p.evaluate(mk);
  const r = await p.evaluate(async () => { window.__fakeWorker('silent'); const ps = [1,2].map(i => extractStringsAsync(window.__mk(33*1024*1024, 'M' + i), 6));
    await new Promise(r => setTimeout(r, 300));
    const mid = { started: VigiaCore.workers.stats().started, active: _vigiaWorkerActive, bytes: _vigiaWorkerInflightBytes };
    [..._vigiaWorkerCancels].forEach(c => c()); await Promise.all(ps); return mid; });
  chk('tope de memoria acumulada (64 MB): la segunda tarea de 33 MB espera', r.started === 1 && r.active === 1 && r.bytes === 33*1024*1024, r); await ctx.close(); }
await b.close(); srv.close();
console.log(fail ? `${fail} FALLOS` : 'TODO OK'); process.exit(fail ? 1 : 0);
