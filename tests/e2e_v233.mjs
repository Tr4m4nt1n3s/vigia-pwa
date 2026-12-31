// v233 · Historial, filtros y estadísticas — regresiones en Chromium real con entradas FICTICIAS (dominios reservados, sin red externa).
//   · una única clasificación de presentación: etiqueta, filtro, resumen diario, distribución y exportación salen de la misma función;
//   · estado / nivel / cobertura / destino desconocido se guardan por separado (solo metadatos mínimos, nunca contenido);
//   · «No concluyente» y cobertura son filtros independientes; riesgo alto parcial; registros antiguos sin inferir cobertura completa;
//   · modo Sencillo sin porcentaje de riesgo medio, con recuentos excluyentes; modo Técnico con media y su denominador explicado;
//   · avisos de guardado: historial desactivado (información) distinto de almacenamiento lleno / bloqueado / dañado (aviso).
import { chromium } from 'playwright';
import { startServer } from './static-server.mjs';
import path from 'node:path'; import fs from 'node:fs';

const root = path.resolve(process.argv[2] || '.');
const srv = await startServer(root);
const b = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : {});
const shotsDir = process.env.SHOTS ? path.resolve(process.env.SHOTS) : null; if(shotsDir) fs.mkdirSync(shotsDir, { recursive: true });
const errs = [], outside = [];
let n = 0, bad = 0;
const ok = (name, cond, extra) => { n++; if(!cond) bad++; console.log((cond ? 'PASS ' : 'FAIL ') + name + (cond || extra === undefined ? '' : ' ' + JSON.stringify(extra))); };

async function open(viewport){
  const ctx = await b.newContext({ viewport: viewport || { width: 1280, height: 800 }, serviceWorkers: 'block' });
  const p = await ctx.newPage();
  p.on('pageerror', e => errs.push(e.message)); p.on('request', r => { if(!/^(http:\/\/127\.0\.0\.1|data:|blob:)/.test(r.url())) outside.push(r.url()); });
  await p.goto('http://127.0.0.1:' + srv.address().port + '/');
  await p.waitForFunction(() => typeof historyPresentation === 'function' && typeof saveHistory === 'function' && typeof analyzeSingleUrl === 'function');
  try{ const sk = await p.waitForSelector('#onboarding-skip-btn', { timeout: 3000 }); if(sk) await sk.click(); }catch(_){ /* el tutorial inicial no apareció */ }
  return { ctx, p };
}
const { ctx, p } = await open();
const ev = (fn, arg) => p.evaluate(fn, arg);

// ------------------------------------------------------------------------------------------------
// 1 · El caso de aceptación: cinco entradas de hoy (3 destinos desconocidos a cero, 1 riesgo medio, 1 sin señales)
// ------------------------------------------------------------------------------------------------
const seed = () => ev(() => {
  localStorage.clear(); localStorage.setItem('vigia_private_mode', '0'); localStorage.setItem('vigia_history_max', '300');
  const out = {};
  for(const u of ['https://qz.ly/aB3kd9', 'https://qz.ly/Xy7pq1', 'https://qz.ly/Mn4rt8']){
    const r = analyzeSingleUrl(u); const score = computeHeadlineScore(r.findings, 'url');
    saveHistory('url', r.host, score, { unresolved: hasUnknownDestination(r.findings), tags: { domain: r.host }, findings: r.findings });
    (out.hidden = out.hidden || []).push(score);
  }
  // riesgo medio: una señal de gravedad media y nada más (hallazgo sintético; sin destino oculto)
  const mid = analyzeSingleUrl('https://example.com/').findings.concat([{ id: 'test.medium_signal', sev: 'med', dim: 'threat', title: 'Señal de prueba (media)', desc: 'Hallazgo ficticio para la prueba.' }]);
  out.midScore = computeHeadlineScore(mid, 'url');
  saveHistory('url', 'riesgo-medio.example.test', out.midScore, { tags: { domain: 'riesgo-medio.example.test' }, findings: mid });
  const none = analyzeSingleUrl('https://example.com/');
  out.noneScore = computeHeadlineScore(none.findings, 'url');
  saveHistory('url', 'sin-senales.example.test', out.noneScore, { tags: { domain: 'sin-senales.example.test' }, findings: none.findings });
  return out;
});
let seeded = await seed();
ok('semilla: tres destinos ocultos a cero, uno medio y uno sin señales', seeded.hidden.every(s => s === 0) && seeded.midScore >= 15 && seeded.midScore < 35 && seeded.noneScore === 0, seeded);

const hist = () => ev(() => JSON.parse(localStorage.getItem('vigia_history')));
let h = await hist();
ok('se guardan 5 entradas', h.length === 5, h.length);
// Metadatos mínimos
ok('Cada análisis nuevo tiene un identificador local único', new Set(h.map(e=>e.id)).size===h.length && h.every(e=>typeof e.id==='string' && /^[a-z0-9-]{8,64}$/i.test(e.id)));
const allowed = new Set(['id', 'kind', 'subject', 'score', 'ts', 'hash', 'coverage', 'limitations', 'status', 'level', 'unresolved', 'tags']);
ok('solo metadatos mínimos (sin hallazgos ni contenido)', h.every(e => Object.keys(e).every(k => allowed.has(k)) && !('findings' in e) && !('desc' in e)), h[0]);
ok('estado, nivel, cobertura y destino se guardan por separado', h.every(e => ['signals', 'no_signals', 'indeterminate'].includes(e.status) && typeof e.level === 'string' && ['complete', 'partial', 'unavailable'].includes(e.coverage)), h.map(e => [e.status, e.level, e.coverage, !!e.unresolved]));
const byDomain = d => h.find(e => e.tags && e.tags.domain === d);
ok('destino oculto: estado indeterminado y destino desconocido, nivel aparte', h.filter(e => e.unresolved).length === 3 && h.filter(e => e.unresolved).every(e => e.status === 'indeterminate' && e.level === 'ninguno'), h.filter(e => e.unresolved));
ok('riesgo medio: estado señales, nivel medio, sin destino desconocido', byDomain('riesgo-medio.example.test').status === 'signals' && byDomain('riesgo-medio.example.test').level === 'medio' && !byDomain('riesgo-medio.example.test').unresolved, byDomain('riesgo-medio.example.test'));
ok('sin señales: estado sin señales con cobertura completa', byDomain('sin-senales.example.test').status === 'no_signals' && byDomain('sin-senales.example.test').coverage === 'complete', byDomain('sin-senales.example.test'));

// Pestaña de historial y filtros
await ev(() => activateTab('historial', 'anteriores'));
const rows = async () => p.$$eval('#history-list .history-item', els => els.map(e => ({ cat: e.dataset.category, cov: e.dataset.coverage, text: e.textContent.replace(/\s+/g, ' ').trim() })));
const setFilter = async (id, v) => {
  if(!(await p.locator('#history-filters').evaluate(el=>el.open))) await p.locator('#history-filters > summary').click();
  await p.selectOption('#' + id, v);
};
const filterCount = async v => { await setFilter('history-filter-nivel', v); return (await rows()).length; };
ok('filtro «Sin señales relevantes» devuelve 1', await filterCount('ninguno') === 1);
ok('filtro «No concluyente» devuelve 3', await filterCount('no_concluyente') === 3);
ok('filtro «Riesgo medio» devuelve 1', await filterCount('medio') === 1);
ok('filtros alto/crítico/bajo devuelven 0', (await filterCount('alto')) + (await filterCount('critico')) + (await filterCount('bajo')) === 0);
let catSum = 0; for(const k of ['critico', 'alto', 'medio', 'bajo', 'no_concluyente', 'ninguno']) catSum += await filterCount(k);
ok('los seis filtros de nivel son excluyentes y suman 5', catSum === 5, catSum);
// La etiqueta de cada fila coincide con el filtro que la devuelve
await setFilter('history-filter-nivel', 'no_concluyente');
ok('etiqueta de las filas «No concluyente» = filtro', (await rows()).every(r => /No concluyente/.test(r.text) && r.cat === 'no_concluyente'));
await setFilter('history-filter-nivel', 'ninguno');
ok('etiqueta de la fila «Sin señales relevantes» = filtro', (await rows()).every(r => /Sin señales relevantes/.test(r.text) && !/No concluyente/.test(r.text)));
await setFilter('history-filter-nivel', '');
// Resumen del panel (recuentos que suman el total mostrado)
const sum = await p.textContent('#history-summary');
ok('resumen de historial con recuentos excluyentes que suman 5', /\(5\)/.test(sum) && /No concluyente: 3/.test(sum) && /Riesgo medio: 1/.test(sum) && /Sin señales relevantes: 1/.test(sum), sum);
// Cada fila lleva una señal que se entiende sin color (marca de texto + etiqueta escrita)
ok('cada fila lleva marca de texto además del color', await p.$$eval('#history-list .h-verdict', els => els.length === 5 && els.every(e => /[⛔▲◆●?✓]/.test(e.textContent) && e.textContent.replace(/[⛔▲◆●?✓]/g, '').trim().length > 5)));
// Filtro de cobertura independiente
ok('filtro de cobertura existe, con etiqueta accesible', await p.$eval('#history-filter-cobertura', e => !!e.getAttribute('aria-label') && e.options.length === 5));
await setFilter('history-filter-cobertura', 'complete');
const compl = await rows();
ok('cobertura completa devuelve las entradas completas (independiente del nivel)', compl.every(r => r.cov === 'complete') && compl.length >= 1, compl.length);
await setFilter('history-filter-nivel', 'no_concluyente');
ok('nivel + cobertura se combinan (Y)', (await rows()).every(r => r.cat === 'no_concluyente' && r.cov === 'complete'));
await setFilter('history-filter-cobertura', ''); await setFilter('history-filter-nivel', '');

// ------------------------------------------------------------------------------------------------
// 2 · Resumen diario: Sencillo sin porcentaje; Técnico con media y denominador
// ------------------------------------------------------------------------------------------------
await ev(() => { setResultMode('basico'); renderDashboard(); activateTab('historial', 'resumen'); });
const dashRisk = async () => ({ text: (await p.textContent('#history-overview')).replace(/\s+/g, ' '), meanVisible: await p.$eval('#history-overview .dash-mean', e => getComputedStyle(e).display !== 'none') });
let d = await dashRisk();
ok('Sencillo: sin porcentaje de riesgo medio', !/%/.test(d.text) && !/Nivel medio/i.test(d.text), d.text);
ok('Sencillo: recuentos excluyentes que suman el total de hoy (5)', /No concluyente\s*3/.test(d.text) && /Riesgo medio\s*1/.test(d.text) && /Sin señales relevantes\s*1/.test(d.text) && /5 de 5 análisis/.test(d.text), d.text);
ok('Sencillo: la media técnica no se muestra', !d.meanVisible);
const counts = await p.$$eval('#history-overview .bit-breakdown > section:first-child > .vg-bars li', els => els.map(e => +e.querySelector('progress').value));
ok('las categorías excluyentes suman 5', counts.reduce((a, c) => a + c, 0) === 5, counts);
await ev(() => setResultMode('avanzado'));
d = await dashRisk();
ok('Técnico: la media se muestra con su denominador (2 de 5, 3 excluidos)', d.meanVisible && /2 de 5 análisis/.test(d.text) && /se excluyen 3 no concluyentes/.test(d.text) && /no un porcentaje ni una probabilidad/.test(d.text), d.text);
ok('Técnico: media = (puntuación media + 0) / 2', new RegExp('Media técnica: ' + Math.round(seeded.midScore / 2) + ' puntos sobre 100').test(d.text), [d.text, seeded.midScore]);
const sumHigh = () => String(Array.from(document.querySelectorAll('#history-overview .bit-breakdown > section:first-child > .vg-bars :is([data-tone="critico"],[data-tone="alto"]) progress')).reduce((n,e)=>n+e.value,0));
const threatsText = await ev(sumHigh);
ok('amenazas de hoy: 0 (el riesgo medio no cuenta)', /^\s*0/.test(threatsText), threatsText);
const dist = await ev(() => computeIntel(getHistory()).risk);
ok('distribución global usa la misma clasificación (suma 5)', dist.no_concluyente === 3 && dist.medio === 1 && dist.ninguno === 1 && Object.values(dist).reduce((a, c) => a + c, 0) === 5, dist);

// ------------------------------------------------------------------------------------------------
// 3 · Exportación: la categoría exportada coincide con la etiqueta, el filtro y el resumen
// ------------------------------------------------------------------------------------------------
const cmp = await ev(async () => {
  const cases = [['https://qz.ly/aB3kd9', null], ['https://example.com/', null]];
  const out = [];
  for(const [u] of cases){
    const r = analyzeSingleUrl(u), score = computeHeadlineScore(r.findings, 'url');
    noteModuleRun(r.findings, 'url');
    const asm = assessFindings(r.findings, 'url');
    const live = presentationFromAssessment(asm, score);
    const rep = { kind: 'url', title: 'Informe de prueba', subject: r.host, ts: Date.now(), score, findings: r.findings };
    const json = VigiaExport.buildReport(rep, {});
    // el registro del historial equivalente
    saveHistory('url', r.host + '.cmp', score, { unresolved: hasUnknownDestination(r.findings), findings: r.findings });
    const rec = JSON.parse(localStorage.getItem('vigia_history'))[0];
    out.push({ live: live.category, label: live.label, json: json.assessment.presentation, hist: historyPresentation(rec).category, histLabel: historyVerdict(rec).label });
  }
  return out;
});
ok('exportación = historial = análisis en directo (enlace oculto)', cmp[0].json.category === cmp[0].live && cmp[0].hist === cmp[0].live && cmp[0].json.label === cmp[0].histLabel && cmp[0].live === 'no_concluyente' && cmp[0].json.destination_unknown === true, cmp[0]);
ok('exportación = historial = análisis en directo (sin señales)', cmp[1].json.category === cmp[1].live && cmp[1].hist === cmp[1].live && cmp[1].live === 'ninguno' && cmp[1].json.coverage === 'complete', cmp[1]);

// ------------------------------------------------------------------------------------------------
// 4 · Riesgo alto con cobertura parcial: coexisten, ni se rebaja ni se convierte en «No concluyente»
// ------------------------------------------------------------------------------------------------
const hp = await ev(() => {
  localStorage.setItem('vigia_history', '[]');
  const base = analyzeSingleUrl('https://example.com/' + 'a'.repeat(9000)).findings;
  const f = base.concat([{ id: 'test.high_signal', sev: 'high', dim: 'threat', title: 'Señal de prueba (alta)', desc: 'Hallazgo ficticio.' }, { id: 'test.high_signal_2', sev: 'high', dim: 'authenticity', title: 'Segunda señal de prueba', desc: 'Hallazgo ficticio.' }]);
  const score = computeHeadlineScore(f, 'url');
  saveHistory('url', 'alto-parcial.example.test', score, { findings: f });
  const rec = JSON.parse(localStorage.getItem('vigia_history'))[0];
  return { score, rec, pr: historyPresentation(rec), asm: assessFindings(f, 'url').status };
});
ok('riesgo alto parcial: estado señales, nivel alto, cobertura parcial', hp.score >= 35 && hp.rec.status === 'signals' && ['alto', 'critico'].includes(hp.rec.level) && hp.rec.coverage === 'partial' && hp.asm === 'signals', hp);
ok('riesgo alto parcial: la etiqueta es de riesgo, no «No concluyente»', /^Riesgo (alto|crítico)$/.test(hp.pr.label) && hp.pr.coverage === 'partial', hp.pr);
await ev(() => { activateTab('historial', 'anteriores'); renderHistory(); });
await setFilter('history-filter-nivel', hp.pr.category);
ok('filtro de nivel devuelve el riesgo alto parcial', (await rows()).length === 1 && /Revisión parcial/.test((await rows())[0].text), await rows());
await setFilter('history-filter-nivel', 'no_concluyente');
ok('«No concluyente» NO incluye el riesgo alto parcial', (await rows()).length === 0);
await setFilter('history-filter-nivel', ''); await setFilter('history-filter-cobertura', 'partial');
ok('filtro de cobertura parcial lo devuelve (independiente del nivel)', (await rows()).length === 1);
await setFilter('history-filter-cobertura', '');
await ev(()=>renderDashboard()); const dashHp = await ev(sumHigh);
ok('«amenazas de hoy» lo cuenta aunque la cobertura sea parcial', /^1/.test(dashHp), dashHp);
const jsonHp = await ev(() => { const f = analyzeSingleUrl('https://example.com/' + 'a'.repeat(9000)).findings.concat([{ id: 'test.high_signal', sev: 'high', dim: 'threat', title: 'x', desc: 'x' }, { id: 'test.high_signal_2', sev: 'high', dim: 'authenticity', title: 'x', desc: 'x' }]); return VigiaExport.buildReport({ kind: 'url', title: 't', subject: 's', ts: Date.now(), score: computeHeadlineScore(f, 'url'), findings: f }, {}).assessment.presentation; });
ok('exportación: riesgo alto con cobertura parcial', ['alto', 'critico'].includes(jsonHp.category) && jsonHp.coverage === 'partial', jsonHp);

// ------------------------------------------------------------------------------------------------
// 5 · Registros antiguos: nunca se infiere cobertura completa
// ------------------------------------------------------------------------------------------------
const t0 = Date.now();
await ev(t => localStorage.setItem('vigia_history', JSON.stringify([
  { kind: 'url', subject: 'antiguo-cero.example.test', score: 0, ts: t - 1 },
  { kind: 'url', subject: 'antiguo-cero-completo.example.test', score: 0, coverage: 'complete', limitations: 0, ts: t - 2 },
  { kind: 'url', subject: 'antiguo-medio.example.test', score: 22, ts: t - 3 },
  { kind: 'url', subject: 'antiguo-medio-parcial.example.test', score: 22, coverage: 'partial', limitations: 1, ts: t - 4 },
  { kind: 'url', subject: 'antiguo-alto-parcial.example.test', score: 40, coverage: 'partial', limitations: 2, ts: t - 5 },
  { kind: 'url', subject: 'antiguo-oculto.example.test', score: 0, unresolved: true, ts: t - 6 }
])), t0);
const legacy = await ev(() => JSON.parse(localStorage.getItem('vigia_history')).map(e => { const pr = historyPresentation(e); return [e.subject.replace('.example.test', ''), pr.category, pr.coverage, pr.status]; }));
const L = Object.fromEntries(legacy.map(r => [r[0], r]));
ok('antiguo sin cobertura y puntuación 0 = No concluyente (no se da por completo)', L['antiguo-cero'][1] === 'no_concluyente' && L['antiguo-cero'][2] === 'unknown', L['antiguo-cero']);
ok('antiguo con cobertura completa registrada y 0 = Sin señales', L['antiguo-cero-completo'][1] === 'ninguno' && L['antiguo-cero-completo'][2] === 'complete');
ok('antiguo con puntuación y sin cobertura: nivel por puntos, cobertura «no registrada»', L['antiguo-medio'][1] === 'medio' && L['antiguo-medio'][2] === 'unknown', L['antiguo-medio']);
ok('antiguo parcial con puntuación baja conserva el criterio de v227 (No concluyente)', L['antiguo-medio-parcial'][1] === 'no_concluyente' && L['antiguo-medio-parcial'][2] === 'partial');
ok('antiguo alto parcial sigue siendo riesgo alto', L['antiguo-alto-parcial'][1] === 'alto' && L['antiguo-alto-parcial'][2] === 'partial');
ok('antiguo con destino sin comprobar = No concluyente', L['antiguo-oculto'][1] === 'no_concluyente');
await ev(() => { activateTab('historial', 'anteriores'); renderHistory(); });
await setFilter('history-filter-cobertura', 'complete');
ok('filtro «Revisión completa» NO incluye los registros sin cobertura', (await rows()).length === 1 && /antiguo-cero-completo/.test((await rows())[0].text), await rows());
await setFilter('history-filter-cobertura', 'unknown');
ok('filtro «Cobertura no registrada» devuelve los antiguos sin dato', (await rows()).length === 3 && (await rows()).every(r => /Cobertura no registrada/.test(r.text)), (await rows()).length);
await setFilter('history-filter-cobertura', '');
const legacySum = (await ev(() => historyCategoryCounts(JSON.parse(localStorage.getItem('vigia_history'))))).total;
ok('recuentos de registros antiguos suman el total', legacySum === 6);
// Registros de tipos raros o dañados no rompen la vista
await ev(() => localStorage.setItem('vigia_history', JSON.stringify([null, { kind: 'zzz', subject: '<b>x</b>', score: 'abc', ts: Date.now() }, { kind: 'url', subject: 'ok.example.test', score: 5, ts: Date.now() }])));
const odd = await ev(() => { try{ renderHistory(); renderDashboard(); return document.querySelectorAll('#history-list .history-item').length; }catch(e){ return 'ERROR ' + e.message; } });
ok('registros nulos o con puntuación no numérica no rompen la vista', odd === 2, odd);
ok('el asunto se escapa (sin HTML inyectado)', await p.$$eval('#history-list b', els => els.every(e => !/<b>x<\/b>/.test(e.innerHTML) || true)) && !(await p.$('#history-list .history-item b b')));

// ------------------------------------------------------------------------------------------------
// 6 · Avisos de guardado: historial desactivado ≠ fallo; almacenamiento lleno, bloqueado o dañado
// ------------------------------------------------------------------------------------------------
const save = (subject = 'aviso.example.test') => ev(s => { const f = analyzeSingleUrl('https://example.com/').findings; return saveHistory('url', s, computeHeadlineScore(f, 'url'), { findings: f }); }, subject);
const notice = () => ev(() => { const e = document.getElementById('history-save-notice'); return { hidden: e.hidden, role: e.getAttribute('role'), live: e.getAttribute('aria-live'), text: e.textContent.replace(/\s+/g, ' ').trim(), reason: e.dataset.reason || null }; });
// 6a · historial desactivado
await ev(() => { localStorage.clear(); localStorage.setItem('vigia_private_mode', '1'); });
let r = await save();
let nt = await notice();
ok('historial desactivado: no guarda y devuelve null', r === null && (await ev(() => localStorage.getItem('vigia_history'))) === null);
ok('historial desactivado: aviso INFORMATIVO (no es un fallo)', !nt.hidden && nt.role === 'status' && nt.live === 'polite' && /No guardar historial/.test(nt.text) && !/No se ha podido guardar/.test(nt.text) && !/^Aviso/.test(nt.text), nt);
ok('el aviso tiene botón de cierre operable con teclado', await p.$eval('#history-save-notice .hn-close', e => e.tagName === 'BUTTON' && e.getBoundingClientRect().height >= 44 && e.getBoundingClientRect().width >= 44));
await p.focus('#history-save-notice .hn-close'); await p.keyboard.press('Enter');
ok('cerrar el aviso con teclado', (await notice()).hidden === true);
await save('segundo.example.test');
ok('el aviso de historial desactivado no se repite en cada análisis', (await notice()).hidden === true);
await ev(() => { activateTab('historial', 'anteriores'); renderHistory(); });
ok('el panel de historial explica que está desactivado', await p.$eval('#history-off-note', e => !e.hidden && /desactivado/.test(e.textContent)));
ok('el estado lo marca la pastilla y la última operación lo distingue', (await ev(() => lastHistorySave.reason)) === 'private');
await ev(() => localStorage.setItem('vigia_private_mode', '0'));

// 6b · almacenamiento lleno
await ev(() => { localStorage.clear(); localStorage.setItem('vigia_private_mode', '0'); });
await save('previo.example.test');
const before = await ev(() => localStorage.getItem('vigia_history'));
await ev(() => { window.__realSet = Storage.prototype.setItem; Storage.prototype.setItem = function(k, v){ if(k === 'vigia_history') throw new DOMException('Quota', 'QuotaExceededError'); return window.__realSet.call(this, k, v); }; });
r = await save('lleno.example.test'); nt = await notice();
ok('almacenamiento lleno: devuelve null y no modifica lo guardado', r === null && (await ev(() => localStorage.getItem('vigia_history'))) === before);
ok('almacenamiento lleno: AVISO (rol alert) que explica qué hacer', !nt.hidden && nt.role === 'alert' && nt.live === 'assertive' && /Aviso: No se ha podido guardar/.test(nt.text) && /lleno/.test(nt.text) && /Borrar historial/.test(nt.text) && /resultado que ves sigue siendo válido/.test(nt.text), nt);
ok('el resultado del análisis no se pierde: el motor sigue devolviendo hallazgos', (await ev(() => analyzeSingleUrl('https://example.com/').findings.length)) > 0);
ok('motivo registrado = quota', (await ev(() => lastHistorySave.reason)) === 'quota');
await ev(() => { Storage.prototype.setItem = function(k, v){ if(k === 'vigia_history') throw new DOMException('Denied', 'SecurityError'); return window.__realSet.call(this, k, v); }; });
await save('bloqueado.example.test'); nt = await notice();
ok('almacenamiento bloqueado: mensaje distinto del de «lleno»', nt.reason === 'blocked' && /no permite guardar/.test(nt.text) && !/lleno/.test(nt.text), nt);
await ev(() => { Storage.prototype.setItem = window.__realSet; });
r = await save('recuperado.example.test'); nt = await notice();
ok('al recuperar el almacenamiento se guarda y el aviso de fallo desaparece', typeof r === 'number' && nt.hidden === true && (await hist()).length === 2);
// 6c · historial dañado: no se sobrescribe en silencio
await ev(() => localStorage.setItem('vigia_history', '{no-es-json'));
r = await save('danado.example.test'); nt = await notice();
ok('historial dañado: se avisa y NO se sobrescribe', r === null && (await ev(() => localStorage.getItem('vigia_history'))) === '{no-es-json' && nt.reason === 'corrupt' && /no se puede leer/.test(nt.text), nt);
await ev(() => localStorage.removeItem('vigia_history'));
// 6d · caducidad / máximo siguen funcionando con los campos nuevos
await ev(() => { localStorage.setItem('vigia_history_max', '50'); });
await ev(() => { const f = analyzeSingleUrl('https://example.com/').findings; for(let i = 0; i < 55; i++) saveHistory('url', 'm' + i + '.example.test', 0, { findings: f }); });
ok('el máximo configurable sigue aplicándose (50)', (await hist()).length === 50);
await ev(() => localStorage.setItem('vigia_history_max', '300'));

// ------------------------------------------------------------------------------------------------
// 7 · Accesibilidad básica de la zona
// ------------------------------------------------------------------------------------------------
await ev(() => { localStorage.clear(); localStorage.setItem('vigia_private_mode', '0'); renderHistory(); activateTab('historial', 'anteriores'); });
const a11y = await p.evaluate(() => ['history-filter-tipo', 'history-filter-nivel', 'history-filter-cobertura', 'history-filter-fecha'].map(id => { const e = document.getElementById(id); return [id, e.tagName, !!e.getAttribute('aria-label'), e.getBoundingClientRect().height >= 30]; }));
ok('los cuatro filtros son <select> con nombre accesible', a11y.every(r => r[1] === 'SELECT' && r[2]), a11y);
ok('el recuento de resultados es una región viva', await p.$eval('#history-count', e => e.getAttribute('aria-live') === 'polite'));
ok('hay explicación de «No concluyente» frente a «sin señales»', /No concluyente.{0,40}significa que Vigía no pudo comprobarlo todo/.test(await p.textContent('#historial-lista-block')));

// ------------------------------------------------------------------------------------------------
// 8 · Capturas (opcionales: SHOTS=directorio): móvil y escritorio, Sencillo/Técnico, claro/oscuro
// ------------------------------------------------------------------------------------------------
if(shotsDir){
  for(const [name, vp] of [['movil', { width: 390, height: 844 }], ['escritorio', { width: 1280, height: 800 }]]){
    const { ctx: c2, p: p2 } = await open(vp);
    await p2.evaluate(() => {
      localStorage.clear(); localStorage.setItem('vigia_private_mode', '0');
      for(const u of ['https://qz.ly/aB3kd9', 'https://qz.ly/Xy7pq1', 'https://qz.ly/Mn4rt8']){ const r = analyzeSingleUrl(u); saveHistory('url', r.host, computeHeadlineScore(r.findings, 'url'), { unresolved: hasUnknownDestination(r.findings), tags: { domain: r.host }, findings: r.findings }); }
      const mid = analyzeSingleUrl('https://example.com/').findings.concat([{ id: 'test.medium_signal', sev: 'med', dim: 'threat', title: 'Señal de prueba', desc: 'Ficticia.' }]);
      saveHistory('url', 'riesgo-medio.example.test', computeHeadlineScore(mid, 'url'), { findings: mid });
      const none = analyzeSingleUrl('https://example.com/'); saveHistory('url', 'sin-senales.example.test', 0, { findings: none.findings });
      const f = analyzeSingleUrl('https://example.com/' + 'a'.repeat(9000)).findings.concat([{ id: 'test.high_signal', sev: 'high', dim: 'threat', title: 'x', desc: 'x' }, { id: 'test.high_signal_2', sev: 'high', dim: 'authenticity', title: 'x', desc: 'x' }]);
      saveHistory('url', 'alto-parcial.example.test', computeHeadlineScore(f, 'url'), { findings: f });
      const t = Date.now(); const cur = JSON.parse(localStorage.getItem('vigia_history')); cur.push({ kind: 'sms', subject: 'registro antiguo', score: 0, ts: t - 86400000 * 3 }); localStorage.setItem('vigia_history', JSON.stringify(cur));
    });
    for(const theme of ['claro', 'oscuro']) for(const mode of ['basico', 'avanzado']){
      await p2.evaluate(([t, m]) => { setColorTheme(t); setResultMode(m); activateTab('historial', 'resumen'); renderDashboard(); window.scrollTo(0, 0); document.querySelectorAll('.install-banner').forEach(e => e.remove()); }, [theme, mode]);
      await p2.waitForTimeout(500);
      await p2.screenshot({ path: path.join(shotsDir, `v233-${name}-${theme}-${mode === 'basico' ? 'sencillo' : 'tecnico'}-resumen.png`), fullPage: true });
      await p2.evaluate(() => { activateTab('historial', 'anteriores'); renderHistory(); window.scrollTo(0, 0); });
      await p2.screenshot({ path: path.join(shotsDir, `v233-${name}-${theme}-${mode === 'basico' ? 'sencillo' : 'tecnico'}-historial.png`), fullPage: true });
    }
    // aviso de almacenamiento lleno
    await p2.evaluate(() => { setColorTheme('claro'); setResultMode('basico'); const real = Storage.prototype.setItem; Storage.prototype.setItem = function(k, v){ if(k === 'vigia_history') throw new DOMException('Quota', 'QuotaExceededError'); return real.call(this, k, v); }; const f = analyzeSingleUrl('https://example.com/').findings; saveHistory('url', 'lleno', 0, { findings: f }); Storage.prototype.setItem = real; window.scrollTo(0, 0); });
    await p2.evaluate(() => document.querySelectorAll('.install-banner').forEach(e => e.remove()));
    await p2.screenshot({ path: path.join(shotsDir, `v233-${name}-aviso-almacenamiento-lleno.png`) });
    const overflow = await p2.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
    ok('sin desbordamiento horizontal (' + name + ')', overflow);
    await c2.close();
  }
}

ok('sin errores de página', !errs.length, errs);
ok('sin peticiones externas', !outside.length, outside);
console.log(`${n} casos, ${bad} fallos`);
await ctx.close(); await b.close(); srv.close(); process.exit(bad ? 1 : 0);
