// v234 · Concurrencia, cancelación y progreso — regresiones en Chromium real con PROMESAS CONTROLADAS y entradas FICTICIAS (sin red externa).
//   · cada ejecución lleva un identificador por ámbito de resultados compartido (#archivos-results, #email-results, #apps-results, …);
//   · limpiar, sustituir el archivo, cancelar, cambiar de submodo o salir del módulo la invalidan; nada reaparece después (éxito, error ni bloqueo por tamaño);
//   · A y luego B en el mismo panel, B termina antes que A: solo B cambia la vista (resultado, historial, informe);
//   · doble clic no lanza dos análisis y Cancelar nunca queda bloqueado; cámara y worker de OCR se liberan; tras cancelar se puede ejecutar de nuevo;
//   · consultas por tarjeta (IP, etc.) mueren con los resultados que las lanzaron; etapa, error y cancelación se comunican en regiones de estado.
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

// PNG mínimo válido (1×1) y PNG con dimensiones declaradas enormes (la cabecera basta para el bloqueo por tamaño, sin decodificar nada)
const PNG_1x1 = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', 'base64');
const bigPng = () => { const h = Buffer.alloc(8 + 25); Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(h, 0); h.writeUInt32BE(13, 8); h.write('IHDR', 12); h.writeUInt32BE(60000, 16); h.writeUInt32BE(60000, 20); h[24] = 8; h[25] = 6; return h; };

async function open(viewport){
  const ctx = await b.newContext({ viewport: viewport || { width: 1280, height: 800 }, serviceWorkers: 'block' });
  const p = await ctx.newPage();
  p.on('pageerror', e => errs.push(e.message)); p.on('request', r => { if(!/^(http:\/\/127\.0\.0\.1|data:|blob:)/.test(r.url())) outside.push(r.url()); });
  await p.goto('http://127.0.0.1:' + srv.address().port + '/');
  await p.waitForFunction(() => typeof VigiaRuns === 'object' && typeof analyzeImageFile === 'function' && typeof saveHistory === 'function');
  try{ const sk = await p.waitForSelector('#onboarding-skip-btn', { timeout: 3000 }); if(sk) await sk.click(); }catch(_){ /* el tutorial inicial no apareció */ }
  await p.evaluate(() => { localStorage.setItem('vigia_private_mode', '0'); localStorage.setItem('vigia_history_max', '300'); document.querySelectorAll('.install-banner').forEach(e => e.remove()); });
  return { ctx, p };
}
// Puertas controladas dentro de la página: window.__g[clave] = { pr, res, rej }; las funciones reales se envuelven para esperar su puerta.
const GATES = `
  window.__g = {}; window.__calls = {};
  window.__gate = k => { let res, rej; const pr = new Promise((a, c) => { res = a; rej = c; }); window.__g[k] = { pr, res, rej }; };   // sin devolver la promesa: page.evaluate la esperaría
  window.__wrap = (name, keyOf) => { const orig = window[name]; window['__orig_' + name] = orig; window[name] = async function(...a){ const k = keyOf(...a); window.__calls[name] = (window.__calls[name] || 0) + 1; const g = window.__g[k]; if(g) await g.pr; return orig.apply(this, a); }; };
  window.__wrap('analyzeImageFile', f => f.name);
  window.__wrap('analyzeDocumentFile', f => f.name);
  window.__wrap('computeFileHash', f => 'hash:' + f.name);
`;
const { ctx, p } = await open();
const ev = (fn, arg) => p.evaluate(fn, arg);
await ev(GATES);
const goImage = async () => { await ev(() => activateTab('archivos', 'image')); };
const setImg = (name, buf) => p.setInputFiles('#image-file', { name, mimeType: 'image/png', buffer: buf || PNG_1x1 });
const results = () => ev(() => document.getElementById('archivos-results').innerHTML);
const status = id => ev(i => document.getElementById(i).textContent, id);
const histLen = () => ev(() => getHistory().length);
const reports = () => ev(() => Object.keys(reportStore).length);
const settle = async (ms = 150) => { await p.waitForTimeout(ms); };
const reset = async () => { await ev(() => { document.getElementById('image-clear-btn').click(); document.getElementById('doc-clear-btn').click(); localStorage.removeItem('vigia_history'); Object.keys(reportStore).forEach(k => delete reportStore[k]); window.__g = {}; window.__calls = {}; }); await settle(50); };

// ------------------------------------------------------------------------------------------------
// 1 · A: empieza, se limpia y se resuelve con éxito / error / bloqueo por tamaño. Nada reaparece.
// ------------------------------------------------------------------------------------------------
await goImage();
for(const [label, how, buf] of [['éxito', 'res', PNG_1x1], ['error', 'rej', PNG_1x1], ['bloqueo por tamaño', 'res', bigPng()]]){
  await reset(); await goImage();
  await ev(() => window.__gate('a.png')); await setImg('a.png', buf);
  const h0 = await histLen(), r0 = await reports();
  await p.click('#image-analyze-btn'); await settle();
  ok(`[A ${label}] en curso: botón marcado (aria-disabled) y Cancelar disponible`, await ev(() => document.getElementById('image-analyze-btn').getAttribute('aria-disabled') === 'true' && !!document.querySelector('#archivos-image-block .vg-cancel-btn')));
  await p.click('#image-clear-btn'); await settle(50);
  ok(`[A ${label}] limpiar libera botón y Cancelar`, await ev(() => !document.getElementById('image-analyze-btn').hasAttribute('aria-disabled') && !document.querySelector('.vg-cancel-btn')));
  await ev(h => { if(h === 'res') window.__g['a.png'].res(); else window.__g['a.png'].rej(new Error('fallo ficticio de A')); }, how); await settle(400);
  const html = await results(); const st = await status('image-status');
  ok(`[A ${label}] el contenedor sigue vacío tras resolverse A`, html === '', html.slice(0, 120));
  ok(`[A ${label}] sin progreso ni estado residual`, st === '', st);
  ok(`[A ${label}] sin historial ni informe nuevos`, (await histLen()) === h0 && (await reports()) === r0);
  ok(`[A ${label}] ninguna ejecución sigue viva`, await ev(() => VigiaRuns.active().length === 0));
}

// ------------------------------------------------------------------------------------------------
// 2 · A y después B en el mismo panel (se sustituye el archivo); B termina antes que A: solo B cambia la vista.
// ------------------------------------------------------------------------------------------------
await reset(); await goImage();
await ev(() => { window.__gate('A.png'); window.__gate('B.png'); });
await setImg('A.png'); await p.click('#image-analyze-btn'); await settle();
await setImg('B.png'); await settle(50);   // sustituir el archivo invalida A
ok('[A→B] sustituir el archivo cancela A y libera el botón', await ev(() => !document.getElementById('image-analyze-btn').hasAttribute('aria-disabled')));
await p.click('#image-analyze-btn'); await settle();
await ev(() => window.__g['B.png'].res()); await settle(500);
const afterB = await results();
ok('[A→B] B termina primero y pinta su resultado', afterB.includes('B.png') && !afterB.includes('A.png'));
const hB = await histLen(), rB = await reports();
ok('[A→B] B guardó una sola entrada de historial y un informe', hB === 1 && rB === 1, { hB, rB });
await ev(() => window.__g['A.png'].res()); await settle(500);
ok('[A→B] al terminar A tarde, la vista NO cambia', (await results()) === afterB);
ok('[A→B] A no añade historial ni informe', (await histLen()) === hB && (await reports()) === rB);
ok('[A→B] el estado sigue siendo el de B (sin texto de A)', !(await status('image-status')).includes('A.png'));

// ------------------------------------------------------------------------------------------------
// 3 · Doble clic: una sola ejecución, Cancelar no se bloquea, el foco se conserva y el aviso llega a la región viva
// ------------------------------------------------------------------------------------------------
await reset(); await goImage();
await ev(() => window.__gate('D.png')); await setImg('D.png');
await p.focus('#image-analyze-btn'); await p.click('#image-analyze-btn'); await p.click('#image-analyze-btn', { force: true }); await settle();   // force: Playwright trata aria-disabled como «no habilitado»
ok('[doble clic] solo una llamada al motor', await ev(() => window.__calls.analyzeImageFile === 1), await ev(() => window.__calls));
ok('[doble clic] el foco sigue en el botón principal (no se usa disabled)', await ev(() => document.activeElement && document.activeElement.id === 'image-analyze-btn'));
ok('[doble clic] la región viva avisa de que ya hay un análisis en curso', (await ev(() => document.getElementById('vg-run-live').textContent)).includes('Ya hay un análisis en curso'));
ok('[doble clic] Cancelar visible, habilitado y con nombre accesible', await ev(() => { const c = document.querySelector('#archivos-image-block .vg-cancel-btn'); return !!c && !c.disabled && !c.hasAttribute('aria-disabled') && /Cancelar/.test(c.getAttribute('aria-label') || c.textContent); }));
ok('[doble clic] la ejecución cuenta como análisis en curso para las actualizaciones', await ev(() => VigiaRuns.busy() && vigiaAnalysisInProgress()));

// ------------------------------------------------------------------------------------------------
// 4 · Cancelar: mensaje accesible, sin guardar nada, y se puede volver a ejecutar; la respuesta tardía de la cancelada se descarta
// ------------------------------------------------------------------------------------------------
await p.click('#archivos-image-block .vg-cancel-btn'); await settle(100);
ok('[cancelar] el estado comunica la cancelación', (await status('image-status')).includes('Análisis cancelado'));
ok('[cancelar] el panel (región viva) lleva una nota de cancelación y ningún resultado', await ev(() => { const n = document.querySelector('#archivos-results .vg-run-note'); return !!n && document.getElementById('archivos-results').getAttribute('aria-live') === 'polite' && !document.querySelector('#archivos-results .card'); }));
ok('[cancelar] el foco vuelve al botón principal', await ev(() => document.activeElement && document.activeElement.id === 'image-analyze-btn'));
await ev(() => window.__g['D.png'].res()); await settle(400);
ok('[cancelar] la respuesta tardía no pinta nada', !(await results()).includes('D.png') && (await histLen()) === 0);
await ev(() => { window.__calls = {}; }); await p.click('#image-analyze-btn'); await settle(500);
ok('[nueva ejecución] tras cancelar, volver a analizar funciona y pinta el resultado', (await results()).includes('D.png') && (await histLen()) === 1);
ok('[nueva ejecución] el botón queda libre al terminar y no sobra ningún Cancelar', await ev(() => !document.getElementById('image-analyze-btn').hasAttribute('aria-disabled') && !document.querySelector('.vg-cancel-btn')));
ok('[nueva ejecución] el estado final es «listo»', (await status('image-status')) === 'listo');

// ------------------------------------------------------------------------------------------------
// 5 · Cambio de submodo y salida del módulo: se abandona el flujo
// ------------------------------------------------------------------------------------------------
await reset(); await goImage();
await ev(() => window.__gate('S.png')); await setImg('S.png'); await p.click('#image-analyze-btn'); await settle();
await p.selectOption('#hz-method-archivos', 'doc'); await settle(100);
ok('[submodo] cambiar de submodo cancela la ejecución de imágenes', await ev(() => VigiaRuns.active().length === 0));
await ev(() => window.__g['S.png'].res()); await settle(400);
ok('[submodo] el resultado tardío no aparece en el panel del otro submodo', (await results()) === '' && (await histLen()) === 0);
// B (documento) mientras A (imagen) estaba pendiente: B pinta, A tardío no
await reset(); await goImage();
await ev(() => { window.__gate('A2.png'); window.__gate('doc.txt'); });
await setImg('A2.png'); await p.click('#image-analyze-btn'); await settle();
await p.selectOption('#hz-method-archivos', 'doc'); await p.setInputFiles('#doc-file', { name: 'doc.txt', mimeType: 'text/plain', buffer: Buffer.from('Hola, documento ficticio.') });
await p.click('#doc-analyze-btn'); await settle();
await ev(() => window.__g['doc.txt'].res()); await settle(600);
const docHtml = await results();
ok('[A imagen → B documento] termina B antes: solo B cambia la vista', docHtml.includes('doc.txt') && !docHtml.includes('A2.png'));
await ev(() => window.__g['A2.png'].res()); await settle(500);
ok('[A imagen → B documento] A tardío no cambia la vista ni el historial', (await results()) === docHtml && (await histLen()) === 1);
// salir del módulo
await reset(); await goImage();
await ev(() => window.__gate('L.png')); await setImg('L.png'); await p.click('#image-analyze-btn'); await settle();
await ev(() => activateTab('historial', 'resumen')); await settle(50);
ok('[salir] cambiar de pestaña abandona la ejecución', await ev(() => VigiaRuns.active().length === 0));
await ev(() => window.__g['L.png'].res()); await settle(400);
ok('[salir] nada se guardó ni se pintó', (await histLen()) === 0 && (await results()) === '');
// borrar la sesión
await reset(); await goImage();
await ev(() => window.__gate('K.png')); await setImg('K.png'); await p.click('#image-analyze-btn'); await settle();
await ev(() => privClearSession()); await settle(50);
ok('[sesión] «Borrar datos» invalida la ejecución en curso', await ev(() => VigiaRuns.active().length === 0));
await ev(() => window.__g['K.png'].res()); await settle(400);
ok('[sesión] y su respuesta tardía no se guarda', (await histLen()) === 0);
await ev(() => privSessionUnblock && privSessionUnblock());

// ------------------------------------------------------------------------------------------------
// 6 · Cámara: Cancelar durante el permiso y con la cámara activa; cambio de submodo; las pistas se paran siempre
// ------------------------------------------------------------------------------------------------
const CAM = `
  window.__tracks = { made: 0, stopped: 0 };
  window.__camGate = null;
  const mk = () => { const c = document.createElement('canvas'); c.width = 64; c.height = 48; c.getContext('2d').fillRect(0, 0, 64, 48); const s = c.captureStream(5); s.getTracks().forEach(t => { window.__tracks.made++; const st = t.stop.bind(t); t.stop = () => { window.__tracks.stopped++; st(); }; }); return s; };
  navigator.mediaDevices.getUserMedia = async () => { if(window.__camGate) await window.__camGate.pr; return mk(); };
  window.qrCreateNativeDetector = async () => ({ detect: async () => [] });
`;
await reset(); await ev(() => activateTab('archivos', 'qr')); await ev(CAM);
// 6a · cancelar mientras se espera el permiso: la cámara que llegue después se suelta al instante
await ev(() => { let r; const pr = new Promise(a => { r = a; }); window.__camGate = { pr, res: r }; });
await p.click('#qr-live-btn'); await settle(100);
ok('[cámara] arrancando: botón marcado y Cancelar disponible', await ev(() => document.getElementById('qr-live-btn').getAttribute('aria-disabled') === 'true' && !!document.querySelector('#archivos-qr-block .vg-cancel-btn')));
await p.click('#archivos-qr-block .vg-cancel-btn'); await settle(100);
await ev(() => window.__camGate.res()); await settle(400);
const t6 = await ev(() => window.__tracks);
ok('[cámara] cancelar durante el permiso: la cámara tardía se libera (pistas paradas)', t6.made >= 1 && t6.stopped === t6.made, t6);
ok('[cámara] sin flujo vivo ni vídeo visible', await ev(() => qrLive === null && document.getElementById('qr-live-wrap').style.display === 'none'));
ok('[cámara] el estado comunica «Cámara detenida»', (await status('qr-status')).includes('Cámara detenida'));
// 6b · cámara activa y Cancelar / cambio de submodo / nueva ejecución
await ev(() => { window.__camGate = null; window.__tracks = { made: 0, stopped: 0 }; });
await p.click('#qr-live-btn'); await p.waitForFunction(() => document.getElementById('qr-live-wrap').style.display !== 'none', null, { timeout: 8000 });
ok('[cámara] activa: hay un flujo y una ejecución viva', await ev(() => qrLive !== null && VigiaRuns.active().some(r => r.key === 'qr-camera')));
await p.click('#qr-live-btn', { force: true }); await settle(100);
ok('[cámara] doble clic en «cámara»: sigue habiendo un único flujo', (await ev(() => window.__tracks.made)) === 1);
await p.selectOption('#hz-method-archivos', 'exe'); await settle(150);
const t6b = await ev(() => window.__tracks);
ok('[cámara] cambiar de submodo cierra la cámara y libera las pistas', t6b.stopped === t6b.made && await ev(() => qrLive === null), t6b);
await ev(() => activateTab('archivos', 'qr')); await ev(() => { window.__tracks = { made: 0, stopped: 0 }; });
await p.click('#qr-live-btn'); await p.waitForFunction(() => document.getElementById('qr-live-wrap').style.display !== 'none', null, { timeout: 8000 });
await p.click('#archivos-qr-block .vg-cancel-btn'); await settle(150);
const t6c = await ev(() => window.__tracks);
ok('[cámara] nueva ejecución tras cancelar: arranca, se cancela y libera de nuevo', t6c.made === 1 && t6c.stopped === 1 && await ev(() => qrLive === null), t6c);
await p.click('#qr-live-btn'); await p.waitForFunction(() => document.getElementById('qr-live-wrap').style.display !== 'none', null, { timeout: 8000 });
await ev(() => stopQrCamera('user')); await settle(100);
ok('[cámara] «Detener cámara» (botón existente) termina también la ejecución', await ev(() => VigiaRuns.active().length === 0 && !document.querySelector('.vg-cancel-btn')));

// ------------------------------------------------------------------------------------------------
// 7 · OCR de capturas (correo): cancelar libera el worker; la ejecución siguiente no se ve afectada por el finally de la anterior
// ------------------------------------------------------------------------------------------------
await ev(() => activateTab('email', 'shot'));
await ev(() => {
  window.__ocr = { made: 0, terminated: 0, gates: [] };
  window.ensureTesseract = async () => {};
  window.Tesseract = { OEM: { LSTM_ONLY: 1 }, createWorker: async () => { const id = ++window.__ocr.made; let r; const pr = new Promise(a => { r = a; }); window.__ocr.gates[id] = r;
    return { id, recognize: () => pr.then(text => ({ data: { text } })), terminate: async () => { window.__ocr.terminated++; } }; } };
  document.getElementById('email-results').innerHTML = '';
});
const shot = () => p.setInputFiles('#shot-file', { name: 'captura.png', mimeType: 'image/png', buffer: PNG_1x1 });
await shot(); await p.click('#shot-analyze-btn'); await p.waitForFunction(() => window.__ocr.made === 1, null, { timeout: 8000 });
ok('[OCR] en curso: Cancelar visible y botón principal marcado', await ev(() => document.getElementById('shot-cancel-btn').style.display !== 'none' && document.getElementById('shot-analyze-btn').getAttribute('aria-disabled') === 'true'));
await p.click('#shot-clear-btn'); await settle(100);
ok('[OCR] limpiar termina el worker', await ev(() => window.__ocr.terminated >= 1));
await shot(); await p.click('#shot-analyze-btn'); await p.waitForFunction(() => window.__ocr.made === 2, null, { timeout: 8000 });
await ev(() => window.__ocr.gates[1]('Texto tardío de la primera captura. Pulse https://ejemplo.test/a')); await settle(500);
ok('[OCR] la respuesta tardía de la primera no pinta nada', !(await ev(() => document.getElementById('email-results').innerHTML)).includes('tardío'));
ok('[OCR] el finally de la primera NO deshace la segunda (Cancelar visible, botón marcado, worker propio)', await ev(() => document.getElementById('shot-cancel-btn').style.display !== 'none' && document.getElementById('shot-analyze-btn').getAttribute('aria-disabled') === 'true' && activeOcrWorker && activeOcrWorker.id === 2));
await ev(() => window.__ocr.gates[2]('Aviso de su banco: verifique su cuenta en https://ejemplo.test/verificar ahora mismo.')); await p.waitForFunction(() => /análisis completado/.test(document.getElementById('shot-status').textContent), null, { timeout: 8000 });
ok('[OCR] la segunda termina y pinta su resultado', (await ev(() => document.getElementById('email-results').innerHTML)).includes('Texto reconocido'));
ok('[OCR] al terminar se libera todo', await ev(() => document.getElementById('shot-cancel-btn').style.display === 'none' && !document.getElementById('shot-analyze-btn').hasAttribute('aria-disabled') && activeOcrWorker === null));
await shot(); await p.click('#shot-analyze-btn'); await p.waitForFunction(() => window.__ocr.made === 3, null, { timeout: 8000 });
await p.click('#shot-cancel-btn'); await settle(100);
ok('[OCR] Cancelar: mensaje accesible, worker terminado y botón libre', (await status('shot-status')).includes('cancelado') && await ev(() => window.__ocr.terminated >= 3 && !document.getElementById('shot-analyze-btn').hasAttribute('aria-disabled')));

// ------------------------------------------------------------------------------------------------
// 8 · Consultas por tarjeta: mueren con los resultados que las lanzaron; doble clic = una sola consulta
// ------------------------------------------------------------------------------------------------
await ev(() => { setResultMode('avanzado'); activateTab('url', 'ip'); });   // las consultas por tarjeta están en el bloque técnico
await ev(() => { document.getElementById('ip-input').value = '8.8.8.8'; document.getElementById('ip-analyze-btn').click(); window.__geo = { calls: 0 }; window.__gate('geo'); window.lookupIpGeoInfo = async () => { window.__geo.calls++; await window.__g.geo.pr; return { city: 'Ciudad Ficticia', country_name: 'País Ficticio', org: 'Org Ficticia' }; }; });
await settle(100);
const geoBtn = await ev(() => !!document.querySelector('.ip-geo-btn'));
ok('[tarjeta] el análisis de IP ofrece la consulta de geolocalización', geoBtn);
if(geoBtn){
  await p.evaluate(() => { const b = document.querySelector('.ip-geo-btn'); b.click(); b.click(); }); await settle(100);
  ok('[tarjeta] doble clic: una sola consulta y botón marcado', await ev(() => window.__geo.calls === 1 && document.querySelector('.ip-geo-btn').getAttribute('aria-disabled') === 'true'));
  ok('[tarjeta] hay un Cancelar propio de la consulta', await ev(() => !!document.querySelector('#url-results .vg-cancel-btn')));
  await ev(() => document.getElementById('ip-clear-btn').click()); await settle(50);
  await ev(() => window.__g.geo.res()); await settle(400);
  ok('[tarjeta] limpiar los resultados descarta la respuesta tardía (sin errores de página)', (await ev(() => document.getElementById('url-results').innerHTML)) === '' && errs.length === 0, errs);
  // nueva consulta en resultados nuevos; la respuesta de la anterior no los toca
  await ev(() => { window.__gate('geo2'); window.__geo.calls = 0; window.lookupIpGeoInfo = async () => { window.__geo.calls++; await window.__g.geo2.pr; return { city: 'Segunda', country_name: 'Segunda', org: 'Segunda' }; }; document.getElementById('ip-input').value = '8.8.8.8'; document.getElementById('ip-analyze-btn').click(); });
  await ev(() => document.querySelector('.ip-geo-btn').click()); await settle(100);
  await p.click('#url-results .vg-cancel-btn'); await settle(100);
  ok('[tarjeta] Cancelar: nota accesible en la tarjeta y botón libre', await ev(() => !!document.querySelector('#url-results .vg-run-note') && !document.querySelector('.ip-geo-btn').hasAttribute('aria-disabled')));
  await ev(() => window.__g.geo2.res()); await settle(300);
  ok('[tarjeta] la respuesta de la consulta cancelada no se muestra', !(await ev(() => document.getElementById('url-results').textContent)).includes('Segunda'));
}

// ------------------------------------------------------------------------------------------------
// 9 · Progreso: región viva por etapas (no por cada porcentaje), barra visual aparte y errores con role=alert
// ------------------------------------------------------------------------------------------------
await ev(() => activateTab('archivos', 'image'));
await ev(() => { window.__r = VigiaRuns.begin('archivos-results', { key: 'prueba', button: document.getElementById('image-analyze-btn'), statusEl: document.getElementById('image-status'), mode: 'image' }); window.__lives = []; });
await ev(() => { __r.stage('Etapa A', { pct: 3 }); window.__lives.push(document.getElementById('image-status').textContent); __r.stage('Etapa A', { pct: 20 }); window.__lives.push(document.getElementById('image-status').textContent); __r.stage('Etapa A', { pct: 26 }); window.__lives.push(document.getElementById('image-status').textContent); });
const lives = await ev(() => window.__lives);
ok('[progreso] el texto anunciado solo cambia cada 25 %', lives[0] === lives[1] && lives[1] !== lives[2], lives);
ok('[progreso] barra nativa <progress> con nombre accesible y valor', await ev(() => { const pr = document.querySelector('progress.vg-progress'); return !!pr && pr.value === 26 && !!pr.getAttribute('aria-label'); }));
ok('[progreso] el estado es una región viva (role=status)', await ev(() => document.getElementById('image-status').getAttribute('role') === 'status'));
await ev(() => __r.fail('<p class="hint">Error ficticio.</p>'));
ok('[error] el error se anuncia con role=alert y libera todo', await ev(() => !!document.querySelector('#archivos-results [role=alert]') && !document.querySelector('progress.vg-progress') && VigiaRuns.active().length === 0 && !document.getElementById('image-analyze-btn').hasAttribute('aria-disabled')));
ok('[error] una ejecución terminada ya no escribe (render/stage/commit devuelven false)', await ev(() => __r.render('<p>x</p>') === false && __r.stage('x') === false && __r.commit(() => { throw new Error('no debe ejecutarse'); }) === false));
// recursos propios: onCancel/onEnd registrados tarde se ejecutan al instante
await ev(() => { window.__late = []; const r = VigiaRuns.begin('archivos-results', { key: 'tarde', button: document.getElementById('doc-analyze-btn'), statusEl: document.getElementById('doc-status'), mode: 'doc' }); r.cancel('cleared'); r.onCancel(() => window.__late.push('cancel')); r.onEnd(() => window.__late.push('end')); });
ok('[recursos] un cierre registrado después de cancelar se ejecuta igualmente', (await ev(() => window.__late.slice().sort().join(','))) === 'cancel,end');

// ------------------------------------------------------------------------------------------------
// 10 · Lotes legítimos y otros ámbitos no se ven afectados
// ------------------------------------------------------------------------------------------------
await ev(() => activateTab('url', 'url'));
await ev(() => { document.getElementById('url-input').value = 'https://ejemplo.test/uno\nhttps://ejemplo.test/dos\nhttps://ejemplo.test/tres'; document.getElementById('url-analyze-btn').click(); });
ok('[lote] un lote de URL sigue analizándose completo y de golpe', await ev(() => document.querySelectorAll('#url-results .card').length >= 3 || document.getElementById('url-count-hint').textContent.startsWith('3')));
ok('[ámbitos] una ejecución de archivos no cancela la de correo ni la de apps', await ev(() => { const a = VigiaRuns.begin('email-results', { key: 'x1' }), c = VigiaRuns.begin('apps-results', { key: 'x2' }); const f = VigiaRuns.begin('archivos-results', { key: 'x3' }); const both = a.alive() && c.alive() && f.alive(); VigiaRuns.renew('archivos-results', 'cleared'); const after = a.alive() && c.alive() && !f.alive(); a.end(); c.end(); return both && after; }));

// ------------------------------------------------------------------------------------------------
// 10b · Lectura de .eml al elegir archivo: limpiar (o elegir otro) invalida la lectura anterior
// ------------------------------------------------------------------------------------------------
await ev(() => activateTab('email', 'eml'));
await ev(() => { window.__fileRead = new Promise(r => { window.__fileReadDone = r; }); const orig = File.prototype.text; File.prototype.text = async function(){ const t = await orig.call(this); await window.__fileRead; return t; }; });
await p.setInputFiles('#eml-file', { name: 'a.eml', mimeType: 'message/rfc822', buffer: Buffer.from('From: a@ejemplo.test\nSubject: A\n\nCuerpo A') }); await settle(50);
await ev(() => document.getElementById('eml-clear-btn').click());
await ev(() => window.__fileReadDone()); await settle(200);
ok('[.eml] la lectura de un archivo ya descartado no rellena el campo', (await ev(() => document.getElementById('eml-text').value)) === '');

// ------------------------------------------------------------------------------------------------
// 11 · Capturas opcionales (SHOTS=directorio): móvil y escritorio, Sencillo/Técnico, claro/oscuro, con un análisis en curso
// ------------------------------------------------------------------------------------------------
if(shotsDir){
  for(const [name, vp] of [['movil', { width: 390, height: 844 }], ['escritorio', { width: 1280, height: 800 }]]){
    const { ctx: c2, p: p2 } = await open(vp);
    await p2.evaluate(GATES);
    for(const theme of ['claro', 'oscuro']) for(const mode of ['basico', 'avanzado']){
      await p2.evaluate(([t, m]) => { setColorTheme(t); setResultMode(m); activateTab('archivos', 'image'); window.scrollTo(0, 0); document.querySelectorAll('.install-banner').forEach(e => e.remove()); window.__gate('v.png'); }, [theme, mode]);
      await p2.setInputFiles('#image-file', { name: 'v.png', mimeType: 'image/png', buffer: PNG_1x1 });
      await p2.click('#image-analyze-btn'); await p2.waitForTimeout(250);
      await p2.evaluate(() => { VigiaRuns.active().length && document.getElementById('image-status').scrollIntoView({ block: 'center' }); VigiaRuns.active().length; const r = VigiaRuns.active(); window.__x = r; });
      await p2.evaluate(() => document.querySelectorAll('.vg-progress').length);
      await p2.screenshot({ path: path.join(shotsDir, `v234-${name}-${theme}-${mode === 'basico' ? 'sencillo' : 'tecnico'}-en-curso.png`) });
      const overflow = await p2.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
      ok(`sin desbordamiento horizontal con un análisis en curso (${name}, ${theme}, ${mode})`, overflow);
      await p2.click('#archivos-image-block .vg-cancel-btn'); await p2.waitForTimeout(150);
      await p2.screenshot({ path: path.join(shotsDir, `v234-${name}-${theme}-${mode === 'basico' ? 'sencillo' : 'tecnico'}-cancelado.png`) });
      await p2.evaluate(() => { window.__g['v.png'].res(); });
    }
    await c2.close();
  }
}

ok('sin errores de página', !errs.length, errs);
ok('sin peticiones externas', !outside.length, outside);
console.log(`${n} casos, ${bad} fallos`);
await ctx.close(); await b.close(); srv.close(); process.exit(bad ? 1 : 0);
