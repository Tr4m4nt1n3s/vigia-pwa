(self.__vigiaParts = self.__vigiaParts || []).push('core/platform@v239');
/* =========================================================================
   v213 — Technical Consolidation (VIGIA_ROADMAP.md). Bloque aislado: si algo aquí fallara, el resto de la app sigue
   funcionando (cada <script> es independiente). Contiene, en un único sitio y con una API pequeña y congelada:
   1) VIGIA_VENDOR + vigiaEnsureVendor(): carga ÚNICA de componentes de terceros (jsPDF, JSZip, jsQR). Primero la copia
      autohospedada (carpeta vendor/, mismo origen, con SRI); SOLO si no está disponible se recurre al CDN, y entonces
      pasa por el consentimiento del Centro de privacidad (requestExternalConsent) como siempre. Tesseract.js (OCR) NO
      se autohospeda en esta versión (worker + núcleo WebAssembly + datos de idioma: decenas de MB); sigue por CDN, opt-in.
   2) VigiaWorkers: ejecución de funciones PURAS pesadas en un Web Worker creado desde blob: (worker-src ya lo permite) con
      el MISMO código de producción (Function.prototype.toString, sin copias), umbral de tamaño y respaldo síncrono.
   3) VigiaExport: exportación JSON (esquema vigia.report/2) e indicadores observados (IOC), local, sin red.
   Nada de esto añade llamadas externas automáticas ni guarda datos nuevos. */

/* ---------- 1) Componentes de terceros: copia local primero, CDN solo como respaldo con consentimiento ---------- */
const VIGIA_VENDOR = Object.freeze({
  jspdf: Object.freeze({
    label: 'jsPDF 4.2.1', ready: () => !!(window.jspdf && window.jspdf.jsPDF),
    // v215: la copia local lleva la versión en el nombre (vendor/jspdf-4.2.1.umd.min.js) para que una caché antigua del Service Worker
    // (que seguiría sirviendo vendor/jspdf.umd.min.js 3.0.3) no choque con el SRI nuevo. Es dist/jspdf.umd.min.js del paquete npm jspdf@4.2.1.
    local: Object.freeze({ path: 'vendor/jspdf-4.2.1.umd.min.js', sri: 'sha384-qovJwSBbRDPP5cEjCp8S0UP66wrvnjaa60XMOGzTNanrThcrGfXfnZkvgY8N1KT3' }),
    cdn: Object.freeze({ provider: 'cdn_jsdelivr', url: 'https://cdn.jsdelivr.net/npm/jspdf@4.2.1/dist/jspdf.umd.min.js', sri: 'sha384-qovJwSBbRDPP5cEjCp8S0UP66wrvnjaa60XMOGzTNanrThcrGfXfnZkvgY8N1KT3', host: 'cdn.jsdelivr.net' })
  }),
  jszip: Object.freeze({
    label: 'JSZip 3.10.1', ready: () => !!window.JSZip,
    local: Object.freeze({ path: 'vendor/jszip.min.js', sri: 'sha384-+mbV2IY1Zk/X1p/nWllGySJSUN8uMs+gUAN10Or95UBH0fpj6GfKgPmgC5EXieXG' }),
    cdn: Object.freeze({ provider: 'cdn_cdnjs', url: 'https://cdnjs.cloudflare.com/ajax/libs/jszip/3.10.1/jszip.min.js', sri: 'sha384-+mbV2IY1Zk/X1p/nWllGySJSUN8uMs+gUAN10Or95UBH0fpj6GfKgPmgC5EXieXG', host: 'cdnjs.cloudflare.com' })
  }),
  jsqr: Object.freeze({
    // La copia local es el artefacto original del paquete npm jsqr@1.4.0 (dist/jsQR.js, sin minificar); el CDN sirve
    // una versión minificada por jsDelivr, de ahí que los hashes SRI sean distintos.
    label: 'jsQR 1.4.0', ready: () => typeof window.jsQR === 'function',
    local: Object.freeze({ path: 'vendor/jsQR.js', sri: 'sha384-b5Ya4Bq3qCyz39m2ISh+4DxjAIljdeFwK/BsXLuj9gugaNwAcj/ia15fxNZL9Nlx' }),
    cdn: Object.freeze({ provider: 'cdn_jsdelivr', url: 'https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.min.js', sri: 'sha384-hStSInNIZ8ljtOVrmrgf7zdHMapaLBWoSnPTtF0nzsybp4+LuhDz6sHuEVpWIX8o', host: 'cdn.jsdelivr.net' })
  })
});
const _vigiaVendorState = {}; // id -> 'present' | 'local' | 'cdn' | 'error'
function vigiaInjectScript(src, sri){
  return new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = src; s.crossOrigin = 'anonymous'; if(sri) s.integrity = sri;
    s.onload = () => resolve(s);
    s.onerror = () => { try{ s.remove(); }catch(_){ /* nada */ } reject(new Error('no se pudo cargar ' + src)); };
    document.head.appendChild(s);
  });
}
/* Devuelve 'present' | 'local' | 'cdn'. Lanza si no hay ni copia local ni consentimiento/descarga del CDN. */
async function vigiaEnsureVendor(id){
  const spec = VIGIA_VENDOR[id];
  if(!spec) throw new Error('componente desconocido: ' + id);
  if(spec.ready()){ if(!_vigiaVendorState[id]) _vigiaVendorState[id] = 'present'; return _vigiaVendorState[id]; }
  try{
    await vigiaInjectScript(new URL(spec.local.path, document.baseURI).href, spec.local.sri);
    if(spec.ready()){ _vigiaVendorState[id] = 'local'; return 'local'; }
  }catch(_){ /* copia local ausente o con SRI distinto: se recurre al respaldo */ }
  await requestExternalConsent(spec.cdn.provider, { preview: spec.label + ' desde ' + spec.cdn.host + ' (la copia incluida con Vigía no está disponible)' });
  await vigiaInjectScript(spec.cdn.url, spec.cdn.sri);
  if(!spec.ready()){ _vigiaVendorState[id] = 'error'; throw new Error(spec.label + ' no se inicializó'); }
  _vigiaVendorState[id] = 'cdn';
  return 'cdn';
}

/* ---------- 2) Web Workers para funciones puras pesadas ----------
   v223 — aislamiento ACOTADO: como mucho VIGIA_WORKER_MAX_CONCURRENT workers a la vez y una memoria acumulada máxima copiada a
   workers (el resto espera en cola); cancelables (también los que esperan) al borrar la sesión; si el worker agota el tiempo o falla,
   la tarea NO se repite completa en el hilo principal: se devuelve una alternativa acotada marcada como cobertura PARCIAL. */
const VIGIA_WORKER_MIN_BYTES = 512 * 1024;   // por debajo, el coste de crear un worker no compensa: se ejecuta en el hilo principal
const VIGIA_WORKER_TIMEOUT_MS = 60 * 1000;
const VIGIA_WORKER_MAX_CONCURRENT = 2;                      // v223
const VIGIA_WORKER_MAX_INFLIGHT_BYTES = 64 * 1024 * 1024;   // v223: memoria acumulada copiada a workers a la vez
const VIGIA_MAIN_THREAD_MAX_BYTES = 2 * 1024 * 1024;        // v223: lo máximo que se calcula en el hilo principal si NO hay worker disponible
const VIGIA_MAIN_THREAD_PARTIAL_BYTES = 256 * 1024;         // v223: alternativa acotada tras un fallo/tiempo agotado del worker
const _vigiaWorkerStats = { started: 0, completed: 0, fallback: 0, lastError: null, timeouts: 0, cancelled: 0, queued: 0, partial: 0 };
const _vigiaWorkerCancels = new Set();   // v216: workers en marcha (y, desde v223, en cola), para poder cancelarlos al borrar la sesión
const _vigiaWorkerQueue = [];
let _vigiaWorkerActive = 0, _vigiaWorkerInflightBytes = 0;
function vigiaWorkerError(reason, message){ const e = new Error(message); e.vigiaReason = reason; return e; }   // reason: unavailable | timeout | cancelled | error
function _vigiaWorkerPump(){
  while(_vigiaWorkerQueue.length){
    const t = _vigiaWorkerQueue[0];
    const fits = _vigiaWorkerActive < VIGIA_WORKER_MAX_CONCURRENT && (_vigiaWorkerActive === 0 || _vigiaWorkerInflightBytes + t.bytes <= VIGIA_WORKER_MAX_INFLIGHT_BYTES);
    if(!fits) break;
    _vigiaWorkerQueue.shift(); _vigiaWorkerCancels.delete(t.cancel);
    _vigiaWorkerActive++; _vigiaWorkerInflightBytes += t.bytes; t.resolve();
  }
}
function vigiaWorkerAcquire(bytes){
  return new Promise((resolve, reject) => {
    const t = { bytes: bytes || 0, resolve, cancel: null };
    t.cancel = () => {
      const i = _vigiaWorkerQueue.indexOf(t);
      if(i >= 0){ _vigiaWorkerQueue.splice(i, 1); _vigiaWorkerCancels.delete(t.cancel); _vigiaWorkerStats.cancelled++; reject(vigiaWorkerError('cancelled', 'cancelado: sesión borrada')); }
    };
    if(_vigiaWorkerActive >= VIGIA_WORKER_MAX_CONCURRENT) _vigiaWorkerStats.queued++;
    _vigiaWorkerQueue.push(t); _vigiaWorkerCancels.add(t.cancel); _vigiaWorkerPump();
  });
}
function vigiaWorkerRelease(bytes){ _vigiaWorkerActive = Math.max(0, _vigiaWorkerActive - 1); _vigiaWorkerInflightBytes = Math.max(0, _vigiaWorkerInflightBytes - (bytes || 0)); _vigiaWorkerPump(); }
function vigiaWorkerExecute(fn, fnName, args, transfer){
  return new Promise((resolve, reject) => {
    let worker = null, url = null, done = false, timer = null;
    const finish = (err, val) => {
      if(done) return; done = true; _vigiaWorkerCancels.delete(cancel);
      clearTimeout(timer);
      try{ if(worker) worker.terminate(); }catch(_){ /* nada */ }
      try{ if(url) URL.revokeObjectURL(url); }catch(_){ /* nada */ }
      if(err) reject(err); else resolve(val);
    };
    const cancel = () => { _vigiaWorkerStats.cancelled++; finish(vigiaWorkerError('cancelled', 'cancelado: sesión borrada')); };
    _vigiaWorkerCancels.add(cancel);
    try{
      if(typeof Worker !== 'function' || typeof Blob !== 'function') throw vigiaWorkerError('unavailable', 'Web Workers no disponibles');
      const code = fn.toString() + '\n;self.onmessage=function(e){var d=e.data;try{self.postMessage({ok:true,out:' + fnName + '.apply(null,d.args)});}catch(err){self.postMessage({ok:false,error:String(err&&err.message||err)});}};';
      url = URL.createObjectURL(new Blob([code], { type: 'text/javascript' }));
      try{ worker = new Worker(url); }catch(err){ throw vigiaWorkerError('unavailable', 'no se pudo crear el worker: ' + String(err && err.message || err)); }
      _vigiaWorkerStats.started++;
      worker.onmessage = e => { const m = e.data || {}; if(m.ok){ _vigiaWorkerStats.completed++; finish(null, m.out); } else finish(vigiaWorkerError('error', m.error || 'error en el worker')); };
      worker.onerror = e => finish(vigiaWorkerError('error', (e && e.message) || 'error en el worker'));
      timer = setTimeout(() => { _vigiaWorkerStats.timeouts++; finish(vigiaWorkerError('timeout', 'tiempo agotado en el worker')); }, VIGIA_WORKER_TIMEOUT_MS);
      worker.postMessage({ args }, transfer || []);
    }catch(err){ finish(err && err.vigiaReason ? err : vigiaWorkerError('error', String(err && err.message || err))); }
  });
}
/* Misma firma que antes; opts.bytes cuenta para el tope de memoria acumulada. */
async function vigiaRunInWorker(fn, fnName, args, transfer, opts){
  const bytes = (opts && opts.bytes) || 0;
  await vigiaWorkerAcquire(bytes);
  try{ return await vigiaWorkerExecute(fn, fnName, args, transfer); }
  finally{ vigiaWorkerRelease(bytes); }
}
/* La cobertura viaja en propiedades NO enumerables del array (no altera iteración, join ni JSON): 'complete' | 'partial' | 'cancelled'. */
function vigiaTagCoverage(arr, coverage, reason){
  try{
    Object.defineProperty(arr, 'vigiaCoverage', { value: coverage, enumerable: false });
    Object.defineProperty(arr, 'vigiaCoverageReason', { value: reason || null, enumerable: false });
  }catch(_){ /* nada */ }
  return arr;
}
/* Misma firma y mismo resultado que extractStrings() cuando todo va bien. v223: si el worker falla, agota el tiempo o no existe, NO se repite
   la tarea completa en el hilo principal: sin worker se calcula como mucho VIGIA_MAIN_THREAD_MAX_BYTES; con fallo/tiempo agotado, solo un
   prefijo de VIGIA_MAIN_THREAD_PARTIAL_BYTES; tras borrar la sesión no se calcula nada. El resultado indica su cobertura (vigiaCoverage). */
async function extractStringsAsync(buffer, minLen){
  const len = buffer && (buffer.byteLength != null ? buffer.byteLength : buffer.length);
  if(!(len >= VIGIA_WORKER_MIN_BYTES)) return vigiaTagCoverage(extractStrings(buffer, minLen), 'complete');
  const view = buffer instanceof ArrayBuffer ? new Uint8Array(buffer) : new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  let reason = 'error';
  try{
    const copy = view.slice(); // copia propia: el original nunca se transfiere ni se desconecta
    return vigiaTagCoverage(await vigiaRunInWorker(extractStrings, 'extractStrings', [copy.buffer, minLen], [copy.buffer], { bytes: len }), 'complete');
  }catch(err){
    reason = (err && err.vigiaReason) || 'error';
    _vigiaWorkerStats.lastError = String(err && err.message || err);
  }
  if(reason === 'cancelled') return vigiaTagCoverage([], 'cancelled', reason);
  _vigiaWorkerStats.fallback++;
  const cap = reason === 'unavailable' ? VIGIA_MAIN_THREAD_MAX_BYTES : VIGIA_MAIN_THREAD_PARTIAL_BYTES;
  if(len <= cap) return vigiaTagCoverage(extractStrings(view, minLen), 'complete', reason);
  _vigiaWorkerStats.partial++;
  return vigiaTagCoverage(extractStrings(view.subarray(0, cap), minLen), 'partial', reason);
}

/* API pública mínima y congelada (para pruebas y documentación); no expone datos de ningún análisis.
   v223: la exportación JSON/IOC vive en un módulo ES nativo (js/modules/export.js) que publica globalThis.VigiaExport; aquí se delega
   de forma diferida (el módulo se ejecuta tras el análisis del documento, antes de cualquier acción de la persona). */
const _vigiaExp = () => { if(!globalThis.VigiaExport) throw new Error('El módulo de exportación no está cargado'); return globalThis.VigiaExport; };
const VigiaCore = Object.freeze({
  version: () => (typeof VIGIA_BUILD === 'string' ? VIGIA_BUILD : null),
  parts: () => (self.__vigiaParts || []).slice(),
  vendor: Object.freeze({ registry: VIGIA_VENDOR, ensure: vigiaEnsureVendor, state: () => Object.assign({}, _vigiaVendorState) }),
  workers: Object.freeze({ minBytes: VIGIA_WORKER_MIN_BYTES, stats: () => Object.assign({}, _vigiaWorkerStats), extractStrings: extractStringsAsync,
    limits: Object.freeze({ maxConcurrent: VIGIA_WORKER_MAX_CONCURRENT, maxInflightBytes: VIGIA_WORKER_MAX_INFLIGHT_BYTES, timeoutMs: VIGIA_WORKER_TIMEOUT_MS, mainThreadMaxBytes: VIGIA_MAIN_THREAD_MAX_BYTES, partialBytes: VIGIA_MAIN_THREAD_PARTIAL_BYTES }) }),
  exporter: Object.freeze({
    get schema(){ return _vigiaExp().schema; },
    buildReport: (...a) => _vigiaExp().buildReport(...a),
    buildBatch: (...a) => _vigiaExp().buildBatch(...a),
    extractIocs: (...a) => _vigiaExp().extractIocs(...a),
    defang: (...a) => _vigiaExp().defang(...a)
  })
});
