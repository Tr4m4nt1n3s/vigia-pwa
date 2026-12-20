(self.__vigiaParts = self.__vigiaParts || []).push('ui/pwa@v234');
/* =========================================================================
   PWA — manifest.json y sw.js son archivos reales (ver más abajo), no
   generados por blob: en tiempo de ejecución. Un blob: no es un recurso
   persistente re-obtenible fuera del contexto JS que lo creó: ya rompía
   "Añadir a pantalla de inicio" en iOS con el manifest, y por el mismo
   motivo la especificación prohíbe directamente registrar un Service
   Worker desde una URL blob: (Chrome/Firefox lo rechazan con
   "Script URL's scheme is not 'http' or 'https'"). Con el registro por
   blob:, el service worker nunca llegaba a activarse y el .catch() vacío
   lo ocultaba: el offline real y la caché versionada de abajo (sw.js)
   dependen de que el registro sea a un archivo servido de verdad.
   ========================================================================= */

/* v207: petición/respuesta al Service Worker por MessageChannel (reclamar contenido compartido, consultar estado). */
function swRequest(message, timeoutMs){
  return new Promise((resolve, reject)=>{
    const sw = navigator.serviceWorker && navigator.serviceWorker.controller;
    if(!sw){ reject(new Error('no_controller')); return; }
    const ch = new MessageChannel();
    const timer = setTimeout(()=>reject(new Error('timeout')), timeoutMs || 3000);
    ch.port1.onmessage = ev => { clearTimeout(timer); resolve(ev.data); };
    sw.postMessage(message, [ch.port2]);
  });
}

/* Estado visible del Service Worker (Ajustes → Aplicación). Los errores de registro YA NO se silencian.
   v216: actualización COORDINADA. La versión nueva del Service Worker espera (sin skipWaiting automático) hasta que la persona
   lo confirma y no hay un análisis en curso; entonces se recarga la página, para no mezclar HTML, vendor y reglas de dos versiones. */
const vigiaSwStatus = { state:'checking', detail:'', updated:false, shellCached:null, waiting:false, requested:false, version:null, resources:null };
let _vigiaSwReg = null;
function vigiaAnalysisInProgress(){
  try{
    if(window.VigiaRuns && window.VigiaRuns.busy()) return true;   // v234
    if(typeof _privOps !== 'undefined' && _privOps.size) return true;
    if(typeof qrLive !== 'undefined' && qrLive) return true;
    if(typeof activeOcrWorker !== 'undefined' && activeOcrWorker) return true;
    if(typeof _vigiaWorkerCancels !== 'undefined' && _vigiaWorkerCancels.size) return true;
  }catch(_){ /* nada */ }
  return !!document.querySelector('.panel .spinner');
}
function vigiaOfflineCapsText(res){
  if(!res) return '';
  const ok = k => res[k] === true ? 'sí' : 'no';
  return 'Sin conexión, con la copia guardada ahora mismo: interfaz ' + (res['(documento)'] && Object.keys(res).filter(k => /^(?:js|css)\//.test(k)).every(k => res[k] === true) ? 'sí' : 'no') + ' · fuentes ' + (['Regular', 'Medium', 'SemiBold', 'Bold'].every(w => res['fonts/AtkinsonHyperlegibleNext-' + w + '.woff2']) ? 'sí' : 'no') +
    ' · exportar PDF ' + ok('vendor/jspdf-4.2.1.umd.min.js') + ' · leer APK/IPA/ZIP/Office ' + ok('vendor/jszip.min.js') + ' · lector de QR de imagen ' + ok('vendor/jsQR.js') +
    ' · OCR ' + (res['(ocr-local)'] ? 'sí (copia local guardada)' : 'no (se descarga Tesseract bajo demanda y con tu permiso, salvo que Vigía lleve su copia local)') + ' · consultas a servicios externos no.';
}
function renderSwStatus(){
  const el = document.getElementById('sw-status-line');
  if(!el) return;
  let msg = '';
  switch(vigiaSwStatus.state){
    case 'unsupported': msg = 'Modo sin conexión: no disponible. Este navegador no admite Service Workers.'; break;
    case 'insecure':    msg = 'Modo sin conexión: no disponible. Los Service Workers solo funcionan en páginas servidas por HTTPS (o localhost), no desde un archivo local.'; break;
    case 'error':       msg = 'Modo sin conexión: no se pudo activar el Service Worker (' + (vigiaSwStatus.detail || 'error desconocido') + '). Vigía sigue funcionando con conexión, pero sin copia local ni recepción desde «Compartir».'; break;
    case 'registered':
      if(vigiaSwStatus.shellCached === true) msg = 'Modo sin conexión: preparado. La interfaz de Vigía está guardada en este dispositivo (las consultas a servicios externos y las herramientas que se descargan bajo demanda siguen necesitando conexión).';
      else if(vigiaSwStatus.shellCached === false) msg = 'Modo sin conexión: el Service Worker está activo pero la copia local de la interfaz aún no está guardada. Abre Vigía una vez con conexión.';
      else msg = 'Modo sin conexión: el Service Worker se está activando; se aplicará plenamente en la próxima carga.';
      break;
    default: msg = '';
  }
  // v223: la interfaz se compone de varios archivos (js/, css/). Si alguno no se ejecutó o es de otra versión (caché HTTP desfasada), se avisa.
  try{
    if(document.readyState !== 'complete') throw 0;   // antes de terminar la carga aún no han corrido todas las partes
    const expected = document.querySelectorAll('script[src^="js/"]').length, loaded = (self.__vigiaParts || []);
    if(loaded.length !== expected || loaded.some(x => !x.endsWith('@' + VIGIA_BUILD))){
      msg += ' ⚠ Algún componente de esta página (' + loaded.length + ' de ' + expected + ') no se ha cargado o es de otra versión: recarga para no mezclar versiones.';
    }
  }catch(_){ /* nada */ }
  if(vigiaSwStatus.version && vigiaSwStatus.version !== 'vigia-shell-' + VIGIA_BUILD){
    msg += ' ⚠ La versión de esta página (' + VIGIA_BUILD + ') y la del Service Worker (' + String(vigiaSwStatus.version).replace('vigia-shell-', '') + ') no coinciden: actualiza o recarga para no mezclar versiones.';
  }
  if(vigiaSwStatus.waiting) msg += ' Hay una versión nueva de Vigía lista; se instalará cuando lo confirmes y no haya análisis en curso.';
  if(vigiaSwStatus.updated) msg += ' Vigía se ha actualizado en otra ventana: recarga esta página para no mezclar versiones.';
  el.textContent = msg;
  const row = document.getElementById('sw-update-row'); if(row) row.style.display = (vigiaSwStatus.waiting || vigiaSwStatus.updated) ? '' : 'none';
  const btn = document.getElementById('sw-update-btn'); if(btn) btn.textContent = vigiaSwStatus.waiting ? 'Actualizar Vigía ahora' : 'Recargar esta página';
  const caps = document.getElementById('sw-offline-caps'); if(caps) caps.textContent = vigiaSwStatus.state === 'registered' ? vigiaOfflineCapsText(vigiaSwStatus.resources) : '';
}
async function refreshSwStatus(){
  try{
    const r = await swRequest({ type:'vigia-sw-status' }, 2500);
    if(r && r.ok){ vigiaSwStatus.shellCached = !!r.shellCached; vigiaSwStatus.version = r.version || null; vigiaSwStatus.resources = r.resources || null; }
  }catch(_){ /* sin controlador todavía: se mostrará el estado «activándose» */ }
  renderSwStatus();
}
function vigiaShowUpdateBanner(){
  const prev = document.getElementById('update-banner'); if(prev) prev.remove();   // se reconstruye: el texto depende del estado
  const b = document.createElement('div'); b.id = 'update-banner'; b.className = 'install-banner'; b.setAttribute('role', 'status');
  b.style.top = '14px'; b.style.bottom = 'auto';
  const body = document.createElement('div'); body.className = 'ib-body';
  const t = document.createElement('p'); t.className = 'ib-title'; t.textContent = vigiaSwStatus.waiting ? 'Hay una versión nueva de Vigía' : 'Vigía se ha actualizado en otra ventana';
  const sub = document.createElement('p'); sub.className = 'ib-sub'; sub.textContent = vigiaSwStatus.waiting ? 'No se instala sola para no interrumpir un análisis ni mezclar versiones. Al actualizar se recarga la página y se pierde lo que haya en pantalla.' : 'Recarga esta ventana para no mezclar dos versiones.';
  const act = document.createElement('div'); act.className = 'ib-actions';
  const ok = document.createElement('button'); ok.type = 'button'; ok.className = 'btn'; ok.textContent = vigiaSwStatus.waiting ? 'Actualizar ahora' : 'Recargar';
  ok.addEventListener('click', vigiaRequestUpdate);
  const later = document.createElement('button'); later.type = 'button'; later.className = 'ib-snooze'; later.textContent = 'Más tarde'; later.addEventListener('click', () => b.remove());
  act.appendChild(ok); act.appendChild(later); body.appendChild(t); body.appendChild(sub); body.appendChild(act); b.appendChild(body); document.body.appendChild(b);
}
async function vigiaRequestUpdate(){
  const busy = vigiaAnalysisInProgress();
  const r = await vgDialog({
    title: busy ? 'Hay un análisis en curso' : (vigiaSwStatus.waiting ? 'Actualizar Vigía' : 'Recargar Vigía'),
    bodyHtml: '<p>' + (busy ? 'Hay un análisis en marcha: si actualizas ahora se interrumpirá. ' : '') + 'Al continuar se recargará la página y se perderá lo que haya ahora en pantalla (campos, archivos y resultados). El historial y los ajustes no se tocan.</p>',
    alert: busy, buttons: [{ id:'cancel', label: busy ? 'Esperar a que termine' : 'Más tarde', focus:true }, { id:'ok', label: vigiaSwStatus.waiting ? 'Actualizar y recargar' : 'Recargar', primary:true, danger: busy }]
  });
  if(!r || r.act !== 'ok') return;
  if(vigiaSwStatus.waiting && _vigiaSwReg && _vigiaSwReg.waiting){ vigiaActivateWaiting(_vigiaSwReg.waiting); }
  else location.reload();
}
/* v225: el Service Worker en espera pregunta a las demás ventanas antes de activarse. */
function vigiaActivateWaiting(worker){
  const ch = new MessageChannel();
  vigiaSwStatus.requested = true;
  ch.port1.onmessage = ev => {
    if(!ev.data || ev.data.ok !== false) return;
    vigiaSwStatus.requested = false;    // si no, esta ventana se recargaría sola cuando otra active la versión
    vgDialog({ title:'Hay un análisis en otra ventana', bodyHtml:'<p>No se ha actualizado para no interrumpirlo. Termina ese análisis o cierra la otra ventana y vuelve a intentarlo.</p>',
      buttons:[{ id:'ok', label:'Entendido', primary:true, focus:true }] });
  };
  worker.postMessage({ type:'vigia-skip-waiting' }, [ch.port2]);
}

(function setupPWA(){
  if(!('serviceWorker' in navigator)){ vigiaSwStatus.state = 'unsupported'; renderSwStatus(); return; }
  if(!window.isSecureContext){ vigiaSwStatus.state = 'insecure'; renderSwStatus(); return; }
  const hadController = !!navigator.serviceWorker.controller;
  navigator.serviceWorker.addEventListener('message', ev => {      // v225: otra ventana quiere actualizar
    if(ev.data && ev.data.type === 'vigia-busy-query' && ev.ports[0]) ev.ports[0].postMessage({ busy: vigiaAnalysisInProgress() });
  });
  if(navigator.serviceWorker.startMessages) navigator.serviceWorker.startMessages();
  navigator.serviceWorker.addEventListener('controllerchange', ()=>{
    if(vigiaSwStatus.requested){ location.reload(); return; }       // la persona lo pidió desde esta ventana
    if(hadController){ vigiaSwStatus.updated = true; vigiaSwStatus.waiting = false; vigiaShowUpdateBanner(); }   // lo activó otra ventana: no se recarga sola
    refreshSwStatus();
  });
  const noteWaiting = reg => {
    if(reg.waiting && navigator.serviceWorker.controller){ vigiaSwStatus.waiting = true; renderSwStatus(); vigiaShowUpdateBanner(); }
  };
  // updateViaCache:'none' → sw.js se comprueba siempre contra la red (no contra la caché HTTP), para que las actualizaciones lleguen.
  navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' }).then(reg=>{
    _vigiaSwReg = reg;
    vigiaSwStatus.state = 'registered';
    reg.addEventListener('updatefound', () => { const nw = reg.installing; if(nw) nw.addEventListener('statechange', () => { if(nw.state === 'installed') noteWaiting(reg); }); });
    noteWaiting(reg);
    reg.update().catch(()=>{ /* sin red: se reintentará en la próxima carga */ });
    document.addEventListener('visibilitychange', () => { if(document.visibilityState === 'visible') reg.update().catch(() => {}); });
    navigator.serviceWorker.ready.then(refreshSwStatus);
    renderSwStatus();
  }).catch(err=>{
    vigiaSwStatus.state = 'error';
    vigiaSwStatus.detail = String((err && err.message) || err || '').slice(0, 160);
    try{ console.warn('[Vigía] No se pudo registrar el Service Worker:', err); }catch(_){}
    renderSwStatus();
  });
  document.addEventListener('DOMContentLoaded', () => { const b = document.getElementById('sw-update-btn'); if(b) b.addEventListener('click', vigiaRequestUpdate); });
})();
window.addEventListener('load', () => { try{ renderSwStatus(); }catch(_){ /* nada */ } });   // v223: re-evalúa el aviso de componentes con todas las partes ya cargadas
