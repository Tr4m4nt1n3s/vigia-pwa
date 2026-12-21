(self.__vigiaParts = self.__vigiaParts || []).push('core/runs@v236');
/* =========================================================================
   v234 — Concurrencia, cancelación y progreso.

   Problema que resuelve: varios módulos comparten un mismo contenedor de resultados (p. ej. #archivos-results sirve a imágenes, documentos,
   QR, ejecutables y comprimidos). Un análisis lento (A) podía terminar DESPUÉS de que la persona limpiara, cambiara de archivo, de submodo
   o de pestaña, o lanzara otro análisis (B), y entonces pintaba su resultado, su progreso, su historial o su informe encima de lo que
   ahora se veía. Aquí hay una única regla: cada ejecución lleva un identificador y una «época» de su ámbito de resultados; limpiar,
   sustituir el archivo, cancelar, abandonar el flujo o empezar otra ejecución invalida la época, y toda escritura posterior (resultado,
   progreso, historial, informe, foco, incluidos catch y finally) se comprueba contra ella.

   Dos clases de ejecución:
     · exclusiva  (VigiaRuns.begin): el análisis principal de un submódulo. Solo una por ámbito; otra con la MISMA clave (doble clic) se
                   rechaza; una con distinta clave sustituye a la anterior. Vacía el contenedor de resultados al empezar.
     · hija       (VigiaRuns.child): una consulta lanzada desde una tarjeta ya pintada (DNS, RDAP, geolocalización…). Puede haber varias a la
                   vez (lotes legítimos), una por botón; mueren con la época del ámbito (o si su botón sale del documento).

   Contrato de uso en un manejador asíncrono:
       const run = VigiaRuns.begin('archivos-results', { key:'image', button, statusEl, mode:'image', inputs:[fileInput] });
       if(!run) return;                              // doble envío: ya hay uno en curso
       try{
         run.stage('leyendo el archivo…');
         const res = await run.guard(analizar(f));   // si la ejecución caducó durante la espera, lanza un error «obsoleto»
         run.check();                                // justo antes del bloque síncrono que escribe historial/informe/resultado
         saveHistory(...); registerReport(...); run.render(html); run.done('listo');
       }catch(err){ if(run.isStale(err)) return; run.fail('<p class="hint">No se pudo…</p>'); }
       finally{ run.end(); }                          // libera botones, cancelar, progreso; no escribe resultados
   Cancelar (botón propio o el de Cancelar que se crea junto al botón principal) NUNCA queda bloqueado: el botón principal se marca
   aria-disabled (no disabled, para no perder el foco del teclado) y solo se ignoran sus clics.
   ========================================================================= */
const VigiaRuns = (() => {
  const SCOPES = new Map();
  const LIVE = new Set();        // ejecuciones en curso
  let SEQ = 0;
  const MSG = {
    busy: 'Ya hay un análisis en curso. Puedes esperar a que termine o pulsar «Cancelar».',
    busyChild: 'Esta consulta ya está en curso. Puedes esperar o cancelarla.',
    cancelled: 'Análisis cancelado. No se ha guardado ningún resultado.',
    cancelledChild: 'Consulta cancelada. Si llega alguna respuesta tarde, no se mostrará.'
  };
  const QUIET = new Set(['cleared', 'replaced', 'left', 'superseded', 'session_cleared', 'pagehide']);
  // Panel → contenedor de resultados que comparten sus submódulos.
  const PANEL_RESULTS = { url:'url-results', email:'email-results', apps:'apps-results', sms:'sms-results', archivos:'archivos-results', incidente:'ir-results' };
  const CLEAR_BUTTONS = ['image','doc','qr','exe','archive','url','ip','eml','sender','sms','phone','app','appfile','store','netlog','shot'].map(x => x + '-clear-btn');
  const SYNC_ANALYZE = ['url','ip','eml','sender','sms','phone','app','netlog'].map(x => x + '-analyze-btn');   // análisis síncronos: sustituyen los resultados de golpe

  const $ = id => (typeof document !== 'undefined' && id) ? document.getElementById(id) : null;
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[c]));
  const staleError = () => { const e = new Error('Ejecución obsoleta: ya no está vigente'); e.name = 'VigiaStale'; e.vigiaStale = true; return e; };
  const scope = id => { let s = SCOPES.get(id); if(!s){ s = { id, epoch:0, exclusive:null, children:new Set() }; SCOPES.set(id, s); } return s; };
  const panelOf = node => { const p = node && node.closest ? node.closest('section.panel') : null; return p && p.id ? p.id.replace(/^panel-/, '') : null; };

  let flip = false;
  function announce(text){
    if(typeof document === 'undefined' || !text) return;
    let r = $('vg-run-live');
    if(!r){ r = document.createElement('div'); r.id = 'vg-run-live'; r.className = 'visually-hidden'; r.setAttribute('role', 'status'); r.setAttribute('aria-live', 'polite'); r.setAttribute('aria-atomic', 'true'); document.body.appendChild(r); }
    flip = !flip; r.textContent = text + (flip ? '' : '\u00a0');
  }
  function setStatus(el, html){ if(el) el.innerHTML = html; }

  function makeRun(sc, o, kind){
    o = o || {};
    const ctl = new AbortController();
    const btn = o.button || null;
    const run = { id: ++SEQ, scope: sc.id, kind, key: o.key != null ? o.key : (btn || 'default'), label: o.label || '', state: 'running', reason: null, signal: ctl.signal, epoch: sc.epoch,
      panel: o.panel || panelOf(btn) || null, mode: o.mode || null, startedAt: Date.now() };
    const cancelCbs = [], endCbs = [];
    const ui = { btn, original: btn ? btn.innerHTML : '', status: o.statusEl || null, box: o.box || (kind === 'exclusive' ? $(sc.id) : null), cancelBtn: null, ownCancel: false, cancelPrevDisplay: '', cancelHandler: null,
      progress: null, inputs: [], inputHandler: null, liveKey: '' };
    const alive = () => run.state === 'running' && !ctl.signal.aborted && sc.epoch === run.epoch && !(kind === 'child' && btn && btn.isConnected === false);
    run.alive = alive;
    run.check = () => { if(!alive()) throw staleError(); };
    run.isStale = err => !!(err && err.vigiaStale) || !alive();
    run.guard = p => Promise.resolve(p).then(v => { run.check(); return v; }, e => { if(!alive()) throw staleError(); throw e; });

    // ---- interfaz propia de la ejecución ----
    function acquireUi(){
      if(btn){ btn.setAttribute('aria-disabled', 'true'); btn.setAttribute('aria-busy', 'true'); btn.classList.add('is-busy'); if(o.busyHtml) btn.innerHTML = o.busyHtml; }
      if(ui.status && !ui.status.getAttribute('role')){ ui.status.setAttribute('role', 'status'); ui.status.setAttribute('aria-live', 'polite'); }
      if(kind === 'exclusive' && ui.box){ if(o.clearResults !== false) ui.box.innerHTML = ''; ui.box.setAttribute('aria-busy', 'true'); }
      if(o.cancel !== false && (btn || o.cancelBtn)){
        let cb = o.cancelBtn || null;
        if(cb){ ui.cancelPrevDisplay = cb.style.display; cb.style.display = ''; cb.hidden = false; }
        else{ cb = document.createElement('button'); cb.type = 'button'; cb.className = 'btn ghost vg-cancel-btn'; cb.textContent = 'Cancelar'; cb.setAttribute('aria-label', o.cancelLabel || (kind === 'child' ? 'Cancelar esta consulta' : 'Cancelar el análisis en curso')); btn.insertAdjacentElement('afterend', cb); ui.ownCancel = true; }
        cb.removeAttribute('aria-disabled'); cb.disabled = false;
        ui.cancelHandler = () => run.cancel('user'); cb.addEventListener('click', ui.cancelHandler); ui.cancelBtn = cb;
      }
      // sustituir el archivo (o cambiar el texto) en la entrada de esta ejecución la invalida
      (o.inputs || []).filter(Boolean).forEach(inp => ui.inputs.push(inp));
      if(ui.inputs.length){ ui.inputHandler = () => run.cancel('replaced'); ui.inputs.forEach(inp => inp.addEventListener('change', ui.inputHandler)); }
    }
    function releaseUi(){
      const hadFocus = typeof document !== 'undefined' && ui.cancelBtn && document.activeElement === ui.cancelBtn;
      if(ui.cancelBtn){ ui.cancelBtn.removeEventListener('click', ui.cancelHandler); if(ui.ownCancel) ui.cancelBtn.remove(); else ui.cancelBtn.style.display = ui.cancelPrevDisplay || 'none'; }
      if(ui.inputHandler) ui.inputs.forEach(inp => inp.removeEventListener('change', ui.inputHandler));
      if(ui.progress){ ui.progress.remove(); ui.progress = null; }
      if(btn){ btn.removeAttribute('aria-disabled'); btn.removeAttribute('aria-busy'); btn.classList.remove('is-busy'); if(o.busyHtml && o.restore !== false) btn.innerHTML = ui.original; if(hadFocus && btn.isConnected) { try{ btn.focus(); }catch(_){ /* nada */ } } }
      if(kind === 'exclusive' && ui.box && (!sc.exclusive || sc.exclusive === run)) ui.box.removeAttribute('aria-busy');
    }

    // ---- escritura condicionada a la vigencia ----
    run.stage = (text, so) => {
      if(!alive()) return false; so = so || {};
      const pct = Number.isFinite(so.pct) ? Math.max(0, Math.min(100, Math.round(so.pct))) : null;
      let live = String(text);
      if(pct !== null){ live += ' ' + (Math.floor(pct / 25) * 25) + ' %'; }   // región viva: solo cada 25 %; la barra visual se mueve siempre
      if(live !== ui.liveKey){ ui.liveKey = live; setStatus(ui.status, '<span class="spinner" aria-hidden="true"></span> ' + esc(live)); run.stageText = String(text); if(!ui.status && kind === 'child') announce(String(text)); }
      if(pct !== null && ui.status){
        if(!ui.progress){ const p = document.createElement('progress'); p.className = 'vg-progress'; p.max = 100; p.setAttribute('aria-label', 'Progreso de la etapa actual'); ui.status.insertAdjacentElement('afterend', p); ui.progress = p; }
        ui.progress.value = pct;
      }
      return true;
    };
    run.done = text => { if(!alive()) return false; if(ui.progress){ ui.progress.remove(); ui.progress = null; } setStatus(ui.status, esc(text || '')); return true; };
    run.render = html => { if(!alive() || !ui.box) return false; ui.box.innerHTML = html; return true; };
    run.commit = fn => { if(!alive()) return false; fn(); return true; };
    run.fail = html => {
      if(!alive()) return false;
      if(ui.box) ui.box.innerHTML = '<div role="alert">' + html + '</div>';
      setStatus(ui.status, ''); finish('failed', 'error'); return true;
    };
    run.setBox = el => { ui.box = el; };
    run.onCancel = fn => { if(run.state === 'cancelled'){ try{ fn(); }catch(_){ /* nada */ } } else if(run.state === 'running') cancelCbs.push(fn); };
    run.onEnd = fn => { if(run.state !== 'running'){ try{ fn(); }catch(_){ /* nada */ } } else endCbs.push(fn); };
    // Operación de privacidad (consultas externas) atada a esta ejecución: cancelar la ejecución aborta sus peticiones.
    run.privOp = label => {
      if(typeof privOpBegin !== 'function') return null;
      const op = privOpBegin(label);
      run.onCancel(() => { try{ op.ctl.abort(); }catch(_){ /* nada */ } });
      run.onEnd(() => { try{ privOpEnd(op); }catch(_){ /* nada */ } });
      if(run.state !== 'running'){ try{ op.ctl.abort(); }catch(_){ /* nada */ } }
      return op;
    };
    run.cancel = reason => finish('cancelled', reason || 'user');
    run.end = () => finish('done', null);

    function finish(state, reason){
      if(run.state !== 'running') return false;
      run.state = state; run.reason = reason;
      if(state === 'cancelled'){ try{ ctl.abort(); }catch(_){ /* nada */ } cancelCbs.splice(0).forEach(fn => { try{ fn(); }catch(_){ /* un fallo al liberar no debe impedir el resto */ } }); }
      endCbs.splice(0).forEach(fn => { try{ fn(); }catch(_){ /* nada */ } });
      if(sc.exclusive === run) sc.exclusive = null; sc.children.delete(run); LIVE.delete(run);
      if(state === 'cancelled'){
        if(reason === 'user'){ const t = o.cancelMessage || (kind === 'child' ? MSG.cancelledChild : MSG.cancelled); setStatus(ui.status, esc(t)); if(ui.box) ui.box.innerHTML = '<p class="hint vg-run-note">' + esc(t) + '</p>'; if(!ui.status && !(ui.box && ui.box.getAttribute('aria-live'))) announce(t); }   // un solo aviso: la región de estado o el contenedor de resultados (ya son regiones vivas)
        else if(QUIET.has(reason)) setStatus(ui.status, '');   // limpiar, sustituir, salir…: la persona ya sabe lo que ha hecho; no se pinta nada
        // otros motivos (cámara apagada por inactividad u oculta, error…): el texto que dejó quien paró se conserva
      }
      releaseUi();
      return true;
    }
    run.ui = ui;
    acquireUi();
    return run;
  }

  /* Ejecución exclusiva del ámbito. Devuelve null si ya hay otra con la misma clave en curso (doble envío). */
  function begin(scopeId, o){
    o = o || {}; const sc = scope(scopeId); const key = o.key != null ? o.key : (o.button || 'default');
    const cur = sc.exclusive;
    if(cur && cur.alive() && cur.key === key){ announce(MSG.busy); return null; }   // el texto de etapa se conserva; el aviso va por la región viva
    renew(scopeId, 'superseded');   // cancela la anterior (otra clave) y todas las consultas hijas de los resultados que se van a sustituir
    const run = makeRun(sc, o, 'exclusive'); sc.exclusive = run; LIVE.add(run);
    return run;
  }
  /* Consulta hija (tarjeta ya pintada). Una por botón; varias en paralelo si son de botones distintos. */
  function child(btn, o){
    o = Object.assign({}, o, { button: btn });
    const sid = o.scope || (btn.closest && (btn.closest('#url-results, #email-results, #apps-results, #sms-results, #archivos-results, #ir-results') || {}).id) || ('child:' + (panelOf(btn) || 'app'));
    const sc = scope(sid);
    for(const c of sc.children){ if(c.key === btn && c.alive()){ announce(MSG.busyChild); return null; } }
    const run = makeRun(sc, o, 'child'); sc.children.add(run); LIVE.add(run);
    return run;
  }
  /* Invalida TODO lo que pertenece a los resultados actuales del ámbito (exclusiva e hijas) y abre una época nueva. */
  function renew(scopeId, reason){
    const sc = scope(scopeId); sc.epoch++;
    const r = reason || 'replaced';
    if(sc.exclusive) sc.exclusive.cancel(r);
    [...sc.children].forEach(c => c.cancel(r));
    return sc.epoch;
  }
  const invalidate = renew;
  /* Mensaje inmediato (validaciones, «selecciona un archivo»): sustituye los resultados, así que también abre época nueva. */
  function say(scopeId, html){ renew(scopeId, 'replaced'); const b = $(scopeId); if(b) b.innerHTML = html; }
  function invalidateAll(reason){ [...SCOPES.keys()].forEach(id => renew(id, reason || 'cleared')); }
  function leavePanel(name){ [...LIVE].forEach(r => { if(r.panel && r.panel !== name) r.cancel('left'); }); }
  function leaveMode(panel, mode){ [...LIVE].forEach(r => { if(r.kind === 'exclusive' && r.panel === panel && r.mode && r.mode !== mode) r.cancel('left'); }); }
  const busy = () => [...LIVE].some(r => r.alive());

  // ---- disparadores genéricos (sin tocar cada manejador) ----
  if(typeof document !== 'undefined'){
    document.addEventListener('click', e => {
      const t = e.target && e.target.closest ? e.target.closest('button') : null; if(!t) return;
      if(CLEAR_BUTTONS.indexOf(t.id) >= 0 || SYNC_ANALYZE.indexOf(t.id) >= 0){
        const rid = PANEL_RESULTS[panelOf(t)]; if(rid) renew(rid, CLEAR_BUTTONS.indexOf(t.id) >= 0 ? 'cleared' : 'replaced');
        return;
      }
      const m = t.closest('.tabbtn-inline') && t.dataset ? t.dataset.mode : null;   // cambio de submodo dentro de un panel
      if(m){ const p = panelOf(t); if(p) leaveMode(p, m); }
    }, true);
    window.addEventListener('pagehide', () => invalidateAll('pagehide'));
  }
  return Object.freeze({ begin, child, renew, invalidate, say, invalidateAll, leavePanel, leaveMode, busy, announce, messages: MSG,
    epoch: id => scope(id).epoch, active: () => [...LIVE].filter(r => r.alive()).map(r => ({ id:r.id, scope:r.scope, kind:r.kind, key: typeof r.key === 'string' ? r.key : '(botón)', mode:r.mode, panel:r.panel })) });
})();
window.VigiaRuns = VigiaRuns;
