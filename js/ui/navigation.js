(self.__vigiaParts = self.__vigiaParts || []).push('ui/navigation@v243');
/* ============ Navegación de pestañas ============ */
const tabButtons = document.querySelectorAll('nav.tabs button');
// Módulos que ya no tienen su propio botón en la barra principal (son "hijos" de Analizar o de
// Mis análisis en la nueva arquitectura) resaltan el botón padre correspondiente, para que
// siempre quede claro en qué sección de las 5 principales está el usuario.
const NAV_PARENT_TAB = { url:'analizar', email:'analizar', apps:'analizar', sms:'analizar', archivos:'analizar', incidente:'analizar' };
const VALID_TABS = ['inicio','analizar','guia','ajustes','contacto','url','email','apps','sms','archivos','historial','incidente'];

// Punto 1 del experto (navegación móvil, v111): activateTab() ya cambiaba location.hash en cada
// pestaña — eso SÍ añadía una entrada al historial del navegador — pero no existía ningún listener
// de popstate/hashchange en toda la app (confirmado por búsqueda: cero resultados). Consecuencia
// real, no solo teórica: al pulsar el botón físico Atrás de Android o hacer el gesto nativo de
// iOS/Safari dentro de la PWA instalada, la URL cambiaba hacia atrás pero la pantalla se quedaba
// congelada en el panel anterior, porque nada volvía a llamar a activateTab(). El usuario tenía
// que pulsar Atrás varias veces sin ver ningún cambio hasta salir de la app entera.
//
// Fix: se separa la actualización visual (applyTabState, no toca el historial) de la navegación
// normal (activateTab, sí lo toca). suppressNextHashChange evita procesar dos veces el mismo
// cambio cuando es la propia app la que provoca el hashchange (clic en una pestaña); así el
// listener de 'hashchange' solo actúa cuando el cambio viene de fuera (Atrás/Adelante del
// sistema), que es exactamente el caso que hoy no funcionaba.
let suppressNextHashChange = false;
function applyTabState(name, subMode){
  document.querySelectorAll('section.panel').forEach(p=>p.classList.toggle('active', p.id==='panel-'+name));
  const navName = NAV_PARENT_TAB[name] || name;
  tabButtons.forEach(b=>{
    const sel = b.dataset.tab===navName;
    b.setAttribute('aria-selected', sel ? 'true':'false');
    b.setAttribute('tabindex', sel ? '0':'-1');
  });
  if(name==='historial'){
    if(typeof renderDashboard==='function') renderDashboard();
    if(typeof renderHistory==='function') renderHistory();
  }
  if(name==='inicio' && typeof resetWizardHome==='function') resetWizardHome();
  if(typeof window.vigiaIncidentOnTab==='function') window.vigiaIncidentOnTab(name); // v212: el asistente de incidentes borra lo marcado al salir
  if(window.VigiaRuns) window.VigiaRuns.leavePanel(name); // v234: salir de un módulo abandona su análisis en curso (nada se pinta después)
  if(typeof window.vigiaPwnOnTab==='function') window.vigiaPwnOnTab(name); // v232: el comprobador de contraseñas vacía el campo y el resultado al salir del módulo de correo
  if(subMode){
    const subBtn = document.querySelector('#panel-'+name+' .tabbtn-inline button[data-mode="'+subMode+'"], #panel-'+name+' .symptom-card[data-mode="'+subMode+'"]');
    if(subBtn) subBtn.click();
  }
  // El módulo activo se desplaza a la vista, se abra desde donde se abra (clic, accesos
  // rápidos del Dashboard, al cargar la página con un hash, o al pulsar Atrás) — así nunca
  // queda fuera de la zona visible de la barra, sin necesidad de fijar ninguna pestaña por
  // posición.
  const activeBtn = [...tabButtons].find(b=>b.dataset.tab===navName);
  if(activeBtn) activeBtn.scrollIntoView({behavior:vgScroll(), inline:'center', block:'nearest'});
  if(typeof updateNavToggle==='function') updateNavToggle(navName);
}
/* v236: movimiento reducido y foco al entrar y salir de un módulo. */
function vgScroll(){
  return document.documentElement.classList.contains('vg-no-motion') || window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';
}
const vgModuleOrigin = {};
function vgFocusAfterNav(from, to, origin){
  if(from === to || origin?.getAttribute('role') === 'tab') return;
  let target = null;
  if(NAV_PARENT_TAB[to] === 'analizar'){
    vgModuleOrigin[to] = origin;
    target = document.querySelector('#panel-'+to+' h2, #panel-'+to+' h3');
    if(target) target.tabIndex = -1;
  }else if(to === 'analizar' && vgModuleOrigin[from]?.isConnected){
    target = vgModuleOrigin[from];
  }
  if(target) target.focus({preventScroll:true});
}
(function(){
  try{ if(localStorage.getItem('vigia_no_motion') === '1') document.documentElement.classList.add('vg-no-motion'); }catch(e){}
  const box = document.getElementById('vg-no-motion-chk');
  if(box){
    box.checked = document.documentElement.classList.contains('vg-no-motion');
    box.addEventListener('change', ()=>{
      document.documentElement.classList.toggle('vg-no-motion', box.checked);
      try{ localStorage.setItem('vigia_no_motion', box.checked ? '1' : '0'); }catch(e){}
    });
  }
  // Un anuncio breve al terminar, en vez de leer el informe completo.
  const live = document.getElementById('vg-announcer');
  document.querySelectorAll('[id$="-results"]').forEach(res => {
    // La región sigue siendo viva para estados (cancelación, errores) y calla cuando ya hay informe.
    let last = '';
    new MutationObserver(()=>{
      const v = res.querySelector('.verdict h2, .verdict h3, .verdict-title, .verdict');
      const text = v ? v.textContent.trim().split('\n')[0].slice(0,120) : '';
      if(text && text !== last) live.textContent = 'Análisis terminado: ' + text;
      res.setAttribute('aria-live', v ? 'off' : 'polite');
      last = text;
    }).observe(res, {childList:true, subtree:true});
  });
})();

/* v237: rutas panel/submodo. Solo valen los submodos que existen como pestaña interna; nunca datos introducidos. */
function vgSubButton(tab, mode){
  return /^[a-z]+$/.test(mode||'') ? document.querySelector('#panel-'+tab+' .tabbtn-inline button[data-mode="'+mode+'"]') : null;
}
function vgRoute(){
  const [tab, sub] = location.hash.slice(1).split('/');
  return VALID_TABS.includes(tab) ? { tab, sub: vgSubButton(tab, sub) ? sub : undefined } : null;
}
document.addEventListener('click', e=>{
  const b = e.target.closest?.('.tabbtn-inline button[data-mode]');
  const tab = b?.closest('section.panel')?.id.replace('panel-','');
  if(tab && vgRoute()?.tab === tab && vgSubButton(tab, b.dataset.mode)) history.replaceState(null, '', '#'+tab+'/'+b.dataset.mode);
});

function activateTab(name, subMode){
  const from = (document.querySelector('section.panel.active')?.id || '').replace('panel-',''), origin = document.activeElement;
  applyTabState(name, subMode);
  if(name === 'inicio') presentInstallInvite();
  vgFocusAfterNav(from, name, origin);
  const route = vgSubButton(name, subMode) ? name+'/'+subMode : name;
  const current = vgRoute();
  if(current?.tab !== name){
    suppressNextHashChange = true;
    location.hash = route;
  }else if(route !== name) history.replaceState(null, '', '#'+route);
}
window.addEventListener('hashchange', ()=>{
  if(suppressNextHashChange){ suppressNextHashChange = false; return; }
  const r = vgRoute();
  if(!r) return;
  const from = (document.querySelector('section.panel.active')?.id || '').replace('panel-','');
  applyTabState(r.tab, r.sub);
  const origin = vgModuleOrigin[from];
  if(origin?.closest('#panel-'+r.tab)) origin.focus({preventScroll:true});
});
tabButtons.forEach(b=>b.addEventListener('click', ()=>activateTab(b.dataset.tab)));

// Punto 2 del experto (navegación móvil, v111): botón "Atrás" contextual, siempre visible en las
// pantallas internas (los 5 módulos de análisis, hijos de Comprobar), para que ningún usuario
// quede atrapado dentro de un módulo sin saber cómo salir. Un único listener delegado cubre los
// 5 botones sin necesidad de engancharlos uno a uno.
document.addEventListener('click', e=>{
  const backBtn = e.target.closest('.contextual-back-btn');
  if(backBtn) activateTab(backBtn.dataset.backTo);
});

// Punto 3 del experto (navegación móvil, v112): gesto de deslizar desde el borde izquierdo hacia
// la derecha, como complemento OPCIONAL de los puntos 1 y 2 — nunca como sustituto de ninguno.
// Deliberadamente restringido a Android (comprobado por navigator.userAgent): en iOS/iPadOS ese
// mismo gesto de borde ya pertenece al sistema (Safari/PWA), y capturarlo competiría con él en
// vez de complementarlo, tal y como advirtió el experto — ahí el usuario sigue teniendo el botón
// contextual (punto 2) y el gesto/botón nativo del sistema (punto 1), sin ningún gesto añadido.
// Solo se activa cuando la pantalla actual es una de las 5 "hijas" con botón contextual (mismo
// criterio que currentChildPanelName), y solo si el toque empieza pegado al borde (EDGE_ZONE) —
// detección conservadora a propósito, para no competir con gestos de scroll horizontal u otros
// gestos del propio Android en el resto de la pantalla.
if(/Android/i.test(navigator.userAgent || '')){
  const EDGE_ZONE = 28;      // px desde el borde izquierdo donde puede empezar el gesto
  const BACK_THRESHOLD = 76; // px de arrastre para que soltar dispare el volver (rango 70-80 pedido)
  const MAX_DRAG = 130;      // px a partir de los cuales el indicador ya no avanza más
  let touchId = null, startX = 0, startY = 0, dragging = false, confirmed = false, indicatorEl = null;

  function currentChildPanelName(){
    const active = document.querySelector('section.panel.active');
    if(!active) return null;
    const name = active.id.replace('panel-','');
    return NAV_PARENT_TAB[name] ? name : null;
  }
  function ensureIndicator(){
    if(indicatorEl) return indicatorEl;
    indicatorEl = document.createElement('div');
    indicatorEl.className = 'swipe-back-indicator';
    indicatorEl.innerHTML = '<svg aria-hidden="true"><use href="#icon-arrow-left"/></svg><span>Volver</span>';
    document.body.appendChild(indicatorEl);
    return indicatorEl;
  }
  document.addEventListener('touchstart', e=>{
    if(e.touches.length !== 1) return;
    const t = e.touches[0];
    if(t.clientX > EDGE_ZONE || !currentChildPanelName()) return;
    touchId = t.identifier; startX = t.clientX; startY = t.clientY;
    dragging = true; confirmed = false;
  }, {passive:true});
  document.addEventListener('touchmove', e=>{
    if(!dragging) return;
    const t = [...e.touches].find(tt=>tt.identifier===touchId);
    if(!t) return;
    const dx = t.clientX - startX, dy = t.clientY - startY;
    if(!confirmed){
      // Todavía sin confirmar si es "volver" o un scroll vertical normal: si el movimiento
      // vertical ya domina claramente, se abandona el seguimiento y se deja el scroll intacto.
      if(Math.abs(dy) > Math.abs(dx) || dx < 12){
        if(Math.abs(dy) > 24) dragging = false;
        return;
      }
      confirmed = true;
      ensureIndicator().classList.add('active');
    }
    e.preventDefault(); // ya confirmado el gesto: a partir de aquí no debe hacer scroll a la vez
    const clamped = Math.max(0, Math.min(dx, MAX_DRAG));
    const el = ensureIndicator();
    const ready = clamped >= BACK_THRESHOLD;
    el.style.transform = `translate(${-100 + (clamped/MAX_DRAG)*100}%, -50%)`;
    el.classList.toggle('ready', ready);
    el.querySelector('span').textContent = ready ? 'Suelta para volver' : 'Volver';
  }, {passive:false});
  function endSwipe(e){
    if(!dragging) return;
    dragging = false;
    if(!confirmed || !indicatorEl){ confirmed = false; return; }
    const t = e.changedTouches && [...e.changedTouches].find(tt=>tt.identifier===touchId);
    const dx = t ? t.clientX - startX : 0;
    indicatorEl.classList.remove('active','ready');
    indicatorEl.style.transform = 'translate(-100%, -50%)';
    confirmed = false;
    if(dx >= BACK_THRESHOLD){
      const name = currentChildPanelName();
      if(name) activateTab(NAV_PARENT_TAB[name]);
    }
  }
  document.addEventListener('touchend', endSwipe);
  document.addEventListener('touchcancel', endSwipe);
}

// Patrón ARIA de pestañas (punto 48 del experto): roving tabindex compartido por los 6 grupos
// internos de sub-pestañas (tabbtn-inline). Marca aria-selected="true"+tabindex="0" en el botón
// activado y "false"/"-1" en sus hermanos dentro del mismo role="tablist" — así solo la pestaña
// activa queda en el orden de tabulación normal, como pide el patrón ARIA Authoring Practices.
function setAriaTab(btn){
  const group = btn.closest('[role="tablist"]');
  if(!group) return;
  group.querySelectorAll(':scope > [role="tab"]').forEach(b=>{
    const sel = b===btn;
    b.setAttribute('aria-selected', sel ? 'true':'false');
    b.setAttribute('tabindex', sel ? '0':'-1');
  });
}
// Navegación por teclado (flechas + Home/End) compartida por los 7 grupos de pestañas de la
// app (nav principal + los 6 tabbtn-inline): activación automática al mover el foco, igual que
// ya ocurre con el clic — así no hace falta pulsar Intro/Espacio aparte.
function setupTablistKeyboardNav(tablist){
  tablist.addEventListener('keydown', e=>{
    const tabs = [...tablist.querySelectorAll(':scope > [role="tab"]')];
    const i = tabs.indexOf(document.activeElement);
    if(i === -1) return;
    let next = null;
    if(e.key === 'ArrowRight' || e.key === 'ArrowDown') next = tabs[(i+1) % tabs.length];
    else if(e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = tabs[(i-1+tabs.length) % tabs.length];
    else if(e.key === 'Home') next = tabs[0];
    else if(e.key === 'End') next = tabs[tabs.length-1];
    if(next){
      e.preventDefault();
      next.focus();
      if(!(tablist.id === 'nav-tabs-list' && window.matchMedia('(max-width:680px)').matches)) next.click();   // v238
    }
  });
}
document.querySelectorAll('[role="tablist"]').forEach(setupTablistKeyboardNav);

/* ---------- Barra de navegación plegable en móvil ---------- */
const NAV_LABELS = { inicio:'Inicio', analizar:'Comprobar', historial:'Historial', guia:'Aprender', ajustes:'Ajustes', contacto:'Contacto' };
const NAV_TAB_ICON = { inicio:'icon-home', analizar:'icon-search', historial:'icon-clock', guia:'icon-help', ajustes:'icon-settings', contacto:'icon-mail' };
function updateNavToggle(navName){
  const label = document.getElementById('nav-toggle-label-current');
  const icon = document.getElementById('nav-toggle-icon');
  const sectionName = NAV_LABELS[navName] || navName;
  if(label) label.textContent = sectionName;
  document.getElementById('nav-toggle-btn')?.setAttribute('aria-label', 'Menú, sección actual '+sectionName);
  if(icon) icon.querySelector('use')?.setAttribute('href', '#'+(NAV_TAB_ICON[navName] || 'icon-home'));
  // Se colapsa sola al elegir pestaña — el usuario ya ha hecho lo que quería abrirla para hacer.
  const menu = document.querySelector('.nav-wrap');
  if(menu?.classList.contains('nav-expanded') && menu.contains(document.activeElement)) document.getElementById('nav-toggle-btn')?.focus({preventScroll:true});
  document.querySelector('.nav-wrap')?.classList.remove('nav-expanded');
  document.getElementById('nav-toggle-btn')?.setAttribute('aria-expanded', 'false');
}
(function setupNavToggleBtn(){
  const btn = document.getElementById('nav-toggle-btn');
  const navWrap = document.querySelector('.nav-wrap');
  if(!btn || !navWrap) return;
  btn.addEventListener('click', ()=>{
    const expanded = navWrap.classList.toggle('nav-expanded');
    btn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
  });
})();

document.addEventListener('click', e=>{
  const t = e.target.closest && e.target.closest('.result-mode-quick-toggle');
  if(t) toggleResultMode();
});
document.querySelectorAll('.dash-goto-tab').forEach(b=>b.addEventListener('click', ()=>{
  activateTab(b.dataset.tab, b.dataset.submode);
  if(b.closest('#dash-recent-card')) document.getElementById('historial-tab-anteriores')?.focus();
}));

/* ---------- Inicio y Analizar: enrutado directo a cada módulo (y, si aplica, sub-pestaña) ---------- */
function goToModule(route, subMode){
  activateTab(route, subMode);
}
document.querySelectorAll('#analizar-grid .symptom-card[data-route]').forEach(card=>{
  card.addEventListener('click', ()=> goToModule(card.dataset.route, card.dataset.submode));
});

/* ---------- Flujo guiado de Inicio: 2 preguntas fijas + campo de pegar integrado ----------
   Nada de IA ni interpretación de texto libre: son reglas fijas y visibles, coherente con que
   Vigía nunca simula una capacidad que no tiene realmente (ver Guía → FAQ). El paso final
   rellena el campo real del módulo destino y lanza su propio botón de analizar, así que el
   usuario nunca aterriza en una pestaña vacía teniendo que pegar el texto una segunda vez. */
(function setupWizard(){
  const PASTE_TARGETS = {
    url:   { tab:'url',   subMode:null,    inputId:'url-input',   btnId:'url-analyze-btn',   resultsId:'url-results',   label:'Pega aquí el enlace', btnLabel:'Analizar enlace' },
    eml:   { tab:'email', subMode:null,    inputId:'eml-text',    btnId:'eml-analyze-btn',   resultsId:'email-results', label:'Pega aquí el correo completo (o al menos el texto y el remitente)', btnLabel:'Analizar correo' },
    sms:   { tab:'sms',   subMode:'text',  inputId:'sms-text',    btnId:'sms-analyze-btn',   resultsId:'sms-results',   label:'Pega aquí el mensaje que has recibido', btnLabel:'Analizar mensaje' },
    phone: { tab:'sms',   subMode:'phone', inputId:'phone-input', btnId:'phone-analyze-btn', resultsId:'sms-results',   label:'Escribe o pega el número de teléfono', btnLabel:'Analizar número' },
  };
  const card = document.getElementById('wizard-card');
  if(!card) return;
  const q1 = document.getElementById('wizard-q1');
  const q2Link = document.getElementById('wizard-q2-link');
  const pasteStep = document.getElementById('wizard-paste');
  const fallback = document.getElementById('wizard-fallback');
  const pasteInput = document.getElementById('wizard-paste-input');
  const pasteLabel = document.getElementById('wizard-paste-label');
  const pasteSubmit = document.getElementById('wizard-paste-submit');
  let currentPasteTarget = null;

  function showStep(step){
    q1.style.display = step==='q1' ? '' : 'none';
    q2Link.style.display = step==='q2' ? '' : 'none';
    pasteStep.style.display = step==='paste' ? '' : 'none';
    fallback.style.display = step==='fallback' ? '' : 'none';
  }
  // Expuesto para que activateTab() pueda resetear el asistente cada vez que se navega
  // a Inicio por cualquier vía (nav, enlaces internos, hash, preferencia guardada). Sin esto,
  // si el usuario abandonaba Inicio a mitad del asistente (p. ej. desde "Otra cosa" pulsando
  // "Analizar" o "escríbeme directamente"), el paso quedaba fijado y, al volver a pulsar
  // "Inicio", veía ese mismo paso intermedio en vez de la pantalla de bienvenida real —
  // aparentando que el botón "Inicio" de la barra de navegación no hacía nada.
  window.resetWizardHome = () => showStep('q1');

  function openPaste(key){
    currentPasteTarget = key;
    const t = PASTE_TARGETS[key];
    pasteLabel.textContent = t.label;
    pasteSubmit.textContent = t.btnLabel;
    pasteInput.value = '';
    (pasteInput.classList.remove('field-error'), pasteInput.removeAttribute('aria-invalid'));
    showStep('paste');
    pasteInput.focus();
  }

  card.querySelectorAll('.wizard-opt').forEach(opt=>{
    opt.addEventListener('click', ()=>{
      if(opt.dataset.next === 'q2-link'){ showStep('q2'); return; }
      if(opt.dataset.paste){ openPaste(opt.dataset.paste); return; }
      if(opt.dataset.route){ goToModule(opt.dataset.route, opt.dataset.submode); }
    });
  });
  document.getElementById('wizard-unknown').addEventListener('click', ()=> showStep('fallback'));
  document.getElementById('wizard-q2-back-btn').addEventListener('click', ()=> showStep('q1'));
  document.getElementById('wizard-back-btn').addEventListener('click', ()=> showStep('q1'));
  document.getElementById('wizard-fallback-back-btn').addEventListener('click', ()=> showStep('q1'));
  document.getElementById('wizard-contact-link').addEventListener('click', ()=> goToContactSection());

  document.getElementById('wizard-paste-submit').addEventListener('click', ()=>{
    const val = pasteInput.value.trim();
    if(!currentPasteTarget) return;
    if(!val){
      // Fallo silencioso detectado en la auditoría de Inicio: pulsar "Analizar" sin haber
      // pegado nada no daba ningún aviso. Ahora resalta el campo y lo explica en una frase.
      pasteInput.classList.add('field-error'); pasteInput.setAttribute('aria-invalid','true');
      const err = pasteInput.nextElementSibling; if(err?.classList.contains('field-error-text')){ err.id ||= pasteInput.id+'-error'; pasteInput.setAttribute('aria-describedby', err.id); }
      pasteInput.focus();
      return;
    }
    const t = PASTE_TARGETS[currentPasteTarget];
    document.getElementById(t.inputId).value = val;
    activateTab(t.tab, t.subMode);
    document.getElementById(t.btnId).click();
    showStep('q1');
    // El hallazgo más grave de la auditoría de Inicio: al cambiar de pestaña, el scroll se
    // quedaba en la posición que tenía en Inicio, así que el resultado real quedaba varios
    // cientos de píxeles por debajo de lo visible — el usuario aterrizaba sobre la descripción
    // del módulo (que ya conoce) sin ver ninguna respuesta. Ahora se baja explícitamente hasta
    // el bloque de resultados en cuanto existe contenido real que mostrar.
    requestAnimationFrame(()=>{
      const resultsEl = document.getElementById(t.resultsId);
      if(resultsEl && resultsEl.innerHTML.trim()){
        // v177 (punto 3.5 del documento "Correcciones UX/UI"): el CSS ya reduce animaciones
        // con prefers-reduced-motion, pero este scroll programático no lo respetaba.
        const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        resultsEl.scrollIntoView({behavior: reduceMotion ? 'auto' : 'smooth', block:'start'});
      }
    });
  });
  pasteInput.addEventListener('input', ()=> (pasteInput.classList.remove('field-error'), pasteInput.removeAttribute('aria-invalid')));
})();

/* Flechas de scroll de la barra de pestañas (solo relevantes con ratón/trackpad; en táctil se
   ocultan por CSS y basta con deslizar) + degradado de borde (visible en cualquier dispositivo,
   incluido táctil, ver auditoría de Inicio). Ambos se deshabilitan/ocultan solos al llegar al
   final de la barra. */
(function setupNavScrollButtons(){
  const navEl = document.querySelector('nav.tabs');
  const btnLeft = document.getElementById('nav-scroll-left');
  const btnRight = document.getElementById('nav-scroll-right');
  const edgeFade = document.getElementById('nav-edge-fade');
  if(!navEl || !btnLeft || !btnRight) return;
  function updateState(){
    const maxScroll = navEl.scrollWidth - navEl.clientWidth;
    const atStart = navEl.scrollLeft <= 2;
    const atEnd = navEl.scrollLeft >= maxScroll - 2;
    btnLeft.disabled = atStart;
    btnRight.disabled = atEnd;
    if(edgeFade) edgeFade.style.opacity = (maxScroll <= 2 || atEnd) ? '0' : '1';
  }
  btnLeft.addEventListener('click', ()=> navEl.scrollBy({left:-160, behavior:vgScroll()}));
  btnRight.addEventListener('click', ()=> navEl.scrollBy({left:160, behavior:vgScroll()}));
  navEl.addEventListener('scroll', updateState, {passive:true});
  window.addEventListener('resize', updateState);
  updateState();
})();
/* ---------- Pantalla de inicio preferida (para uso experto/recurrente) ----------
   Sugerencia de un experto UX: quien usa Vigía a diario no debería tener que pasar
   por el asistente de Inicio cada vez. Guardado en localStorage, no afecta a quien
   no lo toca (el valor por defecto reproduce el comportamiento de siempre). Un
   hash explícito en la URL (deep link / marcador) sigue teniendo prioridad sobre
   esta preferencia, igual que ya la tenía sobre el "inicio" fijo anterior. */
const START_PREF_KEY = 'vigia-start-pref';
function getStartPref(){ return localStorage.getItem(START_PREF_KEY) || 'inicio'; }
function setStartPref(v){ localStorage.setItem(START_PREF_KEY, v); }
(function setupStartPref(){
  const sel = document.getElementById('start-pref-select');
  if(!sel) return;
  sel.value = getStartPref();
  sel.addEventListener('change', ()=> setStartPref(sel.value));
})();

/* ---------------- Tarjeta "Consejo de hoy" (Inicio) ---------------- */
const TIPS_OF_DAY = [
  'No abras enlaces de números o remitentes desconocidos, aunque el mensaje parezca urgente.',
  'Ningún banco, ni la Agencia Tributaria, te pedirá nunca tu contraseña o un código de verificación por SMS, correo o llamada.',
  'Antes de escanear un código QR, piensa: ¿de dónde ha salido? Un QR puede llevarte a una web falsa sin que lo notes hasta que es tarde.',
  'Si te llaman de un número que no conoces y cuelgan al primer tono, no lo devuelvas: podría ser una llamada de tarificación especial.',
  'Desconfía de los mensajes que meten prisa ("tu cuenta se bloqueará en 24h"): la urgencia es la herramienta favorita de las estafas.',
  'Verifica el origen de un enlace por otra vía (llamando al número oficial, por ejemplo) antes de introducir cualquier dato personal.',
  'Un archivo adjunto con doble extensión (como "factura.pdf.exe") casi nunca es lo que parece.',
  'Si dudas de un correo, mira el dominio real del remitente, no solo el nombre que se muestra — pueden no coincidir.',
  'Usa una contraseña distinta para cada servicio: si una se filtra, las demás cuentas quedan a salvo.',
  'Activa la verificación en dos pasos siempre que puedas, sobre todo en el correo y la banca.',
  'Instala aplicaciones solo desde Google Play o App Store, nunca desde un enlace que te llegue por mensaje.',
  'Antes de instalar una app, mira qué permisos pide: una linterna no necesita acceso a tus contactos.',
  'Mantén el sistema operativo y las apps actualizados: muchas amenazas aprovechan fallos ya corregidos.',
  'Nunca transfieras dinero por presión, aunque el mensaje diga ser de un familiar en apuros.',
  'Desconfía de "chollos" muy por debajo del precio normal, sobre todo si solo aceptan transferencia.',
  'Antes de pagar online, comprueba que la dirección empieza por "https://" y que el nombre del sitio es exactamente el que esperas.',
  'Si ya has dado datos de tu tarjeta a algo sospechoso, avisa a tu banco cuanto antes para bloquearla.',
  'Si crees que te han robado una contraseña, cámbiala ya y también en cualquier otro sitio donde uses la misma.',
  'Los acortadores de enlaces (bit.ly y similares) ocultan el destino real: si no confías en quien lo envía, no lo abras.',
  'Una llamada que dice ser tu banco puede falsificar el número que ves en pantalla — cuelga y llama tú al número oficial.',
  'Revisa antes de compartir: una foto puede llevar oculta la ubicación exacta donde se tomó.',
  'Los mensajes con faltas de ortografía raras o traducciones extrañas son una señal clásica de phishing.',
  'Nadie legítimo te va a pedir una videollamada mostrando tu documento de identidad para "verificar" tu cuenta.',
  'Si un premio o herencia inesperada suena demasiado bien para ser verdad, es porque no lo es.',
  'Guarda copia de seguridad de tus fotos y documentos importantes: así un secuestro de archivos no puede dejarte sin nada.',
  'Antes de abrir un archivo comprimido (.zip) de un remitente desconocido, piénsalo dos veces.',
  'En redes wifi públicas, evita entrar en tu banca o introducir contraseñas si puedes esperar a una red de confianza.',
  'Un remitente de correo puede parecer tu empresa o banco por el nombre mostrado, pero la dirección real es otra — mira siempre el dominio.',
  'Si un SMS pide "confirmar un envío" con un enlace y no esperas ningún paquete, desconfía.',
  'Los mensajes de soporte técnico que te piden instalar una app para "controlar tu ordenador a distancia" casi siempre son una estafa.',
  'Cuidado con las apps o webs que prometen dinero fácil o inversiones con rentabilidad garantizada: no existen.',
  'Antes de aceptar una solicitud de contacto de alguien que no conoces, piensa qué información tuya podría ver.',
  'Si recibes un aviso de "cambio de cuenta bancaria" de un proveedor, confírmalo siempre por teléfono antes de pagar.',
  'El candado del navegador confirma que la conexión está cifrada, no que el sitio sea de fiar.',
  'Guarda pruebas (capturas, el mensaje original) si crees haber sido víctima de un fraude — te servirán si denuncias.',
  'Si no sabes qué hacer ante un posible fraude, puedes pedir ayuda gratuita y confidencial llamando al 017 de INCIBE.',
];
function pickTipOfDay(){
  const dayOfYear = Math.floor((Date.now() - new Date(new Date().getFullYear(),0,0)) / 86400000);
  return TIPS_OF_DAY[dayOfYear % TIPS_OF_DAY.length];
}
function renderTipOfDay(){
  const el = document.getElementById('tip-of-day-card');
  if(!el) return;
  el.innerHTML = `<div class="tip-icon"><svg aria-hidden="true" style="width:19px;height:19px;stroke:currentColor;fill:none;stroke-width:1.3;stroke-linecap:round;stroke-linejoin:round;color:var(--tip-icon-color);"><use href="#icon-lightbulb"></use></svg></div>
    <div><p class="tip-title">Consejo de hoy</p><p class="tip-text">${escapeHtml(pickTipOfDay())}</p><button class="intro-more-btn dash-goto-tab" data-tab="guia" data-submode="habitos">Saber más en Hábitos<svg class="vg-arrow vg-arrow--text" aria-hidden="true" focusable="false"><use href="#icon-arrow-right"></use></svg></button></div>`;
  // El enganche genérico de .dash-goto-tab (más abajo en el script) solo recorre una vez los
  // botones que ya existen al cargar la página — este botón se crea después, dinámicamente,
  // así que necesita su propio listener aquí mismo.
  el.querySelector('.dash-goto-tab')?.addEventListener('click', ()=>activateTab('guia', 'habitos'));
}
document.addEventListener('DOMContentLoaded', renderTipOfDay);

/* v207: el contenido compartido llega por POST, lo intercepta el Service Worker en el propio dispositivo y la página lo
   reclama UNA vez por MessageChannel con un identificador aleatorio (?vigia_share=<id>). El contenido nunca viaja en la URL.
   v216: (1) el SW atiende también ese recibo y el método antiguo (GET) desde la copia local, sin enviarlos al alojamiento;
   (2) el contenido se CLASIFICA en local (URL única → módulo de enlaces; mensaje → SMS; ambiguo → pregunta antes de analizar);
   (3) un recorte se muestra como cobertura parcial; (4) nunca se visita ningún enlace compartido. */
const VIGIA_LEGACY_SHARE_GET = Object.freeze({ deprecatedIn:'v216', removalNotBefore:'v218', note:'Método GET antiguo (?share_text=…/?text=…/?url=…): el contenido viaja en la dirección. Se mantiene solo para instalaciones con el manifest anterior.' });
const SHARE_PAGE_LIMITS = Object.freeze({ title:300, text:20000, url:4000 });
const SHARE_FIELD_LABEL = Object.freeze({ title:'título', text:'texto', url:'enlace' });
let _shareHeld = null;   // contenido ambiguo pendiente de elegir módulo: solo en memoria, mientras se muestra la pregunta

/* Clasificación LOCAL (sin red, sin visitar nada). Devuelve {kind:'url'|'sms'|'phone'|'ambiguous'|'none', value, options}. */
function classifySharedContent(d){
  const text = String((d && d.text) || '').trim(), url = String((d && d.url) || '').trim();
  const looksUrl = s => /^https?:\/\/\S+$/i.test(s);
  const looksPhone = s => /^\+?[\d\s().-]{7,24}$/.test(s) && (s.match(/\d/g) || []).length >= 7;
  const urlsIn = s => s.match(/https?:\/\/\S+/gi) || [];
  if(!text && !url) return { kind:'none', value:'' };
  if(url && (!text || text === url)) return { kind:'url', value:url };            // campo «url» sin otro texto: una URL única
  if(!url){
    if(looksUrl(text)) return { kind:'url', value:text };                          // muchas apps meten la URL en «text»
    if(looksPhone(text)) return { kind:'ambiguous', value:text, options:['phone','sms'] };
    const us = urlsIn(text);
    if(us.length > 1 && text.replace(/https?:\/\/\S+/gi, '').trim() === '') return { kind:'ambiguous', value:text, options:['url','sms'] };
    return { kind:'sms', value:text };                                              // mensaje (con o sin enlaces dentro)
  }
  return { kind:'sms', value: text.indexOf(url) >= 0 ? text : [text, url].join(' ') };  // texto + enlace: se analiza el mensaje completo
}
function showShareStatus(msg){
  const el = document.getElementById('share-status');
  if(!el) return;
  el.textContent = msg || '';
  el.style.display = msg ? '' : 'none';
}
/* Aviso visible dentro del resultado (el SMS y la URL se pintan en paneles distintos y puede repintarse): se reintenta un par de veces. */
function shareAddNotice(containerId, msg){
  if(!msg) return;
  const put = () => {
    const c = document.getElementById(containerId); if(!c) return;
    if(c.querySelector('[data-share-notice]')) return;
    const p = document.createElement('p'); p.className = 'hint'; p.setAttribute('role', 'status'); p.setAttribute('data-share-notice', '1');
    p.textContent = '⚠ ' + msg; c.insertBefore(p, c.firstChild);
  };
  setTimeout(put, 80); setTimeout(put, 700);
}
function shareApplyAs(kind, value){
  try{ if(typeof privSessionUnblock === 'function') privSessionUnblock(); }catch(_){ /* nada */ }
  if(kind === 'url'){
    activateTab('url');
    const m = document.querySelector('#panel-url .tabbtn-inline button[data-mode="urls"]'); if(m && !m.classList.contains('active')) m.click();
    document.getElementById('url-input').value = value; document.getElementById('url-analyze-btn').click(); return 'url-results';
  }
  if(kind === 'phone'){
    activateTab('sms', 'phone'); document.getElementById('phone-input').value = value; document.getElementById('phone-analyze-btn').click(); return 'sms-results';
  }
  activateTab('sms', 'text');
  const sender = document.getElementById('sms-sender');   // v238: un SMS recibido no hereda el remitente de uno anterior
  sender.value = ''; sender.dispatchEvent(new Event('input', { bubbles:true }));
  document.getElementById('sms-text').value = value; document.getElementById('sms-analyze-btn').click(); return 'sms-results';
}
function applySharedContent(text, url){   // compatibilidad: sigue existiendo como «analizar como mensaje»
  return shareApplyAs('sms', [text, url].filter(Boolean).join(' '));
}
function shareClearChoice(){
  _shareHeld = null;
  const box = document.getElementById('share-choice'); if(box) box.remove();
}
function showShareChoice(cls, notes){
  shareClearChoice();
  _shareHeld = { value: cls.value, notes: notes || [] };
  const host = document.getElementById('share-status'); if(!host) return;
  const box = document.createElement('div'); box.id = 'share-choice'; box.className = 'card'; box.setAttribute('role', 'group'); box.setAttribute('aria-label', 'Elegir cómo analizar lo compartido');
  const p = document.createElement('p'); p.className = 'hint';
  p.textContent = 'Has compartido algo que puede ser de varios tipos. Elige cómo analizarlo (no se analiza ni se abre nada hasta que lo elijas): «' + cls.value.slice(0, 160) + (cls.value.length > 160 ? '…' : '') + '»';
  box.appendChild(p);
  const row = document.createElement('div'); row.className = 'row'; row.style.gap = '8px';
  const label = { url:'Analizar como enlace(s)', sms:'Analizar como mensaje', phone:'Analizar como número de teléfono' };
  cls.options.forEach(k => {
    const b = document.createElement('button'); b.type = 'button'; b.className = 'btn'; b.textContent = label[k];
    b.addEventListener('click', () => { const held = _shareHeld; shareClearChoice(); if(!held) return; const rid = shareApplyAs(k, held.value); held.notes.forEach(n => shareAddNotice(rid, n)); });
    row.appendChild(b);
  });
  const d = document.createElement('button'); d.type = 'button'; d.className = 'btn ghost'; d.textContent = 'Descartar'; d.addEventListener('click', shareClearChoice); row.appendChild(d);
  box.appendChild(row); host.insertAdjacentElement('afterend', box);
}
/* payload: {title,text,url,truncatedFields[]} ; via: 'post' (SW local) | 'legacy' (GET antiguo) */
function handleSharedPayload(payload, via){
  const cls = classifySharedContent(payload);
  const notes = [];
  const tf = Array.isArray(payload.truncatedFields) ? payload.truncatedFields : [];
  if(tf.length){
    const lim = payload.limits || SHARE_PAGE_LIMITS;
    notes.push('Cobertura parcial: lo compartido era más largo de lo que Vigía acepta (' + tf.map(k => SHARE_FIELD_LABEL[k] + ': máximo ' + lim[k] + ' caracteres').join('; ') + ') y se ha recortado antes de analizarlo. Lo que quedó fuera NO se ha analizado.');
  }
  if(via === 'legacy') notes.push('Este contenido llegó por el método de «Compartir» antiguo, que lo coloca en la dirección de la página. Si el Service Worker de Vigía estaba activo no se envió al servidor, pero pudo quedar en el historial del navegador. Reinstala Vigía para usar el método nuevo; el antiguo se retirará (no antes de ' + VIGIA_LEGACY_SHARE_GET.removalNotBefore + ').');
  if(cls.kind === 'none'){ activateTab('sms'); showShareStatus(SHARE_ERROR_MESSAGES.empty); return; }
  if(cls.kind === 'ambiguous'){ activateTab('sms'); showShareStatus(notes.join(' ')); showShareChoice(cls, notes); return; }
  showShareStatus(notes.join(' '));
  const rid = shareApplyAs(cls.kind, cls.value);
  notes.forEach(n => shareAddNotice(rid, n));
}
const SHARE_ERROR_MESSAGES = {
  empty: 'No se ha recibido texto ni enlace para analizar. Vigía solo acepta texto o enlaces desde «Compartir»; si querías analizar un archivo, súbelo desde el módulo Archivos.',
  too_large: 'El contenido compartido es demasiado grande para recibirlo. No se ha enviado a ningún servidor: copia el texto y pégalo aquí.',
  parse: 'No se ha podido leer el contenido compartido. No se ha enviado a ningún servidor: copia el texto y pégalo aquí.',
  unavailable: 'No se ha podido recuperar el contenido compartido (solo se conserva unos segundos en la memoria del dispositivo, se entrega una sola vez y solo a la ventana a la que se abrió). Copia el mensaje y pégalo aquí.'
};
async function receiveSharedContent(shareId, errorCode){
  activateTab('sms');
  if(errorCode){ showShareStatus(SHARE_ERROR_MESSAGES[errorCode] || SHARE_ERROR_MESSAGES.parse); return; }
  try{
    // Tras una navegación interceptada la página ya nace controlada; si aún no lo está, se espera un instante.
    if(navigator.serviceWorker && !navigator.serviceWorker.controller){
      await new Promise(r => { navigator.serviceWorker.addEventListener('controllerchange', r, {once:true}); setTimeout(r, 1500); });
    }
    const data = await swRequest({ type:'vigia-share-claim', id:String(shareId) }, 4000);
    if(!data || !data.ok){ showShareStatus(SHARE_ERROR_MESSAGES.unavailable); return; }
    handleSharedPayload({ title:data.title, text:data.text, url:data.url, truncatedFields:data.truncatedFields || (data.truncated ? ['text'] : []), limits:data.limits }, 'post');
  }catch(_){
    showShareStatus(SHARE_ERROR_MESSAGES.unavailable);
  }
}
/* Método antiguo: los parámetros ya están en la URL de esta ventana. La URL se limpia ANTES de hacer nada con ellos. */
function receiveLegacyShare(raw){
  const d = { title:'', text:'', url:'' }; const tf = [];
  ['title', 'text', 'url'].forEach(k => { let v = String(raw[k] || '').trim(); if(v.length > SHARE_PAGE_LIMITS[k]){ v = v.slice(0, SHARE_PAGE_LIMITS[k]); tf.push(k); } d[k] = v; });
  d.truncatedFields = tf;
  handleSharedPayload(d, 'legacy');
}

function runInitialRoute(){
  const params = new URLSearchParams(location.search);
  // Compartir (v207, POST interceptado por el Service Worker): se retira el parámetro de la URL de inmediato.
  const shareId = params.get('vigia_share');
  const shareErr = params.get('vigia_share_error');
  if(shareId || shareErr){
    history.replaceState(null, '', location.pathname + location.hash);
    receiveSharedContent(shareId, shareErr);
    return;
  }
  // Compatibilidad con instalaciones cuyo manifest aún es el anterior (GET con ?share_text=…): v216 la limita y la planifica para retirarla.
  // Se leen los parámetros y se LIMPIA la URL de inmediato, antes de clasificar o analizar nada.
  const LEGACY_KEYS = ['share_title', 'title', 'share_text', 'text', 'share_url', 'url'];
  if(LEGACY_KEYS.some(k => params.has(k))){
    const raw = { title: params.get('share_title') || params.get('title') || '', text: params.get('share_text') || params.get('text') || '', url: params.get('share_url') || params.get('url') || '' };
    history.replaceState(null, '', location.pathname + location.hash);
    receiveLegacyShare(raw);
    return;
  }
  const r = vgRoute();
  if(r){
    activateTab(r.tab, r.sub);
  } else {
    const [route, submode] = getStartPref().split(':');
    history.replaceState(null, '', location.pathname + location.search + '#' + route);
    if(route==='inicio' || route==='analizar') activateTab(route);
    else goToModule(route, submode);
  }
}
window.addEventListener('DOMContentLoaded', runInitialRoute);
navigator.connection || 0;
window.addEventListener('online', ()=>{
  document.getElementById('conn-status').textContent='en línea';
  document.getElementById('conn-dot').style.background='';
});
window.addEventListener('offline', ()=>{
  document.getElementById('conn-status').textContent='sin conexión (modo local)';
  document.getElementById('conn-dot').style.background='var(--text-dim)';
});
// Estado inicial: el chip nace asumiendo "en línea" en el HTML, pero si la página se
// abre ya sin conexión (p. ej. desde el service worker en caché) hay que reflejarlo
// desde el primer render, no solo al detectar un cambio de estado a partir de ahora.
if(!navigator.onLine){
  document.getElementById('conn-status').textContent='sin conexión (modo local)';
  document.getElementById('conn-dot').style.background='var(--text-dim)';
}

/* v237: el panel Técnico sale de las tarjetas de Comprobar (única fuente de destinos). */
(function vgFaro(){
  const panel = document.getElementById('tech-panel'), help = document.getElementById('faro-help');
  if(!panel || !help) return;
  /* v238: Inicio conserva su propio orden aunque Comprobar agrupe las opciones por familias. */
  ['url','sms/text','email','archivos/image','apps','archivos/qr'].forEach(key=>{
    const [route, sub] = key.split('/');
    const card = document.querySelector('#analizar-grid [data-short][data-route="'+route+'"]'+(sub ? '[data-submode="'+sub+'"]' : ''));
    const b = document.createElement('button');
    b.type = 'button'; b.className = 'tech-cell';
    b.dataset.route = card.dataset.route; if(card.dataset.submode) b.dataset.submode = card.dataset.submode;
    b.append(card.querySelector('svg').cloneNode(true));
    const label = document.createElement('span'); label.textContent = card.dataset.short; b.append(label);
    b.addEventListener('click', ()=>activateTab(card.dataset.route, card.dataset.submode));
    panel.append(b);
  });
  /* Con una sola columna o pantalla baja, la ayuda pasa delante del panel (también en el DOM). */
  const wrap = panel.parentElement;
  function place(){
    if(!wrap.offsetParent && !document.body.classList.contains('mode-avanzado')){ if(help.previousElementSibling !== wrap) wrap.after(help); return; }
    if(!wrap.offsetParent) return;
    const first = getComputedStyle(panel).gridTemplateColumns.split(' ').length === 1 || window.innerHeight < 600;
    if(first && help.nextElementSibling !== wrap) wrap.before(help);
    else if(!first && help.previousElementSibling !== wrap) wrap.after(help);
  }
  new ResizeObserver(place).observe(wrap);
  /* Fondo de Inicio: una sola superficie desde el borde superior hasta la orilla. */
  const bg = document.createElement('div'), probe = document.createElement('i');
  bg.className = 'faro-bg'; bg.setAttribute('aria-hidden','true'); bg.append(probe); document.body.prepend(bg);
  const inicio = document.getElementById('panel-inicio');
  const scene = inicio.querySelector('.faro-scene'), cta = inicio.querySelector('.faro-cta');
  /* v237: la separación exterior es un bloque propio en flujo, fuera de la altura del paisaje. */
  const gap = document.createElement('div'); gap.className = 'faro-gap'; gap.setAttribute('aria-hidden','true');
  function fit(){
    const active = inicio.classList.contains('active');
    if(!active) return;
    const inside = !document.body.classList.contains('mode-avanzado') && window.matchMedia('(min-width:761px)').matches;
    const last = inside ? cta : scene;
    if(last.nextElementSibling !== gap) last.after(gap);
    const low = window.matchMedia('(max-height:500px)').matches;
    const bottom = last.getBoundingClientRect().bottom + window.scrollY;
    const end = Math.max(probe.offsetHeight, bottom + (inside ? 24 : 0));
    bg.style.height = end+'px';
    gap.style.height = (end - bottom + (inside ? (low ? 18 : 24) : 20))+'px';
  }
  const ro = new ResizeObserver(fit);
  ro.observe(document.querySelector('.vg-head')); ro.observe(scene); ro.observe(document.body);
  const mo = new MutationObserver(fit);
  [document.body, inicio].forEach(el=>mo.observe(el, { attributes:true, attributeFilter:['class'] }));
  window.addEventListener('resize', fit); document.fonts?.ready.then(fit); fit();
  window.addEventListener('resize', place);
  window.addEventListener('load', ()=>requestAnimationFrame(()=>document.body.classList.add('vg-fade-ready')));
})();

/* v238: distribución de la cabecera, igual en todas las pantallas. */
(function vgHeader(){
  const head = document.querySelector('.vg-head'); if(!head) return;
  const brand = head.querySelector('.brand'), wrap = head.querySelector('.nav-wrap'), tabs = wrap.querySelector('nav.tabs');
  const tools = head.querySelector('.vg-tools'), topbar = head.querySelector('.topbar'), toggle = document.getElementById('nav-toggle-btn');
  const mobile = window.matchMedia('(max-width:680px)');
  /* En una fila el tema va tras las pestañas también en el DOM (orden de Tab = orden visual). */
  function layout(){
    head.classList.remove('dos-filas'); tabs.classList.remove('tabs-rejilla');
    const wide = !mobile.matches;
    const two = wide && wrap.offsetTop >= brand.offsetTop + brand.offsetHeight;
    head.classList.toggle('dos-filas', two);
    const focused = tools.contains(document.activeElement) ? document.activeElement : null;
    if(wide && !two){ if(wrap.nextElementSibling !== tools) wrap.after(tools); }
    else if(tools.parentElement !== topbar) topbar.append(tools);
    focused?.focus({preventScroll:true});
    /* Si las pestañas no caben en una línea, dos filas de tres en lugar de una suelta. */
    if(wide && new Set([...tabs.children].map(t=>t.offsetTop)).size > 1) tabs.classList.add('tabs-rejilla');
  }
  const close = ()=>{ wrap.classList.remove('nav-expanded'); toggle.setAttribute('aria-expanded','false'); };
  /* Abierto con teclado: el foco va a la sección actual. */
  toggle.addEventListener('click', e=>{ if(e.detail === 0 && wrap.classList.contains('nav-expanded')) tabs.querySelector('[aria-selected="true"]')?.focus(); });
  document.addEventListener('keydown', e=>{
    if(e.key !== 'Escape' || e.defaultPrevented || document.querySelector('[aria-modal="true"]:not([style*="display:none"]):not([hidden])')?.getClientRects().length || !mobile.matches || !wrap.classList.contains('nav-expanded')) return;
    e.preventDefault(); close(); toggle.focus();
  });
  let last = null;
  document.addEventListener('focusin', e=>{ last = e.target; });
  mobile.addEventListener('change', ()=>{
    const inMenu = wrap.contains(last), onToggle = last === toggle;
    close(); layout();
    if(mobile.matches && inMenu) toggle.focus({preventScroll:true});
    else if(!mobile.matches && onToggle) tabs.querySelector('[aria-selected="true"]')?.focus({preventScroll:true});
  });
  const ro = new ResizeObserver(layout); ro.observe(head); ro.observe(document.body);
  new MutationObserver(layout).observe(document.body, { attributes:true, attributeFilter:['class'] });
  window.addEventListener('resize', layout); document.fonts?.ready.then(layout); layout();
})();
