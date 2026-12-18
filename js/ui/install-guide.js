(self.__vigiaParts = self.__vigiaParts || []).push('ui/install-guide@v230');
/* =========================================================================
   INSTALACIÓN GUIADA — ayuda al usuario a instalar la PWA desde dentro de la
   propia app, en cualquier dispositivo. Filosofía igual que el resto de Vigía:
   nada de trucos raros ni de fingir una instalación automática donde no la
   hay. En Chrome/Edge/Android existe un evento real que sí permite disparar
   el diálogo nativo de instalación; en iOS/Safari y Firefox ese evento NO
   existe (limitación del propio navegador, no de Vigía), así que ahí se
   guía con los pasos manuales exactos, con el mismo tono honesto que ya usa
   el resto de la app para lo que no es técnicamente posible automatizar.
   ========================================================================= */

let deferredInstallPrompt = null;
window.addEventListener('beforeinstallprompt', (e)=>{
  e.preventDefault();
  deferredInstallPrompt = e;
  renderInstallGuideBlock(); // el bloque de Ajustes está siempre visible ahora: si ya se había
                             // pintado sin el botón nativo, lo actualizamos en cuanto el prompt llega.
});
window.addEventListener('appinstalled', ()=>{
  deferredInstallPrompt = null;
  try{ localStorage.setItem('vigia_install_dismissed','1'); }catch(e){}
  hideInstallBanner();
  renderInstallGuideBlock(); // idem: refleja "ya tienes Vigía instalada" sin esperar a reabrir Ajustes.
});

function isAppInstalled(){
  try{
    return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
  }catch(e){ return false; }
}

function detectInstallPlatform(){
  const ua = navigator.userAgent || '';
  const isIOS = /iPad|iPhone|iPod/.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  const isAndroid = /Android/.test(ua);
  const isFirefox = /Firefox/.test(ua) && !/Seamonkey/.test(ua);
  const isChromiumBased = /Chrome|Chromium|CriOS|Edg\//.test(ua) && !isFirefox;
  const isSafariDesktop = !isIOS && !isAndroid && /^((?!chrome|android).)*safari/i.test(ua) && !isChromiumBased;
  if(isIOS) return 'ios';
  if(isAndroid && isChromiumBased) return 'android-chrome';
  if(isAndroid && isFirefox) return 'android-firefox';
  if(isFirefox) return 'desktop-firefox';
  if(isSafariDesktop) return 'desktop-safari';
  if(isChromiumBased) return 'desktop-chromium';
  return 'unknown';
}

// Pasos manuales por plataforma — mismo contenido que el README, pero disponible
// sin salir de la app. Cuando hay evento nativo disponible (Chrome/Edge/Android),
// no hacen falta estos pasos: se ofrece directamente el diálogo real.
const INSTALL_STEPS = {
  'ios': { icon:'<svg aria-hidden="true"><use href="#icon-phone"></use></svg>', title:'Instalar en iPhone / iPad (Safari)', note:'En iOS solo funciona desde Safari. Chrome y otros navegadores no pueden instalar apps ahí, es una restricción del propio sistema.', steps:[
    'Abre esta página en <b>Safari</b> (si no la tienes abierta ahí ya).',
    'Toca el icono de <b>compartir</b> (el cuadrado con la flecha hacia arriba) en la barra inferior.',
    'Desplázate hacia abajo y toca <b>"Añadir a pantalla de inicio"</b>.',
    'Toca <b>"Añadir"</b> arriba a la derecha. Ya tienes a Vigía como un icono más en tu pantalla.',
  ]},
  'android-chrome': { icon:'<svg aria-hidden="true"><use href="#icon-phone"></use></svg>', title:'Instalar en Android (Chrome)', note:null, steps:[
    'Toca el botón <b>"Instalar Vigía"</b> de aquí abajo. Chrome te mostrará su propio diálogo de instalación.',
    'Si no ves el botón, abre el menú ⋮ de Chrome y busca <b>"Instalar aplicación"</b> o <b>"Añadir a pantalla de inicio"</b>.',
  ]},
  'android-firefox': { icon:'<svg aria-hidden="true"><use href="#icon-phone"></use></svg>', title:'Instalar en Android (Firefox)', note:'Firefox para Android sí permite instalar la app, aunque sin el diálogo automático que tiene Chrome.', steps:[
    'Abre el menú ⋮ de Firefox.',
    'Toca <b>"Instalar"</b> (o "Añadir a pantalla de inicio" según la versión).',
  ]},
  'desktop-chromium': { icon:'<svg aria-hidden="true"><use href="#icon-desktop"></use></svg>', title:'Instalar en PC (Chrome / Edge)', note:null, steps:[
    'Toca el botón <b>"Instalar Vigía"</b> de aquí abajo para abrir el diálogo de instalación.',
    'Si no aparece, busca el icono de instalación (un monitor con una flecha ⬇, o un "+") en la barra de direcciones, a la derecha.',
    'También puedes ir al menú ⋮ → <b>"Instalar Vigía…"</b>.',
  ]},
  'desktop-safari': { icon:'<svg aria-hidden="true"><use href="#icon-desktop"></use></svg>', title:'Instalar en Mac (Safari)', note:null, steps:[
    'En el menú <b>Archivo</b> de Safari, busca <b>"Añadir al Dock"</b> (Safari 17 o superior).',
    'Si tu versión de Safari no lo ofrece, puedes seguir usando Vigía como una pestaña normal, o guardarla en favoritos.',
  ]},
  'desktop-firefox': { icon:'<svg aria-hidden="true"><use href="#icon-desktop"></use></svg>', title:'Instalar en PC (Firefox)', note:'Firefox de escritorio no ofrece instalación nativa de PWAs todavía.', steps:[
    'Puedes seguir usando Vigía como página normal. Guárdala en favoritos para tenerla a mano.',
    'O crea manualmente un acceso directo del navegador a esta URL en tu escritorio.',
  ]},
  'unknown': { icon:'<svg aria-hidden="true"><use href="#icon-help"></use></svg>', title:'Instalar Vigía', note:'No hemos podido identificar tu navegador con seguridad. Prueba desde el menú de tu navegador buscando "Instalar aplicación" o "Añadir a pantalla de inicio".', steps:[] },
};

function renderInstallStepsHtml(platform, opts){
  const info = INSTALL_STEPS[platform] || INSTALL_STEPS.unknown;
  opts = opts || {};
  const stepsHtml = info.steps.map((s,i)=>`
    <div class="im-step"><div class="im-num">${i+1}</div><div class="im-step-text">${s}</div></div>
  `).join('');
  const noteHtml = info.note ? `<p class="im-sub">${escapeHtml(info.note)}</p>` : (opts.subtitle ? `<p class="im-sub">${escapeHtml(opts.subtitle)}</p>` : '');
  return `
    <div class="im-head"><span class="im-icon">${info.icon}</span><h3>${escapeHtml(info.title)}</h3></div>
    ${noteHtml}
    ${stepsHtml}
  `;
}

async function triggerNativeInstallPrompt(){
  if(!deferredInstallPrompt) return false;
  deferredInstallPrompt.prompt();
  try{ await deferredInstallPrompt.userChoice; }catch(e){}
  deferredInstallPrompt = null;
  return true;
}

// Estado del modal de instalación: foco que tenía el documento antes de abrirla (para
// devolverlo al cerrar) y el manejador de teclado activo (para poder quitarlo al cerrar).
let installModalPreviousFocus = null;
function openInstallModal(){
  // Por si ya hubiera una modal abierta (no debería, pero por seguridad): se retira sin
  // devolver el foco todavía, porque a continuación se abre la nueva de inmediato.
  const existing = document.getElementById('install-modal-backdrop');
  if(existing){
    if(existing._imKeydownHandler) document.removeEventListener('keydown', existing._imKeydownHandler);
    existing.remove();
  }
  installModalPreviousFocus = document.activeElement;
  const platform = detectInstallPlatform();
  const backdrop = document.createElement('div');
  backdrop.className = 'install-modal-backdrop';
  backdrop.id = 'install-modal-backdrop';
  backdrop.innerHTML = `<div class="install-modal" role="dialog" aria-modal="true" aria-label="Instalar Vigía" tabindex="-1">
    ${renderInstallStepsHtml(platform)}
    <button class="btn im-close" id="install-modal-close">Entendido</button>
  </div>`;
  document.body.appendChild(backdrop);
  const dialogEl = backdrop.querySelector('.install-modal');
  const closeBtn = document.getElementById('install-modal-close');
  backdrop.addEventListener('click', (e)=>{ if(e.target === backdrop) closeInstallModal(); });
  closeBtn.addEventListener('click', closeInstallModal);

  // Foco inicial dentro del modal: el único control interactivo real que contiene.
  closeBtn.focus();

  // Cierre con Escape, y bloqueo del foco dentro del modal mientras está abierto (Tab /
  // Shift+Tab no debe poder salir hacia la página de detrás — con un solo botón dentro,
  // el "ciclo" simplemente lo mantiene siempre enfocado a él).
  function onKeydown(e){
    if(e.key === 'Escape'){ e.preventDefault(); closeInstallModal(); return; }
    if(e.key === 'Tab'){
      const focusable = dialogEl.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
      if(!focusable.length) return;
      const first = focusable[0], last = focusable[focusable.length-1];
      if(e.shiftKey && document.activeElement === first){ e.preventDefault(); last.focus(); }
      else if(!e.shiftKey && document.activeElement === last){ e.preventDefault(); first.focus(); }
    }
  }
  backdrop._imKeydownHandler = onKeydown;
  document.addEventListener('keydown', onKeydown);
}
function closeInstallModal(){
  const el = document.getElementById('install-modal-backdrop');
  if(!el) return;
  if(el._imKeydownHandler) document.removeEventListener('keydown', el._imKeydownHandler);
  el.remove();
  // Devolución del foco a quien abrió el modal (el botón "Instalar Vigía" del banner,
  // o el que corresponda), en vez de dejarlo perdido en <body>.
  if(installModalPreviousFocus && typeof installModalPreviousFocus.focus === 'function'){
    installModalPreviousFocus.focus();
  }
  installModalPreviousFocus = null;
}

/* ---------------- Tutorial de bienvenida (primer uso) ----------------
   3 pantallas ilustradas, textos y estructura tomados literalmente de una maqueta que
   trajo el usuario de un experto externo — con el logo real y animado de Vigía
   (brandMarkSvg) en vez del logo genérico de la maqueta. */
function brandMarkSvg(sizeClass){
  return `<svg class="brand-mark ${sizeClass}" viewBox="0 0 64 64" aria-hidden="true">
    <circle class="bm-ring" cx="32" cy="32" r="28.5"></circle>
    <circle class="bm-ring-inner" cx="32" cy="32" r="20"></circle>
    <g class="bm-ticks">
      <line x1="32" y1="2.9" x2="32" y2="7"></line>
      <line x1="61.1" y1="32" x2="57" y2="32"></line>
      <line x1="32" y1="61.1" x2="32" y2="57"></line>
      <line x1="2.9" y1="32" x2="7" y2="32"></line>
    </g>
    <g class="bm-sweep">
      <path class="bm-beam" d="M32 32 L32 3.4 A28.6 28.6 0 0 1 46.3 7.2 Z"></path>
      <line class="bm-edge" x1="32" y1="32" x2="32" y2="3.4"></line>
    </g>
    <circle class="bm-dot bm-d1" cx="47.7" cy="19.2" r="3"></circle>
    <circle class="bm-dot bm-d2" cx="14.8" cy="42.7" r="2.6"></circle>
    <circle class="bm-center" cx="32" cy="32" r="10"></circle>
  </svg>`;
}
const ONBOARDING_STEPS = [
  {
    titleHtml: '¿Has recibido algo que te parece <span class="ob-highlight">raro</span>?',
    illustration: `<div class="ob-illus"><div class="ob-phone">
        <div class="ob-bubble">¿Es seguro<br>este enlace? 😟</div>
        <div class="ob-link-chip">🔗 https://bit.ly/xyz123</div>
        ${brandMarkSvg('ob-logo-sm ob-badge-logo')}
      </div></div>`,
    descHtml: `<p>Vigía te ayuda a comprobarlo antes de abrirlo.</p>
      <p>Puedes analizar enlaces, mensajes, correos, archivos, aplicaciones y números de teléfono.</p>
      <p class="ob-highlight">No necesitas saber de ciberseguridad.</p>`,
  },
  {
    titleHtml: 'Tú <span class="ob-highlight">eliges</span> qué quieres comprobar',
    illustration: `<div class="ob-illus"><div class="ob-orbit">
        <span class="ob-orbit-icon ob-oi-1"><svg aria-hidden="true"><use href="#icon-link"></use></svg></span>
        <span class="ob-orbit-icon ob-oi-2"><svg aria-hidden="true"><use href="#icon-chat"></use></svg></span>
        <span class="ob-orbit-icon ob-oi-3"><svg aria-hidden="true"><use href="#icon-mail"></use></svg></span>
        <span class="ob-orbit-icon ob-oi-4"><svg aria-hidden="true"><use href="#icon-folder"></use></svg></span>
        <span class="ob-orbit-icon ob-oi-5"><svg aria-hidden="true"><use href="#icon-call"></use></svg></span>
        <svg class="ob-orbit-arrow" viewBox="0 0 16 16" aria-hidden="true" style="width:16px;height:16px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;"><path d="M8 13V3M3 7l5-5 5 5"/></svg>
        ${brandMarkSvg('ob-logo-md ob-orbit-center')}
      </div></div>`,
    descHtml: `<p>Pega el enlace o mensaje, sube el archivo o comparte directamente lo que has recibido.</p>
      <p><span class="ob-highlight">Tú nos das la información.</span> Vigía la analiza con sus motores especializados.</p>`,
  },
  {
    titleHtml: 'Vigía te <span class="ob-highlight">explica</span> qué hacer',
    illustration: `<div class="ob-illus">
        ${brandMarkSvg('ob-logo-lg')}
        <span class="ob-check-badge"><svg aria-hidden="true"><use href="#icon-check-circle"></use></svg></span>
      </div>`,
    descHtml: `<p>Siempre te damos una respuesta clara:</p>
      <ul class="ob-verdict-list">
        <li class="ob-vrow ob-vrow-safe"><span class="ob-vi ob-vi-safe"><svg aria-hidden="true"><use href="#icon-check-circle"></use></svg></span>No vemos señales preocupantes</li>
        <li class="ob-vrow ob-vrow-warn"><span class="ob-vi ob-vi-warn"><svg aria-hidden="true"><use href="#icon-alert-circle"></use></svg></span>Conviene revisarlo</li>
        <li class="ob-vrow ob-vrow-danger"><span class="ob-vi ob-vi-danger"><svg aria-hidden="true"><use href="#icon-x-circle"></use></svg></span>Hay señales de peligro</li>
      </ul>
      <p>Y te diremos qué hacer a continuación.</p>
      <p>Si quieres, puedes ver los detalles técnicos del análisis.</p>`,
  },
];
let onboardingStepIdx = 0;
let onboardingPreviousFocus = null;

function renderOnboardingModal(){
  const step = ONBOARDING_STEPS[onboardingStepIdx];
  const isLast = onboardingStepIdx === ONBOARDING_STEPS.length - 1;
  const dots = ONBOARDING_STEPS.map((_,i)=>`<span class="ob-dot${i===onboardingStepIdx?' active':''}"></span>`).join('');
  return `<div class="onboarding-modal" role="dialog" aria-modal="true" aria-label="Tutorial de bienvenida a Vigía" tabindex="-1">
    ${isLast ? '' : '<button class="ob-skip" id="onboarding-skip-btn">Saltar</button>'}
    ${step.illustration}
    <p class="ob-title">${step.titleHtml}</p>
    <div class="ob-desc">${step.descHtml}</div>
    <div class="ob-dots">${dots}</div>
    <div class="ob-actions">
      <button class="btn" id="onboarding-next-btn">${isLast ? 'Empezar con Vigía' : 'Siguiente'}</button>
    </div>
  </div>`;
}

function markOnboardingSeen(){
  try{ localStorage.setItem('vigia_onboarding_seen','1'); }catch(e){}
}

function openOnboardingModal(){
  onboardingStepIdx = 0;
  onboardingPreviousFocus = document.activeElement;
  const backdrop = document.createElement('div');
  backdrop.className = 'install-modal-backdrop'; // mismo fondo/animación que ya usa el modal de instalación
  backdrop.id = 'onboarding-modal-backdrop';
  backdrop.innerHTML = renderOnboardingModal();
  document.body.appendChild(backdrop);
  wireOnboardingModal(backdrop);
}

function wireOnboardingModal(backdrop){
  const dialogEl = backdrop.querySelector('.onboarding-modal');
  const nextBtn = document.getElementById('onboarding-next-btn');
  const skipBtn = document.getElementById('onboarding-skip-btn');
  nextBtn.focus();
  nextBtn.addEventListener('click', ()=>{
    // Petición del usuario: al terminar el tutorial, saltaba directo a "Comprobar" (la
    // rejilla de módulos) en vez de a Inicio — cambiado para que aterrice en Inicio, como
    // el resto de primeras visitas.
    if(onboardingStepIdx === ONBOARDING_STEPS.length - 1){ closeOnboardingModal(); activateTab('inicio'); return; }
    onboardingStepIdx++;
    backdrop.innerHTML = renderOnboardingModal();
    wireOnboardingModal(backdrop);
  });
  if(skipBtn) skipBtn.addEventListener('click', closeOnboardingModal);
  // Mismo patrón de accesibilidad ya validado en el modal de instalación: cierre con Escape
  // y foco atrapado dentro del diálogo mientras está abierto.
  function onKeydown(e){
    if(e.key === 'Escape'){ e.preventDefault(); closeOnboardingModal(); return; }
    if(e.key === 'Tab'){
      const focusable = dialogEl.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
      if(!focusable.length) return;
      const first = focusable[0], last = focusable[focusable.length-1];
      if(e.shiftKey && document.activeElement === first){ e.preventDefault(); last.focus(); }
      else if(!e.shiftKey && document.activeElement === last){ e.preventDefault(); first.focus(); }
    }
  }
  if(backdrop._obKeydownHandler) document.removeEventListener('keydown', backdrop._obKeydownHandler);
  backdrop._obKeydownHandler = onKeydown;
  document.addEventListener('keydown', onKeydown);
}

function closeOnboardingModal(){
  const el = document.getElementById('onboarding-modal-backdrop');
  markOnboardingSeen();
  if(!el) return;
  if(el._obKeydownHandler) document.removeEventListener('keydown', el._obKeydownHandler);
  el.remove();
  if(onboardingPreviousFocus && typeof onboardingPreviousFocus.focus === 'function'){
    onboardingPreviousFocus.focus();
  }
  onboardingPreviousFocus = null;
}

// Solo la primera vez que se abre la app (no en cada carga), y solo tras que el resto de la
// interfaz ya esté montada — para no competir con el resto de la carga inicial.
document.addEventListener('DOMContentLoaded', ()=>{
  let seen = false;
  try{ seen = localStorage.getItem('vigia_onboarding_seen') === '1'; }catch(e){}
  if(!seen) setTimeout(openOnboardingModal, 400);
});

function hideInstallBanner(){
  const el = document.getElementById('install-banner');
  if(el) el.remove();
}
function snoozeInstallBanner(days){
  try{ localStorage.setItem('vigia_install_snooze_until', String(Date.now() + days*86400000)); }catch(e){}
  hideInstallBanner();
}
function dismissInstallBannerForever(){
  try{ localStorage.setItem('vigia_install_dismissed','1'); }catch(e){}
  hideInstallBanner();
}

function renderInstallBanner(){
  if(isAppInstalled() || document.getElementById('install-banner')) return;
  const platform = detectInstallPlatform();
  const canNative = !!deferredInstallPrompt;
  const el = document.createElement('div');
  el.className = 'install-banner';
  el.id = 'install-banner';
  el.setAttribute('role','complementary');
  el.innerHTML = `
    <div class="ib-icon">${brandMarkSvg('ib-logo')}</div>
    <div class="ib-body">
      <p class="ib-title">Llévate Vigía contigo</p>
      <p class="ib-sub">Instálala en este dispositivo y tenla siempre a mano, con su propio icono, sin depender de encontrar la pestaña del navegador.</p>
      <div class="ib-actions">
        <button class="btn" id="install-banner-cta">${canNative ? 'Instalar Vigía' : 'Ver cómo instalarla'}</button>
        <button class="ib-snooze" id="install-banner-snooze">Recuérdamelo más tarde</button>
      </div>
    </div>
    <button class="ib-close" id="install-banner-close" aria-label="Cerrar y no volver a preguntar" title="No volver a preguntar">×</button>
  `;
  document.body.appendChild(el);
  document.getElementById('install-banner-cta').addEventListener('click', async ()=>{
    if(canNative){
      const used = await triggerNativeInstallPrompt();
      if(used) hideInstallBanner();
      else openInstallModal();
    }else{
      openInstallModal();
    }
  });
  document.getElementById('install-banner-snooze').addEventListener('click', ()=>snoozeInstallBanner(7));
  document.getElementById('install-banner-close').addEventListener('click', dismissInstallBannerForever);
}

// Se llama tras cada análisis guardado (ver saveHistory). Solo se muestra la
// primera vez que el usuario completa un análisis real — no en la carga inicial,
// para no ser intrusivo — y respeta si ya la instaló, la descartó, o pidió que
// se lo recordara más tarde.
function maybeShowInstallBanner(){
  try{
    if(isAppInstalled()) return;
    if(localStorage.getItem('vigia_install_dismissed') === '1') return;
    const snoozeUntil = parseInt(localStorage.getItem('vigia_install_snooze_until') || '0', 10);
    if(snoozeUntil && Date.now() < snoozeUntil) return;
    const count = parseInt(localStorage.getItem('vigia_analysis_count') || '0', 10) + 1;
    localStorage.setItem('vigia_analysis_count', String(count));
    if(count === 1) renderInstallBanner();
  }catch(e){}
}

// Sección permanente "📲 Instalación" dentro de Ajustes — mismo contenido que el banner
// y la modal, pero siempre accesible (para quien cerró el banner, o quiere
// instalarla en otro dispositivo distinto).
function renderInstallGuideBlock(){
  const el = document.getElementById('guia-install-content');
  if(!el) return;
  if(isAppInstalled()){
    el.innerHTML = `
      <div class="im-head"><span class="im-icon" style="color:var(--safe);"><svg aria-hidden="true"><use href="#icon-check-circle"></use></svg></span><h3>Ya tienes Vigía instalada en este dispositivo</h3></div>
      <p class="im-sub">Si quieres instalarla también en otro móvil o PC, abre esta misma URL desde ese dispositivo y vuelve a esta pestaña.</p>
    `;
    return;
  }
  const platform = detectInstallPlatform();
  const canNative = !!deferredInstallPrompt;
  el.innerHTML = renderInstallStepsHtml(platform, {subtitle: canNative ? 'Tu navegador permite instalarla con un solo toque:' : null})
    + (canNative ? '<button class="btn im-close" id="guia-install-cta">Instalar Vigía</button>' : '');
  if(canNative){
    document.getElementById('guia-install-cta').addEventListener('click', async ()=>{
      const used = await triggerNativeInstallPrompt();
      if(used) renderInstallGuideBlock();
    });
  }
}
renderInstallGuideBlock(); // ahora la sección "Aplicación" de Ajustes está siempre visible (sin pestañas),
                            // así que se pinta ya al cargar en vez de esperar a un clic que ya no existe.
