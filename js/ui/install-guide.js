(self.__vigiaParts = self.__vigiaParts || []).push('ui/install-guide@v238');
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

/* v236: gestión común de diálogo: fondo inerte, sin scroll de fondo, ciclo de Tab y foco restaurado. */
function vgTrapDialog(backdrop, onEscape){
  const origin = document.activeElement, y = window.scrollY, root = document.documentElement;
  const prev = [root.style.overflow, document.body.style.overflow];
  const inerted = [...document.body.children].filter(el => el !== backdrop && !el.inert && el.tagName !== 'SCRIPT');
  inerted.forEach(el => el.inert = true);
  root.style.overflow = document.body.style.overflow = 'hidden';
  function onKey(e){
    if(e.key === 'Escape'){ e.preventDefault(); onEscape(); return; }
    if(e.key !== 'Tab') return;
    const f = [...backdrop.querySelectorAll('button, a[href], input, select, textarea, [tabindex]')]
      .filter(el => el.tabIndex >= 0 && !el.disabled && el.getClientRects().length);
    e.preventDefault();
    if(!f.length) return;
    const i = f.indexOf(document.activeElement);
    f[e.shiftKey ? (i <= 0 ? f.length-1 : i-1) : (i+1) % f.length].focus();
  }
  document.addEventListener('keydown', onKey);
  return function release(){
    document.removeEventListener('keydown', onKey);
    inerted.forEach(el => el.inert = false);
    [root.style.overflow, document.body.style.overflow] = prev;
    window.scrollTo(0, y);
    const ok = origin && origin !== document.body && origin.isConnected && origin.getClientRects().length;
    const target = ok ? origin : document.querySelector('.panel.active h2, .panel.active button');
    if(target) target.focus({preventScroll:true});
  };
}
function vgFocusTitle(dialog){
  const t = dialog.querySelector('h3, .ob-title');
  if(t){ t.tabIndex = -1; t.focus({preventScroll:true}); }
  dialog.scrollTop = 0;
}
let installRelease = null, onboardingRelease = null;

function renderInstallStepsHtml(platform, opts){
  const info = INSTALL_STEPS[platform] || INSTALL_STEPS.unknown;
  opts = opts || {};
  let steps = info.steps;
  if(!opts.hasButton && (platform === 'android-chrome' || platform === 'desktop-chromium')){
    steps = steps.slice(1).map(t => t.replace('Si no ves el botón, abre', 'Abre').replace('Si no aparece, busca', 'Busca'));
  }
  const stepsHtml = steps.map((s,i)=>`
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

function openInstallModal(){
  // Por si ya hubiera una modal abierta (no debería, pero por seguridad): se retira sin
  // devolver el foco todavía, porque a continuación se abre la nueva de inmediato.
  const existing = document.getElementById('install-modal-backdrop');
  if(existing){
    if(installRelease) installRelease();
    existing.remove();
  }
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

  installRelease = vgTrapDialog(backdrop, closeInstallModal);
  vgFocusTitle(dialogEl);
}
function closeInstallModal(){
  const el = document.getElementById('install-modal-backdrop');
  if(!el) return;
  el.remove();
  if(installRelease) installRelease();
  installRelease = null;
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
      <p><span class="ob-highlight">El análisis se hace en tu dispositivo.</span> Si una consulta necesita un servicio externo, antes te pedimos permiso.</p>
      <p>Vigía puede equivocarse o no tener datos suficientes.</p>`,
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

function renderOnboardingModal(){
  const step = ONBOARDING_STEPS[onboardingStepIdx];
  const isLast = onboardingStepIdx === ONBOARDING_STEPS.length - 1;
  const dots = ONBOARDING_STEPS.map((_,i)=>`<span class="ob-dot${i===onboardingStepIdx?' active':''}"></span>`).join('');
  return `<div class="onboarding-modal" role="dialog" aria-modal="true" aria-label="Tutorial de bienvenida a Vigía" tabindex="-1">
    <p class="ob-step">Paso ${onboardingStepIdx+1} de ${ONBOARDING_STEPS.length}</p>
    <button class="ob-skip" id="onboarding-skip-btn">Saltar</button>
    ${step.illustration}
    <p class="ob-title">${step.titleHtml}</p>
    <div class="ob-desc">${step.descHtml}</div>
    <div class="ob-dots">${dots}</div>
    <div class="ob-actions">
      <button class="btn" id="onboarding-next-btn">${isLast ? 'Empezar' : 'Siguiente'}</button>
      ${onboardingStepIdx ? '<button class="btn secondary" id="onboarding-back-btn">Atrás</button>' : ''}
    </div>
  </div>`;
}

function markOnboardingSeen(){
  try{ localStorage.setItem('vigia_onboarding_seen','1'); }catch(e){}
}

function openOnboardingModal(){
  onboardingStepIdx = 0;
  const backdrop = document.createElement('div');
  backdrop.className = 'install-modal-backdrop'; // mismo fondo/animación que ya usa el modal de instalación
  backdrop.id = 'onboarding-modal-backdrop';
  backdrop.innerHTML = renderOnboardingModal();
  document.body.appendChild(backdrop);
  onboardingRelease = vgTrapDialog(backdrop, closeOnboardingModal);
  wireOnboardingModal(backdrop);
}

function wireOnboardingModal(backdrop){
  const dialogEl = backdrop.querySelector('.onboarding-modal');
  const nextBtn = document.getElementById('onboarding-next-btn');
  const skipBtn = document.getElementById('onboarding-skip-btn');
  vgFocusTitle(dialogEl);
  const backBtn = document.getElementById('onboarding-back-btn');
  if(backBtn) backBtn.addEventListener('click', ()=>{ onboardingStepIdx--; backdrop.innerHTML = renderOnboardingModal(); wireOnboardingModal(backdrop); });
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
}

function closeOnboardingModal(){
  const el = document.getElementById('onboarding-modal-backdrop');
  markOnboardingSeen();
  if(!el) return;
  el.remove();
  if(onboardingRelease) onboardingRelease();
  onboardingRelease = null;
}

// Solo la primera vez que se abre la app (no en cada carga), y solo tras que el resto de la
// interfaz ya esté montada — para no competir con el resto de la carga inicial.
document.addEventListener('DOMContentLoaded', ()=>{
  let seen = false;
  try{ seen = localStorage.getItem('vigia_onboarding_seen') === '1'; }catch(e){}
  // Si ya hay otro diálogo abierto no se interrumpe: se mostrará en la próxima visita.
  if(!seen) setTimeout(()=>{ if(!document.querySelector('.vg-modal-overlay, .install-modal-backdrop')) openOnboardingModal(); }, 400);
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
        <button class="ib-snooze" id="install-banner-snooze">Recordármelo en 7 días</button>
        <button class="ib-snooze" id="install-banner-close">No volver a mostrar</button>
      </div>
    </div>
  `;
  document.getElementById('panel-inicio').appendChild(el);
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

// v236: tras un análisis solo se anota la elegibilidad (sin contenido del análisis);
// la invitación se presenta en la siguiente visita a Inicio.
function maybeShowInstallBanner(){
  try{
    const count = parseInt(localStorage.getItem('vigia_analysis_count') || '0', 10) + 1;
    localStorage.setItem('vigia_analysis_count', String(count));
    if(count === 1) localStorage.setItem('vigia_install_invite','1');
  }catch(e){}
}
function presentInstallInvite(){
  try{
    if(isAppInstalled() || localStorage.getItem('vigia_install_dismissed') === '1') return;
    const until = parseInt(localStorage.getItem('vigia_install_snooze_until') || '0', 10);
    // Un aplazamiento vencido basta por sí solo; el contador antiguo no.
    if(until ? Date.now() >= until : localStorage.getItem('vigia_install_invite') === '1') renderInstallBanner();
  }catch(e){}
}
document.addEventListener('DOMContentLoaded', ()=>{
  if(document.getElementById('panel-inicio').classList.contains('active')) presentInstallInvite();
});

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
  el.innerHTML = renderInstallStepsHtml(platform, {hasButton: canNative, subtitle: canNative ? 'Tu navegador permite instalarla con un solo toque:' : null})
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
