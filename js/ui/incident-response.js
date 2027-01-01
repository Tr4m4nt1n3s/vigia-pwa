(self.__vigiaParts = self.__vigiaParts || []).push('ui/incident-response@v243');
/* =========================================================================
   v213 — Technical Consolidation: ver el bloque «v213» (VIGIA_VENDOR, VigiaWorkers, exportación JSON/IOC) y docs/.
   v212 — Incident Response (VIGIA_ROADMAP.md): asistente para quien YA ha hecho clic, dado datos,
   instalado algo o pagado. Reglas fijas y visibles (sin IA ni texto libre). Todo ocurre en el dispositivo:
   NO hace llamadas externas, NO escribe en localStorage/IndexedDB/historial; lo marcado vive solo en esta
   pantalla (memoria) y se borra al salir del asistente o con «Empezar de nuevo». Los enlaces oficiales son
   <a> manuales (no se abre nada solo). El plan se basa únicamente en lo marcado: no confirma ni descarta daño.
   ========================================================================= */
(function(){
'use strict';
const CHECKED = '10/12/2026'; // fecha en que se verificaron 017, canales y enlaces en las webs oficiales
const REFS = {
  incibe:  { label:'INCIBE · Tu Ayuda en Ciberseguridad (017)', href:'https://www.incibe.es/linea-de-ayuda-en-ciberseguridad' },
  policia: { label:'Policía Nacional · denuncias', href:'https://www.policia.es/_es/denuncias.php' },
  guardia: { label:'Guardia Civil · sede electrónica (denuncia telemática)', href:'https://guardiacivil.sede.gob.es' },
  cirbe:   { label:'Banco de España · informe de riesgos (CIRBE), gratuito', href:'https://clientebancario.bde.es/pcb/es/menu-horizontal/podemosayudarte/cirbe/' }
};
const ACTIONS = [
  { id:'link',       g:'Con un enlace o una web',  t:'Abrí un enlace o escaneé un QR, sin escribir ni descargar nada' },
  { id:'login',      g:'Con un enlace o una web',  t:'Escribí mi usuario y contraseña de un servicio (correo, redes, tienda…)' },
  { id:'bank_login', g:'Con dinero',               t:'Escribí las claves de mi banca online o de la app de mi banco' },
  { id:'card',       g:'Con dinero',               t:'Introduje o dicté los datos de mi tarjeta (número, caducidad o CVV)' },
  { id:'payment',    g:'Con dinero',               t:'Hice una transferencia, un Bizum o un pago a quien me lo pidió' },
  { id:'otp',        g:'Con códigos y accesos',    t:'Di un código de verificación (SMS, app o llamada) o aprobé un aviso de acceso' },
  { id:'download',   g:'Con mi dispositivo',       t:'Descargué un archivo o abrí un adjunto' },
  { id:'install',    g:'Con mi dispositivo',       t:'Instalé una app o le di permisos especiales (accesibilidad, administrador…)' },
  { id:'remote',     g:'Con mi dispositivo',       t:'Dejé que alguien controlara mi dispositivo a distancia (AnyDesk, TeamViewer…)' },
  { id:'docs',       g:'Con mis datos y por teléfono', t:'Envié fotos de mi DNI, pasaporte u otros datos personales' },
  { id:'call',       g:'Con mis datos y por teléfono', t:'Hablé con alguien que se hacía pasar por mi banco, la policía u otra empresa' },
  { id:'unsure',     g:'No lo sé',                 t:'No estoy seguro de qué llegué a hacer' }
];
const DEVICES = [ ['android','Android'], ['ios','iPhone / iPad'], ['windows','Windows'], ['mac','Mac'], ['unknown','Otro / no lo sé'] ];
const PHASES = [ ['now','Ahora mismo'], ['soon','Hoy, en cuanto puedas'], ['proof','Guarda pruebas y denuncia'], ['follow','Los próximos días'] ];
const CLEAN = {
  android:{ b:'Con el móvil sin conexión: desinstala la app desde Ajustes → Aplicaciones. Si no te deja, quita antes sus permisos de accesibilidad y de administrador del dispositivo, o reinicia en modo seguro y desinstálala desde ahí (la ruta exacta cambia según la marca). Después pasa Play Protect.', t:'Revisa servicios de accesibilidad, administradores del dispositivo, apps con superposición y certificados de usuario instalados.' },
  ios:    { b:'En iPhone/iPad es poco habitual que algo malicioso se instale fuera de la App Store, pero puede haber perfiles de configuración. Mira Ajustes → General → VPN y gestión de dispositivos y borra los que no reconozcas; desinstala apps que no instalaste tú y actualiza iOS.', t:'Revisa perfiles de configuración/MDM y certificados raíz instalados.' },
  windows:{ b:'Con el equipo sin conexión: desinstala el programa desde Configuración → Aplicaciones y pasa un análisis completo con Microsoft Defender (o tu antivirus); también existe el análisis sin conexión de Defender.', t:'Revisa carpeta de Inicio, claves Run, tareas programadas, servicios y extensiones del navegador.' },
  mac:    { b:'Revisa Aplicaciones y los ítems de inicio de sesión (Ajustes del Sistema → General), borra lo que no reconozcas, mira si hay perfiles instalados y pasa un antivirus de confianza (la ruta cambia según la versión de macOS).', t:'Revisa LaunchAgents/LaunchDaemons y perfiles de configuración.' },
  unknown:{ b:'Desinstala lo que no reconozcas y pasa un antivirus actualizado.', t:'Revisa persistencia según plataforma: inicio automático, tareas programadas, extensiones, perfiles y certificados.' }
};
const T = { // herramientas de Vigía a las que se puede saltar (no se envía nada)
  url:  { label:'Analizar el enlace con Vigía (sin abrirlo)', tab:'url' },
  file: { label:'Analizar el archivo con Vigía (sin abrirlo)', tab:'archivos' },
  apk:  { label:'Analizar el APK/IPA con Vigía', tab:'apps', submode:'file' }
};
const STEPS = [
 { id:'disconnect', phase:'now', ok:c=>c.deviceRisk, build:c=>({ title:'Corta la conexión del dispositivo afectado',
   basic: (c.has('remote')||c.has('install')) ? 'Activa el modo avión (o apaga Wi-Fi y datos) en el dispositivo afectado. Si hay algo instalado, así deja de comunicarse y de enviar tus datos.' : 'Si llegaste a abrir o ejecutar el archivo (no solo a descargarlo), activa el modo avión o apaga Wi-Fi y datos en ese dispositivo.',
   tech:['Es contención, no limpieza: no elimina nada. En un equipo de trabajo, avisa antes a tu equipo de TI.','Con sesión remota abierta: cierra la herramienta y, si puedes, desconecta cable o router.'] }) },
 { id:'remote_stop', phase:'now', ok:c=>c.has('remote'), build:()=>({ title:'Termina la sesión remota y quita la herramienta',
   basic:'Cierra el programa de control remoto, desinstálalo y no des más códigos de acceso a esa persona. Quien ha tenido el control puede haber hecho cosas que no ves: trata el dispositivo como comprometido.',
   tech:['Busca herramientas de acceso remoto, usuarios y tareas programadas que no reconozcas; cambia el acceso desatendido si lo había.'] }) },
 { id:'bank_call', phase:'now', ok:c=>c.money||c.has('otp')||c.has('remote'), build:c=>({ title:'Llama ya a tu banco',
   basic:'Cuanto antes llames, más margen hay para frenar operaciones. Usa el teléfono del reverso de la tarjeta o el de la web/app oficial, que buscas tú: nunca el de un mensaje ni el que te dio quien te contactó (el número que ves al recibir una llamada se puede falsear).',
   list:[ c.has('card')&&'Pide bloquear la tarjeta y que te envíen una nueva.', c.has('bank_login')&&'Pide bloquear el acceso a la banca online y cambiar tus claves y límites.', c.has('payment')&&'Pide que intenten detener o recuperar la operación. No hay garantía: Vigía no puede saber si se podrá.', c.has('otp')&&'Si el código era de una operación bancaria o de un pago (o no lo sabes), cuéntales cuál diste y para qué.', 'Pide que revisen movimientos recientes y pendientes, y anota la referencia de tu aviso.' ].filter(Boolean),
   tech:['Revisa dispositivos vinculados, beneficiarios guardados y límites en tu banca digital; elimina lo que no reconozcas.'] }) },
 { id:'call_hangup', phase:'now', ok:c=>c.has('call'), build:()=>({ title:'Cuelga y no devuelvas la llamada',
   basic:'Busca tú el teléfono oficial de la entidad y llama. Un banco, la policía o un servicio técnico no te pedirán por teléfono claves, códigos de verificación, que instales programas ni que muevas tu dinero a una «cuenta segura».' }) },
 { id:'passwords', phase:'soon', ok:c=>c.has('login')||c.has('bank_login')||c.has('otp')||c.deviceRisk||c.has('unsure'), build:c=>({ title:'Cambia tus contraseñas, empezando por el correo',
   basic:'Cambia primero la del correo (con él se restablecen casi todas las demás), luego banca, redes y tiendas, y cualquier sitio donde usaras la misma. Escribe tú la dirección oficial o usa su app, no enlaces de mensajes.'+(c.deviceRisk?' Hazlo desde un dispositivo NO afectado: el afectado podría capturar las nuevas.':''),
   list:['Usa una contraseña larga y distinta para cada servicio; un gestor de contraseñas ayuda.'],
   tech:['Tras cambiarla, cierra todas las sesiones y revoca apps/tokens conectados que no reconozcas.','Revisa en el correo reglas de reenvío o filtros, y teléfonos y correos de recuperación.','Si eran credenciales de desarrollo (API, repositorio, nube), rota claves y revisa su registro de accesos.'] }) },
 { id:'mfa', phase:'soon', ok:c=>c.has('login')||c.has('bank_login')||c.has('otp')||c.deviceRisk||c.has('unsure'), build:()=>({ title:'Activa o revisa la verificación en dos pasos',
   basic:'Actívala en correo, banca y redes, mejor con app autenticadora o llave de seguridad que por SMS. Revisa los dispositivos de confianza y elimina los que no reconozcas.',
   tech:['Las claves de acceso (passkeys) y las llaves FIDO2 resisten el phishing; un código por SMS o TOTP puede capturarse en una web falsa en tiempo real.'] }) },
 { id:'otp_review', phase:'soon', ok:c=>c.has('otp'), build:()=>({ title:'Revisa qué autorizó ese código',
   basic:'Mira si después llegaron avisos de nuevos accesos, dispositivos o pagos. Si era el código de WhatsApp o Telegram, comprueba «Dispositivos vinculados», cierra las sesiones que no reconozcas y activa la verificación en dos pasos de la app.' }) },
 { id:'link_only', phase:'soon', ok:c=>c.has('link'), build:()=>({ title:'Comprueba que el enlace no haya dejado nada',
   basic:'Abrir un enlace sin escribir ni descargar nada normalmente no basta para perder datos, pero no se puede descartar del todo. Cierra la pestaña, no vuelvas a abrirlo, mira que no se haya descargado nada y mantén navegador y sistema actualizados.',
   list:['Si la web te pidió permiso para enviarte notificaciones y aceptaste, retíralo en los ajustes del navegador.','Si te pidió instalar algo (app, extensión), marca también «Instalé una app».'],
   tech:['Guarda la URL completa como texto, sin abrirla; el módulo de enlaces de Vigía la analiza sin visitarla.'], tools:[T.url] }) },
 { id:'device_clean', phase:'soon', ok:c=>c.has('install')||c.has('remote')||c.has('download'), build:c=>({ title:'Limpia el dispositivo afectado',
   basic:CLEAN[c.device].b+(c.has('remote')||c.has('install')?' Si dudas, restablecer de fábrica (copiando solo fotos y documentos) es lo más seguro.':' Si el archivo llegó a ejecutarse, trátalo como una instalación.'),
   tech:[CLEAN[c.device].t,'Restaura solo datos, no ajustes ni apps, desde copias de seguridad.','Un antivirus sin detecciones no demuestra que el equipo esté limpio.'], tools:[c.has('install')&&T.apk, c.has('download')&&T.file].filter(Boolean) }) },
 { id:'download_file', phase:'soon', ok:c=>c.has('download'), build:()=>({ title:'Con el archivo descargado',
   basic:'No lo abras otra vez ni lo reenvíes. Si es un documento o PDF, no actives macros ni contenido si te lo pide.',
   tech:['Consérvalo sin abrir, en una carpeta aislada, por si te lo piden al denunciar; anota nombre, tamaño, fecha y SHA-256.','No lo subas a servicios públicos de análisis si contiene datos tuyos: el contenido puede ser accesible a terceros.'] }) },
 { id:'docs_protect', phase:'soon', ok:c=>c.has('docs'), build:()=>({ title:'Protege tus datos personales',
   basic:'Un documento de identidad en manos de un estafador puede servir para intentar suplantarte. No se «anula» por esto, pero conviene vigilar: avisa a tu banco y operadoras si lo compartiste con quien decía ser de ellos.',
   list:['Pide gratis tu informe de riesgos al Banco de España (CIRBE) para ver si hay préstamos o créditos a tu nombre.','Si te reclaman una deuda o un servicio que no reconoces, no lo ignores: contesta por escrito y denúncialo.'],
   tech:['Una foto del documento con un selfie (verificación de identidad) aumenta el riesgo de altas en tu nombre: vigila cuentas, líneas móviles y créditos.'], refs:['cirbe'] }) },
 { id:'unsure', phase:'soon', ok:c=>c.has('unsure'), build:()=>({ title:'Si no sabes qué llegaste a hacer',
   basic:'Marca arriba lo que te suene, aunque sea un «quizá»: el plan se amplía. Mientras, revisa los movimientos de tu banco, activa sus alertas y cambia la contraseña de tu correo.' }) },
 { id:'evidence', phase:'proof', ok:()=>true, build:()=>({ title:'Guarda las pruebas antes de borrar nada',
   basic:'Haz capturas del mensaje, correo o web, de los números y direcciones implicados, de los justificantes de pago y de las llamadas (fecha y hora). No borres el original ni reenvíes el enlace.',
   tech:['Enlace: URL completa como texto. Correo: fuente completa con cabeceras (.eml). SMS: remitente, hora y texto. Archivo: nombre, tamaño y SHA-256.','Guarda copias en un medio que controles.'] }) },
 { id:'report', phase:'proof', ok:()=>true, refs:['policia','guardia'], build:c=>({ title: c.minor ? 'Denunciar no suele ser necesario, pero puedes avisar' : 'Denuncia el hecho',
   basic: c.minor ? 'Si solo abriste un enlace y no ha pasado nada más, normalmente no hace falta denuncia. Si aun así quieres informar, la Policía Nacional y la Guardia Civil tienen canales para ello.'
     : 'Si hubo dinero, datos bancarios, suplantación o un dispositivo comprometido, denuncia ante la Policía Nacional, la Guardia Civil o la policía autonómica que te corresponda: la denuncia puede servirte para reclamar al banco. Algunos trámites online exigen ratificarla; consúltalo en su web.',
   list:['Si alguien te amenaza o chantajea con difundir datos o imágenes, no pagues, guarda las pruebas y denuncia. Si estás en peligro inmediato, llama al 112.'],
   tech:['INCIBE-CERT recibe incidentes en incidencias@incibe-cert.es; el 017 no es un canal de denuncia.'] }) },
 { id:'support_017', phase:'proof', ok:()=>true, refs:['incibe'], build:()=>({ title:'Pide orientación gratuita: 017 de INCIBE',
   basic:'Llama al 017 (gratuito y confidencial, todos los días de 8:00 a 23:00 según INCIBE) o escribe por WhatsApp al 900 116 117 (guárdalo antes en tus contactos) o por Telegram a @INCIBE017. Te orientan, pero no es un canal de denuncia ni pueden manejar tu dispositivo.' }) },
 { id:'claim_bank', phase:'follow', ok:c=>c.money||c.has('otp'), build:()=>({ title:'Reclama al banco por escrito',
   basic:'Además de la llamada, presenta la reclamación por escrito (app, web u oficina) y guarda el justificante, con fechas, horas y la denuncia si la tienes. Si no te responden o no estás de acuerdo, puedes acudir después al Banco de España, tras haber reclamado a la propia entidad. Que te devuelvan el dinero depende de cada caso (por ejemplo, de si autorizaste tú la operación): Vigía no puede decirlo.' }) },
 { id:'monitor', phase:'follow', ok:c=>!c.minor, build:()=>({ title:'Vigila durante las próximas semanas',
   basic:'Revisa movimientos y avisos de acceso con frecuencia. Desconfía de quien te contacte después ya sabiendo tus datos o te ofrezca «recuperar el dinero» a cambio de un pago: es una segunda estafa habitual.' }) }
];
const ids = new Set(ACTIONS.map(a=>a.id));
function buildPlan(selection, device){
  const s = new Set([...(selection||[])].filter(x=>ids.has(x)));
  if(!s.size) return { empty:true, selection:[], steps:[], phases:[] };
  const dev = DEVICES.some(d=>d[0]===device) ? device : 'unknown';
  const c = { s, has:x=>s.has(x), device:dev, money:s.has('card')||s.has('payment')||s.has('bank_login'), deviceRisk:s.has('remote')||s.has('install')||s.has('download') };
  c.minor = [...s].every(x=>x==='link');
  const steps = STEPS.filter(d=>d.ok(c)).map(d=>{ const b=d.build(c); return { id:d.id, phase:d.phase, title:b.title, basic:b.basic, list:b.list||[], tech:b.tech||[], tools:b.tools||[], refs:(d.refs||[]).map(k=>REFS[k]) }; });
  const phases = PHASES.map(([id,title])=>({ id, title, steps:steps.filter(x=>x.phase===id) })).filter(p=>p.steps.length);
  return { empty:false, selection:ACTIONS.filter(a=>s.has(a.id)).map(a=>a.id), device:dev, steps, phases };
}
const needsDevice = sel => ['remote','install','download'].some(x=>sel.includes(x));
const E = s => (typeof escapeHtml==='function' ? escapeHtml(s) : String(s).replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m])));
const $ = id => document.getElementById(id);
const st = { active:false, keep:false };

// v243 — Sencillo: un tema cada vez. Técnico: los seis grupos. Son las mismas casillas, así que la selección se conserva.
const THEMES = [...new Set(ACTIONS.map(a=>a.g))];
let theme = -1;
const icon = i => `<i class="sv-icon sv-i${i+1}" aria-hidden="true"></i>`;
const svTitles = ['Enlace o página web','Dinero y banca','Códigos de acceso','Archivos y dispositivos','Datos y llamadas','No lo sé'];
const svHints = ['Abrí un enlace o escribí una contraseña','Tarjeta, claves bancarias o pagos','Compartí un código o acepté un aviso','Descarga, instalación o acceso remoto','Documentos o una llamada sospechosa','No recuerdo exactamente qué hice'];
const svLabel = i => '<span>'+E(svTitles[i])+'<span class="sv-hint">'+E(svHints[i])+'</span></span>';
function renderForm(){
  $('ir-options').innerHTML = THEMES.map((g,i)=>`<details class="sv-group"><summary>${icon(i)}${svLabel(i)}<small></small></summary>${ACTIONS.filter(a=>a.g===g).map(a=>`<label class="ir-opt"><input type="checkbox" name="ir-act" value="${a.id}"><span>${E(a.t)}</span></label>`).join('')}</details>`).join('');
  $('ir-device-options').innerHTML = DEVICES.map(d=>`<label class="ir-opt"><input type="radio" name="ir-dev" value="${d[0]}"><span>${E(d[1])}</span></label>`).join('');
}
const guided = () => !document.body.classList.contains('mode-avanzado');
function draw(){
  const start = guided() && theme < 0, groups = [...$('ir-options').children];
  groups.forEach((d,i)=>{ d.hidden = guided() && i!==theme; d.open = !guided() || i===theme; });
  $('sv-tiles').hidden = !start; $('sv-back').hidden = !guided() || start;
  $('sv-lead').textContent = !guided() ? 'Marca todo lo que recuerdes. También puedes elegir «No lo sé».' : start ? 'Elige lo que más te preocupa. Después puedes añadir otras situaciones.' : 'Marca todo lo que corresponda. Puedes ver tu plan cuando quieras.';
  $('sv-stage').textContent = !guided() ? '' : start ? '1 · Elige un tema' : '2 · Marca lo que hiciste';
  $('sv-title').textContent = start ? '¿Por dónde empezamos?' : '¿Qué ha pasado?';
  const order = [1,0,2,3,4,5];
  $('sv-tiles').innerHTML = order.map(i=>{ const n = groups[i].querySelectorAll(':checked').length; return `<button type="button" class="sv-tile" data-theme="${i}">${icon(i)}${svLabel(i)}<small>${n?'✓ '+n:'<svg class="vg-arrow vg-arrow--text" aria-hidden="true" focusable="false"><use href="#icon-arrow-right"></use></svg>'}</small></button>`; }).join('');
  syncDevice();
}
function goTheme(i){
  const prev = theme; theme = i; draw();
  const el = i<0 ? $('sv-tiles').querySelector(`[data-theme="${prev}"]`) : $('ir-options').children[i].querySelector('summary');
  if(el) el.focus();
}
const selected = () => [...document.querySelectorAll('input[name="ir-act"]:checked')].map(i=>i.value);
const device = () => (document.querySelector('input[name="ir-dev"]:checked')||{}).value || 'unknown';
function syncDevice(){
  const sel = selected();
  $('ir-show-btn').disabled = !sel.length;
  [...$('ir-options').children].forEach(d=>{ const n = d.querySelectorAll(':checked').length; d.querySelector('small').textContent = n?'✓ '+n:''; });
  $('sv-count').textContent = sel.length ? (sel.length===1 ? '1 opción marcada' : sel.length+' opciones marcadas') : '';
  $('ir-device').hidden = !needsDevice(sel) || (guided() && theme>=0 && theme!==THEMES.indexOf(ACTIONS.find(a=>a.id==='install').g));
}
function stepHtml(s){
  const li = s.list.length ? `<ul>${s.list.map(x=>`<li>${E(x)}</li>`).join('')}</ul>` : '';
  const te = s.tech.length ? `<details class="only-avanzado ir-tech"><summary>Detalle técnico</summary><ul>${s.tech.map(x=>`<li>${E(x)}</li>`).join('')}</ul></details>` : '';
  const rf = s.refs.length ? `<div class="ir-refs">${s.refs.map(r=>`<a href="${E(r.href)}" target="_blank" rel="noopener noreferrer" data-vg-nav="info">${E(r.label)} ↗</a>`).join('')}</div>` : '';
  const tl = s.tools.length ? `<div class="ir-tools">${s.tools.map(t=>`<button type="button" class="btn ghost ir-tool" data-tab="${t.tab}"${t.submode?` data-submode="${t.submode}"`:''}>${E(t.label)}</button>`).join('')}</div>` : '';
  return `<li class="ir-step"><div class="ir-step-title">${E(s.title)}</div><p>${E(s.basic)}</p>${li}${te}${tl}${rf}</li>`;
}
function renderPlan(){
  const sel = selected(), out = $('ir-results');
  if(!sel.length){ out.innerHTML = '<p class="hint ir-warn" role="alert">Marca al menos una opción (aunque no estés seguro) para ver tu plan.</p>'; return; }
  const p = buildPlan(sel, device());
  $('sv-work').hidden = true;
  const mine = p.selection.map(id=>ACTIONS.find(a=>a.id===id).t);
  out.innerHTML = `<div class="sv-plan"><div class="sv-actions"><button type="button" class="btn ghost" id="sv-edit"><svg class="vg-arrow vg-arrow--text" aria-hidden="true" focusable="false"><use href="#icon-arrow-left"></use></svg>Cambiar respuestas</button><button type="button" class="btn ghost" id="ir-reset-btn">Empezar de nuevo</button></div><h3 id="ir-plan-title" tabindex="-1" class="ir-h">Tu plan, por orden de urgencia</h3>
    <p class="hint">Es una guía general basada solo en lo que has marcado. Vigía no sabe qué ha ocurrido en realidad: este plan no confirma ni descarta que haya habido daño y no sustituye a tu banco, a la policía ni a un profesional. Contactos y enlaces comprobados en las webs oficiales el ${CHECKED}; pueden cambiar.</p>
    <p class="hint"><b>Has marcado:</b> ${mine.map(E).join(' · ')}</p>
    ${p.phases.map(ph=>`<h4 class="ir-phase">${E(ph.title)}</h4><ol class="ir-steps">${ph.steps.map(stepHtml).join('')}</ol>`).join('')}
    </div>`;
  $('sv-edit').addEventListener('click', ()=>{
    $('sv-work').hidden = false;
    out.replaceChildren();
    const focus = guided() && theme<0 ? $('sv-tiles').querySelector('button') : $('ir-options').querySelector('details:not([hidden]) summary');
    if(focus) focus.focus();
  });
  const t = $('ir-plan-title'); if(t){ t.focus({preventScroll:true}); out.scrollIntoView({behavior: matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth', block:'start'}); }
}
function reset(){
  $('sv-work').hidden = false;
  document.querySelectorAll('input[name="ir-act"],input[name="ir-dev"]').forEach(i=>{ i.checked = false; });
  const r = $('ir-results'); if(r) r.innerHTML = '';
  theme = -1; draw();
}
function init(){
  if(!$('ir-options')) return;
  renderForm(); draw();
  $('sv-tiles').addEventListener('click', e=>{ const b = e.target.closest('.sv-tile'); if(b) goTheme(+b.dataset.theme); });
  $('sv-back').addEventListener('click', ()=>goTheme(-1));
  let was = guided();
  new MutationObserver(()=>{ if(guided()!==was){ was = guided(); theme = -1; draw(); } }).observe(document.body, { attributes:true, attributeFilter:['class'] });
  $('ir-options').addEventListener('change', syncDevice);
  $('ir-show-btn').addEventListener('click', renderPlan);
  $('ir-clear-btn').addEventListener('click', reset);
  document.addEventListener('click', e=>{
    if(e.target.closest('#ir-reset-btn')){ reset(); const f = (guided() ? $('sv-tiles') : $('ir-options')).querySelector('button,summary'); if(f) f.focus(); return; }
    const tool = e.target.closest('.ir-tool');
    if(tool){ st.keep = true; activateTab(tool.dataset.tab, tool.dataset.submode); return; }
    if(e.target.closest('.ir-open-from-result')) activateTab('incidente');
  });
}
// Llamado desde applyTabState: al salir del asistente se borra lo marcado (salvo al saltar a una herramienta, para poder volver).
window.vigiaIncidentOnTab = function(name){
  if(name==='incidente'){ st.active = true; st.keep = false; }
  else if(st.active){ st.active = false; if(!st.keep) reset(); }
};
window.VigiaIncident = { buildPlan, ACTIONS, DEVICES, STEPS: STEPS.map(s=>s.id), REFS, CHECKED };
if(document.readyState==='loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
