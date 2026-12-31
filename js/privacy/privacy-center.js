(self.__vigiaParts = self.__vigiaParts || []).push('privacy/privacy-center@v242');
/* =========================================================================
   v209 — CENTRO DE PRIVACIDAD (núcleo)
   Un único punto de decisión para todo lo que puede salir del dispositivo y para lo que se guarda en él.
   - Registro cerrado de servicios externos (EXTERNAL_PROVIDERS): proveedor, dominio, finalidad y datos que se envían.
   - requestExternalConsent(): TODA consulta externa (fetchExternalText), descarga de componentes (CDN), STUN de WebRTC y el
     formulario de contacto pasan por aquí. Un destino que no esté en el registro se rechaza.
   - Modo exclusivamente local (no hace NINGUNA consulta externa) separado de «no guardar historial».
   - Redacción de URLs antes de enviarlas fuera (usuario:contraseña@, valores sensibles de la query, fragmento).
   - Historial: saneado antes de persistir, retención configurable, borrado por tramos y borrado total.
   - Datos temporales: URLs de objeto (blob:), informes en memoria y cachés de correo se liberan cuando dejan de usarse.
   - Exportación anonimizada (reglas automáticas: NO garantizan anonimato completo; la interfaz lo dice).
   Todo el estado nuevo vive en localStorage con prefijo «vigia_» (solo ajustes, nunca contenido analizado) o en memoria. */

const PRIV_KEYS = Object.freeze({
  privateMode:'vigia_private_mode', localOnly:'vigia_local_only', blocked:'vigia_blocked_providers',
  retentionDays:'vigia_retention_days', historyMax:'vigia_history_max', history:'vigia_history'
});
/* v216 — Historial opt-in para instalaciones NUEVAS: sin ninguna clave previa de Vigía en este navegador, el historial nace
   desactivado («No guardar historial» marcado) y, cuando se active, con 30 días y 100 análisis. Una instalación anterior (con
   cualquier clave «vigia…» guardada) conserva exactamente lo que tenía: no se cambia ninguna elección. */
const PRIV_INSTALL_KEY = 'vigia_install_kind';
const PRIV_NEW_INSTALL_DEFAULTS = Object.freeze({ retentionDays:30, historyMax:100 });
function privInstallKind(){ return privGet(PRIV_INSTALL_KEY); }
function privIsExistingInstall(){
  try{ for(let i = 0; i < localStorage.length; i++){ const k = localStorage.key(i); if(k && /^vigia/i.test(k) && k !== PRIV_INSTALL_KEY) return true; } }catch(_){ /* sin almacenamiento */ }
  return false;
}
function privApplyInstallDefaults(force){
  try{
    if(!force && privInstallKind()) return privInstallKind();
    if(!force && privIsExistingInstall()){ privSet(PRIV_INSTALL_KEY, 'existing'); return 'existing'; }
    privSet(PRIV_INSTALL_KEY, 'new');
    privSet(PRIV_KEYS.privateMode, '1');
    privSet(PRIV_KEYS.retentionDays, String(PRIV_NEW_INSTALL_DEFAULTS.retentionDays));
    privSet(PRIV_KEYS.historyMax, String(PRIV_NEW_INSTALL_DEFAULTS.historyMax));
    return 'new';
  }catch(_){ return null; }
}
const PRIV_RETENTION_OPTIONS = Object.freeze([[0,'Sin límite de tiempo'],[1,'1 día'],[7,'7 días'],[30,'30 días'],[90,'90 días'],[365,'1 año']]);
const PRIV_HISTORY_MAX_OPTIONS = Object.freeze([50,100,300]);
const PRIV_CONSENT_WINDOW_MS = 120000;   // «Permitir esta vez»: cubre las varias peticiones de UNA comprobación completa
const PRIV_REPORT_GRACE_MS = 20000;      // un informe recién registrado no se poda aunque aún no esté pintado
const PRIV_REPORT_MAX = 60;

function privGet(k){ try{ return localStorage.getItem(k); }catch(_){ return null; } }
function privSet(k, v){ try{ localStorage.setItem(k, v); return true; }catch(_){ return false; } }
function privRemove(k){ try{ localStorage.removeItem(k); }catch(_){ /* sin almacenamiento */ } }
function privEsc(s){ return (typeof escapeHtml === 'function') ? escapeHtml(s) : String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function privError(code, msg){
  if(typeof extError === 'function') return extError(code, msg);
  const e = new Error(msg); e.extCode = code; return e;
}
const PRIV_BLOCK_CODES = Object.freeze(['local_only','blocked','consent_denied','unknown_provider','revoked','private_target']);
/* Para los .catch() que convierten un fallo de red en «sin datos»: un error de PRIVACIDAD (sin permiso, bloqueado, modo local) no es un fallo
   de red ni «no hay resultados»; se propaga para que la pantalla diga que NO se ha consultado. */
function privBlockLead(err){ return (err && err.extCode === 'revoked') ? 'Consulta cancelada (' : 'No se ha enviado ninguna consulta ('; }
function extSwallow(fallback){ return e => { if(isPrivacyBlockError(e)) throw e; return fallback; }; }
function isPrivacyBlockError(err){ return !!(err && PRIV_BLOCK_CODES.indexOf(err.extCode) >= 0); }

function isLocalOnlyMode(){ return privGet(PRIV_KEYS.localOnly) === '1'; }
privApplyInstallDefaults();   // v216: antes de cualquier saveHistory()

/* ---------------------------- Registro de proveedores ---------------------------- */
const EXTERNAL_PROVIDERS = Object.freeze({
  cloudflare_doh: { kind:'query', name:'Cloudflare · DNS sobre HTTPS', hosts:['cloudflare-dns.com'],
    purpose:'Resolver registros DNS (A, AAAA, MX, TXT, DNSSEC…) y comprobar listas de bloqueo públicas (DNSBL) del dominio o la IP analizados.',
    sends:'El nombre que se consulta (el dominio, o la IP invertida junto al nombre de cada lista DNSBL) y el tipo de registro.',
    notes:'Cloudflare ve también tu dirección IP, como cualquier sitio web al que te conectas.' },
  rdap: { kind:'query', name:'rdap.org · registro WHOIS (RDAP)', hosts:['rdap.org'],
    purpose:'Ver quién registró un dominio o a quién pertenece un bloque de IP (contacto de abuso, fechas).',
    sends:'El dominio o la IP consultados.',
    notes:'rdap.org redirige tu consulta al registro autoritativo (Verisign, RIPE, ARIN, un registrador…), que recibe también ese dominio o IP y tu dirección IP. Es la ÚNICA excepción en la que Vigía deja que el navegador siga una redirección (el destino real lo decide rdap.org y no se conoce antes de enviar); Vigía solo comprueba después que sea HTTPS y público, lo cual no impide que el envío ya se haya producido.',
    followRedirects:true },
  crtsh: { kind:'query', name:'crt.sh · Certificate Transparency', hosts:['crt.sh'],
    purpose:'Contar los certificados TLS emitidos para un dominio y buscar dominios con nombres parecidos a una marca.',
    sends:'El dominio, o el nombre de marca que se busca entre los certificados.', notes:'' },
  urlscan: { kind:'query', name:'urlscan.io · búsqueda de análisis públicos', hosts:['urlscan.io'],
    purpose:'Buscar si el dominio ya aparece en análisis públicos previos (solo consulta; no se lanza ningún escaneo).',
    sends:'El dominio buscado.', notes:'' },
  scanmalware: { kind:'query', name:'ScanMalware.com · historial de análisis públicos', hosts:['scanmalware.com'],
    purpose:'Ver si el dominio ya tiene análisis PÚBLICOS previos en ScanMalware y leer el resumen (fecha y clasificación del propio servicio) del más reciente. Solo lectura: Vigía no envía ninguna URL para que la escaneen.',
    sends:'Solo el dominio registrable (p. ej. «ejemplo.com»): nunca el subdominio, la ruta, los parámetros, el fragmento ni credenciales de la URL. Dos peticiones GET: la lista de análisis del dominio y el resumen del más reciente. Si pides la comprobación de una IP pública (IPv4), se envía solo esa IP en una petición GET (búsqueda por IP).',
    notes:'ScanMalware (Triop AB, Suecia; detrás de Cloudflare) registra tu IP y lo que consultas durante unos 14-30 días, y los dominios consultados pueden entrar en una lista interna que usa para decidir qué analiza su propio escáner (esos análisis son «no listados»). Si el dominio es privado o propio de una persona, plantéate no consultarlo. Solo se ven análisis públicos: que no haya ninguno no significa que nunca se haya analizado. No se usa ni se pide clave de API.' },
  circl_hashlookup: { kind:'query', name:'CIRCL hashlookup · archivos conocidos (hash)', hosts:['hashlookup.circl.lu'],
    purpose:'Comprobar si el hash SHA-256 de un archivo que has analizado figura en las bases de archivos conocidos de CIRCL (NSRL, paquetes de distribuciones Linux, CDNJS, compilaciones de Windows…). Solo lectura.',
    sends:'Solo el hash SHA-256 (64 caracteres) calculado en tu dispositivo: nunca el nombre, el tamaño ni el contenido del archivo. Una petición GET.',
    notes:'CIRCL (CERT de Luxemburgo) ve tu IP y el hash consultado. Un hash puede identificar un archivo concreto, también uno privado o interno: si el archivo es confidencial, plantéate no consultarlo. Los datos son de CIRCL (licencia CC-BY; referencia: circl.lu/services/hashlookup) y el servicio es gratuito «a mejor esfuerzo». Su política de registros no se ha verificado desde Vigía: consúltala en circl.lu/privacy.' },
  greynoise_community: { kind:'query', name:'GreyNoise Community · actividad de escaneo de una IP', hosts:['api.greynoise.io'],
    purpose:'Comprobar si GreyNoise ha observado una IP pública escaneando internet o si es un servicio de negocio conocido (solo lectura, sin clave).',
    sends:'Solo la IP pública (IPv4) que analizas, en una petición GET: nunca el dominio, la URL ni otros datos. Solo IPv4 enrutable.',
    notes:'GreyNoise ve también tu dirección IP. Sin clave, el servicio limita las consultas diarias por IP de origen (su documentación muestra cifras distintas según la página). Términos de uso propietarios de GreyNoise. «Observada escaneando» no significa «comprometida».' },
  ripestat: { kind:'query', name:'RIPEstat · ASN y prefijo de una IP', hosts:['stat.ripe.net'],
    purpose:'Ver qué red (ASN, titular y prefijo) anuncia una IP pública en el enrutamiento de internet (solo lectura, sin clave).',
    sends:'Solo la IP pública que analizas y el identificador de aplicación «vigia-pwa» (lo pide su documentación para uso regular), en una petición GET.',
    notes:'El RIPE NCC ve tu dirección IP. Sus condiciones de uso permiten el análisis de red y restringen la reutilización comercial; Vigía es gratuita. El titular de un ASN no indica quién usa la IP.' },
  internetdb: { kind:'query', name:'InternetDB de Shodan · exposición observada de una IP', hosts:['internetdb.shodan.io'],
    purpose:'Ver los puertos, nombres y CVE asociados que Shodan observó en su último rastreo de una IP pública (datos pasivos; Vigía no escanea nada).',
    sends:'Solo la IP pública (IPv4) que analizas, en una petición GET.',
    notes:'Shodan ve tu dirección IP. Datos de actualización semanal, que pueden estar obsoletos; los CVE son inferidos. Gratuito solo para uso no comercial. Úsalo para infraestructura propia o que estés autorizado a revisar.' },
  pwned_passwords: { kind:'query', name:'Pwned Passwords (Have I Been Pwned) · contraseñas filtradas', hosts:['api.pwnedpasswords.com'],
    purpose:'Comprobar si una contraseña que escribes tú figura en las listas de contraseñas filtradas de Have I Been Pwned. Solo lectura, sin cuenta ni clave (v230).',
    sends:'Solo los 5 primeros caracteres de la huella SHA-1 de la contraseña, calculada en tu dispositivo, en una petición GET con la cabecera de relleno «Add-Padding». La contraseña, el resto de la huella y tus análisis no salen del dispositivo: la comparación se hace aquí.',
    notes:'Have I Been Pwned (detrás de Cloudflare) ve tu dirección IP y ese prefijo, que corresponde a cientos de contraseñas distintas. Que una contraseña NO aparezca no significa que sea segura, y «no disponible» no significa «no filtrada». Úsalo con contraseñas que ya tengas o que pienses usar; si crees que tu dispositivo está comprometido, no escribas contraseñas en él. Para este servicio no hay permiso de 30 min: se pregunta en cada comprobación.',
    perOperation:true },
  redirectcheck: { kind:'query', name:'redirectcheck.org · trazado de redirecciones', hosts:['redirectcheck.org'],
    purpose:'Seguir la cadena de redirecciones de un enlace acortado hasta su destino final.',
    sends:'La dirección completa del enlace, SIN usuario:contraseña@, SIN el fragmento (#…) y con los valores sensibles de los parámetros sustituidos por «REDACTED».',
    notes:'Para seguir las redirecciones, SU servidor visita el enlace: el sitio de destino verá una visita desde ese servicio. Con enlaces de un solo uso (restablecer contraseña, confirmar cuenta) eso podría gastarlos; con los valores sensibles eliminados el resultado también puede diferir del real.' },
  ipify: { kind:'query', name:'ipify.org · tu IP pública', hosts:['api.ipify.org'],
    purpose:'Averiguar qué dirección IP pública ve internet cuando te conectas.',
    sends:'Ningún dato tuyo, salvo el hecho de conectarte (el servicio responde con la IP desde la que le llega la petición).', notes:'' },
  ipapi: { kind:'query', name:'ipapi.co · geolocalización de una IP', hosts:['ipapi.co'],
    purpose:'Ver el país, la ciudad aproximada y la organización asociados a una IP.',
    sends:'La IP consultada.', notes:'' },
  binlist: { kind:'query', name:'binlist.net · banco emisor (BIN)', hosts:['lookup.binlist.net','binlist.net'],
    purpose:'Identificar el banco y el tipo de una tarjeta a partir de sus primeros dígitos.',
    sends:'Solo los primeros dígitos (BIN) de la tarjeta; nunca el número completo.', notes:'' },
  itunes: { kind:'query', name:'Apple · API pública de iTunes (buscar una app)', hosts:['itunes.apple.com'],
    purpose:'Buscar una app de iOS en la tienda oficial para comprobar quién la publica de verdad.',
    sends:'El identificador de la app o el texto de búsqueda que has escrito. Apple ve también tu dirección IP.',
    notes:'Consulta directa a Apple, sin intermediarios (v221: ya no se usa un proxy público). Si el navegador la bloquea —Apple no documenta que permita este uso desde una página web (CORS)—, Vigía no recurre a otro servicio: te ofrece abrir tú la consulta.' },
  formspree: { kind:'query', name:'Formspree · formulario de contacto', hosts:['formspree.io'],
    purpose:'Enviar el mensaje que escribes en el formulario de contacto.',
    sends:'Los campos del formulario tal como los has escrito (nombre, correo si lo indicas, mensaje).',
    notes:'No pegues aquí contraseñas, códigos, tokens ni datos bancarios.' },
  webrtc_stun: { kind:'query', name:'Google · servidor STUN (WebRTC)', hosts:['stun.l.google.com'],
    purpose:'Descubrir con qué direcciones IP sale tu navegador a internet, para ver si una videollamada (WebRTC) las revela.',
    sends:'Una solicitud STUN estándar (UDP, puerto 19302); el servidor ve tu IP pública y responde con ella.', notes:'' },
  cdn_cdnjs: { kind:'library', name:'cdnjs · componentes de la app', hosts:['cdnjs.cloudflare.com'],
    purpose:'Descargar un componente de Vigía: Tesseract.js (OCR), que se baja bajo demanda solo si la copia autohospedada (vendor/tesseract/) no está disponible, o —solo si la copia que acompaña a Vigía no está disponible— JSZip (leer APK/IPA/ZIP/Office).',
    sends:'No se envía nada de lo que analizas. El servidor ve tu IP, tu navegador y que has pedido ese componente.', notes:'Se comprueba con SRI (integridad) cuando el navegador lo permite.' },
  cdn_jsdelivr: { kind:'library', name:'jsDelivr · componentes de la app', hosts:['cdn.jsdelivr.net'],
    purpose:'Descargar, para el OCR y solo si la copia autohospedada no está disponible, el worker, el núcleo WebAssembly y los datos de idioma de Tesseract.js y —solo si la copia que acompaña a Vigía no está disponible— jsPDF (exportar PDF) o jsQR (lector de QR).',
    sends:'No se envía nada de lo que analizas. El servidor ve tu IP, tu navegador y que has pedido esos componentes.', notes:'Los recursos que Tesseract.js descarga dentro de su worker no pueden llevar SRI (limitación del navegador).' }
});
const PRIV_PROVIDER_IDS = Object.freeze(Object.keys(EXTERNAL_PROVIDERS));

/* ============================================================================================================================
   v215 — Enlaces externos centralizados. Hasta v214 había ~17 enlaces <a target="_blank"> repartidos por el código, con direcciones
   construidas a mano (dominio, IP, hash, número de teléfono) y sin pasar por la política de privacidad. Ahora:
   · EXTERNAL_NAV es el registro cerrado de destinos de NAVEGACIÓN VOLUNTARIA (distinta de la consulta integrada de EXTERNAL_PROVIDERS:
     aquí es el navegador del usuario el que abre la web, no Vigía quien la consulta).
   · privNavLink() valida el destino (https, sin credenciales, dominio del registro) y siempre añade noopener noreferrer.
   · Los enlaces que llevan datos del análisis (data:true) NO se abren directamente: un diálogo muestra proveedor, dirección completa y
     qué datos viajan; en «modo exclusivamente local» se bloquean (solo se puede copiar la dirección).
   · No se generan enlaces con nombres/IP de redes internas.
   Limitación: un enlace abierto con clic central o menú contextual sigue siendo una decisión del navegador; el de clic central se intercepta.
   ============================================================================================================================ */
const EXTERNAL_NAV = Object.freeze({
  virustotal:   { data:true, name:'VirusTotal', hosts:['virustotal.com'], sends:'El dominio, la IP o el hash SHA-256 del archivo que aparece en la dirección. El hash puede identificar un archivo concreto.' },
  bazaar:       { data:true, name:'MalwareBazaar (abuse.ch)', hosts:['bazaar.abuse.ch'], sends:'El hash SHA-256 del archivo que aparece en la dirección. El hash puede identificar un archivo concreto.' },
  circl_hashlookup: { data:true, name:'CIRCL hashlookup (consulta en el navegador)', hosts:['hashlookup.circl.lu'], sends:'El hash SHA-256 del archivo que aparece en la dirección. El hash puede identificar un archivo concreto.' },
  urlscan:      { data:true, name:'urlscan.io', hosts:['urlscan.io'], sends:'El dominio analizado.' },
  scanmalware:  { data:true, name:'ScanMalware', hosts:['scanmalware.com'], sends:'El dominio analizado (búsqueda).' },
  gtransparency:{ data:true, name:'Google Transparency Report', hosts:['transparencyreport.google.com'], sends:'El dominio analizado.' },
  whois:        { data:true, name:'who.is (Whois)', hosts:['who.is'], sends:'El dominio analizado.' },
  crtsh:        { data:true, name:'crt.sh', hosts:['crt.sh'], sends:'El dominio analizado.' },
  abuseipdb:    { data:true, name:'AbuseIPDB', hosts:['abuseipdb.com'], sends:'La IP analizada.' },
  shodan:       { data:true, name:'Shodan', hosts:['shodan.io'], sends:'La IP analizada.' },
  ipinfo:       { data:true, name:'IPinfo', hosts:['ipinfo.io'], sends:'La IP analizada.' },
  googleplay:   { data:true, name:'Google Play', hosts:['play.google.com'], sends:'El nombre del paquete de la app o el texto buscado.' },
  exodus:       { data:true, name:'εxodus Privacy', hosts:['exodus-privacy.eu.org'], sends:'El nombre del paquete de la app (aparece en la dirección).' },
  appstore:     { data:true, name:'App Store / API pública de Apple (en el navegador)', hosts:['apps.apple.com','itunes.apple.com'], sends:'El identificador numérico de la app o el texto buscado, que aparece en la dirección. Apple ve también tu IP.' },
  google:       { data:true, name:'Google (búsqueda)', hosts:['google.com'], sends:'El texto buscado: puede ser un número de teléfono completo o el nombre de una app. Google lo recibe junto con tu IP.' },
  greynoise:    { data:true, name:'GreyNoise Visualizer', hosts:['viz.greynoise.io'], sends:'La IP analizada.' },
  ripestat:     { data:true, name:'RIPEstat', hosts:['stat.ripe.net'], sends:'La IP analizada.' },
  internetdb:   { data:true, name:'InternetDB de Shodan (JSON)', hosts:['internetdb.shodan.io'], sends:'La IP analizada.' },
  threatfox:    { data:true, name:'ThreatFox (abuse.ch)', hosts:['threatfox.abuse.ch'], sends:'La IP analizada (búsqueda de indicadores).' },
  /* v229 — Herramientas externas de dominio: SOLO acceso manual. Ninguna tiene API usable desde un navegador sin clave privada
     (URLVoid y SSL Labs v4 exigen cuenta/clave; la API de Security Headers es de pago; el alta de PhishTank está cerrada). */
  urlvoid:      { data:true, name:'URLVoid (reputación de un dominio, consulta histórica)', hosts:['urlvoid.com'], sends:'El dominio analizado, que aparece en la dirección (…/scan/<dominio>/). Es una consulta de reputación en listas; no es un análisis de seguridad completo y el informe puede quedar visible en su web.' },
  phishtank:    { data:false, name:'PhishTank (base de phishing comunitaria, consulta histórica)', hosts:['phishtank.com'], sends:'Nada de tu análisis: la página se abre sin dirección. Si quieres comprobar un enlace, lo pegas tú; la dirección completa puede contener datos personales, así que valora quitar lo que viene tras «?».' },
  ssllabs:      { data:true, active:true, name:'Qualys SSL Labs (prueba de TLS)', hosts:['ssllabs.com'], sends:'El dominio analizado (…?d=<dominio>), con «hideResults=on» para que no aparezca en el listado público.' },
  securityheaders:{ data:true, active:true, name:'Security Headers (cabeceras HTTP)', hosts:['securityheaders.com'], sends:'El dominio analizado (…?q=<dominio>), con «hide=on» para que no aparezca en el listado público.' },
  /* v230 — apoyo técnico: accesos MANUALES (sin API ni clave; Vigía no consulta nada por sí misma). */
  mxtoolbox:    { data:true, name:'MXToolbox (listas de bloqueo)', hosts:['mxtoolbox.com'], sends:'La IP o el dominio analizados (aparecen en la dirección). Al abrir la página, MXToolbox INICIA la comprobación en su lista de bloqueos.' },
  viewdns:      { data:true, name:'ViewDNS.info (IP inversa e historial de IP)', hosts:['viewdns.info'], sends:'La IP o el dominio analizados (aparecen en la dirección).' },
  cyberchef:    { data:false, name:'CyberChef (decodificar texto, herramienta de GCHQ)', hosts:['gchq.github.io'], sends:'Nada de tu análisis: Vigía abre la página vacía. Lo que pegues allí se procesa en tu navegador; no uses direcciones con «#input=», porque el contenido quedaría en el historial del navegador.' },
  /* v220 — Email, SMS & Phone Intelligence: accesos MANUALES. Vigía no consulta nada por sí misma en ninguno de los tres. */
  internetnl:   { data:true, name:'Internet.nl (prueba de correo de un dominio)', hosts:['internet.nl'], sends:'El dominio de correo que aparece en la dirección (…/mail/<dominio>/). Al abrir esa página, Internet.nl INICIA una prueba activa del dominio: sus servidores consultan el DNS del dominio y se conectan a los servidores de correo del dominio (SPF, DKIM, DMARC, DNSSEC, STARTTLS, DANE…). El informe tiene un enlace permanente que cualquiera con la dirección puede abrir. No se envía el mensaje, la dirección de correo completa, las cabeceras ni los adjuntos. Úsalo solo con dominios que tengas motivo para comprobar.' },
  cnmc:         { data:false, name:'CNMC · numeración y portabilidad (España)', hosts:['numeracionyoperadores.cnmc.es'], sends:'Nada de tu análisis: Vigía no pasa el número. Escribes tú el número en esa página; el servicio tiene un límite diario de consultas y no admite consultas automáticas.' },
  hibp:         { data:false, name:'Have I Been Pwned (solo cuentas propias)', hosts:['haveibeenpwned.com'], sends:'Nada de tu análisis: Vigía no pasa ninguna dirección. Si compruebas una cuenta, la escribes tú en esa página.' },
  info:         { data:false, name:'Páginas informativas (sin datos de tu análisis)', hosts:['incibe.es','github.com','jorgebayanescobar.es','dnsleaktest.com','browserleaks.com','policia.es','guardiacivil.sede.gob.es','bde.es','listaspam.com','apple.com','scanmalware.com','circl.lu','internet.nl'], sends:'Nada de tu análisis: la dirección es fija o procede de un servicio ya consultado.' }
});
function privNavAllowed(dest, url){
  const d = EXTERNAL_NAV[dest];
  return d ? safeHttpUrl(url, { hosts: d.hosts }) : null;
}
/* v232 (B08) — Enlaces externos.
   · Destino SIN datos del análisis (data:false: páginas informativas, CyberChef vacío, PhishTank sin dirección…): enlace <a> normal con noopener noreferrer.
   · Destino QUE RECIBE datos del análisis (data:true): NUNCA un <a href> con los datos. Se genera un <button type="button"> accesible (teclado y lector de pantalla)
     que solo lleva una ficha en memoria { destino, dato, constructor }. Así el dato no aparece en el DOM, ni en «copiar dirección del enlace», ni en el menú contextual,
     ni en el clic central, el arrastre, la vista previa del navegador o las extensiones que leen enlaces.
   · La dirección se CONSTRUYE después del consentimiento (botón «Abrir» o «Copiar dirección» del diálogo) y se vuelve a validar entonces: proveedor del registro, https,
     sin credenciales, host del destino, red no interna, que viaje el dato autorizado y que el modo exclusivamente local no esté activo.
   · `href` puede ser un texto (dirección ya construida por quien llama: solo para direcciones que no contienen datos del análisis, p. ej. el informe que ya devolvió el servicio)
     o una función dato => dirección. `opts.datum` es el dato que se muestra en el diálogo y con el que se construye. */
const PRIV_NAV_MAX_SPECS = 400;
const _privNavSpecs = new Map();   // ficha -> { dest, build, datum }: solo en memoria; se vacía al borrar la sesión
let _privNavSeq = 0, _privNavBusy = false;
function privNavRegister(dest, build, datum){
  const token = 'vgn' + (++_privNavSeq).toString(36);
  _privNavSpecs.set(token, { dest, build, datum });
  while(_privNavSpecs.size > PRIV_NAV_MAX_SPECS) _privNavSpecs.delete(_privNavSpecs.keys().next().value);
  return token;
}
function privNavLink(dest, href, label, opts){
  opts = opts || {};
  const d = EXTERNAL_NAV[dest];
  const none = '<span class="hint">' + privEsc(label) + ' (enlace no disponible)</span>';
  if(!d) return none;
  const datum = opts.datum == null ? '' : String(opts.datum).slice(0, 300);
  if(d.data === true){
    let build = href;
    if(typeof href === 'string'){ if(!privNavAllowed(dest, href)) return none; build = () => href; }
    if(typeof build !== 'function') return none;
    const token = privNavRegister(dest, build, datum);
    return '<button type="button" class="vg-nav-btn' + (opts.cls ? ' ' + privEsc(opts.cls) : '') + '" data-vg-go="' + token + '" data-vg-nav="' + privEsc(dest) + '" aria-haspopup="dialog"' +
      (opts.style ? ' style="' + privEsc(opts.style) + '"' : '') + '>' + privEsc(label) + '</button>';
  }
  const url = privNavAllowed(dest, typeof href === 'function' ? href(datum) : href);
  if(!url) return none;
  return '<a href="' + privEsc(url) + '" target="_blank" rel="noopener noreferrer" data-vg-nav="' + privEsc(dest) + '"' +
    (opts.cls ? ' class="' + privEsc(opts.cls) + '"' : '') + (opts.style ? ' style="' + privEsc(opts.style) + '"' : '') + '>' + privEsc(label) + '</a>';
}
/* Lista de enlaces de verificación manual para un dominio/IP: no se generan si el objetivo es interno/privado.
   Cada elemento: { dest, name, href (texto o función dato => dirección), datum? }; si no trae `datum` se usa `target`. */
function privNavLinks(list, target, suffix){
  const bad = target ? privInternalHostReason(target) : null;
  if(bad) return '<span class="hint">Enlaces de verificación no mostrados: ' + privEsc(bad) + '. Vigía no pone nombres ni direcciones de redes internas en enlaces a servicios de terceros.</span>';
  return list.map(l => privNavLink(l.dest, l.href, l.name + (suffix == null ? '' : suffix), { datum: l.datum != null ? l.datum : target })).join('');
}
function privLogName(id){
  if(EXTERNAL_PROVIDERS[id]) return EXTERNAL_PROVIDERS[id].name;
  const m = /^nav:(.+)$/.exec(String(id)); if(m && EXTERNAL_NAV[m[1]]) return EXTERNAL_NAV[m[1]].name + ' (enlace)';
  return id;
}
async function privCopyText(text){
  try{ if(navigator.clipboard && navigator.clipboard.writeText){ await navigator.clipboard.writeText(text); return true; } }catch(_){ /* nada */ }
  return false;
}
async function privHandleNavClick(a, e){
  const destId = a.getAttribute('data-vg-nav');
  const d = EXTERNAL_NAV[destId];
  const url = d ? privNavAllowed(destId, a.getAttribute('href') || '') : null;
  if(!url){ e.preventDefault(); e.stopPropagation(); return; }                 // enlace manipulado o destino fuera del registro: no se abre
  if(!d.data) return;                                                           // informativo: navegación normal ya validada (noopener noreferrer)
  e.preventDefault(); e.stopPropagation();
  let u; try{ u = new URL(url); }catch(_){ return; }
  const internal = privInternalHostReason(u.hostname);
  const redacted = privRedactUrl(url);
  const warns = [];
  if(redacted.redactions.length) warns.push('La dirección contiene valores que parecen secretos (' + redacted.redactions.slice(0, 4).map(r => r.part + ' «' + r.name + '»').join('; ') + '). Si la abres, esa web los recibirá.');
  const local = isLocalOnlyMode();
  const shown = url.length > 600 ? url.slice(0, 600) + '…' : url;
  const warn = warns.length ? '<ul class="vg-warn">' + warns.map(w => '<li>' + privEsc(w) + '</li>').join('') + '</ul>' : '';
  const body = `<p>${local ? 'Modo exclusivamente local activado: Vigía no abre enlaces que lleven datos de tu análisis a un tercero.' : 'Vas a abrir un sitio externo en otra pestaña. Es navegación voluntaria: Vigía no consulta nada por ti.'}</p>
    <section class="vg-prov"><h3>${privEsc(d.name)} <code>${privEsc(u.hostname)}</code></h3><dl><dt>Qué datos viajan en la dirección</dt><dd>${privEsc(d.sends)}</dd></dl></section>
    ${d.active ? '<ul class="vg-warn"><li><b>Escaneo activo:</b> al abrir la página, sus servidores se conectan al dominio indicado y lo prueban ahora mismo (no es una consulta histórica). Úsalo solo con dominios tuyos o con permiso de su titular.</li></ul>' : ''}
    <div class="vg-now"><b>Dirección completa:</b><pre>${privEsc(shown)}</pre></div>${warn}
    <p class="vg-small">${local ? 'Puedes copiar la dirección y abrirla tú si lo decides.' : 'Esa web verá tu IP y lo que lleva la dirección, y se rige por su propia política de privacidad. Se abre sin enviar la página de origen (noopener, noreferrer).'}</p>`;
  const buttons = local
    ? [{ id:'cancel', label:'Cerrar', focus:true }, { id:'copy', label:'Copiar dirección' }]
    : [{ id:'cancel', label:'Cancelar', focus:true }, { id:'open', label:'Abrir', primary:true }, { id:'copy', label:'Copiar dirección' }];
  if(internal){ privLogExternal('nav:' + destId, url, false); return; }
  const r = await vgDialog({ title: local ? 'Enlace bloqueado por el modo local' : 'Abrir un sitio externo', bodyHtml: body, buttons });
  if(r.act === 'copy'){ const ok = await privCopyText(url); privLogExternal('nav:' + destId, 'dirección copiada: ' + url, false); if(!ok) await vgDialog({ title:'No se pudo copiar', bodyHtml:'<p>Tu navegador no permite copiar desde aquí. Selecciona y copia la dirección manualmente:</p><div class="vg-now"><pre>' + privEsc(shown) + '</pre></div>', buttons:[{ id:'ok', label:'Entendido', primary:true, focus:true }] }); return; }
  if(r.act !== 'open' || isLocalOnlyMode()){ privLogExternal('nav:' + destId, url, false); return; }
  privLogExternal('nav:' + destId, url, true);
  try{ window.open(url, '_blank', 'noopener,noreferrer'); }catch(_){ /* nada */ }
}
/* v232 (B08) — construye y REVALIDA la dirección en el momento de usarla (tras el consentimiento). Devuelve la dirección o null. */
function privNavResolve(spec){
  const d = spec && EXTERNAL_NAV[spec.dest];
  if(!d || d.data !== true || typeof spec.build !== 'function') return null;                // proveedor/destino no registrado
  let raw; try{ raw = spec.build(spec.datum); }catch(_){ return null; }
  const url = typeof raw === 'string' ? privNavAllowed(spec.dest, raw) : null;              // https, sin credenciales ni espacios, host del registro
  if(!url) return null;
  let u; try{ u = new URL(url); }catch(_){ return null; }
  if(privInternalHostReason(u.hostname)) return null;                                      // nunca nombres ni redes internas
  if(spec.datum && raw.indexOf(encodeURIComponent(spec.datum)) < 0 && raw.indexOf(spec.datum) < 0) return null;   // debe viajar el dato autorizado
  return url;
}
async function privHandleNavGo(btn){
  const token = btn.getAttribute('data-vg-go');
  const spec = _privNavSpecs.get(token);
  const d = spec ? EXTERNAL_NAV[spec.dest] : null;
  if(!spec || !d || d.data !== true || _privNavBusy) return;   // ficha ausente (sesión borrada o botón manipulado) o diálogo ya abierto: no se abre nada
  _privNavBusy = true;
  try{
    const local = isLocalOnlyMode();
    const what = spec.datum || d.name;
    const sens = spec.datum ? privDetectSensitiveText(spec.datum) : [];
    const warn = sens.length ? '<ul class="vg-warn"><li>El dato parece contener ' + sens.map(privEsc).join(', ') + '. Si abres el enlace, esa web lo recibirá.</li></ul>' : '';
    const body = `<p>${local ? 'Modo exclusivamente local activado: Vigía no abre enlaces que lleven datos de tu análisis a un tercero.' : 'Vas a abrir un sitio externo en otra pestaña. Es navegación voluntaria: Vigía no consulta nada por ti.'}</p>
      <section class="vg-prov"><h3>${privEsc(d.name)} <code>${privEsc(d.hosts.join(', '))}</code></h3><dl>${spec.datum ? '<dt>Dato que se enviará</dt><dd><code>' + privEsc(spec.datum.length > 300 ? spec.datum.slice(0, 300) + '…' : spec.datum) + '</code></dd>' : ''}<dt>Qué datos viajan en la dirección</dt><dd>${privEsc(d.sends)}</dd></dl></section>
      ${d.active ? '<ul class="vg-warn"><li><b>Escaneo activo:</b> al abrir la página, sus servidores se conectan al dominio indicado y lo prueban ahora mismo (no es una consulta histórica). Úsalo solo con dominios tuyos o con permiso de su titular.</li></ul>' : ''}${warn}
      <p class="vg-small">${local ? 'La dirección no se ha generado. Si lo decides, puedes copiarla y abrirla tú.' : 'La dirección se genera solo si eliges «Abrir» o «Copiar dirección». Esa web verá tu IP y lo que lleva la dirección, y se rige por su propia política de privacidad. Se abre sin enviar la página de origen (noopener, noreferrer).'}</p>`;
    const buttons = local
      ? [{ id:'cancel', label:'Cerrar', focus:true }, { id:'copy', label:'Copiar dirección' }]
      : [{ id:'cancel', label:'Cancelar', focus:true }, { id:'open', label:'Abrir', primary:true }, { id:'copy', label:'Copiar dirección' }];
    const r = await vgDialog({ title: local ? 'Enlace bloqueado por el modo local' : 'Abrir un sitio externo', bodyHtml: body, buttons });
    if(r.act === 'copy'){
      const url = privNavResolve(spec);
      if(!url){ privLogExternal('nav:' + spec.dest, what, false); await vgDialog({ title:'No se puede generar la dirección', bodyHtml:'<p>La dirección no supera la comprobación de seguridad (destino o dato no autorizado). No se ha copiado nada.</p>', buttons:[{ id:'ok', label:'Entendido', primary:true, focus:true }] }); return; }
      const ok = await privCopyText(url); privLogExternal('nav:' + spec.dest, 'dirección copiada: ' + url, false);
      if(!ok) await vgDialog({ title:'No se pudo copiar', bodyHtml:'<p>Tu navegador no permite copiar desde aquí. Selecciona y copia la dirección manualmente:</p><div class="vg-now"><pre>' + privEsc(url.length > 600 ? url.slice(0, 600) + '…' : url) + '</pre></div>', buttons:[{ id:'ok', label:'Entendido', primary:true, focus:true }] });
      return;
    }
    if(r.act !== 'open' || isLocalOnlyMode()){ privLogExternal('nav:' + spec.dest, what, false); return; }   // el modo local se revisa DE NUEVO antes de abrir
    const url = privNavResolve(spec);
    if(!url){ privLogExternal('nav:' + spec.dest, what, false); await vgDialog({ title:'No se puede abrir el enlace', bodyHtml:'<p>La dirección no supera la comprobación de seguridad (destino o dato no autorizado). No se ha abierto nada.</p>', buttons:[{ id:'ok', label:'Entendido', primary:true, focus:true }] }); return; }
    privLogExternal('nav:' + spec.dest, url, true);
    try{ window.open(url, '_blank', 'noopener,noreferrer'); }catch(_){ /* nada */ }
  }finally{ _privNavBusy = false; }
}
document.addEventListener('click', e => { const b = e.target && e.target.closest ? e.target.closest('button[data-vg-go]') : null; if(b){ e.preventDefault(); e.stopPropagation(); privHandleNavGo(b); } }, true);
document.addEventListener('click', e => { const a = e.target && e.target.closest ? e.target.closest('a[data-vg-nav]') : null; if(a) privHandleNavClick(a, e); }, true);
document.addEventListener('auxclick', e => { const a = e.target && e.target.closest ? e.target.closest('a[data-vg-nav][data-vg-data]') : null; if(a){ e.preventDefault(); e.stopPropagation(); if(e.button === 1) privHandleNavClick(a, e); } }, true);
/* Limpiar resultados cancela las comprobaciones externas en curso (su respuesta ya no se mostraría). */
document.addEventListener('click', e => { if(e.target && e.target.closest && e.target.closest('[id$="-clear-btn"]')) privCancelActiveRequests('cleared'); }, true);

function privHostMatches(host, patterns){
  host = String(host).toLowerCase();
  return patterns.some(p => host === p || host.endsWith('.' + p));
}
/* Deduce el proveedor por el DOMINIO de destino (https obligatorio). Un destino fuera del registro → null y se rechaza. */
function providerForUrl(url){
  let u; try{ u = new URL(url); }catch(_){ return null; }
  if(u.protocol !== 'https:') return null;
  for(const id of PRIV_PROVIDER_IDS){
    const p = EXTERNAL_PROVIDERS[id];
    if(p.kind === 'query' && id !== 'webrtc_stun' && id !== 'formspree' && privHostMatches(u.hostname, p.hosts)) return id;
  }
  return null;
}
/* Descripción legible (y acotada) de lo que se va a enviar ahora, para el diálogo y el registro. */
function describeExternalRequest(id, url, opts){
  let u = null; try{ u = new URL(url); }catch(_){ /* nada */ }
  const g = k => (u && u.searchParams.get(k)) || '';
  let t = '';
  try{
    if(opts && opts.consent && opts.consent.preview) t = opts.consent.preview;
    else if(id === 'cloudflare_doh') t = 'Nombre «' + g('name') + '», registro ' + (g('type') || '?');
    else if(id === 'rdap') t = decodeURIComponent(u.pathname.replace(/^\//,''));
    else if(id === 'crtsh') t = 'Búsqueda «' + g('q') + '»';
    else if(id === 'urlscan') t = 'Búsqueda «' + g('q') + '»';
    else if(id === 'scanmalware') t = decodeURIComponent(u.pathname.replace(/^\/api\/v1\//,''));
    else if(id === 'circl_hashlookup') t = 'Hash SHA-256 ' + decodeURIComponent(u.pathname.split('/').pop() || '').slice(0, 16) + '…';
    else if(id === 'greynoise_community' || id === 'internetdb') t = 'IP ' + decodeURIComponent(u.pathname.split('/').pop() || '');
    else if(id === 'ripestat') t = 'IP ' + g('resource');
    else if(id === 'ipify') t = '(sin datos tuyos: devuelve la IP desde la que te conectas)';
    else if(id === 'ipapi') t = decodeURIComponent(u.pathname.replace(/^\//,''));
    else if(id === 'binlist') t = 'BIN ' + decodeURIComponent(u.pathname.replace(/^\//,''));
    else if(id === 'itunes') t = g('term') ? 'Búsqueda de app «' + g('term') + '»' : 'App con id ' + (g('id') || '?');
    else if(id === 'pwned_passwords') t = 'Prefijo de 5 caracteres de una huella SHA-1 (calculada en tu dispositivo; no se registra)';
  }catch(_){ t = ''; }
  return String(t || (u ? u.hostname : '')).slice(0, 300);
}

/* ------------------------------ Permisos y bloqueos ------------------------------ */
/* v215 — permisos vinculados a una OPERACIÓN (una comprobación pedida por el usuario), un proveedor y sus destinos.
   Hasta v214 «Permitir esta vez» era una ventana de 2 minutos por proveedor: dos análisis distintos seguidos compartían permiso y
   sus peticiones simultáneas se agrupaban en un único diálogo. Ahora:
   · «Permitir solo esta consulta» vale únicamente para las peticiones previstas de ESA operación y caduca al terminar.
   · «Permitir este servicio 30 min» es una elección explícita, acotada a un solo proveedor y con caducidad; nunca «hasta cerrar».
   · El diálogo de una operación nunca se reutiliza para otra (la clave incluye el identificador de operación).
   · Dos operaciones a la vez no se atribuyen a ninguna: sus peticiones se tratan como independientes (más diálogos, nunca permisos de más).
   El destino sigue limitado al dominio del registro de proveedores; la finalidad y los datos se muestran en el diálogo y en el registro
   (no se verifican petición a petición: es una limitación declarada). */
const PRIV_SESSION_GRANT_MS = 30 * 60 * 1000;   // «Permitir este servicio 30 min»
const PRIV_OP_MAX_MS = 5 * 60 * 1000;           // una operación no puede conservar un permiso más de 5 minutos
const _privSession = new Map();                 // proveedor -> { until }
const _privOps = new Set();                     // operaciones en curso
const _privActive = new Set();                  // peticiones en curso: { ctl, id, op, revoked }
const _privPending = new Map();                 // operación+proveedores -> Promise del diálogo
const _privExtLog = [];                         // registro SOLO en memoria (se pierde al recargar)
let _privOpSeq = 0;
function privOpBegin(label){
  const now = Date.now();
  _privOps.forEach(o => { if(now - o.t0 >= PRIV_OP_MAX_MS) privOpEnd(o); });   // red de seguridad: una operación olvidada caduca
  const op = { id:'op' + (++_privOpSeq), label:String(label || '').slice(0, 160), t0:now, alive:true, grants:new Set(), ctl:new AbortController() };
  _privOps.add(op);
  return op;
}
function privOpEnd(op){ if(!op) return; op.alive = false; op.grants.clear(); _privOps.delete(op); }
function privOpAlive(op){ return !op || (op.alive && !op.ctl.signal.aborted && Date.now() - op.t0 < PRIV_OP_MAX_MS); }
function privGrantActive(id, op){
  const g = _privSession.get(id);
  if(g){ if(g.until > Date.now()) return true; _privSession.delete(id); }
  return !!(op && privOpAlive(op) && op.grants.has(id));
}
function privGrantState(id){
  const g = _privSession.get(id);
  if(g && g.until > Date.now()) return 'session';
  for(const o of _privOps){ if(privOpAlive(o) && o.grants.has(id)) return 'operation'; }
  return null;
}
function privAbortActive(match, why){
  [..._privActive].forEach(en => { if(!match || match(en)){ en.revoked = why || 'revoked'; try{ en.ctl.abort(); }catch(_){ /* nada */ } } });
}
/* Revoca los permisos de UN proveedor y cancela sus peticiones en curso. */
function privRevokeProvider(id, why){
  _privSession.delete(id); _privOps.forEach(o => o.grants.delete(id));
  privAbortActive(en => en.id === id, why || 'revoked');
}
/* Cancela TODAS las peticiones y operaciones en curso (conserva los permisos de sesión). Para «Borrar», limpiar resultados, etc. */
function privCancelActiveRequests(why){
  [..._privOps].forEach(o => { try{ o.ctl.abort(); }catch(_){ /* nada */ } privOpEnd(o); });
  privAbortActive(null, why || 'cancelled');
}
/* Revoca TODOS los permisos (sesión y operaciones) y cancela todo lo que esté en curso. */
function privRevokeAllGrants(why){ _privSession.clear(); privCancelActiveRequests(why || 'revoked'); }
function getBlockedProviders(){
  try{ const a = JSON.parse(privGet(PRIV_KEYS.blocked) || '[]'); return new Set(Array.isArray(a) ? a.filter(x => EXTERNAL_PROVIDERS[x]) : []); }
  catch(_){ return new Set(); }
}
function setProviderBlocked(id, blocked){
  if(!EXTERNAL_PROVIDERS[id]) return;
  const s = getBlockedProviders();
  if(blocked){ s.add(id); privRevokeProvider(id, 'blocked'); } else s.delete(id);
  if(s.size) privSet(PRIV_KEYS.blocked, JSON.stringify([...s])); else privRemove(PRIV_KEYS.blocked);
}
function privLogExternal(id, what, allowed, opLabel){
  _privExtLog.unshift({ ts: Date.now(), id, what: String(what || '').slice(0, 300), allowed: allowed !== false, op: opLabel ? String(opLabel).slice(0, 120) : '' });
  if(_privExtLog.length > 100) _privExtLog.length = 100;
  privRefreshSoon();
}

/* -------------------------------- Diálogo accesible -------------------------------- */
let _vgDlgQueue = Promise.resolve();
let _vgDlgSeq = 0;
function vgDialog(cfg){
  const task = () => new Promise(resolve => {
    const prevFocus = document.activeElement;
    const n = ++_vgDlgSeq, tid = 'vg-dlg-t' + n, bid = 'vg-dlg-b' + n;
    const overlay = document.createElement('div'); overlay.className = 'vg-modal-overlay';
    const box = document.createElement('div'); box.className = 'vg-modal';
    box.setAttribute('role', cfg.alert ? 'alertdialog' : 'dialog'); box.setAttribute('aria-modal', 'true');
    box.setAttribute('aria-labelledby', tid); box.setAttribute('aria-describedby', bid);
    const checks = (cfg.checks || []).map((c, i) => `<label class="vg-check"><input type="checkbox" data-chk="${privEsc(c.id)}"${c.checked ? ' checked' : ''}> <span>${privEsc(c.label)}</span></label>`).join('');
    const buttons = (cfg.buttons || []).map(b => `<button type="button" class="btn${b.primary ? '' : ' ghost'}${b.danger ? ' vg-danger' : ''}" data-act="${privEsc(b.id)}"${b.focus ? ' data-focus="1"' : ''}>${privEsc(b.label)}</button>`).join('');
    box.innerHTML = `<h2 id="${tid}" class="vg-modal-title">${privEsc(cfg.title)}</h2><div id="${bid}" class="vg-modal-body">${cfg.bodyHtml || ''}</div>${checks ? '<div class="vg-modal-checks">' + checks + '</div>' : ''}<div class="vg-modal-actions">${buttons}</div>`;
    overlay.appendChild(box);
    // El resto de la página queda fuera del orden de tabulación y de los lectores de pantalla mientras el diálogo está abierto.
    const inerted = [];
    [...document.body.children].forEach(el => { if(el !== overlay && el.tagName !== 'SCRIPT' && !el.inert){ el.inert = true; inerted.push(el); } });
    const prevOverflow = document.body.style.overflow; document.body.style.overflow = 'hidden';
    document.body.appendChild(overlay);
    let done = false;
    const finish = act => {
      if(done) return; done = true;
      const chk = {}; box.querySelectorAll('[data-chk]').forEach(i => { chk[i.dataset.chk] = i.checked; });
      document.removeEventListener('keydown', onKey, true);
      overlay.remove(); inerted.forEach(el => { el.inert = false; }); document.body.style.overflow = prevOverflow;
      try{ if(prevFocus && prevFocus.focus && document.contains(prevFocus)) prevFocus.focus(); }catch(_){ /* nada */ }
      resolve({ act, checks: chk });
    };
    const onKey = e => {
      if(e.key === 'Escape'){ e.preventDefault(); e.stopPropagation(); finish('cancel'); return; }
      if(e.key !== 'Tab') return;
      const f = [...box.querySelectorAll('button, input, a[href], summary, [tabindex]:not([tabindex="-1"])')].filter(x => !x.disabled && x.offsetParent !== null);
      if(!f.length) return;
      const first = f[0], last = f[f.length - 1];
      if(!f.includes(document.activeElement)){ e.preventDefault(); (e.shiftKey ? last : first).focus(); }
      else if(e.shiftKey && document.activeElement === first){ e.preventDefault(); last.focus(); }
      else if(!e.shiftKey && document.activeElement === last){ e.preventDefault(); first.focus(); }
    };
    document.addEventListener('keydown', onKey, true);
    box.addEventListener('click', e => { const b = e.target.closest('[data-act]'); if(b) finish(b.dataset.act); });
    const f0 = box.querySelector('[data-focus="1"]') || box.querySelector('button');
    if(f0) f0.focus({ preventScroll: true });
    box.scrollTop = 0; // el diálogo se abre mostrando el título, aunque el foco inicial esté en un botón del final
  });
  const p = _vgDlgQueue.then(task, task);
  _vgDlgQueue = p.then(() => {}, () => {});
  return p;
}

function privConsentBody(ids, details, op){
  details = details || {};
  const allLib = ids.every(id => EXTERNAL_PROVIDERS[id].kind === 'library');
  const intro = allLib
    ? 'Vigía necesita descargar un componente de un servidor externo para esta función. No se envía nada de lo que analizas.'
    : 'Vigía va a enviar datos a un servicio externo porque has pulsado el botón correspondiente. Nada se envía sin tu permiso.';
  const provs = ids.map(id => {
    const p = EXTERNAL_PROVIDERS[id];
    return `<section class="vg-prov"><h3>${privEsc(p.name)} <code>${privEsc(p.hosts[0])}</code></h3><dl>
      <dt>Finalidad</dt><dd>${privEsc(p.purpose)}</dd>
      <dt>Qué se envía</dt><dd>${privEsc(p.sends)}</dd>${p.notes ? '<dt>Ten en cuenta</dt><dd>' + privEsc(p.notes) + '</dd>' : ''}</dl></section>`;
  }).join('');
  const opLine = (op && op.label) ? `<p class="vg-small">Comprobación: <b>${privEsc(op.label)}</b></p>` : '';
  const now = details.preview ? `<div class="vg-now"><b>Ahora mismo se enviaría:</b><pre>${privEsc(details.preview)}</pre></div>` : '';
  const warn = (details.warnings && details.warnings.length) ? `<ul class="vg-warn">${details.warnings.map(w => '<li>' + privEsc(w) + '</li>').join('')}</ul>` : '';
  const perOpNote = ids.some(id => EXTERNAL_PROVIDERS[id].perOperation === true) ? '<p class="vg-small"><b>Este servicio solo admite «Permitir solo esta consulta»:</b> no hay permiso de 30 min, porque se envían datos derivados de una contraseña.</p>' : '';
  return `<p>${privEsc(intro)}</p>${opLine}${provs}${now}${warn}${perOpNote}<p class="vg-small">«Permitir solo esta consulta» autoriza las peticiones previstas de esta comprobación y caduca al terminar: otra comprobación volverá a preguntar. «Permitir este servicio 30 min» vale solo para ese servicio y puedes revocarlo en Ajustes → Privacidad. Si prefieres que Vigía no consulte nunca nada fuera, activa «Modo exclusivamente local» en Ajustes → Privacidad.</p>`;
}

/* Punto único de decisión. Lanza un error con extCode (local_only | blocked | consent_denied | unknown_provider) si no hay permiso. */
async function requestExternalConsent(ids, details){
  ids = [].concat(ids);
  details = details || {};
  for(const id of ids){ if(!EXTERNAL_PROVIDERS[id]){ privLogExternal(id, details.preview, false); throw privError('unknown_provider', 'Destino no permitido por el Centro de privacidad'); } }
  if(isLocalOnlyMode()){
    privLogExternal(ids[0], details.preview, false);
    throw privError('local_only', 'Modo exclusivamente local activado: Vigía no hace consultas externas (puedes desactivarlo en Ajustes → Privacidad)');
  }
  const blocked = getBlockedProviders();
  const b = ids.find(id => blocked.has(id));
  if(b){
    privLogExternal(b, details.preview, false);
    throw privError('blocked', 'Has bloqueado «' + EXTERNAL_PROVIDERS[b].name + '» en Ajustes → Privacidad');
  }
  const op = details.op || null;   // v228 (A10): solo contexto explícito
  const needed = ids.filter(id => !privGrantActive(id, op));
  if(needed.length){
    const key = (op ? op.id : 'solo' + (++_privOpSeq)) + ':' + needed.slice().sort().join('+');
    let p = _privPending.get(key);
    if(!p){
      p = vgDialog({
        title: needed.every(id => EXTERNAL_PROVIDERS[id].kind === 'library') ? 'Descargar un componente externo' : 'Consulta a un servicio externo',
        bodyHtml: privConsentBody(needed, details, op),
        buttons: [
          { id:'cancel', label:'Cancelar', focus:true },
          { id:'once', label:'Permitir solo esta consulta', primary:true },
          { id:'session', label:'Permitir este servicio 30 min', primary:true },
          { id:'block', label:'Bloquear este servicio', danger:true }
        ].filter(b => !(b.id === 'session' && needed.some(id => EXTERNAL_PROVIDERS[id].perOperation === true)))   // v230: p. ej. Pwned Passwords: sin permiso de sesión
      }).then(r => r.act).finally(() => _privPending.delete(key));
      _privPending.set(key, p);
    }
    const act = await p;
    if(act === 'block'){ needed.forEach(id => setProviderBlocked(id, true)); privRefreshSoon(); }
    if(act !== 'once' && act !== 'session'){
      privLogExternal(needed[0], details.preview, false, op && op.label);
      throw privError('consent_denied', 'Consulta cancelada: no has dado permiso para enviar datos a «' + EXTERNAL_PROVIDERS[needed[0]].name + '»');
    }
    if(op && !privOpAlive(op)) throw privError('revoked', 'consulta cancelada: la comprobación ya no está en curso (se revocaron permisos o se borraron datos)');
    if(act === 'session' && !needed.some(id => EXTERNAL_PROVIDERS[id].perOperation === true)) needed.forEach(id => _privSession.set(id, { until: Date.now() + PRIV_SESSION_GRANT_MS }));
    else if(op) needed.forEach(id => op.grants.add(id));   // «solo esta consulta»: queda ligado a ESTA operación
  }
  ids.forEach(id => privLogExternal(id, details.preview, true, op && op.label));
  return true;
}
/* Llamada desde fetchExternalText(): deduce el proveedor por el dominio y exige permiso. */
async function guardExternalRequest(url, opts){
  const id = providerForUrl(url);
  if(!id) throw privError('unknown_provider', 'Destino no permitido por el Centro de privacidad');
  const details = Object.assign({}, (opts && opts.consent) || {});
  details.preview = describeExternalRequest(id, url, opts);
  if(opts && opts.op) details.op = opts.op;
  await requestExternalConsent(id, details);
  return id;
}

/* -------------------- Protección de tokens y credenciales en URLs -------------------- */
/* Devuelve la URL tal como debe salir fuera del dispositivo: sin usuario:contraseña@, sin fragmento y con los valores sensibles
   de la query (también dentro de URLs anidadas) sustituidos por «REDACTED». Si no hay nada que cambiar, devuelve el texto original. */
function privRedactUrl(raw, depth){
  const original = String(raw == null ? '' : raw).trim();
  const d = depth || 0;
  let u; try{ u = new URL(original); }catch(_){ return { url: original, redactions: [], changed: false, valid: false }; }
  const redactions = [];
  let changed = false;
  if(u.username || u.password){ redactions.push({ part:'usuario', name:'usuario:contraseña@', label:'credenciales dentro de la dirección' }); u.username = ''; u.password = ''; changed = true; }
  if(u.pathname && u.pathname.length > 1){   // v215: también la RUTA (/reset/<token>, /s/<clave>…)
    let pChanged = false;
    const segs = u.pathname.split('/').map((seg, i) => {
      if(!seg) return seg;
      let dec = seg; try{ dec = decodeURIComponent(seg); }catch(_){ dec = seg; }
      const why = privPathSecretLabel(dec);
      if(why){ redactions.push({ part:'ruta', name:'segmento ' + i, label:why }); pChanged = true; return 'REDACTED'; }
      return seg;
    });
    if(pChanged){ u.pathname = segs.join('/'); changed = true; }
  }
  const pairs = [...u.searchParams];
  if(pairs.length){
    const sp = new URLSearchParams(); let qChanged = false;
    pairs.forEach(([k, v]) => {
      let c = null; try{ c = classifySensitiveParam(k, v); }catch(_){ c = null; }
      if(c){ redactions.push({ part:'query', name:String(k).slice(0, 40), label:c.label }); sp.append(k, 'REDACTED'); qChanged = true; return; }
      if(d < 2 && /^https?:\/\//i.test(v)){
        const inner = privRedactUrl(v, d + 1);
        if(inner.changed){ inner.redactions.forEach(r => redactions.push(r)); sp.append(k, inner.url); qChanged = true; return; }
      }
      sp.append(k, v);
    });
    if(qChanged){ u.search = sp.toString(); changed = true; }
  }
  if(u.hash && u.hash.length > 1){
    let frag = []; try{ frag = (typeof fragmentPairs === 'function') ? fragmentPairs(u.hash.slice(1)) : []; }catch(_){ frag = []; }
    frag.forEach(([k, v]) => { let c = null; try{ c = classifySensitiveParam(k, v); }catch(_){ c = null; } if(c) redactions.push({ part:'fragmento', name:String(k || '(fragmento)').slice(0, 40), label:c.label }); });
    u.hash = ''; changed = true;
  }
  return { url: changed ? u.href : original, redactions, changed, valid: true };
}
/* v215 — destinos NO públicos. Un nombre de red interna (intranet, .local, un equipo sin dominio) o una IP privada/reservada no debe
   salir a servicios de terceros: revela la red del usuario y, además, esos servicios no pueden resolverlo. Devuelve el motivo o null. */
const PRIV_INTERNAL_SUFFIX_RE = /\.(?:local|localhost|localdomain|internal|intranet|lan|home|corp|private|home\.arpa|invalid|test|example)$/;
function privInternalHostReason(host){
  const h = String(host == null ? '' : host).trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if(!h) return 'no hay nombre de equipo';
  if(/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h) || h.indexOf(':') >= 0){
    let c = null; try{ c = classifyAddressScope(h); }catch(_){ c = null; }
    if(c && c.scope !== 'public'){ const SC = { private:'privada', loopback:'bucle local', 'link-local':'enlace local', reserved:'reservada', metadata:'servicio de metadatos de nube', unspecified:'sin especificar', multicast:'multidifusión', documentation:'de documentación', cgnat:'de operador (CGNAT)', shared:'de operador (CGNAT)' }; return 'es una dirección IP no pública (' + (SC[c.scope] || c.detail || c.scope) + ')'; }
    return null;
  }
  if(h.indexOf('.') < 0) return 'es un nombre sin dominio público (parece un equipo de una red interna)';
  if(PRIV_INTERNAL_SUFFIX_RE.test(h)) return 'termina en un sufijo reservado para redes internas o pruebas';
  return null;
}
function privPrivateTargetHtml(reason){
  return '<p class="hint">No se ha enviado ninguna consulta: ' + privEsc(reason) + '. Vigía no envía a servicios externos nombres ni direcciones de redes internas o privadas.</p>';
}
/* Segmento de RUTA que parece un secreto (token, JWT, clave, UUID, hash). Devuelve la etiqueta o null. Heurística: no detecta todos los secretos. */
function privPathSecretLabel(seg){
  if(!seg || seg.length < 16) return null;
  let c = null; try{ c = classifySensitiveParam('', seg); }catch(_){ c = null; }
  if(c && (c.kind === 'jwt' || c.kind === 'known_format' || c.kind === 'token' || c.kind === 'email' || c.kind === 'iban')) return c.label + ' en la ruta';
  if(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) return 'posible identificador único (UUID) en la ruta';
  if(seg.length >= 24 && /^[A-Za-z0-9_\-+=.~]+$/.test(seg)){
    if(/^[0-9a-f]{32,}$/i.test(seg)) return 'posible hash o token hexadecimal en la ruta';
    const words = seg.split(/[-_.]/).filter(Boolean);
    if(words.length >= 3 && words.every(w => w.length <= 15)) return null;   // un «slug» de palabras, no un token
    const digits = (seg.match(/\d/g) || []).length, letters = (seg.match(/[A-Za-z]/g) || []).length;
    let H = 0; try{ H = shannonEntropy(new TextEncoder().encode(seg)); }catch(_){ H = 0; }
    if(digits >= 3 && letters >= 3 && H >= 3.5) return 'posible token o clave en la ruta';
  }
  return null;
}
function privRedactionWarnings(redactions){
  if(!redactions || !redactions.length) return [];
  const names = redactions.map(r => (r.part === 'usuario' ? 'usuario:contraseña@' : r.part + ' «' + r.name + '» (' + r.label + ')')).slice(0, 8);
  return ['Se han eliminado antes de enviar: ' + names.join('; ') + (redactions.length > 8 ? '…' : '') + '. Estos valores no salen del dispositivo.',
    'La dirección enviada NO es idéntica a la tuya: el resultado puede diferir del del enlace real (por ejemplo, si el valor eliminado decidía el destino). Sustituir valores no anonimiza la dirección ni garantiza haber detectado todos los secretos: el dominio y el resto de la ruta sí se envían.'];
}
/* Busca datos que parecen sensibles dentro de un texto libre (para avisar antes de enviarlo). Devuelve solo ETIQUETAS, nunca valores. */
function privDetectSensitiveText(text){
  const s = String(text == null ? '' : text).slice(0, 20000);
  const found = new Set();
  s.split(/[\s,;"'<>()]+/).forEach(w => {
    if(w.length < 8) return;
    try{
      if(parseJwtShape(w)) found.add('un token JWT');
      else if(SECRET_VALUE_FORMATS.some(f => f.re.test(w))) found.add('una clave o token de servicio');
      if(/^https?:\/\//i.test(w) && privRedactUrl(w).redactions.length) found.add('una dirección con parámetros sensibles');
    }catch(_){ /* nada */ }
  });
  s.replace(/\b(?:\d[ -]?){13,19}\b/g, m => { const dg = m.replace(/\D/g, ''); if(dg.length >= 13 && dg.length <= 19){ try{ if(luhnValid(dg)) found.add('un número de tarjeta'); }catch(_){ /* nada */ } } return m; });
  s.replace(/\b[A-Za-z]{2}\d{2}(?:[ ]?[A-Za-z0-9]{4}){2,7}(?:[ ]?[A-Za-z0-9]{1,4})?\b/g, m => { try{ if(ibanValid(m)) found.add('un IBAN'); }catch(_){ /* nada */ } return m; });
  if(/\b(contrase[ñn]a|password|passwd|pwd)\s*[:=]\s*\S+/i.test(s)) found.add('una contraseña');
  return [...found];
}

/* ------------------------------- Historial: saneado ------------------------------- */
function sanitizeHistorySubject(kind, subject){
  let s = String(subject == null ? '' : subject).slice(0, 400);
  s = s.replace(/https?:\/\/[^\s<>"'`]+/gi, m => { try{ return maskSensitiveInUrlString(m); }catch(_){ return m; } });
  s = s.replace(/\b(?:\d[ -]?){13,19}\b/g, m => { const dg = m.replace(/\D/g, ''); try{ return (dg.length >= 13 && dg.length <= 19 && luhnValid(dg)) ? '•••• •••• •••• ' + dg.slice(-4) : m; }catch(_){ return m; } });
  s = s.replace(/\b[A-Za-z]{2}\d{2}(?:[ ]?[A-Za-z0-9]{4}){2,7}(?:[ ]?[A-Za-z0-9]{1,4})?\b/g, m => { try{ return ibanValid(m) ? m.replace(/\s/g, '').slice(0, 2) + '••••••••••' : m; }catch(_){ return m; } });
  if(kind === 'email') s = (typeof redactSecretsForHistory === 'function') ? redactSecretsForHistory(s) : s;
  return s;
}

/* -------------------------- Historial: retención y borrado -------------------------- */
function getRetentionDays(){
  const n = parseInt(privGet(PRIV_KEYS.retentionDays) || '0', 10);
  return PRIV_RETENTION_OPTIONS.some(o => o[0] === n) ? n : 0;
}
function getHistoryMax(){
  const n = parseInt(privGet(PRIV_KEYS.historyMax) || '300', 10);
  return PRIV_HISTORY_MAX_OPTIONS.indexOf(n) >= 0 ? n : 300;
}
function privReadHistory(){
  try{ const a = JSON.parse(privGet(PRIV_KEYS.history) || '[]'); return Array.isArray(a) ? a : []; }catch(_){ return []; }
}
function pruneHistoryList(list, days, max){
  days = (days == null) ? getRetentionDays() : days;
  max = (max == null) ? getHistoryMax() : max;
  const cutoff = days > 0 ? Date.now() - days * 86400000 : 0;
  return list.filter(h => h && (days === 0 || (Number.isFinite(h.ts) && h.ts >= cutoff))).slice(0, max);
}
function privHistoryAffectedCount(days, max){
  const list = privReadHistory();
  return list.length - pruneHistoryList(list, days, max).length;
}
function privWriteHistory(list){
  if(list.length) return privSet(PRIV_KEYS.history, JSON.stringify(list));
  privRemove(PRIV_KEYS.history); return true;
}
function privRefreshHistoryViews(){
  try{ if(typeof renderHistory === 'function') renderHistory(); }catch(_){ /* nada */ }
  try{ if(typeof renderDashboard === 'function') renderDashboard(); }catch(_){ /* nada */ }
}
function purgeExpiredHistory(){
  try{
    const list = privReadHistory();
    const out = pruneHistoryList(list);
    if(out.length !== list.length){ privWriteHistory(out); return list.length - out.length; }
  }catch(_){ /* nada */ }
  return 0;
}
/* since: solo se borran los análisis posteriores a esa fecha (ms); sin valor, se borra todo. */
function privDeleteHistory(sinceMs){
  const list = privReadHistory();
  const keep = sinceMs ? list.filter(h => !(h && Number.isFinite(h.ts) && h.ts >= sinceMs)) : [];
  privWriteHistory(keep);
  return list.length - keep.length;
}
function privCountHistorySince(sinceMs){ return privReadHistory().filter(h => h && Number.isFinite(h.ts) && h.ts >= sinceMs).length; }

/* ------------------------------ Datos temporales ------------------------------ */
const _privTempUrls = new Set();
function trackObjectUrl(url){ _privTempUrls.add(url); return url; }
function releaseObjectUrl(url){
  if(!url) return;
  try{ URL.revokeObjectURL(url); }catch(_){ /* nada */ }
  _privTempUrls.delete(url);
}
/* Vista previa de un archivo en un <img>: la URL blob: existe solo mientras la imagen carga (después el navegador ya la tiene
   decodificada) y se revoca también al sustituirla o al cerrar la página. */
function previewFromFile(imgEl, file){
  if(imgEl._vgUrl){ releaseObjectUrl(imgEl._vgUrl); imgEl._vgUrl = null; }
  if(!file){ imgEl.removeAttribute('src'); imgEl.style.display = 'none'; return; }
  const url = trackObjectUrl(URL.createObjectURL(file));
  imgEl._vgUrl = url;
  const done = () => { releaseObjectUrl(url); if(imgEl._vgUrl === url) imgEl._vgUrl = null; };
  imgEl.addEventListener('load', done, { once: true });
  imgEl.addEventListener('error', done, { once: true });
  imgEl.src = url; imgEl.style.display = 'block';
}
function privUidIsLive(uid){
  try{
    const q = CSS.escape(uid);
    return !!(document.querySelector('[data-uid="' + q + '"]') || document.querySelector('[data-uids*="' + q + '"]'));
  }catch(_){ return true; }
}
/* Libera informes en memoria y cachés de correo que ya no tienen nada en pantalla que los use. opts.all: sin comprobar la pantalla. */
function privFreeTemporaryData(opts){
  opts = opts || {};
  const now = Date.now(); let freed = 0;
  const sweep = (store, tsOf) => {
    if(!store) return;
    Object.keys(store).forEach(uid => {
      const ts = tsOf(store[uid]);
      if(!opts.all && now - ts < PRIV_REPORT_GRACE_MS) return;
      if(opts.all || !privUidIsLive(uid)){ delete store[uid]; freed++; }
    });
  };
  try{ sweep(typeof reportStore !== 'undefined' ? reportStore : null, r => (r && r.ts) || 0); }catch(_){ /* nada */ }
  try{ sweep(typeof emailAuthCache !== 'undefined' ? emailAuthCache : null, () => 0); }catch(_){ /* nada */ }
  try{
    if(typeof reportStore !== 'undefined'){
      const keys = Object.keys(reportStore);
      if(keys.length > PRIV_REPORT_MAX){
        keys.sort((a, b) => ((reportStore[a] && reportStore[a].ts) || 0) - ((reportStore[b] && reportStore[b].ts) || 0))
          .slice(0, keys.length - PRIV_REPORT_MAX).forEach(k => { delete reportStore[k]; freed++; });
      }
    }
  }catch(_){ /* nada */ }
  try{ if(opts.all){ if(typeof ceClearAll === 'function') ceClearAll(); } else if(typeof cePrune === 'function') cePrune(); }catch(_){ /* v217 */ }
  if(opts.all || opts.revokeUrls){
    document.querySelectorAll('img').forEach(i => { if(i._vgUrl){ releaseObjectUrl(i._vgUrl); i._vgUrl = null; } });
    [..._privTempUrls].forEach(u => { releaseObjectUrl(u); freed++; });
  }
  return freed;
}
function privTempStats(){
  let reports = 0, mail = 0;
  try{ reports = Object.keys(reportStore).length; }catch(_){ /* nada */ }
  try{ mail = Object.keys(emailAuthCache).length; }catch(_){ /* nada */ }
  return { reports, mail, urls: _privTempUrls.size };
}

/* ------------------------------ v216 — Borrar la SESIÓN (distinto de borrar el historial) ------------------------------
   Borra lo que hay ahora en pantalla y en memoria: formularios, archivos elegidos, resultados, informes, referencias, URLs blob:,
   cámara, workers, OCR y operaciones/consultas externas en curso. NO toca el historial, los ajustes ni las cachés de la app
   (ni las de otras apps del mismo origen). Después se BLOQUEA que respuestas tardías de lo cancelado vuelvan a pintar resultados,
   informes o historial; el bloqueo se levanta cuando la persona inicia una acción nueva (pulsar un botón de un módulo o elegir un archivo). */
let _privSessionBlock = false, _privSessionEpoch = 0;
function privSessionBlocked(){ return _privSessionBlock; }
function privSessionUnblock(){ _privSessionBlock = false; }
function privGuardOutputs(){
  const ids = ['url-results', 'email-results', 'apps-results', 'sms-results', 'archivos-results', 'ir-results', 'myip-result', 'webrtc-leak-result', 'pwn-result'];
  const desc = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
  ids.forEach(id => {
    const el = document.getElementById(id); if(!el || el._vgGuarded) return; el._vgGuarded = true;
    Object.defineProperty(el, 'innerHTML', { configurable:true, get(){ return desc.get.call(this); }, set(v){ if(_privSessionBlock && v !== '') return; desc.set.call(this, v); } });
    ['insertAdjacentHTML', 'insertAdjacentText', 'append', 'prepend', 'appendChild', 'insertBefore', 'replaceChildren'].forEach(m => {
      const orig = el[m]; if(typeof orig !== 'function') return;
      el[m] = function(){ if(_privSessionBlock && !(m === 'replaceChildren' && arguments.length === 0)) return (m === 'appendChild' || m === 'insertBefore') ? arguments[0] : undefined; return orig.apply(this, arguments); };
    });
  });
}
function privInstallSessionUnblockers(){
  const lift = e => {
    const t = e.target; if(!(t && t.closest)) return;
    if(t.closest('#privacy-center-root, #panel-ajustes, #panel-contacto, .vg-modal')) return;
    if(e.type === 'click' && !t.closest('.panel button, .panel .btn')) return;
    privSessionUnblock();
  };
  document.addEventListener('click', lift, true);
  document.addEventListener('change', e => { if(e.target && e.target.type === 'file') lift(e); }, true);
}
function privClearSession(){
  _privSessionEpoch++; _privSessionBlock = true;
  const done = { forms:0, results:0, reports:0, urls:0, workers:0, camera:false, ocr:false, ops:0 };
  try{ if(window.VigiaRuns) window.VigiaRuns.invalidateAll('session_cleared'); }catch(_){ /* v234: ninguna ejecución vigente escribe después de borrar la sesión */ }
  try{ done.ops = (typeof _privOps !== 'undefined') ? _privOps.size : 0; privRevokeAllGrants('session_cleared'); }catch(_){ /* nada */ }
  try{ if(typeof qrLive !== 'undefined' && qrLive){ done.camera = true; } stopQrCamera('cleared'); }catch(_){ /* nada */ }
  try{
    if(typeof currentOcrRun !== 'undefined' && currentOcrRun) currentOcrRun.userCancelled = true;
    if(typeof activeOcrWorker !== 'undefined' && activeOcrWorker){ done.ocr = true; activeOcrWorker.terminate().catch(() => {}); activeOcrWorker = null; }
  }catch(_){ /* nada */ }
  try{ [..._vigiaWorkerCancels].forEach(c => { c(); done.workers++; }); }catch(_){ /* nada */ }
  const keepPanels = ':not(#panel-ajustes):not(#panel-contacto):not(#panel-guia)';
  document.querySelectorAll('.panel' + keepPanels + ' textarea, .panel' + keepPanels + ' input').forEach(el => {
    const t = (el.type || 'text').toLowerCase();
    if(['checkbox', 'radio', 'button', 'submit', 'range', 'color'].indexOf(t) >= 0) return;
    if(t === 'file'){ try{ el.value = ''; }catch(_){ /* nada */ } done.forms++; return; }
    if(el.value){ el.value = ''; done.forms++; }
  });
  ['url-results', 'email-results', 'apps-results', 'sms-results', 'archivos-results', 'ir-results', 'myip-result', 'webrtc-leak-result', 'pwn-result'].forEach(id => {
    const el = document.getElementById(id); if(el && el.innerHTML !== ''){ el.innerHTML = ''; done.results++; }
  });
  document.querySelectorAll('.panel' + keepPanels + ' [id$="-status"], #url-count-hint, #share-status').forEach(el => { el.textContent = ''; if(el.id === 'share-status') el.style.display = 'none'; });
  try{ if(typeof window.vigiaPwnReset === 'function') window.vigiaPwnReset('session_cleared'); }catch(_){ /* v232: pwn-input, pwn-show y pwn-result; cancela la consulta en curso y descarta resultados tardíos */ }
  try{ shareClearChoice(); }catch(_){ /* nada */ }
  try{ if(typeof setShotPreview === 'function') setShotPreview(null); }catch(_){ /* nada */ }
  document.querySelectorAll('.panel' + keepPanels + ' img[src^="blob:"]').forEach(i => { i.removeAttribute('src'); i.style.display = 'none'; });
  document.querySelectorAll('canvas').forEach(c => { if(c.closest('.panel' + keepPanels)){ try{ c.width = 0; c.height = 0; }catch(_){ /* nada */ } } });
  try{ done.reports = Object.keys(reportStore).length; }catch(_){ /* nada */ }
  done.urls = _privTempUrls.size;
  privFreeTemporaryData({ all: true });
  try{ Object.keys(emailAuthCache).forEach(k => { delete emailAuthCache[k]; }); }catch(_){ /* nada */ }
  try{ if(typeof ceClearAll === 'function') ceClearAll(); }catch(_){ /* v217: evidencia externa en memoria */ }
  try{ _privNavSpecs.clear(); }catch(_){ /* v232: fichas de enlaces con datos */ }
  return done;
}

/* Borrado total de lo que Vigía guarda en este dispositivo (ajustes, historial, datos temporales; opcionalmente la copia sin conexión). */
async function privWipeAll(includeCaches){
  privClearSession();
  try{ Object.keys(localStorage).forEach(k => { if(/^vigia/i.test(k)) localStorage.removeItem(k); }); }catch(_){ /* nada */ }
  try{ Object.keys(sessionStorage).forEach(k => { if(/^vigia/i.test(k)) sessionStorage.removeItem(k); }); }catch(_){ /* nada */ }
  privFreeTemporaryData({ all: true });
  privRevokeAllGrants('wiped'); _privExtLog.length = 0;
  privApplyInstallDefaults(true);   // v216: tras borrarlo todo, vuelven los valores de instalación nueva (historial desactivado)
  document.querySelectorAll('.export-pdf-btn, .export-pdf-all-btn, .export-json-btn, .export-json-all-btn').forEach(b => { b.disabled = true; });
  let cachesDeleted = 0;
  if(includeCaches && window.caches){
    try{
      const scope = new URL('./', location.href).pathname;
      const names = await caches.keys();
      const mine = names.filter(n => n.indexOf('vigia-shell-') === 0 && (n.indexOf('@') < 0 || n.endsWith('@' + scope)));
      await Promise.all(mine.map(n => caches.delete(n)));
      cachesDeleted = mine.length;
    }catch(_){ /* nada */ }
  }
  return { cachesDeleted };
}

/* ------------------------------ Exportación anonimizada ------------------------------ */
function privAnonymizeText(input, ctx){
  ctx = ctx || { maps: { email: new Map(), phone: new Map(), ip: new Map(), mac: new Map() } };
  let s = String(input == null ? '' : input).slice(0, 50000);
  const pseudo = (kind, val, label) => { const m = ctx.maps[kind]; if(!m.has(val)) m.set(val, m.size + 1); return '[' + label + '-' + m.get(val) + ']'; };
  // 1) direcciones: se conserva el dominio (es lo analizado); se omiten usuario, ruta, parámetros y fragmento
  s = s.replace(/\b(?:https?|ftp):\/\/[^\s<>"'`]+/gi, m => {
    const t = m.replace(/[.,;:)\]]+$/, ''), tail = m.slice(t.length);
    try{ const u = new URL(t); return u.protocol + '//' + u.host + ((u.pathname.length > 1 || u.search || u.hash) ? '/[ruta y parámetros omitidos]' : '') + tail; }
    catch(_){ return '[dirección omitida]' + tail; }
  });
  // 2) rutas de archivo con nombre de usuario
  s = s.replace(/\b([A-Za-z]:\\Users\\)[^\\\s]+/g, '$1[usuario]').replace(/(\/(?:home|Users)\/)[^\/\s]+/g, '$1[usuario]');
  // 3) secretos: JWT, formatos conocidos, Bearer, «contraseña: …»
  s = s.replace(/\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/g, '[token JWT]');
  try{ SECRET_VALUE_FORMATS.forEach(f => { const src = f.re.source.replace(/^\^/, '\\b').replace(/\$$/, '\\b'); s = s.replace(new RegExp(src, 'g'), '[clave o token]'); }); }catch(_){ /* nada */ }
  s = s.replace(/\bBearer\s+[A-Za-z0-9._~+\/=-]{8,}/gi, 'Bearer [token]');
  s = s.replace(/\b(contrase[ñn]a|password|passwd|pwd|secret|token|clave|api[_-]?key)(\s*[:=]\s*)\S+/gi, '$1$2[oculto]');
  // 4) correos: se conserva solo el dominio
  s = s.replace(/[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g, (m, dom) => pseudo('email', m.toLowerCase(), 'correo') + '@' + dom);
  // 5) documentos y medios de pago válidos
  s = s.replace(/\b(?:\d[ -]?){13,19}\b/g, m => { const dg = m.replace(/\D/g, ''); try{ return (dg.length >= 13 && dg.length <= 19 && luhnValid(dg)) ? '[tarjeta]' : m; }catch(_){ return m; } });
  s = s.replace(/\b[A-Za-z]{2}\d{2}(?:[ ]?[A-Za-z0-9]{4}){2,7}(?:[ ]?[A-Za-z0-9]{1,4})?\b/g, m => { try{ return ibanValid(m) ? '[IBAN]' : m; }catch(_){ return m; } });
  s = s.replace(/\b(?:\d{8}[A-Za-z]|[XYZxyz]\d{7}[A-Za-z])\b/g, m => { try{ return dniNieValid(m) ? '[documento]' : m; }catch(_){ return m; } });
  // 6) códigos de un solo uso cerca de su palabra clave
  s = s.replace(/\b(c[oó]digo|code|otp|pin|verificaci[oó]n|clave)(\D{0,20}?)(\d{4,8})\b/gi, (m, a, b, c) => a + b + '•'.repeat(c.length));
  // 7) direcciones MAC e IP
  s = s.replace(/\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b/g, m => pseudo('mac', m.toLowerCase(), 'MAC'));
  s = s.replace(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g, m => ['private','loopback','link-local'].includes((classifyAddressScope(m) || {}).scope) ? '[IP-privada]' : pseudo('ip', m, 'IP'));
  s = s.replace(/\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}\b/g, m => (/::/.test(m) || /[A-Fa-f]/.test(m)) && m.split(':').length >= 4 ? pseudo('ip', m.toLowerCase(), 'IP') : m);
  // 8) teléfonos (internacional con «+», o móvil/fijo español de 9 cifras)
  s = s.replace(/\+\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){2,5}\d/g, m => (m.replace(/\D/g, '').length >= 8 ? pseudo('phone', m.replace(/\D/g, ''), 'teléfono') : m));
  s = s.replace(/\b[6-9]\d{2}[\s.-]?\d{3}[\s.-]?\d{3}\b/g, m => pseudo('phone', m.replace(/\D/g, ''), 'teléfono'));
  return s;
}
const PRIV_FILE_EXTS = Object.freeze(['pdf','doc','docx','docm','xls','xlsx','xlsm','ppt','pptx','rtf','odt','ods','apk','ipa','exe','dll','msi','zip','rar','7z','gz','tar','eml','msg','png','jpg','jpeg','gif','bmp','webp','svg','txt','js','vbs','ps1','bat','cmd','sh','jar','dmg','iso','lnk','hta']);
const PRIV_ANON_NOTE = 'Informe con datos enmascarados mediante reglas automáticas (no es una anonimización): se han ocultado correos (se conserva el dominio), teléfonos, IP, rutas y parámetros de direcciones, tarjetas, IBAN, documentos de identidad, códigos y tokens detectados. Se conservan los dominios analizados. Puede quedar información personal sin detectar (nombres, direcciones postales, nombres de archivo…): revísalo antes de compartirlo.';
function privAnonymizeReport(r){
  if(r.invalidAddress)return {kind:r.kind,ts:r.ts,anonymized:true,invalidAddress:true,subject:r.subject,title:r.title,reason:r.reason,score:null,findings:[]};
  // Las coincidencias con análisis anteriores pueden nombrar otros archivos: en la copia enmascarada se describen de forma genérica, sin depender de su formato.
  if((r.findings || []).some(f => /^correlation\./.test(f.id || ''))){
    const limpios = r.findings.map(f => /^correlation\./.test(f.id || '') ? { id:f.id, sev:f.sev, title:'Coincidencia con un análisis anterior', desc:'[referencia al análisis anterior omitida en la copia enmascarada]' } : f);
    Object.defineProperty(limpios, 'checkRuns', { value:r.findings.checkRuns, configurable:true });
    limpios.coverageOrigin = r.findings.coverageOrigin;
    r = { ...r, findings: limpios, assessment: undefined };
  }
  const ctx = { maps: { email: new Map(), phone: new Map(), ip: new Map(), mac: new Map() } };
  const A = t => privAnonymizeText(t, ctx);
  let assessment = null;
  try{
    const x = assessFindings(r.findings, r.kind);
    assessment = { status: x.status, coverage: { state: x.coverage.state,
      checks: x.coverage.checks.map(c => Object.assign({}, c, { note: c.note ? A(c.note) : c.note })),
      limitations: x.coverage.limitations.map(l => Object.assign({}, l, { title: A(l.title) })) } };
  }catch(_){ assessment = null; }
  let subject = r.subject ? String(r.subject) : r.subject;
  // Los informes locales incluyen tamaño y formato tras el nombre. No copiar texto del nombre.
  if(subject && ['imagen','documento','ejecutable','comprimido'].includes(r.kind)){
    const ext = /\.([a-z0-9]{1,5})(?: \([^()]* KB\))?$/i.exec(subject)?.[1]?.toLowerCase();
    subject = '[archivo]' + (ext && PRIV_FILE_EXTS.includes(ext) ? '.' + ext : '');
  }
  const fm = subject && !/^[a-z]+:\/\//i.test(subject) ? /^[^\/\\]{1,200}\.([A-Za-z0-9]{1,5})$/.exec(subject) : null;
  if(fm && PRIV_FILE_EXTS.indexOf(fm[1].toLowerCase()) >= 0) subject = '[archivo].' + fm[1];
  // En comprimidos los nombres internos aparecen en texto libre: la copia enmascarada conserva títulos de señales y omite los detalles.
  const comprimido = r.kind === 'comprimido';
  // QR: el contenido es libre (texto, teléfono, correo, enlace); la copia enmascarada solo conserva su clase.
  const qr = r.kind === 'qr';
  if(qr) subject = 'Código QR · ' + String(r.subject || '').split(':')[0];
  const T = t => A(comprimido ? String(t || '').replace(/\s*\[dentro de:[\s\S]*$/, '') : t);
  if(comprimido && assessment){
    assessment.coverage.checks.forEach(c => { if(c.note) c.note = '[detalle omitido]'; });
    assessment.coverage.limitations.forEach(l => { l.title = T(l.title); });
  }
  return {
    anonymized: true, assessment, kind: r.kind,
    linkedRisk: r.linkedRisk ? { level:r.linkedRisk.level, score:r.linkedRisk.score, analyzed:r.linkedRisk.analyzed, total:r.linkedRisk.total } : undefined, ts: r.ts, score: r.score,
    title: A(r.title), subject: subject && !qr ? A(subject) : subject,
    findings: (r.findings || []).map(f => ({ sev: f.sev, title: qr ? T(f.title).replace(/(«|")[^»"]*(»|")/g, '[omitido]') : T(f.title), desc: comprimido || qr ? '[detalle omitido en la copia enmascarada]' : A(f.desc) })),
    extraTitle: comprimido || qr ? undefined : r.extraTitle ? A(r.extraTitle) : r.extraTitle, extraText: comprimido || qr ? undefined : r.extraText ? A(r.extraText) : r.extraText,
    disclaimer: r.disclaimer ? A(r.disclaimer) : r.disclaimer
  };
}

/* ------------------------------ Centro de privacidad: interfaz ------------------------------ */
let _privRefreshTimer = null;
function privRefreshSoon(){
  if(_privRefreshTimer) return;
  _privRefreshTimer = setTimeout(() => { _privRefreshTimer = null; try{ privRenderCenter(); }catch(_){ /* nada */ } }, 60);
}
function privStatus(msg){
  const el = document.getElementById('pc-status');
  if(el) el.textContent = msg || '';
}
function privTimeLabel(ts){ try{ return new Date(ts).toLocaleTimeString('es-ES'); }catch(_){ return ''; } }
function privPlural(n, one, many){ return n + ' ' + (n === 1 ? one : many); }

function privUpdateChips(){
  const pm = document.getElementById('private-mode-chip');
  if(pm) pm.style.display = isPrivateMode() ? 'flex' : 'none';
  const lo = document.getElementById('local-only-chip');
  if(lo) lo.style.display = isLocalOnlyMode() ? 'flex' : 'none';
  const t1 = document.getElementById('private-mode-toggle'); if(t1) t1.checked = isPrivateMode();
  const t2 = document.getElementById('local-only-toggle'); if(t2) t2.checked = isLocalOnlyMode();
}

function privProviderStatus(id){
  if(isLocalOnlyMode()) return { text: 'Bloqueado (modo exclusivamente local)', cls: 'blocked' };
  if(getBlockedProviders().has(id)) return { text: 'Bloqueado por ti', cls: 'blocked' };
  const g = privGrantState(id);
  if(g === 'session') return { text: 'Permitido en esta sesión', cls: 'allowed' };
  if(g === 'operation') return { text: 'Permitido en una comprobación en curso', cls: 'allowed' };
  return { text: 'Pregunta antes de usarse', cls: 'ask' };
}

function privRenderCenter(){
  const root = document.getElementById('privacy-center-root');
  if(!root) return;
  const active = document.activeElement;
  const focusKey = active && root.contains(active) ? (active.getAttribute('data-pc-focus') || '') : '';
  const statusEl = document.getElementById('pc-status');
  const statusText = statusEl ? statusEl.textContent : '';
  const blocked = getBlockedProviders();
  const localOnly = isLocalOnlyMode();
  const provRow = id => {
    const p = EXTERNAL_PROVIDERS[id], st = privProviderStatus(id), g = privGrantState(id);
    return `<details class="pc-prov"><summary><span class="pc-prov-name">${privEsc(p.name)}</span><span class="pc-badge pc-${st.cls}">${privEsc(st.text)}</span></summary>
      <dl class="pc-dl"><dt>Dominio</dt><dd><code>${privEsc(p.hosts.join(', '))}</code></dd>
      <dt>Finalidad</dt><dd>${privEsc(p.purpose)}</dd>
      <dt>Qué se envía</dt><dd>${privEsc(p.sends)}</dd>${p.notes ? '<dt>Ten en cuenta</dt><dd>' + privEsc(p.notes) + '</dd>' : ''}</dl>
      <div class="row" style="gap:14px;">
        <label class="pc-check"><input type="checkbox" class="pc-block" data-id="${privEsc(id)}" data-pc-focus="blk-${privEsc(id)}"${blocked.has(id) ? ' checked' : ''}> <span>Bloquear siempre este servicio</span></label>
        ${g ? `<button type="button" class="btn ghost" data-pc="revoke" data-id="${privEsc(id)}" data-pc-focus="rev-${privEsc(id)}">Revocar permiso ahora</button>` : ''}
      </div></details>`;
  };
  const queries = PRIV_PROVIDER_IDS.filter(id => EXTERNAL_PROVIDERS[id].kind === 'query').map(provRow).join('');
  const libs = PRIV_PROVIDER_IDS.filter(id => EXTERNAL_PROVIDERS[id].kind === 'library').map(provRow).join('');
  const logItems = _privExtLog.slice(0, 20).map(e => `<li><span class="pc-log-t">${privEsc(privTimeLabel(e.ts))}</span> <b>${privEsc(privLogName(e.id))}</b> — ${e.allowed ? '' : '<i>no enviado</i> · '}<code>${privEsc(e.what)}</code>${e.op ? ' <span class="pc-log-t">(' + privEsc(e.op) + ')</span>' : ''}</li>`).join('');
  const days = getRetentionDays(), max = getHistoryMax();
  const tmp = privTempStats();
  root.innerHTML = `
    <div class="pc-section">
      <h4 class="pc-h">Consultas a servicios externos</h4>
      <p class="hint">${localOnly
        ? 'Ahora mismo <b class="vg-strong">Vigía no hace ninguna consulta externa</b> (modo exclusivamente local). Las funciones que necesitan un servicio o descargar un componente mostrarán un aviso en lugar de funcionar.'
        : 'Cada servicio te pide permiso antes de recibir nada. Aquí ves quién es, para qué se usa y qué datos recibe. Los permisos viven solo en memoria: al cerrar o recargar Vigía se olvidan.'}</p>
      <h5 class="pc-h5">Consultas con datos del análisis</h5>${queries}
      <h5 class="pc-h5">Descarga de componentes <span class="only-avanzado">(sin enviar tus datos)</span></h5>${libs}
      <p class="hint" style="margin-top:10px;">Los <b class="vg-strong">enlaces manuales</b> (VirusTotal, MalwareBazaar, urlscan.io, ScanMalware, AbuseIPDB, ThreatFox, GreyNoise, RIPEstat, Shodan, Whois, Internet.nl, MXToolbox, ViewDNS, Google…) se abren en otra pestaña solo cuando los pulsas. El enlace lleva únicamente el dominio, la IP, el hash del archivo o el número de teléfono analizados, y el sitio de destino lo recibe al abrirlo; Vigía no los bloquea.</p>
    </div>
    <div class="pc-section">
      <h4 class="pc-h">Enlaces a otros sitios <span class="only-avanzado">(navegación voluntaria)</span></h4>
      <p class="hint">Distintos de las consultas anteriores: aquí es <b class="vg-strong">tu navegador</b> quien abre la web, solo cuando pulsas el enlace. Los que llevan datos de tu análisis (dominio, IP, hash, texto buscado) muestran antes un aviso con el destino y la dirección completa{localOnly ? ' y, con el modo exclusivamente local activado, no se abren' : ''}. Siempre se abren sin enviar la página de origen y nunca se crean para nombres ni IP de redes internas.</p>
      <ul class="pc-log">${Object.keys(EXTERNAL_NAV).filter(k => EXTERNAL_NAV[k].data).map(k => `<li><b>${privEsc(EXTERNAL_NAV[k].name)}</b> <code>${privEsc(EXTERNAL_NAV[k].hosts[0])}</code> — ${privEsc(EXTERNAL_NAV[k].sends)}</li>`).join('')}</ul>
    </div>
    <div class="pc-section">
      <h4 class="pc-h">Registro de esta sesión</h4>
      <p class="hint">Qué se ha enviado (o se ha intentado enviar) desde que abriste Vigía. Está solo en memoria y desaparece al recargar.</p>
      ${logItems ? `<ul class="pc-log">${logItems}</ul>` : '<p class="hint"><i>Todavía no se ha enviado nada.</i></p>'}
      ${_privExtLog.length ? '<button type="button" class="btn ghost" data-pc="clear-log" data-pc-focus="clear-log">Borrar el registro</button>' : ''}
      <div class="row mt"><button type="button" class="btn ghost" data-pc="revoke-all" data-pc-focus="revoke-all">Revocar todos los permisos y cancelar consultas en curso</button></div>
    </div>
    <div class="pc-section">
      <h4 class="pc-h">Cuánto tiempo se guarda el historial</h4>
      <div class="row" style="gap:16px;align-items:flex-end;">
        <label class="pc-field"><span>Borrar análisis con más de</span>
          <select id="pc-retention" data-pc-focus="retention">${PRIV_RETENTION_OPTIONS.map(o => `<option value="${o[0]}"${o[0] === days ? ' selected' : ''}>${privEsc(o[1])}</option>`).join('')}</select></label>
        <label class="pc-field"><span>Máximo de análisis guardados</span>
          <select id="pc-histmax" data-pc-focus="histmax">${PRIV_HISTORY_MAX_OPTIONS.map(n => `<option value="${n}"${n === max ? ' selected' : ''}>${n}</option>`).join('')}</select></label>
      </div>
      <p class="hint">Se aplica al guardar, al abrir Vigía y cada pocos minutos. ${privInstallKind() === 'new' ? 'En esta instalación el historial nació desactivado (marca «No guardar historial» más arriba para cambiarlo) y, al activarlo, se conservan 30 días y 100 análisis, ajustable aquí.' : 'Esta instalación conserva sus valores anteriores: por defecto sin límite de tiempo y hasta 300 análisis, salvo que los hayas cambiado.'} De cada análisis solo se guarda un resumen (tipo, objeto abreviado y saneado, puntuación y fecha), nunca el contenido completo.</p>
    </div>
    <div class="pc-section">
      <h4 class="pc-h">Borrar datos</h4>
      <div class="row" style="gap:8px;">
        <button type="button" class="btn ghost" data-pc="del-hour" data-pc-focus="del-hour">Historial de la última hora</button>
        <button type="button" class="btn ghost" data-pc="del-day" data-pc-focus="del-day">Historial de las últimas 24 h</button>
        <button type="button" class="btn ghost" data-pc="del-all" data-pc-focus="del-all">Todo el historial</button>
      </div>
      <div class="row" style="gap:8px;margin-top:10px;">
        <button type="button" class="btn ghost" data-pc="clear-session" data-pc-focus="clear-session">Borrar la sesión actual</button>
        <button type="button" class="btn ghost" data-pc="free-temp" data-pc-focus="free-temp">Liberar datos temporales ahora</button>
        <button type="button" class="btn ghost vg-danger" data-pc="wipe" data-pc-focus="wipe">Borrar todos los datos de Vigía…</button>
      </div>
      <p class="hint"><b class="vg-strong">Borrar la sesión actual</b> vacía lo que hay ahora en pantalla y en memoria (campos, archivos elegidos, resultados, informes, vistas previas, cámara, OCR y consultas en curso) y NO toca tu historial ni tus ajustes. Los botones de «Historial» borran el historial y NO tocan lo que hay en pantalla. «Borrar todos los datos» hace las dos cosas y además restablece los ajustes.</p>
      <p class="hint">Datos temporales ahora mismo: ${privPlural(tmp.reports, 'informe', 'informes')} en memoria, ${privPlural(tmp.mail, 'comprobación de correo', 'comprobaciones de correo')} y ${privPlural(tmp.urls, 'vista previa', 'vistas previas')} activas. Se liberan solos cuando dejan de estar en pantalla; «Liberar» también suelta las vistas previas. «Borrar todos los datos» elimina además tus ajustes y, si lo eliges, la copia sin conexión de la app.</p>
    </div>
    <div class="pc-section">
      <h4 class="pc-h">Exportaciones con datos enmascarados</h4>
      <p class="hint">Junto a cada botón «Exportar a PDF» hay un botón <b class="vg-strong">PDF con datos enmascarados</b>. Oculta correos (conserva el dominio), teléfonos, IP, rutas y parámetros de direcciones, tarjetas, IBAN, documentos de identidad, códigos y tokens, y no incluye el nombre del archivo analizado. Funciona con reglas automáticas: <b class="vg-strong">no garantiza el anonimato</b>; revisa el PDF antes de compartirlo.</p>
    </div>`;
  const status = document.getElementById('pc-status');
  if(status && statusText) status.textContent = statusText;
  if(focusKey){ const el = root.querySelector('[data-pc-focus="' + focusKey.replace(/"/g, '') + '"]'); if(el) el.focus(); }
  privUpdateChips();
}

async function privConfirm(title, bodyHtml, confirmLabel, extraChecks){
  const r = await vgDialog({
    title, bodyHtml, alert: true, checks: extraChecks || [],
    buttons: [{ id:'cancel', label:'Cancelar', focus:true }, { id:'ok', label:confirmLabel, primary:true, danger:true }]
  });
  return r.act === 'ok' ? r : null;
}

async function privHandleDelete(kind){
  const since = kind === 'del-hour' ? Date.now() - 3600000 : (kind === 'del-day' ? Date.now() - 86400000 : 0);
  const n = since ? privCountHistorySince(since) : privReadHistory().length;
  if(!n){ privStatus('No hay análisis guardados en ese tramo.'); return; }
  const label = kind === 'del-hour' ? 'de la última hora' : (kind === 'del-day' ? 'de las últimas 24 horas' : 'guardados');
  const ok = await privConfirm('¿Borrar historial?', `<p>Se borrarán ${privPlural(n, 'análisis', 'análisis')} ${label}. No se puede deshacer.</p>`, 'Borrar');
  if(!ok){ privStatus('Cancelado: no se ha borrado nada.'); return; }
  const removed = privDeleteHistory(since);
  privRefreshHistoryViews();
  privStatus('Borrado: ' + privPlural(removed, 'análisis', 'análisis') + '.');
  privRenderCenter();
}

async function privHandleClearSession(){
  const ok = await privConfirm('¿Borrar la sesión actual?', '<p>Se vaciarán los campos, los archivos elegidos, los resultados, los informes y las vistas previas que hay ahora en pantalla, se apagará la cámara y se cancelarán el OCR y las consultas en curso. <b>No</b> se borra el historial ni se cambian los ajustes. No se puede deshacer.</p>', 'Borrar sesión');
  if(!ok){ privStatus('Cancelado: no se ha borrado nada.'); return; }
  const r = privClearSession();
  privRenderCenter();
  privStatus('Sesión borrada: ' + privPlural(r.forms, 'campo/archivo', 'campos/archivos') + ', ' + privPlural(r.results, 'zona de resultados', 'zonas de resultados') + ', ' + privPlural(r.reports, 'informe', 'informes') + ' y ' + privPlural(r.urls, 'vista previa', 'vistas previas') + '.' + (r.camera ? ' Cámara apagada.' : '') + (r.ocr ? ' OCR cancelado.' : ''));
}

async function privHandleWipe(){
  const ok = await privConfirm('¿Borrar todos los datos de Vigía?',
    '<p>Se eliminarán de este dispositivo: el historial, tus ajustes (modo de resultado, tema, tamaño de texto, bloqueos de servicios…), los permisos de esta sesión, el registro de consultas y todos los informes y vistas previas en memoria. Los resultados que ahora ves en pantalla dejarán de poder exportarse. No se puede deshacer.</p>',
    'Borrar todo', [{ id:'caches', label:'Eliminar también la copia sin conexión de la app (necesitarás conexión para volver a abrirla)', checked:false }]);
  if(!ok){ privStatus('Cancelado: no se ha borrado nada.'); return; }
  const res = await privWipeAll(!!ok.checks.caches);
  privUpdateChips(); privRefreshHistoryViews(); privRenderCenter();
  privStatus('Datos borrados.' + (res.cachesDeleted ? ' También se ha eliminado la copia sin conexión.' : '') + ' El historial queda desactivado (valores de instalación nueva: 30 días y 100 análisis cuando lo actives). Algunos ajustes visuales se restablecerán al volver a abrir Vigía.');
}

async function privHandleRetention(selectEl){
  const which = selectEl.id;
  const newDays = which === 'pc-retention' ? parseInt(selectEl.value, 10) : getRetentionDays();
  const newMax = which === 'pc-histmax' ? parseInt(selectEl.value, 10) : getHistoryMax();
  const affected = privHistoryAffectedCount(newDays, newMax);
  if(affected > 0){
    const ok = await privConfirm('¿Aplicar este límite?', `<p>Con este límite se borrarán ahora ${privPlural(affected, 'análisis', 'análisis')} del historial. No se puede deshacer.</p>`, 'Aplicar y borrar');
    if(!ok){ privRenderCenter(); privStatus('Cancelado: el límite no ha cambiado.'); return; }
  }
  if(which === 'pc-retention') privSet(PRIV_KEYS.retentionDays, String(newDays)); else privSet(PRIV_KEYS.historyMax, String(newMax));
  purgeExpiredHistory(); privRefreshHistoryViews();
  privStatus('Límite de historial actualizado' + (affected ? ' y ' + privPlural(affected, 'análisis borrado', 'análisis borrados') : '') + '.');
  privRenderCenter();
}

function privInitCenter(){
  privGuardOutputs(); privInstallSessionUnblockers();   // v216
  const root = document.getElementById('privacy-center-root');
  if(root){
    root.addEventListener('click', e => {
      const b = e.target.closest('[data-pc]'); if(!b) return;
      const a = b.dataset.pc;
      if(a === 'revoke'){ privRevokeProvider(b.dataset.id, 'revoked'); privStatus('Permiso revocado; si había una consulta a este servicio en curso, se ha cancelado.'); privRenderCenter(); }
      else if(a === 'revoke-all'){ privRevokeAllGrants('revoked'); privStatus('Todos los permisos revocados y consultas en curso canceladas.'); privRenderCenter(); }
      else if(a === 'clear-log'){ _privExtLog.length = 0; privStatus('Registro borrado.'); privRenderCenter(); }
      else if(a === 'clear-session') privHandleClearSession();
      else if(a === 'free-temp'){ const n = privFreeTemporaryData({ revokeUrls: true }); privStatus(n ? 'Liberado: ' + privPlural(n, 'elemento temporal', 'elementos temporales') + '.' : 'No había datos temporales que liberar.'); privRenderCenter(); }
      else if(a === 'del-hour' || a === 'del-day' || a === 'del-all') privHandleDelete(a);
      else if(a === 'wipe') privHandleWipe();
    });
    root.addEventListener('change', e => {
      const t = e.target;
      if(t.classList && t.classList.contains('pc-block')){
        setProviderBlocked(t.dataset.id, t.checked);
        privStatus(t.checked ? 'Servicio bloqueado.' : 'Servicio desbloqueado: volverá a pedir permiso.');
        privRenderCenter();
      }else if(t.id === 'pc-retention' || t.id === 'pc-histmax') privHandleRetention(t);
    });
  }
  const lo = document.getElementById('local-only-toggle');
  if(lo){
    lo.checked = isLocalOnlyMode();
    lo.addEventListener('change', () => {
      if(lo.checked){ privSet(PRIV_KEYS.localOnly, '1'); privRevokeAllGrants('local_only'); } else privRemove(PRIV_KEYS.localOnly);
      privUpdateChips(); privRenderCenter();
    });
  }
  const chip = document.getElementById('local-only-chip');
  if(chip) chip.addEventListener('click', () => { if(typeof activateTab === 'function') activateTab('ajustes'); });
  window.addEventListener('storage', () => { privUpdateChips(); privRenderCenter(); });
  privUpdateChips(); privRenderCenter();

  // Historial: caducidad al abrir, cada pocos minutos y al volver a la pestaña
  if(purgeExpiredHistory()) privRefreshHistoryViews();
  setInterval(() => { if(purgeExpiredHistory()) privRefreshHistoryViews(); privFreeTemporaryData(); }, 5 * 60000);
  setInterval(() => { privFreeTemporaryData(); }, 60000);
  document.addEventListener('visibilitychange', () => { if(document.visibilityState === 'visible'){ if(purgeExpiredHistory()) privRefreshHistoryViews(); } else privFreeTemporaryData(); });
  window.addEventListener('pagehide', () => { privFreeTemporaryData({ revokeUrls: true }); });

  // Los campos donde se pega contenido sensible no deben acabar en autocompletado, ni en correctores ortográficos en la nube
  document.querySelectorAll('textarea, input[type="text"], input[type="url"], input[type="search"], input[type="tel"], input:not([type])').forEach(el => {
    if(el.closest('#contact-form') || el.closest('#privacy-center-root')) return;
    el.setAttribute('autocomplete', 'off'); el.setAttribute('autocapitalize', 'off'); el.setAttribute('autocorrect', 'off'); el.setAttribute('spellcheck', 'false');
  });
}
document.addEventListener('DOMContentLoaded', privInitCenter);
