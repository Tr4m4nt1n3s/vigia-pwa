/* Service Worker de Vigía — v223 (Modular Architecture).

   Cambios de v223 respecto a v222:
   - La interfaz ya no es un único .html: el JavaScript y el CSS viven en archivos propios (js/**, css/vigia.css) para poder retirar
     'unsafe-inline' de la CSP. TODOS ellos son recursos IMPRESCINDIBLES: se precachean en la instalación junto al documento (si alguno falla,
     la instalación falla y se reintenta, así nunca queda una versión a medias) y se sirven siempre de la copia de ESTA versión.
   - OCR autohospedado (vendor/tesseract/, opcional, ver tools/fetch-ocr-assets.mjs): no se precachea; se guarda en caché la primera vez que se usa
     (lista cerrada OCR_RE) y el estado informa si ya está disponible sin conexión.
   - La lista PRECACHE_REQUIRED se genera y comprueba con tools/build.mjs (--write / --check) a partir del propio index.html.
   - Riesgo residual de la PRIMERA actualización modular (v222 -> v223): mientras el worker v222 siga al mando, solo conoce el documento; si
     descargó el .html nuevo y la persona queda sin conexión ANTES de confirmar la actualización, js/ y css/ no estarán en su caché. El worker
     nuevo ya está instalado y esperando: con conexión basta aceptar la actualización o recargar. Desde v223 en adelante esto no se repite.

   --- Notas de v222 (siguen vigentes) ---


   Cambios de v222 respecto a v221: ninguno de comportamiento en este archivo. v222 añade en el .html el registro de reglas versionado
   (dimensión por ID, no por texto), los veredictos separados de Amenaza / Autenticidad / Privacidad y el registro de comprobaciones
   por módulo con cobertura local y externa; este worker solo sube CACHE_VERSION para que HTML y caché vayan juntos.
   manifest.json no cambia en v222.

   --- Notas de v221 (siguen vigentes) ---

   Cambios de v221 respecto a v220: ninguno de comportamiento en este archivo. v221 añade en el .html el contraste de la app (APK/IPA),
   el acceso manual ampliado a εxodus Privacy con comparación local de versión/firma, la comparación local de dos APK y la búsqueda
   iOS directa a Apple (sin el proxy público allorigins.win); este worker solo sube CACHE_VERSION para que HTML y caché vayan juntos.
   Las consultas externas siguen sin pasar por el Service Worker (van directas del navegador al proveedor, tras el permiso).
   manifest.json no cambia en v221.

   --- Notas de v220 (siguen vigentes) ---

   Cambios de v220 respecto a v219: ninguno de comportamiento en este archivo. v220 añade en el .html comprobaciones opcionales de los
   dominios de un correo, SMS o QR (reutilizando el motor de v217) y accesos manuales (Internet.nl, CNMC, Have I Been Pwned); este worker
   solo sube CACHE_VERSION para que HTML y caché vayan juntos. Las consultas externas siguen sin pasar por el Service Worker (van directas
   del navegador al proveedor, tras el permiso). manifest.json no cambia en v220.

   --- Notas de v219 (siguen vigentes) ---

   Cambios de v219 respecto a v218: ninguno de comportamiento en este archivo. v219 añade en el .html las comprobaciones opcionales de IP
   pública (GreyNoise Community, RIPEstat, InternetDB, ScanMalware por IP) y accesos manuales; este worker solo sube CACHE_VERSION para que
   HTML y caché vayan juntos. Las consultas externas siguen sin pasar por el Service Worker (van directas del navegador al proveedor, tras el permiso).

   --- Notas de v218 (siguen vigentes) ---


   Cambios de v218 respecto a v217: ninguno de comportamiento en este archivo. v218 añade en el .html la comprobación opcional de
   archivos conocidos por hash (CIRCL hashlookup) y accesos manuales por hash; este worker solo sube CACHE_VERSION para que HTML y caché
   vayan juntos. Las consultas externas siguen sin pasar por el Service Worker (van directas del navegador al proveedor, tras el permiso).

   --- Notas de v217 (siguen vigentes) ---


   Cambios de v217 respecto a v216: ninguno de comportamiento en este archivo. v217 añade el motor común de evidencia externa
   en el .html (comprobaciones complementarias); este worker solo sube CACHE_VERSION para que HTML y caché vayan juntos.
   Las consultas externas siguen sin pasar por el Service Worker (van directas del navegador al proveedor, tras el permiso).

   --- Notas de v216 (siguen vigentes) ---

   Cambios de v216 respecto a v215:
   - «Compartir» (POST): el identificador ?vigia_share=<id> y los códigos de error se atienden AQUÍ, con la copia local
     de la app, sin enviar nada al alojamiento. Lo mismo para el método antiguo (GET con ?share_text=…/?text=…/?url=…):
     se intercepta antes de cualquier fetch y NUNCA se reenvía ni se guarda. El contenido se reclama una sola vez,
     solo desde la ventana a la que se redirigió, dentro del ámbito y antes de caducar.
   - Actualizaciones coordinadas: YA NO hay skipWaiting automático. La versión nueva espera hasta que la página (con el
     usuario y sin análisis en curso) lo pida con el mensaje «vigia-skip-waiting»; así HTML, vendor y reglas no se mezclan.
   - Recursos estáticos (vendor/, fuentes, iconos, manifest): la copia precacheada de ESTA versión se sirve siempre,
     sin actualizarla en segundo plano (cambian solo al cambiar CACHE_VERSION). Se añaden las fuentes (fonts/*.woff2),
     que hasta v215 no estaban en la lista y no funcionaban sin conexión.
   - El estado (mensaje «vigia-sw-status») informa de la versión y de qué recursos hay realmente guardados.

   Sube este archivo a GitHub en la MISMA carpeta que el .html (index.html o
   vigia-analisis-amenazas.html), manifest.json y las carpetas icons/, fonts/ y vendor/.

   IMPORTANTE al publicar una versión nueva del .html: sube también este archivo
   con CACHE_VERSION incrementado (v222 -> v223 -> ...). El navegador solo
   reinstala el Service Worker cuando sw.js cambia byte a byte; cambiar
   CACHE_VERSION es la forma de forzarlo y de que se purguen las cachés viejas.

   Qué hace (y qué NO hace):
   - Recibe «Compartir» por POST y lo intercepta AQUÍ, en el dispositivo. El contenido
     compartido no se reenvía a ningún servidor, no se escribe en ninguna caché ni en
     IndexedDB: vive en la memoria de este worker unos segundos hasta que la página lo
     reclama una sola vez (o caduca).
     RIESGO RESIDUAL: si este worker no estuviera activo cuando llega el POST (primera instalación sin activar, worker
     terminado o desinstalado, otra ventana de navegador sin controlador), el navegador enviaría el formulario al servidor que
     aloja Vigía. Un Service Worker no puede evitarlo, y rechazar el POST en el servidor NO impide que el servidor ya haya
     recibido el cuerpo. Alternativas: copiar y pegar, o retirar share_target de manifest.json.
   - Solo guarda en caché una lista cerrada de recursos propios (el documento de la app,
     el manifest, los iconos, las fuentes y los componentes JavaScript de vendor/). Nunca guarda respuestas con parámetros de
     consulta, peticiones a otros orígenes, ni respuestas con Cache-Control: no-store.
   - Cada ámbito (scope) usa su propia caché; limpiar una no toca las de otras apps del
     mismo origen. */
const CACHE_VERSION = 'vigia-shell-v224';
const CACHE_PREFIX  = 'vigia-shell-';

const SCOPE_URL  = new URL(self.registration.scope);      // p. ej. https://host/vigia-pwa/
const SCOPE_PATH = SCOPE_URL.pathname;                    // p. ej. /vigia-pwa/
const CACHE_NAME = CACHE_VERSION + '@' + SCOPE_PATH;      // caché aislada por ámbito
const SHARE_PATH = SCOPE_PATH + 'share-target';           // debe coincidir con share_target.action del manifest

/* ---- Allowlist de recursos cacheables (rutas relativas al ámbito) ---- */
const DOCUMENT_RE = /^(?:index\.html|vigia-analisis-amenazas(?:_v\d+)?\.html)?$/;
const MANIFEST_PATH = 'manifest.json';
const ICON_RE = /^icons\/[A-Za-z0-9._-]+\.(?:png|svg|ico|webp)$/;
const VENDOR_RE = /^vendor\/[A-Za-z0-9._-]+\.js$/;
const FONT_RE = /^fonts\/[A-Za-z0-9._-]+\.woff2$/;
const APP_JS_RE = /^js\/(?:[a-z0-9-]+\/)*[A-Za-z0-9._-]+\.js$/;     // v223: partes de la aplicación (scripts clásicos y módulos ES)
const OCR_RE = /^vendor\/tesseract\/(?:(?:core|lang)\/)?[A-Za-z0-9._-]+\.(?:js|gz)$/;   // v223: OCR autohospedado; NO se precachea (≈12 MB): se guarda al usarlo la primera vez
const APP_CSS_RE = /^css\/[A-Za-z0-9._-]+\.css$/;                 // v223

const PRECACHE_REQUIRED = [
  { rel: '', kind: 'document' },
  /* BEGIN APP_PARTS (generado por tools/build.mjs --write; no editar a mano) */
  { rel: 'css/vigia.css',                   kind: 'appcss' },
  { rel: 'js/boot/antiframe.js',            kind: 'appjs' },
  { rel: 'js/ui/navigation.js',             kind: 'appjs' },
  { rel: 'js/privacy/privacy-center.js',    kind: 'appjs' },
  { rel: 'js/core/platform.js',             kind: 'appjs' },
  { rel: 'js/modules/export.js',            kind: 'appjs' },
  { rel: 'js/core/utils-scoring.js',        kind: 'appjs' },
  { rel: 'js/ui/guide.js',                  kind: 'appjs' },
  { rel: 'js/analyzers/url.js',             kind: 'appjs' },
  { rel: 'js/analyzers/email.js',           kind: 'appjs' },
  { rel: 'js/analyzers/app.js',             kind: 'appjs' },
  { rel: 'js/analyzers/sms.js',             kind: 'appjs' },
  { rel: 'js/analyzers/files.js',           kind: 'appjs' },
  { rel: 'js/ui/pwa.js',                    kind: 'appjs' },
  { rel: 'js/ui/install-guide.js',          kind: 'appjs' },
  { rel: 'js/ui/contact.js',                kind: 'appjs' },
  { rel: 'js/ui/keyboard.js',               kind: 'appjs' },
  { rel: 'js/ui/incident-response.js',      kind: 'appjs' }
  /* END APP_PARTS */
];
const PRECACHE_OPTIONAL = [
  { rel: 'manifest.json',          kind: 'manifest' },
  { rel: 'icons/favicon.svg',      kind: 'icon' },
  { rel: 'icons/favicon-32.png',   kind: 'icon' },
  { rel: 'icons/favicon-16.png',   kind: 'icon' },
  { rel: 'icons/favicon.ico',      kind: 'icon' },
  { rel: 'icons/icon-192.png',     kind: 'icon' },
  { rel: 'icons/icon-512.png',     kind: 'icon' },
  { rel: 'fonts/AtkinsonHyperlegibleNext-Regular.woff2',  kind: 'font' },
  { rel: 'fonts/AtkinsonHyperlegibleNext-Medium.woff2',   kind: 'font' },
  { rel: 'fonts/AtkinsonHyperlegibleNext-SemiBold.woff2', kind: 'font' },
  { rel: 'fonts/AtkinsonHyperlegibleNext-Bold.woff2',     kind: 'font' },
  { rel: 'vendor/jspdf-4.2.1.umd.min.js', kind: 'script' },
  { rel: 'vendor/jszip.min.js',     kind: 'script' },
  { rel: 'vendor/jsQR.js',          kind: 'script' }
];

/* ---- Compartir (Web Share Target, POST) ---- */
const SHARE_TTL_MS   = 60 * 1000;                 // el contenido compartido caduca en memoria
const SHARE_MAX_PENDING = 5;
const SHARE_MAX_BODY = 256 * 1024;                // cuerpo máximo que se acepta leer
const SHARE_LIMITS   = { title: 300, text: 20000, url: 4000 };
const sharePending   = new Map();                 // id -> { title, text, url, truncated, truncatedFields, timer, release, expiresAt, clientIds, navSeen }
/* Parámetros del método ANTIGUO (GET con el contenido en la dirección). Se interceptan antes de cualquier fetch. */
const LEGACY_SHARE_PARAMS = ['share_text', 'share_url', 'share_title', 'text', 'url', 'title'];
const SHARE_RECEIPT_PARAMS = ['vigia_share', 'vigia_share_error'];

const NAV_TIMEOUT_MS = 6000;                      // con copia local disponible, no esperar más a la red

/* ======================================================================= */

function relPath(url){ return url.pathname.slice(SCOPE_PATH.length); }
function inScope(url){ return url.origin === self.location.origin && url.pathname.startsWith(SCOPE_PATH); }
function isDocumentPath(url){ return inScope(url) && DOCUMENT_RE.test(relPath(url)); }
function assetKind(url){
  if(!inScope(url)) return null;
  const rel = relPath(url);
  if(rel === MANIFEST_PATH) return 'manifest';
  if(ICON_RE.test(rel)) return 'icon';
  if(VENDOR_RE.test(rel)) return 'script';
  if(FONT_RE.test(rel)) return 'font';
  if(APP_JS_RE.test(rel)) return 'appjs';
  if(OCR_RE.test(rel)) return 'ocr';
  if(APP_CSS_RE.test(rel)) return 'appcss';
  return null;
}
function cleanKey(url){ return url.origin + url.pathname; } // clave de caché SIN consulta ni fragmento

/* Una respuesta solo se guarda si es del propio origen, correcta, del tipo esperado y no prohíbe cachearla. */
function isCacheable(res, kind){
  if(!res || res.status !== 200 || res.type !== 'basic') return false;
  if(/\bno-store\b/i.test(res.headers.get('Cache-Control') || '')) return false;
  const ct = (res.headers.get('Content-Type') || '').toLowerCase();
  if(kind === 'document') return ct.startsWith('text/html');
  if(kind === 'manifest') return ct.includes('json');
  if(kind === 'icon')     return ct.startsWith('image/');
  if(kind === 'script' || kind === 'appjs') return /javascript|ecmascript/.test(ct);
  if(kind === 'appcss')   return ct.startsWith('text/css');
  if(kind === 'ocr')      return /javascript|ecmascript|gzip|octet-stream/.test(ct);
  if(kind === 'font')     return /font|woff|octet-stream/.test(ct);
  return false;
}

/* Escritura en caché que nunca lanza: un error de cuota o de escritura no debe romper la respuesta al usuario.
   Recibe ya una respuesta CLONADA (la clonación se hace de forma síncrona, antes de que nadie lea el cuerpo). */
async function putSafe(key, response){
  try{
    const cache = await caches.open(CACHE_NAME);
    await cache.put(key, response);
    return true;
  }catch(_){ return false; }
}

/* Si el servidor respondió tras una redirección, una respuesta «redirected» no puede servirse luego a una navegación:
   se copia a una respuesta limpia antes de guardarla. */
async function cleanResponse(res){
  if(!res.redirected) return res;
  const body = await res.blob();
  return new Response(body, { status: res.status, statusText: res.statusText, headers: res.headers });
}

function offlineResponse(){
  const html = '<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>Vigía · sin conexión</title></head><body style="font-family:system-ui,sans-serif;max-width:34em;margin:12vh auto;padding:0 1.2em;line-height:1.5">' +
    '<h1 style="font-size:1.3em">Vigía no está disponible sin conexión todavía</h1>' +
    '<p>Para poder abrirla sin conexión, Vigía necesita haberse cargado completa al menos una vez con internet. Conéctate y vuelve a abrirla.</p>' +
    '</body></html>';
  return new Response(html, { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}

/* ---------------------------- Ciclo de vida ---------------------------- */

async function precache(){
  const cache = await caches.open(CACHE_NAME);
  const fetchOne = async (item) => {
    const url = new URL(item.rel, SCOPE_URL);
    const res = await fetch(new Request(url.href, { cache: 'reload' })); // salta la caché HTTP: copia fresca
    if(!isCacheable(res, item.kind)) throw new Error('respuesta no cacheable: ' + url.pathname + ' (' + res.status + ')');
    await cache.put(cleanKey(url), await cleanResponse(res));
  };
  // Lo imprescindible (el documento de la app) debe quedar guardado o la instalación falla y se reintentará.
  await Promise.all(PRECACHE_REQUIRED.map(fetchOne));
  // Lo imprescindible incluye, desde v223, el CSS y todos los js/ de la aplicación (ver PRECACHE_REQUIRED).
  // Lo opcional (manifest, iconos) no bloquea la instalación si alguno falta.
  await Promise.allSettled(PRECACHE_OPTIONAL.map(fetchOne));
}

self.addEventListener('install', e => {
  // v216: SIN skipWaiting automático. La versión nueva espera a que la página lo pida (mensaje «vigia-skip-waiting»).
  e.waitUntil(precache());
});

self.addEventListener('activate', e => {
  e.waitUntil((async () => {
    const names = await caches.keys();
    // Se borra toda caché de Vigía que no sea la actual y que sea de este ámbito o de formato antiguo (sin ámbito).
    // Las cachés antiguas (v207 y anteriores) podían contener documentos con parámetros de consulta (p. ej. contenido
    // compartido en ?share_text=…): purgarlas es parte de esta versión. Las cachés con ámbito de OTRA ruta no se tocan.
    await Promise.all(names
      .filter(n => n.startsWith(CACHE_PREFIX) && n !== CACHE_NAME && (!n.includes('@') || n.endsWith('@' + SCOPE_PATH)))
      .map(n => caches.delete(n)));
    await self.clients.claim();
  })());
});

/* ----------------------- Compartir: recepción local ----------------------- */

function safeSlice(s, max){
  if(s.length <= max) return s;
  let out = s.slice(0, max);
  const last = out.charCodeAt(out.length - 1);
  if(last >= 0xD800 && last <= 0xDBFF) out = out.slice(0, -1); // no cortar un par sustituto por la mitad
  return out;
}
function dropShare(id){
  const entry = sharePending.get(id);
  if(!entry) return;
  clearTimeout(entry.timer);
  sharePending.delete(id);
  entry.release();
}
function shareRedirect(query){
  return Response.redirect(SCOPE_URL.href + '?' + query, 303);
}
function hasAnyParam(url, names){ return names.some(k => url.searchParams.has(k)); }
function isShareNavigation(url){
  return inScope(url) && url.search !== '' && (hasAnyParam(url, SHARE_RECEIPT_PARAMS) || hasAnyParam(url, LEGACY_SHARE_PARAMS));
}
/* Comprueba que quien reclama es una VENTANA de este ámbito y, si se conoce, la ventana a la que se redirigió el contenido. */
function claimRejection(entry, src){
  if(!src || src.type !== 'window') return 'bad_client';
  let u; try{ u = new URL(src.url); }catch(_){ return 'bad_client'; }
  if(!inScope(u)) return 'bad_scope';
  if(entry.clientIds.size && !entry.clientIds.has(src.id)) return 'client_mismatch';
  return null;
}
function shareFallbackResponse(){
  const html = '<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<meta name="referrer" content="no-referrer"><title>Vigía · contenido compartido no recibido</title></head>' +
    '<body style="font-family:system-ui,sans-serif;max-width:34em;margin:12vh auto;padding:0 1.2em;line-height:1.5">' +
    '<h1 style="font-size:1.3em">No se ha podido abrir Vigía desde la copia local</h1>' +
    '<p>El contenido compartido se ha descartado y no se ha enviado a ningún servidor desde este dispositivo. Abre Vigía con conexión una vez para guardar la copia local, y copia y pega el texto en la app.</p>' +
    '<p><a href="' + SCOPE_URL.pathname + '">Abrir Vigía</a></p></body></html>';
  return new Response(html, { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' } });
}

/* Lee el cuerpo de la petición con un tope de bytes; si lo supera, cancela la lectura y no guarda nada. */
async function readBounded(request, max){
  if(!request.body) return { blob: new Blob([]) };
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  for(;;){
    const { done, value } = await reader.read();
    if(done) break;
    size += value.byteLength;
    if(size > max){ try{ await reader.cancel(); }catch(_){} return { tooLarge: true }; }
    chunks.push(value);
  }
  return { blob: new Blob(chunks) };
}

function handleShare(e){
  // El worker se mantiene vivo (hold) hasta que la página reclame el contenido o caduque, para que no se pierda
  // por una terminación del worker entre la redirección y la carga de la página.
  let release;
  const hold = new Promise(r => { release = r; });
  e.waitUntil(hold);

  e.respondWith((async () => {
    try{
      // Lectura ACOTADA del cuerpo: se corta en cuanto supera el máximo (la cabecera content-length no es fiable en navegaciones).
      const bounded = await readBounded(e.request.clone(), SHARE_MAX_BODY);
      if(bounded.tooLarge){ release(); return shareRedirect('vigia_share_error=too_large'); }
      const form = await new Response(bounded.blob, { headers: { 'Content-Type': e.request.headers.get('Content-Type') || '' } }).formData();
      const data = { title: '', text: '', url: '' };
      let truncated = false, any = false; const truncatedFields = [];
      for(const k of ['title', 'text', 'url']){
        const v = form.get(k);
        if(typeof v !== 'string') continue;          // los archivos (File) se ignoran y NUNCA se leen
        let s = v.trim();
        if(s.length > SHARE_LIMITS[k]){ s = safeSlice(s, SHARE_LIMITS[k]); truncated = true; truncatedFields.push(k); }
        data[k] = s;
        if(s && k !== 'title') any = true;           // solo texto o URL cuentan como contenido analizable
      }
      if(!any){ release(); return shareRedirect('vigia_share_error=empty'); }

      // Hueco para el nuevo: se descarta lo más antiguo si hay demasiados pendientes.
      while(sharePending.size >= SHARE_MAX_PENDING){ dropShare(sharePending.keys().next().value); }

      const id = crypto.randomUUID();
      const timer = setTimeout(() => dropShare(id), SHARE_TTL_MS);
      const clientIds = new Set(); if(e.resultingClientId) clientIds.add(e.resultingClientId);
      sharePending.set(id, Object.assign(data, { truncated, truncatedFields, timer, release, expiresAt: Date.now() + SHARE_TTL_MS, clientIds, navSeen: false }));
      return shareRedirect('vigia_share=' + id);
    }catch(_){
      release();
      return shareRedirect('vigia_share_error=parse');
    }
  })());
}

/* Canal de mensajes con la página (MessageChannel): reclamar contenido compartido (un solo uso) y consultar estado. */
self.addEventListener('message', e => {
  const msg = e.data, port = e.ports && e.ports[0];
  if(!msg || typeof msg.type !== 'string') return;
  if(e.origin && e.origin !== self.location.origin) return;
  const src = e.source;

  // Activar una versión nueva en espera: solo la pide una ventana de este ámbito (la página lo hace con el usuario y sin análisis en curso).
  if(msg.type === 'vigia-skip-waiting'){
    let ok = false;
    try{ ok = !!(src && src.type === 'window' && inScope(new URL(src.url))); }catch(_){ ok = false; }
    if(ok) e.waitUntil(self.skipWaiting());
    return;
  }
  if(!port) return;

  if(msg.type === 'vigia-share-claim'){
    const id = typeof msg.id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(msg.id) ? msg.id : null;
    const entry = id ? sharePending.get(id) : null;
    if(!entry){ port.postMessage({ ok: false, reason: 'unknown_or_expired' }); return; }
    if(Date.now() > entry.expiresAt){ dropShare(id); port.postMessage({ ok: false, reason: 'unknown_or_expired' }); return; }
    const why = claimRejection(entry, src);
    if(why){ port.postMessage({ ok: false, reason: why }); return; }   // se rechaza SIN consumir: otra ventana no puede «quemarlo»
    const payload = { ok: true, title: entry.title, text: entry.text, url: entry.url, truncated: entry.truncated, truncatedFields: entry.truncatedFields.slice(),
                      limits: SHARE_LIMITS };
    dropShare(id);                                   // un solo uso: tras entregarlo, se olvida
    port.postMessage(payload);
    return;
  }

  if(msg.type === 'vigia-sw-status'){
    e.waitUntil((async () => {
      let shellCached = false; const resources = {};
      try{
        shellCached = !!(await caches.match(cleanKey(SCOPE_URL), { cacheName: CACHE_NAME }));
        const cache = await caches.open(CACHE_NAME);
        for(const item of PRECACHE_REQUIRED.concat(PRECACHE_OPTIONAL)){
          resources[item.rel || '(documento)'] = !!(await cache.match(cleanKey(new URL(item.rel, SCOPE_URL))));
        }
        // v223: ¿está guardado el OCR autohospedado? Motor, worker, los dos idiomas y AL MENOS un núcleo (el navegador solo pide el que usa: con o sin SIMD).
        const ocrKeys = (await cache.keys()).map(r => new URL(r.url).pathname.slice(SCOPE_PATH.length)).filter(p => OCR_RE.test(p));
        const has = f => ocrKeys.includes('vendor/tesseract/' + f);
        resources['(ocr-local)'] = ['tesseract.min.js', 'worker.min.js', 'lang/spa.traineddata.gz', 'lang/eng.traineddata.gz'].every(has) && (has('core/tesseract-core-simd-lstm.wasm.js') || has('core/tesseract-core-lstm.wasm.js'));
      }catch(_){}
      port.postMessage({ ok: true, version: CACHE_VERSION, scope: SCOPE_PATH, shellCached, resources });
    })());
  }
});

/* ------------------------------- Fetch -------------------------------- */

async function matchShell(url){
  if(!isDocumentPath(url)) return null;
  const cache = await caches.open(CACHE_NAME);
  return (await cache.match(cleanKey(url))) || (await cache.match(cleanKey(SCOPE_URL))) || null;
}

/* Navegaciones con contenido compartido (recibo ?vigia_share=…, error, o método antiguo GET): se sirven SIEMPRE desde la copia
   local, sin fetch. Así el identificador y el contenido no llegan nunca al alojamiento. Nunca se guarda esta respuesta. */
async function handleShareNavigation(e, url){
  const id = url.searchParams.get('vigia_share');
  const entry = id ? sharePending.get(id) : null;
  if(entry){ entry.navSeen = true; if(e.resultingClientId) entry.clientIds.add(e.resultingClientId); }
  let cached = null;
  try{
    const cache = await caches.open(CACHE_NAME);
    cached = (await cache.match(cleanKey(SCOPE_URL))) || (await cache.match(cleanKey(new URL('index.html', SCOPE_URL)))) || null;
  }catch(_){ cached = null; }
  if(cached) return cached;
  if(id) dropShare(id);                                  // sin copia local no se puede entregar: se descarta
  return shareFallbackResponse();
}

async function handleNavigation(e, url){
  const req = e.request;
  const cached = await matchShell(url);
  let res = null;
  try{
    if(cached){
      // Con copia local, no se espera indefinidamente a una red lenta o inestable.
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), NAV_TIMEOUT_MS);
      try{ res = await fetch(req, { signal: ctrl.signal }); } finally { clearTimeout(t); }
    }else{
      res = await fetch(req);
    }
  }catch(_){ res = null; }

  if(res && !(cached && res.status >= 500)){
    // Solo documentos de la allowlist, sin parámetros de consulta, y respuestas válidas.
    if(url.search === '' && isDocumentPath(url) && isCacheable(res, 'document')){
      e.waitUntil(putSafe(cleanKey(url), res.clone())); // clon síncrono, escritura bajo waitUntil
    }
    return res;
  }
  return cached || offlineResponse();
}

/* v216/v223: los recursos estáticos (vendor/, fuentes, iconos, manifest, js/ y css/ de la aplicación) se sirven de la copia precacheada de ESTA versión y NO se
   actualizan en segundo plano: cambian solo al cambiar CACHE_VERSION, para no mezclar componentes de dos versiones. Si no están en
   la caché (no se pudieron precachear) se piden a la red y se guardan. */
async function handleAsset(e, url, kind){
  const key = cleanKey(url);
  const cache = await caches.open(CACHE_NAME);
  const cached = await cache.match(key);
  if(cached) return cached;
  try{
    const res = await fetch(e.request);
    if(isCacheable(res, kind)) e.waitUntil(putSafe(key, res.clone()));
    return res;
  }catch(_){ return Response.error(); }
}

self.addEventListener('fetch', e => {
  const req = e.request;
  let url;
  try{ url = new URL(req.url); }catch(_){ return; }
  if(url.origin !== self.location.origin) return;        // otros orígenes: sin intervención, nunca se cachean

  if(req.method === 'POST'){
    if(req.mode === 'navigate' && url.pathname === SHARE_PATH) handleShare(e);
    return;                                              // cualquier otro POST: comportamiento normal del navegador
  }
  if(req.method !== 'GET') return;
  if(!url.pathname.startsWith(SCOPE_PATH)) return;

  if(req.mode === 'navigate'){
    if(url.pathname === SHARE_PATH){                     // abrir la URL de compartir a mano: volver a la app, sin contenido
      e.respondWith(Response.redirect(SCOPE_URL.href, 303));
      return;
    }
    if(isShareNavigation(url)){ e.respondWith(handleShareNavigation(e, url)); return; }
    e.respondWith(handleNavigation(e, url));
    return;
  }

  const kind = url.search === '' ? assetKind(url) : null; // recursos con parámetros: nunca se cachean
  if(kind) e.respondWith(handleAsset(e, url, kind));
});
