/* Service Worker de Vigía — v215 (Security Hardening II: jsPDF 4.2.1 con copia local versionada
   vendor/jspdf-4.2.1.umd.min.js; sin cambios de lógica en este worker salvo esa ruta de precaché).

   Sube este archivo a GitHub en la MISMA carpeta que el .html (index.html o
   vigia-analisis-amenazas.html), manifest.json y las carpetas icons/ y vendor/.

   IMPORTANTE al publicar una versión nueva del .html: sube también este archivo
   con CACHE_VERSION incrementado (v215 -> v216 -> ...). El navegador solo
   reinstala el Service Worker cuando sw.js cambia byte a byte; cambiar
   CACHE_VERSION es la forma de forzarlo y de que se purguen las cachés viejas.

   Qué hace (y qué NO hace):
   - Recibe «Compartir» por POST y lo intercepta AQUÍ, en el dispositivo. El contenido
     compartido no se reenvía a ningún servidor, no se escribe en ninguna caché ni en
     IndexedDB: vive en la memoria de este worker unos segundos hasta que la página lo
     reclama una sola vez (o caduca). Si este worker no estuviera activo cuando llega el
     POST, el navegador enviaría el formulario al servidor que aloja Vigía: es una
     limitación del navegador que un Service Worker no puede evitar si no está activo.
   - Solo guarda en caché una lista cerrada de recursos propios (el documento de la app,
     el manifest, los iconos y los componentes JavaScript de vendor/). Nunca guarda respuestas con parámetros de consulta,
     peticiones a otros orígenes, ni respuestas con Cache-Control: no-store.
   - Cada ámbito (scope) usa su propia caché; limpiar una no toca las de otras apps del
     mismo origen. */
const CACHE_VERSION = 'vigia-shell-v215';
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

const PRECACHE_REQUIRED = [ { rel: '', kind: 'document' } ];
const PRECACHE_OPTIONAL = [
  { rel: 'manifest.json',          kind: 'manifest' },
  { rel: 'icons/favicon.svg',      kind: 'icon' },
  { rel: 'icons/favicon-32.png',   kind: 'icon' },
  { rel: 'icons/favicon-16.png',   kind: 'icon' },
  { rel: 'icons/favicon.ico',      kind: 'icon' },
  { rel: 'icons/icon-192.png',     kind: 'icon' },
  { rel: 'vendor/jspdf-4.2.1.umd.min.js', kind: 'script' },
  { rel: 'vendor/jszip.min.js',     kind: 'script' },
  { rel: 'vendor/jsQR.js',          kind: 'script' }
];

/* ---- Compartir (Web Share Target, POST) ---- */
const SHARE_TTL_MS   = 60 * 1000;                 // el contenido compartido caduca en memoria
const SHARE_MAX_PENDING = 5;
const SHARE_MAX_BODY = 256 * 1024;                // cuerpo máximo que se acepta leer
const SHARE_LIMITS   = { title: 300, text: 20000, url: 4000 };
const sharePending   = new Map();                 // id -> { title, text, url, truncated, timer, release }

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
  if(kind === 'script')   return /javascript|ecmascript/.test(ct);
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
  // Lo opcional (manifest, iconos) no bloquea la instalación si alguno falta.
  await Promise.allSettled(PRECACHE_OPTIONAL.map(fetchOne));
}

self.addEventListener('install', e => {
  e.waitUntil(precache().then(() => self.skipWaiting()));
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
      let truncated = false, any = false;
      for(const k of ['title', 'text', 'url']){
        const v = form.get(k);
        if(typeof v !== 'string') continue;          // los archivos (File) se ignoran y NUNCA se leen
        let s = v.trim();
        if(s.length > SHARE_LIMITS[k]){ s = safeSlice(s, SHARE_LIMITS[k]); truncated = true; }
        data[k] = s;
        if(s && k !== 'title') any = true;           // solo texto o URL cuentan como contenido analizable
      }
      if(!any){ release(); return shareRedirect('vigia_share_error=empty'); }

      // Hueco para el nuevo: se descarta lo más antiguo si hay demasiados pendientes.
      while(sharePending.size >= SHARE_MAX_PENDING){ dropShare(sharePending.keys().next().value); }

      const id = crypto.randomUUID();
      const timer = setTimeout(() => dropShare(id), SHARE_TTL_MS);
      sharePending.set(id, Object.assign(data, { truncated, timer, release }));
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
  if(!msg || typeof msg.type !== 'string' || !port) return;
  if(e.origin && e.origin !== self.location.origin) return;

  if(msg.type === 'vigia-share-claim'){
    const id = typeof msg.id === 'string' && /^[0-9a-f-]{36}$/.test(msg.id) ? msg.id : null;
    const entry = id ? sharePending.get(id) : null;
    if(!entry){ port.postMessage({ ok: false, reason: 'unknown_or_expired' }); return; }
    const payload = { ok: true, title: entry.title, text: entry.text, url: entry.url, truncated: entry.truncated };
    dropShare(id);                                   // un solo uso: tras entregarlo, se olvida
    port.postMessage(payload);
    return;
  }

  if(msg.type === 'vigia-sw-status'){
    e.waitUntil((async () => {
      let shellCached = false;
      try{ shellCached = !!(await caches.match(cleanKey(SCOPE_URL), { cacheName: CACHE_NAME })); }catch(_){}
      port.postMessage({ ok: true, version: CACHE_VERSION, scope: SCOPE_PATH, shellCached });
    })());
  }
});

/* ------------------------------- Fetch -------------------------------- */

async function matchShell(url){
  if(!isDocumentPath(url)) return null;
  const cache = await caches.open(CACHE_NAME);
  return (await cache.match(cleanKey(url))) || (await cache.match(cleanKey(SCOPE_URL))) || null;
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

async function handleAsset(e, url, kind){
  const key = cleanKey(url);
  const cache = await caches.open(CACHE_NAME);
  const cached = await cache.match(key);
  const network = fetch(e.request).then(res => {
    if(isCacheable(res, kind)) e.waitUntil(putSafe(key, res.clone()));
    return res;
  }).catch(() => null);
  if(cached){ e.waitUntil(network); return cached; }     // copia inmediata y actualización en segundo plano
  return (await network) || Response.error();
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
    e.respondWith(handleNavigation(e, url));
    return;
  }

  const kind = url.search === '' ? assetKind(url) : null; // recursos con parámetros: nunca se cachean
  if(kind) e.respondWith(handleAsset(e, url, kind));
});
