/* Service Worker de Vigía — v235 (sistema de diseño y componentes base).

   Cambios de v234 respecto a v233: ninguno de comportamiento del Service Worker; solo sube CACHE_VERSION, registra js/core/runs.js en PRECACHE_REQUIRED y los hashes del bloque INTEGRITY
   (HTML y caché van juntos). manifest.json no cambia.

   Cambios de v233 respecto a v232: ninguno de comportamiento del Service Worker; solo sube CACHE_VERSION y los hashes del bloque INTEGRITY
   (cambian index.html, css/vigia.css, utils-scoring.js, export.js y las etiquetas de versión de todos los scripts). manifest.json no cambia.

   (v232) Ciclo de vida del comprobador de contraseñas, navegación externa con consentimiento y revisión de cabeceras.

   Cambios de v232 respecto a v231: ninguno de comportamiento del Service Worker; solo sube CACHE_VERSION y los hashes del bloque INTEGRITY
   (cambian el HTML-estilos, privacy-center.js, pwned-passwords.js, navigation.js, url.js, app.js, sms.js y utils-scoring.js). Las peticiones a otros
   orígenes (incluida api.pwnedpasswords.com) siguen sin pasar por el Service Worker: ni se interceptan ni se cachean. manifest.json no cambia.


   Cambios de v231 respecto a v230: ninguno de comportamiento del Service Worker; solo sube CACHE_VERSION y los hashes del bloque INTEGRITY
   (cambian url.js, app.js, files.js y utils-scoring.js). Las consultas externas siguen sin pasar por el Service Worker. manifest.json no cambia.

   Cambios de v230 respecto a v229: ninguno de comportamiento. v230 añade en el .html la comprobación opcional de contraseñas (Pwned Passwords,
   solo prefijo de 5 caracteres, permiso por consulta) y accesos manuales (MXToolbox, ViewDNS, CyberChef sin datos); este worker solo sube
   CACHE_VERSION y registra el módulo nuevo. Las consultas externas siguen sin pasar por el Service Worker. manifest.json no cambia.

   Cambios de v225 respecto a v224 (hallazgo A01):
   - El documento se sirve SIEMPRE de la copia de esta compilación (cache-first). Ya no se descarga HTML nuevo mientras js/ y css/ salen
     de la caché anterior, ni se sobrescribe la caché activa con lo que haya en la red. Las novedades llegan solo al cambiar sw.js.
   - Cada archivo se comprueba (SHA-384, bloque INTEGRITY generado por tools/build.mjs) y su tipo MIME antes de guardarlo o servirlo.
     La versión nueva se descarga entera en una caché propia; si un archivo imprescindible falta o no coincide (rollout a medias),
     la instalación falla, no queda caché parcial y sigue mandando la versión anterior.
   - Si hay que recurrir a la red (entrada desalojada de la caché) y el archivo es de otra compilación, no se sirve.
   - Actualizar se rechaza si OTRA ventana declara un análisis en curso.

   --- Notas de v223 ---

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
const CACHE_VERSION = 'vigia-shell-v243';
const CACHE_PREFIX  = 'vigia-shell-';

const SCOPE_URL  = new URL(self.registration.scope);      // p. ej. https://host/vigia-pwa/
const SCOPE_PATH = SCOPE_URL.pathname;                    // p. ej. /vigia-pwa/

/* BEGIN INTEGRITY (generado por tools/build.mjs --write; no editar a mano). '' es el documento (index.html). */
const BUILD_ID = 'b4342df04506';
const INTEGRITY = {
  '': 'sha384-qEQI5Uz7H7Qj2XvejHT4uhsxVgUoUBjg6RL2HtKEewDCHYOPZvIQBfDoqTeGSrWR',
  'assets/faro/mar-despejado-dia.svg': 'sha384-7TrNchMFMp+KuWRdU5hJUCju4HAoKq/At+oAujHNnCzB+2FpLNxEIsu5mDDwfDnu',
  'assets/faro/mar-despejado-noche.svg': 'sha384-7TrNchMFMp+KuWRdU5hJUCju4HAoKq/At+oAujHNnCzB+2FpLNxEIsu5mDDwfDnu',
  'assets/faro/mar-escritorio-sencillo-dia.svg': 'sha384-976poza89KZSCMLfrXLJy1Sczzf5Q9c/ckOU/izslHRzpZhOT41AIdSz09aRhjfX',
  'assets/faro/mar-escritorio-sencillo-noche.svg': 'sha384-jnJpTT+1Tomfkn6S/ellJpnqQetZWb3X0KtvhdQ6dy53RqMKkT/wByRjMWCptKOf',
  'assets/faro/mar-escritorio-tecnico-dia.svg': 'sha384-vbAzwqU9eUPWLTVZD/lxfXj8hlnOZd4Ep+IfYlNvkouutBNUkDf+la+jfU5G+4Z3',
  'assets/faro/mar-escritorio-tecnico-noche.svg': 'sha384-vWjYSWs2EYv39ineusLT7e+YfeB0HpciRUgQmQ3m5djRz1hPVKQF+OwX1MINTv6u',
  'assets/faro/mar-movil-sencillo-dia.svg': 'sha384-SVsWI5ZE5Uyt0pIPDt1KgBb1YEdi+VPKq3X5D9c07zlSv3ZyGKIeG8L1L7m7fgBM',
  'assets/faro/mar-movil-sencillo-noche.svg': 'sha384-pJb+fvGm0VQOLq9DlAKxRuEetquP493+r3Cz0cjyuUegc/wOb3ZUfk9ul8gENIEO',
  'assets/faro/mar-movil-tecnico-dia.svg': 'sha384-YdIz9kNe/nzQ22v4Zxalc9kE+WfXtri4TTcYCUf1/sc9ROBmXfWpGv6gWPDU8euA',
  'assets/faro/mar-movil-tecnico-noche.svg': 'sha384-sWPGktQxgsvPxUiCD4DAx3sfT74TPSRWYi53XWscFevhMH6JNxwJ/XwdFa1QpUYs',
  'assets/faro/mar-parcial-dia.svg': 'sha384-7TrNchMFMp+KuWRdU5hJUCju4HAoKq/At+oAujHNnCzB+2FpLNxEIsu5mDDwfDnu',
  'assets/faro/mar-parcial-noche.svg': 'sha384-7TrNchMFMp+KuWRdU5hJUCju4HAoKq/At+oAujHNnCzB+2FpLNxEIsu5mDDwfDnu',
  'assets/faro/mar-peligro-dia.svg': 'sha384-7TrNchMFMp+KuWRdU5hJUCju4HAoKq/At+oAujHNnCzB+2FpLNxEIsu5mDDwfDnu',
  'assets/faro/mar-peligro-noche.svg': 'sha384-7TrNchMFMp+KuWRdU5hJUCju4HAoKq/At+oAujHNnCzB+2FpLNxEIsu5mDDwfDnu',
  'assets/faro/mar-precaucion-dia.svg': 'sha384-7TrNchMFMp+KuWRdU5hJUCju4HAoKq/At+oAujHNnCzB+2FpLNxEIsu5mDDwfDnu',
  'assets/faro/mar-precaucion-noche.svg': 'sha384-7TrNchMFMp+KuWRdU5hJUCju4HAoKq/At+oAujHNnCzB+2FpLNxEIsu5mDDwfDnu',
  'assets/faro/mar-sin-datos-dia.svg': 'sha384-7TrNchMFMp+KuWRdU5hJUCju4HAoKq/At+oAujHNnCzB+2FpLNxEIsu5mDDwfDnu',
  'assets/faro/mar-sin-datos-noche.svg': 'sha384-7TrNchMFMp+KuWRdU5hJUCju4HAoKq/At+oAujHNnCzB+2FpLNxEIsu5mDDwfDnu',
  'assets/faro/ondas-dia.svg': 'sha384-DSmWHI0cqhgOYJH/MZkj+jLCt3ILecOq3Uz/LAoLoNwWyM580P7H2vvi2lLa+9RL',
  'assets/faro/ondas-noche.svg': 'sha384-jQMLQkNHzt2mz8fhQn2zeVnT2z3nrwo2vebRaacYL69uBj51MLEuNLkZ0e4cIFCR',
  'assets/faro/resultado-despejado-dia.svg': 'sha384-9FRJXt4uaJLL5BO/P7sswAQSmH4evePRq14b15NQ4mqPuYKE5XMXaJEaMZGw/SdE',
  'assets/faro/resultado-despejado-noche.svg': 'sha384-eFFNDRRoRIvCBhbXFvOfO9pspM1/dAAPA6ZBUo9ljVhKmJJ/xURtBO1dSfVynfvB',
  'assets/faro/resultado-parcial-dia.svg': 'sha384-qc7GLqcSIX7qa6esB+2HXTIdpv7Gwdy5nqfgA36CBe0/nMEVNfSaOdOmZb13oHss',
  'assets/faro/resultado-parcial-noche.svg': 'sha384-FWfVH8cz6b2urlCf9gRNdZqlStyzGJhJMUohI+QCIZxwXQLaHerEKNVgYgUvaw5T',
  'assets/faro/resultado-peligro-dia.svg': 'sha384-DF2psv+MUDI6VdnLNyzyMKV3UPQfzVUfXgJDxq7r4iNSZTOW69WJeBONkeoKCSgo',
  'assets/faro/resultado-peligro-noche.svg': 'sha384-rTlNKvL5k7Sxc1b7fosdMaNB/Y711DtSRJP+JfzS+u7AD4YDTACIpXEQ7nxIOfOM',
  'assets/faro/resultado-precaucion-dia.svg': 'sha384-pPjuwfg5Hh91vBlMm7IiIsrXA4gqIK43Eiu86bp9sFA/uPalXhcR7It9JIB5mDdX',
  'assets/faro/resultado-precaucion-noche.svg': 'sha384-4gAIoo7FLsQyMP5d0NP067yRmYTHnJT/d4wre2Xwy107WG6uZKcL6htjXiSu4y6A',
  'assets/faro/resultado-sin-datos-dia.svg': 'sha384-f9rX/MebKoSevLZJ0qkNQc/ZD8GsYhLJRjPrpZXoVIlSWKbE6bOEVXiIrnbvL143',
  'assets/faro/resultado-sin-datos-noche.svg': 'sha384-NkBHtMM+19+ru0sbcaGUVzZ4qmomWSK4u68FlqdnCl6Z2vtg8Pdw5M5y1FbVF3LW',
  'assets/faro/torre-despejado-dia.svg': 'sha384-G+SDGTpek7gWhyS3VJuwe0o/0yYXZu2p/oey89homz0O1uCvB+JiW361BruKWFZB',
  'assets/faro/torre-despejado-noche.svg': 'sha384-T8asmEWNCCBVOVF1sf+xaPpDOkKkM+hZspTKKNZOa5w/nQ/BC3gYr9iX5LCflAX3',
  'assets/faro/torre-escritorio-sencillo-dia.svg': 'sha384-K/3tpZAshgkHKlegpX6PiClmDLsp1IQP2hoHNZGCpigbgBaGz0icRg5rcwxMGO7r',
  'assets/faro/torre-escritorio-sencillo-noche.svg': 'sha384-SFeRAxmdOTM0plv6Cl/XYKvRItU91dncSO8b1sjmrHnGO5ccJKQAcCZSaNvIKfNC',
  'assets/faro/torre-escritorio-tecnico-dia.svg': 'sha384-Vkf2rbYPjpLyuZJboWrtNGRBBYKI+wnoZwijXUSdWQpFGOxikML+dfm+O7jrFPVn',
  'assets/faro/torre-escritorio-tecnico-noche.svg': 'sha384-9BPDNKYbbhH2cphBgLicvYO89uoGeRhKkq97X3O1HOIr3/1/wDeut8etYZ6jBDGE',
  'assets/faro/torre-movil-sencillo-dia.svg': 'sha384-T/kBJKQyRh8JfuKBtYW6gFxbjkCRPHPBBNv0NKDjPkHSAfbPFmq3+zih8RKbA0F8',
  'assets/faro/torre-movil-sencillo-noche.svg': 'sha384-EsZVITDpKAVq5MJLvQq8cYeM45z7NHtCqCUzXviNnukN2N4vY9Dt7BrEo2wVTh+E',
  'assets/faro/torre-movil-tecnico-dia.svg': 'sha384-2vezmRwBebxc6qctzXB6tCHfpcX3ZUA7xfd1LCTMkwG/bVfXmSdW8Pz2gCeUF9jU',
  'assets/faro/torre-movil-tecnico-noche.svg': 'sha384-XgMM1iltZyxOqE0Sdw1VwxciBU6ZiJjhh9GFsEUc30NSeFpm/IqwMV5G/y2AeVnD',
  'assets/faro/torre-parcial-dia.svg': 'sha384-EiROng5P/ObL+07+ZS13N6udbJalc74ft4uUg7KXul46gFc1TIwL8NGluRfTOTOu',
  'assets/faro/torre-parcial-noche.svg': 'sha384-AzQcxv+R/hZ6Khikt3uPk4IyymHbA3rFOZvfbKqW6T6UYNdFsRnqMArsb+x3t2XN',
  'assets/faro/torre-peligro-dia.svg': 'sha384-PzpUn/12Y4mxetVTFD1jcb51L/MvKucqHsSq1Ia98q+MPQzJHndVDUnxuKxH/zon',
  'assets/faro/torre-peligro-noche.svg': 'sha384-QTa/9xA45QHV79eoonpxnJKVaCpNldumX7yZlvsXKG7XluFydADn6ORg87P+Hzuh',
  'assets/faro/torre-precaucion-dia.svg': 'sha384-FvNZMaj395Btdr3zWBrVJglibm3cxV+gXVyZ7fadqsu0WaWMMO2qG8sML/thcm5y',
  'assets/faro/torre-precaucion-noche.svg': 'sha384-UO5Fr/o7yJww7AyfhFhn8/k7pfrJgN/HDEbcjB4Tpx8PZWORHXkRJ7gMzFhXWiQb',
  'assets/faro/torre-sin-datos-dia.svg': 'sha384-AhFpDTGcclUAnnOWDA9UAq9I/GVCiQka5Xg5O1taieqz9aU1dcpRZwwqwJazsNg5',
  'assets/faro/torre-sin-datos-noche.svg': 'sha384-ZsUlIbBJCUgk/dXGGBtKU/qdsmSjaKN09fvES4TwXHmgG9LeaAT0Op34vLlQaAbr',
  'assets/salvavidas/salvavidas.svg': 'sha384-RI6MRDApDNTqQShnNS5qxY1teALyzd7OmiV0YK1nXnDmR9nBngL+r/yHdwtv40/s',
  'assets/salvavidas/tema-1.svg': 'sha384-hMRoSBzlnJlyGc6P+7JrYHleEdAZ+grFT/WTIs+v305rFFC6Hfl2oHHprpK9D6EN',
  'assets/salvavidas/tema-2.svg': 'sha384-WCsiq28MpPiEEBOPwWTU46DOUnRZDYs0lLKvCLrRJUTpkMuVoUk65Vg6hoiABQgX',
  'assets/salvavidas/tema-3.svg': 'sha384-SxVQHGHfJG2BSXV/Ppc0AGy20AvlTNNeUF0uUJ85u/EJkXm4vJ56McBitPn1K46M',
  'assets/salvavidas/tema-4.svg': 'sha384-jTejwjHXfSAaYGGnpki88Ek4vengtJpziBYfzdfFkI8/chZqxl9yhoPtDu+tUvbd',
  'assets/salvavidas/tema-5.svg': 'sha384-4OJvUVDsJ3NJiprFWvhm0ZGV1O9t4076p2CacU+Yu+kQ7ZEkpwJYwMlbftKZxElS',
  'assets/salvavidas/tema-6.svg': 'sha384-Sw9CJr47g6dh7FDVpUyh3peCcpQ8Hm2zHDFJr7yBfp0I0LYmVe1QiVVhBVLR0zMD',
  'css/vigia.css': 'sha384-QM1t0C/9U8ffbhnHNMD0JG1UAO7/hoEUdSrrPqGfzVJqjlRY/FcgQXvdVeD/Z+Cd',
  'fonts/AtkinsonHyperlegibleNext-Bold.woff2': 'sha384-4YtkyjfcbUUO+dCpRDsbCnMpuLCUt9Hdahp2Z4VdSCCejWKCtuN2Ye7Yrh61y4uj',
  'fonts/AtkinsonHyperlegibleNext-Medium.woff2': 'sha384-7g6VM/qWDSN/I5daEcVS+NCXXZjViNrWgcOdym0+dFd2eFfRz33Zw1Y6WeBXuXia',
  'fonts/AtkinsonHyperlegibleNext-Regular.woff2': 'sha384-0J8+eAfhx4Z/cBoKjOO8SNmABU9Vk25s4WPqv9etTJq6YVmPo4k+SJpEyfkhtsoM',
  'fonts/AtkinsonHyperlegibleNext-SemiBold.woff2': 'sha384-iOqv3rZGTTe4kP6yl5hi6Hxz+m7zkl2c4TEZzjjaauzbgWs/ob+HrW2d8Njvtle3',
  'icons/favicon-16.png': 'sha384-CrdRa/DV4p0gYMrzg+VRyy3jMQyv007boDQk5dE9GxDeDWJO7+CPHRDUMMeCvLKT',
  'icons/favicon-32.png': 'sha384-P0GsyKzk+NxZ3H7dOT9f/nP4pA78SI+MOqtoK7Tgmc95b8ZBEe+T8tM4fI0+7av3',
  'icons/favicon.ico': 'sha384-C0UkvWVwY/j5TTn22A0uhC9szYzOFdnDcjtVcKlF5S+ZRDhTbKIpTp3nk+MxlSV4',
  'icons/favicon.svg': 'sha384-18BTvXYCdVtkGXRpj0U0LysAguAs8sl7xKXeesk8g/lj9Lflq3BTVt5RN6QlrIZm',
  'icons/icon-192.png': 'sha384-hvDTE+3MCMlNK7W5H7cQEMCKkrwoGCKzEg/2oiR5XfSRzLfVPHUWC4l6E2fiYlpk',
  'icons/icon-512.png': 'sha384-5/Z8U95BSFH7AeZcxf5l6XSkq0DAIwnI9HFTdNDcrc1L+FeIMJ3vJ9nvvOdb9n8N',
  'icons/shortcut-correo-192.png': 'sha384-1LZ4BHCoV9R8UcCGps9Lu6BxqZrGqCh/w3sOEmO2ocQNF+qG7w4xUOVdEyf2V1P9',
  'icons/shortcut-correo-96.png': 'sha384-//MKRDDOEr10fLNMTebe5BvQZhsRo9BSqvQaMGJ5BJnBbRFXp62Hc0AhybNZ46D3',
  'icons/shortcut-documento-192.png': 'sha384-5tGUEdfNbYtDBkGFgAiOXw00gmmqWp0RwMJCv4JmEquQ+GsSjnJVf1maEmoZHn5h',
  'icons/shortcut-documento-96.png': 'sha384-boyIyXQZTIjp0/68LF7hPlFxQZ6sRJjOzbRIq/ZvFJCBst0CAkYVhqBa15j2yaR6',
  'icons/shortcut-enlace-192.png': 'sha384-wqcVeqIUCE+dV3s1wavU+pURTaUmPClav4hcBxGXC0b6MffjFwMs/E4+IoGC0RCS',
  'icons/shortcut-enlace-96.png': 'sha384-dtGBAKPFLszcvOMVR+45Mn1UdT9I1P1OEAnncomEEUTKrYE8IAjU3ShYhyo53th/',
  'icons/shortcut-sms-192.png': 'sha384-T17jGDCQJfXxO+MWwhVMPNuAyEAxEwqa55Wwwx63AheCHOLfoqE3PD7J2vi0L6xS',
  'icons/shortcut-sms-96.png': 'sha384-KkLmHTx9emp7WRqpERV/z/7Dwl9X1/7Ja0Z534Qh7fcj+ADzpZmZWSEaPAL/A5Ys',
  'js/analyzers/app.js': 'sha384-ecyS66Gf7LLRVYR8kriPCWJD9RHhZPIE0h8WTdoVVUMoZi8j//0I3jspYXIfsejG',
  'js/analyzers/email.js': 'sha384-IA6eQGFRlHDYKfO4VJJBxP4oUKjuiWXRoGlpBKdKWEYHTg07atFVot+Pwl3SplC1',
  'js/analyzers/files.js': 'sha384-PYoWliSmx36T8+Iw79/ODfPs67KWBR+syLTgGi116Se46H0LIbW1ZictABHMbpY4',
  'js/analyzers/sms.js': 'sha384-TTuxhF7RZD4ch1zhHniOs1Wt7lEbkXJ0PMwb2212KHeTN7xgPFxhvKSKv1vrCSWd',
  'js/analyzers/url.js': 'sha384-g5OZJIIcTONKpzQTlvQim1KxNArvPt8VxLjBcwxAIIxbImlr6OEM48lFQHcZh6w8',
  'js/boot/antiframe.js': 'sha384-CuyKp2uS3PV7IG4JueJCJgpgyKeuUbL4zTud0PJZoTR0XF034V9CpK7A5fzGs1rx',
  'js/core/platform.js': 'sha384-2MpXM2cv+bnDTfte3TkK1xxf2zszBsrLW+7TUyFNlrlgNVbL8N1yEa3TzFcwezBY',
  'js/core/runs.js': 'sha384-Xzns0k4jr7COwX/yxF+fC8FYuDAwIJSm3pG2Qj0d0j5rYgbhBynfHCAVL5TYW+ym',
  'js/core/utils-scoring.js': 'sha384-GuEEGQDYr5q+MZfXNwX8icAR/lAj8mFvM0+NXgeZQz9iCDn/B+9pECxNuESSpXPh',
  'js/modules/export.js': 'sha384-POudLb4y66CFAGBefMueaDbZhbR1tCVxgp30iceAo+8XkwFis8TSe4UYGeegRLm5',
  'js/privacy/privacy-center.js': 'sha384-LHC82rNUW5BGcRJopcW0+8xvEb9do+jSdgnt6iy/az62ifO8msEfM9WlMXv9PIOc',
  'js/ui/contact.js': 'sha384-K1gQhFVTZtztp0+7pSP9axW30so8cOO7uajuf/Fkx6/IQgWvqfHwROxRQhynERJY',
  'js/ui/guide.js': 'sha384-1AwL4RM1NemE+mctQBbyT1+GkzYmTZgo8WqKg7BmCDIdaS8LbzKqbKXPbUs59rUt',
  'js/ui/horizonte.js': 'sha384-I9MT583RE5A7DfMqAwIoXxQ/I3ZCjMYVtsj1F1wvJ6NlV/CNwpjI05VgYF9VYBqS',
  'js/ui/incident-response.js': 'sha384-f3tciJnj25sXjKWPXV0TQqbSTQ/xhQATg9Zm1vxEVhM8HYLY01ifVRbgAHI0XnFy',
  'js/ui/install-guide.js': 'sha384-CB+60jhcAT/ODMBNUbBE6N9Cb13dzQrSBUyP9RTPCWaK4Rq4NiqLHYAPcuQH4rMz',
  'js/ui/keyboard.js': 'sha384-fEm42qsL7AlYjGI2iq0bxDkX+9Bc46rkGNGv6teM5rb2ZVzKy6aQA2E98X9nJU9D',
  'js/ui/navigation.js': 'sha384-K0xYLRCou9oL2B73njeO9cv7ykFhT6amCecn69cJFa93Ez0DZUX2/IyYtVFeOW9q',
  'js/ui/pwa.js': 'sha384-5q0jKwHaG31UDqsewnvT7GccYjpqHDLoijlLVBdY78n8YtEXDYoDwvAPvKy495F0',
  'js/ui/pwned-passwords.js': 'sha384-sATTALCSyEfBBAJxuHHeJS4VfYeiDOP9w+KYnBQD3c7aYItVB6hBJZIdNBMnZxtI',
  'js/ui/resultados.js': 'sha384-pU8lC/D7uU2z9I50H89uI2FSXvQFZkfqg5PaRmAN8+oUMMtztICBkD7LOQbGlkRq',
  'manifest.json': 'sha384-i1qtj/fdP1VL1qEBS5Za6Wgv5PjfpGcW/B7kUX9yieK//23/Ufr5jwMbweVVGm8s',
  'vendor/jsQR.js': 'sha384-b5Ya4Bq3qCyz39m2ISh+4DxjAIljdeFwK/BsXLuj9gugaNwAcj/ia15fxNZL9Nlx',
  'vendor/jspdf-4.2.1.umd.min.js': 'sha384-qovJwSBbRDPP5cEjCp8S0UP66wrvnjaa60XMOGzTNanrThcrGfXfnZkvgY8N1KT3',
  'vendor/jszip.min.js': 'sha384-+mbV2IY1Zk/X1p/nWllGySJSUN8uMs+gUAN10Or95UBH0fpj6GfKgPmgC5EXieXG',
  'vendor/tesseract/core/tesseract-core-lstm.wasm.js': 'sha384-i4kfVk6PMpcB7U6bC+5IoM2cSmLfUcEwqXUuLykSAj/EfY/NP06FkML9RyVxFQbr',
  'vendor/tesseract/core/tesseract-core-simd-lstm.wasm.js': 'sha384-6aCxvKh1YXSSk2w7/FAPQHeRkqV3I+u21GJYMHlrG1ekFFlzjQ9Td1Ll3oldPNJY',
  'vendor/tesseract/lang/eng.traineddata.gz': 'sha384-JI+fraGAoc5GBGIliuqzHRnP1nJyrukg5ggNSBv/TO+YOVj+6Te6XXQOx7ia10xq',
  'vendor/tesseract/lang/spa.traineddata.gz': 'sha384-Nl4jdTJ+7q91SQ8A0WIp4FNRfAIM+qWog1iRVJLOqw/E60ZqpbG/wrAmg7Ye4pix',
  'vendor/tesseract/tesseract.min.js': 'sha384-Ptw8HCYAWF6vIop6WuGxfSCiDCIzUWqjrHYfx8Vd0S4CMBaicAdBh2y+Ufle664A',
  'vendor/tesseract/worker.min.js': 'sha384-xdCpv32ErNWyDcciiKSBH2rFJAp+zt/8QswVwUy5QojJF2Yi9RTezladFFUGY+NB',
};
/* END INTEGRITY */

// Caché aislada por ámbito y por contenido: dos compilaciones distintas nunca comparten caché, ni aunque se olvide subir la versión.
const CACHE_NAME = CACHE_VERSION + '.' + BUILD_ID + '@' + SCOPE_PATH;
const SHARE_PATH = SCOPE_PATH + 'share-target';           // debe coincidir con share_target.action del manifest

/* ---- Allowlist de recursos cacheables (rutas relativas al ámbito) ---- */
const DOCUMENT_RE = /^(?:index\.html|vigia-analisis-amenazas(?:_v\d+)?\.html)?$/;
const MANIFEST_PATH = 'manifest.json';
const ICON_RE = /^icons\/[A-Za-z0-9._-]+\.(?:png|svg|ico|webp)$/;
const FARO_RE = /^assets\/faro\/[a-z-]+\.svg$/;
const SALVAVIDAS_RE = /^assets\/salvavidas\/(?:salvavidas|tema-[1-6])\.svg$/;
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
  { rel: 'js/core/runs.js',                 kind: 'appjs' },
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
  { rel: 'js/ui/pwned-passwords.js',        kind: 'appjs' },
  { rel: 'js/ui/keyboard.js',               kind: 'appjs' },
  { rel: 'js/ui/horizonte.js',              kind: 'appjs' },
  { rel: 'js/ui/resultados.js',             kind: 'appjs' },
  { rel: 'js/ui/incident-response.js',      kind: 'appjs' }
  /* END APP_PARTS */
];
const PRECACHE_OPTIONAL = [
  { rel: 'icons/shortcut-enlace-96.png', kind: 'icon' },
  { rel: 'icons/shortcut-enlace-192.png', kind: 'icon' },
  { rel: 'icons/shortcut-sms-96.png', kind: 'icon' },
  { rel: 'icons/shortcut-sms-192.png', kind: 'icon' },
  { rel: 'icons/shortcut-correo-96.png', kind: 'icon' },
  { rel: 'icons/shortcut-correo-192.png', kind: 'icon' },
  { rel: 'icons/shortcut-documento-96.png', kind: 'icon' },
  { rel: 'icons/shortcut-documento-192.png', kind: 'icon' },
  { rel: 'assets/faro/resultado-despejado-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/resultado-despejado-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/resultado-precaucion-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/resultado-precaucion-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/resultado-peligro-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/resultado-peligro-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/resultado-parcial-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/resultado-parcial-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/resultado-sin-datos-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/resultado-sin-datos-noche.svg', kind: 'icon' },
  { rel: 'assets/salvavidas/salvavidas.svg', kind: 'icon' },
  { rel: 'assets/salvavidas/tema-1.svg', kind: 'icon' },
  { rel: 'assets/salvavidas/tema-2.svg', kind: 'icon' },
  { rel: 'assets/salvavidas/tema-3.svg', kind: 'icon' },
  { rel: 'assets/salvavidas/tema-4.svg', kind: 'icon' },
  { rel: 'assets/salvavidas/tema-5.svg', kind: 'icon' },
  { rel: 'assets/salvavidas/tema-6.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-despejado-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-despejado-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-despejado-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-despejado-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-precaucion-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-precaucion-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-precaucion-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-precaucion-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-peligro-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-peligro-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-peligro-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-peligro-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-parcial-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-parcial-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-parcial-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-parcial-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-sin-datos-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-sin-datos-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-sin-datos-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-sin-datos-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/ondas-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/ondas-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-escritorio-sencillo-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-escritorio-sencillo-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-escritorio-tecnico-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-escritorio-tecnico-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-movil-sencillo-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-movil-sencillo-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-movil-tecnico-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/mar-movil-tecnico-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-escritorio-sencillo-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-escritorio-sencillo-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-escritorio-tecnico-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-escritorio-tecnico-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-movil-sencillo-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-movil-sencillo-noche.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-movil-tecnico-dia.svg', kind: 'icon' },
  { rel: 'assets/faro/torre-movil-tecnico-noche.svg', kind: 'icon' },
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

const BUSY_QUERY_MS = 1500;                       // espera máxima a que otra ventana diga si está analizando

/* ======================================================================= */

function relPath(url){ return url.pathname.slice(SCOPE_PATH.length); }
function inScope(url){ return url.origin === self.location.origin && url.pathname.startsWith(SCOPE_PATH); }
function isDocumentPath(url){ return inScope(url) && DOCUMENT_RE.test(relPath(url)); }
function assetKind(url){
  if(!inScope(url)) return null;
  const rel = relPath(url);
  if(rel === MANIFEST_PATH) return 'manifest';
  if(ICON_RE.test(rel) || FARO_RE.test(rel) || SALVAVIDAS_RE.test(rel)) return 'icon';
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

/* Escritura en caché que nunca lanza: un error de cuota o de escritura no debe romper la respuesta al usuario. */
async function putSafe(key, response){
  try{
    const cache = await caches.open(CACHE_NAME);
    await cache.put(key, response);
    return true;
  }catch(_){ return false; }
}

async function sha384(buffer){
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-384', buffer));
  return 'sha384-' + btoa(String.fromCharCode(...digest));
}

/* Descarga un archivo de ESTA compilación. Devuelve { response } solo si el estado, el tipo y el hash coinciden; en otro caso
   { error: 'network' | 'http' | 'mismatch' }. La respuesta se reconstruye (una «redirected» no sirve para una navegación). */
async function fetchVerified(rel, kind){
  let res, body;
  try{
    res = await fetch(new Request(new URL(rel, SCOPE_URL).href, { cache: 'reload' })); // salta la caché HTTP
    if(res.status !== 200) return { error: 'http', status: res.status };
    if(!isCacheable(res, kind)) return { error: 'mismatch', status: res.status };
    body = await res.arrayBuffer();
  }catch(_){ return { error: 'network' }; }
  if(!INTEGRITY[rel] || (await sha384(body)) !== INTEGRITY[rel]) return { error: 'mismatch', status: res.status };
  return { response: new Response(body, { status: 200, headers: res.headers }) };
}

function messagePage(title, text){
  const html = '<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>Vigía</title></head><body style="font-family:system-ui,sans-serif;max-width:34em;margin:12vh auto;padding:0 1.2em;line-height:1.5">' +
    '<h1 style="font-size:1.3em">' + title + '</h1><p>' + text + '</p></body></html>';
  return new Response(html, { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}

function offlineResponse(){
  return messagePage('Vigía no está disponible sin conexión todavía',
    'Para poder abrirla sin conexión, Vigía necesita haberse cargado completa al menos una vez con internet. Conéctate y vuelve a abrirla.');
}
function incoherentResponse(){
  return messagePage('Vigía se está actualizando',
    'Los archivos publicados no corresponden todavía a una misma versión, así que no se cargan para no mezclarlas. Cierra todas las ventanas de Vigía y vuelve a abrirla en unos minutos.');
}

/* ---------------------------- Ciclo de vida ---------------------------- */

async function precache(){
  const existed = await caches.has(CACHE_NAME);
  const fetchOne = async (item) => ({ item, ...(await fetchVerified(item.rel, item.kind)) });
  // Se descarga y verifica TODO antes de escribir nada: la caché candidata nunca queda a medias.
  const required = await Promise.all(PRECACHE_REQUIRED.map(fetchOne));
  const failed = required.filter(r => !r.response);
  if(failed.length) throw new Error('precache incompleto: ' + failed.map(r => (r.item.rel || 'index.html') + ' (' + r.error + ')').join(', '));
  // Lo opcional (manifest, iconos, fuentes, vendor) puede faltar, pero un archivo de OTRA compilación también aborta.
  const optional = await Promise.all(PRECACHE_OPTIONAL.map(fetchOne));
  const foreign = optional.filter(r => r.error === 'mismatch');
  if(foreign.length) throw new Error('precache incoherente: ' + foreign.map(r => r.item.rel).join(', '));
  try{
    const cache = await caches.open(CACHE_NAME);
    for(const r of required.concat(optional)){
      if(r.response) await cache.put(cleanKey(new URL(r.item.rel, SCOPE_URL)), r.response);
    }
  }catch(err){
    if(!existed) await caches.delete(CACHE_NAME);
    throw err;
  }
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

/* ¿Alguna OTRA ventana de este ámbito está analizando? Una ventana que no responde (versión anterior o suspendida) no bloquea. */
async function otherWindowBusy(requesterId){
  const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
  const answers = await Promise.all(windows
    .filter(c => c.id !== requesterId && inScope(new URL(c.url)))
    .map(c => new Promise(resolve => {
      const ch = new MessageChannel();
      const done = v => { clearTimeout(timer); ch.port1.close(); resolve(v); };
      const timer = setTimeout(() => done(false), BUSY_QUERY_MS);
      ch.port1.onmessage = ev => done(!!(ev.data && ev.data.busy));
      c.postMessage({ type: 'vigia-busy-query' }, [ch.port2]);
    })));
  return answers.some(Boolean);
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
    if(ok) e.waitUntil((async () => {
      if(await otherWindowBusy(src.id)){ if(port) port.postMessage({ ok: false, reason: 'busy_other_window' }); return; }
      if(port) port.postMessage({ ok: true });
      await self.skipWaiting();
    })());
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
  if(!isDocumentPath(url)){
    try{ return await fetch(e.request); }catch(_){ return offlineResponse(); }   // otras rutas del ámbito: red, sin guardar
  }
  const cached = await matchShell(url);
  if(cached) return cached;                       // la red no sustituye al documento de la versión activa
  const got = await fetchVerified('', 'document');
  if(got.response){ e.waitUntil(putSafe(cleanKey(SCOPE_URL), got.response.clone())); return got.response; }
  return got.error === 'mismatch' ? incoherentResponse() : offlineResponse();
}

/* Los recursos de la compilación (vendor/, fuentes, iconos, manifest, js/ y css/) se sirven de la copia verificada de ESTA versión. Si falta
   (no se pudo precachear o el navegador la desalojó) se pide a la red y solo se entrega si su hash es el de esta compilación. Lo que no
   figura en INTEGRITY no es parte de ella: va a la red y no se guarda. */
async function handleAsset(e, url, kind){
  const rel = relPath(url);
  if(!Object.prototype.hasOwnProperty.call(INTEGRITY, rel)){
    try{ return await fetch(e.request); }catch(_){ return Response.error(); }
  }
  const key = cleanKey(url);
  const cache = await caches.open(CACHE_NAME);
  const cached = await cache.match(key);
  if(cached) return cached;
  const got = await fetchVerified(rel, kind);
  if(!got.response) return Response.error();
  e.waitUntil(putSafe(key, got.response.clone()));
  return got.response;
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
