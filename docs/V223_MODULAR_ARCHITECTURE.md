# Vigía v223 — Modular Architecture

Base: v222 (HTML, `sw.js`, `manifest.json`) y `VIGIA_ROADMAP_v214.md`. Alcance: solo v223. Manifest sin cambios.

## Verificación de hallazgos del roadmap (código real de v222)

| Punto del roadmap | Estado en v222 | Resultado en v223 |
|---|---|---|
| Modularizar JS/CSS | 16 `<script>` inline + 1 `<style>` en un único .html de 24.100 líneas | **Hecho (primer paso)**: 16 scripts → `js/**`, CSS → `css/vigia.css`, 1 módulo ES nativo (`js/modules/export.js`) |
| CSP sin `unsafe-inline` en scripts | `script-src` con `'unsafe-inline'` | **Hecho**: retirado; además `style-src`/`style-src-elem` solo `'self'` |
| `connect-src` restringido | `https:` | **Parcial / no viable en la meta**: RDAP sigue redirecciones a registros no enumerables. Perfil estricto por cabecera generado y probado (ver abajo) |
| Cabeceras HTTP de hosting | Solo meta CSP | **Hecho como plantilla + comprobador**; la verificación de un alojamiento real depende de ti (ver «No verificado») |
| Aislar parsers pesados / no repetir en hilo principal | Existía worker para `extractStrings`, **pero cualquier fallo o tiempo agotado reejecutaba TODO en el hilo principal** (hallazgo real) | **Corregido**: cobertura parcial acotada, cola, tope de memoria acumulada, cancelación de lo que espera |
| Autohospedar OCR | Worker, núcleo WASM e idiomas desde jsDelivr (SRI solo en el script) | **Hecho (opcional)**: local primero, CDN con consentimiento como respaldo |
| Pruebas / CI / SBOM / vendor | Sin batería en el repositorio entregado | **Hecho**: `tests/`, `.github/workflows/ci.yml`, `tools/sbom.mjs`, `sbom.cdx.json` |
| STIX 2.1, comparación de informes, correlación | — | **No se hace**: el roadmap lo condiciona a consolidar antes el núcleo |

## Qué cambia

- **Estructura**: `index.html` (shell, 114 KB), `css/vigia.css`, `js/{boot,core,analyzers,privacy,ui,modules}/…`. Los scripts clásicos conservan **orden, bloqueo y ámbito global** de v222, así que no hay cambio de comportamiento. De ~24.100 líneas de JS, solo ~350 cambian (el resto son mudanzas literales).
- **Módulo ES nativo** `js/modules/export.js`: exportación JSON/IOC (`vigia.report/1`, `vigia.batch/1`), antes sección 3 del bloque v213. Lee lo que necesita de la app (`reportStore`, `assessFindings`…) de forma diferida y con `typeof`; publica `globalThis.VigiaExport`. `VigiaCore.exporter` delega en él. Es testeable en Node sin navegador.
- **No es todavía una migración completa a módulos ES**: los otros 16 archivos siguen siendo scripts clásicos que comparten ámbito global. Convertirlos exige sustituir miles de referencias globales por importaciones; se deja para siguientes versiones, módulo a módulo, usando el patrón de `export.js`. El código de proveedores externos sigue dentro de `privacy-center.js`/`url.js`; separarlo en `js/providers/` queda pendiente por el mismo motivo.
- **CSP**: `script-src 'self' 'wasm-unsafe-eval' cdnjs jsdelivr`, `script-src-attr 'none'`, `style-src 'self'`, `style-src-elem 'self'`, `style-src-attr 'unsafe-inline'`. El último se conserva **solo** para los atributos `style="…"` (324 en el marcado más los del código); retirarlo exige pasarlos a clases (pendiente). Sin nonces ni hashes que recalcular.
- **Workers** (`js/core/platform.js`): máx. 2 simultáneos y 64 MB acumulados copiados a workers (el resto espera en cola); `cancel` también para lo que espera; si el worker **no existe** se calcula en el hilo principal como mucho 2 MB; si **falla o agota el tiempo** solo se procesa un prefijo de 256 KB y el resultado queda marcado `partial`; tras borrar la sesión no se calcula nada. La cobertura viaja en propiedades no enumerables (`vigiaCoverage`); el análisis DEX la refleja como «parcial (límite de tamaño o de tiempo)».
- **Service Worker** `vigia-shell-v223`: `css/` y `js/` son recursos imprescindibles del precaché (la lista se genera y comprueba con `tools/build.mjs`); OCR local por lista cerrada, no precacheado (≈12 MB), guardado al usarlo.
- **Aviso de versiones mezcladas**: cada parte se registra en `__vigiaParts` (`VigiaCore.parts()`); si tras cargar falta alguna o es de otra versión, Ajustes lo avisa.
- **OCR autohospedado**: `node tools/fetch-ocr-assets.mjs` descarga de npm (versiones fijadas) y verifica por SHA-384 6 archivos en `vendor/tesseract/`. Con ellos presentes no sale ninguna petición ni se pide permiso; si falta cualquiera, se usa el CDN con consentimiento como en v222. Solo modo LSTM, idiomas `spa`+`eng`.

## Herramientas

- `tools/build.mjs --check|--write`: sin scripts/estilos inline ni `on*=`, archivos existentes y sintaxis válida (clásico/módulo), CSP sin `unsafe-inline` en scripts/estilos, lista del SW = HTML, `VIGIA_BUILD` = `CACHE_VERSION` = etiquetas de partes, `build-manifest.json` (SHA-384, determinista).
- `tools/gen-headers.mjs`: `hosting/_headers` (estándar) y `hosting/_headers.strict` (`connect-src` solo a los 16 destinos del registro de proveedores).
- `tools/check-headers.mjs <URL>`: comprueba las cabeceras **reales** de un alojamiento.
- `tools/sbom.mjs [--npm] [--write]`: inventario + hashes de `vendor/` + CycloneDX 1.5; con `--npm` compara cada archivo con el publicado en npm.

## Pruebas ejecutadas (Chromium real salvo indicación)

Ver el resumen de entrega; reproducibles con `npm test` (CI en `.github/workflows/ci.yml`). Verificado contra npm en esta sesión: jsPDF 4.2.1, JSZip 3.10.1, jsQR 1.4.0, tesseract.js 5.0.4, tesseract.js-core 5.0.0 y los datos `eng`/`spa` (hash, versión y licencia).

## No verificado / limitaciones

- **Cabeceras de un alojamiento real** (GitHub Pages u otro): no se puede probar desde aquí. GitHub Pages **no permite** cabeceras personalizadas: allí solo rige la meta CSP (sin `frame-ancestors`, sin HSTS propio ni `Permissions-Policy`). Para obtener el perfil completo hace falta Cloudflare Pages/Netlify u otro con `_headers`, y comprobarlo con `check-headers.mjs`.
- **PDF** (jsPDF), `vendor/` y `fonts/`/`icons/` reales no estaban en los archivos recibidos: no se ejercitó la exportación PDF ni se comprobó el contenido de `vendor/` del repositorio (sí sus hashes frente a npm).
- Sin pruebas en Android/iOS reales ni con red real hacia los proveedores.
- No se ha medido rendimiento de arranque (17 peticiones en frío frente a 1; con Service Worker son locales).
- `connect-src https:` en la meta se mantiene por RDAP; el perfil estricto lo deja «no disponible».

## Riesgos residuales

1. **Primera actualización modular (v222→v223)**: medido con Service Worker real. Con conexión funciona y el worker nuevo queda en espera. Si la persona se queda **sin conexión antes de aceptar la actualización**, el worker v222 sirve el .html nuevo pero no tiene `js/`/`css/`: la app no arranca hasta reconectar y aceptar. No se puede evitar desde v223 (lo decide el worker antiguo). Desde v223 en adelante no se repite.
2. **Caché HTTP desfasada** (HTML nuevo con `js/` antiguos): no hay SRI en los scripts propios (evita dejar la app muerta por un desfase de CDN); en su lugar el aviso de componentes de Ajustes. `_headers` pone `no-cache` a `js/` y `css/`.
3. `style-src-attr 'unsafe-inline'` sigue presente.

## Pendientes (no avanzados)

Convertir el resto de scripts a módulos ES; extraer `js/providers/`; atributos `style=` → clases; pruebas de fuzzing controlado y corpus propios; STIX 2.1 / comparación de informes / correlación de indicadores.

## Despliegue

1. Copia todo el contenido a la raíz del repositorio (`vigia-analisis-amenazas_v223.html` va como `index.html`; `sw.js`, `manifest.json`, `css/`, `js/`, `hosting/`, `tools/`, `tests/`, `.github/`, `package.json`, `build-manifest.json`, `sbom.cdx.json`, `docs/`) junto a tus `vendor/`, `fonts/` e `icons/` actuales.
2. (Opcional, recomendado) `node tools/fetch-ocr-assets.mjs .` y sube `vendor/tesseract/`.
3. `npm run check` antes de publicar. Tras editar cualquier `js/`/`css/`: `npm run build`.
