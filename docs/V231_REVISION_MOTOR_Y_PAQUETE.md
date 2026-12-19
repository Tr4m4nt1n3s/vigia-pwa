# v231 — Correcciones del motor URL, descompresión por operación, pruebas y paquete publicable

Base: v230 (commit `50e542c`). Solo correcciones B01–B04 y B09 + actualización de GitHub Actions. Sin proveedores nuevos ni cambios de interfaz.

## B01 · Motor URL
Las palabras bancarias («banca», «cuenta», «tarjeta»…) ya no puntúan en un dominio **oficial verificado** (lista documentada/curada;
sin infraestructura compartida ni punycode) **cuando no hay ninguna otra señal** (ningún otro hallazgo no «ok» ni de limitación).
Se conservan en dominios ajenos (incluidos `*.s3.amazonaws.com`) y en dominios oficiales con otra señal (http, muchos parámetros…).
Medido en v230: `https://www.bbva.es/personas/login/verificar-cuenta` → `low:url.banking_keywords`; en v231 → sin hallazgos.

## B02 · Puntuaciones
`url.excessive_length` se emitía dos veces para una URL de más de 8.192 caracteres (una al truncar y otra sobre la URL ya truncada):
10 puntos frente a 6 para el mismo hecho. Ahora se emite una vez, con `evidenceGroup: 'url.length'` en ambos puntos de emisión,
y se conserva la limitación `url.too_long_truncated` (cobertura). Barrido de redundancias en el motor URL con casos de muestra: no hay
más duplicados reales. **Decisión explícita:** `url.brand_in_foreign_domain`, `url.fake_tld_embedded`, `url.risky_tld` y
`url.credential_keywords_with_brand` NO se agrupan: son técnicas distintas que un atacante puede usar por separado (el TLD falso aparece
también sin marca), es decir, evidencia independiente. `RISK_RULES_VERSION` = `2026.12.19-v231`.

## B03 · Descompresión por operación
Se elimina el estado global `vigiaZipLimits` y `vigiaWithZipLimits`. Cada operación (APK, IPA, documento OOXML) crea su contexto
(`vigiaZipContext`) y lo pasa de forma explícita a `vigiaBoundZip(zip, ctx, depth)`. Acumulado **por operación y entre todos sus ZIP**:
bytes reales descomprimidos (no el tamaño declarado), tiempo de descompresión, nº de entradas y profundidad; además tope por entrada,
ruta con más de 64 niveles y cancelación (`AbortSignal` en `opts.signal`). Los motivos se recogen en el propio contexto y, si los hay,
`vigiaRunZipOperation` añade `file.zip_budget_exceeded` (limitación, `evidence.reasons`) sin descartar el resto del resultado.
`opts.zipLimits` (uso interno/pruebas) cambia los topes solo de esa operación.

## B04 · Pruebas
`tests/e2e_v231.mjs` (57 casos, archivos sintéticos inocuos: APK, IPA, PDF, Office, ZIP, PNG, QR, formatos dañados, cancelación,
concurrencia, límites) y `tests/unit_v231.mjs` (B03/B09/CI). `tests/run-all.mjs` los incluye y repite `e2e_update.mjs` con
`PREV_COMMIT` = v230. `e2e_update.mjs` calcula ahora el nº de partes de cada compilación en lugar de fijar 17. No se elimina ninguna prueba.
`npm run check` incluye `unit_v231.mjs`.

## B09 · Repositorio y paquete
`node_modules/` deja de versionarse (`.gitignore`; `package-lock.json` y pruebas se conservan). `*.patch` ignorado. Scripts de desarrollo
que estaban en `vendor/` movidos a `tests/legacy/` y `tools/legacy/`. `tools/package-release.mjs`: lista cerrada de la aplicación +
recursos de `vendor/` enumerados desde `tools/vendor-inventory.json`, con comprobación final (nada prohibido, nada de vendor fuera de
lista, hashes de `dist/` = `build-manifest.json`).

## CI
`actions/checkout@v7`, `actions/setup-node@v7`, `actions/upload-artifact@v7` (todas `runs.using: node24`) y `node-version: 24`.

## Limitaciones
- Si el límite se alcanza en una lectura **imprescindible** (el manifiesto de un APK, `[Content_Types].xml` de un Office), el análisis
  termina con un error controlado «Límite de descompresión: …» en lugar de un informe parcial (comportamiento heredado de v228). La
  cobertura parcial con limitación se produce cuando el límite afecta a lecturas posteriores.
- Las pruebas de PDF/imagen/QR usan archivos mínimos sintéticos; no sustituyen un corpus real.
