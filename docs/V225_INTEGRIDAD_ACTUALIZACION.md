# Vigía v225 — integridad, actualización y regresión (A01, A06)

Base: commit f01bd9b (v224). Fecha: 16-12-2026.

## A01 (confirmado y corregido)
En v224 `handleNavigation` servía HTML de red teniendo copia local y lo escribía en la caché activa; `handleAsset` seguía sirviendo js/ de v224.
Ahora: documento cache-first; SHA-384 y MIME de cada archivo antes de guardarlo o servirlo; caché por versión y contenido; instalación fallida
sin caché parcial; actualización rechazada si otra ventana está analizando.

## A06 (confirmado y corregido)
Faltaban `tests/unit_export.mjs`, `tests/run-all.mjs` y `tests/static-server.mjs`; `node_modules` estaba versionado; `vendor/` contenía pruebas
del monolito (v213), retiradas (siguen en el historial git). Se añaden CI, `npm run package` y auditoría de dependencias vendorizadas.

## Límites
- La transición v224→v225 la gobierna el worker v224 hasta que se acepta: conserva su defecto. `index.html` no cambia en v225, así que no hay mezcla.
- Las pruebas simulan el alojamiento en 127.0.0.1 con Chromium headless. Sin probar: hosting real, Safari/iOS, Firefox, Android, app instalada.
- Una ventana suspendida o de una versión anterior no responde a la consulta de «análisis en curso» y no bloquea.
- El indicador de análisis en curso se probó simulando su señal en la interfaz, no con un análisis largo real.
- Primera visita (sin Service Worker): no hay SRI por parte; una mezcla por caché HTTP se avisa en Ajustes, pero no se bloquea.
- Si una primera instalación falla, Ajustes sigue indicando «activándose» hasta un intento correcto.
- Publicar desde la rama sigue exponiendo tests/ y tools/; para excluirlos hay que publicar `dist/`.
