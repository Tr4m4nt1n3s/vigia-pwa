# v240.1 · coherencia de cobertura del correo

Base: v240 build 2656b857b40b. Build resultante: **f6002a12c5a6** (etiqueta interna v240). Sin publicar.

## Cambio de semántica de la cobertura
Antes, «Completada» indicaba que la comprobación local se había ejecutado. Ahora, si falta un remitente reconocible (`email.from_header_unrecognized`),
la comprobación «Cabeceras, remitente y texto del correo» figura como **Parcial · ejecutada; falta el remitente**, con una limitación.

- Afecta a análisis nuevos: pantalla, alcance, resumen, historial, PDF y JSON.
- El hallazgo sigue puntuando igual: no cambian puntos, pesos, umbrales, permisos ni el formato de los informes.
- No se modifican registros antiguos ni la cobertura del enlace incluido.
- La ausencia de From no se presenta como prueba de fraude. Un From legible no acredita autenticidad.

## Textos
- Dictamen: «No hemos podido identificar al remitente.» Con puntuación baja, la acción pide confirmar quién escribe por un canal oficial.
- Con señales graves se mantienen las acciones de peligro.
- El «¿Por qué?» explica la consecuencia en vez de repetir el aviso.
- Si la única limitación es el remitente, no se añade además el aviso genérico de análisis incompleto.
- Plural «1 enlace detectado» y sin referencias a «abajo» en los textos del correo.

## Comprobado en local (Chromium emulado; sin Actions ni dispositivos)
- `tests/sonda-correo.mjs` (integrada en run-all) y `tests/e2e_v240.mjs` (82 comprobaciones): sin cabeceras, From ilegible, remitente válido y señal grave.
- Resto de la batería, check, audit:vendor y package: OK. Algunos casos de v238/v239 se cortaron por límite de tiempo y pasaron al repetirlos por separado.
- Actualización desde v225, v230, v231, v237-3, v239 r14.1 (la publicada en `main`) y v240 build 2656b857b40b.

## Fiabilidad (sin cambios en esta corrección)
El parecido de marcas en subdominios sigue pendiente: ver `V239_PENDIENTE_FIABILIDAD.md`.
