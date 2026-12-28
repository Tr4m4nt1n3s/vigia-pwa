# Vigía v240 · resultados de URL, SMS, teléfono y correo

Base: v239 r14.1, build ea4398dcc891 (commit a5fb986). Build v240: **2656b857b40b**. Rama local `revision/v240`. Sin publicar ni push.

## Por módulo
| Módulo | Resultado | Cambio |
|---|---|---|
| URL | La inválida, la parcial y la puntuada se distinguen. | Móvil Técnico: las evidencias aplazadas tras «Mostrar más» se veían; ahora quedan ocultas. |
| SMS | Dictamen propio y por enlace; numeración y apariciones conservadas. | Concordancia «análisis de los enlaces» / «del enlace». |
| Teléfono | Tenía diferencias. | Número visible (no «mensaje original»), acciones sin texto de enlaces, comprobaciones externas plegadas, resumen e informe hablan de número. |
| Correo | Con remitente, cumple. Sin remitente legible, no. | La limitación va junto al dictamen y en el resumen; la acción pide confirmar quién lo envía (Sencillo y Técnico). |

Además: atributo `data-finding-id` en las evidencias (lo usa la limitación de correo), versión v240 en build y caché.
Sin cambios en motores, pesos, umbrales, formatos de datos ni permisos. El diseño base de v239 se conserva; sin animaciones.

## Pruebas (todos los archivos de run-all, ejecutados por tandas; no como un solo `npm test`)
- check (incluye unitarias), audit:vendor y package: OK.
- e2e shorteners, v226–v237, v238 (tres grupos; solapes en dos mitades con ONLY), v239 (seis archivos), v240 (39 comprobaciones): OK.
- Actualización desde v225, v230, v231, v237-3 y v239 r14.1: OK.
- Informes PDF y JSON completos y enmascarados: 51 comprobaciones, 0 fallos.
- Matriz: 288 estados (320/390/768/1440, dos modos y temas, texto muy grande a 320/390, desplegables abiertos y cerrados): sin desbordes horizontales ni errores. Revisión a ojo solo de una muestra.
- `npm ci` se ejecutó sobre la base. Chromium emulado, revisión 1243 enlazada como 1259 (la que pide Playwright no estaba disponible).

## Bloqueos de publicación
Ninguno detectado en las pruebas automáticas. Falta tu revisión visual y la prueba en dispositivo.

## Fiabilidad (registrado, no corregido)
- `paypa1-secure.com` no se detecta como imitación (pendiente desde v239).
- Un correo sin remitente legible puede puntuar «Riesgo bajo»; solo se corrigieron aviso y acción.

## Mejoras futuras
Ver `docs/ROADMAP.md`.

## Requiere dispositivo físico
Android e iPhone reales: lectura en pantalla pequeña, lector de pantalla, teclado virtual, compartir, descarga de PDF/JSON y actualización de la PWA instalada.

## Capturas
`capturas/matriz/{caso}_{ancho}_{tema}_{modo}[_xg]_{abierto|cerrado}.jpg`
Casos: url_mala, url_peligro, sms_varios, tel, correo_full, correo_parcial. `_xg` es texto muy grande.
`capturas/comparativas/{caso}_{modo}.jpg`: antes y después a 390 px.
url_ok, url_parcial, sms_sin y sms_distinto se probaron en la auditoría inicial y no forman parte de la matriz.
