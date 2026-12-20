# v234 · Concurrencia, cancelación y progreso

Base: v233 (zip `vigia-pwa-main`, sin `.git`). Referencia de auditoría: v230. Sin cambios en motores, puntuaciones, límites, permisos, privacidad ni modo exclusivamente local.

## Qué cambia

**Módulo nuevo `js/core/runs.js`** (`VigiaRuns`, script clásico registrado tras `platform.js`; entra en `PRECACHE_REQUIRED`, INTEGRITY, `build-manifest.json` y SBOM por `npm run build`).

Cada **ámbito de resultados compartido** (`archivos-results`, `apps-results`, `email-results`, `url-results`, `sms-results`, más `webrtc-leak-result` y `myip-result`) tiene una *época*. Una ejecución captura la época al empezar y solo es *vigente* mientras no se cancele, no se agote su señal y la época no cambie.

- **Exclusiva** (`begin`): el análisis principal de un submódulo. Una por ámbito. Misma clave (doble clic) → se rechaza y se avisa en la región viva; otra clave → sustituye a la anterior. Vacía el contenedor al empezar.
- **Hija** (`child`): consulta lanzada desde una tarjeta ya pintada. Una por botón; varias a la vez (lotes legítimos). Muere con la época o si su botón sale del documento.
- API de uso: `guard(promesa)` (una espera caducada lanza un error «obsoleto»), `check()` (justo antes del bloque síncrono que escribe historial/informe/resultado), `stage(texto,{pct})`, `done`, `render`, `fail`, `commit`, `onCancel`/`onEnd` (también si se registran tarde), `privOp(etiqueta)` (operación de privacidad atada: cancelar aborta la petición), `signal` (AbortSignal para trabajos compatibles), `end()` (libera interfaz; nunca escribe resultados).

**Invalidan la ejecución**: botones Limpiar de cada submódulo; sustituir el archivo/consulta de entrada; Cancelar; cambiar de submodo o de pestaña; «Borrar datos» (`privClearSession`); `pagehide`; empezar otra ejecución del mismo ámbito; relanzar un análisis síncrono (URL, IP, correo, remitente, SMS, teléfono, app manual, registro de red) que sustituye los resultados.

**Manejadores convertidos** (cada uno comprueba vigencia tras cada espera y antes de escribir resultado, progreso, historial, informe o mover el foco, incluidos `catch` y `finally`):
imagen (+ OCR opcional, worker terminado al cancelar), documento (señal hasta el lector OOXML), QR de imagen, cámara QR en directo (pistas liberadas al cancelar, también si el permiso llega tarde), ejecutable/script, comprimido (señal en el recorrido profundo), paquete APK/IPA (señal al lector ZIP y a App Links), búsqueda en tienda (petición atada), OCR de capturas del correo, y consultas por tarjeta: dominios similares (CT), trazado de redirecciones, geolocalización y RDAP de IP, DNS+RDAP, DNS avanzado, comprobaciones complementarias, fugas WebRTC, «mi IP», autenticidad SPF/DKIM/DMARC, salto de la cadena Received, MX, BIN, comparador de APK, geolocalización de conexiones, y la lectura de `.eml/.msg` al elegir archivo.

**Interfaz y accesibilidad**: el botón principal se marca `aria-disabled` (no `disabled`, así no pierde el foco), con borde discontinuo (se distingue sin color); Cancelar aparece junto a él (`OCR` conserva su botón) y nunca se bloquea; si tenía el foco al terminar, el foco vuelve al botón principal. Los estados `*-status` son regiones vivas (`role=status`); la etapa real se escribe como texto y los porcentajes solo se anuncian cada 25 % (la barra `<progress>` con nombre accesible se mueve siempre). Errores con `role=alert`. Cancelación: «Análisis cancelado. No se ha guardado ningún resultado.» (consultas: «Consulta cancelada. Si llega alguna respuesta tarde, no se mostrará.»). Limpiar/sustituir/salir no pintan nada. Región viva global `#vg-run-live` para avisos (doble clic).

**Coordinación con actualizaciones**: `vigiaAnalysisInProgress()` cuenta una ejecución vigente como análisis en curso.

## Ya resuelto en versiones posteriores a la v230 y conservado
`privOp`/`isPrivacyBlockError` (v209), cancelación del comprobador de contraseñas con generación propia (v232, no se toca), límites de descompresión por operación (v231), estados de guardado del historial (v233). Todas sus pruebas siguen pasando.

## Pruebas
`tests/e2e_v234.mjs` (85 comprobaciones con capturas, 77 sin ellas): promesas controladas; A limpiada y resuelta con éxito / error / bloqueo por tamaño (nada reaparece, sin historial ni informe); A→B con B terminando antes; A imagen → B documento; doble clic; Cancelar y nueva ejecución; cambio de submodo, salida del módulo y borrado de sesión; cámara (permiso tardío, cancelar, submodo, nueva ejecución); OCR (worker terminado, el `finally` de la primera no deshace la segunda); consultas por tarjeta; progreso por etapas; errores con `role=alert`; lectura de `.eml`; lotes y ámbitos independientes. Comprobado con una mutación (invalidación desactivada): 17 fallos.

## Limitaciones conocidas
- Las fases síncronas largas de un motor (p. ej. un parser) no se interrumpen: su resultado se descarta. Solo cancelan de verdad el ZIP/OOXML/APK/IPA, el recorrido profundo de comprimidos, el OCR, la cámara y las peticiones externas.
- Si se cancela mientras el diálogo de permiso de un servicio está abierto, el diálogo sigue visible hasta cerrarlo; después la consulta se descarta (la operación ya no está viva).
- La navegación fuera de un módulo abandona su análisis sin avisar (decisión del enunciado: «abandonar el flujo»).
- `e2e_update.mjs`: el recuento de entradas precacheadas pasa de 34 a 35 porque `js/core/runs.js` entra en la lista del Service Worker (corregido tras el fallo de CI). Esa prueba necesita el historial git; se comprobó con un repositorio temporal que usa la v233 como versión previa (TODO OK).
- Sin verificar: lector de pantalla real, dispositivos físicos, PDF extremo a extremo.
