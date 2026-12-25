# v238 · Cierre

Build 27a1c898b21b, sobre ac90b73e8167. Sin publicar.

## Aplicación
- Atajos: «+» discreto (oculto a lectores) entre Ctrl o ⌘ y el retorno; en una línea, solo el retorno. Sin cambios en el teclado C ni en aria-keyshortcuts.
- Título de Inicio: `text-wrap:balance` solo desde 761 px. Por debajo vuelve el reparto natural.
- «Compartir desde el móvil»: desplegable en el panel lateral (desde 1024 px); en móvil, apartado dentro de «¿Qué se revisa?».
- Un SMS recibido por Compartir vacía el remitente anterior. Cambiar de método a mano conserva los borradores.
- `vgLastRun`: se libera a los 800 ms y al limpiar. La firma incluye todos los campos del formulario.

## Pruebas
- `e2e_v238` en tres grupos (`GRUPO`): cada caso pertenece a uno solo, ninguno puede quedar vacío y las dos comprobaciones globales corren en todos. Límite de 720 s por grupo.
- `e2e_update`: búsqueda observada, con traza (`UPDATE_TRACE`), errores de `update()` visibles, plazo de 30 s y como máximo una segunda búsqueda, solo en la recuperación.
- `run-all`: añade la base v237-3 (efe77ed, build c98cc2d45958).

## Intermitencia de actualización
**Observado antes:** «rollout completado» falló de forma intermitente (1 de 3 con 9db5e6bc4259; 2 de 3 y 1 de 3 en tandas con ac90b73e8167), en la recuperación CUR → NEXT sintética. PREV → CUR no falló.

**Ahora, sin provocar nada:** ayudante nuevo 10 de 10 a la primera (0 con segunda búsqueda, 0 fallos); ayudante original 7 de 7. No ha reaparecido.

**Provocado** (una instalación recibe el vendor defectuoso y se corrige el servidor justo después): original 0 de 3, con `waiting:false, installing:false`; nuevo 3 de 3 con segunda búsqueda. La traza muestra `redundant` y después `installed`.

Es la causa probable, no demostrada para los fallos anteriores. El Service Worker rechaza correctamente el archivo defectuoso y no se ha cambiado.

## Resultados (Chromium headless, por tandas)
| Prueba | Resultado |
|---|---|
| npm run check, npm run package, unitarias | correctos |
| Acortadores, e2e_v226 a v237 | 0 fallos (v237: 135 casos, 167 s) |
| e2e_v238, superposiciones | 0 fallos, 109 s |
| e2e_v238, igual que Inicio | 12 anchos, 0 fallos, unos 250 s (en tres tandas) |
| e2e_v238, resto | 103 casos, 0 fallos, 198 s |
| Actualización v225, v230, v231 | 34 casos cada una, a la primera |

**Pendiente:** `npm test` completo en Actions para el commit final. No se ha ejecutado de una sola vez.
**Riesgo:** `ci.yml` limita el trabajo a 20 minutos y la estimación ronda 17–18. Si se corta, ampliar `timeout-minutes`, no los límites por prueba.

## Dispositivos físicos (nada verificado)
- Android: flechas, título, ayuda de Compartir, Compartir real, accesos directos, teclado físico.
- iPhone: título, ayuda, Pegar.
- Windows y macOS: «+», Ctrl/⌘+Intro, iconos de accesos.
- Lector de pantalla: botones con atajo y desplegable.
