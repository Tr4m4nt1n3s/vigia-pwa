# v237 — Inicio, cabecera y navegación (Faro)
- Escena Faro (8 SVG en assets/faro), fundido de 200 ms, en caché offline con integridad SHA-384.
- Sencillo: «Comprobar algo». Técnico: panel único de seis herramientas generado desde Comprobar.
- Ayuda a incidentes en una pulsación; rutas #panel/submodo; Atrás restaura el foco.
- Pulso e introducción ocultos; «sin backend» fuera de la cabecera; icono de tema indica la acción.
## Pruebas
tests/e2e_v237.mjs (Chromium emulado), check, batería e2e v226–v236. e2e_update requiere el historial git.
## Diferencias frente al PDF
- Escritorio: la navegación va en fila bajo la marca, no en la misma línea.
- Atajos con borde de tarjeta (no círculos en móvil); consejo dentro de tarjeta; en Sencillo móvil, texto de privacidad al final.
- El botón contextual «Volver» de cada módulo sigue yendo a Comprobar; Atrás del sistema vuelve a Inicio.
## Pendiente
Dispositivo físico, lector de pantalla, zoom real del navegador, contraste medido estado a estado.
