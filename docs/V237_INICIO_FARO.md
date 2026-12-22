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

## Segunda iteración (base 3a2c009bb965 → build 29790e25111f)
- Faro por capas (16 SVG: mar estirable, torre proporcional) en una superficie continua desde el borde superior. Sustituye el apartado de diferencias anterior.
- Cabecera, título, CTA, panel Técnico, atajos y consejo ajustados a la guía.
- Cambios en pruebas: e2e_v237 mide capas reales; e2e_update espera 51 recursos (antes 43) y solo archiva assets si existe.

### Resultados (Chromium 159 emulado)
e2e_v237: 61 casos correctos. check: correcto. Actualización v237 anterior → nueva: 34 casos correctos. Unitarias y e2e restantes de la batería: sin fallos.

### No ejecutado o pendiente
- e2e_update desde v225, v230 y v231: necesita el historial git.
- Dispositivo físico, Safari/Firefox, lector de pantalla, zoom real 200 % y medición de contraste.
- En escritorio el botón de tema recibe el foco antes que la navegación, aunque se ve después.
- Dos torres/mares con alturas intermedias entre 761 y 1280 se calculan con el ancho; revisar a ojo 768 y 1024.

## Ajuste final (29790e25111f → c98cc2d45958)
- Separación mar–contenido con un bloque propio en flujo (.faro-gap): 24 px en Sencillo ancho (18 en horizontal bajo), 20 px en el resto.
- Entrada de Inicio solo con opacidad. Cabecera en dos filas cuando no cabe; en una fila el tema pasa tras las pestañas en el DOM.
- Escritorio ≥1024: ayuda, atajos (flecha SVG) y consejo más grandes.
- Borrados 8 faro-*.svg y 10 copias con sufijo (idénticas y sin referencias).

### Pruebas (Chromium emulado)
e2e_v237: 73 casos de separación y 62 del resto; check; actualización desde 29790e25111f: 34; unitarias y e2e restantes sin fallos.
La matriz de v237 tarda: ejecutar en dos partes con SOLO=separación y SIN=separación.

### Pendiente
e2e_update desde v225, v230 y v231 (sin historial git); zoom real 200 %; móvil físico, Safari, Firefox, lector de pantalla y contraste. No se recibió la captura WebP.
