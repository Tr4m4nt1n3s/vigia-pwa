# v238 · Flechas e iconografía

Build ac90b73e8167, sobre 899806abd683. Sin publicar.

## Cambios
- Nuevos símbolos `icon-arrow-right` e `icon-return` (24×24, trazo 2, extremos redondeados, currentColor).
- Flechas: Comprobar algo 23 px (círculo de 38 px sin cambios), ayuda 21 px, accesos secundarios 19 px, enlaces de texto 17 px.
- Sustituidas en botones de Inicio, Ajustes, Historial, asistente de incidente, «Saber más en Hábitos», intro y botones de desplazamiento (ocultos). Los accesos técnicos no llevan flecha.
- Sin cambios en flechas de textos explicativos, pasos («Ajustes → …»), informes ni contenido del usuario.
- Atajos, propuesta B: teclas separadas (`Ctrl`/`⌘` y retorno SVG). Funcionamiento y aria-keyshortcuts sin cambios.
- Título de Inicio: `text-wrap: balance`.

**La maqueta de la propuesta B no se ha recibido:** se ha implementado a partir de la descripción (sin signo «+» entre teclas). Contrastar antes de publicar.

## Título: antes y después
| Ancho (Sencillo, texto normal) | Antes | Después |
|---|---|---|
| 320–480 | ¿Has recibido / algo / sospechoso? | ¿Has / recibido algo / sospechoso? |
| 768 | ¿Has recibido algo / sospechoso? | ¿Has recibido / algo sospechoso? |
| 1024–1920 | una línea | sin cambio |

En móvil «algo» deja de quedar aislado, pero queda «¿Has» solo en la primera línea. Altura y anchura no cambian. Para revertir, quitar la regla `#panel-inicio .faro-title{text-wrap:balance;}`. Los navegadores sin soporte mantienen el reparto anterior.

## Pruebas (Chromium emulado, por tandas)
| Prueba | Resultado |
|---|---|
| npm run check, unitarias, npm run package | correctos |
| Acortadores y e2e_v226 a v237 | 0 fallos |
| e2e_v238 | 109 casos, 0 fallos (unos 590 s sumando tandas; límite 720 s) |
| Actualización desde v225, v230, v231, v237-3 | 34 casos cada una, 0 fallos |

Cambio en una prueba anterior: la comprobación del texto del atajo pasa de «Ctrl + ↵» a teclas separadas e icono.

**Actualización:** la actualización desde v237-3 pasó una vez pero resultó intermitente; ver V238_CIERRE.md.

## Dispositivos físicos
La observación original procede de un Android real. La corrección **no se ha probado en ningún dispositivo físico**. Pendiente: centrado de las flechas y reparto del título en Android (y con el tamaño de letra del sistema ampliado), iPhone, y atajos en Windows y macOS.
