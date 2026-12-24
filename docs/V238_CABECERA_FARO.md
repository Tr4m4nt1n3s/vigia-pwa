# v238 · Navegación global Faro

Build 9db5e6bc4259, sobre 1374522911ab. Sin publicar.

## Cambios
- css/vigia.css: paleta y estilos de cabecera dejan de depender de `#panel-inicio.active`. El paisaje sigue solo en Inicio.
- js/ui/navigation.js: la distribución de la cabecera (dos filas, orden de tabulación) pasa a un módulo propio. Sin HTML duplicado.
- Móvil: botón «Menú ☰» sin nombre de sección visible; se conserva en aria-label.
- Menú cerrado con display:none (sin foco ni anuncio). Se elimina la animación de altura.
- Escape cierra y devuelve el foco; las flechas mueven el foco sin activar; Intro activa; al cambiar de ancho se restablece.
- Si las pestañas no caben en una línea, se reparten en rejilla de tres columnas.
- Menú abierto entre 641 y 680 px sin recorte; columnas según el tamaño de texto.
- Desde 681 px la barra de desplazamiento está siempre presente, para evitar saltos horizontales.

## Pruebas
| Prueba | Resultado |
|---|---|
| e2e_v238 (con capturas, sin las de cabecera) | 59 casos, 0 fallos |
| Cabecera igual a Inicio, 12 anchos de 320 a 1920 px | 12 casos, 0 fallos |
| Cabecera sin superposiciones, 6 anchos | 6 casos, 0 fallos |
| e2e_v226 a v237 y acortadores | 0 fallos |
| Actualización v237 → v238 | 34 casos, 0 fallos |
| npm run check / npm run package | correctos |

Las suites se ejecutaron por tandas, no con un único `npm test`. En e2e_v238 solo se añadieron casos; los anteriores no cambian.

## Simulado y pendiente
- Emulado: Chromium headless, con distintos tamaños de ventana. Orientación simulada cambiando el tamaño.
- Simulado: portapapeles y cámara.
- Dispositivo real: nada.
- Pendiente: Android, iPhone, Safari, Firefox, lector de pantalla, zoom real del navegador.
- Pendiente en GitHub Actions: actualizaciones desde v225, v230 y v231.

## Repositorio
El ZIP recibido incluía node_modules, aunque .gitignore lo excluye. No traía .git, así que no se ha podido comprobar si está versionado.
    git ls-files node_modules
    git rm -r --cached node_modules && git commit -m "Dejar de versionar node_modules"
(El segundo paso solo si el primero devuelve archivos; no borra nada del disco.)
