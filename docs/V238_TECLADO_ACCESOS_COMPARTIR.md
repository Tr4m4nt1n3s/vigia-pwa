# v238 · Teclado, accesos directos PWA y Compartir

Build 899806abd683, sobre 86f209c5bf44. Sin publicar.

## Cambios
- Teclado (opción C): multilínea analiza con Ctrl+Intro (Windows/Linux) o ⌘+Intro (macOS); Intro y Mayús+Intro añaden línea. Una línea: Intro, Ctrl+Intro o ⌘+Intro. **Cambia el comportamiento anterior: Mayús+Intro ya no analiza.**
- Se ignoran repetición, composición, eventos cancelados, Alt/AltGr, paneles ocultos, botones deshabilitados u ocupados, diálogos abiertos y una segunda pulsación idéntica en menos de 800 ms.
- Intro suelto exige `any-pointer: fine` (antes `pointer: fine`): sirve en equipos híbridos. Con modificador funciona siempre.
- Indicadores `kbd` en botones principales desde 681 px con puntero fino; se ocultan si no caben. `aria-keyshortcuts`.
- Manifiesto: iconos de 96 y 192 px para los cuatro accesos; en precaché e integridad. Iconos principales sin cambios.
- Textos de Compartir sin promesa universal (guía, SMS, ayudas de SMS y Enlace) y nueva pregunta sobre atajos.
- Corrección previa incluida: cuadro «Elegir cómo analizar» de Compartir sin borde ni fondo.
- Pruebas: run-all.mjs con 720 s para e2e_v238; esperas fijas sustituidas; e2e_update espera 62 entradas en caché.

## Auditoría de Compartir
Se mantiene la implementación: POST atendido por el Service Worker, contenido en memoria (caducidad 60 s, entrega única), cuerpo máximo 256 KB, recorte avisado, sin apertura de enlaces.
Observaciones sin cambiar:
- Si el Service Worker no está activo, el navegador enviaría el POST al alojamiento (ya se avisa en Ajustes).
- El remitente que hubiera escrito antes no se vacía al recibir un SMS en una ventana ya cargada (las pruebas de Compartir abren una navegación nueva).

## Límites de los accesos directos (según web.dev/articles/app-shortcuts; pueden cambiar)
- Android (Chrome): muestra 3; desde Chrome 92 uno de los huecos es «Ajustes del sitio». El cuarto (Archivo) puede no verse.
- Windows: hasta 10. macOS: el menú del Dock no muestra iconos.
- El cambio de iconos en una app instalada puede tardar en aplicarse.
- iOS: no verificado; no se declara compatible.
- QR y Aplicación quedan como posibles accesos futuros.

## Informe de pruebas (Chromium headless, por tandas)
| Prueba | Resultado |
|---|---|
| npm run check, unitarias, npm run package | correctos |
| Acortadores y e2e_v226 a v237 | 0 fallos (v237: 135 casos, 189 s) |
| e2e_v238 | 97 casos, 0 fallos (unos 550 s sumando tandas) |
| Actualización desde v225, v230, v231 y v237-3 | 34 casos cada una, 0 fallos |

No se ha ejecutado `npm test` de una sola vez (límite de 300 s por orden). Falta la confirmación en GitHub Actions.
Compartir, portapapeles, cámara y macOS están **simulados**. Los accesos en Windows y macOS los confirmasteis visualmente antes de añadir los iconos.

## Pendiente en dispositivos físicos
- Android: instalación, accesos e iconos (cuántos se ven), Compartir desde WhatsApp, Mensajes, Chrome y correo, con la app abierta y cerrada, teclado Bluetooth, tecla «Ir».
- Windows y macOS: iconos nuevos, Ctrl/⌘+Intro, distribución de teclado con AltGr.
- iPad/híbridos: Intro y ⌘+Intro con teclado físico.
- iPhone: instalación, Pegar, teclado en pantalla.
- Lector de pantalla: botones con atajo.

## Repositorio
`node_modules` está versionado (265 archivos en 58412f34): `git rm -r --cached node_modules` y commit. .gitignore ya lo excluye.
