# v238 · Comprobar y formularios Horizonte

Versión v238, build 1374522911ab, sobre v237 build c98cc2d45958. Entrega para revisión, sin publicar.

## Cambios
- Comprobar: tres grupos, seis filas nativas, ayuda «¿Mensaje o enlace?» y línea de privacidad.
- Inicio Técnico: orden propio mediante lista explícita de rutas.
- Seis módulos: formulario Horizonte, «¿Qué se revisa?» lateral o plegable, selector nativo con tres o más métodos.
- Pegar (SMS, teléfono, enlace), errores junto al campo, teléfono con type=tel.
- Archivos: tarjeta asociada al input nativo y «Formatos y límites».
- Cámara: distingue permiso denegado y no disponible.
- Teclado: casillas de permisos y elección de tienda vuelven a ser alcanzables.
- Recursos nuevos: js/ui/horizonte.js, assets/faro/ondas-dia.svg y ondas-noche.svg (en caché).

## Permissions-Policy
- clipboard-read=(self) aprobado en la auditoría. El resto de restricciones no cambia.

## Desviaciones respecto a la guía
- La cabecera y navegación globales siguen como en v237 (fuera del alcance).
- El método se llama «Código QR», no «Imagen del QR».
- El aviso «Tu privacidad es importante» de Comprobar se sustituye por la línea de privacidad de la guía.
- Los textos de ayuda difieren de las láminas para ajustarse a lo que hacen los motores.

## Pruebas modificadas
- e2e_v234: los métodos de archivo se eligen con el selector.
- e2e_v235: dos avisos informativos en lugar de tres.
- e2e_v232: aserciones de clipboard-read.
- e2e_update: 54 entradas en caché en lugar de 51.
- Nueva: e2e_v238.

## Alcance de la verificación
- Emulado (Chromium de escritorio, ventanas de distintos tamaños): todo lo de las pruebas. Zoom 200 % aproximado con ventana 640x425.
- Simulado: portapapeles, cámara (permiso denegado y no disponible).
- Dispositivo real: nada.
- Pendiente: Android e iOS reales, teclado en pantalla, escaneo con cámara real, lector de pantalla, Safari y Firefox.
- No ejecutado: actualizaciones desde v225, v230 y v231 de run-all (la copia no tiene historial git). Sí v237 a v238.

## Correcciones finales tras la auditoría (build 1374522911ab)
- Cabecera (hasta 680 px): la marca no se encoge y los controles bajan a una segunda fila si no caben. No se reduce texto ni se recorta nada; el nombre de sección del menú se mantiene visible.
- Pegar: inserta en el cursor o sustituye la selección. En teléfono no añade a un número existente sin selección y rechaza portapapeles con más de un número.
- Errores de portapapeles: aviso propio ligado al botón Pegar, sin marcar el campo como inválido.
- Errores de validación: ya no eliminan asociaciones aria-describedby previas.
- e2e_v238: cabecera (6 anchos) y portapapeles. e2e_update no cambia en esta corrección.
