# Vigía v226 — motor de enlaces (A02, A03, A04, A08)
Base: commit a3d2071 (v225). Fecha: 16-12-2026. Reglas 2026.12.16-v226 · dominios 2026.12.16.

## Cambios
- A02: registro por marca, sin «marca.com» implícito. Documentados (con fuente) y listados (sin contraste) van separados en `js/analyzers/url.js`.
  La infraestructura compartida (amazonaws.com, windows.net, googleapis.com…) no cuenta como identidad. AEAT entra como marca.
- A03: `extractLinks` común para SMS, correo (cuerpo, adjuntos de texto, texto visible HTML) y QR (vCard, MECARD, evento, MATMSG).
- A04: el destino de un redireccionador corporativo debe ser una dirección web válida; se analiza sin abrirlo. La correlación elige la evidencia más fuerte.
- A08: destino oculto con puntuación < 35 = no concluyente en veredicto, anillo, recomendaciones, historial y exportación.
  Mencionar una marca o detectar un enlace ya no puntúa sin contexto.

## Cambios de puntuación esperados respecto a v225
bbva.es, correos.es, amazon.es, google.es: 35 → 0. Mención neutra en ruta: 6 → 0. SMS con enlace neutro: 16 → 0. SMS neutro acortado: 16 → 0, no concluyente.

## Límites
- «Documentado» de santander/bbva/caixabank usa las URL citadas en el roadmap; no se han vuelto a descargar. Amazon se apoya en una fuente de terceros.
- DGT solo cuenta como mención textual; no hay detección de dominios que la imiten. SEUR, MRW y otras no están en el registro.
- Un dominio real no listado con el nombre de la marca (p. ej. amazon.ca, google.co.uk) sigue marcándose, como en v225.
- Correo y SMS: sin esquema y sin ruta, el correo solo extrae «www.» o direcciones precedidas de una invitación a visitarlas.
- El correo sigue analizando 8 enlaces como máximo (A05, v227).
- Sin probar: Safari/iOS, Firefox, Android, hosting real.
