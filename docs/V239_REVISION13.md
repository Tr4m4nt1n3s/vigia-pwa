# v239 · revisión 13 · NO candidata · build cfc21c1557c0 (base 62c9f7b95d9c)
## Corregido
Fuga en la copia enmascarada de comprimidos: conservaba nombres internos en títulos y descripciones. Ahora se quita «[dentro de: …]» y se omiten descripciones y texto adicional (privacy-center.js). Pendiente de aprobar.
## Incidencia abierta (bloquea)
Lote o URL: «esto no es una direccion» se interpreta como dominio. Sale «Riesgo medio (16/100)», análisis «Completada», «usa el esquema https://» y «Entropía elevada». No indica que no se pudo analizar.
Reproducir: module URL, tres líneas con esa como segunda, exportar «Dirección 2». Ver l2.log y base238.log.
## Ejecutado sobre cfc21c1557c0
check, audit:vendor, package, run-all por grupos (todos, incluidos tres de v238 y cuatro bases de actualización), actualización desde la copia v238, tres scripts suplementarios, enmascarado de comprimido y nombres largos.
## Sin ejecutar
npm ci, CI de GitHub, teclado completo, lector, Android, iPhone.
