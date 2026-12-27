# Pendiente de fiabilidad: parecido de marcas en subdominios

Registrado al cerrar la plantilla de resultados de la v239 (rev. 14.1). No se han cambiado pesos, listas ni umbrales.

- `paypa1.com` se detecta; `paypa1-secure.example.top` (con y sin ruta) y `paypa1-secure.com` no.
- En v239 solo se ajustó el texto de `url.no_brand_impersonation`: indica que no confirma la identidad ni descarta una imitación.
- Antecedente: el motor de correo tampoco señalaba `paypa1-secure.com` como remitente (observado en v197).
- Al abordarlo: medir falsos positivos (v188–v192 restringieron la comparación por parecido al dominio registrable por ese motivo) y añadir casos de regresión para URL, correo y SMS.
