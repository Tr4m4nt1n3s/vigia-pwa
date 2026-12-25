# Propuestas de viabilidad (no implementadas)

## A. iOS: atajo «Analizar con Vigía»
Limitación: Safari en iOS/iPadOS no admite Web Share Target (WebKit 194593, https://bugs.webkit.org/show_bug.cgi?id=194593), así que Vigía no puede aparecer como destino por sí misma.

Primera versión propuesta:
1. Atajo visible en la hoja de compartir, que acepta texto y URL.
2. Si no recibe nada, avisa y termina.
3. Copia el contenido al portapapeles (valorar las opciones «solo en este dispositivo» y caducidad).
4. Abre una dirección fija: `…/#url` si es una sola URL, `…/#sms` en otro caso. La dirección nunca lleva el contenido.
5. La persona pulsa «Pegar» y después «Analizar».

Por verificar en un iPhone físico antes de anunciarlo:
- Si la dirección abre Safari o la app de la pantalla de inicio (pueden no compartir ajustes ni historial, incluido Solo local).
- Qué reciben los atajos desde Mensajes, WhatsApp y Mail.
- Permisos que pide iOS al copiar y al pegar.
- Riesgo residual: el contenido sospechoso permanece en el portapapeles.
Fuera de alcance: app nativa y extensión de Safari.

## B. v239: compartir o copiar el resultado
- Acciones «Compartir resultado» y «Copiar resumen» sobre un resultado ya calculado.
- Resumen generado solo a partir de las señales reales: nivel, hasta tres motivos, recomendación y limitaciones («no concluyente» se mantiene como tal). Sin texto libre inventado.
- Plantillas por identificador de hallazgo, sin copiar la evidencia: así no salen enlaces, números, direcciones, nombres ni fragmentos del mensaje. Un hallazgo sin plantilla se omite.
- Vista previa obligatoria con el texto exacto que saldrá.
- `navigator.share({ title, text })` tras pulsar, si existe; si no existe o falla, «Copiar» y texto seleccionable. Cancelar no es un error.
- Sin consultas externas ni registro; respetar Solo local y Sin historial (compartir es una acción expresa fuera de Vigía y conviene decirlo en la vista previa).
Riesgos a diseñar: algunos títulos de hallazgos incluyen marcas o dominios; hay que revisarlos uno a uno y probar con datos ficticios que nada de la entrada aparece en la salida.
