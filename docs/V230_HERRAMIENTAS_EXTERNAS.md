# v230 — Evaluación de herramientas externas pendientes del roadmap v224

Fecha de la evaluación: 18-12-2026. Base: `main` en v229 (commit 605a8fa). Criterios: valor diferencial frente a lo que Vigía ya hace,
privacidad, disponibilidad, API/clave, condiciones de uso y riesgo de envío. Sin backend, sin claves en el frontend, sin subir archivos.

## Qué ya cubre Vigía (para no duplicar)
DNS/MX/TXT/DNSSEC por DoH (Cloudflare), DNSBL, RDAP, crt.sh, ASN (RIPEstat), InternetDB, GreyNoise, ScanMalware, urlscan,
hash → VirusTotal / MalwareBazaar / CIRCL (manuales o por hash), Internet.nl y Have I Been Pwned (manuales).

## Decisión
| Herramienta | Decisión | Motivo principal |
|---|---|---|
| Pwned Passwords | **Integrada** (Grupo A) | API de rango gratuita, sin clave, k-anonimato, CORS con `Add-Padding`; no existía función equivalente. |
| MXToolbox | **Solo enlace manual** (Grupo B) | Su API exige cuenta y clave (cuota gratuita mínima); el valor es la amplitud de listas de bloqueo (Vigía usa pocas DNSBL). |
| ViewDNS | **Solo enlace manual** (Grupo B) | API de pago con clave y términos que impiden redistribuir; aporta IP inversa e historial de IP, que Vigía no tiene. Sin sus herramientas activas (puertos, traceroute). |
| CyberChef | **Solo enlace manual, sin datos** (Grupo C) | Apache-2.0 y 100 % cliente; se abre vacío. Nunca se pasa texto por `#input=` (quedaría en el historial del navegador). Autoalojarlo es la opción más privada. |
| DNSDumpster | No incorporar | API con clave y 1 petición/2 s; es enumeración de superficie de ataque que se solapa con crt.sh + DoH + InternetDB. |
| MetaDefender Cloud | No incorporar | API con clave; la cuenta gratuita es «demo y uso personal» y prohíbe usar sus datos; duplica VirusTotal para hashes. |
| Jotti | No incorporar | Solo funciona subiendo el archivo, que se conserva y comparte con fabricantes; no analiza URL. Choca con «no subir archivos». |

## Implementación (por grupos independientes)
- **A · Pwned Passwords** — `js/ui/pwned-passwords.js` (nuevo), proveedor `pwned_passwords` en el Centro de privacidad con `perOperation:true`
  (el diálogo no ofrece «30 min»). SHA-1 local; se envían 5 caracteres con `Add-Padding: true`; el relleno (contador 0) se descarta; cualquier línea mal formada
  o respuesta vacía = «no disponible». Solo se consulta al pulsar «Comprobar». No se guarda en historial, informes, exportaciones ni almacenamiento; el registro y el diálogo
  usan un texto genérico sin el prefijo. Reutiliza `fetchExternalText` (HTTPS, sin redirecciones, tiempo y tamaño máximos, cancelación) y `requestExternalConsent`.
- **B · Enlaces manuales** — `mxtoolbox` y `viewdns` en `EXTERNAL_NAV` (`data:true`: aviso con la dirección completa antes de abrir). Dominio: lista de bloqueo + historial de IP; IP: lista de bloqueo + IP inversa. No se muestran para IP/hosts internos. Solo modo técnico.
- **C · CyberChef** — `cyberchef` (`data:false`), enlace fijo a la web oficial.
- Documentación: README, FAQ de la guía, nota en `sw.js`, SBOM y cabeceras regenerados (`npm run build`); el perfil estricto añade solo `api.pwnedpasswords.com`.

## Pruebas
`tests/e2e_v230_pwned.mjs` (39 casos) y `tests/e2e_v230_manual.mjs` (16 casos), independientes y añadidas a `tests/run-all.mjs`. Red simulada: ninguna petición real.

## Límites y puntos a validar en producción
- CORS de `api.pwnedpasswords.com` con `Add-Padding`: el código fuente público de su Worker lo permite, pero no se ha podido probar contra el servicio real desde este entorno (sin red). Si el navegador lo bloquea, Vigía dice «no disponible» y **no** reintenta sin relleno.
- Los formatos de URL de MXToolbox y ViewDNS (reverse IP) se han tomado de uso habitual, no verificados en vivo; si cambian, el destino abre su página sin resultado.
- JavaScript no puede borrar cadenas de memoria: se descartan referencias y se vacía el campo.
- Las condiciones de cada servicio cambian: revisar antes de ampliar el uso (esp. MetaDefender y DNSDumpster si algún día ofrecen acceso sin clave).
