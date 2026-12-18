# v229 — Herramientas externas de dominio (URLVoid, PhishTank, SSL Labs, Security Headers)
Verificado el 18-12-2026 en la documentación pública de cada servicio. Las condiciones pueden cambiar: reconfirmar antes de ampliar.

| Servicio | Qué es | API / CORS / clave | Decisión |
|---|---|---|---|
| URLVoid | Reputación de un dominio en varias listas (consulta histórica) | API de pago con clave (APIVoid). Sin CORS documentado. Una clave en el frontend sería pública. | Enlace manual `urlvoid.com/scan/<dominio>/`. Solo el dominio, nunca la URL. Técnico y Sencillo. |
| PhishTank | Base comunitaria de phishing (consulta histórica) | Consulta por POST a HTTP, exige User-Agent descriptivo (un navegador no puede fijarlo) y límite 509. Alta de claves cerrada desde 2020. Licencia restrictiva. | Enlace manual a `phishtank.com` **sin datos**: el usuario pega el enlace. Técnico y Sencillo. |
| SSL Labs | Prueba de TLS (escaneo activo) | API v4 exige registro con correo corporativo en cada petición. Términos: pruebas de la infraestructura propia; uso comercial con permiso. | Enlace manual con `hideResults=on`. Solo Técnico. |
| Security Headers | Cabeceras HTTP (escaneo activo) | API de pago con `x-api-key`; según una fuente de terceros, retirada en abril de 2026 (no confirmado en la web oficial). | Enlace manual con `hide=on&followRedirects=on`. Solo Técnico. |

## Reglas aplicadas
- Reutiliza `EXTERNAL_NAV` y el diálogo del Centro de privacidad: muestra proveedor, dirección completa y datos que viajan; en modo local se bloquea; se registra en el registro de accesos.
- **Consulta histórica ≠ escaneo activo.** URLVoid y PhishTank miran lo ya conocido. SSL Labs y Security Headers conectan con el dominio al abrirse: campo `active:true`, aviso propio en el diálogo y bloque separado «escaneo activo», solo para dominios propios o autorizados.
- Los enlaces de escaneo activo no se generan para IP, acortadores, nombres sin punto ni redes internas.
- No se envía nada automáticamente, no hay `fetch` a estos servicios y no hay claves en el código. No se duplica VirusTotal, urlscan ni ScanMalware.
- Resultado ≠ autenticidad: ni una buena nota de configuración ni la ausencia en listas indican que un enlace o remitente sea legítimo. Internet.nl sigue siendo la prueba de correo.

## Pruebas
`node tests/unit_v229.mjs .` (registro, activos/históricos, sin datos en PhishTank, exclusiones, sin fetch). Los E2E de Chromium no se han podido ejecutar en este entorno.
