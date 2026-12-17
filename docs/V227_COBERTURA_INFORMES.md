# v227 — Cobertura, evidencia e informes (A05, A09)

## Registro de comprobaciones (CheckRun)
Estados: completada, parcial, fallida, no solicitada, no aplicable, no soportada y no ejecutada.
«Completada» exige constancia de ejecución o resultados; la ausencia de hallazgos no basta.
La constancia la registra el motor al ejecutar el módulo; no certifica que se haya revisado todo lo posible.

## Reglas 2026.12.17-v227 (`js/core/utils-scoring.js`)
- Una limitación no suma puntuación. Una señal grave puede además limitar la cobertura.
- Sin señales y con cobertura incompleta: «No es concluyente».
- APK/IPA/ejecutables: una firma presente sin verificación completa deja cobertura parcial.
- Enlaces: se analizan hasta 100 por correo, QR o documento; el resto se declara omitido.

## Informes e IOC
- JSON `vigia.report/2` y `vigia.batch/2`: `coverage.limitation_list` y, por comprobación, `source`, `reason`, `examined`, `total`.
- IOC de IP: `scope` sale de `classifyAddressScope` y `public` es booleano.
- PDF: sección «Cobertura y comprobaciones», también enmascarado.
- Historial: solo estado de cobertura y número de limitaciones.

## Cambios de comportamiento respecto a v226
- Los hallazgos que pasan a ser limitaciones (alcance de firma APK, archivo corrupto…) dejan de sumar puntos.
- Un APK/IPA sin otras señales ya no sale en verde: su firma no se verifica.

## Límites conocidos
- Las consultas opcionales posteriores se registran en JSON/PDF; no recalculan el veredicto en pantalla ni el historial.
- DNS/TLS avanzado y CT figuran como «parcial»: su detalle no se incorpora al informe.
- No se han auditado todos los topes internos (p. ej. objetos PDF o DEX).
- Pendiente de la hoja de ruta: corpus de precisión/recall y tiempos.
