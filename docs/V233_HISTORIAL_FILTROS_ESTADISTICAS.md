# v233 · Historial, filtros y estadísticas

Base: v232 (commit `a9fb1e7`). Referencia de auditoría: v230. Sin cambios en motores, puntuaciones, límites, permisos ni privacidad.

## Qué cambia

**Clasificación única de presentación** (`js/core/utils-scoring.js`: `presentationFromParts`, `presentationFromAssessment`, `historyPresentation`, `historyVerdict`, `historyCategoryCounts`, `historyMatchesFilters`). Etiqueta, filtros, resumen diario, distribución global, JSON de exportación (`assessment.presentation`) y rótulo del PDF salen de ella.

Cuatro datos independientes: **estado** (`signals` / `no_signals` / `indeterminate`, el dictamen de `assessFindings`), **nivel** (por puntuación), **cobertura** (`complete` / `partial` / `unavailable` / `unknown`) y **destino desconocido**. La categoría de presentación es excluyente (suma siempre el total): No concluyente = estado indeterminado; Sin señales relevantes = estado «sin señales»; en otro caso, el nivel. Una cobertura parcial puede coexistir con riesgo alto y no lo rebaja.

**Guardado** (`saveHistory`): solo metadatos mínimos (`status`, `level`, `coverage`, `limitations`, `unresolved`, además de lo previo). Nunca hallazgos ni contenido.

**Registros anteriores** (sin `status`): nunca se infiere cobertura completa. Puntuación 0 sin cobertura registrada ⇒ No concluyente («Cobertura no registrada»). Se conserva el criterio de v226/v227 (destino sin comprobar o cobertura no completa con puntuación < 35 ⇒ No concluyente).

**Filtros**: nuevo «No concluyente» en resultado y filtro de cobertura independiente (se combinan con Y).

**Resumen diario**: Sencillo sin porcentaje de riesgo medio; recuentos excluyentes que suman «Total de hoy». Técnico añade una media en puntos con su denominador (excluye los no concluyentes) y aclara que no es porcentaje ni probabilidad. La distribución global usa recuentos («n de total»), sin porcentajes.

**Avisos de guardado** (`#history-save-notice`): historial desactivado = información (`role=status`, una vez por sesión); almacenamiento lleno / bloqueado / historial dañado = aviso (`role=alert`). Un historial ilegible no se sobrescribe. El panel indica si el historial está desactivado.

**Otros**: `getHistory` ignora elementos nulos; filtros a ancho completo en móvil; marca de texto (⛔ ▲ ◆ ● ? ✓) junto a cada etiqueta para no depender del color.

## Pruebas
`tests/e2e_v233.mjs` (69 comprobaciones): caso de cinco entradas (1 / 3 / suma 5), riesgo alto parcial, registros antiguos, historial desactivado, almacenamiento lleno/bloqueado/dañado, máximo configurable, comparación etiqueta–filtro–resumen–exportación, accesibilidad básica y desbordamiento horizontal.

Aserciones antiguas modificadas (comportamiento sustituido por esta versión): `unit_v231` (versión leída de `VIGIA_BUILD`, no fija) y `e2e_v226` (registro antiguo con 0 y sin cobertura ⇒ No concluyente).

## Limitaciones conocidas
- Un análisis con solo señales de privacidad figura como «Riesgo bajo» en el historial; el panel del resultado dice «Conviene revisarlo».
- Una entrada con destino sin comprobar y puntuación 15–34 cuenta como No concluyente y conserva su nivel «medio» guardado aparte.
- Los registros anteriores a v233 con cobertura parcial y puntuación baja siguen como No concluyente (criterio conservador).
- Sin verificar: PDF generado de extremo a extremo, lector de pantalla real, dispositivos físicos.
