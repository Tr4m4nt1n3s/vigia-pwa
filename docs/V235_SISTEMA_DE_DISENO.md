# v235 · Sistema de diseño y componentes base

Alcance: solo v235 sobre la v234 (referencia de auditoría: v230; plan: «Vigía UX/UI v233–v249»). No cambia motores, puntuaciones, límites, privacidad, permisos, modo exclusivamente local ni funcionamiento sin conexión.

## 1. Inventario de partida (v234)

| Origen | Hallazgo |
|---|---|
| `css/vigia.css` | ~75 KB; 62 variables por tema (`--ink`, `--panel`, `--text`, `--signal`, `--safe`…). Ninguna `var()` sin definir. Colores fijos fuera de las variables: velo del diálogo, sombras, cian `rgba(0,229,255)` de tres avisos. |
| `index.html` | 245 atributos `style=""` (26 de ellos `display:none`). |
| `js/**` (plantillas) | 147 atributos `style=""` en cadenas HTML. |
| Total | **392** estilos en línea; **271** repetían un valor idéntico. |
| Problemas de accesibilidad | Campos con `outline:none` (solo cambiaba el borde); botón desactivado y en espera cambiaban de color al pasar el ratón; `.vg-danger` heredaba el halo verde; contorno de campos y botón secundario en Oscuro a 2,76:1; estado de error de campo solo por color; punto del modo Sencillo con el token de «favorable». |

## 2. Variables (`--vg-*`, capa semántica)

Capa 1 (heredada, intacta): primitivas por tema. Capa 2 (nueva): nombres por función, declarada **en `<body>`** (no en `:root`) para seguir el tema activo. Las variables antiguas siguen siendo válidas (alias); ningún selector se ha eliminado.

| Grupo | Variables |
|---|---|
| Superficies | `--vg-surface-page`, `-card`, `-card-end` (final del degradado), `-field`, `-overlay` |
| Texto y bordes | `--vg-text`, `-text-muted`, `-border`, `-border-field`, `-link` |
| Acciones | `--vg-action-bg`, `-bg-hover`, `-text`, `-halo`, `-quiet-text`, `-quiet-border`, `-quiet-hover` |
| Marca / información / favorable | `--vg-brand(-soft,-rgb)`, `--vg-info(-rgb)`, `--vg-ok(-fill,-rgb)` |
| Riesgo | `--vg-warn`, `--vg-high`, `--vg-danger` (+ `-fill`, `-rgb`) |
| Foco | `--vg-focus`, `-focus-width` (3 px), `-focus-offset` (2 px) |
| Espaciado | `--vg-space-1` (4) … `-8` (32); `-1-5` (6), `-2-5` (10), `-3-5` (14) son los intermedios que la app ya usaba |
| Forma | `--vg-radius-s/m/l/pill`, `--vg-shadow-overlay/toast`, `--vg-disabled-opacity` |
| Tipografía | `--vg-font-sans` (Atkinson Hyperlegible Next), `-font-mono`, `--vg-fs-micro … -lead` (siguen `--fs-scale`), `--vg-lh-body/loose` |
| Movimiento | `--vg-dur-fast`, `--vg-dur-base`, `--vg-ease`; con `prefers-reduced-motion` pasan a `.01ms` |

**Verde corporativo ≠ estado favorable.** En el tema Claro son verdes próximos (`#0B5C46` y `#0C6B45`). Regla del sistema: un estado favorable nunca se comunica solo con color; lleva icono (`#icon-check-circle`) y palabra («Favorable», «Sin señales relevantes»). `--vg-brand` se usa para identidad (enlaces, foco, puntos de modo) y `--vg-ok` solo para estados.

## 3. Componentes y variantes

- **Botón** `.btn`: principal (relleno), `.ghost` (secundario), `.ghost.vg-danger` (destructivo), `.btn.vg-btn-link` (enlace con aspecto de botón). Estados: hover, foco visible (anillo 3 px), activo, `:disabled` (opacidad .5, `not-allowed`, sin hover), `aria-disabled="true"` (espera: borde discontinuo, cursor `progress`, sin hover).
- **Tarjeta** `.card` (degradado) y `.card.vg-card--quiet` (sin degradado).
- **Campo** `input/select/textarea` + `label.field-label` + `.vg-help`; error: `.field-error` o `aria-invalid="true"` (borde reforzado) + `.field-error-text` (prefijo «Error:»); desactivado: opacidad y borde discontinuo; foco con anillo.
- **Aviso** `.vg-notice` + `--info | --ok | --warn | --high | --danger`; `--block` para avisos con párrafos y botones. Siempre icono + `.vg-notice__title` en texto.
- **Estado vacío** `.vg-empty` (+ `__icon`, `__title`, `__text`, `--compact`).
- **Iconos** `.vg-icon` (14 px), `--md` (15), `--tight`, `--bare`, `--xs` (12), `--xl` (32).
- **Utilidades**: `.vg-strong(--small)`, `.vg-mono`, `.vg-eyebrow(--mono)`, `.vg-list`, `.vg-flush`, `.vg-mt-*`, `.vg-mb-*`, `.vg-after-*`, `.vg-before-*`, `.vg-row-end`, `.vg-row-between`, `.vg-grow-130/220`, `.vg-center`, `.vg-checkbox`, `.vg-chip-static`. Llevan `[class]` delante para ganar a reglas como `p.panel-sub`, igual que antes ganaba el atributo `style`.

Muestra visual: `docs/design-system/muestra.html` (abrir con `#oscuro` y/o `#avanzado`). Está en `docs/`, que `tools/package-release.mjs` excluye por lista cerrada.

## 4. Migración (cifras)

| | Antes | Después |
|---|---|---|
| Estilos en línea totales | 392 | 185 |
| **Migrados a clases** | | **207** (índice 142, plantillas JS 65) |
| `display:none` dinámicos conservados | 26 | 27 (el del estado vacío, que alterna JavaScript, queda junto a su clase) |

Migrados: 50 `<b>` de texto destacado, 37 iconos, 3 avisos informativos (cian fijo → `.vg-notice--info`), 1 estado vacío, espaciados, filas, etiquetas, cajas, chips y enlaces-botón. **No migrados a propósito**: `display:none` (los alterna `style.display` y lo leen las pruebas), anchos de barra y colores calculados, y ~160 estilos de uso único.

## 5. Cambios visibles (deliberados)

1. Foco: anillo de 3 px (antes 2) y los campos vuelven a mostrarlo (antes `outline:none`).
2. Contorno de campos y de botones secundarios en Oscuro: `#4A5A78` → `#66769A` (de 2,76:1 a ≥3,5:1).
3. Avisos informativos: cian fijo → azul informativo; título en frase normal (antes mayúsculas); borde izquierdo de 4 px; icono a color.
4. Iconos de 15 px: trazo 1,4 → 1,5 con extremos redondeados.
5. Punto del modo Sencillo: token de marca (antes el de «favorable»).
6. Botón destructivo: halo rojo en hover (antes verde). Desactivado y en espera: ya no reaccionan al hover.

## 6. Verificación

`tests/e2e_v235.mjs` (125 comprobaciones): variables definidas y resueltas (claro/oscuro), contraste WCAG sobre el fondo final (texto ≥4,5:1; iconos, bordes y foco ≥3:1; extremos del degradado de `.card`; tintes de avisos), estados forzados por CDP, movimiento reducido, escala de texto, eventos reales (pestañas, tema, modo, diálogo con teclado), estilos en línea y exclusión de la muestra del paquete. `tests/shots_v235.mjs` genera las capturas comparables.

## 7. Pendiente / límites

- `e2e_update.mjs` necesita historial git (commits v225/v230/v231): no se pudo ejecutar en el entorno de desarrollo sin ese historial.
- No se probó en un dispositivo físico ni con lector de pantalla real; los contrastes se miden por cálculo sobre colores computados.
- Quedan ~160 estilos en línea de uso único (v236+ puede seguir). Los `.hint`/`.history-notice`/`.vg-warn` conservan su aspecto; solo se tokenizaron.
