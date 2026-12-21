# v236 — Accesibilidad, diálogos y teclado
Hecho: diálogos con fondo inerte, ciclo de Tab y foco restaurado; bienvenida de 3 pasos; guía sin botones ausentes;
invitación en Inicio con aplazamiento de 7 días; foco al entrar y salir de módulos; salto al contenido; anuncio breve del veredicto;
error vinculado en el campo de pegado; detener animaciones y movimiento reducido; reflujo de cabecera y selector.
Decisión: el diálogo de consulta externa conserva el foco inicial en su botón (contrato de v235), no en el título.
Pruebas: npm run check y e2e (ver tests/e2e_v236.mjs), en Chromium emulado.
Pendiente: e2e_update (requiere historial git), NVDA/TalkBack, instalación nativa, dispositivo físico, teclado virtual,
zoom 200 %, revisión visual por modos/temas y comparativas; errores de otros campos sin revisar.
