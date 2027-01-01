// Ejecuta toda la batería. Cualquier fallo (incluido que Chromium no arranque) termina con código 1.
import path from 'node:path'; import { fileURLToPath } from 'node:url'; import { spawnSync } from 'node:child_process';
const here = path.dirname(fileURLToPath(import.meta.url)); const root = path.resolve(process.argv[2] || '.');
// v230 y v231 publicadas: puntos de partida de las pruebas de actualización v230 → v232 y v231 → actual.
const V230_COMMIT = '50e542c5cebf43e2360988a233fd04dbba325e63';
const V231_COMMIT = '87b672ee5b532643ae93403b914947a333df7379';
const SUITE = [
  { f: 'unit_export.mjs' }, { f: 'unit_v229.mjs' }, { f: 'unit_v231.mjs' },
  { f: 'e2e_shorteners.mjs' }, { f: 'e2e_v226.mjs' }, { f: 'e2e_v227.mjs' }, { f: 'e2e_v230_pwned.mjs' }, { f: 'e2e_v230_manual.mjs' }, { f: 'e2e_v231.mjs' }, { f: 'e2e_v232.mjs' }, { f: 'e2e_v233.mjs' }, { f: 'e2e_v234.mjs' }, { f: 'e2e_v235.mjs' }, { f: 'e2e_v236.mjs' }, { f: 'e2e_v237.mjs' },
  // La matriz de 12 anchos y 4608 estados supera los cuatro minutos en Actions.
  /* v238 en tres grupos, cada uno con el mismo límite. La propia prueba exige que cada caso pertenezca a un grupo y que ninguno quede vacío. */
  { f: 'e2e_v238.mjs', label: 'e2e_v238.mjs (cabecera: superposiciones)', env: { GRUPO: 'cabecera-solapes' }, timeoutMs: 720_000 },
  { f: 'e2e_v238.mjs', label: 'e2e_v238.mjs (cabecera: igual que Inicio)', env: { GRUPO: 'cabecera-identica' }, timeoutMs: 720_000 },
  { f: 'e2e_v238.mjs', label: 'e2e_v238.mjs (resto)', env: { GRUPO: 'resto' }, timeoutMs: 720_000 },
  { f: 'e2e_v239.mjs', label: 'e2e_v239.mjs', timeoutMs: 720_000 },
  { f: 'e2e_v239_listas.mjs', label: 'e2e_v239_listas.mjs' },
  { f: 'e2e_v239_cierre.mjs', label: 'e2e_v239_cierre.mjs', timeoutMs: 240_000 },
  { f: 'e2e_v239_permiso.mjs', label: 'e2e_v239_permiso.mjs' },
  { f: 'e2e_v239_limites.mjs', label: 'e2e_v239_limites.mjs' },
  { f: 'e2e_v239_consultas.mjs', label: 'e2e_v239_consultas.mjs' },
  { f: 'e2e_v240.mjs' },
  { f: 'documentos241.mjs' },
  { f: 'noveno11.mjs' },
  { f: 'criterios13.mjs' },
  { f: 'dom14.mjs' },
  { f: 'boton15.mjs' },
  { f: 'real15.mjs' },
  { f: 'mask15.mjs' },
  { f: 'vista16.mjs' },
  { f: 'qr-salidas241.mjs' },
  { f: 'qr-interfaz17.mjs' },
  { f: 'pdf20.mjs' },
  { f: 'cierre21.mjs' },
  { f: 'cancelar21.mjs' },
  { f: 'mencion21.mjs' },
  { f: 'anon18.mjs' },
  { f: 'camara19.mjs' },
  { f: 'nombres19.mjs' },
  { f: 'offline20.mjs' },
  { f: 'pausa18.mjs' },
  { f: 'exportar18.mjs' },
  { f: 'filtros-doc11.mjs' },
  { f: 'documentos-salidas241.mjs' },
  { f: 'documentos241-visual.mjs' },
  { f: 'permisos241.mjs' },
  { f: 'fichas305.mjs' },
  { f: 'estados242.mjs' },
  { f: 'qr242.mjs' },
  { f: 'resumen242.mjs' },
  { f: 'seleccion242.mjs' },
  { f: 'simultaneo242.mjs' },
  { f: 'lista242.mjs' },
  { f: 'historial242.mjs' },
  { f: 'cifras242.mjs' },
  { f: 'vacio242.mjs' },
  { f: 'duplicados242.mjs' },
  { f: 'banners242.mjs' },
  { f: 'visual242.mjs' },
  { f: 'reintento22.mjs' },
  { f: 'faro5.mjs' },
  { f: 'sin-formatos5.mjs' },
  { f: 'sonda-v241.mjs' },
  { f: 'privacidad241.mjs' },
  { f: 'cobertura241.mjs' },
  { f: 'qr-formatos4.mjs' },
  { f: 'qr-modos4.mjs' },
  { f: 'objeto-sin-pdf4.mjs' },
  { f: 'evidencia-anon241.mjs' },
  { f: 'sonda-correo.mjs' },
  { f: 'e2e_update.mjs', label: 'e2e_update.mjs (v225 → actual)' },
  { f: 'e2e_update.mjs', label: 'e2e_update.mjs (v230 → actual)', env: { PREV_COMMIT: V230_COMMIT } },
  { f: 'e2e_update.mjs', label: 'e2e_update.mjs (v231 → actual)', env: { PREV_COMMIT: V231_COMMIT } },
  { f: 'e2e_update.mjs', label: 'e2e_update.mjs (v241, build fe59e0ba9d6a → actual)', env: { PREV_COMMIT: '173c92f' } },
  { f: 'e2e_update.mjs', label: 'e2e_update.mjs (v237-3, build c98cc2d45958 → actual)', env: { PREV_COMMIT: 'efe77ed1b2b3b75210f8fb26fa8befc18ffc5484' } }
];
let bad = 0;
for(const t of SUITE){
  console.log('\n== ' + (t.label || t.f));
  const timeout = t.timeoutMs ?? 240_000;
  const start = Date.now();
  const r = spawnSync(process.execPath, [path.join(here, t.f), root], { stdio:'inherit', timeout, env: Object.assign({}, process.env, t.env) });
  const seconds = ((Date.now() - start) / 1000).toFixed(1);
  const label = t.label || t.f;
  console.log(`Duración de ${label}: ${seconds} s (límite ${timeout / 1000} s)`);
  if (r.error || r.status !== 0) {
    bad++;
    const reason = r.error?.code === 'ETIMEDOUT'
      ? 'Tiempo agotado (ETIMEDOUT). Revisa la duración antes de interpretar los cierres de Chromium.'
      : r.error?.message || (r.signal ? 'Señal ' + r.signal : 'Código de salida ' + r.status);
    console.error(`Fallo en ${label}: ${reason}`);
  }
}
console.log(bad ? `\n${bad} archivo(s) de prueba con fallos` : '\nBatería completa: OK'); process.exit(bad ? 1 : 0);
