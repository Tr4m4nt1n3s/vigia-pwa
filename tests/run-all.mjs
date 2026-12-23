// Ejecuta toda la batería. Cualquier fallo (incluido que Chromium no arranque) termina con código 1.
import path from 'node:path'; import { fileURLToPath } from 'node:url'; import { spawnSync } from 'node:child_process';
const here = path.dirname(fileURLToPath(import.meta.url)); const root = path.resolve(process.argv[2] || '.');
// v230 y v231 publicadas: puntos de partida de las pruebas de actualización v230 → v232 y v231 → v232.
const V230_COMMIT = '50e542c5cebf43e2360988a233fd04dbba325e63';
const V231_COMMIT = '87b672ee5b532643ae93403b914947a333df7379';
const SUITE = [
  { f: 'unit_export.mjs' }, { f: 'unit_v229.mjs' }, { f: 'unit_v231.mjs' },
  { f: 'e2e_shorteners.mjs' }, { f: 'e2e_v226.mjs' }, { f: 'e2e_v227.mjs' }, { f: 'e2e_v230_pwned.mjs' }, { f: 'e2e_v230_manual.mjs' }, { f: 'e2e_v231.mjs' }, { f: 'e2e_v232.mjs' }, { f: 'e2e_v233.mjs' }, { f: 'e2e_v234.mjs' }, { f: 'e2e_v235.mjs' }, { f: 'e2e_v236.mjs' }, { f: 'e2e_v237.mjs' }, { f: 'e2e_v238.mjs' },
  { f: 'e2e_update.mjs', label: 'e2e_update.mjs (v225 → actual)' },
  { f: 'e2e_update.mjs', label: 'e2e_update.mjs (v230 → actual)', env: { PREV_COMMIT: V230_COMMIT } },
  { f: 'e2e_update.mjs', label: 'e2e_update.mjs (v231 → v232)', env: { PREV_COMMIT: V231_COMMIT } }
];
let bad = 0;
for(const t of SUITE){
  console.log('\n== ' + (t.label || t.f));
  const r = spawnSync(process.execPath, [path.join(here, t.f), root], { stdio:'inherit', timeout: 240000, env: Object.assign({}, process.env, t.env) });
  if(r.status !== 0) bad++;
}
console.log(bad ? `\n${bad} archivo(s) de prueba con fallos` : '\nBatería completa: OK'); process.exit(bad ? 1 : 0);
