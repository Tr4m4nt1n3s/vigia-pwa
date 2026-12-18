// Ejecuta toda la batería. Cualquier fallo (incluido que Chromium no arranque) termina con código 1.
import path from 'node:path'; import { fileURLToPath } from 'node:url'; import { spawnSync } from 'node:child_process';
const here = path.dirname(fileURLToPath(import.meta.url)); const root = path.resolve(process.argv[2] || '.');
let bad = 0;
for(const f of ['unit_export.mjs', 'unit_v229.mjs', 'e2e_shorteners.mjs', 'e2e_v226.mjs', 'e2e_v227.mjs', 'e2e_v230_pwned.mjs', 'e2e_v230_manual.mjs', 'e2e_update.mjs']){
  console.log('\n== ' + f);
  const r = spawnSync(process.execPath, [path.join(here, f), root], { stdio:'inherit', timeout: 240000 });
  if(r.status !== 0) bad++;
}
console.log(bad ? `\n${bad} archivo(s) de prueba con fallos` : '\nBatería completa: OK'); process.exit(bad ? 1 : 0);
