// Ejecuta TODA la batería de v223 sobre un árbol ya montado. Uso: node tests/run-all.mjs <raiz> [--prev <dir v222>] [--no-browser]
// --prev añade la prueba diferencial contra la versión anterior; --no-browser salta lo que necesita Chromium.
import { spawn } from 'node:child_process'; import path from 'node:path'; import fs from 'node:fs';
const a = process.argv.slice(2); const root = a[0] || '.'; const prev = a.includes('--prev') ? a[a.indexOf('--prev') + 1] : null; const noBrowser = a.includes('--no-browser');
const hasOcr = fs.existsSync(path.join(root, 'vendor/tesseract/worker.min.js'));
const steps = [
  ['build --check (HTML↔SW↔archivos↔CSP↔versión)', ['tools/build.mjs', '--check', root]],
  ['cabeceras de hosting coherentes con la CSP', ['tools/gen-headers.mjs', root, '--check']],
  ['inventario/SBOM y hashes de vendor', ['tools/sbom.mjs', root]],
  ['unitarias del módulo ES de exportación', ['tests/unit_export.mjs', root]],
  ...(noBrowser ? [] : [
    ['workers acotados (Chromium)', ['tests/e2e_workers.mjs', root]],
    ['cabeceras de hosting y CSP estricta (Chromium)', ['tests/e2e_headers.mjs', root]],
    ...(prev ? [['diferencial anterior↔nueva (Chromium)', ['tests/e2e_differential.mjs', prev, root]], ['actualización con Service Worker real', ['tests/e2e_upgrade.mjs', prev, root]]] : []),
    ...(hasOcr ? [['PWA + OCR autohospedado sin conexión', ['tests/e2e_pwa.mjs', root]]] : [])
  ])
];
let bad = 0;
for(const [name, args] of steps){
  const code = await new Promise(r => { const p = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] }); let out = ''; p.stdout.on('data', d => out += d); p.stderr.on('data', d => out += d);
    p.on('close', c => { const last = out.trim().split('\n').slice(-1)[0]; console.log((c === 0 ? 'OK   ' : 'FALLO') + ' ' + name + '  [' + last.slice(0, 90) + ']'); if(c) console.log(out.split('\n').filter(l => /FAIL|FALLO|Error/.test(l)).slice(0, 8).join('\n')); r(c); }); });
  if(code) bad++;
}
console.log(bad ? `${bad} pasos con fallos` : 'TODO OK'); process.exit(bad ? 1 : 0);
