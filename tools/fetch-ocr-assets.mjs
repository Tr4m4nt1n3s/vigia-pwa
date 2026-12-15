#!/usr/bin/env node
// Vigía v223 — rellena vendor/tesseract/ (OCR autohospedado) desde los paquetes npm FIJADOS y verifica cada archivo contra su SHA-384.
//   node tools/fetch-ocr-assets.mjs [raiz]      (necesita npm y tar; ≈ 12 MB descargados una sola vez)
// Si un hash no coincide, no se copia nada. Sin esta carpeta, Vigía sigue usando el CDN con consentimiento (comportamiento anterior).
import fs from 'node:fs'; import path from 'node:path'; import os from 'node:os'; import crypto from 'node:crypto'; import { spawnSync } from 'node:child_process'; import { fileURLToPath } from 'node:url';
const root = path.resolve(process.argv[2] || '.');
const inv = JSON.parse(fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'vendor-inventory.json'), 'utf8'));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vigia-ocr-')); const plan = [];
for(const c of inv.components.filter(c => c.optional)){
  const r = spawnSync('npm', ['pack', `${c.name}@${c.version}`, '--silent'], { cwd: tmp, encoding: 'utf8' });
  if(r.status !== 0){ console.error('npm pack falló para ' + c.name); process.exit(1); }
  const tgz = r.stdout.trim().split('\n').pop(); const dir = path.join(tmp, 'x_' + tgz); fs.mkdirSync(dir); spawnSync('tar', ['xzf', path.join(tmp, tgz), '-C', dir]);
  for(const f of c.files){
    const src = path.join(dir, 'package', f.npmFile); const buf = fs.readFileSync(src);
    const got = 'sha384-' + crypto.createHash('sha384').update(buf).digest('base64');
    if(got !== f.sha384){ console.error(`HASH DISTINTO en ${c.name}@${c.version}/${f.npmFile}: ${got}`); process.exit(1); }
    plan.push({ dest: path.join(root, f.local), buf });
  }
}
for(const p of plan){ fs.mkdirSync(path.dirname(p.dest), { recursive: true }); fs.writeFileSync(p.dest, p.buf); }
console.log(`OK: ${plan.length} archivos verificados y copiados a ${path.join(root, 'vendor/tesseract')}`);
