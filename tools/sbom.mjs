#!/usr/bin/env node
// Vigía v223 — SBOM (CycloneDX 1.5, determinista) + verificación de integridad de vendor/.
//   node tools/sbom.mjs [raiz] [--write] [--require-vendor] [--npm]
//   · compara cada SRI del código (platform.js, email.js) con el inventario (siempre)
//   · si vendor/ existe, comprueba el SHA-384 de cada copia local (--require-vendor: también falla si FALTAN los obligatorios)
//   · --npm: descarga cada paquete con `npm pack` y comprueba que el archivo publicado tiene el mismo hash (necesita red; para CI)
//   · --write: escribe sbom.cdx.json (sin marcas de tiempo, reproducible)
import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto'; import os from 'node:os'; import { spawnSync } from 'node:child_process'; import { fileURLToPath } from 'node:url';
const args = process.argv.slice(2); const root = path.resolve(args.find(a => !a.startsWith('--')) || '.');
const flag = f => args.includes(f);
const inv = JSON.parse(fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'vendor-inventory.json'), 'utf8'));
const sri = buf => 'sha384-' + crypto.createHash('sha384').update(buf).digest('base64');
const problems = []; const bad = m => problems.push(m);
const code = ['js/core/platform.js', 'js/analyzers/email.js'].map(f => fs.existsSync(path.join(root, f)) ? fs.readFileSync(path.join(root, f), 'utf8') : '').join('\n');
const entries = [];   // {component, local, npmFile, sha384, optional}
for(const c of inv.components) for(const f of (c.files || [{ local: c.local, npmFile: c.npmFile, sha384: c.sha384 }])) entries.push({ c, ...f });
for(const e of entries){
  if(!code.includes(e.sha384) && !/tesseract|data/.test(e.c.name)) bad(`el SRI de ${e.local} no aparece en el código (platform.js)`);
  const p = path.join(root, e.local);
  if(fs.existsSync(p)){ const got = sri(fs.readFileSync(p)); if(got !== e.sha384) bad(`${e.local}: hash ${got} ≠ inventario ${e.sha384}`); }
  else if(flag('--require-vendor') && !e.c.optional) bad(`falta ${e.local}`);
}
if(!code.includes(inv.components.find(c => c.name === 'tesseract.js').files[0].sha384)) bad('el SRI de tesseract.min.js no aparece en email.js');
if(flag('--npm')){
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vigia-sbom-'));
  for(const c of inv.components){
    const spec = `${c.name}@${c.version}`;
    const r = spawnSync('npm', ['pack', spec, '--silent'], { cwd: tmp, encoding: 'utf8' });
    if(r.status !== 0){ bad(`npm pack ${spec} falló: ${(r.stderr || '').slice(0, 120)}`); continue; }
    const tgz = r.stdout.trim().split('\n').pop(); const dir = path.join(tmp, 'x_' + tgz); fs.mkdirSync(dir);
    spawnSync('tar', ['xzf', path.join(tmp, tgz), '-C', dir]);
    const pj = JSON.parse(fs.readFileSync(path.join(dir, 'package/package.json'), 'utf8'));
    if(pj.version !== c.version) bad(`${spec}: versión publicada ${pj.version}`);
    const lic = typeof pj.license === 'string' ? pj.license : (pj.license && pj.license.type) || '';
    const norm = s => s.replace(/[() ]/g, '').toLowerCase().replace('apachelicense2.0', 'apache-2.0');
    if(lic && norm(c.license) !== norm(lic) && !norm(c.license).includes(norm(lic))) bad(`${spec}: licencia npm «${lic}» ≠ inventario «${c.license}»`);
    for(const f of (c.files || [{ npmFile: c.npmFile, sha384: c.sha384 }])){
      const fp = path.join(dir, 'package', f.npmFile);
      if(!fs.existsSync(fp)) { bad(`${spec}: no contiene ${f.npmFile}`); continue; }
      if(sri(fs.readFileSync(fp)) !== f.sha384) bad(`${spec}/${f.npmFile}: el hash publicado difiere del inventario`);
    }
  }
}
const bom = { bomFormat: 'CycloneDX', specVersion: '1.5', version: 1,
  metadata: { component: { type: 'application', name: 'vigia', version: (fs.existsSync(path.join(root, 'build-manifest.json')) ? JSON.parse(fs.readFileSync(path.join(root, 'build-manifest.json'), 'utf8')).build : 'desconocida') } },
  components: [
    ...inv.components.map(c => ({ type: 'library', name: c.name, version: c.version, purl: c.purl, licenses: [{ expression: c.license }], description: c.role + (c.optional ? ' (opcional, autohospedado en vendor/tesseract/)' : ''),
      hashes: (c.files || [c]).map(f => ({ alg: 'SHA-384', content: Buffer.from(f.sha384.slice(7), 'base64').toString('hex') })) })),
    ...inv.embedded.map(e => ({ type: 'data', name: e.name, licenses: [{ expression: e.license }], description: e.where + (e.note ? ' — ' + e.note : '') }))
  ] };
if(flag('--write')) fs.writeFileSync(path.join(root, 'sbom.cdx.json'), JSON.stringify(bom, null, 2) + '\n');
if(problems.length){ console.error('FALLO:\n - ' + problems.join('\n - ')); process.exit(1); }
console.log(`OK: ${entries.length} archivos de terceros inventariados${flag('--npm') ? ', verificados contra npm' : ''}${flag('--write') ? ', sbom.cdx.json escrito' : ''}`);
