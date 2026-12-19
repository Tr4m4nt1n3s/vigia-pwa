#!/usr/bin/env node
// Vigía v231 (B09) — copia a dist/ SOLO lo publicable, con lista CERRADA y explícita. Nunca copia node_modules, pruebas, herramientas,
// parches, docs de desarrollo ni los scripts de tests/legacy y tools/legacy. Los recursos de vendor/ se enumeran uno a uno a partir del
// inventario de terceros (tools/vendor-inventory.json), no copiando la carpeta entera.
import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto'; import { fileURLToPath } from 'node:url';
const root = path.resolve(process.argv[2] || '.'); const out = path.join(root, 'dist');
const inv = JSON.parse(fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'vendor-inventory.json'), 'utf8'));
const problems = []; const bad = m => problems.push(m);
const sri = f => 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(f)).digest('base64');
// Raíz de la app: archivos y carpetas de la aplicación (vendor/ va aparte, archivo por archivo)
export const PUBLISH_ROOT = ['index.html', 'sw.js', 'manifest.json', 'build-manifest.json', 'sbom.cdx.json', 'README.md', 'css', 'js', 'fonts', 'icons', 'assets'];
// Recursos vendor necesarios: TODO lo que el inventario declara (obligatorios y OCR opcional autohospedado)
export const PUBLISH_VENDOR = inv.components.flatMap(c => (c.files || [{ local: c.local, sha384: c.sha384 }]).map(f => ({ local: f.local, sha384: f.sha384, optional: !!c.optional })));
// Nunca deben aparecer en dist/ (comprobación final)
const FORBIDDEN = [/(^|\/)node_modules(\/|$)/, /(^|\/)tests?(\/|$)/, /(^|\/)tools(\/|$)/, /(^|\/)docs(\/|$)/, /\.patch$/, /(^|\/)package(-lock)?\.json$/, /(^|\/)\.github(\/|$)/, /(^|\/)legacy(\/|$)/, /\.(test|spec)\.[cm]?js$/];
const walk = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(x => x.isDirectory() ? walk(path.join(d, x.name)) : [path.join(d, x.name)]);

fs.rmSync(out, { recursive: true, force: true }); fs.mkdirSync(out);
for(const f of PUBLISH_ROOT){
  const src = path.join(root, f);
  if(!fs.existsSync(src)){ bad('falta ' + f); continue; }
  fs.cpSync(src, path.join(out, f), { recursive: true });
}
for(const v of PUBLISH_VENDOR){
  const src = path.join(root, v.local);
  if(!fs.existsSync(src)){ if(!v.optional) bad('falta el recurso vendor obligatorio ' + v.local); continue; }
  if(sri(src) !== v.sha384) { bad('hash distinto al inventario: ' + v.local); continue; }
  fs.mkdirSync(path.dirname(path.join(out, v.local)), { recursive: true }); fs.copyFileSync(src, path.join(out, v.local));
}
fs.copyFileSync(path.join(root, 'hosting/_headers'), path.join(out, '_headers'));
fs.writeFileSync(path.join(out, '.nojekyll'), '');

// Comprobaciones del paquete: nada prohibido, nada de vendor fuera de lista y todo lo que el SW verifica está y coincide con su hash
const listed = new Set(PUBLISH_VENDOR.map(v => v.local));
for(const f of walk(out)){
  const rel = path.relative(out, f).split(path.sep).join('/');
  if(FORBIDDEN.some(re => re.test(rel))) bad('archivo no publicable en dist/: ' + rel);
  if(rel.startsWith('vendor/') && !listed.has(rel)) bad('recurso vendor fuera de la lista explícita: ' + rel);
}
const bm = JSON.parse(fs.readFileSync(path.join(out, 'build-manifest.json'), 'utf8'));
for(const [rel, hash] of Object.entries(bm.files)){
  const f = path.join(out, rel);
  if(!fs.existsSync(f)) bad('build-manifest.json lista un archivo ausente en dist/: ' + rel);
  else if(sri(f) !== hash) bad('hash de dist/ distinto al build-manifest.json: ' + rel);
}
if(problems.length){ console.error('FALLO de empaquetado:\n - ' + problems.join('\n - ')); process.exit(1); }
console.log(`OK: dist/ generado (${walk(out).length} archivos; vendor: ${PUBLISH_VENDOR.filter(v => fs.existsSync(path.join(out, v.local))).length}/${PUBLISH_VENDOR.length} de la lista explícita)`);
