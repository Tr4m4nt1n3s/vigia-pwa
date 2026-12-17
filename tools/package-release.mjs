#!/usr/bin/env node
// Copia a dist/ SOLO lo publicable (lista cerrada): sin node_modules, pruebas ni herramientas de build.
import fs from 'node:fs'; import path from 'node:path';
const root = path.resolve(process.argv[2] || '.'); const out = path.join(root, 'dist');
fs.rmSync(out, { recursive:true, force:true }); fs.mkdirSync(out);
for(const f of ['index.html', 'sw.js', 'manifest.json', 'build-manifest.json', 'sbom.cdx.json', 'README.md', 'css', 'js', 'fonts', 'icons', 'assets', 'vendor'])
  if(fs.existsSync(path.join(root, f))) fs.cpSync(path.join(root, f), path.join(out, f), { recursive:true });
fs.copyFileSync(path.join(root, 'hosting/_headers'), path.join(out, '_headers'));
fs.writeFileSync(path.join(out, '.nojekyll'), '');
console.log('OK: dist/ generado');
