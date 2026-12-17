#!/usr/bin/env node
// Vulnerabilidades conocidas de las dependencias VENDORIZADAS (versiones exactas del inventario). Necesita red.
// npm audit del proyecto solo mira devDependencies; aquí se audita un package.json temporal con lo que Vigía distribuye.
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import { spawnSync } from 'node:child_process'; import { fileURLToPath } from 'node:url';
const inv = JSON.parse(fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'vendor-inventory.json'), 'utf8'));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vigia-audit-'));
fs.writeFileSync(path.join(tmp, 'package.json'), JSON.stringify({ name:'a', version:'1.0.0', private:true, dependencies: Object.fromEntries(inv.components.map(c => [c.name, c.version])) }));
const run = args => spawnSync('npm', args, { cwd: tmp, encoding:'utf8' });
const i = run(['install', '--package-lock-only', '--ignore-scripts', '--no-fund']);
if(i.status !== 0){ console.error('no se pudo resolver el árbol:\n' + i.stderr); process.exit(2); }
const r = run(['audit', '--audit-level=moderate']);
console.log(r.stdout || r.stderr); process.exit(r.status);
