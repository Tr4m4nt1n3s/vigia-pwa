// v231 · B03/B09 + CI — comprobaciones estáticas y de empaquetado. Sin navegador ni red.
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import assert from 'node:assert/strict'; import { spawnSync } from 'node:child_process';
const root = path.resolve(process.argv[2] || '.');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
let fail = 0; const t = (n, f) => { try{ f(); console.log('PASS ' + n); }catch(e){ fail++; console.log('FAIL ' + n + ': ' + e.message); } };

t('B03: sin vigiaZipLimits global ni vigiaWithZipLimits en el código', () => { for(const f of ['js/analyzers/app.js', 'js/analyzers/files.js']) assert.ok(!/(^|[^\w])(?:let|var|const)\s+vigiaZipLimits\b|vigiaWithZipLimits\s*\(/.test(read(f)), f); });
t('B03: APK, IPA y OOXML crean un contexto por operación', () => { const a = read('js/analyzers/app.js'), f = read('js/analyzers/files.js');
  assert.match(a, /async function analyzeApkFile\([^)]*\)\{ return vigiaRunZipOperation\(/); assert.match(a, /async function analyzeIpaFile\([^)]*\)\{ return vigiaRunZipOperation\(/); assert.match(f, /async function analyzeOoxmlZip\([^)]*\)\{ return vigiaRunZipOperation\(/);
  for(const [src, n] of [[a, 2], [f, 1]]) assert.equal((src.match(/vigiaBoundZip\(await JSZip\.loadAsync\([^)]*\), zipCtx\)/g) || []).length, n); });
t('B09: .gitignore excluye node_modules, dist y parches y conserva package-lock', () => { const g = read('.gitignore').split('\n').map(x => x.trim());
  for(const x of ['node_modules/', 'dist/', '*.patch', '.DS_Store']) assert.ok(g.includes(x), x);
  assert.ok(!g.includes('package-lock.json')); assert.ok(fs.existsSync(path.join(root, 'package-lock.json'))); });
t('B09: sin scripts de desarrollo dentro de vendor/ (las pruebas siguen en el repositorio)', () => { const v = fs.readdirSync(path.join(root, 'vendor'));
  assert.ok(!v.some(x => /test|regression|check_scripts|gen_docs/.test(x)), v.join()); for(const f of ['tests/legacy/vigia.test.js', 'tests/legacy/apk_ipa_regression.js', 'tools/legacy/check_scripts.js', 'tools/legacy/gen_docs.js']) assert.ok(fs.existsSync(path.join(root, f)), f); });
t('B09: el paquete publicable usa lista explícita y excluye lo no publicable', () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'vigia-pkg-')); fs.cpSync(root, out, { recursive: true, filter: s => !/node_modules|\/dist(\/|$)|\.git(\/|$)/.test(s) });
  // un archivo de más dentro de vendor/ y un parche NO deben llegar a dist/
  fs.writeFileSync(path.join(out, 'vendor/extra-no-listado.js'), '//'); fs.writeFileSync(path.join(out, 'vigia_v999.patch'), 'x');
  const r = spawnSync(process.execPath, [path.join(out, 'tools/package-release.mjs'), out], { encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr + r.stdout);
  const walk = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(x => x.isDirectory() ? walk(path.join(d, x.name)).map(y => x.name + '/' + y) : [x.name]); const files = walk(path.join(out, 'dist'));
  for(const re of [/^node_modules\//, /^tests?\//, /^tools\//, /^docs\//, /\.patch$/, /package(-lock)?\.json$/, /^\.github\//, /legacy\//, /extra-no-listado/]) assert.ok(!files.some(f => re.test(f)), 'se coló ' + re);
  for(const f of ['index.html', 'sw.js', 'build-manifest.json', 'sbom.cdx.json', '_headers', 'vendor/jszip.min.js', 'vendor/jsQR.js', 'vendor/jspdf-4.2.1.umd.min.js']) assert.ok(files.includes(f), 'falta ' + f);
  fs.rmSync(out, { recursive: true, force: true }); });
t('CI: acciones en versiones estables con runtime Node 24 y Node 24 en el job', () => { const y = read('.github/workflows/ci.yml');
  assert.match(y, /actions\/checkout@v7/); assert.match(y, /actions\/setup-node@v7/); assert.match(y, /actions\/upload-artifact@v7/); assert.match(y, /node-version: 24\b/);
  assert.ok(!/@v[1-4]\b/.test(y), 'quedan acciones v1-v4 (runtime Node 16/20)'); });
t('CI: ejecuta check, pruebas, auditoría de vendor y empaquetado', () => { const y = read('.github/workflows/ci.yml'); for(const c of ['npm ci', 'npm run check', 'npm test', 'npm run audit:vendor', 'npm run package']) assert.ok(y.includes(c), c); });
t('B02: versión de reglas ligada a v231', () => assert.match(read('js/core/utils-scoring.js'), /const RISK_RULES_VERSION = '2026\.12\.19-v231'/));
t('build coherente en VIGIA_BUILD, Service Worker y SBOM', () => { const build = /const VIGIA_BUILD = '(v\d+)'/.exec(read('js/analyzers/files.js'))[1]; assert.match(build, /^v\d+$/); assert.ok(read('sw.js').includes("CACHE_VERSION = 'vigia-shell-" + build + "'")); assert.equal(JSON.parse(read('sbom.cdx.json')).metadata.component.version, build); assert.equal(JSON.parse(read('build-manifest.json')).build, build); });   // v233: la versión se lee de VIGIA_BUILD (antes estaba fija en v232); se siguen exigiendo las cuatro coincidencias
process.exit(fail ? 1 : 0);
