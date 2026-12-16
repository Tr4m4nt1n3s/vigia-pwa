#!/usr/bin/env node
// Vigía v223 — comprobación y generación REPRODUCIBLE (sin dependencias, sin marcas de tiempo).
//   node tools/build.mjs --check   verifica coherencia HTML ↔ SW ↔ archivos ↔ CSP ↔ versión (falla con código 1 si algo no cuadra)
//   node tools/build.mjs --write   regenera la lista PRECACHE_REQUIRED de sw.js el bloque INTEGRITY de sw.js y build-manifest.json (SHA-384 de todo lo que sirve el SW)
// No empaqueta ni minifica: los archivos de js/ y css/ se sirven tal cual (módulos ES nativos y scripts clásicos), así que no hay
// artefacto «compilado» distinto del código fuente que se revisa.
import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto'; import { spawnSync } from 'node:child_process';
const root = path.resolve(process.argv[3] || '.');
const mode = process.argv[2] || '--check';
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const html = read('index.html'), sw = read('sw.js');
const problems = []; const bad = m => problems.push(m);
// 1) etiquetas del HTML: ni scripts inline ni manejadores on*= ni <style> inline
const htmlNoComments = html.replace(/<!--[\s\S]*?-->/g, '');
const scriptTags = [...htmlNoComments.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)];
const parts = []; // { rel, module }
for(const m of scriptTags){
  const src = (m[1].match(/\bsrc="([^"]+)"/) || [])[1];
  if(!src){ bad('script inline en index.html'); continue; }
  if(/^https?:/.test(src)) { bad('script externo en el HTML: ' + src); continue; }
  if(m[2].trim()) bad('script con src y cuerpo: ' + src);
  parts.push({ rel: src, module: /type="module"/.test(m[1]) });
}
const noComments = html.replace(/<!--[\s\S]*?-->/g, '');
if(/<style\b/i.test(noComments)) bad('bloque <style> inline en index.html');
if(/\son[a-z]+\s*=\s*["']/i.test(noComments.replace(/<script[\s\S]*?<\/script>/g, ''))) bad('manejador on*= inline en el HTML (script-src-attr \'none\' lo bloquearía)');
const css = [...noComments.matchAll(/<link\b[^>]*rel="stylesheet"[^>]*href="([^"]+)"/g)].map(m => m[1]);
if(css.some(h => /^https?:/.test(h))) bad('hoja de estilos externa en el HTML');
// 2) los archivos existen y se analizan (clásico vs módulo)
const vm = (f, isModule) => { const tmp = path.join(root, '.syntax-check' + (isModule ? '.mjs' : '.js')); fs.copyFileSync(path.join(root, f), tmp); const r = spawnSync(process.execPath, ['--check', tmp], { encoding: 'utf8' }); fs.unlinkSync(tmp); return r.status === 0 ? null : r.stderr.split('\n').slice(0, 3).join(' '); };
for(const p of parts){ if(!fs.existsSync(path.join(root, p.rel))) { bad('falta ' + p.rel); continue; } const e = vm(p.rel, p.module); if(e) bad('sintaxis ' + p.rel + ': ' + e); }
for(const c of css) if(!fs.existsSync(path.join(root, c))) bad('falta ' + c);
// 3) CSP
const csp = (html.match(/http-equiv="Content-Security-Policy" content="([^"]*)"/) || [])[1] || '';
const dir = n => (csp.split(';').map(s => s.trim()).find(s => s.startsWith(n + ' ')) || '');
if(/unsafe-inline|unsafe-eval(?!\b)/.test(dir('script-src')) || /'unsafe-eval'/.test(csp)) bad("script-src con 'unsafe-inline' o 'unsafe-eval'");
if(/unsafe-inline/.test(dir('style-src')) || /unsafe-inline/.test(dir('style-src-elem'))) bad("style-src/style-src-elem con 'unsafe-inline'");
if(!/script-src-attr 'none'/.test(csp)) bad("falta script-src-attr 'none'");
for(const d of ['object-src', 'base-uri', 'frame-src', 'form-action']) if(!dir(d)) bad('falta ' + d + ' en la CSP');
// 4) lista del SW
const swBlock = (sw.match(/BEGIN APP_PARTS[^\n]*\n([\s\S]*?)\/\* END APP_PARTS/) || [])[1] || '';
const expected = [...css.map(c => ({ rel: c, kind: 'appcss' })), ...parts.map(p => ({ rel: p.rel, kind: 'appjs' }))];
const gen = expected.map((e, i) => `  { rel: ${("'" + e.rel + "',").padEnd(34)} kind: '${e.kind}' }${i < expected.length - 1 ? ',' : ''}`).join('\n') + '\n  ';
// orden: css primero, luego scripts en el orden del HTML
if(mode === '--write'){
  fs.writeFileSync(path.join(root, 'sw.js'), sw.replace(/(BEGIN APP_PARTS[^\n]*\n)[\s\S]*?(\/\* END APP_PARTS)/, '$1' + gen + '$2'));
} else {
  const got = [...swBlock.matchAll(/rel: '([^']+)',\s*kind: '(\w+)'/g)].map(m => m[1] + '|' + m[2]);
  const want = expected.map(e => e.rel + '|' + e.kind);
  if(JSON.stringify(got) !== JSON.stringify(want)) bad('PRECACHE_REQUIRED de sw.js no coincide con index.html (ejecuta --write): sw=' + got.length + ' html=' + want.length);
}
// 5) versión coherente: VIGIA_BUILD, CACHE_VERSION, etiquetas de partes
const build = (fs.readFileSync(path.join(root, 'js/analyzers/files.js'), 'utf8').match(/const VIGIA_BUILD = '([^']+)'/) || [])[1];
const cache = (sw.match(/const CACHE_VERSION = 'vigia-shell-([^']+)'/) || [])[1];
if(!build || build !== cache) bad(`VIGIA_BUILD (${build}) ≠ CACHE_VERSION (${cache})`);
for(const p of parts){ const t = fs.readFileSync(path.join(root, p.rel), 'utf8'); const tag = (t.match(/\.push\('([a-z/-]+@[^']+)'\)/) || [])[1]; if(!tag || !tag.endsWith('@' + build)) bad(`etiqueta de parte de ${p.rel}: ${tag} (esperada @${build})`); }
// 6) integridad de la compilación: un hash por cada archivo que el SW precachea o sirve (bloque INTEGRITY) y build-manifest.json
const swNow = read('sw.js');
const listed = [...swNow.slice(swNow.indexOf('const PRECACHE_REQUIRED'), swNow.indexOf('/* ---- Compartir')).matchAll(/rel: '([^']*)'/g)].map(m => m[1]);
const walk = d => fs.existsSync(path.join(root, d)) ? fs.readdirSync(path.join(root, d), { withFileTypes: true }).flatMap(x => x.isDirectory() ? walk(d + '/' + x.name) : [d + '/' + x.name]) : [];
const ocr = walk('vendor/tesseract').filter(f => /\.(?:js|gz)$/.test(f));
const sha = f => 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(path.join(root, f))).digest('base64');
const integrity = {};
for(const rel of [...listed, ...ocr].sort()){
  const file = rel || 'index.html';
  if(!fs.existsSync(path.join(root, file))) { bad('el SW precachea un archivo que no existe: ' + file); continue; }
  integrity[rel] = sha(file);
}
const buildId = crypto.createHash('sha256').update(JSON.stringify(integrity)).digest('hex').slice(0, 12);
const block = `const BUILD_ID = '${buildId}';\nconst INTEGRITY = {\n` + Object.entries(integrity).map(([k, v]) => `  '${k}': '${v}',`).join('\n') + '\n};\n';
const INTEGRITY_RE = /(BEGIN INTEGRITY[^\n]*\n)([\s\S]*?)(\/\* END INTEGRITY)/;
const current = (swNow.match(INTEGRITY_RE) || [])[2];
if(current === undefined) bad('sw.js sin bloque INTEGRITY');
const bm = JSON.stringify({ build, buildId, files: Object.fromEntries(Object.entries(integrity).map(([k, v]) => [k || 'index.html', v])) }, null, 2) + '\n';
if(mode === '--write'){
  fs.writeFileSync(path.join(root, 'sw.js'), swNow.replace(INTEGRITY_RE, (_, a, __, c) => a + block + c));
  fs.writeFileSync(path.join(root, 'build-manifest.json'), bm);
} else {
  if(current !== block) bad('INTEGRITY de sw.js desfasado (ejecuta --write)');
  if(!fs.existsSync(path.join(root, 'build-manifest.json')) || read('build-manifest.json') !== bm) bad('build-manifest.json ausente o desfasado (ejecuta --write)');
}
if(problems.length){ console.error('FALLO:\n - ' + problems.join('\n - ')); process.exit(1); }
console.log(`OK (${mode}): ${parts.length} scripts (${parts.filter(p => p.module).length} módulo ES), ${css.length} css, build ${build}`);
