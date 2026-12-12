#!/usr/bin/env node
/* v215 — Comprueba que inventario (docs/componentes.json), HTML, vendor/ y sw.js son coherentes. Sin red.
   Uso: node tools/check_vendor.js <carpeta-del-sitio> [html]   (por defecto: carpeta actual y el primer vigia-analisis-amenazas*.html / index.html) */
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const root = path.resolve(process.argv[2] || '.');
const inv = JSON.parse(fs.readFileSync(path.join(root, 'docs/componentes.json'), 'utf8'));
const htmlName = process.argv[3] || fs.readdirSync(root).filter(f => /^(index|vigia-analisis-amenazas(_v\d+)?)\.html$/.test(f)).sort().pop();
const html = fs.readFileSync(path.join(root, htmlName), 'utf8');
const sw = fs.readFileSync(path.join(root, 'sw.js'), 'utf8');
let bad = 0; const ok = (c, m) => { console.log((c ? 'OK   ' : 'FALLA ') + m); if(!c) bad++; };
const sri = f => 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(f)).digest('base64');
for(const c of inv.components){
  if(c.local){
    const f = path.join(root, c.local);
    ok(fs.existsSync(f), c.id + ': existe ' + c.local);
    if(fs.existsSync(f)) ok(sri(f) === c.sri, c.id + ': SHA-384 del archivo = inventario');
    ok(html.includes("path: '" + c.local + "', sri: '" + c.sri + "'"), c.id + ': HTML (VIGIA_VENDOR.local) = inventario');
    ok(sw.includes("rel: '" + c.local + "'"), c.id + ': precaché del Service Worker incluye ' + c.local);
    if(c.cdn_fallback) ok(html.includes("url: '" + c.cdn_fallback.url + "', sri: '" + (c.cdn_fallback.sri || c.sri) + "'") || html.includes("url: '" + c.cdn_fallback.url + "'"), c.id + ': URL de respaldo CDN = inventario');
    const label = c.id === 'jspdf' ? 'jsPDF ' + c.version : c.id === 'jszip' ? 'JSZip ' + c.version : 'jsQR ' + c.version;
    ok(html.includes("label: '" + label + "'"), c.id + ': etiqueta de versión en el HTML (' + label + ')');
  }else if(c.cdn_only){
    ok(html.includes(c.cdn_only.url), c.id + ': URL CDN en el HTML (' + c.version + ')');
  }
}
const vdir = path.join(root, 'vendor');
if(fs.existsSync(vdir)){
  const known = new Set(inv.components.filter(c => c.local).map(c => path.basename(c.local)));
  fs.readdirSync(vdir).forEach(f => ok(known.has(f), 'vendor/' + f + (known.has(f) ? ' está en el inventario' : ' NO está en el inventario (¿versión antigua sin borrar?)')));
}
const cv = /const CACHE_VERSION = 'vigia-shell-(v\d+)'/.exec(sw), bv = /const VIGIA_BUILD = '(v\d+)'/.exec(html);
ok(cv && bv && cv[1] === bv[1], 'CACHE_VERSION del SW (' + (cv && cv[1]) + ') = VIGIA_BUILD (' + (bv && bv[1]) + ')');
ok(inv.build === (bv && bv[1]), 'inventario revisado para ' + inv.build);
console.log(bad ? '\n' + bad + ' comprobación(es) fallida(s)' : '\nInventario coherente');
process.exit(bad ? 1 : 0);
