#!/usr/bin/env node
// Vigía v223 — genera hosting/_headers (perfil estándar) y hosting/_headers.strict (connect-src cerrado a los destinos del registro de proveedores)
// a partir del index.html y de EXTERNAL_PROVIDERS. Formato «_headers» (Netlify / Cloudflare Pages); en otros alojamientos se traslada 1:1.
//   node tools/gen-headers.mjs [raiz] [--check]
import fs from 'node:fs'; import path from 'node:path';
const root = path.resolve(process.argv.slice(2).find(a => !a.startsWith('--')) || '.'); const check = process.argv.includes('--check');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const meta = (html.match(/http-equiv="Content-Security-Policy" content="([^"]*)"/) || [])[1]; if(!meta) throw new Error('sin CSP en index.html');
const pc = fs.readFileSync(path.join(root, 'js/privacy/privacy-center.js'), 'utf8');
const hosts = new Set();
for(const m of pc.slice(pc.indexOf('const EXTERNAL_PROVIDERS')).matchAll(/^\s*([a-z_0-9]+): \{ kind:'(\w+)', name:'[^']*', hosts:\[([^\]]*)\]/gm)){
  if(m[2] !== 'query' || m[1] === 'webrtc_stun') continue;          // la STUN va por WebRTC (no por connect-src); los CDN son script-src
  for(const h of m[3].matchAll(/'([^']+)'/g)) hosts.add(h[1]);
}
const std = meta.trim().replace(/;?\s*$/, '') + '; frame-ancestors \'none\'';
const strict = std.replace(/connect-src [^;]*/, "connect-src 'self' data: " + [...hosts].sort().map(h => 'https://' + h).join(' '));
const common = `  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(self), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), hid=(), accelerometer=(), gyroscope=(), magnetometer=(), ambient-light-sensor=(), clipboard-read=(self), display-capture=(), fullscreen=(), midi=(), idle-detection=(), screen-wake-lock=(), xr-spatial-tracking=(), publickey-credentials-get=(), autoplay=(), encrypted-media=(), picture-in-picture=(), sync-xhr=(), interest-cohort=()
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Resource-Policy: same-origin
  Strict-Transport-Security: max-age=31536000
`;
const file = csp => `# Vigía — cabeceras HTTP (generado por tools/gen-headers.mjs; no editar a mano).\n# Solo tienen efecto si el alojamiento las sirve: compruébalo con \`node tools/check-headers.mjs https://TU-DOMINIO/\`.\n/*\n  Content-Security-Policy: ${csp}\n${common}\n/index.html\n  Cache-Control: no-cache\n\n/sw.js\n  Cache-Control: no-cache\n\n/js/*\n  Cache-Control: no-cache\n\n/css/*\n  Cache-Control: no-cache\n`;
const out = { '_headers': file(std), '_headers.strict': file(strict).replace('# Vigía — cabeceras HTTP', '# Vigía — PERFIL ESTRICTO: connect-src solo a los destinos del registro de proveedores. La consulta RDAP seguiría redirecciones a servidores de registro que no se pueden enumerar, así que en este perfil queda NO DISPONIBLE (la app lo indica); el resto funciona igual.\n# Vigía — cabeceras HTTP') };
fs.mkdirSync(path.join(root, 'hosting'), { recursive: true });
let bad = 0;
for(const [n, c] of Object.entries(out)){
  const p = path.join(root, 'hosting', n);
  if(check){ if(!fs.existsSync(p) || fs.readFileSync(p, 'utf8') !== c){ console.error('desfasado: hosting/' + n); bad++; } }
  else fs.writeFileSync(p, c);
}
if(bad) process.exit(1);
console.log(check ? 'OK: hosting/ coincide con index.html' : 'hosting/_headers y hosting/_headers.strict escritos (' + hosts.size + ' hosts en connect-src estricto)');
