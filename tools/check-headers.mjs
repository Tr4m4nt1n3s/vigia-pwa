#!/usr/bin/env node
// Vigía v223 — comprueba las cabeceras REALES que sirve un alojamiento (no las que se supone que sirve).
//   node tools/check-headers.mjs https://tu-dominio/ruta/   (exige HTTPS salvo localhost/127.0.0.1)
// Sale con código 1 si falta alguna cabecera requerida o la CSP/COOP/etc. no cumple.
const base = process.argv[2]; if(!base){ console.error('uso: check-headers.mjs <URL base>'); process.exit(2); }
const u = new URL(base); const local = /^(localhost|127\.0\.0\.1)$/.test(u.hostname);
const probes = ['', 'sw.js', 'js/core/platform.js', 'css/vigia.css'];
let bad = 0; const fail = m => { console.log('FAIL ' + m); bad++; }; const ok = m => console.log('PASS ' + m);
for(const rel of probes){
  const r = await fetch(new URL(rel, base), { redirect: 'manual' }); const h = n => r.headers.get(n) || '';
  const tag = '/' + rel;
  if(r.status !== 200){ fail(`${tag}: estado ${r.status}`); continue; }
  const csp = h('content-security-policy');
  if(rel === '' ){
    /frame-ancestors 'none'/.test(csp) ? ok(`${tag}: CSP con frame-ancestors 'none'`) : fail(`${tag}: CSP sin frame-ancestors 'none'`);
    !/script-src[^;]*unsafe-inline/.test(csp) && /script-src/.test(csp) ? ok(`${tag}: CSP sin 'unsafe-inline' en scripts`) : fail(`${tag}: CSP ausente o con 'unsafe-inline' en scripts`);
    /object-src 'none'/.test(csp) && /base-uri 'none'/.test(csp) ? ok(`${tag}: object-src/base-uri cerrados`) : fail(`${tag}: falta object-src/base-uri 'none'`);
    /^same-origin$/.test(h('cross-origin-opener-policy')) ? ok(`${tag}: COOP same-origin`) : fail(`${tag}: COOP ≠ same-origin («${h('cross-origin-opener-policy')}»)`);
    /^no-referrer$/.test(h('referrer-policy')) ? ok(`${tag}: Referrer-Policy no-referrer`) : fail(`${tag}: Referrer-Policy («${h('referrer-policy')}»)`);
    /camera=\(self\)/.test(h('permissions-policy')) && /microphone=\(\)/.test(h('permissions-policy')) && /geolocation=\(\)/.test(h('permissions-policy')) ? ok(`${tag}: Permissions-Policy (cámara solo propia; micrófono y ubicación cerrados)`) : fail(`${tag}: Permissions-Policy («${h('permissions-policy')}»)`);
    if(local) console.log('INFO HSTS no se exige en localhost'); else (/max-age=(\d+)/.exec(h('strict-transport-security')) || [])[1] >= 31536000 ? ok(`${tag}: HSTS ≥ 1 año`) : fail(`${tag}: HSTS ausente o < 1 año («${h('strict-transport-security')}»)`);
  }
  h('x-content-type-options').toLowerCase() === 'nosniff' ? ok(`${tag}: nosniff`) : fail(`${tag}: falta X-Content-Type-Options: nosniff`);
  if(rel === 'sw.js' || rel === ''){ /no-cache|no-store|max-age=0/.test(h('cache-control')) ? ok(`${tag}: revalidable (${h('cache-control')})`) : fail(`${tag}: Cache-Control debe permitir revalidar («${h('cache-control')}»)`); }
  if(rel.endsWith('.js')) /javascript/.test(h('content-type')) ? ok(`${tag}: Content-Type JavaScript`) : fail(`${tag}: Content-Type «${h('content-type')}»`);
}
if(!local && u.protocol !== 'https:') fail('la URL no es HTTPS');
console.log(bad ? `${bad} FALLOS` : 'TODO OK'); process.exit(bad ? 1 : 0);
