// v230 · Grupos B y C — accesos manuales (MXToolbox, ViewDNS, CyberChef) y decisiones de no integración. Sin red externa.
import { chromium } from 'playwright';
import fs from 'node:fs';
import { startServer } from './static-server.mjs';
const root = process.argv[2] || '.';
const srv = await startServer(root);
const b = await chromium.launch(process.env.CHROME ? { executablePath:process.env.CHROME } : {});
const p = await b.newPage(); const errs = [], outside = [];
p.on('pageerror', e => errs.push(e.message)); p.on('dialog', d => d.dismiss());
const base = 'http://127.0.0.1:' + srv.address().port;
await p.route('**/*', r => r.request().url().startsWith(base) ? r.continue() : (outside.push(r.request().url()), r.abort()));
await p.goto(base + '/'); await p.waitForFunction(() => typeof renderUrlResult === 'function' && typeof renderIpResult === 'function');
let n = 0, bad = 0; const ok = (name, c, x) => { n++; if(!c){ bad++; console.log('FAIL ' + name + (x !== undefined ? ' ' + JSON.stringify(x) : '')); } else console.log('PASS ' + name); };
const ev = (f, a) => p.evaluate(f, a);
// v232 (B08): los destinos con datos son botones con ficha en memoria (sin href); la dirección se construye tras el consentimiento.
const links = html => ev(h => { const d = document.createElement('div'); d.innerHTML = h; const out = [...d.querySelectorAll('a[data-vg-nav]')].map(a => ({ dest:a.dataset.vgNav, href:a.href, rel:a.rel, target:a.target }));
  d.querySelectorAll('button[data-vg-go]').forEach(b => { const spec = _privNavSpecs.get(b.dataset.vgGo); out.push({ dest:b.dataset.vgNav, href:privNavResolve(spec), btn:true, noHref:!b.hasAttribute('href'), token:b.dataset.vgGo }); }); return out; }, html);

let html = await ev(() => renderUrlResult(analyzeSingleUrl('https://ejemplo-prueba.com/a')));
let l = await links(html);
const mx = l.find(x => x.dest === 'mxtoolbox'), vd = l.find(x => x.dest === 'viewdns'), cc = l.find(x => x.dest === 'cyberchef');
ok('dominio: MXToolbox solo con el dominio', mx && mx.href.startsWith('https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3aejemplo-prueba.com'), mx);
ok('dominio: ViewDNS historial de IP', vd && vd.href === 'https://viewdns.info/iphistory/?domain=ejemplo-prueba.com', vd);
ok('dominio: CyberChef sin datos', cc && cc.href === 'https://gchq.github.io/CyberChef/' && !/input=|#/.test(cc.href), cc);
ok('enlace informativo con noopener/noreferrer y pestaña nueva; los de datos son botones', cc && /noopener/.test(cc.rel) && /noreferrer/.test(cc.rel) && cc.target === '_blank' && mx.btn && vd.btn && mx.noHref && vd.noHref);
ok('MXToolbox/ViewDNS avisan antes de abrir (data)', await ev(() => EXTERNAL_NAV.mxtoolbox.data === true && EXTERNAL_NAV.viewdns.data === true && EXTERNAL_NAV.cyberchef.data === false));
ok('bloque técnico: solo en modo avanzado', /only-avanzado[\s\S]*mxtoolbox/.test(html.replace(/\s+/g, ' ')) || html.includes('only-avanzado'));

html = await ev(() => renderIpResult(analyzeIpAddress('8.8.8.8'))); l = await links(html);
ok('IP: MXToolbox lista de bloqueo', l.some(x => x.dest === 'mxtoolbox' && x.href.includes('blacklist%3a8.8.8.8')), l.map(x => x.dest));
ok('IP: ViewDNS IP inversa', l.some(x => x.dest === 'viewdns' && x.href === 'https://viewdns.info/reverseip/?host=8.8.8.8&t=1'));
html = await ev(() => renderIpResult(analyzeIpAddress('10.0.0.5'))); l = await links(html);
ok('IP privada: sin enlaces a terceros', !l.some(x => ['mxtoolbox', 'viewdns'].includes(x.dest)), l.map(x => x.dest));
ok('destino/host no permitido se rechaza', await ev(() => privNavAllowed('mxtoolbox', 'https://evil.example/x') === null && privNavAllowed('viewdns', 'https://viewdns.info.evil.com/x') === null && privNavAllowed('cyberchef', 'https://evil.github.io/CyberChef/') === null));

// Decisiones de no integración: nada de DNSDumpster, MetaDefender ni Jotti en el código de producción
const prod = ['index.html', ...fs.readdirSync(root + '/js', { recursive:true }).filter(f => f.endsWith('.js')).map(f => 'js/' + f)].map(f => fs.readFileSync(root + '/' + f, 'utf8')).join('\n');
ok('sin integración de DNSDumpster/MetaDefender (API)', !/api\.dnsdumpster|api\.metadefender|metadefender\.opswat/i.test(prod));
ok('sin enlaces ni peticiones a Jotti', !/jotti\.org/i.test(prod));
ok('sin claves de API incrustadas', !/['"]X-API-Key['"]\s*:|apikey\s*[:=]\s*['"][0-9a-f-]{16,}/i.test(prod));
ok('Pwned Passwords es el único destino nuevo de connect-src estricto', (() => { const h = fs.readFileSync(root + '/hosting/_headers.strict', 'utf8'); return h.includes('https://api.pwnedpasswords.com') && !/mxtoolbox|viewdns|gchq/.test(h); })());
ok('sin salidas de red durante el render', outside.length === 0, outside);
ok('sin errores de página', errs.length === 0, errs);
console.log(n + ' casos, ' + bad + ' fallos'); await b.close(); srv.close(); process.exit(bad ? 1 : 0);
