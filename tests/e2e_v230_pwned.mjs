// v230 · Grupo A — Pwned Passwords. Sin red real: api.pwnedpasswords.com se simula con route.fulfill. Cualquier otra salida se aborta y se cuenta.
import { chromium } from 'playwright';
import { startServer } from './static-server.mjs';
const srv = await startServer(process.argv[2] || '.');
const b = await chromium.launch(process.env.CHROME ? { executablePath:process.env.CHROME } : {});
const p = await b.newPage(); const errs = [], outside = [], reqs = [];
p.on('pageerror', e => errs.push(e.message));
const base = 'http://127.0.0.1:' + srv.address().port;
const SUF = '1E4C9B93F3F0682250B6CF8331B7EE68FD8'; // SHA-1("password") = 5BAA6 + SUF
let mode = 'found';
const CORS = { 'access-control-allow-origin':'*', 'access-control-allow-headers':'Add-Padding', 'access-control-allow-methods':'GET' };
await p.route('**/*', async r => {
  const u = r.request().url();
  if(u.startsWith(base)) return r.continue();
  if(u.startsWith('https://api.pwnedpasswords.com/range/')){
    if(r.request().method() === 'OPTIONS') return r.fulfill({ status:204, headers:CORS });
    reqs.push({ url:u, pad:r.request().headers()['add-padding'], ref:r.request().headers()['referer'] || null });
    // v232: un rango real tiene cientos de entradas; los cuerpos de prueba se generan con tamaño realista (sufijos sintéticos, ninguno es el de la contraseña)
    const mk = (n, cnt) => Array.from({ length:n }, (_, i) => i.toString(16).toUpperCase().padStart(35, '0') + ':' + cnt).join('\r\n');
    const pad = mk(150, 0).replace(/^0/gm, 'A');
    if(mode === 'found') return r.fulfill({ status:200, headers:CORS, body:mk(700, 3) + '\r\n' + SUF + ':10434004\r\n' + pad });
    if(mode === 'notfound') return r.fulfill({ status:200, headers:CORS, body:mk(700, 3) + '\r\n' + pad });
    if(mode === 'padonlymatch') return r.fulfill({ status:200, headers:CORS, body:mk(700, 3) + '\r\n' + SUF + ':0' });
    if(mode === 'empty') return r.fulfill({ status:200, headers:CORS, body:'' });
    if(mode === 'malformed') return r.fulfill({ status:200, headers:CORS, body:'<html>captcha</html>' });
    if(mode === '429') return r.fulfill({ status:429, headers:CORS, body:'slow down' });
  }
  outside.push(u); return r.abort();
});
await p.goto(base + '/'); await p.waitForFunction(() => typeof pwnCheckPassword === 'function' && typeof requestExternalConsent === 'function');
let n = 0, bad = 0; const ok = (name, c, x) => { n++; if(!c){ bad++; console.log('FAIL ' + name + (x !== undefined ? ' ' + JSON.stringify(x) : '')); } else console.log('PASS ' + name); };
const ev = (f, a) => p.evaluate(f, a);
const dlg = async act => { await p.waitForSelector('.vg-modal [data-act]', { timeout:5000 }); const t = await p.evaluate(() => document.querySelector('.vg-modal').innerText); const acts = await p.evaluate(() => [...document.querySelectorAll('.vg-modal [data-act]')].map(x => x.dataset.act)); await p.click('.vg-modal [data-act="' + act + '"]'); return { t, acts }; };
const type = pw => ev(v => { document.getElementById('pwn-input').value = v; document.getElementById('pwn-input').dispatchEvent(new Event('input', { bubbles:true })); }, pw);
const click = () => ev(() => document.getElementById('pwn-check-btn').click());
const result = () => ev(() => document.getElementById('pwn-result').innerText);

// Funciones puras
ok('SHA-1 de «password»', await ev(() => pwnSha1Hex('password')) === '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
ok('SHA-1 UTF-8 (ñ)', await ev(() => pwnSha1Hex('contraseña')).then(h => /^[0-9A-F]{40}$/.test(h)));
const big = (n, c) => Array.from({ length:n }, (_, i) => i.toString(16).toUpperCase().padStart(35, '0') + ':' + c).join('\r\n');
let r = await ev(([s, b]) => pwnParseRange(b + '\r\n' + s + ':42\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0', s), [SUF, big(600, 2)]);
ok('parse: coincidencia', r.state === 'found' && r.count === 42, r);
r = await ev(([s, b]) => pwnParseRange(b + '\r\n' + s.toLowerCase() + ':7', s), [SUF, big(600, 2)]);
ok('parse: minúsculas', r.state === 'found' && r.count === 7, r);
ok('parse: relleno con contador 0 no es coincidencia', (await ev(([s, b]) => pwnParseRange(b + '\r\n' + s + ':0', s), [SUF, big(600, 2)])).state === 'not_found');
ok('parse: vacío = inválido', (await ev(s => pwnParseRange('', s), SUF)).state === 'invalid');
ok('parse: línea mal formada invalida todo', (await ev(([s, b]) => pwnParseRange(b + '\r\n' + s + ':5\r\nbasura', s), [SUF, big(600, 2)])).state === 'invalid');
ok('parse: sufijo inválido', (await ev(() => pwnParseRange('A:1', 'zz'))).state === 'invalid');

// Flujo de interfaz
const before = await ev(() => ({ ls:Object.keys(localStorage).length, hist:typeof loadHistory === 'function' ? JSON.stringify(loadHistory()) : '' }));
await type('password'); await p.waitForTimeout(300);
ok('escribir no consulta', reqs.length === 0);
// cancelar
let c = await click(); let d = await dlg('cancel'); await p.waitForTimeout(300);
ok('diálogo sin permiso de 30 min', !d.acts.includes('session') && d.acts.includes('once'), d.acts);
ok('diálogo sin prefijo ni contraseña', !/5BAA6|1E4C9B93/i.test(d.t), d.t.slice(0, 200));
ok('cancelar: ninguna petición', reqs.length === 0 && /No se ha enviado nada/.test(await result()), await result());
ok('v232: cancelar vacía y oculta el campo', await ev(() => document.getElementById('pwn-input').value) === '' && await ev(() => document.getElementById('pwn-input').type) === 'password');
// encontrada
mode = 'found'; await type('password'); await click(); await dlg('once'); await p.waitForFunction(() => /aparece en filtraciones/.test(document.getElementById('pwn-result').innerText), null, { timeout:8000 });
ok('una sola petición con prefijo de 5 y Add-Padding', reqs.length === 1 && reqs[0].url === 'https://api.pwnedpasswords.com/range/5BAA6' && reqs[0].pad === 'true', reqs);
ok('la URL no contiene sufijo ni contraseña', !reqs[0].url.includes(SUF) && new URL(reqs[0].url).pathname === '/range/5BAA6' && !new URL(reqs[0].url).search);
ok('sin Referer', reqs[0].ref === null, reqs[0].ref);
ok('muestra el número de veces', /10\.434\.004/.test(await result()), await result());
ok('campo vaciado tras resultado', await ev(() => document.getElementById('pwn-input').value) === '' && await ev(() => document.getElementById('pwn-input').type) === 'password');
const after = await ev(() => ({ ls:Object.keys(localStorage).length, ss:Object.keys(sessionStorage).length, all:JSON.stringify([localStorage, sessionStorage]), hist:typeof loadHistory === 'function' ? JSON.stringify(loadHistory()) : '', log:JSON.stringify(_privExtLog), html:document.documentElement.outerHTML }));
ok('nada en localStorage/sessionStorage', !/5BAA6|1E4C9B93|"password"|otra-clave/i.test(after.all) && after.ls === before.ls && after.ss === 0, after.all.slice(0, 120));
ok('historial intacto', after.hist === before.hist);
ok('registro de consultas sin prefijo ni contraseña', !/5BAA6|1E4C9B93/i.test(after.log) && /Pwned Passwords/.test(await ev(() => privLogName('pwned_passwords'))) && after.log.includes('pwned_passwords'), after.log);
ok('DOM sin prefijo/sufijo/contraseña', !/5BAA6|1E4C9B93F3F0/i.test(after.html));
ok('el permiso era solo de esa consulta', await ev(() => privGrantState('pwned_passwords')) === null);
// otra comprobación vuelve a preguntar
mode = 'notfound'; await type('otra-clave-distinta'); await click(); d = await dlg('once');
await p.waitForFunction(() => /No aparece/.test(document.getElementById('pwn-result').innerText), null, { timeout:8000 });
ok('segunda comprobación vuelve a preguntar', reqs.length === 2);
ok('«no aparece» no se presenta como seguro', /NO garantiza/.test(await result()) && !/segura\.$/.test((await result()).trim()), await result());
// relleno con el sufijo y contador 0
mode = 'padonlymatch'; await type('password'); await click(); await dlg('once'); await p.waitForFunction(() => /No aparece/.test(document.getElementById('pwn-result').innerText), null, { timeout:8000 });
ok('relleno con contador 0 no cuenta', true);
// fallos = no disponible, nunca «no filtrada»
for(const [m, re] of [['empty', /no disponible/i], ['malformed', /no disponible/i], ['429', /429/]]){
  mode = m; await type('password'); await click(); await dlg('once'); await p.waitForFunction(() => /no disponible/i.test(document.getElementById('pwn-result').innerText), null, { timeout:8000 });
  const t = await result(); ok('fallo «' + m + '» = no disponible', re.test(t) && /NO significa/.test(t) && !/No aparece/.test(t), t);
  ok('v232: fallo «' + m + '» vacía el campo', await ev(() => document.getElementById('pwn-input').value) === '' && await ev(() => document.getElementById('pwn-input').type) === 'password');
}
// modo exclusivamente local
await ev(() => localStorage.setItem('vigia_local_only', '1')); const nreq = reqs.length;
await type('password'); await click(); await p.waitForFunction(() => /No se ha enviado nada/.test(document.getElementById('pwn-result').innerText), null, { timeout:8000 });
ok('modo local: no sale nada', reqs.length === nreq);
await ev(() => localStorage.removeItem('vigia_local_only'));
// borrar
await type('password'); await ev(() => document.getElementById('pwn-clear-btn').click());
ok('Borrar vacía campo y resultado', await ev(() => document.getElementById('pwn-input').value) === '' && (await result()) === '');
// límites
ok('contraseña vacía', (await ev(() => pwnCheckPassword(''))).state === 'empty');
ok('contraseña demasiado larga', (await ev(() => pwnCheckPassword('a'.repeat(1025)))).state === 'too_long');
// proveedor y cabeceras
ok('proveedor registrado con permiso por consulta', await ev(() => EXTERNAL_PROVIDERS.pwned_passwords.perOperation === true && EXTERNAL_PROVIDERS.pwned_passwords.hosts[0] === 'api.pwnedpasswords.com'));
ok('sin salidas a otros destinos', outside.length === 0, outside);
ok('sin errores de página', errs.length === 0, errs);
console.log(n + ' casos, ' + bad + ' fallos'); await b.close(); srv.close(); process.exit(bad ? 1 : 0);
