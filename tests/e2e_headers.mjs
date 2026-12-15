// Cabeceras de hosting (v223): perfil estándar y estricto aplicados por un servidor real + comprobador de cabeceras + marcos ajenos.
// Uso: node tests/e2e_headers.mjs <dir con index.html y hosting/>
import { chromium } from 'playwright';
import { startServer, headersFromFile } from './static-server.mjs';
import { execFile } from 'node:child_process';
import path from 'node:path'; import fs from 'node:fs';
const dir = path.resolve(process.argv[2]);
const parse = f => headersFromFile(fs.readFileSync(path.join(dir, 'hosting', f), 'utf8'));
const std = await startServer(dir, 8361, parse('_headers')), strict = await startServer(dir, 8362, parse('_headers.strict')), bare = await startServer(dir, 8363, {}), outer = await startServer(dir, 8364, {});
let fail = 0; const chk = (n, ok, extra) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (ok ? '' : '  → ' + JSON.stringify(extra))); if(!ok) fail++; };
// asíncrono: los servidores de prueba viven en ESTE proceso, un spawnSync los bloquearía
const run = u => new Promise(res => execFile(process.execPath, ['tools/check-headers.mjs', u], { encoding: 'utf8' }, (err, stdout) => res({ status: err ? err.code : 0, stdout })));
const rs = await run('http://127.0.0.1:8361/'); chk('check-headers: el perfil estándar cumple todo', rs.status === 0, rs.stdout.split('\n').filter(l => /FAIL/.test(l)));
chk('check-headers: detecta un alojamiento SIN cabeceras (control negativo)', (await run('http://127.0.0.1:8363/')).status === 1, null);
const b = await chromium.launch();
async function open(port){ const ctx = await b.newContext({ serviceWorkers: 'block' }); const p = await ctx.newPage(); const errs = [];
  p.on('pageerror', e => errs.push(String(e).slice(0, 160)));
  await p.addInitScript(() => { try{ localStorage.setItem('vigia_onboarding_seen','1'); }catch(e){} window.__csp = []; document.addEventListener('securitypolicyviolation', e => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI)); });
  await p.goto(`http://127.0.0.1:${port}/index.html#url`); await p.waitForTimeout(700); return { ctx, p, errs }; }
for(const [name, port] of [['estándar', 8361], ['estricto', 8362]]){
  const { ctx, p, errs } = await open(port);
  await p.fill('#url-input', 'https://ejemplo-banco.tk/login'); await p.click('#url-analyze-btn'); await p.waitForTimeout(1200);
  const r = await p.evaluate(() => ({ parts: (self.__vigiaParts || []).length, csp: window.__csp, hasRes: !!document.querySelector('#url-results') && document.querySelector('#url-results').innerText.length > 50 }));
  chk(`perfil ${name}: la app funciona (17 partes, análisis de URL) sin violaciones CSP`, r.parts === 17 && r.hasRes && r.csp.length === 0 && errs.length === 0, { r, errs }); await ctx.close();
}
{ const { ctx, p } = await open(8362);
  const v = await p.evaluate(async () => { const t = u => fetch(u, { mode: 'no-cors' }).then(() => 'ok', e => 'err'); await t('https://rdap.verisign.com/com/v1/domain/example.com'); await t('https://api.ipify.org/?format=json'); await new Promise(r => setTimeout(r, 200)); return window.__csp; });
  chk('perfil estricto: un destino fuera del registro (servidor RDAP de registro) lo bloquea connect-src', v.some(x => /connect-src .*rdap\.verisign\.com/.test(x)), v);
  chk('perfil estricto: un destino del registro (api.ipify.org) NO lo bloquea la CSP', !v.some(x => /ipify/.test(x)), v); await ctx.close(); }
{ const ctx = await b.newContext({ serviceWorkers: 'block' }); const p = await ctx.newPage();
  await p.goto('http://127.0.0.1:8364/index.html'); await p.setContent('<iframe id="f" src="http://127.0.0.1:8361/index.html" width="400" height="300"></iframe><iframe id="g" src="http://127.0.0.1:8363/index.html" width="400" height="300"></iframe>'); await p.waitForTimeout(1500);
  const fr = p.frames().map(f => f.url());
  chk('frame-ancestors \'none\': el alojamiento con cabeceras NO se deja incrustar', !fr.some(u => u === 'http://127.0.0.1:8361/index.html'), fr);
  await ctx.close(); }
await b.close(); [std, strict, bare, outer].forEach(s => s.close());
console.log(fail ? `${fail} FALLOS` : 'TODO OK'); process.exit(fail ? 1 : 0);
