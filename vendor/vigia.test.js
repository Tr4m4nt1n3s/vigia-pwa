/* Pruebas de Vigía v213 — unitarias, Web Worker, componentes locales, E2E de exportación, regresión diferencial y fuzzing.
   Uso:  node tests/vigia.test.js <vigia.html> [<vigia_anterior.html>]
   Requiere Playwright con Chromium (npm i -g playwright). Sirve la carpeta del HTML por http://127.0.0.1 y BLOQUEA toda red externa;
   las peticiones externas intentadas se cuentan y se comprueba que son cero salvo donde la prueba lo declara. */
const http = require('http'), fs = require('fs'), path = require('path');
let chromium;
try { ({ chromium } = require('playwright')); } catch (_) { ({ chromium } = require(require('child_process').execSync('npm root -g').toString().trim() + '/playwright')); }

const target = path.resolve(process.argv[2] || 'vigia-analisis-amenazas_v213.html');
const previous = process.argv[3] ? path.resolve(process.argv[3]) : null;
const root = path.dirname(target);
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.json': 'application/json', '.png': 'image/png', '.woff2': 'font/woff2' };

function serve(dir, hide) {
  return new Promise(res => {
    const srv = http.createServer((q, r) => {
      const p = decodeURIComponent(q.url.split('?')[0]);
      if (hide && hide.test(p)) { r.writeHead(404); return r.end('no'); }
      const f = path.join(dir, p === '/' ? '/index.html' : p);
      if (!f.startsWith(dir) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { r.writeHead(404); return r.end('no'); }
      r.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream' }); r.end(fs.readFileSync(f));
    }).listen(0, '127.0.0.1', () => res(srv));
  });
}
let pass = 0, fail = 0; const failures = [];
function ok(name, cond, extra) { if (cond) { pass++; console.log('PASS', name); } else { fail++; failures.push(name); console.log('FAIL', name, extra !== undefined ? JSON.stringify(extra) : ''); } }

async function open(browser, url, external) {
  const ctx = await browser.newContext({ serviceWorkers: 'block' });
  await ctx.addInitScript(() => { try { localStorage.setItem('vigia_install_dismissed', '1'); localStorage.setItem('vigia_onboarding_seen', '1'); } catch (_) {} });
  const page = await ctx.newPage();
  page.errors = []; page.ext = [];
  page.on('pageerror', e => page.errors.push(String(e.message || e)));
  await page.route(u => !/^(http:\/\/127\.0\.0\.1|data:|blob:)/.test(u.href), r => { page.ext.push(r.request().url()); (external && external(r)) || r.abort(); });
  await page.goto(url, { waitUntil: 'load' });
  await page.evaluate(() => { try { localStorage.setItem('vigia_onboarding_seen', '1'); } catch (_) {} });
  return page;
}

(async () => {
  const srv = await serve(root), base = 'http://127.0.0.1:' + srv.address().port;
  const file = '/' + path.basename(target);
  const browser = await chromium.launch();

  /* ---------- A. Unitarias del bloque v213 ---------- */
  const A = await open(browser, base + file);
  ok('A00 carga sin errores de página', A.errors.length === 0, A.errors);
  ok('A01 VIGIA_BUILD = v213', await A.evaluate(() => VIGIA_BUILD) === 'v213');
  const u = await A.evaluate(() => ({
    d: ['example.com', 'a.b-c.co.uk', 'xn--e1afmkfd.xn--p1ai', 'localhost', 'a..com', '-a.com', 'a.123', 'bad_host.com', 'x'.repeat(64) + '.com'].map(vigiaIsDomain),
    v4: ['1.2.3.4', '256.1.1.1', '01.2.3.4x', '10.0.0.1'].map(vigiaIsIPv4),
    v6: ['::1', '2001:db8::1', 'zz::1', '1.2.3.4'].map(vigiaIsIPv6),
    priv: ['10.1.1.1', '192.168.0.5', '172.16.0.1', '172.32.0.1', '8.8.8.8', '::1', 'fd00::1', '2001:db8::1'].map(vigiaIsPrivateIp),
    df: [vigiaDefang('url', 'https://evil.example.com/a.b'), vigiaDefang('host', 'evil.example.com'), vigiaDefang('ip', '1.2.3.4')]
  }));
  ok('A02 vigiaIsDomain', JSON.stringify(u.d) === JSON.stringify([true, true, true, false, false, false, false, false, false]), u.d);
  ok('A03 vigiaIsIPv4', JSON.stringify(u.v4) === JSON.stringify([true, false, false, true]), u.v4);
  ok('A04 vigiaIsIPv6', JSON.stringify(u.v6) === JSON.stringify([true, true, false, false]), u.v6);
  ok('A05 vigiaIsPrivateIp', JSON.stringify(u.priv) === JSON.stringify([true, true, true, false, false, true, true, false]), u.priv);
  ok('A06 defang', u.df[0] === 'hxxps://evil[.]example[.]com/a.b' && u.df[1] === 'evil[.]example[.]com' && u.df[2] === '1[.]2[.]3[.]4', u.df);

  const j = await A.evaluate(() => {
    const rep = { kind: 'url', ts: Date.UTC(2026, 11, 11), title: 'Informe de URL', subject: 'https://evil.example.com/login?token=SECRETO123', score: 62, // (el subject real ya llega enmascarado; aquí se prueba además la defensa en profundidad)
      rawUrl: 'https://evil.example.com/login?token=SECRETO123&email=a@b.com',
      findings: [
        { sev: 'high', id: 'url.brand_in_foreign_domain', dim: 'authenticity', confidence: 0.9, title: 'Marca en dominio ajeno', desc: 'Contacta con ana@correo.es', evidence: { host: 'Evil.Example.com', password: 'hunter2', link: 'https://x.test/p?token=ABCDEF123456', nested: { sha256: 'a'.repeat(64) } } },
        { sev: 'ok', id: 'file.hash0', evidence: { sha256: 'a'.repeat(64) }, title: 't0', desc: 'd0' },
        { sev: 'low', id: 'ip.range', evidence: { ip: '8.8.8.8' }, title: 't2', desc: 'd2' },
        { sev: 'low', id: 'ip.private', evidence: { ip: '192.168.1.5', host: 'no es dominio' }, title: 't3', desc: 'd3' },
        { sev: 'ok', id: 'file.hash', evidence: { sha256: 'B'.repeat(64), imphash: 'c'.repeat(32) }, title: 't4', desc: 'd4' },
        { sev: 'low', id: 'x.bad', evidence: { sha256: 'zz', imphash: '12', urls: ['javascript:alert(1)', 'http://ok.example.org/a?password=hunter2'] }, title: 't5', desc: 'd5' }
      ] };
    return { full: vigiaBuildReportJson(rep, { anonymize: false }), anon: vigiaBuildReportJson(rep, { anonymize: true }) };
  });
  const fullTxt = JSON.stringify(j.full), anonTxt = JSON.stringify(j.anon);
  ok('A07 esquema y versión', j.full.schema === 'vigia.report/1' && j.full.generator.build === 'v213' && j.full.anonymized === false);
  ok('A08 el JSON completo no contiene rawUrl ni secretos', !/SECRETO123|hunter2|ABCDEF123456/.test(fullTxt) && !fullTxt.includes('rawUrl'), fullTxt.match(/SECRETO123|hunter2|ABCDEF123456/));
  ok('A09 evidencia con clave password → [oculto]', j.full.findings[0].evidence.password === '[oculto]');
  const types = j.full.iocs.map(i => i.type + ':' + i.value);
  ok('A10 IOC válidos extraídos', ['host:evil.example.com', 'ip:8.8.8.8', 'ip:192.168.1.5', 'sha256:' + 'a'.repeat(64), 'sha256:' + 'b'.repeat(64), 'imphash:' + 'c'.repeat(32)].every(x => types.includes(x)), types);
  ok('A11 IOC inválidos descartados (javascript:, hash corto, host no dominio)', !types.some(t => /javascript|zz|no es dominio|:12$/.test(t)), types);
  ok('A12 URL IOC enmascarada y con esquema http(s)', j.full.iocs.filter(i => i.type === 'url').every(i => /^https?:\/\//.test(i.value) && !/hunter2|SECRETO123/.test(i.value)));
  ok('A13 IP privada marcada scope=private', (j.full.iocs.find(i => i.value === '192.168.1.5') || {}).scope === 'private');
  ok('A14 cada IOC conserva su procedencia', j.full.iocs.every(i => Array.isArray(i.sources) && i.sources.length > 0));
  ok('A15 anonimizado: sin evidencia, sin IP ni URL, sin correo/secretos', !/"evidence"/.test(anonTxt) && j.anon.iocs.every(i => ['host', 'sha256', 'imphash'].includes(i.type)) && !/ana@correo\.es|SECRETO123|hunter2/.test(anonTxt), anonTxt.slice(0, 400));
  ok('A16 anonimizado conserva id/sev/dim de los hallazgos', j.anon.findings[0].id === 'url.brand_in_foreign_domain' && j.anon.findings[0].dim === 'authenticity' && j.anon.findings[0].sev === 'high');
  ok('A17 limitaciones declaradas y puntuación no es probabilidad', j.full.limitations.length >= 3 && /no es una probabilidad/.test(j.full.report.score.note));
  ok('A18 assessment presente', j.full.assessment && ['signals', 'no_signals', 'indeterminate'].includes(j.full.assessment.status), j.full.assessment);
  ok('A19 sin llamadas externas en unitarias', A.ext.length === 0, A.ext);

  /* ---------- B. Web Worker (diferencial contra la versión síncrona + fuzz) ---------- */
  const B = await open(browser, base + file);
  const w = await B.evaluate(async () => {
    const rnd = (n, seed) => { let s = seed >>> 0; const b = new Uint8Array(n); for (let i = 0; i < n; i++) { s = (s * 1664525 + 1013904223) >>> 0; const r = s >>> 24; b[i] = (i % 17 === 0) ? 0 : (r % 5 === 0 ? 32 + (r % 90) : r); } return b; };
    const out = { cases: [], mismatches: 0 };
    for (const [size, seed] of [[600 * 1024, 1], [1024 * 1024, 2], [2 * 1024 * 1024 + 3, 3], [900000, 4]]) {
      const b = rnd(size, seed), want = extractStrings(b, 6), got = await extractStringsAsync(b.buffer.slice(0), 6);
      const same = JSON.stringify(want) === JSON.stringify(got);
      if (!same) out.mismatches++;
      out.cases.push({ size, n: want.length, same });
    }
    const big = rnd(700 * 1024, 9), copyBefore = big.slice();
    await extractStringsAsync(big, 5); out.inputIntact = big.length === copyBefore.length && big.every((v, i) => v === copyBefore[i]);
    const view = rnd(800 * 1024, 11).subarray(1000, 700000); // vista con byteOffset: debe copiar solo la vista
    out.viewSame = JSON.stringify(extractStrings(view, 6)) === JSON.stringify(await extractStringsAsync(view, 6));
    out.small = JSON.stringify(extractStrings(new Uint8Array([65, 66, 67, 68, 69, 0, 70]), 4)) === JSON.stringify(await extractStringsAsync(new Uint8Array([65, 66, 67, 68, 69, 0, 70]), 4));
    out.stats1 = VigiaCore.workers.stats();
    const W = window.Worker; window.Worker = undefined; // sin Workers → respaldo síncrono con el mismo resultado
    const b2 = rnd(700 * 1024, 5); out.fallbackSame = JSON.stringify(extractStrings(b2, 6)) === JSON.stringify(await extractStringsAsync(b2, 6));
    out.stats2 = VigiaCore.workers.stats(); window.Worker = W;
    return out;
  });
  ok('B01 resultados idénticos worker↔síncrono (4 tamaños)', w.mismatches === 0, w.cases);
  ok('B02 el worker se usó de verdad', w.stats1.started >= 4 && w.stats1.completed >= 4 && w.stats1.fallback === 0, w.stats1);
  ok('B03 el buffer de entrada no se desconecta ni se modifica', w.inputIntact === true);
  ok('B04 vista con byteOffset equivalente', w.viewSame === true);
  ok('B05 entrada pequeña se resuelve en el hilo principal', w.small === true);
  ok('B06 sin Worker: respaldo síncrono idéntico y contabilizado', w.fallbackSame === true && w.stats2.fallback === w.stats1.fallback + 1, w.stats2);
  ok('B07 sin errores de página en worker', B.errors.length === 0, B.errors);

  /* ---------- C. Componentes autohospedados ---------- */
  const C = await open(browser, base + file);
  const c = await C.evaluate(async () => { const r = {}; for (const id of ['jszip', 'jspdf', 'jsqr']) { r[id] = await vigiaEnsureVendor(id); } r.glob = [!!window.JSZip, !!(window.jspdf && window.jspdf.jsPDF), typeof window.jsQR]; return r; });
  ok('C01 JSZip, jsPDF y jsQR se cargan desde vendor/ (SRI válido)', c.jszip === 'local' && c.jspdf === 'local' && c.jsqr === 'local' && c.glob[0] && c.glob[1] && c.glob[2] === 'function', c);
  ok('C02 cero peticiones externas al usar componentes locales', C.ext.length === 0, C.ext);
  const z = await C.evaluate(async () => { const zip = new JSZip(); zip.file('a.txt', 'hola'); const buf = await zip.generateAsync({ type: 'arraybuffer' }); const back = await JSZip.loadAsync(buf); return await back.file('a.txt').async('string'); });
  ok('C03 JSZip local funcional', z === 'hola');
  const q = await C.evaluate(() => { const d = new Uint8ClampedArray(4 * 4 * 4).fill(255); return window.jsQR(d, 4, 4) === null; });
  ok('C04 jsQR local funcional (imagen vacía → null)', q === true);
  const pdf = await C.evaluate(() => { const { jsPDF } = window.jspdf; const d = new jsPDF(); d.text('x', 10, 10); return d.output('arraybuffer').byteLength > 500; });
  ok('C05 jsPDF local funcional', pdf === true);

  // Copia local ausente → respaldo CDN SOLO tras consentimiento
  const srv2 = await serve(root, /^\/vendor\//), base2 = 'http://127.0.0.1:' + srv2.address().port;
  const D = await open(browser, base2 + file);
  const dres = await D.evaluate(() => { window.__p = vigiaEnsureVendor('jszip').then(v => 'ok:' + v, e => 'err:' + (e && e.message)); return new Promise(r => setTimeout(r, 1200)).then(() => ({ dialog: !!document.querySelector('[role=dialog], dialog, #vg-dialog, .vg-dialog') })); });
  ok('D01 sin copia local: NO se pide nada al CDN antes del consentimiento', D.ext.length === 0, D.ext);
  ok('D02 sin copia local: aparece el diálogo de consentimiento', dres.dialog === true, dres);
  const E = await open(browser, base2 + file, r => r.abort());
  await E.evaluate(() => { try { localStorage.setItem('vigia_local_only', '1'); } catch (_) {} });
  const eres = await E.evaluate(async () => { try { await vigiaEnsureVendor('jszip'); return 'ok'; } catch (e) { return 'err'; } });
  ok('D03 modo exclusivamente local + sin copia local: falla sin tocar la red', eres === 'err' && E.ext.length === 0, { eres, ext: E.ext });

  /* ---------- F. E2E: botón de exportación JSON sobre el formulario real ---------- */
  const F = await open(browser, base + file);
  await F.evaluate(() => activateTab('url'));
  await F.fill('#url-input', 'https://paypa1-secure-login.tk/verify?token=ABCDEF1234567890SECRETO');
  await F.click('#url-analyze-btn', { force: true }).catch(() => {});
  await F.waitForSelector('#url-results .export-json-btn', { timeout: 15000 }).catch(() => {});
  const nBtn = await F.locator('#url-results .export-json-btn').count();
  ok('F01 botones JSON presentes en el informe real (2: anonimizado + completo)', nBtn === 2, nBtn);
  if (nBtn === 2) {
    const [dl] = await Promise.all([F.waitForEvent('download', { timeout: 8000 }), F.locator('#url-results .export-json-btn').nth(1).click({ force: true })]);
    const txt = fs.readFileSync(await dl.path(), 'utf8'), obj = JSON.parse(txt);
    ok('F02 descarga JSON válido con esquema vigia.report/1', obj.schema === 'vigia.report/1' && obj.report.kind === 'url' && obj.findings.length > 0, dl.suggestedFilename());
    ok('F03 el token de la URL no aparece en el JSON', !/ABCDEF1234567890SECRETO/.test(txt));
    ok('F04 IOC del dominio analizado presente', obj.iocs.some(i => i.type === 'host' && i.value === 'paypa1-secure-login.tk'), obj.iocs.slice(0, 3));
    const [dl2] = await Promise.all([F.waitForEvent('download', { timeout: 8000 }), F.locator('#url-results .export-json-btn').nth(0).click({ force: true })]);
    const o2 = JSON.parse(fs.readFileSync(await dl2.path(), 'utf8'));
    ok('F05 JSON anonimizado: sin evidencias y nombre con sufijo', o2.anonymized === true && !JSON.stringify(o2).includes('"evidence"') && /anonimizado\.json$/.test(dl2.suggestedFilename()), dl2.suggestedFilename());
  }
  await F.fill('#url-input', 'https://uno-malo.tk/a\nhttps://dos-malo.tk/b');
  await F.click('#url-analyze-btn', { force: true }).catch(() => {});
  await F.waitForSelector('.export-json-all-btn', { timeout: 15000 }).catch(() => {});
  const nAll = await F.locator('.export-json-all-btn').count();
  ok('F06 botones de lote JSON presentes', nAll === 2, nAll);
  if (nAll === 2) {
    await F.waitForTimeout(1500); // el informe se termina de pintar de forma asíncrona
    const [dl3] = await Promise.all([F.waitForEvent('download', { timeout: 8000 }), F.locator('.export-json-all-btn').nth(1).click({ force: true })]);
    const o3 = JSON.parse(fs.readFileSync(await dl3.path(), 'utf8'));
    ok('F07 lote: esquema vigia.batch/1 con 2 informes e IOC unificados', o3.schema === 'vigia.batch/1' && o3.reports.length === 2 && o3.iocs.some(i => i.value === 'uno-malo.tk') && o3.iocs.some(i => i.value === 'dos-malo.tk'), o3.reports.length);
  }
  ok('F08 sin peticiones externas durante análisis y exportación', F.ext.length === 0, F.ext);
  ok('F09 sin errores de página', F.errors.length === 0, F.errors);

  /* ---------- G. Regresión diferencial contra la versión anterior ---------- */
  if (previous) {
    const prevSrv = await serve(path.dirname(previous)), pbase = 'http://127.0.0.1:' + prevSrv.address().port;
    const P = await open(browser, pbase + '/' + path.basename(previous));
    const N = await open(browser, base + file);
    const urls = ['https://paypa1-secure-login.tk/verify', 'http://bit.ly/3xAmple', 'https://xn--pypal-4ve.com/login', 'https://www.google.com/', 'https://bbva.es.cuenta-segura.top/a?b=1', 'javascript:alert(1)', 'https://192.168.1.1/admin'];
    const sms = [['Correos', 'Su paquete está retenido, pague 1,99€ en http://correos-envio.top/x'], ['BBVA', 'Tu código es 123456, no lo compartas'], ['', 'Hola, ¿quedamos mañana?']];
    const run = pg => pg.evaluate(([urls, sms]) => ({
      ips: ['8.8.8.8', '10.0.0.1', '2001:db8::1'].map(i => { try { const r = analyzeIpAddress(i); return r.findings.map(f => f.id + ':' + f.sev); } catch (e) { return 'ERR'; } }),
      sms: sms.map(([s, t]) => { try { const r = analyzeSmsText(s, t); return (r.findings || []).map(f => f.id + ':' + f.sev); } catch (e) { return 'ERR'; } })
    }), [urls, sms]);
    const a = await run(P), b = await run(N);
    ok('G01 IP y SMS: hallazgos idénticos v anterior ↔ v213', JSON.stringify(a) === JSON.stringify(b), { a, b });
    const ui = async pg => { await pg.evaluate(() => activateTab('url')); const out = []; for (const u of urls.slice(0, 5)) { await pg.fill('#url-input', u); await pg.click('#url-analyze-btn', { force: true }).catch(() => {}); await pg.waitForTimeout(600); out.push(await pg.evaluate(() => [...document.querySelectorAll('#url-results .finding, #url-results [class*=finding]')].map(e => (e.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 90)).sort().join('|'))); } return out; };
    const ua = await ui(P), ub = await ui(N);
    ok('G02 URL (UI real, 5 casos): hallazgos mostrados idénticos', JSON.stringify(ua) === JSON.stringify(ub) && ua.some(x => x.length > 0), { ua: ua.map(x => x.length), ub: ub.map(x => x.length) });
    prevSrv.close();
  }

  /* ---------- H. Fuzzing de las funciones nuevas ---------- */
  const H = await open(browser, base + file);
  const h = await H.evaluate(() => {
    let seed = 7; const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
    const junk = [null, undefined, 0, NaN, '', 'x', '\u0000', '😀'.repeat(50), 'a'.repeat(5000), [], {}, [null], { evidence: 5 }, { evidence: null }, { evidence: { host: {}, ip: [], sha256: 5, urls: 'no' } }, { evidence: { urls: ['http://a.test/' + 'x'.repeat(3000)] } }, { findings: [null, 1, 'a'] }];
    let n = 0, thrown = 0, bad = 0;
    for (let i = 0; i < 3000; i++) {
      const rep = { kind: ['url', 'ip', 'email', 'x', null][Math.floor(rnd() * 5)], subject: junk[Math.floor(rnd() * junk.length)], rawUrl: junk[Math.floor(rnd() * junk.length)], score: junk[Math.floor(rnd() * junk.length)],
        findings: Array.from({ length: Math.floor(rnd() * 4) }, () => { const f = junk[Math.floor(rnd() * junk.length)]; return (f && typeof f === 'object' && !Array.isArray(f)) ? Object.assign({ sev: 'low', title: 't', desc: 'd' }, f) : f; }) };
      for (const anon of [false, true]) { n++; try { const o = vigiaBuildReportJson(rep, { anonymize: anon }); JSON.stringify(o); if (o.schema !== 'vigia.report/1') bad++; } catch (e) { thrown++; } }
    }
    const walk = (v, d) => { if (d > 6) return false; if (v && typeof v === 'object') return Object.values(v).some(x => walk(x, d + 1)); return false; };
    return { n, thrown, bad };
  });
  ok('H01 fuzz 6000 informes malformados: sin excepciones y siempre JSON válido', h.thrown === 0 && h.bad === 0, h);
  const hb = await H.evaluate(async () => { let seed = 3, bad = 0; for (let i = 0; i < 40; i++) { const n = 520 * 1024 + (i * 7919) % 300000; const b = new Uint8Array(n); for (let k = 0; k < n; k++) { seed = (seed * 1103515245 + 12345) & 0x7fffffff; b[k] = seed & 0xff; } const mn = 3 + (i % 6); if (JSON.stringify(extractStrings(b, mn)) !== JSON.stringify(await extractStringsAsync(b, mn))) bad++; } return bad; });
  ok('H02 fuzz 40 buffers aleatorios (≥512 KB): worker ≡ síncrono', hb === 0, hb);

  await browser.close(); srv.close(); srv2.close();
  console.log(`\n${pass} PASS, ${fail} FAIL`);
  if (fail) console.log('Fallos:', failures.join(', '));
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(2); });
