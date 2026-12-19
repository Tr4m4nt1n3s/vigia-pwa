// v231 · B01-B04 — regresiones con archivos SINTÉTICOS e inocuos (nada se ejecuta ni se abre; sin red externa).
//   B01 motor URL (palabras bancarias en dominios oficiales) · B02 puntuación (url.excessive_length / evidenceGroup)
//   B03 descompresión por operación (APK, IPA, OOXML) · B04 formatos: APK, IPA, PDF, Office, ZIP, imágenes, QR, dañados, cancelación, concurrencia.
import { chromium } from 'playwright';
import { startServer } from './static-server.mjs';
import path from 'node:path';
const QR_PNG_B64 = 'iVBORw0KGgoAAAANSUhEUgAAAN4AAADeAQAAAAB6HIMaAAABpklEQVR4nO2YQaobQQxEX1sNWco3yFF6IAczuZl8lBzgQ/fS0ENl0fb3Ijg/u1HAYlauzaOQuiQX8bL202sN3uJbPFYspZSyVWBsjI1RSin1QKDXJckk9TZdJklSb+vHmY72BDBKhW+/yu183c8ApWyHAn0t3r4H41LHVpMA/V0cF2DCzAL0Z1UAF4PqP/EoUD/QEtLRIq00a9Y/P4CUU1aBhbvXBsDV/JHG6WiRZL2pI0kKk0yh3lJ6++gEFzQ88JiwsHPSTtqE6ZICgAZ5vZ0e02UdrSlT4FJi2ruZIMXq4ZTenoAKUjBK9aj3J/h6JNDrkoQL0OqBx56T0lvW0mWSFHjY/SnL27emUAfXY9bS9u2aMk0P6+1pb8+ZvCsdGmCKCdPvPqelVV+QzXpTbzyOiJy0uJarcH8W8EhLu8o6E6w3kzInL7BcNcVci27SN+EEmKTO7cx+xvoVj6xZ9rx5GRuAx17Kfm6HAn0trhunjosUd/J0tM9zvH4wYQ6Kd5vXHwcB/UPySr1N2udiMxPvt8A6c6bLesOVNcvK+9/mt/gfir8Bf8ts7RQjRncAAAAASUVORK5CYII='; // QR de «https://example.test/vigia-qr-sintetico» (documento de prueba, dominio reservado .test)
const srv = await startServer(path.resolve(process.argv[2] || '.'));
const b = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : {}); const p = await b.newPage();
const errs = [], outside = [];
p.on('pageerror', e => errs.push(e.message)); p.on('request', r => { if(!/^(http:\/\/127\.0\.0\.1|data:|blob:)/.test(r.url())) outside.push(r.url()); });
await p.goto('http://127.0.0.1:' + srv.address().port + '/');
await p.waitForFunction(() => typeof analyzeApkFile === 'function' && typeof analyzeIpaFile === 'function' && typeof vigiaZipContext === 'function' && typeof analyzeDocumentFile === 'function');
const results = await p.evaluate(async (QR) => {
  const out = []; const chk = (n, c, x) => out.push({ n, c: !!c, x });
  await ensureJSZip();
  const sync = (f) => { try{ return { v: f() }; }catch(e){ return { err: String(e && e.message || e) }; } };
  const att = async (f) => { try{ return { v: await f() }; }catch(e){ return { err: String(e && e.message || e) }; } };
  const nonOk = r => (r.findings || []).filter(f => f.sev !== 'ok' && f.role !== 'limitation').map(f => f.id);
  const hasId = (r, id) => (r.findings || []).some(f => f.id === id);
  const limitation = r => (r.findings || []).find(f => f.id === 'file.zip_budget_exceeded');
  const noise = n => { const a = new Uint8Array(n); for(let i = 0; i < n; i++) a[i] = (i * 7919 + 13) % 251; return a; };   // incompresible, inocuo
  const mk = async (files, name, opt) => { const z = new JSZip(); for(const [k, v] of Object.entries(files)) z.file(k, v); return new File([await z.generateAsync(Object.assign({ type: 'uint8array', compression: 'DEFLATE' }, opt))], name); };
  const run = x => { const r = analyzeSingleUrl(x); return { f: r.findings, ids: r.findings.filter(f => f.sev !== 'ok').map(f => f.id), a: assessFindings(r.findings, 'url') }; };

  // ---------- B01 · palabras bancarias ----------
  for(const u of ['https://www.bbva.es/personas/login/verificar-cuenta', 'https://www.bancosantander.es/particulares/tarjetas', 'https://www.caixabank.es/particular/banca-online/acceso-cliente/verificar-tarjeta.html'])
    { const r = run(u); chk('B01 oficial: sin penalizar palabras bancarias · ' + u, !r.ids.length && r.a.headline === 0, r.ids); }
  for(const u of ['https://banco-seguro.com/cuenta', 'https://bbva-verificar-cuenta.com/login/banca-online', 'https://paypal-pago.s3.amazonaws.com/cuenta', 'https://www.bbva.es.verificar-cuenta.xyz/login'])
    chk('B01 ajeno: la señal se conserva · ' + u, run(u).ids.includes('url.banking_keywords'), run(u).ids);
  chk('B01 oficial pero con http: se conserva (hay otra señal)', run('http://www.bbva.es/personas/cuenta').ids.includes('url.banking_keywords'));
  chk('B01 oficial con muchos parámetros: se conserva (hay otra señal)', run('https://www.bbva.es/cuenta?a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8').ids.includes('url.banking_keywords'));
  chk('B01 infraestructura compartida no cuenta como oficial', run('https://bbva.s3.amazonaws.com/cuenta').ids.includes('url.banking_keywords'));

  // ---------- B02 · puntuaciones ----------
  const longU = 'https://example.com/' + 'a'.repeat(9000), midU = 'https://example.com/' + 'a'.repeat(200);
  const L = run(longU), M = run(midU);
  chk('B02 URL truncada: un solo url.excessive_length', L.f.filter(f => f.id === 'url.excessive_length').length === 1, L.ids);
  chk('B02 URL truncada: se conserva la limitación de cobertura', L.f.some(f => f.id === 'url.too_long_truncated' && f.role === 'limitation'));
  chk('B02 la URL truncada puntúa igual que una larga sin truncar', L.a.headline === M.a.headline, [L.a.headline, M.a.headline]);
  chk('B02 sin ids duplicados entre URLs de muestra', ['https://paypal.com.evil.tk/login?redirect=https://evil.com/x&a=1&b=2&c=3&d=4&e=5&f=6&g=7', 'http://192.168.1.5/login', 'https://xn--pypal-4ve.com/signin', longU].every(u => { const i = run(u).ids; return i.length === new Set(i).size; }));
  const ev = run('https://paypal.com.evil.tk/login');
  chk('B02 evidencias independientes NO se ocultan (marca + TLD falso + TLD de riesgo + credenciales)', ['url.brand_in_foreign_domain', 'url.fake_tld_embedded', 'url.risky_tld', 'url.credential_keywords_with_brand'].every(i => ev.ids.includes(i)), ev.ids);
  chk('B02 versión de reglas actualizada', RISK_RULES_VERSION === '2026.12.19-v231', RISK_RULES_VERSION);

  // ---------- B03 · contextos por operación ----------
  const f1 = await mk({ a: noise(3000), b: noise(3000) }, 'c.zip');
  const loadBound = async (file, ctx, depth) => vigiaBoundZip(await JSZip.loadAsync(new Uint8Array(await file.arrayBuffer())), ctx, depth);
  { // aislamiento: dos contextos leyendo A LA VEZ
    const cA = vigiaZipContext({ entry: 1000 }), cB = vigiaZipContext();
    const [zA, zB] = [await loadBound(f1, cA), await loadBound(f1, cB)];
    const rs = await Promise.allSettled([zA.file('a').async('uint8array'), zB.file('a').async('uint8array'), zA.file('b').async('uint8array'), zB.file('b').async('uint8array')]);
    chk('B03 concurrencia: el contexto A (límite bajo) falla en sus 2 lecturas', rs[0].status === 'rejected' && rs[2].status === 'rejected' && cA.limits.length === 2, cA.limits);
    chk('B03 concurrencia: el contexto B no hereda nada de A', rs[1].status === 'fulfilled' && rs[3].status === 'fulfilled' && cB.limits.length === 0 && cB.total === 6000, [cB.limits, cB.total]);
  }
  { // acumulado de bytes reales a través de varios ZIP de la MISMA operación
    const c = vigiaZipContext({ total: 4000 }); const z1 = await loadBound(f1, c), z2 = await loadBound(f1, c);
    const a = await att(() => z1.file('a').async('uint8array')); const bb = await att(() => z2.file('a').async('uint8array'));
    chk('B03 límite acumulativo entre ZIP de una operación', a.v && a.v.length === 3000 && bb.err && /total acumulado/.test(bb.err) && c.zips === 2, [a.err, bb.err]);
  }
  { // bytes REALES: el tamaño declarado miente (tamaño declarado = 10)
    const zeros = await mk({ 'bomba.bin': new Uint8Array(200000) }, 'z.zip'); const u8 = new Uint8Array(await zeros.arrayBuffer()); const dv = new DataView(u8.buffer);
    for(let i = 0; i < u8.length - 30; i++){ const s = dv.getUint32(i, true); if(s === 0x04034b50) dv.setUint32(i + 22, 10, true); if(s === 0x02014b50) dv.setUint32(i + 24, 10, true); }
    const c = vigiaZipContext({ entry: 5000 }); const z = vigiaBoundZip(await JSZip.loadAsync(u8), c);
    const declared = z.file('bomba.bin')._data.uncompressedSize;
    const r = await att(() => z.file('bomba.bin').async('uint8array'));
    chk('B03 bytes reales: se corta aunque el ZIP declare 10 bytes', declared === 10 && r.err && /entrada demasiado grande/.test(r.err) && c.total < 100000, [declared, r.err, c.total]);
  }
  { const c = vigiaZipContext({ ms: -1 }); const z = await loadBound(f1, c); const r = await att(() => z.file('a').async('uint8array')); chk('B03 tiempo acumulado', r.err && /tiempo superado/.test(r.err) && c.limits.length === 1, r.err); }
  { const c = vigiaZipContext(); const r = sync(() => vigiaBoundZip(new JSZip(), c, 4)); chk('B03 profundidad de anidamiento', r.err && /profundidad/.test(r.err), r.err); }
  { const c = vigiaZipContext({ entries: 2 }); const z = await mk({ a: 'x', b: 'y', c: 'z' }, 'e.zip'); const r = await att(() => loadBound(z, c)); chk('B03 demasiadas entradas', r.err && /demasiadas entradas/.test(r.err), r.err); }
  { const deep = Array.from({ length: 70 }, (_, i) => 'd' + i).join('/') + '/f.txt'; const c = vigiaZipContext(); const z = await loadBound(await mk({ [deep]: 'x', 'ok.txt': 'y' }, 'p.zip'), c);
    const r = await att(() => z.file(deep).async('string')); const ok = await att(() => z.file('ok.txt').async('string'));
    chk('B03 ruta demasiado profunda: se omite y el resto se lee', r.err && /ruta demasiado profunda/.test(r.err) && ok.v === 'y', [r.err, ok.v]); }
  { // cancelación a mitad de la operación
    const c = vigiaZipContext(); const z = await loadBound(f1, c); const a = await att(() => z.file('a').async('uint8array')); c.cancel(); const bb = await att(() => z.file('b').async('uint8array'));
    chk('B03 cancelación: lo leído se conserva y lo siguiente se corta', a.v && a.v.length === 3000 && bb.err && /cancelado/.test(bb.err), [a.err, bb.err]);
    const ac = new AbortController(); const c2 = vigiaZipContext({ signal: ac.signal }); ac.abort(); chk('B03 AbortSignal cancela el contexto', c2.cancelled === true);
  }
  chk('B03 ya no existe el estado global de límites', typeof vigiaZipLimits === 'undefined' && typeof vigiaWithZipLimits === 'undefined');

  // ---------- B04 · APK ----------
  const manifest = noise(200), dex = noise(6000);
  const apk = await mk({ 'AndroidManifest.xml': manifest, 'classes.dex': dex }, 'sintetico.apk');
  const apkOk = await att(() => analyzeApkFile(apk));
  chk('B04 APK sintético: se analiza y no hay limitación', apkOk.v && !limitation(apkOk.v) && hasId(apkOk.v, 'apk.unsigned_no_scheme'), apkOk.err || nonOk(apkOk.v));
  const apkP = await att(() => analyzeApkFile(apk, { zipLimits: { total: 1000 } }));
  const lim = apkP.v && limitation(apkP.v);
  chk('B04 APK con límite: cobertura PARCIAL (resultado + limitación con motivo)', lim && lim.role === 'limitation' && lim.evidence.state === 'partial' && lim.evidence.reasons.includes('total acumulado superado') && hasId(apkP.v, 'apk.unsigned_no_scheme'), apkP.err || (lim && lim.evidence));
  const apkE = await att(() => analyzeApkFile(apk, { zipLimits: { entry: 1000 } }));
  chk('B04 APK con límite por entrada: parcial', apkE.v && limitation(apkE.v) && limitation(apkE.v).evidence.reasons.includes('entrada demasiado grande'), apkE.err);
  { const ac = new AbortController(); ac.abort(); const r = await att(() => analyzeApkFile(apk, { signal: ac.signal })); chk('B04 APK cancelado: error controlado «cancelado»', r.err && /cancelado/.test(r.err), r.err);
    const again = await att(() => analyzeApkFile(apk)); chk('B04 tras cancelar, el siguiente análisis es normal', again.v && !limitation(again.v), again.err); }
  // CONCURRENCIA real con las funciones públicas: cada resultado solo refleja SUS límites
  { const ipaC = await mk({ 'Payload/App.app/Info.plist': '<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>test.example.app</string><key>CFBundleExecutable</key><string>App</string></dict></plist>', 'Payload/App.app/App': noise(6000) }, 'sintetico.ipa');
    const jobs = []; for(let i = 0; i < 4; i++){ jobs.push(att(() => analyzeApkFile(apk, { zipLimits: { total: 1000 } })), att(() => analyzeApkFile(apk)), att(() => analyzeIpaFile(ipaC, { zipLimits: { total: 400 } })), att(() => analyzeIpaFile(ipaC))); }
    const rs = await Promise.all(jobs);
    const apkLim = rs.filter((_, i) => i % 4 === 0), apkFree = rs.filter((_, i) => i % 4 === 1), ipaLim = rs.filter((_, i) => i % 4 === 2), ipaFree = rs.filter((_, i) => i % 4 === 3);
    chk('B04/B03 concurrencia APK: 4 con límite parciales y 4 sin límite limpias', apkLim.every(r => r.v && limitation(r.v)) && apkFree.every(r => r.v && !limitation(r.v)), [apkLim.map(r => !!(r.v && limitation(r.v))), apkFree.map(r => !!(r.v && limitation(r.v)))]);
    chk('B04/B03 concurrencia IPA: el IPA sin límite no hereda el aviso del otro', ipaFree.every(r => r.v && !limitation(r.v)), ipaFree.map(r => r.err || !!limitation(r.v)));
    chk('B04/B03 concurrencia IPA: con límite no pierde su aviso', ipaLim.every(r => (r.v && limitation(r.v)) || (r.err && /Límite de descompresión/.test(r.err))), ipaLim.map(r => r.err || !!limitation(r.v)));
  }
  // ---------- IPA ----------
  const plist = '<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>test.example.app</string><key>CFBundleExecutable</key><string>App</string></dict></plist>';
  const ipa = await mk({ 'Payload/App.app/Info.plist': plist, 'Payload/App.app/App': noise(4000) }, 'sintetico.ipa');
  const ipaR = await att(() => analyzeIpaFile(ipa)); chk('B04 IPA sintético: se analiza sin limitación', ipaR.v && Array.isArray(ipaR.v.findings) && !limitation(ipaR.v), ipaR.err);
  const ipaP = await att(() => analyzeIpaFile(ipa, { zipLimits: { total: 300 } })); chk('B04 IPA con límite: parcial o error controlado de límite', (ipaP.v && limitation(ipaP.v)) || (ipaP.err && /Límite de descompresión/.test(ipaP.err)), ipaP.err);

  // ---------- Office ----------
  const rels = '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.test/x" TargetMode="External"/></Relationships>';
  const docx = await mk({ '[Content_Types].xml': '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>', 'word/document.xml': '<w:document xmlns:w="x"><w:body/></w:document>', 'word/_rels/document.xml.rels': rels }, 'sintetico.docx');
  const dRes = await att(() => analyzeDocumentFile(docx)); chk('B04 Office sintético: se analiza, enlace externo recogido', dRes.v && !limitation(dRes.v) && JSON.stringify(dRes.v.hyperlinks || []).includes('example.test'), dRes.err || dRes.v.hyperlinks);
  const dBytes = new Uint8Array(await docx.arrayBuffer());
  const dLim = await att(() => analyzeOoxmlZip(docx, dBytes, { zipLimits: { total: 20 } })); chk('B04 Office con límite: error controlado de límite (sin colgarse)', dLim.err && /Límite de descompresión/.test(dLim.err), dLim.err || 'sin error');
  const dBig = await mk({ '[Content_Types].xml': '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>', 'word/document.xml': '<w:document xmlns:w="x"><w:body/></w:document>', 'word/media/relleno.bin': noise(9000) }, 'grande.docx');
  const dBigR = await att(() => analyzeOoxmlZip(dBig, new Uint8Array([]), {})); /* bytes vacíos: formato dañado */ chk('B04 Office dañado (bytes vacíos): error de formato, no cuelgue', !!dBigR.err, dBigR.err);

  // ---------- PDF ----------
  const pdfOk = await att(() => analyzeDocumentFile(new File(['%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF'], 'ok.pdf')));
  chk('B04 PDF sintético sin riesgos', pdfOk.v && !nonOk(pdfOk.v).length, pdfOk.err || nonOk(pdfOk.v));
  const pdfJs = await att(() => analyzeDocumentFile(new File(['%PDF-1.4\n1 0 obj<</Type/Catalog/OpenAction<</S/JavaScript/JS(app.alert(1))>>>>endobj\n%%EOF'], 'js.pdf')));
  chk('B04 PDF con marcadores sintéticos: se detectan JavaScript y OpenAction', pdfJs.v && hasId(pdfJs.v, 'file.pdf_javascript') && hasId(pdfJs.v, 'file.pdf_openaction'), pdfJs.err || nonOk(pdfJs.v));
  const pdfT = await att(() => analyzeDocumentFile(new File(['%PDF-1.4\n1 0 ob'], 't.pdf'))); chk('B04 PDF truncado: resultado con cobertura reducida, sin excepción', pdfT.v && hasId(pdfT.v, 'file.pdf_catalog_not_resolved'), pdfT.err);

  // ---------- ZIP genérico ----------
  const zipSrc = await mk({ 'a.txt': 'hola', 'b/c.txt': 'mundo' }, 'x.zip'); const zipOk = await att(() => analyzeArchiveFile(zipSrc)); chk('B04 ZIP genérico sin riesgos', zipOk.v && !nonOk(zipOk.v).length, zipOk.err || nonOk(zipOk.v));
  const zipT = await att(() => analyzeArchiveFile(new File([new Uint8Array([0x50, 0x4b, 3, 4, 9, 9])], 't.zip'))); chk('B04 ZIP truncado: file.archive_corrupt, sin excepción', zipT.v && hasId(zipT.v, 'file.archive_corrupt'), zipT.err);

  // ---------- Formatos dañados (error CONTROLADO, nunca cuelgue ni estado sucio) ----------
  for(const [n, fn] of [['APK sin directorio central', () => analyzeApkFile(new File([new Uint8Array([0x50, 0x4b, 3, 4, 1, 2, 3, 4, 5, 6])], 'g.apk'))], ['APK vacío', () => analyzeApkFile(new File([], 'e.apk'))], ['IPA vacío', () => analyzeIpaFile(new File([], 'e.ipa'))], ['OOXML truncado', () => analyzeDocumentFile(new File([new Uint8Array([0x50, 0x4b, 3, 4, 20, 0, 0, 0, 8, 0, 1, 2, 3])], 't.docx'))]]){
    const r = await att(fn); chk('B04 dañado · ' + n + ': error o resultado controlado', !!(r.err || (r.v && r.v.findings)), r.err);
  }
  const after = await att(() => analyzeApkFile(apk)); chk('B04 tras los archivos dañados, un análisis normal sigue limpio', after.v && !limitation(after.v), after.err);

  // ---------- Imágenes y QR ----------
  const png = Uint8Array.from(atob(QR), c => c.charCodeAt(0)); const qf = new File([png], 'qr.png', { type: 'image/png' });
  const img = await att(() => analyzeImageFile(qf)); chk('B04 imagen sintética (PNG): sin hallazgos de riesgo', img.v && !img.v.blocked && !nonOk(img.v).length, img.err || nonOk(img.v));
  const qd = await att(() => decodeQrFromFile(qf)); chk('B04 QR: se decodifica el destino sintético', qd.v && qd.v.data === 'https://example.test/vigia-qr-sintetico', qd.err || (qd.v && qd.v.data));
  const qa = await att(() => classifyAndAnalyzeQrContent(qd.v.data)); chk('B04 QR: el contenido se clasifica como enlace y se analiza', qa.v && qa.v.findings && qa.v.findings.length > 0, qa.err);
  const imT = await att(() => analyzeImageFile(new File([png.slice(0, 40)], 't.png', { type: 'image/png' }))); chk('B04 PNG truncado: se señala sin excepción', imT.v && hasId(imT.v, 'file.png_no_iend'), imT.err);
  const huge = png.slice(); const hv = new DataView(huge.buffer); hv.setUint32(16, 40000); hv.setUint32(20, 40000);
  const imH = await att(() => analyzeImageFile(new File([huge], 'h.png', { type: 'image/png' }))); chk('B04 límites de procesamiento: dimensiones declaradas excesivas se bloquean', imH.v && hasId(imH.v, 'image.limit_exceeded'), imH.err);
  const qH = await att(() => decodeQrFromFile(new File([huge], 'h.png', { type: 'image/png' }))); chk('B04 QR de imagen enorme: no se decodifica (límite de seguridad)', qH.err && /límite de seguridad/.test(qH.err), qH.err);
  const qNone = await att(() => classifyAndAnalyzeQrContent('')); chk('B04 QR vacío: sin excepción', !qNone.err || /./.test(qNone.err));
  return out;
}, QR_PNG_B64);
let bad = 0;
for(const r of results){ if(!r.c) bad++; console.log((r.c ? 'PASS ' : 'FAIL ') + r.n + (r.c ? '' : '  → ' + JSON.stringify(r.x))); }
if(errs.length){ bad++; console.log('FAIL errores de página: ' + errs.join(' | ')); }
if(outside.length){ bad++; console.log('FAIL peticiones fuera del servidor local: ' + outside.join(', ')); }
console.log(`${results.length} casos, ${bad} fallos`); await b.close(); srv.close(); process.exit(bad ? 1 : 0);
