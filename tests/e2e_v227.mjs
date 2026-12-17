// v227 (A05, A09): cobertura, CheckRun, historial, informes y alcance de IP. Sin red externa.
import { chromium } from 'playwright';
import fs from 'node:fs';
import { startServer } from './static-server.mjs';
const srv = await startServer(process.argv[2] || '.');
const b = await chromium.launch(process.env.CHROME ? { executablePath:process.env.CHROME } : {});
const p = await b.newPage({ acceptDownloads:true }); const errs = [], outside = [];
p.on('pageerror', e => errs.push(e.message)); p.on('dialog', d => d.dismiss());
const base = 'http://127.0.0.1:' + srv.address().port;
await p.route('**/*', r => r.request().url().startsWith(base) ? r.continue() : (outside.push(r.request().url()), r.abort()));
await p.goto(base + '/'); await p.waitForFunction(() => typeof noteCheck === 'function' && typeof VigiaExport === 'object' && typeof analyzeSmsText === 'function');
let n = 0, bad = 0; const ok = (name, c, x) => { n++; if(!c){ bad++; console.log('FAIL ' + name + (x !== undefined ? ' ' + JSON.stringify(x) : '')); } else console.log('PASS ' + name); };
const ev = (f, a) => p.evaluate(f, a);

// URL normal: completa y sin solicitar lo opcional
let r = await ev(() => { const a = assessFindings(analyzeSingleUrl('https://example.com/pagina').findings, 'url'); return { s:a.coverage.state, c:a.coverage.checks.map(c => [c.id, c.state]) }; });
ok('URL normal completa', r.s === 'complete' && r.c[0][1] === 'completed', r);
ok('consultas externas no solicitadas', r.c.slice(1).every(c => c[1] === 'not_requested'), r.c);
// Sin constancia de ejecución no hay «completada»
r = await ev(() => assessFindings([{ sev:'ok', id:'zzz.x', title:'x' }], 'url').coverage);
ok('sin CheckRun = no ejecutada y parcial', r.checks[0].state === 'not_run' && r.state === 'partial', r.checks[0]);
// URL truncada
r = await ev(() => { const f = analyzeSingleUrl('https://example.com/' + 'a'.repeat(9000)).findings; const a = assessFindings(f, 'url'); const c = a.coverage.checks[0]; return { s:a.coverage.state, c:[c.state, c.examined, c.total], sig:f.some(x => x.id === 'url.excessive_length' && !isLimitationFinding(x)), score:a.headline }; });
ok('URL >8192: parcial con examinados/total', r.s === 'partial' && r.c[0] === 'partial' && r.c[1] === 8192 && r.c[2] > 9000, r);
ok('alerta de longitud separada de la limitación', r.sig && r.score > 0, r);

// Correo: el 9.º enlace ya se analiza; más de 100 declara omitidos
const mail = links => 'From: a@example.com\nSubject: prueba\n\nHola\n' + links.join('\n') + '\n';
const nine = Array.from({ length:8 }, (_, i) => 'https://example.com/p' + i).concat('https://spoo.me/Correos10');
r = await ev(src => { const f = analyzeEmailSource(src).findings; return { d:f.some(x => x.id === 'url.destination_unknown'), c:assessFindings(f, 'email').coverage.state }; }, mail(nine));
ok('correo: acortador en 9.º lugar detectado y parcial', r.d && r.c === 'partial', r);
r = await ev(src => { const f = analyzeEmailSource(src).findings; const o = f.find(x => x.id === 'email.links_omitted'); const c = assessFindings(f, 'email').coverage.checks.find(c => c.id === 'email.links' || c.state === 'partial'); return { o:o && o.evidence, c }; }, mail(Array.from({ length:105 }, (_, i) => 'https://example.com/p' + i)));
ok('correo: 105 enlaces declara 5 sin analizar', r.o && r.o.analyzed === 100 && r.o.total === 105, r);

// QR vCard y documentos
r = await ev(() => { const f = []; analyzeEmbeddedQrUrls(Array.from({ length:12 }, (_, i) => 'URL:https://example.com/' + i).concat('URL:https://spoo.me/x1').join('\n'), f, 'la tarjeta', 'qr.vcard'); return f.some(x => x.id === 'url.destination_unknown'); });
ok('QR: enlace posterior al 8.º llega a los hallazgos', r);
r = await ev(() => { const f = [{ sev:'ok', id:'file.x', title:'x' }]; noteFileLinks(f, Array.from({ length:13 }, (_, i) => 'https://example.com/' + i).concat('https://spoo.me/x1')); noteModuleRun(f, 'documento'); const a = assessFindings(f, 'documento'); return { d:f.some(x => x.id === 'url.destination_unknown'), c:a.coverage.state }; });
ok('documento: hipervínculo oculto llega al veredicto', r.d && r.c === 'partial', r);

// Firmas
r = await ev(() => ['apk.signature_verification_scope','file.pe_signature_verified','file.macho_code_signature','ipa.macho_code_signature_present'].map(id => { const f = [{ sev:id.startsWith('apk') ? 'low' : 'ok', id, title:id }]; noteModuleRun(f, id.startsWith('file') ? 'ejecutable' : 'app'); const a = assessFindings(f, id.startsWith('file') ? 'documento' : 'app'); return [id, a.coverage.state, a.status, a.headline]; }));
ok('firma no verificada: parcial, no concluyente, sin puntuar', r.every(x => x[1] === 'partial' && x[2] === 'indeterminate' && x[3] === 0), r);
// Fallos
r = await ev(() => ['qr.analysis_failed','file.archive_corrupt','dns.query_unavailable'].map(id => { const m = id.startsWith('dns') ? 'url' : 'documento'; const f = [{ sev:'low', id, title:id }]; noteModuleRun(f, m); return assessFindings(f, m).coverage.checks.filter(c => c.state === 'failed').length; }));
ok('parsers y consultas fallidas = fallida', r.every(x => x === 1), r);

// Consultas opcionales posteriores: quedan registradas en el informe
r = await ev(() => { const f = analyzeSingleUrl('https://example.com/').findings; registerReport('t1', { kind:'url', findings:f });
  recordExternalCheck('t1', 'url.dns', 'completed'); recordExternalCheck('t1', 'url.rdap', 'failed', 'RDAP no respondió');
  const c = assessFindings(f, 'url').coverage; return { ext:c.external, st:c.state, s:Object.fromEntries(c.checks.map(x => [x.id, x.state])) }; });
ok('consulta posterior completada/fallida registrada', r.s['url.dns'] === 'completed' && r.s['url.rdap'] === 'failed' && r.s['url.reputation'] === 'not_requested' && r.ext === 'partial' && r.st === 'partial', r);

// IP: mismo alcance en análisis e IOC
const ips = ['100.64.0.1','192.0.2.1','2001:db8::1','224.0.0.1','::ffff:192.168.1.1','8.8.8.8','10.0.0.1'];
r = await ev(list => list.map(ip => [ip, classifyAddressScope(ip).scope, VigiaExport.extractIocs({ kind:'ip', subject:ip, findings:[] })[0]]), ips);
ok('IOC usa el alcance del analizador', r.every(x => x[2].scope === x[1] && x[2].public === (x[1] === 'public')), r.map(x => [x[0], x[1], x[2].scope]));
ok('CGNAT/documentación/multicast/mapeada no son públicas', r.filter(x => x[2].public).map(x => x[0]).join() === '8.8.8.8');

// SMS y teléfono normales no quedan parciales por defecto
r = await ev(() => { const f = analyzeSmsText('', 'Hola, nos vemos a las 5').findings; noteModuleRun(f, 'sms'); return assessFindings(f, 'sms').coverage; });
ok('SMS normal completo', r.state === 'complete', r);
r = await ev(() => { const f = analyzePhoneNumber('912345678'); noteModuleRun(f, 'telefono'); return assessFindings(f, 'telefono').coverage; });
ok('teléfono español normal completo', r.state === 'complete', r);

// Interfaz real: veredicto, historial, JSON y PDF
await ev(() => { localStorage.clear(); document.getElementById('url-input').value = 'https://example.com/' + 'a'.repeat(9000); document.getElementById('url-analyze-btn').click(); });
const txt = await p.locator('#url-results').textContent();
ok('veredicto declara parte sin comprobar', /no se pudo completar|No es concluyente/.test(txt));
r = await ev(() => JSON.parse(localStorage.getItem('vigia_history'))[0]);
ok('historial guarda cobertura sin contenido', r.coverage === 'partial' && r.limitations >= 1 && !('findings' in r), r);
r = await ev(() => historyVerdict({ score:6, coverage:'partial' }).label);
ok('historial parcial y puntuación baja = No concluyente', r === 'No concluyente', r);
r = await ev(() => { const uid = document.querySelector('#url-results .export-pdf-btn').dataset.uid; return [false, true].map(anonymize => VigiaExport.buildReport(reportStore[uid], { anonymize })); });
ok('JSON v2 con registro y limitaciones (normal y enmascarado)', r.every(j => j.schema === 'vigia.report/2' && j.assessment.coverage.state === 'partial' && j.assessment.coverage.limitation_list.length && j.assessment.coverage.checks[0].examined === 8192), r[0].assessment);
for(const anon of ['0', '1']){
  const sel = anon === '1' ? '#url-results .export-pdf-btn[data-anon="1"]' : '#url-results .export-pdf-btn:not([data-anon])';
  let pdf = '';
  try{ await ev(() => setResultMode('avanzado')); const [d] = await Promise.all([p.waitForEvent('download', { timeout:15000 }), ev(s => document.querySelector(s).click(), sel)]); pdf = fs.readFileSync(await d.path(), 'latin1'); }catch(e){ console.log(e.message.split('\n')[0]); }
  ok('PDF ' + (anon === '1' ? 'enmascarado' : 'completo') + ' incluye cobertura', pdf.startsWith('%PDF') && pdf.includes('Cobertura y comprobaciones') && pdf.includes('No comprobado'), pdf.length);
}
ok('sin errores de página', !errs.length, errs);
ok('sin peticiones externas', !outside.length, outside);
console.log(`${n} casos, ${bad} fallos`); await b.close(); srv.close(); process.exit(bad ? 1 : 0);
