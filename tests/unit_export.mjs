// Pruebas UNITARIAS del primer módulo ES nativo (js/modules/export.js), en Node puro, sin DOM ni navegador.
// Uso: node tests/unit_export.mjs <raiz>
import path from 'node:path'; import { pathToFileURL } from 'node:url'; import assert from 'node:assert/strict';
const root = path.resolve(process.argv[2] || '.');
let fail = 0; const t = (n, f) => { try{ f(); console.log('PASS ' + n); }catch(e){ console.log('FAIL ' + n + '  → ' + e.message.split('\n')[0]); fail++; } };
const m = await import(pathToFileURL(path.join(root, 'js/modules/export.js')).href);
t('se publica globalThis.VigiaExport congelado y se registra la parte', () => { assert.equal(globalThis.VigiaExport, m.VigiaExport); assert.ok(Object.isFrozen(m.VigiaExport)); assert.ok(globalThis.__vigiaParts.some(x => x.startsWith('modules/export@'))); });
t('esquemas fijos vigia.report/1 y vigia.batch/1', () => { assert.equal(m.VigiaExport.schema, 'vigia.report/1'); assert.equal(m.VigiaExport.batchSchema, 'vigia.batch/1'); });
t('validadores de IP y dominio', () => { assert.ok(m.vigiaIsIPv4('8.8.8.8')); assert.ok(!m.vigiaIsIPv4('999.1.1.1')); assert.ok(m.vigiaIsIPv6('2001:db8::1')); assert.ok(m.vigiaIsDomain('a.b.com')); assert.ok(!m.vigiaIsDomain('localhost')); });
t('IP privada/reservada no se trata como pública', () => { for(const ip of ['10.0.0.1', '192.168.1.1', '127.0.0.1']) assert.ok(m.vigiaIsPrivateIp(ip), ip); assert.ok(!m.vigiaIsPrivateIp('8.8.8.8')); });
t('defang de URL/IP', () => { assert.equal(m.vigiaDefang('url', 'https://evil.example.tk/x'), 'hxxps://evil[.]example[.]tk/x'); assert.equal(m.vigiaDefang('ip', '1.2.3.4'), '1[.]2[.]3[.]4'); });
t('jsonSafe oculta claves secretas a cualquier profundidad', () => { const o = m.vigiaJsonSafe({ password: 'x', ok: 'y', nested: { apiKey: 'k', a: [1, 2] } }); assert.equal(o.password, '[oculto]'); assert.equal(o.nested.apiKey, '[oculto]'); assert.equal(o.ok, 'y'); assert.deepEqual(o.nested.a, [1, 2]); });
t('jsonSafe acota la profundidad (sin recursión infinita)', () => { const c = {}; c.self = c; assert.doesNotThrow(() => JSON.stringify(m.vigiaJsonSafe(c))); });
const rep = { kind: 'url', subject: 'https://evil.example.tk/x?token=abc', findings: [{ id: 'url.x', sev: 'high', title: 't', desc: 'd', evidence: { host: 'evil.example.tk', ip: '8.8.8.8', sha256: 'a'.repeat(64), urls: ['https://evil.example.tk/x'] } }] };
t('IOC: host, ip pública, sha256 y url, con versión defanged y procedencia', () => { const i = m.vigiaExtractIocs(rep, {}); assert.deepEqual(i.map(x => x.type), ['host', 'ip', 'sha256', 'url']); assert.equal(i[0].defanged, 'evil[.]example[.]tk'); assert.equal(i[1].scope, 'public'); assert.equal(i[0].sources[0].finding, 'url.x'); });
t('informe JSON: forma estable de las claves y esquema', () => { const j = m.vigiaBuildReportJson(rep, {}); assert.deepEqual(Object.keys(j), ['schema', 'generator', 'exported_at', 'anonymized', 'report', 'assessment', 'findings', 'iocs', 'limitations']); assert.equal(j.anonymized, false); assert.equal(j.findings[0].id, 'url.x'); assert.ok(j.limitations.length > 0); });
t('informe JSON sin la app cargada: no lanza (degradación limpia, assessment nulo)', () => { const j = m.vigiaBuildReportJson({ kind: 'sms', findings: [] }, {}); assert.equal(j.assessment, null); });
t('lote JSON: esquema de lote y un informe por entrada', () => { const j = m.vigiaBuildBatchJson([rep, rep], {}); assert.equal(j.schema, 'vigia.batch/1'); assert.equal(j.reports.length, 2); assert.equal(j.reports[0].schema, 'vigia.report/1'); });
t('entrada vacía/nula no lanza', () => { assert.doesNotThrow(() => m.vigiaBuildReportJson(null, {})); assert.doesNotThrow(() => m.vigiaExtractIocs({}, {})); });
console.log(fail ? `${fail} FALLOS` : 'TODO OK'); process.exit(fail ? 1 : 0);
