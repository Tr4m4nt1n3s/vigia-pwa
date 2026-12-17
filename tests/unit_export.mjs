// Pruebas unitarias del módulo real js/modules/export.js (IOC, defang, ocultación de secretos). Sin navegador ni red.
import path from 'node:path'; import { pathToFileURL } from 'node:url'; import assert from 'node:assert/strict';
const root = path.resolve(process.argv[2] || '.');
const x = await import(pathToFileURL(path.join(root, 'js/modules/export.js')).href);
let fail = 0; const t = (name, fn) => { try{ fn(); console.log('PASS ' + name); }catch(e){ fail++; console.log('FAIL ' + name + ': ' + e.message); } };
t('validadores IPv4/IPv6/dominio', () => { assert.ok(x.vigiaIsIPv4('8.8.8.8')); assert.ok(!x.vigiaIsIPv4('999.1.1.1')); assert.ok(x.vigiaIsIPv6('2606:4700::1111')); assert.ok(x.vigiaIsDomain('example.com')); assert.ok(!x.vigiaIsDomain('hola')); });
t('defang de URL y host', () => { assert.equal(x.vigiaDefang('url', 'https://a.example.com/x.y'), 'hxxps://a[.]example[.]com/x.y'); assert.equal(x.vigiaDefang('host', 'a.b.com'), 'a[.]b[.]com'); });
t('IOC sin duplicados y con procedencia', () => {
  const iocs = x.vigiaExtractIocs({ kind:'url', rawUrl:'https://example.com/a', findings:[{ id:'url.x', evidence:{ host:'EXAMPLE.com.', ip:'10.0.0.1' } }] });
  assert.equal(iocs.filter(i => i.type === 'host').length, 1); assert.equal(iocs.find(i => i.type === 'ip').scope, 'unknown'); /* sin clasificador en Node; el alcance real se prueba en e2e_v227 */
});
t('modo anonimizado omite IP y URL', () => { const l = x.vigiaExtractIocs({ kind:'url', rawUrl:'https://example.com/a', findings:[{ evidence:{ ip:'8.8.8.8' } }] }, { anonymize:true }); assert.deepEqual([...new Set(l.map(i => i.type))], ['host']); });
t('claves con aspecto de credencial se ocultan', () => { assert.deepEqual(x.vigiaJsonSafe({ password:'a', api_key:'b', n:1 }), { password:'[oculto]', api_key:'[oculto]', n:1 }); });
process.exit(fail ? 1 : 0);
