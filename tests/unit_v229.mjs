// v229: registro de destinos externos (URLVoid, PhishTank, SSL Labs, Security Headers). Sin navegador ni red.
import fs from 'node:fs'; import path from 'node:path'; import vm from 'node:vm'; import assert from 'node:assert/strict';
const root = path.resolve(process.argv[2] || '.');
const src = fs.readFileSync(path.join(root, 'js/privacy/privacy-center.js'), 'utf8');
const url = fs.readFileSync(path.join(root, 'js/analyzers/url.js'), 'utf8');
let fail = 0; const t = (n, f) => { try{ f(); console.log('PASS ' + n); }catch(e){ fail++; console.log('FAIL ' + n + ': ' + e.message); } };
const m = /const EXTERNAL_NAV = Object\.freeze\((\{[\s\S]*?\n\})\);/.exec(src); assert.ok(m, 'EXTERNAL_NAV no encontrado');
const NAV = vm.runInNewContext('(' + m[1] + ')');
t('registro: 4 destinos nuevos con host propio', () => { for(const [k, h] of [['urlvoid','urlvoid.com'],['phishtank','phishtank.com'],['ssllabs','ssllabs.com'],['securityheaders','securityheaders.com']]) assert.equal(JSON.stringify(NAV[k].hosts), JSON.stringify([h])); });
t('solo SSL Labs y Security Headers son escaneo activo', () => { assert.ok(NAV.ssllabs.active && NAV.securityheaders.active); assert.ok(!NAV.urlvoid.active && !NAV.phishtank.active); });
t('PhishTank no envía datos y los demás sí', () => { assert.equal(NAV.phishtank.data, false); for(const k of ['urlvoid','ssllabs','securityheaders']) assert.equal(NAV[k].data, true); });
t('el diálogo muestra el aviso de escaneo activo', () => assert.match(src, /d\.active \? .*Escaneo activo/));
t('PhishTank se enlaza sin dominio (se pega a mano)', () => assert.match(url, /dest:'phishtank'[^\n]*href:'https:\/\/phishtank\.com\/'/));
t('escaneos activos: solo bloque técnico, con hide y sin IP/acortador/interno', () => {
  assert.match(url, /hideResults=on/); assert.match(url, /q='\+encodeURIComponent\(h\)\+'&hide=on/);
  const f = /function vgDomainActiveScanBlock[\s\S]*?\n\}\n/.exec(url)[0];
  assert.match(f, /isShortener/); assert.match(f, /privInternalHostReason/); assert.match(f, /only-avanzado/); assert.ok(!/only-sencillo/.test(f));
});
t('ni fetch ni claves a estos servicios', () => { for(const h of ['urlvoid','phishtank','ssllabs','securityheaders','apivoid']) assert.ok(!new RegExp('fetch[^\\n]*' + h, 'i').test(url + src)); });
process.exit(fail ? 1 : 0);
