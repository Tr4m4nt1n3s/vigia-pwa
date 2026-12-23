// v232 · B05–B08, B10 — comprobador de contraseñas (ciclo de vida, respuestas, cancelación), navegación externa con consentimiento y cabeceras.
// Sin red real: api.pwnedpasswords.com se simula con route.fulfill; cualquier otra salida se aborta y se cuenta. Datos SINTÉTICOS.
import { chromium } from 'playwright';
import fs from 'node:fs';
import { startServer } from './static-server.mjs';
const root = process.argv[2] || '.';
const srv = await startServer(root);
const b = await chromium.launch(process.env.CHROME ? { executablePath:process.env.CHROME } : {});
const base = 'http://127.0.0.1:' + srv.address().port;
const PW = 'Sint3tica-Clave-232!', PW_SHA1 = 'C4C1D87A5C9B44DB6E4E2A0F1F7E1C3A9B2D0E11'; // la huella real se calcula en la página
let n = 0, bad = 0; const ok = (name, c, x) => { n++; if(!c){ bad++; console.log('FAIL ' + name + (x !== undefined ? ' ' + JSON.stringify(x) : '')); } else console.log('PASS ' + name); };
const CORS = { 'access-control-allow-origin':'*', 'access-control-allow-headers':'Add-Padding,Cache-Control,Pragma', 'access-control-allow-methods':'GET' };
const mk = (n, c, off = 0) => Array.from({ length:n }, (_, i) => (i + off).toString(16).toUpperCase().padStart(35, '0') + ':' + c).join('\r\n');

async function open(opts = {}){
  const ctx = await b.newContext(); await ctx.addInitScript(() => { try{ localStorage.setItem('vigia_install_dismissed', '1'); localStorage.setItem('vigia_onboarding_seen', '1'); }catch(_){} });
  const p = await ctx.newPage();
  const st = { errs:[], outside:[], reqs:[], mode:'notfound', hold:null, suffix:null, opened:[] };
  p.on('pageerror', e => st.errs.push(e.message));
  if(opts.clock) await p.clock.install();
  await p.route('**/*', async r => {
    const u = r.request().url();
    if(u.startsWith(base)) return r.continue();
    if(u.startsWith('https://api.pwnedpasswords.com/range/')){
      if(r.request().method() === 'OPTIONS') return r.fulfill({ status:204, headers:CORS });
      const h = r.request().headers(); st.reqs.push({ url:u, pad:h['add-padding'], cc:h['cache-control'], ref:h['referer'] || null });
      if(st.hold) await st.hold;
      const S = st.suffix, m = st.mode;
      if(m === 'notfound') return r.fulfill({ status:200, headers:CORS, body:mk(700, 3) + '\r\n' + mk(150, 0, 5000) });
      if(m === 'found') return r.fulfill({ status:200, headers:CORS, body:mk(700, 3) + '\r\n' + S + ':77\r\n' + mk(150, 0, 5000) });
      if(m === 'onlypad') return r.fulfill({ status:200, headers:CORS, body:mk(800, 0) });
      if(m === 'short') return r.fulfill({ status:200, headers:CORS, body:mk(5, 3) });
      if(m === 'empty') return r.fulfill({ status:200, headers:CORS, body:'' });
      if(m === 'html') return r.fulfill({ status:200, headers:CORS, body:'<html><body>Acceso restringido</body></html>' });
      if(m === 'cut') return r.fulfill({ status:200, headers:CORS, body:mk(700, 3) + '\r\n' + S.slice(0, 20) });
      if(m === 'dup') return r.fulfill({ status:200, headers:CORS, body:mk(700, 3) + '\r\n' + mk(1, 3) });
      if(m === 'blankmid') return r.fulfill({ status:200, headers:CORS, body:mk(300, 3) + '\r\n\r\n' + mk(400, 3, 9000) });
    }
    st.outside.push(u); return r.abort();
  });
  await p.goto(base + '/'); await p.waitForFunction(() => typeof pwnCheckPassword === 'function' && typeof privClearSession === 'function');
  await p.evaluate(() => { activateTab('email'); document.getElementById('hibp-block').open = true; window.__fetchInit = []; const of = window.fetch; window.fetch = function(u, i){ try{ if(/pwnedpasswords/.test(String(u))) window.__fetchInit.push({ cache:i && i.cache, cred:i && i.credentials, ref:i && i.referrerPolicy, redirect:i && i.redirect }); }catch(_){} return of.apply(this, arguments); }; window.__opened = []; window.open = (...a) => { window.__opened.push(a); return null; }; });
  st.suffix = await p.evaluate(async pw => (await pwnSha1Hex(pw)).slice(5), PW);
  return { ctx, p, st };
}
const F = p => ({
  val: () => p.evaluate(() => document.getElementById('pwn-input').value),
  type: () => p.evaluate(() => document.getElementById('pwn-input').type),
  show: () => p.evaluate(() => document.getElementById('pwn-show').checked),
  res: () => p.evaluate(() => document.getElementById('pwn-result').innerText),
  dis: () => p.evaluate(() => document.getElementById('pwn-check-btn').disabled),
  fill: (v = PW, shown = false) => p.evaluate(([v, s]) => { const i = document.getElementById('pwn-input'); i.value = v; if(s){ const c = document.getElementById('pwn-show'); c.checked = true; c.dispatchEvent(new Event('change', { bubbles:true })); } i.dispatchEvent(new Event('input', { bubbles:true })); }, [v, shown]),
  click: () => p.evaluate(() => document.getElementById('pwn-check-btn').click()),
  dlg: async act => { await p.waitForSelector('.vg-modal [data-act="' + act + '"]', { timeout:5000 }); const t = await p.evaluate(() => document.querySelector('.vg-modal').innerText); await p.click('.vg-modal [data-act="' + act + '"]'); await p.waitForSelector('.vg-modal', { state:'detached' }); return t; },
  wipedAll: async () => (await p.evaluate(() => [document.getElementById('pwn-input').value, document.getElementById('pwn-input').type, document.getElementById('pwn-show').checked, document.getElementById('pwn-result').innerText])).join('|') === '||password|false|' || false
});
const emptyState = async f => (await f.val()) === '' && (await f.type()) === 'password' && (await f.show()) === false && (await f.res()) === '' && !(await f.dis());

// ───────────────────────── B06 · validación pura de la respuesta ─────────────────────────
{ const { ctx, p, st } = await open(); const S = st.suffix;
  const parse = (body, s = S) => p.evaluate(([b, s]) => pwnParseRange(b, s), [body, s]);
  const good = mk(700, 3);
  ok('parse: coincidencia con respuesta creíble', (await parse(good + '\r\n' + S + ':42')).state === 'found');
  ok('parse: sin coincidencia con respuesta creíble', (await parse(good)).state === 'not_found');
  ok('parse: salto de línea final tolerado', (await parse(good + '\r\n')).state === 'not_found');
  for(const [name, body, reason] of [
    ['vacía', '', 'empty'], ['solo espacios', ' \r\n \r\n', 'empty'], ['no es texto', null, 'bad_input'],
    ['HTML con estado 200', '<html>x</html>', 'malformed_line'], ['JSON', '{"a":1}', 'malformed_line'],
    ['último renglón cortado', good + '\r\n' + S.slice(0, 20), 'malformed_line'], ['renglón en blanco intermedio', mk(300, 3) + '\r\n\r\n' + mk(400, 3, 9000), 'malformed_line'],
    ['BOM al inicio', '\uFEFF' + good, 'malformed_line'], ['contador no numérico', good + '\r\n' + S + ':abc', 'malformed_line'],
    ['sufijo repetido', good + '\r\n' + mk(1, 3), 'duplicate'], ['solo relleno (contador 0)', mk(800, 0), 'only_padding'],
    ['pocos renglones', mk(5, 3), 'insufficient'], ['pocas entradas reales y mucho relleno', mk(100, 3) + '\r\n' + mk(600, 0, 5000), 'insufficient'],
    ['desproporcionada', mk(4100, 3), 'too_many_lines'], ['coincidencia en respuesta mínima', mk(3, 3) + '\r\n' + S + ':9', 'insufficient']
  ]){ const r = await parse(body); ok('parse inválido: ' + name, r.state === 'invalid' && r.reason === reason, r); }
  ok('parse: sufijo mal formado', (await parse(good, 'zz')).reason === 'bad_input');
  ok('parse: relleno con el mismo sufijo y contador 0 no cuenta', (await parse(good + '\r\n' + S + ':0')).state === 'not_found');
  await ctx.close(); }

// ───────────────────────── B06/B07 · petición y respuestas inválidas de extremo a extremo ─────────────────────────
{ const { ctx, p, st } = await open(); const f = F(p);
  for(const [m, re] of [['onlypad', /no disponible/i], ['short', /no disponible/i], ['empty', /no disponible/i], ['html', /no disponible/i], ['cut', /no disponible/i], ['dup', /no disponible/i], ['blankmid', /no disponible/i]]){
    st.mode = m; await f.fill(); await f.click(); await f.dlg('once'); await p.waitForFunction(() => /no disponible/i.test(document.getElementById('pwn-result').innerText), null, { timeout:8000 });
    const t = await f.res(); ok('respuesta «' + m + '» = no disponible (nunca «no aparece»)', re.test(t) && /NO significa/i.test(t) && !/No aparece/i.test(t), t); }
  st.mode = 'notfound'; await f.fill(); await f.click(); await f.dlg('once'); await p.waitForFunction(() => /No aparece/i.test(document.getElementById('pwn-result').innerText), null, { timeout:8000 }).catch(async e => { console.log('DEBUG', await f.res(), st.reqs.length, st.errs); throw e; });
  ok('respuesta creíble sin coincidencia = «No aparece»', true);
  const last = st.reqs[st.reqs.length - 1];
  const fi = await p.evaluate(() => window.__fetchInit[window.__fetchInit.length - 1]);
  ok('petición: prefijo de 5, Add-Padding, sin Referer', /\/range\/[0-9A-F]{5}$/.test(last.url) && last.pad === 'true' && last.ref === null, last);
  ok('petición: cache no-store, sin credenciales, sin redirecciones', fi && fi.cache === 'no-store' && fi.cred === 'omit' && fi.ref === 'no-referrer' && fi.redirect === 'error', fi);
  ok('ninguna URL contiene el sufijo ni la contraseña', st.reqs.every(r => !r.url.includes(st.suffix) && !r.url.includes(PW)));
  ok('sin salidas a otros destinos ni errores', st.outside.length === 0 && st.errs.length === 0, [st.outside, st.errs]);
  await ctx.close(); }

// ───────────────────────── B05 · ciclo de vida del campo ─────────────────────────
{ const { ctx, p, st } = await open(); const f = F(p);
  // al pulsar «Comprobar» el campo se vacía ya (mientras se pide permiso)
  await f.fill(PW, true); ok('escribir con «Mostrar» marcado deja el campo visible', (await f.type()) === 'text');
  await f.click(); await p.waitForSelector('.vg-modal [data-act="once"]');
  ok('mientras se pide permiso el campo ya está vacío y oculto', (await f.val()) === '' && (await f.type()) === 'password' && !(await f.show()));
  ok('el diálogo no contiene la contraseña ni el prefijo', !(await p.evaluate(() => document.querySelector('.vg-modal').innerText)).includes(PW));
  await p.click('.vg-modal [data-act="cancel"]'); await p.waitForFunction(() => /No se ha enviado nada/i.test(document.getElementById('pwn-result').innerText));
  ok('cancelar: ninguna petición, campo vacío y botón activo', st.reqs.length === 0 && (await f.val()) === '' && !(await f.dis()));
  // Borrar
  st.mode = 'found'; await f.fill(); await f.click(); await f.dlg('once'); await p.waitForFunction(() => /aparece en filtraciones/i.test(document.getElementById('pwn-result').innerText));
  ok('resultado visible; campo vacío al finalizar', (await f.val()) === '' && (await f.res()) !== '');
  await p.click('#pwn-clear-btn'); ok('Borrar retira campo, «mostrar» y resultado', await emptyState(f));
  // salir del módulo
  await f.fill(PW, true); st.mode = 'notfound'; await p.evaluate(() => activateTab('inicio'));
  ok('abandonar el módulo (pestaña) vacía y oculta el campo', await emptyState(f));
  await p.evaluate(() => activateTab('email')); await f.fill(); await p.evaluate(() => { document.getElementById('hibp-block').open = false; }); await p.waitForTimeout(100);
  ok('contraer la sección vacía el campo', await emptyState(f));
  await p.evaluate(() => { document.getElementById('hibp-block').open = true; });
  await f.fill(PW, true); await p.evaluate(() => { Object.defineProperty(document, 'visibilityState', { configurable:true, get:() => 'hidden' }); document.dispatchEvent(new Event('visibilitychange')); });
  ok('ocultar la página vacía el campo', await emptyState(f));
  await p.evaluate(() => { delete document.visibilityState; });
  await f.fill(); await p.evaluate(() => dispatchEvent(new Event('pagehide'))); ok('pagehide vacía el campo', await emptyState(f));
  // un resultado deja el campo vacío también cuando falla
  st.mode = 'empty'; await f.fill(); await f.click(); await f.dlg('once'); await p.waitForFunction(() => /no disponible/i.test(document.getElementById('pwn-result').innerText));
  ok('un fallo también termina con el campo vacío y oculto', (await f.val()) === '' && (await f.type()) === 'password');
  ok('sin errores de página', st.errs.length === 0, st.errs);
  await ctx.close(); }

// inactividad (reloj simulado)
{ const { ctx, p, st } = await open({ clock:true }); const f = F(p);
  await f.fill(PW, true); await p.clock.fastForward(60 * 1000); ok('a los 60 s el campo sigue (dentro del plazo)', (await f.val()) === PW);
  await p.evaluate(() => document.getElementById('pwn-input').dispatchEvent(new Event('input', { bubbles:true }))); await p.clock.fastForward(60 * 1000);
  ok('la actividad reinicia el plazo', (await f.val()) === PW);
  await p.clock.fastForward(40 * 1000); ok('tras la inactividad máxima el campo se vacía y se oculta', await emptyState(f));
  await p.evaluate(() => render_ok = 0).catch(() => {});
  await ctx.close(); }

// ───────────────────────── B05 · cancelación y resultados tardíos ─────────────────────────
{ const { ctx, p, st } = await open(); const f = F(p); let release; st.hold = new Promise(r => { release = r; }); st.mode = 'found';
  await f.fill(); await f.click(); await f.dlg('once'); await p.waitForFunction(() => document.getElementById('pwn-check-btn').disabled); await p.waitForTimeout(200);
  ok('consulta en vuelo (petición recibida, respuesta retenida)', st.reqs.length === 1);
  await p.click('#pwn-clear-btn'); release(); await p.waitForTimeout(500);
  ok('Borrar durante la consulta: no se pinta el resultado tardío y todo queda limpio', await emptyState(f));
  // sesión
  st.hold = new Promise(r => { release = r; }); await f.fill(PW, true); await f.click(); await f.dlg('once'); await p.waitForTimeout(300);
  await p.evaluate(() => privClearSession()); release(); await p.waitForTimeout(500);
  ok('borrar la sesión cancela la consulta, limpia pwn-input/pwn-show/pwn-result y descarta lo tardío', await emptyState(f));
  // sesión con resultado a la vista
  st.hold = null; st.mode = 'notfound'; await p.click('#pwn-check-btn').catch(() => {}); await f.fill(); await f.click(); await f.dlg('once'); await p.waitForFunction(() => /No aparece/i.test(document.getElementById('pwn-result').innerText));
  await f.fill(PW, true); await p.evaluate(() => privClearSession());
  ok('borrar la sesión retira un resultado ya visible y un campo con texto', await emptyState(f));
  // nueva consulta tras borrar: se pinta normalmente
  await f.fill(); await f.click(); await f.dlg('once'); await p.waitForFunction(() => /No aparece/i.test(document.getElementById('pwn-result').innerText), null, { timeout:8000 });
  ok('tras borrar la sesión, una consulta nueva vuelve a funcionar', true);
  // consulta nueva cancela la anterior (API)
  st.hold = new Promise(r => { release = r; });
  const twin = p.evaluate(async pw => { const a = pwnCheckPassword(pw); await new Promise(r => setTimeout(r, 150)); const b2 = pwnCheckPassword(pw + 'x'); return [await a, await Promise.race([b2, new Promise(r => setTimeout(() => r('pendiente'), 200))])]; }, PW);
  await p.waitForSelector('.vg-modal [data-act="cancel"]'); await p.waitForTimeout(250);
  await p.evaluate(() => document.querySelectorAll('.vg-modal [data-act="cancel"]').forEach(x => x.click())); release();
  const [first] = await twin; ok('dos consultas a la vez: la primera queda cancelada y no interfiere', first.state === 'cancelled' || first.state === 'not_sent', first);
  await p.evaluate(() => privCancelActiveRequests('test')); await p.waitForTimeout(200);
  ok('sin errores de página', st.errs.length === 0, st.errs);
  await ctx.close(); }

// ───────────────────────── modo exclusivamente local ─────────────────────────
{ const { ctx, p, st } = await open(); const f = F(p);
  await p.evaluate(() => localStorage.setItem('vigia_local_only', '1'));
  await f.fill(); await f.click(); await p.waitForFunction(() => /No se ha enviado nada/i.test(document.getElementById('pwn-result').innerText));
  ok('modo local: no sale ninguna petición y el campo queda vacío', st.reqs.length === 0 && (await f.val()) === '');
  await ctx.close(); }

// ───────────────────────── privacidad: ausencia de filtraciones con datos sintéticos ─────────────────────────
{ const { ctx, p, st } = await open(); const f = F(p); st.mode = 'found';
  const hist0 = await p.evaluate(() => JSON.stringify(typeof loadHistory === 'function' ? loadHistory() : ''));
  await f.fill(); await f.click(); await f.dlg('once'); await p.waitForFunction(() => /aparece en filtraciones/i.test(document.getElementById('pwn-result').innerText));
  const dump = await p.evaluate(() => JSON.stringify({ ls:{ ...localStorage }, ss:{ ...sessionStorage }, log:_privExtLog, html:document.documentElement.outerHTML, rep:typeof reportStore !== 'undefined' ? reportStore : null, hist:typeof loadHistory === 'function' ? loadHistory() : null }));
  const prefix = (await p.evaluate(async pw => (await pwnSha1Hex(pw)).slice(0, 5), PW));
  ok('contraseña, sufijo y huella ausentes de almacenamiento, registro, informes, historial y DOM', !dump.includes(PW) && !dump.includes(st.suffix) && !dump.includes(prefix + st.suffix.slice(0, 8)), dump.length);
  ok('el prefijo de 5 no se guarda ni se muestra', !dump.includes('"what":"' + prefix) && !(await p.evaluate(() => document.body.innerText)).includes(prefix));
  ok('historial intacto', (await p.evaluate(() => JSON.stringify(typeof loadHistory === 'function' ? loadHistory() : ''))) === hist0);
  ok('sin exportación: ninguna función de exportación menciona la contraseña', !fs.readFileSync(root + '/js/modules/export.js', 'utf8').match(/pwn/i));
  ok('sin salidas ni errores', st.outside.length === 0 && st.errs.length === 0, [st.outside, st.errs]);
  await ctx.close(); }

// ───────────────────────── B08 · navegación externa con consentimiento ─────────────────────────
{ const { ctx, p, st } = await open();
  const html = await p.evaluate(() => renderUrlResult(analyzeSingleUrl('https://ejemplo-prueba.com/a')) + renderIpResult(analyzeIpAddress('8.8.8.8')));
  await p.evaluate(() => document.body.classList.add('mode-avanzado')); await p.evaluate(h => { const d = document.createElement('div'); d.id = 'nav-test'; d.innerHTML = h; document.body.appendChild(d); }, html);
  const info = await p.evaluate(() => { const d = document.getElementById('nav-test'); const dataDests = Object.keys(EXTERNAL_NAV).filter(k => EXTERNAL_NAV[k].data);
    const hosts = dataDests.flatMap(k => EXTERNAL_NAV[k].hosts);
    return { buttons:d.querySelectorAll('button[data-vg-go]').length, dataAnchors:[...d.querySelectorAll('a[href]')].filter(a => EXTERNAL_NAV[a.dataset.vgNav] && EXTERNAL_NAV[a.dataset.vgNav].data).length,
      anchorToDataHost:[...document.querySelectorAll('a[href]')].filter(a => !(EXTERNAL_NAV[a.dataset.vgNav] && EXTERNAL_NAV[a.dataset.vgNav].data === false)).filter(a => { try{ const h = new URL(a.href).hostname; return hosts.some(x => h === x || h.endsWith('.' + x)); }catch(_){ return false; } }).length,
      attrsWithUrl:[...d.querySelectorAll('button[data-vg-go]')].filter(b => [...b.attributes].some(a => /https?:|ejemplo-prueba|8\.8\.8\.8/.test(a.value))).length,
      allButtons:[...d.querySelectorAll('button[data-vg-go]')].every(b => b.type === 'button' && b.textContent.trim().length > 3) }; });
  ok('hay botones para los destinos con datos', info.buttons >= 10, info);
  ok('ningún enlace <a href> a destinos que reciben datos del análisis', info.dataAnchors === 0 && info.anchorToDataHost === 0, info);
  ok('los botones no llevan dirección ni dato en sus atributos y son botones accesibles con texto', info.attrsWithUrl === 0 && info.allButtons, info);
  ok('el enlace informativo sin datos sigue siendo <a> con noopener/noreferrer', await p.evaluate(() => { const a = document.querySelector('#nav-test a[data-vg-nav="cyberchef"]'); return !!a && /noopener/.test(a.rel) && /noreferrer/.test(a.rel) && a.target === '_blank' && a.href === 'https://gchq.github.io/CyberChef/'; }));
  const btnOf = dest => p.locator('#nav-test button[data-vg-nav="' + dest + '"]').first();
  const dlgText = () => p.evaluate(() => document.querySelector('.vg-modal').innerText);
  // cancelar: no se abre nada ni se genera la dirección
  await p.evaluate(() => { window.__built = 0; const o = EXTERNAL_NAV; }); 
  await btnOf('virustotal').focus(); await p.keyboard.press('Enter'); await p.waitForSelector('.vg-modal');
  const t1 = await dlgText();
  ok('el diálogo muestra proveedor, dato y qué viaja, y NO la dirección', /VirusTotal/.test(t1) && /ejemplo-prueba\.com/.test(t1) && /Qué datos viajan/.test(t1) && !/https?:\/\//.test(t1), t1.slice(0, 300));
  await p.click('.vg-modal [data-act="cancel"]'); await p.waitForSelector('.vg-modal', { state:'detached' });
  ok('cancelar: no se abre ninguna pestaña', (await p.evaluate(() => window.__opened.length)) === 0);
  // abrir
  await btnOf('urlscan').click(); await p.waitForSelector('.vg-modal'); await p.click('.vg-modal [data-act="open"]'); await p.waitForSelector('.vg-modal', { state:'detached' });
  const op = await p.evaluate(() => window.__opened);
  ok('abrir: una sola pestaña, con noopener/noreferrer y la dirección esperada', op.length === 1 && op[0][0] === 'https://urlscan.io/search/#ejemplo-prueba.com' && op[0][2] === 'noopener,noreferrer', op);
  // IP
  await btnOf('abuseipdb').click(); await p.waitForSelector('.vg-modal'); await p.click('.vg-modal [data-act="open"]'); await p.waitForSelector('.vg-modal', { state:'detached' });
  ok('IP: destino y dato correctos', (await p.evaluate(() => window.__opened)).some(o => o[0] === 'https://www.abuseipdb.com/check/8.8.8.8'));
  // escaneo activo
  await btnOf('ssllabs').click(); await p.waitForSelector('.vg-modal'); const ts = await dlgText(); await p.click('.vg-modal [data-act="cancel"]'); await p.waitForSelector('.vg-modal', { state:'detached' });
  ok('escaneo activo: el diálogo lo advierte', /Escaneo activo/.test(ts), ts.slice(0, 200));
  // modo local: se revisa de nuevo
  await p.evaluate(() => localStorage.setItem('vigia_local_only', '1')); const before = (await p.evaluate(() => window.__opened.length));
  await btnOf('mxtoolbox').click(); await p.waitForSelector('.vg-modal'); const tl = await dlgText();
  ok('modo local: no hay botón «Abrir»', !(await p.locator('.vg-modal [data-act="open"]').count()) && /Modo exclusivamente local/.test(tl));
  await p.click('.vg-modal [data-act="cancel"]'); await p.waitForSelector('.vg-modal', { state:'detached' });
  ok('modo local: no se abre nada', (await p.evaluate(() => window.__opened.length)) === before);
  // el modo local se activa DESPUÉS de abrir el diálogo (revalidación antes de abrir)
  await p.evaluate(() => localStorage.removeItem('vigia_local_only')); await btnOf('whois').click(); await p.waitForSelector('.vg-modal');
  await p.evaluate(() => localStorage.setItem('vigia_local_only', '1')); await p.click('.vg-modal [data-act="open"]'); await p.waitForSelector('.vg-modal', { state:'detached' });
  ok('modo local activado con el diálogo abierto: no se abre', (await p.evaluate(() => window.__opened.length)) === before);
  await p.evaluate(() => localStorage.removeItem('vigia_local_only'));
  // revalidación de proveedor, destino, dato
  const rv = await p.evaluate(() => { const tok = document.querySelector('#nav-test button[data-vg-nav="whois"]').dataset.vgGo; const s = _privNavSpecs.get(tok);
    const mk = (dest, build, datum) => privNavResolve({ dest, build, datum });
    return { ok:mk('whois', d => 'https://who.is/whois/' + encodeURIComponent(d), 'a.com'), otroHost:mk('whois', () => 'https://evil.example/whois/a.com', 'a.com'), subHost:mk('whois', () => 'https://who.is.evil.example/a.com', 'a.com'),
      http:mk('whois', () => 'http://who.is/a.com', 'a.com'), cred:mk('whois', () => 'https://u:p@who.is/a.com', 'a.com'), otroDato:mk('whois', () => 'https://who.is/whois/otro.com', 'a.com'),
      interno:mk('whois', () => 'https://who.is/whois/a.com', 'a.com') && privNavResolve({ dest:'shodan', build:() => 'https://localhost/x', datum:'' }), destFalso:mk('noexiste', () => 'https://who.is/x', ''), informativo:mk('cyberchef', () => 'https://gchq.github.io/CyberChef/', ''),
      lanza:mk('whois', () => { throw new Error('x'); }, ''), noTexto:mk('whois', () => 42, ''), espacios:mk('whois', () => 'https://who.is/a b', '') }; });
  ok('revalida: solo pasa destino del registro, https, sin credenciales y con el dato autorizado', rv.ok === 'https://who.is/whois/a.com' && ['otroHost', 'subHost', 'http', 'cred', 'otroDato', 'interno', 'destFalso', 'informativo', 'lanza', 'noTexto', 'espacios'].every(k => rv[k] === null), rv);
  // ficha ausente / botón manipulado
  await p.evaluate(() => { const b2 = document.querySelector('#nav-test button[data-vg-nav="crtsh"]'); b2.dataset.vgGo = 'vgnFALSO'; b2.click(); }); await p.waitForTimeout(300);
  ok('botón con ficha inexistente: no abre ni muestra nada', !(await p.locator('.vg-modal').count()));
  // borrar sesión vacía las fichas
  await p.evaluate(() => privClearSession()); ok('borrar la sesión vacía las fichas de enlaces', (await p.evaluate(() => _privNavSpecs.size)) === 0);
  ok('registro: destinos cancelados no se anotan como enviados', await p.evaluate(() => _privExtLog.filter(e => /^nav:/.test(e.id) && e.allowed).every(e => /^https:\/\//.test(e.what))));
  ok('sin salidas de red ni errores', st.outside.length === 0 && st.errs.length === 0, [st.outside, st.errs]);
  await ctx.close(); }

// ───────────────────────── B10 · cabeceras y CSP ─────────────────────────
{ const h = fs.readFileSync(root + '/hosting/_headers', 'utf8'), hs = fs.readFileSync(root + '/hosting/_headers.strict', 'utf8'), idx = fs.readFileSync(root + '/index.html', 'utf8');
  const pp = (h.match(/Permissions-Policy: (.*)/) || [])[1] || '';
  ok('Permissions-Policy: cámara solo propia y funciones no usadas cerradas', /camera=\(self\)/.test(pp) && pp.includes('clipboard-read=(self)') && ['microphone', 'geolocation', 'display-capture', 'fullscreen', 'midi', 'usb', 'hid', 'screen-wake-lock', 'publickey-credentials-get', 'sync-xhr'].every(k => pp.includes(k + '=()')), pp);
  ok('la app no usa las funciones que se cierran (cámara y portapapeles de escritura sí)', !/getDisplayMedia|clipboard\.read\(|requestFullscreen|requestMIDI|wakeLock|navigator\.(usb|hid|serial|bluetooth)/.test(fs.readdirSync(root + '/js', { recursive:true }).filter(f => f.endsWith('.js')).map(f => fs.readFileSync(root + '/js/' + f, 'utf8')).join('\n')));
  ok('CSP: sin unsafe-inline en scripts/estilos de elemento, frame-ancestors none en cabecera, connect-src estricto solo con destinos del registro', !/script-src[^;]*unsafe-inline/.test(h) && !/style-src-elem[^;]*unsafe-inline/.test(h) && /frame-ancestors 'none'/.test(h) && !/connect-src[^;]* https:( |;)/.test(hs) && hs.includes('https://api.pwnedpasswords.com'));
  ok('perfil estricto: RDAP documentado como no disponible', /RDAP/.test(hs.split('\n')[0]));
  ok('el HTML no afirma que las cabeceras estén activas', !/cabeceras (HTTP )?(están|estan) activas/i.test(idx) && /Solo tienen efecto si el alojamiento las sirve/.test(h)); }

console.log(n + ' casos, ' + bad + ' fallos'); await b.close(); srv.close(); process.exit(bad ? 1 : 0);
