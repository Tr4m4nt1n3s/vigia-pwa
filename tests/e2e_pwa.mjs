// PWA v223: instalación, precaché COMPLETO de js/ y css/, arranque sin conexión y OCR autohospedado guardado al usarlo (todo sin red tras la primera carga).
// Uso: node tests/e2e_pwa.mjs <dir con index.html, sw.js y vendor/tesseract/>
import { chromium } from 'playwright';
import { startServer } from './static-server.mjs';
import path from 'node:path'; import fs from 'node:fs';
const dir = path.resolve(process.argv[2]);
const srv = await startServer(dir, 8331);
const b = await chromium.launch();
let fail = 0; const chk = (n, ok, extra) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (ok ? '' : '  → ' + JSON.stringify(extra))); if(!ok) fail++; };
const ctx = await b.newContext({ acceptDownloads: true }); const p = await ctx.newPage();
const errs = []; p.on('pageerror', e => errs.push(String(e).slice(0, 200)));
await p.addInitScript(() => { try{ localStorage.setItem('vigia_onboarding_seen','1'); }catch(e){} });
const base = 'http://127.0.0.1:8331/';
await p.goto(base + 'index.html'); await p.evaluate(() => navigator.serviceWorker.ready); await p.reload(); await p.waitForTimeout(1200);
const st = await p.evaluate(() => new Promise(res => { const ch = new MessageChannel(); ch.port1.onmessage = e => res(e.data); navigator.serviceWorker.controller.postMessage({ type:'vigia-sw-status' }, [ch.port2]); }));
const required = fs.readFileSync(path.join(dir, 'sw.js'), 'utf8').match(/rel: '[^']+'/g).map(s => s.slice(6, -1)).filter(r => /^(?:js|css)\//.test(r));
chk('SW v223 activo y controlando la página', st.ok && st.version === 'vigia-shell-v223' && st.shellCached === true, st);
chk('precaché: documento + css + los 17 js (' + required.length + ' archivos de aplicación)', required.length === 18 && required.every(r => st.resources[r] === true), required.filter(r => !st.resources[r]));
// OCR local online: queda guardado en la caché del SW
async function ocr(){
  const b64 = await p.evaluate(async () => { const c = document.createElement('canvas'); c.width = 900; c.height = 220; const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0,0,900,220); g.fillStyle = '#000'; g.font = 'bold 48px Arial, Helvetica, sans-serif'; g.fillText('Verifique su cuenta ahora', 30, 80); g.fillText('http://banco-seguro.tk/login', 30, 160);
    const blob = await new Promise(r => c.toBlob(r, 'image/png')); const buf = new Uint8Array(await blob.arrayBuffer()); let s = ''; for(const x of buf) s += String.fromCharCode(x); return btoa(s); });
  await p.setInputFiles('#image-file', { name: 'captura.png', mimeType: 'image/png', buffer: Buffer.from(b64, 'base64') });
  await p.evaluate(() => { document.getElementById('image-ocr-opt').checked = true; document.getElementById('image-analyze-btn').click(); });
  await p.waitForFunction(() => /listo/.test(document.getElementById('image-status').textContent), null, { timeout: 120000 });
  return p.evaluate(() => ({ local: _ocrUsingLocal, txt: document.getElementById('archivos-results').innerText.replace(/\s+/g, ' ') }));
}
await p.goto(base + 'index.html#archivos'); await p.waitForTimeout(500);
const o1 = await ocr(); chk('OCR local con conexión', o1.local === true && /banco-seguro\.tk/i.test(o1.txt), o1.txt.slice(0, 300));
const st2 = await p.evaluate(() => new Promise(res => { const ch = new MessageChannel(); ch.port1.onmessage = e => res(e.data); navigator.serviceWorker.controller.postMessage({ type:'vigia-sw-status' }, [ch.port2]); }));
chk('el SW guardó el OCR (motor, worker, idiomas y un núcleo) al usarlo', st2.resources['(ocr-local)'] === true, st2.resources['(ocr-local)']);
// SIN CONEXIÓN
await ctx.setOffline(true);
const ext = []; p.on('request', r => { if(!/^http:\/\/127\.0\.0\.1:/.test(r.url()) && !/^(data|blob):/.test(r.url())) ext.push(r.url()); });
await p.goto(base + 'index.html#archivos'); await p.waitForTimeout(1200);
const off = await p.evaluate(() => ({ build: typeof VIGIA_BUILD !== 'undefined' ? VIGIA_BUILD : null, parts: (self.__vigiaParts || []).length, exp: typeof globalThis.VigiaExport, css: getComputedStyle(document.body).fontFamily.length > 0 && document.styleSheets.length > 0 && [...document.styleSheets].some(s => /vigia\.css/.test(s.href || '')) }));
chk('sin conexión: la app arranca completa (17 partes, módulo ES, CSS)', off.build === 'v223' && off.parts === 17 && off.exp === 'object' && off.css, off);
const o2 = await ocr(); chk('sin conexión: el OCR autohospedado funciona desde la caché del SW', o2.local === true && /banco-seguro\.tk/i.test(o2.txt), o2.txt.slice(0, 300));
chk('sin conexión: ninguna petición a otros orígenes', ext.length === 0, ext);
chk('sin errores de página', errs.length === 0, errs);
await b.close(); srv.close();
console.log(fail ? `${fail} FALLOS` : 'TODO OK'); process.exit(fail ? 1 : 0);
