// OCR autohospedado (v223): con vendor/tesseract/ presente no sale NINGUNA petición externa; sin él, se pide consentimiento antes de tocar el CDN.
// Uso: node tests/e2e_ocr_local.mjs <dir con vendor/tesseract/> <dir sin vendor/tesseract/>
import { chromium } from 'playwright';
import { startServer } from './static-server.mjs';
import path from 'node:path';
const [withDir, withoutDir] = [path.resolve(process.argv[2]), path.resolve(process.argv[3])];
const s1 = await startServer(withDir, 8321), s2 = await startServer(withoutDir, 8322);
const b = await chromium.launch();
let fail = 0; const chk = (n, ok, extra) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (ok ? '' : '  → ' + JSON.stringify(extra))); if(!ok) fail++; };
async function png(p){
  return p.evaluate(async () => { const c = document.createElement('canvas'); c.width = 900; c.height = 220; const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0,0,900,220); g.fillStyle = '#000'; g.font = 'bold 48px Arial, Helvetica, sans-serif';
    g.fillText('Verifique su cuenta ahora', 30, 80); g.fillText('http://banco-seguro.tk/login', 30, 160);
    const blob = await new Promise(r => c.toBlob(r, 'image/png')); const buf = new Uint8Array(await blob.arrayBuffer()); let s = ''; for(const x of buf) s += String.fromCharCode(x); return btoa(s); });
}
async function run(port){
  const ctx = await b.newContext({ serviceWorkers:'block' }); const p = await ctx.newPage();
  const ext = [], errs = [];
  p.on('request', r => { if(!/^http:\/\/127\.0\.0\.1:/.test(r.url()) && !/^(data|blob):/.test(r.url())) ext.push(r.url()); });
  p.on('pageerror', e => errs.push(String(e).slice(0,200)));
  await p.addInitScript(() => { try{ localStorage.setItem('vigia_onboarding_seen','1'); }catch(e){} document.addEventListener('securitypolicyviolation', e => { (window.__csp = window.__csp || []).push(e.violatedDirective + ' ' + e.blockedURI); }); });
  await p.goto(`http://127.0.0.1:${port}/index.html#archivos`); await p.waitForTimeout(500);
  const b64 = await png(p);
  await p.setInputFiles('#image-file', { name: 'captura.png', mimeType: 'image/png', buffer: Buffer.from(b64, 'base64') });
  await p.evaluate(() => { document.getElementById('image-ocr-opt').checked = true; document.getElementById('image-analyze-btn').click(); });   // la casilla solo se ve en modo Técnico: se acciona directamente
  return { p, ctx, ext, errs };
}
{ const r = await run(8321);
  await r.p.waitForFunction(() => document.getElementById('image-status') && /listo/.test(document.getElementById('image-status').textContent), null, { timeout: 120000 });
  const info = await r.p.evaluate(() => ({ local: _ocrUsingLocal, txt: document.getElementById('archivos-results').innerText.replace(/\s+/g,' '), csp: window.__csp || [] }));
  chk('con copia local: se usa el motor autohospedado', info.local === true, info.local);
  chk('con copia local: NINGUNA petición a otros orígenes', r.ext.length === 0, r.ext);
  chk('con copia local: el OCR leyó texto de la imagen (dominio detectado)', /banco-seguro\.tk/i.test(info.txt), info.txt.slice(0, 600));
  chk('con copia local: sin violaciones CSP ni errores', info.csp.length === 0 && r.errs.length === 0, { csp: info.csp, errs: r.errs });
  await r.ctx.close(); }
{ const r = await run(8322); await r.p.waitForTimeout(2500);
  const info = await r.p.evaluate(() => ({ local: typeof _ocrUsingLocal !== 'undefined' ? _ocrUsingLocal : null, dialog: !!document.querySelector('[role="dialog"], .vg-modal') }));
  chk('sin copia local: se pide consentimiento (diálogo) antes de usar el CDN', info.local === false && info.dialog === true, info);
  chk('sin copia local: ninguna petición externa antes del consentimiento', r.ext.length === 0, r.ext); await r.ctx.close(); }
await b.close(); s1.close(); s2.close();
console.log(fail ? `${fail} FALLOS` : 'TODO OK'); process.exit(fail ? 1 : 0);
