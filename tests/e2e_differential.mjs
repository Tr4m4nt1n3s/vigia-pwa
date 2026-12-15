// Prueba diferencial E2E: la MISMA batería de acciones sobre la versión anterior (monolito) y la nueva (modular), en Chromium real.
// Uso: node tests/e2e_differential.mjs <dirAnterior> <dirNueva>
import { chromium } from 'playwright';
import { startServer } from './static-server.mjs';
import path from 'node:path';
const [dirA, dirB] = [path.resolve(process.argv[2]), path.resolve(process.argv[3])];
const URLS = 'https://ejemplo-banco-verificacion.tk/login?token=abc123456789\nbit.ly/3xAmpLe\npaypa1.com\nhttps://www.correos.es/';
const SMS_SENDER = '+34 600 000 000', SMS_TEXT = 'Correos: su paquete esta retenido en aduana, complete el pago aqui: http://correos-tasas.tk/abc123 o llame al 806123456';
async function run(port){
  const b = await chromium.launch();
  const ctx = await b.newContext({ serviceWorkers:'block', acceptDownloads:true }); const p = await ctx.newPage();
  const errs = [];
  p.on('pageerror', e => errs.push(String(e).slice(0,200)));
  p.on('console', m => { if(m.type()==='error' && !/Failed to load resource/.test(m.text())) errs.push('console: ' + m.text().slice(0,200)); });
  await p.addInitScript(() => { try{ localStorage.setItem('vigia_onboarding_seen','1'); }catch(e){} document.addEventListener('securitypolicyviolation', e => { (window.__csp = window.__csp || []).push(e.violatedDirective + ' ' + e.blockedURI); }); });
  await p.goto(`http://127.0.0.1:${port}/index.html#url`); await p.waitForTimeout(600);
  const out = {};
  await p.fill('#url-input', URLS); await p.click('#url-analyze-btn');
  await p.waitForSelector('.export-json-all-btn', { timeout: 15000 });
  out.urlText = (await p.innerText('#panel-url')).replace(/\s+/g, ' ');
  for(const anon of ['0','1']){
    const sel = anon === '1' ? '.export-json-all-btn[data-anon="1"]' : '.export-json-all-btn:not([data-anon="1"])';
    const [dl] = await Promise.all([p.waitForEvent('download'), p.click(sel)]);
    const fs = await import('node:fs'); const txt = fs.readFileSync(await dl.path(), 'utf8');
    const j = JSON.parse(txt); delete j.exported_at; if(j.generator) j.generator.build = 'X'; (j.reports || [j]).forEach(r => { if(r.report) delete r.report.analyzed_at; });
    out['json' + anon] = j; out['name' + anon] = dl.suggestedFilename().replace(/\d{8}-\d{4}/, 'FECHA');
  }
  await p.goto(`http://127.0.0.1:${port}/index.html#sms`); await p.waitForTimeout(300);
  await p.fill('#sms-sender', SMS_SENDER); await p.fill('#sms-text', SMS_TEXT); await p.click('#sms-analyze-btn');
  await p.waitForTimeout(1500);
  out.sms = (await p.innerText('#sms-results')).replace(/\s+/g, ' ');
  for(const t of ['inicio','analizar','historial','guia','ajustes','contacto']){ await p.click(`#nav-tab-${t}`); await p.waitForTimeout(150); }
  out.csp = await p.evaluate(() => window.__csp || []); out.errs = errs;
  out.vigiaCore = await p.evaluate(() => typeof VigiaCore === 'object' ? { ioc: VigiaCore.exporter.extractIocs({ kind:'url', rawUrl:'https://evil.example.tk/x', subject:'https://evil.example.tk/x', findings:[] }).map(i => i.type + ':' + i.value), schema: VigiaCore.exporter.schema, defang: VigiaCore.exporter.defang('url','https://a.b/c') } : null);
  await b.close(); return out;
}
const sA = await startServer(dirA, 8301), sB = await startServer(dirB, 8302);
const A = await run(8301), B = await run(8302);
sA.close(); sB.close();
let fail = 0; const chk = (n, ok, extra) => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (ok ? '' : ' ' + (extra || ''))); if(!ok) fail++; };
chk('texto del análisis de URLs idéntico', A.urlText === B.urlText);
chk('texto del análisis de SMS idéntico', A.sms === B.sms);
chk('JSON completo del lote idéntico', JSON.stringify(A.json0) === JSON.stringify(B.json0));
chk('JSON enmascarado del lote idéntico', JSON.stringify(A.json1) === JSON.stringify(B.json1));
chk('nombres de descarga idénticos', A.name0 === B.name0 && A.name1 === B.name1, A.name0 + ' vs ' + B.name0);
chk('VigiaCore.exporter equivalente', JSON.stringify(A.vigiaCore) === JSON.stringify(B.vigiaCore), JSON.stringify(A.vigiaCore) + ' | ' + JSON.stringify(B.vigiaCore));
chk('sin violaciones CSP (nueva)', B.csp.length === 0, JSON.stringify(B.csp));
chk('sin errores de página/consola (nueva)', B.errs.length === 0, JSON.stringify(B.errs));
chk('sin errores de página/consola (anterior, referencia)', A.errs.length === 0, JSON.stringify(A.errs));
if(process.env.DUMP){ (await import('node:fs')).writeFileSync('/tmp/A0.json', JSON.stringify(A.json0,null,1)); (await import('node:fs')).writeFileSync('/tmp/B0.json', JSON.stringify(B.json0,null,1)); }
console.log(fail ? `${fail} FALLOS` : 'TODO OK'); process.exit(fail ? 1 : 0);
