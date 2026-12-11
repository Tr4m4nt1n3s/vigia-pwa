/* Regresión E2E de los sitios que usan extractStringsAsync (DEX, resources.arsc, ejecutable IPA, manifiesto de respaldo).
   Sube el MISMO .apk/.ipa sintético a la versión anterior y a la actual y compara el texto del informe.
   Uso: node tests/apk_ipa_regression.js <vigia_nuevo.html> <vigia_anterior.html> */
const http = require('http'), fs = require('fs'), path = require('path'), os = require('os');
let chromium; try { ({ chromium } = require('playwright')); } catch (_) { ({ chromium } = require(require('child_process').execSync('npm root -g').toString().trim() + '/playwright')); }
const JSZip = require(process.env.JSZIP_PATH || 'jszip');
const [nuevo, anterior] = [path.resolve(process.argv[2]), path.resolve(process.argv[3])];
const serve = f => new Promise(r => { const s = http.createServer((q, res) => { const p = path.join(path.dirname(f), decodeURIComponent(q.url.split('?')[0])); if (!fs.existsSync(p) || fs.statSync(p).isDirectory()) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'Content-Type': p.endsWith('.js') ? 'application/javascript' : 'text/html; charset=utf-8' }); res.end(fs.readFileSync(p)); }).listen(0, '127.0.0.1', () => r(s)); });
function filler(n, marks) { const b = Buffer.alloc(n, 0); marks.forEach((m, i) => b.write(m, 1000 + i * 4000, 'latin1')); return b; }
(async () => {
  const marks = ['http://tracker.evil-example.test/collect', 'content://sms/inbox', 'Landroid/telephony/SmsManager;', 'com/google/firebase/analytics', 'getDeviceId', 'su -c id'];
  const apk = new JSZip(); apk.file('AndroidManifest.xml', Buffer.from('<manifest package="com.ejemplo.demo"><uses-permission android:name="android.permission.READ_SMS"/></manifest>'));
  apk.file('classes.dex', filler(1100 * 1024, marks)); apk.file('resources.arsc', filler(900 * 1024, marks));
  const ipa = new JSZip(); ipa.file('Payload/Demo.app/Info.plist', Buffer.from('<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.ejemplo.demo</string></dict></plist>'));
  ipa.file('Payload/Demo.app/Demo', filler(1500 * 1024, marks));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-')), files = [];
  for (const [n, z] of [['demo.apk', apk], ['demo.ipa', ipa]]) { const p = path.join(dir, n); fs.writeFileSync(p, await z.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' })); files.push(p); }
  const browser = await chromium.launch(), out = {};
  for (const [tag, html] of [['anterior', anterior], ['nuevo', nuevo]]) {
    const srv = await serve(html), ctx = await browser.newContext({ serviceWorkers: 'block' });
    await ctx.addInitScript(() => { localStorage.setItem('vigia_install_dismissed', '1'); localStorage.setItem('vigia_onboarding_seen', '1'); });
    out[tag] = [];
    for (const f of files) {
      const page = await ctx.newPage(), errs = []; page.on('pageerror', e => errs.push(e.message));
      await page.route(u => !/^(http:\/\/127\.0\.0\.1|data:|blob:)/.test(u.href), r => /cdnjs.*jszip/.test(r.request().url()) ? r.fulfill({ status: 200, contentType: 'application/javascript', body: fs.readFileSync(path.join(path.dirname(nuevo), 'vendor', 'jszip.min.js')) }) : r.abort()); // la versión anterior pide JSZip al CDN: se sirve el mismo archivo (mismo SRI) para poder compararla sin red
      page.on('dialog', d => d.accept());
      await page.addInitScript(() => { window.__autoConsent = true; });
      await page.goto(`http://127.0.0.1:${srv.address().port}/${path.basename(html)}`);
      await page.evaluate(() => { activateTab('apps'); document.getElementById('apps-tab-file').click(); });
      await page.setInputFiles('#app-file', f); await page.click('#appfile-analyze-btn', { force: true });
      if (tag === 'anterior') { const ok = page.locator('.vg-modal button[data-act="session"], [data-act="session"]').first(); await ok.click({ timeout: 8000, force: true }).catch(() => {}); } // la versión anterior pide el consentimiento del CDN; la actual no debería
      await page.waitForSelector('#apps-results .card', { timeout: 60000 });
      await page.waitForTimeout(2500);
      const txt = await page.evaluate(() => document.getElementById('apps-results').innerText.replace(/\s+/g, ' ').replace(/[0-9]{10,}/g, '#').replace('JSON anonimizado Exportar JSON (IOC) ', '')); // v213 añade esos dos botones; es la única diferencia esperada
      out[tag].push({ file: path.basename(f), len: txt.length, txt, errs, workers: await page.evaluate(() => typeof VigiaCore !== 'undefined' ? VigiaCore.workers.stats() : null) }); await page.close();
    }
    srv.close();
  }
  await browser.close();
  let bad = 0;
  out.nuevo.forEach((n, i) => { const a = out.anterior[i], same = a.txt === n.txt; console.log(same && a.len > 200 && !n.errs.length ? 'PASS' : 'FAIL', n.file, 'informe idéntico:', same, '| chars:', n.len, '| errores:', n.errs.length, '| worker:', JSON.stringify(n.workers)); if (!(same && a.len > 200 && !n.errs.length)) { bad++; if (!same) { let k = 0; while (a.txt[k] === n.txt[k]) k++; console.log('  1ª diferencia en', k, '\n  ant:', a.txt.slice(Math.max(0,k - 60), k + 140), '\n  nue:', n.txt.slice(Math.max(0,k - 60), k + 140)); } } });
  process.exit(bad ? 1 : 0);
})();
