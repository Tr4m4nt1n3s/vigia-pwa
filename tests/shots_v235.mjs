// v235 · Capturas comparables (Inicio, Comprobar y un diálogo) en claro/oscuro × Sencillo/Técnico × escritorio/móvil.
//   node tests/shots_v235.mjs <raíz-del-proyecto> <carpeta-de-salida> [--only=desktop|mobile]
// Sirve para comparar una compilación con otra (p. ej. v234 frente a v235): mismas entradas ficticias, sin red externa.
// No forma parte de `npm test` (genera imágenes, no comprueba nada); sí lo usa tests/e2e_v235.mjs para las capturas opcionales.
import { chromium } from 'playwright';
import { startServer } from './static-server.mjs';
import path from 'node:path'; import fs from 'node:fs';

const root = path.resolve(process.argv[2] || '.');
const out = path.resolve(process.argv[3] || 'shots');
const only = (process.argv.find(a => a.startsWith('--only=')) || '').slice(7);
fs.mkdirSync(out, { recursive: true });
const srv = await startServer(root);
const b = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : {});
const SIZES = { desktop: { width: 1280, height: 800 }, mobile: { width: 390, height: 844 } };
const written = [];
for(const [sizeName, viewport] of Object.entries(SIZES)){
  if(only && only !== sizeName) continue;
  for(const theme of ['claro', 'oscuro']){
    for(const mode of ['basico', 'avanzado']){
      const ctx = await b.newContext({ viewport, serviceWorkers: 'block', reducedMotion: 'reduce', deviceScaleFactor: 1 });
      await ctx.addInitScript(([t, m]) => { try{ localStorage.setItem('vigia_color_theme', t); localStorage.setItem('vigia_result_mode', m); localStorage.setItem('vigia_onboarding_done', '1'); }catch(_){} }, [theme, mode]);
      const p = await ctx.newPage();
      await p.goto('http://127.0.0.1:' + srv.address().port + '/');
      await p.waitForFunction(() => typeof vgDialog === 'function' && typeof setColorTheme === 'function');
      try{ const sk = await p.waitForSelector('#onboarding-skip-btn', { timeout: 1500 }); if(sk) await sk.click(); }catch(_){ /* sin tutorial */ }
      const tag = `${sizeName}-${theme}-${mode}`;
      const shot = async (name, full) => { const f = path.join(out, `${tag}-${name}.png`); await p.screenshot({ path: f, fullPage: !!full }); written.push(f); };
      await p.evaluate(() => { document.querySelector('nav.tabs button[data-tab="inicio"]')?.click(); });
      await p.waitForTimeout(150);
      await shot('inicio', true);
      await p.evaluate(() => { document.getElementById('nav-tab-analizar')?.click(); });
      await p.waitForTimeout(150);
      await shot('comprobar', true);
      // Diálogo con texto, casilla, acción secundaria y acción destructiva (datos ficticios)
      await p.evaluate(() => { window.__dlg = vgDialog({ title: 'Consulta a un servicio externo', bodyHtml: '<p>Para continuar se enviaría el dominio <b>ejemplo.invalid</b> a un servicio externo. No se envía nada hasta que aceptes.</p>', checks: [{ id: 'remember', label: 'Recordar mi decisión en esta sesión' }], buttons: [{ id: 'ok', label: 'Consultar', primary: true, focus: true }, { id: 'cancel', label: 'Ahora no' }, { id: 'del', label: 'Borrar datos', danger: true }] }); });
      await p.waitForSelector('.vg-modal');
      await p.waitForTimeout(120);
      await shot('dialogo', false);
      await ctx.close();
    }
  }
}
await b.close(); srv.close();
console.log(JSON.stringify({ out, files: written.length }));
