/* Genera docs/REGLAS_Y_EVIDENCIAS.md a partir del propio HTML (extracción estática de ids de hallazgo + lectura en Chromium del registro
   de proveedores, pesos, límites y componentes). Uso: node tools/gen_docs.js <vigia.html> <salida.md>
   Limitación declarada: solo se listan ids escritos literalmente en el código (id:'modulo.slug'); los ids construidos dinámicamente
   (p. ej. por plantilla) no aparecen. La severidad mostrada es la primera encontrada junto al id; algunas reglas la modulan según el contexto. */
const fs = require('fs'), path = require('path'), http = require('http');
let chromium; try { ({ chromium } = require('playwright')); } catch (_) { ({ chromium } = require(require('child_process').execSync('npm root -g').toString().trim() + '/playwright')); }
const html = path.resolve(process.argv[2]), out = path.resolve(process.argv[3]);
const src = fs.readFileSync(html, 'utf8');
const rules = new Map();
const re = /(?:sev\s*:\s*(?:'(high|med|low|ok)'|[^,{}]{0,80}?)\s*,\s*(?:dim\s*:\s*'(\w+)'\s*,\s*)?id\s*:\s*'([a-z0-9_]+\.[a-z0-9_.]+)'|id\s*:\s*'([a-z0-9_]+\.[a-z0-9_.]+)'\s*,\s*(?:confidence\s*:[^,]+,\s*)?(?:dim\s*:\s*'(\w+)'\s*,\s*)?sev\s*:\s*'(high|med|low|ok)')/g;
let m; while ((m = re.exec(src))) { const id = m[3] || m[4], sev = m[1] || m[6] || 'variable', dim = m[2] || m[5] || ''; if (!rules.has(id)) rules.set(id, { sev, dim }); }
const allIds = new Set([...src.matchAll(/\bid\s*:\s*'([a-z0-9_]+\.[a-z0-9_.]+)'/g)].map(x => x[1]));
allIds.forEach(id => { if (!rules.has(id)) rules.set(id, { sev: 'variable', dim: '' }); });
const byMod = {}; [...rules.keys()].sort().forEach(id => { const k = id.split('.')[0]; (byMod[k] = byMod[k] || []).push(id); });
(async () => {
  const srv = http.createServer((q, r) => { const f = path.join(path.dirname(html), decodeURIComponent(q.url.split('?')[0])); if (!fs.existsSync(f) || fs.statSync(f).isDirectory()) { r.writeHead(404); return r.end(); } r.writeHead(200, { 'Content-Type': f.endsWith('.js') ? 'application/javascript' : 'text/html; charset=utf-8' }); r.end(fs.readFileSync(f)); }).listen(0, '127.0.0.1');
  await new Promise(r => srv.on('listening', r));
  const b = await chromium.launch(), p = await (await b.newContext({ serviceWorkers: 'block' })).newPage();
  await p.goto(`http://127.0.0.1:${srv.address().port}/${path.basename(html)}`);
  const rt = await p.evaluate(() => ({
    build: VIGIA_BUILD, providers: Object.entries(EXTERNAL_PROVIDERS).map(([id, v]) => ({ id, kind: v.kind, name: v.name, hosts: v.hosts, sends: v.sends })),
    weights: { threat: SEVERITY_WEIGHT, privacy: PRIVACY_SEVERITY_WEIGHT, decay: typeof SEVERITY_DECAY !== 'undefined' ? SEVERITY_DECAY : null, privacyDecay: PRIVACY_SEVERITY_DECAY },
    vendor: Object.entries(VIGIA_VENDOR).map(([id, v]) => ({ id, label: v.label, local: v.local.path, cdn: v.cdn.host })),
    dimDefault: DIM_MODULE_DEFAULT, schema: VIGIA_JSON_SCHEMA, workerMin: VIGIA_WORKER_MIN_BYTES
  }));
  await b.close(); srv.close();
  const L = [];
  L.push(`# Vigía ${rt.build} — Reglas, evidencias y versiones`, '', `> Documento **generado** por \`tools/gen_docs.js\` desde el propio código (${rules.size} identificadores de hallazgo literales). No es una especificación independiente: si el código cambia, se regenera. Los ids construidos dinámicamente no aparecen y algunas reglas modulan su severidad según el contexto (columna «Sev.» = la primera que figura en el código).`, '');
  L.push('## 1. Cómo se puntúa', '', `- Amenaza: pesos por severidad \`${JSON.stringify(rt.weights.threat)}\`, decaimiento ×${rt.weights.decay} por hallazgo repetido de la misma severidad.`, `- Privacidad: pesos \`${JSON.stringify(rt.weights.privacy)}\`, decaimiento ×${rt.weights.privacyDecay}.`, '- Los hallazgos correlacionados comparten `evidenceGroup` y se cuentan una sola vez (`collapseCorrelatedFindings`).', '- La puntuación **no es una probabilidad**. El estado (`signals` / `no_signals` / `indeterminate`) y la cobertura salen de `assessFindings()`: sin señales pero con limitaciones de cobertura ⇒ *no concluyente*.', `- Dimensión por defecto de cada módulo (si el hallazgo no declara \`dim\`): \`${JSON.stringify(rt.dimDefault)}\`.`, '');
  L.push('## 2. Esquema de un hallazgo (evidencia)', '', '`{ id, sev: high|med|low|ok, dim?: threat|authenticity|privacy, confidence: 0..1, title, desc, basic?, eli5?, evidence: { state, … }, evidenceGroup? }`', '', '`evidence.state` indica el origen/estado: `detected`, `not_detected`, `partial`, `unavailable`, `not_verified`, `inferred_from_strings`, `structural_manifest`, `computed`… La base de la evidencia se clasifica como heurística local, reputación u observación externa (`findingBasis`).', '');
  L.push('## 3. Servicios externos (todos opt-in, con consentimiento centralizado)', '', '| id | tipo | nombre | destino | qué se envía |', '|---|---|---|---|---|');
  rt.providers.forEach(v => L.push(`| \`${v.id}\` | ${v.kind} | ${v.name} | ${(v.hosts || []).join(', ')} | ${String(v.sends || '').replace(/\|/g, '/')} |`));
  L.push('', '## 4. Componentes de terceros', '', '| componente | copia local | respaldo CDN (con consentimiento) |', '|---|---|---|');
  rt.vendor.forEach(v => L.push(`| ${v.label} | \`${v.local}\` (SRI) | ${v.cdn} |`));
  L.push('| Tesseract.js 5.0.4 (OCR) | — (no autohospedado) | cdnjs + jsDelivr (siempre opt-in) |', '', `## 5. Exportación JSON (\`${rt.schema}\`)`, '', 'Campos: `schema, generator, exported_at, anonymized, report{kind,title,subject,analyzed_at,score}, assessment, findings[{id,sev,dim,confidence,title,description,evidence?}], iocs[{type,value,defanged,scope?,sources[]}], limitations[]`. Lote: `vigia.batch/1`.', '', 'IOC: solo de campos estructurados (`host, decodedHost, domain, ip, sha256, imphash, urls`) y del asunto del informe, con validación estricta. En modo anonimizado: sin evidencias, sin IP ni URL; solo dominios y huellas.', '', `## 6. Web Workers`, '', `Funciones puras pesadas se ejecutan en un worker \`blob:\` con el mismo código de producción a partir de ${rt.workerMin} bytes; si no hay Worker o falla, se usa la versión síncrona. Hoy: \`extractStrings\` (DEX, resources.arsc, ejecutable IPA, manifiesto de respaldo).`, '');
  L.push(`## 7. Catálogo de reglas (${rules.size})`, '');
  Object.keys(byMod).forEach(k => { L.push(`### ${k} (${byMod[k].length})`, '', '| id | Sev. | Dim. |', '|---|---|---|'); byMod[k].forEach(id => L.push(`| \`${id}\` | ${rules.get(id).sev} | ${rules.get(id).dim || '—'} |`)); L.push(''); });
  fs.mkdirSync(path.dirname(out), { recursive: true }); fs.writeFileSync(out, L.join('\n'));
  console.log('docs generados:', out, rules.size, 'reglas');
})();
