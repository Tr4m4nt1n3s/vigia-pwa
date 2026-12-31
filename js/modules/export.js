/* Vigía v223 — módulo ES NATIVO: exportación JSON (esquema vigia.report/2) e indicadores observados (IOC).
   Primer paso de la modularización progresiva: antes vivía como sección 3 del bloque v213 (sin cambios de lógica). Es modo estricto y
   ámbito propio; lo que necesita de la aplicación (reportStore, assessFindings, privAnonymizeReport…) lo lee de forma DIFERIDA como
   enlaces globales y siempre con comprobación typeof, igual que antes. Publica globalThis.VigiaExport y exporta los nombres para pruebas. */
(globalThis.__vigiaParts = globalThis.__vigiaParts || []).push('modules/export@v242');

/* ---------- 3) Exportación JSON e indicadores observados (IOC) ---------- */
const VIGIA_JSON_SCHEMA = 'vigia.report/2';
const VIGIA_JSON_BATCH_SCHEMA = 'vigia.batch/2';
const VIGIA_JSON_LIMITATIONS = Object.freeze([
  'La puntuación resume señales heurísticas locales; no es una probabilidad ni un veredicto de seguridad.',
  'Que no haya señales no significa que algo sea seguro: revisa la cobertura (assessment.coverage).',
  'Un indicador (IOC) es algo observado durante el análisis; no implica por sí solo que sea malicioso.',
  'Los indicadores solo se extraen de datos estructurados del propio análisis; no se infieren ni se consultan servicios externos.'
]);
const VIGIA_IOC_EVIDENCE_KEYS = Object.freeze({ host:'host', decodedHost:'host', domain:'host', ip:'ip', sha256:'sha256', imphash:'imphash', urls:'urls' });
const VIGIA_SECRET_KEY_RE = /pass(word|wd)?|secret|api[_-]?key|authorization|cookie|bearer|credential|private[_-]?key/i;

function vigiaIsIPv4(v){ return /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(v); }
function vigiaIsIPv6(v){
  if(typeof v !== 'string' || v.length > 45 || !/^[0-9A-Fa-f:.]+$/.test(v) || v.indexOf(':') < 0) return false;
  try{ return new URL('http://[' + v + ']/').hostname.length > 2; }catch(_){ return false; }
}
function vigiaIsDomain(v){
  if(typeof v !== 'string' || v.length < 4 || v.length > 253) return false;
  const labels = v.toLowerCase().split('.');
  if(labels.length < 2) return false;
  if(!labels.every(l => /^(?:xn--)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return false;
  return /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(labels[labels.length - 1]);
}
/* v227 (A09): un único clasificador (classifyAddressScope, el mismo que usa el análisis). Sin él, el alcance es «unknown». */
function vigiaIpScope(ip){
  let c = null;
  try{ c = typeof classifyAddressScope === 'function' ? classifyAddressScope(ip) : null; }catch(_){ c = null; }
  return c ? c.scope : 'unknown';
}
function vigiaIsPrivateIp(ip){ const s = vigiaIpScope(ip); return s !== 'public' && s !== 'unknown'; }
function vigiaDefang(type, value){
  const v = String(value);
  if(type === 'url') return v.replace(/^http/i, m => m[0] === 'H' ? 'Hxxp' : 'hxxp').replace(/^(\w+:\/\/[^\/?#]+)/, m => m.replace(/\./g, '[.]'));
  if(type === 'host' || type === 'ip') return v.replace(/\./g, '[.]').replace(/:/g, '[:]');
  return v;
}
function vigiaMaskUrlSafe(u){ try{ return typeof maskSensitiveInUrlString === 'function' ? maskSensitiveInUrlString(u) : String(u).split(/[?#]/)[0]; }catch(_){ return String(u).split(/[?#]/)[0]; } }

/* Extrae IOC SOLO de campos estructurados conocidos (vocabulario cerrado) y del asunto estructurado del informe; cada valor pasa por un
   validador estricto y conserva de qué hallazgo procede. Devuelve [{type,value,defanged,scope?,sources:[{finding,dim}]}] sin duplicados. */
function vigiaExtractIocs(report, opts){
  opts = opts || {};
  const map = new Map();
  const add = (type, value, source, scope) => {
    if(typeof value !== 'string') return;
    let v = value.trim(); if(!v || v.length > 2000) return;
    if(type === 'host'){ v = v.toLowerCase().replace(/\.$/, ''); if(vigiaIsIPv4(v) || vigiaIsIPv6(v)){ type = 'ip'; } else if(!vigiaIsDomain(v)) return; }
    if(type === 'ip'){ if(!(vigiaIsIPv4(v) || vigiaIsIPv6(v))) return; v = v.toLowerCase(); scope = vigiaIpScope(v); }
    if(type === 'sha256'){ if(!/^[0-9a-f]{64}$/i.test(v)) return; v = v.toLowerCase(); }
    if(type === 'imphash'){ if(!/^[0-9a-f]{32}$/i.test(v)) return; v = v.toLowerCase(); }
    if(type === 'url'){ if(!/^https?:\/\/[^\s]+$/i.test(v)) return; v = vigiaMaskUrlSafe(v); }
    const key = type + '\u0000' + v;
    let e = map.get(key);
    if(!e){ e = { type, value: v, defanged: vigiaDefang(type, v), sources: [] }; if(scope){ e.scope = scope; e.public = scope === 'public'; } map.set(key, e); }
    if(!e.sources.some(s => s.finding === source.finding)) e.sources.push(source);
  };
  const subjectSrc = { finding: null, dim: null, from: 'subject' };
  try{
    if(report && report.kind === 'url'){
      let u = null; try{ u = new URL(String(report.rawUrl || '')); }catch(_){ u = null; }
      if(u && /^https?:$/.test(u.protocol)){ add('url', /^https?:\/\/\S+$/i.test(String(report.subject || '')) ? String(report.subject) : u.href, subjectSrc); add('host', u.hostname.replace(/^\[|\]$/g, ''), subjectSrc); }
    } else if(report && report.kind === 'ip' && report.subject){ add('ip', String(report.subject), subjectSrc); }
  }catch(_){ /* sin IOC de asunto */ }
  (Array.isArray(report && report.findings) ? report.findings : []).forEach(f => {
    const ev = f && f.evidence; if(!ev || typeof ev !== 'object') return;
    const src = { finding: f.id || null, dim: f.dim || null };
    Object.keys(VIGIA_IOC_EVIDENCE_KEYS).forEach(k => {
      if(!(k in ev)) return;
      const t = VIGIA_IOC_EVIDENCE_KEYS[k], val = ev[k];
      if(t === 'urls'){ if(Array.isArray(val)) val.slice(0, 50).forEach(x => add('url', x, src)); }
      else add(t, val, src);
    });
  });
  const list = Array.from(map.values());
  // Modo anonimizado: solo dominios y huellas de archivo (las IP y las URL completas se omiten, igual que en el PDF con datos enmascarados).
  return opts.anonymize ? list.filter(i => i.type === 'host' || i.type === 'sha256' || i.type === 'imphash') : list;
}

/* Evidencia serializable y acotada; las claves con aspecto de credencial se ocultan y las URL se enmascaran. */
function vigiaJsonSafe(v, depth){
  depth = depth || 0;
  if(v == null || typeof v === 'boolean') return v;
  if(typeof v === 'number') return isFinite(v) ? v : null;
  if(typeof v === 'string'){ const s = /^https?:\/\//i.test(v) ? vigiaMaskUrlSafe(v) : v; return s.length > 400 ? s.slice(0, 400) + '…' : s; }
  if(depth >= 4) return '[omitido: profundidad]';
  if(Array.isArray(v)) return v.slice(0, 50).map(x => vigiaJsonSafe(x, depth + 1));
  if(typeof v === 'object'){
    const out = {};
    Object.keys(v).slice(0, 50).forEach(k => { out[k] = VIGIA_SECRET_KEY_RE.test(k) ? '[oculto]' : vigiaJsonSafe(v[k], depth + 1); });
    return out;
  }
  return undefined;
}

function vigiaBuildReportJson(report, opts){
  opts = opts || {};
  const anon = !!opts.anonymize;
  const src = report || {};
  const findings = Array.isArray(src.findings) ? src.findings.filter(Boolean) : [];
  const a = anon && typeof privAnonymizeReport === 'function' ? privAnonymizeReport(Object.assign({}, src, { findings })) : null;
  const modDefault = (typeof DIM_MODULE_DEFAULT === 'object' && DIM_MODULE_DEFAULT[src.kind]) || null;
  let assessment = null;
  try{
    if(typeof assessFindings === 'function'){
      const moduleType = (typeof ASSESS_MODULE_ALIAS === 'object' && ASSESS_MODULE_ALIAS[src.kind]) || src.kind;
      const x = assessFindings(src.findings, moduleType);
      assessment = { rules_version: x.rulesVersion, headline: x.headline, verdicts: { threat: x.verdicts.threat.applies ? { score: x.dims.threatScore, level: x.verdicts.threat.level } : null, authenticity: x.verdicts.authenticity.applies ? { score: x.dims.authenticityScore, level: x.verdicts.authenticity.level } : null, privacy: x.verdicts.privacy.applies ? { score: x.dims.privacyScore, level: x.verdicts.privacy.level } : null }, status: x.status, destination: x.destination, presentation: (typeof presentationFromAssessment === 'function' ? (() => { const q = presentationFromAssessment(x, x.headline); return { category: q.category, label: q.label, level: q.level, status: q.status, coverage: q.coverage, destination_unknown: q.destinationUnknown }; })() : null), coverage: { state: x.coverage.state, local: x.coverage.local, external: x.coverage.external, limitations: x.coverage.limitations.length, limitation_list: x.coverage.limitations.map(l => ({ id: l.id, state: l.state, title: anon && typeof privAnonymizeText === 'function' ? privAnonymizeText(l.title, { maps:{ email:new Map(), phone:new Map(), ip:new Map(), mac:new Map() } }) : l.title })), checks: x.coverage.checks.map(c => ({ id: c.id, scope: c.scope, state: c.state, source: c.source, reason: c.basis, examined: c.examined, total: c.total })) }, signals: x.evidence.signals, checks_ok: x.evidence.checks_ok, dimensions: { threat: x.dims.hasThreat ? x.dims.threatScore : null, authenticity: x.dims.hasAuthenticity ? x.dims.authenticityScore : null, privacy: x.dims.hasPrivacy ? x.dims.privacyScore : null } };
    }
  }catch(_){ assessment = null; }
  const outFindings = findings.map((f, i) => {
    // v222: la dimensión sale del dim explícito o del ID del hallazgo (registro de reglas), no del texto traducido del título.
    let dim = null, dimSource = null;
    try{ const r = resolveFindingDimension(f, modDefault); dim = r.dim; dimSource = r.source; }catch(_){ dim = f.dim || modDefault; dimSource = 'unknown'; }
    const o = { id: f.id || null, sev: f.sev || null, dim: dim || null, dim_source: dimSource, confidence: typeof f.confidence === 'number' ? f.confidence : null,
      title: a ? a.findings[i].title : String(f.title || ''), description: a ? a.findings[i].desc : String(f.desc || '') };
    if(!anon && f.evidence) o.evidence = vigiaJsonSafe(f.evidence);
    return o;
  });
  const iocs = vigiaExtractIocs(anon && (src.kind === 'qr' || (src.findings || []).some(f => /^correlation\./.test(f.id || ''))) ? a : src, { anonymize: anon });
  const out = {
    schema: VIGIA_JSON_SCHEMA,
    generator: { app: 'Vigía', build: (typeof VIGIA_BUILD === 'string' ? VIGIA_BUILD : null), rules: (typeof RISK_RULES_VERSION === 'string' ? RISK_RULES_VERSION : null) },
    exported_at: new Date().toISOString(),
    anonymized: anon,
    report: { kind: src.kind || null, title: a ? a.title : (src.title || null), subject: a ? a.subject : (src.subject != null ? (/^https?:\/\//i.test(String(src.subject)) ? vigiaMaskUrlSafe(String(src.subject)) : String(src.subject)) : null),
      analyzed_at: src.ts ? new Date(src.ts).toISOString() : null, score: { value: typeof src.score === 'number' ? src.score : null, note: 'Puntuación heurística local; no es una probabilidad.' } },
    assessment,
    ...(src.linkedRisk ? { linked_risk: src.linkedRisk } : {}),
    findings: outFindings,
    iocs,
    limitations: VIGIA_JSON_LIMITATIONS.slice().concat((Array.isArray(src.externalEvidence) && src.externalEvidence.length) ? [CE_EXPORT_NOTE] : [])
  };
  if(src.invalidAddress){
    out.assessment={status:'not_analyzed',headline:null,verdicts:{},coverage:{state:'not_analyzed',checks:[],limitations:[{title:src.reason}]}};
    out.report.score={value:null,note:src.reason};
    out.iocs=[];
    return out;
  }
  if(Array.isArray(src.externalEvidence) && src.externalEvidence.length) out.external_evidence = src.externalEvidence.slice(0, 10);   // v217: solo si la persona la eligió; no entra en la puntuación
  return out;
}
function vigiaBuildBatchJson(reports, opts){
  const items = reports.map(r => vigiaBuildReportJson(r, opts));
  const seen = new Map();
  items.forEach(it => it.iocs.forEach(i => { const k = i.type + '\u0000' + i.value; if(!seen.has(k)) seen.set(k, i); }));
  return { schema: VIGIA_JSON_BATCH_SCHEMA, generator: { app: 'Vigía', build: (typeof VIGIA_BUILD === 'string' ? VIGIA_BUILD : null), rules: (typeof RISK_RULES_VERSION === 'string' ? RISK_RULES_VERSION : null) }, exported_at: new Date().toISOString(),
    anonymized: !!(opts && opts.anonymize), reports: items.map(it => { const c = Object.assign({}, it); delete c.limitations; delete c.generator; delete c.exported_at; return c; }),
    iocs: Array.from(seen.values()), limitations: VIGIA_JSON_LIMITATIONS.slice().concat(items.some(it => it.external_evidence) ? [CE_EXPORT_NOTE] : []) };
}
function vigiaDownloadJson(obj, baseName){
  const d = new Date(), p = n => String(n).padStart(2, '0');
  const name = 'vigia-' + baseName + '-' + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + '-' + p(d.getHours()) + p(d.getMinutes()) + (obj.anonymized ? '-enmascarado' : '') + '.json';
  const url = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a'); a.href = url; a.download = name; a.rel = 'noopener'; a.style.display = 'none';
  document.body.appendChild(a); a.click();
  setTimeout(() => { try{ a.remove(); }catch(_){ /* nada */ } try{ URL.revokeObjectURL(url); }catch(_){ /* nada */ } }, 1500);
  return name;
}
function vigiaExportClickHandler(e){
  const one = e.target.closest && e.target.closest('.export-json-btn');
  const all = e.target.closest && e.target.closest('.export-json-all-btn');
  if(!one && !all) return;
  try{
    const anon = (one || all).dataset.anon === '1';
    if(one){
      const stored = reportStore[one.dataset.uid]; if(!stored) return;
      vigiaDownloadJson(vigiaBuildReportJson(ceAttachEvidence(one.dataset.uid, stored, anon), { anonymize: anon }), stored.kind || 'informe');
    } else {
      const reports = (all.dataset.uids || '').split(',').filter(u => u && reportStore[u]).map(u => ceAttachEvidence(u, reportStore[u], anon)); if(!reports.length) return;
      vigiaDownloadJson(vigiaBuildBatchJson(reports, { anonymize: anon }), (all.dataset.kind || 'lote') + '-lote-' + reports.length);
    }
  }catch(err){ alert('No se pudo generar el JSON: ' + ((err && err.message) || 'error desconocido')); }
}

const VigiaExport = Object.freeze({
  schema: VIGIA_JSON_SCHEMA, batchSchema: VIGIA_JSON_BATCH_SCHEMA,
  buildReport: vigiaBuildReportJson, buildBatch: vigiaBuildBatchJson, extractIocs: vigiaExtractIocs, defang: vigiaDefang,
  download: vigiaDownloadJson, jsonSafe: vigiaJsonSafe, isIPv4: vigiaIsIPv4, isIPv6: vigiaIsIPv6, isDomain: vigiaIsDomain, isPrivateIp: vigiaIsPrivateIp
});
globalThis.VigiaExport = VigiaExport;
if(typeof document !== 'undefined' && document && typeof document.addEventListener === 'function') document.addEventListener('click', vigiaExportClickHandler);
export { VigiaExport, vigiaBuildReportJson, vigiaBuildBatchJson, vigiaExtractIocs, vigiaDefang, vigiaDownloadJson, vigiaJsonSafe, vigiaIsIPv4, vigiaIsIPv6, vigiaIsDomain, vigiaIsPrivateIp };
