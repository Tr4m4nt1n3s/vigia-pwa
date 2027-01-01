(self.__vigiaParts = self.__vigiaParts || []).push('core/utils-scoring@v243');
/* =========================================================================
   VIGÍA — utilidades compartidas
   ========================================================================= */

function levenshtein(a,b){
  a=a.toLowerCase(); b=b.toLowerCase();
  const m=a.length,n=b.length;
  const d=Array.from({length:m+1},()=>new Array(n+1).fill(0));
  for(let i=0;i<=m;i++) d[i][0]=i;
  for(let j=0;j<=n;j++) d[0][j]=j;
  for(let i=1;i<=m;i++){
    for(let j=1;j<=n;j++){
      const cost = a[i-1]===b[j-1] ? 0 : 1;
      d[i][j]=Math.min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost);
    }
  }
  return d[m][n];
}

function escapeHtml(s){
  return String(s).replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

/* SHA-256 nativo (Web Crypto). Requiere "contexto seguro" (https:// o localhost);
   en un archivo abierto localmente (file://) puede no estar disponible según el
   navegador, por eso siempre se comprueba y se degrada sin romper el análisis. */
async function sha256Hex(bytes){
  if(!(window.crypto && window.crypto.subtle)) return null;
  try{
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return [...new Uint8Array(digest)].map(b=>b.toString(16).padStart(2,'0')).join('');
  }catch(e){ return null; }
}

/* Convierte hallazgos (findings) con severidades en una puntuación 0-100 y una etiqueta */
// v176 (prompt "Normalización definitiva de resultados", punto 15 — matriz de decisión:
// "¿hay una detección fuerte o evidencia de alto riesgo? → ROJO"; y punto 10, ejemplo rojo
// textual del experto: un dominio con caracteres confusables imitando una marca, POR SÍ SOLO,
// debe caer en rojo): bug real confirmado antes de tocar nada — un único hallazgo `high`
// (p. ej. `url.confusable_skeleton_brand`) pesaba exactamente 34 puntos, uno por debajo del
// umbral de "Riesgo alto"/rojo (`score >= 35` en scoreLabel/simpleVerdictHeadline), así que
// ese caso exacto del documento, aislado y sin otros hallazgos concurrentes, se mostraba en
// NARANJA en vez de ROJO. "high" es por definición "evidencia de alto riesgo" (así se etiqueta
// el propio hallazgo al crearlo) — un único hallazgo `high` debe bastar por sí solo para cruzar
// a rojo, sin depender de que además coincida con algo más. Corrección mínima y global (afecta
// a los 6 módulos por igual, no solo a URL, con el mismo razonamiento): 34→35.
const SEVERITY_WEIGHT = { high: 35, med: 16, low: 6, ok: 0 };
// Rendimientos decrecientes por gravedad: cada hallazgo adicional del MISMO nivel pesa un 60%
// del anterior de ese nivel, en vez de sumarse siempre a peso completo. Una segunda señal
// "grave" suele ser el mismo problema de fondo (p. ej. suplantación de marca) visto desde otro
// ángulo, no una prueba independiente adicional — sumarla a peso completo infla el resultado
// más de lo que la evidencia real justifica. El descuento es automático y uniforme (no depende
// de mapear a mano qué pares de hallazgos concretos están relacionados entre los 8 módulos),
// para mantener el cálculo tan explicable como hasta ahora: "cada factor suma según su
// gravedad, pero el segundo del mismo tipo cuenta algo menos que el primero".
const SEVERITY_DECAY = 0.6;

/* Documento del experto "Corrección de puntuación — evidencia independiente v194→v195": el
   decaimiento de arriba agrupa SOLO por severidad (f.sev), no por si dos hallazgos describen el
   MISMO hecho subyacente. Confirmado con código real, no hipotético: checkDomainBrandCorrelation()
   puede empujar `correlation.domain_seen_before` (low) Y `correlation.brand_seen_before` (med) a
   partir de la MISMA entrada del historial (mismo prior.ts) — son la MISMA observación ("ya viste
   esto antes") contada dos veces con severidades distintas. Como el decaimiento por severidad no
   compara 'low' contra 'med', ambas suman a peso completo: 6+16=22 puntos por un solo hecho.
   evidenceGroup es un campo OPCIONAL: los hallazgos que no lo llevan (la inmensa mayoría — no se
   ha tocado ningún otro finding del archivo) se comportan exactamente igual que antes, cada uno es
   su propio grupo de un solo elemento. Solo cuando dos hallazgos comparten explícitamente el mismo
   evidenceGroup (mismo hecho subyacente, no el mismo módulo ni la misma severidad — ver el punto 5
   del documento) se colapsan a UNO solo antes del decaimiento: se queda el de mayor severidad del
   grupo, exactamente como haría un analista humano al ver dos alertas sobre lo mismo. Búsqueda
   deliberada de otros candidatos reales (nested-redirect + marca, permisos + firma + reputación en
   apps, remitente + dominio en correo): ninguno resultó ser el MISMO hecho medido dos veces —
   son técnicas distintas que un atacante podría usar por separado, así que se dejan sin agrupar
   (evidencia independiente real, tal como pide el punto 4 del documento: no penalizarla). */
/* ======================================================================================
   v210 — Risk & Evidence Engine (VIGIA_ROADMAP.md)
   Separa cuatro cosas que hasta v209 se mezclaban en una sola puntuación:
     · RIESGO        → señales (hallazgos no «ok») que suman a la puntuación de Amenaza/Autenticidad/Privacidad.
     · COBERTURA     → qué parte del análisis pudo realizarse (completa / parcial / sin datos).
     · EVIDENCIA     → de dónde procede cada hallazgo: heurística local, reputación u observación externa.
     · LIMITACIONES  → hallazgos cuyo único contenido es «no se pudo comprobar X»: NO suman riesgo.
   Estado «indeterminado»: no hay señales pero tampoco cobertura completa → NO se presenta como «sin señales».
   Las puntuaciones ordenan señales; NO son probabilidades de que algo sea fraudulento o seguro.
   ====================================================================================== */
const LIMITING_STATES = new Set(['unavailable','partial','error','exceeded','indeterminate','unsupported',
  'verification_unavailable','skipped_due_to_recursion_limit','skipped_due_to_size_limit']);
// Hallazgos que llevan un estado «limitante» pero NO son una limitación de cobertura: o son una propiedad inherente
// (el remitente de un SMS nunca se autentica), o una anomalía que puede ser evasión (ciclos, cabeceras corruptas,
// lectura tolerante, límites de SVG/entradas que pueden ser una bomba) y por tanto siguen contando como señal.
const NOT_A_LIMITATION_IDS = new Set(['sms.sender_identity_status','dns.tls_scope','file.nested_archive_duplicate',
  'file.artifact_duplicate_or_cycle','file.iso_anomalies','file.pe_rich_header_corrupt','file.gzip_tolerant_read',
  'file.svg_structure_limit','file.archive_entry_limit']);
/* v227 (A05) — reglas de cobertura por ID. LIMITATION: no es riesgo, es algo que no se pudo comprobar.
   FAILED: además la comprobación falló. PARTIAL_COVERAGE: el hallazgo se conserva (señal o dato), pero deja parte sin examinar. */
const LIMITATION_IDS = new Set(['apk.signature_verification_scope','manifest.coverage_partial','url.too_long_truncated','qr.decode_partial',
  'qr.analysis_failed','file.pe_imports_partial','image.dimensions_unverifiable','email.dkim_unverifiable','dns.query_unavailable',
  'dns.rdap_unavailable','dns.resolution_unavailable','dns.cname_terminal_unavailable','ct.siblings_query_unavailable','reputation.dnsbl_error',
  'file.archive_corrupt','file.zip_corrupt_entries','file.zip_decompression_errors','file.zip_unsupported_method_entries']);
const FAILED_IDS = new Set(['qr.analysis_failed','dns.query_unavailable','dns.rdap_unavailable','dns.resolution_unavailable',
  'ct.siblings_query_unavailable','reputation.dnsbl_error','file.archive_corrupt','file.zip_corrupt_entries','file.zip_decompression_errors']);
const PARTIAL_COVERAGE_IDS = Object.freeze({
  // v240.1: la comprobación se ejecuta, pero falta el dato. Deja la cobertura parcial sin cambiar la puntuación.
  'file.pdf_encrypted':'Contenido del PDF no revisado por estar protegido con contraseña',
  'email.from_header_unrecognized':'No se ha podido identificar al remitente',
  'file.pe_signature_verified':'Firma comprobada sin validar cadena de confianza ni revocación',
  'file.pe_has_signature':'Firma presente, no verificada', 'file.macho_code_signature':'Firma de código presente, no verificada',
  'ipa.macho_code_signature_present':'Firma de código presente, no verificada', 'apk.sig_block_detected':'Bloque de firma presente, no verificado',
  'image.limit_exceeded':'El archivo supera un límite de seguridad y no se ha examinado' });
const NOT_COVERAGE_IDS = new Set(['sms.sender_identity_status','dns.tls_scope','file.nested_archive_duplicate',
  'file.artifact_duplicate_or_cycle','file.iso_anomalies','file.pe_rich_header_corrupt','file.gzip_tolerant_read']);
function limitsCoverage(f){
  if(!f) return false;
  if(isLimitationFinding(f) || Object.prototype.hasOwnProperty.call(PARTIAL_COVERAGE_IDS, f.id)) return true;
  const st = f.evidence && f.evidence.state;   // una señal grave también puede haber dejado contenido sin mirar
  return !!st && LIMITING_STATES.has(st) && !NOT_COVERAGE_IDS.has(f.id);
}
function limitationTitle(f){ return PARTIAL_COVERAGE_IDS[f.id] || f.title || f.id || ''; }
/* CheckRun: constancia de que una comprobación se ejecutó. Viaja como propiedad del array de hallazgos. */
function noteCheck(findings, id, source){
  if(!Array.isArray(findings)) return;
  if(!findings.checkRuns) Object.defineProperty(findings, 'checkRuns', { value:{}, configurable:true });
  if(!findings.checkRuns[id]) findings.checkRuns[id] = { state:'completed', source: source || 'análisis local' };
}
/* Consulta opcional hecha DESPUÉS del análisis: queda en el informe (JSON/PDF). No cambia la puntuación ni el veredicto ya pintado. */
function recordExternalCheck(uid, id, state, note){
  const r = typeof reportStore !== 'undefined' && uid ? reportStore[uid] : null;
  if(!r || !Array.isArray(r.findings)) return;
  noteCheck(r.findings, id, 'consulta externa pedida por ti');
  Object.assign(r.findings.checkRuns[id], { state, note: note || null, source:'consulta externa pedida por ti' });
}
function noteModuleRun(findings, moduleType){
  const key = ASSESS_MODULE_ALIAS[moduleType] || moduleType;
  const c = (COVERAGE_CATALOG[key] || COVERAGE_GENERIC)[0];
  noteCheck(findings, c.id, 'motor local de Vigía');
}
function isLimitationFinding(f){
  if(!f) return false;
  if(f.role === 'limitation' || LIMITATION_IDS.has(f.id)) return true;
  if(f.role === 'signal') return false;
  if(f.sev !== 'low' && f.sev !== 'ok') return false;   // una limitación con gravedad media/alta es, además, una señal
  if(NOT_A_LIMITATION_IDS.has(f.id)) return false;
  const st = f.evidence && f.evidence.state;
  return !!st && LIMITING_STATES.has(st);
}
const EVIDENCE_BASIS_LABEL = { local_heuristic:'Heurística local', reputation:'Reputación', external_observation:'Observación externa' };
// reputation = opinión/listado de un tercero (DNSBL, historial urlscan); external_observation = dato medido en la red
// en este análisis (DNS, RDAP, CT, TLS, STUN, claves DKIM/registros SPF-DMARC); el resto es heurística local sobre lo pegado/subido.
const EXTERNAL_OBSERVATION_ID_RE = /^(?:dns|ct|webrtc)\.|^ip\.rdap_|^email\.(?:spf_(?:published|missing)|dmarc_(?:published|missing|alignment)|dkim_(?:valid|invalid|expired|unverifiable|timestamp_future))/;
function findingBasis(f){
  if(f && EVIDENCE_BASIS_LABEL[f.basis]) return f.basis;
  const id = (f && f.id) || '';
  if(/^reputation\./.test(id)) return 'reputation';
  if(EXTERNAL_OBSERVATION_ID_RE.test(id)) return 'external_observation';
  return 'local_heuristic';
}

function collapseCorrelatedFindings(findings){
  const severityRank = { high:3, med:2, low:1 };
  const groups = new Map();
  findings.forEach((f, i)=>{
    if(f.sev==='ok') return;
    if(isLimitationFinding(f)) return; // v210: «no se pudo comprobar X» es cobertura, no riesgo (ver assessFindings)
    const key = f.evidenceGroup || ('__independiente__'+i); // sin evidenceGroup = su propio grupo, sin cambios de comportamiento
    if(!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  });
  const representative = [];
  for(const members of groups.values()){
    members.sort((a,b)=>(severityRank[b.sev]||0)-(severityRank[a.sev]||0));
    representative.push(members[0]); // solo la voz más fuerte de cada hecho subyacente
  }
  return representative;
}
function computeScore(findings){
  const seen = {};
  let score = 0;
  collapseCorrelatedFindings(findings).forEach(f=>{
    const n = seen[f.sev] || 0;
    score += SEVERITY_WEIGHT[f.sev] * Math.pow(SEVERITY_DECAY, n);
    seen[f.sev] = n + 1;
  });
  return Math.min(100, Math.round(score));
}

/* ---------------- Clasificación en 3 dimensiones (Amenaza / Autenticidad / Privacidad) ----------------
   Propuesta de un experto en la auditoría UX/UI: separar "riesgo de amenaza" de "exposición de
   privacidad" y de "autenticidad/procedencia", en vez de sumarlo todo a un único score. Esta función
   clasifica cada hallazgo SIN tocar todavía computeScore/renderVerdict/el historial — es la base para
   decidir esa parte por separado, no la implementación final de los 3 veredictos.

   'threat'        = malware, phishing, ejecución de código, suplantación activa, manipulación.
   'authenticity'  = identidad del dominio/editor, firma, procedencia, autenticación del correo.
   'privacy'       = trackers, analítica, permisos, telemetría, EXIF — SIN ser necesariamente malicioso.
   null            = decidido dejar sin clasificar (conversación con el usuario, sin criterio
                     determinante claro): reputación de una app en tienda (sin actualizaciones
                     recientes / pocas valoraciones). Homógrafos/imitación de marca SÍ se decidió:
                     'threat' (es la intención de engaño lo relevante, no la identidad en sí). Mientras
                     quede null, se trata como 'threat' por defecto (comportamiento actual, sin cambios)
                     en cualquier futuro cálculo por dimensión. */
const DIM_PENDING_PATTERNS = [
  /sin actualizaciones desde hace/i, /muy pocas valoraciones/i,
];
const DIM_PRIVACY_PATTERNS = [
  /rastreador/i, /metadatos exif con datos de ubicación gps/i, /tarjeta de contacto/i,
  /permiso\(s\) de privacidad/i, /permiso\(s\) sensible\(s\)/i, /permisos de muy alto impacto/i,
  /permiso\(s\) peligroso\(s\)/i, /permisos incoherentes con la categoría/i,
  /sdk de publicidad/i, /firebase \(google\)/i, /sdk social/i, // LIB_CAT_LABEL, sub-módulo "Conexiones de red"
];
const DIM_AUTHENTICITY_PATTERNS = [
  /spf|dkim|dmarc|authentication-results/i, /rdap|whois|registrador|nameservers|servidores de nombres/i,
  /registros a:|registros dns|nxdomain|no aparece registrado/i, /asn \/ organización/i,
  /meta-inf|firma\)|certificado de firma|certificado de depuración|certificado caducado|apk signing block/i,
  /firma digital \(authenticode\)|declara una firma digital/i,
  /info\.plist|bundle id|perfil de aprovisionamiento|distribución empresarial|build de desarrollo|framework\(s\) embebido/i,
  /editor\/desarrollador no especificado/i, /return-path|responder a.*apunta/i,
];
const DIM_THREAT_OVERRIDE_PATTERNS = [
  /combinación sms \+ contactos/i,               // se separa del resto de "permisos": patrón de spyware, no privacidad
  /empaquetador\/protector|instrumentación\/hooking/i, // toca el mismo binario firmado, pero es evasión activa
  // Homógrafos / imitación de marca — decidido con el usuario: 'threat', no 'authenticity'
  // (lo relevante es la intención de engaño, no la identidad del dominio/editor en sí).
  /dominio internacionalizado \(punycode\)/i, /mezcla de alfabetos/i, /sin homógrafos/i,
  /imita a la marca/i, /imitación del dominio/i, /nombre de marca .* dentro de un dominio ajeno/i,
  /no imita ninguna marca/i, /el nombre mostrado imita/i, /el dominio del remitente imita/i,
  /remitente muy parecido a la marca/i, /nombre de marca conocida fuera de canal oficial/i,
  /marca .* en un correo gratuito genérico/i,
];
function classifyDimension(title, moduleDefault){
  for(const re of DIM_PENDING_PATTERNS) if(re.test(title)) return null;
  for(const re of DIM_THREAT_OVERRIDE_PATTERNS) if(re.test(title)) return 'threat';
  for(const re of DIM_PRIVACY_PATTERNS) if(re.test(title)) return 'privacy';
  for(const re of DIM_AUTHENTICITY_PATTERNS) if(re.test(title)) return 'authenticity';
  return moduleDefault;
}
// Valor por defecto por módulo cuando el título no coincide con ningún patrón explícito de arriba.
const DIM_MODULE_DEFAULT = {
  url:'threat', ip:'privacy', email:'threat', app:'threat', sms:'threat', telefono:'threat',
  imagen:'threat', documento:'threat', qr:'threat', ejecutable:'threat', comprimido:'threat',
};

// Privacidad usa pesos y decaimiento propios: la fórmula de Amenaza (34/16/6, decae x0,6) está
// calibrada para que un solo 'high' domine el resultado. Los hallazgos de Privacidad son casi
// siempre 'low' A PROPÓSITO (varios trackers distintos, ninguno "grave" por separado) — con la
// fórmula de Amenaza, 5 trackers seguirían pareciendo "poco importante". Aquí, en cambio, cada
// hallazgo adicional pesa más y decae más despacio, porque lo relevante es la ACUMULACIÓN de
// piezas de datos que salen hacia terceros, no la gravedad de una sola.
const PRIVACY_SEVERITY_WEIGHT = { high:30, med:20, low:12, ok:0 };
const PRIVACY_SEVERITY_DECAY = 0.75;
function computePrivacyScore(findings){
  const seen = {}; let score = 0;
  collapseCorrelatedFindings(findings).forEach(f=>{
    const n = seen[f.sev] || 0;
    score += PRIVACY_SEVERITY_WEIGHT[f.sev] * Math.pow(PRIVACY_SEVERITY_DECAY, n);
    seen[f.sev] = n + 1;
  });
  return Math.min(100, Math.round(score));
}

/* ======================================================================================
   v222 — Risk & Coverage Engine II (VIGIA_ROADMAP_v214.md)
   1) Registro de reglas versionado: la dimensión de cada hallazgo sale de su dim explícito o de su ID (exacto o espacio de
      nombres), NO del texto traducido del título. classifyDimension() por título queda solo como reserva para hallazgos sin ID.
   2) Veredictos separados: Amenaza, Autenticidad y Privacidad se valoran por separado. El titular (anillo) = Amenaza +
      Autenticidad; la Privacidad nunca suma al titular de «peligro» (permisos y rastreadores no son malware). Excepción
      deliberada: los módulos de red (IP/WebRTC), cuya finalidad ES la exposición de privacidad, conservan su cálculo.
   3) Registro de comprobaciones por módulo con seis estados y cobertura local separada de la externa.
   Las puntuaciones ordenan señales; no son probabilidades.
   ====================================================================================== */
const RISK_RULES_VERSION = '2026.12.19-v231';
// Dimensión por defecto de cada espacio de nombres de ID (prefijo antes del primer punto). Es la dimensión que ya tenían estos
// hallazgos por el valor por defecto de su módulo; ahora depende del ID y no del módulo ni del texto.
const RULE_DIM_BY_NAMESPACE = Object.freeze({
  ip:'privacy', webrtc:'privacy',
  url:'threat', dns:'threat', ct:'threat', reputation:'threat', external:'threat', email:'threat', apk:'threat', ipa:'threat',
  manifest:'threat', dex:'threat', netconn:'threat', sms:'threat', phone:'threat', file:'threat', script:'threat', ooxml:'threat',
  image:'threat', qr:'threat', correlation:'threat', action_chain:'threat', unicode:'threat', ocr:'threat'
});
// Excepciones por ID exacto (antes se decidían por el texto del título).
const RULE_DIM_BY_ID = Object.freeze({
  'netconn.known_tracker':'privacy', 'qr.vcard_contact':'privacy', 'ipa.plist_partial':'authenticity', 'file.pe_no_signature':'authenticity'
});
// Devuelve la dimensión de un hallazgo y de dónde sale: explicit | registry_id | registry_namespace | legacy_title | module_default.
function resolveFindingDimension(f, moduleDefault){
  if(f && f.dim !== undefined) return { dim: f.dim || 'threat', source: 'explicit' };
  const id = f && typeof f.id === 'string' ? f.id : '';
  if(id){
    if(Object.prototype.hasOwnProperty.call(RULE_DIM_BY_ID, id)) return { dim: RULE_DIM_BY_ID[id], source: 'registry_id' };
    const ns = id.split('.')[0];
    if(Object.prototype.hasOwnProperty.call(RULE_DIM_BY_NAMESPACE, ns)) return { dim: RULE_DIM_BY_NAMESPACE[ns], source: 'registry_namespace' };
  }
  if(f && f.title){
    const d = classifyDimension(f.title, moduleDefault);
    return { dim: d || 'threat', source: d === moduleDefault ? 'module_default' : 'legacy_title' };
  }
  return { dim: moduleDefault || 'threat', source: 'module_default' };
}
// Módulos cuyo titular SÍ incluye la privacidad (su propósito es la exposición de red).
const HEADLINE_INCLUDES_PRIVACY = new Set(['ip']);
// Reparte los hallazgos de un análisis en las 3 dimensiones y calcula su puntuación. Cada dimensión solo «aplica» (se muestra)
// si el análisis tiene al menos un hallazgo clasificado ahí — aunque sea 'ok'.
function computeDimensionScores(findings, moduleType){
  const moduleDefault = DIM_MODULE_DEFAULT[moduleType] || 'threat';
  const buckets = { threat:[], authenticity:[], privacy:[] };
  const sources = { explicit:0, registry_id:0, registry_namespace:0, legacy_title:0, module_default:0 };
  const fallbackIds = [];
  findings.forEach(f=>{
    const r = resolveFindingDimension(f, moduleDefault);
    sources[r.source]++;
    if(r.source === 'legacy_title' || r.source === 'module_default') fallbackIds.push((f && f.id) || null);
    (buckets[r.dim] || buckets.threat).push(f);
  });
  const headlineList = buckets.threat.concat(buckets.authenticity, HEADLINE_INCLUDES_PRIVACY.has(moduleType) ? buckets.privacy : []);
  return {
    threatScore: computeScore(buckets.threat),
    authenticityScore: computeScore(buckets.authenticity),
    privacyScore: computePrivacyScore(buckets.privacy),
    headlineScore: computeScore(headlineList),
    hasThreat: buckets.threat.length > 0,
    hasAuthenticity: buckets.authenticity.length > 0,
    hasPrivacy: buckets.privacy.length > 0,
    classification: { rulesVersion: RISK_RULES_VERSION, sources, fallbackIds }
  };
}
function computeHeadlineScore(findings, moduleType){
  const list = Array.isArray(findings) ? findings.filter(Boolean) : [];
  return computeDimensionScores(list, ASSESS_MODULE_ALIAS[moduleType] || moduleType).headlineScore;
}
const DIMENSION_LEVELS = Object.freeze({
  threat:       ['Sin señales de amenaza', 'Señales leves', 'Conviene revisarlo', 'Señales de peligro'],
  authenticity: ['Sin señales de identidad dudosa', 'Dudas leves sobre la identidad', 'La identidad conviene verificarla', 'La identidad no cuadra'],
  privacy:      ['Sin exposición destacada', 'Exposición limitada', 'Exposición notable', 'Exposición alta']
});
function dimensionLevel(score){ return score <= 0 ? 0 : (score < 15 ? 1 : (score < 35 ? 2 : 3)); }
function dimensionVerdict(dim, score, applies){
  if(!applies) return { dim, applies:false, score:0, level:null, label:'No aplica a este análisis' };
  const lv = dimensionLevel(score);
  return { dim, applies:true, score, level:['none','low','medium','high'][lv], label:DIMENSION_LEVELS[dim][lv] };
}

/* ---- Registro de comprobaciones por módulo (v222) ----
   Seis estados: completada, parcial, no solicitada, no aplicable, fallida, no soportada.
   · baseline = comprobación local que el módulo ejecuta siempre al analizar (declarada en este catálogo, no deducida de que no haya hallazgos).
   · optin    = comprobación que requiere permiso/red: sin evidencia → «no solicitada» (nunca «completada»).
   · «parcial/fallida/no soportada» solo salen de hallazgos de limitación reales con su estado. Una comprobación con hallazgos
     no limitantes cuenta como completada.
   La cobertura LOCAL (lo que Vigía mira en el dispositivo) y la EXTERNA (consultas opcionales a terceros) se informan por separado. */
const COVERAGE_STATES = Object.freeze(['completed','partial','not_requested','not_applicable','failed','unsupported','not_run']);
const COVERAGE_STATE_LABEL = Object.freeze({ completed:'Completada', partial:'Parcial', not_requested:'No solicitada', not_applicable:'No aplicable', failed:'Fallida', unsupported:'No soportada', not_run:'No ejecutada' });
const COVERAGE_CATALOG = Object.freeze({
  url: [
    { id:'url.local', label:'Estructura, dominio y marca de la URL', scope:'local', mode:'baseline', ids:/^(?:url|unicode|action_chain|correlation)\./ },
    { id:'url.dns', label:'Resolución DNS', scope:'external', mode:'optin', ids:/^dns\.(?!tls_)/ },
    { id:'url.tls', label:'Certificado TLS y transparencia (CT)', scope:'external', mode:'optin', ids:/^(?:dns\.tls_|ct\.)/ },
    { id:'url.rdap', label:'RDAP / WHOIS', scope:'external', mode:'optin', ids:/^ip\.rdap_/ },
    { id:'url.ipgeo', label:'Organización de la IP', scope:'external', mode:'optin', ids:/^dns\.asn_/ },
    { id:'url.redirects', label:'Cadena de redirecciones', scope:'external', mode:'optin', ids:/^redirect\./ },
    { id:'url.reputation', label:'Reputación de terceros', scope:'external', mode:'optin', ids:/^(?:reputation|external)\./ }
  ],
  ip: [
    { id:'ip.local', label:'Formato y tipo de dirección', scope:'local', mode:'baseline', ids:/^ip\.(?!rdap_)/ },
    { id:'ip.webrtc', label:'Candidatos WebRTC del navegador', scope:'local', mode:'baseline', ids:/^webrtc\./, appliesRe:/^webrtc\./ },
    { id:'ip.rdap', label:'RDAP / WHOIS', scope:'external', mode:'optin', ids:/^ip\.rdap_/ },
    { id:'ip.reputation', label:'Reputación de terceros', scope:'external', mode:'optin', ids:/^(?:reputation|external)\./ }
  ],
  email: [
    { id:'email.local', label:'Cabeceras, remitente y texto del correo', scope:'local', mode:'baseline', ids:/^(?:email\.(?!(?:spf|dkim|dmarc))|unicode\.|ocr\.|correlation\.)/ },
    { id:'email.links', label:'Enlaces y adjuntos', scope:'local', mode:'baseline', ids:/^(?:email\.links_found$|(?:url|file|script|ooxml)\.)/, appliesRe:/^(?:url|file|script|ooxml)\./ },
    { id:'email.auth', label:'SPF / DKIM / DMARC (consulta DNS)', scope:'external', mode:'optin', ids:/^email\.(?:spf|dkim|dmarc)/ },
    { id:'email.reputation', label:'Reputación de terceros', scope:'external', mode:'optin', ids:/^(?:reputation|external|dns)\./ }
  ],
  app: [
    { id:'app.local', label:'Manifiesto, permisos, firma y código', scope:'local', mode:'baseline', ids:/^(?:apk|ipa|manifest|dex|netconn|file|app)\./ },
    { id:'app.reputation', label:'Reputación y tienda (consulta opcional)', scope:'external', mode:'optin', ids:/^(?:reputation|external|dns|ip)\./ }
  ],
  sms: [
    { id:'sms.local', label:'Texto, remitente, enlaces y números', scope:'local', mode:'baseline', ids:/^(?:sms|phone|url|unicode|action_chain)\./ },
    { id:'sms.reputation', label:'Reputación de dominios (consulta opcional)', scope:'external', mode:'optin', ids:/^(?:reputation|external|dns)\./ }
  ],
  telefono: [
    { id:'tel.local', label:'Formato, prefijo y numeración', scope:'local', mode:'baseline', ids:/^(?:phone|sms)\./ },
    { id:'tel.reputation', label:'Reportes comunitarios (consulta manual)', scope:'external', mode:'optin', ids:/^(?:reputation|external)\./ }
  ],
  qr: [
    { id:'qr.read', label:'Contenido del código QR', scope:'local', mode:'baseline', ids:/^(?!(?:url|reputation|external|dns|ip)\.)/ },
    { id:'qr.link', label:'Revisión del enlace (sin abrirlo)', scope:'local', mode:'baseline', ids:/^url\./, appliesRe:/url/ },
    { id:'qr.reputation', label:'Reputación (consulta opcional)', scope:'external', mode:'optin', ids:/^(?:reputation|external|dns|ip)\./ }
  ],
  documento: [
    { id:'file.local', label:'Estructura y contenido del archivo', scope:'local', mode:'baseline', ids:/^(?:file|script|ooxml|image|qr|url|unicode|ocr|action_chain|correlation)\./ },
    { id:'file.hash', label:'Archivo conocido por hash (consulta opcional)', scope:'external', mode:'optin', ids:/^(?:reputation|external)\./ }
  ]
});
const COVERAGE_GENERIC = [{ id:'generic.local', label:'Análisis local', scope:'local', mode:'baseline', ids:/./ }];
function buildCoverageRegistry(list, moduleKey, runs){
  runs = runs || list.checkRuns || {};
  const cat = COVERAGE_CATALOG[moduleKey] || COVERAGE_GENERIC;
  const claimed = new Set();
  const origen = list.coverageOrigin || {};
  const clase = String(origen.detail || '').replace(/\s*\([^)]*\)/g, '');
  const rotulo = c => c.id === 'qr.read' && clase ? c.label + ' · ' + clase
    : origen.type === 'app_manual' && c.id === 'app.local' ? 'Solo los datos que has indicado; ' + (origen.perms ? 'permisos declarados por ti' : 'permisos desconocidos') + '; sin paquete analizado' : c.label;
  const checks = cat.map(c=>{
    const matched = list.filter(f => f && typeof f.id === 'string' && c.ids.test(f.id));
    matched.forEach(f => claimed.add(f));
    const lims = matched.filter(limitsCoverage), run = runs[c.id] || (c.id === 'qr.read' || (c.id === 'qr.link' && /^Enlace/.test(clase)) ? { state:'completed', source:'motor local de Vigía' } : undefined);
    let state, basis, note = null;
    if(lims.length){
      const sts = lims.map(f => f.evidence && f.evidence.state);
      state = (sts.indexOf('error') >= 0 || lims.some(f => FAILED_IDS.has(f.id))) ? 'failed' : (sts.every(x => x === 'unsupported') ? 'unsupported' : 'partial');
      basis = lims.every(f => f.id === 'email.from_header_unrecognized') ? 'ejecutada; falta el remitente' : 'limitación declarada'; note = limitationTitle(lims[0]) || null;
    }
    else if(c.appliesRe && !run && !matched.length){ state = 'not_applicable'; basis = 'sin elementos de este tipo'; }
    else if(matched.length){ state = 'completed'; basis = 'con resultados'; }
    else if(run){ state = run.state; note = run.note || null; basis = c.mode === 'optin' ? 'consultada a petición' : 'ejecutada, sin hallazgos'; }
    else if(c.mode === 'optin'){ state = 'not_requested'; basis = 'opcional, no consultada'; }
    else { state = 'not_run'; basis = 'sin constancia de ejecución'; }
    const size = lims.map(f => f.evidence || {}).find(e => e.analyzed != null || e.analyzed_chars != null) || {};
    return { id:c.id, label:rotulo(c), scope:c.scope, mode:c.mode, state, basis, findings:matched.length, note,
      source: run ? run.source : (matched.length ? 'hallazgos del análisis' : null),
      examined: size.analyzed != null ? size.analyzed : (size.analyzed_chars != null ? size.analyzed_chars : null),
      total: size.total != null ? size.total : (size.original_chars != null ? size.original_chars : null) };
  });
  const orphan = list.filter(f => limitsCoverage(f) && !claimed.has(f));
  if(orphan.length) checks.push({ id:'other_limitations', label:'Otras comprobaciones', scope:'local', mode:'baseline', state:'partial', basis:'limitación declarada', findings:orphan.length, note:limitationTitle(orphan[0]) || null, source:'hallazgos del análisis', examined:null, total:null });
  const worst = (arr) => arr.some(c => c.state === 'failed' || c.state === 'unsupported' || c.state === 'partial' || c.state === 'not_run');
  const local = checks.filter(c => c.scope === 'local'), ext = checks.filter(c => c.scope === 'external');
  return {
    checks,
    local: !list.length ? 'unavailable' : (worst(local) ? 'partial' : 'complete'),
    external: worst(ext) ? 'partial' : (ext.some(c => c.state === 'completed') ? 'complete' : 'not_requested')
  };
}

/* v210 — valoración completa de un análisis: riesgo, cobertura, evidencia y limitaciones por separado. */
const ASSESS_MODULE_ALIAS = { apps:'app', 'email-remitente':'email', netlog:'app', webrtc:'ip', archivos:'documento' };
function assessFindings(findings, moduleType){
  const list = Array.isArray(findings) ? findings.filter(Boolean) : [];
  const moduleKey = findings && findings.coverageOrigin && findings.coverageOrigin.type === 'qr' ? 'qr' : ASSESS_MODULE_ALIAS[moduleType] || moduleType;
  const limitations = list.filter(limitsCoverage);
  const signals = list.filter(f => f.sev !== 'ok' && !isLimitationFinding(f));
  const dims = computeDimensionScores(list, moduleKey);
  const combined = computeScore(list);   // suma de todas las dimensiones: solo informativa/compatibilidad; NO es el titular
  const headline = dims.headlineScore;   // Amenaza + Autenticidad (+ Privacidad solo en módulos de red)
  const basis = { local_heuristic:0, reputation:0, external_observation:0 };
  list.forEach(f => { if(!isLimitationFinding(f)) basis[findingBasis(f)]++; });
  list.coverageOrigin = findings && findings.coverageOrigin;
  const registry = buildCoverageRegistry(list, moduleKey, findings && findings.checkRuns);
  // La cobertura global sigue la regla de v210/v221 (hay limitaciones declaradas ⇒ parcial); el registro la desglosa en comprobaciones.
  const incomplete = limitations.length > 0 || registry.local === 'partial' || registry.external === 'partial';
  const coverageState = !list.length ? 'unavailable' : (incomplete ? 'partial' : 'complete');
  // Indeterminado: sin señales Y sin cobertura completa (o sin ningún dato). «Sin señales» exige haber podido mirar todo.
  // v226: el estado del destino no depende del número; bajo el umbral de peligro un destino oculto es no concluyente.
  const destination = list.some(f => f.id === 'url.destination_unknown') ? 'unknown' : null;
  const status = (destination && headline < 35) ? 'indeterminate' : (signals.length ? 'signals' : ((!list.length || incomplete) ? 'indeterminate' : 'no_signals'));
  const verdicts = {
    threat: dimensionVerdict('threat', dims.threatScore, dims.hasThreat),
    authenticity: dimensionVerdict('authenticity', dims.authenticityScore, dims.hasAuthenticity),
    privacy: dimensionVerdict('privacy', dims.privacyScore, dims.hasPrivacy)
  };
  // Solo privacidad: el titular no sube, pero tampoco se declara «sin señales» (hay exposición que revisar).
  const privacyConcern = status === 'signals' && headline === 0 && dims.privacyScore >= 15 && !HEADLINE_INCLUDES_PRIVACY.has(moduleKey);
  let driver = null;
  if(headline > 0) driver = (dims.threatScore === 0 && dims.authenticityScore > 0) ? 'authenticity' : 'threat';
  else if(dims.privacyScore > 0) driver = 'privacy';
  return {
    status, destination, combined, headline, dims, driver, verdicts, privacyConcern,
    rulesVersion: RISK_RULES_VERSION, classification: dims.classification,
    coverage: {
      state: coverageState, local: registry.local, external: registry.external, checks: registry.checks,
      limitations: limitations.map(f => ({ id:f.id || null, title:limitationTitle(f), state:(f.evidence && f.evidence.state) || null }))
    },
    evidence: { signals: signals.length, checks_ok: list.filter(f => f.sev === 'ok' && !isLimitationFinding(f)).length, basis }
  };
}
const INDETERMINATE_ACTIONS = [
  'Que no hayamos encontrado señales no significa que sea seguro: una parte del análisis no se pudo completar.',
  'Compruébalo por otro medio de confianza (la web o el teléfono oficiales que ya conoces) antes de continuar.',
  'Si tienes dudas, no abras, instales ni respondas todavía.'
];
const DESTINATION_ACTIONS = [
  'No sabemos a dónde lleva este enlace. No lo abras sin verificarlo.',
  'Entra por la app o la web oficial que ya conoces, no por el enlace recibido.'
];
const PRIVACY_ACTIONS = [
  'Estos avisos son de permisos y privacidad: por sí solos no demuestran que sea dañino, pero no los des por buenos sin mirarlos.',
  'Revisa qué datos pide o comparte (permisos, rastreadores, ubicación) y decide si te compensa.',
  'Si algo no encaja con lo que se supone que hace, desactiva ese permiso o no lo uses.'
];
function renderAssessmentPanel(findings, moduleType){
  const list = Array.isArray(findings) ? findings.filter(Boolean) : [];
  if(!list.length) return '';
  // filter() pierde el registro no enumerable checkRuns de la matriz original.
  const a = assessFindings(findings, moduleType);
  const rows = ['threat','authenticity','privacy'].filter(k => a.verdicts[k].applies)
    .map(k => ({threat:'Amenaza', authenticity:'Autenticidad', privacy:'Privacidad'}[k]) + ' <b>' + a.dims[k + 'Score'] + '</b>/100 · ' + escapeHtml(a.verdicts[k].label));
  const n = a.coverage.limitations.length;
  const covLocal = a.coverage.local === 'complete' ? 'completadas las comprobaciones locales que Vigía declara' : (a.coverage.local === 'partial' ? ('parcial · ' + n + ' limitación' + (n === 1 ? '' : 'es')) : 'sin datos');
  const covExt = { complete:'con resultados de consultas opcionales', partial:'consultas opcionales incompletas', not_requested:'no solicitada (las consultas externas son opcionales)' }[a.coverage.external];
  const ev = Object.keys(EVIDENCE_BASIS_LABEL).map(k => EVIDENCE_BASIS_LABEL[k] + ' <b>' + a.evidence.basis[k] + '</b>').join(' · ');
  const statusTxt = a.status === 'indeterminate' ? 'No concluyente (sin señales, pero sin cobertura completa)'
    : (a.status === 'no_signals' ? 'Sin señales en lo que se ha comprobado' : (a.evidence.signals + ' señal' + (a.evidence.signals === 1 ? '' : 'es')));
  const lims = a.coverage.limitations.slice(0, 8).map(l => '<li>' + escapeHtml(l.title) + '</li>').join('');
  const checks = a.coverage.checks.map(c => '<li><b>' + escapeHtml(COVERAGE_STATE_LABEL[c.state]) + '</b> · ' + (c.scope === 'external' ? 'externa' : 'local') + ' · '
    + escapeHtml(c.label) + ' <span class="hint">(' + escapeHtml(c.basis) + ')</span></li>').join('');
  const cl = a.classification, fb = cl.fallbackIds.length;
  return '<div class="assess-panel only-avanzado">'
    + '<h3>Cómo se ha valorado</h3>'
    + '<div class="assess-row"><span>Veredictos</span><span>' + (rows.join(' · ') || 'sin señales de riesgo') + '</span></div>'
    + '<div class="assess-row"><span>Titular</span><span>Amenaza + Autenticidad' + (HEADLINE_INCLUDES_PRIVACY.has(ASSESS_MODULE_ALIAS[moduleType] || moduleType) ? ' + Privacidad (módulo de red)' : '; la Privacidad se valora aparte y no suma al titular') + ' · <b>' + a.headline + '</b>/100</span></div>'
    + '<div class="assess-row"><span>Resultado</span><span>' + statusTxt + '</span></div>'
    + '<div class="assess-row"><span>Cobertura local</span><span>' + covLocal + '</span></div>'
    + '<div class="assess-row"><span>Cobertura externa</span><span>' + covExt + '</span></div>'
    + '<div class="assess-row"><span>Origen de la evidencia</span><span>' + ev + '</span></div>'
    + '<div class="assess-lim"><b>Registro de comprobaciones</b><ul>' + checks + '</ul></div>'
    + (lims ? '<div class="assess-lim"><b>Qué no se pudo comprobar</b> (no suma riesgo):<ul>' + lims + '</ul></div>' : '')
    + '<p class="hint assess-note">Reglas v' + escapeHtml(a.rulesVersion) + ' · ' + (cl.sources.explicit + cl.sources.registry_id + cl.sources.registry_namespace) + ' de ' + list.length + ' hallazgos clasificados por regla explícita'
    + (fb ? ' y ' + fb + ' por reserva (módulo/título)' : '') + '. Las puntuaciones ordenan señales; no son una probabilidad de que algo sea fraudulento ni de que sea seguro. Cobertura «declarada por el módulo» significa que el módulo ejecuta esa comprobación siempre, no que se haya verificado todo lo posible.</p>'
    + '</div>';
}

function renderDimBar(name, score, fill){
  return `<div class="dim-bar">
    <div class="dim-bar-head"><span>${name}</span><span style="color:${fill};font-weight:600;">${score}/100</span></div>
    <div class="dim-bar-track"><div class="dim-bar-fill" style="width:${score}%;background:${fill};"></div></div>
  </div>`;
}
// Piloto: barras de Autenticidad/Privacidad para acompañar al anillo de Amenaza. Cada una solo
// aparece si esa dimensión tiene datos en ESTE análisis concreto (decisión ya hablada).
// Punto 44 del experto: "Autenticidad 34/100" puede confundir más que ayudar en modo Sencillo —
// estas barras (el bloque entero, ambas si las hay) solo se muestran en modo Técnico, vía
// only-avanzado (misma clase CSS que ya oculta el resto del contenido técnico, sin re-render).
function renderDimensionBars(dims){
  const rows = [];
  if(dims.hasAuthenticity) rows.push(renderDimBar('Autenticidad', dims.authenticityScore, scoreLabel(dims.authenticityScore).fill));
  if(dims.hasPrivacy) rows.push(renderDimBar('Privacidad', dims.privacyScore, scoreLabel(dims.privacyScore).fill));
  if(!rows.length) return '';
  return `<div class="dim-bars mt only-avanzado">${rows.join('')}</div>`;
}
/* ---------------- Modo Sencillo / Técnico de resultados (nombres internos siguen siendo basico/avanzado) ---------------- */
// Global, persistido, con acceso rápido desde cada resultado. Por defecto "sencillo"
// (público objetivo no técnico); nunca se recalcula ni se vuelve a guardar en el
// historial al cambiar de modo — es puramente una capa de visibilidad CSS
// (.only-basico / .only-avanzado) sobre contenido ya renderizado, así que alternar
// modo es instantáneo y no duplica entradas de historial ni relanza análisis.
function getResultMode(){
  try{ return localStorage.getItem('vigia_result_mode') === 'avanzado' ? 'avanzado' : 'basico'; }catch(e){ return 'basico'; }
}
function setResultMode(mode){
  try{ localStorage.setItem('vigia_result_mode', mode); }catch(e){}
  document.body.classList.toggle('mode-avanzado', mode === 'avanzado');
  document.querySelectorAll('.mode-switch-btn[data-mode]').forEach(b=>b.classList.toggle('active', b.dataset.mode===mode));
}
function toggleResultMode(){
  setResultMode(getResultMode()==='avanzado' ? 'basico' : 'avanzado');
}

// Apariencia (Claro/Oscuro): Claro es el tema accesible nuevo y ahora el predeterminado;
// Oscuro es el aspecto original de Vigía, disponible como opción secundaria. Mismo patrón
// que getResultMode/setResultMode (localStorage + clase en <body> + botones .mode-switch-btn),
// pero con su propia clave y su propio atributo data-theme para no interferir con el toggle
// de nivel de detalle, que comparte la misma clase de botón.
function getColorTheme(){
  try{ return localStorage.getItem('vigia_color_theme') === 'oscuro' ? 'oscuro' : 'claro'; }catch(e){ return 'claro'; }
}
function setColorTheme(theme){
  try{ localStorage.setItem('vigia_color_theme', theme); }catch(e){}
  document.body.classList.toggle('theme-dark', theme === 'oscuro');
  document.querySelectorAll('.mode-switch-btn[data-theme]').forEach(b=>b.classList.toggle('active', b.dataset.theme===theme));
  const toggleBtn = document.getElementById('theme-toggle-btn');
  if(toggleBtn){
    toggleBtn.innerHTML = `<svg aria-hidden="true"><use href="#${theme === 'oscuro' ? 'icon-sun' : 'icon-moon'}"></use></svg>`;
    toggleBtn.title = theme === 'oscuro' ? 'Cambiar a modo claro' : 'Cambiar a modo oscuro';
    toggleBtn.setAttribute('aria-label', toggleBtn.title);
  }
  const themeMeta = document.getElementById('theme-color-meta');
  if(themeMeta) themeMeta.setAttribute('content', theme === 'oscuro' ? '#0A0F1A' : '#F8F7F2');
  const colorSchemeMeta = document.getElementById('color-scheme-meta');
  if(colorSchemeMeta) colorSchemeMeta.setAttribute('content', theme === 'oscuro' ? 'dark' : 'light');
  const appleStatusBarMeta = document.getElementById('apple-status-bar-meta');
  if(appleStatusBarMeta) appleStatusBarMeta.setAttribute('content', theme === 'oscuro' ? 'black-translucent' : 'default');
}
function toggleColorTheme(){
  setColorTheme(getColorTheme()==='oscuro' ? 'claro' : 'oscuro');
}
document.getElementById('theme-toggle-btn').addEventListener('click', toggleColorTheme);
document.querySelectorAll('.mode-switch-btn[data-theme]').forEach(btn=>{
  btn.addEventListener('click', ()=>setColorTheme(btn.dataset.theme));
});

// Tamaño de texto (Ajustes → Apariencia): Normal/Grande/Muy grande. Mismo patrón que
// getColorTheme/setColorTheme (localStorage + clase en <body> + botones .mode-switch-btn),
// pero con su propia clave y su propio atributo data-textsize. La clase en <body> solo
// cambia --fs-scale (ver :root); las 126 declaraciones font-size del CSS ya están escritas
// como calc(Npx * var(--fs-scale)), así que toda la app escala a la vez sin tocar cada sitio.
function getTextSize(){
  const v = (()=>{ try{ return localStorage.getItem('vigia_text_size'); }catch(e){ return null; } })();
  return (v === 'grande' || v === 'xgrande') ? v : 'normal';
}
function setTextSize(size){
  try{ localStorage.setItem('vigia_text_size', size); }catch(e){}
  document.body.classList.toggle('text-large', size === 'grande');
  document.body.classList.toggle('text-xlarge', size === 'xgrande');
  document.querySelectorAll('.mode-switch-btn[data-textsize]').forEach(b=>b.classList.toggle('active', b.dataset.textsize===size));
}
document.querySelectorAll('.mode-switch-btn[data-textsize]').forEach(btn=>{
  btn.addEventListener('click', ()=>setTextSize(btn.dataset.textsize));
});

// "Qué hacer" por nivel de riesgo y módulo — texto genérico y corto, revisado a mano
// para los 5 módulos (a diferencia de la lista de señales simplificadas, que de
// momento solo está reescrita módulo a módulo empezando por URLs; ver ACTION_CHECKLISTS
// más abajo vs. el campo "basic" de cada finding).
//
// v174 (cierre del pendiente de v173, punto 13 del prompt del experto — "aplicar la misma
// arquitectura conceptual al resto de módulos"): los niveles "bajo"/"ninguno" de los 5
// módulos originales abrían literalmente con "No se han detectado señales...", repitiendo
// el propio resultado que el veredicto ya acaba de decir — justo la regla general que el
// punto 6 del documento prohíbe ("no repetir el mismo mensaje en Resultado y Qué hacer
// ahora"), y que en v173 solo se había corregido para Teléfono. Reescritos con el mismo
// patrón ya validado ahí ("Puedes X con normalidad, pero..."). De paso, "bajo" en `url`
// decía "confirma el remitente" — una frase de correo/SMS copiada por error a un enlace,
// que no tiene remitente; corregido a "confirma que viene de quien dice venir".
// v176 (prompt "Normalización definitiva de resultados", punto 1: "'Puedes abrir el enlace
// con normalidad' es demasiado categórico. Debe sustituirse por una recomendación proporcional
// al nivel de evidencia" — y punto 10, ejemplo verde textual exacto): "ninguno" de `url`
// reescrito con el texto literal del documento.
// v177 (punto 4.3 del documento "Correcciones UX/UI": "Evitar frases abstractas como
// 'Verifica el origen' si se puede decir exactamente cómo hacerlo"): los niveles "medio" de
// url/email/apps/sms/telefono/email-remitente decían literalmente "Verifica el origen/al
// remitente/el editor por [otro canal/vía]" sin decir CÓMO — la misma abstracción que ya se
// había identificado como problema en v173 (ver comentario de brandUrlActions más abajo) pero
// solo se había resuelto para los casos con marca detectada, no para el fallback genérico de
// "medio". Reescritos con la acción concreta (llamar al número oficial, escribir aparte,
// mirar la ficha de la tienda...), mismo criterio que ya usan brandUrlActions/brandEmailActions.
const ACTION_CHECKLISTS = {
  url: {
    critico: ['No abras el enlace.', 'No introduzcas contraseñas.', 'No introduzcas datos bancarios.'],
    alto:    ['Evita abrir el enlace hasta confirmarlo por otra vía.', 'No introduzcas contraseñas ni datos bancarios en ese enlace.'],
    medio:   ['Antes de abrirlo, confírmalo por otra vía: llama o escribe aparte a quien dice habértelo enviado.', 'No introduzcas datos personales ni de pago sin haber confirmado antes el origen.'],
    bajo:    ['Puedes abrir el enlace, pero confirma primero que viene de quien dice venir.'],
    ninguno: ['No hemos encontrado señales relevantes. Puedes continuar, pero comprueba siempre el origen antes de introducir datos personales.'],
  },
  email: {
    critico: ['No hagas clic en ningún enlace de este correo.', 'No descargues ni abras los archivos adjuntos.', 'No respondas ni facilites ningún dato.'],
    alto:    ['Evita hacer clic en los enlaces o abrir adjuntos hasta confirmarlo.', 'No facilites contraseñas ni datos bancarios.'],
    medio:   ['Antes de actuar, confirma este correo por otra vía: llama o escribe aparte a la persona o empresa que dice haberlo enviado.', 'No introduzcas datos personales desde los enlaces del mensaje.'],
    bajo:    ['Puedes abrir el correo con normalidad, pero revisa el remitente con calma antes de confiar del todo.'],
    ninguno: ['Puedes abrir el correo con normalidad. Aun así, desconfía si te pide algo urgente o inusual.'],
  },
  apps: {
    critico: ['No instales ni sigas usando esta aplicación.', 'Si ya la tienes instalada, desinstálala.', 'Revisa qué permisos le has concedido y revócalos.'],
    alto:    ['Evita instalarla hasta confirmar la identidad real del editor.', 'Si ya la usas, revisa y limita los permisos concedidos.'],
    medio:   ['Antes de confiar en ella, comprueba en su ficha de la tienda quién es el editor real y qué permisos pide.', 'Concede solo los permisos imprescindibles para lo que la app necesita hacer.'],
    bajo:    ['Puedes seguir usándola con normalidad, pero revisa los permisos que pide antes de confiar del todo.'],
    ninguno: ['Puedes instalarla o seguir usándola con normalidad. Aun así, concede solo los permisos que realmente necesite.'],
  },
  sms: {
    critico: ['No respondas a este mensaje ni llames al número.', 'No hagas clic en ningún enlace que incluya.', 'No facilites ningún dato ni código de verificación.'],
    alto:    ['Evita responder o hacer clic en el enlace hasta confirmarlo.', 'No facilites códigos de verificación ni datos bancarios.'],
    medio:   ['Antes de actuar, confirma este mensaje llamando al número oficial de la entidad, no al que aparece en el mensaje.', 'No introduzcas datos personales a partir de este mensaje.'],
    bajo:    ['Puedes seguir con normalidad, pero confirma el origen antes de confiar del todo.'],
    ninguno: ['Puedes seguir con normalidad. Aun así, nunca compartas un código de verificación con nadie.'],
  },
  // v177 (punto 3.3 del documento "Correcciones UX/UI"): el modo "solo remitente" de Correo
  // reutilizaba ACTION_CHECKLISTS.email ("no hagas clic en ningún enlace de este correo",
  // "no descargues ni abras los archivos adjuntos") pese a que ese modo nunca analiza enlaces
  // ni adjuntos — solo una dirección de correo aislada. Texto exacto del documento en el nivel
  // "ninguno"/instrucción de "no responder" en vez de "no abrir enlaces".
  'email-remitente': {
    critico: ['No respondas ni sigas las instrucciones de este remitente hasta comprobar que es legítimo.', 'No facilites contraseñas ni datos bancarios.'],
    alto:    ['Evita responder hasta confirmar la identidad de este remitente por otra vía.', 'No facilites contraseñas ni datos bancarios.'],
    medio:   ['Antes de responder, confirma este remitente llamando o escribiendo aparte a la entidad que dice ser — no respondas a este mismo correo.'],
    bajo:    ['Puedes seguir con normalidad, pero confirma este remitente antes de confiar del todo.'],
    ninguno: ['No hemos encontrado señales relevantes en esta dirección. Aun así, desconfía si te pide algo urgente o inusual.'],
  },
  archivos: {
    critico: ['No abras ni ejecutes este archivo.', 'Si ya lo has abierto, desconecta el dispositivo de la red y analízalo con un antivirus.', 'No lo reenvíes a nadie más.'],
    alto:    ['Evita abrir el archivo hasta analizarlo con un antivirus actualizado.', 'No lo ejecutes ni actives macros si es un documento ofimático.'],
    medio:   ['Analízalo con un antivirus antes de abrirlo con normalidad.', 'Si es un documento, no actives macros ni contenido "editable" sin verificar antes su origen.'],
    bajo:    ['Puedes abrirlo con normalidad, pero conviene analizarlo con un antivirus antes de confiar del todo.'],
    ninguno: ['Puedes abrirlo con normalidad. Aun así, confirma que viene de una fuente que reconoces.'],
  },
  // v177 (punto 3.1 del documento "Correcciones UX/UI"): el módulo de IP reutilizaba
  // ACTION_CHECKLISTS.url ("Puedes abrir el enlace con normalidad...", "No abras el enlace")
  // pese a que una IP no es un enlace y no se abre. Tono del documento: nunca "abrir
  // enlace", hablar de "de dónde procede esta IP" / "confiar en ella".
  ip: {
    critico: ['No continúes con la conexión o servicio hasta comprobar de dónde procede esta IP.', 'No introduzcas contraseñas ni datos bancarios en nada relacionado con ella.'],
    alto:    ['No continúes con la conexión o servicio hasta comprobar de dónde procede esta IP.'],
    medio:   ['Comprueba de dónde procede esta IP antes de confiar en ella.'],
    bajo:    ['No hemos encontrado señales preocupantes en esta IP, pero comprueba de dónde procede si vas a confiar en ella.'],
    ninguno: ['No hemos encontrado señales preocupantes en esta IP. Esto no confirma por sí solo quién la utiliza ni que sea segura.'],
  },
  // v177 (punto 3.2): "Conexiones de red"/Netlog reutilizaba ACTION_CHECKLISTS.apps
  // ("Puedes instalarla o seguir usándola...", "No instales..."), pese a que aquí no se
  // instala nada — se analiza un registro de conexiones ya existente. Habla de conexiones y
  // de qué aplicación las genera, no de instalar.
  netlog: {
    critico: ['Desconfía de la aplicación que genera estas conexiones y revisa sus permisos de red.', 'Si reconoces cuál es, considera desinstalarla o limitar sus permisos de red.'],
    alto:    ['Revisa qué aplicación está realizando estas conexiones antes de confiar en ella.'],
    medio:   ['Revisa qué aplicación está realizando estas conexiones antes de confiar en ella.'],
    bajo:    ['No hemos detectado patrones de conexión especialmente preocupantes, pero revisa qué aplicación las genera si te resulta desconocida.'],
    ninguno: ['No hemos detectado patrones de conexión especialmente preocupantes. Esto no confirma por sí solo que la aplicación sea segura.'],
  },
  // v179 (punto 5 del documento "Correcciones UX/UI" — fila "DNS/WebRTC": "explicar qué se
  // comprueba en términos cotidianos"): el test de fuga WebRTC también reutilizaba
  // ACTION_CHECKLISTS.url ("No abras el enlace", "Puedes abrir el enlace con normalidad")
  // pese a no analizar ningún enlace — comprueba si una videollamada revela tu IP real. El
  // finding más grave que produce hoy es 'low' (IP local sin ofuscar), pero se rellenan los
  // 5 niveles por si algún finding futuro llega a 'high'/'med'.
  webrtc: {
    critico: ['Si usas una VPN, esto indica que tu tráfico está saliendo fuera del túnel — revisa la configuración de tu VPN o de tu navegador.'],
    alto:    ['Si usas una VPN, esto indica que tu tráfico está saliendo fuera del túnel — revisa la configuración de tu VPN o de tu navegador.'],
    medio:   ['Revisa la configuración de privacidad de WebRTC de tu navegador si te preocupa exponer tu IP real.'],
    bajo:    ['No hemos detectado una fuga grave, pero revisa la configuración de tu VPN si la usas y te preocupa el tema.'],
    ninguno: ['No hemos detectado que tu videollamada revele tu IP real en este navegador. Esto no cubre otras formas de fuga, como las DNS — usa la herramienta especializada de abajo para eso.'],
  },
  // v173 (prompt del experto, punto 5.3): módulo de Teléfonos con voz propia, separado de
  // SMS — antes reutilizaba ACTION_CHECKLISTS.sms ("código de verificación", "el enlace que
  // incluya") con frases pensadas para un mensaje de texto, no para una llamada/número. El
  // caso "ninguno" usa textualmente el ejemplo verde del experto ("Puedes seguir con
  // normalidad, pero mantén la precaución.") en vez de repetir el resultado ("no se han
  // detectado señales...", prohibido explícitamente en el punto 5.3/6). Tope de 3 líneas.
  telefono: {
    critico: ['No respondas ni sigas esta llamada o mensaje.', 'No compartas códigos de verificación, contraseñas ni datos bancarios.', 'Si ya los diste, avisa a tu banco y cambia esas contraseñas ahora mismo.'],
    alto:    ['Evita responder o devolver la llamada hasta confirmarlo por otra vía.', 'No compartas códigos de verificación, contraseñas ni datos bancarios.'],
    medio:   ['Antes de responder o hacer caso a lo que te pide, llama tú mismo al número oficial de la entidad — no al que te ha llamado o escrito.', 'No compartas códigos de verificación ni datos bancarios mientras no lo confirmes.'],
    bajo:    ['Puedes seguir con normalidad, pero mantén la precaución.', 'No compartas códigos de verificación ni datos bancarios si te los piden de forma inesperada.'],
    ninguno: ['Puedes seguir con normalidad, pero mantén la precaución.', 'No compartas códigos de verificación, contraseñas ni datos bancarios si te los piden de forma inesperada.', 'Si la llamada o el mensaje pide actuar con urgencia, comprueba la identidad por otro canal.'],
  },
};
function scoreTier(score){
  if(score >= 60) return 'critico';
  if(score >= 35) return 'alto';
  if(score >= 15) return 'medio';
  if(score > 0)   return 'bajo';
  return 'ninguno';
}
// v173 (prompt del experto, "Pulido Modo Sencillo", punto 3 — "el cambio más importante"):
// "Qué hacer ahora" no debe limitarse a decir CÓMO comprobar algo ("Verifica el origen del
// enlace") cuando Vigía ya sabe QUÉ es lo más seguro que puede hacer el usuario — "verifica"
// presupone que la persona sabe cómo hacerlo, y el público objetivo de Vigía (mayores, poca
// experiencia digital) es precisamente quien no lo sabe. El experto da el ejemplo textual
// exacto para el caso de un enlace que imita a una marca (PayPal); esa es la familia de
// hallazgos donde Vigía SÍ puede ofrecer una alternativa concreta ("hazlo desde su app
// oficial o escribe tú mismo su dirección") sin inventar nada que el análisis no respalde.
// FINDING_ACTION_OVERRIDES es deliberadamente pequeño: solo cubre los ids de la familia de
// suplantación de marca en URL/Correo/SMS (donde "la marca real X" es un dato concreto que
// el propio hallazgo ya trae en evidence.brand) — no se ha inventado una acción concreta para
// el resto de los ~300 hallazgos del motor sin un ejemplo de referencia del experto; esos
// siguen usando el checklist genérico por nivel de ACTION_CHECKLISTS, tal y como estaba.
function brandUrlActions(brand){
  return [
    {icon:'🔴', text:'No abras este enlace.'},
    {icon:'👉', text:`Si necesitas entrar en ${brand}, hazlo desde su aplicación oficial o escribe tú mismo su dirección.`},
    {icon:'❌', text:'No introduzcas datos personales ni de pago.'},
  ];
}
function brandEmailActions(brand, moduleType){
  // v177 (prompt "Correcciones UX/UI, accesibilidad y coherencia", punto 3.3): en el modo
  // "solo remitente" no se ha analizado ningún enlace ni adjunto — solo una dirección — así
  // que "no hagas clic en los enlaces... ni abras sus adjuntos" es una instrucción sobre algo
  // que no existe en ese análisis. moduleType permite que el mismo hallazgo de marca dé una
  // acción distinta según el contexto real, sin duplicar la tabla de overrides por hallazgo.
  if(moduleType === 'email-remitente'){
    return [
      {icon:'🔴', text:'No respondas ni sigas las instrucciones de este remitente hasta comprobar que es legítimo.'},
      {icon:'👉', text:`Si necesitas entrar en el servicio, utiliza su aplicación oficial o escribe tú mismo su dirección.`},
      {icon:'❌', text:'No facilites ningún dato personal ni de pago.'},
    ];
  }
  return [
    {icon:'🔴', text:'No hagas clic en los enlaces de este correo ni abras sus adjuntos.'},
    {icon:'👉', text:`Si necesitas contactar con ${brand}, hazlo desde su aplicación oficial o escribiendo tú mismo su dirección.`},
    {icon:'❌', text:'No respondas ni facilites ningún dato.'},
  ];
}
function brandSmsActions(brand){
  return [
    {icon:'🔴', text:'No respondas a este mensaje ni llames al número que aparece.'},
    {icon:'👉', text:`Si necesitas contactar con ${brand}, hazlo desde su aplicación oficial o escribiendo tú mismo su dirección.`},
    {icon:'❌', text:'No compartas códigos de verificación ni datos bancarios.'},
  ];
}
const HIDDEN_LINK_ACTIONS = () => [
  {icon:'🔴', text:'No abras el enlace hasta saber a dónde lleva.'},
  {icon:'👉', text:'Entra en el servicio desde su app oficial o escribiendo tú la dirección.'}
];
const FINDING_ACTION_OVERRIDES = {
  'link.hidden_destination_lure': HIDDEN_LINK_ACTIONS,
  'url.known_shortener': HIDDEN_LINK_ACTIONS,
  'url.brand_in_foreign_domain':  f => brandUrlActions(brandName(f.evidence.brand)),
  'url.typosquat_brand':          f => brandUrlActions(brandName(f.evidence.brand)),
  'url.confusable_skeleton_brand':f => brandUrlActions(brandName(f.evidence.brand)),
  'email.display_name_spoof':               (f, mt) => brandEmailActions(brandName(f.evidence.brand), mt),
  'email.sender_domain_typosquat':          (f, mt) => brandEmailActions(brandName(f.evidence.brand), mt),
  'email.sender_domain_confusable_skeleton':(f, mt) => brandEmailActions(brandName(f.evidence.brand), mt),
  'email.brand_in_foreign_sender_domain':   (f, mt) => brandEmailActions(brandName(f.evidence.brand), mt),
  'email.brand_in_free_provider':           (f, mt) => brandEmailActions(brandName(f.evidence.brand), mt),
  'sms.sender_brand_lookalike':      f => brandSmsActions(brandName(f.evidence.brand)),
  'sms.sender_confusable_skeleton':  f => brandSmsActions(brandName(f.evidence.brand)),
};
function renderActionChecklist(score, moduleType, findings, actionType=moduleType){
  const rank = {high:0, med:1, low:2};
  const concerning = (findings||[]).filter(f=>f.sev!=='ok' && !isLimitationFinding(f)).slice().sort((a,b)=>(rank[a.sev]??3)-(rank[b.sev]??3));
  const overrideHit = concerning.find(f=>FINDING_ACTION_OVERRIDES[f.id]);
  // v177 (punto 4.1 del documento "Correcciones UX/UI": "NO uses un check verde como
  // cabecera de 'Qué hacer ahora' en un resultado naranja/rojo: el check debe significar una
  // acción recomendada, no la gravedad del resultado"): desde v175 la cabecera usaba ✅ de
  // forma incondicional en los 6 niveles, incluidos alto/crítico — justo la confusión que
  // describe el documento (un check verde encabezando una lista que empieza con "No abras
  // este enlace"). El check solo tiene sentido como marca de ACCIÓN POSITIVA en cada línea
  // (donde ya se usa correctamente, ver más abajo); la cabecera pasa a ser texto neutro sin
  // emoji de severidad.
  const heading = 'Qué hacer ahora';
  let items;
  const _asm = (findings && findings.length) ? assessFindings(findings, moduleType) : null;
  if(_asm && _asm.destination === 'unknown' && _asm.status === 'indeterminate'){
    items = DESTINATION_ACTIONS.map(t => ({icon:'👉', text:t}));
  } else if(_asm && _asm.status === 'indeterminate'){
    // v210: sin señales pero sin cobertura completa → nunca «no hace falta ninguna acción».
    items = INDETERMINATE_ACTIONS.map(t => ({icon:'👉', text:t}));
  } else if(_asm && _asm.privacyConcern){
    items = PRIVACY_ACTIONS.map((t, i) => ({icon: i === 0 ? '•' : '👉', text:t}));   // v222: solo privacidad
  } else if(moduleType === 'email' && (findings||[]).some(f=>f.id === 'email.from_header_unrecognized') && ['bajo','ninguno'].includes(scoreTier(score))){
    // v240: sin remitente legible no se dice que el correo pueda abrirse con normalidad.
    items = [{icon:'👉', text:EMAIL_NO_SENDER_ACTION}];
  } else if(findings && (findings.enlaceDeQr || (findings.coverageOrigin && findings.coverageOrigin.type === 'qr' && findings.qrDominio)) && ['bajo','ninguno'].includes(scoreTier(score))){
    items = [{icon:'👉', text:'Antes de abrirlo, confirma que el enlace corresponde a quien te lo ha enviado.'}];
  } else if(overrideHit){
    // Acción concreta generada a partir de un hallazgo real (ver comentario arriba): el icono
    // va explícito en los datos, no inferido por regex — así no puede haber contradicción
    // entre icono y mensaje (punto 4 del documento).
    items = FINDING_ACTION_OVERRIDES[overrideHit.id](overrideHit, moduleType);
  } else {
    const list = actionType === 'qr' ?
      [score >= 35 ? 'No aceptes lo que propone este QR hasta confirmarlo por otra vía. Si tienes dudas, cancela y consulta a quien te lo facilitó.' :
        'Revisa qué propone el QR antes de aceptar. Si tienes dudas, cancela y consulta a quien te lo facilitó.'] :
      (ACTION_CHECKLISTS[actionType] || ACTION_CHECKLISTS.url)[scoreTier(score)];
    // Iconos con significado real (punto 5 del rediseño UX, cuarta depuración): ❌ en una
    // prohibición secundaria ("No..."/"Evita..."), 👉 en una acción recomendada positiva
    // (antes ✅ — cambiado en v183 a petición del usuario: un check da a entender que "todo
    // está bien/verificado", cuando en realidad es una sugerencia de qué hacer, no una
    // confirmación de que algo es correcto), y
    // 🔴 específicamente en la PRIMERA línea cuando es la advertencia principal (el "todavía
    // no" que abre el checklist en niveles alto/crítico) — distinto de ❌ porque no es "nunca
    // hagas esto", es "espera, antes de nada". En bajo/ninguno ninguna frase es una orden
    // tajante, así que mantienen el punto neutro.
    items = list.map((a,i)=>{
      let icon = '•';
      if(score >= 15){
        const isProhibition = /^(No |Evita )/i.test(a);
        icon = (i === 0 && isProhibition) ? '🔴' : (isProhibition ? '❌' : '👉');
      }
      return {icon, text:a};
    });
  }
  return `<div class="action-checklist only-basico">
    <h3 style="font-family:var(--sans);font-size:calc(12.5px * var(--fs-scale));color:var(--text-dim);text-transform:uppercase;letter-spacing:.06em;margin:0 0 8px;">${heading}</h3>
    <ul class="action-list">${items.map(it=>`<li><svg aria-hidden="true" class="vg-icon"><use href="#icon-${['🔴','❌'].includes(it.icon)?'alert-circle':'arrow-right'}"></use></svg><span>${escapeHtml(it.text)}</span></li>`).join('')}</ul>
  </div>`;
}
// Lista de señales en lenguaje llano (Modo Sencillo): usa el texto "basic" que cada
// finding pueda traer ya reescrito a mano; si un módulo todavía no lo tiene curado,
// cae en el título técnico existente (ya revisado en sesiones anteriores) en vez de
// inventar una simplificación nueva sin verificar. El botón "Explícamelo..." añade un
// tercer nivel opcional (campo "eli5", con analogías) para quien necesita algo más
// que lenguaje llano — de momento solo curado a mano para el módulo de URLs; el resto
// cae en "basic" y, en último caso, en el título técnico.
//
// Segunda depuración UX (Word del experto, sobre v168): antes existían TRES bloques
// distintos repitiendo la misma evidencia con palabras distintas — "En pocas palabras"
// (con el texto TÉCNICO "desc", filtrando sin querer a ambos modos porque no estaba
// marcado only-basico), "Motivo principal" dentro del checklist de acciones, y esta
// misma lista otra vez en "¿Qué hemos encontrado?". El experto pidió una única sección
// "¿Por qué?", con "una información → un lugar principal" (punto 14), y que se adapte
// al número de señales en vez de mostrar siempre el mismo bloque grande (punto 10):
// 1 señal → solo su explicación; 2-3 → esa explicación + los títulos breves del resto
// (sin repetir su texto completo); 4+ → esa explicación + el resto oculto tras un
// desplegable "Ver N señales más", para no entregar una lista larga a quien no la pide.
// v173 (prompt del experto, puntos 5.4 y 6): el caso "sin señales" de "¿Por qué?" usaba la
// misma frase de relleno en TODOS los módulos, incluyendo textualmente "ninguna herramienta
// automática sustituye el sentido común" — el punto 5.4 la prohíbe de forma explícita, y el
// punto 6 pide "una idea por frase" en vez de un disclaimer genérico. Ahora cada módulo puede
// tener su propia explicación de 1-3 frases sobre QUÉ se comprobó y cuál es su límite (de
// momento solo Teléfonos la tiene curada a mano, que es el módulo que pedía el experto; el
// resto cae en un texto por defecto ya sin la frase prohibida, en vez de inventar 4 textos
// más sin un ejemplo de referencia).
// v176 (prompt "Normalización definitiva de resultados", punto 10 — ejemplo verde textual
// exacto para URL: "Las comprobaciones realizadas no han encontrado patrones de riesgo
// relevantes. Esto no garantiza que el enlace sea seguro."): añadida entrada `url` siguiendo
// el mismo criterio ya usado con `telefono` en v173 — solo se escribe copy bespoke donde el
// documento da un ejemplo textual explícito, no para los 4 módulos restantes sin ejemplo.
const WHY_OK_TEXT = {
  telefono: 'Hemos revisado el formato del número: prefijos de tarificación especial, patrones de "llamada perdida" y dígitos repetidos. No hemos encontrado nada de eso aquí. Esto no confirma quién es el titular real ni que el número que ves en pantalla sea el que realmente llamó.',
  url: 'La revisión local de la dirección no ha detectado señales de riesgo relevantes. Esto no garantiza que el enlace sea seguro.',
  // v179 (sección 5, fila "DNS/WebRTC"): el texto por defecto habla de "desconfiar si algo
  // te pide prisa o datos personales", pensado para phishing — no encaja con un test de fuga
  // de IP. Explica en su lugar el límite real de ESTA comprobación concreta (solo WebRTC, no
  // DNS), igual que ya hace `disclaimer` en el propio resultado.
  webrtc: 'La comprobación solo cubre fugas de IP a través de WebRTC en este navegador — no mide qué servidores DNS usa tu sistema. Para eso, usa la herramienta de test de fugas DNS completo de más abajo.',
};
const WHY_OK_TEXT_DEFAULT = 'No hemos detectado ningún patrón de riesgo en las comprobaciones realizadas. Aun así, eso no es una garantía: desconfía si algo te pide prisa, datos personales o dinero de forma inesperada.';
function renderWhySection(findings, moduleType){
  const rank = {high:0, med:1, low:2};
  const concerning = findings.filter(f=>f.sev!=='ok' && !isLimitationFinding(f)).slice().sort((a,b)=>(rank[a.sev]??3)-(rank[b.sev]??3));
  const limitations = findings.filter(isLimitationFinding);
  const limNote = limitations.length
    ? `<p class="hint why-limits">No se pudo comprobar: ${limitations.slice(0,3).map(f=>escapeHtml(f.title)).join('; ')}${limitations.length>3?` y ${limitations.length-3} más`:''}.</p>` : '';
  // v240.1: si el único motivo es que falta el remitente, no se repite el aviso del dictamen: se explica qué implica.
  if(concerning.length === 1 && concerning[0].id === 'email.from_header_unrecognized'){
    return `<div class="why-box only-basico sev-low">
      <h3 class="why-heading">¿Por qué?</h3>
      <p>Faltan los datos de quién lo envía, por ejemplo porque solo se ha pegado el texto. Eso no demuestra que sea un fraude, pero deja el análisis incompleto.</p>
    </div>`;
  }
  if(concerning.length === 0 && limitations.length){
    return `<div class="why-box only-basico sev-low">
      <h3 class="why-heading">¿Por qué?</h3>
      <p>No hemos encontrado señales de riesgo, pero una parte del análisis no se pudo completar, así que no podemos darlo por bueno.</p>
      ${limNote}
    </div>`;
  }
  if(concerning.length === 0){
    return `<div class="why-box only-basico sev-ok">
      <h3 class="why-heading">¿Por qué?</h3>
      <p>${WHY_OK_TEXT[moduleType] || WHY_OK_TEXT_DEFAULT}</p>
    </div>`;
  }
  const top = concerning[0];
  const rest = concerning.slice(1);
  const topText = escapeHtml(top.basic || top.title);
  const eli5Items = concerning.map(f=>`<li>${escapeHtml(f.eli5 || f.basic || f.title)}</li>`).join('');

  let restHtml = '';
  if(rest.length === 1 || rest.length === 2){
    // 2-3 señales en total: se nombran las adicionales por su título breve, sin repetir
    // su explicación completa (esa ya se cuenta, con más detalle, en Modo Técnico).
    restHtml = `<ul class="why-extra-list">${rest.map(f=>`<li>${escapeHtml(f.title)}</li>`).join('')}</ul>`;
  } else if(rest.length >= 3){
    restHtml = `<details class="why-more-details">
      <summary>Ver ${rest.length} señal${rest.length===1?'':'es'} más encontrada${rest.length===1?'':'s'}</summary>
      <ul class="why-extra-list">${rest.map(f=>`<li>${escapeHtml(f.title)}</li>`).join('')}</ul>
    </details>`;
  }

  return `<div class="why-box only-basico sev-${top.sev}">
    <h3 class="why-heading">¿Por qué?</h3>
    <p>${topText}</p>
    ${restHtml}
    ${limNote}
    <details class="eli5-details">
      <summary class="eli5-summary"><svg aria-hidden="true" style="width:14px;height:14px;stroke:currentColor;fill:none;stroke-width:1.4;stroke-linecap:round;stroke-linejoin:round;vertical-align:-2px;margin-right:4px;"><use href="#icon-lightbulb"></use></svg>Explícamelo de forma sencilla</summary>
      <ul class="eli5-list">${eli5Items}</ul>
    </details>
  </div>`;
}

setResultMode(getResultMode()); // aplica la clase mode-avanzado en <body> según lo guardado (o sencillo por defecto)
setColorTheme(getColorTheme()); // aplica la clase theme-dark en <body> según lo guardado (o claro/accesible por defecto)
setTextSize(getTextSize()); // aplica la clase text-large/text-xlarge en <body> según lo guardado (o normal por defecto)

function scoreLabel(score){
  if(score >= 60) return {label:'Riesgo crítico', color:'var(--danger)', fill:'var(--danger-fill)'};
  if(score >= 35) return {label:'Riesgo alto', color:'var(--risk-high)', fill:'var(--risk-high-fill)'};
  if(score >= 15) return {label:'Riesgo medio', color:'var(--warn)', fill:'var(--warn-fill)'};
  if(score > 0)   return {label:'Riesgo bajo', color:'var(--signal)', fill:'var(--signal-fill)'};
  return {label:'Sin señales relevantes', color:'var(--safe)', fill:'var(--safe-fill)'};
}

/* Copys en lenguaje directo por nivel (punto 42 del experto): "AMENAZA: ALTO (45/100)" resultaba
   demasiado técnico/abstracto para el público mayor objetivo de la app. En su lugar: la misma
   palabra "Riesgo" que ya se usa en el resto de la app (filtros del historial, etc. — antes el
   veredicto era la única excepción con "Amenaza"), un rango de puntos en vez del score exacto
   (el score exacto se sigue viendo dentro del propio anillo), una frase humana de una línea, y
   un bloque "Qué hacer ahora" con la acción recomendada. */
const EMAIL_NO_SENDER_ACTION = 'Antes de responder o abrir enlaces, confirma quién te escribe por un canal oficial.';
const VERDICT_COPY = {
  'Riesgo crítico':        { range:'60-100 puntos', sentence:'Hemos encontrado señales muy fuertes de que esto es un intento de estafa, fraude o infección.', action:'No continúes. No hagas clic, no lo abras, no respondas ni introduzcas ningún dato. Si ya lo hiciste, cambia esa contraseña ya mismo y avisa a tu banco si llegaste a dar datos de una tarjeta.' },
  'Riesgo alto':           { range:'35-59 puntos',  sentence:'Hemos encontrado señales que hacen recomendable no continuar hasta verificarlo.', action:'No continúes todavía. Verifica por otro medio de confianza (llama al número oficial, o escribe tú mismo la dirección web) antes de hacer nada más.' },
  'Riesgo medio':          { range:'15-34 puntos',  sentence:'Hemos encontrado algunas señales que conviene revisar antes de continuar.', action:'Revisa los detalles de abajo antes de decidir. Si algo no te encaja, no continúes y consulta con alguien de confianza.' },
  'Riesgo bajo':           { range:'1-14 puntos',   sentence:'No hemos encontrado señales importantes, pero conviene ir con cuidado.', action:'No hay señales importantes en este análisis, pero eso no es una garantía. Si algo te generó dudas, no hace falta continuar — confía en tu instinto.' },
  'Sin señales relevantes':{ range:'0 puntos',      sentence:'No hemos encontrado ninguna señal de alarma en este análisis.', action:'No hace falta ninguna acción especial. Ante cualquier duda futura, puedes volver a comprobarlo aquí.' }
};

/* Cuarta depuración UX (Word del experto, sobre v170, punto 2): la frase del veredicto debe
   concretar la acción en juego en vez de un genérico "antes de continuar" — distinto según se
   esté analizando un enlace, un mensaje, un correo o un archivo. Solo se toca la frase de
   "Riesgo medio" (🟠), que es el único ejemplo textual que da el propio documento; el resto de
   niveles ya tenían una redacción suficientemente concreta ("no continúes", "es un intento de
   estafa") y no se han tocado para no inventar variantes sin un ejemplo de referencia. */
const VERDICT_MODULE_PHRASE = {
  url: 'de abrir el enlace',
  email: 'de responder o seguir sus instrucciones',
  sms: 'de responder o seguir sus instrucciones',
  archivos: 'de abrirlo',
  apps: 'de instalarla o seguir usándola',
  telefono: 'de responder o hacer caso a esta llamada o mensaje',
};
function verdictMediumSentence(moduleType){
  const phrase = VERDICT_MODULE_PHRASE[moduleType] || VERDICT_MODULE_PHRASE.url;
  return `Hemos encontrado algunas señales que conviene revisar antes ${phrase}.`;
}

/* v173 (prompt del experto, punto 5.1): cabecera verde de Teléfonos con voz propia. El
   experto da el texto exacto para este caso ("No hemos detectado señales de riesgo" /
   "No hemos encontrado indicios preocupantes en este número." + la aclaración de que eso
   no confirma que el número sea seguro ni quién lo utiliza) — solo se sobrescribe ESE nivel
   para Teléfonos, igual que verdictMediumSentence ya hacía solo con "Riesgo medio": no se
   inventan textos para el resto de niveles/módulos sin un ejemplo de referencia del experto.
   MODULE_VERDICT_OVERRIDES es la tabla genérica que permite esto por módulo; renderVerdict
   cae en el copy genérico existente (VERDICT_COPY) si no hay entrada para ese módulo+nivel. */
const MODULE_VERDICT_OVERRIDES = {
  telefono: {
    'Sin señales relevantes': {
      headline: 'No hemos detectado señales de riesgo',
      sentence: 'No hemos encontrado indicios preocupantes en este número.',
      note: 'Esto no confirma que el número sea seguro ni quién lo utiliza.',
    },
    // v240: en teléfono la acción no habla de enlaces ni de direcciones web. Solo texto.
    'Riesgo crítico': { action:'No respondas ni devuelvas la llamada. No des códigos, contraseñas ni datos bancarios. Si ya los diste, cambia la contraseña y avisa a tu banco.' },
    'Riesgo alto': { action:'No respondas ni devuelvas la llamada todavía. Si dicen ser tu banco u otra entidad, llama tú a su número oficial.' },
    'Riesgo medio': { action:'Antes de responder o devolver la llamada, confirma quién es por otra vía.' },
    'Riesgo bajo': { action:'No hay señales importantes, pero eso no confirma quién llama. No des datos si la llamada te genera dudas.' },
  },
};

/* Titular en 3 niveles (punto 4 del rediseño UX del experto): el "Riesgo alto/medio/bajo/crítico"
   de VERDICT_COPY es preciso pero son 5 palabras técnicas distintas — demasiado grano para el
   titular que debe leerse en 5-10 segundos. Se agrupan en 3 lecturas humanas (🟢/🟠/🔴), sin
   perder la precisión de las 5: el label técnico completo sigue visible como subtítulo en Modo
   Técnico (ver renderVerdict). El corte en score>0 y score>=35 reutiliza los mismos umbrales que
   ya existían en scoreLabel/scoreTier — no son nuevos ni cambian el cálculo de riesgo, solo cómo
   se agrupan 5 etiquetas ya existentes en 3 para el titular. */
// v175 (prompt "Normalización final de resultados", punto 3: "el color del contenedor,
// título e icono debe ser coherente con el estado. No mezclar un estado rojo con una
// presentación predominantemente naranja"): bug real confirmado antes de tocar nada —
// "Riesgo bajo" (1-14 puntos) mostraba emoji 🟠 y texto "Conviene revisarlo" (semántica
// naranja) pero el TEXTO del titular y el contenedor entero se pintaban con --signal, que
// es verde/teal (#0B5C46 claro / #46E0C6 oscuro), no naranja. "Riesgo alto" tenía el mismo
// problema en menor grado (🔴 "peligro" con --risk-high, un naranja oscuro, no rojo). Causa:
// el contenedor y el titular usaban el color de 5 niveles (scoreLabel, para el detalle
// técnico) en vez del color de 3 niveles que decide el propio emoji/texto (simpleVerdict-
// Headline). Ahora simpleVerdictHeadline también decide su propio color/fill — reutilizando
// las mismas variables CSS ya existentes (--safe/--warn/--danger), sin inventar paleta nueva
// — y son ESOS los que pinta el contenedor y el titular (visibles en Sencillo). El anillo,
// el punto de la etiqueta técnica y "Riesgo X · rango de puntos" (todo only-avanzado) siguen
// usando el color de 5 niveles sin cambios: ahí sí aporta un matiz real para el usuario
// experto, y no compite visualmente con nada en Sencillo al estar oculto para ese modo.
function simpleVerdictHeadline(score){
  if(score >= 35) return {icon:'icon-x-circle', text:'Hay señales de peligro', color:'var(--danger)', fill:'var(--danger-fill)'};
  if(score > 0)   return {icon:'icon-alert-circle', text:'Conviene revisarlo', color:'var(--warn)', fill:'var(--warn-fill)'};
  return {icon:'icon-check-circle', text:'No vemos señales preocupantes', color:'var(--safe)', fill:'var(--safe-fill)'};
}

function renderVerdict(scoreIn, extraDesc, moduleType, findings){
  // v222: con hallazgos, el titular es Amenaza + Autenticidad (la Privacidad se valora aparte); sin ellos se usa la puntuación recibida.
  const asm = Array.isArray(findings) ? assessFindings(findings, moduleType) : null;
  const score = asm ? asm.headline : scoreIn;
  const {label,color,fill} = scoreLabel(score);
  const copy = VERDICT_COPY[label];
  const override = (MODULE_VERDICT_OVERRIDES[moduleType] || {})[label];
  // v210: estado indeterminado (sin señales pero sin cobertura completa) y dimensión que origina la puntuación.
  const indet = !!asm && asm.status === 'indeterminate';
  let sentence = override?.sentence || (label === 'Riesgo medio' ? verdictMediumSentence(moduleType) : copy.sentence);
  let simple = simpleVerdictHeadline(score);
  let headlineText = override?.headline || simple.text;
  let actionText = override?.action || copy.action;
  let scoreLabelText = label + ' · ' + copy.range;
  let labelColor = color;
  // Destino oculto: nunca un veredicto tranquilizador, aunque la puntuación sea baja.
  const hiddenDest = score < 35 && Array.isArray(findings) && findings.some(f=>f && f.id==='url.destination_unknown');
  if(hiddenDest){
    simple = { icon:'icon-alert-circle', text:'No es concluyente: destino oculto', color:'var(--warn)', fill:'var(--warn-fill)' };
    headlineText = simple.text;
    sentence = DESTINATION_ACTIONS[0] + ' Entra por la app o web oficial.';
    actionText = DESTINATION_ACTIONS.join(' ');
    scoreLabelText = 'No concluyente · cobertura parcial'; labelColor = 'var(--warn)';
  } else if(indet){
    const noData = !findings.length;
    simple = { icon:'icon-alert-circle', text:'No es concluyente', color:'var(--text-dim)', fill:'var(--line)' };
    headlineText = simple.text;
    sentence = noData ? 'No hay datos suficientes para valorar esto.'
      : 'No hemos encontrado señales de riesgo, pero no hemos podido revisar todo, así que no podemos darlo por bueno.';
    actionText = INDETERMINATE_ACTIONS[0] + ' ' + INDETERMINATE_ACTIONS[1];
    scoreLabelText = 'No concluyente · cobertura ' + (noData ? 'sin datos' : 'parcial');
    labelColor = 'var(--text-dim)';
  } else if(asm && asm.privacyConcern){
    labelColor = 'var(--warn)';
    // v222: solo hay exposición de privacidad (permisos, rastreadores…): se avisa, pero no se presenta como amenaza.
    simple = { icon:'icon-alert-circle', text:'Conviene revisarlo', color:'var(--warn)', fill:'var(--warn-fill)' };
    headlineText = simple.text;
    sentence = 'Lo que aparece son permisos o aspectos de privacidad que conviene revisar. No indican por sí solos que sea dañino, pero comprueba que tienen sentido para lo que hace.';
    actionText = PRIVACY_ACTIONS.join(' ');
    scoreLabelText = 'Sin señales de amenaza · Privacidad ' + asm.dims.privacyScore + '/100 (' + asm.verdicts.privacy.label.toLowerCase() + ')';
  }
  // v240: misma acción que en Sencillo cuando no se puede leer el remitente.
  if(moduleType === 'email' && score < 15 && Array.isArray(findings) && findings.some(f=>f && f.id === 'email.from_header_unrecognized')) actionText = EMAIL_NO_SENDER_ACTION;
  const privLine = (asm && !indet && !asm.privacyConcern && asm.verdicts.privacy.applies && asm.dims.privacyScore >= 15 && !HEADLINE_INCLUDES_PRIVACY.has(ASSESS_MODULE_ALIAS[moduleType] || moduleType))
    ? `<div class="desc" style="margin-top:4px;font-size:calc(12.5px * var(--fs-scale));color:var(--text-dim);">Privacidad: ${escapeHtml(asm.verdicts.privacy.label.toLowerCase())}. Esto no indica por sí solo que sea dañino.</div>` : '';
  // v240.1: si la única limitación es el remitente, el dictamen ya la dice; no se repite con un aviso genérico.
  const partialNote = (asm && !indet && asm.coverage.state === 'partial' && !asm.coverage.limitations.every(l=>l.id === 'email.from_header_unrecognized'))
    ? `<div class="desc" style="margin-top:4px;font-size:calc(12.5px * var(--fs-scale));color:var(--text-dim);">Parte del análisis no se pudo completar (${asm.coverage.limitations.length}); lo que no se comprobó está indicado más abajo.</div>` : '';
  // v239: ambiente Horizonte. Solo presentación; no recalcula el riesgo.
  const hz = indet && !findings.length ? 'sin-datos' : (hiddenDest || indet) ? 'parcial'
    : score >= 35 ? 'peligro' : (score > 0 || (asm && asm.privacyConcern)) ? 'precaucion' : 'despejado';
  const r = 27, c = 2*Math.PI*r;
  const offset = c - (score/100)*c;
  // Cuarta depuración UX (Word del experto, sobre v170, punto 1): en la v170 el círculo de
  // puntuación seguía visible en Sencillo (aunque sin el número), y el experto lo describe como
  // "parece un indicador de progreso/riesgo incompleto" — pide eliminarlo del todo en Sencillo,
  // no solo ocultar la cifra. Ahora el anillo entero (SVG + número) es only-avanzado: en
  // Sencillo el veredicto es solo el titular humano + su frase, sin ningún elemento gráfico de
  // puntuación compitiendo por atención. La lógica y el valor de "score" NO se tocan — sigue
  // calculándose igual y sigue disponible íntegro al cambiar a Modo Técnico.
  // Petición del usuario (v183): en "Sin señales relevantes" (0 puntos) el contenedor se
  // quedaba sin color (fondo/borde neutros, var(--panel)/var(--line)) mientras que el resto
  // de niveles sí tienen un tinte verde/ámbar/rojo — "no hay color como si pasa en los demás
  // avisos". Aplicado el mismo tinte de color-mix también en 0 puntos, usando simple.fill
  // (ya devuelve --safe-fill para este caso desde v175) en vez de condicionar solo a score>0.
  return `
  <div class="verdict hz hz-${hz}" data-vg-module="${escapeHtml(moduleType || '')}">
    <div>
      <div class="verdict-headline" style="color:${simple.color};">
        <span class="verdict-headline-emoji" aria-hidden="true"><svg aria-hidden="true"><use href="#${simple.icon}"></use></svg></span>${headlineText}
      </div>
      <div class="desc">${sentence}</div>
      ${partialNote}
      ${privLine}
      ${override?.note && !indet ? `<div class="desc" style="margin-top:4px;font-size:calc(12.5px * var(--fs-scale));color:var(--text-dim);">${override.note}</div>` : ''}
      ${extraDesc ? `<div class="desc only-avanzado vg-mt-1-5">${extraDesc}</div>` : ''}
      <div class="verdict-score-line only-avanzado">
        <span class="verdict-score-secondary"><b>${score} de 100</b> <span class="verdict-score-note">(ordena señales; no es una probabilidad)</span></span>
        <span class="label" style="color:${labelColor};"><span class="verdict-dot" style="background:${labelColor};"></span>${scoreLabelText}</span>
      </div>
      <div class="verdict-action only-avanzado">
        <b>Qué hacer ahora</b>
        <p>${actionText}</p>
      </div>
      ${(!indet && score >= 35) ? '<div class="verdict-incident"><button type="button" class="btn ghost ir-open-from-result">¿Ya has hecho clic o dado datos? Qué hacer →</button></div>' : ''}
    </div>
  </div>`;
}

/* "Contenido analizado" (punto 6, segunda depuración UX del experto): el texto crudo que se
   analiza (una URL, un correo, un archivo...) vivía sin etiquetar y, en el módulo de URLs,
   ANTES del veredicto — separado del resultado que describe. Ahora se coloca justo debajo,
   con una etiqueta clara de qué es, reutilizable por cualquier módulo. Extendida en v172 a
   los 11 sitios de resultado restantes (correo x2, apps x2, SMS, teléfono, y los 5 submódulos
   de archivos) que aún carecían de ella — antes solo estaba en URLs. */
function renderAnalyzedSubject(label, value){
  return `<div class="analyzed-subject">
    <div class="analyzed-subject-label">${escapeHtml(label)}</div>
    <div class="analyzed-subject-value">${escapeHtml(value)}</div>
  </div>`;
}

/* El anillo de veredicto se inserta siempre "vacío" (offset = circunferencia completa) y
   marcado con data-anim-pending; este observador detecta su llegada al DOM —venga del
   módulo que venga, sin tener que enganchar esta lógica a cada uno de los puntos donde se
   inserta un veredicto— y dispara la transición ya definida en CSS (.ring .fg{transition:
   stroke-dashoffset...}) hacia el valor real, para que el anillo se "dibuje" en vez de
   aparecer ya completo de golpe. También hace scroll hasta el resultado y junta el botón
   de exportar con "Ver detalles técnicos" (ver más abajo) — mismo mecanismo genérico para
   los tres, enganchado una sola vez en vez de en cada plantilla de módulo. */
const ringRevealObserver = new MutationObserver(mutations=>{
  for(const m of mutations){
    m.addedNodes.forEach(node=>{
      if(node.nodeType !== 1) return;
      const pending = [];
      if(node.matches && node.matches('.ring .fg[data-anim-pending="1"]')) pending.push(node);
      if(node.querySelectorAll) pending.push(...node.querySelectorAll('.ring .fg[data-anim-pending="1"]'));
      pending.forEach(circle=>{
        circle.removeAttribute('data-anim-pending');
        const finalOffset = circle.getAttribute('data-final-offset');
        circle.getBoundingClientRect(); // fuerza al navegador a registrar el estado "vacío" antes de animar
        requestAnimationFrame(()=>{ circle.style.strokeDashoffset = finalOffset; });
      });

      // Mismo observador, mismo motivo: en los 16 botones "Analizar" repartidos por los 5
      // módulos, el resultado se renderizaba pero nadie bajaba el scroll hasta él — solo el
      // asistente de Inicio lo hacía. El usuario tenía que buscarlo a mano con el dedo, y de
      // paso se perdía la animación del anillo de arriba por llegar tarde a verla. En vez de
      // tocar los 16 sitios uno a uno, se engancha aquí: cualquier ".verdict" que aparezca,
      // venga del módulo que venga, hace scroll suave hasta el contenedor de resultados que
      // lo envuelve.
      const verdicts = [];
      if(node.matches && node.matches('.verdict')) verdicts.push(node);
      if(node.querySelectorAll) verdicts.push(...node.querySelectorAll('.verdict'));
      verdicts.forEach(v=>{
        const container = v.closest('[id$="-results"]');
        if(container) requestAnimationFrame(()=>{
          const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
          container.scrollIntoView({behavior: reduceMotion ? 'auto' : 'smooth', block:'start'});
        });

        // Petición del usuario: en el resultado, "Exportar a PDF" quedaba solo, empujado al
        // final de la tarjeta por el reordenamiento de arriba, mientras "Ver detalles
        // técnicos" vivía varias secciones más abajo dentro de .result-block — dos acciones
        // secundarias del mismo resultado, en dos sitios distintos de la tarjeta. Mismo
        // enganche genérico: se juntan en una sola fila en cuanto ambas existen, sin tocar
        // las ~18 plantillas de cada módulo.
        const card = v.closest('.card');
        const exportRow = card?.querySelector(':scope > .row:has(.export-pdf-btn)');
        const toggleBtn = card?.querySelector('.result-mode-quick-toggle');
        if(exportRow && toggleBtn && toggleBtn.parentElement !== exportRow){
          exportRow.style.justifyContent = 'space-between';
          exportRow.style.alignItems = 'center';
          exportRow.style.flexWrap = 'wrap';
          toggleBtn.classList.remove('mt');
          exportRow.appendChild(toggleBtn);
        }
      });
    });
  }
});
ringRevealObserver.observe(document.body, {childList:true, subtree:true});

/* Vínculo automático a definiciones del Glosario dentro de cada resultado técnico (punto
   pendiente del experto sobre "¿Qué significa?", retomado tras la reorganización de la FAQ,
   v114). En vez de tocar a mano cada uno de los ~30 sitios del código donde se genera un título
   técnico (SPF, RDAP, EXIF, shell reversa...), se reconoce el término por el propio texto del
   título ya existente contra una lista curada a mano (no una búsqueda genérica de palabras
   sueltas, para evitar falsos positivos como "vbaProject.bin" colando el término bancario "BIN").
   Cada patrón se comprobó contra los títulos reales del código antes de añadirse. Solo actúa en
   Modo Avanzado (donde SÍ aparecen las siglas técnicas); Modo Sencillo ya resuelve esto por su
   cuenta con el texto llano de "basic"/"eli5", así que aquí no se toca nada de eso. */
const GLOSSARY_TERM_PATTERNS = [
  [/\bDMARC\b/i, 'DMARC'],
  [/\bSPF\b/i, 'SPF (Sender Policy Framework)'],
  [/\bDKIM\b/i, 'DKIM (DomainKeys Identified Mail)'],
  [/\bRDAP\b|\bWHOIS\b/i, 'WHOIS / RDAP'],
  [/\bASN\b/i, 'ASN (Sistema Autónomo)'],
  [/punycode/i, 'Punycode'],
  [/hom[oó]graf/i, 'Homógrafos (ataque de)'],
  [/\bTLD\b/i, 'TLD (extensión de dominio)'],
  [/entrop[ií]a/i, 'Entropía (de un archivo)'],
  [/huella (estructural|digital)|fingerprint/i, 'Huella digital (fingerprint) de un sitio o archivo'],
  [/rastreador|tracker/i, 'Rastreador (tracker)'],
  [/plantilla remota/i, 'Inyección de plantilla remota'],
  [/\bmacro/i, 'Macro'],
  [/shell reversa/i, 'Shell reversa'],
  [/\bXXE\b/i, 'XXE (entidad externa XML)'],
  [/zip slip/i, 'Zip Slip / salida de directorio'],
  [/\bEXIF\b/i, 'Metadatos EXIF'],
  [/webrtc/i, 'WebRTC'],
  [/certificado de depuraci[oó]n|\bdebug\b/i, 'Certificado de depuración (debug)'],
  [/perfil de aprovisionamiento/i, 'Perfil de aprovisionamiento (iOS)'],
  [/firma digital|authenticode/i, 'Firma digital'],
  [/smishing/i, 'Smishing'],
  [/empaquetador|protector comercial|\bpacker\b/i, 'Packer / protector de apps'],
  [/prefijo internacional de riesgo|wangiri/i, 'Wangiri ("llamada perdida")'],
];
function findGlossaryTerm(title){
  const hit = GLOSSARY_TERM_PATTERNS.find(([re])=>re.test(title));
  return hit ? hit[1] : null;
}
/* Una única viñeta plegable: icono + título compacto, con el detalle técnico
   oculto hasta que se pulsa (para no saturar la vista de un vistazo). */
/* Petición del usuario: los símbolos de texto (✓/✗/⚠) por hallazgo pasan a los mismos SVG
   ya usados en "Cómo calculamos el riesgo" (icon-check-circle/icon-x-circle/icon-alert-
   circle), coloreados igual por gravedad vía las clases .sev-* de más arriba — mismo criterio
   visual en los dos sitios de la app que muestran esta escala. */
const FINDING_ICON_SYMBOL = { ok:'icon-check-circle', low:'icon-alert-circle', med:'icon-alert-circle', high:'icon-x-circle' };
function renderFinding(f){
  const icon = `<svg aria-hidden="true"><use href="#${FINDING_ICON_SYMBOL[f.sev] || 'icon-alert-circle'}"></use></svg>`;
  const term = findGlossaryTerm(f.title);
  const g = term && typeof GLOSARIO !== 'undefined' ? GLOSARIO.find(x=>x.t===term) : null;
  const glossaryHint = g ? `<div class="f-glossary-hint"><span class="f-glossary-hint-label">${g.i} ¿Qué significa "${escapeHtml(term.replace(/\s*[/(].*$/,'').trim())}"?</span>${escapeHtml(g.d)}</div>` : '';
  return `<details class="finding-bullet sev-${f.sev}" data-finding-id="${escapeHtml(f.id||'')}" data-basis="${escapeHtml(EVIDENCE_BASIS_LABEL[findingBasis(f)] || '')}">
    <summary><span class="f-icon">${icon}</span><span class="f-title-text">${escapeHtml(f.title)}</span>${isLimitationFinding(f) ? '<span class="f-basis f-limit" title="Limitación de cobertura: no suma a la puntuación de riesgo">Limitación</span>' : ''}<span class="f-basis" title="Origen de la evidencia">${EVIDENCE_BASIS_LABEL[findingBasis(f)]}</span></summary>
    <div class="f-desc">${escapeHtml(f.desc)}</div>
    ${glossaryHint}
  </details>`;
}

/* Cuadro didáctico "En pocas palabras": explica en prosa llana el hallazgo
   más grave (o, si todo está limpio, un cierre tranquilizador breve). */
/* Agrupa los hallazgos en tres bloques (✓ comprobado bien, ⚠ advertencias,
   ✗ crítico) y añade debajo la explicación didáctica del más relevante.
   Al vivir aquí, todos los módulos de Vigía heredan este formato enriquecido
   sin tener que tocar cada motor de análisis por separado. */
function renderFindings(findings, moduleType, actionType=moduleType){
  const good = findings.filter(f=>f.sev==='ok');
  const warn = findings.filter(f=>f.sev==='low' || f.sev==='med');
  const bad  = findings.filter(f=>f.sev==='high');
  const bullets = [...bad, ...warn, ...good].map(renderFinding).join('');
  const score = computeHeadlineScore(findings, moduleType);   // v222: titular sin privacidad
  // Segunda depuración UX (Word del experto, sobre v168): nueva jerarquía definitiva del
  // Modo Sencillo (punto 2) — 1. Veredicto y 2. Contenido analizado viven FUERA de esta
  // función, justo antes de llamarla; a partir de aquí: 3. Qué hacer ahora, 4. ¿Por qué?
  // (fusiona lo que antes eran tres bloques distintos con la misma evidencia repetida —
  // "En pocas palabras" + "Motivo principal" + "¿Qué hemos encontrado?" — en una única
  // sección, ver renderWhySection), 5. Explícamelo (ya integrado dentro de "¿Por qué?"),
  // 6. Detalles técnicos.
  return `<div class="result-summary-box only-basico">
      ${renderActionChecklist(score, moduleType, findings, actionType)}
      ${renderWhySection(findings, moduleType)}
    </div>`
    + `<h3 class="only-avanzado">Hallazgos (${findings.length})</h3>`
    + `<div class="factors-list only-avanzado">${bullets}</div>`
    + renderAssessmentPanel(findings, moduleType)
    + `<button type="button" class="btn ghost result-mode-quick-toggle mt">
         <span class="only-basico"><svg aria-hidden="true" class="vg-icon"><use href="#icon-search"></use></svg>Ver detalles técnicos →</span>
         <span class="only-avanzado"><span class="mode-dot mode-dot--brand"></span>Volver a resultado sencillo</span>
       </button>`;
}

/* ---------------- Historial local ---------------- */
function isPrivateMode(){
  try{ return localStorage.getItem('vigia_private_mode') === '1'; }catch(e){ return false; }
}
/* v204-07: enmascara secuencias de 4 a 8 dígitos (longitud habitual de un código OTP/verificación) antes
   de persistir texto en el historial. No toca el resultado del análisis en curso, solo lo guardado. */
function redactSecretsForHistory(text){
  return String(text == null ? '' : text).replace(/\b\d{4,8}\b/g, m => '•'.repeat(m.length));
}
/* v233 — CLASIFICACIÓN DE PRESENTACIÓN ÚNICA (etiqueta, filtro, resumen y exportación salen de aquí).
   Cuatro datos independientes, nunca fundidos en uno solo:
     · estado     status: signals | no_signals | indeterminate   (dictamen real de assessFindings)
     · nivel      level:  critico | alto | medio | bajo | ninguno  (por puntuación del titular)
     · cobertura  coverage: complete | partial | unavailable | unknown   («unknown» = registro antiguo sin dato)
     · destino    destinationUnknown: true/false
   La categoría de presentación (excluyente, suma el total) es: «No concluyente» si el estado es indeterminado; «Sin señales
   relevantes» solo si el estado es «sin señales» con cobertura completa; en otro caso, el nivel (nunca «ninguno» si hay señales).
   Una cobertura parcial puede coexistir con riesgo alto: no lo rebaja ni lo convierte en «No concluyente». */
const HISTORY_CATEGORY_ORDER = Object.freeze(['critico','alto','medio','bajo','no_concluyente','ninguno']);
const HISTORY_CATEGORY_LABEL = Object.freeze({ critico:'Riesgo crítico', alto:'Riesgo alto', medio:'Riesgo medio', bajo:'Riesgo bajo', no_concluyente:'No concluyente', ninguno:'Sin señales relevantes' });
const HISTORY_CATEGORY_COLOR = Object.freeze({ critico:'var(--danger)', alto:'var(--risk-high)', medio:'var(--warn)', bajo:'var(--signal)', no_concluyente:'var(--warn)', ninguno:'var(--safe)' });
const HISTORY_CATEGORY_MARK = Object.freeze({ critico:'⛔', alto:'▲', medio:'◆', bajo:'●', no_concluyente:'?', ninguno:'✓' });   // señal que se entiende sin color
const HISTORY_COVERAGE_LABEL = Object.freeze({ complete:'Revisión completa', partial:'Revisión parcial', unavailable:'Sin datos suficientes', unknown:'Cobertura no registrada' });
const HISTORY_STATUS_VALUES = Object.freeze(['signals','no_signals','indeterminate']);
function presentationFromParts(p){
  const score = Number.isFinite(p.score) ? Math.max(0, p.score) : 0;
  const status = HISTORY_STATUS_VALUES.indexOf(p.status) >= 0 ? p.status : 'indeterminate';
  let level = scoreTier(score);
  if(status === 'signals' && level === 'ninguno') level = 'bajo';   // hay señales (p. ej. solo privacidad): nunca «sin señales relevantes»
  const category = status === 'indeterminate' ? 'no_concluyente' : (status === 'no_signals' ? 'ninguno' : level);
  const coverage = ['complete','partial','unavailable'].indexOf(p.coverage) >= 0 ? p.coverage : 'unknown';
  return { status, level, coverage, destinationUnknown: !!p.destinationUnknown, score, category,
    label: HISTORY_CATEGORY_LABEL[category], color: HISTORY_CATEGORY_COLOR[category], mark: HISTORY_CATEGORY_MARK[category],
    coverageLabel: HISTORY_COVERAGE_LABEL[coverage] };
}
/* Desde un análisis recién hecho (assessFindings). */
function presentationFromAssessment(asm, score){
  return presentationFromParts({ status: asm.status, score: score == null ? asm.headline : score, coverage: asm.coverage.state, destinationUnknown: asm.destination === 'unknown' });
}
/* Desde un registro guardado. v233+: usa el estado guardado. Registros anteriores: nunca se infiere cobertura completa;
   se conserva el criterio conservador de v226/v227 (destino sin comprobar o cobertura no completa con puntuación baja ⇒ no concluyente). */
function historyPresentation(h){
  h = h || {};
  const score = Number.isFinite(h.score) ? h.score : 0;
  // El enlace más grave manda en la clasificación del historial; la puntuación del archivo no cambia.
  const x = h.enlaces;
  if(x && ['critico','alto','medio'].includes(x.level) && x.score > score) return historyPresentation({ score:x.score, coverage:h.coverage });
  if(HISTORY_STATUS_VALUES.indexOf(h.status) >= 0){
    const pr = presentationFromParts({ status:h.status, score, coverage:h.coverage, destinationUnknown:!!h.unresolved });
    if(typeof h.level === 'string' && HISTORY_CATEGORY_ORDER.indexOf(h.level) >= 0 && h.level !== 'no_concluyente' && pr.status === 'signals') pr.level = h.level === 'ninguno' ? 'bajo' : h.level;
    if(pr.status === 'signals') { pr.category = pr.level; pr.label = HISTORY_CATEGORY_LABEL[pr.category]; pr.color = HISTORY_CATEGORY_COLOR[pr.category]; pr.mark = HISTORY_CATEGORY_MARK[pr.category]; }
    return pr;
  }
  const covKnown = ['complete','partial','unavailable'].indexOf(h.coverage) >= 0;
  let status;
  if(score < 35 && (h.unresolved || h.coverage === 'partial' || h.coverage === 'unavailable')) status = 'indeterminate';
  else if(score > 0) status = 'signals';
  else status = (covKnown && h.coverage === 'complete') ? 'no_signals' : 'indeterminate';   // sin dato de cobertura no se da por completo
  return presentationFromParts({ status, score, coverage:h.coverage, destinationUnknown:!!h.unresolved });
}
function historyVerdict(h){
  const pr = historyPresentation(h);
  return { label: pr.label, color: pr.color, mark: pr.mark, presentation: pr };
}
/* Recuentos con categorías EXCLUYENTES: cada análisis cuenta en una sola; la suma es siempre el total. */
function historyCategoryCounts(list){
  const counts = {}; HISTORY_CATEGORY_ORDER.forEach(k => { counts[k] = 0; });
  let total = 0;
  (list || []).forEach(h => { if(!h) return; counts[historyPresentation(h).category]++; total++; });
  return { counts, total };
}
/* Filtros del historial: nivel (categoría excluyente) y cobertura (independiente). */
function historyMatchesFilters(h, f){
  const pr = historyPresentation(h);
  if(f.nivel === 'alto_critico'){
    if(!['alto','critico'].includes(pr.category)) return false;
  } else if(f.nivel && pr.category !== f.nivel) return false;
  if(f.cobertura && pr.coverage !== f.cobertura) return false;
  return true;
}
function hasUnknownDestination(findings){ return (findings||[]).some(f=>f && f.id==='url.destination_unknown'); }
/* v233 — resultado del último intento de guardado, para avisar sin ruido y distinguir «historial desactivado» de un fallo real. */
let lastHistorySave = { ok:false, reason:'none', ts:null };
function historyStorageErrorReason(e){
  if(e && (e.name === 'QuotaExceededError' || e.name === 'NS_ERROR_DOM_QUOTA_REACHED' || e.code === 22 || e.code === 1014)) return 'quota';
  if(e && (e.name === 'SecurityError' || e.name === 'InvalidAccessError')) return 'blocked';
  return 'error';
}
const HISTORY_SAVE_MESSAGES = Object.freeze({
  private: { kind:'info', title:'Este análisis no se guarda en el historial.', body:'Tienes activada la opción «No guardar historial» (Ajustes). El resultado que ves no cambia.' },
  quota:   { kind:'warn', title:'No se ha podido guardar este análisis en el historial.', body:'El espacio del navegador está lleno. El resultado que ves sigue siendo válido. Para hacer sitio, borra análisis antiguos en Historial → «Borrar historial» o reduce el máximo en Ajustes.' },
  blocked: { kind:'warn', title:'No se ha podido guardar este análisis en el historial.', body:'Tu navegador no permite guardar datos de Vigía (por ejemplo, por una navegación privada del propio navegador o por bloqueo de almacenamiento). El resultado que ves sigue siendo válido.' },
  corrupt: { kind:'warn', title:'No se ha podido guardar este análisis en el historial.', body:'El historial guardado no se puede leer y no se ha modificado. Puedes vaciarlo en Historial → «Borrar historial» para empezar de nuevo. El resultado que ves sigue siendo válido.' },
  error:   { kind:'warn', title:'No se ha podido guardar este análisis en el historial.', body:'Ha ocurrido un error al guardar. El resultado que ves sigue siendo válido.' }
});
let _historyPrivateNoticeShown = false;
function showHistorySaveNotice(reason){
  const el = document.getElementById('history-save-notice');
  if(!el) return;
  const m = HISTORY_SAVE_MESSAGES[reason];
  if(!m){ el.hidden = true; el.innerHTML = ''; return; }
  if(reason === 'private'){ if(_historyPrivateNoticeShown) return; _historyPrivateNoticeShown = true; }   // información: una vez por sesión
  el.className = 'history-notice ' + (m.kind === 'warn' ? 'is-warn' : 'is-info');
  el.setAttribute('role', m.kind === 'warn' ? 'alert' : 'status');
  el.setAttribute('aria-live', m.kind === 'warn' ? 'assertive' : 'polite');
  el.dataset.reason = reason;
  el.innerHTML = '<span class="hn-mark" aria-hidden="true">' + (m.kind === 'warn' ? '⚠' : 'ℹ') + '</span><div class="hn-body"><b>' + escapeHtml((m.kind === 'warn' ? 'Aviso: ' : '') + m.title) + '</b> ' + escapeHtml(m.body) + '</div>'
    + '<button type="button" class="hn-close" aria-label="Cerrar este aviso">Cerrar</button>';
  el.hidden = false;
  const btn = el.querySelector('.hn-close');
  if(btn) btn.addEventListener('click', () => { el.hidden = true; el.innerHTML = ''; });
}
function clearHistorySaveNotice(){
  const el = document.getElementById('history-save-notice');
  if(el && !el.hidden && el.dataset.reason && el.dataset.reason !== 'private'){ el.hidden = true; el.innerHTML = ''; }
}
function saveHistory(kind, subject, score, extra){ // v209: asunto saneado (sin tokens/tarjetas/IBAN), retención y máximo configurables
  // El aviso de instalación se basa en "¿ha completado ya un análisis?", no en si
  // se guarda o no en el historial — por eso se cuenta aquí, antes de mirar el modo privado.
  try{ maybeShowInstallBanner(); }catch(e){}
  if(isPrivateMode()){ lastHistorySave = { ok:false, reason:'private', ts:null }; showHistorySaveNotice('private'); return null; }   // v233: no es un fallo; se informa una vez
  if(typeof privSessionBlocked === 'function' && privSessionBlocked()){ lastHistorySave = { ok:false, reason:'session_cleared', ts:null }; return null; }   // v216: no repoblar tras borrar la sesión
  try{
    let hist;
    try{
      const raw = localStorage.getItem('vigia_history');
      hist = JSON.parse(raw || '[]');
      if(!Array.isArray(hist)) throw new Error('historial con formato inesperado');
    }catch(readErr){
      // v233: un historial ilegible NO se sobrescribe en silencio (se perdería): se avisa y se deja intacto.
      lastHistorySave = { ok:false, reason: (readErr && readErr.name === 'SyntaxError') || /formato/.test(String(readErr && readErr.message)) ? 'corrupt' : historyStorageErrorReason(readErr), ts:null };
      showHistorySaveNotice(lastHistorySave.reason); return null;
    }
    // v233: solo metadatos mínimos. Estado, nivel, cobertura y destino desconocido se guardan por separado y nunca el contenido.
    const entry = {id: (globalThis.crypto && crypto.randomUUID) ? crypto.randomUUID() : Date.now().toString(36) + Math.random().toString(36).slice(2), kind, subject: sanitizeHistorySubject(kind, subject).slice(0,120), score, ts: Date.now()};
    if(extra && extra.hash) entry.hash = extra.hash;
    if(extra && extra.origin === 'qr') entry.origin = 'qr';   // solo registros nuevos
    if(extra && extra.enlaces) entry.enlaces = extra.enlaces;
    if(extra && extra.tags && extra.tags.domain && !entry.tags) entry.tags = { domain: extra.tags.domain };   // campo nuevo y opcional: las entradas antiguas no lo tienen ni se reescriben
    let unresolved = !!(extra && extra.unresolved);
    if(extra && Array.isArray(extra.findings)){   // v227: solo estado y número de limitaciones; nunca el contenido
      const module = extra.module || (kind === 'archivo' ? 'documento' : kind);
      noteModuleRun(extra.findings, module);
      const asm = assessFindings(extra.findings, module);
      const cov = asm.coverage;
      entry.coverage = cov.state; entry.limitations = cov.limitations.length;
      unresolved = unresolved || asm.destination === 'unknown';
      const pr = presentationFromAssessment(asm, score);
      entry.status = pr.status; entry.level = pr.level;
    }
    if(unresolved) entry.unresolved = true;
    // "tags" son señales ligeras (dominio, marca imitada, editor sospechoso, trackers...)
    // extraídas de los propios hallazgos ya generados por cada motor — no se guarda el
    // informe completo, solo lo mínimo para que el Centro de Inteligencia pueda agregar
    // patrones entre TODOS los módulos, no solo URLs. Ver deriveTags* más abajo.
    if(extra && extra.tags && Object.keys(extra.tags).length) entry.tags = extra.tags;
    hist.unshift(entry);
    // Se retienen más entradas que antes (300 en vez de 40) para que el Centro
    // de Inteligencia del Dashboard tenga una muestra representativa donde
    // detectar patrones repetidos; la lista visible de "Últimos análisis" sigue
    // mostrando solo las más recientes.
    localStorage.setItem('vigia_history', JSON.stringify(pruneHistoryList(hist)));
    lastHistorySave = { ok:true, reason:'saved', ts:entry.ts };
    clearHistorySaveNotice();
    try{ renderHistory(); }catch(_){ /* el guardado ya se hizo; un fallo de pintado no es un fallo de guardado */ }
    return entry.ts;
  }catch(e){
    // v233: antes se ignoraba en silencio. Ahora se avisa y se distingue cuota llena, almacenamiento bloqueado y otros errores.
    lastHistorySave = { ok:false, reason: historyStorageErrorReason(e), ts:null };
    showHistorySaveNotice(lastHistorySave.reason);
    return null;
  }
}
/* Añade (o completa) tags de una entrada de historial ya guardada, identificada por su
   timestamp — usado cuando una señal solo está disponible después de guardar el análisis
   inicial (p. ej. la verificación de SPF/DKIM/DMARC de correo, que ocurre bajo demanda tras
   pulsar un botón aparte, no en el momento de analizar el correo). */
function augmentHistoryEntry(ts, tags){
  if(!ts || isPrivateMode() || !tags || !Object.keys(tags).length) return;
  try{
    const hist = JSON.parse(localStorage.getItem('vigia_history')||'[]');
    const entry = hist.find(h=>h.ts===ts);
    if(!entry) return;
    entry.tags = Object.assign({}, entry.tags, tags);
    localStorage.setItem('vigia_history', JSON.stringify(hist));
  }catch(e){}
}

/* ---- Extracción de señales ligeras a partir de los findings[] ya calculados por cada motor,
   reutilizando los mismos textos que ya se muestran en pantalla (mismo espíritu que ya usaba
   el Centro de Inteligencia solo para URLs, ahora generalizado a los 8 módulos). ---- */
const BRAND_TITLE_PATTERNS = [
  /^Posible imitación del dominio de "([^"]+)"/,
  /^Nombre de marca "([^"]+)" dentro de un dominio ajeno/,
  /imita a la marca "([^"]+)"/,
  /imita a "([^"]+)"/,
  /muy parecido a la marca "([^"]+)", pero no idéntico/,
  /marca "([^"]+)" en un correo/,
];
function extractBrandTag(findings){
  // Punto 15 - Fase 3 (v121): antes solo miraba el TEXTO del título con regex — el mismo
  // antipatrón que el resto de la migración de findings estructurados quería eliminar. Ahora
  // prefiere evidence.brand (dato estructurado, presente en todo hallazgo de marca/dominio desde
  // Fase 2), y el regex sobre título queda solo como red de seguridad por si algún finding futuro
  // no lo rellenara.
  for(const f of findings||[]){
    if(f.sev==='ok') continue;
    if(f.evidence && f.evidence.brand) return f.evidence.brand;
  }
  for(const f of findings||[]){
    if(f.sev==='ok') continue;
    for(const re of BRAND_TITLE_PATTERNS){
      const m = f.title.match(re);
      if(m) return m[1];
    }
  }
  return null;
}
// Suplantación de EDITOR/DESARROLLADOR/FIRMANTE (no del identificador de paquete ni de un
// dominio): solo lo que produce checkNameImpersonation()/checkBrandDeveloperMismatch().
function extractEditorTag(findings, declaredEditor){
  const suspicious = (findings||[]).some(f =>
    (/^(El editor|El firmante)/.test(f.title) && /imita a la marca "/.test(f.title)) ||
    /el editor declarado no la menciona/i.test(f.title)
  );
  if(!suspicious) return {};
  return { editorSuspicious: true, editor: (declaredEditor||'').slice(0,60) || undefined };
}
// Nombres de librerías/SDKs de publicidad o rastreo (APK/IPA), o categorías de rastreador
// (registro de conexiones importado) — ambas fuentes alimentan el mismo widget.
function extractTrackerTags(findings){
  const trackers = [];
  (findings||[]).forEach(f=>{
    if(/^SDK de publicidad:/.test(f.title) || /^Rastreador \/ analítica \/ atribución:/.test(f.title)){
      (f.desc||'').split(',').map(s=>s.trim()).filter(Boolean).forEach(n=>trackers.push(n));
    }
    const m = f.title.match(/^Rastreador conocido: (.+)$/);
    if(m) trackers.push(m[1]);
  });
  return trackers.length ? [...new Set(trackers)].slice(0,15) : [];
}
/* v233 — una fila de historial: etiqueta, marca que se entiende sin color, puntuación y cobertura (todo desde la clasificación central). */
const HISTORY_ICONS = {"qr": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\" focusable=\"false\"><path d=\"M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h3v3h4v4M14 20v1M21 14v1\"/></svg>", "url": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\" focusable=\"false\"><path d=\"M10 14L14 10M8 10L5 13A4 4 0 0 0 11 19L14 16M16 14L19 11A4 4 0 0 0 13 5L10 8\"/></svg>", "email": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\" focusable=\"false\"><path d=\"M3 5H21V19H3Z M3 6L12 13L21 6\"/></svg>", "app": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\" focusable=\"false\"><path d=\"M7 2H17Q19 2 19 4V20Q19 22 17 22H7Q5 22 5 20V4Q5 2 7 2ZM11 18H13\"/></svg>", "sms": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\" focusable=\"false\"><path d=\"M3 4H21V17H10L5 21V17H3Z M7 9H17M7 12H13\"/></svg>", "archivo": "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\" focusable=\"false\"><path d=\"M5 2H14L19 7V22H5Z M14 2V7H19M9 12H15M9 16H13\"/></svg>"};
/* Identidad de un registro: id propio; los antiguos, por su contenido completo (nunca se reescriben). */
function historyKey(h){ return h.id ? 'id:' + h.id : JSON.stringify(h); }
/* Tipo visible: QR solo con metadato fiable; un registro antiguo sigue siendo Archivo. */
function historyType(h){ return h.kind === 'archivo' && h.origin === 'qr' ? 'qr' : h.kind; }
function renderHistoryRow(h, kindLabel, n){
  const v = historyVerdict(h), pr = v.presentation;
  const d = new Date(h.ts), ok = !isNaN(d);
  const link = !!(h.enlaces && ['critico','alto'].includes(h.enlaces.level));
  const key = escapeHtml(historyKey(h) + '#' + n);
  const time = ok ? d.toLocaleTimeString('es-ES',{hour:'2-digit',minute:'2-digit'}) : 'Hora no registrada';
  const date = ok ? d.toLocaleDateString('es-ES',{day:'numeric', month:'short',year:'numeric'})+' · '+time : 'Fecha no registrada';
  const label = escapeHtml(kindLabel[historyType(h)] || String(h.kind));
  const coverage = escapeHtml(pr.coverageLabel || (pr.coverage==='complete' ? 'Revisión completa' : 'Cobertura no registrada'));
  const detail = ({partial:'Parte de la comprobación quedó pendiente.', unavailable:'Faltaba información para obtener un resultado.', unknown:'Este registro antiguo no indica el alcance.'})[pr.coverage] || '';
  const score = Number.isFinite(h.score) ? h.score+'/100' : 'Sin puntuación';
  const scoreText = h.enlaces && Number.isFinite(h.enlaces.score) ? 'Archivo '+score+' · Enlace '+h.enlaces.score+'/100' : score;
  const domains = h.enlaces && Array.isArray(h.enlaces.domains)
    ? [...new Set(h.enlaces.domains.filter(d => typeof d === 'string' && d.trim()))] : [];
  // El texto del QR puede haberse recortado antes del guardado. No reconstruir la ruta.
  const qr = historyType(h) === 'qr';
  const qrDomain = qr && h.tags && typeof h.tags.domain === 'string' && h.tags.domain.trim();
  const title = qrDomain ? 'QR · Dominio: ' + qrDomain
    : qr ? 'Vista previa del QR · ' + String(h.subject || '').replace(/^QR:\s*/i, '') : h.subject;
  const advice = qrDomain && ['critico','alto'].includes(pr.category)
    ? 'No abras esta dirección. Si necesitas acceder al servicio, usa su aplicación o su web oficial.'
    : link ? 'No abras los enlaces de este documento. Confirma su origen por otra vía.' : ({
    critico:'Confirma el origen por otra vía antes de continuar.',
    alto:'Confirma el origen por otra vía antes de continuar.',
    medio:'Comprueba quién te lo ha enviado antes de usarlo.',
    bajo:'En su momento se observaron señales de riesgo bajo.',
    ninguno:'En su momento no se detectaron señales relevantes. Esto no garantiza que sea seguro.',
    no_concluyente:'Un resultado sin confirmar no equivale a uno sin señales.'
  })[pr.category] || '';
  return `<li><details class="history-item" data-key="${key}" data-category="${pr.category}" data-coverage="${pr.coverage}">
    <summary><span class="vg-kind">${HISTORY_ICONS[historyType(h)] || HISTORY_ICONS.archivo}</span>
      <span class="bit-name"><b>${escapeHtml(title)}</b>
      <span class="h-meta">${label} · ${time}${pr.coverage==='complete' ? '' : '<span class="only-basico"> · '+coverage+'</span>'}${pr.destinationUnknown ? ' · Destino sin comprobar' : ''}</span></span>
      <span class="h-verdict" style="color:${v.color};"><span aria-hidden="true">${v.mark} </span>${escapeHtml(v.label)}${link ? '<strong>Aviso: contiene un enlace peligroso</strong>' : ''}</span>
      <span class="bit-coverage only-avanzado">${coverage}<small>${scoreText}</small></span></summary>
    <div class="bit-detail">
      <strong>Ficha guardada · ${date}</strong>
      <p class="only-basico">${coverage}. ${detail}</p>
      ${detail ? '<p class="only-avanzado">'+detail+'</p>' : ''}
      ${domains.length ? '<div class="only-avanzado"><strong>Dominios guardados</strong><ul>'+domains.map(d => '<li><bdi>'+escapeHtml(d)+'</bdi></li>').join('')+'</ul><p>La puntuación del enlace es la más alta de las revisadas. El historial no conserva cada dirección completa.</p></div>' : ''}
      ${Number.isFinite(h.limitations) ? '<p class="only-avanzado">Limitaciones: '+h.limitations+'</p>' : ''}
      ${advice ? '<p>'+advice+'</p>' : ''}
      <p class="bit-foot">Es un resultado anterior. Abrir la ficha no repite el análisis.</p>
      ${n ? `<button type="button" class="btn ghost history-del" data-del="${escapeHtml(historyKey(h))}">Eliminar este registro</button>` : ''}
    </div>
  </details></li>`;
}
/* Recuentos en lenguaje llano para el modo Sencillo: categorías excluyentes, siempre suman el total mostrado. */
function renderHistoryCounts(list){
  const { counts, total } = historyCategoryCounts(list);
  const parts = HISTORY_CATEGORY_ORDER.filter(k => counts[k] > 0).map(k => HISTORY_CATEGORY_MARK[k] + ' ' + HISTORY_CATEGORY_LABEL[k] + ': ' + counts[k]);
  return { total, text: parts.join(' · '), counts };
}
/* v242 — Resumen B (Sencillo) y C (Técnico, con only-avanzado) sobre los mismos registros filtrados que la lista. */
function renderHistoryOverview(rows, total, kindLabel, filtros){
  const box = document.getElementById('history-overview');
  if(!box) return;
  box.hidden = !total;
  renderSelection(rows,!total);
  const n = rows.length, rc = historyCategoryCounts(rows).counts;
  const cuenta = (fn) => rows.filter(fn).length;
  const cifra = (campo, valor, num, etiqueta) => num ? `<button type="button" class="vg-num" aria-label="Ver análisis · ${escapeHtml(etiqueta)} (${num})" data-ov="${campo}" data-val="${escapeHtml(valor)}">${num}</button>` : '<span class="ov-zero">0</span>';
  const barra = (campo, valor, texto, num) => `<li data-tone="${valor}"><span>${escapeHtml(texto)}</span> ${cifra(campo, valor, num, texto)}<progress max="${n || 1}" value="${num}" aria-hidden="true"></progress></li>`;
  const valid = rows.filter(h => historyPresentation(h).category !== 'no_concluyente' && Number.isFinite(h.score));
  const media = valid.length ? Math.round(valid.reduce((s,h)=>s+h.score,0)/valid.length)+' puntos sobre 100' : '—';
  const excluded = n - valid.length;
  const period = document.getElementById('history-filter-fecha').selectedOptions[0]?.textContent || 'Todo';
  const kinds = Object.keys(kindLabel).filter(k => cuenta(h => historyType(h) === k));
  const cov = h => historyPresentation(h).coverage;
  const covs = [['complete','Revisión completa'],['partial','Revisión parcial'],['unavailable','Sin datos suficientes'],['unknown','Cobertura no registrada']];
  const warning = isPrivateMode() && total ? '<div class="bit-notice">'+bitPaused()+'</div>' : '';
  box.classList.toggle('bit-none', !n);
  if(!n){
    box.innerHTML = total ? warning + bitNoMatch() : '';
    if(total) box.querySelector('.bit-empty').insertAdjacentHTML('beforeend','<button type="button" data-ov="reset">Quitar filtros y búsqueda</button>');
    return;
  }
  const stat = (title, value, field, key) => {
    const content = `<strong>${value}</strong> ${title}`;
    return value ? `<button type="button" data-ov="${field}" data-val="${key}">${content}</button>` : `<span>${content}</span>`;
  };
  const high = h => ['critico','alto'].includes(historyPresentation(h).category);
  const level = document.getElementById('history-filter-nivel').value;
  const tableRows = kinds.map(k => {
    const part = rows.filter(h=>historyType(h)===k);
    return `<tr><th scope="row"><span class="vg-kind">${HISTORY_ICONS[k] || HISTORY_ICONS.archivo}</span>${kindLabel[k]}</th>
      <td>${cifra('tipo', k, part.length, kindLabel[k])}</td><td>${part.filter(high).length}</td>
      <td>${part.filter(h=>cov(h)==='partial').length}</td><td>${part.filter(h=>!Number.isFinite(h.score)).length}</td></tr>`;
  }).join('');
  box.innerHTML = `${warning}<div class="bit-scope"><span>${escapeHtml(period)}</span><h3 tabindex="-1">${n} de ${total} análisis</h3>
    ${filtros ? '<button type="button" class="btn ghost" data-ov="reset">Quitar filtros</button>' : ''}</div>
    <div class="bit-stats">
      ${stat('Análisis',n,'todos','')}
      ${stat('Riesgo alto o crítico',rc.alto+rc.critico,'nivel',level || 'alto_critico')}
      ${stat('Con revisión parcial',cuenta(h=>cov(h)==='partial'),'cobertura','partial')}
    </div>
    <div class="only-avanzado bit-table">
      <table class="vg-table"><caption>Actividad por tipo</caption><thead><tr><th scope="col">Tipo</th><th scope="col">Total</th><th scope="col">Riesgo alto o crítico</th><th scope="col">Parciales</th><th scope="col">Sin puntuación</th></tr></thead><tbody>${tableRows}</tbody></table>
    </div>
    <p class="hint">Una revisión parcial también puede tener riesgo alto. Pulsa una cifra enmarcada para ver sus análisis.</p>
    <div class="bit-breakdown">
      <section><h4>Resultados</h4><ul class="vg-bars">${HISTORY_CATEGORY_ORDER.filter(k => rc[k]).map(k => barra('nivel', k, HISTORY_CATEGORY_LABEL[k], rc[k])).join('')}</ul></section>
      <section class="only-avanzado"><h4>Cobertura</h4><ul class="vg-bars">${covs.map(([v,t]) => barra('cobertura', v, t, cuenta(h => cov(h) === v))).join('')}</ul></section>
    </div>
    <p class="only-avanzado dash-mean hint">Media técnica: <b>${media}</b> (en documentos, solo el archivo), calculada con ${valid.length} de ${n} análisis${excluded ? ` (se excluyen ${excluded} no concluyentes o sin puntuación)` : ''}. Son puntos de la escala de Vigía, no un porcentaje ni una probabilidad.</p>`;
}
document.getElementById('history-overview').addEventListener('click', e => {
  const b = e.target.closest('[data-ov]');
  if(!b) return;
  if(b.dataset.ov === 'reset'){ document.getElementById('history-reset').click(); document.querySelector('#history-overview h3')?.focus(); return; }
  if(b.dataset.ov !== 'todos') document.getElementById('history-filter-' + b.dataset.ov).value = b.dataset.val;
  historyPage = 0;
  renderHistory();
  document.getElementById('historial-tab-anteriores').click();
  document.getElementById('history-count').focus();
});
const HISTORY_PAGE = 20;
let historyPage = 0, historyPageFor = '';
function bitPaused(){
  return 'Has dejado de guardar análisis. Los anteriores siguen aquí. <button type="button" data-bit-settings>Ajustes de historial</button>';
}
function bitNoMatch(){
  return '<div class="bit-empty"><h3>No hay coincidencias</h3><p>Prueba con otro término o cambia los filtros.</p></div>';
}
function bitEmpty(el, paused){
  const card = document.getElementById('dash-empty-state');
  card.querySelector('path').setAttribute('d', paused ? 'M5 10H19V21H5ZM8 10V7A4 4 0 0 1 16 7V10' : 'M5 2H14L19 7V22H5Z M14 2V7H19M9 12H15M9 16H13');
  card.querySelector('h3').textContent = paused ? 'El historial está desactivado' : 'Aún no hay análisis guardados';
  card.querySelector('p').textContent = paused
    ? 'Puedes seguir comprobando lo que recibes. Si quieres conservar los próximos resultados, activa el historial en Ajustes.'
    : 'Aquí aparecerán las próximas comprobaciones que guardes en este dispositivo.';
  const copy = card.cloneNode(true);
  copy.removeAttribute('id');
  copy.removeAttribute('style');
  el.replaceChildren(copy);
  if(paused){
    const note = document.getElementById('history-off-note');
    note.textContent = copy.querySelector('h3').textContent;
    copy.querySelector('h3').replaceChildren(note);
  }
}
document.getElementById('panel-historial').addEventListener('click', e=>{
  if(!e.target.closest('button[data-bit-settings]')) return;
  activateTab('ajustes');
  const toggle = document.getElementById('private-mode-toggle');
  toggle.focus({preventScroll:true});
  toggle.scrollIntoView({block:'center'});
});
function renderHistory(){
  const el = document.getElementById('history-list');
  if(!el) return;
  let hist = [];
  let unreadable = false;
  try{ hist = JSON.parse(localStorage.getItem('vigia_history')||'[]'); }catch(e){ unreadable = true; }
  if(!Array.isArray(hist)){ hist = []; unreadable = true; }
  if(!unreadable) hist = hist.filter(h => h && typeof h === "object");
  const reset = document.getElementById('history-reset');
  if(el.contains(reset)) document.getElementById('history-filters').after(reset);
  reset.textContent = 'Limpiar filtros';
  const note = document.getElementById('history-off-note');
  if(el.contains(note)) document.getElementById('history-count').before(note);
  note.hidden = true;
  document.getElementById('history-clear-btn').hidden = !hist.length;
  document.getElementById('historial-lista-block').classList.toggle('bit-no-data', !hist.length);
  if(!hist.length){
    document.getElementById('history-reset').hidden = true;
    document.getElementById('history-filter-n').textContent = '';
  }
  document.querySelectorAll('[data-hist-fecha]').forEach(c=>{
    c.disabled = !hist.length;
    c.setAttribute('aria-pressed',String(c.dataset.histFecha === document.getElementById('history-filter-fecha').value));
  });
  if(unreadable){
    el.innerHTML = '<div class="bit-notice" role="alert">No se puede leer el historial guardado. No se ha modificado.</div>';
    ['history-count','history-summary'].forEach(id => { document.getElementById(id).textContent = ''; });
    document.getElementById('history-overview').hidden = false;
    document.getElementById('history-overview').innerHTML = el.innerHTML;
    renderSelection([],false);
    return;
  }
  const countEl = document.getElementById('history-count');
  const sumEl = document.getElementById('history-summary');
  const offEl = document.getElementById('history-off-note');
  if(offEl){
    offEl.hidden = !isPrivateMode();
    offEl.innerHTML = isPrivateMode() ? bitPaused() : '';
  }
  if(!hist.length){
    renderHistoryOverview([], 0, {}, false);
    bitEmpty(el, isPrivateMode());
    if(countEl) countEl.textContent = '';
    if(sumEl) sumEl.innerHTML = '';
    return;
  }
  const kindLabel = {url:'Enlace', email:'Correo', app:'Aplicación', sms:'SMS o teléfono', archivo:'Archivo', qr:'Código QR'};
  const fTipo = document.getElementById('history-filter-tipo');
  const fNivel = document.getElementById('history-filter-nivel');
  const fCob = document.getElementById('history-filter-cobertura');
  const fFecha = document.getElementById('history-filter-fecha');
  const tipoVal = fTipo ? fTipo.value : '';
  const nivelVal = fNivel ? fNivel.value : '';
  const cobVal = fCob ? fCob.value : '';
  const fechaVal = fFecha ? fFecha.value : '';
  const q = histNorm((document.getElementById('history-search') || {}).value);
  document.querySelectorAll('[data-hist-fecha]').forEach(c => c.setAttribute('aria-pressed', String(c.dataset.histFecha === fechaVal)));
  const now = Date.now();
  const DAY = 24*60*60*1000;
  const ayer = new Date(); ayer.setDate(ayer.getDate()-1);
  const filtered = hist.filter(h=>{
    if(!h) return false;
    if(tipoVal && historyType(h) !== tipoVal) return false;
    if(!historyMatchesFilters(h, { nivel:nivelVal, cobertura:cobVal })) return false;   // v233: misma clasificación que la etiqueta
    if(fechaVal === 'hoy' && !isToday(h.ts)) return false;
    if(fechaVal === '7d' && (now - h.ts) > 7*DAY) return false;
    if(fechaVal === '30d' && (now - h.ts) > 30*DAY) return false;
    if(fechaVal === 'ayer' && new Date(h.ts).toDateString() !== ayer.toDateString()) return false;
    if(q && !histNorm([h.subject, kindLabel[historyType(h)], ...historyDomains(h)].join(' ')).includes(q)) return false;
    return true;
  });
  const firma = JSON.stringify([tipoVal,nivelVal,cobVal,fechaVal,q]);
  if(firma !== historyPageFor){ historyPage = 0; historyPageFor = firma; }
  const nf = [tipoVal,nivelVal,cobVal,fechaVal].filter(Boolean).length;
  document.getElementById('history-filter-n').textContent = nf ? ' (' + nf + ')' : '';
  document.getElementById('history-reset').hidden = !(nf || q);
  const anyFilter = !!(tipoVal||nivelVal||cobVal||fechaVal||q);
  renderHistoryOverview(filtered, hist.length, kindLabel, anyFilter);
  if(countEl){
    countEl.textContent = anyFilter
      ? `Mostrando ${filtered.length} de ${hist.length} análisis`
      : (hist.length === 1 ? '1 análisis guardado' : `${hist.length} análisis guardados`);
  }
  if(sumEl){
    const rc = renderHistoryCounts(filtered);
    sumEl.innerHTML = filtered.length ? `<b>Resumen de lo mostrado (${rc.total}):</b> ${escapeHtml(rc.text)}` : '';
  }
  if(!filtered.length){
    el.innerHTML = bitNoMatch();
    reset.textContent = 'Quitar filtros y búsqueda';
    el.firstElementChild.append(reset);
    return;
  }
  const seen = {};
  const open = new Set([...el.querySelectorAll('details[open]')].map(x => x.dataset.key));
  const days = new Map();
  const pages = Math.ceil(filtered.length / HISTORY_PAGE);
  historyPage = Math.min(historyPage, pages - 1);
  [...filtered].sort((x,y) => (y.ts||0) - (x.ts||0)).slice(historyPage * HISTORY_PAGE, (historyPage + 1) * HISTORY_PAGE).forEach(h => {
    const d = new Date(h.ts);
    const name = isNaN(d) ? 'Fecha no registrada' : isToday(h.ts) ? 'Hoy' : d.toDateString() === ayer.toDateString() ? 'Ayer' : d.toLocaleDateString('es-ES',{day:'numeric',month:'long',year:'numeric'});
    if(!days.has(name)) days.set(name, []);
    days.get(name).push(h);
  });
  el.innerHTML = [...days].map(([name, list]) => `<h3 class="vg-day${name === 'Hoy' ? ' is-today' : ''}">${escapeHtml(name)}</h3><ul class="vg-line">${list.map(h => { const k = historyKey(h); seen[k] = (seen[k] || 0) + 1; return renderHistoryRow(h, kindLabel, seen[k]); }).join('')}</ul>`).join('');
  el.querySelectorAll('details').forEach(x => { x.open = open.has(x.dataset.key); });
  if(pages > 1) el.insertAdjacentHTML('beforeend', `<nav class="vg-pages" aria-label="Páginas del historial"><button type="button" class="btn ghost" data-page="-1"${historyPage ? '' : ' disabled'}>Anterior</button><span>Página ${historyPage + 1} de ${pages}</span><button type="button" class="btn ghost" data-page="1"${historyPage < pages - 1 ? '' : ' disabled'}>Siguiente</button></nav>`);
}
function histNorm(t){ return String(t || '').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().trim(); }
document.addEventListener('DOMContentLoaded', renderHistory);
document.getElementById('history-search').addEventListener('input', renderHistory);
document.querySelectorAll('[data-hist-fecha]').forEach(c => c.addEventListener('click', () => { document.getElementById('history-filter-fecha').value = c.dataset.histFecha; renderHistory(); }));
document.getElementById('history-reset').addEventListener('click', () => { const focusList = document.activeElement === document.getElementById('history-reset'); ['search','filter-tipo','filter-nivel','filter-cobertura','filter-fecha'].forEach(n => { document.getElementById('history-'+n).value = ''; }); renderHistory(); if(focusList) document.getElementById('history-search').focus(); });
['history-filter-tipo','history-filter-nivel','history-filter-cobertura','history-filter-fecha'].forEach(id=>{
  const sel = document.getElementById(id);
  if(sel) sel.addEventListener('change', renderHistory);
});
function historyAsk(title, text, onYes){
  let snapshot;
  try { snapshot = localStorage.getItem('vigia_history'); }
  catch { return historyAfterDelete('No se puede acceder al historial.'); }
  const d = document.getElementById('history-confirm');
  document.getElementById('history-confirm-title').textContent = title;
  document.getElementById('history-confirm-text').textContent = text;
  document.getElementById('history-confirm-no').onclick = () => d.close();
  document.getElementById('history-confirm-yes').onclick = () => { d.close();
    try {
      if(localStorage.getItem('vigia_history') !== snapshot) historyAfterDelete('El historial ha cambiado. Revisa la lista y vuelve a intentarlo. No se ha borrado nada.');
      else onYes();
    } catch { historyAfterDelete('No se ha podido completar el borrado.'); }
    document.getElementById('history-count').focus(); };
  d.showModal();
}
function historyAfterDelete(msg){
  renderHistory(); renderDashboard();
  const c = document.getElementById('history-count');
  c.textContent = msg + (c.textContent ? ' ' + c.textContent : '');
}
/* Relee el almacenamiento en el momento de borrar: si no hay una coincidencia única, no se borra nada. */
function historyDeleteOne(key){
  try{
    const list = JSON.parse(localStorage.getItem('vigia_history') || '[]');
    const hits = list.map((h, i) => h && historyKey(h) === key ? i : -1).filter(i => i >= 0);
    if(hits.length !== 1) return historyAfterDelete('No se ha borrado nada: el historial ha cambiado o hay registros idénticos.');
    list.splice(hits[0], 1);
    localStorage.setItem('vigia_history', JSON.stringify(list));
    historyAfterDelete('Análisis borrado.');
  }catch(e){ historyAfterDelete('No se ha podido borrar.'); }
}
document.getElementById('history-list').addEventListener('click', e => {
  const p = e.target.closest('[data-page]');
  if(p){ historyPage += Number(p.dataset.page); renderHistory(); const c = document.getElementById('history-count'); c.focus(); c.scrollIntoView({block:'start'}); return; }
  const b = e.target.closest('[data-del]');
  if(b) historyAsk('¿Borrar este análisis?', 'Se borrará solo este registro. No se puede deshacer.', () => historyDeleteOne(b.dataset.del));
});
document.getElementById('history-clear-btn').addEventListener('click', () => {
  historyAsk('¿Borrar todo el historial?', 'Se borrarán todos los análisis guardados, también los que los filtros no muestran. No se puede deshacer.', () => {
    localStorage.removeItem('vigia_history'); historyAfterDelete('Historial borrado.');
  });
});
const privateModeToggle = document.getElementById('private-mode-toggle');
function updatePrivateModeChip(){
  const chip = document.getElementById('private-mode-chip');
  if(chip) chip.style.display = isPrivateMode() ? 'flex' : 'none';
}
// Petición del usuario: el chip de "Modo privado" no llevaba a Ajustes al pulsarlo. La clase
// .dash-goto-tab ya lo engancha de forma genérica (línea ~2430) y no se ha encontrado ningún
// motivo real en el código para que falle — pero se añade aquí un listener explícito y
// directo como refuerzo, por si algo del entorno real (navegador/lector de pantalla) impide
// que el genérico llegue a dispararse en este botón concreto.
const privateModeChipEl = document.getElementById('private-mode-chip');
if(privateModeChipEl) privateModeChipEl.addEventListener('click', ()=> activateTab('ajustes'));
if(privateModeToggle){
  privateModeToggle.checked = isPrivateMode();
  privateModeToggle.addEventListener('change', ()=>{
    try{ localStorage.setItem('vigia_private_mode', privateModeToggle.checked ? '1' : '0'); }catch(e){}
    updatePrivateModeChip();
    crossPauseSync();
    if(privateModeToggle.checked) crossInvalidate();
    if(typeof renderDashboard === 'function') renderDashboard();
  });
}

/* Fase 3 del punto 15 (correlación entre módulos, v120): correlación por hash SHA-256, opt-in y
   desactivada por defecto — el usuario decidió empezar solo por esta señal (máxima confianza
   posible: bytes idénticos, no una heurística de parecido) y mostrarla tanto de forma pasiva
   (Historial → Resumen) como activa (aviso dentro del propio informe nuevo). */
function crossModuleCorrelationEnabled(){
  // Estado efectivo: en pausa mientras no se guarda historial. La preferencia del usuario no cambia.
  try{ return crossCorrelationPreferred() && localStorage.getItem('vigia_private_mode') !== '1'; }catch(e){ return false; }
}
function crossCorrelationPreferred(){ try{ return localStorage.getItem('vigia_cross_correlation') === '1'; }catch(e){ return false; } }
const crossCorrelationToggle = document.getElementById('cross-correlation-toggle');
function crossPauseSync(){ const p = document.getElementById('cross-correlation-pause'); if(p) p.hidden = !(crossCorrelationPreferred() && localStorage.getItem('vigia_private_mode') === '1'); }
// Retira los resultados ya calculados que nombran análisis anteriores, con sus informes. No toca el historial ni envía nada.
function crossInvalidate(){
  Object.keys(reportStore).forEach(uid => {
    if(!(reportStore[uid].findings || []).some(f => /^correlation\./.test(f.id || ''))) return;
    delete reportStore[uid];
    document.querySelectorAll(`[data-uid="${uid}"], [data-report-uid="${uid}"], [data-ce-uid="${uid}"]`).forEach(n => {
      const zona = n.closest('[id$="-results"]');
      if(zona) zona.innerHTML = '<p class="hint" role="status">Resultado retirado al pausar los avisos de coincidencias. Repite el análisis: la comprobación local no envía datos.</p>';
    });
  });
}
if(document.getElementById('cross-correlation-pause')) crossPauseSync();
if(crossCorrelationToggle){
  crossCorrelationToggle.checked = crossCorrelationPreferred();
  crossCorrelationToggle.addEventListener('change', ()=>{
    if(!crossCorrelationToggle.checked) crossInvalidate();
    setTimeout(crossPauseSync);
    try{ localStorage.setItem('vigia_cross_correlation', crossCorrelationToggle.checked ? '1' : '0'); }catch(e){}
  });
}
/* Si el hash de este archivo ya aparece en el historial (de cualquier módulo: app, imagen,
   documento, ejecutable o comprimido), añade un aviso al PRINCIPIO de los propios findings de
   este análisis. No hace ninguna llamada externa: compara únicamente contra localStorage. */
/* Correlación histórica por DOMINIO y MARCA (punto 15, Fase 3, v124) — mismo patrón exacto que
   checkHashCorrelation: opt-in (mismo ajuste, "Avisarme si..."), solo compara contra el propio
   historial local, nunca sale del dispositivo. Se considera coincidencia solo cuando el dominio/
   marca aparece en un análisis de un MÓDULO DISTINTO (kind !== el actual): el mismo dominio
   repetido dos veces dentro de URLs, por ejemplo, ya lo cubre el widget "Dominios repetidos"
   existente, y no es el caso novedoso que esta fase quiere resolver. */
// Dominios de una entrada: el principal y los de los enlaces de un documento, sin repetir. Coincidencia exacta.
function historyDomains(h){ return [...new Set([h.tags && h.tags.domain, ...((h.enlaces && h.enlaces.domains) || [])].filter(Boolean))]; }
function checkDomainBrandCorrelation(domain, brand, currentKind, findings){
  if(!crossModuleCorrelationEnabled()) return;
  try{
    const hist = JSON.parse(localStorage.getItem('vigia_history')||'[]');
    if(domain){
      const prior = hist.find(h => h.kind !== currentKind && historyDomains(h).includes(domain));
      if(prior){
        const when = new Date(prior.ts).toLocaleDateString('es-ES', {day:'numeric', month:'short', year:'numeric'});
        // Corrección (documento del experto "Auditoría de correcciones v193", punto 2): esto era
        // 'high' — pero que un MISMO dominio aparezca en dos módulos de tu propio historial local
        // no demuestra nada por sí solo; es exactamente lo que pasaría si visitas paypal.com y
        // luego recibes un correo legítimo de paypal.com — ambos analizados alguna vez con Vigía.
        // Pasa a 'low', informativa: registra el patrón (relevante si además el dominio YA tenía
        // otras señales de riesgo) sin escalar la severidad del análisis por sí sola. La
        // correlación por SHA-256 (checkHashCorrelation, más abajo) es distinta y se queda en
        // 'high' a propósito: ahí la coincidencia es bytes idénticos, no solo "mismo dominio".
        // v204-15: antes el evidenceGroup era 'correlation:'+prior.ts — un timestamp de una entrada
        // PREVIA del historial, que puede colisionar entre sí (dos entradas distintas guardadas en el
        // mismo milisegundo) y no tiene relación alguna con QUÉ se está correlacionando. Ahora el grupo
        // se deriva de la propia evidencia (el dominio), siempre igual para el mismo dominio sin
        // importar qué entrada del historial lo disparó ni cuándo: estable, sin colisión con el grupo
        // de marca (prefijo distinto) y sin depender de ningún reloj.
        findings.unshift({sev:'low', dim:'authenticity', id:'correlation.domain_seen_before', confidence:CORRELATION_CONFIDENCE.EXACT_DOMAIN_MATCH,
          evidenceGroup:'correlation:domain:'+domain,
          evidence:{domain, priorKind:prior.kind, priorSubject:prior.subject, priorTs:prior.ts},
          title:`Este dominio ya apareció en otro análisis (${when})`,
          basic:`"${domain}" ya lo viste antes en un análisis de ${(MODULE_LABELS[prior.kind]||{}).label||prior.kind}: "${prior.subject}". Esto no es, por sí solo, una señal de riesgo — puede ser perfectamente el mismo dominio legítimo apareciendo por dos canales distintos.`,
          eli5:'Es la misma dirección apareciendo dos veces por caminos distintos — como reconocer el mismo número de teléfono llamándote primero por SMS y luego intentando pasar por un correo. A veces es sospechoso, y a veces es solo la misma empresa de siempre contactándote por otro medio.',
          desc:`Coincidencia exacta de dominio con una entrada de tu historial (${when}, módulo "${prior.kind}"): "${prior.subject}". Es un dato informativo, no una prueba de riesgo: solo indica repetición, no indica si el dominio es o no legítimo — para eso hacen falta las señales propias de ese análisis. Se compara únicamente contra tu propio historial guardado en este dispositivo — nunca sale de aquí. Puedes desactivar este aviso en Ajustes → Privacidad.`});
      }
    }
    if(brand){
      const prior = hist.find(h => h.kind !== currentKind && h.tags && h.tags.brand === brand);
      if(prior){
        const when = new Date(prior.ts).toLocaleDateString('es-ES', {day:'numeric', month:'short', year:'numeric'});
        // v204-15: mismo motivo que arriba — estable por marca, no por timestamp.
        findings.unshift({sev:'med', dim:'threat', id:'correlation.brand_seen_before', confidence:CORRELATION_CONFIDENCE.BRAND_IMPERSONATION_LOW,
          evidenceGroup:'correlation:brand:'+brand,
          evidence:{brand, priorKind:prior.kind, priorSubject:prior.subject, priorTs:prior.ts},
          title:`La marca "${brand}" ya apareció en otro análisis (${when})`,
          basic:`Ya viste algo relacionado con "${brand}" antes, en un análisis de ${(MODULE_LABELS[prior.kind]||{}).label||prior.kind}: "${prior.subject}".`,
          eli5:'Es como recibir el mismo intento de estafa por dos vías distintas: primero un enlace, luego un correo — no es casualidad, es la misma campaña probando varias puertas.',
          desc:`Coincidencia de marca con una entrada de tu historial (${when}, módulo "${prior.kind}"): "${prior.subject}". Ver la misma marca aparecer en distintos canales (un enlace, un correo, una app) es un patrón típico de campañas de phishing coordinadas, no una prueba definitiva por sí sola. Se compara únicamente contra tu propio historial local. Puedes desactivar este aviso en Ajustes → Privacidad.`});
      }
    }
  }catch(e){ /* localStorage no disponible: se ignora silenciosamente, igual que saveHistory */ }
}
function checkHashCorrelation(hash, findings){
  if(!hash || !crossModuleCorrelationEnabled()) return;
  try{
    const hist = JSON.parse(localStorage.getItem('vigia_history')||'[]');
    const prior = hist.find(h=>h.hash === hash);
    if(!prior) return;
    const when = new Date(prior.ts).toLocaleDateString('es-ES', {day:'numeric', month:'short', year:'numeric'});
    const viaOtroModulo = prior.kind !== 'archivo';
    findings.unshift({sev:'high', dim:'authenticity', id:'correlation.hash_seen_before', confidence:1,
      evidence:{priorKind:prior.kind, priorSubject:prior.subject, priorTs:prior.ts},
      title:`Ya analizaste este mismo archivo antes (${when})`,
      basic:`Este archivo, byte a byte idéntico, ya pasó por Vigía antes${viaOtroModulo?` como ${((MODULE_LABELS[prior.kind]||{}).label||prior.kind).toLowerCase()}`:''}: "${prior.subject}".`,
      eli5:'Aunque ahora te haya llegado con otro nombre o por otra vía, por dentro es exactamente el mismo archivo que ya viste — como reconocer a la misma persona aunque lleve puesta otra ropa.',
      desc:`Coincidencia por hash SHA-256 con una entrada de tu historial (${when}, guardada como "${prior.kind}"): "${prior.subject}". Es la comparación de mayor confianza posible porque son los mismos bytes exactos, no un simple parecido. Se compara únicamente contra tu propio historial guardado en este dispositivo — nunca sale de aquí. Puedes desactivar este aviso en Ajustes → Privacidad.`});
  }catch(e){ /* localStorage no disponible: se ignora silenciosamente, igual que saveHistory */ }
}
updatePrivateModeChip();

/* ---------------- Dashboard ---------------- */
const DASH_KIND_META = {
  url:      { label:'URLs analizadas', icon:'icon-link' },
  email:    { label:'Correos',         icon:'icon-mail' },
  sms:      { label:'SMS',             icon:'icon-chat' },
  app:      { label:'Apps',            icon:'icon-phone' },
  archivo:  { label:'Archivos',        icon:'icon-folder' },
};
const DASH_THREAT_THRESHOLD = 35; // a partir de "Riesgo alto" (ver scoreLabel)

function getHistory(){
  // v233: un historial con un elemento nulo o ajeno (dato antiguo o manipulado) no debe romper el resumen ni los filtros.
  try{ const a = JSON.parse(localStorage.getItem('vigia_history')||'[]'); return Array.isArray(a) ? a.filter(h => h && typeof h === 'object') : []; }catch(e){ return []; }
}
function isToday(ts){
  const d = new Date(ts), now = new Date();
  return d.getFullYear()===now.getFullYear() && d.getMonth()===now.getMonth() && d.getDate()===now.getDate();
}

function renderDashboard(){ renderHistory(); }
function renderSelection(rows, empty){
  document.getElementById('dash-empty-state').style.display = empty ? '' : 'none';
  for(const id of ['dash-recent-card','dash-intel-card']) document.getElementById(id).hidden = !rows.length;
  const kindLabel = {url:'Enlace', email:'Correo', app:'Aplicación', sms:'SMS o teléfono', archivo:'Archivo', qr:'Código QR'};
  document.getElementById('dash-recent-list').innerHTML = rows.length ? '<ul class="vg-line">' + rows.slice(0,8).map(h => renderHistoryRow(h, kindLabel)).join('') + '</ul>' : '';
  renderIntelCenter(rows);
}

/* ---------------- Patrones detectados (antes "Centro de Inteligencia" — mini-SIEM sobre el historial local, renombrado en la auditoría UX a un nombre que describe lo que hace, no el concepto técnico que lo inspira) ---------------- */

// Los 5 módulos de análisis usan exactamente estos 5 valores de "kind" en el historial
// (confirmado en cada saveHistory() de la app) — mapeo directo, sin heurística añadida.
const MODULE_LABELS = {
  url:     { label: 'URLs, dominios e IPs', icon: 'icon-link' },
  email:   { label: 'Correo electrónico',    icon: 'icon-mail' },
  app:     { label: 'Apps móviles',          icon: 'icon-phone' },
  sms:     { label: 'SMS y teléfono',        icon: 'icon-chat' },
  archivo: { label: 'Archivos',              icon: 'icon-folder' },
};

// Punto 15 (Fase 2, Historial, v119): ids cuyo título interpola SOLO una medida numérica que
// varía en cada análisis (nunca una marca, un TLD u otro dato categórico que sí interesa ver
// desglosado) — se cuentan por este id estable en vez de por el texto exacto del título, para
// que "el mismo patrón" se reconozca como tal aunque el número concreto no coincida.
const PATTERN_ID_DISPLAY_LABEL = {
  'url.high_entropy_domain': 'Entropía elevada en el nombre de dominio',
};

function computeIntel(hist){
  const domainCounts = {};
  const ipCounts = {};
  const brandCounts = {};
  const patternCounts = {};
  const hashCounts = {};
  const moduleCounts = {};
  const riskCounts = { critico:0, alto:0, medio:0, bajo:0, no_concluyente:0, ninguno:0 };   // v233: categorías excluyentes (misma clasificación que el historial)
  const emailDomainCounts = {};
  const emailAuthFailCounts = {};
  const editorCounts = {};
  const trackerCounts = {};
  const smsSenderCounts = {};
  const phoneNumberCounts = {};
  let typosquatTotal = 0, premiumTotal = 0, wangiriTotal = 0;

  hist.forEach(h=>{
    if(h.hash) hashCounts[h.hash] = (hashCounts[h.hash]||0) + 1;
    if(h.kind && MODULE_LABELS[h.kind]) moduleCounts[h.kind] = (moduleCounts[h.kind]||0) + 1;

    if(typeof h.score === 'number') riskCounts[historyPresentation(h).category]++;

    const t = h.tags || {};
    if(t.brand){ brandCounts[t.brand] = (brandCounts[t.brand]||0) + 1; typosquatTotal++; }
    if(t.premium) premiumTotal++;
    if(t.wangiri) wangiriTotal++;

    if(h.kind === 'email'){
      if(t.domain) emailDomainCounts[t.domain] = (emailDomainCounts[t.domain]||0) + 1;
      (t.authFail||[]).forEach(m=>{ emailAuthFailCounts[m] = (emailAuthFailCounts[m]||0) + 1; });
    }
    if(h.kind === 'app'){
      if(t.editorSuspicious){
        const key = t.editor || '(editor no identificado)';
        editorCounts[key] = (editorCounts[key]||0) + 1;
      }
      (t.trackers||[]).forEach(tr=>{ trackerCounts[tr] = (trackerCounts[tr]||0) + 1; });
    }
    if(h.kind === 'sms'){
      if(t.sender) smsSenderCounts[t.sender] = (smsSenderCounts[t.sender]||0) + 1;
      if(h.subject && h.subject.startsWith('tel: ')) phoneNumberCounts[h.subject.slice(5)] = (phoneNumberCounts[h.subject.slice(5)]||0) + 1;
    }

    if(h.kind !== 'url' || !h.subject) return;
    const subject = h.subject.trim();
    const looksLikeIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(subject) || (subject.includes(':') && /^[0-9a-fA-F:]+$/.test(subject) && subject.split(':').length >= 3);
    if(looksLikeIp){ ipCounts[subject] = (ipCounts[subject]||0) + 1; return; }
    if(t.domain) domainCounts[t.domain] = (domainCounts[t.domain]||0) + 1;

    // Los patrones/hallazgos concretos (incluidos TLD sospechosos, que antes tenían su propio
    // widget redundante) se recalculan bajo demanda solo para URLs, reutilizando el motor —
    // es barato y evita duplicar el guardado de cada finding en el historial.
    let res;
    try{ res = analyzeSingleUrl(subject); }catch(e){ return; }
    if(!res || res.error) return;
    (res.findings||[]).forEach(f=>{
      if(f.sev === 'ok') return;
      // Punto 15 (Fase 2, Historial, v119): antes se contaba por f.title, el texto ya
      // interpolado con datos concretos de cada análisis (p. ej. la entropía exacta de un
      // dominio). Para la mayoría de hallazgos eso es justo lo que interesa desglosar (una marca
      // suplantada, un TLD concreto), así que title sigue siendo la clave por defecto. Pero para
      // los pocos hallazgos cuyo título lleva SOLO una medida numérica que varía en cada
      // aparición (la entropía), contar por título fragmentaba el recuento: dos dominios con
      // entropía 3.87 y 3.91 nunca se agregaban como "el mismo patrón repetido", aunque
      // técnicamente lo sean. Para esos, se cuenta por el id estable del hallazgo en su lugar.
      const key = PATTERN_ID_DISPLAY_LABEL[f.id] || f.title;
      patternCounts[key] = (patternCounts[key]||0) + 1;
    });
  });

  const topN = (obj, n) => Object.entries(obj).sort((a,b)=>b[1]-a[1]).slice(0,n);

  // Fase 3 del punto 15 (correlación entre módulos, v120): a diferencia de "Archivos repetidos"
  // (que solo cuenta si un hash se repite, sin más), esto identifica específicamente los casos en
  // que el MISMO archivo (mismo hash) aparece bajo más de un módulo distinto — el caso de mayor
  // valor real: un archivo que llegó una vez como app y otra vez como documento/ejecutable, por
  // ejemplo. Se calcula siempre (es barato), pero solo se muestra si el ajuste opt-in está activo.
  const hashGroups = {};
  hist.forEach(h=>{ if(h.hash){ (hashGroups[h.hash] ||= []).push(h); } });
  const crossModuleMatches = Object.values(isPrivateMode() ? {} : hashGroups)
    .filter(group => new Set(group.map(g=>g.kind)).size >= 2)
    .map(group => {
      const [a, b] = group.slice(0,2);
      const labelOf = g => `"${g.subject}" (${(MODULE_LABELS[g.kind]||{label:g.kind}).label})`;
      return [`${labelOf(a)} = ${labelOf(b)}`, group.length];
    })
    .sort((a,b)=>b[1]-a[1]);

  // Igual que arriba pero para DOMINIO y MARCA (punto 15, Fase 3, v124): mismo dominio o misma
  // marca apareciendo en análisis de módulos distintos entre sí (una URL y un correo, un correo y
  // una app...). Un dominio/marca repetido dentro del MISMO módulo ya lo cubren los widgets
  // "Dominios repetidos"/"Marcas mencionadas" existentes.
  function crossModuleGroupsFor(tagName){
    const groups = {};
    hist.forEach(h=>{ (tagName === 'domain' ? historyDomains(h) : [h.tags && h.tags[tagName]].filter(Boolean)).forEach(v=>(groups[v] ||= []).push(h)); });
    return Object.entries(groups)
      .filter(([,group]) => new Set(group.map(g=>g.kind)).size >= 2)
      .map(([value,group]) => {
        const [a, b] = group.slice(0,2);
        const labelOf = g => `"${g.subject}" (${(MODULE_LABELS[g.kind]||{label:g.kind}).label})`;
        return [`${labelOf(a)} = ${labelOf(b)}`, group.length];
      })
      .sort((a,b)=>b[1]-a[1]);
  }
  const crossModuleDomainMatches = isPrivateMode() ? [] : crossModuleGroupsFor('domain');
  const crossModuleBrandMatches = isPrivateMode() ? [] : crossModuleGroupsFor('brand');

  return {
    domains: topN(domainCounts, 5),
    patterns: topN(patternCounts, 5),
    brands: topN(brandCounts, 5),
    ips: topN(ipCounts, 5).filter(([,c])=>c>=2),
    hashes: topN(hashCounts, 5).filter(([,c])=>c>=2),
    crossModuleMatches: crossModuleMatches.slice(0,5),
    crossModuleDomainMatches: crossModuleDomainMatches.slice(0,5),
    crossModuleBrandMatches: crossModuleBrandMatches.slice(0,5),
    activity: topN(moduleCounts, 5),
    risk: riskCounts,
    emailDomains: topN(emailDomainCounts, 5).filter(([,c])=>c>=2),
    emailAuthFails: topN(emailAuthFailCounts, 5),
    editors: topN(editorCounts, 5),
    trackers: topN(trackerCounts, 8),
    smsSenders: topN(smsSenderCounts, 5).filter(([,c])=>c>=2),
    phoneNumbers: topN(phoneNumberCounts, 5).filter(([,c])=>c>=2),
    typosquatTotal, premiumTotal, wangiriTotal,
  };
}

function renderIntelWidget(title, icon, items, opts){
  opts = opts || {};
  const iconHead = `<span class="iw-icon">${icon}</span>`;
  if(!items.length){
    return `<div class="card" style="margin:0;padding:14px 16px;">
      <div class="hint" style="font-family:var(--sans);font-size:calc(11px * var(--fs-scale));color:var(--text-dim);text-transform:uppercase;letter-spacing:.05em;margin-bottom:6px;">${iconHead}${escapeHtml(title)}</div>
      <p class="hint" style="font-size:calc(11.5px * var(--fs-scale));margin:0;">${opts.emptyText || 'Sin datos suficientes todavía.'}</p>
    </div>`;
  }
  const rows = items.map(([label,count,iconId])=>{
    const shown = opts.truncate && label.length > opts.truncate ? label.slice(0, opts.truncate)+'…' : label;
    const iconHtml = iconId ? `<svg aria-hidden="true" style="width:13px;height:13px;stroke:currentColor;fill:none;stroke-width:1.4;stroke-linecap:round;stroke-linejoin:round;vertical-align:-2px;margin-right:5px;flex:none;"><use href="#${iconId}"></use></svg>` : '';
    return `<div class="stat-row" style="padding:6px 0;font-size:calc(12px * var(--fs-scale));" title="${escapeHtml(label)}"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:78%;display:flex;align-items:center;">${iconHtml}${escapeHtml(shown)}</span><span class="stat-value" style="font-size:calc(13px * var(--fs-scale));">${count}</span></div>`;
  }).join('');
  return `<div class="card" style="margin:0;padding:14px 16px;">
    <div class="hint" style="font-family:var(--sans);font-size:calc(11px * var(--fs-scale));color:var(--text-dim);text-transform:uppercase;letter-spacing:.05em;margin-bottom:4px;">${iconHead}${escapeHtml(title)}</div>
    ${rows}
  </div>`;
}

function renderIntelCenter(hist){
  const el = document.getElementById('dash-intel-grid');
  if(!el) return;

  // En el primer uso (sin historial todavía) no tiene sentido pintar 13 tarjetas repitiendo,
  // cada una con su propia frase, que "todavía no hay datos": es contenido secundario y una
  // pared de vacío no ayuda a nadie. Un único mensaje explica lo mismo en un vistazo — el
  // punto de entrada real para el primer análisis es la pestaña "Inicio", no este panel.
  if(!hist.length){
    el.innerHTML = `<div class="card" style="text-align:center;padding:22px 16px;">
      <p class="hint vg-flush">Aquí verás patrones repetidos entre tus análisis —dominios, IPs, remitentes, trackers...— en cuanto guardes el primero. De momento no hay nada que agregar.</p>
    </div>`;
    return;
  }

  const intel = computeIntel(hist);
  const totalAnalyses = hist.length;

  const activityItems = intel.activity.map(([kind,c])=>[MODULE_LABELS[kind].label, c, MODULE_LABELS[kind].icon]);
  const riskTotal = HISTORY_CATEGORY_ORDER.reduce((t,k)=>t+(intel.risk[k]||0), 0);
  const riskItems = HISTORY_CATEGORY_ORDER.filter(k=>intel.risk[k]>0).map(k=>[HISTORY_CATEGORY_MARK[k] + ' ' + HISTORY_CATEGORY_LABEL[k], `${intel.risk[k]} de ${riskTotal}`]);   // v233: recuentos, no porcentajes

  el.innerHTML = [
    renderIntelWidget('Actividad por módulo', '<svg aria-hidden="true"><use href="#icon-chart"></use></svg>', activityItems, {truncate:30, emptyText:'Aún no hay análisis registrados.'}),
    renderIntelWidget('Distribución de riesgo global', '<svg aria-hidden="true"><use href="#icon-target"></use></svg>', riskItems, {truncate:30, emptyText:'Aún no hay análisis registrados.'}),
    renderIntelWidget('Dominios más analizados', '<svg aria-hidden="true"><use href="#icon-globe"></use></svg>', intel.domains, {truncate:26}),
    renderIntelWidget('Marcas más imitadas (webs que copian a otra)', '<svg aria-hidden="true"><use href="#icon-mask"></use></svg>', intel.brands, {emptyText:'Sin coincidencias todavía.', truncate:26}),
    renderIntelWidget('Patrones repetidos (URLs)', '<svg aria-hidden="true"><use href="#icon-repeat"></use></svg>', intel.patterns, {truncate:34, emptyText:'Aún no hay suficientes análisis de URL para detectar patrones repetidos.'}),
    renderIntelWidget('IPs repetidas', '<svg aria-hidden="true"><use href="#icon-pin"></use></svg>', intel.ips, {emptyText:'Ninguna IP analizada más de una vez todavía.'}),
    renderIntelWidget('Archivos repetidos', '<svg aria-hidden="true"><use href="#icon-folder"></use></svg>', intel.hashes.map(([h,c])=>[h.slice(0,14)+'…', c]), {emptyText:'Sin archivos repetidos todavía. Vigía compara una huella digital única de lo que analices en el módulo Archivos.'}),
    renderIntelWidget('Mismo archivo visto en más de un módulo', '<svg aria-hidden="true"><use href="#icon-repeat"></use></svg>', crossModuleCorrelationEnabled() ? intel.crossModuleMatches : [], {truncate:40, emptyText: crossModuleCorrelationEnabled() ? 'Sin coincidencias todavía: ningún archivo exacto se ha repetido entre dos módulos distintos (p. ej. una app y un documento).' : 'Desactivado. Actívalo en Ajustes → Privacidad ("Avisarme si un archivo ya lo analicé antes") para comparar el hash de tus archivos entre módulos — la comparación ocurre siempre en tu propio dispositivo.'}),
    renderIntelWidget('Mismo dominio en más de un módulo', '<svg aria-hidden="true"><use href="#icon-repeat"></use></svg>', crossModuleCorrelationEnabled() ? intel.crossModuleDomainMatches : [], {truncate:40, emptyText: crossModuleCorrelationEnabled() ? 'Sin coincidencias todavía: ningún dominio se ha repetido entre dos módulos distintos (p. ej. una URL y un correo).' : 'Desactivado. Actívalo en Ajustes → Privacidad para comparar dominios entre módulos.'}),
    renderIntelWidget('Misma marca en más de un módulo', '<svg aria-hidden="true"><use href="#icon-repeat"></use></svg>', crossModuleCorrelationEnabled() ? intel.crossModuleBrandMatches : [], {truncate:40, emptyText: crossModuleCorrelationEnabled() ? 'Sin coincidencias todavía: ninguna marca suplantada se ha repetido entre dos módulos distintos (p. ej. un enlace y un SMS).' : 'Desactivado. Actívalo en Ajustes → Privacidad para comparar marcas entre módulos.'}),
    renderIntelWidget('Correo: dominios de remitente repetidos', '<svg aria-hidden="true"><use href="#icon-mail"></use></svg>', intel.emailDomains, {truncate:26, emptyText:'Ningún dominio de remitente repetido todavía.'}),
    renderIntelWidget('Correo: verificaciones de autenticidad fallidas', '<svg aria-hidden="true"><use href="#icon-lock"></use></svg>', intel.emailAuthFails, {emptyText:'Sin verificaciones de autenticación con fallos todavía. Usa "Verificar autenticidad del remitente" dentro de un análisis de correo para que este dato se recoja.'}),
    renderIntelWidget('Apps: editores/desarrolladores sospechosos', '<svg aria-hidden="true"><use href="#icon-search"></use></svg>', intel.editors, {truncate:26, emptyText:'Sin editores marcados como sospechosos todavía.'}),
    renderIntelWidget('Apps: rastreadores/publicidad más comunes', '<svg aria-hidden="true"><use href="#icon-signal"></use></svg>', intel.trackers, {truncate:26, emptyText:'Analiza el archivo de una app o un registro de conexiones para poblar este dato.'}),
    renderIntelWidget('SMS: remitentes con nombre repetidos', '<svg aria-hidden="true"><use href="#icon-chat"></use></svg>', intel.smsSenders, {truncate:26, emptyText:'Ningún remitente de SMS repetido todavía.'}),
    renderIntelWidget('Teléfono: números repetidos', '<svg aria-hidden="true"><use href="#icon-phone-call"></use></svg>', intel.phoneNumbers, {truncate:26, emptyText:'Ningún número de teléfono analizado más de una vez todavía.'}),
  ].join('');
}
document.addEventListener('DOMContentLoaded', renderDashboard);

/* Franja de pulso: se recolorea temporalmente al terminar un análisis, según el nivel de riesgo del
   resultado (mismos colores que los 5 niveles de "Niveles de riesgo" en Guía), y vuelve sola a su
   color neutro pasados unos segundos. Sin score (listados, búsquedas sin veredicto…) solo hace el
   destello neutro de siempre. */
function pulseSignal(score){
  const el = document.getElementById('pulse-lead');
  if(!el) return;
  const color = (typeof score === 'number') ? scoreLabel(score).fill : 'var(--signal-fill)';
  clearTimeout(pulseSignal._resetTimer);
  el.style.transition = 'none';
  el.getBoundingClientRect();
  el.style.transition = 'stroke .2s, filter .2s';
  el.style.stroke = color;
  el.style.filter = `drop-shadow(0 0 12px ${color})`;
  pulseSignal._resetTimer = setTimeout(()=>{
    el.style.transition = 'stroke 1.4s, filter 1.4s';
    el.style.stroke = '';
    el.style.filter = '';
  }, 2600);
}

/* =========================================================================
   Exportación a PDF — compartida por los 4 módulos.
   jsPDF se carga bajo demanda (v213: copia autohospedada en vendor/, CDN solo como respaldo), solo
   la primera vez que alguien pulsa "Exportar a PDF". Todo el resto del PDF
   se genera y descarga localmente en el navegador.
   ========================================================================= */

let jsPDFLoaded = false;
async function ensureJsPDF(){
  if(jsPDFLoaded || (window.jspdf && window.jspdf.jsPDF)){ jsPDFLoaded = true; return; }
  await vigiaEnsureVendor('jspdf'); // v213: copia local (vendor/) primero; el CDN solo como respaldo y con consentimiento (v209)
  jsPDFLoaded = true;
}

// Registro en memoria de los datos estructurados de cada análisis mostrado en pantalla,
// para poder generar el PDF sin tener que "raspar" el HTML ya renderizado.
const reportStore = {};
function registerReport(uid, report){
  if(typeof privSessionBlocked === 'function' && privSessionBlocked()) return;   // v216: sesión borrada, respuesta tardía
  if(report && Array.isArray(report.findings)) noteModuleRun(report.findings, report.kind);
  reportStore[uid] = Object.assign({ ts: Date.now() }, report);
}
function exportButtonHtml(uid){
  return `<button class="btn ghost export-pdf-btn" data-uid="${uid}" data-anon="1" title="Oculta correos, teléfonos, IP, rutas y parámetros de direcciones, tarjetas, IBAN, documentos y tokens detectados; no garantiza el anonimato">PDF con datos enmascarados (recomendado)</button> <button class="btn ghost export-pdf-btn" data-uid="${uid}"><svg aria-hidden="true" class="vg-icon"><use href="#icon-download"></use></svg>Exportar a PDF</button> <button class="btn ghost export-json-btn" data-uid="${uid}" data-anon="1" title="JSON con hallazgos, evaluación e indicadores (dominios y huellas) sin evidencias ni datos personales detectados; no garantiza el anonimato">JSON con datos enmascarados (recomendado)</button> <button class="btn ghost export-json-btn" data-uid="${uid}" title="JSON con hallazgos, evidencias e indicadores observados (IOC). Se genera en este dispositivo; las URL y los secretos detectados van enmascarados">Exportar JSON (IOC)</button>`;
}

/* Hash SHA-256 compartido por los 4 analizadores de archivos (imágenes, documentos,
   ejecutables/scripts, comprimidos) — usado tanto en pantalla como en el
   apartado "Patrones detectados" del Dashboard para detectar archivos repetidos. */
async function computeFileHash(file){
  try{
    const buf = await file.arrayBuffer();
    return await sha256Hex(new Uint8Array(buf));
  }catch(e){ return null; }
}
/* v218 — Componente común de «Comprobaciones por hash» para los 5 puntos donde se muestra el hash (imágenes, documentos, ejecutables,
   comprimidos, APK/IPA). Sin consultas automáticas: pide permiso, muestra qué se envía y solo envía el hash del archivo completo. */
function fiRemember(uid, hash){
  const h = fiNormalizeHash(hash);
  if(!uid || !h || typeof reportStore === 'undefined' || !reportStore[uid] || privSessionBlocked()) return false;
  cePrune(); fiStore[uid] = h; return true;
}
function renderFileIntelligence(uid){
  const ad = CE_ADAPTERS.circl_hashlookup;
  return `<div class="ce-file mt" data-ce-uid="${escapeHtml(uid)}" data-ce-kind="file">
    <p class="hint"><b>Comprobación complementaria (opcional): ¿es un archivo conocido?</b> Vigía puede preguntar a CIRCL, un servicio público de Luxemburgo, si la huella de este archivo figura en sus listas de archivos conocidos. Solo se enviaría la huella (el hash), no el archivo ni su nombre. «Conocido» no significa seguro, y «desconocido» no significa peligroso.</p>
    <p class="hint"><b>Aviso:</b> una huella puede identificar un archivo concreto. Si el archivo es privado o confidencial, mejor no la consultes.</p>
    <div class="only-basico"><div class="row mt"><button type="button" class="btn ghost ce-run-btn" data-ce="circl_hashlookup">Comprobar si es un archivo conocido</button></div></div>
    <div class="only-avanzado"><div class="ce-row"><div><b>${escapeHtml(ad.label)}</b><div class="hint">${escapeHtml(ad.providerName)} · Se envía: ${escapeHtml(ad.minimalData)}</div></div><button type="button" class="btn ghost ce-run-btn" data-ce="circl_hashlookup">Consultar</button></div></div>
    <div class="ce-out mt" aria-live="polite"></div>
  </div>`;
}
function renderHashBlock(hash, uid, opts){
  if(!hash){
    return `<div class="result-block"><h3>Huella digital del archivo <span class="only-avanzado">(hash SHA-256)</span></h3><p class="hint">No se pudo calcular en este navegador (requiere un contexto seguro: https:// o localhost, algunos navegadores lo bloquean si el archivo se abre en local con file://).</p></div>`;
  }
  const enc = encodeURIComponent(hash);
  const intel = (uid && typeof fiRemember === 'function' && typeof renderFileIntelligence === 'function' && fiRemember(uid, hash)) ? renderFileIntelligence(uid) : '';   // v218
  return `<div class="result-block"><h3>Huella digital del archivo <span class="only-avanzado">(hash SHA-256)</span></h3>
    <div class="hint" style="font-family:var(--mono);word-break:break-all;background:var(--input-bg);padding:8px;border-radius:6px;">${escapeHtml(hash)}</div>
    <div class="manual-links mt">${privNavLink('virustotal', d => 'https://www.virustotal.com/gui/file/' + encodeURIComponent(d), 'Buscar este hash en VirusTotal ↗', { datum: hash })}${privNavLink('bazaar', d => 'https://bazaar.abuse.ch/sample/' + encodeURIComponent(d) + '/', 'Buscar en MalwareBazaar ↗', { cls:'only-avanzado', datum: hash })}${privNavLink('circl_hashlookup', d => FI_CIRCL_BASE + encodeURIComponent(d), 'CIRCL hashlookup (JSON, en el navegador) ↗', { cls:'only-avanzado', datum: hash })}</div>
    <p class="hint only-avanzado">Accesos manuales: no se sube ni se descarga ninguna muestra; solo viaja el hash, y únicamente cuando pulsas el enlace y lo confirmas. La API de MalwareBazaar exige una clave, por eso Vigía no la consulta por ti.</p>${opts && opts.note ? '<p class="hint">' + opts.note + '</p>' : ''}${intel}
  </div>`;
}

function pdfCoverageLines(asm){
  return asm.coverage.checks.map(c => (c.scope === 'external' && /consulta externa cancelada/i.test(c.source || '')
      ? 'Cancelada (el servicio pudo recibir la solicitud)' : COVERAGE_STATE_LABEL[c.state]) + ' · ' + (c.scope === 'external' ? 'externa' : 'local') + ' · ' + c.label
      + (c.examined != null ? ' (' + c.examined + (c.total != null ? ' de ' + c.total : '') + ')' : '') + (c.note ? ': ' + c.note : ''))
    .concat(asm.coverage.limitations.map(l => 'No comprobado: ' + l.title));
}
function pdfSeverityMeta(sev){
  return {
    high: { label:'ALTO', color:[240,90,96] },
    med:  { label:'MEDIO', color:[224,169,59] },
    low:  { label:'BAJO', color:[63,140,132] },
    ok:   { label:'OK', color:[40,180,130] },
  }[sev] || { label:(sev||'').toUpperCase(), color:[100,108,124] };
}
function pdfScoreMeta(score){
  if(score >= 60) return { label:'RIESGO CRÍTICO', color:[240,90,96] };
  if(score >= 35) return { label:'RIESGO ALTO', color:[240,90,96] };
  if(score >= 15) return { label:'RIESGO MEDIO', color:[224,169,59] };
  if(score > 0)   return { label:'RIESGO BAJO', color:[61,201,151] };
  return { label:'SIN SEÑALES RELEVANTES', color:[61,201,151] };
}

// La fuente estándar que usa jsPDF (Helvetica, codificación WinAnsi) no incluye
// emoticonos ni flechas Unicode (→) — al intentar dibujarlos no falla limpiamente,
// corrompe el resto de esa línea de texto (así se detectó: capturas de pantalla del
// usuario mostrando texto con espacios sueltos entre letras y símbolos ilegibles en
// el bloque "Qué haría Vigía"). En pantalla no pasa nada, el navegador sí los soporta;
// esta función solo se aplica al texto que va DENTRO del PDF.
function pdfSafeText(str){
  if(!str) return str;
  return String(str)
    .replace(/\u2192/g, '->')
    .replace(/\u2194/g, '<->')
    .replace(/[\u2190-\u2BFF\u{1F000}-\u{1FFFF}\uFE0F\u200D\u20E3]/gu, '')
    .replace(/[ \t]{0,100}\n[ \t]{0,100}/g, '\n')
    .replace(/[ \t]{2,}/g, ' ')
    .trim();
}

function writeReportSection(doc, ctx, report, marginX, contentW, pageH){
  function drawHeader(continued){
    doc.setFont('helvetica','bold'); doc.setFontSize(15); doc.setTextColor(15,20,30);
    doc.text('VIGÍA', marginX, ctx.y);
    doc.setFont('helvetica','normal'); doc.setFontSize(9); doc.setTextColor(120,130,148);
    doc.text(continued ? 'Informe de análisis de amenazas (continuación)' : 'Informe de análisis de amenazas', marginX + 24, ctx.y);
    ctx.y += 7;
    doc.setDrawColor(210,218,232); doc.setLineWidth(0.3);
    doc.line(marginX, ctx.y, marginX + contentW, ctx.y);
    ctx.y += 9;
  }
  function ensureSpace(need){
    if(ctx.y + need > pageH - 20){
      doc.addPage();
      ctx.y = 20;
      drawHeader(true);
    }
  }
  if(ctx.freshPage){ drawHeader(false); ctx.freshPage = false; }

  doc.setFont('helvetica','bold'); doc.setFontSize(12.5); doc.setTextColor(15,20,30);
  const titleLines = doc.splitTextToSize(pdfSafeText(report.title), contentW);
  ensureSpace(titleLines.length*6+2);
  doc.text(titleLines, marginX, ctx.y); ctx.y += titleLines.length*6 + 3;

  doc.setFont('helvetica','normal'); doc.setFontSize(9.5); doc.setTextColor(110,120,140);
  doc.text('Fecha del análisis: ' + new Date(report.ts).toLocaleString('es-ES'), marginX, ctx.y); ctx.y += 5.5;
  if(report.subject){
    const subjLines = doc.splitTextToSize(pdfSafeText('Objeto analizado: ' + report.subject), contentW);
    ensureSpace(subjLines.length*5+2);
    doc.text(subjLines, marginX, ctx.y); ctx.y += subjLines.length*5 + 5;
  } else { ctx.y += 2; }

  if(report.invalidAddress){
    const lines=doc.splitTextToSize(pdfSafeText(report.subject+' · Sin puntuación. '+report.reason),contentW);
    doc.setTextColor(36,47,51);doc.text(lines,marginX,ctx.y);ctx.y+=lines.length*5+5;
    return;
  }
  let sm = pdfScoreMeta(report.score);
  let smText = `${sm.label} (${report.score}/100)`;
  let asmPdf = report.assessment || null; if(!asmPdf){ try{ asmPdf = assessFindings(report.findings, report.kind); }catch(_){ asmPdf = null; } }
  // v233: la etiqueta sale de la clasificación central (la misma que el historial y los filtros). Hay señales con puntuación 0 (p. ej. solo privacidad) ⇒ nunca «sin señales».
  if(asmPdf && asmPdf.status === 'signals' && !(report.score > 0)){ sm = pdfScoreMeta(1); smText = `${sm.label} (${report.score}/100)`; }
  if(asmPdf && asmPdf.status === 'indeterminate'){ sm = { label:'NO CONCLUYENTE', color:[110,120,140] }; smText = `NO CONCLUYENTE (${report.score}/100, cobertura parcial)`; }
  else if(asmPdf && asmPdf.coverage.state === 'partial') smText = `${sm.label} (${report.score}/100, cobertura parcial)`;
  const lr = report.linkedRisk, lrAlto = lr && (lr.level === 'critico' || lr.level === 'alto' || (lr.level === 'medio' && lr.score > report.score));
  if(lrAlto){ smText = `ARCHIVO ${report.score}/100 · ENLACE ${lr.score}/100${asmPdf && asmPdf.coverage.state === 'partial' ? ' · PARCIAL' : ''}`; sm = { label:sm.label, color:pdfScoreMeta(lr.score).color }; }
  ensureSpace(16);
  doc.setFillColor(sm.color[0], sm.color[1], sm.color[2]);
  doc.roundedRect(marginX, ctx.y, lrAlto ? 130 : 96, 11, 2, 2, 'F');
  doc.setTextColor(255,255,255); doc.setFont('helvetica','bold'); doc.setFontSize(10);
  doc.text(smText, marginX + 4, ctx.y + 7.2);
  doc.setTextColor(15,20,30);
  ctx.y += 14;
  doc.setFont('helvetica','normal'); doc.setFontSize(8.5); doc.setTextColor(110,120,140);
  const asmLines = doc.splitTextToSize(pdfSafeText('La puntuación ordena señales; no es una probabilidad. ' + (asmPdf && asmPdf.coverage.limitations.length ? 'No se pudo comprobar: ' + asmPdf.coverage.limitations.slice(0,6).map(l=>l.title).join('; ') + '.' : '')), contentW);
  ensureSpace(asmLines.length*4+4);
  doc.text(asmLines, marginX, ctx.y); ctx.y += asmLines.length*4 + 4;
  doc.setTextColor(15,20,30);

  if(asmPdf){   // v227: registro de comprobaciones y limitaciones en el informe
    const rows = pdfCoverageLines(asmPdf);
    doc.setFont('helvetica','bold'); doc.setFontSize(11.5); ensureSpace(8); doc.text('Cobertura y comprobaciones', marginX, ctx.y); ctx.y += 6;
    doc.setFont('helvetica','normal'); doc.setFontSize(8.5);
    rows.forEach(r => { const l = doc.splitTextToSize(pdfSafeText(r), contentW - 2); ensureSpace(l.length*4.2 + 1); doc.text(l, marginX + 2, ctx.y); ctx.y += l.length*4.2 + 0.6; });
    ctx.y += 4;
  }

  doc.setFont('helvetica','bold'); doc.setFontSize(11.5);
  ensureSpace(8);
  doc.text(`Hallazgos (${report.findings.length})`, marginX, ctx.y); ctx.y += 7;

  report.findings.forEach(f=>{
    const sevMeta = pdfSeverityMeta(f.sev);
    doc.setFont('helvetica','bold'); doc.setFontSize(9.5);
    const titleLines2 = doc.splitTextToSize(pdfSafeText(f.title), contentW - 20);
    ensureSpace(titleLines2.length*5 + 2);
    doc.setTextColor(sevMeta.color[0], sevMeta.color[1], sevMeta.color[2]);
    doc.text(`[${sevMeta.label}]`, marginX, ctx.y);
    doc.setTextColor(15,20,30);
    doc.text(titleLines2, marginX + 20, ctx.y);
    ctx.y += titleLines2.length*5 + 1;

    doc.setFont('helvetica','normal'); doc.setFontSize(9); doc.setTextColor(100,110,128);
    const descLines = doc.splitTextToSize(pdfSafeText(f.desc), contentW - 4);
    ensureSpace(descLines.length*4.6 + 5);
    doc.text(descLines, marginX + 2, ctx.y);
    ctx.y += descLines.length*4.6 + 6;
  });

  if(Array.isArray(report.externalEvidence) && report.externalEvidence.length){   // v217: evidencia externa elegida por la persona
    ensureSpace(16);
    doc.setFont('helvetica','bold'); doc.setFontSize(11); doc.setTextColor(15,20,30);
    doc.text('Comprobaciones complementarias (evidencia de terceros)', marginX, ctx.y); ctx.y += 6.5;
    report.externalEvidence.forEach(ev => {
      const head = pdfSafeText(String(ev.provider) + ' — ' + (CE_STATUS_TEXT[ev.status] || ev.status) + (ev.indicator ? ' · ' + ev.indicator : ''));
      const l1 = doc.splitTextToSize(head, contentW - 4);
      doc.setFont('helvetica','bold'); doc.setFontSize(9.5); ensureSpace(l1.length*5 + 2); doc.setTextColor(15,20,30); doc.text(l1, marginX + 2, ctx.y); ctx.y += l1.length*5 + 1;
      const info = 'Consultado: ' + (ceFmtDate(ev.queriedAt) || '—') + ' · Observado por el servicio: ' + (ceFmtDate(ev.observedAt) || 'no indicado') + ' · Cobertura: ' + (CE_COVERAGE_TEXT[ev.coverage && ev.coverage.state] || '—') + (ev.reason ? '. ' + ceReasonText(ev.reason) : '');
      const lim = (ev.coverage && ev.coverage.notes || []).concat(ev.limitations || []).map(t => '• ' + t).join('\n');
      const l2 = doc.splitTextToSize(pdfSafeText(info + (lim ? '\n' + lim : '')), contentW - 4);
      doc.setFont('helvetica','normal'); doc.setFontSize(8.5); doc.setTextColor(100,110,128);
      l2.forEach(line => { ensureSpace(4.4); doc.text(line, marginX + 2, ctx.y); ctx.y += 4.4; });
      ctx.y += 3;
    });
    const nl = doc.splitTextToSize(pdfSafeText(CE_EXPORT_NOTE), contentW);
    doc.setFont('helvetica','italic'); doc.setFontSize(8); ensureSpace(nl.length*4.2 + 4); doc.text(nl, marginX, ctx.y); ctx.y += nl.length*4.2 + 6;
  }

  if(report.extraText){
    ensureSpace(9);
    doc.setFont('helvetica','bold'); doc.setFontSize(11); doc.setTextColor(15,20,30);
    doc.text(pdfSafeText(report.extraTitle || 'Información adicional'), marginX, ctx.y); ctx.y += 6.5;
    doc.setFont('helvetica','normal'); doc.setFontSize(8.5); doc.setTextColor(100,110,128);
    const extraLines = doc.splitTextToSize(pdfSafeText(report.extraText), contentW);
    extraLines.forEach(line=>{
      ensureSpace(4.6);
      doc.text(line, marginX, ctx.y); ctx.y += 4.6;
    });
    ctx.y += 4;
  }

  ensureSpace(18);
  doc.setDrawColor(210,218,232); doc.line(marginX, ctx.y, marginX + contentW, ctx.y); ctx.y += 6;
  doc.setFont('helvetica','italic'); doc.setFontSize(7.8); doc.setTextColor(140,150,165);
  const disclaimer = 'Informe generado localmente por Vigía a partir de un análisis heurístico automatizado. No sustituye una revisión de seguridad certificada, un análisis forense, ni el veredicto de tu MTD/antivirus/proveedor de correo.' + (report.disclaimer ? ' ' + report.disclaimer : '');
  const discLines = doc.splitTextToSize(pdfSafeText(disclaimer), contentW);
  ensureSpace(discLines.length*4.2 + 4);
  doc.text(discLines, marginX, ctx.y);
  ctx.y += discLines.length*4.2 + 10;
  if(report.anonymized){ // v209: nota visible en el propio informe anonimizado
    const anonLines = doc.splitTextToSize(pdfSafeText(PRIV_ANON_NOTE), contentW);
    ensureSpace(anonLines.length*4.2 + 4);
    doc.setFont('helvetica','bold'); doc.setTextColor(120,90,20);
    doc.text(anonLines, marginX, ctx.y);
    ctx.y += anonLines.length*4.2 + 10;
  }
}

function finalizePdfPages(doc, pageW, pageH, marginX){
  const totalPages = doc.internal.getNumberOfPages();
  for(let i=1;i<=totalPages;i++){
    doc.setPage(i);
    doc.setFont('helvetica','normal'); doc.setFontSize(8); doc.setTextColor(150,160,175);
    doc.text(`Página ${i} de ${totalPages}`, pageW - marginX - 26, pageH - 10);
  }
}
function safeFilenamePart(s){
  return (s||'informe').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'')
    .replace(/[^a-z0-9]+/g,'-').replace(/^-+|-+$/g,'').slice(0,40) || 'informe';
}

async function generatePdfReport(report){
  await ensureJsPDF();
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF({ unit:'mm', format:'a4' });
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();
  const marginX = 18;
  const contentW = pageW - marginX*2;
  const ctx = { y: 20, freshPage: true };
  writeReportSection(doc, ctx, report, marginX, contentW, pageH);
  finalizePdfPages(doc, pageW, pageH, marginX);
  doc.save(report.anonymized ? `vigia-${report.kind}-enmascarado.pdf` : `vigia-${report.kind}-${safeFilenamePart(report.subject || report.kind)}.pdf`);
}

async function generateCombinedPdfReport(kind, reports){
  await ensureJsPDF();
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF({ unit:'mm', format:'a4' });
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();
  const marginX = 18;
  const contentW = pageW - marginX*2;
  const ctx = { y: 20, freshPage: true };
  reports.forEach((report, i)=>{
    if(i>0){ doc.addPage(); ctx.y = 20; ctx.freshPage = true; }
    writeReportSection(doc, ctx, report, marginX, contentW, pageH);
  });
  finalizePdfPages(doc, pageW, pageH, marginX);
  doc.save(reports.every(r => r.anonymized) ? `vigia-${kind}-lote-${reports.length}-enmascarado.pdf` : `vigia-${kind}-lote-${reports.length}-analisis.pdf`);
}

document.addEventListener('click', async (e)=>{
  const btn = e.target.closest('.export-pdf-btn');
  if(!btn) return;
  const stored = reportStore[btn.dataset.uid];
  if(!stored) return;
  const report = ceAttachEvidence(btn.dataset.uid, btn.dataset.anon === '1' ? privAnonymizeReport(stored) : stored, btn.dataset.anon === '1'); // v209: exportación anonimizada · v217: + evidencia externa elegida
  const original = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> generando PDF…';
  try{
    await generatePdfReport(report);
  }catch(err){
    if(isPrivacyBlockError(err)) alert(err.message + '.'); else
    alert('No se pudo generar el PDF: ' + (err.message || 'error desconocido'));
  } finally {
    btn.disabled = false;
    btn.innerHTML = original;
  }
});

document.addEventListener('click', async (e)=>{
  const btn = e.target.closest('.export-pdf-all-btn');
  if(!btn) return;
  const uids = (btn.dataset.uids||'').split(',').filter(Boolean);
  let reports = uids.filter(u => reportStore[u]).map(u => ceAttachEvidence(u, btn.dataset.anon === '1' ? privAnonymizeReport(reportStore[u]) : reportStore[u], btn.dataset.anon === '1')); // v209 · v217: + evidencia externa elegida
  if(!reports.length) return;
  const original = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> generando PDF…';
  try{
    await generateCombinedPdfReport(btn.dataset.kind || 'lote', reports);
  }catch(err){
    if(isPrivacyBlockError(err)) alert(err.message + '.'); else
    alert('No se pudo generar el PDF: ' + (err.message || 'error desconocido'));
  } finally {
    btn.disabled = false;
    btn.innerHTML = original;
  }
});
