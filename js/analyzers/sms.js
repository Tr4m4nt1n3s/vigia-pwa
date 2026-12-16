(self.__vigiaParts = self.__vigiaParts || []).push('analyzers/sms@v224');
/* =========================================================================
   MÓDULO 4 — Análisis de SMS (smishing) y números de teléfono
   ========================================================================= */

document.querySelectorAll('#panel-sms .tabbtn-inline button').forEach(btn=>{
  btn.addEventListener('click', ()=>{
    document.querySelectorAll('#panel-sms .tabbtn-inline button').forEach(b=>b.classList.remove('active'));
    btn.classList.add('active');
    setAriaTab(btn);
    const mode = btn.dataset.mode;
    document.getElementById('sms-text-block').style.display = mode==='text' ? '' : 'none';
    document.getElementById('sms-phone-block').style.display = mode==='phone' ? '' : 'none';
    document.getElementById('sms-results').innerHTML = '';
  });
});

/* ---------------- Análisis del mensaje de texto ---------------- */
const SMISHING_PATTERNS = ['paquete retenido','paquete esta detenido','envio pendiente','envío pendiente',
  'aduana','tasas de aduana','no compartas este codigo',
  'deuda pendiente','deuda con hacienda','multa pendiente','multa de trafico','sorteo','has ganado','premio',
  'oferta de empleo','trabajo desde casa','actualizar datos bancarios','tarjeta bloqueada','tarjeta suspendida',
  'doble factor','confirma tu pedido','recogida fallida','recogida fallida del paquete','tu cuenta sera suspendida',
  'verifica tu identidad','pago rechazado','reembolso disponible','factura impagada'];

// Caracteres invisibles/de control Unicode usados para camuflar texto o enlaces y evadir filtros antispam
const HIDDEN_CHAR_RE = /[\u200B\u200C\u200D\u200E\u200F\u202A-\u202E\u2060\uFEFF\u00AD]/;

// Números de tarificación especial / códigos SMS Premium mencionados dentro del propio texto
function findPremiumNumbersInText(text){
  const hits = [];
  const esRe = /\b(803|806|807|905)[\s-]?\d{2}[\s-]?\d{2}[\s-]?\d{2}\b/g;
  let m;
  while((m = esRe.exec(text))) hits.push(m[0].trim());
  const shortRe = /\b(?:al|envía|envia)\s+\w*\s*(?:al\s+)?([5-9]\d{4,5})\b/gi;
  while((m = shortRe.exec(text))) hits.push(m[1]);
  return [...new Set(hits)];
}

// Validación de checksum de Luhn (tarjetas de pago)
function luhnValid(numStr){
  let sum = 0, alt = false;
  for(let i=numStr.length-1;i>=0;i--){
    let d = numStr.charCodeAt(i)-48;
    if(alt){ d*=2; if(d>9) d-=9; }
    sum+=d; alt=!alt;
  }
  return sum%10===0 && sum>0;
}
function extractCardCandidates(text){
  const re = /\b(?:\d[ -]?){13,19}\b/g;
  const out = [];
  let m;
  while((m=re.exec(text))){
    const digits = m[0].replace(/[ -]/g,'');
    if(digits.length>=13 && digits.length<=19 && luhnValid(digits)) out.push(digits);
  }
  return [...new Set(out)];
}
// Clasificación local de red por rango de BIN (heurística por prefijo, sin consulta externa)
function classifyBinNetwork(bin){
  if(/^4/.test(bin)) return 'Visa';
  if(/^(5[1-5]|2[2-7])/.test(bin)) return 'Mastercard';
  if(/^3[47]/.test(bin)) return 'American Express';
  if(/^6(?:011|5)/.test(bin)) return 'Discover';
  if(/^3(?:0[0-5]|[68])/.test(bin)) return 'Diners Club';
  if(/^35/.test(bin)) return 'JCB';
  if(/^62/.test(bin)) return 'UnionPay';
  return null;
}
async function lookupBinInfo(bin){
  const d = await fetchExternalJson(`https://lookup.binlist.net/${encodeURIComponent(bin)}`, { maxBytes: 64 * 1024, statusHints:{ 429:' (límite de consultas del servicio alcanzado, prueba en un rato)' } });
  // v208: forma validada — solo cadenas acotadas en los campos que se muestran.
  const s = v => typeof v === 'string' ? v.slice(0, 120) : null;
  return { scheme: s(d.scheme), brand: s(d.brand), type: s(d.type), country: { name: d.country && typeof d.country === 'object' ? s(d.country.name) : null }, bank: { name: d.bank && typeof d.bank === 'object' ? s(d.bank.name) : null } };
}

// extractUrls() exige "http(s)://" delante. Muchos SMS reales omiten el protocolo para
// ahorrar caracteres (p. ej. "seur.comwwy.xyz/es") — sin este complemento, esos enlaces
// no se detectaban en absoluto y nunca llegaban a pasar por el motor completo de URLs,
// aunque el mismo texto pegado directamente en el módulo de URLs sí se analizaba bien.
function extractBareLinksFromText(text){
  const re = /\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,40}[a-z]{2,24})(\/[^\s"'<>()]{0,2048})?/gi;
  const found = [];
  let m;
  while((m = re.exec(text))){
    const domain = m[1].toLowerCase();
    if(DOMAIN_STOPLIST.has(domain) || /^\d+\.\d+$/.test(domain)) continue;
    const tld = domain.slice(domain.lastIndexOf('.')+1);
    if(!COMMON_TLDS.has(tld)) continue;
    const before = text.slice(Math.max(0, m.index-8), m.index);
    if(/https?:\/\/$/i.test(before)) continue; // ya lo capturará extractUrls() con protocolo
    if(before.endsWith('@')) continue; // parte de un email (ej. "soporte@correos.es"), no es un enlace
    found.push(domain + (m[2]||''));
  }
  return found;
}
function extractSmsLinks(text){
  return [...new Set([...extractUrls(text), ...extractBareLinksFromText(text)])];
}

/* ---------------------------------------------------------------------------
   R3 (documento "PATCH SPEC SMS/TELÉFONO"): el nombre/ID visible del remitente
   NUNCA se trata como identidad autenticada, coincida o no con una marca
   conocida. Se añade siempre un hallazgo explícito que lo deja claro, en vez
   de dejarlo implícito solo en los textos de los hallazgos de imitación de
   marca (que además solo aparecen cuando hay coincidencia). --------------- */
function classifySenderIdentityFinding(sender, senderIsNumeric){
  const s = (sender||'').trim();
  if(!s){
    return {sev:'ok', dim:'threat', id:'sms.sender_identity_status', evidence:{state:'unavailable', kind:'no_sender'},
      title:'Identidad del remitente: no se ha indicado',
      desc:'No se ha introducido ningún remitente para este análisis, así que no hay ninguna identidad —ni siquiera declarada— que evaluar.'};
  }
  if(senderIsNumeric){
    return {sev:'low', dim:'threat', id:'sms.sender_identity_status', evidence:{state:'detected', kind:'claimed_numeric', sender:s},
      title:'Identidad del remitente: número declarado, no autenticado',
      basic:'El remitente es un número de teléfono. Es un dato técnicamente disponible, pero el identificador de llamada/SMS puede falsificarse.',
      eli5:'Ver un número en la pantalla no es como ver una cara: un número se puede disfrazar de otro, igual que se puede escribir un remite falso en un sobre de papel.',
      desc:'El remitente mostrado es un número, lo que técnicamente sí es un dato de origen disponible (a diferencia de un nombre alfanumérico). Aun así, esto no equivale a una identidad verificada por Vigía: el identificador de llamada/SMS puede falsificarse ("spoofing"), así que sigue siendo un dato "presentado", no "verificado".'};
  }
  return {sev:'low', dim:'threat', id:'sms.sender_identity_status', evidence:{state:'detected', kind:'claimed_alphanumeric', sender:s},
    title:'Identidad del remitente: nombre declarado, no autenticado',
    basic:'El remitente es un nombre (sender ID alfanumérico), no un número. Cualquiera puede escribir el nombre que quiera aquí: es un dato declarado, no verificado.',
    eli5:'Es como el remite escrito a mano en un sobre: lo pone quien envía la carta, no un tercero de confianza, así que no prueba nada por sí solo.',
    desc:'El nombre visible como remitente ("sender ID") es un campo declarado por quien envía el SMS, sin ningún mecanismo de verificación por parte de las operadoras. Vigía lo trata siempre como "remitente declarado" (claimed_sender), nunca como identidad confirmada — coincida o no con el nombre de una marca conocida.'};
}

/* ---------------------------------------------------------------------------
   R1 (documento "PATCH SPEC SMS/TELÉFONO"): cadena de acción que el mensaje
   intenta provocar (SMS→URL→login, SMS→llamada, SMS→pago, SMS→instalación de
   app, SMS→OTP). Cada cadena exige un verbo/frase de acción en el texto MÁS
   una evidencia estructural ya extraída por otro punto de este mismo motor
   (URL, número mencionado, tarjeta): así "no se eleva severidad únicamente
   por mencionar una acción" (regla explícita del documento) — una frase suelta
   sin nada que la acompañe no genera ninguna cadena. 'confirmed' exige además
   una SEGUNDA señal independiente (el enlace ya dio 'high' por su cuenta, el
   número coincide con un hallazgo de tarificación especial, la tarjeta pasó el
   checksum de Luhn…), de forma que se distingue "detectada" (el patrón textual
   + estructural encaja) de "confirmada" (hay una pieza de evidencia
   independiente adicional que la corrobora). Las cadenas comparten
   evidenceGroup con el hallazgo estructural del que dependen cuando ya existe
   uno equivalente (enlaces, código OTP), para no duplicar el peso en el
   veredicto — se muestran igualmente todas, solo se colapsan al puntuar. */
/* v204-06: antes, "no lo compartas" estaba literalmente incluido como una de las frases que ACTIVABAN la
   detección de petición de compartir — el caso contrario exacto de lo que significa. "Tu código es 123456.
   No lo compartas" (una advertencia LEGÍTIMA) se marcaba igual que "Comparte tu código con nuestro agente"
   (una petición real). Ahora se detecta el verbo Y se comprueba que no vaya precedido de una negación
   (no/nunca/jamás/evita/sin, con o sin pronombre de por medio) en una ventana corta de texto — así una
   advertencia de no compartir deja de activar shareRequested, y una petición real lo sigue haciendo. */
const SHARE_VERB_RE = /\b(compart(?:e|as|ir(?:lo|la|los|las)?)|env[ií]a(?:lo|la|los|las|nos|me)?|env[ií]es|reenv[ií]a(?:lo|la|los|las)?|reenv[ií]es|dicta(?:lo|la|melo)?|facilita(?:lo|la|nos|me)?|publica(?:lo|la)?)\b/gi;
const SHARE_NEGATION_BEFORE_RE = /\b(no|nunca|jam[aá]s|evita|sin)\s+(lo\s+|la\s+|los\s+|las\s+|me\s+|nos\s+)?$/i;
function isShareRequested(text){
  const s = String(text || '');
  SHARE_VERB_RE.lastIndex = 0;
  let m;
  while((m = SHARE_VERB_RE.exec(s))){
    const before = s.slice(Math.max(0, m.index - 24), m.index);
    if(!SHARE_NEGATION_BEFORE_RE.test(before)) return true;
  }
  return false;
}
const ACTION_CHAIN_VERBS = {
  login: /\b(inicia\s+sesi[oó]n|verifica\s+tu\s+cuenta|verifica\s+tus\s+datos|accede\s+a\s+tu\s+cuenta|confirma\s+tu\s+identidad|confirma\s+tus\s+datos|introduce\s+tus\s+datos|actualiza\s+tus\s+datos)\b/i,
  call: /\b(ll[aá]ma(?:nos)?\s+al|devuelve\s+la\s+llamada|contesta\s+la\s+llamada|marca\s+al)\b/i,
  payment: /\b(paga|abona|realiza\s+el\s+pago|importe\s+pendiente|coste\s+de\s+env[ií]o|regulariza\s+el\s+pago|liquida\s+el\s+importe)\b/i,
  install: /\b(instala|descarga\s+la\s+app|descarga\s+la\s+aplicaci[oó]n)\b/i,
  otp: /\b(c[oó]digo|otp|clave\s+de\s+un\s+solo\s+uso|contrase[ñn]a\s+de\s+un\s+solo\s+uso)\b/i,
};
function extractPhoneMentionsInText(text){
  const re = /\b(?:\+?34[\s.-]?)?[6-9]\d{2}[\s.-]?\d{3}[\s.-]?\d{3}\b/g;
  const hits = [];
  let m;
  while((m = re.exec(text))) hits.push(m[0]);
  return [...new Set(hits)];
}
function detectSmsActionChains(text, ctx){
  const { urls, analyzedUrls, anyUrlHigh, cardHits, premiumHits } = ctx;
  const chains = [];
  const push = (id, evidenceGroup, confirmed, title, basic, eli5, descLead) => {
    chains.push({
      sev: confirmed ? 'med' : 'low', dim:'threat', id:`action_chain.${id}`, evidenceGroup,
      confidence: confirmed ? 0.5 : 0.3,
      evidence: { state:'detected', confirmed },
      title, basic, eli5,
      desc: `${descLead} Estado: ${confirmed ? 'acción CONFIRMADA (hay una segunda señal independiente que la corrobora)' : 'acción DETECTADA por el texto (de momento sin una segunda señal independiente que la confirme)'}. Que el mensaje mencione una acción no basta por sí solo para subir la gravedad: esto complementa al resto de hallazgos de este análisis, no los sustituye.`,
    });
  };

  if(urls.length && ACTION_CHAIN_VERBS.login.test(text)){
    push('sms_url_login', 'sms_url_evidence', anyUrlHigh,
      'Cadena de acción: SMS con enlace + lenguaje de inicio de sesión',
      'El mensaje combina un enlace con frases para iniciar sesión o verificar una cuenta: el patrón típico de un intento de robo de credenciales.',
      'Es como un cartel que dice "entra aquí y pon tu contraseña" pegado justo al lado de una puerta desconocida: el objetivo del conjunto es que escribas tus datos en un sitio que no controlas.',
      'Se ha encontrado al menos un enlace en el mensaje junto a una frase que invita a iniciar sesión, verificar la cuenta o confirmar datos.');
  }
  const phoneMentions = extractPhoneMentionsInText(text);
  if(phoneMentions.length && ACTION_CHAIN_VERBS.call.test(text)){
    push('sms_call', premiumHits.length>0 ? 'sms_premium_number' : null, premiumHits.length>0,
      'Cadena de acción: SMS con número + petición de llamar',
      'El mensaje incluye un número de teléfono y pide expresamente llamarlo o devolver la llamada.',
      'Es la versión por SMS de "llámame a este número", pero sin poder comprobar quién hay realmente al otro lado hasta que ya has marcado.',
      `Se menciona el número "${phoneMentions[0]}" junto a una frase que pide llamar o devolver la llamada.`);
  }
  if(ACTION_CHAIN_VERBS.payment.test(text) && (urls.length || cardHits.length || premiumHits.length)){
    // v204-08: antes, si la cadena se disparaba SOLO por premiumHits (lenguaje de pago + número de
    // tarificación especial mencionado, sin tarjeta ni enlace), evidenceGroup quedaba en null — así que
    // sumaba puntuación aparte del hallazgo de "número de tarificación especial" ya existente, pese a ser
    // la MISMA evidencia subyacente (el número premium). Ahora se correlaciona también con ese caso.
    push('sms_payment', cardHits.length>0 ? 'sms_card_evidence' : (premiumHits.length>0 ? 'sms_premium_number' : (urls.length ? 'sms_url_evidence' : null)), cardHits.length>0 || anyUrlHigh,
      'Cadena de acción: SMS con lenguaje de pago + vía para pagar',
      'El mensaje pide pagar o abonar un importe y además ofrece una vía concreta para hacerlo (un enlace, un número o datos de tarjeta).',
      'Es como una factura falsa con un enlace de pago pegado al lado: el mensaje no solo pide dinero, también pone el camino para dártelo sin que lo pienses demasiado.',
      'Se han encontrado frases de pago ("paga", "abona", "importe pendiente"...) junto a una vía concreta para completarlo en el propio mensaje.');
  }
  if(urls.length && ACTION_CHAIN_VERBS.install.test(text)){
    const apkLike = analyzedUrls.some(a=>!a.error && /\.apk(\?|$)/i.test(a.raw||''));
    push('sms_app_install', 'sms_url_evidence', apkLike || anyUrlHigh,
      'Cadena de acción: SMS con enlace + petición de instalar una app',
      'El mensaje combina un enlace con una petición de instalar o descargar una aplicación fuera de las tiendas oficiales.',
      'Es como si alguien te diera un paquete sin abrir y te pidiera que lo instalaras en tu casa sin comprobar antes qué contiene realmente.',
      'Se ha encontrado al menos un enlace junto a una frase que pide instalar o descargar una aplicación.');
  }
  const otpMentioned = ACTION_CHAIN_VERBS.otp.test(text);
  const shareRequested = otpMentioned && isShareRequested(text);
  if(otpMentioned){
    push('sms_otp', 'sms_otp_request', shareRequested,
      'Cadena de acción: SMS relacionado con un código de un solo uso',
      shareRequested ? 'El mensaje menciona un código y además pide compartirlo, reenviarlo o dictarlo.' : 'El mensaje menciona un código de un solo uso, sin pedir explícitamente compartirlo (puede tratarse de un SMS legítimo de verificación).',
      'Un código de un solo uso es como la llave de un momento concreto: si además alguien te pide que se la entregues, ya no es solo informarte, es pedirte que abras tú mismo la puerta.',
      shareRequested ? 'Se menciona un código/OTP junto a una frase que pide compartirlo, reenviarlo o dictarlo (ya señalado como hallazgo de alta gravedad por separado).' : 'Se menciona un código/OTP sin ninguna frase en este mismo mensaje que pida compartirlo.');
  }
  return chains;
}

/* =========================================================================
   v206 FASE 5 — UNICODE / BIDI / CONFUSABLES EN TEXTO (V206-13). Reglas para NO generar falsos positivos por Unicode legítimo:
   · ZWJ/ZWNJ son legítimos entre emoji y en escrituras que los necesitan (árabe/persa/indias): solo se señalan dentro de palabras latinas o de URLs/dominios.
   · LRM/RLM y los aislantes (LRI/RLI/FSI/PDI) son legítimos en texto con escrituras RTL (árabe/hebreo): solo se señalan en texto LTR sin RTL o dentro de URLs/dominios.
   · U+FE0F (presentación de emoji) y los selectores de variación tras emoji son legítimos.
   · Los embeddings/overrides (LRE/RLE/LRO/RLO/PDF) casi nunca son legítimos en un mensaje: siempre se señalan.
   Nada se ejecuta ni se «arregla»: solo se informa de qué caracteres hay, dónde y por qué importan.
   ========================================================================= */
const UNI_NAMES = { 0x200B:'ZERO WIDTH SPACE', 0x200C:'ZERO WIDTH NON-JOINER', 0x200D:'ZERO WIDTH JOINER', 0x2060:'WORD JOINER', 0xFEFF:'BYTE ORDER MARK / ZWNBSP', 0x180E:'MONGOLIAN VOWEL SEPARATOR', 0x00AD:'SOFT HYPHEN', 0x200E:'LEFT-TO-RIGHT MARK', 0x200F:'RIGHT-TO-LEFT MARK', 0x061C:'ARABIC LETTER MARK',
  0x202A:'LEFT-TO-RIGHT EMBEDDING', 0x202B:'RIGHT-TO-LEFT EMBEDDING', 0x202C:'POP DIRECTIONAL FORMATTING', 0x202D:'LEFT-TO-RIGHT OVERRIDE', 0x202E:'RIGHT-TO-LEFT OVERRIDE', 0x2066:'LEFT-TO-RIGHT ISOLATE', 0x2067:'RIGHT-TO-LEFT ISOLATE', 0x2068:'FIRST STRONG ISOLATE', 0x2069:'POP DIRECTIONAL ISOLATE',
  0x2061:'FUNCTION APPLICATION', 0x2062:'INVISIBLE TIMES', 0x2063:'INVISIBLE SEPARATOR', 0x2064:'INVISIBLE PLUS', 0x115F:'HANGUL CHOSEONG FILLER', 0x1160:'HANGUL JUNGSEONG FILLER', 0x3164:'HANGUL FILLER', 0xFFA0:'HALFWIDTH HANGUL FILLER', 0x034F:'COMBINING GRAPHEME JOINER', 0x17B4:'KHMER VOWEL INHERENT AQ', 0x17B5:'KHMER VOWEL INHERENT AA', 0xFE0F:'VARIATION SELECTOR-16' };
const UNI_CP = c => 'U+' + c.toString(16).toUpperCase().padStart(4, '0');
const UNI_RTL_RE = /[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFF]/;
const UNI_JOINING_SCRIPT_RE = /[\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Khmer}\p{Script=Myanmar}\p{Script=Thai}]/u;
const UNI_EMOJI_RE = /[\p{Extended_Pictographic}\p{Emoji_Modifier}\u{1F3FB}-\u{1F3FF}\u20E3]/u;
function uniClassOf(cp){
  if(cp >= 0xE0000 && cp <= 0xE007F) return 'tag'; if(cp === 0x200B || cp === 0x2060 || cp === 0xFEFF || cp === 0x180E) return 'zero_width'; if(cp === 0x200C || cp === 0x200D) return 'joiner'; if(cp === 0x00AD) return 'soft_hyphen';
  if(cp === 0x200E || cp === 0x200F || cp === 0x061C) return 'bidi_mark'; if(cp >= 0x202A && cp <= 0x202E) return 'bidi_override'; if(cp >= 0x2066 && cp <= 0x2069) return 'bidi_isolate';
  if((cp >= 0x2061 && cp <= 0x2064) || cp === 0x115F || cp === 0x1160 || cp === 0x3164 || cp === 0xFFA0 || cp === 0x034F || cp === 0x17B4 || cp === 0x17B5) return 'invisible_filler';
  if(cp === 0xFE0F) return 'emoji_vs'; if((cp >= 0xFE00 && cp <= 0xFE0E) || (cp >= 0xE0100 && cp <= 0xE01EF)) return 'variation_selector';
  if((cp < 0x20 && cp !== 9 && cp !== 10 && cp !== 13) || (cp >= 0x7f && cp <= 0x9f)) return 'control';
  return null;
}
const UNI_DOMAIN_TOKEN_RE = /[\p{L}\p{N}\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD._%\/:@-]{0,255}[\p{L}\p{N}]\.[\p{L}\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD]{2,63}[\p{L}\p{N}\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD._%\/:@?=&#-]{0,2048}/gu;
// reordenación visual mínima de un override: lo que queda entre LRO/RLO y su PDF (o fin) se muestra invertido en RLO
function uniVisualOrder(s){
  let out = '', i = 0; const chars = Array.from(s);
  while(i < chars.length){ const cp = chars[i].codePointAt(0);
    if(cp === 0x202E){ let j = i + 1, seg = ''; while(j < chars.length && chars[j].codePointAt(0) !== 0x202C){ seg += chars[j]; j++; } out += Array.from(seg).reverse().join(''); i = j + 1; continue; }
    if(cp >= 0x202A && cp <= 0x202D || cp === 0x202C || (cp >= 0x2066 && cp <= 0x2069)){ i++; continue; }
    if(uniClassOf(cp) === 'zero_width' || uniClassOf(cp) === 'soft_hyphen'){ i++; continue; }
    out += chars[i]; i++; }
  return out;
}
function uniScriptsOf(token){ const s = new Set(); for(const ch of token){ if(/\p{Script=Latin}/u.test(ch)) s.add('Latin'); else if(/\p{Script=Cyrillic}/u.test(ch)) s.add('Cyrillic'); else if(/\p{Script=Greek}/u.test(ch)) s.add('Greek'); else if(/\p{Script=Armenian}/u.test(ch)) s.add('Armenian'); else if(/\p{Script=Cherokee}/u.test(ch)) s.add('Cherokee'); else if(/\p{Script=Hebrew}/u.test(ch)) s.add('Hebrew'); else if(/\p{Script=Arabic}/u.test(ch)) s.add('Arabic'); } return s; }
function analyzeUnicodeText(text, opts){
  opts = opts || {}; const F = []; const t = String(text == null ? '' : text).slice(0, 20000); const chars = Array.from(t); const hasRtl = UNI_RTL_RE.test(t);
  const counts = {}; const susp = { tag:[], zero_width_latin:[], zero_width_other:[], joiner_latin:[], bidi_override:[], bidi_isolate:[], bidi_mark:[], invisible_filler:[], soft_hyphen:[], control:[], variation:[], in_url:[] };
  let legit = { emoji_joiner:0, script_joiner:0, emoji_vs:0, rtl_marks:0, rtl_isolates:0 };
  // tokens tipo URL/dominio para el análisis «dentro de enlace»
  const domainTokens = []; { const re = /[^\s<>"'()]+/gu; let m; const dre = /[\p{L}\p{N}]\.[\p{L}\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD]{2}/u; // tokens por espacios (lineal); cada token se acota a 400 caracteres
    while((m = re.exec(t)) !== null && domainTokens.length < 60){ const tok = m[0].length > 400 ? m[0].slice(0, 400) : m[0]; if(tok.includes('.') && dre.test(tok)) domainTokens.push({ text:tok, start:m.index, end:m.index + tok.length }); } }
  const inDomain = pos => domainTokens.find(d => pos >= d.start && pos < d.end);
  let pos = 0; // índice UTF-16
  for(let i = 0; i < chars.length; i++){
    const ch = chars[i]; const cp = ch.codePointAt(0); const cls = uniClassOf(cp); const here = pos; pos += ch.length; if(!cls) continue; counts[cls] = (counts[cls] || 0) + 1;
    const prev = i > 0 ? chars[i - 1] : '', next = i + 1 < chars.length ? chars[i + 1] : ''; const dom = inDomain(here); const rec = { cp:UNI_CP(cp), name:UNI_NAMES[cp] || (cls === 'tag' ? 'TAG CHARACTER' : cls), at:i, inUrl: !!dom };
    if(dom && !['emoji_vs'].includes(cls)){ susp.in_url.push(Object.assign({}, rec, { token: dom.text.slice(0, 60) })); if(cls === 'bidi_override') susp.bidi_override.push(rec); else if(cls === 'tag') susp.tag.push(rec); continue; }
    switch(cls){
      case 'tag': susp.tag.push(rec); break;
      case 'zero_width': { const lat = /[\p{Script=Latin}\p{N}]/u.test(prev) && /[\p{Script=Latin}\p{N}]/u.test(next); (lat ? susp.zero_width_latin : susp.zero_width_other).push(rec); break; }
      case 'joiner': { const emoji = UNI_EMOJI_RE.test(prev) || UNI_EMOJI_RE.test(next); const scriptOk = UNI_JOINING_SCRIPT_RE.test(prev) || UNI_JOINING_SCRIPT_RE.test(next); if(emoji) legit.emoji_joiner++; else if(scriptOk) legit.script_joiner++; else if(/[\p{Script=Latin}\p{N}]/u.test(prev) && /[\p{Script=Latin}\p{N}]/u.test(next)) susp.joiner_latin.push(rec); else legit.script_joiner++; break; }
      case 'bidi_override': susp.bidi_override.push(rec); break;
      case 'bidi_isolate': if(hasRtl) legit.rtl_isolates++; else susp.bidi_isolate.push(rec); break;
      case 'bidi_mark': if(hasRtl) legit.rtl_marks++; else susp.bidi_mark.push(rec); break;
      case 'invisible_filler': susp.invisible_filler.push(rec); break;
      case 'soft_hyphen': susp.soft_hyphen.push(rec); break;
      case 'control': susp.control.push(rec); break;
      case 'emoji_vs': legit.emoji_vs++; break;
      case 'variation_selector': if(!UNI_EMOJI_RE.test(prev)) susp.variation.push(rec); else legit.emoji_vs++; break;
    }
  }
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const ex = list => list.slice(0, 5).map(r => `${r.cp} ${r.name}`).join(', ');
  const mk = (id, sev, title, basic, eli5, desc, evidence) => F.push({ sev, dim:'threat', id, confidence: sev === 'high' ? 0.85 : (sev === 'med' ? 0.7 : 0.45), evidence:Object.assign({ state:'detected' }, evidence), title, basic, eli5, desc });
  if(susp.tag.length) mk('unicode.tag_characters', 'high', `${susp.tag.length} carácter(es) de etiqueta Unicode (U+E00xx) ocultos`, 'El texto lleva caracteres invisibles que pueden esconder otro mensaje.', 'Es como escribir con tinta transparente entre las letras: no se ve, pero un programa puede leerla.', `Los caracteres de etiqueta (bloque Tags) son invisibles y se usan para «contrabandear» instrucciones ASCII ocultas (p. ej. hacia asistentes de IA). Detectados: ${ex(susp.tag)}.`, { count:susp.tag.length, examples:susp.tag.slice(0, 5) });
  if(susp.bidi_override.length){ const visual = uniVisualOrder(t); const differs = visual !== t.replace(/[\u202A-\u202E\u2066-\u2069]/g, ''); mk('unicode.bidi_override', 'high', `${susp.bidi_override.length} control(es) de dirección que reordenan el texto (LRE/RLE/LRO/RLO/PDF)`, 'El texto usa controles que invierten o reordenan lo que se ve en pantalla.', 'Es como una carta en la que algunas palabras se leen del revés: lo que ves no es lo que está escrito.', `Detectados: ${ex(susp.bidi_override)}. Los overrides casi nunca son legítimos en un mensaje y sirven para que «archivo-exe.txt» parezca otra cosa o para ocultar un dominio real.${differs ? ` Orden visual: «${visual.slice(0, 80)}» frente al texto lógico «${t.replace(/[\u202A-\u202E\u2066-\u2069]/g, '').slice(0, 80)}».` : ''}`, { count:susp.bidi_override.length, examples:susp.bidi_override.slice(0, 5), visualDiffersFromLogical:differs }); }
  if(susp.in_url.length){ const toks = [...new Set(susp.in_url.map(r => r.token))]; const visualMismatch = toks.map(tok => ({ logical: tok.replace(/[\u200B-\u200F\u2060\uFEFF\u00AD]/g, ''), visual: uniVisualOrder(tok) })).filter(x => x.logical !== x.visual);
    mk('unicode.hidden_chars_in_link', 'high', `Caracteres invisibles o de dirección DENTRO de ${toks.length} enlace(s)/dominio(s)`, 'Un enlace o dominio del mensaje lleva caracteres que no se ven.', 'La dirección del enlace tiene letras invisibles intercaladas: se lee de una forma y funciona de otra.', `Enlaces afectados: ${toks.slice(0, 3).join(' · ')}. Caracteres: ${ex(susp.in_url)}.${visualMismatch.length ? ` Lo que se ve («${visualMismatch[0].visual.slice(0, 60)}») no coincide con la dirección real («${visualMismatch[0].logical.slice(0, 60)}»).` : ''} Un dominio legítimo no necesita caracteres invisibles: es una forma de burlar filtros y de disfrazar a dónde lleva.`, { tokens:toks.slice(0, 5), examples:susp.in_url.slice(0, 6), visualMismatch:visualMismatch.slice(0, 3) }); }
  if(susp.zero_width_latin.length || susp.joiner_latin.length){ const n = susp.zero_width_latin.length + susp.joiner_latin.length; mk('unicode.zero_width_in_words', 'med', `${n} carácter(es) de ancho cero dentro de palabras (parten palabras en latín)`, 'Hay caracteres invisibles en mitad de palabras normales.', 'Letras invisibles que parten una palabra para que un filtro no la reconozca (ba‌nco).', `Detectados: ${ex(susp.zero_width_latin.concat(susp.joiner_latin))}. Se usan para evadir filtros de palabras clave; en texto latino corriente no tienen función legítima.`, { count:n, examples:susp.zero_width_latin.concat(susp.joiner_latin).slice(0, 5) }); }
  if(susp.invisible_filler.length) mk('unicode.invisible_fillers', 'med', `${susp.invisible_filler.length} carácter(es) invisible(s) de relleno o separador`, 'Hay caracteres que ocupan sitio pero no se ven.', 'Espacios fantasma que no se ven pero están ahí.', `Detectados: ${ex(susp.invisible_filler)}. Se usan para engordar o separar texto sin que se note, o para identificar mensajes (marcas ocultas).`, { count:susp.invisible_filler.length, examples:susp.invisible_filler.slice(0, 5) });
  if(susp.bidi_isolate.length || susp.bidi_mark.length) mk('unicode.bidi_controls_in_ltr', 'low', `Controles de dirección (marcas/aislantes) en un texto sin escrituras RTL`, 'El texto incluye marcas de dirección aunque no hay árabe ni hebreo.', 'Marcas para escribir de derecha a izquierda en un texto que se lee de izquierda a derecha: sobran.', `Detectados: ${ex(susp.bidi_isolate.concat(susp.bidi_mark))}. En texto con árabe o hebreo son normales; aquí no hay ninguno, por lo que puede ser un intento de reordenar contenido. Nivel bajo.`, { count:susp.bidi_isolate.length + susp.bidi_mark.length });
  if(susp.zero_width_other.length || susp.soft_hyphen.length || susp.variation.length || susp.control.length){ const all = susp.zero_width_other.concat(susp.soft_hyphen, susp.variation, susp.control); mk('unicode.minor_invisible_chars', 'low', `${all.length} carácter(es) invisible(s) o de control sueltos`, 'Hay algún carácter no visible, sin un patrón claro de evasión.', 'Un par de manchas invisibles: normalmente vienen de copiar y pegar.', `Detectados: ${ex(all)}. Suelen venir de copiar/pegar (guion blando, BOM, espacios de ancho cero) y no son por sí solos indicio de engaño.`, { count:all.length, examples:all.slice(0, 5) }); }
  // mezcla de alfabetos en PALABRAS (no en dominios: los cubre el motor de URL)
  const mixed = []; const re = /[\p{L}\p{N}]{3,}/gu; let m; const inDomainText = (s, e) => domainTokens.some(d => s >= d.start && e <= d.end);
  while((m = re.exec(t)) !== null && mixed.length < 20){ const tok = m[0]; if(inDomainText(m.index, m.index + tok.length)) continue; const sc = uniScriptsOf(tok); if(sc.has('Latin') && (sc.has('Cyrillic') || sc.has('Greek') || sc.has('Armenian') || sc.has('Cherokee'))){ if(/^[\p{Script=Latin}\d]*[\u03BC\u03A9\u03C0\u0394][\p{Script=Latin}\d]*$/u.test(tok) && tok.length <= 4) continue; mixed.push(tok); } }
  if(mixed.length){ let brandHit = null; try{ for(const tok of mixed){ const rel = classifyDomainBrandRelationship(tok.toLowerCase().replace(/[^\p{L}\p{N}]/gu, '')); if(rel && rel.state === 'CONFUSABLE_SKELETON_MATCH'){ brandHit = { tok, brand: rel.brand }; break; } } }catch(_){ brandHit = null; }
    mk(brandHit ? 'unicode.confusable_brand_word' : 'unicode.mixed_script_words', brandHit ? 'high' : 'med', brandHit ? `Palabra con letras de otro alfabeto que imita la marca «${brandName(brandHit.brand)}»: ${brandHit.tok}` : `${mixed.length} palabra(s) que mezclan alfabetos (latín + cirílico/griego/…): ${mixed.slice(0, 3).join(', ')}`, 'Una palabra combina letras de alfabetos distintos que se ven casi iguales.', 'Una «a» rusa se ve idéntica a una «a» latina, pero para el ordenador es otra letra: sirve para imitar nombres conocidos.', `Palabras: ${mixed.slice(0, 6).join(', ')}.${brandHit ? ` Su esqueleto visual coincide con la marca ${brandName(brandHit.brand)}.` : ' No coincide con ninguna marca conocida: indicio, no prueba.'} Una palabra en un solo alfabeto (p. ej. un mensaje en ruso o griego) NO se marca.`, { words:mixed.slice(0, 10), brand: brandHit && brandHit.brand });
  }
  const legitTotal = legit.emoji_joiner + legit.script_joiner + legit.emoji_vs + legit.rtl_marks + legit.rtl_isolates;
  if(legitTotal && !F.length) F.push({ sev:'ok', id:'unicode.legitimate_only', confidence:0.8, evidence:{ state:'detected', legit }, title:`Caracteres Unicode especiales legítimos (${legitTotal}): emoji compuestos, escrituras que los necesitan o marcas RTL`, basic:'El texto usa caracteres invisibles con función legítima.', eli5:'Hay pegamento invisible entre emoji y entre letras de ciertos alfabetos: es normal y no indica nada.', desc:`Emoji con ZWJ: ${legit.emoji_joiner}, unión en escrituras (árabe/persa/indias…): ${legit.script_joiner}, selector de emoji: ${legit.emoji_vs}, marcas RTL: ${legit.rtl_marks}, aislantes RTL: ${legit.rtl_isolates}. No se genera alerta.` });
  return { findings:F, counts, legit, total };
}

function analyzeSmsText(sender, text){
  const findings = [];
  const lower = text.toLowerCase();

  const hits = SMISHING_PATTERNS.filter(p=>lower.includes(p));
  if(hits.length){
    findings.push({ dim:'threat',sev: hits.length>=2?'high':'med', title:'Frases típicas de smishing detectadas', basic:'El mensaje usa frases muy típicas de estafas por SMS, como avisos de paquetería, multas o premios.', eli5:'Son los mismos cebos de siempre, repetidos una y otra vez porque funcionan: "tu paquete está retenido", "has ganado un premio", "tu cuenta se bloqueará" — cuantas más frases de este tipo junte el mensaje, más probable es que sea un anzuelo.', desc:`Coincide con: ${hits.slice(0,5).join(', ')}. Estos temas (paquetería, multas, premios, bloqueo de cuenta) son los señuelos más usados en campañas de SMS fraudulentos en España.`});
  }

  /* 1. Lenguaje de presión / urgencia / autoridad */
  const urgencyHits = URGENCY_WORDS.filter(w=>lower.includes(w));
  if(urgencyHits.length){
    findings.push({ dim:'threat',sev: urgencyHits.length>=2?'high':'med', title:'Lenguaje de presión o urgencia', basic:'El mensaje mete prisa, con frases del tipo "actúa ya" o amenazas de una consecuencia inmediata.', eli5:'Es la misma táctica que un vendedor a domicilio que dice "oferta solo hoy": cuanta más prisa te meten, menos tiempo tienes para pararte a pensar si es de verdad.', desc:`Frases como: ${urgencyHits.slice(0,5).join(', ')}. La presión temporal, la amenaza de consecuencias o la invocación de un organismo oficial buscan que actúes sin verificar. Es la técnica de ingeniería social más común en smishing.`});
  }

  if(/\b(c[oó]digo|otp|clave de un solo uso)\b/i.test(text) && isShareRequested(text)){
    findings.push({ dim:'threat',sev:'high', evidenceGroup:'sms_otp_request', title:'Se pide compartir o reenviar un código', basic:'El mensaje pide que compartas o reenvíes un código de verificación.', eli5:'Un código de verificación es como la llave de una puerta que solo debe usar el dueño: ninguna entidad real te la pedirá jamás por SMS o teléfono. Si alguien te la pide, quiere entrar en tu cuenta, no ayudarte.', desc:'Ninguna entidad legítima te pedirá nunca que reenvíes o dictes un código de verificación por SMS, teléfono o chat. Si te lo piden, es fraude con total seguridad.'});
  }

  /* 3. Spoofing del remitente: mismo clasificador dominio/marca que URLs y Correo (punto 15, Fase
     3, v123). classifyDomainBrandRelationship() se diseñó para hosts con TLD, pero se degrada con
     naturalidad a una cadena sin puntos (un sender ID de SMS no es un dominio real): sin puntos que
     recortar, compara el texto completo contra la tabla de marcas exactamente igual. */
  const senderNorm = (sender||'').toLowerCase().replace(/[^a-z0-9]/g,'');
  const senderIsNumeric = /^\+?\d[\d\s]{6,}$/.test((sender||'').trim());
  if(sender && !senderIsNumeric && senderNorm.length){
    const senderRel = classifyDomainBrandRelationship(senderNorm);
    if(senderRel && senderRel.state==='CONFUSABLE_SKELETON_MATCH'){
      findings.push({sev:'high', dim:'threat', id:'sms.sender_confusable_skeleton', confidence:CORRELATION_CONFIDENCE.CONFUSABLE_SKELETON, indicatorType:'brand_mention', indicatorValue:senderRel.brand, context:'sms_sender_id', evidence:{sender, brand:senderRel.brand, token:senderRel.token}, title:`Remitente visualmente idéntico a la marca "${senderRel.brand}" (caracteres confundibles)`, basic:`El nombre del remitente no está escrito con las mismas letras que ${brandName(senderRel.brand)}, pero al leerlo es indistinguible.`, eli5:`Es como firmar un mensaje con el nombre de una marca conocida cambiando alguna letra por otra que se ve exactamente igual en pantalla.`, desc:`"${sender}" no es idéntico carácter a carácter a "${senderRel.brand}", pero su esqueleto visual coincide exactamente. Patrón de homógrafos real, aplicado al nombre del remitente.`});
    } else if(senderRel && senderRel.state==='THIRD_PARTY_DOMAIN'){
      findings.push({sev:'low', id:'sms.sender_brand_mention', confidence:CORRELATION_CONFIDENCE.THIRD_PARTY_DOMAIN, indicatorType:'brand_mention', indicatorValue:senderRel.brand, context:'sms_sender_id', evidence:{sender, brand:senderRel.brand}, title:'El remitente declarado incluye el nombre de una marca', basic:'El nombre que aparece como remitente incluye el de una marca conocida, pero eso es fácil de falsificar.', eli5:'Es como el remitente escrito a mano en un sobre: cualquiera puede escribir "Tu Banco" ahí, no significa que la carta venga realmente de tu banco.', desc:'Los remitentes de SMS con nombre de marca (sender ID alfanumérico) son fácilmente falsificables. Cualquiera puede enviar un SMS que se muestre como "BBVA" o "Correos" sin ser esa entidad.'});
    } else if(senderRel && senderRel.state==='LOOKALIKE_DOMAIN'){
      findings.push({sev:'high', dim:'threat', id:'sms.sender_brand_lookalike', confidence:CORRELATION_CONFIDENCE.DOMAIN_LOOKALIKE, indicatorType:'brand_mention', indicatorValue:senderRel.brand, context:'sms_sender_id', evidence:{sender, brand:senderRel.brand, distance:senderRel.distance}, title:`Remitente muy parecido a la marca "${senderRel.brand}", pero no idéntico`, basic:`El nombre del remitente se parece mucho a ${brandName(senderRel.brand)} pero no es exactamente igual.`, eli5:`Es parecido a escribir ${brandName(senderRel.brand)} pero cambiar una letra por otra para que a simple vista pase desapercibido, como cambiar una "o" por un cero.`, desc:`"${sender}" se diferencia de "${senderRel.brand}" en solo ${senderRel.distance} carácter(es) (distancia de edición ${senderRel.distance}). Es el mismo patrón que el typosquatting en dominios, aplicado al nombre del remitente, diseñado para pasar desapercibido a simple vista.`});
    }
  }
  // R3 (patch spec SMS/teléfono): el nombre/ID visible del remitente nunca es una identidad
  // autenticada. Este hallazgo se añade SIEMPRE (coincida o no con una marca) para dejarlo
  // explícito, distinto de los hallazgos de imitación de marca de arriba, que solo aparecen
  // si hay coincidencia. Estados: claimed_alphanumeric / claimed_numeric / no_sender.
  findings.push(classifySenderIdentityFinding(sender, senderIsNumeric));

  /* 5. Enlaces ocultos: caracteres invisibles/de control, o URLs con espacios insertados para evadir filtros */
  // v206 fase 5: análisis Unicode/BIDI/confusables contextual (antes un único aviso «alto» para cualquier carácter oculto, incluidos emoji y escrituras legítimas)
  { const uni = analyzeUnicodeText(text); findings.push(...uni.findings); }
  const obfuscatedDomainSpaces = /\b[a-z]{3,}\s+\.\s*[a-z]{2,}\s*\.\s*[a-z]{2,4}\b/i.test(text);
  const httpsSpacedMatch = text.match(/\bh\s*t\s*t\s*p\s*s?\s*:\s*\/\s*\//i);
  // Bug real detectado probando con un SMS real: el regex de "https" usaba \s* (cero o más
  // espacios) en cada hueco, así que un "https://" normal y sin ningún espacio también
  // coincidía — disparaba este aviso en CUALQUIER enlace bien formado, no solo en los
  // realmente ofuscados con espacios insertados. Se exige ahora que la coincidencia
  // contenga al menos un espacio real para considerarlo ofuscación.
  const httpsObfuscated = httpsSpacedMatch && /\s/.test(httpsSpacedMatch[0]);
  if(obfuscatedDomainSpaces || httpsObfuscated){
    findings.push({ dim:'threat',sev:'med', title:'Posible enlace ofuscado con espacios', basic:'El mensaje incluye un enlace escrito con espacios de más, como si quisiera pasar desapercibido para los filtros automáticos.', eli5:'Es como escribir una palabra prohibida separando las letras para que el corrector automático no la detecte — el enlace sigue funcionando para una persona, pero engaña a los sistemas que buscan enlaces sospechosos.', desc:'Se detecta un patrón tipo "h t t p s" o un dominio con espacios insertados entre las partes, una técnica para evitar que los filtros automáticos de SMS/spam reconozcan el enlace como tal.'});
  }

  const urls = extractSmsLinks(text);
  // Acortadores escritos sin protocolo («snip.ly/abc»): entran en el mismo análisis.
  (text.match(/(?<![\w.@\/-])(?:[a-z0-9-]+\.)+[a-z]{2,}\/[^\s<>"']+/gi)||[]).forEach(m=>{
    const c = m.replace(/[.,;:!?)]+$/,'');
    if(isKnownShortenerHost(c.split('/')[0]) && !urls.some(u=>u.includes(c))) urls.push('https://'+c);
  });
  let urlSection = '';
  // Hoisted fuera del if (antes locales a él) para que R1/detectSmsActionChains pueda
  // reutilizar el mismo análisis de URL ya hecho, sin volver a llamar a analyzeSingleUrl().
  let analyzedUrls = [];
  let anyUrlHigh = false;
  if(urls.length){
    analyzedUrls = urls.map(u=>analyzeSingleUrl(u));
    anyUrlHigh = analyzedUrls.some(r=>!r.error && r.findings.some(f=>f.sev==='high'));
    findings.push(...correlateLinkContext(analyzedUrls, text));
    findings.push({ dim:'threat',sev: anyUrlHigh?'high':'med', evidenceGroup:'sms_url_evidence', title:`${urls.length} enlace(s) detectado(s) en el mensaje`, basic: anyUrlHigh ? 'El mensaje incluye enlaces y al menos uno de ellos dio señales serias de riesgo (los tienes analizados por separado más abajo).' : 'El mensaje incluye enlaces; están analizados por separado más abajo.', eli5:'Casi todos los SMS fraudulentos llevan un enlace, muchas veces acortado para no dejar ver a dónde lleva de verdad. Se ha revisado con el mismo detector que usa Vigía para direcciones web.', desc:'Los SMS fraudulentos casi siempre incluyen un enlace, a menudo acortado. Se analiza abajo con el mismo motor del módulo de URLs, incluyendo la opción de ver a dónde redirige realmente.'});
    const linkWord = analyzedUrls.length>1 ? 'enlaces encontrados' : 'enlace encontrado';
    urlSection = `<div class="result-block"><details class="eli5-details"><summary class="eli5-summary">Ver análisis del ${linkWord} en el SMS</summary><p class="hint" style="margin:8px 0 10px;">El resultado de arriba ya tiene en cuenta ${analyzedUrls.length>1?'estos enlaces':'este enlace'}. Esto es el análisis completo por separado, con el mismo motor que el módulo de Enlaces.</p>${analyzedUrls.map(renderUrlResult).join('')}</details></div>`;
  }
  /* 2. Acortadores, incluso sin "https://" delante (habitual en SMS reales) */
  const bareDomains = extractDomains(text);
  const shortenerHits = bareDomains.filter(d=>URL_SHORTENERS.includes(d));
  if(shortenerHits.length && !urls.some(u=>shortenerHits.some(s=>u.includes(s)))){
    findings.push({ dim:'threat',sev:'med', title:'Enlace acortado sin protocolo explícito', basic:'Menciona un enlace acortado que oculta a dónde lleva realmente.', eli5:'Es como recibir un paquete envuelto sin ninguna etiqueta: no sabes qué hay dentro hasta que lo abres. El enlace acortado esconde a dónde te lleva realmente hasta que haces clic.', desc:`Se menciona "${shortenerHits.join(', ')}" sin "https://" delante, habitual en SMS reales para ahorrar caracteres. No es posible saber el destino final sin visitarlo; usa una herramienta de vista previa antes de hacer clic.`});
  }

  /* 4. Números de tarificación especial mencionados en el propio texto */
  const premiumHits = findPremiumNumbersInText(text);
  if(premiumHits.length){
    findings.push({ dim:'threat',sev:'high', evidenceGroup:'sms_premium_number', title:`Número(s) de tarificación especial mencionados: ${premiumHits.join(', ')}`, basic:'Pide llamar o enviar un SMS a un número de coste muy elevado.', eli5:'Es como un cartel que te invita a llamar a un número que cobra por minuto mucho más de lo normal — el objetivo es que hagas esa llamada o envíes ese SMS sin fijarte en el coste hasta que llega la factura.', desc:'El mensaje pide llamar o enviar un SMS a un número de coste elevado (prefijos españoles 803/806/807/905, o un código corto). Es un señuelo habitual para generar cargos en la factura sin que la víctima lo note hasta después.'});
  }

  /* 6. BIN bancario: secuencia con forma de número de tarjeta y checksum de Luhn válido */
  let binSection = '';
  const cardHits = extractCardCandidates(text);
  if(cardHits.length){
    const card = cardHits[0];
    const bin = card.slice(0,8);
    const network = classifyBinNetwork(card);
    findings.push({ dim:'threat',sev:'high', evidenceGroup:'sms_card_evidence', title:'El mensaje contiene un número con formato de tarjeta de pago', basic:'El texto incluye una secuencia de dígitos con la forma de un número de tarjeta bancaria.', eli5:'Ningún banco de verdad te pide el número completo de tu tarjeta por SMS — es como si un banco real te pidiera que dejaras tu tarjeta en un buzón de la calle, algo que jamás haría.', desc:`Se ha detectado una secuencia de ${card.length} dígitos que supera la validación de checksum de tarjetas (Luhn)${network?`, compatible con el formato de ${network}`:''}. Ningún banco legítimo pide el número completo de tu tarjeta por SMS. Si esta cifra viene de ti mismo (p. ej. reenviaste un dato por error), elimínala del mensaje antes de reenviarlo a nadie.`});
    const binUid = 'bin' + Math.random().toString(36).slice(2,10);
    binSection = `<div class="result-block">
      <h3>Identificar el banco emisor a partir del BIN (opcional)</h3>
      <p class="hint">El BIN (los primeros 6-8 dígitos) identifica la entidad emisora. Con tu permiso, se consulta un servicio externo (binlist.net, gratuito y sin registro, con límite de consultas) para mostrar el banco, la red y el país asociados. Solo se envían esos primeros dígitos, nunca la tarjeta completa.</p>
      <div class="row mt"><button class="btn ghost bin-lookup-btn" data-uid="${binUid}" data-bin="${encodeURIComponent(bin)}">Consultar BIN en binlist.net</button></div>
      <div id="bin-${binUid}" class="mt"></div>
    </div>`;
  }

  // R1 (patch spec SMS/teléfono): cadena de acción completa, no solo señales sueltas.
  findings.push(...detectSmsActionChains(text, {
    urls, analyzedUrls, anyUrlHigh, cardHits, premiumHits,
  }));

  if(findings.filter(f=>f.sev!=='ok').length===0){
    findings.push({ dim:'threat',sev:'ok', title:'Sin patrones de smishing evidentes', desc:'No se detectaron señales típicas en el texto. Sigue siendo prudente con enlaces y peticiones de datos inesperadas.'});
  }
  return { findings, urlSection, binSection };
}

document.addEventListener('click', async (e)=>{
  const btn = e.target.closest('.bin-lookup-btn');
  if(!btn) return;
  const bin = decodeURIComponent(btn.dataset.bin);
  const box = document.getElementById('bin-' + btn.dataset.uid);
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> consultando…';
  try{
    const data = await lookupBinInfo(bin);
    const bankName = data.bank && data.bank.name ? data.bank.name : 'desconocido';
    const scheme = data.scheme ? data.scheme.toUpperCase() : (data.brand || 'desconocida');
    const country = data.country && data.country.name ? data.country.name : 'desconocido';
    box.innerHTML = renderFinding({ dim:'threat',sev:'ok', title:`Emisor: ${bankName}`, desc:`Red: ${scheme}. Tipo: ${data.type||'desconocido'}. País de emisión: ${country}. Esto identifica de qué entidad es la tarjeta mencionada. No confirma si el SMS es legítimo ni si la tarjeta está comprometida.`});
  }catch(err){
    if(isPrivacyBlockError(err)) box.innerHTML = '<p class="hint">' + escapeHtml(err.message) + '.</p>'; else box.innerHTML = `<p class="hint">No se pudo consultar el BIN (${escapeHtml(err.message||'error de red')}). El servicio externo puede estar limitando peticiones (5/hora) o no reconocer este BIN — esto no afecta al análisis del SMS de más arriba, que ya ha terminado.</p>`;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Consultar BIN en binlist.net';
  }
});

document.getElementById('sms-analyze-btn').addEventListener('click', ()=>{
  const sender = document.getElementById('sms-sender').value;
  const textFull = document.getElementById('sms-text').value;
  const text = textFull.length > INPUT_LIMITS.smsChars ? textFull.slice(0, INPUT_LIMITS.smsChars) : textFull;
  const out = document.getElementById('sms-results');
  if(!text.trim()){ out.innerHTML = '<p class="hint">Pega el texto del SMS.</p>'; return; }
  const res = analyzeSmsText(sender.slice(0, 200), text);
  if(text.length < textFull.length) res.findings.push(inputTruncatedFinding('sms', textFull.length, text.length));
  const brand = extractBrandTag(res.findings);
  checkDomainBrandCorrelation(null, brand, 'sms', res.findings);
  const score = computeHeadlineScore(res.findings, 'sms');
  const premium = res.findings.some(f=>/^Número\(s\) de tarificación especial mencionados/.test(f.title));
  const spoofed = res.findings.some(f=>f.id==='sms.sender_brand_lookalike');
  const senderNonNumeric = sender && !/^\+?\d[\d\s]{6,}$/.test(sender.trim()) ? sender.trim().slice(0,40) : null;
  const chainIds = res.findings.filter(f=>f.id && f.id.startsWith('action_chain.')).map(f=>f.id.replace('action_chain.sms_',''));
  // v204-07: el historial guardaba hasta 60 caracteres del texto TAL CUAL, lo que podía incluir un
  // código OTP legible en el propio historial persistido. redactSecretsForHistory() enmascara
  // secuencias de 4 a 8 dígitos (longitud habitual de un código de un solo uso) ANTES de truncar y
  // guardar — el análisis en sí (findings, score) no se toca, solo lo que se persiste para el historial.
  saveHistory('sms', (sender?sender+': ':'') + redactSecretsForHistory(text).slice(0,60), score, {tags: Object.assign(
    {}, brand?{brand}:{}, premium?{premium:true}:{}, spoofed?{spoofed:true}:{}, senderNonNumeric?{sender:senderNonNumeric}:{},
    chainIds.length?{chains:chainIds.join(',')}:{}
  )});
  const uid = 'sm' + Math.random().toString(36).slice(2,10);
  registerReport(uid, {
    kind: 'sms', title: 'Informe de análisis de SMS',
    subject: (sender ? sender + ' · ' : '') + text.slice(0,80), score, findings: res.findings,
    extraTitle: 'Texto completo del SMS', extraText: text,
    disclaimer: 'Nunca compartas un código de verificación recibido por SMS, ni siquiera con quien dice representar a tu banco.'
  });
  out.innerHTML = `<div class="card">
    <div class="row" style="justify-content:flex-end;margin-bottom:4px;">${exportButtonHtml(uid)}</div>
    ${renderVerdict(score, null, 'sms', res.findings)}
    ${renderAnalyzedSubject('SMS analizado', (sender ? sender + ' · ' : '') + text)}
    ${renderDimensionBars(computeDimensionScores(res.findings, 'sms'))}
    <div class="result-block">${renderFindings(res.findings, 'sms')}</div>
    <p class="disclaimer"><b>Recuerda:</b> nunca compartas un código de verificación recibido por SMS, ni siquiera con quien dice representar a tu banco.</p>
  </div>${res.urlSection}${res.binSection}${eiSmsSection(uid, sender, text)}`;
  pulseSignal(score);
});
document.getElementById('sms-clear-btn').addEventListener('click', ()=>{
  document.getElementById('sms-sender').value='';
  document.getElementById('sms-text').value='';
  document.getElementById('sms-results').innerHTML='';
});

/* ---------------- Análisis de números de teléfono ---------------- */
// Prefijos internacionales asociados con frecuencia a estafas de llamada perdida ("wangiri"):
// el objetivo es que devuelvas la llamada a un número de tarificación especial.
const WANGIRI_PREFIXES = {
  '216':'Túnez','223':'Malí','224':'Guinea','225':'Costa de Marfil','233':'Ghana','252':'Somalia',
  '253':'Yibuti','255':'Tanzania','371':'Letonia','370':'Lituania','373':'Moldavia',
  '674':'Nauru','676':'Tonga','677':'Islas Salomón','681':'Wallis y Futuna','682':'Islas Cook',
  '684':'Samoa Americana','685':'Samoa'
};
// Prefijos españoles de tarificación especial / adicional
const ES_PREMIUM_PREFIXES = ['803','806','807','905'];

/* ---------------------------------------------------------------------------
   R2 (documento "PATCH SPEC SMS/TELÉFONO"): metadatos de numeración mantenidos
   y versionados, en vez de depender solo de prefijos sueltos comprobados uno a
   uno. Sigue siendo una tabla LOCAL (sin consulta externa: Vigía no llama a
   ningún operador ni regulador desde aquí, como pide el documento), pero ahora
   es una capa separada y explícita que declara su fuente/versión y que
   distingue known/unknown/invalid/unavailable — nunca se presenta un prefijo
   como prueba de identidad del remitente. Cobertura actual: España (formato
   nacional, 9 dígitos). Fuera de España se degrada limpiamente a
   'unavailable': el resto del análisis (formato, wangiri) sigue funcionando
   exactamente igual que antes. --------------------------------------------- */
const PHONE_NUMBERING_METADATA_VERSION = '2026-09';
const PHONE_NUMBERING_METADATA_SOURCE = 'Tabla de rangos de numeración de España (uso público, basada en los planes de numeración de la CNMC) mantenida a mano dentro de Vigía; no es una consulta en vivo a ningún operador ni regulador.';
const ES_NUMBERING_RANGES = [
  {type:'toll_free',        label:'Gratuito para quien llama (900)',      test:n => n.startsWith('900')},
  {type:'shared_cost',      label:'Coste compartido (901/902/903)',       test:n => /^90[123]/.test(n)},
  {type:'premium',          label:'Tarificación especial',                test:n => ES_PREMIUM_PREFIXES.some(p=>n.startsWith(p))},
  {type:'short_code',       label:'Código corto SMS',                     test:n => n.length<=6 && /^[5-9]\d{4,5}$/.test(n)},
  {type:'mobile',           label:'Móvil',                                test:n => /^[67]\d{8}$/.test(n)},
  {type:'fixed_geographic', label:'Fijo / geográfico',                    test:n => /^[89]\d{8}$/.test(n)},
];
function classifyPhoneNumberingMetadata(phone){
  const base = { version: PHONE_NUMBERING_METADATA_VERSION, source: PHONE_NUMBERING_METADATA_SOURCE };
  if(phone.country !== 'ES'){
    return Object.assign({}, base, { status:'unavailable', type:null,
      label: phone.isE164 ? 'Fuera de España: sin tabla de metadatos de numeración mantenida en Vigía todavía' : 'No se pudo determinar el país: sin metadatos de numeración disponibles' });
  }
  const n = phone.nationalNumber;
  if(!n || !/^\d{4,9}$/.test(n)){
    return Object.assign({}, base, { status:'invalid', type:null, label:'No tiene la forma de un número español válido' });
  }
  for(const range of ES_NUMBERING_RANGES){
    if(range.test(n)) return Object.assign({}, base, { status:'known', type:range.type, label:range.label });
  }
  if(n.length===9) return Object.assign({}, base, { status:'unknown', type:null, label:'Formato nacional de 9 dígitos sin rango reconocido en la tabla actual' });
  return Object.assign({}, base, { status:'invalid', type:null, label:'No coincide con ningún formato español reconocido (ni número largo ni código corto)' });
}
function buildNumberingMetadataFinding(m){
  const common = { dim:'threat', id:'phone.numbering_metadata', evidence:m };
  if(m.status==='known'){
    return Object.assign({}, common, { dim:'threat', sev:'ok',
      title:`Metadatos de numeración: ${m.label}`,
      basic:`Según una tabla de rangos de numeración mantenida en Vigía (versión ${m.version}), este número encaja con: ${m.label.toLowerCase()}.`,
      eli5:'Es como mirar en una guía oficial de rangos de teléfono para saber qué tipo de línea es (móvil, fija, gratuita, de tarificación especial…), sin que eso diga nada sobre quién la usa realmente.',
      desc:`Clasificación por formato según ${m.source} (versión ${m.version}). Esto identifica el TIPO de número (${m.label.toLowerCase()}), nunca a su titular: el identificador de llamada/SMS puede falsificarse ("spoofing"), así que esta clasificación no es, en ningún caso, una prueba de identidad del remitente.` });
  }
  if(m.status==='unknown'){
    return Object.assign({}, common, { dim:'threat', sev:'low',
      title:'Metadatos de numeración: rango no reconocido',
      basic:'El número tiene la forma de un número español válido, pero no coincide con ningún rango concreto de la tabla mantenida en Vigía.',
      eli5:'Es como buscar una calle en una guía y no encontrarla: puede que exista perfectamente, simplemente esta guía en concreto no la tiene recogida.',
      desc:`Formato nacional reconocible (9 dígitos), pero ningún rango de ${m.source} (versión ${m.version}) lo cubre. Esto no implica nada, ni positivo ni negativo, por sí solo.` });
  }
  if(m.status==='invalid'){
    return Object.assign({}, common, { dim:'threat', sev:'low',
      title:'Metadatos de numeración: formato no válido para España',
      basic:'El número no tiene la forma de un número español válido (ni móvil, ni fijo, ni servicio especial).',
      eli5:'Es como una matrícula con un formato que no existe en ningún país: algo no encaja ya en la forma básica del número.',
      desc:`No coincide con ningún patrón de numeración español conocido según ${m.source} (versión ${m.version}).` });
  }
  // unavailable
  return Object.assign({}, common, { dim:'threat', sev:'low',
    title:'Metadatos de numeración: no disponibles para este número',
    basic:`${m.label}. El análisis básico de formato sigue aplicándose igual, pero no hay tabla de rangos mantenida para clasificar el tipo de línea.`,
    eli5:'Es como tener una guía de teléfonos que solo cubre un país: fuera de ese país no puede decirte si es un móvil o una línea gratuita, aunque el número en sí sea perfectamente válido.',
    desc:`${m.label} (fuente consultada: ${m.source}, versión ${m.version}). Esto no es una señal de riesgo: Vigía simplemente no clasifica todavía la numeración fuera de España.` });
}

/* ---------------------------------------------------------------------------
   Normalizador telefónico (punto 7 del experto).
   Bug real señalado y confirmado: la rama de números en formato internacional
   +34... calculaba la condición de prefijo premium pero nunca llegó a llamar a
   findings.push — quedó como un comentario sin implementar. Resultado: un
   número premium español escrito como "+34807517001" no generaba NINGÚN
   hallazgo, mientras que el mismo número escrito como "807517001" sí.
   En vez de parchear esa rama suelta, un único pipeline explícito:
     raw → E.164 → país → número nacional → (rangos premium → short codes → wangiri)
   así el mismo número analiza igual sea cual sea el formato de entrada. ------- */
function normalizePhoneNumber(raw){
  const cleaned = raw.trim().replace(/[\s().-]/g,'');
  const isE164 = cleaned.startsWith('+');
  const digitsOnly = cleaned.replace(/^\+/,'');
  let country = null, nationalNumber = digitsOnly;
  if(isE164){
    if(digitsOnly.startsWith('34') && digitsOnly.length===11){
      // +34 seguido de los 9 dígitos del número nacional español.
      country = 'ES';
      nationalNumber = digitsOnly.slice(2);
    }
    // Otros países: sin reglas de rango propias todavía (solo wangiri, que se
    // comprueba directamente sobre el prefijo internacional más abajo).
  } else {
    // Sin "+": todas las reglas de rango actuales (premium, short codes) son
    // españolas, así que se asume número nacional español.
    country = 'ES';
    nationalNumber = digitsOnly;
  }
  return { cleaned, isE164, digitsOnly, country, nationalNumber };
}

function analyzePhoneNumber(raw){
  const findings = [];
  const cleaned = raw.trim().replace(/[\s().-]/g,'');

  if(!/^\+?\d{4,15}$/.test(cleaned)){
    findings.push({ dim:'threat',sev:'med', title:'Formato no reconocible como número de teléfono', basic:'El texto introducido no tiene la forma de un número de teléfono válido.', eli5:'Es como intentar marcar un número con letras mezcladas: antes de analizar nada, hace falta que tenga la forma correcta de un número real.', desc:'Revisa que solo contenga dígitos, espacios, guiones o un "+" inicial con el prefijo del país.'});
    return findings;
  }

  const phone = normalizePhoneNumber(raw);
  const { digitsOnly, isE164, country, nationalNumber } = phone;

  // R2 (patch spec SMS/teléfono): metadatos de numeración mantenidos, en vez de un prefijo
  // suelto. Se añade siempre, con su fuente/versión declaradas y sin presentarlo como prueba
  // de identidad (ver classifyPhoneNumberingMetadata/buildNumberingMetadataFinding arriba).
  findings.push(buildNumberingMetadataFinding(classifyPhoneNumberingMetadata(phone)));

  if(/^(\d)\1+$/.test(digitsOnly)){
    findings.push({ dim:'threat',sev:'med', title:'Número con dígitos repetidos', basic:'El número está formado por el mismo dígito repetido, como 000000000.', eli5:'Es como una matrícula con todo el mismo número: casi nunca es un coche real, suele ser de pruebas o inventado a propósito para ocultar el número real de quien llama.', desc:'Un patrón como 000000000 o 111111111 suele indicar un número de prueba, inválido o deliberadamente falsificado ("spoofing") para mostrar un identificador falso.'});
  }

  // Wangiri: por definición es un prefijo internacional, así que solo tiene sentido
  // comprobarlo cuando el número viene en formato "+...".
  if(isE164){
    for(const len of [3,2,1]){
      const p = digitsOnly.slice(0,len);
      if(WANGIRI_PREFIXES[p]){
        findings.push({ dim:'threat',sev:'high', title:`Prefijo internacional de riesgo (+${p}, ${WANGIRI_PREFIXES[p]})`, basic:'El número empieza con un prefijo internacional muy asociado a la estafa de "llamada perdida".', eli5:'Es el truco de "te llamo, cuelgo enseguida, y espero a que me devuelvas la llamada por curiosidad" — en cuanto devuelves la llamada, te cobran una tarifa internacional muy cara sin que te des cuenta.', desc:'Este prefijo aparece con frecuencia en estafas de "llamada perdida" (wangiri): te llaman, cuelgan tras un tono, y si devuelves la llamada te cobran tarificación especial internacional. No devuelvas llamadas perdidas de números que no reconozcas.'});
        break;
      }
    }
  }

  // Rangos premium y códigos cortos españoles: se comprueban SIEMPRE sobre el número
  // NACIONAL ya normalizado, sea cual sea el formato de entrada — este "if(country==='ES')"
  // es exactamente lo que faltaba para +34, y ahora cubre ambos formatos por igual.
  if(country === 'ES'){
    if(ES_PREMIUM_PREFIXES.some(p=>nationalNumber.startsWith(p))){
      findings.push({ dim:'threat',sev:'high', title:'Prefijo español de tarificación especial', basic:'Empieza por un prefijo español con tarifa elevada por llamada o por minuto.', eli5:'Es como una cabina de teléfono que cobra mucho más de lo normal por minuto — legal si el servicio lo declara claramente, pero también un cebo típico para hacer que llames sin fijarte en lo que va a costarte.', desc:`Los números que empiezan por ${ES_PREMIUM_PREFIXES.join(', ')} tienen un coste por minuto o por llamada elevado en España. Legítimos en servicios de pago declarados, pero un señuelo habitual para hacer llamar a la víctima.`});
    }
    if(/^[5-9]\d{4,5}$/.test(nationalNumber) && nationalNumber.length<=6){
      findings.push({ dim:'threat',sev:'med', title:'Número corto (posible código SMS Premium)', basic:'Es un número corto de 5-6 dígitos, un formato que usan tanto servicios legítimos como suscripciones no deseadas.', eli5:'Es como un apartado de correos con un número muy corto: algunos son de tu banco enviando avisos, otros son de servicios de suscripción que cobran cada mes sin que te des cuenta.', desc:'Los códigos cortos de 5-6 dígitos se usan tanto para servicios legítimos (avisos de bancos, 2FA) como para suscripciones SMS Premium no deseadas. Verifica con tu operador si el código es oficial de la marca que dice representar.'});
    }
  }

  // Antes de R2 este bloque comprobaba findings.length===0: ahora la clasificación de
  // metadatos de numeración se añade SIEMPRE (arriba), así que ese conteo dejaría de disparar
  // nunca este aviso. Se pasa a contar solo los hallazgos que no son meramente informativos.
  if(findings.filter(f=>f.sev!=='ok').length===0){
    findings.push({ dim:'threat',sev:'ok', title:'Sin patrones de riesgo evidentes en el formato', desc:'El número no coincide con prefijos de tarificación especial ni con patrones típicos de "wangiri". Esto no confirma quién es el titular real: la suplantación del identificador de llamada (spoofing) no se puede detectar solo por el formato.'});
  }
  return findings;
}

document.getElementById('phone-analyze-btn').addEventListener('click', ()=>{
  const raw = document.getElementById('phone-input').value;
  const out = document.getElementById('sms-results');
  if(!raw.trim()){ out.innerHTML = '<p class="hint">Escribe un número de teléfono.</p>'; return; }
  const findings = analyzePhoneNumber(raw);
  const score = computeHeadlineScore(findings, 'telefono');
  const premium = findings.some(f=>/^Prefijo español de tarificación especial/.test(f.title));
  const wangiri = findings.some(f=>/^Prefijo internacional de riesgo/.test(f.title));
  saveHistory('sms', 'tel: '+raw.trim(), score, {tags: Object.assign({}, premium?{premium:true}:{}, wangiri?{wangiri:true}:{})});
  const googleQ = 'https://www.google.com/search?q=' + encodeURIComponent(raw.trim());
  const uid = 'ph' + Math.random().toString(36).slice(2,10);
  registerReport(uid, {
    kind: 'telefono', title: 'Informe de análisis de número de teléfono',
    subject: raw.trim(), score, findings,
    disclaimer: 'El identificador de llamada/SMS puede falsificarse ("spoofing"); ningún análisis de formato puede confirmar con certeza quién marcó realmente.'
  });
  out.innerHTML = `<div class="card">
    <div class="row" style="justify-content:flex-end;margin-bottom:4px;">${exportButtonHtml(uid)}</div>
    ${renderVerdict(score, null, 'telefono', findings)}
    ${renderAnalyzedSubject('Número analizado', raw.trim())}
    ${renderDimensionBars(computeDimensionScores(findings, 'telefono'))}
    <div class="result-block">${renderFindings(findings, 'telefono')}</div>
    <div class="result-block">
      <h3>¿Quieres comprobarlo más?</h3>
      <p class="hint">Puedes buscar este número en Internet para saber si otras personas han informado de llamadas o mensajes sospechosos.</p>
      <div class="manual-links">
        ${privNavLink('google', googleQ, 'Buscar este número ↗')}
        <a href="https://www.listaspam.com/" target="_blank" rel="noopener noreferrer" data-vg-nav="info">Ver reportes en ListaSpam.com ↗</a>
      </div>
      <p class="hint" style="margin-top:8px;font-size:calc(12px * var(--fs-scale));">ListaSpam recoge opiniones y reportes de otros usuarios sobre este número: es orientativo, no una fuente oficial ni una prueba definitiva.</p>
    </div>
    ${eiPhoneManualBlock(raw)}
    <p class="disclaimer">El número que aparece en pantalla puede no ser el número real desde el que se hizo la llamada o se envió el mensaje. Ni Vigía ni ningún análisis de formato puede confirmar con certeza quién te contactó.</p>
    <p class="disclaimer only-avanzado">Nota técnica: esta suplantación del identificador de llamada se conoce como "spoofing" y no puede detectarse solo a partir del formato del número.</p>
  </div>`;
  pulseSignal(score);
});
document.getElementById('phone-clear-btn').addEventListener('click', ()=>{
  document.getElementById('phone-input').value='';
  document.getElementById('sms-results').innerHTML='';
});
