(self.__vigiaParts = self.__vigiaParts || []).push('analyzers/email@v239');
/* =========================================================================
   MÓDULO 2 — Análisis de correo electrónico
   ========================================================================= */

// Alternar entre modo .eml/texto, captura y solo-remitente
document.querySelectorAll('#panel-email .tabbtn-inline button').forEach(btn=>{
  btn.addEventListener('click', ()=>{
    document.querySelectorAll('#panel-email .tabbtn-inline button').forEach(b=>b.classList.remove('active'));
    btn.classList.add('active');
    setAriaTab(btn);
    const mode = btn.dataset.mode;
    document.getElementById('email-eml-block').style.display = mode==='eml' ? '' : 'none';
    document.getElementById('email-shot-block').style.display = mode==='shot' ? '' : 'none';
    document.getElementById('email-sender-block').style.display = mode==='sender' ? '' : 'none';
    document.getElementById('email-results').innerHTML = '';
  });
});

function extractHeader(source, name){
  const re = new RegExp('^'+name+':\\s*(.*)$', 'im');
  const m = source.match(re);
  return m ? m[1].trim() : '';
}
function extractEmailAddr(headerVal){
  // v206 fase 5 (bug real): antes se devolvía la PRIMERA dirección que apareciera en la cabecera, también dentro del nombre mostrado.
  // «"support@paypal.com" <evil@example.com>» daba como remitente real support@paypal.com (dominio oficial) y ocultaba el engaño.
  // Ahora se prefiere la dirección entre <…> (la última si hay varias) y, sin ella, la primera FUERA de comillas y de palabras codificadas.
  const h = String(headerVal || ''); const ang = [...h.matchAll(/<\s*([^<>\s,;]+@[^<>\s,;]+)\s*>/g)];
  if(ang.length) return ang[0][1].replace(/[>,;]+$/, '');
  const stripped = h.replace(/"(?:[^"\\]|\\.)*"/g, ' ').replace(/=\?[^?\s]+\?[bBqQ]\?[^?\s]*\?=/g, ' ').replace(/\([^)]*\)/g, ' ');
  const m = stripped.match(/[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,255}\.[a-zA-Z]{2,24}/);
  return m ? m[0] : '';
}
function extractUrls(text){
  const re = /\bhttps?:\/\/[^\s"'<>()]+/gi;
  return [...new Set((text.match(re)||[]))];
}

/* ---------------- Utilidades de cabeceras (con "unfolding" de líneas continuadas) ---------------- */
// A diferencia de extractHeader() (una sola línea), esto reconstruye cabeceras plegadas en varias
// líneas —imprescindible para Received, DKIM-Signature y Authentication-Results, que casi siempre
// ocupan varias líneas en un correo real.
function parseAllHeaders(source){
  // v197: tolera BOM, líneas en blanco iniciales y la línea "From " de mbox antes de las cabeceras (exportaciones reales).
  source = String(source).replace(/^\uFEFF/, '').replace(/^(?:[ \t]*\r?\n)+/, '').replace(/^From [^\r\n]*\r?\n/, '');
  const headerBlockEnd = source.search(/\r?\n\r?\n/);
  const headerBlock = headerBlockEnd === -1 ? source : source.slice(0, headerBlockEnd);
  const bodyText = headerBlockEnd === -1 ? '' : source.slice(headerBlockEnd).replace(/^\r?\n\r?\n/, '');
  const lines = headerBlock.split(/\r?\n/);
  const headers = [];
  for(const line of lines){
    if(/^[ \t]/.test(line) && headers.length){
      headers[headers.length-1].value += ' ' + line.trim();
    } else {
      const m = line.match(/^([^:\s]+):\s?(.*)$/);
      if(m) headers.push({ name: m[1], value: m[2] });
    }
  }
  return { headers, bodyText };
}
function getHeaders(headers, name){
  const lname = name.toLowerCase();
  return headers.filter(h=>h.name.toLowerCase()===lname).map(h=>h.value);
}
function getHeaderValue(headers, name){
  const all = getHeaders(headers, name);
  return all.length ? all[0] : '';
}

/* ---------------- Cliente de correo declarado (X-Mailer / User-Agent) ---------------- */
const MAIL_CLIENT_SIGNATURES = [
  {frag:'outlook', name:'Microsoft Outlook'}, {frag:'microsoft office outlook', name:'Microsoft Outlook'},
  {frag:'thunderbird', name:'Mozilla Thunderbird'}, {frag:'apple mail', name:'Apple Mail'},
  {frag:'iphone mail', name:'iOS Mail'}, {frag:'gmail', name:'Gmail (web)'},
  {frag:'yahoo mail', name:'Yahoo Mail'}, {frag:'phpmailer', name:'PHPMailer (envío automatizado)'},
  {frag:'sendgrid', name:'SendGrid (plataforma de envío masivo)'}, {frag:'mailchimp', name:'Mailchimp (marketing)'},
  {frag:'mailgun', name:'Mailgun (plataforma de envío)'}, {frag:'amazon ses', name:'Amazon SES (envío masivo)'},
  {frag:'zoho mail', name:'Zoho Mail'}, {frag:'protonmail', name:'ProtonMail'},
  {frag:'evolution', name:'Evolution (Linux)'}, {frag:'kmail', name:'KMail (Linux)'},
];
function classifyMailClient(headers){
  const xMailer = getHeaderValue(headers, 'X-Mailer') || getHeaderValue(headers, 'X-Originating-Client');
  const userAgent = getHeaderValue(headers, 'User-Agent');
  const combined = (xMailer + ' ' + userAgent).toLowerCase().trim();
  if(!combined) return null;
  const hit = MAIL_CLIENT_SIGNATURES.find(s=>combined.includes(s.frag));
  return { raw: xMailer || userAgent, label: hit ? hit.name : null };
}

/* ---------------- Cadena de saltos "Received" y línea de tiempo ---------------- */
function parseReceivedChain(headers){
  const received = getHeaders(headers, 'Received');
  const hops = received.map((raw, idx) => {
    const ipMatch = raw.match(/\[((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,})\]/) || raw.match(/\b((?:\d{1,3}\.){3}\d{1,3})\b/);
    const fromMatch = raw.match(/from\s+(\S+)/i);
    const byMatch = raw.match(/by\s+(\S+)/i);
    const dateMatch = raw.match(/;\s*([^;]+)$/);
    let date = null;
    if(dateMatch){ const d = new Date(dateMatch[1].trim()); if(!isNaN(d.getTime())) date = d; }
    return { index: idx, raw, ip: ipMatch ? ipMatch[1] : null, from: fromMatch?fromMatch[1]:null, by: byMatch?byMatch[1]:null, date };
  });
  // El primero en las cabeceras es el salto más reciente (más próximo al destinatario); se invierte
  // para mostrar el orden cronológico real, del origen al destino.
  return hops.slice().reverse();
}
// Rango privado/reservado de una IP, reutilizando PRIVATE_IP_RANGES/classifyIpv6Address ya
// definidos para el submódulo de análisis de IP — evita mantener catálogos de rangos duplicados.
function matchPrivateIpRangeName(ip){
  if(!ip) return null;
  if(isValidIPv4(ip)){
    const hit = PRIVATE_IP_RANGES.find(r=>inCidr(ip, r.cidr));
    return hit ? hit.name : null;
  }
  const cls = classifyIpv6Address(ip);
  if(!cls || cls.scope==='global-unicast') return null;
  return cls.label + ' [IPv6]';
}

/* Auditoría del experto (Correo, punto E): convertir la línea de tiempo de "Received" de mera
   visualización a un motor de detección real. Cada comprobación es heurística e independiente;
   se documenta su lógica exacta en cada finding para que quede claro qué detecta y qué NO puede
   confirmar sin más contexto — p. ej. no hay geolocalización automática de cada salto (es opt-in,
   con su propio botón "geolocalizar"), así que no se inventan "saltos geográficos imposibles" que
   Vigía no puede verificar sin una llamada externa que el usuario no ha autorizado todavía. */
function analyzeReceivedChainAnomalies(hops){
  const findings = [];
  if(hops.length < 2) return findings;

  const now = new Date();
  const CLOCK_SKEW_TOLERANCE_S = 120;
  const ANOMALOUS_DELAY_H = 24;
  const SEVERE_DELAY_H = 24*7;

  for(let i=0;i<hops.length;i++){
    const hop = hops[i];
    const prev = i>0 ? hops[i-1] : null;
    const next = i<hops.length-1 ? hops[i+1] : null;

    // 1) Timestamps invertidos: este salto (más cerca del destino) declara una fecha ANTERIOR a la
    // del salto previo, más allá de un margen de desfase de reloj razonable entre servidores.
    if(prev && hop.date && prev.date){
      const deltaS = (hop.date - prev.date)/1000;
      if(deltaS < -CLOCK_SKEW_TOLERANCE_S){
        findings.push({sev:'high', dim:'authenticity', id:'email.received_timestamps_reversed', confidence:0.75, evidence:{hopIndex:i, deltaSeconds:Math.round(deltaS)}, title:`Salto ${i+1}: la fecha va hacia atrás respecto al salto anterior`, basic:`El salto ${i+1} declara una fecha anterior a la del salto ${i}, que se supone vino antes en la ruta — el orden no encaja.`, eli5:'Es como dos sellos de aduana en un paquete donde el segundo sello tiene una fecha anterior al primero: el orden de los sellos no puede ser el real.', desc:`El salto ${i+1} (${escapeHtml(hop.by||'servidor no identificado')}) tiene fecha ${hop.date.toISOString()}, anterior a la del salto ${i} (${prev.date.toISOString()}) por ${Math.abs(Math.round(deltaS))} segundos. Más allá de un pequeño desfase de reloj entre servidores, esto no debería ocurrir en una cadena de entrega real.`});
      }
    }

    // 2) Saltos imposibles: una fecha en el futuro respecto al momento del análisis (un servidor no
    // puede haber procesado un correo "mañana"), señal de reloj mal configurado o cabecera manipulada.
    if(hop.date && (hop.date - now) > 24*3600*1000){
      findings.push({sev:'med', dim:'authenticity', id:'email.received_future_timestamp', confidence:0.7, evidence:{hopIndex:i}, title:`Salto ${i+1}: fecha en el futuro`, basic:`El salto ${i+1} declara una fecha posterior al momento actual — algo que no debería ser posible.`, eli5:'Es como un sello de correos fechado para mañana: todavía no puede ser real.', desc:`El salto ${i+1} (${escapeHtml(hop.by||'servidor no identificado')}) declara la fecha ${hop.date.toISOString()}, posterior al momento de este análisis. Puede deberse a un reloj de servidor mal configurado, o a una cabecera manipulada.`});
    }

    // 3) IP privada en posición extraña: normal en el salto de origen (una máquina de una red
    // interna); inusual en cualquier otro punto de la ruta, y especialmente si queda "encajonada"
    // entre dos saltos con IP pública (la ruta sale a internet, entra en una red privada un salto, y
    // vuelve a salir después).
    const rangeName = matchPrivateIpRangeName(hop.ip);
    if(rangeName && i>0){
      const sandwiched = !!(prev && next && !matchPrivateIpRangeName(prev.ip) && !matchPrivateIpRangeName(next.ip));
      findings.push({sev: sandwiched?'high':'low', dim:'authenticity', id:'email.received_private_ip_position', confidence:0.6, evidence:{hopIndex:i, ip:hop.ip, range:rangeName, sandwiched}, title:`Salto ${i+1}: IP ${rangeName} en una posición inhabitual`, basic: sandwiched ? `El salto ${i+1} usa una IP ${rangeName} justo entre dos saltos con IP pública.` : `El salto ${i+1} usa una IP ${rangeName}. Es habitual en el último tramo (entrega interna), pero conviene tenerlo en cuenta si no es el último salto.`, eli5: sandwiched ? 'Es como si un paquete saliera de una empresa, pasara un instante por una casa particular, y volviera a la red general de reparto — una ruta así de rara no suele darse en una entrega normal.' : 'Las direcciones privadas son como los números de piso dentro de un edificio: solo tienen sentido puertas adentro, no en pleno reparto entre ciudades.', desc:`El salto ${i+1} (${escapeHtml(hop.by||hop.from||'servidor no identificado')}) usa la IP ${escapeHtml(hop.ip)}, del rango ${rangeName}.${sandwiched?' Los saltos inmediatamente anterior y posterior usan IP pública, así que esta IP privada queda encajonada entre dos tramos públicos — una topología atípica.':''}`});
    }

    // 4) Vuelta a IP pública tras pasar por una red privada: una vez el mensaje "entra" en una red
    // privada, lo esperable es que se entregue ahí, no que reaparezca en una IP pública después.
    if(hop.ip && !matchPrivateIpRangeName(hop.ip) && prev && matchPrivateIpRangeName(prev.ip)){
      const hadEarlierPublic = hops.slice(0, i-1).some(h=>h.ip && !matchPrivateIpRangeName(h.ip));
      if(hadEarlierPublic){
        findings.push({sev:'med', dim:'authenticity', id:'email.received_private_then_public_again', confidence:0.55, evidence:{hopIndex:i}, title:`Salto ${i+1}: vuelve a una IP pública tras pasar por una red privada`, basic:'La ruta pasa de una red privada de vuelta a una IP pública. Una vez "dentro" de una red interna, lo normal es que el mensaje se entregue ahí, no que reaparezca en internet.', eli5:'Es como si un paquete entrase en un edificio privado y, en vez de quedarse ahí, volviera a salir a la calle para seguir su reparto — no es la ruta que cabría esperar.', desc:`El salto ${i} usaba una IP privada y el salto ${i+1} (${escapeHtml(hop.by||hop.from||'servidor no identificado')}) vuelve a usar una IP pública (${escapeHtml(hop.ip)}). Puede deberse a una infraestructura de reenvío inusual, o a cabeceras insertadas/manipuladas.`});
      }
    }

    // 5) Hostnames incoherentes: el servidor que "recibió" en el salto anterior (by) debería ser la
    // misma máquina que "envía" en este salto (from). Un cambio de dominio raíz es informativo (los
    // reenvíos entre organizaciones distintas existen: listas de correo, pasarelas...), no una
    // prueba por sí sola.
    if(prev && prev.by && hop.from){
      const byHost = prev.by.replace(/[()[\]]/g,'').toLowerCase();
      const fromHost = hop.from.replace(/[()[\]]/g,'').toLowerCase();
      const hostnameShape = /^[a-z0-9.-]+\.[a-z]{2,}$/;
      if(hostnameShape.test(byHost) && hostnameShape.test(fromHost) && naiveRootDomain(byHost)!==naiveRootDomain(fromHost)){
        findings.push({sev:'low', dim:'authenticity', id:'email.received_hostname_discontinuity', confidence:0.4, evidence:{hopIndex:i, by:byHost, from:fromHost}, title:`Salto ${i+1}: el servidor que entregó y el que envía no parecen la misma organización`, basic:`El salto ${i} lo recibió "${byHost}" y el salto ${i+1} dice enviarlo "${fromHost}" — direcciones de organización distintas. Ocurre en reenvíos legítimos entre proveedores, pero conviene saberlo.`, eli5:'Es como si un paquete lo recibiera una empresa de mensajería y, en el siguiente sello, apareciera enviado por una empresa de mensajería totalmente distinta sin explicación — puede ser normal (un cambio de transportista a mitad de ruta), pero merece un vistazo.', desc:`"by" del salto ${i}: ${escapeHtml(byHost)}. "from" del salto ${i+1}: ${escapeHtml(fromHost)}. Dominios raíz distintos (comparación simplificada, últimas dos etiquetas). Informativo: los reenvíos legítimos entre organizaciones producen exactamente este patrón, así que no es prueba de manipulación por sí sola.`});
      }
    }

    // 6) Retrasos anómalos: más de 24h entre dos saltos consecutivos es inusualmente lento para un
    // relevo de correo (normalmente son segundos o minutos).
    if(prev && hop.date && prev.date){
      const deltaH = (hop.date - prev.date)/3600000;
      if(deltaH >= ANOMALOUS_DELAY_H){
        findings.push({sev: deltaH>=SEVERE_DELAY_H?'med':'low', dim:'authenticity', id:'email.received_anomalous_delay', confidence:0.5, evidence:{hopIndex:i, hours:Math.round(deltaH)}, title:`Salto ${i+1}: retraso de ${Math.round(deltaH)} horas respecto al salto anterior`, basic:'Entre estos dos saltos pasó muchísimo más tiempo del habitual (normalmente segundos o minutos). No prueba nada por sí solo, pero es inusual.', eli5:'Es como si un paquete tardara días en pasar de una oficina de clasificación a la siguiente, cuando lo normal son minutos — puede deberse a una cola de entrega o un reintento, pero llama la atención.', desc:`Han pasado ${Math.round(deltaH)} horas entre el salto ${i} y el salto ${i+1}. Puede deberse a colas de entrega, reintentos tras un fallo temporal, o (con menos frecuencia) a una cabecera insertada con una fecha antigua. No es, por sí solo, una prueba de manipulación.`});
      }
    }
  }

  // 7) Primer salto sospechoso: declara un hostname de un proveedor de correo muy conocido, pero la
  // IP que lo acompaña es privada/reservada — un servidor real de ese proveedor jamás se presentaría así.
  const first = hops[0];
  if(first){
    const brandMention = first.from ? classifyBrandMention(first.from) : null;
    const firstRange = matchPrivateIpRangeName(first.ip);
    if(brandMention && firstRange){
      findings.push({sev:'high', dim:'authenticity', id:'email.received_first_hop_brand_private_ip', confidence:0.6, evidence:{hopIndex:0, from:first.from, ip:first.ip, brand:brandMention.brand}, title:`El primer salto dice ser "${brandMention.brand}" pero usa una IP privada`, basic:`El origen declarado menciona "${brandMention.brand}", pero la IP que lo acompaña (${first.ip}) es una dirección privada — un servidor real de ese proveedor jamás se presentaría con una IP así.`, eli5:'Es como un remitente que dice ser una gran empresa de paquetería pero cuyo matasellos es de una oficina de correos casera — algo no encaja.', desc:`El primer salto declara "from ${escapeHtml(first.from)}" (mención de "${brandMention.brand}"), acompañado de la IP ${escapeHtml(first.ip)}, de un rango ${firstRange}. Los servidores reales de grandes proveedores de correo siempre usan IP pública. Es una discrepancia típica de cabeceras "Received" falsificadas para simular un origen de confianza.`});
    } else if(!first.from){
      findings.push({sev:'low', dim:'authenticity', id:'email.received_first_hop_no_origin', confidence:0.4, evidence:{hopIndex:0}, title:'El primer salto no declara un origen ("from") reconocible', desc:'La cabecera "Received" más antigua no incluye un campo "from" identificable. Puede deberse a un formato inusual del servidor, o a que se haya recortado/anonimizado deliberadamente el origen real.'});
    }
  }

  return findings;
}

function renderReceivedTimeline(hops, anomalies){
  if(!hops.length){
    return '<p class="hint">No se encontraron cabeceras "Received" en el texto. Probablemente solo se pegó el cuerpo del mensaje, sin encabezados técnicos completos.</p>';
  }
  const badgesByHop = {};
  (anomalies||[]).forEach(f=>{
    const idx = f.evidence && typeof f.evidence.hopIndex==='number' ? f.evidence.hopIndex : null;
    if(idx==null) return;
    (badgesByHop[idx] = badgesByHop[idx]||[]).push(f);
  });
  const sevRank = {ok:0, low:1, med:2, high:3};
  const sevVar = {high:'var(--danger)', med:'var(--warn)', low:'var(--signal-dim)', ok:'var(--safe)'};
  let prevDate = null;
  const rows = hops.map((hop, i)=>{
    let delta = '';
    if(hop.date && prevDate){
      const diffSec = Math.round((hop.date - prevDate)/1000);
      if(diffSec>=0) delta = ` <span style="color:var(--text-dim);">(+${diffSec}s)</span>`;
    }
    if(hop.date) prevDate = hop.date;
    const geoBtn = hop.ip ? ` · IP: <span class="vg-mono">${escapeHtml(hop.ip)}</span> <button class="btn ghost hop-geo-btn" style="padding:2px 8px;font-size:calc(11px * var(--fs-scale));" data-ip="${encodeURIComponent(hop.ip)}" data-target="hopgeo-${i}">geolocalizar</button><span id="hopgeo-${i}"></span>` : '';
    const hopAnoms = badgesByHop[i]||[];
    let anomalyBadge = '';
    if(hopAnoms.length){
      const worst = hopAnoms.reduce((w,f)=> (sevRank[f.sev]>sevRank[w]?f.sev:w), 'ok');
      anomalyBadge = ` <span style="color:${sevVar[worst]};font-weight:600;" title="${escapeHtml(hopAnoms.map(f=>f.title).join(' · '))}">⚠ ${hopAnoms.length} anomalía${hopAnoms.length>1?'s':''}</span>`;
    }
    return `<div class="timeline-hop">
      <div class="th-index">${i+1}</div>
      <div class="th-body">
        <div class="th-title">${hop.from?escapeHtml(hop.from):'origen no identificado'} → ${hop.by?escapeHtml(hop.by):'servidor no identificado'}${anomalyBadge}</div>
        <div class="th-meta">${hop.date?escapeHtml(hop.date.toISOString().replace('T',' ').slice(0,19))+' UTC':'sin fecha legible'}${delta}${geoBtn}</div>
      </div>
    </div>`;
  }).join('');
  return `<div class="timeline">${rows}</div>`;
}

/* ---------------- Categorías de manipulación emocional / ingeniería social ---------------- */
const EMOTION_CATEGORIES = {
  miedo: ['bloqueada','suspendida','sera dado de baja','se dara de baja','denuncia','embargo','multa firme','accion legal','se procedera legalmente','cuenta comprometida','actividad sospechosa','acceso no autorizado'],
  autoridad: ['policia nacional','guardia civil','agencia tributaria','hacienda','juzgado','departamento legal','equipo de seguridad','soporte tecnico oficial'],
  codicia: ['premio','ganador','has ganado','sorteo','reembolso disponible','recompensa','bono exclusivo','oferta exclusiva'],
  escasez: ['ultima oportunidad','plazas limitadas','solo hoy','oferta por tiempo limitado','antes de las 24 horas','caduca hoy','caducara hoy'],
  curiosidad: ['alguien ha visto tu perfil','tienes un mensaje pendiente','foto pendiente de revision','documento compartido contigo'],
};
function detectEmotionCategories(lowerSource){
  const hits = {};
  for(const [cat, phrases] of Object.entries(EMOTION_CATEGORIES)){
    const found = phrases.filter(p=>lowerSource.includes(p));
    if(found.length) hits[cat] = found;
  }
  return hits;
}

/* ---------------- Authentication-Results (resultado ya calculado por el servidor receptor) ---------------- */
/* =========================================================================
   v197 — Autenticación del correo en TRES CAPAS de evidencia (documento, secciones 1-4).
     1) CABECERA ENCONTRADA         : existe una cabecera (Authentication-Results, Received-SPF, DKIM-Signature, ARC...).
     2) RESULTADO DECLARADO         : esa cabecera afirma que un servidor receptor obtuvo un resultado. Vigía NO puede
                                      comprobarlo (cualquier remitente puede escribir una cabecera Authentication-Results).
     3) VERIFICACIÓN DE VIGÍA       : solo existe cuando Vigía ejecuta de verdad la comprobación (hoy: la firma DKIM
                                      relaxed/relaxed + rsa-sha256, bajo petición, con clave pública del DNS y WebCrypto).
   Estados de la capa 3: vigia_verified | verification_failed | verification_unavailable | not_present.
   SPF y DMARC NUNCA los verifica Vigía (SPF necesita la IP con la que el servidor emisor conectó, que un correo pegado no
   prueba; DMARC exige además la evaluación de política de un receptor). Una firma DKIM válida NO demuestra que el remitente
   visible sea legítimo: se representan por separado DKIM válido, d=, From visible, alineación y conclusión de identidad.
   ========================================================================= */
function domainOfProp(v){
  if(!v) return null;
  const s = String(v).replace(/^<|>$/g, '').trim();
  const d = s.split('@').pop().toLowerCase().replace(/[.,;]+$/, '');
  return d || null;
}
function tokenizeRespectingQuotes(s){
  const out = []; let cur = '', q = false;
  for(let i=0;i<s.length;i++){
    const c = s[i];
    if(q){ cur += c; if(c === '\\' && i+1 < s.length){ cur += s[++i]; continue; } if(c === '"') q = false; continue; }
    if(c === '"'){ q = true; cur += c; continue; }
    if(/\s/.test(c)){ if(cur){ out.push(cur); cur = ''; } continue; }
    cur += c;
  }
  if(cur) out.push(cur);
  return out;
}
// RFC 8601: authserv-id [versión] ; método=resultado [(comentario)] [reason=..] ptype.propiedad=valor ; ...
function parseAuthResultsHeader(value){
  const anomalies = [], raw = String(value || '');
  const clauses = []; let cur = '', comment = '', depth = 0, inQ = false;
  for(let i=0;i<raw.length;i++){
    const c = raw[i];
    if(inQ){ cur += c; if(c === '\\' && i+1 < raw.length){ cur += raw[++i]; continue; } if(c === '"') inQ = false; continue; }
    if(depth > 0){
      if(c === '\\' && i+1 < raw.length){ comment += raw[++i]; continue; }
      if(c === '(') depth++;
      else if(c === ')'){ depth--; if(depth === 0){ comment += ' '; continue; } }
      comment += c; continue;
    }
    if(c === '"'){ inQ = true; cur += c; continue; }
    if(c === '('){ depth = 1; continue; }
    if(c === ';'){ clauses.push({ text: cur.trim(), comment: comment.trim() }); cur = ''; comment = ''; continue; }
    cur += c;
  }
  clauses.push({ text: cur.trim(), comment: comment.trim() });
  if(depth > 0) anomalies.push('unterminated_comment');
  const first = clauses.shift();
  let authservId = '', version = null;
  const ftoks = (first.text || '').split(/\s+/).filter(Boolean);
  if(ftoks.length && ftoks[0].indexOf('=') < 0){ authservId = ftoks[0]; if(ftoks[1] && /^\d+$/.test(ftoks[1])) version = ftoks[1]; }
  else { if(first.text) clauses.unshift(first); anomalies.push('missing_authserv_id'); }
  const results = [];
  for(const cl of clauses){
    if(!cl.text || /^none$/i.test(cl.text)) continue;
    const toks = tokenizeRespectingQuotes(cl.text);
    const m = /^([A-Za-z0-9._-]+?)(?:\/(\d+))?=([A-Za-z0-9_-]+)$/.exec(toks[0] || '');
    if(!m){ anomalies.push('unparseable_clause'); continue; }
    const props = {}; let reason = null;
    for(const t of toks.slice(1)){
      const eq = t.indexOf('='); if(eq < 0) continue;
      const k = t.slice(0, eq).toLowerCase(); let v = t.slice(eq+1);
      if(v[0] === '"') v = v.replace(/^"|"$/g, '').replace(/\\(.)/g, '$1');
      if(k === 'reason') reason = v; else props[k] = v;
    }
    results.push({ method: m[1].toLowerCase(), result: m[3].toLowerCase(), reason, props, comment: cl.comment });
  }
  return { authservId, version, results, raw, anomalies };
}
/* Compat con v196: { spf, dkim, dmarc, spfDomain, dkimDomain, raw } (primer resultado de cada mecanismo, en el orden del
   mensaje: la cabecera más reciente va arriba). Ahora además conserva TODAS las cabeceras y resultados (entries), y
   marca los mecanismos con resultados contradictorios (conflicts): ninguno se sobrescribe en silencio. */
function parseAuthenticationResults(headers){
  const raws = getHeaders(headers, 'Authentication-Results');
  if(!raws.length) return null;
  const parsed = raws.map(parseAuthResultsHeader);
  const entries = [];
  parsed.forEach((p, hi)=>p.results.forEach(r=>entries.push(Object.assign({ headerIndex: hi, authservId: p.authservId }, r))));
  const firstOf = m=>entries.find(e=>e.method === m) || null;
  const spf = firstOf('spf'), dkim = firstOf('dkim'), dmarc = firstOf('dmarc');
  const spfDomain = spf ? (domainOfProp(spf.props['smtp.mailfrom']) || domainOfProp(spf.props['smtp.helo'])) : null;
  const dkimDomain = dkim ? (domainOfProp(dkim.props['header.d']) || domainOfProp(dkim.props['header.i'])) : null;
  const conflicts = {};
  ['spf','dkim','dmarc'].forEach(m=>{ const rs = [...new Set(entries.filter(e=>e.method === m).map(e=>e.result))]; if(rs.length > 1) conflicts[m] = rs; });
  return { spf: spf ? spf.result : null, dkim: dkim ? dkim.result : null, dmarc: dmarc ? dmarc.result : null, spfDomain, dkimDomain, raw: raws, entries, headers: parsed, headerCount: raws.length, conflicts };
}
function parseReceivedSpfHeaders(headers){
  return getHeaders(headers, 'Received-SPF').map(raw=>{
    const m = /^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i.exec(raw);
    const kv = {};
    String(raw).replace(/(client-ip|envelope-from|helo|identity|receiver|mechanism|problem)\s*=\s*("[^"]*"|[^;\s]+)/gi, (_, k, v)=>{ kv[k.toLowerCase()] = v.replace(/^"|"$/g, ''); return ''; });
    return { result: m ? m[1].toLowerCase() : null, comment: (/\(([^)]*)\)/.exec(raw) || [])[1] || '', clientIp: kv['client-ip'] || null, envelopeFrom: kv['envelope-from'] || null, helo: kv.helo || null, identity: kv.identity || null, raw };
  });
}
// Extrae de forma estructurada las etiquetas de una cabecera DKIM-Signature (RFC 6376 §3.5). NO verifica nada.
function parseDkimSignatureHeader(value){
  const raw = String(value || ''), tags = {}, duplicates = [], errors = [];
  raw.split(';').forEach(part=>{
    if(!part.trim()) return;
    const i = part.indexOf('=');
    if(i < 0){ errors.push('tag_without_equals'); return; }
    const k = part.slice(0, i).trim();
    if(!/^[A-Za-z][A-Za-z0-9_]*$/.test(k)){ errors.push('bad_tag_name'); return; }
    if(k in tags){ duplicates.push(k); return; }
    tags[k] = part.slice(i+1).replace(/\s+/g, ' ').trim();
  });
  ['b','bh'].forEach(k=>{ if(tags[k]) tags[k] = tags[k].replace(/\s+/g, ''); });
  const missing = ['v','a','b','bh','d','h','s'].filter(k=>!tags[k]);
  const cp = String(tags.c || 'simple/simple').toLowerCase().split('/');
  const num = v=>(/^\d+$/.test(v || '') ? parseInt(v, 10) : null);
  ['t','x','l'].forEach(k=>{ if(tags[k] !== undefined && num(tags[k]) === null) errors.push('bad_' + k); });
  const signedHeaders = String(tags.h || '').split(':').map(s=>s.trim().toLowerCase()).filter(Boolean);
  return { present: true, raw, tags, missing, duplicates, errors, versionOk: tags.v === '1',
    algorithm: String(tags.a || '').toLowerCase(), canon: tags.c || 'simple/simple', headerCanon: cp[0] || 'simple', bodyCanon: cp[1] || 'simple',
    domain: (tags.d || '').toLowerCase() || null, selector: tags.s || null, identity: tags.i || null,
    signedHeaders, signsFrom: signedHeaders.includes('from'), timestamp: num(tags.t), expiration: num(tags.x), bodyLength: num(tags.l),
    interpretable: !missing.length && !duplicates.length && tags.v === '1' && !errors.length };
}
/* Alineación de dominios (RFC 7489 §3.1) usando la función CENTRAL de v196: relaxed = mismo dominio registrable (PSL);
   strict = el mismo FQDN. Sin datos suficientes devuelve null (indeterminado): nunca se inventa una alineación. */
function evaluateDomainAlignment(fromDomain, other){
  const f = String(fromDomain || '').toLowerCase().replace(/\.$/, ''), o = String(other || '').toLowerCase().replace(/\.$/, '');
  const reg = d=>d ? getRegistrableDomainParts(d).registrable : null;
  const fr = reg(f), or = reg(o);
  if(!f || !o) return { relaxed: null, strict: null, fromRegistrable: fr, otherRegistrable: or };
  return { relaxed: !!fr && fr === or, strict: f === o, fromRegistrable: fr, otherRegistrable: or };
}
function resolveAligned(al, mode){
  if(!al || al.relaxed === null) return null;
  if(mode === 'strict') return al.strict;
  if(mode === 'relaxed') return al.relaxed;
  return al.relaxed === al.strict ? al.relaxed : null; // modo desconocido: solo es concluyente si ambos coinciden
}
/* Modelo estructurado de la evidencia de autenticación (sin red). opts.dmarcRecord y opts.dkimVerifications los aporta la
   verificación bajo petición; sin ellos, la capa Vigía queda "no verificada" (verification_unavailable / not_requested). */
function buildEmailAuthEvidence(headers, opts){
  opts = opts || {};
  const fromDomain = String(opts.fromDomain || '').toLowerCase();
  const returnDomain = String(opts.returnDomain || '').toLowerCase();
  const ar = parseAuthenticationResults(headers);
  const rspf = parseReceivedSpfHeaders(headers);
  const sigs = getHeaders(headers, 'DKIM-Signature').map((raw, i)=>Object.assign(parseDkimSignatureHeader(raw), { index: i }));
  const arc = parseArcChain(headers);
  const dmarcRec = opts.dmarcRecord && opts.dmarcRecord.found ? opts.dmarcRecord : null;
  const ver = opts.dkimVerifications || [];
  const notRequested = { status: 'verification_unavailable', reason: 'not_requested', detail: 'aún no solicitada (se hace bajo petición con el botón de abajo)' };

  // ---- SPF ----
  const spfDeclared = [];
  if(ar) ar.entries.filter(e=>e.method === 'spf').forEach(e=>spfDeclared.push({ source: 'authentication-results', result: e.result, domain: domainOfProp(e.props['smtp.mailfrom']) || domainOfProp(e.props['smtp.helo']), authservId: e.authservId, comment: e.comment }));
  rspf.forEach(r=>spfDeclared.push({ source: 'received-spf', result: r.result, domain: domainOfProp(r.envelopeFrom) || domainOfProp(r.helo) || domainOfProp(r.identity), ip: r.clientIp }));
  const spf = { header: spfDeclared.length ? 'header_present' : 'not_present', receiver: spfDeclared.length ? 'receiver_declared' : 'not_present', declaredAll: spfDeclared, declaredResult: spfDeclared[0] ? spfDeclared[0].result : null,
    vigia: { status: 'verification_unavailable', reason: 'not_supported', detail: 'Vigía no evalúa SPF: necesitaría la IP con la que el servidor emisor conectó, y un correo pegado no la prueba' } };

  // ---- DKIM ----
  const dkimDeclared = ar ? ar.entries.filter(e=>e.method === 'dkim').map(e=>({ result: e.result, domain: domainOfProp(e.props['header.d']) || domainOfProp(e.props['header.i']), selector: e.props['header.s'] || null, authservId: e.authservId })) : [];
  const dmarcMode = { dkim: dmarcRec ? (dmarcRec.adkim === 's' ? 'strict' : 'relaxed') : 'unknown', spf: dmarcRec ? (dmarcRec.aspf === 's' ? 'strict' : 'relaxed') : 'unknown' };
  const signatures = sigs.map((s, i)=>{
    const v = ver[i];
    const declaredMatch = dkimDeclared.find(d=>d.domain === s.domain && (!d.selector || d.selector === s.selector)) || null;
    const al = evaluateDomainAlignment(fromDomain, s.domain);
    return { index: i, present: true, interpretable: s.interpretable, missingTags: s.missing, domain: s.domain, selector: s.selector, identity: s.identity, algorithm: s.algorithm, canon: s.canon,
      signedHeaders: s.signedHeaders, signsFrom: s.signsFrom, timestamp: s.timestamp, expiration: s.expiration, bodyLength: s.bodyLength,
      declared: declaredMatch, alignment: al, alignedUnderMode: resolveAligned(al, dmarcMode.dkim),
      // v206-03: tres conceptos SEPARADOS. signature_valid = verificación criptográfica de Vigía (true/false/null si no se ha hecho);
      // org_aligned = mismo dominio organizativo (relaxed); dmarc_aligned = alineamiento según el modo adkim real (null si se desconoce).
      layers: { signature_valid: (v && v.status === 'vigia_verified') ? true : (v && v.status === 'verification_failed') ? false : null, org_aligned: al.relaxed, strict_aligned: al.strict, dmarc_aligned: resolveAligned(al, dmarcMode.dkim) },
      vigia: v ? { status: v.status, reason: v.reasonCode || v.failure || null, detail: v.reason || null, failure: v.failure || null, bodyHashMatch: v.bodyHashMatch, cryptoValid: v.cryptoValid, expired: !!v.expired, unsignedTail: !!v.unsignedTail } : (i < 3 ? notRequested : { status: 'verification_unavailable', reason: 'signature_limit', detail: 'solo se verifican las 3 primeras firmas' }) };
  });
  const dkimVig = !signatures.length ? { status: 'not_present', reason: 'no_signature', detail: 'no hay firma que verificar' }
    : signatures.some(s=>s.vigia.status === 'vigia_verified') ? { status: 'vigia_verified' }
    : signatures.some(s=>s.vigia.status === 'verification_failed') ? { status: 'verification_failed' }
    : Object.assign({}, signatures[0].vigia);
  const dkim = { header: sigs.length ? 'header_present' : 'not_present', receiver: dkimDeclared.length ? 'receiver_declared' : 'not_present', declaredAll: dkimDeclared, declaredResult: dkimDeclared[0] ? dkimDeclared[0].result : null, signatures, vigia: dkimVig };

  // ---- DMARC ----
  const dmarcDeclared = ar ? ar.entries.filter(e=>e.method === 'dmarc').map(e=>({ result: e.result, headerFrom: e.props['header.from'] || null, authservId: e.authservId, policyInComment: (/\bp=(none|quarantine|reject)\b/i.exec(e.comment || '') || [])[1] || null })) : [];
  const dmarc = { header: dmarcDeclared.length ? 'header_present' : 'not_present', receiver: dmarcDeclared.length ? 'receiver_declared' : 'not_present', declaredAll: dmarcDeclared, declaredResult: dmarcDeclared[0] ? dmarcDeclared[0].result : null,
    record: dmarcRec ? { policy: dmarcRec.policy, adkim: dmarcRec.adkim, aspf: dmarcRec.aspf, pct: dmarcRec.pct, subdomainPolicy: dmarcRec.subdomainPolicy, domainQueried: dmarcRec.domainQueried, orgFallback: !!dmarcRec.orgFallback } : null,
    vigia: { status: 'verification_unavailable', reason: 'not_supported', detail: 'Vigía no evalúa DMARC como un receptor (necesitaría también SPF y la política aplicada)' } };

  // ---- Alineación (estructura DMARC) ----
  const bestSig = signatures.find(s=>s.alignment.relaxed) || signatures[0] || null;
  const dkimDomain = bestSig ? bestSig.domain : ((dkimDeclared[0] && dkimDeclared[0].domain) || null);
  const dkimAl = evaluateDomainAlignment(fromDomain, dkimDomain);
  const spfDomainDeclared = spfDeclared.find(d=>d.domain);
  const spfDomain = spfDomainDeclared ? spfDomainDeclared.domain : (returnDomain || null);
  const spfDomainSource = spfDomainDeclared ? 'receiver_declared' : (returnDomain ? 'return_path_undeclared' : null);
  const spfAl = evaluateDomainAlignment(fromDomain, spfDomain);
  const dkimAligned = resolveAligned(dkimAl, dmarcMode.dkim), spfAligned = resolveAligned(spfAl, dmarcMode.spf);
  const dkimVerifiedAligned = signatures.some(s=>s.vigia.status === 'vigia_verified' && resolveAligned(s.alignment, dmarcMode.dkim) === true);
  // v206-03: resumen de capas. «DKIM pasa para DMARC» exige la MISMA firma válida Y alineada (nunca válida en una y alineada en otra).
  const anyValid = signatures.some(s=>s.layers.signature_valid === true), allInvalid = signatures.length > 0 && signatures.every(s=>s.layers.signature_valid === false);
  const dmarcDkimPass = dkimVerifiedAligned ? true : ((allInvalid || signatures.every(s=>s.layers.dmarc_aligned === false)) && signatures.length ? false : null);
  const validNotAligned = signatures.some(s=>s.layers.signature_valid === true) && !signatures.some(s=>s.layers.signature_valid === true && s.layers.dmarc_aligned !== false) && signatures.filter(s=>s.layers.signature_valid === true).every(s=>s.layers.dmarc_aligned === false);
  const dkimLayers = { signature_valid: anyValid ? true : (allInvalid ? false : null), org_aligned: dkimAl.relaxed, strict_aligned: dkimAl.strict, dmarc_aligned: dkimAligned, dmarc_dkim_pass: dmarcDkimPass,
    state: !signatures.length ? 'no_signature' : dkimVerifiedAligned ? 'valid_and_dmarc_aligned' : validNotAligned ? 'valid_not_dmarc_aligned' : allInvalid ? 'signature_invalid' : dkimAligned === false ? (dkimAl.relaxed === true && dmarcMode.dkim === 'strict' ? 'org_aligned_not_strict_aligned' : 'not_aligned_unverified') : dkimAligned === true ? 'aligned_signature_unverified' : 'indeterminate' };
  const alignment = {
    fromDomain: fromDomain || null, dkimDomain, dkimAligned, dkimAlignedRelaxed: dkimAl.relaxed, dkimAlignedStrict: dkimAl.strict, dkimDomainSource: bestSig ? 'dkim_signature_d_tag' : (dkimDomain ? 'receiver_declared_header.d' : null),
    spfDomain, spfAligned, spfAlignedRelaxed: spfAl.relaxed, spfAlignedStrict: spfAl.strict, spfDomainSource,
    alignmentMode: dmarcMode.dkim === dmarcMode.spf ? dmarcMode.dkim : 'mixed', alignmentModeDkim: dmarcMode.dkim, alignmentModeSpf: dmarcMode.spf, alignmentModeSource: dmarcRec ? 'dmarc_record' : 'not_fetched',
    dmarcDeclaredResult: dmarc.declaredResult, dmarcPolicy: dmarcRec ? dmarcRec.policy : ((dmarcDeclared[0] && dmarcDeclared[0].policyInComment) || null),
    vigiaVerificationStatus: 'verification_unavailable', dkimVerifiedAlignedByVigia: dkimVerifiedAligned, dkimLayers,
    structuralInference: {
      dkimPath: !signatures.length ? 'no_signature' : dkimVerifiedAligned ? 'satisfied_by_vigia_verified_signature' : validNotAligned ? 'valid_signature_not_dmarc_aligned' : allInvalid ? 'signature_failed_verification' : dkimAligned === null ? 'indeterminate' : dkimAligned === false ? 'not_aligned' : 'would_be_satisfied_if_signature_valid',
      spfPath: 'not_evaluable_by_vigia',
    },
  };
  // ---- Origen de Authentication-Results (no autenticable desde aquí; solo coherencia con el último salto) ----
  const hops = parseReceivedChain(headers), lastBy = hops.length ? (hops[hops.length-1].by || null) : null;
  const authservIds = ar ? [...new Set(ar.headers.map(h=>h.authservId).filter(Boolean))] : [];
  const consistent = (lastBy && authservIds.length) ? authservIds.some(a=>getRegistrableDomainParts(a).registrable === getRegistrableDomainParts(lastBy).registrable) : null;
  return {
    fromDomain: fromDomain || null,
    headers: { authenticationResults: { present: !!ar, count: ar ? ar.headerCount : 0, conflicts: ar ? ar.conflicts : {}, authservIds, lastReceivedBy: lastBy, consistentWithLastHop: consistent },
      receivedSpf: { present: rspf.length > 0, count: rspf.length }, dkimSignature: { present: sigs.length > 0, count: sigs.length }, arc: { present: !!arc, hops: arc ? arc.length : 0 } },
    mechanisms: { spf, dkim, dmarc },
    alignment,
    arc: { header: arc ? 'header_present' : 'not_present', hops: arc ? arc.length : 0, vigia: { status: 'verification_unavailable', reason: 'not_supported', detail: 'Vigía no verifica criptográficamente la cadena ARC' } },
    identity: { conclusion: 'not_established', notes: [
      'Una firma DKIM válida y alineada solo indica que el dominio del From firmó el mensaje. No demuestra que ese dominio sea el legítimo (un atacante puede firmar y autenticar correctamente sus propios dominios parecidos) ni que quien escribe sea quien dice ser.',
      'Un resultado "pass" declarado en una cabecera Authentication-Results lo escribió un servidor receptor; Vigía no puede comprobarlo, y cualquier remitente puede incluir una cabecera falsa.' ] },
  };
}
function renderAuthLayersHtml(ev){
  const e = escapeHtml;
  const VIG = { vigia_verified: '✔ verificada criptográficamente por Vigía', verification_failed: '✖ verificación de Vigía fallida', verification_unavailable: 'no verificada por Vigía', not_present: 'no aplicable (sin firma)' };
  const REASON = { not_requested: 'aún no solicitada (se hace bajo petición con el botón de abajo)' };
  const vigTxt = v=>(VIG[v.status] || v.status) + (v.status === 'vigia_verified' ? '' : (v.detail || REASON[v.reason] ? ' — ' + e(v.detail || REASON[v.reason]) : ''));
  const st = (layer, status, html)=>`<span data-layer="${layer}" data-status="${e(status)}">${html}</span>`;
  const hdrTxt = m=>m.header === 'header_present' ? 'cabecera encontrada' : 'cabecera no presente';
  const decl = (m, fmt)=>m.receiver === 'receiver_declared' ? 'declarado por el servidor receptor: <b>' + m.declaredAll.map(fmt).join(' · ') + '</b>' : 'sin resultado declarado';
  const yn = v=>v === true ? 'sí' : v === false ? 'no' : 'indeterminado';
  const M = ev.mechanisms, A = ev.alignment;
  const row = (name, inner)=>`<div class="hdr-row"><span class="hdr-name">${name}</span><span class="hdr-val">${inner}</span></div>`;
  const rows = [];
  rows.push(row('SPF', [st('spf.header', M.spf.header, '1) ' + hdrTxt(M.spf)), st('spf.receiver', M.spf.receiver, '2) ' + decl(M.spf, d=>e(d.result || '?') + (d.domain ? ' (' + e(d.domain) + ')' : ''))), st('spf.vigia', M.spf.vigia.status, '3) ' + vigTxt(M.spf.vigia))].join('<br>')));
  const sigLines = M.dkim.signatures.map(s=>`firma ${s.index+1}: d=<b>${e(s.domain || '?')}</b>, s=${e(s.selector || '?')}${s.interpretable ? '' : ' (no interpretable: faltan/erróneas ' + e((s.missingTags || []).join(',') || 'etiquetas') + ')'}${s.signsFrom ? '' : ' · <b>no firma el From</b>'}${s.bodyLength !== null ? ' · l=' + s.bodyLength : ''} → ${st('dkim.vigia.' + s.index, s.vigia.status, vigTxt(s.vigia))}`);
  rows.push(row('DKIM', [st('dkim.header', M.dkim.header, '1) ' + (M.dkim.signatures.length ? M.dkim.signatures.length + ' firma(s) DKIM-Signature encontrada(s)' : 'sin cabecera DKIM-Signature')), st('dkim.receiver', M.dkim.receiver, '2) ' + decl(M.dkim, d=>e(d.result || '?') + (d.domain ? ' (d=' + e(d.domain) + ')' : ''))), '3) ' + (sigLines.length ? sigLines.join('<br>&nbsp;&nbsp;&nbsp;') : st('dkim.vigia', M.dkim.vigia.status, vigTxt(M.dkim.vigia)))].join('<br>')));
  rows.push(row('DMARC', [st('dmarc.header', M.dmarc.header, '1) ' + hdrTxt(M.dmarc)), st('dmarc.receiver', M.dmarc.receiver, '2) ' + decl(M.dmarc, d=>e(d.result || '?') + (d.headerFrom ? ' (from ' + e(d.headerFrom) + ')' : ''))), st('dmarc.vigia', M.dmarc.vigia.status, '3) ' + vigTxt(M.dmarc.vigia))].join('<br>')));
  if(ev.arc.header === 'header_present') rows.push(row('ARC', st('arc.header', ev.arc.header, `cabecera encontrada (${ev.arc.hops} eslabón/es) · declarada por intermediarios · ${vigTxt(ev.arc.vigia)}`)));
  const modeTxt = A.alignmentModeSource === 'dmarc_record' ? `modo según el registro DMARC: DKIM ${A.alignmentModeDkim}, SPF ${A.alignmentModeSpf}` : 'modo (relaxed/strict) desconocido hasta consultar el registro DMARC';
  rows.push(row('Alineación', [
    `From visible: <b>${e(A.fromDomain || '—')}</b>`,
    `DKIM d=: <b>${e(A.dkimDomain || '—')}</b> · relaxed: ${yn(A.dkimAlignedRelaxed)} · strict: ${yn(A.dkimAlignedStrict)} → alineado: ${st('align.dkim', String(A.dkimAligned), yn(A.dkimAligned))}`,
    `SPF: <b>${e(A.spfDomain || '—')}</b>${A.spfDomainSource === 'return_path_undeclared' ? ' (del Return-Path; nadie ha declarado un resultado SPF)' : ''} · relaxed: ${yn(A.spfAlignedRelaxed)} · strict: ${yn(A.spfAlignedStrict)} → alineado: ${st('align.spf', String(A.spfAligned), yn(A.spfAligned))}`,
    (A.dkimLayers ? `DKIM en tres capas → firma válida (Vigía): ${st('dkim.signature_valid', String(A.dkimLayers.signature_valid), yn(A.dkimLayers.signature_valid))} · mismo dominio organizativo (relaxed): ${yn(A.dkimLayers.org_aligned)} · alineada según DMARC: ${yn(A.dkimLayers.dmarc_aligned)} → <b>${e({no_signature:'sin firma DKIM', valid_and_dmarc_aligned:'firma válida y alineada (cumple DMARC por DKIM)', valid_not_dmarc_aligned:'firma válida pero NO alineada con el From: no cuenta para DMARC', signature_invalid:'firma inválida', org_aligned_not_strict_aligned:'mismo dominio organizativo pero no estricto (adkim=s): no alineada', not_aligned_unverified:'no alineada (firma sin verificar)', aligned_signature_unverified:'alineada, firma aún sin verificar', indeterminate:'indeterminado'}[A.dkimLayers.state] || A.dkimLayers.state)}</b>` : ''),
    modeTxt + (A.dmarcPolicy ? ` · política: ${e(A.dmarcPolicy)}` : ''),
    'Es una <b>inferencia estructural</b> de Vigía con los campos presentes: no sustituye la evaluación DMARC de un receptor.'].join('<br>')));
  rows.push(row('Identidad del remitente', st('identity', ev.identity.conclusion, '<b>No establecida.</b> ' + e(ev.identity.notes[0]))));
  const o = ev.headers.authenticationResults;
  const trust = o.present ? `<p class="hint vg-mt-1-5">Authentication-Results de: ${e(o.authservIds.join(', ') || '(sin authserv-id)')}${o.lastReceivedBy ? ' · último salto Received: ' + e(o.lastReceivedBy) + (o.consistentWithLastHop === true ? ' (coherente)' : o.consistentWithLastHop === false ? ' (<b>no coincide</b>: el origen de esta cabecera no se puede confirmar)' : '') : ''}. ${o.count > 1 ? o.count + ' cabeceras Authentication-Results: se conservan todas. ' : ''}Vigía no puede autenticar quién escribió esta cabecera.</p>` : '';
  return `<div class="result-block" data-auth-layers="1"><h3>Evidencia de autenticación — tres capas</h3><p class="hint">Una cabecera solo <b>existe</b> (1); un resultado <b>declarado</b> (2) lo afirma un servidor receptor y Vigía no puede comprobarlo; solo lo <b>verificado por Vigía</b> (3) lo ha comprobado Vigía criptográficamente aquí.</p><div class="headers-table">${rows.join('')}</div>${trust}</div>`;
}

/* ---------------- ARC: Authenticated Received Chain (RFC 8617) — auditoría del experto, Correo punto C ----------------
   Cuando un correo pasa por un intermediario (lista de distribución, pasarela corporativa, un
   reenvío de Gmail/Microsoft 365...), ese intermediario puede añadir su propia "capa" ARC, numerada
   con i=1,2,3... Cada capa trae 3 cabeceras: ARC-Seal (sella la cadena hasta ese punto; cv= indica
   si ESE intermediario consideró válida la cadena que ya traía el mensaje: none/pass/fail),
   ARC-Message-Signature (firma tipo DKIM de ese hop) y ARC-Authentication-Results (una FOTO de qué
   vio ESE intermediario en SPF/DKIM/DMARC en el momento de recibirlo, antes de sus propios cambios
   al reenviarlo). No se verifica criptográficamente la cadena aquí: ARC-Seal firma sobre una
   concatenación exacta y ordenada de las 3×N cabeceras previas (RFC 8617 §5.1.1), un algoritmo bastante
   más delicado que una firma DKIM suelta, y un error de canonicalización ahí podría dar un "válido"
   incorrecto — más arriesgado que útil. En su lugar se lee y se muestra lo que cada intermediario
   DECLARÓ, exactamente igual que ya se hace con la cabecera "Authentication-Results" normal. */
function parseArcChain(headers){
  const seals = getHeaders(headers, 'ARC-Seal');
  const sigs = getHeaders(headers, 'ARC-Message-Signature');
  const arcAuthResults = getHeaders(headers, 'ARC-Authentication-Results');
  if(!seals.length && !sigs.length && !arcAuthResults.length) return null;

  const grabTag = (val, tag) => {
    const m = val.match(new RegExp('(?:^|[;\\s])'+tag+'\\s*=\\s*([^;]+)','i'));
    return m ? m[1].trim() : null;
  };
  const byInstance = {};
  seals.forEach(v=>{
    const i = parseInt(grabTag(v,'i')||'0',10);
    byInstance[i] = byInstance[i] || {};
    byInstance[i].seal = { cv: (grabTag(v,'cv')||'').toLowerCase(), domain: grabTag(v,'d') };
  });
  sigs.forEach(v=>{
    const i = parseInt(grabTag(v,'i')||'0',10);
    byInstance[i] = byInstance[i] || {};
    byInstance[i].sig = { domain: grabTag(v,'d') };
  });
  arcAuthResults.forEach(v=>{
    const i = parseInt(grabTag(v,'i')||'0',10);
    byInstance[i] = byInstance[i] || {};
    const grabAuth = (mech) => {
      const m = v.match(new RegExp('\\b'+mech+'=(\\w+)', 'i'));
      return m ? m[1].toLowerCase() : null;
    };
    byInstance[i].authResults = { spf: grabAuth('spf'), dkim: grabAuth('dkim'), dmarc: grabAuth('dmarc') };
  });

  const instances = Object.keys(byInstance).map(Number).filter(n=>n>0).sort((a,b)=>a-b);
  if(!instances.length) return null;
  return instances.map(i=>({ i, ...byInstance[i] }));
}

/* ---------------- Verificación SPF/DKIM/DMARC bajo petición (consulta DNS real vía DoH + criptografía real para DKIM) ---------------- */
async function fetchTxtRecords(name, op){
  const data = await lookupDnsRecordType(name, 'TXT', op); // v208: respuesta validada (validateDohResponse) con tiempo y tamaño máximos
  // v197: NXDOMAIN (3) = "no hay registro"; cualquier otro fallo del resolutor (SERVFAIL, REFUSED...) NO es "no existe": se propaga como error.
  if(data.Status === 3) return [];
  if(typeof data.Status === 'number' && data.Status !== 0) throw new Error('el resolutor DNS respondió con el código ' + data.Status);
  const answers = (data.Answer || []).filter(a => a.type === 16);
  return answers.map(a => a.data.replace(/^"|"$/g, '').replace(/"\s*"/g, ''));
}
function b64ToBytes(b64){
  const clean = b64.replace(/\s+/g,'');
  const bin = atob(clean);
  const bytes = new Uint8Array(bin.length);
  for(let i=0;i<bin.length;i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}
function bytesToB64(bytes){
  let bin = '';
  for(let i=0;i<bytes.length;i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
function parseTagValueHeader(value){
  const out = {};
  for(const part of value.split(';')){
    const idx = part.indexOf('=');
    if(idx===-1) continue;
    const tag = part.slice(0,idx).trim();
    if(tag) out[tag] = part.slice(idx+1).trim();
  }
  return out;
}
function canonHeaderRelaxed(name, value){
  return name.toLowerCase() + ':' + value.replace(/[ \t]+/g,' ').trim();
}

async function verifySpfRecord(fromDomain, op){
  try{
    const txts = await fetchTxtRecords(fromDomain, op);
    const spf = txts.find(t=>/^v=spf1/i.test(t.trim()));
    if(!spf) return { found:false };
    const all = (spf.match(/([+\-~?]?all)\b/i)||[])[1] || null;
    return { found:true, record: spf, all };
  }catch(err){
    return { found:false, error: err.message };
  }
}
// v197: DMARC busca el registro en el dominio del From y, si no existe, en su DOMINIO ORGANIZATIVO (registrable, PSL de v196),
// como exige RFC 7489 §6.6.3. Antes solo se miraba el dominio exacto: un From en un subdominio sin registro propio
// (mail.example.com) daba "no publica DMARC" aunque example.com sí lo tuviera. Sigue sin ser una evaluación de política.
async function verifyDmarcRecord(fromDomain, op){
  const query = async (d)=>{ const txts = await fetchTxtRecords('_dmarc.' + d, op); return txts.find(t=>/^v=dmarc1/i.test(t.trim())) || null; };
  try{
    let domainQueried = fromDomain, orgFallback = false;
    let rec = await query(fromDomain);
    const org = getRegistrableDomainParts(fromDomain).registrable;
    if(!rec && org && org.toLowerCase() !== String(fromDomain).toLowerCase()){
      rec = await query(org);
      domainQueried = org; orgFallback = !!rec;
    }
    if(!rec) return { found: false, domainQueried, orgChecked: org && org !== fromDomain ? org : null };
    const tags = parseTagValueHeader(rec), lc = k=>(tags[k] || '').toLowerCase();
    return { found: true, record: rec, policy: lc('p') || null, subdomainPolicy: lc('sp') || null, adkim: lc('adkim') || null, aspf: lc('aspf') || null, pct: tags.pct || null, domainQueried, orgFallback };
  }catch(err){
    return { found: false, error: err.message };
  }
}
// Verificación criptográfica real de DKIM (RFC 6376), limitada a canonicalización relaxed/relaxed y rsa-sha256 — el caso
// mayoritario hoy (Gmail, Microsoft 365, Yahoo, Fastmail...). Fuera de ese caso se informa honestamente de que NO se pudo
// verificar (verification_unavailable) en vez de arriesgar un veredicto. v197 audita y completa la verificación:
//   · cabeceras firmadas: cuando h= repite un nombre, las instancias se toman DE ABAJO ARRIBA (RFC 6376 §5.4.2); v196 iba de arriba abajo;
//   · l= (límite de longitud del cuerpo) soportado (v196 lo ignoraba y daba "inválida" a firmas válidas);
//   · x= (caducidad) y t= (fecha de firma en el futuro) comprobadas;
//   · la propia DKIM-Signature se canonicaliza vaciando SOLO el valor de b= (no por regex sobre "b=" en cualquier sitio);
//   · registro de clave: p= vacío (clave revocada), k= distinto de rsa, restricciones h=/s=/t=s de la clave;
//   · fallo de DNS/red ≠ firma inválida: se devuelve verification_unavailable con el motivo;
//   · un body hash que NO coincide es un fallo comprobable aunque la clave no pueda obtenerse.
// Estado final: status ∈ { vigia_verified | verification_failed | verification_unavailable } (+ failure/reasonCode).
function dkimHeaderWithoutB(raw){ return String(raw).replace(/(^|;)(\s*b\s*=)[^;]*/, '$1$2'); }
async function verifyDkimSignature(headers, bodyTextRaw, dkimHeaderValue, opts){
  opts = opts || {};
  const nowS = (opts.now || Date.now()) / 1000;
  const sig = parseDkimSignatureHeader(dkimHeaderValue);
  const tags = sig.tags;
  const result = { tags, sig, supported: true, reason: '', reasonCode: null, pass: null, cryptoValid: null, bodyHashMatch: null, status: 'verification_unavailable', failure: null,
    domain: sig.domain, selector: sig.selector, signsFrom: sig.signsFrom, bodyLengthLimited: sig.bodyLength !== null, unsignedTail: false, expired: false, timestampInFuture: false, keyTesting: false };
  const unavailable = (code, msg)=>{ result.supported = false; result.reasonCode = code; result.reason = msg; result.status = 'verification_unavailable'; return result; };
  if(sig.headerCanon !== 'relaxed' || sig.bodyCanon !== 'relaxed') return unavailable('canonicalization_not_supported', `Canonicalización "${tags.c || 'simple/simple'}" no soportada en esta verificación (solo relaxed/relaxed, la más común hoy). "simple" exige los bytes exactos del mensaje original, que un correo pegado o reexportado no garantiza.`);
  if(sig.algorithm !== 'rsa-sha256') return unavailable('algorithm_not_supported', `Algoritmo "${tags.a || 'desconocido'}" no soportado en esta verificación (solo rsa-sha256).`);
  if(!tags.d || !tags.s || !tags.bh || !tags.b || !tags.h) return unavailable('missing_tags', 'Faltan etiquetas obligatorias en la cabecera DKIM-Signature (d=, s=, bh=, b= o h=).');
  if(tags.v && tags.v !== '1') return unavailable('unsupported_version', `Versión de firma DKIM "${tags.v}" no soportada.`);
  if(sig.duplicates.length) return unavailable('duplicate_tags', 'La cabecera DKIM-Signature repite etiquetas (' + sig.duplicates.join(', ') + '): no es una firma bien formada.');
  if(!(typeof crypto !== 'undefined' && crypto && crypto.subtle)) return unavailable('webcrypto_unavailable', 'Este navegador o contexto no ofrece WebCrypto (crypto.subtle): no se puede verificar criptográficamente aquí.');
  if(sig.expiration !== null && nowS > sig.expiration) result.expired = true;
  if(sig.timestamp !== null && sig.timestamp > nowS + 300) result.timestampInFuture = true;

  // 1. Hash del cuerpo (bh=). Los saltos de línea se normalizan a CRLF: un correo pegado en un textarea suele perder el CRLF de SMTP.
  const normalizedBody = bodyTextRaw.replace(/\r\n|\r|\n/g, '\r\n');
  let canonBody = normalizedBody.split('\r\n').map(l=>l.replace(/[ \t]+/g, ' ').replace(/[ \t]+$/, '')).join('\r\n');
  canonBody = canonBody.replace(/(\r\n)*$/, '\r\n');
  if(canonBody === '\r\n') canonBody = '';
  let bodyBytes = new TextEncoder().encode(canonBody);
  let hashable = true;
  if(sig.bodyLength !== null){
    if(sig.bodyLength > bodyBytes.length){ hashable = false; result.bodyHashMatch = false; result.failure = 'body_shorter_than_l'; }
    else { result.unsignedTail = bodyBytes.length > sig.bodyLength; bodyBytes = bodyBytes.slice(0, sig.bodyLength); }
  }
  if(hashable){
    const bodyHashBuf = await crypto.subtle.digest('SHA-256', bodyBytes);
    result.bodyHashMatch = (bytesToB64(new Uint8Array(bodyHashBuf)) === tags.bh.replace(/\s+/g, ''));
  }

  // 2. Entrada firmada: cabeceras de h= (canonicalizadas, instancias de abajo arriba) + la DKIM-Signature con b= vacío.
  const used = {}, canonLines = [];
  for(const lname of sig.signedHeaders){
    const list = headers.filter(h=>h.name.toLowerCase() === lname);
    const k = used[lname] || 0; used[lname] = k + 1;
    const h = list[list.length - 1 - k];
    if(!h) continue; // cabecera ausente: cadena nula (nada que añadir)
    canonLines.push(canonHeaderRelaxed(h.name, h.value));
  }
  canonLines.push(canonHeaderRelaxed('DKIM-Signature', dkimHeaderWithoutB(dkimHeaderValue)));
  const signingInput = canonLines.join('\r\n');

  // 3. Clave pública del DNS (selector._domainkey.dominio) y verificación criptográfica
  let keyProblem = null, keyFailure = null;
  try{
    const dnsName = `${tags.s}._domainkey.${tags.d}`;
    let txts;
    try{ txts = await fetchTxtRecords(dnsName, opts && opts.op); }
    catch(err){ keyProblem = ['dns_unavailable', 'No se pudo consultar el DNS para obtener la clave pública (' + (err.message || 'error') + '). No es una señal sobre el correo.']; }
    if(!keyProblem){
      const keyTxt = txts.find(t=>/(^|;)\s*p\s*=/.test(t));
      if(!keyTxt) keyProblem = ['key_not_found', 'No se encontró la clave pública en DNS (' + dnsName + '). Puede haberse rotado o retirado, o el selector no existir.'];
      else {
        const kt = parseTagValueHeader(keyTxt);
        const pTag = (kt.p || '').replace(/\s+/g, '');
        const list = v=>String(v || '').split(':').map(s=>s.trim().toLowerCase());
        if(pTag === '') keyFailure = ['key_revoked', 'La clave pública del selector ha sido revocada (p= vacío).'];
        else if(kt.k && kt.k.toLowerCase() !== 'rsa') keyProblem = ['key_type_unsupported', `Tipo de clave "${kt.k}" no soportado en esta verificación (solo RSA).`];
        else if(kt.h && !list(kt.h).includes('sha256')) keyFailure = ['key_hash_restriction', 'La clave pública no admite SHA-256 como algoritmo de hash.'];
        else if(kt.s && !list(kt.s).some(x=>x === '*' || x === 'email')) keyFailure = ['key_service_type', 'La clave pública no está autorizada para correo electrónico (s=).'];
        else {
          result.keyTesting = list(kt.t).includes('y');
          if(list(kt.t).includes('s') && sig.identity && String(sig.identity).split('@').pop().toLowerCase() !== sig.domain) keyFailure = ['identity_domain_mismatch_strict', 'La clave exige que i= pertenezca exactamente al dominio d= (t=s) y no es así.'];
          else {
            const cryptoKey = await crypto.subtle.importKey('spki', b64ToBytes(pTag), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
            result.cryptoValid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, b64ToBytes(tags.b), new TextEncoder().encode(signingInput));
            result.pass = result.cryptoValid;
          }
        }
      }
    }
  }catch(err){
    keyProblem = ['crypto_error', 'No se pudo completar la verificación criptográfica (' + (err.message || 'error') + ').'];
  }

  // 4. Estado final
  const fail = (code, msg)=>{ result.status = 'verification_failed'; result.failure = code; result.reasonCode = code; if(msg) result.reason = msg; result.supported = true; return result; };
  if(result.bodyHashMatch === false) return fail(result.failure || 'body_hash_mismatch');
  if(keyFailure) return fail(keyFailure[0], keyFailure[1]);
  if(keyProblem) return unavailable(keyProblem[0], keyProblem[1]);
  if(result.cryptoValid === false) return fail('signature_mismatch');
  if(result.cryptoValid && result.expired) return fail('signature_expired');
  if(result.cryptoValid && result.timestampInFuture) return fail('timestamp_in_future');
  if(result.cryptoValid && result.bodyHashMatch){ result.status = 'vigia_verified'; result.selector = tags.s; result.domain = tags.d; }
  return result;
}

const emailAuthCache = {};
async function runFullEmailAuthCheck(uid, op){
  const ctx = emailAuthCache[uid];
  if(!ctx) return null;
  const { headers, bodyText, fromDomain, returnDomain } = ctx;
  const out = { findings: [], extraHtml: '', evidence: null, layersHtml: '' };
  let dmarcRec = null;

  const ar = parseAuthenticationResults(headers);
  if(ar){
    const map = { pass:'ok', neutral:'low', softfail:'med', fail:'high', permerror:'med', temperror:'low', none:'low' };
    // v197: RESULTADO DECLARADO (capa 2). Se conservan TODAS las cabeceras/cláusulas (sin sobrescribir en silencio) y se dice
    // explícitamente que Vigía no ha verificado nada. Texto de v196: "el resultado más fiable posible" (matizado: la cabecera
    // puede haberla escrito cualquiera y Vigía no puede comprobar quién la añadió).
    const seenAr = new Set();
    for(const mech of ['SPF','DKIM','DMARC']){
      for(const e of ar.entries.filter(x=>x.method === mech.toLowerCase())){
        const val = e.result, k = mech + '|' + val + '|' + (e.authservId || '');
        if(seenAr.has(k)) continue; seenAr.add(k);
        out.findings.push({sev: map[val]||'low', id:'email.auth_results_mechanism', confidence:1, evidence:{mechanism:mech, value:val, layer:'receiver_declared', verifiedByVigia:false, authservId:e.authservId||null, headerIndex:e.headerIndex, changeNote:'v197: antes se describía como "el resultado más fiable posible"; ahora se distingue de una verificación propia'}, title:`${mech} (según el servidor receptor): ${val}`, desc:`Resultado DECLARADO por el servidor receptor${e.authservId?` (${e.authservId})`:''} en una cabecera "Authentication-Results": Vigía lo lee, pero NO lo ha verificado. En principio solo el servidor que aceptó la conexión SMTP conoce la IP real de origen, y por eso es una evidencia útil; pero cualquier remitente puede escribir una cabecera así y Vigía no puede confirmar que la añadiera tu servidor.`});
      }
    }
    Object.keys(ar.conflicts).forEach(m=>out.findings.push({sev:'med', dim:'authenticity', id:'email.auth_results_conflict', confidence:0.9, evidence:{mechanism:m.toUpperCase(), results:ar.conflicts[m], headerCount:ar.headerCount, layer:'receiver_declared'}, title:`Authentication-Results contradictorios para ${m.toUpperCase()}: ${ar.conflicts[m].join(' / ')}`, desc:`Hay ${ar.headerCount} cabeceras Authentication-Results y declaran resultados distintos para ${m.toUpperCase()}. Se conservan todas. Puede deberse a varios saltos (reenvíos) o a una cabecera añadida por el remitente; Vigía no puede saber cuál es la de tu servidor.`}));
  } else {
    out.findings.push({sev:'low', dim:'authenticity', id:'email.auth_results_missing', confidence:1, evidence:{}, title:'Sin cabecera "Authentication-Results"', desc:'El mensaje no incluye el resultado de verificación de su propio servidor receptor (puede haberse eliminado al exportar/reenviar el correo). Se recurre a una comprobación propia, mejor-esfuerzo, a continuación.'});
  }

  // Auditoría del experto (Correo, punto D — "authentication alignment"): el salto de calidad no es
  // solo mostrar SPF/DKIM/DMARC = pass, sino qué IDENTIDAD concreta quedó autenticada frente a la
  // que el usuario ve en el remitente. Apple/Google/Microsoft no se juzgan por "tener SPF": lo que
  // importa es si el dominio que pasó SPF/DKIM es el mismo que aparece en el From visible.
  // v204-09: antes, esta comparación usaba SIEMPRE el modo "relaxed" (mismo dominio registrable), sin
  // mirar nunca la política adkim/aspf publicada en el registro DMARC del dominio — así que un From
  // "pagos.banco-legitimo.es" con DKIM firmado por "otro.banco-legitimo.es" se presentaba como "alineado"
  // aunque el DMARC de banco-legitimo.es exigiera adkim=s (strict, mismo FQDN exacto), que NO se cumple.
  // La función correcta ya existía (resolveAligned + dmarcMode, usada en buildEmailAuthEvidence más arriba
  // en este mismo archivo); aquí se reutiliza en vez de reescribirla. Para eso hace falta el registro DMARC
  // ANTES de esta comparación — se adelanta su consulta (antes se pedía más abajo, al mismo dominio; no se
  // duplica la petición: dmarcRec se reutiliza también para el hallazgo "registro DMARC publicado").
  if(fromDomain) dmarcRec = await verifyDmarcRecord(fromDomain, op);
  if(ar && fromDomain && (ar.spfDomain || ar.dkimDomain)){
    // v197: comparación por DOMINIO REGISTRABLE (PSL de v196, vía evaluateDomainAlignment); v204-09: el modo
    // (strict/relaxed) ya NO se asume "relaxed" por defecto, se resuelve según adkim/aspf del DMARC real.
    const spfAl = evaluateDomainAlignment(fromDomain, ar.spfDomain), dkimAl = evaluateDomainAlignment(fromDomain, ar.dkimDomain);
    const dmarcAlignMode = { dkim: dmarcRec && dmarcRec.found ? (dmarcRec.adkim === 's' ? 'strict' : 'relaxed') : 'unknown', spf: dmarcRec && dmarcRec.found ? (dmarcRec.aspf === 's' ? 'strict' : 'relaxed') : 'unknown' };
    const spfAlT = resolveAligned(spfAl, dmarcAlignMode.spf), dkimAlT = resolveAligned(dkimAl, dmarcAlignMode.dkim);
    const spfAligned = spfAlT === true, dkimAligned = dkimAlT === true;
    const anyAligned = spfAligned || dkimAligned;
    // v206-03: sin registro DMARC el modo es desconocido; un dominio que solo coincide en relaxed NO es «no coincide»: es no concluyente.
    const alignInconclusive = !anyAligned && (spfAlT === null || dkimAlT === null || dmarcAlignMode.dkim === 'unknown' || dmarcAlignMode.spf === 'unknown') && (spfAl.relaxed === true || dkimAl.relaxed === true);
    const dkimValidDeclaredNotAligned = ar.dkim === 'pass' && dkimAlT === false;
    const dmarcLabel = ar.dmarc ? ar.dmarc.toUpperCase() : 'no disponible';
    const alignedMechs = [spfAligned&&'SPF', dkimAligned&&'DKIM'].filter(Boolean).join(' y ');
    out.findings.push({sev: ar.dmarc==='fail' ? 'high' : (anyAligned ? 'ok' : 'low'), dim:'authenticity', id:'email.dmarc_alignment', confidence:0.85, evidence:{fromDomain, spfDomain: ar.spfDomain, dkimDomain: ar.dkimDomain, spfAligned, dkimAligned, alignState: anyAligned ? 'aligned' : (alignInconclusive ? 'inconclusive' : 'not_aligned'), dkimLayers:{ signature_valid_declared: ar.dkim === 'pass' ? true : (ar.dkim ? false : null), org_aligned: dkimAl.relaxed, dmarc_aligned: dkimAlT }, spfOrgAligned: spfAl.relaxed, dkimValidDeclaredNotAligned, spfAlignedStrict: spfAl.strict, dkimAlignedStrict: dkimAl.strict, dmarc: ar.dmarc, layer:'receiver_declared', verifiedByVigia:false, changeNote:'v197: el título dice "declara haber autenticado" (antes "identidad autenticada"); se añade el modo strict y se corrige la descripción, que aún decía "últimas dos etiquetas" aunque el código ya usaba el dominio registrable de v196'}, title: anyAligned ? `El remitente visible ("${fromDomain}") coincide con el dominio que el servidor receptor declara haber autenticado (${alignedMechs})` : (alignInconclusive ? `El remitente visible ("${fromDomain}") coincide solo por dominio organizativo con lo que el receptor declara; el alineamiento DMARC no es concluyente` : (dkimValidDeclaredNotAligned ? `La firma DKIM declarada como válida no está alineada con el remitente visible ("${fromDomain}")` : `El remitente visible ("${fromDomain}") no coincide con el dominio que el servidor receptor declara haber autenticado`)), basic: anyAligned ? `Según el servidor receptor, al menos un mecanismo (${alignedMechs}) autenticó un dominio que coincide con la dirección que ves en el remitente.` : alignInconclusive ? `Algún dominio autenticado comparte dominio organizativo con el remitente (relaxed), pero sin el registro DMARC no se sabe si el modo exigido es strict: no se concluye ni que coincida ni que no.` : `Según el servidor receptor, ni SPF (${ar.spfDomain||'sin dirección detectada'}) ni DKIM (${ar.dkimDomain||'sin dirección detectada'}) autenticaron el dominio que ves en el remitente ("${fromDomain}") — pasaron, si acaso, para otra dirección distinta.`, eli5: anyAligned ? 'Es como que el sello del sobre diga pertenecer al mismo remitente que firma la carta por dentro: aquí coinciden, según lo que el cartero anotó (Vigía no puede comprobar esa anotación).' : 'Es como un sobre que por fuera dice "Tu Banco" pero cuyo sello de correos pertenece a una empresa completamente distinta: el nombre que ves y quien realmente lo autenticó no son la misma entidad.', desc:`From visible: "${fromDomain}". SPF autenticó (según el receptor): "${ar.spfDomain||'—'}" — modo exigido por DMARC (aspf): ${dmarcAlignMode.spf==='unknown'?'desconocido (sin registro DMARC resuelto; se trata como no concluyente)':dmarcAlignMode.spf} → ${dmarcAlignMode.spf==='unknown'?'no concluyente':(spfAligned?'alineado':'NO alineado')} (relaxed: ${spfAl.relaxed===null?'indeterminado':(spfAl.relaxed?'sí':'no')}; strict: ${spfAl.strict===null?'indeterminado':(spfAl.strict?'sí':'no')}). DKIM firmó como (d=): "${ar.dkimDomain||'—'}" — modo exigido por DMARC (adkim): ${dmarcAlignMode.dkim==='unknown'?'desconocido (sin registro DMARC resuelto; se trata como no concluyente)':dmarcAlignMode.dkim} → ${dmarcAlignMode.dkim==='unknown'?'no concluyente':(dkimAligned?'alineado':'NO alineado')} (relaxed: ${dkimAl.relaxed===null?'indeterminado':(dkimAl.relaxed?'sí':'no')}; strict: ${dkimAl.strict===null?'indeterminado':(dkimAl.strict?'sí':'no')}). Resultado DMARC declarado por el servidor receptor: ${dmarcLabel}. Comparación por dominio registrable (lista pública de sufijos). Es un resultado DECLARADO por el receptor: Vigía no lo ha verificado, y que coincida no demuestra que el remitente sea legítimo. No se presenta como alineado un resultado que solo cumple relaxed cuando la política DMARC exige strict.${dkimValidDeclaredNotAligned?' Nota: una firma DKIM puede ser válida (firma correcta del dominio d=) y aun así no contar para DMARC por no estar alineada con el From; son conceptos distintos.':''}`});
  }

  // ARC (auditoría del experto, Correo punto C): distingue "autenticado originalmente" (lo que vio
  // el primer intermediario que añadió una capa ARC, i=1) de "autenticado después de un
  // intermediario" (el resultado final de arriba, en Authentication-Results). Especialmente
  // relevante en correo corporativo/listas de distribución modernas, donde reenviar rompe SPF de
  // forma normal y esperada — lo que importa es si el original YA era malo, no solo el final.
  const arc = parseArcChain(headers);
  if(arc){
    const oldest = arc[0], newest = arc[arc.length-1];
    const brokenHop = arc.find(hop=>hop.seal && hop.seal.cv==='fail');
    out.findings.push({sev: brokenHop?'high':'low', dim:'authenticity', id:'email.arc_chain_present', confidence:1, evidence:{hops:arc.length, cvValues:arc.map(h=>h.seal?h.seal.cv:null), layer:'receiver_declared', verifiedByVigia:false, changeNote:'v197: el título decía "autenticada" (es el nombre del protocolo ARC); ahora indica que es una cadena DECLARADA por intermediarios y no verificada por Vigía'}, title:`Cadena de reenvío ARC con ${arc.length} eslabón(es) (declarada por los intermediarios; Vigía no la verifica)`, basic: brokenHop ? 'El correo pasó por varios intermediarios (por ejemplo una lista de correo o una pasarela corporativa), y al menos uno de ellos marcó la cadena como rota o inválida.' : 'El correo pasó por uno o más intermediarios (por ejemplo una lista de correo o una pasarela corporativa) antes de llegarte; cada uno dejó constancia de lo que vio en su momento.', eli5: brokenHop ? 'Es como un paquete con varios sellos de aduana en el trayecto, y uno de esos sellos dice explícitamente que algo no cuadraba con el sello anterior.' : 'Es como un paquete con varios sellos de aduana en el trayecto: cada intermediario deja su propio sello confirmando lo que comprobó en ese momento.', desc: brokenHop ? `El eslabón i=${brokenHop.i} de la cadena ARC declara cv=fail: ese intermediario detectó que la cadena de sellos que traía el mensaje no era válida hasta ese punto. Señal seria: algo en el reenvío no encaja.` : 'Todos los eslabones ARC presentes se declaran consistentes (cv=none/pass). No se verifica criptográficamente la firma de cada eslabón aquí (ver detalle abajo); se muestra lo que cada intermediario declaró, igual que con la cabecera "Authentication-Results" normal.'});

    if(oldest && oldest.authResults){
      const sevMap = { pass:'ok', neutral:'low', softfail:'med', fail:'high', permerror:'med', temperror:'low', none:'low' };
      for(const [mech, origVal] of [['SPF', oldest.authResults.spf], ['DKIM', oldest.authResults.dkim], ['DMARC', oldest.authResults.dmarc]]){
        if(!origVal) continue;
        const finalVal = ar ? ar[mech.toLowerCase()] : null;
        if(finalVal && finalVal !== origVal){
          const origBad = sevMap[origVal]==='high';
          out.findings.push({sev: origBad?'high':'low', dim:'authenticity', id:'email.arc_original_vs_final_mismatch', confidence:0.8, evidence:{mechanism:mech, original:origVal, final:finalVal}, title:`${mech} original (${origVal}) distinto del resultado final (${finalVal})`, basic: origBad ? `El primer intermediario de la cadena ya vio un fallo de ${mech}, antes incluso de que el correo pasara por más manos.` : `El resultado de ${mech} cambió entre el primer intermediario (${origVal}) y el servidor que te lo entregó a ti (${finalVal}) — es lo esperable tras un reenvío, no sospechoso por sí solo.`, eli5: origBad ? 'El primer sello de aduana YA decía que algo no encajaba, antes de que el paquete pasara por más manos — eso importa más que lo que digan los sellos posteriores.' : 'Es como una carta reenviada por una oficina de correos: el matasellos cambia respecto al original, y eso por sí solo no significa nada raro.', desc: origBad ? `El eslabón más antiguo de la cadena ARC (i=${oldest.i}, el más cercano al origen real) ya registró ${mech}=${origVal}. Esto importa más que el resultado final: confirma que el problema no lo introdujo el reenvío, ya estaba en el correo original.` : `El eslabón más antiguo de la cadena ARC vio ${mech}=${origVal} y el resultado final es ${mech}=${finalVal}. Tras un reenvío es normal que SPF/DKIM cambien de resultado (el servidor de reenvío pasa a ser el nuevo remitente técnico); ARC existe precisamente para poder recuperar el veredicto original pese a ese cambio.`});
        }
      }
    }

    const arcRows = arc.map(hop=>{
      const cv = hop.seal ? hop.seal.cv || '(sin valor)' : '(sin ARC-Seal)';
      const domain = (hop.seal && hop.seal.domain) || (hop.sig && hop.sig.domain) || '?';
      const authbits = hop.authResults ? [hop.authResults.spf&&`spf=${hop.authResults.spf}`, hop.authResults.dkim&&`dkim=${hop.authResults.dkim}`, hop.authResults.dmarc&&`dmarc=${hop.authResults.dmarc}`].filter(Boolean).join(', ') || '(sin resultados declarados)' : '(sin ARC-Authentication-Results)';
      const label = hop.i===oldest.i ? `i=${hop.i} — original (más cercano al remitente)` : (hop.i===newest.i ? `i=${hop.i} — más reciente` : `i=${hop.i}`);
      return `<div class="hdr-row"><span class="hdr-name">${escapeHtml(label)}</span><span class="hdr-val">cv=${escapeHtml(cv)} · dominio firmante: ${escapeHtml(domain)} · ${escapeHtml(authbits)}</span></div>`;
    }).join('');
    out.extraHtml += `<div class="result-block"><h3>Cadena ARC <span class="only-avanzado">(reenvíos autenticados, ${arc.length} eslabón(es))</span></h3><p class="hint">De más antiguo (más cercano al remitente original) a más reciente. No se verifica criptográficamente la firma de cada eslabón aquí, solo se muestra lo que cada intermediario declaró.</p><div class="headers-table">${arcRows}</div></div>`;
  }

  if(fromDomain){
    const spf = await verifySpfRecord(fromDomain, op);
    if(spf.found){
      const strength = spf.all==='-all' ? 'estricta (-all, rechaza todo lo no listado)' : spf.all==='~all' ? 'permisiva (~all, marca como sospechoso lo no listado)' : spf.all==='?all' ? 'neutra (?all, no toma postura)' : spf.all==='+all' ? 'sin restricción (+all, permite cualquier origen, muy inusual y arriesgado)' : 'sin mecanismo "all" explícito';
      out.findings.push({sev: spf.all==='+all'?'high':'ok', dim:'authenticity', id:'email.spf_published', confidence:1, evidence:{domain:fromDomain, policy:spf.all, strength}, title:`Registro SPF publicado por "${fromDomain}"`, desc:`Política: ${strength}. Esto confirma que el dominio ha definido qué servidores pueden enviar en su nombre. No confirma por sí solo que este mensaje concreto proceda de uno de ellos (para eso hace falta la IP real de conexión, normalmente solo visible para el servidor receptor).`});
    } else if(!spf.error){
      out.findings.push({sev:'med', dim:'authenticity', id:'email.spf_missing', confidence:1, evidence:{domain:fromDomain}, title:`"${fromDomain}" no publica ningún registro SPF`, desc:'Sin SPF, cualquiera puede enviar correo alegando ser este dominio sin que los servidores receptores puedan contrastarlo. No es necesariamente malicioso (muchos dominios pequeños no lo configuran), pero es una ausencia notable si se trata de una marca grande.'});
    }
    // v204-09: ya se obtuvo arriba (antes de la comparación de alineación); se reutiliza sin repetir la consulta.
    const dmarc = dmarcRec;
    if(dmarc.found){
      const policyLabel = {reject:'reject (rechazar)', quarantine:'quarantine (cuarentena/spam)', none:'none (solo monitorización, no bloquea nada)'}[dmarc.policy] || dmarc.policy || 'desconocida';
      out.findings.push({sev: dmarc.policy==='none'?'low':'ok', dim:'authenticity', id:'email.dmarc_published', confidence:1, evidence:{domain:fromDomain, policy:dmarc.policy, domainQueried:dmarc.domainQueried, orgFallback:!!dmarc.orgFallback, layer:'dns_policy_published', verifiedByVigia:false}, title:`Registro DMARC publicado (política: ${policyLabel})`, desc:'DMARC exige que el dominio del "From" esté alineado con el que validó SPF o DKIM. Una política "none" solo monitoriza sin bloquear correo falsificado, así que ofrece poca protección real.' + (dmarc.orgFallback ? ` El registro está en el dominio organizativo (${dmarc.domainQueried}), no en "${fromDomain}", como permite RFC 7489.` : '') + ' Que el dominio publique una política no significa que Vigía haya evaluado este mensaje contra ella.'});
    } else if(!dmarc.error){
      out.findings.push({sev:'med', dim:'authenticity', id:'email.dmarc_missing', confidence:1, evidence:{domain:fromDomain}, title:`"${fromDomain}" no publica ningún registro DMARC`, desc:'Sin DMARC, aunque SPF o DKIM existan, no hay una política clara sobre qué hacer con el correo que no los cumple. Queda a criterio de cada servidor receptor.'});
    }
  }

  const dkimHeaders = getHeaders(headers, 'DKIM-Signature');
  const dkimVerifications = [];
  if(!dkimHeaders.length){
    out.findings.push({sev:'med', dim:'authenticity', id:'email.dkim_missing', confidence:1, evidence:{layer:'not_present'}, title:'Sin cabecera DKIM-Signature', desc:'El mensaje no lleva firma DKIM (o se perdió al exportarlo/reenviarlo). Sin DKIM no hay forma de comprobar criptográficamente que el contenido no se alteró en tránsito.'});
  } else {
    for(const [idx, dkimVal] of dkimHeaders.entries()){
      if(idx >= 3){ dkimVerifications.push(undefined); continue; } // se verifican las 3 primeras firmas; el resto queda "no verificada"
      const dk = await verifyDkimSignature(headers, bodyText, dkimVal, { op });
      dkimVerifications.push(dk);
      const dom = dk.domain || dk.tags.d || null;
      const al = evaluateDomainAlignment(fromDomain, dom);
      const receiverPass = !!(ar && ar.entries.some(e=>e.method === 'dkim' && e.result === 'pass' && (!dom || (domainOfProp(e.props['header.d']) || domainOfProp(e.props['header.i']) || dom) === dom)));
      if(dk.status === 'verification_unavailable'){
        out.findings.push({sev:'low', dim:'authenticity', id:'email.dkim_unverifiable', confidence:1, evidence:{domain:dk.tags.d||null, reason:dk.reason, reasonCode:dk.reasonCode, layer:'verification_unavailable'}, title:`Firma DKIM (d=${dk.tags.d||'?'}): no se pudo verificar aquí`, desc: dk.reason + ' Esto no significa que sea inválida, solo que esta comprobación concreta no cubre ese caso.'});
      } else if(dk.status === 'vigia_verified'){
        const aligned = !!al.relaxed;
        const notes = [
          aligned ? `Además, d= (${dom}) pertenece al mismo dominio registrable que el From visible (${fromDomain||'?'}).` : `Pero d= (${dom}) es un dominio distinto del From visible (${fromDomain||'sin From reconocible'}): la firma acredita que ese dominio firmó el mensaje, no que "${fromDomain||'el remitente visible'}" lo enviara. No es un riesgo por sí sola (los servicios de envío firman con su propio dominio), pero tampoco autentica al remitente visible.`,
          dk.signsFrom ? '' : 'La firma NO cubre la cabecera From: no protege el remitente visible.',
          dk.bodyLengthLimited ? (dk.unsignedTail ? 'Usa l= y hay contenido tras el límite firmado: ese tramo no está protegido.' : 'Usa l= (límite de longitud del cuerpo).') : '',
          dk.keyTesting ? 'La clave está marcada en modo de pruebas (t=y).' : '',
        ].filter(Boolean).join(' ');
        out.findings.push({sev: aligned ? 'ok' : 'low', dim:'authenticity', id:'email.dkim_valid', confidence:1, evidence:{domain:dom, selector:dk.selector, layer:'vigia_verified', aligned, alignedStrict: al.strict, signsFrom:dk.signsFrom, bodyLengthLimited:dk.bodyLengthLimited, unsignedTail:dk.unsignedTail, identityConclusion:'not_established', originalSev:'ok', changeNote:'v197: sev ok solo si d= está alineado con el From; una firma válida de otro dominio pasa a low porque no autentica al remitente visible'}, title: aligned ? `Firma DKIM válida — verificada por Vigía (d=${dom}, selector ${dk.selector})` : `Firma DKIM válida de un dominio distinto del remitente visible (d=${dom}, selector ${dk.selector}; From: ${fromDomain||'?'})`, desc:`La firma criptográfica se ha verificado AQUÍ por Vigía contra la clave pública publicada en el DNS del dominio firmante, y el hash del cuerpo coincide: lo firmado no se ha modificado desde que se firmó. ${notes} Una firma válida NO demuestra que el remitente sea legítimo: un atacante puede firmar correctamente mensajes de sus propios dominios, incluidos dominios parecidos a los de una marca.`});
      } else { // verification_failed
        const f = dk.failure;
        if(f === 'signature_expired'){
          out.findings.push({sev:'low', dim:'authenticity', id:'email.dkim_expired', confidence:0.9, evidence:{domain:dom, expiration:dk.sig.expiration, layer:'verification_failed', failure:f, cryptoValid:true}, title:`Firma DKIM criptográficamente coherente pero caducada (d=${dom||'?'})`, desc:`La firma y el hash del cuerpo son coherentes con la clave publicada, pero la firma declara una caducidad (x=) anterior a hoy. Con correos antiguos es normal; desde aquí no se puede saber si estaba vigente cuando se recibió.`});
        } else if(f === 'timestamp_in_future'){
          out.findings.push({sev:'med', dim:'authenticity', id:'email.dkim_timestamp_future', confidence:0.8, evidence:{domain:dom, timestamp:dk.sig.timestamp, layer:'verification_failed', failure:f}, title:`Firma DKIM con fecha de firma en el futuro (d=${dom||'?'})`, desc:'La firma declara haberse creado (t=) después del momento actual: reloj mal configurado en el firmante o firma manipulada.'});
        } else {
          const contradiction = receiverPass;
          const bodyIssue = f === 'body_hash_mismatch' || f === 'body_shorter_than_l';
          out.findings.push({sev: (contradiction || !(bodyIssue || f === 'signature_mismatch')) ? 'med' : 'high', dim:'authenticity', id:'email.dkim_invalid', confidence:0.9, evidence:{domain:dom, bodyHashMatch:dk.bodyHashMatch, failure:f, layer:'verification_failed', receiverDeclaredPass:receiverPass, originalSev:'high', changeNote:'v197: baja a med si el receptor declaró dkim=pass (lo más probable es una alteración del texto al copiarlo, no una manipulación)'}, title:`La firma DKIM no es válida (d=${dom||'?'})`, desc: (bodyIssue ? 'El hash del cuerpo no coincide con el firmado. El contenido pudo modificarse después de firmarse. Nota: si copiaste/pegaste el correo, esto también puede deberse a cambios en los saltos de línea o en la codificación al exportar; contrástalo con el original si es posible.' : (f === 'signature_mismatch' ? 'La firma criptográfica no coincide con la clave pública publicada por el dominio, indicio de manipulación o de una cabecera copiada/incompleta.' : (dk.reason || 'La clave publicada no permite validar esta firma.'))) + (contradiction ? ' Ojo: el servidor receptor declaró dkim=pass; la comprobación local de Vigía difiere, y lo más probable es que el texto se haya alterado al copiarlo o exportarlo.' : '')});
        }
      }
    }
  }
  out.evidence = buildEmailAuthEvidence(headers, { fromDomain, returnDomain, dmarcRecord: dmarcRec, dkimVerifications });
  out.layersHtml = renderAuthLayersHtml(out.evidence);
  return out;
}
// A partir de los hallazgos de runFullEmailAuthCheck(), qué mecanismos (SPF/DKIM/DMARC)
// quedaron en mal estado — para el widget "Fallos de autenticación" del Centro de Inteligencia.
function extractAuthFailTags(findings){
  const fails = new Set();
  (findings||[]).forEach(f=>{
    if(f.sev!=='high' && f.sev!=='med') return;
    if(/^SPF /.test(f.title) || /no publica ningún registro SPF/.test(f.title)) fails.add('SPF');
    if(/^DKIM /.test(f.title) || /firma DKIM no es válida/.test(f.title) || /Sin cabecera DKIM-Signature/.test(f.title) || /Firma DKIM con fecha de firma en el futuro/.test(f.title)) fails.add('DKIM');
    if(/^DMARC /.test(f.title) || /no publica ningún registro DMARC/.test(f.title)) fails.add('DMARC');
  });
  return [...fails];
}
document.addEventListener('click', async (e)=>{
  const btn = e.target.closest('.email-auth-btn');
  if(btn){
    const uid = btn.dataset.uid;
    const box = document.getElementById('auth-' + uid);
    const run = VigiaRuns.child(btn, { box, busyHtml:'<span class="spinner" aria-hidden="true"></span> consultando DNS y verificando…', label:'Autenticidad del remitente' });   // v234
    if(!run) return;
    const _op = run.privOp('Autenticidad del remitente (SPF, DKIM, DMARC)');
    try{
      const res = await run.guard(runFullEmailAuthCheck(uid, _op));
      run.check();
      recordExternalCheck(emailAuthCache[uid] && emailAuthCache[uid].reportUid, 'email.auth', res && res.findings.length && !res.findings.some(limitsCoverage) ? 'completed' : 'partial');
      box.innerHTML = (res && res.findings.length ? renderFindings(res.findings, 'email') : '<p class="hint">No se pudo determinar nada adicional (sin dominio de remitente reconocible).</p>') + ((res && res.extraHtml) || '');
      const layersBox = document.getElementById('auth-layers-' + uid);
      if(layersBox && res && res.layersHtml) layersBox.innerHTML = res.layersHtml; // v197: la tabla de 3 capas se actualiza con lo que Vigía SÍ ha verificado
      const authFail = res ? extractAuthFailTags(res.findings) : [];
      const ctx = emailAuthCache[uid];
      if(authFail.length && ctx && ctx.historyTs) augmentHistoryEntry(ctx.historyTs, {authFail});
    }catch(err){
      if(run.isStale(err)) return;
      if(!isPrivacyBlockError(err)) recordExternalCheck(emailAuthCache[uid] && emailAuthCache[uid].reportUid, 'email.auth', 'failed', 'La verificación SPF/DKIM/DMARC falló');
      if(isPrivacyBlockError(err)) box.innerHTML = '<p class="hint">' + escapeHtml(err.message) + '.</p>'; else box.innerHTML = `<p class="hint">No se pudo completar la verificación (${escapeHtml(err.message||'error de red')}). No es una señal sobre el correo: el servicio DNS consultado no ha respondido aquí. El análisis del cuerpo y remitente de más arriba no depende de esto y sigue siendo válido.</p>`;
    } finally {
      run.end();
    }
    return;
  }
  const hopBtn = e.target.closest('.hop-geo-btn');
  if(hopBtn){
    const ip = decodeURIComponent(hopBtn.dataset.ip);
    const box = document.getElementById(hopBtn.dataset.target);
    const run = VigiaRuns.child(hopBtn, { box, busyHtml:'…', cancel:false, restore:false, label:'Geolocalización del salto' });   // v234
    if(!run) return;
    try{
      const geo = await run.guard(lookupIpGeoInfo(ip, run.privOp('Geolocalización de un salto · ' + ip)));
      run.check();
      const parts = [geo.city, geo.region, geo.country_name].filter(Boolean).join(', ');
      box.innerHTML = `${escapeHtml(parts || 'ubicación desconocida')}${geo.org?' · '+escapeHtml(geo.org):''}${escapeHtml(networkTypeSuffix(geo.asn, geo.org))}`;
    }catch(err){
      if(run.isStale(err)) return;
      if(isPrivacyBlockError(err)) box.innerHTML = '<p class="hint">' + escapeHtml(err.message) + '.</p>'; else box.innerHTML = `No se pudo geolocalizar (${escapeHtml(err.message||'error')})`;
    } finally {
      const keep = run.alive(); run.end();
      if(keep) hopBtn.style.display = 'none';   // solo si la consulta terminó de verdad; una cancelada deja el botón para reintentar
    }
  }
});

/* ---------------- Análisis del correo (texto/cabeceras) ---------------- */
/* ---------------- Punto A del experto (extensión de Correo): árbol MIME real ----------------
   Hasta ahora el motor trataba el .eml entero como un bloque de texto plano: los adjuntos solo
   se detectaban si su nombre aparecía literalmente en el texto, y los enlaces se buscaban con
   una regex sobre TODO el bloque bruto. Eso tiene un bug real con quoted-printable (muy común):
   una URL larga puede partirse en dos líneas con un salto suave ("...verylongp=\r\nath") y la
   regex antigua la pierde por completo al no decodificar antes de buscar.
   Este parser construye el árbol real (multipart/mixed → multipart/alternative → text/plain +
   text/html, adjuntos aparte), decodificando cada parte según su Content-Transfer-Encoding antes
   de analizar nada dentro. Los hallazgos nuevos ya llevan campos estructurados de la Fase 2
   (id/dim/confidence/evidence, punto 15 del experto) en vez de depender solo del título. */

/* =========================================================================
   v197 — Parser MIME tolerante (documento "Mejoras del motor de correo v196→v197", secciones 5, 6 y 8).
   Sustituye las funciones de v196 del mismo nombre, conservando su forma de salida (type, isMultipart, children,
   filename, contentType, transferEncoding, isAttachment, decoded) y AÑADIENDO al nodo el contexto que necesitan los
   módulos posteriores: partId/parentId/depth estables, disposición, filename normalizado y original, charset,
   tamaño, contexto (body | html | inline | attachment | nested_message) y anomalías de parsing.
   Principios: (1) nunca lanza: cada parte se procesa aislada y un fallo solo marca esa parte; (2) no ejecuta ni
   interpreta contenido: solo decodifica bytes y busca cadenas; (3) registra cada anomalía y continúa con lo
   recuperable; (4) límites de profundidad y de nº de nodos contra mensajes patológicos.
   ========================================================================= */
const MIME_LIMITS = { maxDepth: 10, maxNodes: 400 };
const MIME_TEXTLIKE_EXT = /^(txt|html?|xhtml|xml|svg|csv|tsv|json|ics|vcf|url|eml|js|vbs|vbe|bat|cmd|ps1|hta|wsf|md|log)$/i;
function mimeAnomaly(list, code, detail){
  const a = { code };
  if(detail !== undefined && detail !== null) a.detail = String(detail).slice(0, 200);
  list.push(a);
}
function binStringToBytes(s){ const b = new Uint8Array(s.length); for(let i=0;i<s.length;i++) b[i] = s.charCodeAt(i) & 255; return b; }
function bytesToBinString(bytes){
  let out = '';
  for(let i=0;i<bytes.length;i+=8192) out += String.fromCharCode.apply(null, bytes.subarray(i, i+8192));
  return out;
}
// Bytes → texto con el charset declarado. Charset desconocido o bytes no decodificables limpiamente: se recupera
// lo posible (UTF-8 con sustitución) y se REGISTRA la anomalía; nunca lanza.
function decodeBytesWithCharset(bytes, charset, anomalies, where){
  const an = anomalies || [];
  const label = String(charset||'utf-8').trim().replace(/^["']|["']$/g,'').toLowerCase().replace(/\*.*$/,'') || 'utf-8';
  let strict;
  try{ strict = new TextDecoder(label, { fatal:true }); }
  catch(e){
    mimeAnomaly(an, 'unknown_charset', label + (where ? ' @' + where : ''));
    try{ return new TextDecoder('utf-8').decode(bytes); }catch(_){ return bytesToBinString(bytes); }
  }
  try{ return strict.decode(bytes); }
  catch(e){
    mimeAnomaly(an, 'charset_decode_errors', label + (where ? ' @' + where : ''));
    try{ return new TextDecoder(label).decode(bytes); }catch(_){ return bytesToBinString(bytes); }
  }
}
function utf8BytesOf(s){ return new TextEncoder().encode(String(s)); }
// Quoted-printable → bytes. Tolera "=" sueltos, hex inválido, saltos suaves con espacios finales y "=" final truncado.
function qpDecodeToBytes(str, anomalies){
  const s = String(str), out = [];
  let malformed = 0;
  for(let i=0;i<s.length;i++){
    const cp = s.codePointAt(i);
    if(cp > 0xFFFF) i++;
    if(cp === 61){ // "="
      const a = s[i+1], b = s[i+2];
      if(a === '\r' && b === '\n'){ i += 2; continue; }
      if(a === '\n'){ i += 1; continue; }
      if(a !== undefined && b !== undefined && /^[0-9A-Fa-f]$/.test(a) && /^[0-9A-Fa-f]$/.test(b)){ out.push(parseInt(a+b, 16)); i += 2; continue; }
      const soft = /^[ \t]+\r?\n/.exec(s.slice(i+1, i+65));
      if(soft){ i += soft[0].length; continue; }
      malformed++;
      if(i < s.length-1) out.push(61); // "=" literal (si es el último carácter, truncado: se descarta)
      continue;
    }
    if(cp < 128){ out.push(cp); continue; }
    utf8BytesOf(String.fromCodePoint(cp)).forEach(x=>out.push(x));
  }
  if(malformed) mimeAnomaly(anomalies || [], 'quoted_printable_malformed', malformed + ' secuencia(s)');
  return Uint8Array.from(out);
}
// Compat con v196 (devolvía una cadena binaria).
function decodeQuotedPrintable(str){ return bytesToBinString(qpDecodeToBytes(str, [])); }
// base64 tolerante: ignora espacios, descarta caracteres inesperados (si son pocos), arregla relleno y cuarteto truncado.
// Devuelve null si el contenido NO parece base64 (para no fabricar basura a partir de texto plano).
function b64DecodeTolerant(str, anomalies){
  const an = anomalies || [];
  let s = String(str).replace(/\s+/g, '');
  if(!s) return new Uint8Array(0);
  const invalid = s.replace(/[A-Za-z0-9+\/=]/g, '');
  // un base64 real no tiene espacios ENTRE palabras dentro de una línea: si los hay junto a caracteres inválidos es texto
  if(invalid.length){
    const wordy = /\S[ \t]+\S/.test(String(str).slice(0, 4000)); // (lineal; solo se evalúa si hay caracteres inválidos)
    if(invalid.length > s.length * 0.2 || wordy){ mimeAnomaly(an, 'base64_not_base64', invalid.length + ' de ' + s.length + ' caracteres no son base64'); return null; }
    mimeAnomaly(an, 'base64_invalid_chars', invalid.length + ' carácter(es) descartado(s)');
    s = s.replace(/[^A-Za-z0-9+\/=]/g, '');
  }
  const eq = s.indexOf('=');
  if(eq >= 0){
    if(s.slice(eq).replace(/=/g,'').length) mimeAnomaly(an, 'base64_data_after_padding');
    s = s.slice(0, eq);
  }
  const rem = s.length % 4;
  if(rem === 1){ s = s.slice(0, -1); mimeAnomaly(an, 'base64_truncated', 'último cuarteto incompleto'); }
  else if(rem !== 0 && eq < 0) mimeAnomaly(an, 'base64_missing_padding_or_truncated');
  s += '='.repeat((4 - s.length % 4) % 4);
  try{ return binStringToBytes(atob(s)); }
  catch(e){ mimeAnomaly(an, 'base64_decode_failed'); return null; }
}
// RFC 2047: =?charset?B|Q?...?=. Palabras codificadas ADYACENTES: el espacio entre ellas se descarta (§6.2).
function decodeMimeEncodedWord(str, anomalies){
  const s = String(str), an = anomalies || [];
  if(s.indexOf('=?') < 0) return s;
  const EW = /=\?([^?\s]{1,64})\?([BbQq])\?([^?\s]*)\?=/g;
  let out = '', last = 0, prevEnd = -1, m;
  while((m = EW.exec(s))){
    const between = s.slice(last, m.index);
    if(!(prevEnd === last && /^\s+$/.test(between))) out += between;
    const charset = m[1].replace(/\*.*$/, '');
    let bytes;
    if(/b/i.test(m[2])) bytes = b64DecodeTolerant(m[3], an) || new Uint8Array(0);
    else bytes = qpDecodeToBytes(m[3].replace(/_/g, ' '), an);
    out += decodeBytesWithCharset(bytes, charset, an, 'encoded-word');
    last = prevEnd = EW.lastIndex;
  }
  return out + s.slice(last);
}
function percentDecodeToBytes(s, anomalies){
  const out = []; let bad = 0;
  for(let i=0;i<s.length;i++){
    const c = s[i];
    if(c === '%' && /^[0-9A-Fa-f]{2}$/.test(s.slice(i+1, i+3))){ out.push(parseInt(s.slice(i+1, i+3), 16)); i += 2; continue; }
    if(c === '%') bad++;
    utf8BytesOf(String.fromCodePoint(s.codePointAt(i))).forEach(x=>out.push(x));
    if(s.codePointAt(i) > 0xFFFF) i++;
  }
  if(bad) mimeAnomaly(anomalies, 'bad_percent_encoding', bad + ' secuencia(s)');
  return Uint8Array.from(out);
}
/* Parámetros de una cabecera MIME (Content-Type / Content-Disposition), con:
   - cadenas entrecomilladas (con ";" y \" escapados dentro), sin comillas de cierre (se recupera hasta el siguiente ";"),
   - RFC 2231: filename*=UTF-8''..., continuaciones filename*0=, filename*0*=..., filename*1*=..., con su charset,
   - precedencia de la forma extendida (name*) sobre la simple (name).
   Devuelve { value, params, raw } y añade anomalías a la lista recibida. */
function parseMimeParams(rawHeader, anomalies){
  const an = anomalies || [];
  const s = String(rawHeader || ''), n = s.length;
  const semi = s.indexOf(';');
  const value = (semi < 0 ? s : s.slice(0, semi)).trim();
  let p = semi < 0 ? n : semi + 1;
  const list = [];
  while(p < n){
    while(p < n && /[\s;]/.test(s[p])) p++;
    if(p >= n) break;
    let q = p;
    while(q < n && s[q] !== '=' && s[q] !== ';') q++;
    if(q >= n || s[q] === ';'){ const bare = s.slice(p, q).trim(); if(bare) mimeAnomaly(an, 'param_without_value', bare.slice(0,40)); p = q + 1; continue; }
    const name = s.slice(p, q).trim().toLowerCase();
    p = q + 1;
    while(p < n && (s[p] === ' ' || s[p] === '\t')) p++;
    let val;
    if(s[p] === '"'){
      const startQuote = p; p++;
      let buf = '', closed = false;
      while(p < n){
        const c = s[p];
        // solo \" y \\ son escapes; una barra suelta (rutas de Windows sin escapar, muy habituales en nombres de adjuntos) es literal
        if(c === '\\' && p + 1 < n && (s[p+1] === '"' || s[p+1] === '\\')){ buf += s[p+1]; p += 2; continue; }
        if(c === '"'){ closed = true; p++; break; }
        buf += c; p++;
      }
      if(!closed){
        mimeAnomaly(an, 'unterminated_quoted_string', name);
        const semi2 = buf.indexOf(';');
        if(semi2 >= 0){ p = startQuote + 1 + semi2; buf = buf.slice(0, semi2); }
        buf = buf.trim();
      }
      val = buf;
    } else {
      let q2 = p; while(q2 < n && s[q2] !== ';') q2++;
      val = s.slice(p, q2).trim(); p = q2;
    }
    list.push({ name, val });
  }
  // RFC 2231
  const plain = {}, ext = {};
  for(const { name, val } of list){
    const m = /^([^*]+)(?:\*(\d+))?(\*)?$/.exec(name);
    if(!m || (m[2] === undefined && m[3] === undefined)){
      if(name in plain) mimeAnomaly(an, 'duplicate_param', name); else plain[name] = val;
    } else {
      const base = m[1];
      ext[base] = ext[base] || { single: null, segs: {} };
      if(m[2] === undefined) ext[base].single = val;
      else ext[base].segs[parseInt(m[2], 10)] = { enc: !!m[3], val };
    }
  }
  const params = Object.assign({}, plain);
  for(const base of Object.keys(ext)){
    const e = ext[base];
    let bytes = [], charset = '';
    const parseEnc = (v)=>{
      const mm = /^([^']*)'([^']*)'([\s\S]*)$/.exec(v);
      if(!mm){ mimeAnomaly(an, 'rfc2231_bad_syntax', base); return v; }
      charset = mm[1] || charset; return mm[3];
    };
    if(e.single !== null){
      percentDecodeToBytes(parseEnc(e.single), an).forEach(x=>bytes.push(x));
    }
    const idxs = Object.keys(e.segs).map(Number).sort((a,b)=>a-b);
    if(idxs.length){
      if(idxs[0] !== 0 || idxs.some((v,i)=>v !== i)) mimeAnomaly(an, 'rfc2231_missing_segment', base + ': ' + idxs.join(','));
      idxs.forEach((i, k)=>{
        const seg = e.segs[i];
        if(seg.enc){
          const v = (k === 0 && i === 0) ? parseEnc(seg.val) : seg.val;
          percentDecodeToBytes(v, an).forEach(x=>bytes.push(x));
        } else utf8BytesOf(seg.val).forEach(x=>bytes.push(x));
      });
    }
    params[base] = decodeBytesWithCharset(Uint8Array.from(bytes), charset || 'utf-8', an, 'rfc2231:' + base);
  }
  return { value, params, raw: list };
}
// Compat con v196: { type, params }. Añade invalid:true cuando el tipo no tiene forma tipo/subtipo.
function parseMimeContentType(raw, anomalies){
  if(!raw) return { type: 'text/plain', params: {}, invalid: false };
  const r = parseMimeParams(raw, anomalies);
  const type = r.value.toLowerCase();
  if(!/^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/.test(type)){
    if(anomalies) mimeAnomaly(anomalies, 'invalid_content_type', r.value.slice(0, 60));
    return { type: 'text/plain', params: r.params, invalid: true };
  }
  return { type, params: r.params, invalid: false };
}
// Decodifica según Content-Transfer-Encoding. Desconocido/ausente → identidad; "base64" que no lo es → identidad.
function decodeMimeBodyBytes(body, cteRaw, anomalies){
  const enc = String(cteRaw || '').trim().toLowerCase().replace(/[\s(].*$/, '');
  const identity = ()=>({ bytes: utf8BytesOf(body), effective: 'identity', text: body });
  if(enc === 'base64'){
    const b = b64DecodeTolerant(body, anomalies);
    if(b) return { bytes: b, effective: 'base64' };
    return identity();
  }
  if(enc === 'quoted-printable') return { bytes: qpDecodeToBytes(body, anomalies), effective: 'quoted-printable' };
  if(enc === '' || enc === '7bit' || enc === '8bit' || enc === 'binary') return identity();
  mimeAnomaly(anomalies, 'unknown_transfer_encoding', enc.slice(0, 40));
  return identity();
}
// Compat con v196: cadena binaria decodificada.
function decodeMimePartBody(body, encoding){
  const r = decodeMimeBodyBytes(body, encoding, []);
  return r.effective === 'identity' ? body : bytesToBinString(r.bytes);
}
function parseMimeHeaderBlock(block, anomalies){
  const an = anomalies || [];
  const headers = [];
  for(const line of String(block).split(/\r?\n/)){
    if(!line) continue;
    if(/^[ \t]/.test(line)){
      if(headers.length) headers[headers.length-1].value += ' ' + line.trim();
      else mimeAnomaly(an, 'orphan_continuation_line', line.trim().slice(0, 40));
      continue;
    }
    const m = line.match(/^([^:\s]+)\s*:\s?(.*)$/);
    if(m){ if(/\s:/.test(line.slice(0, m[1].length + 2))) mimeAnomaly(an, 'space_before_colon', m[1]); headers.push({ name: m[1], value: m[2] }); }
    else mimeAnomaly(an, 'malformed_header_line', line.slice(0, 40));
  }
  return headers;
}
function splitMimeHeaderBody(chunk, anomalies){
  if(/^\r?\n/.test(chunk)) return { headerBlock: '', body: chunk.replace(/^\r?\n/, '') };
  const m = /\r?\n\r?\n/.exec(chunk);
  if(m) return { headerBlock: chunk.slice(0, m.index), body: chunk.slice(m.index + m[0].length) };
  const first = chunk.split(/\r?\n/, 1)[0];
  if(/^[^:\s]+\s*:/.test(first)) return { headerBlock: chunk, body: '' };
  mimeAnomaly(anomalies, 'part_without_headers');
  return { headerBlock: '', body: chunk };
}
/* Delimitadores multipart: solo cuentan las líneas que EMPIEZAN por --boundary (RFC 2046); una mención a mitad de
   línea no parte nada. Si el boundary declarado no aparece (ausente, truncado o inconsistente), se intenta recuperar
   a partir de las líneas "--token" del propio cuerpo. Sin cierre final, la última parte llega hasta el final. */
function splitMimeMultipartEx(body, boundary, anomalies){
  const text = String(body);
  const findMarks = (b)=>{
    const esc = b.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp('(?:^|\\r?\\n)--' + esc + '(--)?[ \\t]*(?=\\r?\\n|$)', 'g');
    const marks = []; let m;
    while((m = re.exec(text))){
      marks.push({ start: m.index, end: re.lastIndex, close: !!m[1] });
      if(marks.length > 2000) break;
      if(m[0].length === 0) re.lastIndex++;
    }
    return marks;
  };
  let used = boundary || null, marks = boundary ? findMarks(boundary) : [], recovered = false;
  if(!marks.length){
    const cand = {}; let mm;
    const lineRe = /(?:^|\r?\n)--([!-~]{3,70}?)(--)?[ \t]*(?=\r?\n|$)/g;
    while((mm = lineRe.exec(text))){ cand[mm[1]] = (cand[mm[1]] || 0) + 1; if(mm[0].length === 0) lineRe.lastIndex++; }
    let best = null;
    for(const tok of Object.keys(cand)){
      const related = boundary && (tok.startsWith(boundary) || boundary.startsWith(tok));
      const score = (related ? 1000 : 0) + cand[tok];
      if((related || cand[tok] >= 2) && (!best || score > best.score)) best = { tok, score };
    }
    if(best){
      used = best.tok; marks = findMarks(used); recovered = true;
      mimeAnomaly(anomalies, boundary ? 'boundary_mismatch_recovered' : 'boundary_missing_recovered', boundary ? ('declarado "' + boundary.slice(0,40) + '", usado "' + used.slice(0,40) + '"') : ('usado "' + used.slice(0,40) + '"'));
    }
  }
  if(!marks.length) return { parts: [], closed: false, boundaryUsed: null, recovered: false };
  const parts = []; let closed = false;
  for(let i=0;i<marks.length;i++){
    const mk = marks[i];
    if(mk.close){ closed = true; break; }
    let cs = mk.end;
    if(text.slice(cs, cs+2) === '\r\n') cs += 2; else if(text[cs] === '\n') cs += 1;
    const next = marks[i+1];
    parts.push(text.slice(cs, next ? next.start : text.length));
  }
  if(!closed) mimeAnomaly(anomalies, 'multipart_not_closed');
  return { parts, closed, boundaryUsed: used, recovered };
}
function splitMimeMultipart(body, boundary){ return splitMimeMultipartEx(body, boundary, []).parts; }
function normalizeAttachmentFilename(name, anomalies){
  let n = String(name);
  if(/[\u0000-\u001f\u007f]/.test(n)){ mimeAnomaly(anomalies, 'control_chars_in_filename'); n = n.replace(/[\u0000-\u001f\u007f]/g, ''); }
  if(/[\\/]/.test(n)){ mimeAnomaly(anomalies, 'path_in_filename', n.slice(0, 60)); n = n.split(/[\\/]/).pop(); }
  if(/[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]/.test(n)) mimeAnomaly(anomalies, 'bidi_or_invisible_chars_in_filename');
  return n.trim();
}
function newMimeCtx(){ return { count: 0, all: [] }; }
function parseMimeNode(headers, body, depth, meta){
  meta = meta || {};
  const ctx = meta.ctx || newMimeCtx();
  const partId = meta.partId || '0';
  const anomalies = (meta.preAnomalies || []).slice(); // anomalías de la lectura de SUS cabeceras (hechas por el padre)
  const node = { partId, parentId: meta.parentId === undefined ? null : meta.parentId, nestedIn: meta.nestedIn || null, depth, headers: headers || [], anomalies,
    type: 'text/plain', contentType: 'text/plain', isMultipart: false, isMessage: false, children: [], filename: '', filenameOriginal: '',
    disposition: '', transferEncoding: '7bit', charset: '', size: 0, context: 'body', role: 'body', isAttachment: false, textLike: false, contentId: '', decoded: '', text: null };
  const finish = ()=>{ anomalies.forEach(a=>ctx.all.push(Object.assign({ partId }, a))); return node; };
  ctx.count++;
  if(ctx.count > MIME_LIMITS.maxNodes){ mimeAnomaly(anomalies, 'node_limit_reached', MIME_LIMITS.maxNodes); node.decoded = ''; node.text = ''; return finish(); }
  try{
    ['Content-Type','Content-Transfer-Encoding','Content-Disposition'].forEach(h=>{ if(getHeaders(headers, h).length > 1) mimeAnomaly(anomalies, 'duplicate_header', h.toLowerCase()); });
    const ctRaw = getHeaderValue(headers, 'Content-Type');
    const cdRaw = getHeaderValue(headers, 'Content-Disposition');
    const cteRaw = getHeaderValue(headers, 'Content-Transfer-Encoding');
    const ct = parseMimeContentType(ctRaw, anomalies);
    const cd = parseMimeParams(cdRaw || '', anomalies);
    node.disposition = (cd.value || '').toLowerCase();
    node.contentId = (getHeaderValue(headers, 'Content-ID') || '').trim();
    node.transferEncoding = (cteRaw || '7bit').toLowerCase();
    node.charset = (ct.params.charset || '').toLowerCase();

    // nombre de archivo: Content-Disposition (filename / filename*) y, si falta, Content-Type (name / name*)
    let fnRaw = '', fnFrom = null;
    if(cd.params.filename){ fnRaw = cd.params.filename; fnFrom = cd; }
    else if(ct.params.name){ fnRaw = ct.params.name; fnFrom = { raw: parseMimeParams(ctRaw, []).raw }; }
    if(fnRaw){
      const key = cd.params.filename ? 'filename' : 'name';
      const rawParts = (fnFrom.raw || []).filter(p=>p.name === key || p.name.startsWith(key + '*'));
      node.filenameOriginal = rawParts.length === 1 && rawParts[0].name === key ? rawParts[0].val : rawParts.map(p=>p.name + '=' + p.val).join('; ');
      node.filename = normalizeAttachmentFilename(decodeMimeEncodedWord(fnRaw, anomalies), anomalies);
    }
    let type = ct.type;
    if(ct.invalid) type = (/attachment/i.test(cdRaw || '') || node.filename) ? 'application/octet-stream' : 'text/plain';
    node.type = type; node.contentType = type;
    node.isAttachment = /attachment/i.test(cdRaw || '') || (!!node.filename && !type.startsWith('text/'));

    // ---- multipart ----
    if(type.startsWith('multipart/')){
      if(depth >= MIME_LIMITS.maxDepth){
        mimeAnomaly(anomalies, 'depth_limit_reached', depth);
      } else {
        const boundary = ct.params.boundary;
        if(!boundary) mimeAnomaly(anomalies, 'boundary_missing');
        const sp = splitMimeMultipartEx(body, boundary, anomalies);
        if(sp.parts.length){
          node.isMultipart = true; node.isAttachment = false; node.role = 'multipart'; node.context = 'multipart';
          sp.parts.forEach((chunk, idx)=>{
            if(ctx.count >= MIME_LIMITS.maxNodes){ if(!anomalies.some(a=>a.code === 'node_limit_reached')) mimeAnomaly(anomalies, 'node_limit_reached', MIME_LIMITS.maxNodes); return; } // límite de partes: el resto se ignora
            const childId = partId + '.' + (idx + 1);
            const childMeta = { ctx, partId: childId, parentId: partId, nestedIn: node.nestedIn, preAnomalies: [] };
            try{
              const hb = splitMimeHeaderBody(chunk, childMeta.preAnomalies);
              const ch = parseMimeNode(parseMimeHeaderBlock(hb.headerBlock, childMeta.preAnomalies), hb.body, depth + 1, childMeta);
              node.children.push(ch);
            }catch(e){
              const errAn = []; mimeAnomaly(errAn, 'part_parse_error', e && e.message);
              const errNode = Object.assign({}, node, { partId: childId, parentId: partId, depth: depth + 1, isMultipart: false, children: [], anomalies: errAn, type: 'text/plain', contentType: 'text/plain', decoded: '', text: '', filename: '', isAttachment: false, role: 'body', context: node.nestedIn ? 'nested_message' : 'body' });
              errAn.forEach(a=>ctx.all.push(Object.assign({ partId: childId }, a)));
              node.children.push(errNode);
            }
          });
          return finish();
        }
        mimeAnomaly(anomalies, 'multipart_unparseable');
        mimeAnomaly(anomalies, 'multipart_treated_as_text');
      }
      type = 'text/plain'; node.type = type; node.contentType = type;
    }

    // ---- message/rfc822: correo completo anidado ----
    if((type === 'message/rfc822' || type === 'message/global') && depth < MIME_LIMITS.maxDepth){
      const enc = decodeMimeBodyBytes(body, cteRaw, anomalies);
      const innerText = enc.effective === 'identity' ? body : decodeBytesWithCharset(enc.bytes, 'utf-8', anomalies, 'message/rfc822');
      const parsed = parseAllHeaders(innerText);
      if(!parsed.headers.length) mimeAnomaly(anomalies, 'nested_message_without_headers');
      const inner = parseMimeNode(parsed.headers, parsed.headers.length ? parsed.bodyText : innerText, depth + 1, { ctx, partId: partId + '.1', parentId: partId, nestedIn: partId });
      node.isMessage = true; node.children = [inner]; node.role = 'nested_message'; node.context = 'nested_message';
      node.message = { headers: parsed.headers, root: inner, subject: decodeMimeEncodedWord(getHeaderValue(parsed.headers, 'Subject'), []), from: decodeMimeEncodedWord(getHeaderValue(parsed.headers, 'From'), []) };
      node.decoded = innerText; node.text = innerText; node.size = utf8BytesOf(innerText).length;
      return finish();
    }
    if(type.startsWith('message/') && depth >= MIME_LIMITS.maxDepth) mimeAnomaly(anomalies, 'depth_limit_reached', depth);

    // ---- hoja ----
    const enc = decodeMimeBodyBytes(body, cteRaw, anomalies);
    node.size = enc.bytes.length;
    node.decoded = enc.effective === 'identity' ? body : bytesToBinString(enc.bytes);
    const ext = (node.filename.match(/\.([a-z0-9]+)$/i) || [])[1] || '';
    node.textLike = type.startsWith('text/') || type.startsWith('message/') || /^application\/(xml|json|javascript|x-javascript|xhtml\+xml)$/.test(type) || (!!ext && MIME_TEXTLIKE_EXT.test(ext));
    if(node.textLike) node.text = enc.effective === 'identity' ? enc.text : decodeBytesWithCharset(enc.bytes, node.charset || 'utf-8', anomalies, node.partId);
    // contexto
    if(node.isAttachment) node.role = (node.disposition === 'inline' && !/attachment/i.test(cdRaw || '')) ? 'inline' : 'attachment';
    else if(type === 'text/html') node.role = 'html';
    else if(type === 'text/plain') node.role = 'body';
    else node.role = (node.disposition === 'inline' || node.contentId) ? 'inline' : 'attachment';
    node.context = node.nestedIn ? 'nested_message' : node.role;
    return finish();
  }catch(e){
    mimeAnomaly(anomalies, 'part_parse_error', e && e.message);
    node.decoded = node.decoded || ''; node.text = node.text === null ? '' : node.text;
    return finish();
  }
}
function parseMimeTree(source){
  const ctx = newMimeCtx();
  const { headers, bodyText } = parseAllHeaders(source);
  let root;
  if(!headers.length){
    // texto sin cabeceras (cuerpo pegado, OCR...): todo el contenido es el cuerpo
    const an = [];
    root = parseMimeNode([], String(source), 0, { ctx, partId: '0', parentId: null });
    mimeAnomaly(an, 'headerless_message'); an.forEach(a=>{ root.anomalies.push(a); ctx.all.push(Object.assign({ partId: '0' }, a)); });
  } else root = parseMimeNode(headers, bodyText, 0, { ctx, partId: '0', parentId: null });
  root.allAnomalies = ctx.all; root.nodeCount = ctx.count;
  return root;
}
function flattenMimeTree(node, out){
  out = out || { textParts: [], htmlParts: [], attachments: [], nodes: [], messages: [] };
  out.nodes.push(node);
  if(node.isMessage){ out.messages.push(node); out.attachments.push(node); node.children.forEach(c=>flattenMimeTree(c, out)); return out; }
  if(node.isMultipart){ node.children.forEach(c=>flattenMimeTree(c, out)); return out; }
  if(node.isAttachment) out.attachments.push(node);
  else if(node.type === 'text/html') out.htmlParts.push(node);
  else if(node.type === 'text/plain') out.textParts.push(node);
  else out.attachments.push(node); // tipo no reconocido y no es texto: tratarlo como adjunto igual
  return out;
}

function extractHtmlLinks(html){
  const re = /<a\b[^>]{0,2000}\bhref\s{0,20}=\s{0,20}["']([^"']{1,8192})["']/gi;
  const out = []; let m;
  while((m = re.exec(html))){ const href=m[1].trim(); if(/^https?:\/\//i.test(href)) out.push(href); }
  return [...new Set(out)];
}
// Decodificador de entidades HTML mínimo (solo las que aparecen de verdad en texto de enlace: no
// pretende ser un decoder HTML completo, igual de "best-effort" que el resto de parsers de esta app.
function decodeHtmlEntitiesLite(s){
  return s.replace(/&amp;/gi,'&').replace(/&lt;/gi,'<').replace(/&gt;/gi,'>')
    .replace(/&quot;/gi,'"').replace(/&#39;|&apos;/gi,"'").replace(/&nbsp;/gi,' ')
    .replace(/&#x([0-9a-f]+);/gi,(_,h)=>String.fromCodePoint(parseInt(h,16)))
    .replace(/&#(\d+);/g,(_,d)=>String.fromCodePoint(parseInt(d,10)));
}
// Auditoría del experto (Correo, punto B): extractHtmlLinks() se quedaba solo con el href y
// descartaba el TEXTO VISIBLE del enlace por completo, así que un <a href="evil.example">
// https://paypal.com</a> nunca se detectaba como lo que es: un enlace cuyo destino real no
// coincide con lo que el usuario ve. Esta variante conserva ambos.
/* v197 — escáner de <a>/<area> LINEAL y ACOTADO. Los regex de v196 (`<a\b[^>]*\bhref…>([\s\S]*?)</a>`) eran CUADRÁTICOS con
   entradas patológicas (un HTML con decenas de miles de "<a " sin cerrar tardaba más de 10 s). Aquí: ventana máxima de 4 KB por
   etiqueta, búsqueda monótona del "</a>" y texto interior acotado. No se interpreta ni se ejecuta nada: solo se leen cadenas.
   Diferencia deliberada con v196: si una etiqueta repite href, cuenta el PRIMERO (como hace un navegador), no el último. */
function scanHtmlAnchors(html){
  const h = String(html || ''), lower = h.toLowerCase(), out = [];
  let pos = 0, closeIdx = -2;
  while(pos < h.length){
    const i = lower.indexOf('<a', pos);
    if(i < 0) break;
    const nx = lower[i+2];
    const isArea = lower.startsWith('area', i+1) && /[\s\/>]/.test(lower[i+5] || '');
    const isA = nx === ' ' || nx === '\t' || nx === '\n' || nx === '\r' || nx === '\f' || nx === '/' || nx === '>';
    if(!isA && !isArea){ pos = i + 2; continue; }
    const win = h.slice(i, i + 4097), gt = win.indexOf('>');
    if(gt < 0){ pos = i + 2; continue; }
    const tagEnd = i + gt;
    let close = -1, inner = '';
    if(isA){
      if(closeIdx === -2 || (closeIdx >= 0 && closeIdx < tagEnd)) closeIdx = lower.indexOf('</a>', tagEnd);
      close = closeIdx;
      if(close >= 0) inner = h.slice(tagEnd + 1, Math.min(close, tagEnd + 1 + 2000));
    }
    out.push({ tag: win.slice(0, gt + 1), tagStart: i, tagEnd, isArea, close, inner });
    pos = (isA && close >= 0) ? close + 4 : tagEnd + 1;
  }
  return out;
}
function stripHtmlTagsLinear(s){
  let out = '', i = 0, noGt = false;
  while(i < s.length){
    const lt = s.indexOf('<', i);
    if(lt < 0){ out += s.slice(i); break; }
    out += s.slice(i, lt);
    if(noGt){ out += s.slice(lt); break; }
    const gt = s.indexOf('>', lt + 1);
    if(gt < 0){ noGt = true; out += s.slice(lt); break; }
    if(gt === lt + 1){ out += '<>'; i = gt + 1; continue; }
    out += ' '; i = gt + 1;
  }
  return out;
}
function extractHtmlLinksWithText(html){
  const out = [];
  for(const a of scanHtmlAnchors(html)){
    if(a.isArea || a.close < 0) continue;
    const m = /\bhref\s*=\s*["']([^"']+)["']/i.exec(a.tag);
    if(!m) continue;
    const href = m[1].trim();
    if(!/^https?:\/\//i.test(href)) continue;
    const text = decodeHtmlEntitiesLite(stripHtmlTagsLinear(a.inner)).replace(/\s+/g, ' ').trim();
    out.push({ href, text });
  }
  return out;
}

// Raíz de dominio simplificada (últimas dos etiquetas). No conoce la lista pública de sufijos
// (ccTLD compuestos tipo ".co.uk" quedarían mal recortados), pero evita el falso positivo más
// habitual: un enlace de seguimiento en un subdominio legítimo del mismo remitente
// ("click.paypal.com" bajo un texto visible "paypal.com") no debe marcarse como enlace engañoso.
//
// Corrección (documento del experto "Auditoría de correcciones v193", punto 3): esta función se
// usa para TODAS las comparaciones de "¿son la misma organización?" del archivo (siblings/CT,
// CNAME, alineación SPF/DKIM, discontinuidad de Received, texto de enlace vs href real) — pero
// "las últimas dos etiquetas" es exactamente el mismo error que ya se corrigió en
// getRegistrableDomainParts() (v188) para la detección de marca: falla con cualquier sufijo
// público de dos partes. Confirmado con el código real: antes, "sub.example.co.uk" Y
// "otro-cualquiera.co.uk" daban AMBOS "co.uk" como "dominio raíz" — dos organizaciones
// completamente distintas se habrían considerado "el mismo dominio" en cualquier comprobación de
// alineación. Ahora se reutiliza getRegistrableDomainParts() (la misma función, ya probada, que
// usa classifyDomainBrandRelationship) en vez de mantener una segunda heurística en paralelo que
// se puede desincronizar. v196: naiveRootDomain() es ya SOLO un alias de compatibilidad de getRegistrableDomainParts() (el nombre se
// mantiene porque lo llaman CT, CNAME, Received, SPF/DKIM y texto-vs-href). Cobertura PSL: ver el comentario
// "v196 — DOMINIO REGISTRABLE ÚNICO".
function naiveRootDomain(host){
  if(!host) return host;
  return getRegistrableDomainParts(host).registrable;
}
function detectLinkTextHrefMismatches(anchors){
  const mismatches = [];
  const seenHrefText = new Set();
  anchors.forEach(({href, text, nested})=>{
    if(!text || !href) return;
    // Solo tiene sentido comparar cuando el texto visible es EN SÍ MISMO una URL o un dominio
    // reconocible ("https://paypal.com", "www.tubanco.com", "paypal.com/login"). Si el texto es
    // una frase normal ("Haz clic aquí", "Ver factura"), no hay nada que "no coincida": el hueco
    // señalado por el experto es específicamente el caso en el que el correo aparenta mostrar una
    // dirección real distinta de a donde lleva de verdad.
    const looksLikeUrl = /^(https?:\/\/|www\.)\S+$/i.test(text) || /^[a-z0-9.-]+\.[a-z]{2,}(\/\S*)?$/i.test(text);
    if(!looksLikeUrl) return;
    let displayedHost = null, actualHost = null;
    try{ displayedHost = new URL(/^https?:\/\//i.test(text) ? text : 'https://'+text).hostname.replace(/^www\./i,'').toLowerCase(); }catch(_){ /* texto no forma una URL válida pese a parecerlo */ }
    try{ actualHost = new URL(href).hostname.replace(/^www\./i,'').toLowerCase(); }catch(_){ /* href malformado */ }
    if(!displayedHost || !actualHost) return;
    if(naiveRootDomain(displayedHost) === naiveRootDomain(actualHost)) return; // mismo dominio raíz: enlace de seguimiento legítimo, no un engaño
    const key = displayedHost+'|'+actualHost;
    if(seenHrefText.has(key)) return;
    seenHrefText.add(key);
    mismatches.push({ href, text, displayedHost, actualHost, nested: !!nested });
  });
  return mismatches;
}

/* =========================================================================
   v197 — Extracción de URLs del correo con PROCEDENCIA (documento, secciones 7-10).
   Orden obligatorio: 1) extraer todas las apariciones, 2) conservar el contexto de cada una, 3) normalizar para
   COMPARAR, 4) deduplicar por la forma normalizada, 5) conservar todas las fuentes. La URL original se conserva
   tal cual aparece; la forma normalizada es SOLO una clave de deduplicación (nunca se analiza ni se muestra).
   extractUrls() (v196) NO se toca: lo comparten SMS, documentos, comprimidos y QR.
   ========================================================================= */
const EMAIL_URL_CONTEXT_LABEL = { body:'cuerpo (texto)', html:'HTML', header:'cabecera', attachment:'adjunto', nested_message:'mensaje adjunto (message/rfc822)' };
const EMAIL_HEADER_URL_SKIP = /^(received|received-spf|authentication-results|arc-[\w-]+|dkim-signature|domainkey-signature|message-id|references|in-reply-to|content-type|content-disposition|content-transfer-encoding|content-id|mime-version|return-path)$/i;
function cleanExtractedUrl(u){ return String(u).replace(/[.,;:!?\]}…]+$/, ''); }
// v226 (A03): extractor común. En cabeceras y atributos HTML solo cuentan las direcciones con esquema.
function extractEmailUrlsFromText(text, schemeOnly){
  return extractLinks(text).filter(l=>!schemeOnly || !l.bare).map(l=>l.url);
}
// HTML: href de <a>/<area> (con entidades decodificadas: &amp; → &) + cualquier URL con esquema en atributos o texto
// visible. Se descartan DOCTYPE y xmlns=..., que son identificadores y no enlaces.
function extractEmailUrlsFromHtml(html){
  if(String(html || '').length > 2000000) linkCapHits++;
  let h = String(html || '').slice(0, 2000000); // tope de seguridad: un HTML gigante no debe bloquear el análisis
  h = h.replace(/<!DOCTYPE[^>]{0,300}>/gi, ' ').replace(/\bxmlns(?::[\w-]{1,30})?\s*=\s*(?:"[^"]{0,300}"|'[^']{0,300}')/gi, ' ');
  const out = [], pieces = [];
  let last = 0;
  for(const a of scanHtmlAnchors(h)){
    const m = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(a.tag);
    let tag = a.tag;
    if(m){
      const v = cleanExtractedUrl(decodeHtmlEntitiesLite(m[1] !== undefined ? m[1] : (m[2] !== undefined ? m[2] : m[3])).trim());
      if(/^https?:\/\/[^\/\s?#]+/i.test(v)) out.push(v);
      tag = a.tag.replace(m[0], ' '); // este href ya está recogido: no se vuelve a contar en la búsqueda general
    }
    pieces.push(h.slice(last, a.tagStart), tag);
    last = a.tagEnd + 1;
  }
  pieces.push(h.slice(last));
  // el resto (src, action, <link>, texto visible…) se busca sin volver a contar los href de <a>/<area> ya recogidos
  extractEmailUrlsFromText(decodeHtmlEntitiesLite(pieces.join('')), true).forEach(u=>out.push(u));
  // texto visible fuera de enlaces y etiquetas: aquí sí valen las direcciones sin protocolo
  const visible = h.split(/<\/a\s*>/i).map(s=>s.replace(/<a\b[\s\S]*$/i, ' ')).join(' ').replace(/<[^<>]*>/g, ' ');
  extractLinks(decodeHtmlEntitiesLite(visible)).filter(l=>l.bare).forEach(l=>out.push(l.url));
  return out;
}
/* Normalización CONSERVADORA para comparar (misma API `URL` que usa el motor de v196, así que esquema, host —incluido
   IDN→punycode—, puertos por defecto y segmentos "." ya llegan normalizados):
   - los escapes %XX de caracteres NO reservados (A-Z a-z 0-9 - . _ ~) se decodifican; los demás se conservan y su
     hexadecimal se pasa a mayúsculas (RFC 3986 §6.2.2.2). Nunca se decodifica %2F, %3F, %26, %3D, %23, %25, "+"...
   - query y parámetros: NO se reordenan ni se elimina ninguno (los tokens forman parte de la URL).
   - barra final: "https://a.com" y "https://a.com/" son lo mismo (el parser ya añade "/"); "/x" y "/x/" NO se unifican.
   - fragmento: PARTICIPA en la clave (puede llevar un token o la ruta de una SPA, y el análisis de datos sensibles
     lo inspecciona); resourceKey (sin fragmento) permite agrupar las que solo difieren en él. "#" vacío y "?" vacío se ignoran.
   - no se unifican distintos esquemas, "www." ni mayúsculas del camino, ni un punto final de host. */
function normalizeUrlForComparison(raw){
  const orig = String(raw).trim();
  let u;
  try{ u = new URL(orig); }catch(e){ return { key: 'raw:' + orig, resourceKey: 'raw:' + orig, valid: false, host: null, registrable: null }; }
  const dec = (s)=>s.replace(/%([0-9a-fA-F]{2})/g, (mm, h)=>{ const ch = String.fromCharCode(parseInt(h, 16)); return /[A-Za-z0-9\-._~]/.test(ch) ? ch : '%' + h.toUpperCase(); });
  const userinfo = u.username ? (u.username + (u.password ? ':' + u.password : '') + '@') : '';
  const base = u.protocol + '//' + userinfo + u.hostname + (u.port ? ':' + u.port : '') + dec(u.pathname) + (u.search && u.search !== '?' ? dec(u.search) : '');
  const frag = u.hash && u.hash !== '#' ? dec(u.hash) : '';
  const isIp = /^[\d.]+$/.test(u.hostname) || u.hostname.includes(':');
  return { key: base + frag, resourceKey: base, valid: true, host: u.hostname, registrable: isIp ? u.hostname : getRegistrableDomainParts(u.hostname).registrable };
}
/* Recoge TODAS las apariciones con su contexto. Contextos: body | html | header | attachment | nested_message.
   Una URL de un message/rfc822 queda asociada al mensaje anidado (nestedMessagePartId), sin mezclarse con el exterior. */
function collectEmailUrlOccurrences(headers, flat, rawSource){
  const occ = [];
  const add = (urls, ctx)=>urls.forEach(u=>occ.push(Object.assign({ raw: u }, ctx)));
  const msgById = {}; (flat.messages || []).forEach(m=>{ msgById[m.partId] = m; });
  const fromHeaders = (hs, ctx)=>(hs || []).forEach(h=>{
    if(EMAIL_HEADER_URL_SKIP.test(h.name)) return;
    // RFC 2369: una URL entre <> puede plegarse; el espacio del pliegue NO forma parte de ella
    const v = decodeMimeEncodedWord(h.value, []).replace(/<\s*(https?:\/\/[^>]*?)\s*>/gi, (m, u)=>'<' + u.replace(/\s+/g, '') + '>');
    add(extractEmailUrlsFromText(v, true), Object.assign({ header: h.name }, ctx));
  });
  const fromNode = (n)=>{
    if(n.isMultipart || n.isMessage) return;
    const base = { partId: n.partId, contentType: n.contentType, filename: n.filename || null };
    const nested = n.nestedIn ? { nestedMessagePartId: n.nestedIn, nestedSubject: (msgById[n.nestedIn] && msgById[n.nestedIn].message.subject) || null } : {};
    if(n.role === 'body' && n.text) add(extractEmailUrlsFromText(n.text), Object.assign({ context: n.nestedIn ? 'nested_message' : 'body', subContext: 'body' }, base, nested));
    else if(n.role === 'html' && n.text) add(extractEmailUrlsFromHtml(n.text), Object.assign({ context: n.nestedIn ? 'nested_message' : 'html', subContext: 'html' }, base, nested));
    else if((n.role === 'attachment' || n.role === 'inline') && n.textLike && n.text){
      const isHtml = /html/.test(n.contentType) || /\.x?html?$/i.test(n.filename || '');
      add(isHtml ? extractEmailUrlsFromHtml(n.text) : extractEmailUrlsFromText(n.text), Object.assign({ context: n.nestedIn ? 'nested_message' : 'attachment', subContext: n.nestedIn ? 'attachment' : (isHtml ? 'html' : 'text') }, base, nested));
    }
  };
  const nodes = (flat.nodes || []);
  nodes.filter(n=>!n.nestedIn && (n.role === 'body' || n.role === 'html')).forEach(fromNode);         // 1) cuerpo/HTML exterior
  fromHeaders(headers, { context: 'header', partId: '0' });                                             // 2) cabeceras exteriores
  nodes.filter(n=>!n.nestedIn && (n.role === 'attachment' || n.role === 'inline')).forEach(fromNode);  // 3) adjuntos exteriores
  (flat.messages || []).forEach(m=>{                                                                    // 4) mensajes anidados
    fromHeaders(m.message.headers, { context: 'nested_message', subContext: 'header', partId: m.partId, nestedMessagePartId: m.partId, nestedSubject: m.message.subject || null });
    nodes.filter(n=>n.nestedIn === m.partId).forEach(fromNode);
  });
  // Red de seguridad: solo si el árbol NO ha dejado ninguna parte de cuerpo/HTML legible, se busca en el texto bruto (procedencia desconocida).
  const hasReadableParts = nodes.some(n=>!n.isMultipart && !n.isMessage && (n.role === 'body' || n.role === 'html') && n.text);
  if(!hasReadableParts && !occ.length && rawSource) add(extractEmailUrlsFromText(rawSource), { context: 'body', subContext: 'raw_source_fallback', partId: '0' });
  return occ;
}
function dedupeUrlOccurrences(occs){
  const map = new Map();
  occs.forEach(o=>{
    const n = normalizeUrlForComparison(o.raw);
    let e = map.get(n.key);
    if(!e){ e = { key: n.key, resourceKey: n.resourceKey, url: o.raw, originals: [], occurrences: [], contexts: [], host: n.host, registrable: n.registrable }; map.set(n.key, e); }
    if(!e.originals.includes(o.raw)) e.originals.push(o.raw);
    e.occurrences.push(o);
    if(!e.contexts.includes(o.context)) e.contexts.push(o.context);
  });
  return [...map.values()];
}
function describeUrlProvenance(entry){
  const parts = [];
  entry.occurrences.forEach(o=>{
    let s = EMAIL_URL_CONTEXT_LABEL[o.context] || o.context;
    if(o.context === 'header') s = 'cabecera ' + o.header;
    else if(o.context === 'attachment') s = 'adjunto ' + (o.filename || ('parte ' + o.partId));
    else if(o.context === 'nested_message') s = 'mensaje adjunto' + (o.nestedSubject ? ' “' + o.nestedSubject.slice(0, 40) + '”' : '') + ' (' + (o.subContext === 'header' ? 'cabecera ' + (o.header || '') : o.subContext) + ')';
    if(!parts.includes(s)) parts.push(s);
  });
  return parts.join(' · ');
}

// Firmas de bytes reales (magic numbers) para contrastar contra el Content-Type/nombre declarado.
const FILE_SIGNATURES = [
  { bytes:[0x25,0x50,0x44,0x46], label:'PDF' },
  { bytes:[0x89,0x50,0x4E,0x47], label:'PNG' },
  { bytes:[0xFF,0xD8,0xFF], label:'JPEG' },
  { bytes:[0x47,0x49,0x46,0x38], label:'GIF' },
  { bytes:[0x50,0x4B,0x03,0x04], label:'ZIP (o Office/JAR/APK moderno)' },
  { bytes:[0x4D,0x5A], label:'Ejecutable de Windows (EXE/DLL)' },
  { bytes:[0x7F,0x45,0x4C,0x46], label:'Ejecutable de Linux (ELF)' },
];
function detectFileSignature(decoded){
  const bytes = [];
  for(let i=0;i<8 && i<decoded.length;i++) bytes.push(decoded.charCodeAt(i) & 0xFF);
  for(const s of FILE_SIGNATURES){ if(s.bytes.every((b,i)=>bytes[i]===b)) return s.label; }
  return null;
}
const SIGNATURE_EXPECTED_EXT = {
  'PDF':['pdf'], 'PNG':['png'], 'JPEG':['jpg','jpeg'], 'GIF':['gif'],
  'ZIP (o Office/JAR/APK moderno)':['zip','docx','xlsx','pptx','jar','apk'],
  'Ejecutable de Windows (EXE/DLL)':['exe','dll','scr'], 'Ejecutable de Linux (ELF)':['bin','so','elf'],
};

function analyzeMimeAttachments(attachments){
  const findings = [];
  attachments.forEach((att, idx)=>{
    const name = att.filename || `(adjunto sin nombre #${idx+1})`;
    const extMatch = (att.filename||'').match(/\.([a-z0-9]+)$/i);
    const ext = extMatch ? extMatch[1].toLowerCase() : '';
    const sizeKB = Math.round((att.decoded||'').length/1024);

    findings.push({sev:'low', dim:'threat', id:'email.attachment_found', confidence:1, evidence:{filename:name, contentType:att.contentType, sizeKB, partId:att.partId||null, nested:!!att.nestedIn},
      title:`Adjunto real detectado: "${name}"`,
      basic:`El correo trae un archivo adjunto real llamado "${name}".`,
      eli5:'Es un paquete físico dentro del sobre del correo — aquí se abre para ver qué contiene de verdad, no solo se lee la etiqueta de fuera.',
      desc:`Tipo declarado: ${att.contentType}. Tamaño decodificado aproximado: ${sizeKB} KB.`});

    if(ext && /^(exe|scr|bat|vbs|jar|msi|ps1|cmd|pif|hta|wsf|js|jse|vbe|lnk)$/i.test(ext)){
      findings.push({sev:'high', dim:'threat', id:'email.attachment_executable', confidence:0.95, evidence:{filename:name, ext},
        title:`Adjunto ejecutable real: "${name}"`,
        basic:'Este adjunto, al abrirlo, instalaría o ejecutaría un programa en tu dispositivo.',
        eli5:'No es un documento para leer: es una caja que, al abrirse, instala algo nuevo en tu ordenador o móvil — por eso nunca conviene abrir uno que no esperabas.',
        desc:`Extensión ejecutable (.${ext}) confirmada en un adjunto real del mensaje, no solo mencionada en el texto.`});
    }
    const doubleExtMatch = (att.filename||'').match(/\.(pdf|docx?|xlsx?|pptx?|jpe?g|png)\.(exe|scr|js|bat|vbs|jar|cmd)$/i);
    if(doubleExtMatch){
      findings.push({sev:'high', dim:'threat', id:'email.attachment_double_extension', confidence:0.9, evidence:{filename:name},
        title:`Adjunto real con doble extensión: "${name}"`,
        basic:'El nombre está disfrazado para parecer un documento, pero en realidad es un programa.',
        eli5:'Es como un caramelo envuelto en el papel de otro distinto: "factura.pdf.exe" parece un PDF a simple vista, pero el final real ".exe" es el que manda.',
        desc:'Camuflar la extensión real tras una falsa es una técnica clásica para colar ejecutables como si fueran documentos inofensivos.'});
    }

    const sig = detectFileSignature(att.decoded||'');
    if(sig && ext){
      const expectedExts = SIGNATURE_EXPECTED_EXT[sig] || [];
      if(expectedExts.length && !expectedExts.includes(ext)){
        findings.push({sev:'high', dim:'threat', id:'email.content_type_mismatch', confidence:0.85, evidence:{filename:name, declaredExt:ext, realSignature:sig},
          title:`Contenido real no coincide con la extensión: "${name}"`,
          basic:`El nombre dice ".${ext}", pero el contenido del archivo es en realidad de tipo ${sig}.`,
          eli5:'Es como una caja etiquetada "galletas" que en realidad contiene otra cosa completamente distinta al abrirla — la etiqueta de fuera no tiene por qué coincidir con lo de dentro, y aquí no coincide.',
          desc:`La extensión del nombre (.${ext}) no corresponde con la firma real de los primeros bytes del archivo, que indica ${sig}. Es una técnica habitual para camuflar el tipo real de un adjunto.`});
      }
    }
  });
  return findings;
}

/* =========================================================================
   v206 FASE 5 — DISPLAY NAME IMPERSONATION (V206-08). Correlaciona: nombre mostrado + dominio real + marca + URLs + señales
   de autenticación. NO marca phishing por contener una palabra de marca. Tres niveles de relación con la marca:
     oficial        → el dominio de envío es de la marca (sin hallazgo, o ok informativo)
     no oficial     → dominio sin relación demostrable con la marca; solo MEDIO con el nombre exacto de la marca, BAJO si la mención es débil
     sospechoso     → ≥1 señal INDEPENDIENTE adicional (dominio parecido, correo gratuito, dirección incrustada, enlaces a dominios
                      ajenos/lookalike, fallo DMARC/SPF/DKIM, Reply-To distinto, caracteres Unicode engañosos, lenguaje de credenciales)
   Vigía no consulta a nadie: todo se decide con la propia cabecera y el cuerpo.
   ========================================================================= */
const DN_FREEMAIL = new Set(['gmail.com','googlemail.com','outlook.com','hotmail.com','live.com','msn.com','yahoo.com','yahoo.es','ymail.com','icloud.com','me.com','proton.me','protonmail.com','gmx.com','gmx.es','gmx.net','aol.com','mail.com','yandex.com','yandex.ru','mail.ru','qq.com','163.com','126.com','zoho.com','tutanota.com','tuta.io']);
const DN_ESP = ['amazonses.com','sendgrid.net','mailchimp.com','mcsv.net','mandrillapp.com','sparkpostmail.com','mailgun.org','mailgun.net','constantcontact.com','hubspotemail.net','exacttarget.com','sendinblue.com','brevo.com','mailjet.com','postmarkapp.com'];
const DN_DESCRIPTOR_WORDS = new Set(['banco','bank','soporte','support','servicio','service','servicios','seguridad','security','team','equipo','notificaciones','notifications','notificación','notification','alertas','alerts','alert','billing','facturación','facturacion','cliente','clientes','customer','customers','atención','atencion','help','ayuda','verificación','verificacion','verification','pagos','payments','payment','account','cuenta','online','oficial','official','noreply','no-reply','info','admin','administración','administracion','de','del','la','el','the','mail','correo','email','departamento','department','centro','center','premium','pro','app','web','portal','mi','my','tu','your']);
const DN_CRED_RE = /(contrase[ñn]a|password|clave|credencial|iniciar sesi[oó]n|inicia sesi[oó]n|log\s?in|sign\s?in|verific|confirm|actualiz|tarjeta|card\b|iban|\bpin\b|c[oó]digo|\botp\b|bloquead|suspendid|suspend|desbloque|reactiv)/i;
function decodeMimeEncodedWords(s){
  return String(s).replace(/=\?([^?\s]+)\?([bBqQ])\?([^?\s]*)\?=(\s+(?==\?))?/g, (m, cs, enc, txt) => {
    try{ let bytes; if(enc.toUpperCase() === 'B'){ const bin = atob(txt.replace(/\s/g, '')); bytes = Uint8Array.from(bin, c => c.charCodeAt(0)); } else { const q = txt.replace(/_/g, ' ').replace(/=([0-9A-Fa-f]{2})/g, (x, h) => String.fromCharCode(parseInt(h, 16))); bytes = Uint8Array.from(q, c => c.charCodeAt(0)); }
      let dec; try{ dec = new TextDecoder(cs.toLowerCase()); }catch(_){ dec = new TextDecoder('utf-8'); } return dec.decode(bytes); }catch(_){ return m; } });
}
function parseFromMailbox(headerVal){
  const raw = decodeMimeEncodedWords(String(headerVal || '').replace(/\r?\n[ \t]+/g, ' ').trim()); const angles = raw.match(/<[^<>]*>/g) || []; const lt = raw.lastIndexOf('<');
  let display = ''; if(lt > 0) display = raw.slice(0, raw.indexOf('<') >= 0 ? raw.indexOf('<') : lt);
  display = display.replace(/\([^)]*\)/g, ' ').trim(); const q = display.match(/^"((?:[^"\\]|\\.)*)"$/); if(q) display = q[1].replace(/\\(.)/g, '$1'); display = display.replace(/^"|"$/g, '').replace(/\s+/g, ' ').trim();
  return { raw, display, multiple: angles.length > 1 || /,\s*[^,<]*<[^>]+>/.test(raw), hasAngle: angles.length > 0 };
}
function dnBrandMention(display){
  // devuelve { brand, strength:'strong'|'weak', why } o null. Fuerte: la marca es una palabra entera y el resto son descriptores genéricos (o es el nombre solo).
  if(!display) return null; const flat = display.replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD]/g, '').toLowerCase(); const tokens = flat.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  for(const brand of BRANDS){ if(brand.length < 4) continue;
    if(tokens.includes(brand)){ const others = tokens.filter(t => t !== brand); const generic = others.every(t => DN_DESCRIPTOR_WORDS.has(t)); return generic ? { brand, strength:'strong', why: others.length ? 'nombre de marca + palabras genéricas' : 'nombre de marca exacto' } : { brand, strength:'weak', why:'la marca aparece junto a otras palabras (¿apellido, nombre propio o producto?)' }; }
    if(flat.includes(brand)) return { brand, strength:'weak', why:'la marca es solo un trozo de otra palabra' }; }
  // esqueleto de confusables por palabra (p. ej. «Раypal», «Santаnder»)
  for(const t of tokens){ if(t.length < 4 || !/[^\u0000-\u007f]/.test(t)) continue; const sk = confusableSkeleton(t); if(sk && BRANDS.includes(sk) && sk.length >= 4) return { brand:sk, strength:'strong', why:'letras de otro alfabeto que forman el nombre de la marca', confusable:true, token:t }; }
  return null;
}
function analyzeDisplayNameImpersonation(ctx){
  const F = []; const mb = ctx.mailbox; const display = mb.display; const fromDomain = ctx.fromDomain; const replyDomain = ctx.replyDomain; const bodyText = ctx.bodyText || ''; const ar = ctx.ar || {};
  if(!display) return F;
  // 1) Unicode engañoso en el propio nombre (se reutiliza el motor de texto de la fase 5)
  const uni = analyzeUnicodeText(display); const uniBad = uni.findings.filter(f => f.sev === 'high' || f.sev === 'med');
  // 2) dirección o dominio incrustado en el nombre
  const emb = display.match(/[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,255}\.[a-z]{2,24}|\b(?:[a-z0-9-]{1,63}\.){1,40}(?:com|net|org|es|io|co|eu|info|app|dev|uk|de|fr|it|ru|cn)\b/gi) || [];
  const embDomains = [...new Set(emb.map(e => e.includes('@') ? e.split('@')[1].toLowerCase() : e.toLowerCase()))];
  const embMismatch = embDomains.filter(d => { try{ return getRegistrableDomainParts(d).registrable !== getRegistrableDomainParts(fromDomain).registrable; }catch(_){ return d !== fromDomain; } });
  const mention = dnBrandMention(display); const embRel = embMismatch.map(d => ({ d, rel: classifyDomainBrandRelationship(d) })).find(x => x.rel && (x.rel.state === 'OFFICIAL_DOMAIN' || x.rel.state === 'OFFICIAL_SUBDOMAIN'));
  const brand = mention ? mention.brand : (embRel ? embRel.rel.brand : null);
  if(!brand && !embMismatch.length && !uniBad.length) return F;
  // 3) relación del dominio REAL con la marca
  const rel = (brand && fromDomain) ? classifyDomainBrandRelationship(fromDomain) : null; const relBrandOk = rel && rel.brand === brand;
  const official = !!(fromDomain && brand && isKnownOfficialDomain(fromDomain, brand));
  if(official && !embMismatch.length && !uniBad.length){ F.push({ sev:'ok', id:'email.display_name_brand_official', confidence:0.9, evidence:{ state:'detected', tier:'official', brand, fromDomain }, title:`Nombre mostrado de «${brandName(brand)}» con dominio oficial (${fromDomain})`, basic:'El remitente usa el nombre de la marca y su dominio de envío es el oficial.', eli5:'El que firma como el banco escribe desde la dirección del banco.', desc:'Coincidencia entre nombre mostrado y dominio. Esto no demuestra que el correo sea auténtico (el remitente puede falsificarse): eso lo indican SPF/DKIM/DMARC.' }); return F; }
  // 4) señales independientes
  const signals = []; const add = (k, w, text) => signals.push({ k, w, text });
  if(rel && relBrandOk && ['CONFUSABLE_SKELETON_MATCH','LOOKALIKE_DOMAIN'].includes(rel.state)) add('domain_lookalike', 2, `el dominio real (${fromDomain}) imita a la marca (${rel.state === 'CONFUSABLE_SKELETON_MATCH' ? 'caracteres confundibles' : 'typosquat'})`);
  else if(rel && relBrandOk && rel.state === 'THIRD_PARTY_DOMAIN') add('domain_contains_brand', 1, `el dominio real (${fromDomain}) contiene el nombre de la marca sin ser el oficial`);
  if(fromDomain && DN_FREEMAIL.has(fromDomain)) add('freemail', 1, `envía desde un correo gratuito (${fromDomain})`);
  if(embMismatch.length) add('embedded_address', embRel ? 2 : 1, `el nombre incluye una dirección/dominio (${embMismatch.slice(0, 2).join(', ')}) distinto del dominio real de envío`);
  if(uniBad.length) add('unicode_tricks', 2, 'el nombre contiene caracteres engañosos (' + uniBad.map(f => f.id.replace('unicode.', '')).join(', ') + ')');
  if(mb.multiple) add('multiple_from', 1, 'la cabecera From declara más de un buzón');
  if(ar.dmarc === 'fail') add('dmarc_fail', 1, 'DMARC: fallo'); if(ar.spf === 'fail' || ar.spf === 'softfail') add('spf_fail', 1, 'SPF: ' + ar.spf); if(ar.dkim === 'fail') add('dkim_fail', 1, 'DKIM: fallo');
  if(replyDomain && fromDomain && replyDomain !== fromDomain) add('reply_to_mismatch', 1, `Reply-To apunta a otro dominio (${replyDomain})`);
  // URLs del cuerpo respecto a la marca
  let urlInfo = { total:0, official:0, offBrand:0, lookalike:[] };
  try{ const urls = extractLinks(bodyText).map(l=>l.url).slice(0, 30); for(const u of urls){ let host = ''; try{ host = new URL(/^[a-z]+:\/\//i.test(u) ? u : 'http://' + u).hostname.toLowerCase(); }catch(_){ continue; } if(!host) continue; urlInfo.total++;
      if(brand && isKnownOfficialDomain(host, brand)) urlInfo.official++; else { urlInfo.offBrand++; const r = classifyDomainBrandRelationship(host); if(brand && r && r.brand === brand && ['CONFUSABLE_SKELETON_MATCH','LOOKALIKE_DOMAIN','THIRD_PARTY_DOMAIN'].includes(r.state)) urlInfo.lookalike.push(host); } } }catch(_){ /* sin URLs */ }
  const cred = DN_CRED_RE.test(bodyText) || DN_CRED_RE.test(ctx.subject || '');
  if(urlInfo.lookalike.length) add('urls_lookalike', 2, `enlaces a dominios que imitan a la marca (${urlInfo.lookalike.slice(0, 2).join(', ')})`);
  else if(brand && urlInfo.total > 0 && urlInfo.official === 0) add('urls_off_brand', 1, `${urlInfo.total} enlace(s), ninguno al dominio oficial de la marca`);
  if(cred && brand) add('credential_language', 1, 'pide verificar, confirmar o introducir credenciales/datos');
  const score = signals.reduce((a, s) => a + s.w, 0);
  const isStrong = mention && mention.strength === 'strong';
  const isWeakOnly = mention && mention.strength === 'weak' && !embMismatch.length && !uniBad.length;
  // 5) decisión: nunca «alto» solo por contener una palabra de marca
  let sev, tier;
  if(!brand && (embMismatch.length || uniBad.length)){ sev = score >= 3 ? 'high' : 'med'; tier = 'unofficial_suspicious'; }
  else if(isWeakOnly){ sev = score >= 3 ? 'med' : 'low'; tier = score >= 3 ? 'unofficial_suspicious' : 'unofficial_low_signal'; }
  else { sev = score >= 2 ? 'high' : (isStrong || embRel ? 'med' : 'low'); tier = score >= 2 ? 'unofficial_suspicious' : 'unofficial_low_signal'; }
  const tierText = { unofficial_suspicious:'no oficial y sospechoso (señales independientes adicionales)', unofficial_low_signal:'no oficial, con pocas señales adicionales' }[tier];
  F.push({ sev, dim:'threat', id:'email.display_name_spoof', confidence: sev === 'high' ? 0.85 : (sev === 'med' ? 0.55 : 0.35), indicatorType:'brand_mention', indicatorValue: brand || undefined, context:'email_display_name',
    evidence:{ state:'detected', tier, brand, mention: mention ? { strength:mention.strength, why:mention.why, confusable: !!mention.confusable } : null, display, fromHeader: mb.raw, fromDomain, signals: signals.map(s => [s.k, s.w]), score, urls: urlInfo, brandRelation: rel ? rel.state : null },
    title: brand ? (sev === 'high' ? `El nombre mostrado imita a "${brand}" y hay señales que lo respaldan` : (sev === 'med' ? `El nombre mostrado usa "${brand}" con un dominio que no es el oficial` : `El nombre mostrado contiene "${brand}" (mención débil, sin otras señales)`)) : `El nombre mostrado contiene elementos engañosos (${signals.map(s => s.k).join(', ')})`,
    basic: brand ? `El correo se presenta como «${display}» pero el dominio real de envío es ${fromDomain || '(desconocido)'}${sev === 'low' ? ', sin más indicios de suplantación' : ''}.` : 'El nombre visible esconde una dirección o caracteres que pueden confundir sobre quién envía.',
    eli5:'Es como una carta firmada «Banco» pero enviada desde otra dirección: el nombre lo puede escribir cualquiera; lo que cuenta es de qué dirección sale realmente y si todo lo demás encaja.',
    desc:`Clasificación: ${tierText}. ${mention ? 'Mención: ' + mention.why + '. ' : ''}${signals.length ? 'Señales: ' + signals.map(s => s.text).join('; ') + '. ' : 'Sin señales independientes adicionales (dominio sin relación demostrable con la marca, sin enlaces ni autenticación en contra). '}Una palabra de marca en el nombre NO prueba phishing por sí sola (apellidos, productos o boletines legítimos también la usan); se correlaciona con el dominio real, los enlaces y la autenticación.${ctx.noAuth ? ' No hay cabecera Authentication-Results: no se puede valorar SPF/DKIM/DMARC en este análisis.' : ''}` });
  for(const f of uniBad) F.push(Object.assign({}, f, { id:'email.display_name_' + f.id.replace(/^unicode\./, ''), title: f.title + ' (en el nombre mostrado)' }));
  return F;
}

function analyzeEmailSource(source){
  const findings = [];
  const { headers, bodyText } = parseAllHeaders(source);
  const fromHeader = extractHeader(source,'From');
  const replyToHeader = extractHeader(source,'Reply-To');
  const returnPathHeader = extractHeader(source,'Return-Path');
  const subjectHeader = extractHeader(source,'Subject');

  const fromAddr = extractEmailAddr(fromHeader);
  const fromDomain = fromAddr.split('@')[1]?.toLowerCase() || '';
  const replyAddr = extractEmailAddr(replyToHeader);
  const replyDomain = replyAddr.split('@')[1]?.toLowerCase() || '';
  const returnAddr = extractEmailAddr(returnPathHeader);
  const returnDomain = returnAddr.split('@')[1]?.toLowerCase() || '';

  // v206 fase 5: nombre mostrado vs dominio real, correlacionado con marcas, enlaces y autenticación (sin marcar solo por una palabra de marca)
  const fromMailbox = parseFromMailbox(fromHeader);
  if(fromAddr){
    let arForDn = {}; try{ arForDn = parseAuthenticationResults(headers) || {}; }catch(_){ arForDn = {}; }
    findings.push(...analyzeDisplayNameImpersonation({ mailbox: fromMailbox, fromDomain, replyDomain, bodyText, subject: subjectHeader, ar: arForDn, noAuth: !headers.some(h => /^authentication-results$/i.test(h.name)) }));
  } else {
    findings.push({sev:'low', id:'email.from_header_unrecognized', confidence:1, evidence:{}, title:'No se detectó cabecera "From" con formato reconocible', basic:'No se ha podido leer con claridad quién envía el correo, así que este análisis es más limitado.', eli5:'Es como intentar identificar quién te escribió una carta sin poder ver el remitente en el sobre — se puede leer el contenido, pero falta un dato importante para confirmar quién la mandó de verdad.', desc:'Si pegaste solo el cuerpo del correo sin encabezados, este análisis de remitente será limitado.'});
  }

  if(replyDomain && fromDomain && replyDomain !== fromDomain){
    findings.push({sev:'high', dim:'authenticity', id:'email.reply_to_mismatch', confidence:0.9, evidence:{fromDomain, replyDomain}, title:'"Responder a" apunta a un dominio distinto del remitente', basic:'Si respondes a este correo, la respuesta iría a una dirección distinta de la que aparenta enviarlo.', eli5:'Es como una carta que dice venir de tu banco, pero que en letra pequeña pide que le contestes a un apartado de correos completamente distinto — quien la escribió quiere tus respuestas en otro sitio.', desc:`El correo dice venir de "${fromDomain}" pero las respuestas se redirigen a "${replyDomain}". Es una señal muy típica de phishing: el atacante quiere recibir tus respuestas en otro buzón.`});
  }
  if(returnDomain && fromDomain && returnDomain !== fromDomain){
    findings.push({sev:'med', dim:'authenticity', id:'email.return_path_mismatch', confidence:0.75, evidence:{fromDomain, returnDomain}, title:'"Return-Path" no coincide con el remitente visible', basic:'El dato técnico que indica de dónde sale realmente el correo no coincide con el remitente que ves.', eli5:'Cada correo lleva un dato técnico oculto, como el matasellos de una carta, que dice desde qué oficina salió de verdad. Aquí ese matasellos no coincide con la dirección que aparece escrita en el sobre.', desc:`El sobre técnico del correo (Return-Path: ${returnDomain}) difiere del dominio mostrado (${fromDomain}). Puede indicar envío desde infraestructura de terceros o suplantación.`});
  }

  // Dominio del remitente contra la tabla de marcas de referencia — mismo clasificador que usa
  // el módulo de URLs (punto 15, Fase 3, v123), en vez de una comparación de Levenshtein propia
  // que solo miraba la primera etiqueta del dominio y nunca comprobaba la mención literal (esto
  // último era un hueco real: "paypal-security.net" como remitente no se detectaba antes de hoy).
  if(fromDomain){
    const domRel = classifyDomainBrandRelationship(fromDomain);
    if(domRel && domRel.state==='CONFUSABLE_SKELETON_MATCH'){
      findings.push({sev:'high', dim:'threat', id:'email.sender_domain_confusable_skeleton', confidence:CORRELATION_CONFIDENCE.CONFUSABLE_SKELETON, indicatorType:'domain', indicatorValue:fromDomain, context:'email_sender_domain', evidence:{fromDomain, brand:domRel.brand, token:domRel.token}, title:`El dominio del remitente es visualmente idéntico a "${domRel.brand}" (caracteres confundibles)`, basic:`La dirección del remitente no está escrita con las mismas letras que ${brandName(domRel.brand)}, pero al leerla es indistinguible: usa caracteres de otro alfabeto que se ven igual.`, eli5:`Es como firmar con el nombre de tu banco cambiando alguna letra por otra que se ve exactamente igual en pantalla — no hay forma humana de notar la diferencia a simple vista.`, desc:`"${fromDomain}" no es idéntico carácter a carácter a "${domRel.brand}", pero su esqueleto visual (plegando caracteres confundibles a su forma latina más simple) coincide exactamente. Ataque de homógrafos real en el dominio del remitente.`});
    } else if(domRel && domRel.state==='LOOKALIKE_DOMAIN'){
      findings.push({sev:'high', dim:'threat', id:'email.sender_domain_typosquat', confidence:CORRELATION_CONFIDENCE.DOMAIN_LOOKALIKE, indicatorType:'domain', indicatorValue:fromDomain, context:'email_sender_domain', evidence:{fromDomain, brand:domRel.brand, distance:domRel.distance}, title:`El dominio del remitente imita a "${domRel.brand}"`, basic:`El remitente se parece mucho a ${brandName(domRel.brand)}, pero su dirección no es exactamente la misma.`, eli5:`Es parecido a escribir ${brandName(domRel.brand)} pero cambiar una letra por otra para que a simple vista pase desapercibido, como cambiar una "o" por un cero.`, desc:`"${fromDomain}" se parece mucho a "${domRel.brand}" (distancia ${domRel.distance}). Revisa letra por letra antes de confiar en este remitente.`});
    } else if(domRel && domRel.state==='THIRD_PARTY_DOMAIN'){
      findings.push({sev:'high', dim:'threat', id:'email.brand_in_foreign_sender_domain', confidence:CORRELATION_CONFIDENCE.THIRD_PARTY_DOMAIN, indicatorType:'domain', indicatorValue:fromDomain, context:'email_sender_domain', evidence:{fromDomain, brand:domRel.brand}, title:`El dominio del remitente contiene el nombre de "${domRel.brand}" sin ser su dominio oficial`, basic:`El remitente parece de ${brandName(domRel.brand)}, pero su dirección no es la oficial de ${brandName(domRel.brand)}.`, eli5:`El nombre de ${brandName(domRel.brand)} está ahí, pero metido en una dirección que no le pertenece — como si alguien pusiera el logo de tu banco en la puerta de una tienda que no tiene nada que ver con él.`, desc:`"${fromDomain}" incluye el nombre "${domRel.brand}" pero no es su dominio oficial ni uno de sus subdominios. Es habitual meter el nombre de la marca en un dominio de apariencia oficial para generar confianza falsa.`});
    }
  }

  // Palabras de urgencia
  const lowerSource = source.toLowerCase();
  const urgencyHits = URGENCY_WORDS.filter(w=>lowerSource.includes(w));
  if(urgencyHits.length >= 1){
    findings.push({sev: urgencyHits.length>=3?'high':'med', id:'email.urgency_language', confidence:0.65, evidence:{matches:urgencyHits}, title:'Lenguaje de urgencia o presión', basic:'Usa frases que meten prisa, del tipo "actúa ya" o "tu cuenta será bloqueada".', eli5:'Es la misma táctica que un vendedor a domicilio que dice "oferta solo hoy": cuanta más prisa te meten, menos tiempo tienes para pararte a pensar si es de verdad.', desc:`Se detectaron frases como: ${urgencyHits.slice(0,5).join(', ')}. El phishing suele presionar para que actúes sin pensar.`});
  }

  // Manipulación emocional / ingeniería social, categorizada por técnica de persuasión
  const emotionHits = detectEmotionCategories(lowerSource);
  const emotionLabels = {miedo:'Miedo / amenaza', autoridad:'Autoridad / suplantación de organismo', codicia:'Codicia / premio', escasez:'Escasez / plazo artificial', curiosidad:'Curiosidad / gancho social'};
  const emotionCats = Object.keys(emotionHits);
  if(emotionCats.length){
    findings.push({sev: emotionCats.length>=2?'high':'med', id:'email.emotional_manipulation', confidence:0.65, evidence:{categories:emotionCats}, title:`Técnicas de manipulación emocional detectadas (${emotionCats.length})`, basic:'El texto usa trucos emocionales típicos del engaño, como miedo, autoridad falsa o la promesa de un premio.', eli5:'Es como un vendedor que mezcla varios trucos a la vez: te asusta un poco, te dice que "viene de arriba" y encima te promete un regalo — cuantos más trucos junta, más probable es que esté fabricado para convencerte rápido.', desc: emotionCats.map(c=>`${emotionLabels[c]}: ${emotionHits[c].slice(0,3).join(', ')}`).join('\n') + '\nEstas categorías son las palancas de persuasión más usadas en ingeniería social. Su presencia es un patrón de texto, no una prueba definitiva de fraude.'});
  }

  // Saludo genérico
  if(/estimado(a)? (cliente|usuario)|dear customer|dear user/i.test(source)){
    findings.push({sev:'low', id:'email.generic_greeting', confidence:0.5, evidence:{}, title:'Saludo genérico, no personalizado', basic:'Te trata como "cliente" o "usuario" en vez de usar tu nombre, aunque diga conocerte.', eli5:'Una empresa que ya tiene tus datos suele dirigirse a ti por tu nombre, igual que un cartero que conoce a los vecinos. Un saludo genérico suena más a una carta impresa igual para miles de personas a la vez.', desc:'Las comunicaciones legítimas de servicios donde ya eres cliente suelen usar tu nombre. Un saludo genérico es una señal débil pero frecuente en campañas masivas.'});
  }

  // Árbol MIME real (punto A del experto): adjuntos reales, decodificados, y contrastados contra
  // su firma de bytes real — no solo mencionados por nombre en el texto bruto.
  const mimeTree = parseMimeTree(source);
  const mimeFlat = flattenMimeTree(mimeTree);
  const mimeAttachFindings = analyzeMimeAttachments(mimeFlat.attachments);
  findings.push(...mimeAttachFindings);

  // Respaldo para texto sin estructura MIME real (pegado a mano, sin cabeceras completas): si el
  // árbol no encontró NINGÚN adjunto real, se mantiene la detección débil por texto de siempre.
  if(mimeFlat.attachments.length===0){
    const riskyAttach = source.match(/\b[\w-]{1,255}\.(exe|scr|bat|vbs|jar|msi|ps1|cmd|pif|lnk|hta|wsf)\b/gi) || [];
    if(riskyAttach.length){
      findings.push({sev:'high', dim:'threat', id:'email.mentioned_executable_attachment', confidence:0.6, evidence:{names:[...new Set(riskyAttach)]}, title:'Se menciona un archivo adjunto de tipo ejecutable', basic:'Menciona un archivo adjunto que, al abrirlo, instalaría un programa en tu dispositivo.', eli5:'No es un documento para leer, es más parecido a una caja que instala algo nuevo en tu ordenador o móvil en cuanto la abres — por eso nunca conviene abrir uno que no esperabas.', desc:`Nombre(s) detectado(s): ${[...new Set(riskyAttach)].join(', ')}. Los ejecutables por correo son una vía clásica de instalación de malware; nunca los abras si no esperabas ese archivo.`});
    }
    const doubleExt = source.match(/[\w.-]{1,255}\.(pdf|doc|jpg|png)\.(exe|scr|js|bat)\b/gi) || [];
    if(doubleExt.length){
      findings.push({sev:'high', dim:'threat', id:'email.mentioned_double_extension', confidence:0.6, evidence:{}, title:'Adjunto con doble extensión', basic:'El nombre del archivo adjunto está disfrazado para parecer un documento, pero en realidad es un programa.', eli5:'Es como un caramelo envuelto en el papel de otro distinto: "factura.pdf.exe" parece un PDF a simple vista, pero el final real ".exe" es el que manda, y ese es el que instala algo en tu dispositivo.', desc:'Un nombre como "factura.pdf.exe" oculta la extensión real tras una falsa. Es una técnica clásica para camuflar ejecutables como documentos.'});
    }
  }

  // Enlaces del cuerpo: preferimos los reales (HTML decodificado + texto plano decodificado), que
  // arreglan el bug de quoted-printable partiendo URLs en dos líneas; unidos con la extracción
  // antigua sobre el bruto por si el mensaje no trae una estructura MIME reconocible.
  // v197: extracción con PROCEDENCIA (cuerpo, HTML, cabecera, adjunto, mensaje anidado), normalización conservadora y
  // deduplicación DESPUÉS de normalizar. Las apariciones se conservan en urlEntries[i].occurrences.
  const capsBefore = linkCapHits;
  const urlOccurrences = collectEmailUrlOccurrences(headers, mimeFlat, source);
  const urlEntries = dedupeUrlOccurrences(urlOccurrences);
  const urls = urlEntries.map(e=>e.url);
  let urlSection = '';
  if(linkCapHits > capsBefore) findings.push(omittedLinksFinding('email', urls.length, null));
  if(urls.length){
    noteCheck(findings, 'email.links', 'extractor de enlaces del correo');
    const analyzed = urls.slice(0,LINK_MAX_ANALYZED).map(u=>analyzeSingleUrl(u));
    if(urls.length > LINK_MAX_ANALYZED) findings.push(omittedLinksFinding('email', LINK_MAX_ANALYZED, urls.length));
    const anyHigh = analyzed.some(r=>!r.error && r.findings.some(f=>f.sev==='high'));
    findings.push(...correlateLinkContext(analyzed, String(source).slice(0,100000)));
    const linkWeighs = linkPressureCues(String(source).slice(0,100000)).length || analyzed.some(r=>r.findings.some(f=>f.sev==='med' && f.id!=='url.known_shortener'));
    findings.push({sev: anyHigh?'high':(linkWeighs?'low':'ok'), id:'email.links_found', confidence:1, evidence:{count:urls.length, occurrences:urlOccurrences.length, byContext:urlOccurrences.reduce((a,o)=>{a[o.context]=(a[o.context]||0)+1;return a;},{}), anyHigh}, title: urlEntries.every(e=>e.contexts.every(c=>c==='body'||c==='html')) ? `${urls.length} enlace(s) detectado(s) en el cuerpo` : `${urls.length} enlace(s) detectado(s) (cuerpo, cabeceras o adjuntos)`, basic: anyHigh ? 'El correo incluye enlaces y al menos uno de ellos dio señales serias de riesgo (los tienes analizados por separado más abajo).' : 'El correo incluye enlaces; están analizados por separado más abajo.', eli5: anyHigh ? 'Se han revisado los enlaces que trae el correo con el mismo detector que usa Vigía para direcciones web, y al menos uno de ellos hizo saltar una alarma seria.' : 'Se han revisado los enlaces que trae el correo con el mismo detector que usa Vigía para direcciones web, uno por uno.', desc: anyHigh ? 'Al menos uno de los enlaces del correo activó una alerta alta en el análisis de URL (ver detalle abajo).' : 'Se listan y analizan por separado abajo con el mismo motor de URLs.'});
    // v181 (punto F del documento "Correcciones v181": "presentar el SMS/correo como
    // resultado principal y el enlace como elemento secundario, con una acción del tipo
    // 'Ver análisis del enlace'"): en v179 se añadió una frase de contexto, pero el análisis
    // completo del enlace seguía apareciendo siempre expandido — dos resultados completos uno
    // debajo del otro. Ahora va detrás de un <details> cerrado por defecto (mismo patrón que
    // "Explícamelo de forma sencilla"): el veredicto del correo es lo único que se lee de
    // corrido: el enlace queda un clic más allá, como pide el documento.
    const linkWord = analyzed.length>1 ? 'enlaces encontrados' : 'enlace encontrado';
    urlSection = `<div class="result-block"><details class="eli5-details"><summary class="eli5-summary">Ver análisis del ${linkWord} en el correo</summary><p class="hint" style="margin:8px 0 10px;">El resultado de arriba ya tiene en cuenta ${analyzed.length>1?'estos enlaces':'este enlace'}. Esto es el análisis completo por separado, con el mismo motor que el módulo de Enlaces.</p>${analyzed.slice(0,LINK_MAX_CARDS).map((r,i)=>`<p class="hint" style="margin:8px 0 2px;">Aparece en: ${escapeHtml(describeUrlProvenance(urlEntries[i]))}${urlEntries[i].occurrences.length>1?` (${urlEntries[i].occurrences.length} apariciones)`:''}</p>`+renderUrlResult(r)).join('')}</details></div>`;
  }

  // Auditoría del experto (Correo, punto B): el TEXTO VISIBLE de un enlace HTML puede decir
  // "https://paypal.com" mientras el href real lleva a otro sitio completamente distinto. Antes
  // Vigía solo miraba el href (extractHtmlLinks) y nunca comparaba contra lo que el usuario ve.
  const htmlAnchors = mimeFlat.htmlParts.flatMap(p=>extractHtmlLinksWithText(p.text!=null?p.text:(p.decoded||'')).map(a=>Object.assign(a,{nested:!!p.nestedIn})));
  const linkTextMismatches = detectLinkTextHrefMismatches(htmlAnchors).slice(0,5);
  if(linkTextMismatches.length){
    const first = linkTextMismatches[0];
    const n = linkTextMismatches.length;
    findings.push({sev:'high', dim:'threat', id:'email.link_text_href_mismatch', confidence:0.9, evidence:{count:n, examples:linkTextMismatches.map(x=>({displayedHost:x.displayedHost, actualHost:x.actualHost}))}, title: n>1 ? `El texto visible de ${n} enlaces no coincide con su destino real` : 'El texto visible del enlace no coincide con su destino real', basic:`El correo muestra "${first.text}" como si fuera la dirección de destino, pero el enlace lleva de verdad a "${first.actualHost}".`, eli5:'Es como un cartel que señala hacia "Banco Central" pero que, si sigues la flecha, te lleva a un edificio completamente distinto. El texto de un enlace lo escribe libremente quien redacta el correo — no tiene por qué coincidir con el sitio al que apunta de verdad, y aquí no coincide.', desc:`El texto visible del enlace parece la dirección "${escapeHtml(first.displayedHost)}", pero el destino real (href) es "${escapeHtml(first.actualHost)}"${n>1?` (y ${n-1} enlace(s) más con el mismo problema, ver detalle abajo)`:''}. Es una de las señales más fiables de phishing por correo: un remitente legítimo no tiene motivo para mostrar una dirección y enlazar a otra distinta.`});
    urlSection += `<div class="result-block"><h3>Enlaces con texto engañoso (${linkTextMismatches.length})</h3><p class="hint">El texto que se ve en el correo, comparado con el destino real al que lleva cada enlace.</p><div class="headers-table">${linkTextMismatches.map(x=>`<div class="hdr-row"><span class="hdr-name">${x.nested?'[mensaje adjunto] ':''}${escapeHtml(x.text.length>70?x.text.slice(0,70)+'…':x.text)}</span><span class="hdr-val">→ ${escapeHtml(x.href.length>90?x.href.slice(0,90)+'…':x.href)}</span></div>`).join('')}</div></div>`;
  }

  if(findings.filter(f=>f.sev!=='ok').length===0){
    findings.push({sev:'ok', id:'email.no_suspicious_patterns', confidence:1, evidence:{}, title:'Sin patrones sospechosos evidentes', desc:'No se detectaron señales típicas de phishing en encabezados ni cuerpo. Sigue aplicando prudencia con enlaces y adjuntos inesperados.'});
  }

  /* Cliente de correo declarado */
  const mailClient = classifyMailClient(headers);
  if(mailClient){
    findings.push({sev:'low', id:'email.mail_client_declared', confidence:1, evidence:{client:mailClient.label||null, raw:mailClient.raw}, title: mailClient.label ? `Enviado aparentemente con: ${mailClient.label}` : 'Cliente de correo no reconocido declarado', basic:'El correo declara haberse enviado con un programa concreto, pero ese dato lo puede escribir cualquiera y no prueba nada por sí solo.', eli5:'Es como el membrete de una carta: puede decir lo que quiera quien la escribe, así que por sí solo no demuestra de dónde viene de verdad.', desc:`Cabecera detectada: "${mailClient.raw}". Es un dato fácilmente falsificable por quien envía el correo. Úsalo solo como contexto adicional, nunca como prueba por sí solo.`});
  }

  /* Cadena de saltos (Received) + línea de tiempo, ahora convertida en motor de detección real
     (auditoría del experto, Correo punto E) en vez de solo visualización. */
  const receivedHops = parseReceivedChain(headers);
  const receivedAnomalies = analyzeReceivedChainAnomalies(receivedHops);
  findings.push(...receivedAnomalies);
  const receivedSection = `<div class="result-block"><h3>Ruta del mensaje <span class="only-avanzado">(cabeceras "Received")</span></h3><p class="hint">Cada salto añade un registro de qué servidor entregó el correo a cuál, y cuándo. Se muestra en orden cronológico, del origen al destino.${receivedAnomalies.length?' Los saltos marcados con ⚠ tienen alguna anomalía detectada (detalle en la lista de hallazgos de arriba).':''}</p>${renderReceivedTimeline(receivedHops, receivedAnomalies)}</div>`;

  /* Cabeceras completas */
  const importantHeaderNames = ['From','To','Reply-To','Return-Path','Subject','Date','Message-ID','X-Mailer','User-Agent','Content-Type'];
  const missingHeaders = importantHeaderNames.filter(n=>!getHeaderValue(headers, n));
  if(headers.length && (missingHeaders.includes('Message-ID') || missingHeaders.includes('Date'))){
    findings.push({sev:'low', id:'email.missing_technical_headers', confidence:0.7, evidence:{missing:missingHeaders.filter(n=>n==='Message-ID'||n==='Date')}, title:'Faltan cabeceras técnicas habituales', basic:'Faltan algunos datos técnicos que casi todo correo real suele llevar.', eli5:'Es un poco como una carta sin matasellos ni número de registro: no significa automáticamente que sea falsa, pero es un detalle que casi siempre está presente en el correo genuino y aquí no aparece.', desc:`Ausentes: ${missingHeaders.filter(n=>n==='Message-ID'||n==='Date').join(', ')}. Casi todo correo legítimo generado por un servidor real las incluye. Su ausencia es una señal débil pero digna de nota.`});
  }
  const headersTable = headers.length ? `<div class="result-block"><h3>Todas las cabeceras detectadas (${headers.length})</h3><div class="headers-table">${headers.map(h=>`<div class="hdr-row"><span class="hdr-name">${escapeHtml(h.name)}</span><span class="hdr-val">${escapeHtml(h.value.length>300?h.value.slice(0,300)+'…':h.value)}</span></div>`).join('')}</div></div>` : '';

  /* Autenticidad: Authentication-Results ya presente (sin red) + botón de verificación real bajo demanda */
  const fromDomainForAuth = extractEmailAddr(fromHeader).split('@')[1]?.toLowerCase() || '';
  const arResult = parseAuthenticationResults(headers);
  const arcChainSync = parseArcChain(headers);
  const authUid = 'auth' + Math.random().toString(36).slice(2,10);
  const authEvidence = buildEmailAuthEvidence(headers, { fromDomain: fromDomainForAuth, returnDomain });
  emailAuthCache[authUid] = { headers, bodyText, fromDomain: fromDomainForAuth, returnDomain, evidence: authEvidence };
  const authSection = `<div class="result-block">
    <h3>Autenticidad del remitente <span class="only-avanzado">(SPF / DKIM / DMARC${arcChainSync?' / ARC':''})</span></h3>
    <p class="hint">${arResult ? 'El mensaje incluye resultados de autenticación DECLARADOS por un servidor receptor: Vigía los muestra, pero no los ha verificado ni puede comprobar quién escribió esa cabecera. Con tu permiso, se puede además consultar el DNS público y verificar criptográficamente la firma DKIM aquí mismo (la única comprobación propia que hace Vigía).' : 'El mensaje no trae resultados de verificación de un servidor receptor. Con tu permiso, se puede hacer una comprobación propia consultando el DNS público (SPF/DMARC publicados) y verificando criptográficamente la firma DKIM si existe.'}${arcChainSync?` Este correo además trae una cadena ARC de ${arcChainSync.length} eslabón(es) (pasó por al menos un intermediario, p. ej. una lista de correo o una pasarela corporativa) — se incluye en la misma comprobación.`:''}</p>
    <div id="auth-layers-${authUid}" class="mt">${renderAuthLayersHtml(authEvidence)}</div>
    <div class="row mt"><button class="btn ghost email-auth-btn" data-uid="${authUid}">Verificar autenticidad del remitente</button></div>
    <div id="auth-${authUid}" class="mt"></div>
  </div>`;

  const MIME_ANOMALY_LABEL = { boundary_missing:'multipart sin boundary', boundary_missing_recovered:'boundary ausente: recuperado del cuerpo', boundary_mismatch_recovered:'boundary declarado ≠ usado: recuperado', multipart_not_closed:'multipart sin cierre final', multipart_unparseable:'multipart ilegible', multipart_treated_as_text:'tratado como texto', unknown_charset:'charset desconocido', charset_decode_errors:'bytes no decodificables con el charset', unknown_transfer_encoding:'Content-Transfer-Encoding desconocido', base64_invalid_chars:'base64 con caracteres inesperados', base64_not_base64:'declarado base64 pero no lo es', base64_truncated:'base64 truncado', base64_missing_padding_or_truncated:'base64 sin relleno o truncado', base64_data_after_padding:'datos tras el relleno base64', base64_decode_failed:'base64 no decodificable', quoted_printable_malformed:'quoted-printable malformado', duplicate_header:'cabecera duplicada', duplicate_param:'parámetro duplicado', invalid_content_type:'Content-Type inválido', unterminated_quoted_string:'comillas sin cerrar', orphan_continuation_line:'línea de continuación huérfana', malformed_header_line:'línea de cabecera malformada', part_without_headers:'parte sin cabeceras', headerless_message:'mensaje sin cabeceras', nested_message_without_headers:'mensaje anidado sin cabeceras', rfc2231_missing_segment:'RFC 2231: segmento ausente', rfc2231_bad_syntax:'RFC 2231: sintaxis errónea', bad_percent_encoding:'percent-encoding inválido', path_in_filename:'ruta en el nombre de archivo', control_chars_in_filename:'caracteres de control en el nombre', bidi_or_invisible_chars_in_filename:'caracteres bidi/invisibles en el nombre', depth_limit_reached:'límite de profundidad', node_limit_reached:'límite de partes', part_parse_error:'error al leer una parte', space_before_colon:'espacio antes de ":"', param_without_value:'parámetro sin valor' };
  const mimeAnoms = (mimeTree.allAnomalies || []).filter(a=>a.code !== 'headerless_message');
  const mimeSection = mimeAnoms.length ? `<div class="result-block"><h3>Estructura del mensaje (MIME) <span class="only-avanzado">— ${mimeAnoms.length} irregularidad(es) tolerada(s)</span></h3><p class="hint">Vigía ha podido leer el mensaje pese a estas irregularidades (se recupera lo posible y no se ejecuta nada). Solo informativo.</p><div class="headers-table">${mimeAnoms.slice(0,12).map(a=>`<div class="hdr-row"><span class="hdr-name">parte ${escapeHtml(a.partId)}</span><span class="hdr-val">${escapeHtml(MIME_ANOMALY_LABEL[a.code]||a.code)}${a.detail?' — '+escapeHtml(a.detail):''}</span></div>`).join('')}</div></div>` : '';
  return { findings, urlSection, subject: subjectHeader || fromAddr || 'correo analizado', receivedSection, mimeSection, headersTable, authSection, fromDomain: fromDomainForAuth, returnDomain, replyDomain, authUid, authEvidence, urlEntries, urlOccurrences, mime: { root: mimeTree, flat: mimeFlat, anomalies: mimeTree.allAnomalies || [] } };
}

/* =========================================================================
   Lector de archivos .msg (Outlook) — construido sobre un parser genérico
   del contenedor OLE/CFBF (Compound File Binary Format), el mismo formato
   binario que ya usan los .doc/.xls antiguos. Outlook guarda cada propiedad
   del mensaje (asunto, remitente, cabeceras originales, cuerpo, adjuntos)
   como un "stream" con nombre "__substg1.0_TTTTYYYY", donde TTTT es el
   identificador de la propiedad y YYYY indica el tipo: 001E = texto ANSI,
   001F = texto Unicode (UTF-16LE). Se soportan ambas variantes.
   ========================================================================= */

function parseCFBF(bytes){
  if(!bytesEqual(bytes,0,[0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1])) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const ENDOFCHAIN = 0xFFFFFFFE, FREESECT = 0xFFFFFFFF, FATSECT = 0xFFFFFFFD;

  const sectorShift = dv.getUint16(30, true);
  const sectorSize = 1 << sectorShift;
  const miniSectorShift = dv.getUint16(32, true);
  const miniSectorSize = 1 << miniSectorShift;
  const numFatSectors = dv.getUint32(44, true);
  const dirStartSector = dv.getUint32(48, true);
  const miniStreamCutoff = dv.getUint32(56, true);
  const miniFatStartSector = dv.getUint32(60, true);
  const numMiniFatSectors = dv.getUint32(64, true);
  const difatStartSector = dv.getUint32(68, true);
  const numDifatSectors = dv.getUint32(72, true);

  const sectorOffset = sec => 512 + sec*sectorSize;

  // DIFAT: primeras 109 entradas en la cabecera; se amplía con sectores DIFAT si hiciera falta
  const difat = [];
  for(let i=0;i<109;i++){
    const v = dv.getUint32(76+i*4, true);
    if(v!==FREESECT) difat.push(v);
  }
  let difatSec = difatStartSector, guardD=0;
  while(difatSec!==ENDOFCHAIN && difatSec!==FREESECT && guardD<10000 && numDifatSectors>0){
    guardD++;
    const off = sectorOffset(difatSec);
    for(let i=0;i<sectorSize/4-1;i++){
      const v = dv.getUint32(off+i*4, true);
      if(v!==FREESECT && v!==ENDOFCHAIN) difat.push(v);
    }
    difatSec = dv.getUint32(off+sectorSize-4, true);
  }

  // FAT completa
  const fat = [];
  for(const fatSec of difat.slice(0, Math.max(numFatSectors, difat.length))){
    const off = sectorOffset(fatSec);
    for(let i=0;i<sectorSize/4;i++) fat.push(dv.getUint32(off+i*4, true));
  }

  function readChainAll(startSec){
    const chunks = [];
    let sec = startSec, guard=0;
    while(sec!==ENDOFCHAIN && sec!==FREESECT && sec!==undefined && guard<200000){
      guard++;
      const off = sectorOffset(sec);
      chunks.push(bytes.subarray(off, Math.min(off+sectorSize, bytes.length)));
      sec = fat[sec];
    }
    let total=0; for(const c of chunks) total+=c.length;
    const out = new Uint8Array(total);
    let pos=0; for(const c of chunks){ out.set(c,pos); pos+=c.length; }
    return out;
  }

  // Directorio: 128 bytes por entrada
  const dirBytes = readChainAll(dirStartSector);
  const dirDv = new DataView(dirBytes.buffer, dirBytes.byteOffset, dirBytes.byteLength);
  const numEntries = Math.floor(dirBytes.length/128);
  const entries = [];
  for(let i=0;i<numEntries;i++){
    const off = i*128;
    const nameLen = dirDv.getUint16(off+64, true);
    let name = '';
    if(nameLen>0){
      name = new TextDecoder('utf-16le').decode(dirBytes.subarray(off, off+Math.max(0,nameLen-2)));
    }
    entries.push({
      idx:i, name,
      type: dirBytes[off+66],
      left: dirDv.getUint32(off+68, true),
      right: dirDv.getUint32(off+72, true),
      child: dirDv.getUint32(off+76, true),
      startSector: dirDv.getUint32(off+116, true),
      size: dirDv.getUint32(off+120, true), // parte baja de 64 bits; suficiente para mensajes normales
    });
  }
  const root = entries.find(e=>e.type===5) || entries[0];

  // Mini-stream y Mini-FAT (los streams pequeños, la mayoría de propiedades de un .msg, viven aquí)
  const miniStreamData = root ? readChainAll(root.startSector).subarray(0, root.size) : new Uint8Array(0);
  const miniFat = [];
  if(numMiniFatSectors>0){
    const miniFatBytes = readChainAll(miniFatStartSector);
    const mdv = new DataView(miniFatBytes.buffer, miniFatBytes.byteOffset, miniFatBytes.byteLength);
    for(let i=0;i*4<miniFatBytes.length;i++) miniFat.push(mdv.getUint32(i*4, true));
  }
  function readMiniChain(startMiniSec, size){
    const out = new Uint8Array(size);
    let sec = startMiniSec, pos=0, guard=0;
    while(sec!==ENDOFCHAIN && sec!==FREESECT && pos<size && guard<200000){
      guard++;
      const off = sec*miniSectorSize;
      const chunk = miniStreamData.subarray(off, Math.min(off+miniSectorSize, off+(size-pos)));
      out.set(chunk, pos); pos+=chunk.length;
      sec = miniFat[sec];
    }
    return out;
  }
  function readStream(entry){
    if(!entry || entry.size===0) return new Uint8Array(0);
    if(entry.size < miniStreamCutoff) return readMiniChain(entry.startSector, entry.size);
    return readChainAll(entry.startSector).subarray(0, entry.size);
  }

  // Recorrido en orden del árbol rojo-negro de hijos de un storage (root o una subcarpeta de adjunto)
  function getChildren(storageEntry){
    const out = [];
    const NOSTREAM = 0xFFFFFFFF;
    function walk(id){
      if(id===NOSTREAM || id===undefined) return;
      const e = entries[id];
      if(!e) return;
      walk(e.left);
      out.push(e);
      walk(e.right);
    }
    if(storageEntry) walk(storageEntry.child);
    return out;
  }

  return { entries, root, getChildren, readStream };
}

function decodeMsgPropStream(name, bytes){
  const m = name.match(/^__substg1\.0_([0-9A-Fa-f]{4})([0-9A-Fa-f]{4})$/i);
  if(!m) return null;
  const tag = m[1].toUpperCase(), type = m[2].toUpperCase();
  if(type==='001F') return { tag, type, text:new TextDecoder('utf-16le').decode(bytes) };
  if(type==='001E') return { tag, type, text:toLatin1String(bytes) };
  return { tag, type, bytes };
}

function parseMsgFile(bytes){
  const cfbf = parseCFBF(bytes);
  if(!cfbf) throw new Error('No es un archivo OLE/CFBF válido (no parece un .msg real)');
  let subject='', senderName='', senderEmail='', transportHeaders='', bodyText='';
  const attachments = [];

  for(const entry of cfbf.getChildren(cfbf.root)){
    if(entry.type===2){ // stream
      const dec = decodeMsgPropStream(entry.name, cfbf.readStream(entry));
      if(!dec || !dec.text) continue;
      if(dec.tag==='0037') subject = dec.text;
      else if(dec.tag==='0C1A') senderName = dec.text;
      else if(dec.tag==='0C1F' || dec.tag==='5D01' || dec.tag==='5D02') senderEmail = dec.text;
      else if(dec.tag==='007D') transportHeaders = dec.text;
      else if(dec.tag==='1000') bodyText = dec.text;
    } else if(entry.type===1 && /^__attach_version1\.0_#/i.test(entry.name)){ // storage = adjunto
      let fname = '';
      for(const c of cfbf.getChildren(entry)){
        const dec = decodeMsgPropStream(c.name, cfbf.readStream(c));
        if(dec && (dec.tag==='3707' || dec.tag==='3704') && dec.text) fname = dec.text;
      }
      if(fname) attachments.push(fname);
    }
  }

  let source;
  if(transportHeaders && transportHeaders.trim()){
    // El .msg conservó las cabeceras SMTP originales: se reutiliza tal cual el motor de análisis de .eml
    source = transportHeaders.trim();
    if(!/^subject:/im.test(source) && subject) source += '\nSubject: ' + subject;
    source += '\n\n' + bodyText;
  } else {
    // Sin cabeceras de transporte (mensaje nunca transportado por SMTP, p. ej. borrador): se reconstruye
    // una cabecera mínima a partir de las propiedades MAPI disponibles.
    const fromLine = senderEmail ? `From: "${senderName||senderEmail}" <${senderEmail}>` : (senderName ? `From: ${senderName}` : '');
    source = [fromLine, subject?('Subject: '+subject):'', '', bodyText].filter(Boolean).join('\n');
  }
  if(attachments.length) source += '\n\n[Adjuntos detectados en el .msg: ' + attachments.join(', ') + ']';

  return { source, attachments, subject, senderName, senderEmail, hadTransportHeaders: !!(transportHeaders && transportHeaders.trim()) };
}

let emlReadSeq = 0;   // v234: identificador de lectura; elegir otro archivo o limpiar invalida la lectura anterior (su texto tardío no pisa el campo)
document.getElementById('eml-file').addEventListener('change', async (e)=>{
  const seq = ++emlReadSeq;
  const f = e.target.files[0];
  if(!f) return;
  const status = document.getElementById('eml-file-status');
  // Punto de entrada de correo (sección 7 del documento de límites de tamaño): antes no había
  // NINGUNA comprobación de tamaño aquí — se llamaba a f.arrayBuffer()/f.text() directamente.
  const sizeErr = validateFileSize(f, MAX_GENERIC_FILE_SIZE);
  if(sizeErr){
    status.innerHTML = '';
    document.getElementById('eml-text').value = '';
    e.target.value = '';
    alert(`Archivo demasiado grande. Este archivo ocupa ${(f.size/1024/1024).toFixed(1)} MB y el límite admitido es de ${MAX_GENERIC_FILE_SIZE/1024/1024} MB. No se ha leído ni analizado su contenido.`);
    return;
  }
  const ext = getExt(f.name);
  if(ext === 'msg'){
    status.innerHTML = '<span class="spinner"></span> leyendo archivo .msg…';
    try{
      const buf = await f.arrayBuffer();
      if(seq !== emlReadSeq) return;
      const bytes = new Uint8Array(buf);
      if(!bytesEqual(bytes,0,[0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1])){
        throw new Error('el archivo no tiene la cabecera OLE/CFBF esperada de un .msg');
      }
      const msg = parseMsgFile(bytes);
      document.getElementById('eml-text').value = msg.source;
      status.textContent = msg.hadTransportHeaders
        ? '.msg leído correctamente (con cabeceras SMTP originales).'
        : '.msg leído correctamente (sin cabeceras SMTP originales, análisis basado en asunto, remitente y cuerpo).';
    }catch(err){
      if(seq !== emlReadSeq) return;
      status.textContent = '';
      document.getElementById('eml-text').value = '';
      alert('No se pudo leer el archivo .msg: ' + (err.message || 'formato no reconocido'));
    }
  } else {
    status.textContent = '';
    const text = await f.text();
    if(seq !== emlReadSeq) return;
    document.getElementById('eml-text').value = text;
  }
});

document.getElementById('eml-analyze-btn').addEventListener('click', ()=>{
  const sourceFull = document.getElementById('eml-text').value;
  const source = sourceFull.length > INPUT_LIMITS.emailChars ? sourceFull.slice(0, INPUT_LIMITS.emailChars) : sourceFull;
  const out = document.getElementById('email-results');
  if(!source.trim()){ out.innerHTML = '<p class="hint">Importa un .eml o pega el contenido del correo.</p>'; return; }
  const res = analyzeEmailSource(source);
  if(source.length < sourceFull.length) res.findings.push(inputTruncatedFinding('email', sourceFull.length, source.length));
  const brand = extractBrandTag(res.findings);
  checkDomainBrandCorrelation(res.fromDomain, brand, 'email', res.findings);
  const score = computeHeadlineScore(res.findings, 'email');
  const historyTs = saveHistory('email', res.subject, score, {unresolved: hasUnknownDestination(res.findings), tags: Object.assign(res.fromDomain?{domain:res.fromDomain}:{}, brand?{brand}:{}), findings: res.findings});
  if(res.authUid && emailAuthCache[res.authUid]) emailAuthCache[res.authUid].historyTs = historyTs;
  const uid = 'e' + Math.random().toString(36).slice(2,10);
  if(res.authUid && emailAuthCache[res.authUid]) emailAuthCache[res.authUid].reportUid = uid;
  registerReport(uid, {
    kind: 'email', title: 'Informe de análisis de correo electrónico',
    subject: res.subject, score, findings: res.findings,
    disclaimer: 'La autenticidad del remitente (SPF/DKIM/DMARC) se verifica bajo petición (mejor esfuerzo): se lee el resultado del servidor receptor si está presente, y opcionalmente se consulta el DNS público y se verifica criptográficamente la firma DKIM. No sustituye la validación real que hizo tu propio servidor de correo al recibir el mensaje, ni ejecuta enlaces o adjuntos.'
  });
  out.innerHTML = `<div class="card">
    <div class="row vg-row-end">${exportButtonHtml(uid)}</div>
    ${renderVerdict(score, null, 'email', res.findings)}
    ${renderAnalyzedSubject('Correo analizado', res.subject || 'sin asunto')}
    ${declaredAuthAlert(res.authEvidence)}
    ${renderDimensionBars(computeDimensionScores(res.findings, 'email'))}
    <div class="result-block">${renderFindings(res.findings, 'email')}</div>
  </div>${res.urlSection}
  ${res.mimeSection}
  <details class="vg-fold vg-opciones vg-correo"><summary>Comprobar quién envió el correo</summary>
    <div class="card">${res.authSection}</div>
    ${eiEmailSection(uid, res)}
      <p class="disclaimer"><b>Nota:</b> la autenticidad del remitente <span class="only-avanzado">(SPF/DKIM/DMARC)</span> se verifica bajo petición (mejor esfuerzo, ver botón arriba); no sustituye la validación real de tu propio servidor de correo, ni ejecuta enlaces o adjuntos.</p>
  </details>
  <details class="vg-fold vg-opciones vg-cabeceras"><summary>Ruta y cabeceras del correo</summary>
    <div class="card">${res.receivedSection}</div>
    <div class="card">${res.headersTable}</div>
  </details>`;
  pulseSignal(score);
});
/* Rev. 14: la tabla de autenticación va plegada; un fallo DECLARADO no puede quedar oculto. Solo informa: no puntúa. */
function declaredAuthAlert(A){
  const bad = ['spf','dkim','dmarc'].map(k=>{
    const r = [...new Set(((A && A.mechanisms && A.mechanisms[k] && A.mechanisms[k].declaredAll) || []).map(d=>String(d.result||'').toLowerCase()).filter(v=>['fail','softfail','permerror'].includes(v)))];
    return r.length ? k.toUpperCase() + ': ' + r.join(' / ') : '';
  }).filter(Boolean);
  if(!bad.length) return '';
  return `<div class="result-block vg-auth-alerta"><p><b>Según la cabecera del correo, hubo problemas al comprobar quién lo envió.</b> <span class="only-avanzado">(${escapeHtml(bad.join(' · '))})</span></p><p class="hint">Vigía no lo ha verificado. Puedes ver los detalles en «Comprobar quién envió el correo».</p></div>`;
}
document.getElementById('eml-clear-btn').addEventListener('click', ()=>{
  emlReadSeq++;   // v234
  document.getElementById('eml-text').value='';
  document.getElementById('eml-file').value='';
  document.getElementById('email-results').innerHTML='';
});

/* ---- Modo "solo remitente": analiza una dirección de correo aislada ---- */
const DISPOSABLE_DOMAINS = ['mailinator.com','guerrillamail.com','10minutemail.com','tempmail.com',
  'yopmail.com','temp-mail.org','trashmail.com','getnada.com','dispostable.com','fakeinbox.com',
  'sharklasers.com','maildrop.cc','moakt.com','mohmal.com','emailondeck.com','throwawaymail.com',
  'mytemp.email','tempinbox.com','burnermail.io','inboxkitten.com'];
const FREE_WEBMAIL_DOMAINS = ['gmail.com','outlook.com','hotmail.com','yahoo.com','icloud.com',
  'live.com','aol.com','protonmail.com','gmx.com','mail.com','zoho.com'];

function analyzeSenderAddress(addr){
  const findings = [];
  const clean = addr.trim();
  const m = clean.match(/^([^@\s]+)@([^@\s]+)$/);
  if(!m){
    return { findings:[{ dim:'threat',sev:'med', title:'No parece una dirección de correo válida', desc:'Debe tener el formato usuario@dominio.com, sin espacios.'}], domain:'' };
  }
  const [, local, domainRaw] = m;
  const domain = domainRaw.toLowerCase();

  // Reutiliza el motor de dominios del módulo de URLs construyendo una URL equivalente
  const domainAnalysis = analyzeSingleUrl('https://'+domain+'/');
  if(!domainAnalysis.error){
    domainAnalysis.findings.forEach(f=>{ if(f.sev!=='ok') findings.push(f); });
  }

  if(DISPOSABLE_DOMAINS.includes(domain)){
    findings.push({sev:'med', id:'email.disposable_domain', confidence:1, evidence:{domain}, title:'Dominio de correo desechable/temporal', basic:'Se envió desde un correo "de usar y tirar", pensado para desaparecer a los pocos minutos u horas.', eli5:'Es como un teléfono de prepago que se tira después de una sola llamada: se usa para que nadie pueda rastrear quién hay detrás. Una empresa real casi nunca escribe desde uno de estos.', desc:`"${domain}" es un proveedor de correos de usar-y-tirar. Muy común en cuentas creadas para fraude, registros falsos o para evitar ser rastreado. No es señal definitiva, pero conviene desconfiar si dice representar a una empresa.`});
  }

  if(FREE_WEBMAIL_DOMAINS.includes(domain)){
    const mention = classifyBrandMention(local.toLowerCase().replace(/[._-]/g,''));
    if(mention){
      findings.push({sev:'high', dim:'threat', id:'email.brand_in_free_provider', confidence:CORRELATION_CONFIDENCE.BRAND_IMPERSONATION_LOW, indicatorType:'brand_mention', indicatorValue:mention.brand, context:'email_local_part', evidence:{domain, brand:mention.brand}, title:`Nombre de marca "${mention.brand}" en un correo gratuito genérico`, basic:`El nombre de usuario incluye ${brandName(mention.brand)}, pero se envía desde una cuenta gratuita como cualquiera puede crear, no desde la dirección real de esa empresa.`, eli5:`Es como si alguien se hiciera una tarjeta de visita gratis con el logo de una empresa conocida pegado encima: cualquiera puede poner ese nombre en la parte visible, pero la empresa real no reparte tarjetas así.`, desc:`La dirección usa un proveedor gratuito (${domain}) pero el nombre de usuario imita a "${mention.brand}". Las empresas legítimas prácticamente nunca contactan de forma oficial desde una cuenta @${domain}.`});
    }
  }

  if(/\+.*@/.test(clean)){
    findings.push({sev:'low', id:'email.plus_alias', confidence:1, evidence:{}, title:'Dirección con "alias +"', basic:'La dirección incluye un signo "+", una función normal de muchos proveedores de correo, no una señal de peligro.', eli5:'Es como añadir una coletilla a tu propio nombre para organizarte mejor, no algo que haga un estafador — mucha gente lo usa a propósito para filtrar su correo.', desc:'El signo "+" en la parte local es una función legítima de muchos proveedores (para filtrar correo), no es en sí una señal de riesgo, solo un dato informativo.'});
  }

  if(findings.length===0){
    findings.push({sev:'ok', id:'email.sender_no_heuristic_flags', confidence:1, evidence:{}, title:'Sin patrones heurísticos sospechosos', desc:'El dominio y el nombre de usuario no activan ninguna de las comprobaciones de Vigía. Esto no confirma que el remitente sea legítimo: sigue verificando el contexto del mensaje.'});
  }
  return { findings, domain };
}

async function checkDomainHasMX(domain, op){   // v234: op (opcional) ata la consulta a la ejecución que la cancela
  return lookupDnsRecordType(domain, 'MX', op); // v208: respuesta validada, con tiempo y tamaño máximos
}

document.getElementById('sender-analyze-btn').addEventListener('click', ()=>{
  const addr = document.getElementById('sender-addr').value;
  const out = document.getElementById('email-results');
  if(!addr.trim()){ out.innerHTML = '<p class="hint">Escribe una dirección de correo.</p>'; return; }
  const { findings, domain } = analyzeSenderAddress(addr);
  const brand = extractBrandTag(findings);
  checkDomainBrandCorrelation(domain, brand, 'email', findings);
  const score = computeHeadlineScore(findings, 'email-remitente');
  saveHistory('email', addr, score, {tags: Object.assign(domain?{domain}:{}, brand?{brand}:{}), findings, module: 'email-remitente'});
  const uid = 's' + Math.random().toString(36).slice(2,10);
  const pdfUid = 'sp' + Math.random().toString(36).slice(2,10);
  registerReport(pdfUid, {
    kind: 'email-remitente', title: 'Informe de análisis del remitente', subject: addr.trim(), score, findings,
  });
  out.innerHTML = `<div class="card">
    <div class="row vg-row-between">
      <div class="hint" style="font-family:var(--mono);margin-bottom:10px;word-break:break-all;flex:1;min-width:200px;">${escapeHtml(addr.trim())}</div>
      ${exportButtonHtml(pdfUid)}
    </div>
    ${renderVerdict(score, null, 'email-remitente', findings)}
    ${renderDimensionBars(computeDimensionScores(findings, 'email'))}
    <div class="result-block">${renderFindings(findings, 'email-remitente')}</div>
    ${domain ? `<div class="result-block">
      <h3>Comprobación de servidores de correo (MX)</h3>
      <p class="hint">Con tu permiso, se consulta un resolutor DNS público (Cloudflare) para ver si "${escapeHtml(domain)}" tiene servidores de correo configurados. Un dominio sin MX y sin web reales no puede recibir ni enviar correo de forma legítima, fuerte indicio de dominio inventado o inactivo.</p>
      <div class="row mt"><button class="btn ghost mx-check-btn" data-uid="${uid}" data-domain="${encodeURIComponent(domain)}">Comprobar registros MX</button></div>
      <div id="mx-${uid}" class="mt"></div>
    </div>` : ''}
    ${domain ? eiSenderDomainSection(pdfUid, domain) : ''}
  </div>`;
  pulseSignal(score);
});
document.getElementById('sender-clear-btn').addEventListener('click', ()=>{
  document.getElementById('sender-addr').value='';
  document.getElementById('email-results').innerHTML='';
});

document.addEventListener('click', async (e)=>{
  const btn = e.target.closest('.mx-check-btn');
  if(!btn) return;
  const uid = btn.dataset.uid;
  const domain = decodeURIComponent(btn.dataset.domain);
  const box = document.getElementById('mx-'+uid);
  const _pvMx = privInternalHostReason(domain);
  if(_pvMx){ box.innerHTML = privPrivateTargetHtml(_pvMx); return; }
  const run = VigiaRuns.child(btn, { box, busyHtml:'<span class="spinner" aria-hidden="true"></span> consultando…', label:'Registros MX' });   // v234
  if(!run) return;
  box.innerHTML = '<span class="hint"><span class="spinner" aria-hidden="true"></span> consultando cloudflare-dns.com…</span>';
  try{
    const data = await run.guard(checkDomainHasMX(domain, run.privOp('Registros MX · ' + domain)));
    run.check();
    const answers = (data.Answer||[]).filter(a=>a.type===15);
    if(data.Status === 3){
      box.innerHTML = renderFinding({ dim:'authenticity',sev:'high', title:'El dominio no existe (NXDOMAIN)', desc:`"${domain}" no está registrado o no resuelve en DNS público. Un remitente con un dominio inexistente es prácticamente siempre falso.`});
    } else if(answers.length===0){
      box.innerHTML = renderFinding({ dim:'threat',sev:'med', title:'Sin registros MX', desc:`"${domain}" existe pero no tiene servidores de correo (MX) configurados. Es inusual para un dominio que envía correo de forma legítima. Revísalo con más atención.`});
    } else {
      box.innerHTML = renderFinding({ dim:'threat',sev:'ok', title:`${answers.length} registro(s) MX encontrado(s)`, desc:'El dominio tiene servidores de correo configurados. Esto confirma que puede enviar/recibir correo, pero no garantiza que este mensaje en concreto sea legítimo.'});
    }
  }catch(err){
    if(run.isStale(err)) return;
    box.innerHTML = `<p class="hint">No se pudo consultar el DNS público (${escapeHtml(err.message||'error de red')}). Puede que no tengas conexión en este momento.</p>`;
  } finally {
    run.end();
  }
});

/* ---- Modo captura de pantalla con OCR (Tesseract.js, Worker explícito cargado bajo demanda) ----
   Auditoría del experto sobre OCR (documento aparte): antes se llamaba a Tesseract.recognize(f,...)
   de un tirón, sin validar el archivo, sin límite de tamaño/dimensiones, sin progreso real, sin
   cancelación y sin liberar nunca el object URL de la preview. Reescrito de forma quirúrgica: SOLO
   este bloque cambia — analyzeEmailSource(), el scoring y el resto de módulos quedan intactos. */
const MAX_OCR_FILE_SIZE = 20 * 1024 * 1024; // 20 MB
const MAX_OCR_DIMENSION = 4096; // px por lado — suficiente para una captura de pantalla nítida
const MAX_OCR_PIXELS = 16000000; // 16 megapíxeles
const MIN_OCR_TEXT_LENGTH = 10;
const OCR_TIMEOUT_MS = 60000;

let tesseractLoaded = false;
/* v223 — OCR AUTOHOSPEDADO (privacidad y uso sin conexión). Si la carpeta vendor/tesseract/ acompaña a Vigía (se rellena con
   tools/fetch-ocr-assets.mjs, que verifica cada archivo contra los hashes fijados en tools/ocr-assets.json), el motor, su worker, el núcleo
   WebAssembly y los datos de idioma se leen del MISMO origen: no sale ninguna petición ni se pide permiso. Si falta CUALQUIERA de ellos se
   usa el CDN como hasta ahora (con consentimiento). Solo se autohospeda el modo LSTM (el único que usa Vigía). */
const VIGIA_OCR_LOCAL = Object.freeze({
  base: 'vendor/tesseract/',
  script: Object.freeze({ path: 'tesseract.min.js', sri: 'sha384-Ptw8HCYAWF6vIop6WuGxfSCiDCIzUWqjrHYfx8Vd0S4CMBaicAdBh2y+Ufle664A' }),
  required: Object.freeze(['tesseract.min.js', 'worker.min.js', 'core/tesseract-core-simd-lstm.wasm.js', 'core/tesseract-core-lstm.wasm.js', 'lang/spa.traineddata.gz', 'lang/eng.traineddata.gz'])
});
let _ocrLocalProbe = null;   // Promise<boolean>
let _ocrUsingLocal = false;
function ocrLocalUrl(rel){ return new URL(VIGIA_OCR_LOCAL.base + rel, document.baseURI).href; }
/* v228 (A07): la inicialización también tiene plazo; un worker que llegue tarde se cierra. */
function vigiaOcrInit(promise, ms){
  return new Promise((resolve, reject) => {
    let late = false;
    const t = setTimeout(() => { late = true; reject(new Error('El motor OCR no ha arrancado a tiempo')); }, ms || 60000);
    promise.then(w => { clearTimeout(t); if(late) w.terminate().catch(()=>{}); else resolve(w); }, e => { clearTimeout(t); reject(e); });
  });
}
function ocrLocalAvailable(){
  if(!_ocrLocalProbe){
    _ocrLocalProbe = (async () => {
      const has = async rel => {
        const url = ocrLocalUrl(rel);
        let r = typeof caches !== 'undefined' ? await caches.match(url) : null;
        if(!r){   // v228 (A07): GET (el SW no intercepta HEAD), acotado en tiempo y sin leer el cuerpo aquí
          const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), 30000);
          try{ r = await fetch(url, { credentials:'omit', signal: ctl.signal }); await r.arrayBuffer(); } finally{ clearTimeout(t); }
        }
        return r.ok && !/text\/html/i.test(r.headers.get('Content-Type') || '');
      };
      try{ for(const rel of VIGIA_OCR_LOCAL.required){ if(!await has(rel)) throw new Error('ausente'); } return true; }
      catch(_){ _ocrLocalProbe = null; return false; }   // v228: un fallo no se memoriza
    })();
  }
  return _ocrLocalProbe;
}
/* Opciones de createWorker: URL absolutas (el worker no resuelve rutas relativas) y sin envoltorio blob:. Vacío si se usa el CDN. */
function ocrWorkerOptions(){
  if(!_ocrUsingLocal) return {};
  return { workerPath: ocrLocalUrl('worker.min.js'), corePath: ocrLocalUrl('core'), langPath: ocrLocalUrl('lang'), workerBlobURL: false, gzip: true };
}
async function ensureTesseract(){
  if(tesseractLoaded) return;
  if(await ocrLocalAvailable()){
    try{
      await vigiaInjectScript(ocrLocalUrl(VIGIA_OCR_LOCAL.script.path), VIGIA_OCR_LOCAL.script.sri);
      if(window.Tesseract){ _ocrUsingLocal = true; tesseractLoaded = true; return; }
    }catch(_){ /* copia local incompleta o con SRI distinto: se recurre al CDN, con consentimiento */ }
  }
  await requestExternalConsent(['cdn_cdnjs', 'cdn_jsdelivr'], { preview: 'Tesseract.js 5.0.4 (cdnjs) y su worker, núcleo WebAssembly y datos de idioma (jsDelivr)' }); // v209
  await new Promise((resolve, reject)=>{
    const s = document.createElement('script');
    s.src = 'https://cdnjs.cloudflare.com/ajax/libs/tesseract.js/5.0.4/tesseract.min.js';
    s.crossOrigin = 'anonymous';
    s.integrity = 'sha384-Ptw8HCYAWF6vIop6WuGxfSCiDCIzUWqjrHYfx8Vd0S4CMBaicAdBh2y+Ufle664A';
    s.onload = resolve; s.onerror = reject;
    document.head.appendChild(s);
  });
  tesseractLoaded = true;
}

// Comprobaciones puras sobre el archivo (sin tocar el DOM ni decodificar nada), para poder probarse
// con datos reales sin necesitar un navegador real. Lanza un error con .ocrErrorType para que el
// manejador de clic pueda mostrar un mensaje específico en vez de uno genérico.
function validateOcrFileMeta(file){
  if(!file){ const e = new Error('No se ha seleccionado ningún archivo.'); e.ocrErrorType='invalid'; throw e; }
  if(!file.type || !file.type.startsWith('image/')){
    const e = new Error('El archivo no parece ser una imagen.'); e.ocrErrorType='invalid'; throw e;
  }
  if(file.size > MAX_OCR_FILE_SIZE){
    const e = new Error(`La captura pesa ${(file.size/1024/1024).toFixed(1)} MB; el máximo admitido es ${MAX_OCR_FILE_SIZE/1024/1024} MB.`); e.ocrErrorType='too_large'; throw e;
  }
}
// Igualmente pura: calcula las dimensiones finales tras aplicar el límite por lado Y el límite de
// megapíxeles (el más restrictivo de los dos gana). Devuelve la misma dimensión si no hace falta
// reescalar, para que el llamador pueda decidir usar la imagen original sin tocarla.
function computeOcrTargetDimensions(width, height){
  let scale = 1;
  if(width > MAX_OCR_DIMENSION || height > MAX_OCR_DIMENSION){
    scale = Math.min(MAX_OCR_DIMENSION/width, MAX_OCR_DIMENSION/height);
  }
  const pixelsAtScale = width*height*scale*scale;
  if(pixelsAtScale > MAX_OCR_PIXELS){
    scale = scale * Math.sqrt(MAX_OCR_PIXELS/pixelsAtScale);
  }
  return { targetW: Math.max(1, Math.round(width*scale)), targetH: Math.max(1, Math.round(height*scale)), scale };
}
// Decodifica el archivo como imagen real (createImageBitmap obliga al navegador a parsear los
// píxeles de verdad, una comprobación más fuerte que solo mirar la extensión o el MIME declarado).
async function validateAndDecodeOcrImage(file){
  validateOcrFileMeta(file);
  try{
    return await createImageBitmap(file);
  }catch(err){
    const e = new Error('La imagen no se ha podido decodificar (puede estar corrupta o en un formato no soportado).'); e.ocrErrorType='invalid'; throw e;
  }
}
// Preprocesamiento deliberadamente mínimo: SOLO reescalado si excede el límite de tamaño/megapíxeles.
// Se descarta a propósito escala de grises/realce de contraste manual — Tesseract ya binariza
// internamente, y una manipulación naíf de contraste puede EMPEORAR capturas en modo oscuro (texto
// claro sobre fondo oscuro). Si el canvas fallara por lo que sea, se hace fallback silencioso a la
// imagen original en vez de romper el análisis.
function preprocessOcrImage(bitmap){
  const { targetW, targetH } = computeOcrTargetDimensions(bitmap.width, bitmap.height);
  if(targetW === bitmap.width && targetH === bitmap.height) return null;
  try{
    const canvas = document.createElement('canvas');
    canvas.width = targetW; canvas.height = targetH;
    const ctx = canvas.getContext('2d');
    ctx.drawImage(bitmap, 0, 0, targetW, targetH);
    return canvas;
  }catch(err){
    return null;
  }
}

let currentShotObjectUrl = null;
function setShotPreview(file){
  const img = document.getElementById('shot-preview');
  previewFromFile(img, file); // v209: misma gestión de la URL blob: que la vista previa del QR
}
document.getElementById('shot-file').addEventListener('change', (e)=>{
  setShotPreview(e.target.files[0] || null);
});

let activeOcrWorker = null;
let currentOcrRun = null; // estado compartido entre el manejador de análisis y el botón "Cancelar"
document.getElementById('shot-analyze-btn').addEventListener('click', async ()=>{
  const fileInput = document.getElementById('shot-file'); const f = fileInput.files[0];
  const status = document.getElementById('shot-status');
  const out = document.getElementById('email-results');
  const analyzeBtn = document.getElementById('shot-analyze-btn');
  const cancelBtn = document.getElementById('shot-cancel-btn');
  if(!f){ VigiaRuns.say('email-results', '<p class="hint">Sube primero una captura de pantalla.</p>'); return; }

  // v234: una ejecución por ámbito de resultados del correo; «Cancelar» (el botón de siempre) nunca queda bloqueado y el botón principal
  // solo se marca aria-disabled (conserva el foco). `ocr` guarda los indicadores que ya usaban los mensajes y el Centro de privacidad.
  const vrun = VigiaRuns.begin('email-results', { key:'shot', button: analyzeBtn, cancelBtn, statusEl: status, mode:'shot', inputs:[fileInput], label:'Lectura de una captura de pantalla (OCR)', cancelLabel:'Cancelar la lectura de la captura' });
  if(!vrun) return;
  const run = { userCancelled:false, timedOut:false };
  currentOcrRun = run;
  let timeoutId = null, worker = null;
  vrun.onCancel(() => { run.userCancelled = true; if(worker){ worker.terminate().catch(()=>{}); } });
  try{
    vrun.stage('validando la imagen…');
    const bitmap = await vrun.guard(validateAndDecodeOcrImage(f));

    vrun.stage('preparando la imagen…');
    // Tesseract.js NUNCA debe recibir un ImageBitmap directamente: no es una entrada soportada
    // por worker.recognize() (admite File/Blob/<img>/<canvas>, entre otros, pero no ImageBitmap),
    // y pasarlo produce justo los errores de Leptonica vistos en consola ("truncated file" /
    // "Unknown format" / "pixRead failed") — no son un problema de la captura, sino del tipo de
    // dato que se le entrega. Si no hubo que redimensionar (preprocessOcrImage devuelve null),
    // se usa el File original, nunca el bitmap; si sí hubo redimensionado, se usa el <canvas>
    // que preprocessOcrImage ya genera. El bitmap solo existía para decodificar/medir la imagen.
    const prepared = preprocessOcrImage(bitmap) || f;
    try{ bitmap.close(); }catch(_){}

    vrun.stage('cargando el motor de lectura de texto…');
    await vrun.guard(ensureTesseract());

    const creating = vigiaOcrInit(Tesseract.createWorker('spa+eng', Tesseract.OEM.LSTM_ONLY, {
      ...ocrWorkerOptions(),   // v223: copia local si existe
      logger: (m)=>{
        if(!m || !m.status) return;
        if(m.status === 'recognizing text'){
          vrun.stage('analizando la captura…', { pct: (m.progress||0)*100 });
        } else if(m.status === 'loading language traineddata'){
          vrun.stage('cargando el idioma…');
        } else {
          vrun.stage('preparando el motor…');
        }
      }
    }));
    creating.then(w => { if(!vrun.alive()){ try{ w.terminate().catch(()=>{}); }catch(_){ /* nada */ } } }, () => {});   // v234: si se canceló mientras se creaba, el worker no queda vivo
    worker = await vrun.guard(creating);
    activeOcrWorker = worker;
    timeoutId = setTimeout(()=>{ run.timedOut = true; if(worker) worker.terminate().catch(()=>{}); }, OCR_TIMEOUT_MS);

    const { data } = await vrun.guard(worker.recognize(prepared));
    clearTimeout(timeoutId); timeoutId = null;

    const text = data.text || '';
    if(text.trim().length < MIN_OCR_TEXT_LENGTH){
      vrun.done('');
      out.innerHTML = '<p class="hint">No se ha podido extraer texto suficiente de la captura. Prueba con una imagen más nítida o con el texto más grande.</p>';
      return;
    }

    vrun.stage('analizando el correo…');
    vrun.check();   // v234: a partir de aquí todo es síncrono (historial, informe y resultado) y solo si esta ejecución sigue vigente
    const res = analyzeEmailSource(text);
    const brand = extractBrandTag(res.findings);
    checkDomainBrandCorrelation(res.fromDomain, brand, 'email', res.findings);
    const score = computeHeadlineScore(res.findings, 'email');
    saveHistory('email', 'captura: '+(res.subject||'sin asunto'), score, {unresolved: hasUnknownDestination(res.findings), tags: Object.assign(res.fromDomain?{domain:res.fromDomain}:{}, brand?{brand}:{}), findings: res.findings});
    const uid = 'c' + Math.random().toString(36).slice(2,10);
    registerReport(uid, {
      kind: 'email-captura', title: 'Informe de análisis de correo (captura de pantalla, vía OCR)',
      subject: res.subject || 'sin asunto detectado', score, findings: res.findings,
      extraTitle: 'Texto reconocido por OCR', extraText: text,
      disclaimer: 'Basado en texto reconocido por OCR de una captura de pantalla, no en las cabeceras técnicas originales del correo (sin SPF/DKIM/DMARC reales, sin cadena Received, sin Message-ID). El análisis de remitente y autenticidad es, por tanto, limitado.'
    });
    vrun.done('análisis completado');
    out.innerHTML = `<div class="card">
      <div class="row" style="justify-content:space-between;align-items:center;margin-bottom:4px;">
        <span class="status-chip" style="font-size:calc(11px * var(--fs-scale));">📷 Fuente: captura analizada mediante OCR</span>
        ${exportButtonHtml(uid)}
      </div>
      ${renderVerdict(score, 'Basado en texto reconocido por OCR de una captura, sin encabezados técnicos reales — no hay SPF/DKIM/DMARC ni cadena de envío que verificar, así que el análisis de autenticidad del remitente es limitado.', 'email', res.findings)}
      ${renderAnalyzedSubject('Correo analizado (vía OCR)', res.subject || 'sin asunto detectado')}
      ${renderDimensionBars(computeDimensionScores(res.findings, 'email'))}
      <div class="result-block">${renderFindings(res.findings, 'email')}</div>
      <div class="result-block"><h3>Texto reconocido</h3><textarea rows="5" readonly>${escapeHtml(text)}</textarea></div>
    </div>${res.urlSection}`;
    pulseSignal(score);
  }catch(err){
    if(vrun.isStale(err)) return;   // v234: cancelada, limpiada o sustituida: no se escribe nada (el aviso de cancelación ya lo dio la ejecución)
    let type;
    if(run.timedOut) type = 'timeout';
    else if(run.userCancelled) type = 'cancelled';
    else type = err?.ocrErrorType || 'engine';
    const messages = {
      invalid: err?.message || 'Archivo no válido: la imagen no es válida o no se puede abrir.',
      too_large: err?.message || 'La captura supera el tamaño máximo permitido para OCR.',
      cancelled: 'Análisis OCR cancelado.',
      timeout: 'El OCR ha tardado demasiado y se ha cancelado (tiempo de espera agotado). Prueba con una imagen más pequeña o más nítida.',
      engine: 'El motor OCR no ha podido procesar la captura. Comprueba tu conexión (se descarga la primera vez) o prueba con otra imagen.',
    };
    vrun.fail(`<p class="hint">${escapeHtml(messages[type])}</p>`);
  } finally {
    if(timeoutId) clearTimeout(timeoutId);
    if(worker){ try{ await worker.terminate(); }catch(_){} }
    if(activeOcrWorker === worker) activeOcrWorker = null;   // v234: solo libera el suyo; otra ejecución posterior puede haber registrado el suyo
    if(currentOcrRun === run) currentOcrRun = null;
    vrun.end();
  }
});
document.getElementById('shot-clear-btn').addEventListener('click', ()=>{
  if(currentOcrRun) currentOcrRun.userCancelled = true;
  if(activeOcrWorker){ activeOcrWorker.terminate().catch(()=>{}); activeOcrWorker = null; }
  document.getElementById('shot-file').value='';
  setShotPreview(null);
  document.getElementById('shot-status').textContent='';
  document.getElementById('email-results').innerHTML='';
  document.getElementById('shot-cancel-btn').style.display='none';
  document.getElementById('shot-analyze-btn').disabled=false;
});
