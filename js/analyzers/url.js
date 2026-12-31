(self.__vigiaParts = self.__vigiaParts || []).push('analyzers/url@v242');
/* =========================================================================
   MÓDULO 1 — Análisis de URLs, dominios e IPs
   ========================================================================= */

document.querySelectorAll('#panel-url .tabbtn-inline button').forEach(btn=>{
  btn.addEventListener('click', ()=>{
    document.querySelectorAll('#panel-url .tabbtn-inline button').forEach(b=>b.classList.remove('active'));
    btn.classList.add('active');
    setAriaTab(btn);
    const mode = btn.dataset.mode;
    document.getElementById('url-urls-block').style.display = mode==='urls' ? '' : 'none';
    document.getElementById('url-ip-block').style.display = mode==='ip' ? '' : 'none';
    document.getElementById('url-dns-block').style.display = mode==='dns' ? '' : 'none';
    document.getElementById('url-results').innerHTML = '';
  });
});

const SHORTENER_REGISTRY_VERSION = '2026.12';
const SHORTENER_REGISTRY = {
  generic: ['bit.ly','j.mp','tinyurl.com','goo.gl','ow.ly','is.gd','v.gd','buff.ly','rebrand.ly','cutt.ly','shorturl.at',
    'shorturl.asia','rb.gy','tiny.cc','bl.ink','s.id','soo.gd','shrtco.de','clck.ru','t.ly','shorte.st','adf.ly','1url.com',
    'po.st','snip.ly','spoo.me','n9.cl','acortar.link','dub.sh','kutt.it','urlz.fr','qrco.de'],
  platform: ['t.co','lnkd.in','qr.ae','youtu.be','amzn.to','amzn.eu','fb.me','g.co','forms.gle','spoti.fi','aka.ms','redd.it','maps.app.goo.gl'],
  corporate: ['safelinks.protection.outlook.com','urldefense.com','urldefense.proofpoint.com','linkprotect.cudasvc.com']
};
const URL_SHORTENERS = [...SHORTENER_REGISTRY.generic, ...SHORTENER_REGISTRY.platform];
// Coincidencia exacta o «www.»; solo los redireccionadores corporativos admiten subdominios. Nunca subcadenas.
function shortenerKind(host){
  const h = String(host||'').toLowerCase().replace(/\.+$/,'').replace(/^www\./,'');
  if(SHORTENER_REGISTRY.corporate.some(d=>h===d || h.endsWith('.'+d))) return 'corporate';
  return ['platform','generic'].find(k=>SHORTENER_REGISTRY[k].includes(h)) || null;
}
// Indicio débil (no puntúa): dominio muy corto en TLD típico de acortadores + un único código mezclado en la ruta.
function looksLikeUnknownShortener(u){
  const m = u.hostname.toLowerCase().replace(/^www\./,'').match(/^([a-z0-9]{1,4})\.(ly|me|gd|gl|to|cc|co|im|sh|link)$/);
  const p = u.pathname.match(/^\/([A-Za-z0-9_-]{4,10})\/?$/);
  return !!(m && p && !u.search && /\d|[a-z][A-Z]/.test(p[1]));
}
/* v226 (A03) — EXTRACTOR COMÚN de enlaces (URL, SMS, correo, QR). mode 'sms': admite dominios sueltos;
   'contextual' (correo, adjuntos, QR): sin esquema exige ruta, «www.» o una palabra que invite a visitarlo. */
const LINK_LIMITS = { chars:200000, links:200 };
const LINK_MAX_ANALYZED = 100, LINK_MAX_CARDS = 8;   // v227: se analizan hasta 100; se dibujan 8 tarjetas
let linkCapHits = 0;                                 // cuántas veces el extractor ha dejado texto o enlaces fuera
function omittedLinksFinding(ns, examined, total){
  return { sev:'low', role:'limitation', dim:'threat', id: ns + '.links_omitted', confidence:1, evidence:{ state:'exceeded', analyzed:examined, total },
    title: total != null ? `Enlaces sin analizar: ${total - examined} de ${total}` : 'Hay más enlaces o texto de los que se revisan',
    desc:'Se ha alcanzado un límite de seguridad. Lo que queda fuera NO se ha examinado.' };
}
function extractLinks(text, opts){
  const o = opts || {}, out = [], seen = new Set();
  let t = String(text || '').slice(0, LINK_LIMITS.chars);
  if(String(text || '').length > LINK_LIMITS.chars) linkCapHits++;
  if(o.structured) t = t.replace(/\r?\n[ \t]/g, '').replace(/\\([:;,\/\\])/g, '$1');
  if(o.semicolon) t = t.replace(/;/g, ' ');
  const add = (raw, bare, index)=>{
    const url = bare ? 'https://' + raw : raw;
    const key = url.replace(/^https?:\/\/[^\/?#]+/i, m=>m.toLowerCase());
    if(!seen.has(key)){ seen.add(key); out.push({ url, raw, bare, index }); }
  };
  const clean = s => s.replace(/[.,;:!?\]}…»”]+$/, '');
  t = t.replace(/\bhttps?:\/\/[^\s"'<>()]+/gi, (m, index)=>{ const c = clean(m); if(/^https?:\/\/[^\/\s?#]+/i.test(c)) add(c, false, index); return ' '.repeat(m.length); });
  const re = /(?<![\p{L}\p{N}_@.\-\/\\])((?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.){1,8}(?:xn--[a-z0-9-]{2,59}|\p{L}{2,24}))(?![\p{L}\p{N}_@-]|\.[\p{L}\p{N}])(:\d{1,5})?([\/?#][^\s"'<>()]{0,2048})?/giu;
  let m;
  while(out.length < LINK_LIMITS.links && (m = re.exec(t))){
    const host = m[1].toLowerCase(), tld = host.slice(host.lastIndexOf('.')+1);
    if(DOMAIN_STOPLIST.has(host) || !(COMMON_TLDS.has(tld) || tld.startsWith('xn--') || shortenerKind(host))) continue;
    const tail = clean(m[3] || '');
    const invited = /(entra en|visita|accede a|pulsa en|clic en|enlace:|web:|url:)\s*$/i.test(t.slice(Math.max(0, m.index-20), m.index));
    if(o.mode !== 'sms' && !(tail.length > 1 || host.startsWith('www.') || invited)) continue;
    add(host + (m[2]||'') + tail, true, m.index);
  }
  if(out.length >= LINK_LIMITS.links) linkCapHits++;
  return out.sort((a,b)=>a.index-b.index).slice(0, LINK_LIMITS.links);
}

/* v226 (A04) — destino declarado dentro de un redireccionador corporativo. Solo se lee el texto: nunca se abre. */
function redirectorTarget(u){
  let c = null;
  if(/(^|\.)urldefense(\.proofpoint)?\.com$/.test(u.hostname)){
    const v3 = u.href.match(/\/v3\/__(.+?)__;/); if(v3) c = v3[1];
    const q = u.searchParams.get('u');
    if(!c && q && /^https?-3A/i.test(q)){ try{ c = decodeURIComponent(q.replace(/-/g,'%').replace(/_/g,'/')); }catch(e){ return null; } }
  }
  c = c || u.searchParams.get('url') || u.searchParams.get('u') || (/cudasvc\.com$/.test(u.hostname) ? u.searchParams.get('a') : null);
  if(!c || !/^https?:\/\/[^\/\s?#]+/i.test(c)) return null;
  try{ const t = new URL(c); return /^[^.\s]+(\.[^.\s]+)+$/.test(t.hostname) && t.hostname !== u.hostname ? t.href : null; }catch(e){ return null; }
}

// Palabras de presión en el texto que acompaña a un enlace.
function linkPressureCues(text){
  const t = String(text||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase();
  return [['urgencia',/urgente|inmediat|hoy mismo|24 ?h|caduc|bloquead|suspendid/],['pago',/\bpag(a|o|ue|ar)\b|abon[ea]|importe|tasa|aduana|multa|\d ?(€|eur)/],
    ['credenciales',/contrasena|\bclave\b|\bpin\b|verifi(que|ca)|inicie? sesion|sus datos/]].filter(c=>c[1].test(t)).map(c=>c[0]);
}

function brandMentionsInPath(u){
  let t = u.pathname + u.search; try{ t = decodeURIComponent(t); }catch(e){}
  const tokens = t.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const own = u.hostname.toLowerCase();
  return BRANDS.filter(b => b.length>1 && !own.includes(b) && tokens.some(k => k===b || (b.length>=5 && k.includes(b)) || (b.length>=3 && k.replace(/\d+$/,'')===b)));
}
const PATH_CONTEXT_RE = /login|signin|verif|secure|seguridad|account|cuenta|password|clave|confirm|update|actualiz|pago|payment|billing|tarjeta|acceso|paquete|envio|entrega|multa/i;
function linkOpacityFindings(u){
  const out = [], host = u.hostname, kind = shortenerKind(host);
  // Un redireccionador corporativo solo deja ver el destino si el valor es una dirección web válida.
  const target = kind==='corporate' ? redirectorTarget(u) : null;
  const hidden = kind==='corporate' ? !target && (u.pathname.length>1 || !!u.search) : !!kind && u.pathname.length>1;
  if(hidden) out.push({ sev:'low', role:'limitation', dim:'threat', id:'url.destination_unknown', confidence:1, evidence:{state:'unavailable', kind, host},
    title:'Destino final no comprobado', basic:'No sabemos a dónde lleva este enlace. No lo abras sin verificarlo. Entra por la app o web oficial.',
    desc:'Enlace de tipo «'+({generic:'acortador genérico',platform:'enlace corto de plataforma',corporate:'redireccionador corporativo sin destino legible'})[kind]+'» (lista '+SHORTENER_REGISTRY_VERSION+'). Que sea corto no significa que sea fraudulento. Vigía no lo abre.' });
  else if(!kind && looksLikeUnknownShortener(u)) out.push({ sev:'low', role:'limitation', dim:'threat', id:'url.destination_unknown', confidence:0.4, evidence:{state:'indeterminate', kind:'unknown', host},
    title:'Posible acortador no catalogado', basic:'Puede ser un enlace acortado: no sabemos a dónde lleva.', desc:'Indicio por forma (dominio muy corto y código en la ruta). No suma riesgo ni confirma que sea un acortador.' });
  if(target) out.push({ sev:'ok', dim:'threat', id:'url.redirector_target', confidence:0.8, evidence:{host, targetHost:new URL(target).hostname},
    title:'Destino declarado en el redireccionador: '+new URL(target).hostname, desc:'Se ha leído el parámetro del enlace sin abrirlo. El redireccionador o el destino pueden redirigir de nuevo.' });
  let pq = u.pathname + u.search; try{ pq = decodeURIComponent(pq); }catch(e){}
  const context = hidden || PATH_CONTEXT_RE.test(pq);
  const brands = target ? [] : brandMentionsInPath(u).filter(b=>context || b.length>3);
  if(brands.length) out.push({ sev: hidden?'med':(context?'low':'ok'), dim:'authenticity', id:'url.brand_mention_path', confidence: hidden?0.6:0.3, evidence:{brand:brands[0], host},
    title:'La ruta menciona «'+brands[0]+'»', basic:'El enlace nombra una marca, pero eso no demuestra que sea suyo.', desc:'Mención en ruta o parámetros'+(hidden?' de un enlace que oculta su destino':'')+'. No es una suplantación confirmada.' });
  return out;
}
// Motor común para SMS y correo: conserva la evidencia más fuerte de cada tipo (no la primera) y la correlaciona con el texto.
function correlateLinkContext(analyzed, text){
  const rank = f => (f.id==='url.destination_unknown' && f.evidence.kind!=='unknown' ? 10 : 0) + ({high:4,med:3,low:2,ok:1}[f.sev]||0) + (f.confidence||0);
  const all = analyzed.filter(r=>r && !r.error).flatMap(r=>r.findings).filter(f=>f.id==='url.destination_unknown' || f.id==='url.brand_mention_path');
  const out = ['url.destination_unknown','url.brand_mention_path'].flatMap(id=>{
    const group = all.filter(f=>f.id===id).sort((a,b)=>rank(b)-rank(a));
    return group.length ? [Object.assign({}, group[0], { evidence:Object.assign({}, group[0].evidence, { hosts:[...new Set(group.map(f=>f.evidence.host))] }) })] : [];
  });
  // v227: las limitaciones de cada enlace (p. ej. URL recortada) llegan al veredicto del mensaje.
  analyzed.filter(r=>r && !r.error).flatMap(r=>r.findings).forEach(f=>{ if(f.id!=='url.destination_unknown' && isLimitationFinding(f) && !out.some(o=>o.id===f.id)) out.push(f); });
  const hidden = out.find(f=>f.id==='url.destination_unknown' && f.evidence.kind!=='unknown');
  if(!hidden) return out;
  const t = String(text||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase();
  const cues = linkPressureCues(text);
  const brand = out.some(f=>f.id==='url.brand_mention_path') || BRANDS.some(b=>b.length>2 && new RegExp('\\b'+b+'\\b').test(t)) || /agencia tributaria|\baeat\b|hacienda|\bdgt\b/.test(t);
  if(cues.length && (brand || cues.length>1)) out.push({ sev:'high', dim:'threat', id:'link.hidden_destination_lure', confidence:0.7, evidence:{cues, brand},
    title:'Enlace con destino oculto en un mensaje de presión', basic:'Mete prisa o pide dinero o claves y esconde a dónde lleva. No lo abras.',
    desc:'Combinación: destino oculto'+(brand?', marca mencionada':'')+', '+cues.join(', ')+'. El remitente no está autenticado. Es un patrón de phishing, no una confirmación.' });
  return out;
}

const SUSPICIOUS_TLDS = ['tk','ml','ga','cf','gq','xyz','top','work','click','link','zip',
  'mov','support','fit','loan','win','review','country','kim','science','party','gdn',
  'men','date','faith','stream','download','racing','accountant'];

const BRANDS = ['paypal','apple','microsoft','google','amazon','netflix','meta','facebook',
  'instagram','whatsapp','bankia','santander','bbva','caixabank','ing','revolut','n26',
  'dhl','correos','fedex','ups','ebay','outlook','office365','gmail','icloud','steam',
  'linkedin','twitter','x','tiktok','binance','coinbase','adobe','wetransfer','booking',
  'airbnb','agenciatributaria'];

// v173 (prompt del experto, "Pulido Modo Sencillo", punto 5): "El enlace parece de \"paypal\"..."
// mezclaba DOS problemas de jerga en el mismo texto — comillas innecesarias alrededor del
// nombre de marca, y el propio valor interno en minúsculas ("paypal", tal cual vive en BRANDS
// para las comparaciones) mostrado sin la mayúscula real de la marca ("PayPal"). El experto da
// el ejemplo exacto de la corrección: SÍ "El enlace parece de PayPal..." (sin comillas, con
// mayúsculas). BRAND_DISPLAY_NAMES es solo para TEXTO de cara al usuario (basic/eli5); el valor
// interno en minúsculas de BRANDS sigue igual en toda la lógica de detección/comparación.
const BRAND_DISPLAY_NAMES = {
  paypal:'PayPal', apple:'Apple', microsoft:'Microsoft', google:'Google', amazon:'Amazon',
  netflix:'Netflix', meta:'Meta', facebook:'Facebook', instagram:'Instagram', whatsapp:'WhatsApp',
  bankia:'Bankia', santander:'Santander', bbva:'BBVA', caixabank:'CaixaBank', ing:'ING',
  revolut:'Revolut', n26:'N26', dhl:'DHL', correos:'Correos', fedex:'FedEx', ups:'UPS',
  ebay:'eBay', outlook:'Outlook', office365:'Office 365', gmail:'Gmail', icloud:'iCloud',
  steam:'Steam', linkedin:'LinkedIn', twitter:'Twitter', x:'X', tiktok:'TikTok',
  binance:'Binance', coinbase:'Coinbase', adobe:'Adobe', wetransfer:'WeTransfer',
  booking:'Booking.com', airbnb:'Airbnb', agenciatributaria:'Agencia Tributaria',
};
function brandName(brand){ return BRAND_DISPLAY_NAMES[brand] || brand; }

/* v226 (A02) — REGISTRO DE DOMINIOS POR MARCA. No se infiere «marca.com» ni ninguna otra terminación.
   documented: contrastado con la fuente indicada (fecha OFFICIAL_DOMAINS_CHECKED). listed: curado sin contraste documental.
   Estar aquí solo evita acusar de suplantación a ese dominio: NUNCA significa que el enlace o el contenido sean seguros. */
const OFFICIAL_DOMAINS_VERSION = '2026.12.16';
const OFFICIAL_DOMAINS_CHECKED = '2026-12-16';
const OFFICIAL_DOMAINS_DOCUMENTED = {
  santander: { domains:['bancosantander.es'], source:'https://www.bancosantander.es/particulares (citada en VIGIA_ROADMAP_v224)' },
  bbva: { domains:['bbva.es'], source:'https://www.bbva.es/personas.html (citada en VIGIA_ROADMAP_v224)' },
  caixabank: { domains:['caixabank.es'], source:'https://www.caixabank.es/particular/contacto/contactanos_es.html (citada en VIGIA_ROADMAP_v224)' },
  correos: { domains:['correos.es','correos.com'], source:'https://www.correos.com/wp-content/uploads/files/409/605/2019_02_26 NP CORREOS alerta de intento de fraude mediante phising.pdf' },
  amazon: { domains:['amazon.es','amazon.com','amazon.co.uk','amazon.fr'], source:'https://www.avg.com/es/signal/how-to-avoid-amazon-scams (fuente de terceros)' },
  agenciatributaria: { domains:['agenciatributaria.gob.es','agenciatributaria.es'], source:'https://boe.gob.es/boe/dias/2009/12/29/pdfs/BOE-A-2009-21051.pdf' },
};
const OFFICIAL_DOMAINS_LISTED = {
  santander:['santander.com','santander.es'], bbva:['bbva.com'], caixabank:['caixabank.com'], bankia:['bankia.es','bankia.com'],
  paypal:['paypal.com','paypal.me'], apple:['apple.com','icloud.com','apple-cloudkit.com','mzstatic.com'],
  microsoft:['microsoft.com','live.com','msn.com','bing.com','office.com','azure.com'],
  google:['google.com','google.es','doubleclick.net','google-analytics.com','googletagmanager.com','googlesyndication.com','googleadservices.com','gstatic.com','ggpht.com','youtube.com','android.com','admob.com','app-measurement.com'],
  amazon:['amazon.de','amazon.it','media-amazon.com','ssl-images-amazon.com'], netflix:['netflix.com'],
  meta:['meta.com','fbcdn.net','instagram.com','whatsapp.net'], facebook:['facebook.com','fbcdn.net','instagram.com','whatsapp.net','messenger.com'],
  instagram:['instagram.com'], whatsapp:['whatsapp.com','whatsapp.net'], ing:['ing.es','ing.com'], revolut:['revolut.com'], n26:['n26.com'],
  dhl:['dhl.com','dhl.es'], fedex:['fedex.com'], ups:['ups.com'], ebay:['ebay.com','ebay.es'], outlook:['outlook.com'], office365:['office365.com'],
  gmail:['gmail.com'], icloud:['icloud.com'], steam:['steam.com','steampowered.com','steamcommunity.com'], linkedin:['linkedin.com'],
  twitter:['twitter.com'], x:['x.com'], tiktok:['tiktok.com'], binance:['binance.com'], coinbase:['coinbase.com'], adobe:['adobe.com'],
  wetransfer:['wetransfer.com'], booking:['booking.com'], airbnb:['airbnb.com','airbnb.es'],
};
function officialDomainsFor(brand){ return [...((OFFICIAL_DOMAINS_DOCUMENTED[brand]||{}).domains||[]), ...(OFFICIAL_DOMAINS_LISTED[brand]||[])]; }
// Infraestructura compartida: el proveedor es suyo, pero el contenido y el subdominio son de cualquier cliente.
const SHARED_INFRA_SUFFIXES = ['amazonaws.com','cloudfront.net','windows.net','azurewebsites.net','azurestaticapps.net','googleapis.com','appspot.com','web.app','firebaseapp.com'];
function sharedInfraSuffix(host){ return SHARED_INFRA_SUFFIXES.find(s=>host===s || host.endsWith('.'+s)) || null; }

/* Mera MENCIÓN textual de una marca en texto libre (sin relación con ningún dominio) — para
   Correo/SMS/descripciones de apps, donde el texto nombra una marca sin que haya necesariamente
   un dominio de por medio (p. ej. un SMS que dice "premio de Amazon" sin ningún enlace). Confianza
   deliberadamente la más baja de toda la tabla: la sola aparición de la palabra no es ni remotamente
   una prueba de nada, solo contexto para correlacionar más adelante. */
function classifyBrandMention(text){
  if(!text) return null;
  const flat = text.toLowerCase();
  for(const brand of BRANDS){
    if(brand.length < 4) continue;
    if(flat.includes(brand)) return { state:'BRAND_MENTION', brand };
  }
  return null;
}

/* classifyBrandImpersonation() (combinaba estado de dominio + contexto de credenciales en una
   única lectura) se eliminó en la auditoría v193: confirmado con `grep` en todo el archivo que
   tenía CERO llamadas — código muerto desde que se introdujo. De haber estado en uso, además
   habría sido un riesgo real: no comprobaba `isStrongBrandMatch()`, así que un THIRD_PARTY_DOMAIN
   con bounded=false (marca pegada sin límite a otra palabra) habría podido escalar a
   'BRAND_IMPERSONATION_HIGH' solo por aparecer junto a palabras de credenciales — exactamente el
   patrón de falso positivo que esta serie de correcciones lleva varias versiones cerrando. */

function isKnownOfficialDomain(host, brand){
  if(sharedInfraSuffix(host)) return false;
  return officialDomainsFor(brand).some(d => host === d || host.endsWith('.'+d));
}

/* Corrección de falso positivo (documento del experto "Corrección global de detección de
   suplantación de marca en URLs", v188). Caso real: http://apps.samsung.cn/appquery/...
   se marcaba como posible imitación de "Apple" solo porque el SUBDOMINIO "apps" tiene distancia
   de edición 2 respecto a "apple" — sin que "apps" tenga ninguna relación con Apple ni con el
   dominio registrable real (samsung.cn). La causa raíz: classifyDomainBrandRelationship()
   comparaba CUALQUIER etiqueta del host (subdominios incluidos) contra las marcas por igual, en
   vez de distinguir el subdominio del dominio registrable.

   (v196: la limitación de la lista curada de v188 queda resuelta — getRegistrableDomainParts() usa
   ahora la sección ICANN completa de la PSL; ver el comentario "v196 — DOMINIO REGISTRABLE ÚNICO" más abajo.) */
/* v196 — DOMINIO REGISTRABLE ÚNICO (documento "Mejoras URL y dominio v195→v196", mejora 1).
   getRegistrableDomainParts() es la ÚNICA función del archivo que decide dónde acaba el sufijo
   público y empieza el dominio registrable. Todo lo demás (marca, lookalikes, siblings de CT,
   alineación SPF/DKIM, texto-vs-href, CNAME, subdominios excesivos, TLD embebido, nested URL,
   acortadores) pasa por ella — directamente o vía naiveRootDomain(), que ahora es solo un alias
   de compatibilidad. Ningún cálculo del archivo vuelve a "quitar la última etiqueta" para averiguar
   el dominio registrable (eso falla con example.co.uk, foo.com.br, x.github.io...).

   COBERTURA PSL (honesta y exacta):
   - SECCIÓN ICANN de la Public Suffix List de Mozilla, COMPLETA (6.868 reglas, incluidos comodines
     "*.ck" y excepciones "!www.ck"), convertida a punycode y comprimida (~50 KB), con el algoritmo
     estándar (regla más larga; excepción > comodín > regla normal; regla por defecto "*" = 1 etiqueta).
     Instantánea: commit 1cbd6e71a9b83620b1d0b11e49d3d9ff48c27e22 del repositorio publicsuffix/list.
     Datos © Mozilla Foundation, licencia MPL-2.0 (https://mozilla.org/MPL/2.0/) — código fuente de la
     lista: https://github.com/publicsuffix/list. Se ha verificado contra la lista completa (ver informe).
   - SECCIÓN PRIVADA: NO completa (son ~2.900 reglas, muy cambiantes). Solo un subconjunto curado
     (PSL_PRIVATE_CURATED) de plataformas de alojamiento gratuito / PaaS donde cada inquilino controla
     su propio subdominio y que se abusan a menudo para phishing (github.io, netlify.app, pages.dev...).
     Cada entrada está verificada como presente en la sección privada de la lista. Cualquier otro
     sufijo privado (p. ej. un hosting pequeño que no esté aquí) se trata como su sufijo ICANN.
   - La lista es una FOTO: un TLD o sufijo creado después de esa instantánea se tratará con la regla por
     defecto (1 etiqueta). Actualizarla = regenerar PSL_ICANN_COMPACT desde la lista oficial.
   - No hay soporte para etiquetas IDN con caracteres no ASCII dentro de las reglas: las reglas ya están
     en punycode y las etiquetas Unicode del host se convierten a punycode SOLO para buscar el sufijo. */
const PSL_SNAPSHOT = { source:'Mozilla Public Suffix List (sección ICANN completa + subconjunto privado curado)', commit:'1cbd6e71a9b83620b1d0b11e49d3d9ff48c27e22', license:'MPL-2.0', icannRules:6868 };
const PSL_ICANN_COMPACT = 'ac:com,edu,gov,mil,net,org;ad:nom;ae:ac,co,gov,mil,net,org,sch;aero:accident-investigation,accident-prevention,aerobatic,aeroclub,aerodrome,agents,air-surveillance,air-traffic-control,aircraft,airline,airport,airtraffic,ambulance,amusement,association,author,ballooning,broker,caa,cargo,catering,certification,championship,charter,civilaviation,club,conference,consultant,consulting,control,council,crew,design,dgca,educator,emergency,engine,engineer,entertainment,equipment,exchange,express,federation,flight,fuel,gliding,government,groundhandling,group,hanggliding,homebuilt,insurance,journal,journalist,leasing,logistics,magazine,maintenance,media,microlight,modelling,navigation,parachuting,paragliding,passenger-association,pilot,press,production,recreation,repbody,res,research,rotorcraft,safety,scientist,services,show,skydiving,software,student,trader,trading,trainer,union,workinggroup,works;af:com,edu,gov,net,org;ag:co,com,net,nom,org;ai:com,net,off,org;al:com,edu,gov,mil,net,org;am:co,com,commune,net,org;ao:co,ed,gv,it,og,pb;ar:bet,com,coop,edu,gob,gov,int,mil,musica,mutual,net,org,senasa,tur;arpa:e164,in-addr,ip6,iris,uri,urn;as:gov;at:ac,co,gv,or,sth.ac;au:act,act.edu,asn,catholic.edu,com,conf,edu,gov,id,info,net,nsw,nsw.edu,nt,nt.edu,org,oz,qld,qld.edu,qld.gov,sa,sa.edu,sa.gov,schools.nsw.edu,tas,tas.edu,tas.gov,vic,vic.edu,vic.gov,wa,wa.edu,wa.gov;aw:com;az:biz,com,edu,gov,info,int,mil,name,net,org,pp,pro;ba:com,edu,gov,mil,net,org;bb:biz,co,com,edu,gov,info,net,org,store,tv;bd:*;be:ac;bf:gov;bg:0,1,2,3,4,5,6,7,8,9,a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u,v,w,x,y,z;bh:com,edu,gov,net,org;bi:co,com,edu,or,org;bj:africa,agro,architectes,assur,avocats,co,com,eco,econo,edu,info,loisirs,money,net,org,ote,restaurant,resto,tourism,univ;bm:com,edu,gov,net,org;bn:com,edu,gov,net,org;bo:academia,agro,arte,blog,bolivia,ciencia,com,cooperativa,democracia,deporte,ecologia,economia,edu,empresa,gob,indigena,industria,info,int,medicina,mil,movimiento,musica,natural,net,nombre,noticias,org,patria,plurinacional,politica,profesional,pueblo,revista,salud,tecnologia,tksat,transporte,tv,web,wiki;br:*.nom,9guacu,abc,ac.gov,adm,adv,agr,aju,al.gov,am,am.gov,anani,ap.gov,aparecida,app,arq,art,ato,b,ba.gov,barueri,belem,bhz,bib,bio,blog,bmd,boavista,bsb,campinagrande,campinas,caxias,ce.gov,cim,cng,cnt,com,contagem,coop,coz,cri,cuiaba,curitiba,def,des,det,dev,df.gov,ecn,eco,edu,emp,enf,eng,es.gov,esp,etc,eti,far,feira,flog,floripa,fm,fnd,fortal,fot,foz,fst,g12,geo,ggf,go.gov,goiania,gov,gru,imb,ind,inf,jab,jampa,jdf,joinville,jor,jus,leg,lel,log,londrina,ma.gov,macapa,maceio,manaus,maringa,mat,med,mg.gov,mil,morena,mp,ms.gov,mt.gov,mus,natal,net,niteroi,not,ntr,odo,ong,org,osasco,pa.gov,palmas,pb.gov,pe.gov,pi.gov,poa,ppg,pr.gov,pro,psc,psi,pvh,qsl,radio,rec,recife,rep,ribeirao,rio,riobranco,riopreto,rj.gov,rn.gov,ro.gov,rr.gov,rs.gov,salvador,sampa,santamaria,santoandre,saobernardo,saogonca,sc.gov,se.gov,seg,sjc,slg,slz,sorocaba,sp.gov,srv,taxi,tc,tec,teo,the,tmp,to.gov,trd,tur,tv,udi,vet,vix,vlog,wiki,zlg;bs:com,edu,gov,net,org;bt:com,edu,gov,net,org;bw:co,org;by:com,gov,mil,of;bz:com,edu,gov,net,org;ca:ab,bc,gc,mb,nb,nf,nl,ns,nt,nu,on,pe,qc,sk,yk;cd:gov;ci:ac,asso,co,com,ed,edu,go,gouv,int,md,net,or,org,presse,xn--aroport-bya;ck:!www,*;cl:co,gob,gov,mil;cm:co,com,gov,net;cn:ac,ah,bj,com,cq,edu,fj,gd,gov,gs,gx,gz,ha,hb,he,hi,hk,hl,hn,jl,js,jx,ln,mil,mo,net,nm,nx,org,qh,sc,sd,sh,sn,sx,tj,tw,xj,xn--55qx5d,xn--io0a7i,xn--od0alg,xz,yn,zj;co:arts,com,edu,firm,gov,info,int,mil,net,nom,org,rec,web;cr:ac,co,ed,fi,go,or,sa;cu:com,edu,gov,inf,net,org;cv:com,edu,int,nome,org;cw:com,edu,net,org;cx:gov;cy:ac,biz,com,ekloges,gov,ltd,mil,net,org,press,pro,tm;dm:com,edu,gov,net,org;do:art,com,edu,gob,gov,mil,net,org,sld,web;dz:art,asso,com,edu,gov,net,org,pol,soc,tm;ec:com,edu,fin,gob,gov,info,k12,med,mil,net,org,pro;ee:aip,com,edu,fie,gov,lib,med,org,pri,riik;eg:com,edu,eun,gov,mil,name,net,org,sci;er:*;es:com,edu,gob,nom,org;et:biz,com,edu,gov,info,name,net,org;fi:aland;fj:ac,biz,com,gov,info,mil,name,net,org,pro;fk:*;fm:com,edu,net,org;fr:asso,avoues,cci,com,gouv,greta,huissier-justice,nom,prd,tm;gd:edu,gov;ge:com,edu,gov,mil,net,org,pvt;gg:co,net,org;gh:com,edu,gov,mil,org;gi:com,edu,gov,ltd,mod,org;gl:co,com,edu,net,org;gn:ac,com,edu,gov,net,org;gp:asso,com,edu,mobi,net,org;gr:com,edu,gov,net,org;gt:com,edu,gob,ind,mil,net,org;gu:com,edu,gov,guam,info,net,org,web;gy:co,com,edu,gov,net,org;hk:com,edu,gov,idv,net,org,xn--55qx5d,xn--ciqpn,xn--gmq050i,xn--gmqw5a,xn--io0a7i,xn--lcvr32d,xn--mk0axi,xn--mxtq1m,xn--od0alg,xn--od0aq3b,xn--tn0ag,xn--uc0atv,xn--uc0ay4a,xn--wcvs22d,xn--zf0avx;hn:com,edu,gob,mil,net,org;hr:com,from,iz,name;ht:adult,art,asso,com,coop,edu,firm,gouv,info,med,net,org,perso,pol,pro,rel,shop;hu:2000,agrar,bolt,casino,city,co,erotica,erotika,film,forum,games,hotel,info,ingatlan,jogasz,konyvelo,lakas,media,news,org,priv,reklam,sex,shop,sport,suli,szex,tm,tozsde,utazas,video;id:ac,biz,co,desa,go,mil,my,net,or,ponpes,sch,web;ie:gov;il:ac,co,gov,idf,k12,muni,net,org;im:ac,co,com,ltd.co,net,org,plc.co,tt,tv;in:5g,6g,ac,ai,am,bihar,biz,business,ca,cn,co,com,coop,cs,delhi,dr,edu,er,firm,gen,gov,gujarat,ind,info,int,internet,io,me,mil,net,nic,org,pg,post,pro,res,travel,tv,uk,up,us;int:eu;io:com;iq:com,edu,gov,mil,net,org;ir:ac,co,gov,id,net,org,sch,xn--mgba3a4f16a,xn--mgba3a4fra;is:com,edu,gov,int,net,org;it:abr,abruzzo,ag,agrigento,al,alessandria,alto-adige,altoadige,an,ancona,andria-barletta-trani,andria-trani-barletta,andriabarlettatrani,andriatranibarletta,ao,aosta,aosta-valley,aostavalley,aoste,ap,aq,aquila,ar,arezzo,ascoli-piceno,ascolipiceno,asti,at,av,avellino,ba,balsan,balsan-sudtirol,balsan-suedtirol,bari,barletta-trani-andria,barlettatraniandria,bas,basilicata,belluno,benevento,bergamo,bg,bi,biella,bl,bn,bo,bologna,bolzano,bolzano-altoadige,bozen,bozen-sudtirol,bozen-suedtirol,br,brescia,brindisi,bs,bt,bulsan,bulsan-sudtirol,bulsan-suedtirol,bz,ca,cagliari,cal,calabria,caltanissetta,cam,campania,campidano-medio,campidanomedio,campobasso,carbonia-iglesias,carboniaiglesias,carrara-massa,carraramassa,caserta,catania,catanzaro,cb,ce,cesena-forli,cesenaforli,ch,chieti,ci,cl,cn,co,como,cosenza,cr,cremona,crotone,cs,ct,cuneo,cz,dell-ogliastra,dellogliastra,edu,emilia-romagna,emiliaromagna,emr,en,enna,fc,fe,fermo,ferrara,fg,fi,firenze,florence,fm,foggia,forli-cesena,forlicesena,fr,friuli-v-giulia,friuli-ve-giulia,friuli-vegiulia,friuli-venezia-giulia,friuli-veneziagiulia,friuli-vgiulia,friuliv-giulia,friulive-giulia,friulivegiulia,friulivenezia-giulia,friuliveneziagiulia,friulivgiulia,frosinone,fvg,ge,genoa,genova,go,gorizia,gov,gr,grosseto,iglesias-carbonia,iglesiascarbonia,im,imperia,is,isernia,kr,la-spezia,laquila,laspezia,latina,laz,lazio,lc,le,lecce,lecco,li,lig,liguria,livorno,lo,lodi,lom,lombardia,lombardy,lt,lu,lucania,lucca,macerata,mantova,mar,marche,massa-carrara,massacarrara,matera,mb,mc,me,medio-campidano,mediocampidano,messina,mi,milan,milano,mn,mo,modena,mol,molise,monza,monza-brianza,monza-e-della-brianza,monzabrianza,monzaebrianza,monzaedellabrianza,ms,mt,na,naples,napoli,no,novara,nu,nuoro,og,ogliastra,olbia-tempio,olbiatempio,or,oristano,ot,pa,padova,padua,palermo,parma,pavia,pc,pd,pe,perugia,pesaro-urbino,pesarourbino,pescara,pg,pi,piacenza,piedmont,piemonte,pisa,pistoia,pmn,pn,po,pordenone,potenza,pr,prato,pt,pu,pug,puglia,pv,pz,ra,ragusa,ravenna,rc,re,reggio-calabria,reggio-emilia,reggiocalabria,reggioemilia,rg,ri,rieti,rimini,rm,rn,ro,roma,rome,rovigo,sa,salerno,sar,sardegna,sardinia,sassari,savona,si,sic,sicilia,sicily,siena,siracusa,so,sondrio,sp,sr,ss,suedtirol,sv,ta,taa,taranto,te,tempio-olbia,tempioolbia,teramo,terni,tn,to,torino,tos,toscana,tp,tr,trani-andria-barletta,trani-barletta-andria,traniandriabarletta,tranibarlettaandria,trapani,trentin-sud-tirol,trentin-sudtirol,trentin-sued-tirol,trentin-suedtirol,trentino,trentino-a-adige,trentino-aadige,trentino-alto-adige,trentino-altoadige,trentino-s-tirol,trentino-stirol,trentino-sud-tirol,trentino-sudtirol,trentino-sued-tirol,trentino-suedtirol,trentinoa-adige,trentinoaadige,trentinoalto-adige,trentinoaltoadige,trentinos-tirol,trentinostirol,trentinosud-tirol,trentinosudtirol,trentinosued-tirol,trentinosuedtirol,trentinsud-tirol,trentinsudtirol,trentinsued-tirol,trentinsuedtirol,trento,treviso,trieste,ts,turin,tuscany,tv,ud,udine,umb,umbria,urbino-pesaro,urbinopesaro,va,val-d-aosta,val-daosta,vald-aosta,valdaosta,valle-aosta,valle-d-aosta,valle-daosta,valleaosta,valled-aosta,valledaosta,vallee-aoste,vallee-d-aoste,valleeaoste,valleedaoste,vao,varese,vb,vc,vda,ve,ven,veneto,venezia,venice,verbania,vercelli,verona,vi,vibo-valentia,vibovalentia,vicenza,viterbo,vr,vs,vt,vv,xn--balsan-sdtirol-nsb,xn--bozen-sdtirol-2ob,xn--bulsan-sdtirol-nsb,xn--cesena-forl-mcb,xn--cesenaforl-i8a,xn--forl-cesena-fcb,xn--forlcesena-c8a,xn--sdtirol-n2a,xn--trentin-sd-tirol-rzb,xn--trentin-sdtirol-7vb,xn--trentino-sd-tirol-c3b,xn--trentino-sdtirol-szb,xn--trentinosd-tirol-rzb,xn--trentinosdtirol-7vb,xn--trentinsd-tirol-6vb,xn--trentinsdtirol-nsb,xn--valle-aoste-ebb,xn--valle-d-aoste-ehb,xn--valleaoste-e7a,xn--valledaoste-ebb;je:co,net,org;jm:*;jo:com,edu,gov,mil,name,net,org,sch;jp:!city.kawasaki,!city.kitakyushu,!city.kobe,!city.nagoya,!city.sapporo,!city.sendai,!city.yokohama,*.kawasaki,*.kitakyushu,*.kobe,*.nagoya,*.sapporo,*.sendai,*.yokohama,abashiri.hokkaido,abeno.osaka,abiko.chiba,abira.hokkaido,abu.yamaguchi,ac,achi.nagano,ad,adachi.tokyo,aga.niigata,agano.niigata,agematsu.nagano,aguni.okinawa,aibetsu.hokkaido,aichi,aikawa.kanagawa,ainan.ehime,aioi.hyogo,aisai.aichi,aisho.shiga,aizubange.fukushima,aizumi.tokushima,aizumisato.fukushima,aizuwakamatsu.fukushima,akabira.hokkaido,akagi.shimane,akaiwa.okayama,akashi.hyogo,aki.kochi,akiruno.tokyo,akishima.tokyo,akita,akita.akita,akkeshi.hokkaido,ako.hyogo,akune.kagoshima,ama.aichi,ama.shimane,amagasaki.hyogo,amakusa.kumamoto,amami.kagoshima,ami.ibaraki,anamizu.ishikawa,anan.nagano,anan.tokushima,ando.nara,anjo.aichi,annaka.gunma,anpachi.gifu,aogaki.hyogo,aogashima.tokyo,aoki.nagano,aomori,aomori.aomori,arai.shizuoka,arakawa.saitama,arakawa.tokyo,arao.kumamoto,ariake.saga,arida.wakayama,aridagawa.wakayama,arita.saga,asago.hyogo,asahi.chiba,asahi.ibaraki,asahi.mie,asahi.nagano,asahi.toyama,asahi.yamagata,asahikawa.hokkaido,asaka.saitama,asakawa.fukushima,asakuchi.okayama,asaminami.hiroshima,ashibetsu.hokkaido,ashikaga.tochigi,ashiya.fukuoka,ashiya.hyogo,ashoro.hokkaido,aso.kumamoto,assabu.hokkaido,asuke.aichi,atami.shizuoka,atsugi.kanagawa,atsuma.hokkaido,awaji.hyogo,aya.miyazaki,ayabe.kyoto,ayagawa.kagawa,ayase.kanagawa,azumino.nagano,bandai.fukushima,bando.ibaraki,bato.tochigi,beppu.oita,bibai.hokkaido,biei.hokkaido,bifuka.hokkaido,bihoro.hokkaido,biratori.hokkaido,bizen.okayama,bungoono.oita,bungotakada.oita,bunkyo.tokyo,buzen.fukuoka,chiba,chichibu.saitama,chigasaki.kanagawa,chihayaakasaka.osaka,chijiwa.nagasaki,chikugo.fukuoka,chikuho.fukuoka,chikuhoku.nagano,chikujo.fukuoka,chikuma.nagano,chikusei.ibaraki,chikushino.fukuoka,chikuzen.fukuoka,chino.nagano,chippubetsu.hokkaido,chiryu.aichi,chita.aichi,chitose.hokkaido,chiyoda.gunma,chiyoda.tokyo,chizu.tottori,chofu.tokyo,chonan.chiba,chosei.chiba,choshi.chiba,choyo.kumamoto,chuo.chiba,chuo.fukuoka,chuo.osaka,chuo.tokyo,chuo.yamanashi,co,daigo.ibaraki,daisen.akita,daito.osaka,daiwa.hiroshima,date.fukushima,date.hokkaido,dazaifu.fukuoka,doshi.yamanashi,ebetsu.hokkaido,ebina.kanagawa,ebino.miyazaki,echizen.fukui,ed,edogawa.tokyo,ehime,eiheiji.fukui,embetsu.hokkaido,ena.gifu,eniwa.hokkaido,erimo.hokkaido,esan.hokkaido,esashi.hokkaido,etajima.hiroshima,fuchu.hiroshima,fuchu.tokyo,fuchu.toyama,fudai.iwate,fuefuki.yamanashi,fuji.shizuoka,fujieda.shizuoka,fujiidera.osaka,fujikawa.shizuoka,fujikawa.yamanashi,fujikawaguchiko.yamanashi,fujimi.nagano,fujimi.saitama,fujimino.saitama,fujinomiya.shizuoka,fujioka.gunma,fujisato.akita,fujisawa.iwate,fujisawa.kanagawa,fujishiro.ibaraki,fujiyoshida.yamanashi,fukagawa.hokkaido,fukaya.saitama,fukuchi.fukuoka,fukuchiyama.kyoto,fukudomi.saga,fukui,fukui.fukui,fukumitsu.toyama,fukuoka,fukuroi.shizuoka,fukusaki.hyogo,fukushima,fukushima.fukushima,fukushima.hokkaido,fukuyama.hiroshima,funabashi.chiba,funagata.yamagata,funahashi.toyama,furano.hokkaido,furubira.hokkaido,furudono.fukushima,furukawa.miyagi,fuso.aichi,fussa.tokyo,futaba.fukushima,futsu.nagasaki,futtsu.chiba,gamagori.aichi,gamo.shiga,geisei.kochi,genkai.saga,gifu,gifu.gifu,ginan.gifu,ginowan.okinawa,ginoza.okinawa,go,gobo.wakayama,godo.gifu,gojome.akita,gokase.miyazaki,gonohe.aomori,gose.nara,gosen.niigata,goshiki.hyogo,gotemba.shizuoka,goto.nagasaki,gotsu.shimane,gr,gujo.gifu,gunma,gushikami.okinawa,gyokuto.kumamoto,habikino.osaka,haboro.hokkaido,hachijo.tokyo,hachinohe.aomori,hachioji.tokyo,hachirogata.akita,hadano.kanagawa,haebaru.okinawa,haga.tochigi,hagi.yamaguchi,haibara.shizuoka,hakata.fukuoka,hakodate.hokkaido,hakone.kanagawa,hakuba.nagano,hakui.ishikawa,hakusan.ishikawa,hamada.shimane,hamamatsu.shizuoka,hamatama.saga,hamatonbetsu.hokkaido,hamura.tokyo,hanamaki.iwate,hanamigawa.chiba,hanawa.fukushima,handa.aichi,hannan.osaka,hanno.saitama,hanyu.saitama,happou.akita,hara.nagano,harima.hyogo,hasama.oita,hasami.nagasaki,hashikami.aomori,hashima.gifu,hashimoto.wakayama,hasuda.saitama,hatogaya.saitama,hatoyama.saitama,hatsukaichi.hiroshima,hayakawa.yamanashi,hayashima.okayama,hazu.aichi,heguri.nara,hekinan.aichi,hichiso.gifu,hida.gifu,hidaka.hokkaido,hidaka.kochi,hidaka.saitama,hidaka.wakayama,higashi.fukuoka,higashi.fukushima,higashi.okinawa,higashiagatsuma.gunma,higashichichibu.saitama,higashihiroshima.hiroshima,higashiizu.shizuoka,higashiizumo.shimane,higashikagawa.kagawa,higashikagura.hokkaido,higashikawa.hokkaido,higashikurume.tokyo,higashimatsushima.miyagi,higashimatsuyama.saitama,higashimurayama.tokyo,higashinaruse.akita,higashine.yamagata,higashiomi.shiga,higashiosaka.osaka,higashishirakawa.gifu,higashisumiyoshi.osaka,higashitsuno.kochi,higashiura.aichi,higashiyama.kyoto,higashiyamato.tokyo,higashiyodogawa.osaka,higashiyoshino.nara,hiji.oita,hikari.yamaguchi,hikawa.shimane,hikimi.shimane,hikone.shiga,himeji.hyogo,himeshima.oita,himi.toyama,hino.tokyo,hino.tottori,hinode.tokyo,hinohara.tokyo,hioki.kagoshima,hirado.nagasaki,hiraizumi.iwate,hirakata.osaka,hiranai.aomori,hirara.okinawa,hirata.fukushima,hiratsuka.kanagawa,hiraya.nagano,hirogawa.wakayama,hirokawa.fukuoka,hirono.fukushima,hirono.iwate,hiroo.hokkaido,hirosaki.aomori,hiroshima,hisayama.fukuoka,hita.oita,hitachi.ibaraki,hitachinaka.ibaraki,hitachiomiya.ibaraki,hitachiota.ibaraki,hizen.saga,hofu.yamaguchi,hokkaido,hokuryu.hokkaido,hokuto.hokkaido,hokuto.yamanashi,honai.ehime,honbetsu.hokkaido,hongo.hiroshima,honjo.akita,honjo.saitama,honjyo.akita,horokanai.hokkaido,horonobe.hokkaido,hyogo,hyuga.miyazaki,ibara.okayama,ibaraki,ibaraki.ibaraki,ibaraki.osaka,ibigawa.gifu,ichiba.tokushima,ichihara.chiba,ichikai.tochigi,ichikawa.chiba,ichikawa.hyogo,ichikawamisato.yamanashi,ichinohe.iwate,ichinomiya.aichi,ichinomiya.chiba,ichinoseki.iwate,ide.kyoto,iheya.okinawa,iida.nagano,iide.yamagata,iijima.nagano,iitate.fukushima,iiyama.nagano,iizuka.fukuoka,iizuna.nagano,ikaruga.nara,ikata.ehime,ikawa.akita,ikeda.fukui,ikeda.gifu,ikeda.hokkaido,ikeda.nagano,ikeda.osaka,iki.nagasaki,ikoma.nara,ikusaka.nagano,imabari.ehime,imakane.hokkaido,imari.saga,imizu.toyama,ina.ibaraki,ina.nagano,ina.saitama,inabe.mie,inagawa.hyogo,inagi.tokyo,inami.toyama,inami.wakayama,inashiki.ibaraki,inatsuki.fukuoka,inawashiro.fukushima,inazawa.aichi,ine.kyoto,ino.kochi,inuyama.aichi,inzai.chiba,iruma.saitama,isa.kagoshima,isahaya.nagasaki,ise.mie,isehara.kanagawa,isen.kagoshima,isesaki.gunma,ishigaki.okinawa,ishikari.hokkaido,ishikawa,ishikawa.fukushima,ishikawa.okinawa,ishinomaki.miyagi,isshiki.aichi,isumi.chiba,itabashi.tokyo,itako.ibaraki,itakura.gunma,itami.hyogo,itano.tokushima,itayanagi.aomori,ito.shizuoka,itoigawa.niigata,itoman.okinawa,iwade.wakayama,iwafune.tochigi,iwaizumi.iwate,iwaki.fukushima,iwakuni.yamaguchi,iwakura.aichi,iwama.ibaraki,iwamizawa.hokkaido,iwanai.hokkaido,iwanuma.miyagi,iwata.shizuoka,iwate,iwate.iwate,iwatsuki.saitama,iyo.ehime,izena.okinawa,izu.shizuoka,izumi.kagoshima,izumi.osaka,izumiotsu.osaka,izumisano.osaka,izumizaki.fukushima,izumo.shimane,izumozaki.niigata,izunokuni.shizuoka,jinsekikogen.hiroshima,joboji.iwate,joetsu.niigata,johana.toyama,joso.ibaraki,joyo.kyoto,kadena.okinawa,kadogawa.miyazaki,kadoma.osaka,kaga.ishikawa,kagami.kochi,kagamiishi.fukushima,kagamino.okayama,kagawa,kagoshima,kagoshima.kagoshima,kaho.fukuoka,kahoku.ishikawa,kahoku.yamagata,kai.yamanashi,kainan.tokushima,kainan.wakayama,kaisei.kanagawa,kaita.hiroshima,kaizuka.osaka,kakamigahara.gifu,kakegawa.shizuoka,kakinoki.shimane,kakogawa.hyogo,kakuda.miyagi,kamagaya.chiba,kamaishi.iwate,kamakura.kanagawa,kameoka.kyoto,kameyama.mie,kami.kochi,kami.miyagi,kamiamakusa.kumamoto,kamifurano.hokkaido,kamigori.hyogo,kamiichi.toyama,kamiizumi.saitama,kamijima.ehime,kamikawa.hokkaido,kamikawa.hyogo,kamikawa.saitama,kamikitayama.nara,kamikoani.akita,kamimine.saga,kaminokawa.tochigi,kaminoyama.yamagata,kamioka.akita,kamisato.saitama,kamishihoro.hokkaido,kamisu.ibaraki,kamisunagawa.hokkaido,kamitonda.wakayama,kamitsue.oita,kamo.kyoto,kamo.niigata,kamoenai.hokkaido,kamogawa.chiba,kanagawa,kanan.osaka,kanazawa.ishikawa,kanegasaki.iwate,kaneyama.fukushima,kaneyama.yamagata,kani.gifu,kanie.aichi,kanmaki.nara,kanna.gunma,kannami.shizuoka,kanonji.kagawa,kanoya.kagoshima,kanra.gunma,kanuma.tochigi,kanzaki.saga,karasuyama.tochigi,karatsu.saga,kariwa.niigata,kariya.aichi,karuizawa.nagano,karumai.iwate,kasahara.gifu,kasai.hyogo,kasama.ibaraki,kasamatsu.gifu,kasaoka.okayama,kashiba.nara,kashihara.nara,kashima.ibaraki,kashima.saga,kashiwa.chiba,kashiwara.osaka,kashiwazaki.niigata,kasuga.fukuoka,kasuga.hyogo,kasugai.aichi,kasukabe.saitama,kasumigaura.ibaraki,kasuya.fukuoka,katagami.akita,katano.osaka,katashina.gunma,katori.chiba,katsuragi.nara,katsuragi.wakayama,katsushika.tokyo,katsuura.chiba,katsuyama.fukui,kawaba.gunma,kawachinagano.osaka,kawagoe.mie,kawagoe.saitama,kawaguchi.saitama,kawahara.tottori,kawai.iwate,kawai.nara,kawajima.saitama,kawakami.nagano,kawakami.nara,kawakita.ishikawa,kawamata.fukushima,kawaminami.miyazaki,kawanabe.kagoshima,kawanehon.shizuoka,kawanishi.hyogo,kawanishi.nara,kawanishi.yamagata,kawara.fukuoka,kawasaki.miyagi,kawatana.nagasaki,kawaue.gifu,kawazu.shizuoka,kayabe.hokkaido,kazo.saitama,kazuno.akita,keisen.fukuoka,kembuchi.hokkaido,kibichuo.okayama,kiho.mie,kihoku.ehime,kijo.miyazaki,kikonai.hokkaido,kikuchi.kumamoto,kikugawa.shizuoka,kimino.wakayama,kimitsu.chiba,kimobetsu.hokkaido,kin.okinawa,kinko.kagoshima,kinokawa.wakayama,kira.aichi,kiryu.gunma,kisarazu.chiba,kishiwada.osaka,kiso.nagano,kisofukushima.nagano,kisosaki.mie,kita.kyoto,kita.osaka,kita.tokyo,kitaaiki.nagano,kitaakita.akita,kitadaito.okinawa,kitagata.gifu,kitagata.saga,kitagawa.kochi,kitagawa.miyazaki,kitahata.saga,kitahiroshima.hokkaido,kitakami.iwate,kitakata.fukushima,kitakata.miyazaki,kitami.hokkaido,kitamoto.saitama,kitanakagusuku.okinawa,kitashiobara.fukushima,kitaura.miyazaki,kitayama.wakayama,kiwa.mie,kiyama.saga,kiyokawa.kanagawa,kiyosato.hokkaido,kiyose.tokyo,kiyosu.aichi,kizu.kyoto,kobayashi.miyazaki,kochi,kochi.kochi,kodaira.tokyo,kofu.yamanashi,koga.fukuoka,koga.ibaraki,koganei.tokyo,koge.tottori,koka.shiga,kokonoe.oita,kokubunji.tokyo,komae.tokyo,komagane.nagano,komaki.aichi,komatsu.ishikawa,komatsushima.tokushima,komono.mie,komoro.nagano,konan.aichi,konan.shiga,koori.fukushima,koriyama.fukushima,koryo.nara,kosai.shizuoka,kosaka.akita,kosei.shiga,koshigaya.saitama,koshimizu.hokkaido,koshu.yamanashi,kosuge.yamanashi,kota.aichi,koto.shiga,koto.tokyo,kotohira.kagawa,kotoura.tottori,kouhoku.saga,kounosu.saitama,kouyama.kagoshima,kouzushima.tokyo,koya.wakayama,koza.wakayama,kozagawa.wakayama,kozaki.chiba,kuchinotsu.nagasaki,kudamatsu.yamaguchi,kudoyama.wakayama,kui.hiroshima,kuji.iwate,kuju.oita,kujukuri.chiba,kuki.saitama,kumagaya.saitama,kumakogen.ehime,kumamoto,kumamoto.kumamoto,kumano.hiroshima,kumano.mie,kumatori.osaka,kumejima.okinawa,kumenan.okayama,kumiyama.kyoto,kunigami.okinawa,kunimi.fukushima,kunisaki.oita,kunitachi.tokyo,kunitomi.miyazaki,kunneppu.hokkaido,kunohe.iwate,kurashiki.okayama,kurate.fukuoka,kure.hiroshima,kuriyama.hokkaido,kurobe.toyama,kurogi.fukuoka,kuroishi.aomori,kuroiso.tochigi,kuromatsunai.hokkaido,kurotaki.nara,kurume.fukuoka,kusatsu.gunma,kusatsu.shiga,kushima.miyazaki,kushimoto.wakayama,kushiro.hokkaido,kusu.oita,kutchan.hokkaido,kuwana.mie,kuzumaki.iwate,kyonan.chiba,kyotamba.kyoto,kyotanabe.kyoto,kyotango.kyoto,kyoto,kyowa.akita,kyowa.hokkaido,kyuragi.saga,lg,machida.tokyo,maebashi.gunma,maibara.shiga,maizuru.kyoto,makinohara.shizuoka,makurazaki.kagoshima,mamurogawa.yamagata,maniwa.okayama,manno.kagawa,marugame.kagawa,marumori.miyagi,masaki.ehime,mashike.hokkaido,mashiki.kumamoto,mashiko.tochigi,masuda.shimane,matsubara.osaka,matsubushi.saitama,matsuda.kanagawa,matsudo.chiba,matsue.shimane,matsukawa.nagano,matsumae.hokkaido,matsumoto.kagoshima,matsumoto.nagano,matsuno.ehime,matsusaka.mie,matsushige.tokushima,matsushima.miyagi,matsuura.nagasaki,matsuyama.ehime,matsuzaki.shizuoka,meguro.tokyo,meiwa.gunma,meiwa.mie,miasa.nagano,mibu.tochigi,midori.chiba,midori.gunma,mie,mifune.kumamoto,mihama.aichi,mihama.chiba,mihama.fukui,mihama.mie,mihama.wakayama,mihara.hiroshima,mihara.kochi,miharu.fukushima,miho.ibaraki,mikasa.hokkaido,mikawa.yamagata,miki.hyogo,mima.tokushima,mimata.miyazaki,minakami.gunma,minamata.kumamoto,minami-alps.yamanashi,minami.fukuoka,minami.kyoto,minami.tokushima,minamiaiki.nagano,minamiashigara.kanagawa,minamiawaji.hyogo,minamiboso.chiba,minamidaito.okinawa,minamiechizen.fukui,minamifurano.hokkaido,minamiise.mie,minamiizu.shizuoka,minamimaki.nagano,minamiminowa.nagano,minamioguni.kumamoto,minamisanriku.miyagi,minamitane.kagoshima,minamiuonuma.niigata,minamiyamashiro.kyoto,minano.saitama,minato.osaka,minato.tokyo,mino.gifu,minobu.yamanashi,minoh.osaka,minokamo.gifu,minowa.nagano,misaki.okayama,misaki.osaka,misasa.tottori,misato.akita,misato.miyagi,misato.saitama,misato.shimane,misato.wakayama,misawa.aomori,mishima.fukushima,mishima.shizuoka,misugi.mie,mitaka.tokyo,mitake.gifu,mitane.akita,mito.ibaraki,mitou.yamaguchi,mitoyo.kagawa,mitsue.nara,mitsuke.niigata,miura.kanagawa,miyada.nagano,miyagi,miyake.nara,miyako.fukuoka,miyako.iwate,miyakonojo.miyazaki,miyama.fukuoka,miyama.mie,miyashiro.saitama,miyawaka.fukuoka,miyazaki,miyazaki.miyazaki,miyazu.kyoto,miyoshi.aichi,miyoshi.hiroshima,miyoshi.saitama,miyoshi.tokushima,miyota.nagano,mizuho.tokyo,mizumaki.fukuoka,mizunami.gifu,mizusawa.iwate,mobara.chiba,mochizuki.nagano,moka.tochigi,mombetsu.hokkaido,moriguchi.osaka,morimachi.shizuoka,morioka.iwate,moriya.ibaraki,moriyama.shiga,moriyoshi.akita,morotsuka.miyazaki,moroyama.saitama,moseushi.hokkaido,motegi.tochigi,motobu.okinawa,motosu.gifu,motoyama.kochi,mugi.tokushima,muika.niigata,mukawa.hokkaido,muko.kyoto,munakata.fukuoka,murakami.niigata,murata.miyagi,murayama.yamagata,muroran.hokkaido,muroto.kochi,musashimurayama.tokyo,musashino.tokyo,mutsu.aomori,mutsuzawa.chiba,myoko.niigata,nabari.mie,nachikatsuura.wakayama,nagahama.shiga,nagai.yamagata,nagano,nagano.nagano,naganohara.gunma,nagaoka.niigata,nagaokakyo.kyoto,nagara.chiba,nagareyama.chiba,nagasaki,nagasaki.nagasaki,nagasu.kumamoto,nagato.yamaguchi,nagatoro.saitama,nagawa.nagano,nagi.okayama,nagiso.nagano,nago.okinawa,naha.okinawa,nahari.kochi,naie.hokkaido,naka.hiroshima,naka.ibaraki,nakadomari.aomori,nakagawa.fukuoka,nakagawa.hokkaido,nakagawa.nagano,nakagawa.tokushima,nakagusuku.okinawa,nakagyo.kyoto,nakai.kanagawa,nakama.fukuoka,nakamichi.yamanashi,nakamura.kochi,nakaniikawa.toyama,nakano.nagano,nakano.tokyo,nakanojo.gunma,nakanoto.ishikawa,nakasatsunai.hokkaido,nakatane.kagoshima,nakatombetsu.hokkaido,nakatsugawa.gifu,nakayama.yamagata,nakijin.okinawa,namegata.ibaraki,namegawa.saitama,namerikawa.toyama,namie.fukushima,namikata.ehime,nanae.hokkaido,nanao.ishikawa,nanbu.tottori,nanbu.yamanashi,nango.fukushima,nanjo.okinawa,nankoku.kochi,nanmoku.gunma,nanporo.hokkaido,nantan.kyoto,nanto.toyama,nanyo.yamagata,naoshima.kagawa,nara,nara.nara,narashino.chiba,narita.chiba,narusawa.yamanashi,naruto.tokushima,nasu.tochigi,nasushiobara.tochigi,natori.miyagi,nayoro.hokkaido,ne,nemuro.hokkaido,nerima.tokyo,neyagawa.osaka,nichinan.miyazaki,nichinan.tottori,niigata,niigata.niigata,niihama.ehime,niikappu.hokkaido,niimi.okayama,niiza.saitama,nikaho.akita,niki.hokkaido,nikko.tochigi,ninohe.iwate,ninomiya.kanagawa,nirasaki.yamanashi,nishi.fukuoka,nishi.osaka,nishiaizu.fukushima,nishiarita.saga,nishiawakura.okayama,nishiazai.shiga,nishigo.fukushima,nishihara.kumamoto,nishihara.okinawa,nishiizu.shizuoka,nishikata.tochigi,nishikatsura.yamanashi,nishikawa.yamagata,nishimera.miyazaki,nishinomiya.hyogo,nishinoomote.kagoshima,nishinoshima.shimane,nishio.aichi,nishiokoppe.hokkaido,nishitosa.kochi,nishiwaki.hyogo,nisshin.aichi,niyodogawa.kochi,nobeoka.miyazaki,noboribetsu.hokkaido,noda.chiba,noda.iwate,nogata.fukuoka,nogi.tochigi,noheji.aomori,nomi.ishikawa,nonoichi.ishikawa,nose.osaka,nosegawa.nara,noshiro.akita,noto.ishikawa,notogawa.shiga,nozawaonsen.nagano,numata.gunma,numata.hokkaido,numazu.shizuoka,nyuzen.toyama,oamishirasato.chiba,oarai.ibaraki,obama.fukui,obama.nagasaki,obanazawa.yamagata,obihiro.hokkaido,obira.hokkaido,obu.aichi,obuse.nagano,ochi.kochi,odate.akita,odawara.kanagawa,oe.yamagata,ofunato.iwate,oga.akita,ogaki.gifu,ogano.saitama,ogasawara.tokyo,ogata.akita,ogawa.ibaraki,ogawa.nagano,ogawa.saitama,ogawara.miyagi,ogi.saga,ogimi.okinawa,ogori.fukuoka,ogose.saitama,oguchi.aichi,oguni.kumamoto,oguni.yamagata,oharu.aichi,ohda.shimane,ohi.fukui,ohira.miyagi,ohira.tochigi,ohkura.yamagata,ohtawara.tochigi,oi.kanagawa,oirase.aomori,oishida.yamagata,oiso.kanagawa,oita,oita.oita,oizumi.gunma,oji.nara,ojiya.niigata,okagaki.fukuoka,okawa.fukuoka,okawa.kochi,okaya.nagano,okayama,okayama.okayama,okazaki.aichi,okegawa.saitama,oketo.hokkaido,oki.fukuoka,okinawa,okinawa.okinawa,okinoshima.shimane,okoppe.hokkaido,okuizumo.shimane,okuma.fukushima,okutama.tokyo,omachi.nagano,omachi.saga,omaezaki.shizuoka,ome.tokyo,omi.nagano,omi.niigata,omigawa.chiba,omihachiman.shiga,omitama.ibaraki,omiya.saitama,omotego.fukushima,omura.nagasaki,omuta.fukuoka,onagawa.miyagi,onga.fukuoka,onjuku.chiba,onna.okinawa,ono.fukui,ono.fukushima,ono.hyogo,onojo.fukuoka,onomichi.hiroshima,ookuwa.nagano,ooshika.nagano,or,ora.gunma,osaka,osakasayama.osaka,osaki.miyagi,osakikamijima.hiroshima,oseto.nagasaki,oshima.tokyo,oshima.yamaguchi,oshino.yamanashi,oshu.iwate,ota.gunma,ota.tokyo,otake.hiroshima,otaki.chiba,otaki.nagano,otaki.saitama,otama.fukushima,otari.nagano,otaru.hokkaido,oto.fukuoka,otobe.hokkaido,otofuke.hokkaido,otoineppu.hokkaido,otoyo.kochi,otsu.shiga,otsuchi.iwate,otsuki.kochi,otsuki.yamanashi,ouchi.saga,ouda.nara,oumu.hokkaido,owani.aomori,owariasahi.aichi,oyabe.toyama,oyama.tochigi,oyamazaki.kyoto,oyodo.nara,ozora.hokkaido,ozu.ehime,ozu.kumamoto,pippu.hokkaido,rankoshi.hokkaido,ranzan.saitama,rebun.hokkaido,rifu.miyagi,rikubetsu.hokkaido,rikuzentakata.iwate,rishiri.hokkaido,rishirifuji.hokkaido,ritto.shiga,rokunohe.aomori,ryokami.saitama,ryugasaki.ibaraki,ryuoh.shiga,sabae.fukui,sado.niigata,saga,saga.saga,sagae.yamagata,sagamihara.kanagawa,saigawa.fukuoka,saijo.ehime,saikai.nagasaki,saiki.oita,saitama,saitama.saitama,saito.miyazaki,saka.hiroshima,sakado.saitama,sakae.chiba,sakae.nagano,sakahogi.gifu,sakai.fukui,sakai.ibaraki,sakai.osaka,sakaiminato.tottori,sakaki.nagano,sakata.yamagata,sakawa.kochi,sakegawa.yamagata,saku.nagano,sakuho.nagano,sakura.chiba,sakura.tochigi,sakuragawa.ibaraki,sakurai.nara,sakyo.kyoto,samegawa.fukushima,samukawa.kanagawa,sanagochi.tokushima,sanda.hyogo,sango.nara,sanjo.niigata,sannan.hyogo,sannohe.aomori,sano.tochigi,sanuki.kagawa,saroma.hokkaido,sarufutsu.hokkaido,sasaguri.fukuoka,sasayama.hyogo,sasebo.nagasaki,satosho.okayama,satsumasendai.kagoshima,satte.saitama,sayama.osaka,sayama.saitama,sayo.hyogo,seihi.nagasaki,seika.kyoto,seiro.niigata,seirou.niigata,seiyo.ehime,seki.gifu,sekigahara.gifu,sekikawa.niigata,semboku.akita,semine.miyagi,sennan.osaka,sera.hiroshima,seranishi.hiroshima,setagaya.tokyo,seto.aichi,setouchi.okayama,settsu.osaka,shakotan.hokkaido,shari.hokkaido,shibata.miyagi,shibata.niigata,shibecha.hokkaido,shibetsu.hokkaido,shibukawa.gunma,shibuya.tokyo,shichikashuku.miyagi,shichinohe.aomori,shiga,shiiba.miyazaki,shijonawate.osaka,shika.ishikawa,shikabe.hokkaido,shikama.miyagi,shikaoi.hokkaido,shikatsu.aichi,shiki.saitama,shikokuchuo.ehime,shima.mie,shimabara.nagasaki,shimada.shizuoka,shimamaki.hokkaido,shimamoto.osaka,shimane,shimane.shimane,shimizu.hokkaido,shimizu.shizuoka,shimoda.shizuoka,shimodate.ibaraki,shimofusa.chiba,shimogo.fukushima,shimoichi.nara,shimoji.okinawa,shimokawa.hokkaido,shimokitayama.nara,shimonita.gunma,shimonoseki.yamaguchi,shimosuwa.nagano,shimotsuke.tochigi,shimotsuma.ibaraki,shinagawa.tokyo,shinanomachi.nagano,shingo.aomori,shingu.fukuoka,shingu.hyogo,shingu.wakayama,shinichi.hiroshima,shinjo.nara,shinjo.okayama,shinjo.yamagata,shinjuku.tokyo,shinkamigoto.nagasaki,shinonsen.hyogo,shinshinotsu.hokkaido,shinshiro.aichi,shinto.gunma,shintoku.hokkaido,shintomi.miyazaki,shinyoshitomi.fukuoka,shiogama.miyagi,shiojiri.nagano,shioya.tochigi,shirahama.wakayama,shirakawa.fukushima,shirakawa.gifu,shirako.chiba,shiranuka.hokkaido,shiraoi.hokkaido,shiraoka.saitama,shirataka.yamagata,shiriuchi.hokkaido,shiroi.chiba,shiroishi.miyagi,shiroishi.saga,shirosato.ibaraki,shishikui.tokushima,shiso.hyogo,shisui.chiba,shitara.aichi,shiwa.iwate,shizukuishi.iwate,shizuoka,shizuoka.shizuoka,shobara.hiroshima,shonai.fukuoka,shonai.yamagata,shoo.okayama,showa.fukushima,showa.gunma,showa.yamanashi,shunan.yamaguchi,sobetsu.hokkaido,sodegaura.chiba,soeda.fukuoka,soja.okayama,soka.saitama,soma.fukushima,soni.nara,soo.kagoshima,sosa.chiba,sowa.ibaraki,sue.fukuoka,suginami.tokyo,sugito.saitama,suifu.ibaraki,suita.osaka,sukagawa.fukushima,sukumo.kochi,sumida.tokyo,sumita.iwate,sumoto.hyogo,sumoto.kumamoto,sunagawa.hokkaido,susaki.kochi,susono.shizuoka,suwa.nagano,suzaka.nagano,suzu.ishikawa,suzuka.mie,tabayama.yamanashi,tabuse.yamaguchi,tachiarai.fukuoka,tachikawa.tokyo,tadaoka.osaka,tado.mie,tadotsu.kagawa,tagajo.miyagi,tagami.niigata,tagawa.fukuoka,tahara.aichi,taiji.wakayama,taiki.hokkaido,taiki.mie,tainai.niigata,taira.toyama,taishi.hyogo,taishi.osaka,taishin.fukushima,taito.tokyo,taiwa.miyagi,tajimi.gifu,tajiri.osaka,taka.hyogo,takagi.nagano,takahagi.ibaraki,takahama.aichi,takahama.fukui,takaharu.miyazaki,takahashi.okayama,takahata.yamagata,takaishi.osaka,takamatsu.kagawa,takamori.kumamoto,takamori.nagano,takanabe.miyazaki,takanezawa.tochigi,takaoka.toyama,takarazuka.hyogo,takasago.hyogo,takasaki.gunma,takashima.shiga,takasu.hokkaido,takata.fukuoka,takatori.nara,takatsuki.osaka,takatsuki.shiga,takayama.gifu,takayama.gunma,takayama.nagano,takazaki.miyazaki,takehara.hiroshima,taketa.oita,taketomi.okinawa,taki.mie,takikawa.hokkaido,takino.hyogo,takinoue.hokkaido,takko.aomori,tako.chiba,taku.saga,tama.tokyo,tamakawa.fukushima,tamaki.mie,tamamura.gunma,tamano.okayama,tamatsukuri.ibaraki,tamayu.shimane,tamba.hyogo,tanabe.kyoto,tanabe.wakayama,tanagura.fukushima,tanohata.iwate,tara.saga,tarama.okinawa,tarui.gifu,tarumizu.kagoshima,tatebayashi.gunma,tateshina.nagano,tateyama.chiba,tateyama.toyama,tatsuno.hyogo,tatsuno.nagano,tawaramoto.nara,tendo.yamagata,tenei.fukushima,tenkawa.nara,tenri.nara,teshikaga.hokkaido,toba.mie,tobe.ehime,tobetsu.hokkaido,tobishima.aichi,tochigi,tochigi.tochigi,tochio.niigata,toda.saitama,toei.aichi,toga.toyama,togakushi.nagano,togane.chiba,togitsu.nagasaki,togo.aichi,togura.nagano,tohma.hokkaido,tohnosho.chiba,toho.fukuoka,tokai.aichi,tokai.ibaraki,tokamachi.niigata,tokashiki.okinawa,toki.gifu,tokigawa.saitama,tokoname.aichi,tokorozawa.saitama,tokushima,tokushima.tokushima,tokuyama.yamaguchi,tokyo,tomakomai.hokkaido,tomari.hokkaido,tome.miyagi,tomi.nagano,tomigusuku.okinawa,tomika.gifu,tomioka.gunma,tomisato.chiba,tomiya.miyagi,tomobe.ibaraki,tonaki.okinawa,tonami.toyama,tondabayashi.osaka,tone.ibaraki,tono.iwate,tonosho.kagawa,toon.ehime,torahime.shiga,toride.ibaraki,tosa.kochi,tosashimizu.kochi,toshima.tokyo,tosu.saga,tottori,tottori.tottori,towada.aomori,toya.hokkaido,toyako.hokkaido,toyama,toyama.toyama,toyo.kochi,toyoake.aichi,toyohashi.aichi,toyokawa.aichi,toyonaka.osaka,toyone.aichi,toyono.osaka,toyooka.hyogo,toyosato.shiga,toyota.aichi,toyota.yamaguchi,toyotomi.hokkaido,toyotsu.fukuoka,toyoura.hokkaido,tozawa.yamagata,tsu.mie,tsubame.niigata,tsubata.ishikawa,tsubetsu.hokkaido,tsuchiura.ibaraki,tsuga.tochigi,tsugaru.aomori,tsuiki.fukuoka,tsukigata.hokkaido,tsukiyono.gunma,tsukuba.ibaraki,tsukui.kanagawa,tsukumi.oita,tsumagoi.gunma,tsunan.niigata,tsuno.kochi,tsuno.miyazaki,tsuru.yamanashi,tsuruga.fukui,tsurugashima.saitama,tsurugi.ishikawa,tsuruoka.yamagata,tsuruta.aomori,tsushima.aichi,tsushima.nagasaki,tsuwano.shimane,tsuyama.okayama,ube.yamaguchi,uchihara.ibaraki,uchiko.ehime,uchinada.ishikawa,uchinomi.kagawa,uda.nara,udono.mie,ueda.nagano,ueno.gunma,uenohara.yamanashi,uji.kyoto,ujiie.tochigi,ujitawara.kyoto,uki.kumamoto,ukiha.fukuoka,umaji.kochi,umi.fukuoka,unazuki.toyama,unnan.shimane,unzen.nagasaki,uonuma.niigata,uozu.toyama,urakawa.hokkaido,urasoe.okinawa,urausu.hokkaido,urawa.saitama,urayasu.chiba,ureshino.mie,uruma.okinawa,uryu.hokkaido,usa.oita,ushiku.ibaraki,usui.fukuoka,usuki.oita,utashinai.hokkaido,utazu.kagawa,uto.kumamoto,utsunomiya.tochigi,uwajima.ehime,wada.nagano,wajiki.tokushima,wajima.ishikawa,wakasa.fukui,wakasa.tottori,wakayama,wakayama.wakayama,wake.okayama,wakkanai.hokkaido,wakuya.miyagi,wanouchi.gifu,warabi.saitama,wassamu.hokkaido,watarai.mie,watari.miyagi,wazuka.kyoto,xn--0trq7p7nn,xn--1ctwo,xn--1lqs03n,xn--1lqs71d,xn--2m4a15e,xn--32vp30h,xn--4it168d,xn--4it797k,xn--4pvxs,xn--5js045d,xn--5rtp49c,xn--5rtq34k,xn--6btw5a,xn--6orx2r,xn--7t0a264c,xn--8ltr62k,xn--8pvr4u,xn--c3s14m,xn--d5qv7z876c,xn--djrs72d6uy,xn--djty4k,xn--efvn9s,xn--ehqz56n,xn--elqq16h,xn--f6qx53a,xn--k7yn95e,xn--kbrq7o,xn--klt787d,xn--kltp7d,xn--kltx9a,xn--klty5x,xn--mkru45i,xn--nit225k,xn--ntso0iqx3a,xn--ntsq17g,xn--pssu33l,xn--qqqt11m,xn--rht27z,xn--rht3d,xn--rht61e,xn--rny31h,xn--tor131o,xn--uist22h,xn--uisz3g,xn--uuwu58a,xn--vgu402c,xn--zbx025d,yabu.hyogo,yabuki.fukushima,yachimata.chiba,yachiyo.chiba,yachiyo.ibaraki,yaese.okinawa,yahaba.iwate,yahiko.niigata,yaita.tochigi,yaizu.shizuoka,yakage.okayama,yakumo.hokkaido,yakumo.shimane,yamada.fukuoka,yamada.iwate,yamada.toyama,yamaga.kumamoto,yamagata,yamagata.gifu,yamagata.ibaraki,yamagata.nagano,yamagata.yamagata,yamaguchi,yamakita.kanagawa,yamamoto.miyagi,yamanakako.yamanashi,yamanashi,yamanashi.yamanashi,yamanobe.yamagata,yamanouchi.nagano,yamashina.kyoto,yamato.fukushima,yamato.kanagawa,yamato.kumamoto,yamatokoriyama.nara,yamatotakada.nara,yamatsuri.fukushima,yamazoe.nara,yame.fukuoka,yanagawa.fukuoka,yanaizu.fukushima,yao.osaka,yaotsu.gifu,yasaka.nagano,yashio.saitama,yashiro.hyogo,yasu.shiga,yasuda.kochi,yasugi.shimane,yasuoka.nagano,yatomi.aichi,yatsuka.shimane,yatsushiro.kumamoto,yawara.ibaraki,yawata.kyoto,yawatahama.ehime,yazu.tottori,yoichi.hokkaido,yoita.niigata,yoka.hyogo,yokaichiba.chiba,yokawa.hyogo,yokkaichi.mie,yokoshibahikari.chiba,yokosuka.kanagawa,yokote.akita,yokoze.saitama,yomitan.okinawa,yonabaru.okinawa,yonago.tottori,yonaguni.okinawa,yonezawa.yamagata,yono.saitama,yorii.saitama,yoro.gifu,yoshida.saitama,yoshida.shizuoka,yoshikawa.saitama,yoshimi.saitama,yoshino.nara,yoshinogari.saga,yoshioka.gunma,yotsukaido.chiba,yuasa.wakayama,yufu.oita,yugawa.fukushima,yugawara.kanagawa,yuki.ibaraki,yukuhashi.fukuoka,yura.wakayama,yurihonjo.akita,yusuhara.kochi,yusui.kagoshima,yuu.yamaguchi,yuza.yamagata,yuzawa.niigata,zama.kanagawa,zamami.okinawa,zao.miyagi,zentsuji.kagawa,zushi.kanagawa;ke:ac,co,go,info,me,mobi,ne,or,sc;kg:com,edu,gov,mil,net,org;kh:*;ki:biz,com,edu,gov,info,net,org;km:ass,asso,com,coop,edu,gouv,gov,medecin,mil,nom,notaires,org,pharmaciens,prd,presse,tm,veterinaire;kn:edu,gov,net,org;kp:com,edu,gov,org,rep,tra;kr:ac,busan,chungbuk,chungnam,co,daegu,daejeon,es,gangwon,go,gwangju,gyeongbuk,gyeonggi,gyeongnam,hs,incheon,jeju,jeonbuk,jeonnam,kg,mil,ms,ne,or,pe,re,sc,seoul,ulsan;kw:com,edu,emb,gov,ind,net,org;ky:com,edu,net,org;kz:com,edu,gov,mil,net,org;la:com,edu,gov,info,int,net,org,per;lb:com,edu,gov,net,org;lc:co,com,edu,gov,net,org;lk:ac,assn,com,edu,gov,grp,hotel,int,ltd,net,ngo,org,sch,soc,web;lr:com,edu,gov,net,org;ls:ac,biz,co,edu,gov,info,net,org,sc;lt:gov;lv:asn,com,conf,edu,gov,id,mil,net,org;ly:com,edu,gov,id,med,net,org,plc,sch;ma:ac,co,gov,net,org,press;mc:asso,tm;me:ac,co,edu,gov,its,net,org,priv;mg:co,com,edu,gov,mil,nom,org,prd,tm;mk:com,edu,gov,inf,name,net,org;ml:com,edu,gouv,gov,net,org,presse;mm:*;mn:edu,gov,org;mo:com,edu,gov,net,org;mr:gov;ms:com,edu,gov,net,org;mt:com,edu,net,org;mu:ac,co,com,gov,net,or,org;mv:aero,biz,com,coop,edu,gov,info,int,mil,museum,name,net,org,pro;mw:ac,biz,co,com,coop,edu,gov,int,museum,net,org;mx:com,edu,gob,net,org;my:biz,com,edu,gov,mil,name,net,org;mz:ac,adv,co,edu,gov,mil,net,org;na:ca,cc,co,com,dr,in,info,mobi,mx,name,or,org,pro,school,tv,us,ws;nc:asso,nom;nf:arts,com,firm,info,net,other,per,rec,store,web;ng:com,edu,gov,i,mil,mobi,name,net,org,sch;ni:ac,biz,co,com,edu,gob,in,info,int,mil,net,nom,org,web;no:aa,aarborte,aejrie,afjord,agdenes,ah,aknoluokta,akrehamn,al,alaheadju,alesund,algard,alstahaug,alta,alvdal,amli,amot,andasuolo,andebu,andoy,ardal,aremark,arendal,arna,aseral,asker,askim,askoy,askvoll,asnes,audnedaln,aukra,aure,aurland,aurskog-holand,austevoll,austrheim,averoy,badaddja,bahcavuotna,bahccavuotna,baidar,bajddar,balat,balestrand,ballangen,balsfjord,bamble,bardu,barum,batsfjord,bearalvahki,beardu,beiarn,berg,bergen,berlevag,bievat,bindal,birkenes,bjarkoy,bjerkreim,bjugn,bo.nordland,bo.telemark,bodo,bokn,bomlo,bremanger,bronnoy,bronnoysund,brumunddal,bryne,bu,budejju,bygland,bykle,cahcesuolo,davvenjarga,davvesiida,deatnu,dep,dielddanuorri,divtasvuodna,divttasvuotna,donna,dovre,drammen,drangedal,drobak,dyroy,egersund,eid,eidfjord,eidsberg,eidskog,eidsvoll,eigersund,elverum,enebakk,engerdal,etne,etnedal,evenassi,evenes,evje-og-hornnes,farsund,fauske,fedje,fet,fetsund,fhs,finnoy,fitjar,fjaler,fjell,fla,flakstad,flatanger,flekkefjord,flesberg,flora,floro,fm,folkebibl,folldal,forde,forsand,fosnes,frana,fredrikstad,frei,frogn,froland,frosta,froya,fuoisku,fuossko,fusa,fylkesbibl,fyresdal,gaivuotna,galsa,gamvik,gangaviika,gaular,gausdal,giehtavuoatna,gildeskal,giske,gjemnes,gjerdrum,gjerstad,gjesdal,gjovik,gloppen,gol,gran,grane,granvin,gratangen,grimstad,grong,grue,gs.aa,gs.ah,gs.bu,gs.fm,gs.hl,gs.hm,gs.jan-mayen,gs.mr,gs.nl,gs.nt,gs.of,gs.ol,gs.oslo,gs.rl,gs.sf,gs.st,gs.svalbard,gs.tm,gs.tr,gs.va,gs.vf,gulen,guovdageaidnu,ha,habmer,hadsel,hagebostad,halden,halsa,hamar,hamaroy,hammarfeasta,hammerfest,hapmir,haram,hareid,harstad,hasvik,hattfjelldal,haugesund,hemne,hemnes,hemsedal,herad,heroy.more-og-romsdal,heroy.nordland,hitra,hjartdal,hjelmeland,hl,hm,hobol,hof,hokksund,hol,hole,holmestrand,holtalen,honefoss,hornindal,horten,hoyanger,hoylandet,hurdal,hurum,hvaler,hyllestad,ibestad,idrett,inderoy,iveland,ivgu,jan-mayen,jessheim,jevnaker,jolster,jondal,jorpeland,kafjord,karasjohka,karasjok,karlsoy,karmoy,kautokeino,kirkenes,klabu,klepp,kommune,kongsberg,kongsvinger,kopervik,kraanghke,kragero,kristiansand,kristiansund,krodsherad,krokstadelva,kvafjord,kvalsund,kvam,kvanangen,kvinesdal,kvinnherad,kviteseid,kvitsoy,laakesvuemie,lahppi,langevag,lardal,larvik,lavagis,lavangen,leangaviika,lebesby,leikanger,leirfjord,leirvik,leka,leksvik,lenvik,lerdal,lesja,levanger,lier,lierne,lillehammer,lillesand,lindas,lindesnes,loabat,lodingen,lom,loppa,lorenskog,loten,lund,lunner,luroy,luster,lyngdal,lyngen,malatvuopmi,malselv,malvik,mandal,marker,marnardal,masfjorden,masoy,matta-varjjat,meland,meldal,melhus,meloy,meraker,midsund,midtre-gauldal,mil,mjondalen,mo-i-rana,moareke,modalen,modum,molde,mosjoen,moskenes,moss,mosvik,mr,muosat,museum,naamesjevuemie,namdalseid,namsos,namsskogan,nannestad,naroy,narviika,narvik,naustdal,navuotna,nedre-eiker,nes.akershus,nes.buskerud,nesna,nesodden,nesoddtangen,nesseby,nesset,nissedal,nittedal,nl,nord-aurdal,nord-fron,nord-odal,norddal,nordkapp,nordre-land,nordreisa,nore-og-uvdal,notodden,notteroy,nt,odda,of,oksnes,ol,omasvuotna,oppdal,oppegard,orkanger,orkdal,orland,orskog,orsta,os.hedmark,os.hordaland,osen,oslo,osoyro,osteroy,ostre-toten,overhalla,ovre-eiker,oyer,oygarden,oystre-slidre,porsanger,porsangu,porsgrunn,priv,rade,radoy,rahkkeravju,raholt,raisa,rakkestad,ralingen,rana,randaberg,rauma,rendalen,rennebu,rennesoy,rindal,ringebu,ringerike,ringsaker,risor,rissa,rl,roan,rodoy,rollag,romsa,romskog,roros,rost,royken,royrvik,ruovat,rygge,salangen,salat,saltdal,samnanger,sande.more-og-romsdal,sande.vestfold,sande.xn--mre-og-romsdal-qqb,sandefjord,sandnes,sandnessjoen,sandoy,sarpsborg,sauda,sauherad,sel,selbu,selje,seljord,sf,siellak,sigdal,siljan,sirdal,skanit,skanland,skaun,skedsmo,skedsmokorset,ski,skien,skierva,skiptvet,skjak,skjervoy,skodje,slattum,smola,snaase,snasa,snillfjord,snoasa,sogndal,sogne,sokndal,sola,solund,somna,sondre-land,songdalen,sor-aurdal,sor-fron,sor-odal,sor-varanger,sorfold,sorreisa,sortland,sorum,spjelkavik,spydeberg,st,stange,stat,stathelle,stavanger,stavern,steigen,steinkjer,stjordal,stjordalshalsen,stokke,stor-elvdal,stord,stordal,storfjord,strand,stranda,stryn,sula,suldal,sund,sunndal,surnadal,svalbard,sveio,svelvik,sykkylven,tana,tananger,time,tingvoll,tinn,tjeldsund,tjome,tm,tokke,tolga,tonsberg,torsken,tr,trana,tranby,tranoy,troandin,trogstad,tromsa,tromso,trondheim,trysil,tvedestrand,tydal,tynset,tysfjord,tysnes,tysvar,ullensaker,ullensvang,ulvik,unjarga,utsira,va,vaapste,vadso,vaga,vagan,vagsoy,vaksdal,valer.hedmark,valer.ostfold,valle,vang,vanylven,vardo,varggat,varoy,vefsn,vega,vegarshei,vennesla,verdal,verran,vestby,vestnes,vestre-slidre,vestre-toten,vestvagoy,vevelstad,vf,vgs,vik,vikna,vindafjord,voagat,volda,voss,vossevangen,xn--andy-ira,xn--asky-ira,xn--aurskog-hland-jnb,xn--avery-yua,xn--b-5ga.nordland,xn--b-5ga.telemark,xn--bdddj-mrabd,xn--bearalvhki-y4a,xn--berlevg-jxa,xn--bhcavuotna-s4a,xn--bhccavuotna-k7a,xn--bidr-5nac,xn--bievt-0qa,xn--bjarky-fya,xn--bjddar-pta,xn--blt-elab,xn--bmlo-gra,xn--bod-2na,xn--brnny-wuac,xn--brnnysund-m8ac,xn--brum-voa,xn--btsfjord-9za,xn--davvenjrga-y4a,xn--dnna-gra,xn--drbak-wua,xn--dyry-ira,xn--eveni-0qa01ga,xn--finny-yua,xn--fjord-lra,xn--fl-zia,xn--flor-jra,xn--frde-gra,xn--frna-woa,xn--frya-hra,xn--ggaviika-8ya47h,xn--gildeskl-g0a,xn--givuotna-8ya,xn--gjvik-wua,xn--gls-elac,xn--h-2fa,xn--hbmer-xqa,xn--hcesuolo-7ya35b,xn--hery-ira.nordland,xn--hery-ira.xn--mre-og-romsdal-qqb,xn--hgebostad-g3a,xn--hmmrfeasta-s4ac,xn--hnefoss-q1a,xn--hobl-ira,xn--holtlen-hxa,xn--hpmir-xqa,xn--hyanger-q1a,xn--hylandet-54a,xn--indery-fya,xn--jlster-bya,xn--jrpeland-54a,xn--karmy-yua,xn--kfjord-iua,xn--klbu-woa,xn--koluokta-7ya57h,xn--krager-gya,xn--kranghke-b0a,xn--krdsherad-m8a,xn--krehamn-dxa,xn--krjohka-hwab49j,xn--ksnes-uua,xn--kvfjord-nxa,xn--kvitsy-fya,xn--kvnangen-k0a,xn--l-1fa,xn--laheadju-7ya,xn--langevg-jxa,xn--ldingen-q1a,xn--leagaviika-52b,xn--lesund-hua,xn--lgrd-poac,xn--lhppi-xqa,xn--linds-pra,xn--loabt-0qa,xn--lrdal-sra,xn--lrenskog-54a,xn--lt-liac,xn--lten-gra,xn--lury-ira,xn--mely-ira,xn--merker-kua,xn--mjndalen-64a,xn--mlatvuopmi-s4a,xn--mli-tla,xn--mlselv-iua,xn--moreke-jua,xn--mosjen-eya,xn--mot-tla,xn--msy-ula0h,xn--mtta-vrjjat-k7af,xn--muost-0qa,xn--nmesjevuemie-tcba,xn--nry-yla5g,xn--nttery-byae,xn--nvuotna-hwa,xn--oppegrd-ixa,xn--ostery-fya,xn--osyro-wua,xn--porsgu-sta26f,xn--rady-ira,xn--rdal-poa,xn--rde-ula,xn--rdy-0nab,xn--rennesy-v1a,xn--rhkkervju-01af,xn--rholt-mra,xn--risa-5na,xn--risr-ira,xn--rland-uua,xn--rlingen-mxa,xn--rmskog-bya,xn--rros-gra,xn--rskog-uua,xn--rst-0na,xn--rsta-fra,xn--ryken-vua,xn--ryrvik-bya,xn--s-1fa,xn--sandnessjen-ogb,xn--sandy-yua,xn--seral-lra,xn--sgne-gra,xn--skierv-uta,xn--skjervy-v1a,xn--skjk-soa,xn--sknit-yqa,xn--sknland-fxa,xn--slat-5na,xn--slt-elab,xn--smla-hra,xn--smna-gra,xn--snase-nra,xn--sndre-land-0cb,xn--snes-poa,xn--snsa-roa,xn--sr-aurdal-l8a,xn--sr-fron-q1a,xn--sr-odal-q1a,xn--sr-varanger-ggb,xn--srfold-bya,xn--srreisa-q1a,xn--srum-gra,xn--stjrdal-s1a,xn--stjrdalshalsen-sqb,xn--stre-toten-zcb,xn--tjme-hra,xn--tnsberg-q1a,xn--trany-yua,xn--trgstad-r1a,xn--trna-woa,xn--troms-zua,xn--tysvr-vra,xn--unjrga-rta,xn--vads-jra,xn--vard-jra,xn--vegrshei-c0a,xn--vestvgy-ixa6o,xn--vg-yiab,xn--vgan-qoa,xn--vgsy-qoa0j,xn--vler-qoa.hedmark,xn--vler-qoa.xn--stfold-9xa,xn--vre-eiker-k8a,xn--vrggt-xqad,xn--vry-yla5g,xn--yer-zna,xn--ygarden-p1a,xn--ystre-slidre-ujb;np:*;nr:biz,com,edu,gov,info,net,org;nz:ac,co,cri,geek,gen,govt,health,iwi,kiwi,maori,mil,net,org,parliament,school,xn--mori-qsa;om:co,com,edu,gov,med,museum,net,org,pro;pa:abo,ac,com,edu,gob,ing,med,net,nom,org,sld;pe:com,edu,gob,mil,net,nom,org;pf:com,edu,org;pg:*;ph:com,edu,gov,i,mil,net,ngo,org;pk:biz,com,edu,fam,gob,gok,gon,gop,gos,gov,info,net,org,web;pl:agro,aid,ap.gov,atm,augustow,auto,babia-gora,bedzin,beskidy,bialowieza,bialystok,bielawa,bieszczady,biz,boleslawiec,bydgoszcz,bytom,cieszyn,com,czeladz,czest,dlugoleka,edu,elblag,elk,glogow,gmina,gniezno,gorlice,gov,grajewo,griw.gov,gsm,ic.gov,ilawa,info,is.gov,jaworzno,jelenia-gora,jgora,kalisz,karpacz,kartuzy,kaszuby,katowice,kazimierz-dolny,kepno,ketrzyn,klodzko,kmpsp.gov,kobierzyce,kolobrzeg,konin,konskowola,konsulat.gov,kppsp.gov,kutno,kwp.gov,kwpsp.gov,lapy,lebork,legnica,lezajsk,limanowa,lomza,lowicz,lubin,lukow,mail,malbork,malopolska,mazowsze,mazury,media,miasta,mielec,mielno,mil,mragowo,mup.gov,mw.gov,naklo,net,nieruchomosci,nom,nowaruda,nysa,oia.gov,oirm.gov,oke.gov,olawa,olecko,olkusz,olsztyn,oow.gov,opoczno,opole,org,oschr.gov,ostroda,ostroleka,ostrowiec,ostrowwlkp,oum.gov,pa.gov,pc,pila,pinb.gov,pisz,piw.gov,po.gov,podhale,podlasie,polkowice,pomorskie,pomorze,powiat,pr.gov,priv,prochowice,pruszkow,przeworsk,psp.gov,psse.gov,pulawy,pup.gov,radom,rawa-maz,realestate,rel,rybnik,rzeszow,rzgw.gov,sa.gov,sanok,sdn.gov,sejny,sex,shop,sklep,sko.gov,skoczow,slask,slupsk,so.gov,sos,sosnowiec,sr.gov,stalowa-wola,starachowice,stargard,starostwo.gov,suwalki,swidnica,swiebodzin,swinoujscie,szczecin,szczytno,szkola,targi,tarnobrzeg,tgory,tm,tourism,travel,turek,turystyka,tychy,ug.gov,ugim.gov,um.gov,umig.gov,upow.gov,uppo.gov,us.gov,ustka,uw.gov,uzs.gov,walbrzych,warmia,warszawa,waw,wegrow,wielun,wif.gov,wiih.gov,winb.gov,wios.gov,witd.gov,wiw.gov,wkz.gov,wlocl,wloclawek,wodzislaw,wolomin,wroclaw,wsa.gov,wskr.gov,wsse.gov,wuoz.gov,wzmiuw.gov,zachpomor,zagan,zarow,zgora,zgorzelec,zp.gov,zpisdn.gov;pn:co,edu,gov,net,org;pr:ac,biz,com,edu,est,gov,info,isla,name,net,org,pro,prof;pro:aaa,aca,acct,avocat,bar,cpa,eng,jur,law,med,recht;ps:com,edu,gov,net,org,plo,sec;pt:com,edu,gov,int,net,nome,org,publ;pw:belau,co,ed,go,ne,or;py:com,coop,edu,gov,mil,net,org;qa:com,edu,gov,mil,name,net,org,sch;re:asso,com,nom;ro:arts,com,firm,info,nom,nt,org,rec,store,tm,www;rs:ac,co,edu,gov,in,org;rw:ac,co,coop,gov,mil,net,org;sa:com,edu,gov,med,net,org,pub,sch;sb:com,edu,gov,net,org;sc:com,edu,gov,net,org;sd:com,edu,gov,info,med,net,org,tv;se:a,ac,b,bd,brand,c,d,e,f,fh,fhsk,fhv,g,h,i,k,komforb,kommunalforbund,komvux,l,lanbib,m,n,naturbruksgymn,o,org,p,parti,pp,press,r,s,t,tm,u,w,x,y,z;sg:com,edu,gov,net,org,per;sh:com,gov,mil,net,org;sl:com,edu,gov,net,org;sn:art,com,edu,gouv,org,perso,univ;so:com,edu,gov,me,net,org;ss:biz,com,edu,gov,me,net,org,sch;st:co,com,consulado,edu,embaixada,mil,net,org,principe,saotome,store;sv:com,edu,gob,org,red;sx:gov;sy:com,edu,gov,mil,net,org;sz:ac,co,org;th:ac,co,go,in,mi,net,or;tj:ac,biz,co,com,edu,go,gov,int,mil,name,net,nic,org,test,web;tl:gov;tm:co,com,edu,gov,mil,net,nom,org;tn:com,ens,fin,gov,ind,info,intl,mincom,nat,net,org,perso,tourism;to:com,edu,gov,mil,net,org;tr:av,bbs,bel,biz,com,dr,edu,gen,gov,gov.nc,info,k12,kep,mil,name,nc,net,org,pol,tel,tsk,tv,web;tt:aero,biz,co,com,coop,edu,gov,info,int,jobs,mobi,museum,name,net,org,pro,travel;tw:club,com,ebiz,edu,game,gov,idv,mil,net,org,xn--czrw28b,xn--uc0atv,xn--zf0ao64a;tz:ac,co,go,hotel,info,me,mil,mobi,ne,or,sc,tv;ua:cherkassy,cherkasy,chernigov,chernihiv,chernivtsi,chernovtsy,ck,cn,com,cr,crimea,cv,dn,dnepropetrovsk,dnipropetrovsk,donetsk,dp,edu,gov,if,in,ivano-frankivsk,kh,kharkiv,kharkov,kherson,khmelnitskiy,khmelnytskyi,kiev,kirovograd,km,kr,kropyvnytskyi,krym,ks,kv,kyiv,lg,lt,lugansk,luhansk,lutsk,lv,lviv,mk,mykolaiv,net,nikolaev,od,odesa,odessa,org,pl,poltava,rivne,rovno,rv,sb,sebastopol,sevastopol,sm,sumy,te,ternopil,uz,uzhgorod,uzhhorod,vinnica,vinnytsia,vn,volyn,yalta,zakarpattia,zaporizhzhe,zaporizhzhia,zhitomir,zhytomyr,zp,zt;ug:ac,co,com,go,ne,or,org,sc;uk:*.sch,ac,co,gov,ltd,me,net,nhs,org,plc,police;us:ak,al,ann-arbor.mi,ar,as,az,ca,cc.ak,cc.al,cc.ar,cc.as,cc.az,cc.ca,cc.co,cc.ct,cc.dc,cc.de,cc.fl,cc.ga,cc.gu,cc.hi,cc.ia,cc.id,cc.il,cc.in,cc.ks,cc.ky,cc.la,cc.ma,cc.md,cc.me,cc.mi,cc.mn,cc.mo,cc.ms,cc.mt,cc.nc,cc.nd,cc.ne,cc.nh,cc.nj,cc.nm,cc.nv,cc.ny,cc.oh,cc.ok,cc.or,cc.pa,cc.pr,cc.ri,cc.sc,cc.sd,cc.tn,cc.tx,cc.ut,cc.va,cc.vi,cc.vt,cc.wa,cc.wi,cc.wv,cc.wy,chtr.k12.ma,co,cog.mi,ct,dc,de,dni,dst.mi,eaton.mi,fed,fl,ga,gen.mi,gu,hi,ia,id,il,in,isa,k12.ak,k12.al,k12.ar,k12.as,k12.az,k12.ca,k12.co,k12.ct,k12.dc,k12.fl,k12.ga,k12.gu,k12.ia,k12.id,k12.il,k12.in,k12.ks,k12.ky,k12.la,k12.ma,k12.md,k12.me,k12.mi,k12.mn,k12.mo,k12.ms,k12.mt,k12.nc,k12.ne,k12.nh,k12.nj,k12.nm,k12.nv,k12.ny,k12.oh,k12.ok,k12.or,k12.pa,k12.pr,k12.sc,k12.tn,k12.tx,k12.ut,k12.va,k12.vi,k12.vt,k12.wa,k12.wi,k12.wy,kids,ks,ky,la,lib.ak,lib.al,lib.ar,lib.as,lib.az,lib.ca,lib.co,lib.ct,lib.dc,lib.fl,lib.ga,lib.gu,lib.hi,lib.ia,lib.id,lib.il,lib.in,lib.ks,lib.ky,lib.la,lib.ma,lib.md,lib.me,lib.mi,lib.mn,lib.mo,lib.ms,lib.mt,lib.nc,lib.nd,lib.ne,lib.nh,lib.nj,lib.nm,lib.nv,lib.ny,lib.oh,lib.ok,lib.or,lib.pa,lib.pr,lib.ri,lib.sc,lib.sd,lib.tn,lib.tx,lib.ut,lib.va,lib.vi,lib.vt,lib.wa,lib.wi,lib.wy,ma,md,me,mi,mn,mo,ms,mt,mus.mi,nc,nd,ne,nh,nj,nm,nsn,nv,ny,oh,ok,or,pa,paroch.k12.ma,pr,pvt.k12.ma,ri,sc,sd,tec.mi,tn,tx,ut,va,vi,vt,wa,washtenaw.mi,wi,wv,wy;uy:com,edu,gub,mil,net,org;uz:co,com,net,org;vc:com,edu,gov,mil,net,org;ve:arts,bib,co,com,e12,edu,firm,gob,gov,info,int,mil,net,nom,org,rar,rec,store,tec,web;vi:co,com,k12,net,org;vn:ac,ai,angiang,bacgiang,backan,baclieu,bacninh,baria-vungtau,bentre,binhdinh,binhduong,binhphuoc,binhthuan,biz,camau,cantho,caobang,com,daklak,daknong,danang,dienbien,dongnai,dongthap,edu,gialai,gov,hagiang,haiduong,haiphong,hanam,hanoi,hatinh,haugiang,health,hoabinh,hungyen,id,info,int,io,khanhhoa,kiengiang,kontum,laichau,lamdong,langson,laocai,longan,namdinh,name,net,nghean,ninhbinh,ninhthuan,org,phutho,phuyen,pro,quangbinh,quangnam,quangngai,quangninh,quangtri,soctrang,sonla,tayninh,thaibinh,thainguyen,thanhhoa,thanhphohochiminh,thuathienhue,tiengiang,travinh,tuyenquang,vinhlong,vinhphuc,yenbai;vu:com,edu,net,org;ws:com,edu,gov,net,org;xn--4dbrk0ce:xn--4dbgdty6c,xn--5dbhl8d,xn--8dbq2a,xn--hebda8b;xn--90a3ac:xn--80au,xn--90azh,xn--c1avg,xn--d1at,xn--o1ac,xn--o1ach;xn--j6w193g:xn--55qx5d,xn--gmqw5a,xn--mxtq1m,xn--od0alg,xn--uc0atv,xn--wcvs22d;xn--o3cw4h:xn--12c1fe0br,xn--12cfi8ixb8l,xn--12co0c3b4eva,xn--h3cuzk1di,xn--m3ch0j3a,xn--o3cyx2a;ye:com,edu,gov,mil,net,org;za:ac,agric,alt,co,edu,gov,grondar,law,mil,net,ngo,nic,nis,nom,org,school,tm,web;zm:ac,biz,co,com,edu,gov,info,mil,net,org,sch;zw:ac,co,gov,mil,org';
/* v204-12: esta lista es una PSL privada CURADA Y PARCIAL a propósito (documentado explícitamente aquí,
   no solo implícito en el nombre de la variable) — no es la lista privada completa de la Public Suffix
   List oficial, que tiene varios miles de entradas. Un dominio de alojamiento multiusuario/PaaS real que
   NO esté en esta lista se evaluará con la regla PSL por defecto ("*": la última etiqueta es el sufijo),
   que es la correcta para cualquier TLD simple de una sola etiqueta y SOLO podría quedarse corta
   precisamente en ese caso concreto (un proveedor de alojamiento compartido bajo un dominio de 2
   etiquetas que no está en esta lista) — un caso no detectable de forma fiable solo a partir del texto
   del propio dominio, sin consultar una lista completa en vivo (que iría contra el procesamiento
   local-first de Vigía). No se ha sustituido esta lista por una librería PSL completa sin necesidad
   demostrada de ello (tal como pide el documento de parche v204), y no se inventa un "registrable" dudoso:
   se sigue la regla por defecto estándar de la PSL, documentada aquí como lo que es — una cobertura
   parcial, no una lista exhaustiva. */
const PSL_PRIVATE_CURATED = 'github.io gitlab.io pages.dev workers.dev netlify.app vercel.app vercel.dev now.sh herokuapp.com web.app firebaseapp.com appspot.com blogspot.com azurewebsites.net azurestaticapps.net cloudfront.net r2.dev glitch.me repl.co replit.app replit.dev onrender.com fly.dev wixsite.com myshopify.com webflow.io carrd.co ngrok.io ngrok-free.app ngrok.app trycloudflare.com duckdns.org ddns.net no-ip.org hopto.org zapto.org pythonanywhere.com ondigitalocean.app supabase.co framer.website framer.app typedream.app deno.dev translate.goog githubusercontent.com elasticbeanstalk.com'.split(' ');
const PSL_RULES = (function(){
  const exact = new Set(), wildcard = new Set(), exception = new Set();
  PSL_ICANN_COMPACT.split(';').forEach(group=>{
    const i = group.indexOf(':');
    const tld = group.slice(0,i);
    group.slice(i+1).split(',').forEach(pre=>{
      if(pre.charAt(0)==='!') exception.add(pre.slice(1)+'.'+tld);
      else if(pre==='*') wildcard.add(tld);
      else if(pre.slice(0,2)==='*.') wildcard.add(pre.slice(2)+'.'+tld);
      else exact.add(pre+'.'+tld);
    });
  });
  return { exact, wildcard, exception, priv:new Set(PSL_PRIVATE_CURATED) };
})();
// Las reglas de la PSL están en punycode: una etiqueta Unicode del host se convierte a ASCII solo para
// buscar el sufijo (el resultado sigue devolviendo las etiquetas originales).
function pslAsciiLabel(label){
  if(/^[\x00-\x7f]*$/.test(label)) return label;
  try{ return new URL('http://'+label+'.invalid').hostname.split('.')[0] || label; }catch(e){ return label; }
}
function publicSuffixLength(labels){
  const ascii = labels.map(pslAsciiLabel);
  const n = ascii.length;
  for(let i=0;i<n;i++){
    const cand = ascii.slice(i).join('.');
    if(PSL_RULES.exception.has(cand)) return { len:n-i-1, kind:'icann' };
    if(PSL_RULES.priv.has(cand)) return { len:n-i, kind:'private' };
    if(PSL_RULES.exact.has(cand)) return { len:n-i, kind:'icann' };
    if(i+1<n && PSL_RULES.wildcard.has(ascii.slice(i+1).join('.'))) return { len:n-i, kind:'icann' };
  }
  return { len:1, kind:'default' }; // regla por defecto de la PSL: "*"
}
/* Separa un hostname en subdominios + dominio registrable (SLD + sufijo público). Devuelve además
   publicSuffix, suffixKind ('icann' | 'private' | 'default' | 'none' | 'ip') e isPublicSuffix (el host
   ES un sufijo público, p. ej. "co.uk": no existe dominio registrable, se devuelve el propio host).
   Para una IP literal no hay dominio registrable: se devuelve el propio literal, sin subdominios. */
function getRegistrableDomainParts(host){
  const h = String(host);
  if(/^\[?[0-9a-f:.]+\]?$/i.test(h) && (h.includes(':') || /^\d{1,3}(\.\d{1,3}){3}$/.test(h))){
    return { sld: host, subdomainLabels: [], registrable: host, suffixLabelCount: 0, publicSuffix: '', suffixKind: 'ip', isPublicSuffix: false };
  }
  const labels = h.toLowerCase().split('.').filter(Boolean);
  if(labels.length <= 1) return { sld: host, subdomainLabels: [], registrable: host, suffixLabelCount: 0, publicSuffix: '', suffixKind: 'none', isPublicSuffix: false };
  const ps = publicSuffixLength(labels);
  if(ps.len >= labels.length){
    const whole = labels.join('.');
    return { sld: whole, subdomainLabels: [], registrable: whole, suffixLabelCount: labels.length, publicSuffix: whole, suffixKind: ps.kind, isPublicSuffix: true };
  }
  const sldIndex = labels.length - 1 - ps.len;
  return {
    sld: labels[sldIndex],
    subdomainLabels: labels.slice(0, sldIndex),
    registrable: labels.slice(sldIndex).join('.'),
    suffixLabelCount: ps.len,
    publicSuffix: labels.slice(sldIndex+1).join('.'),
    suffixKind: ps.kind,
    isPublicSuffix: false,
  };
}
// Host SIN su sufijo público (subdominios + SLD). Para sufijos de una sola etiqueta (el caso
// mayoritario) es exactamente lo que ya hacía "quitar la última etiqueta", así que no cambia nada
// para ellos; con sufijos de varias etiquetas (co.uk, com.br, github.io...) quita el sufijo entero.
function hostWithoutPublicSuffix(host, dp){
  const p = dp || getRegistrableDomainParts(host);
  // v204-11: cuando el host ES ÍNTEGRAMENTE un sufijo público (p.ej. "co.uk" a solas, sin nada delante —
  // isPublicSuffix:true), NO existe ningún SLD que extraer. Antes se caía al "quitar solo la última
  // etiqueta" (("co.uk" → "co")), dejando "co" como si fuera una etiqueta registrable real que luego se
  // comparaba contra nombres de marca — "co" no es nada que nadie haya registrado, es parte del propio
  // sufijo. Ahora se devuelve '' explícitamente: ninguna etiqueta queda disponible para comparar.
  if(p.isPublicSuffix) return '';
  if(p.suffixLabelCount > 1) return [...p.subdomainLabels, p.sld].join('.');
  return String(host).split('.').slice(0,-1).join('.') || String(host);
}
function isKnownShortenerHost(host){
  const k = shortenerKind(host);
  return k==='generic' || k==='platform';
}

/* Fase 3 del punto 15 (correlación por dominio/marca, v121) — documento de diseño del experto.
   Generaliza en una función pura la lógica de marca que antes vivía SOLO dentro de
   analyzeSingleUrl (typosquat por Levenshtein + mención literal en dominio ajeno), para que
   cualquier módulo (Correo, Apps, SMS) pueda clasificar un host contra las mismas 35 marcas de
   referencia sin duplicar la lógica. analyzeSingleUrl se refactorizó para LLAMAR a esta función
   en vez de mantener su propia copia — mismo comportamiento externo, verificado contra la
   batería de 118 pruebas ya existente del módulo de URLs.

   Estados (de mayor a menor especificidad, tal como pide el documento):
   - OFFICIAL_DOMAIN    : es el dominio oficial de la marca, o uno de sus dominios secundarios ya
                          catalogados (BRAND_OFFICIAL_EXTRA_DOMAINS).
   - OFFICIAL_SUBDOMAIN : subdominio de cualquiera de los anteriores.
   - CONFUSABLE_SKELETON_MATCH / LOOKALIKE_DOMAIN: se evalúan SOLO contra el dominio registrable
     (la etiqueta SLD real, vía getRegistrableDomainParts) — nunca contra un subdominio. El
     typosquatting y los homógrafos visuales atacan lo que aparece en la barra de direcciones /
     lo que alguien teclearía o recordaría, que es el dominio registrable, no una etiqueta
     cualquiera delante de él (ver corrección de falso positivo más arriba: "apps" de
     apps.samsung.cn es un subdominio, no el dominio registrable, y no debe compararse por
     semejanza tipográfica contra "apple").
   - THIRD_PARTY_DOMAIN : contiene el nombre literal de una marca en cualquier etiqueta del host
     (dominio registrable o subdominio) — se mantiene sin restringir al SLD porque una marca
     EXACTA como subdominio de un dominio ajeno (p. ej. "paypal.sitio-cualquiera.tk") es en sí
     misma un patrón real de suplantación por subdominio, y aquí no hay coincidencia difusa que
     pueda producir un falso positivo por palabras parecidas.
   - null               : ninguna marca de referencia coincide por ningún criterio.
   IMPORTANTE: esto clasifica el DOMINIO. No decide por sí solo si hay "suplantación" — eso
   depende también del contexto en el que aparece (ver CORRELATION_CONFIDENCE más abajo). */
/* Auditoría del experto (URL, punto C): "esqueleto visual" de confusables Unicode, inspirado en el
   concepto de UTS #39 de Unicode (sin pretender ser una implementación completa de su tabla oficial
   de miles de entradas — es una tabla curada de los homógrafos más citados en typosquatting real).
   Mapea cada carácter visualmente confusable a su equivalente ASCII/latino canónico, para poder
   comparar si el ESQUELETO de un dominio coincide EXACTAMENTE con una marca conocida. Esto es más
   fuerte y específico que "mezcla de alfabetos sí/no" (hasMixedScripts, que solo mira cirílico/
   griego/latino) o que una distancia de edición de 1-2 (que compara carácter a carácter, así que
   un confusable de otro alfabeto que hasMixedScripts no reconoce igual cuenta como "1 sustitución"
   y puede colarse o no según el umbral) — aquí lo que importa es si, una vez plegado a su forma
   visual más simple, el resultado es EXACTAMENTE una marca conocida letra por letra. */
const CONFUSABLE_CHAR_MAP = {
  // Cirílico -> latino: solo los homógrafos casi perfectos (glifo prácticamente idéntico), no toda
  // letra cirílica que "recuerda" a una latina.
  '\u0430':'a', '\u0435':'e', '\u043e':'o', '\u0440':'p', '\u0441':'c', '\u0443':'y',
  '\u0445':'x', '\u0456':'i', '\u0455':'s', '\u0458':'j', '\u04bb':'h', '\u0501':'d',
  '\u051b':'q', '\u0461':'w',
  // Griego -> latino: idem, solo los que se confunden a simple vista en minúscula.
  '\u03b1':'a', '\u03b2':'b', '\u03b5':'e', '\u03b9':'i', '\u03ba':'k', '\u03bd':'v',
  '\u03bf':'o', '\u03c1':'p', '\u03c4':'t', '\u03c5':'u', '\u03c7':'x',
  // Números romanos en minúscula (bloque Number Forms, U+2170-U+217F): se usan como sustituto
  // visual de i/v/x/l/c/d/m sueltas dentro de una palabra.
  '\u2170':'i', '\u2171':'i', '\u2172':'i', '\u2173':'v', '\u2174':'v', '\u2175':'v',
  '\u2176':'v', '\u2177':'v', '\u2178':'i', '\u2179':'x', '\u217a':'x', '\u217b':'x',
  '\u217c':'l', '\u217d':'c', '\u217e':'d', '\u217f':'m',
  // Extensiones IPA que imitan letras latinas comunes.
  '\u0269':'l', '\u026a':'i', '\u0261':'g', '\u029f':'l', '\u0272':'n',
  // Sustitutos "leet" habituales en typosquatting real (no son confusables Unicode propiamente,
  // pero persiguen el mismo objetivo visual y aparecen constantemente en dominios reales).
  '0':'o', '1':'l', '3':'e', '4':'a', '5':'s', '7':'t', '8':'b', '$':'s',
};
// Ancho completo (Fullwidth, U+FF01-U+FF5E) y una parte del bloque Matemático Alfanumérico
// (U+1D400 en adelante): se pliegan con fórmula en vez de tabla porque tienen desplazamiento
// regular. El ancho completo en un HOST de URL ya lo neutraliza el parser nativo (ver nota de la
// Fase 2 de URLs, v116) antes de que Vigía lo vea — esta función se deja igualmente porque el
// esqueleto es reutilizable fuera de un host (p. ej. un SSID de WiFi o el texto visible de un
// enlace), donde ese parser nunca interviene.
function foldConfusableByFormula(ch){
  const cp = ch.codePointAt(0);
  if(cp >= 0xFF01 && cp <= 0xFF5E) return String.fromCodePoint(cp - 0xFEE0);
  if(cp >= 0x1D400 && cp <= 0x1D419) return String.fromCharCode(65 + (cp-0x1D400)); // 𝐀-𝐙 negrita
  if(cp >= 0x1D41A && cp <= 0x1D433) return String.fromCharCode(97 + (cp-0x1D41A)); // 𝐚-𝐳 negrita
  if(cp >= 0x1D434 && cp <= 0x1D44D) return String.fromCharCode(65 + (cp-0x1D434)); // 𝐴-𝑍 cursiva
  if(cp >= 0x1D44E && cp <= 0x1D467) return String.fromCharCode(97 + (cp-0x1D44E)); // 𝑎-𝑧 cursiva
  if(cp >= 0x1D5A0 && cp <= 0x1D5B9) return String.fromCharCode(65 + (cp-0x1D5A0)); // 𝖠-𝖹 sans-serif
  if(cp >= 0x1D5BA && cp <= 0x1D5D3) return String.fromCharCode(97 + (cp-0x1D5BA)); // 𝖺-𝗓 sans-serif
  return ch;
}
function confusableSkeleton(str){
  let out = '';
  for(const ch of String(str)){
    out += CONFUSABLE_CHAR_MAP[ch] || foldConfusableByFormula(ch);
  }
  // Secuencias de 2 caracteres que imitan visualmente a uno solo. Curada y deliberadamente corta:
  // solo interesa cuando el resultado coincide EXACTO con una marca conocida, así que una lista más
  // agresiva no aportaría falsos positivos relevantes pero tampoco detección real adicional.
  return out.replace(/rn/g,'m').replace(/vv/g,'w').replace(/cl/g,'d');
}

function classifyDomainBrandRelationship(host){
  const infra = sharedInfraSuffix(host);
  if(infra){ // solo se juzga la parte que elige el cliente
    const labels = host.slice(0, -infra.length).split(/[-.]/).filter(Boolean);
    const brand = BRANDS.find(b=>b.length>=4 && labels.includes(b));
    return brand ? { state:'THIRD_PARTY_DOMAIN', brand, host, location:'subdomain', bounded:true, registrable:infra } : null;
  }
  const dp = getRegistrableDomainParts(host);
  const hostNoTld = hostWithoutPublicSuffix(host, dp); // v196: quita el sufijo público ENTERO (no solo la última etiqueta)
  const hostFlat = hostNoTld.replace(/[-.\s]/g,'');
  // El separador incluye espacios (\s) además de guiones/puntos: los dominios y package IDs nunca
  // llevan espacios (así que esto no cambia nada para ellos), pero permite reutilizar esta misma
  // función para texto libre como un nombre de app ("Amaz0n Compras") sin que el clasificador
  // trate el nombre completo como un único token demasiado largo para compararlo con la marca.
  const hostTokens = [...new Set([hostFlat, ...hostNoTld.split(/[-.\s]/).filter(Boolean)])];

  // Dominio registrable real (ver getRegistrableDomainParts más arriba) — las comprobaciones
  // difusas (confusables, typosquat) se anclan a esta etiqueta, nunca a un subdominio suelto.
  // Para texto libre sin puntos (un nombre de app, un SSID) esto degrada de forma segura: sld
  // termina siendo el propio texto completo, igual que antes de esta corrección.
  const sldToken = dp.sld.replace(/[-\s]/g,'');

  for(const brand of BRANDS){
    if(isKnownOfficialDomain(host, brand)){
      const isRoot = officialDomainsFor(brand).includes(host);
      return { state: isRoot ? 'OFFICIAL_DOMAIN' : 'OFFICIAL_SUBDOMAIN', brand, host };
    }
  }
  // Esqueleto de confusables (punto C): se comprueba ANTES del literal/lookalike porque es la señal
  // más fuerte y específica — un token cuyo esqueleto coincide EXACTO con una marca es, a ojos de
  // una persona, indistinguible del nombre real, sea cual sea su distancia de edición cruda.
  // Restringido al dominio registrable (sldToken), no a cualquier etiqueta del host: un homógrafo
  // visual ataca lo que se muestra como "el dominio", no un subdominio delante de él.
  for(const brand of BRANDS){
    if(brand.length < 4) continue;
    if(sldToken !== brand){ // ya lo habría cogido arriba como oficial; esto es solo para confusables reales
      // La ventana de longitud es solo una optimización (nunca decide el resultado: solo la
      // igualdad EXACTA del esqueleto importa) — se deja holgada porque los plegados de 2 caracteres
      // (rn->m, vv->w, cl->d) acortan el token 1 carácter cada uno respecto al esqueleto resultante.
      if(sldToken.length >= brand.length-1 && sldToken.length <= brand.length+3 && confusableSkeleton(sldToken) === brand){
        return { state:'CONFUSABLE_SKELETON_MATCH', brand, host, token:dp.sld, skeleton:brand, registrable:dp.registrable };
      }
    }
  }
  // Marca literal en cualquier etiqueta del host (dominio registrable o subdominio). Se distingue
  // DÓNDE aparece (documento del experto "Falsos positivos de marcas", v190): si aparece en el
  // dominio registrable (sldToken) es una señal fuerte por sí sola — es lo que el usuario ve como
  // "el dominio" (p. ej. "paypal-verify.tk"). Si aparece SOLO en un subdominio ajeno al dominio
  // registrable (p. ej. "paypal.sitio-cualquiera.tk", o el caso real "apps.samsung.cn" con una
  // marca distinta), es una mención de contexto, no una prueba de suplantación por sí sola — se
  // trata así más abajo, en el punto donde se construye el hallazgo (sección 10 de analyzeSingleUrl).
  //
  // Corrección adicional (documento "Corrección de falsos positivos", v191): dentro del dominio
  // registrable, "hostFlat.includes(brand)" es una substring SIN límite de palabra — "apple" es
  // substring de "appleseedfarms", "pineapple", "applebees"; "amazon" lo es de "amazonas";
  // "microsoft" lo es de "microsoftware". Confirmado con el código real que esto generaba 'high'
  // incondicional para dominios legítimos sin relación con la marca, solo por la coincidencia de
  // letras. Se exige ahora que la marca aparezca como SEGMENTO delimitado por guiones dentro de la
  // etiqueta ("paypal-secure", "secure-paypal", o la etiqueta completa, p. ej. "paypal" a solas en
  // un TLD raro) para contar como coincidencia "acotada" (bounded) — el patrón real de phishing con
  // guiones se mantiene intacto. Una coincidencia SIN ese límite (marca pegada a otra palabra sin
  // guion, tipo "paypalsecure.com" o las palabras legítimas de arriba) ya no es 'high' incondicional
  // — se trata como mención débil más abajo, igual que un subdominio, y solo escala si se combina
  // con otra señal (p. ej. palabras de credenciales en la ruta, ya existente y sin tocar).
  //
  // Corrección de CT (documento "Corrección de CT — falsos positivos v191", v192): `bounded` se
  // extiende ahora a CUALQUIER etiqueta, no solo al dominio registrable — lo que hace que una
  // coincidencia sea "fuerte" no es EN QUÉ etiqueta cae, sino si está delimitada por guion dentro
  // de ella. Confirmado con el propio documento (caso CT3/"paypal-verify.example.com"): un
  // subdominio COMPLETO igual a la marca, o delimitado por guion dentro de él, es tan real como la
  // misma marca en el dominio registrable — la única diferencia es el TEXTO de la explicación (dice
  // "subdominio" o "dominio registrable" según corresponda), no la fuerza de la señal. Lo que sigue
  // sin ser señal fuerte es la marca pegada SIN límite a otra palabra, esté donde esté (subdominio
  // o registrable) — ver `isStrongBrandMatch()` justo debajo de esta función, que es la única
  // función que decide "fuerte o no" y la que hay que tocar si esto cambia otra vez.
  for(const brand of BRANDS){
    if(brand.length < 4) continue;
    if(hostFlat.includes(brand)){
      const location = sldToken.includes(brand) ? 'registrable' : 'subdomain';
      const bounded = location==='registrable'
        ? dp.sld.split('-').includes(brand)
        : dp.subdomainLabels.some(l=>l.split('-').includes(brand));
      return { state:'THIRD_PARTY_DOMAIN', brand, host, location, bounded, registrable:dp.registrable };
    }
  }
  // Typosquatting por distancia de edición (punto A/B del documento): restringido al dominio
  // registrable (sldToken) — nunca a un subdominio suelto. Antes de esta corrección se comparaba
  // cada etiqueta del host por igual, y un subdominio corto y genérico ("apps", "app", "web"...)
  // podía caer a distancia 1-2 de una marca corta ("apple") sin tener ninguna relación real con
  // ella ni con el dominio registrable (caso real: apps.samsung.cn marcado como imitación de
  // Apple). El typosquatting ataca lo que se teclea/recuerda como "el dominio", no una etiqueta
  // cualquiera delante de él.
  for(const brand of BRANDS){
    if(brand.length < 4) continue;
    if(sldToken.length < brand.length-2 || sldToken.length > brand.length+2) continue;
    const dist = levenshtein(sldToken, brand);
    if(dist>0 && dist<=2) return { state:'LOOKALIKE_DOMAIN', brand, host, token:dp.sld, distance:dist, registrable:dp.registrable };
  }
  return null;
}

/* Documento del experto "Corrección de CT — falsos positivos v191" (v192), punto 2: criterio
   ÚNICO y compartido para decidir si una relación devuelta por classifyDomainBrandRelationship()
   es una coincidencia FUERTE de marca (la que justifica severidad alta en cualquier módulo que la
   consuma). Antes de esta corrección, analyzeSingleUrl() tenía su propio criterio en línea
   (location==='registrable' && bounded) mientras que analyzeCtProfile() solo miraba `state` (sin
   comprobar bounded/location) y findBrandSiblingDomains() usaba una comprobación de substring
   equivalente a name.includes(brand) — dos criterios distintos y desincronizados. Así fue como el
   motor de Certificate Transparency heredó el falso positivo de "appleseedfarms"/"applecare"/
   "pineapple" que ya se había corregido en el motor de URL: la corrección vivía solo en un sitio.
   A partir de ahora, CUALQUIER sitio que necesite decidir "¿esto es una señal fuerte de marca?"
   llama a esta función en vez de repetir el criterio — para que no puedan volver a desincronizarse. */
function isStrongBrandMatch(rel){
  if(!rel) return false;
  if(rel.state==='LOOKALIKE_DOMAIN' || rel.state==='CONFUSABLE_SKELETON_MATCH') return true;
  if(rel.state==='THIRD_PARTY_DOMAIN') return rel.bounded===true;
  return false;
}

/* Modelo de confianza del documento de diseño — valores orientativos del propio experto,
   traducidos a la severidad que YA usa computeScore() (que suma por sev, no por confidence).
   Vigía no tiene ni va a tener un segundo sistema de puntuación: la única forma de que la
   confianza importe de verdad es a través de qué severidad recibe cada hallazgo. */
const CORRELATION_CONFIDENCE = {
  EXACT_HASH: 1.00,
  EXACT_DOMAIN_MATCH: 0.85,
  SUBDOMAIN_MATCH: 0.70,
  DOMAIN_LOOKALIKE: 0.65,
  CONFUSABLE_SKELETON: 0.80,
  BRAND_IMPERSONATION_HIGH: 0.80,
  BRAND_IMPERSONATION_LOW: 0.60,
  THIRD_PARTY_DOMAIN: 0.55,
  DOMAIN_MENTION: 0.15,
  BRAND_MENTION: 0.10,
};
// >=0.85 -> 'high' (mueve el score con fuerza); >=0.55 -> 'med'; >=0.2 -> 'low' (aporta poco);
// <0.2 -> 'ok' (puramente informativo, NUNCA mueve el score) — así es como "una única coincidencia
// débil nunca convierte automáticamente un artefacto legítimo en malicioso" sin inventar una
// segunda fórmula de puntuación paralela a la ya existente.
function confidenceToSeverity(confidence){
  if(confidence >= 0.85) return 'high';
  if(confidence >= 0.55) return 'med';
  if(confidence >= 0.2) return 'low';
  return 'ok';
}

const URGENCY_WORDS = ['verificar','verifica tu cuenta','suspension','suspendida','urgente',
  'inmediato','24 horas','bloqueada','confirmar datos','confirma tu identidad','premio',
  'ganador','factura pendiente','pago rechazado','actualiza tu informacion','clic aqui',
  'haz clic','ultimo aviso','accion requerida',
  // Lenguaje de presión / autoridad (ampliación): suplantación de organismos oficiales y amenazas con plazo
  'policia nacional','guardia civil','agencia tributaria','hacienda','juzgado','denuncia',
  'orden de busca','procedimiento judicial','se procedera legalmente','accion legal','embargo',
  'multa firme','sera dado de baja','se dara de baja','en las proximas 2 horas','en las proximas horas',
  'antes de las 24 horas','caducara hoy','caduca hoy','ultima oportunidad','se cancelara tu pedido',
  'se suspendera el servicio','responde ya','contesta ahora'];

/* ---------------- Decodificador Punycode (RFC 3492) — para mostrar el texto real que un dominio
   internacionalizado (xn--) está imitando visualmente, verificado contra url.domainToUnicode de Node ---------------- */
function punycodeDecode(input){
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700, initialBias = 72, initialN = 128;
  function adapt(delta, numPoints, firstTime){
    delta = firstTime ? Math.floor(delta/damp) : delta>>1;
    delta += Math.floor(delta/numPoints);
    let k=0;
    while(delta > ((base-tMin)*tMax)>>1){ delta = Math.floor(delta/(base-tMin)); k+=base; }
    return k + Math.floor(((base-tMin+1)*delta)/(delta+skew));
  }
  let n = initialN, i = 0, bias = initialBias;
  const output = [];
  let basic = input.lastIndexOf('-');
  if(basic < 0) basic = 0;
  for(let j=0;j<basic;j++){
    const c = input.charCodeAt(j);
    if(c>=0x80) throw new Error('carácter no válido en la parte básica');
    output.push(input[j]);
  }
  let index = basic > 0 ? basic+1 : 0;
  const len = input.length;
  while(index < len){
    const oldi = i;
    let w = 1, k = base;
    for(;;){
      if(index>=len) throw new Error('entrada punycode truncada');
      const c = input.charCodeAt(index++);
      const digit = c-48<10 ? c-22 : c-65<26 ? c-65 : c-97<26 ? c-97 : base;
      if(digit>=base) throw new Error('carácter no válido');
      i += digit*w;
      const t = k<=bias ? tMin : (k>=bias+tMax ? tMax : k-bias);
      if(digit<t) break;
      w *= (base-t);
      k += base;
    }
    bias = adapt(i-oldi, output.length+1, oldi===0);
    n += Math.floor(i/(output.length+1));
    i %= (output.length+1);
    output.splice(i, 0, String.fromCodePoint(n));
    i++;
  }
  return output.join('');
}
function decodePunycodeHost(host){
  return host.split('.').map(label=>{
    if(label.toLowerCase().startsWith('xn--')){
      try{ return punycodeDecode(label.slice(4)); }
      catch(e){ return label; }
    }
    return label;
  }).join('.');
}

/* ---------------- Huella estructural local (fingerprint) ---------------- */
// Hash FNV-1a de 32 bits, no criptográfico — solo para detectar si el mismo patrón estructural de
// dominio sospechoso (TLD + nº de subdominios + guiones + entropía + coincidencia de marca + longitud)
// reaparece en distintos análisis dentro del Historial, típico de kits de phishing reutilizados.
function fnv1aHash(str){
  let hash = 0x811c9dc5;
  for(let i=0;i<str.length;i++){
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8,'0');
}

/* ---------------- DNS ampliado (A/NS/TXT), ASN y WHOIS moderno (RDAP), bajo petición ---------------- */
/* =========================================================================
   v206 FASE 5 — ANÁLISIS DNS AVANZADO (V206-12). OPT-IN: solo se ejecuta cuando el usuario lo pide, y TODAS las consultas externas
   se enumeran (qué, a quién, para qué) en un hallazgo propio. Resolutor: cloudflare-dns.com (DoH, JSON). Nada más.
   · DNSSEC: secure / insecure / bogus / unavailable. «insecure» NO es malicioso: es el estado de la gran mayoría de dominios.
   · CNAME: cadena completa (límite 10 saltos, detección de bucles), CDN/PaaS conocidos y destino colgante. NUNCA se afirma
     «subdomain takeover» solo por un CNAME: un destino inexistente es un indicio, no una prueba.
   · TLS: un navegador NO puede leer el certificado de un servidor remoto (no hay API para ello). Se analiza el certificado que el
     usuario PEGUE (PEM/DER) y la cadena aportada; el resto se declara NO DISPONIBLE. No se verifican firmas, revocación ni almacén raíz.
   ========================================================================= */
const DNS_ADV = Object.freeze({ resolver:'cloudflare-dns.com', maxCnameHops:10, longChain:4, excessiveChain:8, timeoutMs:8000 });
const DNS_CDN_SUFFIXES = ['cloudfront.net','akamaiedge.net','akamai.net','akamaihd.net','edgekey.net','edgesuite.net','fastly.net','fastlylb.net','azureedge.net','cloudflare.net','b-cdn.net','cdn77.org','stackpathdns.com','kxcdn.com','cdn.cloudflare.net','edgecastcdn.net','llnwd.net','impervadns.net','incapdns.net','sucuri.net','netdna-cdn.com','hwcdn.net'];
const DNS_PAAS_SUFFIXES = ['github.io','herokuapp.com','herokudns.com','azurewebsites.net','cloudapp.azure.com','trafficmanager.net','blob.core.windows.net','s3.amazonaws.com','s3-website','elasticbeanstalk.com','netlify.app','netlify.com','vercel.app','vercel-dns.com','pages.dev','workers.dev','surge.sh','myshopify.com','shopify.com','wordpress.com','wpengine.com','ghost.io','readme.io','zendesk.com','helpscoutdocs.com','statuspage.io','unbouncepages.com','bitbucket.io','fly.dev','webflow.io','cargocollective.com','tumblr.com','pantheonsite.io','firebaseapp.com','web.app','appspot.com','gitbook.io','hubspot.net','hs-sites.com','squarespace.com','wixdns.net','strikingly.com','smugmug.com'];
function dnsHostMatches(host, list){ const h = String(host || '').toLowerCase().replace(/\.$/, ''); return list.find(s => h === s || h.endsWith('.' + s)) || null; }
function classifyDnssecState(plain, cdRes, ds, dnskey){
  // plain = respuesta con DO=1 y validación activa; cdRes = misma consulta con CD=1 (solo si plain dio SERVFAIL)
  if(!plain) return { state:'unavailable', basis:'sin respuesta del resolutor (red o bloqueo)', ds:0, dnskey:0 };
  const dsN = ds && ds.Answer ? ds.Answer.filter(a => a.type === 43).length : 0, dkN = dnskey && dnskey.Answer ? dnskey.Answer.filter(a => a.type === 48).length : 0;
  const comment = String(plain.Comment || '');
  if(plain.Status === 2){ if(cdRes && cdRes.Status === 0) return { state:'bogus', basis:'la validación falla (SERVFAIL) pero el nombre SÍ resuelve con la comprobación DNSSEC desactivada (CD=1): firmas o cadena de confianza rotas, o respuesta manipulada', ds:dsN, dnskey:dkN };
    if(/dnssec|bogus|signature/i.test(comment)) return { state:'bogus', basis:'el resolutor informa de un fallo DNSSEC: ' + comment.slice(0, 120), ds:dsN, dnskey:dkN };
    return { state:'unavailable', basis:'SERVFAIL sin poder distinguir fallo DNSSEC de un problema de los servidores autoritativos', ds:dsN, dnskey:dkN }; }
  if(plain.Status === 0 || plain.Status === 3){ if(plain.AD === true) return { state:'secure', basis: plain.Status === 3 ? 'inexistencia autenticada (NXDOMAIN validado)' : 'el resolutor validó la cadena de confianza (bandera AD)', ds:dsN, dnskey:dkN };
    return { state:'insecure', basis: dsN ? 'hay un registro DS en la zona padre pero la respuesta no llegó autenticada (AD=0): estado inusual, conviene repetir la consulta' : 'sin cadena de confianza DNSSEC (el dominio o su zona padre no están firmados)', ds:dsN, dnskey:dkN, dsButNotValidated: dsN > 0 }; }
  return { state:'unavailable', basis:'código de respuesta DNS ' + plain.Status + ' no concluyente', ds:dsN, dnskey:dkN };
}
function buildDnssecFindings(domain, st){
  const F = []; const L = { secure:'seguro (validado)', insecure:'sin firmar (insecure)', bogus:'ROTO (bogus)', unavailable:'no determinable' }[st.state];
  F.push({ sev: st.state === 'bogus' ? 'high' : (st.state === 'secure' ? 'ok' : 'low'), dim:'authenticity', id:'dns.dnssec_state', confidence: st.state === 'bogus' ? 0.85 : (st.state === 'unavailable' ? 0.4 : 0.95), evidence:{ domain, state:st.state, ds:st.ds, dnskey:st.dnskey, basis:st.basis, resolver:DNS_ADV.resolver },
    title:`DNSSEC: ${L}`, basic: { secure:'Las respuestas DNS de este dominio están firmadas y el resolutor ha comprobado la firma.', insecure:'El dominio no usa DNSSEC. Es lo habitual: no indica por sí solo ningún problema.', bogus:'El resolutor no puede validar las firmas DNSSEC de este dominio: puede ser un error de configuración o una manipulación.', unavailable:'No se ha podido determinar el estado DNSSEC.' }[st.state],
    eli5: { secure:'Es como una carta con sello oficial que el cartero ha comprobado.', insecure:'La carta no lleva sello, como casi todas: no significa que sea falsa.', bogus:'La carta lleva un sello que NO coincide: o está mal puesto o es una falsificación.', unavailable:'No se pudo comprobar si la carta tiene sello.' }[st.state],
    desc:`Estado: ${st.state}. Base: ${st.basis}. DS en la zona padre: ${st.ds}, DNSKEY: ${st.dnskey}. ${st.state === 'insecure' ? '«Insecure» NO es malicioso: la inmensa mayoría de dominios no usan DNSSEC. ' : ''}${st.state === 'bogus' ? 'Un dominio «bogus» deja de resolver en resolutores que validan: suele ser una clave caducada o un cambio de proveedor mal hecho, pero también encaja con una manipulación de respuestas. ' : ''}${st.state === 'unavailable' ? 'No equivale a seguro ni a inseguro. ' : ''}Validación realizada por el resolutor ${DNS_ADV.resolver}; Vigía no valida firmas por su cuenta.` });
  return F;
}
function analyzeCnameChain(domain, hops, terminal){
  // hops: [{ name, target }]; terminal: { name, status ('NOERROR'|'NXDOMAIN'|'SERVFAIL'|'unknown'), hasAddress }
  const F = []; if(!hops.length) return F;
  const names = [domain.toLowerCase(), ...hops.map(h => h.target.toLowerCase().replace(/\.$/, ''))]; const loop = names.length !== new Set(names).size; const len = hops.length;
  const roots = [...new Set(names.map(n => naiveRootDomain(n)))]; const external = roots.length > 1; const last = names[names.length - 1];
  const cdn = dnsHostMatches(last, DNS_CDN_SUFFIXES) || names.slice(1).map(n => dnsHostMatches(n, DNS_CDN_SUFFIXES)).find(Boolean); const paas = names.slice(1).map(n => dnsHostMatches(n, DNS_PAAS_SUFFIXES)).find(Boolean);
  const nx = terminal && terminal.status === 'NXDOMAIN'; const sf = terminal && terminal.status === 'SERVFAIL';
  const chainText = names.join(' → ');
  F.push({ sev: loop ? 'high' : (len > DNS_ADV.excessiveChain ? 'med' : (len > DNS_ADV.longChain ? 'low' : 'ok')), dim:'authenticity', id:'dns.cname_chain', confidence:0.95, evidence:{ domain, hops:len, chain:names, loop, externalRoots:roots, cdn: cdn || null, paas: paas || null, terminal: terminal || null },
    title: loop ? `Bucle en la cadena CNAME (${len} salto(s))` : `Cadena CNAME de ${len} salto(s)${external ? ' que sale a otros dominios' : ''}`, basic: loop ? 'La cadena de alias vuelve sobre sí misma: el nombre no puede resolverse.' : 'El nombre es un alias que apunta a otros nombres hasta llegar al final.', eli5:'Una dirección que dice «mira en esta otra», y esa en otra más… hasta la definitiva.',
    desc:`${chainText}\n${loop ? 'Bucle detectado: configuración errónea (o intento de colgar resolutores). ' : ''}${len > DNS_ADV.excessiveChain ? `Cadena excesivamente larga (> ${DNS_ADV.excessiveChain}): muchos resolutores abandonan en 8-16 saltos. ` : (len > DNS_ADV.longChain ? 'Cadena larga: poco habitual, suele indicar capas de CDN/proveedores. ' : '')}${external ? 'Organizaciones distintas implicadas: ' + roots.join(', ') + '. ' : 'Todo dentro del mismo dominio base. '}Que el destino sea de terceros es normal con CDN y plataformas (también lo usa el «CNAME cloaking» de rastreadores): por sí solo no indica riesgo.` });
  if(cdn) F.push({ sev:'ok', id:'dns.cname_cdn', confidence:0.8, evidence:{ provider:cdn }, title:`El alias termina en una red de distribución conocida (${cdn})`, desc:'Patrón habitual de sitios que se sirven mediante CDN. Informativo.' });
  if(paas){ F.push({ sev: nx ? 'med' : 'low', dim:'threat', id:'dns.cname_third_party_platform', confidence:0.55, evidence:{ provider:paas, terminalStatus:terminal ? terminal.status : null }, title:`El alias apunta a una plataforma de terceros reclamable (${paas})${nx ? ' cuyo destino NO existe' : ''}`, basic:'El nombre depende de una cuenta/proyecto en una plataforma de terceros.', eli5:'La dirección redirige a una tienda alquilada en un centro comercial: si el alquiler caduca, otro podría ocupar ese local.', desc:`Plataforma: ${paas}. ${nx ? 'El destino final devuelve NXDOMAIN: el recurso al que apunta ya no existe (alias «colgante»). ' : ''}Si el proyecto fue borrado, un tercero podría reclamarlo y servir contenido bajo este nombre (toma de subdominio). Vigía NO puede afirmar que ocurra: no consulta el contenido de la plataforma y muchas plataformas impiden esta reclamación. Indicio, no prueba.` }); }
  if(nx && !paas) F.push({ sev:'low', dim:'authenticity', id:'dns.cname_dangling', confidence:0.5, evidence:{ target:last, status:'NXDOMAIN' }, title:`Alias colgante: el destino final (${last}) no existe`, basic:'La cadena termina en un nombre que no está registrado.', eli5:'La dirección redirige a un local que ya no existe.', desc:`El nombre «${last}» responde NXDOMAIN. Puede ser un servicio abandonado o un error. Si ese nombre estuviera libre para registrar, alguien podría adquirirlo; Vigía no puede determinarlo ni afirma ningún takeover.` });
  if(sf) F.push({ sev:'low', id:'dns.cname_terminal_unavailable', confidence:0.4, evidence:{ target:last }, title:`No se pudo resolver el destino final (${last}): SERVFAIL`, desc:'El resolutor falló al resolver el último nombre de la cadena. No concluyente: puede ser un problema transitorio o de los servidores autoritativos.' });
  return F;
}
/* ---- TLS: certificado aportado por el usuario (PEM/DER). Sin red. ---- */
const OID_SIG = { '1.2.840.113549.1.1.11':['sha256WithRSA','ok'], '1.2.840.113549.1.1.12':['sha384WithRSA','ok'], '1.2.840.113549.1.1.13':['sha512WithRSA','ok'], '1.2.840.113549.1.1.10':['RSASSA-PSS','ok'], '1.2.840.113549.1.1.5':['sha1WithRSA','weak'], '1.2.840.113549.1.1.4':['md5WithRSA','broken'], '1.2.840.113549.1.1.2':['md2WithRSA','broken'], '1.2.840.10045.4.3.2':['ecdsa-with-SHA256','ok'], '1.2.840.10045.4.3.3':['ecdsa-with-SHA384','ok'], '1.2.840.10045.4.3.4':['ecdsa-with-SHA512','ok'], '1.2.840.10045.4.1':['ecdsa-with-SHA1','weak'], '1.3.101.112':['Ed25519','ok'] };
const OID_CURVE = { '1.2.840.10045.3.1.7':['P-256',256], '1.3.132.0.34':['P-384',384], '1.3.132.0.35':['P-521',521], '1.3.132.0.10':['secp256k1',256] };
function pemToDerList(text){ const out = []; const re = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g; let m; while((m = re.exec(String(text))) !== null && out.length < 12){ const b64 = m[1].replace(/[^A-Za-z0-9+/=]/g, ''); try{ out.push(Uint8Array.from(atob(b64), c => c.charCodeAt(0))); }catch(_){ /* PEM dañado */ } } return out; }
function derGeneralTimeToDate(bytes, tlv){ const str = derText(bytes, tlv.contentStart, tlv.contentEnd); let y, rest; if(tlv.tag === 0x17){ const yy = parseInt(str.slice(0, 2), 10); y = yy + (yy < 50 ? 2000 : 1900); rest = str.slice(2); } else { y = parseInt(str.slice(0, 4), 10); rest = str.slice(4); } return new Date(Date.UTC(y, parseInt(rest.slice(0, 2), 10) - 1, parseInt(rest.slice(2, 4), 10), parseInt(rest.slice(4, 6), 10) || 0, parseInt(rest.slice(6, 8), 10) || 0, parseInt(rest.slice(8, 10), 10) || 0)); }
function parseX509Detailed(der){
  const top = derChildren(der, 0, der.length); if(!top.length || top[0].tag !== 0x30) return null; const cert = derChildren(der, top[0].contentStart, top[0].contentEnd); if(cert.length < 3 || cert[0].tag !== 0x30) return null;
  const tbs = derChildren(der, cert[0].contentStart, cert[0].contentEnd); let i = 0; let version = 1; if(tbs[0] && tbs[0].tag === 0xA0){ i = 1; const v = derChildren(der, tbs[0].contentStart, tbs[0].contentEnd); if(v[0]) version = der[v[0].contentStart] + 1; }
  if(!tbs[i + 5]) return null; const info = {}; info.version = version; info.serialHex = Array.from(der.subarray(tbs[i].contentStart, tbs[i].contentEnd)).map(b => b.toString(16).padStart(2, '0')).join('');
  info.sigAlgOid = (() => { const sa = derChildren(der, tbs[i + 1].contentStart, tbs[i + 1].contentEnd); return sa[0] ? derOid(der, sa[0].contentStart, sa[0].contentEnd) : null; })();
  info.issuerDN = parseDN(der, tbs[i + 2]); info.issuer = formatDN(info.issuerDN); const val = derChildren(der, tbs[i + 3].contentStart, tbs[i + 3].contentEnd); info.notBefore = derGeneralTimeToDate(der, val[0]); info.notAfter = derGeneralTimeToDate(der, val[1]);
  info.subjectDN = parseDN(der, tbs[i + 4]); info.subject = formatDN(info.subjectDN); info.selfSigned = info.issuer === info.subject && info.issuer !== '(sin datos legibles)';
  // clave pública
  const spki = derChildren(der, tbs[i + 5].contentStart, tbs[i + 5].contentEnd); const alg = derChildren(der, spki[0].contentStart, spki[0].contentEnd); const algOid = derOid(der, alg[0].contentStart, alg[0].contentEnd); info.keyAlg = algOid;
  if(algOid === '1.2.840.113549.1.1.1'){ const bs = spki[1]; const inner = derChildren(der, bs.contentStart + 1, bs.contentEnd); const rsa = inner[0] ? derChildren(der, inner[0].contentStart, inner[0].contentEnd) : []; if(rsa[0]){ let s = rsa[0].contentStart; while(s < rsa[0].contentEnd - 1 && der[s] === 0) s++; info.keyType = 'RSA'; info.keyBits = (rsa[0].contentEnd - s) * 8 - (Math.clz32(der[s]) - 24); } }
  else if(algOid === '1.2.840.10045.2.1'){ const cv = alg[1] ? derOid(der, alg[1].contentStart, alg[1].contentEnd) : null; const c = OID_CURVE[cv]; info.keyType = 'EC'; info.curve = c ? c[0] : (cv || '?'); info.keyBits = c ? c[1] : null; }
  else if(algOid === '1.3.101.112'){ info.keyType = 'Ed25519'; info.keyBits = 256; } else info.keyType = 'desconocido';
  // extensiones
  info.san = { dns:[], ip:[], other:0 }; info.isCA = null; info.ekuServerAuth = null; info.sct = false; info.hasSan = false;
  const extWrap = tbs.slice(i + 6).find(t => t.tag === 0xA3); if(extWrap){ const seq = derChildren(der, extWrap.contentStart, extWrap.contentEnd)[0]; if(seq) for(const ext of derChildren(der, seq.contentStart, seq.contentEnd)){ const parts = derChildren(der, ext.contentStart, ext.contentEnd); if(!parts.length) continue; const oid = derOid(der, parts[0].contentStart, parts[0].contentEnd); const oct = parts[parts.length - 1]; if(oct.tag !== 0x04) continue;
      if(oid === '2.5.29.17'){ info.hasSan = true; const gn = derChildren(der, oct.contentStart, oct.contentEnd)[0]; if(gn) for(const n of derChildren(der, gn.contentStart, gn.contentEnd)){ if(n.tag === 0x82) info.san.dns.push(derText(der, n.contentStart, n.contentEnd).toLowerCase()); else if(n.tag === 0x87){ const b = der.subarray(n.contentStart, n.contentEnd); info.san.ip.push(b.length === 4 ? Array.from(b).join('.') : Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('')); } else info.san.other++; } }
      else if(oid === '2.5.29.19'){ const bc = derChildren(der, oct.contentStart, oct.contentEnd)[0]; const kids = bc ? derChildren(der, bc.contentStart, bc.contentEnd) : []; info.isCA = !!(kids[0] && kids[0].tag === 0x01 && der[kids[0].contentStart] !== 0); }
      else if(oid === '2.5.29.37'){ const sq = derChildren(der, oct.contentStart, oct.contentEnd)[0]; const kids = sq ? derChildren(der, sq.contentStart, sq.contentEnd) : []; info.ekuServerAuth = kids.some(k => k.tag === 0x06 && derOid(der, k.contentStart, k.contentEnd) === '1.3.6.1.5.5.7.3.1'); }
      else if(oid === '1.3.6.1.4.1.11129.2.4.2'){ info.sct = true; } } }
  return info;
}
function tlsHostnameMatches(host, info){
  const h = String(host || '').toLowerCase().replace(/\.$/, ''); if(!h) return { matched:null, via:null };
  if(/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return { matched: info.san.ip.includes(h), via:'ip' };
  const m = pat => { if(pat === h) return true; if(pat.startsWith('*.')){ const rest = pat.slice(2); const hl = h.split('.'); return hl.length >= 3 && hl.slice(1).join('.') === rest && !rest.includes('*'); } return false; };
  if(info.san.dns.length) return { matched: info.san.dns.some(m), via:'SAN' };
  const cn = (info.subjectDN.CN || '').toLowerCase(); return { matched: !!cn && m(cn), via:'CN (obsoleto: sin SAN)' };
}
function analyzeTlsCertificates(derList, hostname, now){
  const F = []; now = now || new Date(); const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  const parsed = derList.map(d => { try{ return parseX509Detailed(d); }catch(_){ return null; } }).filter(Boolean);
  if(!parsed.length){ F.push({ sev:'low', id:'dns.tls_unparseable', confidence:1, evidence:{ state:'unavailable', provided:derList.length }, title:'No se pudo interpretar el certificado aportado', desc:'El texto no contiene un certificado X.509 legible (PEM «BEGIN CERTIFICATE» o DER). No se concluye nada sobre TLS.' }); return F; }
  const leaf = parsed[0]; const day = 86400000; const daysLeft = Math.floor((leaf.notAfter - now) / day); const lifetime = Math.round((leaf.notAfter - leaf.notBefore) / day);
  const expired = now > leaf.notAfter, notYet = now < leaf.notBefore;
  F.push({ sev: expired || notYet ? 'high' : (daysLeft <= 14 ? 'med' : 'ok'), dim:'authenticity', id:'dns.tls_validity', confidence:0.95, evidence:{ notBefore:leaf.notBefore.toISOString(), notAfter:leaf.notAfter.toISOString(), daysLeft, lifetimeDays:lifetime, expired, notYetValid:notYet },
    title: expired ? `Certificado CADUCADO hace ${-daysLeft} día(s)` : (notYet ? 'Certificado aún no válido' : `Certificado válido ${daysLeft} día(s) más`), basic: expired ? 'El certificado ya pasó su fecha de caducidad.' : (notYet ? 'La fecha de inicio del certificado aún no ha llegado.' : 'El certificado está dentro de su período de validez.'), eli5:'Es el carné de identidad del sitio: tiene fecha de caducidad.',
    desc:`Válido desde ${leaf.notBefore.toISOString().slice(0, 10)} hasta ${leaf.notAfter.toISOString().slice(0, 10)} (${lifetime} días de vida). ${lifetime > 398 && !leaf.selfSigned ? 'Duración superior a 398 días: los certificados públicos de navegador emitidos desde sept. 2020 no pueden superarla (puede ser un certificado privado/corporativo). ' : ''}Comparado con la fecha del dispositivo (${now.toISOString().slice(0, 10)}): si el reloj está mal, este resultado también.` });
  if(host){ const hm = tlsHostnameMatches(host, leaf); F.push({ sev: hm.matched ? 'ok' : 'high', dim:'authenticity', id:'dns.tls_hostname', confidence:0.9, evidence:{ host, matched:hm.matched, via:hm.via, san:leaf.san.dns.slice(0, 20), sanIp:leaf.san.ip, wildcard:leaf.san.dns.some(d => d.startsWith('*.')) }, title: hm.matched ? `El certificado cubre «${host}» (por ${hm.via})` : `El certificado NO cubre «${host}»`, basic: hm.matched ? 'El nombre del sitio figura entre los nombres del certificado.' : 'El nombre del sitio no está entre los nombres que el certificado dice proteger.', eli5: hm.matched ? 'El carné trae el nombre del sitio.' : 'El carné es de otra persona: navegadores y apps lo rechazarían.', desc:`Nombres (SAN): ${leaf.san.dns.slice(0, 8).join(', ') || '(ninguno)'}${leaf.san.dns.length > 8 ? '…' : ''}. Comparación según RFC 6125: el comodín «*.» cubre un solo nivel y no el dominio base. ${hm.via && /CN/.test(hm.via) ? 'Sin extensión SAN: se usó el CN, práctica obsoleta que los navegadores ya no aceptan. ' : ''}` }); }
  else F.push({ sev:'low', id:'dns.tls_hostname_unchecked', confidence:1, evidence:{ state:'not_checked' }, title:'No se comprobó el nombre del host (no se indicó)', desc:'Sin el nombre del sitio no se puede decir si el certificado le corresponde.' });
  const sa = OID_SIG[leaf.sigAlgOid] || [leaf.sigAlgOid || '?', 'unknown']; const keyWeak = (leaf.keyType === 'RSA' && leaf.keyBits && leaf.keyBits < 2048) || (leaf.keyType === 'EC' && leaf.keyBits && leaf.keyBits < 256);
  F.push({ sev: (sa[1] === 'broken' || keyWeak) ? 'high' : (sa[1] === 'weak' ? 'med' : 'ok'), dim:'authenticity', id:'dns.tls_crypto', confidence:0.9, evidence:{ signature:sa[0], signatureStrength:sa[1], keyType:leaf.keyType, keyBits:leaf.keyBits || null, curve:leaf.curve || null }, title:`Criptografía del certificado: ${leaf.keyType}${leaf.keyBits ? ' ' + leaf.keyBits + ' bits' : ''}${leaf.curve ? ' (' + leaf.curve + ')' : ''}, firma ${sa[0]}`, basic:(sa[1] === 'ok' && !keyWeak) ? 'Algoritmos y tamaño de clave actuales.' : 'Algún algoritmo o tamaño de clave está obsoleto o es débil.', eli5:'La cerradura del carné: algunas ya se pueden forzar.', desc:`${sa[1] === 'broken' ? 'Algoritmo de firma roto (' + sa[0] + '): inaceptable. ' : (sa[1] === 'weak' ? 'SHA-1 está en desuso desde 2017: los navegadores lo rechazan. ' : '')}${keyWeak ? 'Clave demasiado corta (RSA < 2048 o curva < 256 bits). ' : ''}Solo se leen los parámetros declarados; la firma NO se verifica.` });
  const issues = []; if(leaf.selfSigned) issues.push('autofirmado (no emitido por una autoridad de certificación)'); if(leaf.isCA === true) issues.push('marcado como CA (un certificado de servidor no debería serlo)'); if(leaf.ekuServerAuth === false) issues.push('su uso extendido no incluye «autenticación de servidor»'); if(!leaf.hasSan) issues.push('sin extensión SAN');
  F.push({ sev: leaf.selfSigned ? 'med' : (issues.length ? 'low' : 'ok'), dim:'authenticity', id:'dns.tls_issuer', confidence:0.9, evidence:{ issuer:leaf.issuer, subject:leaf.subject, selfSigned:leaf.selfSigned, isCA:leaf.isCA, serverAuth:leaf.ekuServerAuth, sctEmbedded:leaf.sct, serialHex:leaf.serialHex.slice(0, 40) }, title:`Emisor: ${leaf.issuer}${leaf.selfSigned ? ' (autofirmado)' : ''}`, basic:'Quién firma el certificado y para quién.', eli5:'Quién ha expedido el carné.', desc:`Sujeto: ${leaf.subject}. Emisor: ${leaf.issuer}. ${issues.length ? 'Observaciones: ' + issues.join('; ') + '. ' : ''}${leaf.sct ? 'Incluye marcas de Transparencia de Certificados (SCT). ' : 'No incluye SCT incrustadas (no concluyente: pueden entregarse por otra vía). '}Que el emisor sea una CA conocida NO se comprueba (no hay almacén de raíces de confianza).` });
  if(parsed.length > 1){ const bySubject = new Map(parsed.map(p => [p.subject, p])); const chain = [leaf]; let cur = leaf; let guard = 0; while(!cur.selfSigned && bySubject.has(cur.issuer) && bySubject.get(cur.issuer) !== cur && guard++ < 10){ cur = bySubject.get(cur.issuer); chain.push(cur); }
    const complete = cur.selfSigned; const expiredInChain = chain.filter(c => now > c.notAfter).length; const unused = parsed.filter(p => !chain.includes(p)).length;
    F.push({ sev: expiredInChain ? 'high' : (!complete ? 'low' : 'ok'), dim:'authenticity', id:'dns.tls_chain', confidence:0.8, evidence:{ provided:parsed.length, links:chain.length, complete, expiredInChain, unusedCerts:unused }, title: complete ? `Cadena de ${chain.length} certificado(s) enlazados hasta una raíz autofirmada` : `Cadena incompleta: ${chain.length} enlazado(s), falta el emisor de «${cur.issuer.slice(0, 60)}»`, basic:'Se ha intentado enlazar cada certificado con el que lo emitió.', eli5:'Seguir la cadena de quién avala a quién hasta el origen.', desc:chain.map((c, k) => `${k + 1}. ${c.subject} ← ${c.issuer}${now > c.notAfter ? ' (CADUCADO)' : ''}`).join('\n') + `\nEnlace por nombre de emisor/sujeto: NO se verifican las firmas, ni la revocación (OCSP/CRL), ni que la raíz esté en un almacén de confianza.${unused ? ' ' + unused + ' certificado(s) aportado(s) no forman parte de la cadena.' : ''}` }); }
  F.push({ sev:'ok', id:'dns.tls_scope', confidence:1, evidence:{ state:'partial', signatureVerified:false, revocationChecked:false, trustStore:false, liveHandshake:false }, title:'Alcance del análisis TLS: certificado aportado, sin verificación criptográfica ni revocación', desc:'Un navegador no puede leer el certificado que presenta un servidor remoto: lo analizado es el certificado que has pegado. NO disponibles: verificación de firmas, estado de revocación (OCSP/CRL), almacén de raíces de confianza, transparencia (CT) y protocolos/cifrados soportados por el servidor.' });
  return F;
}
async function dnsAdvQuery(name, type, o){
  o = o || {}; const q = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}&do=1${o.cd ? '&cd=1' : ''}`; const entry = { host:DNS_ADV.resolver, name, type, cd:!!o.cd, purpose:o.purpose || '', ok:false, status:null };
  if(o.log) o.log.push(entry); const ctl = new AbortController(); const tm = setTimeout(() => ctl.abort(), DNS_ADV.timeoutMs);
  try{ const j = validateDohResponse(await fetchExternalJson(q, { headers:{ accept:'application/dns-json' }, signal:ctl.signal, op: o.op, timeoutMs: DNS_ADV.timeoutMs })); entry.ok = true; entry.status = j.Status; return j; }
  catch(e){ if(isPrivacyBlockError(e)) throw e; entry.error = String(e && e.message || e).slice(0, 60); return null; } finally { clearTimeout(tm); }
}
async function runDnsAdvanced(domain, opts){
  opts = opts || {}; const log = []; const F = []; const d = String(domain).toLowerCase().replace(/\.$/, '');
  // --- DNSSEC ---
  const plain = await dnsAdvQuery(d, 'A', { op: (opts||{}).op, log, purpose:'DNSSEC: respuesta con validación (bandera AD)' }); let cdRes = null; if(plain && plain.Status === 2) cdRes = await dnsAdvQuery(d, 'A', { log, cd:true, purpose:'DNSSEC: misma consulta con la validación desactivada (distinguir «bogus»)' });
  const ds = await dnsAdvQuery(d, 'DS', { op: (opts||{}).op, log, purpose:'DNSSEC: registro DS en la zona padre' }); const dnskey = await dnsAdvQuery(d, 'DNSKEY', { op: (opts||{}).op, log, purpose:'DNSSEC: claves públicas de la zona' });
  F.push(...buildDnssecFindings(d, classifyDnssecState(plain, cdRes, ds, dnskey)));
  // --- cadena CNAME ---
  const hops = []; let cur = d; const seen = new Set([d]); let loop = false;
  for(let i = 0; i < DNS_ADV.maxCnameHops; i++){ const r = await dnsAdvQuery(cur, 'CNAME', { op: (opts||{}).op, log, purpose:'CNAME: siguiente salto de la cadena' }); const rec = r && r.Answer ? r.Answer.find(a => a.type === 5) : null; if(!rec) break; const target = rec.data.replace(/\.$/, '').toLowerCase(); hops.push({ name:cur, target, ttl:rec.TTL }); if(seen.has(target)){ loop = true; break; } seen.add(target); cur = target; }
  if(hops.length){ const t = await dnsAdvQuery(cur, 'A', { op: (opts||{}).op, log, purpose:'CNAME: estado del destino final' }); const term = { name:cur, status: !t ? 'unknown' : (t.Status === 3 ? 'NXDOMAIN' : (t.Status === 2 ? 'SERVFAIL' : 'NOERROR')), hasAddress: !!(t && t.Answer && t.Answer.some(a => a.type === 1 || a.type === 28)) }; F.push(...analyzeCnameChain(d, hops, term)); }
  else F.push({ sev:'ok', id:'dns.cname_chain', confidence:0.9, evidence:{ domain:d, hops:0 }, title:'Sin cadena CNAME: el nombre no es un alias', desc:'No se encontró un registro CNAME para este nombre.' });
  // --- TLS: solo con certificado aportado ---
  if(opts.pem && String(opts.pem).trim()){ const ders = pemToDerList(opts.pem); F.push(...analyzeTlsCertificates(ders, d, opts.now)); }
  else F.push({ sev:'low', id:'dns.tls_unavailable', confidence:1, evidence:{ state:'unavailable', reason:'browser_cannot_read_remote_certificate' }, title:'TLS: certificado remoto NO disponible desde el navegador', desc:'Un navegador no ofrece ninguna API para leer el certificado que presenta un servidor. Para analizarlo, pega su certificado (PEM) en el cuadro de «TLS»: se interpreta sin red (validez, nombre, emisor, SAN, cadena). Sin él, no se afirma nada sobre TLS.' });
  // --- transparencia: qué consultas externas se hicieron ---
  F.push({ sev:'ok', id:'dns.advanced_queries', confidence:1, evidence:{ state:'complete', resolver:DNS_ADV.resolver, queries:log.map(q => ({ name:q.name, type:q.type, cd:q.cd, ok:q.ok, status:q.status })) }, title:`Consultas externas realizadas: ${log.length} a ${DNS_ADV.resolver}`, basic:'Lista exacta de lo que Vigía ha preguntado a un servicio externo para este análisis.', eli5:'El recibo de las llamadas que se han hecho para obtener estos datos.',
    desc:`Resolutor: ${DNS_ADV.resolver} (DNS sobre HTTPS, Cloudflare). Se envía el nombre «${d}» y los nombres de la cadena CNAME; no se envía nada más (ni cookies, ni contenido, ni tu certificado).\n` + log.map(q => `• ${q.type}${q.cd ? ' (CD=1)' : ''} ${q.name} — ${q.purpose}${q.ok ? '' : ' — sin respuesta' + (q.error ? ' (' + q.error + ')' : '')}`).join('\n') });
  return { findings:F, log };
}

/* =========================================================================
   v208 — Acceso seguro a respuestas EXTERNAS (DoH, RDAP, crt.sh, urlscan, redirectcheck, ipify, ipapi, binlist, iTunes).
   Antes cada consulta hacía fetch(...).json() sin tiempo máximo, sin tope de tamaño y confiando en la forma del JSON.
   Ahora TODAS pasan por fetchExternalJson()/fetchExternalText():
   - solo https:, también tras redirecciones (una redirección a http: se rechaza);
   - sin cookies ni credenciales, sin Referer, con tiempo máximo y tope de bytes leídos (se corta la lectura al superarlo);
   - el JSON se copia a datos planos (sanitizeExternalData): tope de profundidad/nodos/longitud de cadena/elementos de
     array y descarte de las claves __proto__/constructor/prototype (Object.assign con una clave __proto__ propia del
     JSON cambiaría el prototipo del objeto destino);
   - cada proveedor además valida SU forma esperada (validateDohResponse, sanitizeRedirectCheck, ...): lo que no encaja
     se descarta o se rechaza, nunca se interpola tal cual en HTML.
   Una respuesta externa es un DATO: jamás una instrucción ni HTML. */
/* v208 — límites de ENTRADA pegada (los archivos ya tenían límite de tamaño desde v194). Medido en Chromium real con entradas
   hostiles: una línea de 100 KB de base64 en un correo tardaba ~32 s (regex cuadrática), una lista de 100 000 URL o de
   100 000 IP no terminaba en 20 s, un «host» de 1 MB de etiquetas tampoco. Ahora se acota lo que se procesa y se AVISA de
   lo que queda fuera (nunca en silencio: lo no analizado no puede interpretarse como «sin hallazgos»). */
const INPUT_LIMITS = { urlChars:500000, urlLines:200, urlLineChars:8192, smsChars:20000, ipChars:100000, ipLines:200, netlogChars:2000000, emailChars:3000000 };
function inputTruncatedFinding(kind, original, kept){
  return { sev:'low', role:'limitation', dim:'threat', id: kind + '.input_truncated', confidence:1, evidence:{ state:'partial', original_chars:original, analyzed_chars:kept }, title:'Texto demasiado largo: solo se ha analizado una parte',
    desc:`Vigía limita lo que analiza de una vez para no bloquearse con entradas enormes (que además pueden ser hostiles). Se han analizado los primeros ${kept} de ${original} caracteres. Lo que queda fuera NO se ha examinado: la ausencia de hallazgos no cubre esa parte.` };
}
const EXT_LIMITS = { timeoutMs:15000, maxBytes:2*1024*1024, maxString:20000, maxArray:2000, maxDepth:14, maxNodes:60000 };
function extError(code, message, extra){ const e = new Error(message); e.extCode = code; if(extra) Object.assign(e, extra); return e; }
function sanitizeExternalData(value, limits){
  const L = Object.assign({}, EXT_LIMITS, limits || {}); const st = { nodes:0, truncated:false };
  const walk = (v, depth) => {
    if(++st.nodes > L.maxNodes){ st.truncated = true; return null; }
    if(v === null || typeof v === 'boolean') return v;
    if(typeof v === 'number') return Number.isFinite(v) ? v : null;
    if(typeof v === 'string'){ if(v.length > L.maxString){ st.truncated = true; return v.slice(0, L.maxString); } return v; }
    if(depth >= L.maxDepth){ st.truncated = true; return null; }
    if(Array.isArray(v)){ if(v.length > L.maxArray){ st.truncated = true; v = v.slice(0, L.maxArray); } return v.map(x => walk(x, depth + 1)); }
    if(typeof v === 'object'){ const out = {}; for(const k of Object.keys(v)){ if(k === '__proto__' || k === 'constructor' || k === 'prototype') continue; out[k] = walk(v[k], depth + 1); } return out; }
    return null;
  };
  return { data: walk(value, 0), truncated: st.truncated };
}
/* v215 — redirecciones: por defecto el navegador NO las sigue (redirect:'error'). Antes se usaba redirect:'follow' y solo se comprobaba
   DESPUÉS que el destino final fuese HTTPS: eso no impide que la petición ya hubiera salido hacia un destino no previsto. La única
   excepción es un proveedor marcado followRedirects en el registro (rdap.org: su función es redirigir al registro autoritativo).
   Limitación del navegador: un rechazo por redirección es indistinguible, desde JavaScript, de un fallo de red o de CORS. */
async function fetchExternalText(url, opts){
  opts = opts || {};
  let u; try{ u = new URL(url); }catch(_){ throw extError('invalid_url', 'URL de consulta no válida'); }
  if(u.protocol !== 'https:') throw extError('insecure_protocol', 'Solo se permiten consultas HTTPS');
  if(u.username || u.password) throw extError('invalid_url', 'URL de consulta con credenciales no permitida');
  const provId = await guardExternalRequest(u.href, opts); // v209: Centro de privacidad — proveedor del registro + consentimiento (o error con extCode)
  const followRedirects = !!(EXTERNAL_PROVIDERS[provId] && EXTERNAL_PROVIDERS[provId].followRedirects === true);
  const max = opts.maxBytes || EXT_LIMITS.maxBytes;
  const op = opts.op || null;
  const ctl = new AbortController(); let timedOut = false;
  const entry = { ctl, id: provId, op, revoked: null };
  _privActive.add(entry);
  const dropped = () => extError('revoked', 'se revocó el permiso, se borraron los datos o se canceló la comprobación: la respuesta se descarta y no se muestra');
  const timer = setTimeout(() => { timedOut = true; ctl.abort(); }, opts.timeoutMs || EXT_LIMITS.timeoutMs);
  if(opts.signal){ if(opts.signal.aborted) ctl.abort(); else opts.signal.addEventListener('abort', () => ctl.abort(), { once:true }); }
  if(op){ if(op.ctl.signal.aborted) ctl.abort(); else op.ctl.signal.addEventListener('abort', () => ctl.abort(), { once:true }); }
  try{
    if(op && !ctl.signal.aborted) op.fetchStarted = true;
    const res = await fetch(u.href, { method: opts.method || 'GET', headers: opts.headers, body: opts.body, signal: ctl.signal, credentials:'omit', referrerPolicy:'no-referrer', redirect: followRedirects ? 'follow' : 'error', cache: opts.cache });   // v232: opts.cache (p. ej. 'no-store' en Pwned Passwords); sin valor = comportamiento anterior
    if(entry.revoked) throw dropped();
    if(res.url){
      let ru = null; try{ ru = new URL(res.url); }catch(_){ ru = null; }
      if(!ru || ru.protocol !== 'https:') throw extError('insecure_redirect', 'La respuesta procede de un destino no HTTPS');
      if(followRedirects && res.redirected && privInternalHostReason(ru.hostname)) throw extError('insecure_redirect', 'La respuesta procede de un destino no público');
    }
    if(!res.ok) throw extError('http', 'HTTP ' + res.status + ((opts.statusHints && opts.statusHints[res.status]) || ''), { status: res.status });
    const cl = Number(res.headers.get('content-length')); if(Number.isFinite(cl) && cl > max) throw extError('too_large', 'La respuesta supera el tamaño máximo admitido');
    let text;
    if(res.body && res.body.getReader){
      const reader = res.body.getReader(); const dec = new TextDecoder('utf-8'); let size = 0; text = '';
      for(;;){
        const { done, value } = await reader.read(); if(done) break;
        if(entry.revoked){ try{ await reader.cancel(); }catch(_){} throw dropped(); }
        size += value.byteLength; if(size > max){ try{ await reader.cancel(); }catch(_){} throw extError('too_large', 'La respuesta supera el tamaño máximo admitido'); }
        text += dec.decode(value, { stream:true });
      }
      text += dec.decode();
    }else{
      text = await res.text(); if(text.length > max) throw extError('too_large', 'La respuesta supera el tamaño máximo admitido');
    }
    if(entry.revoked || (op && !privOpAlive(op))) throw dropped();   // respuesta tardía: no repuebla resultados borrados
    return text;
  }catch(err){
    if(entry.revoked && !(err && err.extCode === 'revoked')) throw dropped();
    if(err && err.name === 'AbortError'){ const e = new Error(timedOut ? 'tiempo de espera agotado' : 'consulta cancelada'); e.name = 'AbortError'; e.extCode = timedOut ? 'timeout' : 'aborted'; throw e; }
    throw err;
  }finally{ clearTimeout(timer); _privActive.delete(entry); }
}
async function fetchExternalJson(url, opts){
  const text = await fetchExternalText(url, opts);
  let parsed; try{ parsed = JSON.parse(text); }catch(_){ throw extError('not_json', 'La respuesta no es JSON válido'); }
  if(parsed === null || typeof parsed !== 'object') throw extError('unexpected_shape', 'La respuesta tiene una forma inesperada');
  return sanitizeExternalData(parsed, opts && opts.limits).data;
}
/* Enlace http(s) seguro para usar en un href: devuelve la URL normalizada o null. Rechaza cualquier otro esquema
   (javascript:, data:, intent:...), credenciales incrustadas, caracteres de control y, si se indica, hosts no previstos. */
function safeHttpUrl(value, opts){
  opts = opts || {};
  if(typeof value !== 'string') return null;
  const s = value.trim(); if(!s || s.length > 2048 || /[\u0000-\u001f\u007f\s]/.test(s)) return null;
  let u; try{ u = new URL(s); }catch(_){ return null; }
  if(u.protocol !== 'https:' && !(opts.allowHttp && u.protocol === 'http:')) return null;
  if(u.username || u.password) return null;
  if(opts.hosts && !opts.hosts.some(x => u.hostname === x || u.hostname.endsWith('.' + x))) return null;
  return u.href;
}
function pickScalars(obj, maxLen){
  const out = {}; if(!obj || typeof obj !== 'object' || Array.isArray(obj)) return out;
  for(const k of Object.keys(obj)){ if(k === '__proto__' || k === 'constructor' || k === 'prototype') continue; const v = obj[k];
    if(typeof v === 'string') out[k] = v.slice(0, maxLen || 300); else if(typeof v === 'number' && Number.isFinite(v)) out[k] = v; else if(typeof v === 'boolean') out[k] = v; }
  return out;
}
/* Respuesta DNS-over-HTTPS (formato JSON de Cloudflare): Status entero válido; Answer/Authority solo con registros
   bien formados (type entero, data cadena); banderas booleanas reales. Lo demás se descarta. */
function validateDohResponse(j){
  if(!j || typeof j !== 'object' || Array.isArray(j) || !Number.isInteger(j.Status) || j.Status < 0 || j.Status > 23) throw extError('bad_dns_shape', 'Respuesta DNS no válida');
  const rrs = a => Array.isArray(a) ? a.filter(r => r && typeof r === 'object' && Number.isInteger(r.type) && typeof r.data === 'string').map(r => ({ name: typeof r.name === 'string' ? r.name : '', type: r.type, TTL: Number.isFinite(r.TTL) ? r.TTL : 0, data: r.data })) : [];
  const out = { Status: j.Status, TC: j.TC === true, RD: j.RD === true, RA: j.RA === true, AD: j.AD === true, CD: j.CD === true, Answer: rrs(j.Answer), Authority: rrs(j.Authority) };
  if(typeof j.Comment === 'string') out.Comment = j.Comment.slice(0, 500); else if(Array.isArray(j.Comment)) out.Comment = j.Comment.filter(x => typeof x === 'string').slice(0, 10).map(x => x.slice(0, 500));
  return out;
}
async function lookupDnsRecordType(domain, type, op){
  return validateDohResponse(await fetchExternalJson(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`, { op, headers:{ accept:'application/dns-json' } }));
}
async function lookupRdap(domain, op){
  return fetchExternalJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { op, statusHints:{ 404:' (dominio no encontrado en RDAP)' } });
}
/* Auditoría del experto (IP, punto D): "abuse contact / WHOIS de IP" como enriquecimiento real, no
   solo enlaces manuales. RDAP para bloques de IP funciona igual que para dominios: rdap.org hace de
   bootstrap y redirige automáticamente al registro regional correcto (ARIN/RIPE/APNIC/LACNIC/
   AFRINIC) según a quién pertenezca el bloque — mismo mecanismo keyless ya usado para RDAP de
   dominios, sin necesidad de saber de antemano qué RIR consultar. */
async function lookupIpRdap(ip, op){
  return fetchExternalJson(`https://rdap.org/ip/${encodeURIComponent(ip)}`, { op, statusHints:{ 404:' (bloque no encontrado en RDAP)' } });
}
function extractVcardNameEmail(entity){
  if(!entity) return null;
  let name = null, email = null;
  const vcard = entity.vcardArray;
  if(Array.isArray(vcard) && Array.isArray(vcard[1])){
    const fnField = vcard[1].find(f=>f[0]==='fn'); if(fnField) name = fnField[3];
    const emailField = vcard[1].find(f=>f[0]==='email'); if(emailField) email = emailField[3];
  }
  if(!name) name = entity.handle || null;
  return (name||email) ? { name, email } : null;
}
// El contacto de abuso/registrante puede venir suelto al nivel superior de "entities", o anidado
// dentro de las entidades hijas de otra entidad (patrón habitual en respuestas de RIPE/ARIN) — se
// busca en ambos sitios antes de darlo por ausente.
function findRdapEntityByRole(entities, role){
  for(const ent of (entities||[])){
    if((ent.roles||[]).includes(role)) return ent;
  }
  for(const ent of (entities||[])){
    if(Array.isArray(ent.entities)){
      const nested = ent.entities.find(e2=>(e2.roles||[]).includes(role));
      if(nested) return nested;
    }
  }
  return null;
}
function parseIpRdapResponse(data){
  const entities = data.entities || [];
  const abuse = extractVcardNameEmail(findRdapEntityByRole(entities, 'abuse'));
  const registrant = extractVcardNameEmail(findRdapEntityByRole(entities, 'registrant'))
    || extractVcardNameEmail(findRdapEntityByRole(entities, 'administrative'))
    || extractVcardNameEmail(findRdapEntityByRole(entities, 'technical'));
  const events = data.events || [];
  const regEvent = events.find(e=>e.eventAction==='registration') || events.find(e=>e.eventAction==='last changed');
  const cidr0 = Array.isArray(data.cidr0_cidrs) ? data.cidr0_cidrs[0] : null;
  const cidr = cidr0 ? `${cidr0.v4prefix||cidr0.v6prefix}/${cidr0.length}` : (data.startAddress && data.endAddress ? `${data.startAddress} - ${data.endAddress}` : null);
  return { networkName: data.name||null, handle: data.handle||null, cidr, country: data.country||null, type: data.type||null, registrationDate: regEvent?regEvent.eventDate:null, abuse, registrant };
}
function analyzeIpRdapInfo(info){
  const findings = [];
  findings.push({sev:'ok', dim:'authenticity', id:'ip.rdap_network', confidence:1, evidence:{networkName:info.networkName, handle:info.handle, cidr:info.cidr, country:info.country, type:info.type, registrationDate:info.registrationDate}, title:`Bloque: ${info.networkName||info.handle||'desconocido'}${info.cidr?` (${info.cidr})`:''}`, desc:`${info.type?`Tipo de asignación: ${info.type}. `:''}${info.country?`País: ${info.country}. `:''}${info.registrationDate?`Registrado: ${info.registrationDate.slice(0,10)}.`:'Sin fecha de registro disponible.'}`});
  if(info.abuse){
    findings.push({sev:'ok', dim:'authenticity', id:'ip.rdap_abuse_contact', confidence:1, evidence:info.abuse, title:'Contacto de abuso (abuse contact)', basic:'Este es el canal oficial para reportar actividad maliciosa (phishing, spam, escaneos) asociada a esta IP.', desc:`${info.abuse.name||'Sin nombre'}${info.abuse.email?` — ${info.abuse.email}`:''}.`});
  } else {
    findings.push({sev:'low', dim:'authenticity', id:'ip.rdap_no_abuse_contact', confidence:0.6, evidence:{}, title:'Sin contacto de abuso publicado', desc:'El registro RDAP de este bloque no incluye un contacto de abuso explícito. No es necesariamente inusual (algunos bloques pequeños o antiguos no lo declaran), pero dificulta reportar actividad maliciosa por esta vía.'});
  }
  if(info.registrant){
    findings.push({sev:'ok', dim:'authenticity', id:'ip.rdap_registrant', confidence:1, evidence:info.registrant, title:'Registrante del bloque', desc:`${info.registrant.name||'Sin nombre'}${info.registrant.email?` — ${info.registrant.email}`:''}. Quién tiene asignado el bloque no dice nada por sí solo sobre si esta IP concreta está comprometida — sigue haciendo falta comprobar reputación en las fuentes externas.`});
  }
  return findings;
}
function parseRdapResponse(data){
  const events = data.events || [];
  const reg = events.find(e=>e.eventAction==='registration');
  const exp = events.find(e=>e.eventAction==='expiration');
  const registrarEntity = (data.entities||[]).find(e=>(e.roles||[]).includes('registrar'));
  let registrarName = null;
  if(registrarEntity){
    const vcard = registrarEntity.vcardArray;
    if(Array.isArray(vcard) && Array.isArray(vcard[1])){
      const fnField = vcard[1].find(f=>f[0]==='fn');
      if(fnField) registrarName = fnField[3];
    }
    if(!registrarName) registrarName = registrarEntity.handle || null;
  }
  const nameservers = (data.nameservers||[]).map(ns=>ns.ldhName).filter(Boolean);
  return { registrationDate: reg?reg.eventDate:null, expirationDate: exp?exp.eventDate:null, registrar: registrarName, status: data.status||[], nameservers };
}

/* Auditoría del experto (URL, punto F): Certificate Transparency. Ya existía un enlace manual a
   crt.sh; se consulta automáticamente (opt-in) para construir un perfil real: cuántos certificados
   existen, qué nombres (SANs) cubren, subdominios descubiertos, recencia del más reciente, y si
   algún nombre descubierto imita a una marca conocida. */
async function lookupCrtSh(query, signal){
  // v208: lectura acotada (25 MB; crt.sh devuelve respuestas grandes para marcas populares) y con tiempo máximo.
  const text = await fetchExternalText(`https://crt.sh/?q=${encodeURIComponent(query)}&output=json`, { op, signal, maxBytes: 25*1024*1024, timeoutMs: 60000 });
  // crt.sh puede devolver el cuerpo vacío cuando no hay resultados, y en respuestas muy grandes a
  // veces concatena objetos sin el separador de array — se parsea de forma tolerante en ambos casos.
  if(!text.trim()) return [];
  let parsed;
  try{ parsed = JSON.parse(text); }
  catch(e){
    try{ parsed = JSON.parse('['+text.trim().replace(/}\s*{/g,'},{')+']'); }
    catch(e2){ throw extError('unexpected_shape', 'respuesta de crt.sh no interpretable'); }
  }
  if(!Array.isArray(parsed)) throw extError('unexpected_shape', 'respuesta de crt.sh con forma inesperada');
  const clean = sanitizeExternalData(parsed, { maxArray: 50000, maxString: 8000, maxNodes: 900000, maxDepth: 4 }).data;
  return clean.filter(e => e && typeof e === 'object' && !Array.isArray(e));
}
function parseCrtShEntries(rawEntries){
  const certs = [];
  const seen = new Set();
  for(const entry of (rawEntries||[])){
    const key = String(entry.id != null ? entry.id : (entry.serial_number||JSON.stringify(entry)));
    if(seen.has(key)) continue;
    seen.add(key);
    const names = (entry.name_value||'').split('\n').map(n=>n.trim().toLowerCase()).filter(Boolean);
    certs.push({
      id: entry.id != null ? entry.id : null,
      issuer: entry.issuer_name || null,
      commonName: (entry.common_name||'').toLowerCase(),
      names,
      notBefore: entry.not_before || null,
      notAfter: entry.not_after || null,
      entryTimestamp: entry.entry_timestamp || null,
    });
  }
  return certs;
}
function analyzeCtProfile(domain, certs){
  const findings = [];
  if(!certs.length){
    findings.push({sev:'low', dim:'authenticity', id:'ct.no_certificates_found', confidence:1, evidence:{domain}, title:'Sin certificados en Certificate Transparency', desc:'No se ha encontrado ningún certificado TLS público para este dominio en los registros de Certificate Transparency. Puede que use un certificado autofirmado, que sea muy reciente y aún no se haya propagado a los logs, o que sencillamente no use HTTPS.'});
    return { findings, certs, allNames:[], subdomains:[] };
  }
  const allNames = [...new Set(certs.flatMap(c=>c.names))].sort();
  const subdomains = allNames.filter(n=>n!==domain && n.endsWith('.'+domain) && !n.startsWith('*.'));
  const otherNames = allNames.filter(n=>n!==domain && !n.endsWith('.'+domain) && !n.startsWith('*.'));

  findings.push({sev:'ok', dim:'authenticity', id:'ct.certificate_count', confidence:1, evidence:{count:certs.length, names:allNames.length}, title:`${certs.length} certificado(s) TLS encontrado(s) en Certificate Transparency`, desc:`Cubren ${allNames.length} nombre(s) distinto(s) en total (dominio, subdominios y variantes).`});

  if(subdomains.length) findings.push({sev:'low', dim:'authenticity', id:'ct.subdomains_discovered', confidence:1, evidence:{count:subdomains.length, subdomains:subdomains.slice(0,50)}, title:`${subdomains.length} subdominio(s) descubierto(s) vía certificados`, desc: subdomains.slice(0,20).join(', ') + (subdomains.length>20?`, y ${subdomains.length-20} más…`:'')});

  const byRecency = certs.filter(c=>c.entryTimestamp).sort((a,b)=> new Date(b.entryTimestamp) - new Date(a.entryTimestamp));
  if(byRecency.length){
    const newest = byRecency[0];
    const days = Math.floor((Date.now() - new Date(newest.entryTimestamp).getTime())/86400000);
    findings.push({sev: days<7?'med':'ok', dim:'authenticity', id:'ct.most_recent_certificate', confidence:1, evidence:{entryTimestamp:newest.entryTimestamp, days}, title:`Certificado más reciente: hace ${days} día(s)`, desc:`Emitido el ${newest.entryTimestamp} por ${newest.issuer||'emisor desconocido'}. Un certificado reciente no es sospechoso por sí solo (renovar es rutina, y servicios como Let's Encrypt emiten en minutos); importa más si además el dominio es recién registrado (ver RDAP más arriba) y este es su PRIMER certificado.`});
    if(certs.length>1){
      const oldest = byRecency[byRecency.length-1];
      findings.push({sev:'ok', dim:'authenticity', id:'ct.first_certificate_seen', confidence:1, evidence:{entryTimestamp:oldest.entryTimestamp}, title:`Primer certificado visto: ${oldest.entryTimestamp.slice(0,10)}`, desc:'Fecha del certificado más antiguo encontrado para este dominio. Es una segunda forma, independiente de RDAP, de estimar desde cuándo el dominio está realmente en uso con HTTPS.'});
    }
  }

  // Nombres descubiertos (subdominios u otras variantes cubiertas por los mismos certificados) que
  // imitan a una marca DISTINTA de la que pueda tener este propio dominio — señal real de que esta
  // infraestructura aloja (o alojó) una página de phishing bajo un nombre concreto.
  //
  // Corrección real (documento del experto "Corrección de CT — falsos positivos v191", v192): antes
  // se aceptaba CUALQUIER `rel.state==='THIRD_PARTY_DOMAIN'`, sin comprobar `bounded`/`location` —
  // así, un nombre legítimo sin relación con la marca ("applecare.example.com", "pineapple.example.
  // com") generaba 'high' aquí, exactamente el mismo falso positivo que ya se había corregido en el
  // motor de URL (v191) pero que CT nunca heredó porque tenía su propio criterio duplicado. Ahora se
  // usa `isStrongBrandMatch()` — el mismo criterio único que usa `analyzeSingleUrl()` — así que
  // ambos módulos quedan sincronizados por construcción, no por coincidencia.
  const brandLikeNames = [];
  for(const name of [...subdomains, ...otherNames]){
    const rel = classifyDomainBrandRelationship(name);
    if(isStrongBrandMatch(rel)){
      brandLikeNames.push({ name, brand: rel.brand, state: rel.state });
    }
  }
  if(brandLikeNames.length){
    const brandsFound = [...new Set(brandLikeNames.map(b=>b.brand))];
    findings.push({sev:'high', dim:'threat', id:'ct.brand_like_names_found', confidence:0.7, evidence:{items:brandLikeNames.slice(0,20)}, title:`${brandLikeNames.length} nombre(s) descubierto(s) que imitan una marca conocida`, basic:`Entre los nombres cubiertos por los certificados de esta web hay alguno que se parece a ${brandsFound.join(', ')}, sin ser esa marca.`, eli5:'Es como descubrir que, además de la puerta principal, este edificio tiene una puerta trasera con el cartel de otra empresa pegado encima.', desc: brandLikeNames.slice(0,10).map(b=>`"${b.name}" se parece a "${b.brand}"`).join('; ')});
  }

  return { findings, certs, allNames, subdomains };
}
// "Dominios hermanos": si el dominio analizado ya coincide con una marca conocida, busca en
// Certificate Transparency otros dominios (no relacionados con el oficial) que mencionen esa misma
// marca — el ejemplo típico del experto: paypal-login.example, paypal-security.example,
// paypal-verification.example descubiertos a partir de analizar solo uno de ellos. Consulta
// deliberadamente más pesada (comodín amplio "%marca%"), así que se limita el volumen procesado y
// se aplica un timeout defensivo para marcas muy populares.
async function findBrandSiblingDomains(brand, excludeDomain, signal, op){
  const raw = await lookupCrtSh('%'+brand+'%', signal);
  const certs = parseCrtShEntries(raw.slice(0, 3000));
  const allNames = [...new Set(certs.flatMap(c=>c.names))];
  // Corrección real (documento del experto "Corrección de CT — falsos positivos v191", v192):
  // antes se usaba `name.includes(brand)` — una substring cruda, sin ningún límite de palabra ni
  // noción de dominio registrable. Eso es exactamente lo que hacía que "appleseedfarms.com" o
  // "pineapple-cafe.net" contaran como "dominio hermano" de Apple solo por la coincidencia de
  // letras. Ahora se evalúa el dominio registrable real del candidato con
  // classifyDomainBrandRelationship() (la misma función que usa el motor de URL) y se exige
  // `isStrongBrandMatch()` — el mismo criterio único ya usado en analyzeSingleUrl() y en
  // analyzeCtProfile() más arriba. Se comprueba además `rel.brand===brand`: classifyDomainBrandRelationship()
  // recorre TODAS las marcas y devuelve la primera que encaje, así que sin esta comprobación un
  // nombre podría descartarse (o aceptarse) por una marca distinta a la que se está buscando.
  return allNames.filter(name=>{
    if(name.startsWith('*.')) return false;
    const rel = classifyDomainBrandRelationship(name);
    if(!rel || rel.brand !== brand || !isStrongBrandMatch(rel)) return false;
    if(naiveRootDomain(name) === naiveRootDomain(excludeDomain)) return false;
    if(isKnownOfficialDomain(name, brand)) return false;
    return true;
  });
}
function analyzeSiblingDomains(brand, siblings){
  if(!siblings.length){
    return [{sev:'ok', dim:'authenticity', id:'ct.no_sibling_domains', confidence:0.5, evidence:{brand}, title:`Sin otros dominios con "${brand}" encontrados en Certificate Transparency`, desc:'No es una garantía (depende de qué certificados existan públicamente), pero no ha aparecido ningún otro dominio distinto que mencione esta marca.'}];
  }
  const uniqueRoots = [...new Set(siblings.map(s=>naiveRootDomain(s)))];
  return [{sev:'high', dim:'threat', id:'ct.sibling_domains_found', confidence:0.6, evidence:{brand, count:uniqueRoots.length, samples:uniqueRoots.slice(0,25)}, title:`${uniqueRoots.length} dominio(s) distinto(s) mencionan "${brand}" en sus certificados`, basic:`Se han encontrado otras webs, no relacionadas con la oficial, que también incluyen "${brand}" en su nombre — un patrón típico de campañas de phishing que registran varias variantes de la misma marca a la vez.`, eli5:'Es como encontrar varias tiendas falsas distintas usando el mismo logo copiado — normalmente son obra del mismo grupo, no coincidencias sueltas.', desc: uniqueRoots.slice(0,15).join(', ') + (uniqueRoots.length>15?`, y ${uniqueRoots.length-15} más…`:'') + '. Esta lista puede incluir dominios legítimos que mencionan la marca con normalidad (afiliados, prensa, foros) junto a dominios de phishing reales — revísalos individualmente antes de sacar conclusiones.'}];
}

/* Auditoría del experto (URL, punto G): "reputación opcional realmente integrada", pero sin romper
   la filosofía ya elogiada de no fingir una base reputacional que no existe. VirusTotal, Google
   Safe Browsing y AbuseIPDB requieren todos una clave de API de pago/registro — Vigía no pide claves
   ni las guarda (principio de diseño "sin registro/API key"), así que automatizarlos de verdad no es
   honesto sin una: se quedan como enlace manual, con la razón explicada en vez de fingir que se
   consultaron. Lo que SÍ es keyless y real: listas DNSBL públicas (consultadas por DNS normal, igual
   que el resto del perfil DNS) y la búsqueda pública de escaneos ya existentes en urlscan.io (su
   API de búsqueda no exige clave; solo ENVIAR una URL nueva a escanear la exige). El resultado se
   muestra siempre en su propio bloque "Evidencia externa", nunca mezclado con los hallazgos de
   heurística local ni con el veredicto/puntuación inicial (mismo patrón ya usado para DNS/RDAP y
   Certificate Transparency: estos botones solo rellenan su propia caja, después de que el veredicto
   ya se calculó).
   Códigos de retorno DNSBL: se interpreta solo "listado sí/no" con fiabilidad; el significado exacto
   del último octeto varía de una lista a otra (spam/phishing/malware/botnet...), así que se muestra
   el código bruto en vez de adivinar una categoría concreta que podría ser incorrecta. */
/* v208 — interpretación DNSBL en CUATRO estados, no dos:
   listed         → la lista devolvió un código A de listado (127.0.0.0/8) que no es una respuesta operativa.
   not_listed     → NXDOMAIN (o NOERROR sin registros): la lista no contiene el nombre/IP consultado.
   indeterminate  → hubo respuesta pero NO se puede leer como listado ni como no listado: código operativo del proveedor
                    (consulta rechazada, resolutor público bloqueado, límite superado), dirección fuera de 127.0.0.0/8
                    (resolutor con redirección o lista no estándar), sin registro A interpretable, o un «no listado»
                    que no se puede avalar porque la lista no contestó a su entrada de prueba.
   error          → fallo del resolutor (SERVFAIL, REFUSED...), red, tiempo agotado o respuesta mal formada.
   Hasta v207 CUALQUIER respuesta A se contaba como «listado» (severidad alta) y cualquier Status distinto de 0 (incluidos
   SERVFAIL/REFUSED) como «no listado». Spamhaus documenta que responde 127.255.255.254 a las consultas hechas a través
   de resolutores públicos (Cloudflare incluido) y 127.255.255.255 al superar el límite: eso NO es un listado.
   Proveedores: SORBS se ELIMINA (servicio dado de baja; sus consultas ya no significan nada). Spamhaus ZEN/DBL se
   mantienen pero, vía un resolutor público, lo esperable es «no concluyente» (se muestra tal cual, sin fingir). SURBL multi
   se mantiene. «Activo» se comprueba en cada consulta con una ENTRADA DE PRUEBA fija de la propia lista (sin datos del
   usuario) solo cuando el resultado habría sido «no listado» (un «no listado» de una zona caída sería un falso
   negativo); si la lista no tiene entrada de prueba conocida, el «no listado» se muestra como NO avalado.
   No se verificó contra red real en este entorno: lo documentado aquí es el comportamiento de los proveedores según su
   documentación; el código lo trata de forma conservadora (ante la duda, no concluyente). Códigos de retorno: se muestran
   en bruto; el significado del último octeto varía entre listas. */
const DNSBL_LISTS = [
  { name:'Spamhaus ZEN', suffix:'zen.spamhaus.org', type:'ip',     refusalPrefixes:['127.255.255.'], refusalCodes:[],              canary:{ name:'2.0.0.127.zen.spamhaus.org', expect:/^127\.0\.0\.\d{1,3}$/ } },
  { name:'Spamhaus DBL', suffix:'dbl.spamhaus.org', type:'domain', refusalPrefixes:['127.255.255.'], refusalCodes:['127.0.1.255'], canary:{ name:'dbltest.com.dbl.spamhaus.org', expect:/^127\.0\.1\.\d{1,3}$/ } },
  { name:'SURBL multi',  suffix:'multi.surbl.org',  type:'domain', refusalPrefixes:[],               refusalCodes:['127.0.0.1'],   canary:null },
];
function interpretDnsblResponse(list, res){
  if(!res || typeof res !== 'object' || !Number.isInteger(res.Status)) return { state:'error', codes:[], reason:'respuesta DNS no válida' };
  if(res.Status === 3) return { state:'not_listed', codes:[], reason:'NXDOMAIN' };
  if(res.Status !== 0) return { state:'error', codes:[], reason:'el resolutor DNS respondió con el código ' + res.Status };
  const rrs = Array.isArray(res.Answer) ? res.Answer : [];
  if(!rrs.length) return { state:'not_listed', codes:[], reason:'NODATA' };
  const codes = [...new Set(rrs.filter(a => a && a.type === 1 && typeof a.data === 'string').map(a => a.data.trim()))];
  if(!codes.length) return { state:'indeterminate', codes:[], reason:'la respuesta no contiene ningún registro A interpretable' };
  const outside = codes.filter(c => !isValidIPv4(c) || c.split('.')[0] !== '127');
  if(outside.length) return { state:'indeterminate', codes, reason:'respuesta fuera de 127.0.0.0/8 (' + outside.slice(0,3).join(', ') + '): un listado DNSBL siempre responde dentro de ese rango, así que puede ser un resolutor que redirige o una lista no estándar' };
  const refused = codes.filter(c => (list.refusalCodes || []).includes(c) || (list.refusalPrefixes || []).some(p => c.startsWith(p)));
  if(refused.length) return { state:'indeterminate', codes, reason:'código operativo del proveedor (' + refused.join(', ') + '), no un listado: el proveedor rechazó la consulta (resolutor público, límite de consultas o consulta mal formada)' };
  return { state:'listed', codes, reason:'' };
}
async function checkDnsblLists(host, op){
  const h = String(host || '').trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  const skip = reason => [{ list:'Listas DNSBL', listType:'none', state:'indeterminate', codes:[], reason, queried:null }];
  if(!h) return skip('no hay nombre ni IP que consultar');
  if(h.includes(':')) return skip('estas listas solo cubren direcciones IPv4 y nombres de dominio, no IPv6');
  const isIp = isValidIPv4(h);
  if(isIp){ const priv = matchPrivateIpRangeName(h); if(priv) return skip('dirección privada o reservada (' + priv + '): no se consulta ni se envía fuera'); }
  let target = h;
  if(!isIp){
    const parts = getRegistrableDomainParts(h);
    if(!h.includes('.') || parts.isPublicSuffix || !parts.registrable) return skip('el nombre no es un dominio registrable');
    target = String(parts.registrable).toLowerCase();
  }
  const checks = DNSBL_LISTS.filter(l => (l.type === 'ip') === isIp);
  return Promise.all(checks.map(async list => {
    const queried = list.type === 'ip' ? target.split('.').reverse().join('.') + '.' + list.suffix : target + '.' + list.suffix;
    const base = { list:list.name, listType:list.type, queried, target };
    try{
      let v = interpretDnsblResponse(list, await lookupDnsRecordType(queried, 'A', op));
      if(v.state === 'not_listed'){
        if(list.canary){
          let alive = false, why = '';
          try{ const cr = await lookupDnsRecordType(list.canary.name, 'A', op); const ca = cr.Status === 0 ? cr.Answer.filter(a => a.type === 1).map(a => a.data) : []; alive = ca.some(c => list.canary.expect.test(c)); if(!alive) why = ca.length ? 'respondió ' + ca.slice(0,2).join(', ') : 'no respondió'; }
          catch(e){ why = 'falló la consulta de prueba'; }
          v = alive ? Object.assign(v, { providerVerified:true }) : { state:'indeterminate', codes:[], providerVerified:false, reason:'un «no listado» no es fiable: la lista ' + why + ' en su entrada de prueba, así que no se puede confirmar que esté activa ni que acepte esta consulta' };
        } else { v.providerVerified = false; }
      }
      return Object.assign(base, v);
    }catch(err){
      if(isPrivacyBlockError(err)) throw err; // v209: sin permiso / bloqueado / modo local ≠ lista caída
      return Object.assign(base, { state:'error', codes:[], reason: (err && err.message) || 'error de red', errCode: (err && err.extCode) || null, httpStatus: (err && err.status) || null, errName: (err && err.name) || null });  // v217: el motor común distingue 429, CORS, etc.
    }
  }));
}
async function lookupUrlscanHistory(domain, op){
  const data = await fetchExternalJson(`https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(domain)}`, { op, maxBytes: 4*1024*1024 });
  /* v217: una respuesta sin «results» NO es «sin resultados»: es una forma inesperada (antes se leía como lista vacía → «sin escaneos previos»). */
  if(!data || Array.isArray(data) || !Array.isArray(data.results)) throw extError('bad_urlscan_shape', 'Respuesta de urlscan.io con forma inesperada');
  /* v208: forma validada — solo se conservan, como cadenas acotadas, la fecha de la tarea y el enlace del informe. */
  const results = Array.isArray(data.results) ? data.results.slice(0, 100).filter(r => r && typeof r === 'object').map(r => ({
    task: { time: (r.task && typeof r.task.time === 'string') ? r.task.time.slice(0, 40) : null },
    result: typeof r.result === 'string' ? r.result.slice(0, 300) : null
  })) : [];
  return { results };
}
function analyzeReputationEvidence(dnsblResults, urlscanData){
  const findings = [];
  const dnsblTypeLabel = t => t === 'ip' ? 'esta IP' : 'este dominio';
  dnsblResults.forEach(r=>{
    const q = r.queried ? ` Nombre consultado: ${r.queried}.` : '';
    if(r.state === 'listed'){
      findings.push({sev:'high', dim:'threat', id:'reputation.dnsbl_listed', confidence:0.75, evidence:{list:r.list, state:'listed', codes:r.codes, queried:r.queried||null}, title:`Listado en ${r.list}`, basic:`Esta lista de bloqueo pública (${r.list}) tiene ${dnsblTypeLabel(r.listType)} registrado en este momento.`, eli5:'Es como aparecer en la lista negra de un portero de discoteca: no dice exactamente por qué, pero confirma que alguien más ya lo marcó como problemático antes que tú.', desc:`Código(s) de retorno: ${r.codes.join(', ')}.${q} El significado exacto varía según la lista (spam, phishing, malware, red de bots...); esto es evidencia EXTERNA de un tercero (${r.list}), no un patrón calculado por Vigía.`});
    } else if(r.state === 'not_listed'){
      findings.push({sev:'ok', dim:'threat', id:'reputation.dnsbl_not_listed', confidence:0.5, evidence:{list:r.list, state:'not_listed', providerVerified:r.providerVerified===true, queried:r.queried||null}, title:`Sin listar en ${r.list}`, desc:`No aparece en esta lista de bloqueo pública en este momento.${q} ${r.providerVerified===true ? 'La lista respondió a su entrada de prueba, así que estaba activa al consultarla.' : 'Vigía no dispone de una entrada de prueba para esta lista, así que no puede confirmar que estuviera activa: este «no listado» está sin avalar.'} No es una garantía de nada (las listas cambian constantemente y no todo lo malicioso llega a aparecer en ellas), solo evidencia externa puntual.`});
    } else if(r.state === 'indeterminate'){
      findings.push({sev:'low', dim:'threat', id:'reputation.dnsbl_indeterminate', confidence:0.2, evidence:{list:r.list, state:'indeterminate', codes:r.codes||[], reason:r.reason||null, queried:r.queried||null}, title:`${r.list}: resultado no concluyente`, desc:`${r.reason || 'La respuesta no permite concluir nada.'}${q} Esto NO significa que esté listado ni que no lo esté: la consulta no ha servido para decidirlo.`});
    } else {
      findings.push({sev:'low', dim:'threat', id:'reputation.dnsbl_error', confidence:0.2, evidence:{list:r.list, state:'error', error:r.reason||null}, title:`${r.list} no disponible ahora mismo`, desc: r.reason || 'Error de red al consultar esta lista.'});
    }
  });
  if(dnsblResults.length && dnsblResults.every(r => r.state === 'indeterminate' || r.state === 'error')){
    findings.push({sev:'low', dim:'threat', id:'reputation.dnsbl_inconclusive', confidence:0.3, evidence:{state:'indeterminate', lists:dnsblResults.map(r=>r.list)}, title:'Ninguna lista DNSBL ha dado una respuesta concluyente', desc:'Ninguna de las listas consultadas ha devuelto un resultado interpretable (listado o no listado). Eso es una limitación de esta consulta, no una señal sobre el dominio ni la IP: puedes comprobarlo manualmente con los enlaces de más abajo.'});
  }
  if(urlscanData){
    const results = urlscanData.results || [];
    if(results.length){
      const mostRecent = results[0]; // urlscan.io ya devuelve ordenado por fecha descendente
      findings.push({sev:'low', dim:'threat', id:'reputation.urlscan_history_found', confidence:0.4, evidence:{count:results.length, mostRecentTime: mostRecent.task?mostRecent.task.time:null, mostRecentUrl: mostRecent.result||null}, title:`${results.length} escaneo(s) previo(s) encontrado(s) en urlscan.io`, desc:`Escaneo más reciente: ${mostRecent.task?mostRecent.task.time:'fecha desconocida'}. Esto es evidencia EXTERNA de que este dominio ya fue escaneado antes por otra persona o sistema — revisa cada informe individualmente en urlscan.io para ver su veredicto concreto; Vigía no interpreta aquí si esos escaneos fueron "limpios" o "maliciosos" para no arriesgar una lectura incorrecta de datos que no controla.`});
    } else {
      findings.push({sev:'low', dim:'threat', id:'reputation.urlscan_no_history', confidence:0.3, evidence:{}, title:'Sin escaneos previos en urlscan.io', desc:'No hay constancia pública de que este dominio se haya escaneado antes en urlscan.io. Es habitual para dominios nuevos o poco visitados; no es, por sí sola, ninguna señal en ningún sentido.'});
    }
  }
  findings.push({sev:'low', dim:'threat', id:'reputation.manual_only_sources', role:'limitation', confidence:1, evidence:{}, title:'VirusTotal, Google Safe Browsing y AbuseIPDB requieren clave de API', desc:'Estos tres servicios no ofrecen consulta automática sin registrarse y usar una clave de API de pago/gratuita. Vigía no pide ni guarda claves de API (principio de diseño de esta app), así que no se consultan automáticamente — se mantienen como enlaces manuales más abajo en vez de fingir una integración que no existe.'});
  return findings;
}
document.addEventListener('click', async (e)=>{
  const btn = e.target.closest('.ct-siblings-btn');
  if(!btn) return;
  const brand = decodeURIComponent(btn.dataset.brand);
  const domain = decodeURIComponent(btn.dataset.domain);
  const box = document.getElementById(btn.dataset.target);
  const originalText = btn.textContent;
  { const _pv = privInternalHostReason(domain); if(_pv){ if(box) box.innerHTML = privPrivateTargetHtml(_pv); return; } }
  const run = VigiaRuns.child(btn, { box, busyHtml:'<span class="spinner" aria-hidden="true"></span> buscando en crt.sh (puede tardar con marcas populares)…', label:'Certificate Transparency' });   // v234
  if(!run) return;
  const _op = run.privOp('Certificate Transparency · dominios similares a ' + brand);
  const controller = new AbortController();
  const timeoutId = setTimeout(()=>controller.abort(), 20000);
  run.onCancel(() => controller.abort());
  try{
    const siblings = await run.guard(findBrandSiblingDomains(brand, domain, controller.signal, _op));
    run.check();
    recordExternalCheck(btn.closest('.card')?.querySelector('.url-intel-btn')?.dataset.reportUid, 'url.tls', 'partial', 'Solo se buscaron dominios similares en CT; el detalle está en pantalla');
    box.innerHTML = renderFindings(analyzeSiblingDomains(brand, siblings), 'url');
  }catch(err){
    if(run.isStale(err)) return;
    box.innerHTML = renderFindings([{sev:'low', id:'ct.siblings_query_unavailable', confidence:1, evidence:{errorMessage:err.message||null}, title:'Consulta externa no disponible: búsqueda de dominios similares', desc:isPrivacyBlockError(err) ? (privBlockLead(err) + err.message + '). Esto no es una señal sobre el dominio.') : `crt.sh no ha respondido a tiempo aquí (${err.name==='AbortError'?'tardó demasiado':(err.message||'error de red')}). Puedes intentarlo de nuevo, o buscar manualmente en crt.sh.`}], 'url');
  }finally{
    clearTimeout(timeoutId);
    run.end();
  }
});

/* =========================================================================
   v211 — ScanMalware.com: consulta HISTÓRICA manual y de solo lectura (evidencia externa de un tercero).
   Qué hace: con permiso explícito (Centro de privacidad), pregunta a ScanMalware si el dominio ya tiene análisis PÚBLICOS
   previos y lee el resumen del más reciente. Qué NO hace: no envía ninguna URL para que la escaneen (ni pública, ni no listada,
   ni privada), no usa ni pide clave de API, no se ejecuta sola, no guarda nada en el historial y su resultado NUNCA entra en
   la puntuación local (se pinta en su propio bloque, igual que DNSBL/urlscan).
   Evaluación del servicio (documentación y política de privacidad oficiales, noviembre-diciembre de 2026):
   · API REST en https://scanmalware.com/api/v1; las lecturas no exigen autenticación (la clave X-API-Key es opcional y solo sube
     límites; Vigía no la admite para no custodiar secretos). Límites anónimos: 12.000 peticiones/min a /api/ y ~1 envío de escaneo/min.
   · CORS: NO verificado desde este entorno (sin red); si el navegador lo bloquea, la consulta falla con un error genérico de red y
     Vigía lo declara como «no disponible», nunca como «sin historial». El enlace manual a ScanMalware sigue disponible siempre.
   · Privacidad: registra IP y petición 14-30 días; los dominios consultados pueden entrar en una lista interna que decide qué analiza
     su propio escáner (análisis «no listados»). Los análisis PÚBLICOS se publican (incluida su URL exacta) y se difunden en redes
     sociales: por eso Vigía no envía escaneos. Por minimización se envía solo el dominio registrable, sin subdominio, ruta ni query. */
const SM_API = 'https://scanmalware.com/api/v1/';
const SM_REPORT_BASE = 'https://scanmalware.com/result/';
const SM_LIST_LIMIT = 100;            // máximo que admite el endpoint; el orden del servicio no está documentado, así que se ordena aquí
const SM_SHOW_SCANS = 5;
const SM_STALE_DAYS = 90;
const SM_LIMITS = { maxBytes: 1024 * 1024, timeoutMs: 15000 };
const SM_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SM_RISK_LEVELS = ['minimal', 'low', 'medium', 'high', 'critical'];
const SM_DAY_MS = 86400000;
const SM_NOT_QUERIED_TEXT = {
  ip_literal: 'La dirección analizada es una IP, no un nombre de dominio: este módulo solo consulta dominios.',
  non_public_name: 'El nombre analizado parece interno o no público (sin sufijo de dominio público, «.local», «.lan»…): no se envía a ningún servicio externo.',
  invalid: 'El nombre analizado no tiene forma de dominio válido: no se envía nada.'
};
/* Texto externo → texto plano acotado: sin caracteres de control ni de dirección bidireccional (que pueden disfrazar un nombre). */
function smCleanText(v, max){
  if(typeof v !== 'string') return '';
  return v.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max || 120);
}
function smParseDate(v, nowMs){
  if(typeof v !== 'string' || v.length > 40) return null;
  const t = Date.parse(v);
  if(!Number.isFinite(t) || t < Date.UTC(2020, 0, 1) || t > nowMs + SM_DAY_MS) return null;
  return t;
}
function smFmtDate(ms){ return new Date(ms).toISOString().slice(0, 16).replace('T', ' ') + ' UTC'; }
function smAgeText(ms, nowMs){
  const d = Math.max(0, Math.floor((nowMs - ms) / SM_DAY_MS));
  return d === 0 ? 'hoy' : (d === 1 ? 'hace 1 día' : 'hace ' + d + ' días');
}
/* Dominio que se enviaría: SOLO el dominio registrable (sin subdominios, ruta, parámetros ni fragmento). null si no procede. */
function smQueryDomain(host){
  const h = String(host == null ? '' : host).trim().toLowerCase().replace(/\.$/, '');
  if(!h || h.length > 253) return { ok:false, reason:'invalid' };
  const cls = (typeof atsClassifyDomain === 'function') ? atsClassifyDomain(h) : 'normal';
  if(cls === 'public_ip' || cls === 'local_ip') return { ok:false, reason:'ip_literal' };
  if(cls !== 'normal') return { ok:false, reason:'non_public_name' };
  if(!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(h)) return { ok:false, reason:'invalid' };
  if(/\.(?:local|localhost|internal|intranet|lan|home|corp|private|test|invalid|example|onion|arpa)$/.test(h)) return { ok:false, reason:'non_public_name' };
  const dp = getRegistrableDomainParts(h);
  if(!dp || dp.isPublicSuffix || !dp.registrable || dp.suffixKind === 'none' || dp.suffixKind === 'ip' || !dp.registrable.includes('.')) return { ok:false, reason:'non_public_name' };
  return { ok:true, domain: dp.registrable, host: h };
}
/* Lista de análisis del dominio (GET /domains/{dominio}/scans). Se admite array o {scans:[…]}; cada fila se valida: id UUID,
   fecha plausible, solo análisis públicos y completados. De cada URL escaneada solo se conserva el NOMBRE DE HOST (las URL de otros
   pueden llevar tokens o datos personales). Lo que no encaja se descarta y se cuenta. */
function validateScanMalwareScanList(data, nowMs){
  const arr = Array.isArray(data) ? data : ((data && typeof data === 'object' && Array.isArray(data.scans)) ? data.scans : null);
  if(!arr) throw extError('bad_scanmalware_shape', 'Respuesta de ScanMalware con forma inesperada');
  const scans = []; let ignored = 0;
  const hostOf = u => { if(typeof u !== 'string') return null; try{ return new URL(u).hostname.toLowerCase().slice(0, 253) || null; }catch(_){ return null; } };
  for(const r of arr.slice(0, SM_LIST_LIMIT + 20)){
    if(!r || typeof r !== 'object' || Array.isArray(r) || typeof r.scan_id !== 'string' || !SM_UUID_RE.test(r.scan_id)){ ignored++; continue; }
    if(typeof r.status === 'string' && r.status !== 'completed'){ ignored++; continue; }
    if(typeof r.scan_type === 'string' && r.scan_type !== 'public'){ ignored++; continue; }
    const c = smParseDate(r.completed_at, nowMs), s = smParseDate(r.submitted_at, nowMs);
    const when = c !== null ? c : s;
    if(when === null){ ignored++; continue; }
    scans.push({
      id: r.scan_id.toLowerCase(), when, host: hostOf(r.url), finalHost: hostOf(r.final_url),
      matched: Array.isArray(r.matched_on) ? r.matched_on.filter(x => x === 'url' || x === 'final_url') : [],
      title: smCleanText(r.title, 120)
    });
  }
  scans.sort((a, b) => b.when - a.when);
  return { scans, ignored, rawCount: arr.length, mayBeIncomplete: arr.length >= SM_LIST_LIMIT };
}
/* Resumen de un análisis (GET /scan/{id}/summary): debe corresponder al id pedido; solo se conservan valores acotados y tipados. */
function validateScanMalwareSummary(data, expectedId, nowMs){
  if(!data || typeof data !== 'object' || Array.isArray(data) || typeof data.scan_id !== 'string' || data.scan_id.toLowerCase() !== expectedId)
    throw extError('bad_scanmalware_shape', 'Resumen de ScanMalware no válido');
  const sv = (data.security_verdict && typeof data.security_verdict === 'object' && !Array.isArray(data.security_verdict)) ? data.security_verdict : null;
  if(!sv) throw extError('bad_scanmalware_shape', 'Resumen de ScanMalware sin veredicto');
  const raw = typeof sv.risk_level === 'string' ? sv.risk_level.trim().toLowerCase() : '';
  const pct = v => (typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 100) ? Math.round(v) : null;
  const strs = (a, n, m) => Array.isArray(a) ? a.filter(x => typeof x === 'string').slice(0, n).map(x => smCleanText(x, m)).filter(Boolean) : [];
  return {
    id: expectedId, level: SM_RISK_LEVELS.includes(raw) ? raw : 'unknown', verdict: smCleanText(sv.verdict, 40) || null,
    score: pct(sv.overall_score), confidence: pct(sv.confidence), factors: strs(sv.risk_factors, 5, 160), categories: strs(sv.threat_categories, 8, 40),
    when: smParseDate(data.completed_at, nowMs)
  };
}
async function lookupScanMalwareScans(domain, nowMs, op){
  const data = await fetchExternalJson(SM_API + 'domains/' + encodeURIComponent(domain) + '/scans?status=completed&limit=' + SM_LIST_LIMIT,
    { op, maxBytes: SM_LIMITS.maxBytes, timeoutMs: SM_LIMITS.timeoutMs, headers:{ accept:'application/json' }, statusHints:{ 404:' (el servicio respondió «no encontrado»)', 429:' (límite de peticiones del servicio)' } });
  return validateScanMalwareScanList(data, nowMs);
}
async function lookupScanMalwareSummary(id, nowMs, op){
  if(!SM_UUID_RE.test(id)) throw extError('bad_scanmalware_shape', 'Identificador de análisis no válido');
  const data = await fetchExternalJson(SM_API + 'scan/' + id.toLowerCase() + '/summary',
    { op, maxBytes: SM_LIMITS.maxBytes, timeoutMs: SM_LIMITS.timeoutMs, headers:{ accept:'application/json' }, statusHints:{ 429:' (límite de peticiones del servicio)' } });
  return validateScanMalwareSummary(data, id.toLowerCase(), nowMs);
}
function smErrorText(err){
  const manual = ' No es una señal sobre el dominio: puedes comprobarlo con el enlace manual de más abajo.';
  if(isPrivacyBlockError(err)) return privBlockLead(err) + err.message + '). Esto no es una señal sobre el dominio.';
  if(err && err.extCode === 'http' && err.status === 429) return 'ScanMalware ha limitado las peticiones (HTTP 429). Espera un momento y vuelve a intentarlo.' + manual;
  if(err && err.extCode === 'http' && err.status === 404) return 'ScanMalware respondió «no encontrado» (HTTP 404). Eso no equivale a «sin historial» y no se interpreta como tal.' + manual;
  if(err && err.extCode === 'timeout') return 'ScanMalware tardó demasiado en responder.' + manual;
  if(err && err.extCode === 'not_json' || err && err.extCode === 'unexpected_shape' || err && err.extCode === 'bad_scanmalware_shape') return 'ScanMalware devolvió una respuesta con una forma inesperada y Vigía la ha descartado entera.' + manual;
  if(err && err.name === 'TypeError') return 'El navegador no pudo completar la petición: sin conexión, bloqueo de red o política CORS del servicio (desde aquí no se puede distinguir cuál).' + manual;
  return 'No se ha podido completar la consulta (' + smCleanText((err && err.message) || 'error de red', 160) + ').' + manual;
}
function analyzeScanMalwareEvidence(c){
  const F = [];
  const base = extra => Object.assign({ provider:'ScanMalware', queried: c.domain || null, queriedAt: new Date(c.queriedAt).toISOString() }, extra);
  const limit = (id, title, desc, extra) => F.push({ sev:'low', dim:'threat', id, role:'limitation', confidence:1, evidence: base(extra || {}), title, desc });
  if(c.notQueried){
    limit('reputation.scanmalware_not_queried', 'No se ha consultado ScanMalware para este nombre', SM_NOT_QUERIED_TEXT[c.notQueried] || SM_NOT_QUERIED_TEXT.invalid, { state:'skipped', reason:c.notQueried });
    return F;
  }
  if(c.error){
    limit('reputation.scanmalware_unavailable', 'ScanMalware no disponible ahora mismo', smErrorText(c.error), { state:'unavailable', code: c.error.extCode || (c.error.name || null) });
  } else if(!c.scans.length){
    limit('reputation.scanmalware_no_public_history', 'Sin análisis públicos previos en ScanMalware',
      `ScanMalware no devuelve ningún análisis público completado de «${c.domain}» (ni de sus subdominios). Eso solo significa que no hay datos aquí: no incluye análisis no listados ni privados, el dominio puede ser nuevo o poco visitado, y la ausencia de resultados no indica que sea seguro ni peligroso.${c.ignored ? ' El servicio devolvió ' + c.ignored + ' fila(s) que Vigía descartó por no tener la forma esperada.' : ''}`,
      { state:'not_found', ignoredRows:c.ignored });
  } else {
    const latest = c.scans[0], n = c.scans.length;
    const exact = c.scans.filter(s => s.host === c.host || s.finalHost === c.host).length;
    F.push({ sev:'low', dim:'threat', id:'reputation.scanmalware_history_found', confidence:0.4,
      evidence: base({ state:'found', count:n, mayBeIncomplete:!!c.mayBeIncomplete, latestScan: smFmtDate(latest.when), exactHostScans: exact }),
      title: `${n}${c.mayBeIncomplete ? ' o más' : ''} análisis público(s) previo(s) en ScanMalware`,
      desc: `ScanMalware tiene ${n} análisis público(s) de «${c.domain}» o de sus subdominios devueltos por el servicio; el más reciente es del ${smFmtDate(latest.when)} (${smAgeText(latest.when, c.queriedAt)}). ${exact ? exact + ' corresponde(n) exactamente al nombre «' + c.host + '».' : 'Ninguno corresponde exactamente a «' + c.host + '»: son de otros nombres bajo el mismo dominio o de enlaces que acabaron aquí.'} Que exista un análisis no es, por sí solo, ninguna señal: es un dato de un tercero sobre cómo estaba esa página ese día.` });
    if(c.summary){
      const s = c.summary, when = s.when !== null ? s.when : latest.when, age = Math.floor((c.queriedAt - when) / SM_DAY_MS), stale = age > SM_STALE_DAYS;
      const high = s.level === 'high' || s.level === 'critical';
      const label = s.verdict || (s.level !== 'unknown' ? s.level : 'sin clasificar');
      F.push({ sev: high ? 'med' : 'low', dim:'threat', id:'reputation.scanmalware_verdict', confidence: high ? 0.5 : 0.35,
        evidence: base({ state:'found', scanId:s.id, scanDate: smFmtDate(when), riskLevel:s.level, providerVerdict:s.verdict, providerScore:s.score, providerConfidence:s.confidence, stale }),
        title: `ScanMalware clasificó su análisis del ${smFmtDate(when)} como «${label}»`,
        desc: `Clasificación automática del propio servicio (nivel de riesgo: ${s.level === 'unknown' ? 'no reconocido' : s.level}${s.score !== null ? '; puntuación ' + s.score + '/100 en la escala de ScanMalware, que no es una probabilidad' : ''}${s.confidence !== null ? '; confianza declarada ' + s.confidence + '%' : ''}). Es la opinión de un tercero sobre la página tal como estaba ese día, no una comprobación de Vigía: puede haber falsos positivos y falsos negativos, y el sitio pudo cambiar o ser limpiado desde entonces. Un nivel bajo no demuestra que sea seguro.${stale ? ' Ese análisis tiene más de ' + SM_STALE_DAYS + ' días.' : ''}${s.factors.length ? ' Factores que cita el servicio: ' + s.factors.join('; ') + '.' : ''}${s.categories.length ? ' Categorías: ' + s.categories.join(', ') + '.' : ''}${high ? ' Contrástalo abriendo el informe original en ScanMalware (sin visitar el sitio).' : ''}` });
    } else if(c.summaryError){
      limit('reputation.scanmalware_summary_unavailable', 'No se pudo leer el resumen del análisis más reciente', 'Se encontró la lista de análisis, pero no su clasificación. ' + smErrorText(c.summaryError), { state:'unavailable', code: c.summaryError.extCode || (c.summaryError.name || null) });
    }
  }
  limit('reputation.scanmalware_limitations', 'Qué no cubre esta consulta a ScanMalware',
    'Solo consulta análisis PÚBLICOS ya existentes: no se lanza ningún escaneo nuevo, no se ven los no listados ni los privados y no se evalúa la URL completa (ruta ni parámetros), solo el dominio. Cada análisis es una foto de un día concreto y su clasificación es automática (puede incluir un análisis asistido por IA del propio servicio). Vigía ordena por fecha lo que el servicio devuelve (hasta ' + SM_LIST_LIMIT + ' filas); el orden del servicio no está documentado' + (c.mayBeIncomplete ? ' y esta lista llegó al máximo, así que puede faltar algún análisis más reciente' : '') + '. Se usa sin clave de API (límites anónimos). Este resultado nunca se suma a la puntuación local.',
    { state:'partial' });
  return F;
}
function renderScanMalwareMeta(c){
  const row = (k, v) => `<div class="assess-row"><span>${escapeHtml(k)}</span><span>${v}</span></div>`;
  const rows = [row('Proveedor', 'ScanMalware.com (tercero, ajeno a Vigía)'), row('Consulta realizada', escapeHtml(smFmtDate(c.queriedAt)))];
  if(c.domain) rows.push(row('Dato enviado', '<code>' + escapeHtml(c.domain) + '</code> (solo el dominio)'));
  if(c.scans && c.scans.length){
    const latest = c.scans[0];
    rows.push(row('Análisis más reciente', escapeHtml(smFmtDate(latest.when)) + ' · ' + escapeHtml(smAgeText(latest.when, c.queriedAt)) + (SM_UUID_RE.test(latest.id) ? ' · <a href="' + SM_REPORT_BASE + latest.id + '" target="_blank" rel="noopener noreferrer" data-vg-nav="info">abrir informe ↗</a>' : '')));
    if(c.summary) rows.push(row('Resultado del servicio', escapeHtml(c.summary.verdict || c.summary.level) + ' (nivel: ' + escapeHtml(c.summary.level) + ')'));
    const more = c.scans.slice(0, SM_SHOW_SCANS).map(s => '<li>' + escapeHtml(smFmtDate(s.when)) + (s.host ? ' · <code>' + escapeHtml(s.host) + '</code>' : '') + (s.title ? ' · «' + escapeHtml(s.title) + '»' : '') + '</li>').join('');
    rows.push(`<div class="assess-lim"><b>Análisis devueltos</b> (los ${Math.min(SM_SHOW_SCANS, c.scans.length)} más recientes de ${c.scans.length}; el texto procede de las páginas analizadas, no de Vigía):<ul>${more}</ul></div>`);
  } else if(!c.notQueried && !c.error){
    rows.push(row('Resultado del servicio', 'sin análisis públicos'));
  }
  rows.push(row('Fuente de la evidencia', 'Reputación de un tercero'));
  return '<div class="assess-panel"><h3>ScanMalware · ficha de la consulta</h3>' + rows.join('') + '</div>';
}
/* Consulta completa: elegibilidad → consentimiento (Centro de privacidad) → lista → resumen del más reciente. Un error de PRIVACIDAD
   (sin permiso, bloqueado, modo local) se propaga; el resto se convierte en «no disponible», nunca en «sin historial». */
async function runScanMalwareLookup(host, nowMs){
  nowMs = Number.isFinite(nowMs) ? nowMs : Date.now();
  const ctx = { host: String(host || '').toLowerCase().replace(/\.$/, ''), domain:null, queriedAt:nowMs, scans:[], ignored:0, mayBeIncomplete:false, summary:null, summaryError:null, error:null, notQueried:null };
  const q = smQueryDomain(host);
  if(!q.ok){ ctx.notQueried = q.reason; return { ctx, findings: analyzeScanMalwareEvidence(ctx) }; }
  ctx.domain = q.domain; ctx.host = q.host;
  const warnings = ['Solo se envía el dominio registrable' + (q.host !== q.domain ? ' («' + q.domain + '», no «' + q.host + '»)' : '') + ': nunca la ruta, los parámetros, el fragmento ni credenciales de la URL.',
    'Es una consulta de solo lectura: Vigía no envía ninguna URL para que la escaneen.',
    'ScanMalware registra tu IP y la consulta durante unos 14-30 días y puede usar el dominio consultado para decidir qué analiza su propio escáner.'];
  const _op = privOpBegin('ScanMalware · ' + q.domain);   // la operación caduca sola (PRIV_OP_MAX_MS) si algo la interrumpe
  await requestExternalConsent(['scanmalware'], { op: _op, preview: 'Dominio «' + q.domain + '»: lista de análisis públicos previos y resumen del más reciente (ScanMalware)', warnings });
  try{
    const r = await lookupScanMalwareScans(q.domain, nowMs, _op);
    ctx.scans = r.scans; ctx.ignored = r.ignored; ctx.mayBeIncomplete = r.mayBeIncomplete;
  }catch(err){
    if(isPrivacyBlockError(err)) throw err;
    ctx.error = err;
  }
  if(!ctx.error && ctx.scans.length){
    try{ ctx.summary = await lookupScanMalwareSummary(ctx.scans[0].id, nowMs, _op); }
    catch(err){ if(isPrivacyBlockError(err)) throw err; ctx.summaryError = err; }
  }
  return { ctx, findings: analyzeScanMalwareEvidence(ctx) };
}

/* =========================================================================
   v217 — External Intelligence Engine (motor común de evidencia externa).
   Qué es: una capa SOBRE el registro de proveedores y el Centro de privacidad que ya existen (EXTERNAL_PROVIDERS,
   requestExternalConsent, fetchExternalJson…). No crea otro centro de privacidad, otro diálogo ni otro registro de destinos.
   · Adaptadores comunes (CE_ADAPTERS): cada comprobación declara proveedor, indicador, finalidad, método, datos mínimos, destino,
     validación, tiempo máximo, tamaño máximo, cancelación, límites y tratamiento de errores. Un adaptador cuyo proveedor o
     destino no esté en EXTERNAL_PROVIDERS no se registra.
   · Evidencia normalizada (ceMakeEvidence): provider, indicatorType, queryType, status, observedAt, queriedAt, coverage, findings,
     limitations, reportUrl. observedAt (cuándo lo vio el servicio) es DISTINTA de queriedAt (cuándo preguntó Vigía).
   · Estados: found, not_found, inconclusive, rate_limited, unavailable, denied, not_applicable, not_queried. Un error (429, CORS,
     tiempo agotado, respuesta inválida, falta de permiso) NUNCA se presenta como «sin coincidencias»; y un «sin coincidencias» nunca
     declara cobertura completa ni equivale a «seguro».
   · Componente «Comprobaciones complementarias»: en Sencillo, una acción recomendada; en Técnico, cada fuente con sus datos,
     fechas y límites. Nada se consulta solo.
   · La evidencia vive solo en memoria (ceStore), NO entra en la puntuación local, NO se guarda en el historial y solo pasa a un
     informe JSON/PDF si la persona marca «Incluir en los informes».
   Hallazgo corregido de v216 (verificado leyendo el código): `.catch(extSwallow([]))` en crt.sh convertía un fallo de red/CORS/429
   en «Sin certificados en Certificate Transparency», y en urlscan.io un fallo desaparecía sin mostrar nada. Ahora cada fallo
   tiene su propio estado.
   No se añade ningún proveedor nuevo en v217: antes de hacerlo hay que verificar documentación, CORS real desde el origen
   publicado, cuota y licencia (lo que no puede comprobarse desde aquí NO se da por hecho). */
const CE_STATUSES = Object.freeze(['found', 'not_found', 'inconclusive', 'rate_limited', 'unavailable', 'denied', 'not_applicable', 'not_queried']);
const CE_STATUS_TEXT = Object.freeze({ found:'Con datos', not_found:'Sin coincidencias', inconclusive:'No concluyente', rate_limited:'Límite de peticiones', unavailable:'No disponible', denied:'No consultado: sin permiso', not_applicable:'No aplicable', not_queried:'No consultado' });
const CE_COVERAGE_TEXT = Object.freeze({ complete:'completa para lo que se preguntó', partial:'parcial', none:'ninguna' });
const CE_NO_DATA_STATUSES = Object.freeze(['denied', 'not_applicable', 'not_queried', 'unavailable', 'rate_limited']);   // sin respuesta útil: cobertura «none»
const CE_REASON_TEXT = Object.freeze({
  matches: 'El servicio devolvió datos.',
  no_matches: 'El servicio respondió y no tiene datos de este indicador. Eso no significa que sea seguro: solo cubre lo que ese servicio conoce.',
  http_404_documented: 'El servicio documenta que «no encontrado» (HTTP 404) significa que no tiene ese dato.',
  http_404_undocumented: 'El servicio respondió «no encontrado» (HTTP 404), pero no está documentado que eso signifique «sin datos»: no se interpreta como tal.',
  http_429: 'El servicio ha limitado las peticiones (HTTP 429). Espera un momento antes de repetirlo.',
  http_auth: 'El servicio rechazó la petición por falta de autorización (HTTP 401/403). Vigía no usa ni guarda claves de API.',
  http_5xx: 'El servicio tuvo un error interno (HTTP 5xx).',
  http_other: 'El servicio respondió con un error HTTP inesperado.',
  cors_or_network: 'El navegador no pudo completar la petición: sin conexión, bloqueo de red, redirección rechazada o política CORS del servicio (desde aquí no se puede distinguir cuál).',
  timeout: 'El servicio tardó demasiado en responder.',
  invalid_response: 'El servicio devolvió una respuesta con forma inesperada y Vigía la ha descartado entera.',
  insecure_destination: 'La petición se rechazó porque el destino no era HTTPS o no estaba autorizado.',
  no_permission: 'No se envió nada: no has dado permiso para esta consulta.',
  local_only: 'No se envió nada: el modo exclusivamente local está activado.',
  blocked: 'No se envió nada: has bloqueado este servicio en Ajustes → Privacidad.',
  cancelled: 'La comprobación se canceló (revocación de permisos, borrado de datos o cancelación) y no se usa ninguna respuesta. Si la solicitud ya había salido, el proveedor pudo recibirla.',
  not_domain: 'El nombre no es un dominio registrable: no se envía nada.',
  ip_literal: 'Es una dirección IP y esta comprobación solo cubre nombres de dominio: no se envía nada.',
  non_public_name: 'El nombre parece interno o no público: no se envía a ningún servicio externo.',
  invalid_target: 'No hay un nombre o una IP válidos que consultar.',
  ipv6_unsupported: 'Estas listas solo cubren IPv4 y nombres de dominio, no IPv6.',
  not_sha256: 'No hay un hash SHA-256 válido que consultar: no se envía nada.',
  empty_file: 'El archivo está vacío: su hash es el de «sin contenido» y no identifica ningún archivo concreto, así que no se consulta.',
  private_target: 'Dirección privada o reservada: no se consulta ni se envía fuera.',
  ipv6_unsupported_ip: 'Este servicio solo cubre IPv4: no se envía nada.',
  not_ip: 'No es una dirección IP válida: no se envía nada.',
  provider_inconclusive: 'Ninguna fuente dio una respuesta concluyente.',
  error: 'No se ha podido completar la consulta.'
});
function ceReasonText(reason){ return CE_REASON_TEXT[reason] || CE_REASON_TEXT.error; }

/* Error → estado normalizado. Distingue: 404 documentado ≠ 404 sin documentar, 429, CORS/red, falta de permiso, respuesta inválida. */
function ceClassifyError(err, ad){
  const code = err && err.extCode;
  if(isPrivacyBlockError(err)){
    if(code === 'revoked') return { status:'not_queried', reason:'cancelled' };
    if(code === 'private_target') return { status:'not_applicable', reason:'private_target' };
    return { status:'denied', reason: code === 'local_only' ? 'local_only' : (code === 'blocked' ? 'blocked' : 'no_permission') };
  }
  if(code === 'http'){
    const s = err.status;
    if(s === 429) return { status:'rate_limited', reason:'http_429' };
    if(s === 404) return (ad && ad.documented404) ? { status:'not_found', reason:'http_404_documented' } : { status:'inconclusive', reason:'http_404_undocumented' };
    if(s === 401 || s === 403) return { status:'unavailable', reason:'http_auth' };
    if(s >= 500) return { status:'unavailable', reason:'http_5xx' };
    return { status:'unavailable', reason:'http_other' };
  }
  if(code === 'timeout') return { status:'unavailable', reason:'timeout' };
  if(code === 'aborted') return { status:'not_queried', reason:'cancelled' };
  if(code === 'not_json' || code === 'unexpected_shape' || code === 'too_large' || /^bad_[a-z_]*shape$/.test(String(code || ''))) return { status:'inconclusive', reason:'invalid_response' };
  if(code === 'insecure_protocol' || code === 'insecure_redirect' || code === 'invalid_url') return { status:'unavailable', reason:'insecure_destination' };
  if(err && err.name === 'TypeError') return { status:'unavailable', reason:'cors_or_network' };
  return { status:'unavailable', reason:'error' };
}

/* Fecha de un tercero → ISO o null. Sin zona horaria se interpreta como UTC (crt.sh); fuera de 2005..ahora+1 día se descarta. */
function ceSafeIso(v, nowMs){
  if(typeof v !== 'string' || v.length > 40) return null;
  const s = /(?:Z|[+-]\d\d:?\d\d)$/.test(v) || !/T\d/.test(v) ? v : v + 'Z';
  const t = Date.parse(s);
  if(!Number.isFinite(t) || t < Date.UTC(2005, 0, 1) || t > nowMs + 86400000) return null;
  return new Date(t).toISOString();
}
function ceValidateEvidence(e){
  const bad = m => { throw extError('bad_evidence', 'Evidencia no válida: ' + m); };
  if(!e || typeof e !== 'object') bad('no es un objeto');
  if(CE_STATUSES.indexOf(e.status) < 0) bad('estado desconocido');
  if(!e.provider || !e.indicatorType || !e.queryType) bad('faltan proveedor, indicador o tipo de consulta');
  if(!e.coverage || ['complete', 'partial', 'none'].indexOf(e.coverage.state) < 0) bad('cobertura no válida');
  const q = Date.parse(e.queriedAt || ''); if(!Number.isFinite(q)) bad('queriedAt no es una fecha válida');
  if(e.observedAt !== null){ const o = Date.parse(e.observedAt || ''); if(!Number.isFinite(o)) bad('observedAt no es una fecha válida'); if(o > q + 86400000) bad('observedAt es posterior a la consulta'); }
  if(CE_NO_DATA_STATUSES.indexOf(e.status) >= 0 && e.coverage.state !== 'none') bad('un estado sin respuesta útil no puede declarar cobertura');
  if(e.status === 'not_found' && e.coverage.state === 'complete') bad('«sin coincidencias» no puede declarar cobertura completa');
  if(e.status === 'found' && e.coverage.state === 'none') bad('«con datos» sin cobertura');
  if(e.reportUrl !== null && typeof e.reportUrl !== 'string') bad('reportUrl no válida');
  return true;
}
function ceMakeEvidence(ad, o){
  const nowMs = Date.parse(o.queriedAt) || Date.now();
  const clean = (t, n) => smCleanText(String(t == null ? '' : t), n);
  const e = {
    provider: ad.providerName, providerId: ad.providerId, adapter: ad.id,
    indicatorType: o.indicatorType || ad.indicatorType,
    indicator: o.indicator == null ? null : clean(o.indicator, 253),
    queryType: ad.queryType, status: o.status, reason: o.reason || null,
    observedAt: o.observedAt ? ceSafeIso(o.observedAt, nowMs) : null,
    queriedAt: o.queriedAt,
    coverage: { state: o.coverage || 'none', notes: (o.coverageNotes || []).slice(0, 6).map(t => clean(t, 240)) },
    findings: (o.findings || []).slice(0, 30).map(f => ({ id: String(f && f.id || '').slice(0, 80), sev: String(f && f.sev || '').slice(0, 8), title: clean(f && f.title, 160) })),
    limitations: (o.limitations || []).slice(0, 8).map(t => clean(t, 400)),
    reportUrl: o.reportUrl ? safeHttpUrl(o.reportUrl, { hosts: ad.reportHosts }) : null,
    counts: o.counts ? pickScalars(o.counts, 60) : null
  };
  ceValidateEvidence(e);
  e.coverage = Object.freeze(e.coverage); e.findings = Object.freeze(e.findings.map(Object.freeze)); e.limitations = Object.freeze(e.limitations);
  return Object.freeze(e);
}

/* ---------------------------- Registro de adaptadores ---------------------------- */
const CE_ADAPTERS = {};
const CE_ORDER = [];
function ceRegisterAdapter(def){
  const need = ['id', 'label', 'providerId', 'indicatorType', 'queryType', 'purpose', 'method', 'minimalData', 'timeoutMs', 'maxBytes', 'limits'];
  for(const k of need){ if(def[k] == null || def[k] === '') throw new Error('Adaptador sin «' + k + '»'); }
  for(const k of ['eligibility', 'preview', 'run', 'interpret']){ if(typeof def[k] !== 'function') throw new Error('Adaptador sin función «' + k + '»'); }
  const prov = EXTERNAL_PROVIDERS[def.providerId];
  if(!prov || prov.kind !== 'query') throw new Error('Proveedor no registrado en el Centro de privacidad: ' + def.providerId);
  const hosts = def.destinationHosts || prov.hosts;
  if(!hosts.every(h => prov.hosts.indexOf(h) >= 0)) throw new Error('Destino fuera del registro de proveedores: ' + def.id);
  if(CE_ADAPTERS[def.id]) throw new Error('Adaptador duplicado: ' + def.id);
  const ad = Object.freeze(Object.assign({ documented404: false, ownConsent: false, cancellable: true, scope: 'domain', reportHosts: hosts.slice(), warnings: () => [], providerName: prov.name.split(' · ')[0] }, def, { destinationHosts: Object.freeze(hosts.slice()) }));
  CE_ADAPTERS[def.id] = ad; CE_ORDER.push(def.id);
  return ad;
}
const CE_RECOMMENDED = Object.freeze(['dnsbl', 'urlscan']);

/* Elegibilidad común: nada interno, nada que no sea un nombre público, sin enviar a ciegas. */
function ceHostEligibility(host, opts){
  opts = opts || {};
  const h = String(host == null ? '' : host).trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if(!h || h.length > 253) return { ok:false, reason:'invalid_target' };
  if(h.indexOf(':') >= 0) return { ok:false, reason: opts.allowIp ? 'ipv6_unsupported' : 'ip_literal' };
  if(isValidIPv4(h)){
    if(matchPrivateIpRangeName(h)) return { ok:false, reason:'private_target' };
    return opts.allowIp ? { ok:true, target:h, isIp:true } : { ok:false, reason:'ip_literal' };
  }
  if(privInternalHostReason(h)) return { ok:false, reason:'private_target' };
  const cls = (typeof atsClassifyDomain === 'function') ? atsClassifyDomain(h) : 'normal';
  if(cls !== 'normal') return { ok:false, reason:'non_public_name' };
  const parts = getRegistrableDomainParts(h);
  if(!h.includes('.') || !parts || parts.isPublicSuffix || !parts.registrable) return { ok:false, reason:'not_domain' };
  return { ok:true, target:h, registrable:String(parts.registrable).toLowerCase(), isIp:false };
}
const CE_WARN_PUBLIC_SCANS = 'Solo se consultan datos que el servicio ya tiene: Vigía no pide que se escanee nada.';

/* --- DNSBL (Cloudflare DNS sobre HTTPS) --- */
ceRegisterAdapter({
  id:'dnsbl', label:'Listas de bloqueo públicas (DNSBL)', providerId:'cloudflare_doh', indicatorType:'domain_or_ipv4', queryType:'dnsbl_lookup',
  purpose:'Ver si el dominio o la IP aparecen en listas de bloqueo públicas.', method:'GET · DNS sobre HTTPS (JSON), una consulta por lista',
  minimalData:'El dominio registrable (o la IPv4 invertida) junto al nombre de cada lista; nunca la ruta ni los parámetros.',
  timeoutMs: EXT_LIMITS.timeoutMs, maxBytes: EXT_LIMITS.maxBytes, limits:'Solo las listas del registro de Vigía; un «no listado» solo vale para esas listas.',
  eligibility: host => ceHostEligibility(host, { allowIp:true }),
  preview: el => 'Dominio o IP «' + el.target + '»: listas DNSBL (vía Cloudflare DoH)',
  warnings: () => ['Cloudflare ve también tu dirección IP.'],
  run: async (el, rc) => checkDnsblLists(el.target, rc.op),
  interpret(results, el){
    const list = Array.isArray(results) ? results : [];
    const listed = list.filter(r => r.state === 'listed'), clean = list.filter(r => r.state === 'not_listed'), errs = list.filter(r => r.state === 'error'), ind = list.filter(r => r.state === 'indeterminate');
    const findings = analyzeReputationEvidence(list, null);
    const limitations = ['Un «no listado» solo vale para las listas consultadas (' + list.length + ') y no indica que el dominio sea seguro.', 'Una lista puede reflejar un estado antiguo o tener falsos positivos.'];
    const partial = errs.length + ind.length > 0;
    const base = { indicator: el.target, findings, limitations, counts:{ lists:list.length, listed:listed.length, not_listed:clean.length, errors:errs.length, indeterminate:ind.length } };
    if(listed.length) return Object.assign(base, { status:'found', reason:'matches', coverage: partial ? 'partial' : 'partial', coverageNotes:['Las listas consultadas no cubren todo internet.'] });
    if(clean.length) return Object.assign(base, { status:'not_found', reason:'no_matches', coverage:'partial', coverageNotes: partial ? [(errs.length + ind.length) + ' lista(s) no dieron respuesta concluyente.'] : ['Solo las listas consultadas.'] });
    if(errs.length && errs.length === list.length){
      const cls = errs.map(r => ceClassifyError({ extCode: r.errCode, status: r.httpStatus, name: r.errName }));
      const all429 = cls.every(c => c.status === 'rate_limited');
      return Object.assign(base, all429 ? { status:'rate_limited', reason:'http_429', coverage:'none' } : { status:'unavailable', reason: cls[0].reason, coverage:'none' });
    }
    return Object.assign(base, { status:'inconclusive', reason:'provider_inconclusive', coverage:'none' });
  }
});
/* --- urlscan.io (solo búsqueda de análisis públicos) --- */
ceRegisterAdapter({
  id:'urlscan', label:'Análisis públicos previos (urlscan.io)', providerId:'urlscan', indicatorType:'domain', queryType:'public_scan_search',
  purpose:'Buscar si el dominio ya aparece en análisis públicos previos.', method:'GET · búsqueda (solo lectura)',
  minimalData:'El nombre de host buscado; no se lanza ningún escaneo.', timeoutMs: EXT_LIMITS.timeoutMs, maxBytes: 4 * 1024 * 1024,
  limits:'Solo análisis públicos; un dominio nunca escaneado, o escaneado en privado, no aparece.',
  eligibility: host => ceHostEligibility(host),
  preview: el => 'Dominio «' + el.target + '»: búsqueda en urlscan.io',
  warnings: () => [CE_WARN_PUBLIC_SCANS],
  run: async (el, rc) => lookupUrlscanHistory(el.target, rc.op),
  interpret(data, el, nowMs){
    const rows = (data && Array.isArray(data.results)) ? data.results : [];
    const dated = rows.map(r => ({ t: ceSafeIso(r.task && r.task.time, nowMs), url: r.result })).filter(x => x.t).sort((a, b) => Date.parse(b.t) - Date.parse(a.t));
    const findings = analyzeReputationEvidence([], data).filter(f => f.id !== 'reputation.manual_only_sources');
    const limitations = ['Solo análisis públicos de urlscan.io: la ausencia de resultados no indica que el dominio sea seguro ni que nunca se haya analizado.'];
    const base = { indicator: el.target, findings, limitations, counts:{ results: rows.length, dated: dated.length } };
    if(rows.length){
      const more = rows.length >= 100;
      return Object.assign(base, { status:'found', reason:'matches', coverage:'partial', coverageNotes: more ? ['Se leen como máximo 100 resultados.'] : [], observedAt: dated.length ? dated[0].t : null,
        reportUrl: dated.length ? dated[0].url : null });
    }
    return Object.assign(base, { status:'not_found', reason:'no_matches', coverage:'partial', coverageNotes:['Solo análisis públicos.'] });
  }
});
/* --- ScanMalware (adaptador histórico v211 reutilizado: elegibilidad, consentimiento, lectura y validación son los de siempre) --- */
ceRegisterAdapter({
  id:'scanmalware', label:'Historial de análisis (ScanMalware)', providerId:'scanmalware', indicatorType:'registrable_domain', queryType:'public_scan_history',
  purpose:'Ver si el dominio tiene análisis públicos previos y leer la clasificación del más reciente.', method:'GET · lista de análisis y resumen del más reciente (solo lectura)',
  minimalData:'Solo el dominio registrable; nunca subdominio, ruta, parámetros ni credenciales.', timeoutMs: SM_LIMITS.timeoutMs, maxBytes: SM_LIMITS.maxBytes,
  limits:'Solo análisis públicos; la clasificación es la del propio servicio en esa fecha.', ownConsent:true, reportHosts:['scanmalware.com'], reportDest:'info',
  eligibility(host){ const q = smQueryDomain(host); return q.ok ? { ok:true, target:q.host, registrable:q.domain } : { ok:false, reason: q.reason === 'ip_literal' ? 'ip_literal' : (q.reason === 'non_public_name' ? 'non_public_name' : 'invalid_target') }; },
  preview: el => 'Dominio «' + el.registrable + '»: análisis públicos previos (ScanMalware)',
  run: async (el, rc) => runScanMalwareLookup(el.target, rc.nowMs),
  interpret(r, el){
    const c = r.ctx, findings = r.findings;
    const limitations = ['Solo análisis públicos: no incluye análisis no listados ni privados.', 'La clasificación es la opinión del servicio en esa fecha; puede haber falsos positivos y negativos.'];
    const base = { indicator: c.domain || el.target, findings, limitations, counts:{ scans: c.scans.length, ignored: c.ignored } };
    if(c.notQueried) return Object.assign(base, { status:'not_applicable', reason: c.notQueried === 'ip_literal' ? 'ip_literal' : (c.notQueried === 'non_public_name' ? 'non_public_name' : 'invalid_target'), coverage:'none' });
    if(c.error){ const k = ceClassifyError(c.error, CE_ADAPTERS.scanmalware || null); return Object.assign(base, { status:k.status, reason:k.reason, coverage:'none' }); }
    if(c.scans.length){
      const notes = []; if(c.mayBeIncomplete) notes.push('La lista puede estar truncada (máximo del servicio).'); if(c.ignored) notes.push(c.ignored + ' fila(s) descartada(s) por forma inesperada.'); if(c.summaryError) notes.push('No se pudo leer el resumen del análisis más reciente.');
      return Object.assign(base, { status:'found', reason:'matches', coverage:'partial', coverageNotes:notes, observedAt: new Date(c.scans[0].when).toISOString(), reportUrl: SM_UUID_RE.test(c.scans[0].id) ? SM_REPORT_BASE + c.scans[0].id : null });
    }
    return Object.assign(base, { status:'not_found', reason:'no_matches', coverage:'partial', coverageNotes:['Solo análisis públicos.'] });
  }
});
/* --- crt.sh (Certificate Transparency) --- */
ceRegisterAdapter({
  id:'crtsh', label:'Certificados emitidos (crt.sh)', providerId:'crtsh', indicatorType:'domain', queryType:'certificate_transparency_search',
  purpose:'Contar los certificados TLS públicos emitidos para el dominio y sus subdominios.', method:'GET · dos búsquedas (el dominio y «%.dominio»)',
  minimalData:'El nombre de host buscado.', timeoutMs: 60000, maxBytes: 25 * 1024 * 1024,
  limits:'Solo certificados registrados en logs públicos; el servicio puede tardar o truncar respuestas grandes.',
  eligibility: host => ceHostEligibility(host),
  preview: el => 'Dominio «' + el.target + '»: certificados emitidos (crt.sh, dos búsquedas)',
  warnings: () => ['crt.sh puede tardar hasta un minuto con dominios con muchos certificados.'],
  run: async (el, rc) => {
    const ctl = new AbortController(); if(rc.op && rc.op.ctl) rc.op.ctl.signal.addEventListener('abort', () => ctl.abort(), { once:true });
    const settled = await Promise.allSettled([lookupCrtSh('%.' + el.target, ctl.signal), lookupCrtSh(el.target, ctl.signal)]);
    return settled;
  },
  interpret(settled, el, nowMs){
    const fail = settled.filter(s => s.status === 'rejected');
    const priv = fail.find(s => isPrivacyBlockError(s.reason)); if(priv) throw priv.reason;
    if(fail.length === settled.length){ const k = ceClassifyError(fail[0].reason, CE_ADAPTERS.crtsh || null); return { indicator: el.target, status:k.status, reason:k.reason, coverage:'none', findings:[ceStatusFinding('crtsh', k)], limitations:[ceReasonText(k.reason)] }; }
    const raw = settled.filter(s => s.status === 'fulfilled').flatMap(s => s.value || []);
    const certs = parseCrtShEntries(raw);
    const an = analyzeCtProfile(el.target, certs);
    const limitations = ['crt.sh solo refleja certificados de logs públicos y puede estar incompleto o truncado.'];
    const notes = []; if(fail.length){ notes.push('Una de las dos búsquedas falló: el resultado es parcial.'); limitations.push('Una de las dos búsquedas no se completó (' + ceReasonText(ceClassifyError(fail[0].reason).reason) + ')'); }
    const stamps = certs.map(c => ceSafeIso(c.entryTimestamp, nowMs)).filter(Boolean).sort();
    const base = { indicator: el.target, findings: an.findings, limitations, coverage:'partial', coverageNotes:notes, counts:{ certificates: certs.length, names: an.allNames.length, subdomains: an.subdomains.length } };
    if(certs.length) return Object.assign(base, { status:'found', reason:'matches', observedAt: stamps.length ? stamps[stamps.length - 1] : null });
    // Sin certificados con una de las dos búsquedas caída NO es «sin coincidencias»: es no concluyente.
    if(fail.length) return Object.assign(base, { status:'inconclusive', reason:'provider_inconclusive' });
    return Object.assign(base, { status:'not_found', reason:'no_matches' });
  }
});

/* =========================================================================
   v218 — File Intelligence. Reutiliza el motor de v217 (registro de proveedores, consentimiento por operación, evidencia normalizada,
   estados, exportación opcional): no hay otro centro de privacidad, otro diálogo ni otro formato de evidencia.
   · CIRCL hashlookup (consulta integrada, opcional): SOLO el SHA-256 del archivo completo, calculado en el dispositivo. Nunca nombre,
     tamaño ni contenido. Un solo hash por comprobación: Vigía no consulta en masa los hashes de archivos internos de un comprimido.
     Documentado por CIRCL: 200 = el hash está en alguna base; 404 = no está en ninguna (404 documentado → «sin coincidencias»);
     400 = hash mal formado. Coincidencia = archivo CONOCIDO, no prueba de benignidad; hash desconocido ≠ malware.
   · MalwareBazaar y CIRCL (en el navegador) quedan como accesos MANUALES por hash bajo la política de v215. MalwareBazaar exige una clave
     (Auth-Key) para su API: no se integra (Vigía no usa ni guarda claves) y no se sube ni descarga ninguna muestra.
   · NO verificado desde aquí: la política CORS real de hashlookup.circl.lu desde el origen publicado (no figura en su documentación).
     Si el navegador la bloquea, el estado es «No disponible» (red/CORS), nunca «sin coincidencias», y queda el acceso manual. */
const FI_SHA256_RE = /^[0-9a-f]{64}$/;
const FI_EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';   // SHA-256 de 0 bytes
const FI_CIRCL_BASE = 'https://hashlookup.circl.lu/lookup/sha256/';
const FI_CIRCL_INFO_URL = 'https://www.circl.lu/services/hashlookup/';
const FI_CIRCL_MAX_BYTES = 4 * 1024 * 1024;
function fiNormalizeHash(v){ const s = typeof v === 'string' ? v.trim().toLowerCase() : ''; return FI_SHA256_RE.test(s) ? s : null; }
function fiEpochToIso(v, nowMs){
  const n = typeof v === 'number' ? v : (typeof v === 'string' && /^\d{1,12}(?:\.\d{1,9})?$/.test(v) ? Number(v) : NaN);
  if(!Number.isFinite(n)) return null;
  const ms = n * 1000; if(!Number.isFinite(ms) || ms < 0 || ms > 8.64e15) return null;
  return ceSafeIso(new Date(ms).toISOString(), nowMs);
}
/* Valida y reduce la respuesta de CIRCL: solo escalares acotados; el hash devuelto debe ser el consultado. */
function fiParseCirclRecord(data, hash, nowMs){
  const bad = m => { throw extError('bad_circl_shape', 'Respuesta de CIRCL hashlookup con forma inesperada: ' + m); };
  if(!data || typeof data !== 'object' || Array.isArray(data)) bad('no es un objeto');
  if(!['SHA-256', 'SHA-1', 'MD5', 'FileName', 'FileSize', 'source', 'db'].some(k => Object.prototype.hasOwnProperty.call(data, k))) bad('sin campos de archivo');
  if(data['SHA-256'] != null){ const got = fiNormalizeHash(data['SHA-256']); if(!got || got !== hash) bad('el hash devuelto no coincide con el consultado'); }
  const str = (v, n) => typeof v === 'string' ? smCleanText(v, n) : '';
  const int = v => { const n = typeof v === 'string' && /^\d{1,15}$/.test(v) ? Number(v) : v; return (typeof n === 'number' && Number.isFinite(n) && n >= 0) ? Math.floor(n) : null; };
  const trustRaw = data['hashlookup:trust'], trustNum = typeof trustRaw === 'string' && /^\d{1,3}(?:\.\d+)?$/.test(trustRaw) ? Number(trustRaw) : trustRaw;
  const trust = (typeof trustNum === 'number' && Number.isFinite(trustNum) && trustNum >= 0 && trustNum <= 100) ? Math.round(trustNum) : null;
  const names = [];
  (Array.isArray(data.parents) ? data.parents.slice(0, 30) : []).forEach(p => {
    if(!p || typeof p !== 'object') return;
    const n = str(p.PackageName, 80) || str(p.ProductName, 80);
    if(n && names.indexOf(n) < 0 && names.length < 3) names.push(n);
  });
  return {
    fileName: str(data.FileName, 120), fileSize: int(data.FileSize), source: str(data.source, 80), db: str(data.db, 40),
    product: (data.ProductCode && typeof data.ProductCode === 'object' && !Array.isArray(data.ProductCode)) ? str(data.ProductCode.ProductName, 80) : '',
    trust, parentTotal: int(data['hashlookup:parent-total']), parentCount: Array.isArray(data.parents) ? data.parents.length : 0, parentNames: names,
    insertedAt: fiEpochToIso(data['insert-timestamp'], nowMs || Date.now())
  };
}
ceRegisterAdapter({
  id:'circl_hashlookup', label:'Archivos conocidos (CIRCL hashlookup)', providerId:'circl_hashlookup', scope:'file', indicatorType:'sha256', queryType:'known_file_lookup', documented404:true,
  purpose:'Ver si el hash SHA-256 del archivo figura en las bases de archivos conocidos de CIRCL (software de referencia: NSRL, distribuciones, CDNJS…).',
  method:'GET · /lookup/sha256/<hash> (solo lectura)',
  minimalData:'Solo el hash SHA-256 del archivo, calculado en tu dispositivo; nunca el nombre, el tamaño ni el contenido.',
  timeoutMs: EXT_LIMITS.timeoutMs, maxBytes: FI_CIRCL_MAX_BYTES,
  limits:'Solo archivos conocidos para CIRCL: «conocido» no es «benigno» y «desconocido» no es «malicioso».',
  reportDest:'circl_hashlookup', reportLabel:'Respuesta original (JSON)', attribution:{ label:'CIRCL hashlookup (datos CC-BY) ↗', url: FI_CIRCL_INFO_URL },
  eligibility(hash){
    const h = fiNormalizeHash(hash);
    if(!h) return { ok:false, reason:'not_sha256' };
    if(h === FI_EMPTY_SHA256) return { ok:false, reason:'empty_file' };
    return { ok:true, target:h };
  },
  preview: el => 'Hash SHA-256 del archivo «' + el.target + '»: ¿es un archivo conocido? (CIRCL hashlookup)',
  warnings: () => ['Un hash puede identificar un archivo concreto (también uno privado o interno). Si el archivo es confidencial, no lo consultes.', 'CIRCL ve también tu dirección IP.'],
  run: async (el, rc) => {
    let data;
    try{ data = await fetchExternalJson(FI_CIRCL_BASE + el.target, { headers:{ accept:'application/json' }, maxBytes: FI_CIRCL_MAX_BYTES, op: rc.op }); }
    catch(err){ if(err && err.extCode === 'http' && err.status === 404) return { notFound:true }; throw err; }   // 404 DOCUMENTADO: el hash no está en ninguna base
    return { record: fiParseCirclRecord(data, el.target, rc.nowMs) };
  },
  interpret(res, el){
    const base = { indicator: el.target, indicatorType:'sha256' };
    if(res && res.notFound){
      return Object.assign(base, { status:'not_found', reason:'http_404_documented', coverage:'partial',
        coverageNotes:['Solo las bases que reúne CIRCL hashlookup (NSRL, distribuciones Linux, CDNJS, Snap, compilaciones de Windows…); no cubre todo el software ni es una lista de malware.'],
        limitations:['Un hash desconocido NO significa que el archivo sea malicioso: puede ser software poco común, un documento propio o una versión modificada.', 'La ausencia de coincidencias no equivale a seguridad.'],
        findings:[{ sev:'low', dim:'threat', id:'external.circl_hash_unknown', role:'limitation', confidence:1, evidence:{ provider:'CIRCL hashlookup', state:'not_found', reason:'http_404_documented' },
          title:'CIRCL hashlookup: hash no presente en sus bases', desc:'El servicio documenta que no tiene este hash. Eso no indica que el archivo sea malicioso ni que sea seguro: solo que no es un archivo conocido para ese servicio.' }] });
    }
    const r = res.record, bits = [];
    if(r.fileName) bits.push('Nombre registrado por el servicio: ' + r.fileName);
    if(r.fileSize != null) bits.push('Tamaño registrado: ' + r.fileSize + ' bytes');
    if(r.source) bits.push('Fuente: ' + r.source + (r.db ? ' (' + r.db + ')' : ''));
    if(r.product) bits.push('Producto: ' + r.product);
    if(r.parentTotal != null || r.parentCount) bits.push('Aparece en ' + (r.parentTotal != null ? r.parentTotal : r.parentCount) + ' paquete(s) o conjunto(s)' + (r.parentNames.length ? ' (p. ej. ' + r.parentNames.join(', ') + ')' : ''));
    if(r.trust != null) bits.push('Confianza del servicio (hashlookup:trust): ' + r.trust + '/100. 50 = el servicio no opina; por debajo, menos confianza en que sea legítimo; por encima, aparece en varias fuentes.');
    return Object.assign(base, { status:'found', reason:'matches', coverage:'partial', observedAt: r.insertedAt,
      coverageNotes:['Solo las bases que reúne CIRCL hashlookup: no es una lista de malware ni cubre todo el software.', 'La fecha «observada» es la de inserción del registro en CIRCL, no la de creación del archivo.'],
      limitations:['Una coincidencia indica que el archivo es CONOCIDO para ese servicio, no que sea benigno (CIRCL aclara que por sí sola no indica si es malicioso).', 'El hash identifica el contenido exacto: una versión modificada tendrá otro hash y no coincidirá.'],
      counts:{ trust: r.trust, parents: r.parentTotal != null ? r.parentTotal : r.parentCount },
      reportUrl: FI_CIRCL_BASE + el.target,
      findings:[{ sev:'low', dim:'threat', id:'external.circl_known_file', role:'context', confidence:1, evidence:{ provider:'CIRCL hashlookup', state:'found', source:r.source || null, trust:r.trust },
        title:'Archivo conocido por CIRCL hashlookup (no prueba que sea seguro)', desc: (bits.length ? bits.join('\n') + '\n' : '') + 'Que un archivo sea conocido no lo hace benigno: CIRCL solo describe archivos que aparecen en sus bases.' }] });
  }
});

/* =========================================================================
   v219 — Network Intelligence. Reutiliza el motor de v217 (registro de proveedores, consentimiento por operación, evidencia
   normalizada, estados, exportación opcional): no hay otro centro de privacidad, otro diálogo ni otro formato de evidencia.
   Consultas HISTÓRICAS y pasivas sobre una IP pública, siempre a petición y con permiso por operación:
   · GreyNoise Community (api.greynoise.io/v3/community/<ip>, solo IPv4): ¿se ha observado esta IP escaneando internet («noise») o es
     un servicio de negocio conocido («riot»)? Sin clave. Cuota diaria baja y por IP de origen (la documentación muestra cifras
     distintas según la página: 10, 50 o 100 al día): un 429 es «Límite de peticiones», nunca «sin coincidencias». 404 DOCUMENTADO =
     «no observada en el conjunto de datos». Términos propietarios de GreyNoise.
   · RIPEstat (stat.ripe.net/data/prefix-overview, IPv4 e IPv6 pública): ASN, titular y prefijo que la anuncia. Sin clave; límite de 8
     peticiones simultáneas por IP; condiciones de uso del RIPE NCC (uso de análisis de red; la reutilización comercial está restringida:
     Vigía es gratuita y sin ánimo de lucro). Se envía el identificador de aplicación sourceapp=vigia-pwa, que recomienda su documentación.
   · InternetDB de Shodan (internetdb.shodan.io/<ip>, solo IPv4): puertos, nombres de host, etiquetas y CVE ASOCIADOS que Shodan observó
     en su último rastreo (actualización semanal). NO es un escaneo de Vigía. Gratuito solo para uso no comercial. 404 documentado =
     sin información. Se avisa de usarlo para infraestructura propia o autorizada.
   · ScanMalware por IP (scanmalware.com/api/v1/search/ip/<ip>/stats, IPv4): cuántos análisis PÚBLICOS vieron la IP. Endpoint descrito
     por el propio operador del servicio en sus integraciones; NO se ha podido leer su página oficial de API desde aquí. Solo se leen
     total_scans, unique_urls, first_seen y last_seen; cualquier otra forma de respuesta se descarta entera.
   · ThreatFox: su API exige clave (Auth-Key): NO se integra (Vigía no custodia claves). Solo acceso manual. AbuseIPDB se conserva manual.
   Una IP interna, reservada, de documentación o de CGNAT NUNCA sale del dispositivo. Actividad observada ≠ equipo comprometido: una IP
   compartida, un NAT o una suplantación (spoofing) pueden hacer que la actividad no sea de quien la analiza. Los datos pueden estar
   obsoletos. NO verificado desde aquí (sin red): política CORS real de los tres servicios desde el origen publicado; si el navegador la
   bloquea el estado es «No disponible» (red/CORS), nunca «sin coincidencias», y quedan los enlaces manuales. */
const CE_RECOMMENDED_IP = Object.freeze(['greynoise_community', 'ripestat']);
const NI_MAX_BYTES = 256 * 1024;
const NI_CVE_RE = /^CVE-\d{4}-\d{4,7}$/i;
const NI_SOURCEAPP = 'vigia-pwa';
const NI_DAY_MS = 86400000;
function niIpEligibility(host, opts){
  opts = opts || {};
  const h = String(host == null ? '' : host).trim().toLowerCase().replace(/^\[|\]$/g, '');
  if(!h || h.length > 45) return { ok:false, reason:'invalid_target' };
  if(isValidIPv4(h)){
    if(privInternalHostReason(h) || matchPrivateIpRangeName(h)) return { ok:false, reason:'private_target' };
    return { ok:true, target:h, isIp:true, family:4 };
  }
  if(isPlausibleIPv6(h)){
    if(!opts.v6) return { ok:false, reason:'ipv6_unsupported_ip' };
    const c = classifyIpv6Address(h);
    if(!c) return { ok:false, reason:'invalid_target' };
    if(c.scope !== 'global-unicast' || privInternalHostReason(h)) return { ok:false, reason:'private_target' };
    return { ok:true, target:h, isIp:true, family:6 };
  }
  return { ok:false, reason:'not_ip' };
}
function niInt(v, min, max){ const n = (typeof v === 'string' && /^\d{1,10}$/.test(v)) ? Number(v) : v; return (Number.isInteger(n) && n >= min && n <= max) ? n : null; }
function niDateToIso(v, nowMs){ return (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v)) ? ceSafeIso(v + 'T00:00:00Z', nowMs) : ceSafeIso(v, nowMs); }
function niStrList(arr, maxItems, maxLen){
  if(!Array.isArray(arr)) return [];
  const out = [];
  for(const x of arr.slice(0, maxItems * 3)){ const t = typeof x === 'string' ? smCleanText(x, maxLen) : ''; if(t && out.indexOf(t) < 0) out.push(t); if(out.length >= maxItems) break; }
  return out;
}
/* GreyNoise: noise y riot son booleanos obligatorios; la IP devuelta debe ser la consultada. */
function niParseGreyNoise(data, ip, nowMs){
  const bad = m => { throw extError('bad_greynoise_shape', 'Respuesta de GreyNoise con forma inesperada: ' + m); };
  if(!data || typeof data !== 'object' || Array.isArray(data)) bad('no es un objeto');
  if(typeof data.noise !== 'boolean' || typeof data.riot !== 'boolean') bad('faltan noise/riot');
  if(data.ip != null && data.ip !== ip) bad('la IP devuelta no coincide con la consultada');
  const cls = typeof data.classification === 'string' ? smCleanText(data.classification, 20).toLowerCase() : '';
  return { noise: data.noise, riot: data.riot, classification: ['benign', 'malicious', 'unknown'].indexOf(cls) >= 0 ? cls : '', name: smCleanText(data.name, 80), lastSeen: niDateToIso(data.last_seen, nowMs) };
}
/* InternetDB: listas acotadas y validadas; los CVE solo con forma CVE-AAAA-NNNN. */
function niParseInternetDb(data, ip){
  const bad = m => { throw extError('bad_internetdb_shape', 'Respuesta de InternetDB con forma inesperada: ' + m); };
  if(!data || typeof data !== 'object' || Array.isArray(data)) bad('no es un objeto');
  if(data.ip != null && data.ip !== ip) bad('la IP devuelta no coincide con la consultada');
  if(!Array.isArray(data.ports) && !Array.isArray(data.vulns) && !Array.isArray(data.tags) && !Array.isArray(data.hostnames) && !Array.isArray(data.cpes)) bad('sin campos esperados');
  const ports = (Array.isArray(data.ports) ? data.ports : []).map(p => niInt(p, 1, 65535)).filter(p => p !== null).slice(0, 100);
  const vulns = niStrList(data.vulns, 30, 20).filter(v => NI_CVE_RE.test(v)).map(v => v.toUpperCase());
  return { ports: [...new Set(ports)].sort((a, b) => a - b), hostnames: niStrList(data.hostnames, 10, 100), cpes: niStrList(data.cpes, 20, 100), tags: niStrList(data.tags, 15, 40), vulns };
}
/* RIPEstat prefix-overview: status ok, asns[] con ASN entero, announced booleano. */
function niParseRipeStat(json){
  const bad = m => { throw extError('bad_ripestat_shape', 'Respuesta de RIPEstat con forma inesperada: ' + m); };
  if(!json || typeof json !== 'object' || Array.isArray(json)) bad('no es un objeto');
  if(json.status != null && json.status !== 'ok') bad('estado distinto de «ok»');
  const d = json.data;
  if(!d || typeof d !== 'object' || Array.isArray(d)) bad('sin «data»');
  if(!Array.isArray(d.asns)) bad('sin lista de ASN');
  if(typeof d.announced !== 'boolean') bad('sin indicador «announced»');
  const asns = d.asns.slice(0, 10).map(a => { const n = niInt(a && a.asn, 1, 4294967295); return n ? { asn:n, holder: smCleanText(a.holder, 80) } : null; });
  if(asns.some(a => a === null)) bad('ASN no válido');
  const prefix = (typeof d.resource === 'string' && /^[0-9a-f:.]{2,45}\/\d{1,3}$/i.test(d.resource)) ? d.resource.toLowerCase() : '';
  return { announced: d.announced, asns, prefix, lessSpecific: d.is_less_specific === true };
}
/* ScanMalware por IP: solo total_scans (obligatorio), unique_urls, first_seen y last_seen. */
function niParseScanMalwareIp(data, nowMs){
  const bad = m => { throw extError('bad_scanmalware_ip_shape', 'Respuesta de ScanMalware (IP) con forma inesperada: ' + m); };
  if(!data || typeof data !== 'object' || Array.isArray(data)) bad('no es un objeto');
  const total = niInt(data.total_scans, 0, 1e9);
  if(total === null) bad('sin total_scans válido');
  return { total, uniqueUrls: niInt(data.unique_urls, 0, 1e9), firstSeen: ceSafeIso(data.first_seen, nowMs), lastSeen: ceSafeIso(data.last_seen, nowMs) };
}
const NI_COMMON_IP_LIMIT = 'Describe actividad o datos asociados a una IP, no a quien la analiza: una IP compartida (NAT, hosting, CDN), reutilizada o suplantada puede no corresponder al equipo o servicio concreto. Los datos pueden estar obsoletos.';
const niJsonOpts = rc => ({ headers:{ accept:'application/json' }, maxBytes: NI_MAX_BYTES, op: rc.op });
const niFinding = (id, sev, title, desc, evidence) => ({ sev, dim:'threat', id, role:'context', confidence:1, evidence, title, desc });

ceRegisterAdapter({
  id:'greynoise_community', label:'Actividad de escaneo observada (GreyNoise Community)', providerId:'greynoise_community', scope:'ip', indicatorType:'ip', queryType:'internet_noise_lookup', documented404:true,
  purpose:'Ver si GreyNoise ha observado esta IP escaneando internet o si es un servicio de negocio conocido.', method:'GET · /v3/community/<ip> (solo lectura, sin clave)',
  minimalData:'Solo la IP pública (IPv4); nunca el dominio, la URL ni otros datos del análisis.', timeoutMs: EXT_LIMITS.timeoutMs, maxBytes: NI_MAX_BYTES,
  limits:'Solo IPv4 enrutable; cuota diaria baja sin clave; «observada» no es «comprometida» y «no observada» no es «segura».',
  reportHosts:['viz.greynoise.io'], reportDest:'greynoise', reportLabel:'Ficha en GreyNoise Visualizer',
  eligibility: ip => niIpEligibility(ip, { v6:false }),
  preview: el => 'IP pública «' + el.target + '»: ¿observada escaneando internet? (GreyNoise Community)',
  warnings: () => ['GreyNoise ve también tu dirección IP. Sin clave, el servicio limita las consultas diarias.'],
  run: async (el, rc) => {
    try{ return { record: niParseGreyNoise(await fetchExternalJson('https://api.greynoise.io/v3/community/' + el.target, niJsonOpts(rc)), el.target, rc.nowMs) }; }
    catch(err){ if(err && err.extCode === 'http' && err.status === 404) return { notFound:true }; throw err; }   // 404 DOCUMENTADO: IP no observada ni en RIOT
  },
  interpret(res, el){
    const base = { indicator: el.target, indicatorType:'ip' };
    const lim = ['Cuota diaria baja y por IP de origen sin clave: si se agota, el estado es «Límite de peticiones».', NI_COMMON_IP_LIMIT];
    if(res && res.notFound) return Object.assign(base, { status:'not_found', reason:'http_404_documented', coverage:'partial', limitations: lim.concat(['La ausencia de coincidencias no equivale a seguridad: solo indica que GreyNoise no la ha visto escanear ni la tiene como servicio conocido.']),
      coverageNotes:['Solo el conjunto de datos de GreyNoise (sensores propios, últimos 90 días para «noise»).'],
      findings:[{ sev:'low', dim:'threat', id:'external.greynoise_not_observed', role:'limitation', confidence:1, evidence:{ provider:'GreyNoise Community', state:'not_found', reason:'http_404_documented' }, title:'GreyNoise: IP no observada', desc:'El servicio documenta que no la ha observado escaneando internet ni figura entre los servicios conocidos. No indica que sea segura.' }] });
    const r = res.record, findings = [];
    if(r.noise){
      const mal = r.classification === 'malicious';
      findings.push(niFinding('external.greynoise_noise', mal ? 'med' : 'low', 'GreyNoise: esta IP ha sido observada escaneando internet' + (r.classification ? ' (clasificación del servicio: ' + r.classification + ')' : ''),
        'Actividad observada por los sensores de GreyNoise en los últimos 90 días' + (r.lastSeen ? ' (última vez: ' + r.lastSeen.slice(0, 10) + ')' : '') + '. Es actividad de la IP, no una prueba de que el equipo esté comprometido ni de que lo que analizas sea malicioso. La clasificación es la opinión del servicio.', { provider:'GreyNoise Community', state:'found', classification:r.classification || null }));
    }
    if(r.riot) findings.push(niFinding('external.greynoise_riot', 'low', 'GreyNoise: IP de un servicio de negocio conocido' + (r.name ? ' (' + r.name + ')' : ''),
      'La IP figura entre servicios comunes (CDN, nube, correo…). Que un servicio sea conocido no significa que lo analizado sea seguro: un servicio legítimo puede alojar contenido malicioso.', { provider:'GreyNoise Community', state:'found', name:r.name || null }));
    if(!findings.length) return Object.assign(base, { status:'inconclusive', reason:'provider_inconclusive', coverage:'none', limitations: lim });
    return Object.assign(base, { status:'found', reason:'matches', coverage:'partial', observedAt: r.lastSeen, findings, limitations: lim.concat(['La fecha «observada» es la última vez que GreyNoise vio actividad, no la de hoy.']),
      coverageNotes:['Solo el conjunto de datos de GreyNoise Community (subconjunto reducido de su API completa).'], reportUrl: 'https://viz.greynoise.io/' + (r.riot && !r.noise ? 'riot/' : 'ip/') + el.target });
  }
});
ceRegisterAdapter({
  id:'ripestat', label:'Enrutamiento: ASN y prefijo (RIPEstat)', providerId:'ripestat', scope:'ip', indicatorType:'ip', queryType:'bgp_prefix_overview',
  purpose:'Ver qué red (ASN y prefijo) anuncia esta IP en el enrutamiento de internet.', method:'GET · /data/prefix-overview (solo lectura, sin clave)',
  minimalData:'La IP pública y el identificador de aplicación «' + NI_SOURCEAPP + '» (que pide la documentación de RIPEstat); nunca el dominio ni otros datos.', timeoutMs: EXT_LIMITS.timeoutMs, maxBytes: NI_MAX_BYTES,
  limits:'Datos de enrutamiento (RIPE NCC); el titular de un ASN no indica quién usa la IP ni si está comprometida.',
  reportDest:'ripestat', reportLabel:'Ficha en RIPEstat',
  eligibility: ip => niIpEligibility(ip, { v6:true }),
  preview: el => 'IP pública «' + el.target + '»: ASN y prefijo anunciado (RIPEstat, sourceapp=' + NI_SOURCEAPP + ')',
  warnings: () => ['El RIPE NCC ve también tu dirección IP. Servicio para análisis de red; sus condiciones restringen la reutilización comercial.'],
  run: async (el, rc) => niParseRipeStat(await fetchExternalJson('https://stat.ripe.net/data/prefix-overview/data.json?resource=' + encodeURIComponent(el.target) + '&sourceapp=' + NI_SOURCEAPP, niJsonOpts(rc))),
  interpret(r, el){
    const base = { indicator: el.target, indicatorType:'ip' };
    const lim = ['Describe el enrutamiento (quién anuncia la red), no la reputación: un ASN de nube o de un operador puede alojar de todo.', 'RIPEstat no indica una fecha de observación propia: son datos de enrutamiento recientes, no necesariamente de hoy.', NI_COMMON_IP_LIMIT];
    const list = r.asns.map(a => 'AS' + a.asn + (a.holder ? ' (' + a.holder + ')' : '')).join(', ');
    const f = r.announced && r.asns.length
      ? niFinding('external.ripestat_routing', 'low', 'RIPEstat: la IP pertenece al prefijo ' + (r.prefix || '(no indicado)') + ' anunciado por ' + list,
          'Origen del anuncio en el enrutamiento: ' + list + '.' + (r.asns.length > 1 ? ' Hay varios ASN de origen (anycast o conflicto de anuncio): no es en sí una señal de riesgo.' : '') + (r.lessSpecific ? ' El prefijo es menos específico que la IP consultada.' : '') + ' El titular del ASN describe la red, no a quien usa la IP.', { provider:'RIPEstat', announced:true, prefix:r.prefix || null, asns:r.asns.map(a => a.asn) })
      : niFinding('external.ripestat_not_announced', 'low', 'RIPEstat: no figura anunciada en el enrutamiento',
          'RIPEstat no encuentra un prefijo anunciado que cubra esta IP. Puede ser un bloque sin enrutar, retirado o reservado; no prueba por sí solo nada sobre su uso.', { provider:'RIPEstat', announced:false });
    return Object.assign(base, { status:'found', reason:'matches', coverage:'partial', findings:[f], limitations: lim, coverageNotes:['Una sola fuente de enrutamiento (RIPEstat/RIS).'], counts:{ asns: r.asns.length, announced: r.announced ? 1 : 0 },
      reportUrl: 'https://stat.ripe.net/app/launchpad/' + encodeURIComponent(el.target) });
  }
});
ceRegisterAdapter({
  id:'internetdb', label:'Exposición observada (InternetDB de Shodan)', providerId:'internetdb', scope:'ip', indicatorType:'ip', queryType:'exposure_lookup', documented404:true,
  purpose:'Ver los puertos, nombres y CVE asociados que Shodan observó en su último rastreo de esta IP (datos pasivos; Vigía no escanea nada).', method:'GET · /<ip> (solo lectura, sin clave)',
  minimalData:'Solo la IP pública (IPv4); nunca el dominio ni otros datos del análisis.', timeoutMs: EXT_LIMITS.timeoutMs, maxBytes: NI_MAX_BYTES,
  limits:'Rastreo semanal de Shodan: puede estar obsoleto; los CVE son inferidos de versiones detectadas, no verificados; solo IPv4; uso no comercial.',
  reportDest:'internetdb', reportLabel:'Respuesta original (JSON)',
  eligibility: ip => niIpEligibility(ip, { v6:false }),
  preview: el => 'IP pública «' + el.target + '»: puertos y CVE asociados observados por Shodan (InternetDB)',
  warnings: () => ['Úsalo para IP de tu propia infraestructura o que estés autorizado a revisar: son datos de exposición de un servidor.', 'Shodan ve también tu dirección IP.'],
  run: async (el, rc) => {
    try{ return { record: niParseInternetDb(await fetchExternalJson('https://internetdb.shodan.io/' + el.target, niJsonOpts(rc)), el.target) }; }
    catch(err){ if(err && err.extCode === 'http' && err.status === 404) return { notFound:true }; throw err; }   // 404 DOCUMENTADO: sin información
  },
  interpret(res, el){
    const base = { indicator: el.target, indicatorType:'ip' };
    const lim = ['Los datos se actualizan semanalmente y no llevan fecha propia: pueden estar obsoletos.', 'No es un escaneo de Vigía: es lo que Shodan registró antes. Un puerto abierto o un CVE asociado no prueban una intrusión ni una vulnerabilidad real.', 'Gratuito para uso no comercial.', NI_COMMON_IP_LIMIT];
    if(res && res.notFound) return Object.assign(base, { status:'not_found', reason:'http_404_documented', coverage:'partial', coverageNotes:['Solo lo que el rastreo de Shodan alcanzó.'], limitations: lim.concat(['La ausencia de datos no equivale a seguridad ni a que no haya servicios expuestos.']),
      findings:[{ sev:'low', dim:'threat', id:'external.internetdb_no_data', role:'limitation', confidence:1, evidence:{ provider:'InternetDB', state:'not_found', reason:'http_404_documented' }, title:'InternetDB: sin información de esta IP', desc:'El servicio documenta que no tiene datos de esta IP. No indica que no haya servicios expuestos.' }] });
    const r = res.record, findings = [];
    if(r.ports.length) findings.push(niFinding('external.internetdb_ports', 'low', 'InternetDB: puertos observados abiertos (' + r.ports.length + ')', 'Puertos: ' + r.ports.join(', ') + '. Es lo que Shodan vio en su último rastreo, no una comprobación actual de Vigía.', { provider:'InternetDB', ports:r.ports }));
    if(r.vulns.length) findings.push(niFinding('external.internetdb_vulns', 'low', 'InternetDB: CVE asociados (' + r.vulns.length + ', inferidos)', r.vulns.join(', ') + '. Shodan los infiere de versiones de software detectadas; pueden no aplicar (parches retroactivos, falsos positivos).', { provider:'InternetDB', vulns:r.vulns }));
    if(r.tags.length) findings.push(niFinding('external.internetdb_tags', 'low', 'InternetDB: etiquetas del servicio', r.tags.join(', ') + '. Son etiquetas propias de Shodan, no verificadas por Vigía.', { provider:'InternetDB', tags:r.tags }));
    if(r.hostnames.length) findings.push(niFinding('external.internetdb_hostnames', 'low', 'InternetDB: nombres asociados a la IP', r.hostnames.join(', ') + '. Un nombre asociado no prueba quién controla la IP.', { provider:'InternetDB', hostnames:r.hostnames }));
    if(r.cpes.length) findings.push(niFinding('external.internetdb_cpes', 'low', 'InternetDB: software detectado (CPE)', r.cpes.join(', '), { provider:'InternetDB', cpes:r.cpes }));
    if(!findings.length) return Object.assign(base, { status:'inconclusive', reason:'provider_inconclusive', coverage:'none', limitations: lim });
    return Object.assign(base, { status:'found', reason:'matches', coverage:'partial', findings, limitations: lim, coverageNotes:['Solo lo que el rastreo de Shodan alcanzó.'], counts:{ ports:r.ports.length, vulns:r.vulns.length, tags:r.tags.length }, reportUrl: 'https://internetdb.shodan.io/' + el.target });
  }
});
ceRegisterAdapter({
  id:'scanmalware_ip', label:'IP vista en análisis públicos (ScanMalware)', providerId:'scanmalware', scope:'ip', indicatorType:'ip', queryType:'public_scan_ip_stats',
  purpose:'Ver en cuántos análisis públicos de ScanMalware aparece esta IP.', method:'GET · /api/v1/search/ip/<ip>/stats (solo lectura, sin clave)',
  minimalData:'Solo la IP pública (IPv4); no se envía ninguna URL para que la escaneen.', timeoutMs: SM_LIMITS.timeoutMs, maxBytes: SM_LIMITS.maxBytes,
  limits:'Solo análisis públicos; en hosting compartido o CDN una IP sirve muchos sitios no relacionados: aparecer no prueba nada.',
  eligibility: ip => niIpEligibility(ip, { v6:false }),
  preview: el => 'IP pública «' + el.target + '»: análisis públicos que la vieron (ScanMalware)',
  warnings: () => ['ScanMalware registra tu IP y lo que consultas durante unos 14-30 días.', 'No se ha podido leer su página oficial de API desde Vigía; la forma de respuesta se valida de forma estricta.'],
  run: async (el, rc) => niParseScanMalwareIp(await fetchExternalJson('https://scanmalware.com/api/v1/search/ip/' + el.target + '/stats?limit=100', { headers:{ accept:'application/json' }, maxBytes: SM_LIMITS.maxBytes, op: rc.op }), rc.nowMs),
  interpret(r, el){
    const base = { indicator: el.target, indicatorType:'ip' };
    const lim = ['Solo análisis públicos: no incluye análisis no listados ni privados.', '«Visto» no significa «alojado» ni «malicioso»: en hosting compartido o CDN una IP sirve muchos sitios no relacionados.', NI_COMMON_IP_LIMIT];
    if(r.total === 0) return Object.assign(base, { status:'not_found', reason:'no_matches', coverage:'partial', coverageNotes:['Solo análisis públicos.'], limitations: lim });
    return Object.assign(base, { status:'found', reason:'matches', coverage:'partial', observedAt: r.lastSeen, coverageNotes:['Solo análisis públicos.'], limitations: lim, counts:{ scans:r.total, unique_urls:r.uniqueUrls },
      findings:[niFinding('external.scanmalware_ip_seen', 'low', 'ScanMalware: la IP aparece en ' + r.total + ' análisis públicos', 'Primera vez vista: ' + (r.firstSeen ? r.firstSeen.slice(0, 10) : 'no indicada') + '; última: ' + (r.lastSeen ? r.lastSeen.slice(0, 10) : 'no indicada') + (r.uniqueUrls != null ? '; direcciones distintas: ' + r.uniqueUrls : '') + '. Aparecer no indica por sí solo que la IP sea mala.', { provider:'ScanMalware', scans:r.total })] });
  }
});
Object.freeze(CE_ORDER);

/* Hallazgo «no hubo respuesta útil»: siempre una limitación (role:'limitation'), nunca una señal sobre el dominio. */
function ceStatusFinding(adOrId, k){
  const ad = typeof adOrId === 'string' ? CE_ADAPTERS[adOrId] : adOrId; const label = ad ? ad.label : 'Comprobación externa';
  return { sev:'low', dim:'threat', id:'external.' + (ad ? ad.id : 'check') + '_' + k.status, role:'limitation', confidence:1,
    evidence:{ provider: ad ? ad.providerName : null, state:k.status, reason:k.reason }, title: label + ': ' + (CE_STATUS_TEXT[k.status] || k.status).toLowerCase(),
    desc: ceReasonText(k.reason) + ' No es una señal sobre ' + (ad && ad.scope === 'file' ? 'el archivo' : (ad && ad.scope === 'ip' ? 'la IP' : 'el dominio')) + '.' };
}

/* ---------------------------- Ejecución ---------------------------- */
/* Una comprobación. NUNCA lanza por culpa del proveedor: devuelve siempre { ad, evidence, findings } o { ad, dropped:true } si la sesión
   se borró / se revocó el permiso mientras llegaba la respuesta (una respuesta tardía no repuebla resultados borrados). */
async function ceRunCheck(checkId, host, opts){
  opts = opts || {};
  const ad = CE_ADAPTERS[checkId]; if(!ad) throw new Error('Comprobación desconocida: ' + checkId);
  const nowMs = Date.now(), queriedAt = new Date(nowMs).toISOString(), epoch = _privSessionEpoch, op = opts.op || null;
  const build = (o, fullFindings) => ({ ad, evidence: ceMakeEvidence(ad, Object.assign({ queriedAt, indicator: host }, o)), findings: fullFindings || o.findings || [] });
  const failed = err => { const k = ceClassifyError(err, ad); return build({ status:k.status, reason:k.reason, coverage:'none', limitations:[ceReasonText(k.reason)] }, [ceStatusFinding(ad, k)]); };
  const el = ad.eligibility(host);
  if(!el.ok) return build({ status:'not_applicable', reason:el.reason, coverage:'none', limitations:[ceReasonText(el.reason)] }, [ceStatusFinding(ad, { status:'not_applicable', reason:el.reason })]);
  let raw;
  try{
    if(!ad.ownConsent && !opts.consented) await requestExternalConsent([ad.providerId], { preview: ad.preview(el), warnings: ad.warnings(el).concat(opts.extraWarnings || []), op });
    if(op && !privOpAlive(op)) throw privError('revoked', 'la comprobación ya no está en curso');
    raw = await ad.run(el, { op, nowMs });
  }catch(err){ if(epoch !== _privSessionEpoch || privSessionBlocked()) return { ad, dropped:true }; return failed(err); }
  if(epoch !== _privSessionEpoch || privSessionBlocked() || (op && !privOpAlive(op))) return { ad, dropped:true };
  let it;
  try{ it = ad.interpret(raw, el, nowMs); }
  catch(err){ return failed(isPrivacyBlockError(err) ? err : extError('unexpected_shape', 'interpretación fallida')); }
  return build(it);
}

/* ---------------------------- Evidencia en memoria + informes ---------------------------- */
const ceStore = {};   // uid del informe -> { adapterId -> { evidence, include } }   SOLO memoria; jamás historial ni localStorage
const fiStore = {};   // v218: uid del informe -> hash SHA-256 del archivo analizado. SOLO memoria (no va al DOM ni al historial); se borra con el resto de la evidencia
function ceClearAll(){ Object.keys(ceStore).forEach(k => { delete ceStore[k]; }); Object.keys(fiStore).forEach(k => { delete fiStore[k]; }); try{ if(typeof appFactsClearAll === 'function') appFactsClearAll(); }catch(_){ /* v221 */ } }
function cePrune(){ Object.keys(ceStore).forEach(k => { if(typeof reportStore === 'undefined' || !reportStore[k]) delete ceStore[k]; }); Object.keys(fiStore).forEach(k => { if(typeof reportStore === 'undefined' || !reportStore[k]) delete fiStore[k]; }); try{ if(typeof appFactsPrune === 'function') appFactsPrune(); }catch(_){ /* v221 */ } }
function ceRemember(uid, ev, key, findings){   // v219: key distinto por IP (varias IP en un mismo informe) y hallazgos completos para reutilizar el resultado
  if(typeof reportStore === 'undefined' || !reportStore[uid] || privSessionBlocked()) return false;
  cePrune(); const bag = (ceStore[uid] = ceStore[uid] || {}); bag[key || ev.adapter] = { evidence: ev, include: false, findings: findings || null };
  ceNoteCoverage(uid, bag);
  const ks = Object.keys(bag); if(ks.length > 40) ks.slice(0, ks.length - 40).forEach(k => { delete bag[k]; });
  return true;
}
// Refleja en la cobertura que la reputación SÍ se consultó (sin copiar indicadores ni respuestas).
function ceNoteCoverage(uid, bag){
  const ev = Object.values(bag).map(x => x.evidence), n = ev.filter(e => e.status === 'found' || e.status === 'not_found').length;
  const run = { state: n === ev.length ? 'completed' : n ? 'partial' : 'failed', source: 'consulta externa' + (ev.some(e => e.reason === 'cancelled') ? ' cancelada; la solicitud pudo enviarse' : '') };
  ceWriteCoverage(uid, run);
}
function ceWriteCoverage(uid, run){
  const anotar = (id, check) => { const r = reportStore[id]; if(!r || !r.findings) return; if(!r.findings.checkRuns) Object.defineProperty(r.findings, 'checkRuns', { value:{}, configurable:true }); r.findings.checkRuns[check] = run; delete r.assessment; };
  anotar(uid, 'url.reputation');
  document.querySelectorAll('#archivos-results .card[data-report-uid]').forEach(c => { const id = c.dataset.reportUid; if(reportStore[id] && reportStore[id].kind === 'qr' && c.querySelector(`[data-ce-uid="${uid}"], [data-uid="${uid}"]`)) anotar(id, 'qr.reputation'); });
}
function ceIncluded(uid){ const s = ceStore[uid]; return s ? Object.keys(s).map(k => s[k]).filter(x => x.include).map(x => x.evidence) : []; }
const CE_EXPORT_NOTE = 'La evidencia externa (external_evidence), si se incluye, es información de terceros en la fecha indicada: no modifica la puntuación local, no es un veredicto y la ausencia de coincidencias no indica que algo sea seguro.';
function ceMaskIndicator(e, anon){
  if(!anon || !e.indicator) return e.indicator;
  if(e.indicatorType === 'sha256') return e.indicator.slice(0, 12) + '… (hash enmascarado)';
  if(e.indicatorType === 'ip') return e.indicator.indexOf(':') >= 0 ? e.indicator.split(':').slice(0, 2).join(':') + '::… (IP enmascarada)' : e.indicator.split('.').slice(0, 3).join('.') + '.x (IP enmascarada)';
  return e.indicator;
}
function ceExportEvidence(e, anon){
  const o = { provider:e.provider, indicatorType:e.indicatorType, indicator:ceMaskIndicator(e, anon), queryType:e.queryType, status:e.status, reason:e.reason, observedAt:e.observedAt, queriedAt:e.queriedAt,
    coverage:{ state:e.coverage.state, notes:e.coverage.notes.slice() }, limitations:e.limitations.slice(), counts:e.counts || null };
  if(anon){ o.findings = e.findings.map(f => ({ id:f.id, sev:f.sev })); o.reportUrl = null; }   // enmascarado: sin texto de terceros ni enlaces a informes ajenos
  else { o.findings = e.findings.map(f => ({ id:f.id, sev:f.sev, title:f.title })); o.reportUrl = e.reportUrl; }
  return o;
}
/* Devuelve una COPIA del informe con la evidencia que la persona marcó. Sin marcas, devuelve el mismo informe. */
function ceAttachEvidence(uid, report, anon){
  const list = ceIncluded(uid); if(!report || !list.length) return report;
  return Object.assign({}, report, { externalEvidence: list.map(e => {
    const o = ceExportEvidence(e, !!anon);
    // QR enmascarado: ni el indicador ni el texto libre del proveedor, que pueden repetir el contenido del código.
    if(anon && report.kind === 'qr') Object.assign(o, { indicator:'[indicador omitido]', reason:null, limitations:[], coverage:{ state:o.coverage.state, notes:[] } });
    return o;
  }) });
}

/* ---------------------------- Componente «Comprobaciones complementarias» ---------------------------- */
function renderComplementaryChecks(host, uid, opts){
  opts = opts || {};   // v220: opts.keyed (una evidencia por dominio), opts.origin (email|sms|qr), opts.title, opts.label
  const rows = CE_ORDER.filter(id => CE_ADAPTERS[id].scope === 'domain').map(id => { const a = CE_ADAPTERS[id];
    return `<div class="ce-row"><div><b>${escapeHtml(a.label)}</b><div class="hint">${escapeHtml(a.providerName)} · Se envía: ${escapeHtml(a.minimalData)}</div></div><button type="button" class="btn ghost ce-run-btn" data-ce="${id}">Consultar</button></div>`; }).join('');
  return `<div class="result-block" data-ce-uid="${escapeHtml(uid)}" data-ce-host="${encodeURIComponent(host)}"${opts.keyed ? ' data-ce-keyed="1"' : ''}${opts.origin ? ' data-ce-origin="' + escapeHtml(opts.origin) + '"' : ''}>
    <h3>${opts.title ? escapeHtml(opts.title) : 'Comprobaciones complementarias'}</h3>
    <p class="hint">Opcionales: Vigía no consulta nada por su cuenta. Cada una pide tu permiso, muestra qué se envía y el resultado es la opinión o el dato de un tercero en una fecha concreta: no cambia la puntuación de arriba y ausencia de resultados no significa que sea seguro.</p>
    <div class="only-basico"><p class="hint">Recomendado: comprobar si listas públicas y servicios de análisis ya tienen datos sobre este dominio.</p>
      <div class="row mt"><button type="button" class="btn ghost ce-run-btn" data-ce="recommended">${opts.label ? escapeHtml(opts.label) : 'Comprobar si otros servicios ya lo conocen'}</button></div></div>
    <div class="only-avanzado">${rows}<div class="row mt"><button type="button" class="btn ghost ce-run-btn" data-ce="recommended">Comprobación recomendada: listas de bloqueo + urlscan.io</button></div></div>
    <div class="ce-out mt" aria-live="polite"></div>
  </div>`;
}
/* v219 — Bloque «Comprobaciones de red» para UNA IP pública (módulo IP, conexiones de red y las IP a las que resuelve un dominio).
   Cada IP es un dato distinto: pide su propio permiso por operación. Un resultado ya obtenido para la misma IP en este análisis se
   reutiliza (sin volver a enviar nada) durante 10 minutos; no se mezcla entre análisis distintos. */
const NI_REUSE_MS = 10 * 60 * 1000;
function renderNetworkChecks(ip, uid, opts){
  opts = opts || {};
  if(!uid || !niIpEligibility(ip, { v6:true }).ok) return '';
  const ids = CE_ORDER.filter(id => CE_ADAPTERS[id].scope === 'ip' && CE_ADAPTERS[id].eligibility(ip).ok);
  if(!ids.length) return '';
  const rows = ids.map(id => { const a = CE_ADAPTERS[id];
    return `<div class="ce-row"><div><b>${escapeHtml(a.label)}</b><div class="hint">${escapeHtml(a.providerName)} · Se envía: ${escapeHtml(a.minimalData)}</div></div><button type="button" class="btn ghost ce-run-btn" data-ce="${id}">Consultar</button></div>`; }).join('');
  const hasRec = CE_RECOMMENDED_IP.some(id => ids.indexOf(id) >= 0);
  const recBtn = hasRec ? '<div class="row mt"><button type="button" class="btn ghost ce-run-btn" data-ce="recommended-ip">Comprobar actividad de escaneo y red de esta IP</button></div>' : '';
  return `<div class="result-block${opts.compact ? ' only-avanzado' : ''}" data-ce-uid="${escapeHtml(uid)}" data-ce-host="${encodeURIComponent(ip)}">
    <h3>${opts.compact ? 'Comprobaciones de red de ' + escapeHtml(ip) : 'Comprobaciones de red (opcional)'}</h3>
    <p class="hint">Vigía no consulta nada por su cuenta. Cada comprobación pide tu permiso, muestra qué se envía (solo esta IP) y devuelve datos históricos de un tercero: describen actividad o enrutamiento de la IP, no demuestran que algo esté comprometido, y que no haya resultados no significa que sea segura. No cambian la puntuación.</p>
    <div class="only-basico">${recBtn}</div>
    <div class="only-avanzado">${rows}${recBtn}</div>
    <div class="ce-out mt" aria-live="polite"></div>
  </div>`;
}
/* =========================================================================
   v220 — Email, SMS & Phone Intelligence. Reutiliza el motor de v217 (registro de proveedores, consentimiento por operación,
   evidencia normalizada, estados, exportación opcional): no hay otro centro de privacidad, otro diálogo ni otro formato de evidencia.
   Qué añade (todo a petición; nada se consulta solo):
   · Los ENLACES de correo, SMS, QR y documentos ya pasaban por la tarjeta de URL (con sus comprobaciones complementarias y su permiso
     propio): se conserva tal cual. Faltaba lo que NO es un enlace: el dominio del remitente de un correo (From, Return-Path, Reply-To),
     los dominios escritos sin «https://» en un SMS y el destinatario de un QR de correo (mailto:/MATMSG). Se extraen EN EL DISPOSITIVO y
     cada dominio es una operación distinta, con su propio permiso y su propia evidencia (clave «adaptador@dominio»).
   · Solo viaja el DOMINIO: nunca el mensaje, las cabeceras, los adjuntos, la dirección completa, la imagen del QR ni el número.
   · No se ofrecen comprobaciones para servicios de correo gratuito (gmail.com…: su reputación no dice nada del remitente), acortadores
     (su reputación no describe el destino), IP literales ni nombres internos o no públicos.
   · Internet.nl: ACCESO MANUAL a la prueba de correo del dominio (SPF/DKIM/DMARC/DNSSEC/STARTTLS/DANE). Es una prueba ACTIVA que lanza
     Internet.nl contra el dominio; se avisa en el diálogo de apertura. Describe la configuración del dominio, no la autenticidad del
     mensaje. No se usa su API por lotes.
   · CNMC: ACCESO MANUAL a numeración y portabilidad (España). El servicio es de consulta única, con límite diario y sin acceso
     automático permitido (lo indica su ficha en datos.gob.es): Vigía no consulta nada ni pasa el número; lo escribe la persona.
     Operador y numeración no identifican al titular ni prueban fraude; el identificador de llamada/SMS puede suplantarse.
   · Have I Been Pwned: bloque aparte y manual, solo para cuentas propias; una filtración no prueba phishing. Sin API ni direcciones.
   · ListaSpam se conserva como reportes comunitarios (orientativos).
   NO verificado desde aquí (sin red real): CORS real de los proveedores desde el origen publicado ni el comportamiento actual de las
   páginas de Internet.nl, CNMC y Have I Been Pwned más allá de lo que documentan; si un proveedor falla, el estado es «No disponible»,
   nunca «sin coincidencias». */
const EI_MAX_DOMAINS = 4;
const EI_ORIGIN_NOUN = Object.freeze({ email:'correo', sms:'SMS', qr:'código QR' });
const EI_SKIP_TEXT = Object.freeze({
  free_mail:'es un servicio de correo gratuito: su reputación no dice nada de quién escribió el mensaje',
  shortener:'es un acortador de enlaces: su reputación no describe a dónde lleva realmente',
  ip_literal:'es una dirección IP, no un nombre de dominio',
  private_target:'es un nombre interno o de red privada: no sale del dispositivo',
  non_public_name:'no es un nombre de dominio público',
  not_domain:'no es un dominio registrable',
  invalid_target:'no tiene forma de dominio'
});
function eiOriginWarnings(origin){
  const m = {
    email:'Este dominio sale de un correo que has recibido. Solo se envía el dominio: nunca el mensaje, las cabeceras, los adjuntos ni la dirección completa. Aun así, consultarlo indica a ese servicio que te interesa ese dominio.',
    sms:'Este dominio sale de un SMS que has recibido. Solo se envía el dominio: nunca el texto del mensaje ni el número del remitente. Aun así, consultarlo indica a ese servicio que te interesa ese dominio.',
    qr:'Este dominio sale de un código QR. Solo se envía el dominio: nunca la imagen ni el resto del contenido. Aun así, consultarlo indica a ese servicio que te interesa ese dominio.'
  };
  return m[origin] ? [m[origin], 'La reputación de un dominio no demuestra que este mensaje sea auténtico ni falso: un dominio legítimo puede ser suplantado y uno poco conocido puede ser honesto.'] : [];
}
function eiCleanDomain(d){
  const t = String(d == null ? '' : d).trim().toLowerCase().replace(/^[<\s.]+/, '').replace(/[>\s.,;:'")\]]+$/, '');
  return (t && t.length <= 253) ? t : '';
}
/* Clasifica un dominio candidato: { ok:true, domain, registrable } o { ok:false, domain, skip } con el motivo. */
function eiClassify(domain){
  const d = eiCleanDomain(domain);
  if(!d) return { ok:false, domain:'', skip:'invalid_target' };
  const el = ceHostEligibility(d);
  if(!el.ok) return { ok:false, domain:d, skip:el.reason };
  const reg = String(el.registrable || '').toLowerCase();
  if(typeof FREE_WEBMAIL_DOMAINS !== 'undefined' && (FREE_WEBMAIL_DOMAINS.indexOf(d) >= 0 || FREE_WEBMAIL_DOMAINS.indexOf(reg) >= 0)) return { ok:false, domain:d, skip:'free_mail' };
  if(typeof isKnownShortenerHost === 'function' && isKnownShortenerHost(d)) return { ok:false, domain:d, skip:'shortener' };
  return { ok:true, domain:d, registrable:reg };
}
function eiHostOfUrl(u){
  try{ const s = String(u || '').trim(); return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : 'https://' + s).hostname.toLowerCase().replace(/\.$/, ''); }catch(_){ return ''; }
}
function eiDomainOfAddress(addr){
  const m = /^[^\s@<>,;]+@([^\s@<>,;]+)$/.exec(String(addr == null ? '' : addr).trim().replace(/^<|>$/g, ''));
  return m ? eiCleanDomain(m[1]) : '';
}
/* SMS: dominios escritos en el texto que NO son ya un enlace analizado (esos tienen su propia tarjeta con sus comprobaciones). */
function eiSmsDomains(text){
  const t = String(text == null ? '' : text);
  let covered = new Set();
  try{ covered = new Set(extractSmsLinks(t).map(eiHostOfUrl).filter(Boolean)); }catch(_){ /* sin enlaces */ }
  let found = [];
  try{ found = extractDomains(t); }catch(_){ found = []; }
  /* extractDomains solo reconoce los TLD habituales: en un SMS de fraude son frecuentes los TLD baratos (.tk, .work, .click…). Se añaden los de la
     lista de TLD de riesgo que ya usa Vigía (sin «zip»/«mov», que en un texto suelen ser nombres de archivo). Entrada acotada y regex con repeticiones limitadas. */
  try{
    const extra = new Set((typeof SUSPICIOUS_TLDS !== 'undefined' ? SUSPICIOUS_TLDS : []).filter(x => x !== 'zip' && x !== 'mov'));
    const re = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,6}([a-z]{2,24})\b/gi; let m;
    const head = t.slice(0, 5000);
    while((m = re.exec(head))){ const d = m[0].toLowerCase(); if(extra.has(m[1].toLowerCase()) && found.indexOf(d) < 0) found.push(d); if(found.length > 60) break; }
  }catch(_){ /* se conservan los ya encontrados */ }
  return found.map(eiCleanDomain).filter(d => d && !covered.has(d)).map(d => ({ domain:d, role:'escrito en el texto' }));
}
/* QR de correo: destinatarios de mailto: y MATMSG (TO:). El contenido del QR no sale del dispositivo. */
function eiQrMailDomains(text){
  const t = String(text == null ? '' : text).trim();
  let raw = '';
  if(/^mailto:/i.test(t)) raw = t.replace(/^mailto:/i, '').split('?')[0];
  else if(/^matmsg:/i.test(t)){ const m = t.match(/TO:([^;]*);/i); raw = m ? m[1] : ''; }
  else return [];
  const out = [];
  raw.split(',').slice(0, 3).forEach(a => { let x = a.trim(); try{ x = decodeURIComponent(x); }catch(_){ /* se deja como está */ } const d = eiDomainOfAddress(x); if(d) out.push({ domain:d, role:'destinatario del correo del QR' }); });
  return out;
}
function eiInternetNlLinks(items){
  const ok = items.filter(i => i.ok).slice(0, 3);
  if(!ok.length) return '';
  return `<div class="result-block"><h3>Prueba manual del correo del dominio</h3>
    <p class="hint">Internet.nl, un servicio público de los Países Bajos, comprueba cómo está configurado el correo de un dominio. Es un acceso manual: Vigía no consulta nada. <b>No dice si este mensaje es auténtico</b>: un dominio bien configurado también puede enviar fraude, y uno mal configurado puede enviar correo legítimo.</p>
    <p class="hint only-avanzado">Comprueba, según el servicio: SPF, DKIM, DMARC, DNSSEC, STARTTLS y DANE. Es una prueba activa: al abrir la página, los servidores de Internet.nl se conectan al DNS y a los servidores de correo del dominio, y el informe queda en un enlace permanente. Vigía no usa su API por lotes.</p>
    <div class="manual-links">${ok.map(i => privNavLink('internetnl', d => 'https://internet.nl/mail/' + encodeURIComponent(d) + '/', 'Probar el correo de «' + i.domain + '» ↗', { datum: i.domain })).join('')}</div></div>`;
}
/* Sección común «Dominios del correo / SMS / QR». cands: [{ domain, role }]. Devuelve '' si no hay nada que ofrecer. */
function eiDomainSection(cands, uid, origin, opts){
  opts = opts || {};
  if(!uid || !EI_ORIGIN_NOUN[origin]) return '';
  const seen = new Map();
  (cands || []).forEach(c => {
    const d = eiCleanDomain(c && c.domain); if(!d) return;
    if(seen.has(d)) { if(c.role && seen.get(d).roles.indexOf(c.role) < 0) seen.get(d).roles.push(c.role); }
    else seen.set(d, { domain:d, roles: c && c.role ? [c.role] : [] });
  });
  const items = [...seen.values()].map(it => Object.assign(it, eiClassify(it.domain)));
  if(!items.length) return '';
  const okAll = items.filter(i => i.ok), ok = okAll.slice(0, EI_MAX_DOMAINS), skipped = items.filter(i => !i.ok).slice(0, 6);
  const noun = EI_ORIGIN_NOUN[origin];
  const blocks = ok.map(i => renderComplementaryChecks(i.domain, uid, { keyed:true, origin, title:'«' + i.domain + '»' + (i.roles.length ? ' · ' + i.roles.join(', ') : ''), label:'Comprobar si otros servicios ya conocen «' + i.domain + '»' })).join('');
  const more = okAll.length > ok.length ? `<p class="hint">Se ofrecen los ${EI_MAX_DOMAINS} primeros dominios; hay ${okAll.length - ok.length} más sin comprobar.</p>` : '';
  const skip = skipped.length ? `<p class="hint">No se ofrece comprobar: ${skipped.map(i => '«' + escapeHtml(i.domain.slice(0, 60)) + '» (' + escapeHtml(EI_SKIP_TEXT[i.skip] || 'no se puede comprobar') + ')').join('; ')}.</p>` : '';
  if(!ok.length && !skip) return '';
  const inner = `<h3>Dominios de este ${escapeHtml(noun)} (opcional)</h3>
    <p class="hint">Vigía ha sacado estos dominios del ${escapeHtml(noun)} en tu dispositivo. Cada comprobación pide tu permiso por separado y envía solo el dominio, nunca el contenido. El resultado es la opinión o el dato de un tercero: no cambia la puntuación y la ausencia de resultados no significa que sea seguro.</p>
    ${blocks}${more}${skip}${(opts.internetNl && origin === 'email') ? eiInternetNlLinks(items) : ''}`;
  return opts.card === false ? `<div class="mt ei-domains">${inner}</div>` : `<div class="card ei-domains">${inner}</div>`;
}
function eiEmailSection(uid, res){
  try{
    if(!res) return '';
    return eiDomainSection([{ domain:res.fromDomain, role:'remitente visible (From)' }, { domain:res.returnDomain, role:'Return-Path' }, { domain:res.replyDomain, role:'Responder a (Reply-To)' }], uid, 'email', { internetNl:true });
  }catch(_){ return ''; }
}
function eiSenderDomainSection(uid, domain){
  try{ return eiDomainSection([{ domain, role:'dominio analizado' }], uid, 'email', { internetNl:true, card:false }); }catch(_){ return ''; }
}
function eiSmsSection(uid, sender, text){
  try{
    const dom = eiDomainSection(eiSmsDomains(text), uid, 'sms');
    const s = String(sender == null ? '' : sender).trim();
    return dom + (/^\+?\d[\d\s]{6,}$/.test(s) ? eiPhoneManualBlock(s) : '');
  }catch(_){ return ''; }
}
function eiQrSection(uid, decodedText){
  try{ return eiDomainSection(eiQrMailDomains(decodedText), uid, 'qr'); }catch(_){ return ''; }
}
/* Teléfono: acceso manual a la CNMC (solo números españoles reconocidos por la tabla de Vigía). No se consulta nada ni se pasa el número. */
function eiPhoneManualBlock(raw){
  try{
    const phone = normalizePhoneNumber(String(raw == null ? '' : raw));
    if(!phone || phone.country !== 'ES') return '';
    const meta = classifyPhoneNumberingMetadata(phone);
    if(meta.status !== 'known') return '';
    const base = 'https://numeracionyoperadores.cnmc.es/';
    const links = [privNavLink('cnmc', base + 'numeracion', 'Numeración en la CNMC ↗')];
    if(meta.type === 'mobile') links.push(privNavLink('cnmc', base + 'portabilidad/movil', 'Operador actual de un móvil (portabilidad) ↗'));
    else if(['fixed_geographic', 'toll_free', 'shared_cost', 'premium'].indexOf(meta.type) >= 0) links.push(privNavLink('cnmc', base + 'portabilidad/fija', 'Operador de un fijo (portabilidad) ↗'));
    return `<div class="card ei-phone-manual"><h3>Numeración y operador (CNMC, España)</h3>
      <p class="hint">Acceso manual al servicio público de la CNMC. Vigía no consulta nada ni le pasa el número: lo escribes tú en esa página.</p>
      <div class="manual-links">${links.join('')}</div>
      <p class="hint">El operador o el tipo de numeración <b>no identifican al titular ni prueban un fraude</b>: un número portado puede estar en otro operador, y quien llama o escribe puede suplantar el identificador. Es un servicio de consulta única, con límite diario de consultas y sin acceso automático.</p></div>`;
  }catch(_){ return ''; }
}


function ceFmtDate(iso){ return iso ? iso.slice(0, 16).replace('T', ' ') + ' UTC' : null; }
function ceSimpleText(e){
  const p = e.provider;
  if(e.indicatorType === 'ip'){   // v219: IP
    switch(e.status){
      case 'found': return p + ': tiene datos sobre esta IP (consultado el ' + ceFmtDate(e.queriedAt) + '). Describen actividad o enrutamiento de la IP, no demuestran que esté comprometida: el detalle está en el modo Técnico.';
      case 'not_found': return p + ': no tiene datos de esta IP. Eso no significa que sea segura: solo que ese servicio no la ha visto.';
      case 'denied': case 'not_applicable': case 'not_queried': return p + (e.reason === 'cancelled' ? ': consulta cancelada. ' : ': no se ha consultado. ') + ceReasonText(e.reason);
      default: return p + ': no se pudo comprobar ahora. ' + ceReasonText(e.reason) + ' No es una señal sobre la IP.';
    }
  }
  if(e.indicatorType === 'sha256'){   // v218: archivos
    switch(e.status){
      case 'found': return p + ': este archivo figura en su base de archivos conocidos (consultado el ' + ceFmtDate(e.queriedAt) + '). «Conocido» no significa seguro ni peligroso: el detalle está en el modo Técnico.';
      case 'not_found': return p + ': no conoce este archivo. Eso no lo hace peligroso (puede ser poco común o propio), ni un archivo conocido sería por eso seguro: solo indica que ese servicio no lo tiene.';
      case 'denied': case 'not_applicable': case 'not_queried': return p + (e.reason === 'cancelled' ? ': consulta cancelada. ' : ': no se ha consultado. ') + ceReasonText(e.reason);
      default: return p + ': no se pudo comprobar ahora. ' + ceReasonText(e.reason) + ' No es una señal sobre el archivo.';
    }
  }
  switch(e.status){
    case 'found': return p + ': tiene datos sobre este dominio (consultado el ' + ceFmtDate(e.queriedAt) + '). Es información de un tercero, no una conclusión de Vigía: el detalle está en el modo Técnico.';
    case 'not_found': return p + ': sin coincidencias. Eso no significa que sea seguro: solo que ese servicio no tiene datos.';
    case 'denied': case 'not_applicable': case 'not_queried': return p + (e.reason === 'cancelled' ? ': consulta cancelada. ' : ': no se ha consultado. ') + ceReasonText(e.reason);
    default: return p + ': no se pudo comprobar ahora. ' + ceReasonText(e.reason) + ' No es una señal sobre el dominio.';
  }
}
function ceRenderResult(res, uid){
  const e = res.evidence, ad = res.ad, key = res.key || ad.id;
  const row = (k, v) => `<div class="assess-row"><span>${escapeHtml(k)}</span><span>${v}</span></div>`;
  const rows = [row('Fuente', escapeHtml(e.provider) + ' (tercero, ajeno a Vigía)'), row('Comprobación', escapeHtml(ad.purpose)),
    row('Estado', '<b>' + escapeHtml(CE_STATUS_TEXT[e.status]) + '</b>'), row('Consultado por Vigía', escapeHtml(ceFmtDate(e.queriedAt))),
    row('Observado por el servicio', e.observedAt ? escapeHtml(ceFmtDate(e.observedAt)) : 'no indicado / no aplica'), row('Cobertura', escapeHtml(CE_COVERAGE_TEXT[e.coverage.state])),
    row('Dato enviado', escapeHtml(ad.minimalData))];
  if(ad.scope === 'file' && e.indicator) rows.splice(1, 0, row('Hash consultado', '<code style="word-break:break-all;">' + escapeHtml(e.indicator) + '</code>'));   // v218
  if(ad.scope === 'ip' && e.indicator) rows.splice(1, 0, row('IP consultada', '<code>' + escapeHtml(e.indicator) + '</code>'));   // v219
  if(e.reportUrl){ const dest = ad.reportDest || (EXTERNAL_NAV[ad.id] ? ad.id : 'info'); rows.push(row(ad.reportLabel || 'Informe original', privNavLink(dest, e.reportUrl, 'abrir ↗'))); }
  if(ad.attribution) rows.push(row('Fuente y licencia', privNavLink('info', ad.attribution.url, ad.attribution.label)));   // v218: CC-BY exige citar la página del servicio
  const lim = e.coverage.notes.concat(e.limitations).filter(Boolean);
  const limHtml = `<div class="assess-lim"><b>Límites</b>: <span>${escapeHtml(ceReasonText(e.reason))}</span><ul>${lim.map(t => '<li>' + escapeHtml(t) + '</li>').join('')}</ul></div>`;
  const canInclude = ['found', 'not_found', 'inconclusive'].indexOf(e.status) >= 0;
  const incl = canInclude ? `<label class="hint only-avanzado" style="display:flex;gap:8px;align-items:center;margin-top:8px;"><input type="checkbox" class="ce-include" data-ce-id="${escapeHtml(key)}" data-ce-uid="${escapeHtml(uid)}"> Incluir esta evidencia en los informes JSON/PDF de este análisis (no se guarda en el historial)</label>` : '';
  return `<div class="ce-box" data-ce-box="${escapeHtml(key)}"><p class="only-basico hint">${escapeHtml(ceSimpleText(e))}</p>${res.reused ? '<p class="hint">Resultado ya obtenido en este análisis (consultado el ' + escapeHtml(ceFmtDate(e.queriedAt)) + '): no se ha enviado nada de nuevo.</p>' : ''}
    <div class="assess-panel only-avanzado"><h3>${escapeHtml(ad.label)}</h3>${rows.join('')}${limHtml}${incl}</div>
    <div class="only-avanzado">${(ad.scope === 'file' || ad.scope === 'ip') ? '<div class="factors-list">' + res.findings.map(renderFinding).join('') + '</div>' : renderFindings(res.findings, 'url')}</div></div>`;
}
document.addEventListener('click', async e => {
  const btn = e.target.closest && e.target.closest('.ce-run-btn'); if(!btn) return;
  const wrap = btn.closest('[data-ce-uid]'); if(!wrap) return;
  const uid = wrap.dataset.ceUid, out = wrap.querySelector('.ce-out');
  const host = wrap.dataset.ceHost != null ? decodeURIComponent(wrap.dataset.ceHost) : (fiStore[uid] || '');   // v218: en un archivo el indicador es su hash (solo en memoria)
  if(!host){ if(out) out.innerHTML = '<p class="hint">Ya no hay datos de este análisis en memoria (se borraron o se limpió la sesión): analiza el archivo de nuevo para consultar.</p>'; return; }
  const ids = btn.dataset.ce === 'recommended' ? CE_RECOMMENDED.slice() : (btn.dataset.ce === 'recommended-ip' ? CE_RECOMMENDED_IP.slice() : [btn.dataset.ce]);
  if(!ids.every(id => CE_ADAPTERS[id])) return;
  const isIp = ids.every(id => CE_ADAPTERS[id].scope === 'ip');   // v219
  const keyed = wrap.dataset.ceKeyed === '1', origin = wrap.dataset.ceOrigin || '';   // v220: varios dominios en un mismo informe (correo, SMS, QR)
  const perHost = id => CE_ADAPTERS[id].scope === 'ip' || (keyed && CE_ADAPTERS[id].scope === 'domain');
  const keyOf = id => perHost(id) ? id + '@' + host : id;   // varias IP en un mismo informe: una evidencia por IP
  const reusable = id => { if(!perHost(id)) return null; const s = ceStore[uid] && ceStore[uid][keyOf(id)];
    return (s && s.findings && ['found', 'not_found', 'inconclusive'].indexOf(s.evidence.status) >= 0 && Date.now() - Date.parse(s.evidence.queriedAt) < NI_REUSE_MS) ? s : null; };
  const run = VigiaRuns.child(btn, { box: out, busyHtml:'<span class="spinner" aria-hidden="true"></span> comprobando…', label:'Comprobaciones complementarias' }); if(!run) return;   // v234
  const op = run.privOp(ids.every(id => CE_ADAPTERS[id].scope === 'file') ? 'Archivo conocido (hash)' : (isIp ? 'Comprobaciones de red · ' + host : 'Comprobaciones complementarias · ' + host));
  run.onCancel(() => {
    if(run.reason !== 'user' || !op?.fetchStarted || !wrap.isConnected || privSessionBlocked()) return;
    const qr = [...document.querySelectorAll('#archivos-results .card[data-report-uid]')].find(c => c.contains(wrap) && reportStore[c.dataset.reportUid]?.kind === 'qr');
    if(!qr) return;
    if(Object.keys(ceStore[uid] || {}).length){
      wrap.dataset.vgReintentoCancelado = '1';
      btn.dispatchEvent(new CustomEvent('vigia-consulta-cambio',{bubbles:true}));
      return;
    }
    ceWriteCoverage(uid, {state:'failed', source:'consulta externa cancelada; la solicitud pudo enviarse'});
    btn.dispatchEvent(new CustomEvent('vigia-consulta-cambio',{bubbles:true}));
  });
  try{
    const reused = {}; ids.forEach(id => { const s = reusable(id); if(s) reused[id] = s; });
    const toRun = ids.filter(id => !reused[id]);
    let consented = false, denial = null;
    const eligible = toRun.filter(id => CE_ADAPTERS[id].eligibility(host).ok && !CE_ADAPTERS[id].ownConsent);
    if(eligible.length > 1){   // una sola autorización para las peticiones previstas de ESTA operación
      const warns = isIp ? [...new Set(eligible.flatMap(id => CE_ADAPTERS[id].warnings({ target: host })))] : [CE_WARN_PUBLIC_SCANS].concat(eiOriginWarnings(origin));
      try{ await requestExternalConsent([...new Set(eligible.map(id => CE_ADAPTERS[id].providerId))], { op, preview: (isIp ? 'IP «' : 'Dominio «') + host + '»: ' + eligible.map(id => CE_ADAPTERS[id].label).join(' + '), warnings: warns }); consented = true; }
      catch(err){ denial = err; }
    }
    const results = await Promise.all(ids.map(async id => {
      if(reused[id]) return { ad: CE_ADAPTERS[id], evidence: reused[id].evidence, findings: reused[id].findings, reused:true, key: keyOf(id) };
      let r;
      if(denial && eligible.indexOf(id) >= 0){
        const ad = CE_ADAPTERS[id], k = ceClassifyError(denial, ad);
        r = { ad, findings:[ceStatusFinding(ad, k)], evidence: ceMakeEvidence(ad, { queriedAt:new Date().toISOString(), indicator:host, status:k.status, reason:k.reason, coverage:'none', limitations:[ceReasonText(k.reason)] }) };
      }else r = await ceRunCheck(id, host, { op, consented: consented && eligible.indexOf(id) >= 0, extraWarnings: eiOriginWarnings(origin) });
      if(r) r.key = keyOf(id);
      return r;
    }));
    if(!run.alive() || !document.contains(wrap) || privSessionBlocked()) return;
    const nuevoIntento = wrap.dataset.vgReintentoCancelado && op?.fetchStarted && results.some(r => r && !r.dropped && !r.reused);
    if(nuevoIntento) delete wrap.dataset.vgReintentoCancelado;
    results.forEach(r => {
      if(r.dropped) return;
      let box = [...out.children].find(c => c.dataset && c.dataset.ceBox === r.key);
      const holder = document.createElement('div'); holder.innerHTML = ceRenderResult(r, uid); const fresh = holder.firstElementChild;
      if(box) box.replaceWith(fresh); else out.appendChild(fresh);
      if(!r.reused) ceRemember(uid, r.evidence, r.key, r.findings);
    });
    if(nuevoIntento) btn.dispatchEvent(new CustomEvent('vigia-consulta-cambio',{bubbles:true}));
  }finally{
    run.end();
  }
});
document.addEventListener('change', e => {
  const c = e.target.closest && e.target.closest('.ce-include'); if(!c) return;
  const s = ceStore[c.dataset.ceUid] && ceStore[c.dataset.ceUid][c.dataset.ceId];
  if(s) s.include = !!c.checked; else c.checked = false;
});
/* Superficie mínima para pruebas y documentación. No expone datos de ningún análisis. */
window.VigiaEvidence = Object.freeze({ statuses: CE_STATUSES, adapters: () => CE_ORDER.slice(), adapter: id => CE_ADAPTERS[id] || null, classifyError: ceClassifyError,
  makeEvidence: ceMakeEvidence, validate: ceValidateEvidence, run: ceRunCheck, attach: ceAttachEvidence, exportEvidence: ceExportEvidence, recommended: CE_RECOMMENDED,
  fileIntelligence: Object.freeze({ normalizeHash: fiNormalizeHash, parseCirclRecord: fiParseCirclRecord, emptyHash: FI_EMPTY_SHA256 }),
  messageIntelligence: Object.freeze({ cleanDomain: eiCleanDomain, classify: eiClassify, domainSection: eiDomainSection, smsDomains: eiSmsDomains, qrMailDomains: eiQrMailDomains, phoneManual: eiPhoneManualBlock, originWarnings: eiOriginWarnings, maxDomains: EI_MAX_DOMAINS }),
  networkIntelligence: Object.freeze({ ipEligibility: niIpEligibility, parseGreyNoise: niParseGreyNoise, parseInternetDb: niParseInternetDb, parseRipeStat: niParseRipeStat, parseScanMalwareIp: niParseScanMalwareIp, recommendedIp: CE_RECOMMENDED_IP }) });

/* v206 fase 5 — Análisis DNS avanzado: primero un panel de CONSENTIMIENTO que enumera qué se consultará; solo se ejecuta al confirmar. */
document.addEventListener('click', async (e)=>{
  const open = e.target.closest('.dns-adv-btn'); const run = e.target.closest('.dns-adv-run');
  if(open){ const domain = decodeURIComponent(open.dataset.domain); const box = document.getElementById(open.dataset.target); if(!box) return; if(box.dataset.open === '1'){ box.innerHTML = ''; box.dataset.open = ''; return; } box.dataset.open = '1';
    box.innerHTML = `<div class="result-block"><h3>Análisis DNS avanzado de <span class="vg-mono">${escapeHtml(domain)}</span></h3><p class="hint">Al confirmar, Vigía enviará a <b>cloudflare-dns.com</b> (DNS sobre HTTPS) el nombre <b>${escapeHtml(domain)}</b> y los nombres de su cadena CNAME, para comprobar: <b>DNSSEC</b> (seguro / sin firmar / roto), la <b>cadena CNAME</b> (CDN, plataformas de terceros, destino colgante) y, si lo pegas, tu <b>certificado TLS</b> (se analiza sin red). No se envía nada más. Al terminar verás la lista exacta de consultas realizadas.</p><label class="hint" for="${open.dataset.target}-pem">Certificado TLS opcional (PEM). Un navegador no puede leer el certificado de un servidor remoto; pégalo aquí si quieres analizarlo:</label><textarea id="${open.dataset.target}-pem" class="dns-adv-pem" rows="4" placeholder="-----BEGIN CERTIFICATE-----&#10;…&#10;-----END CERTIFICATE-----" style="width:100%;font-family:var(--mono);font-size:12px;"></textarea><div class="row mt"><button class="btn dns-adv-run" data-domain="${encodeURIComponent(domain)}" data-target="${open.dataset.target}">Confirmar y ejecutar</button></div><div id="${open.dataset.target}-out" class="mt"></div></div>`; return; }
  if(run){ const domain = decodeURIComponent(run.dataset.domain); const out = document.getElementById(run.dataset.target + '-out'); const pem = (document.getElementById(run.dataset.target + '-pem') || {}).value || ''; const vr = VigiaRuns.child(run, { box: out, busyHtml:'<span class="spinner" aria-hidden="true"></span> consultando…', label:'DNS avanzado' }); if(!vr) return;   // v234
    const _op = vr.privOp('DNS avanzado · ' + domain); try{ const _pv = privInternalHostReason(domain); if(_pv) throw privError('private_target', 'No se consulta «' + domain + '»: ' + _pv); const r = await vr.guard(runDnsAdvanced(domain, { pem, op: _op })); vr.check(); out.innerHTML = renderFindings(r.findings, 'url'); const ruid = run.closest('.card')?.querySelector('.url-intel-btn')?.dataset.reportUid; recordExternalCheck(ruid, 'url.tls', 'partial', 'Consultado; el detalle DNS/TLS está solo en pantalla'); }
      catch(err){ if(vr.isStale(err)) return; out.innerHTML = `<p class="hint">El análisis DNS avanzado no se pudo completar (${escapeHtml(err.message || 'error')}).</p>`; }
    finally { vr.end(); } return; }
});
document.addEventListener('click', async (e)=>{
  const btn = e.target.closest('.url-intel-btn');
  if(!btn) return;
  const domain = decodeURIComponent(btn.dataset.domain);
  const box = document.getElementById(btn.dataset.target);
  const originalText = btn.textContent;
  { const _pv = privInternalHostReason(domain); if(_pv){ if(box) box.innerHTML = privPrivateTargetHtml(_pv); return; } }
  const run = VigiaRuns.child(btn, { box, busyHtml:'<span class="spinner" aria-hidden="true"></span> consultando DNS y RDAP…', label:'DNS y RDAP' });   // v234
  if(!run) return;
  const _op = run.privOp('DNS y RDAP · ' + domain);
  run.onCancel(()=>{
    if(run.reason==='user' && btn.isConnected && _op?.fetchStarted){
      btn.dataset.vgCancelada='1';
      btn.dispatchEvent(new CustomEvent('vigia-consulta-cambio',{bubbles:true}));
    }
  });
  const findings = [];
  let nxdomain = false, notRegistered = false, privacyStop = false, relatedIps = [];
  try{
    await requestExternalConsent(['cloudflare_doh', 'rdap', 'ipapi'], { op: _op, preview: 'Dominio «' + domain + '»: registros DNS (Cloudflare), WHOIS/RDAP y, si resuelve, organización de su primera IP (ipapi.co)' }); // v209: un solo diálogo
    // Auditoría del experto (URL, punto E): "perfil DNS" más rico — antes solo A/NS/TXT. Se añaden
    // AAAA, CNAME, MX, SOA, CAA, DS/DNSKEY (DNSSEC) y una consulta TXT específica a _dmarc.<dominio>
    // (el registro DMARC vive en un nombre distinto al dominio, nunca aparece en el TXT del apex).
    // Todo en un único lote de peticiones paralelas, detrás del mismo botón opt-in de siempre.
    const [aRes, nsRes, txtRes, aaaaRes, cnameRes, mxRes, soaRes, caaRes, dsRes, dnskeyRes, dmarcRes] = await Promise.all([
      lookupDnsRecordType(domain,'A',_op).catch(extSwallow(null)),
      lookupDnsRecordType(domain,'NS',_op).catch(extSwallow(null)),
      lookupDnsRecordType(domain,'TXT',_op).catch(extSwallow(null)),
      lookupDnsRecordType(domain,'AAAA',_op).catch(extSwallow(null)),
      lookupDnsRecordType(domain,'CNAME',_op).catch(extSwallow(null)),
      lookupDnsRecordType(domain,'MX',_op).catch(extSwallow(null)),
      lookupDnsRecordType(domain,'SOA',_op).catch(extSwallow(null)),
      lookupDnsRecordType(domain,'CAA',_op).catch(extSwallow(null)),
      lookupDnsRecordType(domain,'DS',_op).catch(extSwallow(null)),
      lookupDnsRecordType(domain,'DNSKEY',_op).catch(extSwallow(null)),
      lookupDnsRecordType('_dmarc.'+domain,'TXT',_op).catch(extSwallow(null)),
    ]);
    // Status es el código de respuesta DNS estándar (RFC 1035): 0 = NOERROR, 3 = NXDOMAIN
    // ("este nombre no existe", la respuesta más inequívoca posible). Antes solo se miraba si
    // había registros A o no, lo cual no distinguía "no existe" de "existe pero sin IPv4" o de
    // un simple fallo de red — con Status sí queda claro cuál de los tres es.
    nxdomain = (aRes && aRes.Status === 3) || (nsRes && nsRes.Status === 3);
    if(!run.alive()){ run.end(); return; }
    const aAnswers = aRes ? (aRes.Answer||[]).filter(a=>a.type===1).map(a=>a.data) : [];
    relatedIps = aAnswers.filter(ip => isValidIPv4(ip)).slice(0, 3);   // v219: IP relacionadas; cada una se comprueba por separado y con su propio permiso
    const nsAnswers = nsRes ? (nsRes.Answer||[]).filter(a=>a.type===2).map(a=>a.data) : [];
    const txtAnswers = txtRes ? (txtRes.Answer||[]).filter(a=>a.type===16).map(a=>a.data.replace(/^"|"$/g,'')) : [];
    const aaaaAnswers = aaaaRes ? (aaaaRes.Answer||[]).filter(a=>a.type===28).map(a=>a.data) : [];
    const cnameAnswers = cnameRes ? (cnameRes.Answer||[]).filter(a=>a.type===5).map(a=>a.data.replace(/\.$/,'')) : [];
    const mxAnswers = mxRes ? (mxRes.Answer||[]).filter(a=>a.type===15).map(a=>a.data) : [];
    const soaAnswers = soaRes ? (soaRes.Answer||[]).filter(a=>a.type===6).map(a=>a.data) : [];
    const caaAnswers = caaRes ? (caaRes.Answer||[]).filter(a=>a.type===257).map(a=>a.data) : [];
    const dsAnswers = dsRes ? (dsRes.Answer||[]).filter(a=>a.type===43) : [];
    const dnskeyAnswers = dnskeyRes ? (dnskeyRes.Answer||[]).filter(a=>a.type===48) : [];
    const dmarcAnswers = dmarcRes ? (dmarcRes.Answer||[]).filter(a=>a.type===16).map(a=>a.data.replace(/^"|"$/g,'')) : [];
    if(nxdomain){
      findings.push({sev:'high', dim:'authenticity', id:'dns.nxdomain', confidence:1, evidence:{domain}, title:'Este dominio no existe (NXDOMAIN)', desc:`El propio DNS responde que "${domain}" no está registrado o no resuelve. No es que Vigía no haya podido comprobarlo: es la respuesta oficial de "este nombre no existe". El análisis de patrones de más arriba se basa solo en el texto de la URL, así que sigue siendo válido, pero conviene saber que este dominio en concreto no parece estar activo ahora mismo.`});
    } else if(aAnswers.length){
      findings.push({sev:'ok', dim:'authenticity', id:'dns.a_records', confidence:1, evidence:{domain, records:aAnswers}, title:`Registros A: ${aAnswers.join(', ')}`, desc:'Direcciones IPv4 a las que resuelve el dominio en este momento.'});
      try{
        findings.ipgeo = 'failed';
        const geo = await lookupIpGeoInfo(aAnswers[0], _op);
        findings.ipgeo = 'completed';
        const netType = classifyNetworkType(geo.asn, geo.org);
        findings.push({sev:'ok', dim:'authenticity', id:'dns.asn_org', confidence:1, evidence:{asn:geo.asn||null, org:geo.org||null, city:geo.city||null, country:geo.country_name||null, networkType:netType.type, networkProvider:netType.provider}, title:`ASN / organización: ${geo.asn||'desconocido'}${netType.type!=='unknown'?` (${netType.label})`:''}`, basic: netType.type!=='unknown' ? `Esta web está alojada en infraestructura de tipo "${netType.label}"${netType.provider?` (${netType.provider})`:''}. No es lo mismo, por defecto, que una IP de un proveedor de hosting pequeño y desconocido — aunque tampoco es una garantía de nada por sí sola, ambos tipos pueden alojar tanto servicios legítimos como maliciosos.` : undefined, desc:`${geo.org||'Organización desconocida'}${(geo.city||geo.country_name) ? `, ${[geo.city,geo.country_name].filter(Boolean).join(', ')}` : ''}.${netType.type!=='unknown'?` Clasificación heurística del tipo de red a partir del ASN/organización conocidos (no un dato oficial de ipapi.co): ${netType.label}.`:''}`});
      }catch(err){}
    } else if(aRes && aRes.Status === 0){ // v196: sin respuesta de la consulta A (aRes===null) NO se afirma que "no tiene registros A"
      findings.push({sev:'med', dim:'authenticity', id:'dns.no_a_records', confidence:1, evidence:{domain}, title:'El dominio existe pero no tiene registros A', desc:'El DNS confirma que el dominio está registrado (no es NXDOMAIN), pero no resuelve a ninguna IPv4 en este momento. Puede depender solo de otros tipos de registro, o estar mal configurado.'});
    }
    // v196 (mejora 2): estado REAL de la resolución (A/AAAA ya consultados) + clasificación de las IP devueltas.
    // Una IP privada/loopback/metadata que sale de AQUÍ viene de un DNS real; la IP literal de la URL se clasifica aparte.
    findings.push(...analyzeResolvedAddresses(domain, buildDnsResolutionState(aRes, aaaaRes)));
    if(!nxdomain && nsAnswers.length) findings.push({sev:'ok', dim:'authenticity', id:'dns.nameservers', confidence:1, evidence:{nameservers:nsAnswers}, title:`Servidores de nombres (${nsAnswers.length})`, desc: nsAnswers.join(', ')});
    if(!nxdomain && txtAnswers.length) findings.push({sev:'low', dim:'authenticity', id:'dns.txt_records', confidence:1, evidence:{count:txtAnswers.length}, title:`${txtAnswers.length} registro(s) TXT`, desc: txtAnswers.slice(0,5).join(' | ')});

    if(!nxdomain){
      // AAAA (IPv6): puramente informativo. La inmensa mayoría de dominios legítimos siguen sin
      // IPv6 propio — su ausencia no es una señal de nada, así que nunca se marca como riesgo.
      if(aaaaAnswers.length) findings.push({sev:'ok', dim:'authenticity', id:'dns.aaaa_records', confidence:1, evidence:{records:aaaaAnswers}, title:`Registros AAAA (IPv6): ${aaaaAnswers.join(', ')}`, desc:'Direcciones IPv6 a las que también resuelve el dominio.'});

      // CNAME: relevante cuando el dominio analizado (que puede ser un subdominio) en realidad
      // apunta a la infraestructura de OTRA organización — patrón real de "CNAME cloaking" usado
      // por algunos rastreadores para camuflarse como first-party, y también habitual (legítimo)
      // en balanceadores/CDN de terceros.
      if(cnameAnswers.length){
        const cnameTarget = cnameAnswers[0];
        const cnameRootDiffers = naiveRootDomain(cnameTarget) !== naiveRootDomain(domain);
        findings.push({sev: cnameRootDiffers?'low':'ok', dim:'authenticity', id:'dns.cname_record', confidence:1, evidence:{domain, target:cnameTarget, rootDiffers:cnameRootDiffers}, title:`Es un alias (CNAME) hacia "${cnameTarget}"`, basic: cnameRootDiffers ? `Este nombre no tiene su propia infraestructura: en realidad apunta a la web de otra organización ("${cnameTarget}").` : 'Este nombre es un alias hacia otro nombre dentro de la misma web.', eli5: cnameRootDiffers ? 'Es como un cartel con una flecha: quien lo puso no tiene el edificio, solo te redirige al edificio real de otra empresa.' : 'Es un simple apodo interno hacia otra dirección de la misma casa.', desc: cnameRootDiffers ? `"${domain}" es un alias (CNAME) que apunta a "${cnameTarget}", de una organización distinta. Es habitual y legítimo con CDN/balanceadores de terceros, pero también es la técnica de "CNAME cloaking" que usan algunos rastreadores para parecer parte del sitio que visitas. No es una prueba de nada por sí sola.` : `"${domain}" es un alias (CNAME) hacia "${cnameTarget}", dentro del mismo dominio.`});
      }

      // MX: quién recibe el correo de este dominio. Puramente informativo (no hay una lectura de
      // riesgo fiable solo por tener o no tener MX).
      if(mxAnswers.length) findings.push({sev:'ok', dim:'authenticity', id:'dns.mx_records', confidence:1, evidence:{records:mxAnswers}, title:`Servidores de correo (MX): ${mxAnswers.length}`, desc: mxAnswers.join(' | ')});

      // SOA: datos administrativos de la zona (servidor primario, contacto, número de serie).
      if(soaAnswers.length){
        const soaParts = soaAnswers[0].split(/\s+/);
        findings.push({sev:'low', dim:'authenticity', id:'dns.soa_record', confidence:1, evidence:{raw:soaAnswers[0]}, title:`Registro SOA (servidor primario: ${soaParts[0]?soaParts[0].replace(/\.$/,''):'desconocido'})`, desc: `Contacto administrativo: ${soaParts[1]?soaParts[1].replace(/\.$/,''):'desconocido'}. Número de serie: ${soaParts[2]||'desconocido'} (se incrementa cada vez que se modifica la zona).`});
      }

      // CAA: quién puede emitir certificados TLS para este dominio. Su PRESENCIA es una señal
      // positiva de higiene de seguridad deliberada; su ausencia es lo más habitual y no es, por sí
      // sola, una señal negativa.
      if(caaAnswers.length) findings.push({sev:'ok', dim:'authenticity', id:'dns.caa_present', confidence:1, evidence:{records:caaAnswers}, title:'Restricción de emisores de certificados (CAA) configurada', desc: `El propietario ha limitado explícitamente qué autoridades pueden emitir certificados TLS para este dominio: ${caaAnswers.join(' | ')}. Es una medida de seguridad deliberada, no algo automático.`});

      // DNSSEC (DS/DNSKEY): en vez de intentar validar la cadena criptográfica nosotros mismos (algo
      // delicado y fácil de hacer mal), se usa la propia bandera "AD" (Authenticated Data) que ya
      // calcula el resolutor DoH consultado — es la fuente de verdad correcta para esto, igual que
      // el propio servidor receptor es la fuente de verdad para SPF/DKIM/DMARC en Correo.
      const dnssecValidated = !!(dnskeyRes && dnskeyRes.AD === true);
      if(dsAnswers.length || dnskeyAnswers.length){
        findings.push({sev:'ok', dim:'authenticity', id:'dns.dnssec_present', confidence:1, evidence:{hasDS:dsAnswers.length>0, hasDNSKEY:dnskeyAnswers.length>0, validated:dnssecValidated}, title:`DNSSEC configurado${dnssecValidated?' y validado por el resolutor':''}`, basic:'Esta web firma criptográficamente sus respuestas DNS para evitar manipulaciones.', desc:`Se han encontrado registros ${dsAnswers.length?'DS':''}${dsAnswers.length&&dnskeyAnswers.length?' y ':''}${dnskeyAnswers.length?'DNSKEY':''} para este dominio.${dnssecValidated?' El resolutor DNS consultado confirma que la firma es válida (bandera AD).':' No se ha podido confirmar si la firma es válida, solo que existen los registros.'}`});
      } else if(dsRes || dnskeyRes){ // v196: idem para DNSSEC
        findings.push({sev:'low', dim:'authenticity', id:'dns.dnssec_absent', confidence:1, evidence:{}, title:'Sin DNSSEC', desc:'El dominio no firma sus respuestas DNS. Es la situación de la inmensa mayoría de dominios hoy en día; no es, por sí sola, una señal de riesgo.'});
      }

      // SPF (dentro del TXT ya consultado del propio dominio) y DMARC (consulta específica a
      // _dmarc.<dominio>, un nombre distinto — nunca aparece en el TXT del dominio mismo).
      const spfRecord = txtAnswers.find(t=>/^v=spf1/i.test(t));
      if(spfRecord){
        findings.push({sev:'ok', dim:'authenticity', id:'dns.spf_present', confidence:1, evidence:{record:spfRecord}, title:'Registro SPF publicado', desc: spfRecord});
      } else if(txtRes){ // v196: solo se afirma "sin SPF" si la consulta TXT se completó
        findings.push({sev:'low', dim:'authenticity', id:'dns.spf_absent', confidence:1, evidence:{}, title:'Sin registro SPF', desc:'El dominio no publica una política SPF. No es, por sí sola, una señal de phishing (muchísimos dominios que no envían correo tampoco la necesitan), pero si este dominio SÍ envía correo, su ausencia facilita que otros lo suplanten.'});
      }
      const dmarcRecord = dmarcAnswers.find(t=>/^v=dmarc1/i.test(t));
      if(dmarcRecord){
        const policyMatch = dmarcRecord.match(/;\s*p=(\w+)/i);
        const policy = policyMatch ? policyMatch[1].toLowerCase() : 'desconocida';
        findings.push({sev: policy==='reject'?'ok':(policy==='quarantine'?'ok':'low'), dim:'authenticity', id:'dns.dmarc_present', confidence:1, evidence:{record:dmarcRecord, policy}, title:`Política DMARC publicada: ${policy}`, desc: dmarcRecord});
      } else if(dmarcRes){ // v196: idem para DMARC
        findings.push({sev:'low', dim:'authenticity', id:'dns.dmarc_absent', confidence:1, evidence:{}, title:'Sin política DMARC', desc:'El dominio no publica una política DMARC en _dmarc.'+domain+'. Es la situación de la mayoría de dominios; si este dominio envía correo, publicar DMARC dificultaría que otros lo suplanten con éxito.'});
      }
    }
  }catch(err){
    if(isPrivacyBlockError(err)) privacyStop = true; // v209: sin permiso / bloqueado / modo local → tampoco se intenta RDAP
    findings.push({sev:'low', dim:'authenticity', id:'dns.query_unavailable', confidence:1, evidence:{errorMessage:err.message||null}, title:'Consulta externa no disponible: registros DNS', desc:isPrivacyBlockError(err) ? (privBlockLead(err) + err.message + '). Esto no es una señal sobre el dominio.') : `No es una señal sobre el dominio: es que el servicio DNS público consultado no ha respondido aquí (${err.message||'error de red'}). El análisis de patrones de la URL, más arriba, no depende de esto y sigue siendo válido.`});
  }
  if(!run.alive()){ run.end(); return; }
  if(!privacyStop) try{
    const data = await lookupRdap(domain, _op);
    const rdap = parseRdapResponse(data);
    if(rdap.registrationDate){
      const days = Math.floor((Date.now()-new Date(rdap.registrationDate).getTime())/86400000);
      let sev='ok', label='';
      if(days<0){ sev='low'; label='fecha de registro no fiable'; }
      else if(days<7){ sev='high'; label=`registrado hace ${days} día(s)`; }
      else if(days<30){ sev='high'; label=`registrado hace ${days} días`; }
      else if(days<180){ sev='med'; label=`registrado hace ${Math.floor(days/30)} mes(es)`; }
      else { sev='ok'; label=`registrado hace ${Math.floor(days/365)} año(s)`; }
      findings.push({sev, dim:'authenticity', id:'dns.domain_age', confidence:1, evidence:{registrationDate:rdap.registrationDate, days}, title:`Antigüedad del dominio: ${label}`, desc:`Fecha de registro (RDAP): ${rdap.registrationDate}. Los dominios recién registrados se usan desproporcionadamente en campañas de phishing de corta duración, cuanto más reciente, mayor la sospecha combinada con otras señales.`});
    }
    if(rdap.registrar) findings.push({sev:'ok', dim:'authenticity', id:'dns.registrar', confidence:1, evidence:{registrar:rdap.registrar, status:rdap.status}, title:`Registrador: ${rdap.registrar}`, desc: rdap.status.length ? `Estado: ${rdap.status.join(', ')}` : ''});
    if(rdap.nameservers.length) findings.push({sev:'low', dim:'authenticity', id:'dns.rdap_nameservers', confidence:1, evidence:{nameservers:rdap.nameservers}, title:`Servidores de nombres (RDAP): ${rdap.nameservers.length}`, desc: rdap.nameservers.join(', ')});
  }catch(err){
    // rdap.org devuelve 404 cuando el dominio sencillamente no está registrado — antes se
    // trataba igual que cualquier otro fallo de red, dando la falsa sensación de que Vigía
    // "no pudo" comprobarlo, cuando en realidad la respuesta (ausencia de registro) es clara.
    notRegistered = /404/.test(err.message||'');
    if(notRegistered){
      findings.push({sev:'high', dim:'authenticity', id:'dns.rdap_not_registered', confidence:1, evidence:{domain}, title:'Este dominio no aparece registrado (RDAP)', desc:`La base pública de dominios no tiene ningún registro para "${domain}". Es una respuesta clara, no un fallo de conexión: este dominio no está actualmente registrado por nadie.`});
    } else {
      findings.push({sev:'low', dim:'authenticity', id:'dns.rdap_unavailable', confidence:1, evidence:{errorMessage:err.message||null}, title:'Consulta externa no disponible: RDAP (WHOIS)', desc:isPrivacyBlockError(err) ? (privBlockLead(err) + err.message + '). Esto no es una señal sobre el dominio.') : `No es una señal sobre el dominio: el registro puede no exponer RDAP públicamente, o el servicio no ha respondido aquí (${err.message||'error'}). El análisis de patrones de la URL, más arriba, no depende de esto y sigue siendo válido.`});
    }
  }
  if(!run.alive()){ run.end(); return; }   // v234: cancelada, limpiada o sustituida mientras se esperaba: no se registra ni se pinta nada
  { const ruid = btn.dataset.reportUid;
    if(!privacyStop){
      const has = id => findings.some(f => f.id === id);
      delete btn.dataset.vgCancelada;
      // Resumen sin direcciones ni nombres del proveedor para la tabla y los informes.
      const dato=id=>findings.find(f=>f.id===id)?.evidence;
      const dnsEstado=has('dns.query_unavailable')?'failed':has('dns.resolution_unavailable')?'partial':'completed';
      const tipos=[has('dns.a_records')?'IPv4':'',has('dns.aaaa_records')?'IPv6':''].filter(Boolean);
      const dnsTexto=has('dns.nxdomain')?'El dominio no existe según DNS.':
        tipos.length?'Direcciones obtenidas: '+tipos.join(' e ')+'.':
        dnsEstado==='completed'?'Sin direcciones en la respuesta.':'No se pudo confirmar la dirección.';
      const registro=has('dns.rdap_not_registered')?'El registro no encontró el dominio.':
        has('dns.rdap_unavailable')?'No se pudo consultar el registro.':
        has('dns.domain_age')?'Fecha de registro disponible.':'Sin fecha de registro confirmada.';
      const org=dato('dns.asn_org');
      const ipEstado=findings.ipgeo==='completed'&&!org?.org?'partial':findings.ipgeo;
      const ipTexto=org?.org?'Organización identificada.':ipEstado?'Organización sin confirmar.':'Sin IPv4 disponible para esta consulta.';
      recordExternalCheck(ruid, 'url.dns', dnsEstado,dnsTexto);
      recordExternalCheck(ruid, 'url.rdap', has('dns.rdap_unavailable') ? 'failed' : 'completed',registro);
      if(findings.ipgeo || !has('dns.query_unavailable')) recordExternalCheck(ruid, 'url.ipgeo', ipEstado || 'not_applicable',ipTexto);
    }
    box.innerHTML = renderFindings(findings, 'url') + (ruid && relatedIps.length ? '<p class="hint mt"><b>IP a las que resuelve este dominio.</b> Cada IP es un dato distinto: se comprueba por separado y pide su propio permiso.</p>' + relatedIps.map(ip => renderNetworkChecks(ip, ruid)).join('') : ''); }
  run.end();
});

function normalizeCandidate(raw){
  let s = raw.trim();
  if(!s) return null;
  let wasFullyEncoded = false;
  // Auditoría del experto (URL, punto B): fase de "percent-decoding seguro" ANTES de intentar
  // siquiera reconocer la URL — no solo dentro de una URL ya parseada (eso ya lo cubre
  // analyzeEffectiveUrl() más abajo desde la Fase 2/v116). Cubre el caso de una URL COMPLETA
  // pegada ya codificada (típico al copiarla de un parámetro de redirección, un volcado de red, o
  // un enlace de rastreo de email tipo "https%3A%2F%2Fevil.com"): sin este paso, ni siquiera llega
  // a construirse como URL válida, así que ninguna heurística posterior tiene ocasión de mirarla.
  // safeDecode() ya decodifica en varias rondas, así que el doble percent-encoding
  // (%253A%252F%252F) también queda cubierto sin lógica extra.
  if(!/:\/\//.test(s)){
    const decoded = safeDecode(s);
    if(decoded !== s && /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(decoded)){
      s = decoded;
      wasFullyEncoded = true;
    }
  }
  if(!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) s = 'https://' + s;
  return { normalized: s, wasFullyEncoded };
}

function hasMixedScripts(host){
  // Heurística simple de homógrafos: mezcla de latín con cirílico/griego u otros bloques Unicode
  const scripts = {
    cyrillic: /[\u0400-\u04FF]/,
    greek: /[\u0370-\u03FF]/,
    latin: /[a-zA-Z]/
  };
  let found = [];
  for(const [name, re] of Object.entries(scripts)){ if(re.test(host)) found.push(name); }
  return found.length > 1;
}

/* v196 — mejora 5 (severidad contextual de punycode/internacionalización). hasMixedScripts() mira el
   host ENTERO, así que "пример.ru" (cirílico + el TLD latino "ru") contaba como "mezcla de alfabetos"
   aunque cada parte use un solo alfabeto — es lo normal en cualquier dominio internacionalizado real.
   Lo que caracteriza un homógrafo de verdad es mezclar alfabetos DENTRO de una misma etiqueta/palabra
   (la política de visualización de IDN de los navegadores razona igual). Estas dos funciones separan
   ambos fenómenos para que la severidad refleje el riesgo real; la detección técnica se conserva. */
const SCRIPT_TESTS = { latin:/[a-zA-Z]/, cyrillic:/[\u0400-\u04FF]/, greek:/[\u0370-\u03FF]/ };
function scriptsOf(text){ return Object.keys(SCRIPT_TESTS).filter(k=>SCRIPT_TESTS[k].test(text)); }
function analyzeHostScripts(host){
  const labels = String(host).split('.');
  const mixedLabels = labels.filter(l=>scriptsOf(l).length > 1);
  const all = new Set();
  labels.forEach(l=>scriptsOf(l).forEach(s=>all.add(s)));
  return { withinLabel: mixedLabels.length > 0, acrossLabels: mixedLabels.length === 0 && all.size > 1, mixedLabels, scripts:[...all] };
}
function analyzeTextScripts(text){
  const words = String(text).split(/[^\p{L}]+/u).filter(Boolean);
  const mixedWords = words.filter(w=>scriptsOf(w).length > 1);
  return { withinWord: mixedWords.length > 0, acrossWords: mixedWords.length === 0 && scriptsOf(text).length > 1, mixedWords: mixedWords.slice(0,5) };
}

// Parámetros habitualmente usados para redirecciones (open redirect): si su valor es a su vez
// una URL completa a otro dominio, es la base técnica de un open redirect / phishing encapsulado.
const NESTED_URL_PARAMS = ['url','target','redirect','next','continue','dest','return','link','goto'];

function findNestedUrlParams(u){
  const hits = [];
  for(const [key, value] of u.searchParams){
    if(!NESTED_URL_PARAMS.includes(key.toLowerCase()) || !value) continue;
    let candidate = value;
    // Puede venir doblemente codificado (%2520 en vez de %20); un único intento extra de
    // decodificación cubre ese caso sin arriesgar un bucle (URLSearchParams ya decodificó una vez).
    try{ if(/%25[0-9a-f]{2}/i.test(candidate)) candidate = decodeURIComponent(candidate); }catch(e){}
    let nestedUrl;
    try{ nestedUrl = new URL(candidate); }
    catch(e){ continue; } // Path relativo ("/cuenta") en vez de URL absoluta: no es un open redirect externo.
    if(nestedUrl.protocol!=='http:' && nestedUrl.protocol!=='https:') continue;
    hits.push({param:key, nestedUrl});
  }
  return hits;
}


/* v196 — mejora 4 (datos sensibles en query/fragment). TODO LOCAL: nada de lo que se analiza aquí sale
   del dispositivo ni se consulta a ningún servicio. La detección es PRUDENTE: un nombre de parámetro o
   una forma reconocible dan un "posible" token/dato, nunca una afirmación de que el valor sea de verdad
   un secreto. Los valores NUNCA se muestran completos: siempre enmascarados (maskSensitiveValue), tanto
   en los hallazgos como en lo que se exporta (maskSensitiveInUrlString). */
const normParamName = n => String(n).toLowerCase().replace(/[-_.\s\[\]]/g,'');
const SENSITIVE_NAME_SETS = {
  credential: new Set(['password','passwd','pwd','passphrase','secret','clientsecret','apisecret','secretkey','privatekey','contrasena','clave']),
  token: new Set(['token','accesstoken','idtoken','refreshtoken','authtoken','bearer','bearertoken','jwt','apikey','apitoken','xapikey','csrftoken','xsrftoken','authorization','sessiontoken','xamzsecuritytoken','xamzsignature','xgoogsignature','sastoken','magictoken','resettoken','verificationtoken']),
  session: new Set(['session','sessionid','sessid','sid','phpsessid','jsessionid','aspsessionid','sessionkey']),
  weak: new Set(['key','auth','sig','signature','sign','code','ticket']),
  accesscode: new Set(['otp','totp','pin','verificationcode','verifycode','authcode','authorizationcode','mfacode','smscode','securitycode','codigo']),
  card: new Set(['card','cardnumber','cardno','ccnum','ccnumber','creditcard','pan','tarjeta','numtarjeta']),
  phone: new Set(['phone','tel','telephone','mobile','movil','telefono','cell','cellphone','msisdn']),
  nationalid: new Set(['dni','nif','nie','ssn','passport','pasaporte','documento','nationalid','taxid']),
};
const SECRET_VALUE_FORMATS = [
  { label:'clave de acceso de AWS',     re:/^(AKIA|ASIA)[0-9A-Z]{16}$/ },
  { label:'clave de API de Google (algunas están pensadas para ser públicas, como las de mapas incrustados)', re:/^AIza[0-9A-Za-z_-]{35}$/, sev:'low' },
  { label:'token de GitHub',            re:/^(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})$/ },
  { label:'token de GitLab',            re:/^glpat-[A-Za-z0-9_-]{20,}$/ },
  { label:'token de Slack',             re:/^xox[abprs]-[A-Za-z0-9-]{10,}$/ },
  { label:'clave secreta de Stripe',    re:/^[sr]k_(live|test)_[A-Za-z0-9]{16,}$/ },
  { label:'clave de API tipo "sk-"',    re:/^sk-[A-Za-z0-9_-]{20,}$/ },
];
function maskSensitiveValue(v, kind){
  const s = String(v), n = s.length;
  if(kind === 'jwt') return s.slice(0,3) + '••••••••[JWT, ' + n + ' car.]';
  if(kind === 'email'){ const m = /^([^@]{1})[^@]*@([^.]{1})[^.]*(\..+)$/.exec(s); return m ? m[1]+'•••@'+m[2]+'•••'+m[3] : '•••@•••'; }
  if(kind === 'phone'){ const d = s.replace(/\D/g,''); return '••••••' + d.slice(-2); }
  if(kind === 'card'){ const d = s.replace(/\D/g,''); return '•••• •••• •••• ' + d.slice(-4); }
  if(kind === 'iban') return s.replace(/\s/g,'').slice(0,2) + '••••••••••';
  if(kind === 'nationalid') return '••••••••';
  return n >= 12 ? s.slice(0,2) + '••••••••' + ' (' + n + ' car.)' : '•••• (' + n + ' car.)';
}
function parseJwtShape(v){
  const m = /^(eyJ[A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]*)$/.exec(v);
  if(!m) return null;
  const dec = seg=>{
    try{
      let b = seg.replace(/-/g,'+').replace(/_/g,'/');
      while(b.length % 4) b += '=';
      const bin = atob(b);
      return JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, c=>c.charCodeAt(0))));
    }catch(e){ return null; }
  };
  const header = dec(m[1]);
  if(!header || typeof header !== 'object' || Array.isArray(header) || !('alg' in header || 'typ' in header)) return null;
  const payload = dec(m[2]);
  const claims = (payload && typeof payload === 'object' && !Array.isArray(payload)) ? Object.keys(payload).map(k=>String(k).replace(/[^\w:.-]/g,'').slice(0,20)).filter(Boolean).slice(0,12) : [];
  const exp = (payload && typeof payload.exp === 'number') ? payload.exp : null;
  return { alg: String(header.alg||'').replace(/[^\w-]/g,'').slice(0,12), claims, exp, expired: exp !== null && exp*1000 < Date.now(), signed: m[3].length > 0 };
}
function ibanValid(raw){
  const s = String(raw).replace(/\s/g,'').toUpperCase();
  if(!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(s)) return false;
  const r = (s.slice(4) + s.slice(0,4)).replace(/[A-Z]/g, c=>String(c.charCodeAt(0)-55));
  let rem = 0;
  for(const ch of r) rem = (rem*10 + (ch.charCodeAt(0)-48)) % 97;
  return rem === 1;
}
function dniNieValid(raw){
  const s = String(raw).replace(/[\s-]/g,'').toUpperCase();
  const L = 'TRWAGMYFPDXBNJZSQVHLCKE';
  let m = /^(\d{8})([A-Z])$/.exec(s);
  if(m) return L[parseInt(m[1],10) % 23] === m[2];
  m = /^([XYZ])(\d{7})([A-Z])$/.exec(s);
  if(m) return L[parseInt(({X:'0',Y:'1',Z:'2'})[m[1]] + m[2], 10) % 23] === m[3];
  return false;
}
/* Devuelve null si el valor no parece sensible; si no, { kind, category:'secret'|'personal', sev, label,
   masked, length, confidence, ... }. `name` es el nombre del parámetro ('' para un fragmento sin pares). */
function classifySensitiveParam(name, value){
  const v = String(value);
  if(!v) return null;
  const n = normParamName(name);
  const secret = (kind, label, sev, confidence, extra)=>Object.assign({ kind, category:'secret', sev, label, masked:maskSensitiveValue(v, kind==='jwt'?'jwt':'secret'), length:v.length, confidence }, extra||{});
  const personal = (kind, label, sev, confidence)=>({ kind, category:'personal', sev, label, masked:maskSensitiveValue(v, kind), length:v.length, confidence });
  // 1) Forma del valor, sea cual sea el nombre del parámetro
  const jwt = parseJwtShape(v);
  if(jwt){
    const bits = [ jwt.alg ? 'alg '+jwt.alg : null, jwt.alg && jwt.alg.toLowerCase()==='none' ? 'SIN firma' : null, jwt.claims.length ? 'campos: '+jwt.claims.join(', ') : null, jwt.expired ? 'ya caducado según su campo exp' : null ].filter(Boolean);
    return secret('jwt', 'posible JWT (token de identidad/sesión)' + (bits.length ? ' ['+bits.join('; ')+']' : ''), jwt.expired ? 'low' : 'med', 0.85, { jwt:{ alg:jwt.alg, claims:jwt.claims, expired:jwt.expired } });
  }
  const fmt = SECRET_VALUE_FORMATS.find(f=>f.re.test(v));
  if(fmt) return secret('known_format', 'posible '+fmt.label, fmt.sev || 'med', 0.85);
  if(/^bearer\s+\S{8,}$/i.test(v)) return secret('token', 'posible token "Bearer"', 'low', 0.7);
  if(/^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$/.test(v)) return personal('email', 'posible correo electrónico', 'low', 0.8);
  if(ibanValid(v)) return personal('iban', 'posible IBAN (cuenta bancaria)', 'med', 0.85);
  const digits = v.replace(/[\s-]/g,'');
  if(SENSITIVE_NAME_SETS.card.has(n) && /^\d{13,19}$/.test(digits) && luhnValid(digits)) return personal('card', 'posible número de tarjeta', 'med', 0.85);
  if(SENSITIVE_NAME_SETS.nationalid.has(n) && (dniNieValid(v) || (n==='ssn' && /^\d{3}-?\d{2}-?\d{4}$/.test(v)))) return personal('nationalid', 'posible documento de identidad', 'med', 0.7);
  if(SENSITIVE_NAME_SETS.phone.has(n) && /^\+?[\d\s().-]{7,20}$/.test(v) && v.replace(/\D/g,'').length >= 7) return personal('phone', 'posible número de teléfono', 'low', 0.6);
  // 2) Por nombre de parámetro (+ una comprobación mínima del valor para no marcar banderas como "token=1")
  if(SENSITIVE_NAME_SETS.credential.has(n) && !/^(\*+|•+|x+|\{.*\}|%s|null|undefined)$/i.test(v)) return secret('credential', 'posible contraseña o secreto', 'med', 0.6);
  if(SENSITIVE_NAME_SETS.token.has(n) && v.length >= 8) return secret('token', 'posible token o clave de acceso', 'low', 0.55);
  if(SENSITIVE_NAME_SETS.session.has(n) && v.length >= 8) return secret('session', 'posible identificador de sesión', 'low', 0.55);
  if(SENSITIVE_NAME_SETS.accesscode.has(n) && /^\d{4,8}$/.test(v)) return secret('access_code', 'posible código de acceso o verificación', 'low', 0.5);
  if(SENSITIVE_NAME_SETS.weak.has(n) && v.length >= 16 && /^[A-Za-z0-9_\-+/=.~]+$/.test(v) && shannonEntropy(new TextEncoder().encode(v)) >= 3.2) return secret('token', 'posible token o clave (parámetro "'+n+'" con valor aleatorio largo)', 'low', 0.4);
  return null;
}
// Pares "nombre=valor" de un fragmento (#a=1&b=2, o ruta de SPA con query: #/cb?token=...). Sin '=' → un solo valor.
function fragmentPairs(frag){
  const qi = frag.indexOf('?');
  const rest = qi >= 0 ? frag.slice(qi+1) : frag;
  if(rest.indexOf('=') < 0) return [['', safeDecode(frag)]];
  const out = [];
  try{ for(const [k,v] of new URLSearchParams(rest)) out.push([k, v]); }catch(e){}
  return out;
}
function analyzeSensitiveUrlData(u){
  const items = [], seen = new Set();
  const push = (part, name, value)=>{
    const c = classifySensitiveParam(name, value);
    if(!c) return;
    const key = part+'|'+normParamName(name)+'|'+c.kind;
    if(seen.has(key) || items.length >= 20) return;
    seen.add(key);
    items.push(Object.assign({ part, name: String(name).slice(0,40) }, c));
  };
  for(const [k,v] of u.searchParams) push('query', k, v);
  if(u.hash && u.hash.length > 1) fragmentPairs(u.hash.slice(1)).forEach(([k,v])=>push('fragment', k, v));
  const findings = [];
  const rank = { low:1, med:2, high:3 };
  const PART_LABEL = { query:'los parámetros de la URL', fragment:'el fragmento (#) de la URL' };
  ['query','fragment'].forEach(part=>{
    ['secret','personal'].forEach(cat=>{
      const group = items.filter(i=>i.part===part && i.category===cat);
      if(!group.length) return;
      let sev = group.reduce((m,i)=>rank[i.sev]>rank[m]?i.sev:m, 'low');
      const overHttp = cat==='secret' && u.protocol==='http:';
      if(overHttp && sev==='low') sev = 'med';
      const isSecret = cat==='secret';
      const list = group.map(i=>`"${i.name||'(fragmento)'}" → ${i.label}: ${i.masked}`).join('; ');
      findings.push({
        sev, dim:'privacy', id:`url.possible_${isSecret?'secret':'personal_data'}_in_${part}`, confidence: Math.max(...group.map(i=>i.confidence)),
        evidence:{ part, count:group.length, overHttp, items:group.map(i=>({ name:i.name, kind:i.kind, masked:i.masked, length:i.length })) },
        title: isSecret ? `Posible token o credencial en ${PART_LABEL[part]}` : `Posibles datos personales en ${PART_LABEL[part]}`,
        basic: isSecret
          ? `La dirección lleva ${group.length===1?'un valor':group.length+' valores'} que podría${group.length===1?'':'n'} ser una clave de acceso (token, sesión o contraseña). Es solo un indicio: Vigía no puede saber si es un secreto real, y lo muestra enmascarado.${overHttp?' Además, la conexión no está cifrada.':''}`
          : `La dirección lleva ${group.length===1?'un dato':group.length+' datos'} que parece${group.length===1?'':'n'} personal${group.length===1?'':'es'} (correo, teléfono, documento, tarjeta…). Es solo un indicio, y se muestra enmascarado.`,
        eli5: isSecret
          ? 'Es como si en la dirección viniera pegada una llave o un código de acceso a la vista: si compartes o reenvías este enlace, quien lo reciba podría usarlo.'
          : 'Es como escribir tu nombre y tu teléfono en el sobre en vez de dentro de la carta: cualquiera que vea o reciba el enlace podría leerlos.',
        desc:`Posible ${isSecret?'dato de acceso':'dato personal'} en ${PART_LABEL[part]} (no confirmado): ${list}. Los valores se muestran enmascarados y el análisis es totalmente local: no se ha enviado nada a ningún servicio. Un nombre de parámetro o una forma reconocible no prueba que el valor sea de verdad un secreto o un dato real.${overHttp?' Al ir por HTTP (sin cifrar), cualquiera en el camino podría leerlo.':''} Las direcciones con datos así se guardan en historiales del navegador, servidores y cabeceras Referer: conviene no compartirlas.`,
      });
    });
  });
  return { findings, items };
}
/* Devuelve la URL (o un trozo de ruta+query+fragmento) con los valores sensibles enmascarados, para lo
   que se muestra y se EXPORTA (PDF). Si no hay nada sensible devuelve el mismo texto sin cambios. También
   enmascara la contraseña de "usuario:contraseña@" y las URLs anidadas dentro de un parámetro. */
function maskSensitiveInUrlString(raw, depth){
  const s = String(raw);
  const m = /^([^?#]*)(\?[^#]*)?(#[\s\S]*)?$/.exec(s);
  if(!m) return s;
  const d = depth || 0;
  const maskPairs = str => str.split('&').map(pair=>{
    const i = pair.indexOf('=');
    if(i < 0) return pair;
    const k = pair.slice(0,i), rawVal = pair.slice(i+1);
    let val = rawVal;
    try{ val = decodeURIComponent(rawVal.replace(/\+/g,' ')); }catch(e){}
    const c = classifySensitiveParam(safeDecode(k), val);
    if(c) return k + '=' + c.masked;
    if(d < 2 && /^https?:\/\//i.test(val)){
      const inner = maskSensitiveInUrlString(val, d+1);
      if(inner !== val) return k + '=' + encodeURIComponent(inner);
    }
    return pair;
  }).join('&');
  const base = m[1].replace(/\/\/([^\/@:]*):([^\/@]*)@/, '//$1:••••@');
  const q = m[2] ? '?' + maskPairs(m[2].slice(1)) : '';
  let h = m[3] || '';
  if(h.length > 1){
    const frag = h.slice(1), qi = frag.indexOf('?');
    const rest = qi >= 0 ? frag.slice(qi+1) : frag;
    if(rest.indexOf('=') >= 0) h = '#' + (qi >= 0 ? frag.slice(0,qi+1) : '') + maskPairs(rest);
    else { const c = classifySensitiveParam('', safeDecode(frag)); if(c) h = '#' + c.masked; }
  }
  return base + q + h;
}
function maskedSample(str, n){ return maskSensitiveInUrlString(str).slice(0, n); }
// Para textos pegados que pueden venir CODIFICADOS por completo: si al decodificarlos hay algo sensible,
// se enseña la versión decodificada y enmascarada; si no, el texto original tal cual.
function safeUrlSample(str, n){
  const d = safeDecode(str), md = maskSensitiveInUrlString(d);
  return md !== d ? md.slice(0, n) : String(str).slice(0, n);
}

// Decodificación segura de percent-encoding: nunca lanza excepción (una secuencia %XX inválida
// simplemente detiene la decodificación en ese punto) y limita las rondas para no entrar en
// bucle con contenido codificado varias veces seguidas.
function safeDecode(str, maxRounds){
  let s = str, prev;
  for(let i=0; i<(maxRounds||3); i++){
    prev = s;
    try{ s = decodeURIComponent(s); }catch(e){ break; }
    if(s === prev) break;
  }
  return s;
}

/* Fase 2 de URLs del experto (v116): decodificación antes de analizar. El parser de URL nativo
   (usado más arriba para obtener `u`) es la fuente de verdad de cómo se resolvería el enlace en
   un navegador real — por eso las heurísticas de host/protocolo/@ ya trabajan sobre él tal cual,
   sin decodificar nada por delante (decodificar antes de esa parte podría, de hecho, hacer que
   Vigía interprete la URL de forma distinta a como lo haría un navegador de verdad). Lo que este
   paso añade es lo que ESE parser nunca decodifica por sí mismo dentro de la ruta y los
   parámetros: contenido oculto tras percent-encoding, especialmente %2F, %3A, %40 y %2E, y
   homógrafos Unicode escondidos ahí. (La normalización Unicode del propio dominio se probó y se
   descartó aparte — ver nota más abajo: el parser de URL ya la hace por su cuenta.) */
function analyzeEffectiveUrl(u, findings, ctx){
  const rawPathAndQuery = u.pathname + u.search + u.hash;

  // Percent-encoding que, al decodificarse, revela otra URL completa o un patrón "algo@algo"
  // — visible para un humano solo si decodifica mentalmente %2F=/, %3A=:, %40=@, %2E=.
  if(/%(2F|3A|40|2E)/i.test(rawPathAndQuery)){
    const decoded = safeDecode(rawPathAndQuery);
    if(decoded !== rawPathAndQuery && (/:\/\//i.test(decoded) || /[a-z0-9-]{1,63}\.[a-z]{2,24}@/i.test(decoded))){
      findings.push({sev:'high', dim:'threat', id:'url.encoded_content_hidden', confidence:0.85, evidence:{decodedSample:maskedSample(decoded,200)}, title:'Contenido codificado que oculta otra URL o un patrón "@"', basic:'Parte del enlace está codificado de una forma que, al descifrarla, esconde otra dirección web completa, o usa el símbolo "@" para camuflar la dirección real.', eli5:'Es como un mensaje escrito con un código sencillo: a simple vista no se lee nada raro, pero si lo descifras aparece otra dirección completamente distinta escondida dentro.', desc:`Al decodificar el percent-encoding (%2F=/, %3A=:, %40=@, %2E=.) de la ruta o los parámetros, aparece: "${escapeHtml(maskedSample(decoded,200))}". Esta técnica se usa tanto para evadir filtros simples como para confundir visualmente a quien lee la URL.`});
    }
  }

  // Homógrafos Unicode escondidos tras percent-encoding en la ruta o los parámetros — la misma
  // técnica que en un dominio, pero oculta donde el aviso de homógrafos del dominio no llega.
  const decodedFull = safeDecode(rawPathAndQuery);
  if(decodedFull !== rawPathAndQuery){
    // v196 (mejora 5): un texto con palabras en varios alfabetos (una búsqueda en ruso con una palabra en
    // inglés) es contenido multilingüe normal. Lo que se parece a un homógrafo es mezclar alfabetos DENTRO
    // de una misma palabra. Severidad baja por sí sola; sube solo con señales independientes.
    const tm = analyzeTextScripts(decodedFull);
    const sig = (ctx && ctx.contextSignals) || [];
    let brandWord = null, brandHit = null;
    for(const w of tm.mixedWords){ const sk = confusableSkeleton(w.toLowerCase()); const b = BRANDS.find(x=>x.length >= 4 && x === sk); if(b){ brandWord = w; brandHit = b; break; } }
    if(tm.withinWord){
      const escalate = !!brandWord || sig.length > 0;
      findings.push({sev: escalate ? 'med' : 'low', dim:'threat', id:'url.encoded_mixed_scripts', confidence: escalate ? 0.7 : 0.4, evidence:{decodedSample:maskedSample(decodedFull,200), mixedWords:tm.mixedWords, contextSignals:sig, brandSkeleton:brandHit}, title:'Alfabetos mezclados ocultos tras codificación en la ruta o los parámetros', basic:'Al descifrar parte del enlace aparece una palabra con letras de alfabetos distintos mezcladas. Por sí solo no prueba nada; solo pesa más si se combina con otras señales.', eli5:'Es la misma trampa de "letras que se parecen pero no son las mismas" que en el nombre de una web, solo que aquí viene escondida dentro de otra parte del enlace. Una sola palabra rara no basta para sospechar: cuenta más si hay otras señales a la vez.', desc:`Tras decodificar el percent-encoding de la ruta o los parámetros, aparece al menos una palabra que mezcla alfabetos (por ejemplo latín y cirílico) dentro de sí misma${brandHit?`, y su forma visual coincide con la marca "${brandHit}"`:''}${sig.length?`. Además hay otras señales independientes: ${sig.join(', ')}`:''}. Es la técnica de suplantación visual (homógrafos), pero en la ruta o los parámetros la barra de direcciones no se ve engañada como con un dominio, así que solo se considera de riesgo con contexto.`});
    } else if(tm.acrossWords){
      findings.push({sev:'ok', dim:'threat', id:'url.encoded_multilingual_text', confidence:1, evidence:{}, title:'Texto en varios alfabetos en la ruta o los parámetros (contenido multilingüe normal)', desc:'Al decodificar la ruta o los parámetros aparecen palabras en alfabetos distintos, pero cada palabra usa uno solo. Es lo habitual en contenido multilingüe (una búsqueda, un nombre propio) y no es una señal de suplantación.'});
    }
  }

  // Nota: se descartó a propósito comprobar la normalización NFKC del propio dominio (u.hostname)
  // para detectar variantes Unicode "de compatibilidad" (ancho completo, matemáticas...). Se
  // probó primero, y el propio parser de URL (IDNA/UTS-46, el mismo mecanismo que usan los
  // navegadores reales) ya neutraliza esas variantes ANTES de que Vigía llegue a ver el hostname
  // — por ejemplo, "ｅｖｉｌ.com" en ancho completo se convierte ya en "evil.com" al construir la
  // URL. Comprobar NFKC ahí después no habría detectado nada nunca: código muerto que además daría
  // una falsa sensación de protección. El punycode y la mezcla de alfabetos ya cubiertos arriba
  // siguen siendo las comprobaciones reales para homógrafos de dominio.
}

/* v208 — protocolos. Vigía solo analiza como URL web los enlaces http: y https:. Antes, un texto como «javascript:alert(1)»
   se normalizaba a «https://javascript:alert(1)» y fallaba con «No se pudo interpretar como URL» (sin decir qué era),
   y un «ftp://», «file://» o «intent://» se analizaba como si fuese una web, sin avisar de que no lo es. Ahora:
   - esquemas sin autoridad que no son una web (javascript:, vbscript:, data:, blob:, file:, about:, view-source:, jar:,
     mailto:, tel:, sms:, smsto:) se explican y NO se analizan como URL web (error:true, con un hallazgo claro);
   - esquemas con «://» distintos de http/https se analizan como hasta ahora y llevan además el hallazgo url.non_web_scheme.
   Vigía nunca abre ni ejecuta estos enlaces. */
const NON_WEB_SCHEMES = {
  javascript:{ sev:'high', kind:'script', block:true }, vbscript:{ sev:'high', kind:'script', block:true },
  data:{ sev:'high', kind:'inline', block:true }, blob:{ sev:'high', kind:'inline', block:true },
  file:{ sev:'med', kind:'local', block:true }, about:{ sev:'med', kind:'local', block:true }, 'view-source':{ sev:'med', kind:'local', block:true }, jar:{ sev:'med', kind:'local', block:true },
  mailto:{ sev:'low', kind:'contact', block:true }, tel:{ sev:'low', kind:'contact', block:true }, sms:{ sev:'low', kind:'contact', block:true }, smsto:{ sev:'low', kind:'contact', block:true },
  ftp:{ sev:'med', kind:'cleartext' }, ws:{ sev:'med', kind:'cleartext' }, telnet:{ sev:'med', kind:'cleartext' }, wss:{ sev:'low', kind:'socket' }, ftps:{ sev:'low', kind:'socket' }, sftp:{ sev:'low', kind:'socket' }, ssh:{ sev:'low', kind:'socket' },
  intent:{ sev:'med', kind:'app' }, market:{ sev:'med', kind:'app' }, 'android-app':{ sev:'med', kind:'app' }, content:{ sev:'med', kind:'app' }, 'itms-apps':{ sev:'low', kind:'app' },
  'itms-services':{ sev:'high', kind:'install' }
};
function detectNonWebScheme(raw){
  if(typeof raw !== 'string') return null;
  const m = /^\s*([a-z][a-z0-9+.-]*)\s*:/i.exec(raw); if(!m) return null;
  const scheme = m[1].toLowerCase(); const meta = NON_WEB_SCHEMES[scheme]; if(!meta || !meta.block) return null;
  if(!['tel','sms','smsto','mailto','javascript','vbscript'].includes(scheme) && /^\s*[a-z][a-z0-9+.-]*:\d/i.test(raw)) return null; // «host:puerto», no un esquema
  return { scheme, blocking:true };
}
function buildNonWebSchemeFinding(info){
  const s = String(info.scheme || '').toLowerCase().slice(0, 30); const meta = NON_WEB_SCHEMES[s] || { sev:'med', kind:'other' };
  const KIND = {
    script:{ basic:'No es una dirección web: es código que un navegador ejecutaría en la página en la que lo abras.', eli5:'Es como si en vez de una dirección te dieran una orden escrita para que la cumplas tú mismo.', desc:'Un enlace con este esquema no lleva a ningún sitio: contiene instrucciones que el navegador ejecuta en la página actual. Es una técnica clásica de ataque; en un mensaje recibido no tiene motivo legítimo. Vigía no lo ejecuta ni lo analiza como URL. No lo pegues en la barra de direcciones ni lo abras.' },
    inline:{ basic:'El contenido va dentro del propio enlace (por ejemplo, una página entera) en lugar de apuntar a un sitio.', eli5:'Es como recibir la página impresa dentro del sobre en vez de la dirección donde verla.', desc:'Estos enlaces incrustan el contenido en sí, y se usan para ocultar páginas de phishing que no existen en ningún servidor que se pueda revisar. Vigía no lo abre ni lo analiza como URL web.' },
    local:{ basic:'Apunta a un archivo local o a una página interna del navegador, no a un sitio web.', eli5:'Es como una dirección que solo existe dentro de tu propia casa.', desc:'Un enlace local en un mensaje recibido no tiene motivo legítimo y puede intentar abrir o mostrar archivos de tu dispositivo. Vigía no lo abre ni lo analiza como URL web.' },
    contact:{ basic:'Abre una acción de correo, llamada o mensaje, no una web.', eli5:'Es un atajo para escribir o llamar, no una dirección de internet.', desc:'No es un enlace web. Comprueba el destinatario o el número antes de enviar o llamar; Vigía no lo abre.' },
    cleartext:{ basic:'Protocolo distinto de la web y sin cifrar.', eli5:'Es como enviar una postal por un canal que cualquiera puede leer.', desc:'No es http/https y los datos viajarían sin cifrar. Vigía lo analiza igualmente como dirección (dominio, marca, etc.) pero no se conecta.' },
    socket:{ basic:'Protocolo de conexión directa distinto de la web.', eli5:'Es una puerta de servicio, no la entrada principal de una web.', desc:'No es una web http/https. Vigía lo analiza como dirección pero no se conecta.' },
    app:{ basic:'Abre una app del dispositivo en lugar de una web.', eli5:'Es un atajo que le dice al móvil que abra un programa concreto.', desc:'Este tipo de enlace lanza una aplicación (o una instalación) en el dispositivo y puede saltarse la revisión de una web normal. Vigía lo analiza como dirección pero no lo abre.' },
    install:{ basic:'Instala una app iOS fuera de la App Store.', eli5:'Es como instalar un programa que no ha pasado por la tienda oficial.', desc:'itms-services:// instala aplicaciones de distribución empresarial sin pasar por la revisión de la App Store; es un vector conocido de malware en iOS. Vigía lo analiza como dirección pero no lo abre.' },
    other:{ basic:'Esquema poco habitual que no es http ni https.', eli5:'No es una dirección web normal.', desc:'No es un enlace web http/https. Vigía lo analiza como dirección pero no se conecta.' }
  }[meta.kind] || {};
  return { sev:meta.sev, dim:'threat', id:'url.non_web_scheme', confidence:1, evidence:{ scheme:s, kind:meta.kind, handled: info.blocking ? 'not_analyzed_as_web_url' : 'host_analyzed_too' }, title:`El enlace usa el esquema «${s}:», que no es una web (http/https)`, basic:KIND.basic, eli5:KIND.eli5, desc:KIND.desc };
}
function analyzeSingleUrl(raw, depth=0){
  const findings = [];
  if(typeof raw === 'string' && raw.length > INPUT_LIMITS.urlLineChars){
    findings.push({ sev:'low', role:'limitation', dim:'threat', id:'url.too_long_truncated', confidence:1, evidence:{ state:'partial', original_chars:raw.length, analyzed_chars:INPUT_LIMITS.urlLineChars }, title:'URL extraordinariamente larga: solo se ha analizado el principio', desc:`Esta URL tiene ${raw.length} caracteres (lo normal son menos de 2.000). Vigía analiza solo los primeros ${INPUT_LIMITS.urlLineChars}; el resto NO se ha examinado. Una URL así de larga es poco habitual y puede servir para ocultar el destino real o para colapsar herramientas de análisis.` });
    findings.push({ sev:'low', dim:'threat', id:'url.excessive_length', confidence:1, evidenceGroup:'url.length', evidence:{ original_chars:raw.length }, title:'URL extraordinariamente larga', desc:'Lo normal son menos de 2.000 caracteres. Puede servir para ocultar el destino real.' });
    raw = raw.slice(0, INPUT_LIMITS.urlLineChars);
  }
  const schemeHit = detectNonWebScheme(raw);
  if(schemeHit) return { raw, error:true, scheme:schemeHit.scheme, findings:[buildNonWebSchemeFinding(schemeHit)] };
  const nc = normalizeCandidate(raw);
  const normalized = nc ? nc.normalized : null;
  let u;
  // Chromium puede codificar espacios del host. Conservar espacios de rutas y parámetros.
  try{
    const autoridad = normalized.replace(/^[a-z][a-z0-9+.-]*:[/\\]+/i,'').split(/[/?#\\]/,1)[0];
    const destino = autoridad.slice(autoridad.lastIndexOf('@')+1);
    if(/\s|%(?:20|09|0a|0d)/i.test(destino)) throw new TypeError('Dominio con espacios');
    u = new URL(normalized);
    if(/%(?:20|09|0a|0d)/i.test(u.hostname)) throw new TypeError('Dominio con espacios');
  }
  catch(e){
    return { raw, error: true, invalidAddress:true, findings:[{ dim:'threat',sev:'med', title:'No se pudo interpretar como URL', desc:'Revisa que el texto sea una URL o dominio válido (sin espacios sueltos ni caracteres incompletos).'}] };
  }
  const host = u.hostname.toLowerCase();
  // v196 (mejora 1): TODA la estructura del host (sufijo público, subdominios, TLD) sale de
  // getRegistrableDomainParts(); ya no se "quita la última etiqueta". Estas constantes se calculan aquí,
  // una sola vez, porque varias reglas (marca, punycode, TLD, subdominios, credenciales) las comparten.
  const isIpHost = /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || (/^\[?[0-9a-f:]+\]?$/i.test(host) && host.includes(':'));
  const dpHost = getRegistrableDomainParts(host);
  const hostNoTld = isIpHost ? (host.split('.').slice(0,-1).join('.') || host) : hostWithoutPublicSuffix(host, dpHost);
  const tld = host.split('.').pop();
  const subCount = isIpHost ? 0 : dpHost.subdomainLabels.length; // subdominios delante del dominio registrable
  const riskyTld = !isIpHost && SUSPICIOUS_TLDS.includes(tld);
  const pathAndQuery = (u.pathname + u.search).toLowerCase();
  const credWords = ['login','signin','verify','secure','account','update','confirm','password','wallet','billing'];
  const credHit = credWords.filter(w=>pathAndQuery.includes(w));
  const fullUrl = u.href;

  // Auditoría del experto (URL, punto B): si hizo falta decodificar el texto pegado por completo
  // para poder reconocerlo siquiera como URL, se avisa explícitamente — es una técnica habitual
  // para evadir filtros simples de texto o pasar desapercibida al copiarla de un enlace de rastreo.
  if(nc && nc.wasFullyEncoded){
    findings.push({sev:'med', dim:'threat', id:'url.was_fully_percent_encoded', confidence:0.8, evidence:{originalSample: safeUrlSample(raw,200)}, title:'La URL estaba codificada por completo antes de poder analizarla', basic:'El texto pegado no era una dirección web reconocible directamente: solo al descifrar su codificación (percent-encoding) apareció la URL real que se ha analizado a continuación.', eli5:'Es como recibir un mensaje escrito en un código sencillo en vez de en texto normal: hay que descifrarlo primero para poder leer la dirección real a la que apunta.', desc:`El texto original no tenía forma de URL reconocible ("${escapeHtml(safeUrlSample(raw,120))}"); solo al decodificar su percent-encoding apareció una URL con esquema y dominio válidos, que es la que se ha analizado a continuación. Codificar así una URL completa es una técnica habitual para evadir filtros simples de texto.`});
  }

  // v208: esquema distinto de http/https con «://» (ftp:, ws:, intent:...): se avisa además de analizar el host.
  if(u.protocol !== 'http:' && u.protocol !== 'https:') findings.push(buildNonWebSchemeFinding({ scheme: u.protocol.replace(/:$/, ''), blocking:false }));
  // 1. Protocolo sin cifrar
  if(u.protocol === 'http:'){
    findings.push({sev:'med', id:'url.insecure_http', confidence:1, evidence:{protocol:u.protocol}, title:'Conexión sin cifrar (HTTP)', basic:'La conexión no está cifrada (no usa HTTPS). Por sí sola no es una prueba de que el sitio sea falso, pero significa que los datos viajarían sin proteger.', eli5:'Es como enviar una postal en vez de una carta cerrada: cualquiera que esté en el camino podría leer lo que escribes, incluidas contraseñas.', desc:'El sitio no usa HTTPS, por lo que los datos viajarían sin cifrar. Legítimo en muy pocos casos hoy en día.'});
  } else if(u.protocol === 'https:'){
    findings.push({sev:'ok', id:'url.https_ok', confidence:1, evidence:{protocol:u.protocol, scheme_only:true, tls_certificate_verified:false}, title:'El enlace usa el esquema https:// · dato informativo, no acredita seguridad', desc:'El enlace empieza por https://, así que el navegador intentaría cifrar la conexión. Vigía NO se conecta al sitio, por lo que no ha verificado su certificado TLS (que sea válido, que no esté caducado, que corresponda a este dominio ni quién lo emitió): solo ha leído el esquema escrito en el enlace. Un sitio de phishing también puede usar HTTPS con un certificado perfectamente válido, así que esto no dice nada sobre si el sitio es de confianza.'});
  }

  // 2. Host como dirección IP literal
  if(isIpHost){
    findings.push({sev:'high', id:'url.host_is_ip', confidence:1, evidence:{host}, title:'El dominio es una dirección IP', basic:'El enlace usa una dirección numérica en vez de un nombre de web, algo muy raro en un sitio legítimo.', eli5:'Es como si alguien te diera solo un número de teléfono suelto, sin nombre en la agenda, en vez de decirte quién es. Los sitios de confianza casi siempre usan un nombre, no un número pelado.', desc:'Los enlaces legítimos casi nunca usan una IP directa en vez de un nombre de dominio. Es una técnica común para evadir listas de bloqueo.'});
  } else {
    findings.push({sev:'ok', id:'url.host_is_domain', confidence:1, evidence:{host}, title:'Usa un nombre de dominio, no una IP directa', desc:'Los enlaces que ocultan una IP literal en vez de un dominio son mucho más frecuentes en tráfico malicioso.'});
  }

  // v196 (mejora 2): clasificación de una IP LITERAL escrita en la URL. Es un dato del propio texto de la
  // URL, no el resultado de ninguna consulta DNS, y así queda etiquetado (source:'literal', viaDns:false).
  // Para un NOMBRE que resuelve por DNS a una IP privada ver analyzeResolvedAddresses() (opt-in).
  if(isIpHost){
    const lit = classifyAddressScope(host);
    if(lit && lit.scope !== 'public'){
      const litLabel = ADDRESS_SCOPE_LABEL[lit.scope] || lit.scope;
      findings.push({sev: lit.scope==='metadata' ? 'med' : 'low', dim:'threat', id:'url.ip_literal_'+lit.scope.replace(/-/g,'_'), confidence:1,
        evidence:{host, scope:lit.scope, source:'literal', viaDns:false, detail:lit.detail||null},
        title:`La IP escrita en el enlace es de tipo: ${litLabel}`,
        basic:`El enlace usa directamente una dirección numérica que no es de Internet público, sino de tipo "${litLabel}". Está escrita en el propio enlace: no ha hecho falta consultar ningún DNS para saberlo.`,
        eli5:'Es una dirección de "dentro de casa" (de tu red o de tu propio equipo), no de un sitio público de Internet. Quien la escribió en el enlace la puso a propósito.',
        desc:`La URL contiene directamente la IP ${host} (una IP literal), de tipo ${litLabel}${lit.detail && lit.scope==='metadata' ? ` — ${lit.detail}` : ''}. Esto sale del propio texto de la URL, NO de una consulta DNS. ${lit.scope==='metadata' ? 'Los endpoints de metadatos de nube solo tienen sentido dentro de la propia nube: en un enlace recibido son un patrón típico de ataques SSRF.' : 'Un enlace recibido por mensaje que apunta a una red privada o a tu propio equipo solo puede funcionar en esa red o equipo; a veces se usa para atacar routers o servicios locales.'}`});
    }
  }

  // 3-4. Punycode / IDN y mezcla de alfabetos (homógrafos)
  const hasPunycode = host.includes('xn--');
  let decodedHost = host;
  if(hasPunycode){ try{ decodedHost = decodePunycodeHost(host); }catch(e){ /* se deja el host tal cual si no se puede decodificar */ } }
  // v196 (mejora 5): la mezcla se separa en "dentro de una misma etiqueta" (homógrafo real) y "solo entre
  // etiquetas" (p. ej. cirílico + el TLD latino .ru: normal en cualquier dominio internacionalizado).
  const scriptMix = analyzeHostScripts(decodedHost);
  const hasMixed = scriptMix.withinLabel || scriptMix.acrossLabels;

  // Bug real corregido de paso (necesario para que el punto D funcione de verdad): classifyDomainBrandRelationship()
  // se llamaba más abajo con el host TAL CUAL sale de u.hostname — que para un dominio internacionalizado
  // YA está en su forma punycode ASCII ("xn--..."), nunca en el texto Unicode real. El esqueleto de
  // confusables (punto C) y el typosquat por distancia nunca podían ver el homógrafo, porque
  // comparaban contra "xn--80ak6aa92e" en vez de contra "раypal". Se calcula aquí, sobre decodedHost
  // (el texto visual real cuando hay punycode), para que las comprobaciones de marca posteriores
  // trabajen con lo que un ojo humano vería.
  const brandRel = classifyDomainBrandRelationship(hasPunycode ? decodedHost : host);
  // Señales INDEPENDIENTES que suben la severidad de una mezcla de alfabetos (mejora 5): la mezcla por sí sola no basta.
  const mixSignals = [];
  if(isStrongBrandMatch(brandRel)) mixSignals.push('imitación de una marca');
  if(riskyTld) mixSignals.push(`TLD de riesgo (.${tld})`);
  if(credHit.length) mixSignals.push('palabras de credenciales en la ruta');

  // Auditoría del experto (URL, punto D): un dominio internacionalizado legítimo puede usar
  // punycode sin ser un ataque — no debería ser automáticamente "alto". Baseline informativo/medio,
  // y solo sube a alto cuando el punycode se combina con una señal de marca real (mención literal,
  // esqueleto de confusables, o dominio ajeno con la marca dentro) — es decir, cuando lo que el
  // punycode está codificando es, de hecho, un intento de parecer una marca conocida.
  if(hasPunycode){
    const brandCorrelated = isStrongBrandMatch(brandRel); // v196: mismo criterio único que el resto (una marca pegada sin límite de palabra no cuenta)
    const punySev = brandCorrelated ? 'high' : (scriptMix.withinLabel ? 'med' : 'low');
    findings.push({sev:punySev, dim:'threat', id:'url.punycode_domain', confidence: brandCorrelated?0.85:0.4, evidence:{host, decodedHost, brandCorrelated: !!brandCorrelated, brand: brandCorrelated?brandRel.brand:null}, title: brandCorrelated ? `Dominio internacionalizado (punycode) que imita a "${brandRel.brand}"` : 'Dominio internacionalizado (punycode)', basic: brandCorrelated ? `Esta web usa codificación punycode Y su texto visual real se parece o coincide con ${brandName(brandRel.brand)} — la combinación que de verdad importa.` : 'Esta web usa una codificación especial (punycode) para representar caracteres no latinos. Una web internacionalizada legítima (de una empresa o persona que usa su propio idioma/alfabeto) también usa esta codificación, así que no es sospechoso por sí solo.', eli5: brandCorrelated ? 'Esta web usa letras que se ven casi iguales a las de una marca conocida — no es una casualidad de idioma, es un disfraz.' : 'Muchos idiomas usan letras que no están en el teclado inglés básico (acentos, cirílico, chino...), y los navegadores necesitan codificarlas de una forma especial para que funcionen en internet. Eso por sí solo no significa nada malo — como una web en japonés de verdad.', desc:`El dominio usa codificación punycode (xn--).${decodedHost!==host?` Texto visual real: "${decodedHost}".`:''} ${brandCorrelated?`Este texto coincide o se parece a la marca "${brandRel.brand}" (ver el hallazgo de marca correspondiente más abajo), que es la combinación realmente preocupante.`:'Sin ninguna coincidencia con las marcas de referencia conocidas, un dominio internacionalizado por sí solo no es una señal de phishing — muchísimos dominios legítimos en idiomas no ingleses usan exactamente esta codificación.'}`});
  }
  if(scriptMix.withinLabel){
    const mixSev = mixSignals.length ? 'high' : 'med';
    findings.push({sev:mixSev, dim:'threat', id:'url.mixed_scripts_domain', confidence: mixSignals.length ? 0.9 : 0.5, evidence:{host, decodedHost, scope:'within_label', mixedLabels:scriptMix.mixedLabels, contextSignals:mixSignals}, title:'Mezcla de alfabetos en el dominio', basic: mixSignals.length ? 'El nombre de la web mezcla letras de alfabetos distintos dentro de una misma palabra, y además hay otras señales que apuntan a una imitación.' : 'El nombre de la web mezcla letras de alfabetos distintos dentro de una misma palabra. Puede ser un intento de imitar otra web, pero por sí solo no lo demuestra: también existen nombres legítimos bilingües.', eli5: mixSignals.length ? 'Mezcla letras de dos alfabetos que se ven casi iguales en pantalla y, además, hay otras señales de engaño: la combinación es la que preocupa.' : 'Mezcla letras de dos alfabetos que se ven casi iguales en pantalla. Es un truco clásico, pero una mezcla suelta no basta para asegurar que sea un engaño; cuenta más si hay otras señales.', desc:`El nombre de dominio combina caracteres de distintos sistemas de escritura dentro de una misma etiqueta${decodedHost!==host?` ("${decodedHost}")`:''}, patrón típico de suplantación visual (homógrafos). ${mixSignals.length ? `Se considera fuerte porque se combina con: ${mixSignals.join(', ')}.` : 'Sin ninguna señal independiente adicional (marca imitada, TLD de riesgo, credenciales) se trata solo como aviso, no como veredicto fuerte.'}`});
  } else if(scriptMix.acrossLabels){
    findings.push({sev:'ok', dim:'threat', id:'url.scripts_across_labels', confidence:1, evidence:{host, decodedHost, scripts:scriptMix.scripts}, title:'Dominio internacionalizado: cada parte usa un solo alfabeto', desc:`Las distintas partes del dominio usan alfabetos diferentes entre sí (por ejemplo, cirílico junto a un TLD en letras latinas como ".ru"), pero ninguna parte mezcla alfabetos dentro de sí misma. Es lo normal en dominios internacionalizados legítimos y no es, por sí solo, una señal de suplantación.`});
  }
  if(!hasPunycode && !hasMixed){
    findings.push({sev:'ok', dim:'threat', id:'url.no_homoglyphs', confidence:1, evidence:{host}, title:'Sin homógrafos ni codificación punycode', desc:'El dominio no combina alfabetos distintos ni usa codificación internacionalizada. Descarta la técnica de suplantación visual más habitual.'});
  }

  // 5. Arroba en la URL
  // v196: se decide con la fuente de verdad del parser (userinfo real), no buscando "@" en cualquier parte de la
  // URL: un correo en la query (?email=a@b.com) ya no se confunde con "usuario@host".
  if(u.username || u.password){
    findings.push({sev:'high', id:'url.userinfo_present', confidence:1, evidence:{host, username:u.username||null}, title:'Símbolo "@" en la URL', basic:'La dirección oculta su verdadero destino detrás de un símbolo "@".', eli5:'Todo lo que va antes del símbolo "@" es solo decoración: el sitio real es lo que va después. Es como si te dieran una dirección que empieza con el nombre de tu banco, pero en realidad te lleva a una calle completamente distinta.', desc:'Todo lo anterior al "@" se ignora como host real. Es una técnica clásica para disfrazar el verdadero destino tras un texto que parece de confianza.'});
  }

  // 5b. Decodificación antes de analizar (fase 2 de URLs del experto, v116). El punto 5 de
  // arriba ya cubre el "@" TAL CUAL aparece en la URL, resuelto por el propio parser del
  // navegador (que es la fuente de verdad de a dónde iría de verdad un clic real). Lo que faltaba
  // es lo que ese parser NUNCA decodifica por sí mismo: contenido oculto tras percent-encoding
  // (%2F=/, %3A=:, %40=@, %2E=.) en la ruta o los parámetros, homógrafos escondidos ahí mismo, y
  // variantes Unicode "de compatibilidad" en el dominio que ni el propio navegador reinterpreta
  // pero que a simple vista son indistinguibles de una letra normal.
  analyzeEffectiveUrl(u, findings, { contextSignals: mixSignals });

  findings.push(...linkOpacityFindings(u));

  // v226 (A04): el destino legible de un redireccionador pasa por el mismo motor (profundidad acotada).
  const redirected = shortenerKind(host)==='corporate' ? redirectorTarget(u) : null;
  if(redirected && depth < 2){
    const inner = analyzeSingleUrl(redirected, depth+1), have = new Set(findings.map(f=>f.id));
    inner.findings.filter(f=>f.sev!=='ok' && f.id && !have.has(f.id)).forEach(f=>findings.push(Object.assign({}, f, { evidence:Object.assign({}, f.evidence, { via:'redirector' }) })));
  } else if(redirected){
    findings.push({ sev:'low', role:'limitation', dim:'threat', id:'url.destination_unknown', confidence:1, evidence:{state:'partial', kind:'corporate', host}, title:'Cadena de redireccionadores sin destino comprobado', basic:'No sabemos a dónde lleva este enlace. No lo abras sin verificarlo. Entra por la app o web oficial.', desc:'Hay más redireccionadores anidados de los que Vigía revisa.' });
  }

  // 6. Acortador de enlaces
  if(isKnownShortenerHost(host)){
    findings.push({sev:'med', id:'url.known_shortener', confidence:1, evidence:{host}, title:'Servicio acortador de enlaces', basic:'El enlace está acortado y oculta el destino real. Esto no significa que sea malicioso, pero impide comprobar fácilmente adónde te llevará hasta que lo abras.', eli5:'Es como recibir un paquete envuelto sin ninguna etiqueta: no sabes qué hay dentro hasta que lo abres. El enlace acortado esconde a dónde te lleva realmente hasta que haces clic.', desc:'No es posible saber el destino final sin visitarlo. Amplíalo primero con una herramienta de vista previa (ver enlaces de verificación manual) antes de hacer clic.'});
  }

  // 7. TLD sospechoso
  if(SUSPICIOUS_TLDS.includes(tld)){
    findings.push({sev:'med', id:'url.risky_tld', confidence:0.8, evidence:{tld}, title:`Dominio de nivel superior de riesgo elevado (.${tld})`, basic:`Usa una terminación de dirección web (.${tld}) muy asociada a campañas de phishing.`, eli5:'Algunas terminaciones de dirección web son casi gratis y muy fáciles de conseguir sin dar ningún dato real, así que son las favoritas de quien monta una web falsa y la abandona a los pocos días.', desc:'Este TLD es gratuito o muy barato de registrar y se usa desproporcionadamente en campañas de phishing. No es una prueba definitiva, pero suma sospecha.'});
  } else {
    findings.push({sev:'ok', id:'url.common_tld', confidence:1, evidence:{tld}, title:`Extensión de dominio habitual (.${tld}) · dato informativo, no acredita seguridad`, desc:'Este TLD no está en nuestra lista de extensiones desproporcionadamente asociadas a phishing masivo.'});
  }

  // 8. Subdominios excesivos
  if(subCount >= 3){
    findings.push({sev:'med', id:'url.excessive_subdomains', confidence:0.8, evidence:{host, levels:host.split('.').length, subdomains:subCount, registrable:dpHost.registrable}, title:'Número inusual de subdominios', basic:'Tiene un número inusual de partes en la dirección web, una técnica para camuflar la dirección real.', eli5:'La dirección tiene tantas partes seguidas que es fácil perderse — el nombre en el que confías puede estar escondido en medio, no al final, que es la parte que realmente importa.', desc:`El host tiene ${host.split('.').length} niveles (${host}), con ${subCount} subdominios delante del dominio registrable "${dpHost.registrable}". Se usa a veces para simular una marca en un subdominio mientras el dominio real queda escondido al final.`});
  }

  // 9. Guiones múltiples
  // v196 (mejora 5): en un dominio internacionalizado el punycode (xn--...) añade guiones que NO están en el nombre real.
  const hyphens = ((hasPunycode ? decodedHost : host).match(/-/g)||[]).length;
  if(hyphens >= 3){
    findings.push({sev:'low', id:'url.many_hyphens', confidence:0.75, evidence:{host}, title:'Muchos guiones en el dominio', basic:'La dirección web tiene muchos guiones seguidos, típico de generación automática masiva.', eli5:'Tantos guiones seguidos no los escribe una persona a mano: son típicos de programas que generan automáticamente cientos de direcciones parecidas de golpe.', desc:'Los dominios con varios guiones seguidos suelen generarse automáticamente para campañas de phishing masivo.'});
  }

  // 10. Typosquatting y mención de marca contra las 35 marcas de referencia — mismo criterio que
  // usarán el resto de módulos, vía classifyDomainBrandRelationship() (ver más arriba en el archivo).
  // brandRel ya se calculó más arriba (antes del bloque de punycode) para poder decidir su severidad.
  // v196: el punycode (xn--...) parece "aleatorio" pero es solo la codificación de un nombre real: no se mide su entropía.
  const hostFlat = hostNoTld.split('.').filter(l=>!l.startsWith('xn--')).join('').replace(/-/g,'');
  let brandMismatchFound = false;
  if(brandRel && brandRel.state==='CONFUSABLE_SKELETON_MATCH'){
    findings.push({sev:'high', dim:'threat', id:'url.confusable_skeleton_brand', confidence:CORRELATION_CONFIDENCE.CONFUSABLE_SKELETON, indicatorType:'domain', indicatorValue:host, context:'url_destination', evidence:{host, decodedHost, brand:brandRel.brand, token:brandRel.token}, title:`El dominio es visualmente idéntico a "${brandRel.brand}" (caracteres confundibles)`, basic:`El nombre "${brandRel.token}" no está escrito con las mismas letras que ${brandName(brandRel.brand)}, pero usa caracteres de otro alfabeto (o muy parecidos) que se leen exactamente igual. Es una técnica habitual para hacer que una dirección falsa parezca auténtica.`, eli5:`Es como escribir ${brandName(brandRel.brand)} cambiando alguna letra por otra que se ve exactamente igual en pantalla (una letra griega, cirílica, o un número romano disfrazado) — al leerlo con tus ojos no hay forma humana de notar la diferencia.`, desc:`El fragmento "${brandRel.token}" dentro de "${decodedHost}"${decodedHost!==host?` (codificado como "${host}")`:''} no es idéntico carácter a carácter a "${brandRel.brand}", pero su "esqueleto visual" (plegando caracteres visualmente confundibles a su forma latina más simple) SÍ coincide exactamente. Es un ataque de homógrafos real, más preciso que solo mirar mezcla de alfabetos o punycode.`});
    brandMismatchFound = true;
  }
  if(brandRel && brandRel.state==='LOOKALIKE_DOMAIN'){
    findings.push({sev:'high', dim:'threat', id:'url.typosquat_brand', confidence:CORRELATION_CONFIDENCE.DOMAIN_LOOKALIKE, indicatorType:'domain', indicatorValue:host, context:'url_destination', evidence:{host, decodedHost, brand:brandRel.brand, token:brandRel.token, distance:brandRel.distance}, title:`Posible imitación del dominio de "${brandRel.brand}"`, basic:`El nombre "${brandRel.token}" se parece mucho a ${brandName(brandRel.brand)} pero no es exactamente igual — cambiar una o dos letras para imitar visualmente una marca conocida (typosquatting) es una técnica habitual de phishing.`, eli5:`Es parecido a escribir ${brandName(brandRel.brand)} pero cambiar una letra por otra para engañarte a simple vista, como cambiar una "o" por un cero.`, desc:`El fragmento "${brandRel.token}" dentro de "${decodedHost}"${decodedHost!==host?` (codificado como "${host}")`:''} se parece mucho a "${brandRel.brand}" (distancia de edición ${brandRel.distance}). Es el patrón típico de typosquatting: cambiar una letra para engañar a simple vista.`});
    brandMismatchFound = true;
  }
  // Marca mencionada literalmente pero en un dominio que no le pertenece. Documento del experto
  // "Falsos positivos de marcas" (v190) + "Corrección de falsos positivos" (v191) + "Corrección de
  // CT" (v192, punto 2 — usar un criterio ÚNICO compartido): una coincidencia LITERAL solo es una
  // señal fuerte por sí sola cuando `isStrongBrandMatch()` la considera así (marca delimitada por
  // guion, o la etiqueta completa — esté en el dominio registrable, p. ej. "paypal-verify.tk", O en
  // un subdominio, p. ej. "paypal-verify.example.com": lo que importa es la delimitación, no en qué
  // etiqueta cae). La MISMA coincidencia, pero embebida sin límite de palabra dentro de una palabra
  // legítima más larga ("appleseedfarms.com", "pineapple-express.com", "amazonas-tours.com", o un
  // subdominio genérico como "apps" en "apps.samsung.cn" si alguna vez fuera coincidencia literal),
  // es contexto — no basta por sí sola para hablar de suplantación ni para llevar la severidad a
  // 'high'. Si además hay señales de credenciales en la ruta, el hallazgo "Ruta con palabras de
  // credenciales junto a nombre de marca" (más abajo, sección 11 — ya existía, no se duplica aquí)
  // sube el riesgo de forma independiente: es la "combinación justificable de señales" que pide el
  // documento, sin necesidad de repetir esa lógica en este punto.
  if(brandRel && brandRel.state==='THIRD_PARTY_DOMAIN' && isStrongBrandMatch(brandRel)){
    const inSub = brandRel.location==='subdomain';
    findings.push({sev:'high', dim:'threat', id:'url.brand_in_foreign_domain', confidence:0.75, indicatorType:'domain', indicatorValue:host, context:'url_destination', evidence:{host, decodedHost, brand:brandRel.brand, location:brandRel.location}, title: inSub ? `Subdominio "${brandRel.brand}" delante de un dominio ajeno` : `Nombre de marca "${brandRel.brand}" dentro del dominio registrable`, basic: inSub ? `El enlace usa "${brandRel.brand}" como subdominio, pero el dominio registrable real es "${brandRel.registrable}", sin relación oficial con ${brandName(brandRel.brand)}.` : `El enlace parece de ${brandName(brandRel.brand)}, pero el dominio registrable "${brandRel.registrable}" no es el oficial de ${brandName(brandRel.brand)}.`, eli5:`El nombre de ${brandName(brandRel.brand)} está ahí, pero metido en una dirección que no le pertenece — como si alguien pusiera el logo de tu banco en la puerta de una tienda que no tiene nada que ver con él.`, desc: inSub ? `El subdominio "${brandRel.brand}" precede a "${brandRel.registrable}", que no es su dominio oficial. Un subdominio delimitado que coincide exactamente con el nombre de una marca es un patrón real de suplantación por subdominio.` : `El dominio registrable "${brandRel.registrable}" incluye el nombre "${brandRel.brand}" como palabra propia (separada por guion, o a solas) pero no es su dominio oficial. Es habitual meter el nombre de la marca como palabra suelta dentro del propio dominio para generar confianza falsa.`});
    brandMismatchFound = true;
  } else if(brandRel && brandRel.state==='THIRD_PARTY_DOMAIN' && brandRel.location==='subdomain' && !isStrongBrandMatch(brandRel)){
    findings.push({sev:'low', dim:'threat', id:'url.brand_mention_in_subdomain', confidence:0.4, indicatorType:'domain', indicatorValue:host, context:'url_destination', evidence:{host, decodedHost, brand:brandRel.brand, location:'subdomain', registrable:brandRel.registrable}, title:`Mención de "${brandRel.brand}" en un subdominio, no en el dominio registrable`, basic:`Aparece el nombre "${brandRel.brand}" en una parte de la dirección (antes de "${brandRel.registrable}"), pero el dominio registrable real es "${brandRel.registrable}", sin relación conocida con ${brandName(brandRel.brand)}. Por sí solo, esto no demuestra suplantación.`, eli5:`Es como si en la dirección postal alguien hubiera escrito el nombre de una marca conocida en el nombre del edificio, pero la calle y el número (lo que de verdad importa) son de un sitio completamente distinto.`, desc:`El nombre "${brandRel.brand}" aparece en un subdominio de "${brandRel.registrable}", no en el dominio registrable en sí. Una mención textual en el subdominio, la ruta o los parámetros no es prueba suficiente de suplantación — se trata como contexto, salvo que se combine con otras señales (por ejemplo, palabras de credenciales en la ruta, ver hallazgo aparte si aplica).`});
    brandMismatchFound = true;
  } else if(brandRel && brandRel.state==='THIRD_PARTY_DOMAIN' && brandRel.location==='registrable' && !isStrongBrandMatch(brandRel)){
    findings.push({sev:'low', dim:'threat', id:'url.brand_substring_unbounded', confidence:0.3, indicatorType:'domain', indicatorValue:host, context:'url_destination', evidence:{host, decodedHost, brand:brandRel.brand, location:'registrable', registrable:brandRel.registrable}, title:`El dominio contiene las letras de "${brandRel.brand}", pero sin ser una palabra separada`, basic:`El dominio registrable "${brandRel.registrable}" contiene la secuencia de letras de "${brandRel.brand}" pegada a otras letras, sin guion ni límite que la separe — no es lo mismo que el nombre de la marca aparezca como palabra propia. Por sí solo, esto no demuestra suplantación (muchas palabras legítimas contienen el nombre de una marca por casualidad, como "piña" dentro de "pineapple").`, eli5:`Las letras de "${brandRel.brand}" están escondidas dentro de otra palabra más larga, como encontrar la palabra "sol" dentro de "insolación" — no significa que la palabra tenga algo que ver con el sol.`, desc:`El dominio registrable "${brandRel.registrable}" contiene la cadena "${brandRel.brand}" sin que aparezca como segmento propio (separado por guion o como la etiqueta completa). Se trata como mención de contexto, no como suplantación, salvo que se combine con otras señales (credenciales en la ruta, TLD de riesgo, etc.).`});
    brandMismatchFound = true;
  }
  if(!brandMismatchFound){
    findings.push({sev:'ok', dim:'threat', id:'url.no_brand_impersonation', confidence:1, evidence:{host}, title:'Vigía no detectó una imitación en las comprobaciones realizadas', desc:'Las comprobaciones del nombre del dominio contra nuestra lista de marcas de referencia (bancos, grandes tecnológicas, mensajería, paquetería…) no dieron coincidencias. Esto no confirma la identidad ni descarta una imitación: algunas variaciones, por ejemplo en subdominios, pueden no detectarse.'});
  }

  // 10b. Palabras asociadas a banca (señal de contexto, no de riesgo por sí sola)
  const bankingWords = ['banco','bank','banca','tarjeta','cuenta','prestamo','préstamo','hipoteca','wallet','pago','payment','credito','crédito'];
  const hostAndPath = (hostNoTld + ' ' + u.pathname).toLowerCase();
  const bankingHit = bankingWords.filter(w=>hostAndPath.includes(w));
  if(bankingHit.length){
    findings.push({sev:'low', id:'url.banking_keywords', confidence:0.6, evidence:{matches:bankingHit}, title:'Contiene palabras asociadas a banca', basic:'Incluye palabras relacionadas con banca o pagos en la propia dirección web.', eli5:'Menciona dinero, cuentas o pagos sin ser necesariamente la web de un banco — como un cartel en la calle que dice "oferta bancaria" sin que haya ningún banco real detrás.', desc:`Incluye términos como "${bankingHit.join(', ')}". No es sospechoso por sí solo, pero combinado con otras señales (como imitar una marca, ya contabilizada aparte) es un patrón muy propio del phishing bancario.`});
  }

  // 11. Palabras de urgencia/credenciales combinadas con marca EN EL DOMINIO (no en cualquier sitio)
  // (pathAndQuery / credWords / credHit se calculan al principio de la función desde v196: la mezcla de alfabetos
  // de más arriba los necesita como señal de contexto.)
  // Corrección (documento del experto "Auditoría de correcciones v193", punto 6): antes, el
  // segundo brazo del OR era `BRANDS.some(b=>hostNoTld.includes(b))` — un substring crudo sobre
  // TODO el host, sin ningún límite de palabra ni noción de dominio registrable. Eso volvía a abrir
  // la misma puerta que ya se había cerrado en `url.brand_in_foreign_domain`/`brand_substring_
  // unbounded`: un dominio legítimo sin relación con la marca ("appleseedfarms.com/login/verify")
  // recuperaba severidad 'med' por esta regla independiente, aunque la marca no fuera una
  // coincidencia fuerte. Ahora se reutiliza `isStrongBrandMatch(brandRel)` — la MISMA clasificación
  // de dominio ya calculada más arriba para esta URL — así que solo dispara cuando la marca en el
  // dominio es una coincidencia fuerte de verdad (lookalike, confusable, o literal delimitada),
  // igual criterio que el resto de hallazgos de marca de esta función.
  if(credHit.length && brandRel && isStrongBrandMatch(brandRel)){
    findings.push({sev:'med', id:'url.credential_keywords_with_brand', confidence:0.7, evidence:{matches:credHit}, title:'Ruta con palabras de credenciales junto a nombre de marca', basic:'Combina palabras como "acceso" o "verificar" con el nombre de una marca conocida, típico de una página que imita un formulario de acceso.', eli5:'La dirección combina palabras como "entrar" o "verificar" junto al nombre de una marca conocida — el patrón exacto de una página hecha para que metas tu contraseña pensando que es la de verdad.', desc:`La URL combina términos como "${credHit.join(', ')}" con el nombre de una marca conocida, un patrón muy común en páginas de phishing que imitan formularios de acceso.`});
  }

  // 12. Longitud y parámetros excesivos
  // v231 (B02): si la URL ya se marcó como larga antes de truncarla, el mismo hecho no se cuenta dos veces (evidenceGroup común).
  if(fullUrl.length > 120 && !findings.some(f => f.id === 'url.excessive_length')){
    findings.push({sev:'low', id:'url.excessive_length', confidence:0.6, evidenceGroup:'url.length', evidence:{length:fullUrl.length}, title:'URL inusualmente larga', basic:'Es una dirección inusualmente larga, a veces usada para ocultar la dirección real.', eli5:'Una dirección tan larga es difícil de leer entera, sobre todo en el móvil — y eso es precisamente lo que se busca: que no llegues a ver la parte que delataría el engaño.', desc:'Las URLs muy largas a veces se usan para ocultar el dominio real al principio de una barra de direcciones truncada en móvil.'});
  }
  const paramCount = [...u.searchParams].length;
  if(paramCount >= 7){
    findings.push({sev:'low', id:'url.excessive_params', confidence:0.6, evidence:{paramCount:[...u.searchParams].length}, title:'Gran cantidad de parámetros en la URL', basic:'Tiene muchos parámetros añadidos al final de la dirección.', eli5:'Tiene muchísimos añadidos al final de la dirección — no es peligroso por sí solo, pero a veces se usa para colar información sin que te des cuenta.', desc:'Muchos parámetros de seguimiento no son señal directa de riesgo, pero conviene revisar si alguno contiene datos sensibles expuestos.'});
  }

  // 13. Doble extensión / TLD falso en subdominio
  // v196 (mejora 1): se busca en el host SIN su sufijo público (+ "." como marca del límite), así "co" de example.co.uk
  // ya no cuenta como TLD falso incrustado, pero paypal.com.evil.tk y paypal.com.tk siguen detectándose.
  if(!isIpHost && /\.(com|net|org|es|gov|edu|mx|ar|co)[-.]/.test(hostNoTld + '.') && !host.startsWith('www.')){
    findings.push({sev:'med', id:'url.fake_tld_embedded', confidence:0.7, evidence:{host}, title:'Posible TLD falso incrustado', basic:'La dirección web imita el patrón de una extensión conocida (como ".com") en mitad del nombre.', eli5:'Incluye algo como ".com" en mitad del nombre, no al final — como poner un sello oficial falso en un sitio que no lo es, para que lo veas de reojo y te fíes sin mirar dos veces.', desc:'El dominio contiene una extensión conocida (p. ej. ".com-") en medio del nombre, una técnica para aparentar un dominio legítimo seguido de texto adicional real.'});
  }

  if(findings.length === 0){
    findings.push({sev:'ok', id:'url.no_heuristic_flags', confidence:1, evidence:{host}, title:'Sin patrones heurísticos sospechosos', desc:'No se detectaron señales típicas de phishing o typosquatting en la estructura de esta URL. Esto no confirma que el sitio sea seguro: revisa también el contenido y el certificado.'});
  }

  // 14. Entropía del dominio (detección de dominios generados algorítmicamente, tipo DGA)
  const domainEntropy = shannonEntropy(new TextEncoder().encode(hostFlat));
  if(hostFlat.length >= 8 && domainEntropy >= 3.6){
    findings.push({sev:'med', id:'url.high_entropy_domain', confidence:0.65, evidence:{host:hostFlat, entropy:domainEntropy}, title:`Entropía elevada en el nombre de dominio (${domainEntropy.toFixed(2)} bits/carácter)`, basic:'El nombre de la web parece generado automáticamente, sin relación con una palabra reconocible.', eli5:'El nombre de la web parece un conjunto de letras al azar, sin ninguna palabra real detrás — muy típico de programas que generan direcciones nuevas automáticamente cada pocas horas.', desc:'Un nombre con distribución de caracteres muy uniforme (poco "pronunciable") es típico de dominios generados algorítmicamente (DGA), usados por malware y campañas automatizadas para esquivar listas de bloqueo.'});
  }

  // 15b. URL anidada en parámetros que suelen llevar destinos (open redirect / phishing encapsulado).
  // v196 (mejora 3): esto es ANÁLISIS ESTÁTICO. Vigía ha visto una URL escrita dentro de un parámetro; NO ha
  // hecho ninguna petición ni sabe si el sitio te llevaría allí de verdad. "Redirección seguida/verificada" es
  // otro estado distinto: solo existe si el usuario pulsa el botón de trazado (resolveRedirectChain, servicio
  // externo, permiso explícito) y se recibe una cadena real — ver renderChainHops(). Por eso aquí ningún texto
  // afirma "redirige a", "cadena de redirección" ni "destino final". Profundidad máxima 2: solo la URL
  // exterior (depth===0) busca URLs anidadas; la anidada se analiza completa pero sin volver a buscar dentro.
  // El "mismo dominio" se decide por DOMINIO REGISTRABLE (accounts.example.com → mail.example.com es el mismo
  // dueño), no por igualdad exacta del hostname.
  const nested = [];
  if(depth === 0){
    const nestedHits = findNestedUrlParams(u);
    for(const hit of nestedHits){
      const nestedHost = hit.nestedUrl.hostname.toLowerCase();
      const sameHost = nestedHost === host;
      const sameRegistrable = !sameHost && !isIpHost && getRegistrableDomainParts(nestedHost).registrable === dpHost.registrable;
      const sameOwner = sameHost || sameRegistrable;
      const nestedResult = analyzeSingleUrl(hit.nestedUrl.href, depth+1);
      const nestedBad = !nestedResult.error && nestedResult.findings.some(f=>f.sev==='high');
      const notVerified = 'Vigía no ha hecho ninguna petición: no se ha comprobado si el sitio seguiría de verdad esa URL (redirección no verificada; puedes comprobarlo, con tu permiso, en "Dirección final y saltos").';
      findings.push({
        sev: sameOwner ? 'ok' : (nestedBad ? 'high' : 'med'),
        id: sameHost ? 'url.nested_url_same_host' : (sameRegistrable ? 'url.nested_url_same_registrable' : 'url.nested_url_foreign_host'),
        confidence: 0.95,
        evidence: {param:hit.param, nestedHost, sameHost, sameRegistrable, nestedHasHighFindings:nestedBad, kind:'nested_url', redirectStatus:'not_verified'},
        title: sameHost
          ? `Parámetro "${hit.param}" contiene una URL del mismo dominio`
          : (sameRegistrable ? `Parámetro "${hit.param}" contiene una URL de otro subdominio del mismo dominio (${nestedHost})` : `Parámetro "${hit.param}" contiene una URL a otro dominio (${nestedHost})`),
        basic: sameOwner
          ? 'El enlace lleva escrita dentro otra dirección del propio sitio. Es algo habitual, y no se ha comprobado si el sitio la sigue.'
          : `El enlace lleva escrita dentro otra dirección, de otra web (${nestedHost}). Vigía no ha comprobado si el sitio te enviaría de verdad allí: eso solo se sabe siguiendo el enlace.`,
        eli5: sameOwner
          ? 'Es una dirección de otra parte del mismo sitio anotada dentro del enlace: normalmente no es un problema.'
          : 'Es como un sobre de un remitente conocido con otra dirección anotada dentro: puede que al abrirlo te manden a ese otro sitio, o puede que no — Vigía no lo ha comprobado.',
        desc: sameOwner
          ? `El parámetro "${hit.param}=" contiene una URL de ${sameHost ? 'el mismo host' : `otro subdominio del mismo dominio registrable (${dpHost.registrable})`}: ${nestedHost}. Detección estática. ${notVerified}`
          : `El parámetro "${hit.param}=" contiene una URL a un dominio distinto (${nestedHost}) del que se ve a primera vista (${host}). Es una detección estática de una URL anidada, no una redirección comprobada: ${notVerified} Si el sitio sí la siguiera, sería la base de un "open redirect": una web legítima que deja usar su dominio de confianza como intermediario hacia un destino arbitrario.${nestedBad ? ' El análisis de esa URL anidada, además, ha encontrado señales propias de riesgo (ver más abajo en Técnico).' : ''}`
      });
      if(!nestedResult.error) nested.push({param:hit.param, url:hit.nestedUrl.href, result:nestedResult});
    }
    if(nestedHits.length===0 && u.search.length>1){
      findings.push({sev:'ok', id:'url.no_nested_url', confidence:1, evidence:{}, title:'Sin URLs anidadas en los parámetros', desc:`Ninguno de los parámetros de la dirección (${['url','target','redirect','next','continue','dest','return','link','goto'].join(', ')}) contiene una URL completa a otro dominio.`});
    }
  }

  // 15c. Datos sensibles en query/fragment (v196, mejora 4): detección local y prudente, valores enmascarados.
  const sens = analyzeSensitiveUrlData(u);
  findings.push(...sens.findings);

  // 16. Huella estructural local (no criptográfica) — para detectar patrones repetidos en tu Historial
  const digitRatio = (hostNoTld.match(/\d/g)||[]).length / Math.max(hostNoTld.length,1);
  const fingerprintInput = [tld, subCount, hyphens, Math.round(domainEntropy*10), brandMismatchFound?1:0, Math.round(digitRatio*10), Math.min(host.length,60)].join('|');
  const structuralFingerprint = fnv1aHash(fingerprintInput);
  findings.push({sev:'ok', id:'url.structural_fingerprint', confidence:1, evidence:{fingerprint:structuralFingerprint}, title:`Huella estructural: ${structuralFingerprint} · dato informativo, no acredita seguridad`, desc:'Combina TLD, nº de subdominios, guiones, entropía, coincidencia de marca y longitud en un identificador compacto. No es un hash de seguridad, sino una forma de detectar si el mismo patrón de dominio sospechoso reaparece en distintos análisis de tu Historial, típico de kits de phishing reutilizados en muchos dominios distintos.'});

  // v231 (B01): las palabras bancarias («banca», «cuenta», «tarjeta»…) son vocabulario normal en la web de un banco. En un dominio
  // OFICIAL verificado (lista documentada/curada, sin infraestructura compartida ni punycode) y cuando NO hay ninguna otra señal
  // (ningún otro hallazgo no «ok» ni de limitación) no se penalizan. En dominios ajenos, o si hay cualquier otra señal, se conserva.
  if(brandRel && (brandRel.state === 'OFFICIAL_DOMAIN' || brandRel.state === 'OFFICIAL_SUBDOMAIN') && !hasPunycode){
    const iBk = findings.findIndex(f => f.id === 'url.banking_keywords');
    if(iBk >= 0 && !findings.some((f, i) => i !== iBk && f.sev !== 'ok' && f.role !== 'limitation')) findings.splice(iBk, 1);
  }

  noteCheck(findings, 'url.local', 'motor local de Vigía');
  return { raw, url:u, host, findings, nested, sensitiveCount:sens.items.length, error:false };
}

/* v229 — Comprobación de configuración TLS/cabeceras de un dominio (SSL Labs, Security Headers). Solo modo técnico y solo acceso manual.
   A diferencia de las consultas históricas, ABRIR estos enlaces inicia un escaneo ACTIVO contra el dominio: no se ofrece para IP, acortadores
   ni redes internas, y el diálogo del Centro de privacidad añade el aviso. Reputación ≠ configuración ≠ autenticidad del remitente. */
function vgDomainActiveScanBlock(host, isShortener){
  const h = String(host || '').toLowerCase();
  if(!h || isShortener || /^[\d.]+$/.test(h) || h.includes(':') || !h.includes('.') || privInternalHostReason(h)) return '';
  const links = [
    {dest:'ssllabs', name:'Probar TLS (SSL Labs)', href: d => 'https://www.ssllabs.com/ssltest/analyze.html?d='+encodeURIComponent(d)+'&hideResults=on'},
    {dest:'securityheaders', name:'Probar cabeceras HTTP (Security Headers)', href: d => 'https://securityheaders.com/?q='+encodeURIComponent(d)+'&hide=on&followRedirects=on'},
  ];
  return `<div class="result-block only-avanzado">
      <h3>Configuración del servidor · escaneo activo</h3>
      <p class="hint"><b>Solo para dominios tuyos o autorizados.</b> Al abrirlos, esos servicios se conectan al dominio y lo prueban en ese momento. Comprueban cómo está configurado el sitio (certificados, cifrado, cabeceras), <b>no si el enlace o el remitente son auténticos</b>: un sitio fraudulento puede sacar buena nota. No sustituyen a la reputación ni a Internet.nl. Vigía no usa sus API: requieren registro o clave y no pueden ir en una app sin servidor.</p>
      <div class="manual-links">${privNavLinks(links, h, ' ↗')}</div>
    </div>`;
}

function renderUrlResult(res, opts){
  if(res.invalidAddress && res.inputNumber){
    const uid = 'u'+Math.random().toString(36).slice(2,10);
    const subject = 'Dirección '+res.inputNumber;
    const reason = 'Revisa que el dominio esté completo y sin espacios. Pega una sola dirección por línea.';
    // El texto pegado por error no se registra ni se exporta.
    registerReport(uid,{kind:'url',title:'No se pudo analizar',subject,score:null,findings:[],invalidAddress:true,reason,inputNumber:res.inputNumber});
    return '<div class="card vg-invalid" role="status"><h3>'+subject+' · No se pudo analizar</h3><p>'+reason+'</p><div class="vg-acts only-avanzado">'+exportButtonHtml(uid)+'</div></div>';
  }
  if(res.error){
    return `<div class="card"><div class="hint" style="font-family:var(--mono);margin-bottom:8px;">${escapeHtml(res.raw)}</div>${renderFindings(res.findings, 'url')}</div>`;
  }
  const brand = extractBrandTag(res.findings);
  checkDomainBrandCorrelation(res.host, brand, 'url', res.findings);
  const score = computeHeadlineScore(res.findings, 'url');
  // Desde un QR la lectura ya guarda su propia entrada, con el dominio asociado.
  if(!(opts && (opts.desdeQr === true || opts.desdeDocumento === true))) saveHistory('url', res.host, score, {unresolved: hasUnknownDestination(res.findings), tags: Object.assign({domain: res.host}, brand?{brand}:{}), findings: res.findings});
  const manualLinks = [
    {dest:'urlscan', name:'urlscan.io', href: d => 'https://urlscan.io/search/#'+encodeURIComponent(d)},
    {dest:'scanmalware', name:'ScanMalware', href: d => 'https://scanmalware.com/search?q='+encodeURIComponent(d)},
    {dest:'virustotal', name:'VirusTotal', href: d => 'https://www.virustotal.com/gui/domain/'+encodeURIComponent(d)},
    {dest:'gtransparency', name:'Google Transparency Report', href: d => 'https://transparencyreport.google.com/safe-browsing/search?url='+encodeURIComponent(d)},
    {dest:'urlvoid', name:'URLVoid', href: d => 'https://www.urlvoid.com/scan/'+encodeURIComponent(d)+'/'},
    {dest:'phishtank', name:'PhishTank (pega tú el enlace)', href:'https://phishtank.com/'},
    {dest:'whois', name:'Whois', href: d => 'https://who.is/whois/'+encodeURIComponent(d)},
    {dest:'crtsh', name:'crt.sh (certificados emitidos)', href: d => 'https://crt.sh/?q='+encodeURIComponent(d)},
    {dest:'mxtoolbox', name:'MXToolbox (listas de bloqueo del dominio)', href: d => 'https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3a'+encodeURIComponent(d)+'&run=toolpage'},
    {dest:'viewdns', name:'ViewDNS (historial de IP del dominio)', href: d => 'https://viewdns.info/iphistory/?domain='+encodeURIComponent(d)},
  ];
  const intelUid = 'intel' + Math.random().toString(36).slice(2,10);
  const uid = 'u' + Math.random().toString(36).slice(2,10);
  const isShortener = isKnownShortenerHost(res.host);
  registerReport(uid, {
    kind: 'url',
    title: 'Informe de análisis de URL' + (opts && opts.posicion ? ` (enlace ${opts.posicion} distintos del documento)` : ''),
    inputNumber:res.inputNumber,
    subject: maskSensitiveInUrlString(res.raw), // v196: los exports no guardan secretos completos detectados en la URL
    score,
    findings: res.findings,
    rawUrl: res.url.href, // v204-10: antes se guardaba también en un atributo data-rawurl del DOM (ver el
    // botón "Ver dirección final y saltos" más abajo); ahora SOLO vive aquí, en memoria, nunca serializada
    // en el HTML/atributos de la página — el botón del trazado la recupera por uid, no leyéndola del DOM.
  });
  return `<div class="card">
    ${renderVerdict(score, `Este análisis local revisa el texto del enlace. La consulta del dominio es opcional y requiere tu permiso.`, 'url', res.findings)}
    ${renderAnalyzedSubject('Enlace analizado', maskSensitiveInUrlString(res.raw))}
    ${renderDimensionBars(computeDimensionScores(res.findings, 'url'))}
    <div class="result-block">
      ${renderFindings(res.findings, 'url')}
    </div>
    <div class="row mt" style="justify-content:flex-end;">
      ${exportButtonHtml(uid)}
    </div>
    <div class="result-block only-avanzado">
      <h3>${isShortener ? '⚠ Enlace acortado: dirección final' : 'Dirección final y saltos de redirección'}</h3>
      <p class="hint">Vigía no sigue el enlace por sí sola. Con tu permiso explícito, puede pedirle a un servicio externo (<span class="vg-mono">redirectcheck.org</span>) que trace la cadena de redirecciones y te devuelva la URL final real.${(res.nested||[]).length ? ' <b class="vg-strong">Estado actual: se ha detectado una URL anidada en un parámetro (análisis estático), pero la redirección NO está verificada.</b>' : ''}${res.sensitiveCount ? ' <b class="vg-strong">Aviso:</b> esta URL parece llevar datos sensibles (tokens, sesión, datos personales…); al trazarla se enviaría COMPLETA, con esos datos, al servicio externo.' : ''}</p>
      <div class="row mt">
        <button class="btn ghost resolve-chain-btn" data-uid="${uid}">Ver dirección final y saltos ↴</button>
      </div>
      <div id="chain-${uid}" class="mt"></div>
    </div>
    <div class="result-block only-avanzado">
      <h3>DNS, ASN y WHOIS (RDAP)</h3>
      <p class="hint">Con tu permiso, se consulta el DNS público (Cloudflare) para ver a qué IP resuelve el dominio y su organización (ASN), y el registro RDAP (el sustituto moderno de WHOIS, accesible por HTTPS) para ver cuándo se registró y quién es el registrador. <b class="vg-strong">También es la forma de confirmar si el dominio existe de verdad ahora mismo</b>. El análisis de arriba solo mira el patrón del texto de la URL, no si está activa. Hasta que lo consultes, Vigía no sabe a qué IP resuelve este nombre: que arriba no salga ninguna señal no descarta que apunte a una red interna o a un servicio de nube.</p>
      <div class="row mt"><button class="btn ghost url-intel-btn" data-domain="${encodeURIComponent(res.host)}" data-report-uid="${uid}" data-target="intel-${intelUid}">Consultar DNS, ASN, WHOIS y si existe</button></div>
      <div id="intel-${intelUid}" class="mt"></div>
      <div class="row mt"><button class="btn ghost dns-adv-btn" data-domain="${encodeURIComponent(res.host)}" data-target="dnsadv-${intelUid}">Análisis DNS avanzado (DNSSEC, CNAME, TLS)</button></div>
      <div id="dnsadv-${intelUid}" class="mt"></div>
    </div>
    ${renderComplementaryChecks(res.host, uid)}
    ${brand ? `<div class="result-block only-avanzado">
      <h3>Certificate Transparency · dominios similares (crt.sh)</h3>
      <p class="hint">Como el dominio coincide con la marca "${escapeHtml(brand)}", con tu permiso también puedes buscar otros dominios (no oficiales) que la mencionen en sus certificados — útil para encontrar "dominios hermanos" de una misma campaña de phishing.</p>
      <div class="row mt"><button class="btn ghost ct-siblings-btn" data-brand="${encodeURIComponent(brand)}" data-domain="${encodeURIComponent(res.host)}" data-target="ctsib-${intelUid}">Buscar dominios similares a "${escapeHtml(brand)}" (crt.sh)</button></div>
      <div id="ctsib-${intelUid}" class="mt"></div>
    </div>` : ''}
    <div class="result-block only-avanzado">
      <h3>Verificación manual recomendada</h3>
      <p class="hint">Antes de confiar del todo, contrástalo también en fuentes externas. Son <b>consultas históricas</b>: miran lo que ya se sabe del dominio. Que no haya resultados no significa que sea seguro. Vigía no consulta nada por ti.</p>
      <div class="manual-links">${privNavLinks(manualLinks, res.host, ' ↗')}</div>
      <p class="hint mt">Si el enlace o el texto parece ofuscado (Base64, hexadecimal…), puedes decodificarlo tú en una herramienta que funciona en tu navegador. Vigía la abre vacía: no le pasa nada.</p>
      <div class="manual-links">${privNavLink('cyberchef', 'https://gchq.github.io/CyberChef/', 'CyberChef (sin datos) ↗')}</div>
    </div>
    ${vgDomainActiveScanBlock(res.host, isShortener)}
    <div class="result-block only-sencillo">
      <h3>¿Quieres una segunda opinión?</h3>
      <p class="hint">Estas webs guardan listas de enlaces ya denunciados. Si aparece, es una mala señal; si no aparece, no quiere decir que sea de fiar. Vigía no consulta nada por ti: se abre una página externa solo si tú lo decides.</p>
      <div class="manual-links">${privNavLinks(manualLinks.filter(l => l.dest === 'urlvoid' || l.dest === 'phishtank'), res.host, ' ↗')}</div>
    </div>
    ${(res.nested||[]).map(n => `
    <div class="result-block only-avanzado">
      <h3>Análisis de la URL anidada (parámetro "${escapeHtml(n.param)}")</h3>
      <p class="hint" style="font-family:var(--mono);word-break:break-all;">${escapeHtml(maskSensitiveInUrlString(n.url))}</p>
      ${renderVerdict(computeHeadlineScore(n.result.findings, 'url'), null, 'url', n.result.findings)}
      ${renderFindings(n.result.findings, 'url')}
    </div>`).join('')}
  </div>`;
}

document.getElementById('url-analyze-btn').addEventListener('click', ()=>{
  const rawFull = document.getElementById('url-input').value;
  const raw = rawFull.length > INPUT_LIMITS.urlChars ? rawFull.slice(0, INPUT_LIMITS.urlChars) : rawFull;
  let lines = raw.split('\n').map(l=>l.trim()).filter(Boolean);
  const out = document.getElementById('url-results');
  if(!lines.length){ out.innerHTML = '<p class="hint">Pega al menos una URL o dominio.</p>'; return; }
  const batchNotes = [];
  if(raw.length < rawFull.length) batchNotes.push(`El texto pegado tiene ${rawFull.length} caracteres; solo se han leído los primeros ${INPUT_LIMITS.urlChars}.`);
  if(lines.length > INPUT_LIMITS.urlLines){ batchNotes.push(`Hay ${lines.length} líneas; solo se analizan las primeras ${INPUT_LIMITS.urlLines}. Pega el resto en otra tanda: lo que queda fuera NO se ha examinado.`); lines = lines.slice(0, INPUT_LIMITS.urlLines); }
  const results = lines.map((l,i)=>Object.assign(analyzeSingleUrl(l),{inputNumber:i+1}));
  const errores = results.filter(r=>r.error).length;
  if(batchNotes.length && results.length) results[results.length-1].findings.push({ sev:'low', role:'limitation', dim:'threat', id:'url.batch_truncated', confidence:1, evidence:{ state:'partial' }, title:'Lote recortado: parte del texto pegado no se ha analizado', desc:batchNotes.join(' ') });
  out.innerHTML = (batchNotes.length ? `<p class="hint" role="status">⚠ ${batchNotes.map(escapeHtml).join(' ')}</p>` : '') + results.map(renderUrlResult).join('');
  document.getElementById('url-count-hint').textContent = errores ? 'Analizadas: '+(lines.length-errores)+' de '+lines.length+' · Sin analizar: '+errores : (lines.length===1?'1 dirección analizada':lines.length+' direcciones analizadas');
  const uids = [...new Set([...out.querySelectorAll('.export-pdf-btn[data-uid]')].map(b=>b.dataset.uid))]; // v209: hay dos botones por informe
  if(uids.length > 1){
    out.insertAdjacentHTML('afterbegin', `<div class="row mt" data-entradas="${lines.length}" style="margin-bottom:14px;">
      <button class="btn ghost export-pdf-all-btn" data-kind="url" data-uids="${uids.join(',')}"><svg aria-hidden="true" class="vg-icon"><use href="#icon-download"></use></svg>Exportar las ${uids.length} URLs en un solo PDF</button>
      <button class="btn ghost export-pdf-all-btn" data-anon="1" data-kind="url" data-uids="${uids.join(',')}" title="Oculta correos, teléfonos, IP, rutas y parámetros de direcciones, tarjetas, IBAN, documentos y tokens detectados; no garantiza el anonimato">PDF con datos enmascarados (todas)</button>
      <button class="btn ghost export-json-all-btn" data-anon="1" data-kind="url" data-uids="${uids.join(',')}" title="JSON del lote con dominios y huellas, sin evidencias ni datos personales detectados">JSON con datos enmascarados (todas)</button>
      <button class="btn ghost export-json-all-btn" data-kind="url" data-uids="${uids.join(',')}" title="JSON del lote con hallazgos, evidencias e indicadores observados (IOC)">Exportar JSON (todas)</button>
    </div>`);
  }
  // Se colorea el ECG con la señal más grave del lote, no la última pegada
  const maxScore = Math.max(0, ...results.map(r=>r.error?0:computeHeadlineScore(r.findings, 'url')));
  pulseSignal(maxScore);
});
document.getElementById('url-clear-btn').addEventListener('click', ()=>{
  document.getElementById('url-input').value='';
  document.getElementById('url-results').innerHTML='';
  document.getElementById('url-count-hint').textContent='';
});

/* ---------------------------------------------------------------------
   Resolutor de cadenas de redirección para enlaces acortados.
   Usa la API pública, gratuita y con CORS abierto de redirectcheck.org
   (no requiere clave). Delegado en <body> para funcionar también con
   los enlaces que aparecen dentro de los módulos de correo y SMS.
   --------------------------------------------------------------------- */
async function resolveRedirectChain(url, ctx){   // v234: ctx.run (opcional) ata la petición a la ejecución
  // v209: la dirección sale SIN usuario:contraseña@, SIN fragmento y con los valores sensibles de la query sustituidos.
  const red = privRedactUrl(url);
  let _rh = null; try{ _rh = new URL(red.url).hostname; }catch(_){ _rh = null; }
  const _bad = _rh ? privInternalHostReason(_rh) : 'no es una dirección web válida';
  if(_bad) throw privError('private_target', 'No se envía a redirectcheck.org porque ' + _bad);
  const op = ctx && ctx.run ? ctx.run.privOp('Redirecciones · redirectcheck.org') : undefined;
  const data = await fetchExternalJson('https://www.redirectcheck.org/api/check', {
    op,
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: red.url, followMetaRefresh: true, maxHops: 20 }),
    timeoutMs: 30000, maxBytes: 512 * 1024,
    consent: { preview: red.url, warnings: privRedactionWarnings(red.redactions) }
  });
  const out = sanitizeRedirectCheck(data);
  out.privacyRedactions = red.redactions.map(r => ({ part: r.part, name: r.name }));
  return out;
}
/* v208 — forma esperada de la respuesta de redirectcheck.org. Todo lo que luego se pinta (códigos, tipos, URL) llega ya
   con tipo comprobado: códigos HTTP enteros 100-599 (o null), tipo de salto limitado a [a-z_-], URLs como cadenas
   acotadas, máximo 50 saltos. Hasta v207 status_code y type se interpolaban SIN escapar en renderChainHops(). */
function sanitizeRedirectCheck(d){
  if(!d || typeof d !== 'object' || Array.isArray(d)) throw extError('unexpected_shape', 'respuesta del servicio de redirecciones no válida');
  const str = (v, max) => typeof v === 'string' ? v.slice(0, max || 2048) : null;
  const code = v => (Number.isInteger(v) && v >= 100 && v <= 599) ? v : null;
  const out = { error: !!d.error, error_type: (typeof d.error_type === 'string' && /^[\w .:-]{1,40}$/.test(d.error_type)) ? d.error_type : null, url: str(d.url), redirects: null, final_result: null, loop: null };
  if(Array.isArray(d.redirects)) out.redirects = d.redirects.slice(0, 50).filter(x => x && typeof x === 'object').map(x => ({ from: str(x.from) || '', status_code: code(x.status_code), type: (typeof x.type === 'string' && /^[a-z_-]{1,24}$/i.test(x.type)) ? x.type : 'http' }));
  if(d.final_result && typeof d.final_result === 'object' && !Array.isArray(d.final_result)) out.final_result = { final_url: str(d.final_result.final_url), status_code: code(d.final_result.status_code) };
  if(d.loop && typeof d.loop === 'object') out.loop = { detected: d.loop.detected === true };
  return out;
}

function renderChainHops(data){
  if(data.error){
    return `<p class="hint">No se pudo trazar el enlace (${escapeHtml(data.error_type||'error desconocido')}). Puede tratarse de un dominio caído, protegido, o que bloquea comprobaciones automáticas. Esto no afecta al análisis de patrones de la URL de más arriba, que ya ha terminado.</p>`;
  }
  // v196 (mejora 3): solo se afirma algo sobre redirecciones si el servicio devolvió de verdad una cadena
  // (o un destino final). Una respuesta sin ninguno de los dos NO significa "sin redirecciones".
  const hops = Array.isArray(data.redirects) ? data.redirects : null;
  if(!hops && !data.final_result){
    return `<p class="hint"><b>Redirección NO verificada.</b> El servicio externo respondió, pero sin una cadena de saltos ni un destino final interpretables, así que no se puede afirmar ni que haya redirecciones ni que no las haya. Esto no afecta al análisis de patrones de la URL de más arriba.</p>`;
  }
  const finalUrl = data.final_result ? data.final_result.final_url : data.url;
  let chainHtml = `<p class="hint vg-mb-1-5"><b>Cadena verificada por el servicio externo redirectcheck.org</b> (no por Vigía)${hops ? `: ${escapeHtml(String(hops.length))} salto(s)` : ''}.</p><div style="font-family:var(--mono);font-size:calc(12px * var(--fs-scale));line-height:2;word-break:break-all;">`;
  if(hops && hops.length===0){
    chainHtml += `<span class="hint">Sin redirecciones: el servicio comprobó el enlace y ya apunta directamente a su destino.</span>`;
  } else if(!hops){
    chainHtml += `<span class="hint">El servicio devolvió el destino final, pero no el detalle de los saltos intermedios.</span>`;
  } else {
    hops.forEach((h,i)=>{
      chainHtml += `<div>${i+1}. ${escapeHtml(h.from)} <span style="color:var(--warn);">: ${escapeHtml(String(h.status_code||'?'))} (${escapeHtml(String(h.type||'http'))}) →</span></div>`;
    });
  }
  chainHtml += `<div class="mt" style="color:var(--signal);font-weight:600;">➜ Destino final: ${escapeHtml(finalUrl||'desconocido')} ${data.final_result?`(HTTP ${escapeHtml(String(data.final_result.status_code==null?'?':data.final_result.status_code))})`:''}</div>`;
  chainHtml += '</div>';

  let loopWarning = '';
  if(data.loop && data.loop.detected){
    loopWarning = renderFinding({ dim:'threat',sev:'high', title:'Bucle de redirección detectado', desc:'La cadena vuelve a una URL ya visitada. Esto puede ser un error de configuración o un intento de agotar el tiempo de análisis automático.'});
  }

  // Vuelve a pasar el destino final por el motor heurístico de URLs
  let finalAnalysisHtml = '';
  if(finalUrl && finalUrl !== data.url){
    const finalRes = analyzeSingleUrl(finalUrl);
    if(!finalRes.error){
      const finalScore = computeHeadlineScore(finalRes.findings, 'url');
      const finalIntelUid = 'intel' + Math.random().toString(36).slice(2,10);
      finalAnalysisHtml = `<div class="mt"><h3 style="font-family:var(--sans);font-size:calc(12px * var(--fs-scale));color:var(--text-dim);text-transform:uppercase;letter-spacing:.06em;">Análisis heurístico del destino final</h3>${renderVerdict(finalScore, null, 'url', finalRes.findings)}${renderDimensionBars(computeDimensionScores(finalRes.findings, 'url'))}${renderFindings(finalRes.findings, 'url')}
        <div class="result-block">
          <p class="hint">¿Quieres confirmar también si <span class="vg-mono">${escapeHtml(finalRes.host)}</span> (el dominio real, ya sin el acortador) existe de verdad ahora mismo, y ver su DNS, ASN/proveedor, país y WHOIS?</p>
          <div class="row mt"><button class="btn ghost url-intel-btn" data-domain="${encodeURIComponent(finalRes.host)}" data-target="intel-${finalIntelUid}">Consultar DNS, ASN, WHOIS y si existe (destino final)</button></div>
          <div id="intel-${finalIntelUid}" class="mt"></div>
          <div class="row mt"><button class="btn ghost dns-adv-btn" data-domain="${encodeURIComponent(finalRes.host)}" data-target="dnsadv-${finalIntelUid}">Análisis DNS avanzado (DNSSEC, CNAME, TLS)</button></div>
          <div id="dnsadv-${finalIntelUid}" class="mt"></div>
        </div>
      </div>`;
    }
  }

  return chainHtml + loopWarning + finalAnalysisHtml;
}

document.addEventListener('click', async (e)=>{
  const btn = e.target.closest('.resolve-chain-btn');
  if(!btn) return;
  // v204-10: la URL real ya no se lee de un atributo data-rawurl del DOM (quedaba expuesta sin enmascarar
  // en cualquier inspección de la página); se recupera del registro en memoria por uid, igual que hace
  // exportButtonHtml()/registerReport() para el PDF.
  const storedReport = reportStore[btn.dataset.uid];
  const rawUrl = storedReport && storedReport.rawUrl;
  const box = document.getElementById('chain-' + btn.dataset.uid);
  if(!rawUrl){ box.innerHTML = '<p class="hint">No se encuentra la URL original de este análisis (puede que la página se haya recargado). Vuelve a analizar el enlace.</p>'; return; }
  const run = VigiaRuns.child(btn, { box, busyHtml:'<span class="spinner" aria-hidden="true"></span> trazando…', label:'Trazado de redirecciones' });   // v234
  if(!run) return;
  box.innerHTML = '';
  try{
    const data = await run.guard(resolveRedirectChain(rawUrl, { run }));
    run.check();
    recordExternalCheck(btn.dataset.uid, 'url.redirects', 'completed');
    box.innerHTML = renderChainHops(data) + ((data.privacyRedactions && data.privacyRedactions.length)
      ? `<p class="hint mt">Antes de enviar el enlace se eliminaron ${data.privacyRedactions.length === 1 ? 'un valor sensible' : data.privacyRedactions.length + ' valores sensibles'} (${escapeHtml(data.privacyRedactions.map(r => r.name).join(', '))}); el resultado puede diferir del que verías con el enlace completo.</p>` : '');
  }catch(err){
    if(run.isStale(err)) return;
    if(!isPrivacyBlockError(err)) recordExternalCheck(btn.dataset.uid, 'url.redirects', 'failed', 'No se pudo trazar la cadena de redirecciones');
    box.innerHTML = isPrivacyBlockError(err)
      ? `<p class="hint">${escapeHtml(err.message)}.</p>`
      : `<p class="hint">No se pudo contactar con el servicio de trazado de redirecciones (${escapeHtml(err.message||'error de red')}). Comprueba tu conexión o inténtalo de nuevo en unos segundos — esto no afecta al análisis de patrones de la URL de más arriba, que ya ha terminado.</p>`;
  } finally {
    run.end();
  }
});

/* =========================================================================
   SUB-MÓDULO: IPs públicas
   ========================================================================= */

/* ---- 1. Comprobar mi propia conexión (puente al Servicio AntiBotnet real) ---- */
document.getElementById('myip-detect-btn').addEventListener('click', async ()=>{
  const btn = document.getElementById('myip-detect-btn');
  const out = document.getElementById('myip-result');
  const linkWrap = document.getElementById('myip-incibe-link-wrap');
  const run = VigiaRuns.child(btn, { scope:'myip-result', box: out, busyHtml:'<span class="spinner" aria-hidden="true"></span> detectando…', label:'Detección de tu IP pública' });   // v234
  if(!run) return;
  out.innerHTML = '<span class="spinner" aria-hidden="true"></span> detectando…';
  try{
    const data = sanitizeIpifyResponse(await run.guard(fetchExternalJson('https://api.ipify.org?format=json', { maxBytes: 4096, timeoutMs: 10000, op: run.privOp('Detectar tu IP pública (api.ipify.org)') })));
    run.check();
    out.textContent = 'Tu IP pública actual: ' + data.ip;
    linkWrap.style.display = '';
  }catch(err){
    if(run.isStale(err)) return;
    out.textContent = '';
    linkWrap.style.display = '';
    document.getElementById('url-results').innerHTML = `<p class="hint">No se pudo detectar tu IP automáticamente (${escapeHtml(err.message||'error de red')}). Puedes abrir igualmente el comprobador oficial de INCIBE, que detecta tu IP por sí mismo al visitarlo.</p>`;
  } finally {
    run.end();
  }
});

/* ---- 2. Analizar cualquier IP pública (heurísticas + fuentes externas) ---- */
const PRIVATE_IP_RANGES = [
  { cidr:'10.0.0.0/8', name:'privada (RFC1918)' },
  { cidr:'172.16.0.0/12', name:'privada (RFC1918)' },
  { cidr:'192.168.0.0/16', name:'privada (RFC1918)' },
  { cidr:'127.0.0.0/8', name:'loopback (localhost)' },
  { cidr:'169.254.0.0/16', name:'link-local (autoconfiguración)' },
  { cidr:'100.64.0.0/10', name:'CGNAT (compartida entre abonados de un operador)' },
  { cidr:'192.0.2.0/24', name:'reservada para documentación (TEST-NET-1)' },
  { cidr:'198.51.100.0/24', name:'reservada para documentación (TEST-NET-2)' },
  { cidr:'203.0.113.0/24', name:'reservada para documentación (TEST-NET-3)' },
  { cidr:'224.0.0.0/4', name:'multicast' },
  { cidr:'0.0.0.0/8', name:'no enrutable' },
];
function ipv4ToInt(ip){
  const p = ip.split('.').map(Number);
  return ((p[0]<<24) >>> 0) + (p[1]<<16) + (p[2]<<8) + p[3];
}
function inCidr(ip, cidr){
  const [range, bitsStr] = cidr.split('/');
  const bits = parseInt(bitsStr, 10);
  const mask = bits===0 ? 0 : (~0 << (32-bits)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(range) & mask);
}
function isValidIPv4(ip){
  if(!/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(ip)) return false;
  return ip.split('.').every(o => Number(o) >= 0 && Number(o) <= 255 && String(Number(o)) === o);
}
function isPlausibleIPv6(ip){
  return ip.includes(':') && /^[0-9a-fA-F:.]+$/.test(ip) && ip.split(':').length >= 3;
}

/* Auditoría del experto (punto A): antes Vigía reconocía el FORMATO de una IPv6 pero no aplicaba
   ninguna heurística de rango — el propio código lo admitía explícitamente. Clasificador real de
   rangos especiales IPv6, con expansión completa de la dirección (soporta "::", grupos con ceros
   omitidos, y el sufijo IPv4-embebido tipo "::ffff:192.0.2.1") para poder comparar de forma exacta,
   en vez de heurísticas de texto sobre la forma comprimida (que puede escribirse de muchas maneras
   distintas para la misma dirección). */
function expandIPv6(ip){
  let addr = ip.trim().toLowerCase();
  // Sufijo IPv4-embebido (::ffff:a.b.c.d, ::a.b.c.d...): se convierte a 2 grupos hexadecimales
  // antes de expandir, porque el resto del parseo trabaja solo con grupos hex de 16 bits.
  const ipv4TailMatch = addr.match(/(?:^|:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if(ipv4TailMatch && isValidIPv4(ipv4TailMatch[1])){
    const octets = ipv4TailMatch[1].split('.').map(Number);
    const hex1 = ((octets[0]<<8)|octets[1]).toString(16).padStart(4,'0');
    const hex2 = ((octets[2]<<8)|octets[3]).toString(16).padStart(4,'0');
    addr = addr.slice(0, addr.length - ipv4TailMatch[1].length) + hex1 + ':' + hex2;
  }
  let head, tail;
  if(addr.includes('::')){
    if(addr.indexOf('::') !== addr.lastIndexOf('::')) return null; // "::" no puede aparecer dos veces
    const parts = addr.split('::');
    head = parts[0] ? parts[0].split(':') : [];
    tail = parts[1] ? parts[1].split(':') : [];
  } else {
    head = addr.split(':');
    tail = [];
  }
  const missing = 8 - (head.length + tail.length);
  if(missing < 0) return null; // más de 8 grupos: dirección inválida
  const groups = [...head, ...Array(missing).fill('0'), ...tail];
  if(groups.length !== 8 || groups.some(g => !/^[0-9a-f]{0,4}$/.test(g))) return null;
  return groups.map(g => (g||'0').padStart(4,'0'));
}
function classifyIpv6Address(ip){
  const g = expandIPv6(ip);
  if(!g) return null;
  const first16 = parseInt(g[0],16);
  if(g.every(x=>parseInt(x,16)===0)) return { category:'unspecified', label:'Sin especificar (::)', scope:'special-use' };
  if(g.slice(0,7).every(x=>parseInt(x,16)===0) && parseInt(g[7],16)===1) return { category:'loopback', label:'Loopback (::1)', scope:'special-use' };
  if((first16 & 0xffc0) === 0xfe80) return { category:'link-local', label:'Link-local (fe80::/10)', scope:'link-local' };
  if((first16 & 0xfe00) === 0xfc00) return { category:'ula', label:'Unique Local Address / ULA (fc00::/7)', scope:'ula' };
  if((first16 & 0xff00) === 0xff00) return { category:'multicast', label:'Multicast (ff00::/8)', scope:'special-use' };
  if(g[0]==='2001' && g[1]==='0db8') return { category:'documentation', label:'Reservada para documentación (2001:db8::/32, RFC 3849)', scope:'special-use' };
  if(g.slice(0,5).every(x=>parseInt(x,16)===0) && g[5]==='ffff') return { category:'ipv4-mapped', label:'IPv4-mapped (::ffff:0:0/96)', scope:'special-use', embeddedIPv4: `${parseInt(g[6].slice(0,2),16)}.${parseInt(g[6].slice(2),16)}.${parseInt(g[7].slice(0,2),16)}.${parseInt(g[7].slice(2),16)}` };
  if(g[0]==='2001' && g[1]==='0000') return { category:'teredo', label:'Teredo (2001::/32)', scope:'special-use' };
  if(g[0]==='2002') return { category:'6to4', label:'6to4 (2002::/16)', scope:'special-use' };
  if((first16 & 0xe000) === 0x2000) return { category:'global-unicast', label:'Unicast global', scope:'global-unicast' };
  return { category:'other', label:'Rango no clasificado', scope:'unknown' };
}


/* v196 — mejora 2 (resolución DNS honesta). Clasifica UNA dirección IP (literal o devuelta por una
   consulta DNS real) por ámbito. Reutiliza expandIPv6()/classifyIpv6Address()/inCidr() y no duplica
   PRIVATE_IP_RANGES (que usan otros módulos); añade lo que faltaba para este caso: endpoints de
   metadatos/servicios internos de nube y algunos rangos reservados. Es una función PURA: no consulta
   nada — decidir si la IP vino de un literal en la URL o de un DNS real es cosa de quien la llama. */
const METADATA_ENDPOINTS_V4 = {
  '169.254.169.254': 'metadatos de instancia de nube (AWS, GCP, Azure, OpenStack, DigitalOcean...)',
  '169.254.170.2':   'credenciales de tareas de AWS ECS',
  '100.100.100.200': 'metadatos de Alibaba Cloud',
  '192.0.0.192':     'metadatos de Oracle Cloud (heredado)',
  '168.63.129.16':   'servicio interno de Azure (WireServer)',
};
const METADATA_ENDPOINTS_V6 = { 'fd00:ec2:0:0:0:0:0:254': 'metadatos de AWS por IPv6 (IMDS)' };
const IPV4_SCOPE_RANGES = [
  ['10.0.0.0/8','private'], ['172.16.0.0/12','private'], ['192.168.0.0/16','private'],
  ['127.0.0.0/8','loopback'], ['169.254.0.0/16','link-local'], ['100.64.0.0/10','cgnat'],
  ['0.0.0.0/8','unspecified'], ['192.0.2.0/24','documentation'], ['198.51.100.0/24','documentation'],
  ['203.0.113.0/24','documentation'], ['224.0.0.0/4','multicast'], ['192.0.0.0/24','reserved'],
  ['198.18.0.0/15','reserved'], ['240.0.0.0/4','reserved'],
];
const ADDRESS_SCOPE_LABEL = {
  metadata:'endpoint de metadatos / servicio interno de nube', loopback:'loopback (la propia máquina)',
  private:'red privada', 'link-local':'link-local (red local, autoconfiguración)',
  cgnat:'espacio CGNAT (compartido por un operador)', unspecified:'dirección sin especificar (0.0.0.0 / ::)',
  multicast:'multicast', documentation:'reservada para documentación', reserved:'reservada', public:'pública',
};
function classifyAddressScope(ipRaw, depth){
  const ip = String(ipRaw||'').trim().replace(/^\[|\]$/g,'').toLowerCase();
  if(isValidIPv4(ip)){
    if(METADATA_ENDPOINTS_V4[ip]) return { family:4, scope:'metadata', detail:METADATA_ENDPOINTS_V4[ip], ip };
    if(ip === '255.255.255.255') return { family:4, scope:'reserved', detail:'difusión (broadcast)', ip };
    const hit = IPV4_SCOPE_RANGES.find(r=>inCidr(ip, r[0]));
    return { family:4, scope: hit ? hit[1] : 'public', ip };
  }
  if(!isPlausibleIPv6(ip)) return null;
  const g = expandIPv6(ip);
  if(!g) return null;
  const key = g.map(x=>parseInt(x,16).toString(16)).join(':');
  if(METADATA_ENDPOINTS_V6[key]) return { family:6, scope:'metadata', detail:METADATA_ENDPOINTS_V6[key], ip };
  const cls = classifyIpv6Address(ip);
  if(!cls) return null;
  if(cls.category === 'ipv4-mapped' && cls.embeddedIPv4 && (depth||0) < 1){
    const inner = classifyAddressScope(cls.embeddedIPv4, 1);
    return inner ? Object.assign({}, inner, { family:6, viaMappedIPv6:true, ip }) : null;
  }
  const scope = ({ loopback:'loopback', unspecified:'unspecified', 'link-local':'link-local', ula:'private',
    multicast:'multicast', documentation:'documentation', 'global-unicast':'public' })[cls.category] || 'reserved';
  return { family:6, scope, detail: cls.label, ip };
}

/* Estado de una resolución DNS REAL (respuestas JSON de DNS-over-HTTPS de las consultas A y AAAA, ya
   hechas —con permiso explícito— por el botón "Consultar DNS"). Estados, y qué significa cada uno:
     resolved    : el resolutor devolvió al menos una dirección.
     nxdomain    : el resolutor dijo explícitamente que el nombre no existe.
     no_address  : el nombre existe pero no tiene A ni AAAA.
     unavailable : NO se pudo comprobar (red, CORS, servicio caído, SERVFAIL/REFUSED...). No equivale a
                   "no existe" ni a "es seguro": simplemente no se sabe.
   Con las dos respuestas a null (consulta imposible) el estado es SIEMPRE 'unavailable'. */
function buildDnsResolutionState(aRes, aaaaRes){
  const answered = [aRes, aaaaRes].filter(Boolean);
  if(!answered.length) return { status:'unavailable', reason:'ninguna de las consultas DNS se pudo completar (sin red, bloqueo del navegador/CORS o servicio DNS-sobre-HTTPS no disponible)', addresses:[], partial:false };
  const partial = answered.length < 2;
  if(answered.some(r=>r.Status === 3)) return { status:'nxdomain', reason:null, addresses:[], partial };
  const addresses = [];
  const collect = (res, type, family)=> ((res && res.Answer) || []).forEach(a=>{ if(a && a.type === type && typeof a.data === 'string') addresses.push({ ip:a.data, family }); });
  collect(aRes, 1, 4); collect(aaaaRes, 28, 6);
  if(addresses.length) return { status:'resolved', reason:null, addresses, partial };
  const bad = answered.find(r=>r.Status !== 0 && r.Status !== undefined);
  if(bad) return { status:'unavailable', reason:`el resolutor respondió con el código DNS ${bad.Status}, que no es lo mismo que "el nombre no existe"`, addresses:[], partial };
  if(partial) return { status:'unavailable', reason:'solo se pudo completar una de las dos consultas (A o AAAA) y no devolvió direcciones', addresses:[], partial };
  return { status:'no_address', reason:null, addresses:[], partial:false };
}
const RESOLVED_SCOPE_SEVERITY = { metadata:'high', loopback:'med', private:'med', 'link-local':'med', unspecified:'med', cgnat:'low', documentation:'low', reserved:'low', multicast:'low' };
const RESOLVED_SCOPE_EXPLANATION = {
  metadata:'Ningún nombre público legítimo debería apuntar a un endpoint de metadatos o de servicio interno de una nube: es el patrón de un ataque SSRF o de DNS rebinding.',
  loopback:'Un nombre público que apunta a la propia máquina suele ser un dominio inactivo, redirigido a un "sumidero" por un proveedor de seguridad, o un intento de atacar servicios locales (DNS rebinding).',
  private:'Un nombre público que apunta a una red privada puede ser un servicio interno legítimo, pero también el patrón de DNS rebinding para llegar a dispositivos de tu red local.',
  'link-local':'Direcciones de autoconfiguración de red local: no deberían aparecer como destino de un nombre público.',
  unspecified:'Es habitual en dominios bloqueados o "sumidero" (0.0.0.0), pero no es una dirección real a la que se pueda conectar.',
  cgnat:'Espacio compartido por operadores: no es enrutable en Internet, así que no debería ser el destino real de un sitio público.',
  documentation:'Rango reservado para ejemplos: no es un destino real.',
  reserved:'Rango reservado: no es un destino real de un sitio público.',
  multicast:'Las direcciones multicast no son el destino de un sitio web.',
};
function analyzeResolvedAddresses(host, state){
  const findings = [];
  if(state.status === 'unavailable'){
    findings.push({ sev:'low', dim:'authenticity', id:'dns.resolution_unavailable', confidence:1, evidence:{ host, status:state.status, reason:state.reason }, title:'Resolución DNS no comprobada', basic:'No se ha podido consultar a qué dirección apunta este nombre, así que no se puede decir ni que exista ni que no exista — y tampoco que sea seguro.', eli5:'Es como llamar a un número y que no haya línea: no sabes si la persona existe, solo que no has podido hablar con ella.', desc:`No se pudo completar la resolución DNS de "${host}": ${state.reason}. No es una señal sobre el dominio: significa "no comprobado", y el análisis de patrones de la URL no dice nada sobre a qué dirección resuelve.` });
    return findings;
  }
  if(state.status !== 'resolved') return findings;
  const byScope = new Map();
  state.addresses.forEach(a=>{
    const cls = classifyAddressScope(a.ip);
    if(!cls || cls.scope === 'public') return;
    if(!byScope.has(cls.scope)) byScope.set(cls.scope, []);
    byScope.get(cls.scope).push({ ip:a.ip, family:a.family, detail:cls.detail||null });
  });
  byScope.forEach((list, scope)=>{
    const ips = list.map(x=>x.ip).join(', ');
    const label = ADDRESS_SCOPE_LABEL[scope] || scope;
    findings.push({ sev: RESOLVED_SCOPE_SEVERITY[scope] || 'low', dim:'authenticity', id:'dns.hostname_resolves_to_'+scope.replace(/-/g,'_'), confidence:0.9,
      evidence:{ host, source:'dns_over_https', resolver:'cloudflare-dns.com', viaLiteral:false, scope, addresses:list },
      title:`El nombre "${host}" resuelve por DNS a una dirección de tipo: ${label}`,
      basic:`Este nombre de web no es una IP escrita en el enlace: al consultar el DNS, apunta a una dirección de tipo "${label}" (${ips}).`,
      eli5:'Es como una calle con nombre bonito cuya dirección real resulta ser el interior de una casa privada: no es lo normal para una web pública.',
      desc:`Resultado de una consulta DNS real (con tu permiso, al resolutor público cloudflare-dns.com), NO una IP escrita directamente en la URL: "${host}" → ${ips} (${label}). ${RESOLVED_SCOPE_EXPLANATION[scope]||''} Ten en cuenta que un resolutor público puede responder distinto que el DNS de tu propia red.` });
  });
  return findings;
}

function analyzeIpAddress(raw){
  const ip = raw.trim();
  const findings = [];
  const isV4 = isValidIPv4(ip);
  const isV6 = !isV4 && isPlausibleIPv6(ip);
  if(!isV4 && !isV6){
    return { ip, error:true, findings:[{ dim:'privacy',sev:'med', title:'No es una dirección IP reconocible', desc:'Debe ser una IPv4 (p. ej. 203.0.113.5) o una IPv6 válida.'}] };
  }
  if(isV4){
    const match = PRIVATE_IP_RANGES.find(r => inCidr(ip, r.cidr));
    if(match){
      findings.push({sev:'low', id:'ip.reserved_range', confidence:1, evidence:{ip, range:match.name}, title:`Rango ${match.name}`, desc:`${ip} pertenece a un rango ${match.name}, reservado por los estándares de Internet. No es una IP pública real circulando por Internet. Si esperabas ver aquí una IP pública genuina, revisa de dónde procede el dato.`});
    } else {
      findings.push({sev:'ok', id:'ip.public_valid', confidence:1, evidence:{ip}, title:'Formato de IP pública válido', desc:'No pertenece a ningún rango privado o reservado conocido. Su reputación (si está asociada a botnets, spam, escaneos, etc.) solo puede comprobarse en las fuentes externas de abajo. Vigía no tiene una base de datos propia de IPs maliciosas.'});
    }
  } else {
    const cls = classifyIpv6Address(ip);
    if(!cls){
      findings.push({sev:'low', id:'ip.ipv6_unparseable', confidence:0.6, evidence:{ip}, title:'Formato IPv6 reconocido, pero no se pudo expandir del todo', desc:'Parece una IPv6 pero no ha sido posible normalizarla por completo (comprobar "::" duplicado o más de 8 grupos). Se puede intentar igualmente en las fuentes externas de abajo.'});
    } else if(cls.scope==='global-unicast'){
      findings.push({sev:'ok', id:'ip.ipv6_global_unicast', confidence:1, evidence:{ip, category:cls.category, scope:cls.scope}, title:'Unicast global (IPv6 pública)', desc:'No pertenece a ningún rango especial reservado; es una dirección potencialmente enrutable en Internet. Su reputación (si está asociada a botnets, spam, escaneos, etc.) solo puede comprobarse en las fuentes externas de abajo — Vigía no tiene una base de datos propia de IPs maliciosas.'});
    } else {
      const scopeLabel = {'link-local':'link-local (solo válida en la red local, nunca enrutable a Internet)', 'ula':'ULA / Unique Local Address (uso privado, como el equivalente IPv6 de las RFC1918)', 'special-use':'de uso especial (reservada por los estándares de Internet, no una IP pública real)', 'unknown':'sin clasificar'}[cls.scope] || cls.scope;
      findings.push({sev:'low', id:'ip.ipv6_reserved_range', confidence:1, evidence:{ip, category:cls.category, scope:cls.scope, embeddedIPv4:cls.embeddedIPv4||null}, title:`Rango ${cls.label}`, desc:`${ip} pertenece a un rango ${scopeLabel}.${cls.embeddedIPv4?` Dirección IPv4 embebida: ${cls.embeddedIPv4}.`:''} Si esperabas ver aquí una IP pública genuina circulando por Internet, revisa de dónde procede el dato.`});
    }
  }
  return { ip, isV4, isV6, error:false, findings };
}

/* v208: ipify debe devolver {ip} con una IPv4/IPv6 sintácticamente válida; cualquier otra cosa se rechaza. */
function sanitizeIpifyResponse(d){
  const ip = d && typeof d.ip === 'string' ? d.ip.trim() : '';
  if(!(isValidIPv4(ip) || (ip.length <= 45 && isPlausibleIPv6(ip)))) throw extError('unexpected_shape', 'respuesta de ipify no válida');
  return { ip };
}
async function lookupIpGeoInfo(ip, op){
  // v208: solo se conservan los campos escalares (cadenas acotadas a 200, números, booleanos); ningún objeto anidado.
  const data = pickScalars(await fetchExternalJson(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, { op, maxBytes: 64 * 1024 }), 200);
  if(data.error) throw new Error(typeof data.reason === 'string' && data.reason ? data.reason : 'la IP no admite geolocalización');
  return data;
}

/* Auditoría del experto (IP/dominios, punto B): "ASN como evidencia principal", no un simple dato
   de acompañamiento. Clasificación heurística del TIPO de red a partir del ASN/organización — una
   IP de Cloudflare/Amazon/Microsoft/una CDN grande no significa lo mismo que una IP de un VPS
   pequeño y desconocido, aunque ambas sean técnicamente "una IP pública válida". Listas curadas de
   los proveedores más grandes/citados (no exhaustivas: existen miles de proveedores de hosting/VPN
   en el mundo) — por eso el resultado siempre se presenta como clasificación heurística sobre
   infraestructura conocida, nunca como una prueba de "esto ES una VPN" o "esto ES residencial".
   Coincidencia por número de ASN cuando se conoce con precisión (más fiable); por palabra clave en
   el nombre de la organización para categorías amplias (móvil/residencial/VPN) donde enumerar cada
   ASN posible no es viable. */
const CDN_ASN_MAP = { '13335':'Cloudflare', '54113':'Fastly', '20940':'Akamai', '16625':'Akamai', '12222':'Akamai', '22822':'Limelight/Edgio', '15133':'Edgecast (Verizon Media/Edgio)' };
const CLOUD_HOSTING_ASN_MAP = { '16509':'Amazon AWS', '14618':'Amazon AWS', '8987':'Amazon AWS', '15169':'Google', '396982':'Google Cloud', '8075':'Microsoft Azure', '8068':'Microsoft', '14061':'DigitalOcean', '63949':'Linode (Akamai)', '36236':'Linode (Akamai)', '16276':'OVH', '24940':'Hetzner', '20473':'Vultr (Choopa)', '31898':'Oracle Cloud', '45102':'Alibaba Cloud', '37963':'Alibaba Cloud' };
const VPN_PROXY_ORG_KEYWORDS = ['nordvpn','expressvpn','protonvpn','mullvad','private internet access','surfshark','ipvanish','cyberghost','windscribe','datacamp limited','m247','tefincom'];
const MOBILE_CARRIER_ORG_KEYWORDS = ['mobile','wireless','cellular','movil','célular','celular',' 4g',' 5g','lte'];
const RESIDENTIAL_ISP_ORG_KEYWORDS = ['telecom','telefonica','telefónica','cable','broadband','fibra','fiber','comcast','charter','spectrum','deutsche telekom','orange sa','vodafone','bt group','virgin media','telstra','telus','rogers','bell canada','ono','jazztel','movistar'];
function classifyNetworkType(asn, org){
  const asnNum = (asn||'').toString().replace(/^AS/i,'').trim();
  const orgLower = (org||'').toLowerCase();
  if(CDN_ASN_MAP[asnNum]) return { type:'cdn', label:'CDN', provider:CDN_ASN_MAP[asnNum] };
  if(CLOUD_HOSTING_ASN_MAP[asnNum]) return { type:'cloud', label:'Nube / hosting en la nube', provider:CLOUD_HOSTING_ASN_MAP[asnNum] };
  if(VPN_PROXY_ORG_KEYWORDS.some(k=>orgLower.includes(k))) return { type:'vpn', label:'VPN / proxy conocido', provider:org||null };
  if(MOBILE_CARRIER_ORG_KEYWORDS.some(k=>orgLower.includes(k))) return { type:'mobile', label:'Red móvil', provider:org||null };
  if(RESIDENTIAL_ISP_ORG_KEYWORDS.some(k=>orgLower.includes(k))) return { type:'residential', label:'ISP residencial/fijo', provider:org||null };
  if(/hosting|datacenter|data center|dedicated server|colo(cation)?|vps/i.test(orgLower)) return { type:'hosting', label:'Hosting / centro de datos genérico', provider:org||null };
  return { type:'unknown', label:'Sin clasificar', provider:org||null };
}
// Frase corta para insertar junto a un ASN/org ya mostrado, sin duplicar la lógica de clasificación
// en cada uno de los sitios que ya muestran resultados de lookupIpGeoInfo().
function networkTypeSuffix(asn, org){
  const cls = classifyNetworkType(asn, org);
  if(cls.type==='unknown') return '';
  return ` · tipo de red: ${cls.label}${cls.provider && cls.provider.toLowerCase()!==(org||'').toLowerCase() ? ` (${cls.provider})` : ''}`;
}

function renderIpResult(res){
  if(res.error){
    return `<div class="card"><div class="hint" style="font-family:var(--mono);margin-bottom:8px;">${escapeHtml(res.ip)}</div>${renderFindings(res.findings, 'ip')}</div>`;
  }
  const score = computeHeadlineScore(res.findings, 'ip');
  saveHistory('url', res.ip, score, {findings: res.findings, module: 'ip'});
  const uid = 'ip' + Math.random().toString(36).slice(2,10);
  registerReport(uid, {
    kind:'ip', title:'Informe de análisis de IP pública', subject: res.ip, score, findings: res.findings,
    disclaimer:'Análisis heurístico de formato y rango. Vigía no mantiene una base de datos propia de IPs maliciosas; la reputación real debe verificarse en las fuentes externas enlazadas.'
  });
  const manualLinks = [
    {dest:'abuseipdb', name:'AbuseIPDB', href: d => 'https://www.abuseipdb.com/check/'+encodeURIComponent(d)},
    {dest:'virustotal', name:'VirusTotal', href: d => 'https://www.virustotal.com/gui/ip-address/'+encodeURIComponent(d)},
    {dest:'shodan', name:'Shodan', href: d => 'https://www.shodan.io/host/'+encodeURIComponent(d)},
    {dest:'ipinfo', name:'IPinfo', href: d => 'https://ipinfo.io/'+encodeURIComponent(d)},
    {dest:'greynoise', name:'GreyNoise Visualizer', href: d => 'https://viz.greynoise.io/ip/'+encodeURIComponent(d)},
    {dest:'ripestat', name:'RIPEstat', href: d => 'https://stat.ripe.net/app/launchpad/'+encodeURIComponent(d)},
    {dest:'threatfox', name:'ThreatFox', href: d => 'https://threatfox.abuse.ch/browse.php?search=ioc%3A'+encodeURIComponent(d)},
    {dest:'mxtoolbox', name:'MXToolbox (listas de bloqueo de la IP)', href: d => 'https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3a'+encodeURIComponent(d)+'&run=toolpage'},
    {dest:'viewdns', name:'ViewDNS (otros sitios en esta IP)', href: d => 'https://viewdns.info/reverseip/?host='+encodeURIComponent(d)+'&t=1'},
  ];
  const geoUid = uid + 'g';
  return `<div class="card">
    <div class="row vg-row-end">${exportButtonHtml(uid)}</div>
    ${renderVerdict(score, null, 'ip', res.findings)}
    ${renderAnalyzedSubject('IP analizada', res.ip)}
    ${renderDimensionBars(computeDimensionScores(res.findings, 'ip'))}
    <div class="result-block">${renderFindings(res.findings, 'ip')}</div>
    ${res.isV4 ? `<div class="result-block only-avanzado">
      <h3>Geolocalización, organización y contacto de abuso (opcional)</h3>
      <p class="hint">Con tu permiso, se consulta un servicio externo (ipapi.co) para ver el país, ciudad aproximada y el proveedor/organización asociados a esta IP.</p>
      <div class="row mt"><button class="btn ghost ip-geo-btn" data-uid="${geoUid}" data-ip="${encodeURIComponent(res.ip)}">Consultar geolocalización / organización</button></div>
      <div id="geo-${geoUid}" class="mt"></div>
      <p class="hint mt">Un paso natural más allá del ASN: el registro RDAP del bloque (vía rdap.org, que redirige automáticamente al registro regional correcto — ARIN/RIPE/APNIC/LACNIC/AFRINIC) incluye el contacto de abuso oficial y quién tiene el bloque registrado.</p>
      <div class="row mt"><button class="btn ghost ip-rdap-btn" data-uid="${geoUid}" data-ip="${encodeURIComponent(res.ip)}">Consultar abuse contact / registrante (RDAP)</button></div>
      <div id="iprdap-${geoUid}" class="mt"></div>
    </div>` : ''}
    ${renderNetworkChecks(res.ip, uid)}
    <div class="result-block only-avanzado">
      <h3>Verificación de reputación en fuentes externas</h3>
      <p class="hint">Vigía no mantiene una base de datos propia de IPs maliciosas. Contrasta esta IP en bases de reputación reales:</p>
      <div class="manual-links">${privNavLinks(manualLinks, res.ip, ' ↗')}</div>
    </div>
  </div>`;
}

document.addEventListener('click', async (e)=>{
  const btn = e.target.closest('.ip-geo-btn');
  if(!btn) return;
  const ip = decodeURIComponent(btn.dataset.ip);
  const box = document.getElementById('geo-' + btn.dataset.uid);
  { const _pv = privInternalHostReason(ip); if(_pv){ if(box) box.innerHTML = privPrivateTargetHtml(_pv); return; } }
  const run = VigiaRuns.child(btn, { box, busyHtml:'<span class="spinner" aria-hidden="true"></span> consultando…', label:'Geolocalización de IP' });   // v234
  if(!run) return;
  const _op = run.privOp('Geolocalización de IP · ' + ip);
  try{
    const geo = await run.guard(lookupIpGeoInfo(ip, _op));
    run.check();
    const parts = [geo.city, geo.region, geo.country_name].filter(Boolean).join(', ');
    const netType = classifyNetworkType(geo.asn, geo.org);
    const netTypeLine = netType.type==='unknown' ? '' : `<p class="hint vg-mt-1-5"><b class="vg-strong">Tipo de red: ${escapeHtml(netType.label)}</b>${netType.provider && netType.provider.toLowerCase()!==(geo.org||'').toLowerCase() ? ` (${escapeHtml(netType.provider)})` : ''} — clasificación heurística a partir del ASN/organización conocidos, no un dato oficial de ipapi.co. Una IP de un proveedor de nube/CDN grande no tiene el mismo significado por defecto que una de un VPS pequeño y desconocido: es habitual que ambas cosas alojen servicios totalmente legítimos, pero conviene interpretarlo junto con el resto de señales, no de forma aislada.</p>`;
    box.innerHTML = renderFinding({dim:'privacy', sev:'ok', title: parts || 'Datos de geolocalización obtenidos', desc:`Organización/ISP: ${geo.org || 'desconocida'}. ${geo.asn ? 'ASN: '+geo.asn+'. ' : ''}Esta información describe quién opera la IP, no si está comprometida. Sigue siendo necesario comprobar su reputación en las fuentes externas.`}) + netTypeLine;
  }catch(err){
    if(run.isStale(err)) return;
    if(isPrivacyBlockError(err)) box.innerHTML = '<p class="hint">' + escapeHtml(err.message) + '.</p>'; else box.innerHTML = `<p class="hint">No se pudo obtener geolocalización (${escapeHtml(err.message||'error de red')}). El servicio externo puede estar limitando peticiones o no reconocer esta IP.</p>`;
  } finally {
    run.end();
  }
});

document.addEventListener('click', async (e)=>{
  const btn = e.target.closest('.ip-rdap-btn');
  if(!btn) return;
  const ip = decodeURIComponent(btn.dataset.ip);
  const box = document.getElementById('iprdap-' + btn.dataset.uid);
  const originalText = btn.textContent;
  { const _pv = privInternalHostReason(ip); if(_pv){ if(box) box.innerHTML = privPrivateTargetHtml(_pv); return; } }
  const run = VigiaRuns.child(btn, { box, busyHtml:'<span class="spinner" aria-hidden="true"></span> consultando RDAP…', label:'RDAP de IP' });   // v234
  if(!run) return;
  const _op = run.privOp('RDAP de IP · ' + ip);
  try{
    const data = await run.guard(lookupIpRdap(ip, _op));
    run.check();
    const info = parseIpRdapResponse(data);
    box.innerHTML = renderFindings(analyzeIpRdapInfo(info), 'url');
  }catch(err){
    if(run.isStale(err)) return;
    box.innerHTML = `<p class="hint">No se pudo obtener el registro RDAP (${escapeHtml(err.message||'error de red')}). Algunos bloques de IP muy antiguos o ciertos registros regionales pueden no exponer esta información vía RDAP.</p>`;
  } finally {
    run.end();
  }
});

document.getElementById('ip-analyze-btn').addEventListener('click', ()=>{
  const rawFull = document.getElementById('ip-input').value;
  const raw = rawFull.length > INPUT_LIMITS.ipChars ? rawFull.slice(0, INPUT_LIMITS.ipChars) : rawFull;
  let lines = raw.split('\n').map(l=>l.trim()).filter(Boolean);
  const out = document.getElementById('url-results');
  if(!lines.length){ out.innerHTML = '<p class="hint">Escribe al menos una dirección IP.</p>'; return; }
  const ipNotes = [];
  if(raw.length < rawFull.length) ipNotes.push(`El texto pegado tiene ${rawFull.length} caracteres; solo se han leído los primeros ${INPUT_LIMITS.ipChars}.`);
  if(lines.length > INPUT_LIMITS.ipLines){ ipNotes.push(`Hay ${lines.length} líneas; solo se analizan las primeras ${INPUT_LIMITS.ipLines}. Lo que queda fuera NO se ha examinado.`); lines = lines.slice(0, INPUT_LIMITS.ipLines); }
  const results = lines.map(l=>analyzeIpAddress(l.slice(0, 200)));
  out.innerHTML = (ipNotes.length ? `<p class="hint" role="status">⚠ ${ipNotes.map(escapeHtml).join(' ')}</p>` : '') + results.map(renderIpResult).join('');
  // Se colorea el ECG con la señal más grave del lote, no la última pegada
  const maxScore = Math.max(0, ...results.map(r=>r.error?0:computeHeadlineScore(r.findings, 'ip')));
  pulseSignal(maxScore);
});
document.getElementById('ip-clear-btn').addEventListener('click', ()=>{
  document.getElementById('ip-input').value='';
  document.getElementById('url-results').innerHTML='';
});

/* ---- 3. Fugas de IP y DNS: comprobación real de WebRTC (cliente) + enlaces a test DNS completo (externo) ---- */
function extractWebrtcRaw(candidateLine){
  const m = candidateLine.match(/candidate:\S+ \d+ (?:udp|tcp) \d+ (\S+) \d+ typ (\w+)/i);
  return m ? { raw: m[1], type: m[2] } : null;
}
async function gatherWebrtcCandidates(timeoutMs){
  // v209: el servidor STUN de Google recibe una solicitud con tu IP: pasa por el Centro de privacidad (o lanza extCode)
  await requestExternalConsent('webrtc_stun', { preview: 'Solicitud STUN (UDP 19302) a stun.l.google.com' });
  return _gatherWebrtcCandidatesRaw(timeoutMs);
}
function _gatherWebrtcCandidatesRaw(timeoutMs){
  return new Promise((resolve)=>{
    const RTCPC = window.RTCPeerConnection || window.webkitRTCPeerConnection || window.mozRTCPeerConnection;
    if(!RTCPC){ resolve({ supported:false, candidates:[] }); return; }
    let pc;
    try{ pc = new RTCPC({ iceServers:[{ urls:'stun:stun.l.google.com:19302' }] }); }
    catch(e){ resolve({ supported:false, candidates:[] }); return; }
    const found = [];
    const seen = new Set();
    let done = false;
    function finish(){
      if(done) return;
      done = true;
      try{ pc.close(); }catch(e){}
      resolve({ supported:true, candidates: found });
    }
    pc.onicecandidate = (e)=>{
      if(!e.candidate){ finish(); return; }
      const parsed = extractWebrtcRaw(e.candidate.candidate);
      if(parsed){
        const key = parsed.raw+'|'+parsed.type;
        if(!seen.has(key)){ seen.add(key); found.push(parsed); }
      }
    };
    pc.createDataChannel('vigia-leaktest');
    pc.createOffer().then(offer=>pc.setLocalDescription(offer)).catch(()=>finish());
    setTimeout(finish, timeoutMs||4000);
  });
}
function classifyWebrtcAddress(raw){
  if(raw.endsWith('.local')) return { kind:'mdns' };
  if(isValidIPv4(raw)){
    const priv = PRIVATE_IP_RANGES.find(r=>inCidr(raw, r.cidr));
    return priv ? { kind:'private', label: priv.name } : { kind:'public' };
  }
  if(isPlausibleIPv6(raw)){
    const l = raw.toLowerCase();
    const priv6 = l==='::1' || l.startsWith('fe80') || l.startsWith('fc') || l.startsWith('fd');
    return priv6 ? { kind:'private', label:'IPv6 link-local/ULA' } : { kind:'public' };
  }
  return { kind:'unknown' };
}

document.getElementById('webrtc-leak-btn').addEventListener('click', async ()=>{
  const btn = document.getElementById('webrtc-leak-btn');
  const box = document.getElementById('webrtc-leak-result');
  const run = VigiaRuns.child(btn, { scope:'webrtc-leak-result', box, busyHtml:'<span class="spinner" aria-hidden="true"></span> comprobando…', label:'Comprobación de fugas de IP' });   // v234
  if(!run) return;
  box.innerHTML = '<p class="hint"><span class="spinner" aria-hidden="true"></span> recogiendo candidatos ICE y comprobando tu IP pública (unos segundos)…</p>';
  const _op = run.privOp('Fugas de IP (WebRTC y api.ipify.org)');
  try{
    // v209: un único diálogo para los dos servicios que usa esta comprobación (STUN + ipify)
    await requestExternalConsent(['webrtc_stun', 'ipify'], { op: _op, preview: 'Solicitud STUN a stun.l.google.com y petición a api.ipify.org (sin datos tuyos, salvo tu IP)' });
    const [webrtc, httpIpRes] = await Promise.all([
      gatherWebrtcCandidates(4000),
      fetchExternalJson('https://api.ipify.org?format=json', { op: _op, maxBytes: 4096, timeoutMs: 10000 }).then(sanitizeIpifyResponse).catch(()=>null)
    ]);
    run.check();   // v234: si se canceló o se salió del módulo durante la espera, no se registra ni se pinta nada
    const httpIp = httpIpRes ? httpIpRes.ip : null;
    const findings = [];

    if(!webrtc.supported){
      findings.push({sev:'ok', id:'webrtc.unavailable', confidence:1, evidence:{}, title:'WebRTC no disponible en este navegador', basic:'Tu navegador no usa esta tecnología, así que no hay nada que revisar por esta vía.', desc:'Sin WebRTC no existe este vector de fuga concreto. No hay nada que comprobar por esta vía.'});
    } else {
      const classified = webrtc.candidates.map(c=>({...c, ...classifyWebrtcAddress(c.raw)}));
      const publicIps = [...new Set(classified.filter(c=>c.kind==='public').map(c=>c.raw))];
      const privateIps = [...new Set(classified.filter(c=>c.kind==='private').map(c=>c.raw))];
      const mdnsCount = classified.filter(c=>c.kind==='mdns').length;

      if(classified.length===0){
        findings.push({sev:'ok', id:'webrtc.no_ice_candidates', confidence:1, evidence:{}, title:'No se recogió ningún candidato ICE', basic:'No se ha detectado ninguna dirección por esta vía. Es una señal positiva, no un fallo de la comprobación.', desc:'Puede deberse a que una extensión o ajuste del navegador ya bloquea la recogida de candidatos WebRTC. Es una señal positiva, no un fallo del test.'});
      }
      if(publicIps.length){
        const httpMismatch = httpIp && !publicIps.includes(httpIp);
        findings.push({
          sev: httpMismatch ? 'high' : 'ok',
          id: httpMismatch ? 'webrtc.public_ip_mismatch' : 'webrtc.public_ip_matches_http',
          confidence: 1,
          evidence: {publicIps, httpIp: httpIp||null, httpMismatch},
          title: httpMismatch ? 'WebRTC expone una IP pública distinta a tu IP HTTP habitual' : 'IP pública vista por WebRTC coincide con tu IP HTTP',
          basic: httpMismatch ? 'Tu videollamada revela una IP distinta a la que se ve normalmente. Si usas VPN, es una fuga: parte de tu conexión está saliendo fuera del túnel protegido.' : 'La IP que revela tu videollamada coincide con la que se ve normalmente. No hay indicios de fuga por esta vía.',
          desc: `WebRTC revela: ${publicIps.join(', ')}.${httpIp ? ` Tu IP pública por HTTP es: ${httpIp}.` : ''}${httpMismatch ? ' Esto es típico de una fuga: si usas VPN, significa que el tráfico UDP de WebRTC está saliendo fuera del túnel y muestra tu IP real (o la de otro proveedor) aunque tu tráfico web normal parezca protegido.' : ' No hay indicios de fuga por esta vía: ambas coinciden.'}`
        });
      } else if(httpIp) {
        findings.push({sev:'ok', id:'webrtc.no_public_ip_leak', confidence:1, evidence:{httpIp:httpIp||null}, title:'WebRTC no expone ninguna IP pública propia', basic:'Tu videollamada no revela ninguna IP pública propia. No hay indicios de fuga por esta vía.', desc:`Tu IP pública por HTTP es: ${httpIp}. WebRTC solo mostró información local o ninguna. No hay indicios de fuga de IP pública por esta vía.`});
      }
      if(privateIps.length){
        findings.push({sev:'low', id:'webrtc.local_ip_exposed', confidence:1, evidence:{ips:privateIps}, title:`WebRTC expone ${privateIps.length} IP(s) local(es) sin ofuscar`, basic:`Tu videollamada revela ${privateIps.length} dirección(es) de tu red local sin ocultar. Alguien en tu misma red podría usarlo para saber más de tu conexión.`, desc:`${privateIps.join(', ')}. Revela tu topología de red local (útil para un atacante en la misma red o para huella digital). Los navegadores modernos suelen ofuscar esto con nombres mDNS aleatorios. Si ves aquí una IP real, prueba a actualizar el navegador o revisar su configuración de privacidad de WebRTC.`});
      } else if(mdnsCount>0){
        findings.push({sev:'ok', id:'webrtc.mdns_protected', confidence:1, evidence:{}, title:'IPs locales protegidas por mDNS', basic:'Tu navegador oculta las direcciones de tu red local en vez de exponerlas directamente. Comportamiento recomendado.', desc:'Tu navegador oculta las direcciones locales tras identificadores aleatorios en vez de exponerlas directamente, comportamiento moderno y recomendado.'});
      }
    }

    const score = computeHeadlineScore(findings, 'webrtc');
    saveHistory('url', 'Test de fuga WebRTC', score, {findings, module: 'webrtc'});
    const uid = 'wrtc' + Math.random().toString(36).slice(2,10);
    registerReport(uid, {
      kind:'dns-leak', title:'Informe de comprobación de fugas de IP (WebRTC)', subject: httpIp || 'IP pública desconocida', score, findings,
      disclaimer:'Comprobación real de fugas de IP vía WebRTC, ejecutada enteramente en tu navegador. No sustituye a un test de fugas DNS completo (que requiere un servidor especializado como dnsleaktest.com). Úsalos como complementarios.'
    });
    box.innerHTML = `<div class="card">
      <div class="row vg-row-end">${exportButtonHtml(uid)}</div>
      ${renderVerdict(score, null, 'webrtc', findings)}
      ${renderDimensionBars(computeDimensionScores(findings, 'ip'))}
      <div class="result-block">${renderFindings(findings, 'webrtc')}</div>
      <p class="disclaimer"><b>Alcance:</b> comprueba si tu videollamada revela tu IP real en este navegador <span class="only-avanzado">(vía WebRTC)</span> y la compara con tu IP pública vista por HTTP. No mide qué servidores DNS usa tu sistema. Para eso, usa la herramienta especializada de arriba.</p>
    </div>`;
    pulseSignal(score);
  }catch(err){
    if(run.isStale(err)) return;
    box.innerHTML = isPrivacyBlockError(err)
      ? `<p class="hint">${escapeHtml(err.message)}.</p>`
      : `<p class="hint">No se pudo completar la comprobación (${escapeHtml(err.message||'error desconocido')}).</p>`;
  } finally {
    run.end();
  }
});
