(self.__vigiaParts = self.__vigiaParts || []).push('analyzers/app@v234');
/* =========================================================================
   MÓDULO 3 — Análisis de apps móviles (complemento a MTD)
   ========================================================================= */

document.querySelectorAll('#panel-apps .tabbtn-inline button').forEach(btn=>{
  btn.addEventListener('click', ()=>{
    document.querySelectorAll('#panel-apps .tabbtn-inline button').forEach(b=>b.classList.remove('active'));
    btn.classList.add('active');
    setAriaTab(btn);
    const mode = btn.dataset.mode;
    document.getElementById('apps-manual-block').style.display = mode==='manual' ? '' : 'none';
    document.getElementById('apps-file-block').style.display = mode==='file' ? '' : 'none';
    document.getElementById('apps-store-block').style.display = mode==='store' ? '' : 'none';
    document.getElementById('apps-netlog-block').style.display = mode==='netlog' ? '' : 'none';
  });
});

document.querySelectorAll('input[name="store-platform"]').forEach(radio=>{
  radio.addEventListener('change', ()=>{
    document.querySelectorAll('input[name="store-platform"]').forEach(r=>r.closest('.chip').classList.toggle('active', r.checked));
  });
});

document.querySelectorAll('#perm-chips .chip').forEach(chip=>{
  chip.addEventListener('click', ()=> setTimeout(()=>chip.classList.toggle('active', chip.querySelector('input').checked), 0));
});

// Permisos que resultan poco coherentes con ciertas categorías declaradas
const CATEGORY_LOW_NEED = {
  linterna: ['Cámara','Contactos','SMS','Registro de llamadas','Accesibilidad','Administrador de dispositivo','Notificaciones'],
  fotografia: ['SMS','Registro de llamadas','Administrador de dispositivo','Accesibilidad'],
  juego: ['SMS','Registro de llamadas','Administrador de dispositivo','Contactos'],
  utilidad: ['Administrador de dispositivo'],
  productividad: ['Administrador de dispositivo'],
  salud: ['SMS','Registro de llamadas'],
};
const HIGH_RISK_PERMS = ['Accesibilidad','Administrador de dispositivo','Superposición de pantalla','Instalar apps desconocidas'];

/* ---------------- "Qué haría Vigía": recomendación accionable por permiso, no solo el nombre ---------------- */
const HIGH_RISK_PERM_ADVICE = {
  'Accesibilidad': 'Revísalo en Ajustes → Accesibilidad: permite leer la pantalla y simular toques; es el permiso más abusado por troyanos bancarios.',
  'Administrador de dispositivo': 'Revísalo en Ajustes → Seguridad → Apps de administración de dispositivo: permite bloquear o borrar el dispositivo en remoto.',
  'Superposición de pantalla': 'Revócalo en Ajustes → Apps → Mostrar sobre otras apps: se usa para superponer pantallas falsas de phishing sobre apps legítimas.',
  'Instalar apps desconocidas': 'Revócalo salvo que sea una tienda de confianza: permite instalar más apps sin pasar por Google Play.',
};
const PERMISSION_ADVICE = {
  // Android (nombre tras quitar el prefijo "android.permission.")
  CAMERA: 'Ajustes → Apps → (la app) → Permisos → Cámara: deniégalo o concédelo solo mientras la usas.',
  RECORD_AUDIO: 'Ajustes → Apps → (la app) → Permisos → Micrófono: revócalo salvo que necesites llamadas o notas de voz.',
  ACCESS_FINE_LOCATION: 'Cambia a "Solo mientras se usa la app": evita conceder ubicación "todo el tiempo" salvo apps de navegación.',
  ACCESS_BACKGROUND_LOCATION: 'Es el nivel más invasivo de ubicación: en Ajustes → Apps → Permisos → Ubicación, baja a "Solo mientras se usa la app".',
  READ_CONTACTS: 'Deniégalo salvo que la app lo necesite para su función principal (p. ej. mensajería).',
  WRITE_CONTACTS: 'Deniégalo salvo que necesites que la app modifique tu agenda.',
  SMS: 'Muy pocas apps legítimas necesitan leer tus SMS: revócalo salvo que sea tu app de mensajería o de doble factor.',
  READ_CALL_LOG: 'Revócalo salvo que sea una app de gestión de llamadas de confianza.',
  BIND_ACCESSIBILITY_SERVICE: 'Ajustes → Accesibilidad: permite leer la pantalla y simular toques; el más abusado por troyanos bancarios.',
  BIND_DEVICE_ADMIN: 'Ajustes → Seguridad → Apps de administración de dispositivo: permite bloquear o borrar el dispositivo en remoto.',
  SYSTEM_ALERT_WINDOW: 'Ajustes → Apps → Mostrar sobre otras apps: se usa para superponer pantallas falsas de phishing.',
  REQUEST_INSTALL_PACKAGES: 'Revócalo salvo que sea una tienda de confianza: permite instalar más apps sin pasar por Google Play.',
  MANAGE_EXTERNAL_STORAGE: 'Ajustes → Apps → Permisos → Archivos y contenido multimedia: da acceso a todos tus archivos, no solo a los suyos.',
  // iOS
  Camera: 'Ajustes → (la app) → Cámara → desactívalo salvo que lo uses activamente.',
  Microphone: 'Ajustes → (la app) → Micrófono → desactívalo salvo que necesites llamadas o notas de voz.',
  LocationAlways: 'Ajustes → Privacidad y seguridad → Localización → cambia a "Preguntar la próxima vez" o "Al usar la app": evita "Siempre".',
  LocationWhenInUse: 'Concédelo solo cuando lo necesites, no des por hecho que debe quedar activo de forma permanente.',
  Contacts: 'Ajustes → (la app) → Contactos → desactívalo salvo que lo necesite para su función principal.',
  PhotoLibrary: 'Ajustes → (la app) → Fotos → elige "Fotos seleccionadas" en vez de dar acceso a toda la galería.',
  FaceID: 'Si la app no es de pago o banca, revisa por qué necesita Face ID.',
  Motion: 'Ajustes → (la app) → Movimiento y forma física: pocas apps fuera de fitness lo necesitan realmente.',
  Bluetooth: 'Revísalo si la app no usa dispositivos externos (auriculares, wearables...).',
  HealthShare: 'Ajustes → Salud → Acceso de apps y dispositivos: revisa qué datos de salud comparte exactamente.',
  HealthUpdate: 'Ajustes → Salud → Acceso de apps y dispositivos: revisa qué puede escribir esta app en tus datos de salud.',
  CallKit: 'Revísalo si la app no es de llamadas o videollamadas.',
};
function adviceBlock(perms, map){
  const lines = [...new Set(perms.map(p=>map[p]).filter(Boolean))].slice(0,4);
  return lines.length ? `\n\n🔧 Qué haría Vigía:\n${lines.map(l=>'• '+l).join('\n')}` : '';
}

function analyzeAppManual({name, id, publisher, category, source, perms}){
  const findings = [];

  if(!id || !/^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/.test(id)){
    findings.push({ dim:'threat',sev:'low', title:'Identificador de paquete con formato inusual', basic:'El identificador interno de la app tiene un formato poco habitual para una app legítima.', eli5:'Es como un número de matrícula con un formato raro que no sigue el patrón normal — no significa que el coche esté robado, pero llama la atención y merece un segundo vistazo.', desc:'Los ID de paquete legítimos suelen seguir el formato "com.empresa.app". Un formato irregular no es concluyente, pero conviene confirmarlo en la ficha oficial de la tienda.'});
  }

  const sourceRisk = {
    'store-oficial': null,
    'mdm': null,
    'store-terceros': { dim:'threat',sev:'med', title:'Instalada desde una tienda de terceros', basic:'Se instaló desde una tienda de apps alternativa, no desde Google Play ni la App Store.', eli5:'Es como comprar en un mercadillo en vez de en la tienda oficial de la marca: puede que todo esté bien, pero nadie revisa lo que se vende ahí con el mismo cuidado.', desc:'Las tiendas alternativas no siempre aplican los mismos controles de revisión que Google Play o App Store. Verifica la reputación de la tienda.'},
    'apk-lateral': { dim:'threat',sev:'high', title:'Instalación lateral (sideload) de APK', basic:'La app se instaló manualmente desde un archivo, saltándose por completo las revisiones de una tienda oficial.', eli5:'Es como dejar entrar a alguien por la ventana de atrás en vez de por la puerta principal con vigilante: nadie ha comprobado antes quién es.', desc:'Cargar un APK fuera de una tienda oficial evita las revisiones automáticas de Play Protect. Es la vía de entrada más común para malware móvil.'},
    'enlace-directo': { dim:'threat',sev:'high', title:'Instalada desde un enlace directo (SMS/correo)', basic:'La app se instaló siguiendo un enlace recibido por SMS o correo, no desde una tienda oficial.', eli5:'Es como aceptar un paquete que te trae un desconocido a la puerta porque un mensaje te dijo que lo esperaras, en vez de ir tú mismo a recogerlo a la tienda de confianza.', desc:'Los enlaces de instalación directa recibidos por SMS o correo son una técnica frecuente de smishing dirigida a instalar apps maliciosas o de espionaje.'},
  };
  if(sourceRisk[source]) findings.push(sourceRisk[source]);

  if(!publisher || publisher.trim().length < 2){
    findings.push({sev:'low', dim:'authenticity', title:'Editor/desarrollador no especificado', basic:'No se indica quién es el editor o desarrollador real de la app.', eli5:'Es como un producto sin ninguna marca ni fabricante en la etiqueta — no significa que esté mal hecho, pero no hay a quién preguntar si algo falla.', desc:'Comprueba en la ficha de la tienda quién publica realmente la app y si tiene otras aplicaciones con buena reputación.'});
  } else {
    findings.push(...checkNameImpersonation(publisher, 'El editor/desarrollador declarado'));
    findings.push(...checkBrandDeveloperMismatch(`${name} ${id}`, publisher));
  }

  const highRiskGranted = perms.filter(p=>HIGH_RISK_PERMS.includes(p));
  if(highRiskGranted.length){
    findings.push({sev:'high', dim:'privacy', title:'Permisos de muy alto impacto solicitados', basic:'Pide permisos muy delicados, como leer lo que aparece en tu pantalla o simular toques por ti.', eli5:'Es como darle a alguien un mando a distancia de tu propio cuerpo: podría mover tus manos por ti sin que te des cuenta, incluso para tocar botones de tu banco.', desc:`Solicita: ${highRiskGranted.join(', ')}. Estos permisos permiten leer pantalla, simular toques o instalar software adicional. Son los más abusados por troyanos bancarios y spyware.${adviceBlock(highRiskGranted, HIGH_RISK_PERM_ADVICE)}`});
  }

  const lowNeed = CATEGORY_LOW_NEED[category] || [];
  const mismatched = perms.filter(p=>lowNeed.includes(p));
  if(mismatched.length){
    findings.push({sev:'med', dim:'privacy', title:'Permisos incoherentes con la categoría declarada', basic:'Pide acceso a cosas que no encajan con lo que la app dice hacer.', eli5:'Es como una app de linterna que te pide acceso a tus contactos y tus mensajes — para encender una luz no hace falta nada de eso, así que llama la atención que lo pida.', desc:`Para una app de tipo "${category}" resulta llamativo que pida: ${mismatched.join(', ')}. Pedir más acceso del que su función necesita es un patrón de riesgo, aunque no siempre indica malicia.`});
  }

  if(perms.includes('SMS') && perms.includes('Contactos') && category!=='social'){
    findings.push({sev:'high', dim:'threat', title:'Combinación SMS + Contactos fuera de una app de mensajería', basic:'Pide acceso a tus SMS y a tus contactos a la vez, sin ser una app de mensajería.', eli5:'Es la combinación exacta que necesitaría alguien que quisiera enviar mensajes en tu nombre a toda tu agenda sin que te enteres — por eso las apps que no son de mensajería casi nunca deberían pedir ambas cosas juntas.', desc:'Esta combinación es habitual en malware que se propaga enviando SMS a la agenda de contactos de la víctima.'});
  }

  if(name){
    const mention = classifyBrandMention(name);
    if(mention && (source==='apk-lateral' || source==='enlace-directo' || source==='store-terceros')){
      findings.push({sev:'high', dim:'threat', id:'apk.brand_mention_unofficial_channel', confidence:CORRELATION_CONFIDENCE.BRAND_IMPERSONATION_LOW, indicatorType:'brand_mention', indicatorValue:mention.brand, context:'app_name', evidence:{name, brand:mention.brand, source}, title:'Nombre de marca conocida fuera de canal oficial', basic:'Usa el nombre de una marca conocida, pero no viene de una tienda oficial.', eli5:'Es como comprar unas zapatillas "de marca" a un vendedor ambulante en vez de en la tienda oficial: el nombre puede ser el mismo, pero nadie garantiza que lo de dentro también lo sea.', desc:'El nombre de la app hace referencia a una marca reconocida pero no se instaló desde una tienda oficial. Es un patrón habitual de apps falsas que suplantan bancos o servicios populares.'});
    }
  }

  if(findings.length===0){
    findings.push({ dim:'threat',sev:'ok', title:'Sin señales heurísticas relevantes', desc:'Con los datos proporcionados no se detectan patrones de riesgo evidentes. Esto no equivale a un análisis de código ni a un veredicto de tu MTD.'});
  }
  return findings;
}

document.getElementById('app-analyze-btn').addEventListener('click', ()=>{
  const name = document.getElementById('app-name').value.trim();
  const id = document.getElementById('app-id').value.trim();
  const publisher = document.getElementById('app-publisher').value.trim();
  const category = document.getElementById('app-category').value;
  const source = document.getElementById('app-source').value;
  const perms = [...document.querySelectorAll('#perm-chips input:checked')].map(i=>i.value);

  const out = document.getElementById('apps-results');
  if(!name && !id){ out.innerHTML = '<p class="hint">Indica al menos el nombre o el identificador de paquete.</p>'; return; }
  const findings = analyzeAppManual({name,id,publisher,category,source,perms});
  const brand = extractBrandTag(findings);
  checkDomainBrandCorrelation(null, brand, 'app', findings);
  const score = computeHeadlineScore(findings, 'apps');
  const editorTags = extractEditorTag(findings, publisher);
  saveHistory('app', name || id, score, {tags: Object.assign({}, brand?{brand}:{}, editorTags), findings});
  const uid = 'a' + Math.random().toString(36).slice(2,10);
  registerReport(uid, {
    kind: 'app', title: 'Informe de análisis de app móvil (formulario manual)',
    subject: name || id, score, findings,
    disclaimer: 'Análisis heurístico de contexto declarado, complemento a tu solución MTD/EMM. No reemplaza el análisis estático/dinámico real del binario.'
  });
  out.innerHTML = `<div class="card">
    <div class="row" style="justify-content:flex-end;margin-bottom:4px;">${exportButtonHtml(uid)}</div>
    ${renderVerdict(score, null, 'apps', findings)}
    ${renderAnalyzedSubject('App analizada', name || id)}
    ${renderDimensionBars(computeDimensionScores(findings, 'app'))}
    <div class="result-block">${renderFindings(findings, 'apps')}</div>
    <p class="disclaimer"><b>Recuerda:</b> este es un análisis heurístico de contexto declarado, pensado como <b>complemento</b> a tu solución MTD/EMM. No reemplaza el análisis estático/dinámico real del binario ni la telemetría de dispositivo.</p>
  </div>`;
  pulseSignal(score);
});
document.getElementById('app-clear-btn').addEventListener('click', ()=>{
  ['app-name','app-id','app-publisher'].forEach(id=>document.getElementById(id).value='');
  document.getElementById('app-category').value='';
  document.getElementById('app-source').value='store-oficial';
  document.querySelectorAll('#perm-chips input').forEach(i=>{ i.checked=false; i.closest('.chip').classList.remove('active'); });
  document.getElementById('apps-results').innerHTML='';
});

/* ---- Extracción heurística desde archivo .apk / .ipa (requiere JSZip) ---- */
let jsZipLoaded = false;
async function ensureJSZip(){
  if(jsZipLoaded || window.JSZip) { jsZipLoaded = true; return; }
  await vigiaEnsureVendor('jszip'); // v213: copia local (vendor/) primero; el CDN solo como respaldo y con consentimiento (v209)
  jsZipLoaded = true;
}

/* ===== AXML (Android Binary XML) — parser estructural real =====
   Sustituye la extracción por cadenas anterior (extractStrings sobre el
   manifiesto) por un parser real del formato binario de Android:
   string pool + árbol de elementos con atributos tipados. Auditado por
   el experto (punto A): antes solo se buscaban patrones de texto sueltos,
   sin poder saber qué atributo pertenecía a qué componente.
   Documentado en androidxref.com/ResourceTypes.h; no requiere resources.arsc
   (los nombres de atributo están como cadenas literales en el string pool,
   igual que emite aapt2, así que no hace falta resolver el resource map). */
(function(){
'use strict';

const AXML_TYPE_INT_BOOLEAN = 0x12, AXML_TYPE_STRING = 0x03, AXML_TYPE_INT_DEC = 0x10, AXML_TYPE_INT_HEX = 0x11, AXML_TYPE_REFERENCE = 0x01;

function axmlReadUtf8LenField(bytes, pos){
  const b = bytes[pos];
  if(b & 0x80) return { len: ((b & 0x7F) << 8) | bytes[pos+1], size: 2 };
  return { len: b, size: 1 };
}
function axmlReadUtf8StringAt(bytes, pos){
  const charLen = axmlReadUtf8LenField(bytes, pos); pos += charLen.size;
  const byteLen = axmlReadUtf8LenField(bytes, pos); pos += byteLen.size;
  const strBytes = bytes.subarray(pos, pos + byteLen.len);
  return new TextDecoder('utf-8', {fatal:false}).decode(strBytes);
}
function axmlReadUtf16StringAt(view, pos){
  let len = view.getUint16(pos, true), size = 2;
  if(len & 0x8000){ const low = view.getUint16(pos+2, true); len = ((len & 0x7FFF) << 16) | low; size = 4; }
  pos += size;
  let out = '';
  for(let i=0;i<len;i++) out += String.fromCharCode(view.getUint16(pos + i*2, true));
  return out;
}
function axmlReadStringPoolChunk(view, bytes, chunkStart){
  const headerSize = view.getUint16(chunkStart+2, true);
  const stringCount = view.getUint32(chunkStart+8, true);
  const flags = view.getUint32(chunkStart+16, true);
  const stringsStart = view.getUint32(chunkStart+20, true);
  const isUtf8 = !!(flags & 0x100);
  const offsetsBase = chunkStart + headerSize;
  const strings = new Array(stringCount);
  for(let i=0;i<stringCount;i++){
    const strOffset = view.getUint32(offsetsBase + i*4, true);
    const dataStart = chunkStart + stringsStart + strOffset;
    try{ strings[i] = isUtf8 ? axmlReadUtf8StringAt(bytes, dataStart) : axmlReadUtf16StringAt(view, dataStart); }
    catch(e){ strings[i] = ''; }
  }
  return strings;
}

function axmlTokenize(buffer){
  const bytes = new Uint8Array(buffer);
  const view = new DataView(buffer);
  if(bytes.length < 8) throw new Error('Buffer demasiado pequeño para ser AXML');
  if(view.getUint16(0, true) !== 0x0003) throw new Error('Cabecera inicial no es RES_XML_TYPE: no parece un AndroidManifest.xml binario válido');
  const totalSize = view.getUint32(4, true);
  const limit = Math.min(totalSize || bytes.length, bytes.length);
  let stringPool = [];
  const events = [];
  let pos = 8, guard = 0;
  while(pos + 8 <= limit && guard < 200000){
    guard++;
    const chunkType = view.getUint16(pos, true);
    const headerSize = view.getUint16(pos+2, true);
    const chunkSize = view.getUint32(pos+4, true);
    if(headerSize < 8 || chunkSize < headerSize || pos + chunkSize > bytes.length || chunkSize <= 0){
      throw new Error(`Chunk AXML corrupto o truncado en offset ${pos} (type=0x${chunkType.toString(16)})`);
    }
    if(chunkType === 0x0001){
      stringPool = axmlReadStringPoolChunk(view, bytes, pos);
    } else if(chunkType === 0x0102){ // START_ELEMENT
      const nameIdx = view.getInt32(pos+20, true);
      const attrStart = view.getUint16(pos+24, true);
      const attrSize = view.getUint16(pos+26, true);
      const attrCount = view.getUint16(pos+28, true);
      const attrs = [];
      let ap = pos + 16 + attrStart;
      for(let i=0;i<attrCount;i++){
        if(ap + 20 > bytes.length) break;
        attrs.push({ nameIdx: view.getInt32(ap+4, true), rawValueIdx: view.getInt32(ap+8, true), dataType: bytes[ap+15], data: view.getUint32(ap+16, true) });
        ap += attrSize;
      }
      events.push({type:'start', nameIdx, attrs});
    } else if(chunkType === 0x0103){ // END_ELEMENT
      events.push({type:'end', nameIdx: view.getInt32(pos+20, true)});
    } else if(chunkType === 0x0104){ // CDATA (texto entre etiquetas, p.ej. <domain>ejemplo.com</domain>)
      events.push({type:'cdata', dataIdx: view.getInt32(pos+16, true)});
    }
    pos += chunkSize;
  }
  return { stringPool, events };
}
function axmlStr(pool, idx){ return (idx >= 0 && idx < pool.length) ? pool[idx] : null; }
function axmlResolveAttrValue(attr, pool){
  if(attr.rawValueIdx >= 0) return axmlStr(pool, attr.rawValueIdx);
  switch(attr.dataType){
    case AXML_TYPE_STRING: return axmlStr(pool, attr.data);
    case AXML_TYPE_INT_BOOLEAN: return attr.data !== 0;
    case AXML_TYPE_INT_DEC: case AXML_TYPE_INT_HEX: return attr.data;
    case AXML_TYPE_REFERENCE: return `@0x${attr.data.toString(16)}`;
    default: return attr.data;
  }
}
function axmlBuildTree(stringPool, events){
  const root = { tag:'#root', attrs:{}, children:[], parent:null };
  let cur = root;
  for(const ev of events){
    if(ev.type === 'start'){
      const tag = axmlStr(stringPool, ev.nameIdx) || '?';
      const node = { tag, attrs:{}, children:[], parent:cur };
      for(const a of ev.attrs){
        const name = axmlStr(stringPool, a.nameIdx);
        if(name){
          node.attrs[name] = axmlResolveAttrValue(a, stringPool);
          if(a.rawValueIdx < 0 && a.dataType === AXML_TYPE_REFERENCE){
            node.refs = node.refs || {};
            node.refs[name] = a.data; // resource id numérico crudo, para poder resolverlo luego vía resources.arsc
          }
        }
      }
      cur.children.push(node);
      cur = node;
    } else if(ev.type === 'end'){ if(cur.parent) cur = cur.parent; }
    else if(ev.type === 'cdata'){
      const txt = axmlStr(stringPool, ev.dataIdx) || '';
      cur.text = (cur.text || '') + txt;
    }
  }
  return root;
}
/* buffer: ArrayBuffer del AndroidManifest.xml (binario) -> {stringPool, tree} */
function parseAxml(buffer){
  const { stringPool, events } = axmlTokenize(buffer);
  return { stringPool, tree: axmlBuildTree(stringPool, events) };
}
function axmlGetAttr(node, name){ return node && node.attrs ? node.attrs[name] : undefined; }
function axmlChildren(node, tag){ return node ? node.children.filter(c=>c.tag===tag) : []; }
function axmlText(node){ return (node && node.text) || ''; }

/* ===== resources.arsc — parser mínimo, SOLO para resolver un resource id numérico
   (p. ej. el que trae android:networkSecurityConfig="@xml/...") a la ruta del archivo
   compilado dentro del APK (típicamente "res/xml/algo.xml"). No interpreta drawables,
   estilos, plurals, ni configuraciones por densidad/idioma: eso queda fuera de alcance,
   solo hace falta resolver UNA referencia de tipo string a ruta de archivo. ===== */
function axmlParseResourcesArsc(buffer){
  const bytes = new Uint8Array(buffer);
  const view = new DataView(buffer);
  if(bytes.length < 12) throw new Error('Buffer demasiado pequeño para ser resources.arsc');
  if(view.getUint16(0, true) !== 0x0002) throw new Error('Cabecera inicial no es RES_TABLE_TYPE (0x0002): no parece un resources.arsc válido');
  const totalSize = view.getUint32(4, true);
  const limit = Math.min(totalSize || bytes.length, bytes.length);
  let globalStrings = [];
  const packages = [];
  let pos = 12, guard = 0; // headerSize del chunk raíz = 12 (type+headerSize+size+packageCount)
  while(pos + 8 <= limit && guard < 100000){
    guard++;
    const chunkType = view.getUint16(pos, true);
    const headerSize = view.getUint16(pos+2, true);
    const chunkSize = view.getUint32(pos+4, true);
    if(headerSize < 8 || chunkSize < headerSize || pos + chunkSize > bytes.length || chunkSize <= 0){
      throw new Error(`Chunk de resources.arsc corrupto o truncado en offset ${pos} (type=0x${chunkType.toString(16)})`);
    }
    if(chunkType === 0x0001 && !globalStrings.length){
      globalStrings = axmlReadStringPoolChunk(view, bytes, pos);
    } else if(chunkType === 0x0200){ // RES_TABLE_PACKAGE_TYPE
      packages.push({ id: view.getUint32(pos+8, true) & 0xFF, start: pos, end: pos + chunkSize, headerSize });
    }
    pos += chunkSize;
  }
  return { globalStrings, packages, bytes, view };
}
/* resId: entero de 32 bits con forma 0xPPTTEEEE (paquete, tipo, entrada). Devuelve el
   string resuelto (p. ej. "res/xml/network_security_config.xml") o null si no se pudo
   resolver (paquete no encontrado, tipo distinto de string, entrada compleja/estilo, etc.). */
function axmlResolveResourceId(resTable, resId){
  if(typeof resId !== 'number' || resId < 0) return null;
  const pkgId = (resId >>> 24) & 0xFF;
  const typeId = (resId >>> 16) & 0xFF;
  const entryId = resId & 0xFFFF;
  const pkg = resTable.packages.find(p => p.id === pkgId);
  if(!pkg) return null;
  const { view, bytes, globalStrings } = resTable;
  let p = pkg.start + pkg.headerSize;
  let guard = 0;
  while(p + 8 <= pkg.end && guard < 100000){
    guard++;
    const ct = view.getUint16(p, true);
    const hs = view.getUint16(p+2, true);
    const cs = view.getUint32(p+4, true);
    if(hs < 8 || cs < hs || p + cs > pkg.end || cs <= 0) break; // corrupción local: se abandona la resolución en vez de reventar
    if(ct === 0x0201){ // RES_TABLE_TYPE_TYPE
      const tId = bytes[p+8];
      if(tId === typeId){
        const flags = bytes[p+9];
        const entryCount = view.getUint32(p+12, true);
        const entriesStart = view.getUint32(p+16, true);
        const sparse = !!(flags & 0x01);
        const offsetsArrayStart = p + hs;
        const entriesDataStart = p + entriesStart;
        let entryAbs = null;
        if(sparse){
          for(let i=0;i<entryCount;i++){
            const base = offsetsArrayStart + i*4;
            if(base+4 > bytes.length) break;
            const idx = view.getUint16(base, true);
            const off4 = view.getUint16(base+2, true);
            if(idx === entryId){ entryAbs = entriesDataStart + off4*4; break; }
          }
        } else {
          if(entryId < entryCount){
            const base = offsetsArrayStart + entryId*4;
            if(base+4 <= bytes.length){
              const off = view.getUint32(base, true);
              if(off !== 0xFFFFFFFF) entryAbs = entriesDataStart + off;
            }
          }
        }
        if(entryAbs !== null && entryAbs + 8 <= bytes.length){
          const entrySize = view.getUint16(entryAbs, true);
          const entryFlags = view.getUint16(entryAbs+2, true);
          const isComplex = !!(entryFlags & 0x0001);
          if(!isComplex){
            const valueOffset = entryAbs + entrySize;
            if(valueOffset + 8 <= bytes.length){
              const dataType = bytes[valueOffset+3];
              const data = view.getUint32(valueOffset+4, true);
              if(dataType === AXML_TYPE_STRING) return axmlStr(globalStrings, data);
            }
          }
          return null; // entrada compleja (map/estilo) — no es una ruta de archivo, fuera de alcance
        }
      }
    }
    p += cs;
  }
  return null;
}

/* ===== network_security_config.xml — mismo formato AXML que el manifiesto, así que se
   reutiliza parseAxml(). Extrae cleartext por defecto/por dominio, trust-anchors (system/
   user/certificado propio) y debug-overrides: auditoría del experto, punto D. ===== */
function axmlExtractTrustAnchors(trustAnchorsEl){
  if(!trustAnchorsEl) return null;
  return axmlChildren(trustAnchorsEl, 'certificates').map(c => ({
    src: axmlGetAttr(c, 'src') || null, // 'system' | 'user' | '@raw/algo' | 'https://...' (raro)
    overridePins: axmlGetAttr(c, 'overridePins') === true,
  }));
}
function extractNetworkSecurityConfig(tree){
  const root = axmlChildren(tree, 'network-security-config')[0];
  if(!root) throw new Error('No se encontró el elemento raíz <network-security-config>');
  const baseConfigEl = axmlChildren(root, 'base-config')[0];
  const baseConfig = baseConfigEl ? {
    cleartextTrafficPermitted: axmlGetAttr(baseConfigEl, 'cleartextTrafficPermitted'), // true/false/undefined(default real: true si targetSdk<28, false si >=28)
    trustAnchors: axmlExtractTrustAnchors(axmlChildren(baseConfigEl, 'trust-anchors')[0]),
  } : null;
  const domainConfigs = axmlChildren(root, 'domain-config').map(dc => ({
    cleartextTrafficPermitted: axmlGetAttr(dc, 'cleartextTrafficPermitted'),
    domains: axmlChildren(dc, 'domain').map(d => ({ name: axmlText(d).trim(), includeSubdomains: axmlGetAttr(d,'includeSubdomains') === true })),
    trustAnchors: axmlExtractTrustAnchors(axmlChildren(dc, 'trust-anchors')[0]),
    hasPinSet: axmlChildren(dc, 'pin-set').length > 0,
  }));
  const debugOverridesEl = axmlChildren(root, 'debug-overrides')[0];
  const debugOverrides = debugOverridesEl ? {
    trustAnchors: axmlExtractTrustAnchors(axmlChildren(debugOverridesEl, 'trust-anchors')[0]),
  } : null;
  return { baseConfig, domainConfigs, debugOverrides };
}
function axmlHasUserCa(trustAnchors){ return !!(trustAnchors && trustAnchors.some(t => t.src === 'user')); }
function buildNetworkSecurityConfigFindings(nsc){
  const findings = [];
  if(nsc.baseConfig){
    if(nsc.baseConfig.cleartextTrafficPermitted === true){
      findings.push({sev:'med', dim:'threat', id:'manifest.nsc_base_cleartext_permitted', confidence:0.8,
        title:'Network Security Config: cleartext HTTP permitido por defecto para toda la app',
        basic:'La configuración de red personalizada de la app permite explícitamente tráfico sin cifrar (HTTP) por defecto, salvo que una web concreta lo restrinja aparte.',
        eli5:'Es como una empresa que, por norma general, permite mandar la correspondencia sin sobre — algunos departamentos concretos pueden exigir sobre cerrado, pero la política de base es la postal abierta.',
        desc:'android:cleartextTrafficPermitted="true" en <base-config>. Se aplica a cualquier dominio no cubierto por un <domain-config> más específico.'});
    }
    if(axmlHasUserCa(nsc.baseConfig.trustAnchors)){
      findings.push({sev:'high', dim:'threat', id:'manifest.nsc_base_user_ca', confidence:0.85,
        title:'Network Security Config: confía en certificados instalados por el usuario (src="user"), por defecto',
        basic:'Por defecto, Android moderno solo confía en las autoridades de certificación del sistema. Esta app amplía esa confianza a certificados que cualquiera pueda instalar manualmente en el dispositivo.',
        eli5:'Es como aceptar como válido cualquier sello que el propio usuario decida fabricarse y pegar en un documento, en vez de exigir solo los sellos oficiales — si alguien logra que instales su "sello" (certificado), esta app se lo creerá.',
        desc:'<base-config><trust-anchors><certificates src="user"/> aplicado por defecto a TODA la app (no solo depuración). Es la condición técnica que hace posible un ataque de intermediario (MITM) con un proxy interceptor tipo Burp/mitmproxy si el atacante logra que la víctima instale su certificado — algo que malware/estafas de "instala este perfil de seguridad" buscan activamente.'});
    }
  }
  for(const dc of nsc.domainConfigs){
    const domainList = dc.domains.map(d=>d.name).filter(Boolean).join(', ') || '(dominio no legible)';
    if(dc.cleartextTrafficPermitted === true){
      findings.push({sev:'med', dim:'threat', id:'manifest.nsc_domain_cleartext_permitted', confidence:0.75,
        evidence:{domains:dc.domains.map(d=>d.name)},
        title:`Network Security Config: cleartext HTTP permitido para ${domainList}`,
        basic:`Esta app permite explícitamente tráfico sin cifrar hacia "${domainList}".`,
        eli5:'Es como autorizar, solo para una dirección concreta, que el cartero entregue la correspondencia sin sobre — el resto del correo puede ir bien cerrado, pero ese destino en concreto no.',
        desc:`<domain-config cleartextTrafficPermitted="true"> para: ${domainList}${dc.domains.some(d=>d.includeSubdomains)?' (incluye subdominios en al menos uno)':''}.`});
    }
    if(axmlHasUserCa(dc.trustAnchors)){
      findings.push({sev:'high', dim:'threat', id:'manifest.nsc_domain_user_ca', confidence:0.8,
        evidence:{domains:dc.domains.map(d=>d.name)},
        title:`Network Security Config: confía en certificados de usuario para ${domainList}`,
        basic:`Para el tráfico hacia "${domainList}" en concreto, esta app confía en certificados instalados manualmente por el usuario, no solo en las autoridades del sistema.`,
        eli5:'Igual que antes, pero limitado a un destino concreto: si alguien logra colar su propio "sello" en el dispositivo, esta app se lo creerá solo para ese destino — a menudo justo la web más sensible de la app (banco, login...).',
        desc:`<domain-config><trust-anchors><certificates src="user"/> para: ${domainList}. Mismo riesgo de intermediario (MITM) que la versión global, pero acotado a este dominio.`});
    }
  }
  if(nsc.debugOverrides && axmlHasUserCa(nsc.debugOverrides.trustAnchors)){
    findings.push({sev:'ok', dim:'threat', id:'manifest.nsc_debug_override_user_ca', confidence:0.6,
      title:'Network Security Config: confianza en certificados de usuario limitada a builds de depuración',
      basic:'La app confía en certificados instalados por el usuario SOLO en compilaciones de depuración (android:debuggable), no en la versión que se distribuye normalmente.',
      eli5:'Es como una llave maestra que solo funciona en la copia de pruebas del edificio, no en el edificio real — Android desactiva automáticamente esta parte de la configuración cuando la app no está en modo depuración.',
      desc:'<debug-overrides><trust-anchors><certificates src="user"/>: Android ignora este bloque por completo cuando android:debuggable="false" (el caso normal de una app publicada). Es la forma RECOMENDADA de permitir interceptar tráfico en desarrollo sin debilitar la app real — buena práctica, no un hallazgo negativo por sí solo.'});
  }
  return findings;
}

/* ===== Backup / exfiltración de datos (punto F): fullBackupContent, dataExtractionRules,
   y su correlación con android:allowBackup + permisos sensibles concedidos. ===== */
function axmlExtractBackupRuleList(sectionEl){
  const rules = [];
  for(const tag of ['include','exclude']){
    for(const el of axmlChildren(sectionEl, tag)){
      rules.push({ type: tag, domain: axmlGetAttr(el,'domain') || null, path: axmlGetAttr(el,'path') || null });
    }
  }
  return rules;
}
/* full-backup-content: legacy (API 23-30), sigue aplicando a copias de seguridad locales (adb backup)
   en cualquier versión, pero YA NO gobierna el backup en la nube desde Android 12 (lo hace dataExtractionRules). */
function extractFullBackupContent(tree){
  const root = axmlChildren(tree, 'full-backup-content')[0];
  if(!root) throw new Error('No se encontró el elemento raíz <full-backup-content>');
  return { rules: axmlExtractBackupRuleList(root) };
}
/* data-extraction-rules (API 31+): <cloud-backup> ausente = sin copia en la nube en absoluto para esta app;
   presente (con o sin hijos) = incluye todo por defecto salvo lo que <exclude> descarte explícitamente. */
function extractDataExtractionRules(tree){
  const root = axmlChildren(tree, 'data-extraction-rules')[0];
  if(!root) throw new Error('No se encontró el elemento raíz <data-extraction-rules>');
  function readSection(el){
    if(!el) return null;
    return { disableIfNoEncryptionCapability: axmlGetAttr(el,'disableIfNoEncryptionCapability') === true, rules: axmlExtractBackupRuleList(el) };
  }
  return {
    cloudBackup: readSection(axmlChildren(root,'cloud-backup')[0]),
    deviceTransfer: readSection(axmlChildren(root,'device-transfer')[0]),
  };
}
function axmlSummarizeRules(rules){
  if(!rules || !rules.length) return '(sin reglas include/exclude propias)';
  return rules.map(r => `${r.type}${r.domain?` domain="${r.domain}"`:''}${r.path?` path="${r.path}"`:''}`).join('; ');
}
/* opts: { allowBackup, hasFullBackupContent, fullBackupContentRules, hasDataExtractionRules,
   dataExtractionRulesInfo, sensitivePermissions } — todos opcionales/nulos si no se pudieron resolver. */
function buildBackupExfiltrationFindings(opts){
  const findings = [];
  const sensitivePermissions = opts.sensitivePermissions || [];
  const hasSensitive = sensitivePermissions.length > 0;
  const permsTxt = sensitivePermissions.map(p=>String(p).replace('android.permission.','')).join(', ');

  if(opts.allowBackup === false){
    findings.push({sev:'ok', dim:'privacy', id:'manifest.backup_disabled', confidence:1,
      title:'Backup deshabilitado explícitamente (android:allowBackup="false")',
      desc:'Ni "adb backup" ni la copia de seguridad en la nube de Android pueden extraer los datos privados de esta app. Es la configuración más restrictiva posible en este punto.'});
    return findings; // con el backup cerrado del todo, el resto de este análisis no aporta nada más
  }

  const hasAnyRules = !!(opts.hasFullBackupContent || opts.hasDataExtractionRules);
  const allowBackupTxt = opts.allowBackup === true ? 'android:allowBackup="true" (declarado explícitamente)' : 'android:allowBackup no declarado (el valor por defecto de Android es "true")';

  if(!hasAnyRules && hasSensitive){
    findings.push({sev:'high', dim:'privacy', id:'manifest.backup_enabled_sensitive_no_rules', confidence:0.7,
      evidence:{permissions:sensitivePermissions},
      title:'Backup habilitado sin ninguna restricción, en una app con permisos sensibles',
      basic:`Esta app permite hacer copia de seguridad completa de sus datos (${allowBackupTxt}), sin excluir nada, y además tiene permisos para acceder a datos sensibles (${permsTxt}).`,
      eli5:'Es como guardar una copia de TODO lo que hay en un cajón con llave — incluida cualquier nota que alguien haya dejado ahí dentro por descuido — y no decir "menos esto" sobre ninguna carpeta en concreto.',
      desc:`${allowBackupTxt}. Sin android:fullBackupContent ni android:dataExtractionRules, TODO el directorio de datos privados de la app (posibles tokens de sesión, mensajes cacheados, bases de datos locales...) puede extraerse íntegro vía "adb backup" (con acceso físico/USB) o vía la copia de seguridad en la nube de la cuenta de Google del dispositivo. No implica que la app almacene esos datos localmente — solo que si lo hace, nada lo protege de esta vía.`});
  } else if(!hasAnyRules){
    findings.push({sev:'low', dim:'privacy', id:'manifest.backup_enabled_no_rules', confidence:0.4,
      title:'Backup habilitado sin reglas de exclusión declaradas',
      desc:`${allowBackupTxt}, sin fullBackupContent ni dataExtractionRules. No se han detectado en este análisis permisos especialmente sensibles, pero conviene tener presente que cualquier dato guardado localmente por la app podría incluirse en una copia de seguridad completa.`});
  } else {
    findings.push({sev: hasSensitive ? 'med' : 'ok', dim:'privacy', id:'manifest.backup_enabled_with_rules', confidence:0.5,
      evidence:{permissions:sensitivePermissions},
      title: hasSensitive ? 'Backup habilitado con reglas propias declaradas, en una app con permisos sensibles' : 'Backup habilitado, con reglas de inclusión/exclusión propias declaradas',
      basic: hasSensitive ? `La app restringe de algún modo qué se incluye en la copia de seguridad, pero también tiene permisos sensibles (${permsTxt}) — conviene revisar qué excluyen exactamente esas reglas.` : 'La app ha declarado sus propias reglas sobre qué incluir o excluir de la copia de seguridad, en vez de dejar el comportamiento por defecto.',
      desc:`${allowBackupTxt}. ${opts.hasFullBackupContent?`fullBackupContent: ${opts.fullBackupContentRules?axmlSummarizeRules(opts.fullBackupContentRules.rules):'declarado, no se ha podido leer su contenido.'}`:''}${opts.hasDataExtractionRules?` dataExtractionRules: ${opts.dataExtractionRulesInfo?'ver hallazgos específicos más abajo.':'declarado, no se ha podido leer su contenido.'}`:''}`.trim()});
  }

  if(opts.hasDataExtractionRules && opts.dataExtractionRulesInfo){
    const info = opts.dataExtractionRulesInfo;
    if(!info.cloudBackup){
      findings.push({sev:'ok', dim:'privacy', id:'manifest.data_extraction_no_cloud_backup', confidence:0.6,
        title:'Copia de seguridad en la nube deshabilitada por completo (Android 12+)',
        desc:'android:dataExtractionRules no declara ningún <cloud-backup>: en dispositivos con Android 12 o superior, ningún dato de esta app se sube a la copia de seguridad en la nube de Google, con independencia de android:allowBackup. Mitigación real y explícita.'});
    } else if(info.cloudBackup.rules.some(r=>r.type==='exclude')){
      const excl = info.cloudBackup.rules.filter(r=>r.type==='exclude');
      findings.push({sev:'ok', dim:'privacy', id:'manifest.data_extraction_cloud_excludes', confidence:0.4,
        title:'dataExtractionRules excluye explícitamente ciertos datos de la copia en la nube',
        desc:`Reglas de exclusión declaradas para <cloud-backup>: ${axmlSummarizeRules(excl)}. El resto de datos no cubiertos por una exclusión sigue incluyéndose por defecto.`});
    }
  }
  if(opts.hasFullBackupContent && opts.fullBackupContentRules && opts.fullBackupContentRules.rules.some(r=>r.type==='exclude')){
    const excl = opts.fullBackupContentRules.rules.filter(r=>r.type==='exclude');
    findings.push({sev:'ok', dim:'privacy', id:'manifest.full_backup_content_excludes', confidence:0.4,
      title:'fullBackupContent excluye explícitamente ciertos datos de la copia de seguridad',
      desc:`Reglas de exclusión declaradas: ${axmlSummarizeRules(excl)}. Aplica a "adb backup"; en Android 12+ el backup en la nube se rige aparte por dataExtractionRules si está presente.`});
  }
  return findings;
}

const AXML_COMPONENT_TAGS = ['activity','activity-alias','service','receiver','provider'];
const AXML_SENSITIVE_ACTIONS = {
  'android.intent.action.BOOT_COMPLETED': 'se ejecuta automáticamente al arrancar el dispositivo',
  'android.provider.Telephony.SMS_RECEIVED': 'intercepta SMS entrantes',
  'android.intent.action.SMS_RECEIVED': 'intercepta SMS entrantes',
  'android.intent.action.PACKAGE_REPLACED': 'se dispara al actualizar cualquier app del sistema',
  'android.intent.action.PACKAGE_ADDED': 'se dispara al instalar cualquier app',
  'android.intent.action.NEW_OUTGOING_CALL': 'intercepta llamadas salientes',
  'android.provider.Telephony.SMS_DELIVER': 'puede actuar como app de SMS por defecto',
};
function axmlComputeDefaultExported(tag, hasIntentFilter, targetSdk){
  if(tag === 'provider'){
    if(typeof targetSdk === 'number') return targetSdk < 17;
    return null;
  }
  return !!hasIntentFilter;
}
function axmlExtractDataEntries(filterEl){
  return axmlChildren(filterEl, 'data').map(d => ({
    scheme: axmlGetAttr(d,'scheme') || null,
    host: axmlGetAttr(d,'host') || null,
    port: axmlGetAttr(d,'port') || null,
    path: axmlGetAttr(d,'path') || null,
    pathPrefix: axmlGetAttr(d,'pathPrefix') || null,
    pathPattern: axmlGetAttr(d,'pathPattern') || null,
    mimeType: axmlGetAttr(d,'mimeType') || null,
  }));
}
function axmlExtractIntentFilters(el){
  return axmlChildren(el, 'intent-filter').map(f => ({
    autoVerify: axmlGetAttr(f, 'autoVerify') === true,
    actions: axmlChildren(f, 'action').map(a=>axmlGetAttr(a,'name')).filter(Boolean),
    categories: axmlChildren(f, 'category').map(c=>axmlGetAttr(c,'name')).filter(Boolean),
    data: axmlExtractDataEntries(f),
  }));
}

/* ===== Punto C: Deep Links / App Links =====
   Simplificación consciente: Android combina los atributos de varios <data>
   dentro del mismo intent-filter con reglas de unión no triviales (scheme
   se une con host, path es independiente de host, etc.). Para una auditoría
   heurística agregamos el UNION de valores no nulos vistos en cada categoría
   (schemes, hosts, paths) dentro del filtro — suficiente para detectar
   custom schemes / dominios / App Links y sus riesgos típicos, sin pretender
   replicar el algoritmo exacto de resolución de intents de Android. */
const SENSITIVE_PATH_RE = /(oauth|\/auth(?:\/|$)|callback|\bsso\b|reset[-_]?password|\/login|\/verify|token)/i;
function axmlExtractLinkSpecs(components){
  const specs = [];
  for(const c of components){
    if(c.tag !== 'activity' && c.tag !== 'activity-alias') continue;
    for(const f of c.intentFilters){
      if(!f.actions.includes('android.intent.action.VIEW')) continue;
      if(!f.data || !f.data.length) continue;
      const schemes = [...new Set(f.data.map(d=>d.scheme).filter(Boolean))];
      const hosts = [...new Set(f.data.map(d=>d.host).filter(Boolean))];
      const paths = f.data.map(d=>d.path||d.pathPrefix||d.pathPattern).filter(Boolean);
      const browsable = f.categories.includes('android.intent.category.BROWSABLE');
      if(!schemes.length && !hosts.length) continue;
      specs.push({ component: c.name, tag: c.tag, exported: c.exported, exportedSource: c.exportedSource,
        autoVerify: f.autoVerify, schemes, hosts, paths, browsable });
    }
  }
  return specs;
}
function axmlClassifyLinkSpec(spec){
  const customSchemes = spec.schemes.filter(s => s!=='http' && s!=='https');
  const webSchemes = spec.schemes.filter(s => s==='http' || s==='https');
  const isAppLink = spec.autoVerify && webSchemes.includes('https');
  const isWildcardHost = spec.hosts.includes('*');
  const hasSensitivePath = spec.paths.some(p => SENSITIVE_PATH_RE.test(p));
  return { customSchemes, webSchemes, isAppLink, isWildcardHost, hasSensitivePath,
    kind: customSchemes.length && webSchemes.length ? 'mixto' : customSchemes.length ? 'custom-scheme' : 'web-link' };
}
function axmlBuildDeepLinkFindings(components){
  const findings = [];
  const specs = axmlExtractLinkSpecs(components);
  const appLinkDomains = []; // {host, component} para el cruce dominio↔paquete↔certificado
  for(const spec of specs){
    const cl = axmlClassifyLinkSpec(spec);
    const exportedTxt = spec.exported===true ? 'exportada' : spec.exported===false ? 'NO exportada' : 'exported desconocido';

    if(cl.customSchemes.length){
      findings.push({sev:'ok', dim:'threat', id:'manifest.deeplink_custom_scheme', confidence:0.6,
        evidence:{component:spec.component, schemes:cl.customSchemes},
        title:`Custom scheme registrado: ${cl.customSchemes.map(s=>s+'://').join(', ')} (${spec.component})`,
        basic:'La app se puede abrir con un enlace propio (no http/https), algo habitual y en general legítimo.',
        eli5:'Es como tener un timbre propio además de la puerta principal de la calle — normal, pero cualquier otra app instalada también podría intentar registrar ese mismo timbre e interceptar quien llame primero.',
        desc:`Actividad ${exportedTxt}. Un esquema personalizado no está protegido por Android como los dominios verificados (App Links): si otra app instalada declara el mismo scheme, el sistema puede mostrar un selector — o, en dispositivos/ROMs que priman "el primero instalado", quedarse con la app equivocada.`});
      if(cl.hasSensitivePath && spec.exported!==false){
        findings.push({sev:'med', dim:'threat', id:'manifest.deeplink_sensitive_custom_scheme', confidence:0.55,
          evidence:{component:spec.component, schemes:cl.customSchemes, paths:spec.paths},
          title:`Custom scheme con ruta sensible (auth/callback/token) sin verificación de dominio: ${spec.component}`,
          basic:'Este enlace personalizado incluye rutas típicas de inicio de sesión o autenticación (oauth, callback, token...), y los esquemas personalizados no tienen ninguna verificación de propiedad.',
          eli5:'Es como si el código de un solo uso para entrar en tu cuenta se enviara a "cualquier casa que tenga puesto ese buzón" en vez de comprobar antes que es la casa correcta — si otra app instala el mismo buzón antes, puede quedarse con ese código.',
          desc:'Patrón conocido como "OAuth deep link hijacking": si el flujo de login/callback de la app depende de un custom scheme (en vez de un App Link https verificado), una app maliciosa que registre el mismo scheme puede interceptar el código/token de autenticación. Recomendable migrar ese flujo concreto a un App Link con android:autoVerify.'});
      }
    }
    if(cl.webSchemes.length && spec.hosts.length){
      for(const host of spec.hosts){
        if(host === '*'){
          findings.push({sev:'high', dim:'threat', id:'manifest.deeplink_wildcard_host', confidence:0.75,
            evidence:{component:spec.component},
            title:`Intent-filter con host comodín "*": ${spec.component}`,
            basic:'Esta actividad acepta enlaces web de CUALQUIER web, no de una concreta.',
            eli5:'Es como dejar que entre a tu casa cualquiera que diga cualquier dirección, en vez de solo quien de verdad vive en la de al lado — casi nunca es necesario y amplía mucho quién puede activar esa pantalla desde fuera.',
            desc:`Actividad ${exportedTxt}. android:host="*" acepta el esquema web desde cualquier dominio externo. Salvo un caso de uso muy deliberado (visor genérico de enlaces), suele ser una configuración demasiado permisiva y una superficie de ataque innecesaria.`});
          continue;
        }
        appLinkDomains.push({host, component:spec.component, isAppLink: cl.isAppLink, packageComponent: spec});
        if(cl.isAppLink){
          findings.push({sev:'ok', dim:'authenticity', id:'manifest.applink_declared', confidence:0.5,
            evidence:{component:spec.component, host},
            title:`App Link declarado (autoVerify): ${host} → ${spec.component}`,
            desc:'Android exige que este dominio publique un archivo /.well-known/assetlinks.json autorizando a este paquete y certificado antes de que el enlace se abra directamente en la app sin selector. Vigía intenta comprobarlo más abajo si hay conexión disponible.'});
        } else {
          findings.push({sev:'low', dim:'threat', id:'manifest.deeplink_unverified_web', confidence:0.4,
            evidence:{component:spec.component, host},
            title:`Deep link web sin verificar (sin autoVerify): ${host} → ${spec.component}`,
            basic:`La app responde a enlaces de "${host}" pero sin pedirle a Android que verifique que de verdad es la dueña de esa web.`,
            eli5:'Es como decir "yo represento a esta empresa" sin enseñar ninguna credencial que lo confirme — Android, al no poder comprobarlo, puede acabar preguntando al usuario qué app usar cada vez, y otra app podría intentar hacerse pasar por la misma web.',
            desc:`Actividad ${exportedTxt}. Sin android:autoVerify="true" (y sin que ${host} publique un assetlinks.json válido para este paquete), Android no puede confirmar la propiedad del dominio: el enlace puede quedar ambiguo (selector de apps) o, en algunas configuraciones, ser reclamado por otra app.${cl.hasSensitivePath?' Incluye además una ruta de aspecto sensible (auth/callback/token).':''}`});
        }
      }
    }
  }
  return { findings, appLinkDomains: appLinkDomains.filter(d=>d.isAppLink) };
}
/* Cruce dominio ↔ paquete ↔ certificado: comprueba en vivo (si hay red) que el dominio
   de cada App Link publica un assetlinks.json que autoriza este paquete + huella del certificado. */
function normalizeFingerprint(hex){
  return (hex||'').replace(/[^0-9a-fA-F]/g,'').toUpperCase();
}
async function verifyAssetLinks(host, packageName, certFingerprintHex, fetchFn, signal){   // v234: signal cancela la petición (cancelar el análisis)
  /* v221: sin fetchFn inyectada (uso real) la petición sale endurecida: sin cookies ni Referer, sin redirecciones, con tiempo máximo y
     cancelable por «Borrar datos»/revocar permisos. Las pruebas siguen inyectando su propia fetchFn. */
  let f = fetchFn || null, op = null, timer = null;
  if(!f){
    if(typeof fetch === 'undefined') return { status:'no-fetch' };
    if(privInternalHostReason(host)) return { status:'network-error', error:'destino interno o privado: no se consulta' };
    op = privOpBegin('App Links · ' + host); const ctl = new AbortController();
    op.ctl.signal.addEventListener('abort', () => ctl.abort(), { once:true }); timer = setTimeout(() => ctl.abort(), 8000);
    if(signal){ if(signal.aborted) ctl.abort(); else signal.addEventListener('abort', () => ctl.abort(), { once:true }); }
    f = (u, o) => fetch(u, Object.assign({}, o, { credentials:'omit', referrerPolicy:'no-referrer', redirect:'error', signal: ctl.signal }));
  }
  const url = `https://${host}/.well-known/assetlinks.json`;
  let res;
  try{ res = await f(url, {mode:'cors'}); }
  catch(e){ if(timer) clearTimeout(timer); if(op) privOpEnd(op); return { status:'network-error', error:String(e&&e.message||e) }; }
  if(timer) clearTimeout(timer);
  if(!res || !res.ok){ if(op) privOpEnd(op); return { status:'http-error', code: res?res.status:null }; }
  let json;
  try{ const txt = await res.text(); if(txt.length > 1024 * 1024) throw new Error('demasiado grande'); json = JSON.parse(txt); } catch(e){ if(op) privOpEnd(op); return { status:'parse-error' }; }
  if(op) privOpEnd(op);
  if(!Array.isArray(json)) return { status:'parse-error' };
  const wantFp = normalizeFingerprint(certFingerprintHex);
  const entry = json.find(e => e && e.target && e.target.package_name === packageName &&
    Array.isArray(e.target.sha256_cert_fingerprints) &&
    e.target.sha256_cert_fingerprints.some(fp => normalizeFingerprint(fp) === wantFp));
  if(entry) return { status:'verified' };
  const samePackage = json.some(e => e && e.target && e.target.package_name === packageName);
  return { status: samePackage ? 'fingerprint-mismatch' : 'package-not-listed', raw: json };
}

function axmlExtractComponents(appEl, targetSdk){
  const out = [];
  for(const tag of AXML_COMPONENT_TAGS){
    for(const el of axmlChildren(appEl, tag)){
      const name = axmlGetAttr(el,'name') || axmlGetAttr(el,'targetActivity') || '(sin nombre)';
      const explicitExported = axmlGetAttr(el, 'exported');
      const intentFilters = axmlExtractIntentFilters(el);
      const hasIntentFilter = intentFilters.length > 0;
      const permission = axmlGetAttr(el,'permission') || null;
      const readPermission = tag==='provider' ? axmlGetAttr(el,'readPermission') : undefined;
      const writePermission = tag==='provider' ? axmlGetAttr(el,'writePermission') : undefined;
      const authorities = tag==='provider' ? axmlGetAttr(el,'authorities') : undefined;
      const exportedExplicit = (explicitExported===true || explicitExported===false) ? explicitExported : null;
      const exportedDefault = exportedExplicit===null ? axmlComputeDefaultExported(tag, hasIntentFilter, targetSdk) : null;
      const exported = exportedExplicit!==null ? exportedExplicit : exportedDefault;
      const exportedSource = exportedExplicit!==null ? 'explicit' : (exportedDefault!==null ? 'default' : 'unknown');
      out.push({ tag, name, exported, exportedSource, permission,
        hasReadWritePermission: tag==='provider' ? !!(readPermission||writePermission) : undefined,
        authorities, intentFilters });
    }
  }
  return out;
}
function axmlBuildExportedFindings(components){
  const findings = [];
  for(const c of components){
    if(c.exported !== true) continue;
    const hasProtection = c.tag==='provider' ? !!(c.permission || c.hasReadWritePermission) : !!c.permission;
    const allActions = c.intentFilters.flatMap(f=>f.actions);
    const sensitiveHit = allActions.find(a => AXML_SENSITIVE_ACTIONS[a]);
    const sourceTxt = c.exportedSource==='default' ? ' (por defecto: sin declarar android:exported, se calcula solo)' : ' (android:exported="true" explícito)';

    if(sensitiveHit && !hasProtection){
      findings.push({sev:'high', dim:'threat', id:'manifest.exported_sensitive_component', confidence:0.85,
        evidence:{tag:c.tag, name:c.name, action:sensitiveHit},
        title:`${c.tag} exportado sin protección con acción sensible: ${c.name}`,
        basic:`Este componente puede ser invocado por cualquier otra app del dispositivo, y reacciona a "${sensitiveHit}" (${AXML_SENSITIVE_ACTIONS[sensitiveHit]}), sin exigir ningún permiso.`,
        eli5:'Es como una puerta trasera de la casa sin cerrojo que además está justo al lado de la caja de fusibles: cualquiera que pase por la calle puede abrirla y tocar algo importante, sin tener que llamar antes.',
        desc:`Componente${sourceTxt}, sin android:permission. Acción declarada en su intent-filter: "${sensitiveHit}".`});
      continue;
    }
    if(c.tag === 'provider' && !hasProtection){
      findings.push({sev:'high', dim:'privacy', id:'manifest.exported_provider_unprotected', confidence:0.8,
        evidence:{tag:c.tag, name:c.name, authorities:c.authorities},
        title:`Content provider exportado sin protección: ${c.name}`,
        basic:`Este proveedor de contenido (authorities: ${c.authorities||'desconocido'}) puede ser consultado por cualquier otra app, sin permission ni readPermission/writePermission que lo restrinja.`,
        eli5:'Es como dejar un archivador de la oficina en el pasillo público en vez de en un despacho cerrado: cualquiera que entre al edificio puede rebuscar en él.',
        desc:`Provider${sourceTxt}, sin permission/readPermission/writePermission declarados. Posible superficie de fuga o manipulación de datos vía content:// desde otra app instalada.`});
      continue;
    }
    if(!hasProtection){
      const isLauncher = c.intentFilters.some(f=>f.categories.includes('android.intent.category.LAUNCHER'));
      const isDeepLinkHandler = c.intentFilters.some(f=>f.actions.includes('android.intent.action.VIEW') && f.categories.includes('android.intent.category.BROWSABLE'));
      if(!isLauncher && !isDeepLinkHandler){
        findings.push({sev:'low', dim:'threat', id:'manifest.exported_unprotected_component', confidence:0.4,
          evidence:{tag:c.tag, name:c.name},
          title:`${c.tag} exportado sin permission: ${c.name}`,
          basic:'Este componente puede ser invocado por cualquier otra app instalada en el dispositivo, sin necesidad de ningún permiso.',
          eli5:'No toda puerta sin cerrojo lleva a algo peligroso — pero conviene saber cuáles están abiertas antes de decidir si eso importa aquí.',
          desc:`Componente${sourceTxt}, sin android:permission ni acción reconocida como especialmente sensible. No es automáticamente un problema (muchos componentes se exportan a propósito), pero conviene revisar qué hace.`});
      }
    }
  }
  return findings;
}
function extractManifestInfo(tree){
  const manifestEl = axmlChildren(tree, 'manifest')[0];
  if(!manifestEl) throw new Error('No se encontró el elemento <manifest> raíz en el árbol AXML');
  const sdkEl = axmlChildren(manifestEl, 'uses-sdk')[0];
  const targetSdk = sdkEl ? axmlGetAttr(sdkEl,'targetSdkVersion') : undefined;
  const minSdk = sdkEl ? axmlGetAttr(sdkEl,'minSdkVersion') : undefined;
  const appEl = axmlChildren(manifestEl, 'application')[0];
  const permissions = axmlChildren(manifestEl, 'uses-permission').map(p=>axmlGetAttr(p,'name')).filter(Boolean);
  const permissions23 = axmlChildren(manifestEl, 'uses-permission-sdk-23').map(p=>axmlGetAttr(p,'name')).filter(Boolean);
  const components = appEl ? axmlExtractComponents(appEl, typeof targetSdk==='number' ? targetSdk : undefined) : [];
  const queriesEl = axmlChildren(manifestEl, 'queries')[0];
  const queries = queriesEl ? {
    packages: axmlChildren(queriesEl,'package').map(p=>axmlGetAttr(p,'name')).filter(Boolean),
    providers: axmlChildren(queriesEl,'provider').map(p=>axmlGetAttr(p,'authorities')).filter(Boolean),
  } : null;
  const info = {
    package: axmlGetAttr(manifestEl,'package') || null,
    versionCode: axmlGetAttr(manifestEl,'versionCode') ?? null,
    versionName: axmlGetAttr(manifestEl,'versionName') ?? null,
    minSdk: minSdk ?? null, targetSdk: targetSdk ?? null,
    debuggable: appEl ? (axmlGetAttr(appEl,'debuggable') ?? false) : null,
    testOnly: appEl ? (axmlGetAttr(appEl,'testOnly') ?? false) : null,
    allowBackup: appEl ? (axmlGetAttr(appEl,'allowBackup') ?? true) : null,
    usesCleartextTraffic: appEl ? (axmlGetAttr(appEl,'usesCleartextTraffic') ?? null) : null,
    networkSecurityConfig: appEl ? axmlGetAttr(appEl,'networkSecurityConfig') : null,
    networkSecurityConfigResId: appEl && appEl.refs ? (appEl.refs.networkSecurityConfig ?? null) : null,
    fullBackupContent: appEl ? (axmlGetAttr(appEl,'fullBackupContent') ?? null) : null,
    fullBackupContentResId: appEl && appEl.refs ? (appEl.refs.fullBackupContent ?? null) : null,
    dataExtractionRules: appEl ? (axmlGetAttr(appEl,'dataExtractionRules') ?? null) : null,
    dataExtractionRulesResId: appEl && appEl.refs ? (appEl.refs.dataExtractionRules ?? null) : null,
    permissions: [...permissions, ...permissions23],
    components, queries,
  };
  info.exportedFindings = axmlBuildExportedFindings(components);
  const dl = axmlBuildDeepLinkFindings(components);
  info.deepLinkFindings = dl.findings;
  info.appLinkDomains = dl.appLinkDomains; // [{host, component}] — para el cruce con assetlinks.json
  return info;
}
window.parseAxml = parseAxml;
window.extractManifestInfo = extractManifestInfo;
window.axmlGetAttr = axmlGetAttr; // v198: lectura de atributos del manifiesto (alcance de instalación dividida)
window.axmlChildren = axmlChildren; // v198: idem, para ubicar el elemento <manifest> raíz
window.verifyAssetLinks = verifyAssetLinks;
window.parseResourcesArsc = axmlParseResourcesArsc;
window.resolveResourceId = axmlResolveResourceId;
window.extractNetworkSecurityConfig = extractNetworkSecurityConfig;
window.buildNetworkSecurityConfigFindings = buildNetworkSecurityConfigFindings;
window.extractFullBackupContent = extractFullBackupContent;
window.extractDataExtractionRules = extractDataExtractionRules;
window.buildBackupExfiltrationFindings = buildBackupExfiltrationFindings;
})();




// Protección contra "bomba de descompresión" también para las lecturas puntuales de un
// solo archivo dentro de un .apk/.ipa/.docx (AndroidManifest.xml, Info.plist, vbaProject.bin...):
// antes de descomprimir se mira el tamaño ya descomprimido que declara el propio ZIP.
const MAX_SINGLE_ZIP_ENTRY_BYTES = 100 * 1024 * 1024; // 100 MB
function zipEntryTooLarge(entry){
  return !!(entry && entry._data && typeof entry._data.uncompressedSize === 'number' && entry._data.uncompressedSize > MAX_SINGLE_ZIP_ENTRY_BYTES);
}

/* v228 (A11) / v231 (B03): topes por bytes REALES, tiempo, profundidad y cancelación al leer entradas de un ZIP; no se confía en el
   tamaño declarado. Hasta v230 los motivos de límite vivían en una variable GLOBAL (vigiaZipLimits) que cada análisis ponía a cero, así
   que dos análisis simultáneos se pisaban (uno borraba o heredaba los avisos del otro). Ahora cada OPERACIÓN (un APK, un IPA, un
   documento Office) crea su propio contexto y lo pasa de forma explícita: los contadores acumulan sobre TODOS los ZIP de esa operación y
   ninguno se comparte con otra. */
const VIGIA_ZIP_DEFAULTS = Object.freeze({ entry: MAX_SINGLE_ZIP_ENTRY_BYTES, total: 400*1024*1024, ms: 60000, depth: 3, entries: 20000, pathDepth: 64 });
function vigiaZipContext(lim){
  const L = Object.assign({}, VIGIA_ZIP_DEFAULTS, lim);
  const ctx = { lim: L, total: 0, spent: 0, entries: 0, limits: [], cancelled: false, zips: 0,
    cancel(){ ctx.cancelled = true; } };
  if(L.signal){ if(L.signal.aborted) ctx.cancelled = true; else if(typeof L.signal.addEventListener === 'function') L.signal.addEventListener('abort', () => ctx.cancel(), { once:true }); }
  return ctx;
}
function vigiaBoundZip(zip, ctx, depth){
  ctx = ctx || vigiaZipContext(); depth = depth || 0; const lim = ctx.lim;
  if(depth > lim.depth) throw new Error('Archivos anidados a demasiada profundidad: no se analiza');
  const entries = Object.values(zip.files);
  ctx.entries += entries.length; ctx.zips++;
  if(entries.length > lim.entries || ctx.entries > lim.entries) throw new Error('Paquete con demasiadas entradas: no se analiza');
  entries.forEach(e => {
    e.async = type => new Promise((resolve, reject) => {
      const parts = []; let n = 0, done = false; const t0 = Date.now();
      const end = () => { done = true; ctx.spent += Date.now() - t0; };
      const stop = (why, h) => { if(h) h.pause(); end(); parts.length = 0; ctx.limits.push(e.name + ': ' + why); reject(new Error('Límite de descompresión: ' + why)); };
      if(ctx.cancelled){ done = true; ctx.limits.push(e.name + ': cancelado'); return reject(new Error('Límite de descompresión: cancelado')); }
      if(String(e.name).split('/').length > lim.pathDepth){ done = true; ctx.limits.push(e.name.slice(0, 80) + ': ruta demasiado profunda'); return reject(new Error('Límite de descompresión: ruta demasiado profunda')); }
      const h = e.internalStream('uint8array');
      h.on('data', c => {
        if(done) return;
        n += c.length; ctx.total += c.length;
        if(ctx.cancelled) return stop('cancelado', h);
        if(n > lim.entry) return stop('entrada demasiado grande', h);
        if(ctx.total > lim.total) return stop('total acumulado superado', h);
        if(ctx.spent + Date.now() - t0 > lim.ms) return stop('tiempo superado', h);
        parts.push(c);
      }).on('error', err => { if(done) return; end(); reject(err); }).on('end', () => {
        if(done) return; end();
        const out = new Uint8Array(n); let o = 0; parts.forEach(p => { out.set(p, o); o += p.length; });
        resolve(type === 'string' ? new TextDecoder().decode(out) : type === 'arraybuffer' ? out.buffer : out);
      }).resume();
    });
  });
  return zip;
}
/* Ejecuta UNA operación con su propio contexto y, si hubo límites o cancelación, añade la limitación de cobertura parcial (el resto del
   resultado se conserva). fn recibe el contexto como primer argumento. */
async function vigiaRunZipOperation(fn, lim){
  const ctx = vigiaZipContext(lim);
  const res = await fn(ctx);
  if(ctx.limits.length && res && Array.isArray(res.findings)){
    const kinds = [...new Set(ctx.limits.map(x => x.split(': ').pop()))];
    res.findings.push({ id:'file.zip_budget_exceeded', role:'limitation', sev:'low', title:'Contenido no examinado por completo',
      desc:'Se superó un límite de memoria, tiempo o profundidad (o se canceló) al descomprimir (' + ctx.limits.length + ' lecturas: ' + kinds.join(', ') + '). El resultado es parcial.',
      evidence:{ state:'partial', reads: ctx.limits.length, reasons: kinds } });
  }
  return res;
}

// Extrae subcadenas legibles (ASCII y UTF-16LE) de un buffer binario, útil para AndroidManifest.xml compilado
function extractStrings(buffer, minLen){
  minLen = minLen || 4;
  const bytes = new Uint8Array(buffer);
  const out = [];
  // ASCII
  let cur = '';
  for(let i=0;i<bytes.length;i++){
    const c = bytes[i];
    if(c>=32 && c<127){ cur += String.fromCharCode(c); }
    else { if(cur.length>=minLen) out.push(cur); cur=''; }
  }
  if(cur.length>=minLen) out.push(cur);
  // UTF-16LE (común en el pool de cadenas de AXML)
  let cur16 = '';
  for(let i=0;i<bytes.length-1;i+=2){
    const code = bytes[i] | (bytes[i+1]<<8);
    if(code>=32 && code<127){ cur16 += String.fromCharCode(code); }
    else { if(cur16.length>=minLen) out.push(cur16); cur16=''; }
  }
  if(cur16.length>=minLen) out.push(cur16);
  return out;
}

/* ---- Firmas conocidas: librerías/SDKs de terceros embebidos en apps (Android e iOS) ---- */
const ANDROID_LIB_SIGNATURES = [
  {frag:'com/google/firebase/crashlytics', name:'Firebase Crashlytics', cat:'firebase'},
  {frag:'com/google/firebase/analytics', name:'Firebase Analytics', cat:'firebase'},
  {frag:'com/google/firebase/messaging', name:'Firebase Cloud Messaging (FCM)', cat:'firebase'},
  {frag:'com/google/firebase/auth', name:'Firebase Authentication', cat:'firebase'},
  {frag:'com/google/firebase/firestore', name:'Firebase Firestore', cat:'firebase'},
  {frag:'com/google/firebase/database', name:'Firebase Realtime Database', cat:'firebase'},
  {frag:'com/google/firebase/remoteconfig', name:'Firebase Remote Config', cat:'firebase'},
  {frag:'com/google/firebase/installations', name:'Firebase Installations', cat:'firebase'},
  {frag:'com/google/firebase/', name:'Firebase (Google): módulo genérico', cat:'firebase'},
  {frag:'com/crashlytics/', name:'Crashlytics (diagnóstico)', cat:'firebase'},
  {frag:'com/google/android/gms/ads', name:'Google AdMob', cat:'ads'},
  {frag:'com/facebook/ads/', name:'Meta Audience Network', cat:'ads'},
  {frag:'com/unity3d/ads/', name:'Unity Ads', cat:'ads'},
  {frag:'com/unity3d/services/', name:'Unity Ads', cat:'ads'},
  {frag:'com/applovin/', name:'AppLovin', cat:'ads'},
  {frag:'com/ironsource/', name:'ironSource', cat:'ads'},
  {frag:'com/mopub/', name:'MoPub', cat:'ads'},
  {frag:'com/vungle/', name:'Vungle', cat:'ads'},
  {frag:'com/tapjoy/', name:'Tapjoy', cat:'ads'},
  {frag:'com/adcolony/', name:'AdColony', cat:'ads'},
  {frag:'com/chartboost/', name:'Chartboost', cat:'ads'},
  {frag:'com/inmobi/', name:'InMobi', cat:'ads'},
  {frag:'com/startapp/', name:'StartApp', cat:'ads'},
  {frag:'com/appsflyer/', name:'AppsFlyer', cat:'tracker'},
  {frag:'com/adjust/sdk/', name:'Adjust', cat:'tracker'},
  {frag:'io/branch/', name:'Branch', cat:'tracker'},
  {frag:'com/kochava/', name:'Kochava', cat:'tracker'},
  {frag:'com/onesignal/', name:'OneSignal (notificaciones push)', cat:'tracker'},
  {frag:'com/urbanairship/', name:'Urban Airship / Airship (notificaciones push)', cat:'tracker'},
  {frag:'com/mixpanel/', name:'Mixpanel (analítica)', cat:'tracker'},
  {frag:'com/amplitude/', name:'Amplitude (analítica)', cat:'tracker'},
  {frag:'com/segment/', name:'Segment (analítica)', cat:'tracker'},
  {frag:'com/umeng/', name:'Umeng (analítica)', cat:'tracker'},
  {frag:'com/facebook/', name:'Meta/Facebook SDK', cat:'social'},
  {frag:'com/google/android/gms/', name:'Google Play Services', cat:'other'},
  {frag:'com/squareup/okhttp', name:'OkHttp (red)', cat:'net'},
  {frag:'retrofit2/', name:'Retrofit (red)', cat:'net'},
  {frag:'com/bumptech/glide/', name:'Glide (imágenes)', cat:'ui'},
  {frag:'com/squareup/picasso/', name:'Picasso (imágenes)', cat:'ui'},
  {frag:'com/airbnb/lottie/', name:'Lottie (animaciones)', cat:'ui'},
  {frag:'com/alipay/', name:'Alipay SDK', cat:'pay'},
  {frag:'com/paypal/', name:'PayPal SDK', cat:'pay'},
  {frag:'com/stripe/android/', name:'Stripe (pagos)', cat:'pay'},
  {frag:'com/braintreepayments/', name:'Braintree (pagos)', cat:'pay'},
];
const IOS_FRAMEWORK_CLASSIFICATION = {
  'FirebaseAnalytics':'firebase','FirebaseCrashlytics':'firebase','FirebaseMessaging':'firebase',
  'FirebaseAuth':'firebase','FirebaseFirestore':'firebase','FirebaseDatabase':'firebase',
  'FirebaseRemoteConfig':'firebase','FirebaseCore':'firebase','FirebaseInstallations':'firebase',
  'GoogleMobileAds':'ads','FBAudienceNetwork':'ads','UnityAds':'ads','AppLovinSDK':'ads',
  'IronSource':'ads','MoPub':'ads','Vungle':'ads','TapjoyDynamic':'ads','AdColony':'ads',
  'Chartboost':'ads','InMobiSDK':'ads',
  'AppsFlyerLib':'tracker','Adjust':'tracker','Branch':'tracker','Kochava':'tracker',
  'OneSignalFramework':'tracker','AirshipKit':'tracker','Mixpanel':'tracker','Amplitude':'tracker','Segment':'tracker',
  'FBSDKCoreKit':'social','FBSDKLoginKit':'social','FBSDKShareKit':'social',
  'GoogleSignIn':'other','GoogleUtilities':'other','GoogleDataTransport':'other',
  'Stripe':'pay','Braintree':'pay','PayPalCheckout':'pay',
  'Alamofire':'net','AFNetworking':'net',
};
const LIB_CAT_LABEL = {firebase:'Firebase (Google)', ads:'SDK de publicidad', tracker:'Rastreador / analítica / atribución', social:'SDK social', net:'Redes/networking', ui:'UI / interfaz', pay:'Pagos', other:'Otras librerías reconocidas'};
const APK_PACKER_SIGNATURES = [
  {frag:'jiagu', name:'360 Jiagu (Qihoo)'}, {frag:'secexe', name:'SecShell / protector Qihoo'},
  {frag:'secshell', name:'SecShell (Qihoo)'}, {frag:'ijiami', name:'Ijiami (爱加密)'},
  {frag:'bangcle', name:'Bangcle / SecNeo'}, {frag:'secneo', name:'SecNeo (Bangcle)'},
  {frag:'dexhelper', name:'DexHelper (SecNeo/Bangcle)'}, {frag:'nqshield', name:'NQ Shield'},
  {frag:'apkprotect', name:'APKProtect'}, {frag:'legu', name:'Tencent Legu'},
  {frag:'mobisec', name:'Baidu Mobile Security'}, {frag:'ddog', name:'DexDog / protector Alibaba'},
  {frag:'apssec', name:'APS Protect'}, {frag:'medusah', name:'Medusah / protector comercial'},
];
const IOS_HOOK_SIGNATURES = ['CydiaSubstrate','FridaGadget','frida-gadget','cynject','SubstrateLoader','libhooker','SSLKillSwitch','Cycript'];
const DOMAIN_STOPLIST = new Set(['schemas.android.com','www.w3.org','w3.org','xmlpull.org','apache.org','openxmlformats.org','schemas.openxmlformats.org','purl.org']);
// TLDs habituales — sirve de filtro para no confundir con dominio real cosas como "android.permission.camera"
// o "com.ejemplo.miapp" (identificadores Java/Android en notación de paquete invertida).
const COMMON_TLDS = new Set(['com','net','org','io','co','app','dev','info','biz','xyz','cloud','ai','me','tv','cc',
  'id','br','mx','ca','au','nl','se','no','fi','pl','tw','hk','sg','vn','th','tr','gov','edu','mil','us','eu','asia',
  'online','site','tech','store','shop','ru','cn','de','uk','fr','it','es','jp','kr','in','pt','ch','at','be','dk',
  'ie','nz','za','ar','cl','co','pe','sa','ae','il','gr','cz','ro','hu','sk','bg','hr','ua','icu','top','club','link',
  'live','pro','name','mobi','tel','wang','vip','fun',
  // TLDs habituales en servicios acortadores de enlaces (bit.ly, goo.gl, is.gd, rb.gy, shorte.st...)
  'ly','gl','gd','gy','ink','st','ml','ga','cf','gq']);
function extractDomains(text){
  const re = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,40}[a-z]{2,24}\b/gi;
  const found = new Set();
  let m;
  while((m = re.exec(text))){
    const d = m[0].toLowerCase();
    if(DOMAIN_STOPLIST.has(d) || /^\d+\.\d+$/.test(d)) continue;
    const tld = d.slice(d.lastIndexOf('.')+1);
    if(!COMMON_TLDS.has(tld)) continue;
    found.add(d);
  }
  return [...found];
}
function findLibraryHits(haystack, signatures){
  const hits = new Map();
  for(const sig of signatures){ if(haystack.includes(sig.frag)) hits.set(sig.name, sig.cat); }
  return hits;
}
/* ===== Carga dinámica de código (punto G): DexClassLoader/PathClassLoader/InMemoryDexClassLoader/
   DexFile, y su correlación con APIs de red/descarga presentes en el mismo binario. Búsqueda de
   cadenas sobre el mismo "haystack" (dex + resources.arsc) que ya usa la detección de librerías —
   los descriptores de tipo internos de Dalvik (Lpaquete/Clase;) quedan embebidos como texto literal
   en el pool de cadenas del .dex, así que son localizables sin necesitar un desensamblador real. ===== */
const DYNAMIC_CODE_LOADING_SIGNATURES = [
  { frag: 'Ldalvik/system/InMemoryDexClassLoader;', label: 'InMemoryDexClassLoader', risk: 'high',
    desc: 'Carga bytecode Dalvik directamente desde memoria, sin pasar por un archivo en disco — la variante más sigilosa de carga dinámica (Android 8+), habitual en frameworks de plugins avanzados o en técnicas de evasión de análisis estático.' },
  { frag: 'Ldalvik/system/DexClassLoader;', label: 'DexClassLoader', risk: 'high',
    desc: 'Carga explícita en tiempo de ejecución de bytecode Dalvik (.dex/.jar/.apk) que NO forma parte del paquete original instalado — el mecanismo estándar para ejecutar código que la app obtiene después de instalarse.' },
  { frag: 'Ldalvik/system/DexFile;', label: 'DexFile (API legacy de carga dinámica)', risk: 'med',
    desc: 'API más antigua para abrir y ejecutar archivos .dex sueltos en tiempo de ejecución; en desuso desde hace años salvo en código heredado o en frameworks de carga dinámica.' },
  { frag: 'Ldalvik/system/DexPathList;', label: 'DexPathList (acceso interno por reflexión)', risk: 'med',
    desc: 'Estructura interna del classloader de Android, normalmente inaccesible desde código de aplicación normal — que aparezca indica manipulación por reflexión del classloader, técnica típica de frameworks de plugins/hot-fix o de inyección de código.' },
  { frag: 'Ldalvik/system/PathClassLoader;', label: 'PathClassLoader', risk: 'low',
    desc: 'Cargador de clases estándar de Android: TODA app lo usa implícitamente para su propio código, así que su sola presencia en las cadenas no es una señal de alarma por sí sola — solo lo sería si la app lo instancia explícitamente apuntando a una ruta externa, algo que un escaneo de cadenas como este no puede confirmar sin desensamblar el bytecode.' },
];
const NETWORK_DOWNLOAD_API_RE = /(Ljava\/net\/HttpURLConnection;|Ljavax\/net\/ssl\/HttpsURLConnection;|Landroid\/app\/DownloadManager;|Lokhttp3\/OkHttpClient;|Ljava\/net\/URLConnection;)/;
function findDynamicCodeLoadingHits(haystack){
  return DYNAMIC_CODE_LOADING_SIGNATURES.filter(sig => haystack.includes(sig.frag));
}
function buildDynamicCodeLoadingFindings(haystack){
  const hits = findDynamicCodeLoadingHits(haystack);
  const findings = [];
  if(!hits.length) return findings;
  const realHits = hits.filter(h => h.risk !== 'low'); // PathClassLoader no cuenta como señal por sí solo
  const hasNetworkApi = NETWORK_DOWNLOAD_API_RE.test(haystack);
  if(realHits.length && hasNetworkApi){
    findings.push({sev:'high', dim:'threat', id:'dex.dynamic_code_loading_with_network', confidence:0.5,
      evidence:{apis: realHits.map(h=>h.label)},
      title:'Posible ejecución de código descargado: carga dinámica de bytecode + APIs de red en el mismo paquete',
      basic:`La app contiene tanto mecanismos para cargar y ejecutar código Dalvik externo (${realHits.map(h=>h.label).join(', ')}) como APIs para descargar contenido de internet. Juntas, son la combinación técnica necesaria para descargar y ejecutar código no incluido en el APK original.`,
      eli5:'Es como encontrar, en la misma casa, tanto una ranura para insertar llaves nuevas sin preguntar como un buzón por el que pueden llegar paquetes de fuera — ninguna de las dos cosas es ilegal por separado, pero juntas permiten que alguien meta una llave nueva por el buzón y la use.',
      desc:'Detección por presencia de cadenas en el mismo binario (dex/resources.arsc), NO por seguimiento real del flujo de código: no se confirma que la API de red alimente de verdad al cargador de clases, solo que ambas piezas están presentes. Es una señal para investigar manualmente (p. ej. con jadx), no una prueba definitiva. Muy común en frameworks de actualización dinámica legítimos y también en malware con carga de payload en segunda fase — el contexto de la app decide cuál es más probable.'});
  } else if(realHits.length){
    findings.push({sev:'med', dim:'threat', id:'dex.dynamic_code_loading', confidence:0.4,
      evidence:{apis: realHits.map(h=>h.label)},
      title:`Mecanismo de carga dinámica de código detectado: ${realHits.map(h=>h.label).join(', ')}`,
      basic:'La app contiene APIs de Android capaces de cargar y ejecutar bytecode que no viene incluido en el APK original.',
      eli5:'Es como tener instalada una ranura para aceptar piezas nuevas de un juego de construcción — no significa que ya haya piezas de fuera puestas, solo que la ranura existe y podría usarse.',
      desc: realHits.map(h=>`${h.label}: ${h.desc}`).join('\n\n') + '\n\nDetección por presencia de cadenas en el binario, no por análisis de flujo real: no se puede confirmar desde aquí si esta capacidad se usa realmente, con qué origen, ni con qué frecuencia. Frameworks legítimos de carga de plugins/hot-fix también usan estas APIs.'});
  }
  if(hits.length && !realHits.length){
    findings.push({ dim:'threat',sev:'ok', title:'PathClassLoader detectado (uso normal de Android)', desc:DYNAMIC_CODE_LOADING_SIGNATURES.find(s=>s.label==='PathClassLoader').desc});
  }
  return findings;
}
function renderLibraryFindings(hits, findings){
  if(!hits.size){
    findings.push({ dim:'threat',sev:'ok', title:'Sin librerías/SDKs de terceros conocidos detectados', desc:'Ni en las cadenas de código/manifiesto ni en los recursos analizados se han reconocido firmas de la lista curada de Vigía (no exhaustiva, un SDK nuevo o poco común puede no estar catalogado).'});
    return;
  }
  const byCat = {};
  for(const [name,cat] of hits) (byCat[cat] = byCat[cat]||[]).push(name);
  for(const cat of Object.keys(byCat)){
    const sev = (cat==='ads'||cat==='tracker') ? 'low' : 'ok';
    findings.push({sev, title:`${LIB_CAT_LABEL[cat]||cat}: ${byCat[cat].length}`, basic:`La app incluye componentes de terceros de tipo "${LIB_CAT_LABEL[cat]||cat}", que pueden recopilar datos de uso o mostrar anuncios.`, eli5:'Es como un electrodoméstico que trae piezas fabricadas por otras empresas dentro: no es raro, casi todas las apps las usan, pero conviene saber que están ahí porque a veces recogen datos de cómo usas la app.', desc: byCat[cat].join(', ')});
  }
}
function renderDomainFindings(domains, findings){
  if(!domains.length){
    findings.push({ dim:'threat',sev:'ok', title:'Sin dominios reconocibles extraídos del paquete', desc:'No se han encontrado cadenas con forma de dominio en las partes analizadas (extracción heurística, no exhaustiva).'});
    return;
  }
  const classified = domains.map(d=>({d, cat: classifyHost(d)}));
  const trackerDomains = classified.filter(c=>c.cat);
  const otherDomains = classified.filter(c=>!c.cat);
  if(trackerDomains.length){
    findings.push({sev:'low', dim:'privacy', title:`${trackerDomains.length} dominio(s) de rastreador/publicidad conocido(s)`, basic:'La app se conecta a servicios conocidos de seguimiento o publicidad.', eli5:'Es como si la app, además de hacer lo que promete, avisara en silencio a otras empresas de que la estás usando — muy común, pero significa que tu actividad no se queda solo entre tú y la app.', desc: trackerDomains.map(c=>`${c.d} (${c.cat})`).join(', ')});
  }
  findings.push({ dim:'threat',sev:'ok', title:`${domains.length} dominio(s) distintos encontrados en total`, desc: (otherDomains.length?otherDomains:classified).slice(0,40).map(c=>c.d).join(', ') + ((otherDomains.length||classified.length)>40?'…':'')});
}

/* ---- Parser DER/X.509 mínimo, para leer el certificado de firma clásico (v1) de un APK,
   embebido como PKCS#7 en META-INF/*.RSA|*.DSA|*.EC. No implementa ASN.1 completo: solo lo
   necesario para extraer emisor, sujeto, validez y serie de un certificado X.509. ---- */
function derLen(bytes, pos){
  if(pos>=bytes.length) return null;
  const b = bytes[pos];
  if(b < 0x80) return {len:b, next:pos+1};
  const n = b & 0x7f;
  if(n===0 || pos+1+n>bytes.length) return null;
  let len = 0;
  for(let i=0;i<n;i++) len = (len*256) + bytes[pos+1+i];
  return {len, next:pos+1+n};
}
function derChildren(bytes, start, end){
  const out = [];
  let pos = start;
  while(pos < end && pos < bytes.length){
    const tag = bytes[pos];
    const l = derLen(bytes, pos+1);
    if(!l || l.next+l.len>bytes.length) break;
    out.push({tag, contentStart:l.next, contentEnd:l.next+l.len, tlvStart:pos, tlvEnd:l.next+l.len});
    pos = l.next+l.len;
  }
  return out;
}
const OID_NAMES = {'2.5.4.3':'CN','2.5.4.10':'O','2.5.4.11':'OU','2.5.4.6':'C','2.5.4.7':'L','2.5.4.8':'ST'};
function derOid(bytes,start,end){
  if(end<=start) return '';
  let s = Math.floor(bytes[start]/40) + '.' + (bytes[start]%40);
  let val = 0;
  for(let i=start+1;i<end;i++){ val = (val*128) + (bytes[i]&0x7f); if(!(bytes[i]&0x80)){ s += '.'+val; val=0; } }
  return s;
}
function derText(bytes,start,end){
  try{ return new TextDecoder('utf-8').decode(bytes.slice(start,end)); }
  catch(e){ let s=''; for(let i=start;i<end;i++) s+=String.fromCharCode(bytes[i]); return s; }
}
function parseDN(bytes, seqTLV){
  const attrs = {};
  for(const rdn of derChildren(bytes, seqTLV.contentStart, seqTLV.contentEnd)){
    for(const ava of derChildren(bytes, rdn.contentStart, rdn.contentEnd)){
      const parts = derChildren(bytes, ava.contentStart, ava.contentEnd);
      if(parts.length<2) continue;
      const name = OID_NAMES[derOid(bytes, parts[0].contentStart, parts[0].contentEnd)];
      if(name) attrs[name] = derText(bytes, parts[1].contentStart, parts[1].contentEnd);
    }
  }
  return attrs;
}
function formatDN(attrs){
  return ['CN','O','OU','L','ST','C'].filter(k=>attrs[k]).map(k=>`${k}=${attrs[k]}`).join(', ') || '(sin datos legibles)';
}
function parseDerTime(bytes, tlv){
  const str = derText(bytes, tlv.contentStart, tlv.contentEnd);
  let y,mo,d,h,mi,s;
  if(tlv.tag===0x17){ const yy = parseInt(str.slice(0,2),10); y = yy + (yy<50?2000:1900); mo=str.slice(2,4); d=str.slice(4,6); h=str.slice(6,8); mi=str.slice(8,10); s=str.slice(10,12)||'00'; }
  else { y=str.slice(0,4); mo=str.slice(4,6); d=str.slice(6,8); h=str.slice(8,10); mi=str.slice(10,12); s=str.slice(12,14)||'00'; }
  return `${y}-${mo}-${d} ${h}:${mi}:${s} UTC`;
}
// Búsqueda por fuerza bruta de una estructura Certificate {TBSCertificate, AlgorithmIdentifier, BIT STRING}
// dentro del PKCS#7 SignedData del archivo de firma — evita tener que modelar todo el árbol ASN.1 del PKCS#7.
function findAndParseCertificate(bytes){
  for(let pos=0; pos<bytes.length-4; pos++){
    if(bytes[pos] !== 0x30) continue;
    const l = derLen(bytes, pos+1);
    if(!l || l.len < 150 || l.next+l.len > bytes.length) continue;
    const tlvEnd = l.next + l.len;
    const children = derChildren(bytes, l.next, tlvEnd);
    if(children.length !== 3 || children[0].tag!==0x30 || children[1].tag!==0x30 || children[2].tag!==0x03) continue;
    const tbs = derChildren(bytes, children[0].contentStart, children[0].contentEnd);
    let i=0;
    if(tbs[0] && tbs[0].tag===0xA0) i=1;
    if(!tbs[i] || tbs[i].tag!==0x02 || !tbs[i+1] || tbs[i+1].tag!==0x30 || !tbs[i+2] || tbs[i+2].tag!==0x30 || !tbs[i+3] || tbs[i+3].tag!==0x30 || !tbs[i+4] || tbs[i+4].tag!==0x30) continue;
    try{
      const issuer = parseDN(bytes, tbs[i+2]);
      const validity = derChildren(bytes, tbs[i+3].contentStart, tbs[i+3].contentEnd);
      if(validity.length<2) continue;
      const subject = parseDN(bytes, tbs[i+4]);
      const serialHex = Array.from(bytes.slice(tbs[i].contentStart, tbs[i].contentEnd)).map(b=>b.toString(16).padStart(2,'0')).join('');
      const issuerStr = formatDN(issuer), subjectStr = formatDN(subject);
      // v205-EXEC-01 (aditivo): SubjectPublicKeyInfo (tbs[i+5]) y OID del algoritmo de firma del certificado
      // (children[1]); no cambian ningún campo ya devuelto, solo se añaden para el módulo de Authenticode.
      const spkiTlv = tbs[i+5] && tbs[i+5].tag === 0x30 ? tbs[i+5] : null;
      let sigAlgOid = null;
      try{ const sa = derChildren(bytes, children[1].contentStart, children[1].contentEnd); if(sa[0] && sa[0].tag === 0x06) sigAlgOid = derOid(bytes, sa[0].contentStart, sa[0].contentEnd); }catch(_){ /* se deja null */ }
      return {
        start: pos, end: tlvEnd, issuer: issuerStr, subject: subjectStr, selfSigned: issuerStr===subjectStr,
        notBefore: parseDerTime(bytes, validity[0]), notAfter: parseDerTime(bytes, validity[1]), serialHex,
        isDebugCert: /android debug/i.test(subject.CN||''),
        subjectCN: subject.CN||'', subjectO: subject.O||'',
        spkiStart: spkiTlv ? spkiTlv.tlvStart : null, spkiEnd: spkiTlv ? spkiTlv.tlvEnd : null, sigAlgOid,
        issuerDN: issuer, subjectDN: subject
      };
    }catch(e){ continue; }
  }
  return null;
}

/* v198 — ALCANCE HONESTO DE LA FIRMA APK (documento, punto 3). hasApkSigBlockV2() sigue siendo lo que
   ya era en v197: una búsqueda de la cadena mágica "APK Sig Block 42" en la cola del archivo — detección
   ESTRUCTURAL/HEURÍSTICA de que el bloque de firma v2/v3/v4 EXISTE, no una verificación criptográfica de
   que las firmas que contiene sean válidas (eso exigiría reimplementar el formato binario completo del
   APK Signing Block y las cadenas de certificados v2/v3/v4, fuera del alcance de esta auditoría). Se
   mantiene el nombre por compatibilidad con el resto del archivo. */
/* v204-04: antes, hasApkSigBlockV2() solo detectaba la cadena mágica "APK Sig Block 42" y el hallazgo
   afirmaba sin más "v2/v3/v4" — sin haber inspeccionado un solo byte del contenido del bloque, y v4 NUNCA
   vive dentro de este bloque (usa un archivo .idsig separado, que ni siquiera se sube junto al APK en un
   análisis de un solo archivo). Ahora se intenta un parseo real y acotado de los pares ID-longitud-valor
   del bloque para distinguir v2 (ID 0x7109871a) de v3 (ID 0xf05368c0); si el parseo no cuadra (tamaños
   inconsistentes, bloque truncado…) se degrada limpiamente a "bloque detectado, esquema no identificado" —
   nunca se inventa v2/v3 sin haber visto su ID, y v4 nunca se asocia a este bloque. */
const APK_SIG_ID_V2 = 0x7109871a, APK_SIG_ID_V3 = 0xf05368c0;
// Búsqueda binaria exacta (byte a byte), NO por texto: derText()/TextDecoder('utf-8') puede colapsar o
// sustituir bytes en datos binarios arbitrarios (el bloque contiene firmas/certificados, no texto), así
// que un índice sacado de ahí no se correspondería con el offset real en bytes — imprescindible para la
// aritmética de tamaños que sigue.
function bytesIndexOfAscii(bytes, ascii, fromEnd){
  const pat = []; for(let i=0;i<ascii.length;i++) pat.push(ascii.charCodeAt(i));
  const start = fromEnd ? Math.max(0, bytes.length - fromEnd) : 0;
  for(let i = bytes.length - pat.length; i >= start; i--){
    let ok = true;
    for(let j = 0; j < pat.length; j++){ if(bytes[i+j] !== pat[j]){ ok = false; break; } }
    if(ok) return i;
  }
  return -1;
}
function detectApkSigningBlock(bytes){
  const tail = bytes.length > 262144 ? bytes.slice(bytes.length - 262144) : bytes;
  const magicPos = bytesIndexOfAscii(tail, 'APK Sig Block 42');
  if(magicPos === -1) return { present:false, v2:false, v3:false, idsFound:[], parseOk:false };
  const out = { present:true, v2:false, v3:false, idsFound:[], parseOk:false };
  try{
    const dv = new DataView(tail.buffer, tail.byteOffset, tail.byteLength);
    if(magicPos < 24) return out;
    const trailingSizeField = magicPos - 8;
    const sizeA = Number(dv.getBigUint64(trailingSizeField, true));
    if(!(sizeA > 8 && sizeA < tail.length)) return out; // valor no plausible: no se fuerza el parseo
    // v206-01 (bug real): según la especificación de AOSP, el tamaño del bloque (campo inicial = campo final) NO incluye
    // el propio campo inicial pero SÍ el campo final (8) y la magia (16): size = pares + 24. Por tanto el campo inicial
    // empieza en (campo final − size + 16). v205 calculaba (campo final − size), 16 bytes antes, así que en un APK real
    // el campo inicial «no coincidía» y nunca se identificaban los IDs v2/v3. Se prueban ambas convenciones: la de la
    // especificación primero, y la antigua (por compatibilidad con bloques generados con el criterio previo).
    let blockStart = -1, leadingSize = -1;
    for(const cand of [trailingSizeField - sizeA + 16, trailingSizeField - sizeA]){
      if(cand < 0 || cand + 8 > trailingSizeField) continue;
      const ls = Number(dv.getBigUint64(cand, true));
      if(ls === sizeA){ blockStart = cand; leadingSize = ls; break; }
    }
    if(blockStart < 0) return out; // los dos campos de tamaño deben coincidir; si no, no se fía
    let pos = blockStart + 8;
    const pairsEnd = trailingSizeField;
    let guard = 0;
    while(pos + 12 <= pairsEnd && guard++ < 200){
      const pairLen = Number(dv.getBigUint64(pos, true));
      if(pairLen < 4 || pos + 8 + pairLen > pairsEnd) break;
      const id = dv.getUint32(pos + 8, true);
      out.idsFound.push('0x' + id.toString(16));
      if(id === APK_SIG_ID_V2) out.v2 = true;
      if(id === APK_SIG_ID_V3) out.v3 = true;
      pos += 8 + pairLen;
    }
    out.parseOk = true;
  }catch(_){ /* se deja parseOk:false: bloque detectado, esquema no identificado */ }
  return out;
}
/* Cuatro conceptos que v197 mezclaba en el lenguaje de sus hallazgos, separados aquí explícitamente:
     1. Certificado v1 detectado/leído  — se ha encontrado y parseado un X.509 en META-INF/*.RSA|DSA|EC.
     2. APK Signing Block detectado     — se ha encontrado el bloque (por su cadena mágica) y, cuando se
        ha podido, de qué esquema v2/v3 es cada ID encontrado dentro (v204-04; nunca v4, que vive en un
        archivo .idsig separado, no en este bloque — ver detectApkSigningBlock()).
     3. Esquema de firma identificado   — cuál de los anteriores está presente (v1, v2 y/o v3, ambos, ninguno).
     4. Firma criptográficamente verificada — NINGUNO de los casos anteriores implica esto: Vigía no
        valida la firma PKCS#7 del v1 ni ninguna firma del bloque v2/v3. Este hallazgo lo dice siempre. */
function buildApkSignatureScopeFinding(sigBlock, hasV1Cert){
  const blockLabel = sigBlock && sigBlock.present ? (([sigBlock.v2?'v2':null, sigBlock.v3?'v3':null].filter(Boolean).join('/') || 'esquema no identificado') + ' (APK Signing Block)') : null;
  const schemes = [hasV1Cert?'v1 (JAR signing)':null, blockLabel].filter(Boolean);
  return { sev:'low', dim:'authenticity', id:'apk.signature_verification_scope', confidence:1,
    evidence:{ state:'not_verified', schemesDetected: schemes, v1CertParsed: !!hasV1Cert, sigBlockDetected: !!(sigBlock && sigBlock.present), sigBlockV2: !!(sigBlock&&sigBlock.v2), sigBlockV3: !!(sigBlock&&sigBlock.v3) },
    title:'Verificación criptográfica de la firma: no realizada por Vigía',
    basic:`Vigía ha identificado qué esquema(s) de firma están presentes (${schemes.length ? schemes.join(' y ') : 'ninguno detectado'}), y ha leído la estructura del certificado v1 si existe, pero NO ha comprobado matemáticamente que la firma sea criptográficamente válida sobre el contenido del APK.`,
    eli5:'Es la diferencia entre ver que un documento lleva un sello y comprobar de verdad, con la tinta y la plantilla oficial, que ese sello es auténtico: Vigía hace lo primero (identifica qué sellos hay y lee sus datos), no lo segundo.',
    desc:'Verificar realmente una firma APK exige reimplementar el formato binario completo del esquema (v1: validar la firma PKCS#7 sobre MANIFEST.MF y cada entrada del ZIP; v2/v3: parsear el APK Signing Block y validar sus firmas con las claves públicas embebidas), algo que esta auditoría no ha implementado. "Certificado leído" y "Signing Block detectado" son observaciones ESTRUCTURALES (presencia y, cuando se ha podido, el ID de esquema v2/v3 encontrado dentro), no una verificación de que la firma sea matemáticamente correcta ni de que el APK no se haya alterado tras firmarse. La firma v4 de Android no vive en este bloque (usa un archivo .idsig separado) y nunca se afirma ni se descarta a partir de aquí.' };
}
/* v206-01 — clasificación de la combinación de esquemas de firma APK (v1/v2/v3). «APK sin firma» SOLO si
   NO v1 AND NO v2 AND NO v3. v4 no se evalúa: usa un .idsig separado que un único archivo subido no incluye. */
function buildApkSignatureCombinationFinding(o){
  const v1 = !!o.hasV1, v2 = !!(o.sigBlock && o.sigBlock.v2), v3 = !!(o.sigBlock && o.sigBlock.v3);
  const blockPresent = !!(o.sigBlock && o.sigBlock.present);
  const schemes = [v1?'v1':null, v2?'v2':null, v3?'v3':null].filter(Boolean);
  const ev = { state: schemes.length ? 'detected' : (blockPresent ? 'partial' : 'not_detected'), v1, v2, v3, sigBlockPresent: blockPresent, metaInfPresent: !!o.metaInfPresent, v4:'not_evaluable' };
  const v4note = ' La firma v4 usa un archivo .idsig separado: no se afirma ni se descarta aquí.';
  if(!schemes.length && !blockPresent){
    return { sev:'high', dim:'authenticity', id:'apk.unsigned_no_scheme', confidence:0.8, evidence:ev,
      title:'No se detectó ningún esquema de firma APK (v1, v2 ni v3)',
      basic:'No se ha encontrado ni firma clásica (META-INF) ni bloque de firma moderno (v2/v3) en este archivo.',
      eli5:'Es como un documento oficial sin ningún sello de ningún tipo — puede estar mal generado o haber sido manipulado para borrar el rastro de quién lo firmó.',
      desc:'Se ha comprobado v1 (certificado en META-INF/*.RSA|DSA|EC)'+(o.metaInfPresent?', que NO está aunque existe una carpeta META-INF':', y la carpeta META-INF no existe')+', y el APK Signing Block (v2/v3), que tampoco aparece en los últimos 256 KB. Un APK sin ninguna firma no es instalable en Android de forma normal; indicador de paquete incompleto o manipulado.'+v4note };
  }
  if(!schemes.length && blockPresent){
    return { sev:'low', dim:'authenticity', id:'apk.signature_scheme_unidentified', confidence:0.6, evidence:ev,
      title:'Hay un APK Signing Block pero no se ha podido identificar su esquema (v2/v3)',
      basic:'Se detecta el contenedor de firma moderno, pero Vigía no ha podido leer qué esquema contiene.',
      eli5:'Se ve que hay un sello, pero no se ha podido leer de qué tipo es.',
      desc:'Análisis parcial: no se concluye que el APK esté sin firmar. No se ha verificado ninguna firma criptográficamente.'+v4note };
  }
  const label = schemes.join(' + ');
  let note;
  if(!v1 && (v2||v3)) note = 'Firma solo con esquema(s) moderno(s) y sin firma v1 en META-INF: es lo habitual en compilaciones recientes, no es una señal sospechosa por sí sola.';
  else if(v1 && !v2 && !v3) note = 'Solo firma v1 (clásica): compatible con compilaciones antiguas; indicador de empaquetado antiguo, no prueba de manipulación. Vigía no puede descartar que un bloque v2/v3 haya sido eliminado.';
  else note = 'Combinación habitual en apps que mantienen compatibilidad con versiones antiguas de Android.';
  return { sev: (v1 && !v2 && !v3) ? 'low' : 'ok', dim:'authenticity', id:'apk.signature_scheme_combination', confidence:0.9, evidence:ev,
    title:`Esquemas de firma detectados: ${label}`,
    basic:`Se han identificado estructuralmente los esquemas ${label}. ${note}`,
    eli5:'Se ve qué tipos de sello lleva la app; no se ha comprobado que ninguno sea auténtico.',
    desc:`${note} Detección ESTRUCTURAL (presencia): no es una verificación criptográfica.`+v4note };
}
function buildApkSigBlockAbsentFinding(){
  return { sev:'low', dim:'authenticity', id:'apk.sig_block_not_detected', confidence:0.7,
    evidence:{ state:'not_detected' },
    title:'No se ha encontrado evidencia de un APK Signing Block (v2/v3)',
    basic:'No se ha detectado el bloque de firma moderno v2/v3 de Android en este archivo. Esto no dice nada sobre v4: v4 usa un archivo ".idsig" separado, que no se analiza aquí.',
    eli5:'No se ha encontrado el sello nuevo — pero eso no dice nada por sí solo sobre el sello clásico, que se comprueba aparte, ni sobre un tercer sello que viviría en un archivo distinto que no se ha subido.',
    desc:'Esto NO significa que la app carezca de firma: el esquema v1 (JAR signing, comprobado por separado — ver el hallazgo del certificado) puede seguir presente y ser suficiente para que Android instale la app, especialmente en dispositivos o compilaciones antiguas. La búsqueda del bloque v2/v3 se ha limitado a los últimos 256 KB del archivo (donde se encuentra en un APK bien formado); un archivo con una estructura muy atípica podría no detectarse aquí sin que eso implique manipulación. Tampoco dice nada sobre v4, que usa un archivo .idsig separado no analizado aquí.' };
}


/* =========================================================================
   v198 — INVENTARIO DEX (documento "Mejoras del analizador de APK v197→v198", puntos 4 y 5).
   v197 procesaba silenciosamente solo los 4 primeros classes*.dex para TODO (librerías, dominios, carga
   dinámica): una app multidex con más de 4 archivos podía tener código relevante en el .dex nº 5 en
   adelante y Vigía nunca lo miraba, sin decirlo. Aquí se INVENTARÍAN todos los .dex (nombre + tamaño,
   siempre, es gratis: JSZip ya conoce el tamaño descomprimido sin necesitar leer el archivo) y se
   procesan (hash + cadenas) TODOS dentro de un presupuesto de bytes EXPLÍCITO y declarado — nunca un
   corte silencioso de "solo los N primeros". Cada entrada individual sigue protegida por
   zipEntryTooLarge() antes de descomprimirse (mismo criterio que ya usa el manifiesto/certificado/ARSC).
   ========================================================================= */
const MAX_DEX_STRING_SCAN_BYTES_PER_FILE = 6 * 1024 * 1024; // igual que v197 usaba para los 4 primeros; ahora se aplica a TODOS
const MAX_DEX_TOTAL_PROCESSED_BYTES = 120 * 1024 * 1024; // presupuesto GLOBAL de bytes leídos (hash+strings) para todos los .dex juntos
const MAX_DEX_LISTED_INDIVIDUALLY = 60; // más allá de esto, se agregan en un resumen para no inundar la interfaz

// Un .dex individual con más de este tamaño ya está cubierto por zipEntryTooLarge (100 MB, MAX_SINGLE_ZIP_ENTRY_BYTES);
// aquí solo se añade el presupuesto GLOBAL acumulado entre todos los .dex del mismo paquete.
async function inventoryDexFiles(zip, dexNames, opts){
  const items = [];
  let budgetLeft = MAX_DEX_TOTAL_PROCESSED_BYTES;
  for(const name of dexNames){
    const entry = zip.file(name);
    const declaredSize = (entry && entry._data && typeof entry._data.uncompressedSize === 'number') ? entry._data.uncompressedSize : null;
    const item = { name, sizeBytes: declaredSize, hash: null, hashStatus: 'unavailable', stringsStatus: 'unavailable', sampleStrings: [], stringsForHaystack: '', error: null };
    if(!entry){ item.error = 'entrada no encontrada en el ZIP'; items.push(item); continue; }
    if(zipEntryTooLarge(entry)){ item.hashStatus = 'skipped_size_limit'; item.stringsStatus = 'skipped_size_limit'; item.error = 'tamaño descomprimido anómalo (protección de bomba de descompresión)'; items.push(item); continue; }
    // v204-05: antes se comprobaba solo si el presupuesto YA estaba a 0 (agotado por archivos previos),
    // y se restaba del presupuesto DESPUÉS de leer — así que un .dex con un tamaño declarado mayor que el
    // presupuesto restante, pero todavía "grande sin ser anómalo" (bajo MAX_SINGLE_ZIP_ENTRY_BYTES), se leía
    // igualmente entero antes de que el presupuesto lo reflejara. Ahora se compara el tamaño DECLARADO de
    // esta entrada contra el presupuesto restante ANTES de llamar a entry.async(): si no cabe, no se lee.
    if(declaredSize == null){ item.hashStatus = 'unavailable'; item.stringsStatus = 'unavailable'; item.error = 'tamaño declarado de la entrada no disponible: no se ha leído por precaución (no se puede comprobar el presupuesto antes de leer)'; items.push(item); continue; }
    if(declaredSize > budgetLeft){ item.hashStatus = 'skipped_budget'; item.stringsStatus = 'skipped_budget'; item.error = `esta entrada (${(declaredSize/1024/1024).toFixed(1)} MB declarados) no cabe en el presupuesto global restante (${(budgetLeft/1024/1024).toFixed(1)} MB de ${(MAX_DEX_TOTAL_PROCESSED_BYTES/1024/1024)|0} MB entre todos los .dex del paquete): no se ha leído`; items.push(item); continue; }
    try{
      const buf = await entry.async('arraybuffer');
      const bytes = new Uint8Array(buf);
      budgetLeft -= bytes.length;
      // El SHA-256 cubre el DEX COMPLETO (no solo el fragmento usado para cadenas).
      item.hash = await sha256Hex(bytes);
      item.hashStatus = item.hash ? 'computed' : 'unavailable';
      try{ item.struct = parseDexStructure(bytes, { appPackage: opts && opts.appPackage }); }catch(e){ item.struct = { ok:false, state:'unavailable', anomalies:['error_de_parseo: ' + String(e && e.message || e).slice(0, 80)] }; }
      if(item.sizeBytes == null) item.sizeBytes = bytes.length;
      const scanBytes = bytes.length > MAX_DEX_STRING_SCAN_BYTES_PER_FILE ? bytes.slice(0, MAX_DEX_STRING_SCAN_BYTES_PER_FILE) : bytes;
      const strs = await extractStringsAsync(scanBytes, 6); // v213: fuera del hilo principal si es grande
      // v223: si el worker agotó el tiempo o falló, extractStringsAsync devuelve solo un prefijo acotado (cobertura parcial) y no repite todo en el hilo principal.
      item.stringsStatus = (bytes.length > MAX_DEX_STRING_SCAN_BYTES_PER_FILE || strs.vigiaCoverage === 'partial') ? 'partial_limit' : (strs.vigiaCoverage === 'cancelled' ? 'unavailable' : 'complete');
      item.stringsForHaystack = strs.join('\n');
      item.sampleStrings = [...new Set(strs)].filter(s=>/[a-zA-Z]{3}/.test(s)).slice(0, 6).map(s=>s.length>70?s.slice(0,70)+'…':s);
    }catch(e){ item.error = e && e.message ? e.message : 'error al leer/decodificar'; item.hashStatus='unavailable'; item.stringsStatus='unavailable'; }
    items.push(item);
  }
  return items;
}
const DEX_STATUS_LABEL = { computed:'calculado', complete:'completa', partial_limit:'parcial (límite de tamaño o de tiempo)', skipped_size_limit:'omitido (tamaño descomprimido anómalo)', skipped_budget:'omitido (presupuesto global agotado)', unavailable:'no disponible' };
function renderDexInventoryFindings(dexInventory, findings){
  if(!dexInventory.length) return;
  const limited = dexInventory.length > MAX_DEX_LISTED_INDIVIDUALLY;
  const rows = dexInventory.slice(0, MAX_DEX_LISTED_INDIVIDUALLY).map(d=>{
    const sizeTxt = d.sizeBytes!=null ? `${(d.sizeBytes/1024).toFixed(0)} KB` : '?';
    const hashTxt = d.hash ? d.hash.slice(0,16)+'…' : `sin hash (${DEX_STATUS_LABEL[d.hashStatus]||d.hashStatus})`;
    return `${d.name}: ${sizeTxt}, SHA-256 ${hashTxt}${d.stringsStatus!=='complete'?` [cadenas: ${DEX_STATUS_LABEL[d.stringsStatus]||d.stringsStatus}]`:''}`;
  });
  const skippedBudget = dexInventory.filter(d=>d.hashStatus==='skipped_budget').length;
  const skippedSize = dexInventory.filter(d=>d.hashStatus==='skipped_size_limit').length;
  findings.push({ sev:'ok', id:'apk.dex_inventory', confidence:1,
    evidence:{ count: dexInventory.length, dex: dexInventory.map(d=>({name:d.name, sizeBytes:d.sizeBytes, hash:d.hash, hashStatus:d.hashStatus, stringsStatus:d.stringsStatus, error:d.error})) },
    title:`${dexInventory.length} archivo(s) .dex inventariado(s)${skippedBudget||skippedSize?` (${skippedBudget+skippedSize} sin procesar por límites)`:''}`,
    desc: rows.join('\n') + (limited ? `\n… y ${dexInventory.length-MAX_DEX_LISTED_INDIVIDUALLY} más (inventariados internamente, no listados aquí por espacio).` : '')
      + (skippedBudget ? `\n\n${skippedBudget} archivo(s) no se han procesado (hash/cadenas) por el límite global de ${(MAX_DEX_TOTAL_PROCESSED_BYTES/1024/1024)|0} MB entre todos los .dex del paquete; su tamaño declarado sí se muestra.` : '')
      + (skippedSize ? `\n${skippedSize} archivo(s) omitido(s) por declarar un tamaño descomprimido anómalo (protección de bomba de descompresión).` : '') });
}

/* =========================================================================
   v206 FASE 4 — DEX ESTRUCTURAL (V206-05). Niveles de evidencia SEPARADOS y siempre explícitos:
     string        → el texto aparece en el DEX (lo que ya hacía Vigía): NO prueba uso.
     class_ref     → el tipo está en type_ids (referenciado).
     method_ref    → el método está en method_ids (referenciado: cualquier llamada o referencia lo crea).
     invoke        → una instrucción invoke-* de un método del propio bytecode apunta a él (barrido lineal del bytecode).
     class_defined → la app DEFINE una clase que extiende/implementa el tipo (p. ej. AccessibilityService, X509TrustManager).
   Un invoke prueba que EXISTE una llamada en el código, no que se ejecute en tiempo de ejecución ni con qué argumentos:
   Vigía no sigue flujos, no emula y no ejecuta nada. Todo el parseo está acotado (contadores, offsets y tiempo).
   ========================================================================= */
const DEX_LIMITS = Object.freeze({ maxStrings: 2000000, maxTypes: 200000, maxMethods: 300000, maxClasses: 200000, maxInsnUnitsPerDex: 40000000, maxMillisTotal: 9000, maxCallersPerApi: 40, maxNative: 300, maxReflectiveConst: 250000 });
// Catálogo. cls = descriptor Dalvik; m = nombre de método ('*' = cualquiera); perms = permisos Android relacionados (para correlación)
const DEX_API_CATALOG = [
  { cat:'dynamic_code', cls:'Ldalvik/system/DexClassLoader;', m:'*', label:'DexClassLoader', risk:'med' }, { cat:'dynamic_code', cls:'Ldalvik/system/InMemoryDexClassLoader;', m:'*', label:'InMemoryDexClassLoader', risk:'med' },
  { cat:'dynamic_code', cls:'Ldalvik/system/DexFile;', m:'*', label:'DexFile', risk:'med' }, { cat:'dynamic_code', cls:'Ldalvik/system/PathClassLoader;', m:'<init>', label:'PathClassLoader', risk:'low' },
  { cat:'dynamic_code', cls:'Ldalvik/system/BaseDexClassLoader;', m:'<init>', label:'BaseDexClassLoader', risk:'low' },
  { cat:'reflection', cls:'Ljava/lang/Class;', m:'forName', label:'Class.forName', risk:'low' }, { cat:'reflection', cls:'Ljava/lang/reflect/Method;', m:'invoke', label:'Method.invoke', risk:'low' },
  { cat:'reflection', cls:'Ljava/lang/Class;', m:'getDeclaredMethod', label:'Class.getDeclaredMethod', risk:'low' }, { cat:'reflection', cls:'Ljava/lang/ClassLoader;', m:'loadClass', label:'ClassLoader.loadClass', risk:'low' },
  { cat:'exec', cls:'Ljava/lang/Runtime;', m:'exec', label:'Runtime.exec', risk:'med' }, { cat:'exec', cls:'Ljava/lang/ProcessBuilder;', m:'start', label:'ProcessBuilder.start', risk:'med' }, { cat:'exec', cls:'Ljava/lang/ProcessBuilder;', m:'<init>', label:'ProcessBuilder', risk:'low' },
  { cat:'webview', cls:'Landroid/webkit/WebView;', m:'addJavascriptInterface', label:'WebView.addJavascriptInterface', risk:'med' }, { cat:'webview', cls:'Landroid/webkit/WebView;', m:'loadUrl', label:'WebView.loadUrl', risk:'low' },
  { cat:'webview', cls:'Landroid/webkit/WebView;', m:'evaluateJavascript', label:'WebView.evaluateJavascript', risk:'low' }, { cat:'webview', cls:'Landroid/webkit/WebSettings;', m:'setJavaScriptEnabled', label:'WebSettings.setJavaScriptEnabled', risk:'low' },
  { cat:'webview', cls:'Landroid/webkit/WebSettings;', m:'setAllowFileAccess', label:'WebSettings.setAllowFileAccess', risk:'low' }, { cat:'webview', cls:'Landroid/webkit/WebSettings;', m:'setAllowUniversalAccessFromFileURLs', label:'WebSettings.setAllowUniversalAccessFromFileURLs', risk:'med' },
  { cat:'jni', cls:'Ljava/lang/System;', m:'loadLibrary', label:'System.loadLibrary', risk:'low' }, { cat:'jni', cls:'Ljava/lang/System;', m:'load', label:'System.load', risk:'low' }, { cat:'jni', cls:'Ljava/lang/Runtime;', m:'loadLibrary', label:'Runtime.loadLibrary', risk:'low' },
  { cat:'sockets', cls:'Ljava/net/Socket;', m:'<init>', label:'Socket', risk:'low' }, { cat:'sockets', cls:'Ljava/net/ServerSocket;', m:'<init>', label:'ServerSocket', risk:'low' }, { cat:'sockets', cls:'Ljava/net/DatagramSocket;', m:'<init>', label:'DatagramSocket', risk:'low' },
  { cat:'sockets', cls:'Ljava/net/URL;', m:'openConnection', label:'URL.openConnection', risk:'low' }, { cat:'sockets', cls:'Ljava/net/HttpURLConnection;', m:'*', label:'HttpURLConnection', risk:'low' }, { cat:'sockets', cls:'Lokhttp3/OkHttpClient;', m:'*', label:'OkHttpClient', risk:'low' },
  { cat:'tls', cls:'Ljavax/net/ssl/HttpsURLConnection;', m:'setDefaultHostnameVerifier', label:'HttpsURLConnection.setDefaultHostnameVerifier', risk:'med' }, { cat:'tls', cls:'Ljavax/net/ssl/HttpsURLConnection;', m:'setHostnameVerifier', label:'HttpsURLConnection.setHostnameVerifier', risk:'med' },
  { cat:'tls', cls:'Ljavax/net/ssl/HttpsURLConnection;', m:'setSSLSocketFactory', label:'HttpsURLConnection.setSSLSocketFactory', risk:'low' }, { cat:'tls', cls:'Ljavax/net/ssl/SSLContext;', m:'init', label:'SSLContext.init', risk:'low' },
  { cat:'tls', cls:'Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;', m:'*', label:'AllowAllHostnameVerifier', risk:'med' }, { cat:'tls', cls:'Ljavax/net/ssl/X509TrustManager;', m:'*', label:'X509TrustManager', risk:'low' },
  { cat:'crypto', cls:'Ljavax/crypto/Cipher;', m:'getInstance', label:'Cipher.getInstance', risk:'ok' }, { cat:'crypto', cls:'Ljava/security/MessageDigest;', m:'getInstance', label:'MessageDigest.getInstance', risk:'ok' }, { cat:'crypto', cls:'Ljavax/crypto/spec/SecretKeySpec;', m:'<init>', label:'SecretKeySpec', risk:'ok' },
  { cat:'accessibility', cls:'Landroid/accessibilityservice/AccessibilityService;', m:'*', label:'AccessibilityService', risk:'low', perms:['android.permission.BIND_ACCESSIBILITY_SERVICE'] }, { cat:'accessibility', cls:'Landroid/accessibilityservice/AccessibilityService;', m:'performGlobalAction', label:'performGlobalAction', risk:'med', perms:['android.permission.BIND_ACCESSIBILITY_SERVICE'] },
  { cat:'accessibility', cls:'Landroid/accessibilityservice/AccessibilityService;', m:'dispatchGesture', label:'dispatchGesture', risk:'med', perms:['android.permission.BIND_ACCESSIBILITY_SERVICE'] }, { cat:'accessibility', cls:'Landroid/view/accessibility/AccessibilityNodeInfo;', m:'performAction', label:'AccessibilityNodeInfo.performAction', risk:'low', perms:['android.permission.BIND_ACCESSIBILITY_SERVICE'] },
  { cat:'sms', cls:'Landroid/telephony/SmsManager;', m:'sendTextMessage', label:'SmsManager.sendTextMessage', risk:'med', perms:['android.permission.SEND_SMS'] }, { cat:'sms', cls:'Landroid/telephony/SmsManager;', m:'sendMultipartTextMessage', label:'SmsManager.sendMultipartTextMessage', risk:'med', perms:['android.permission.SEND_SMS'] },
  { cat:'sms', cls:'Landroid/telephony/SmsManager;', m:'getDefault', label:'SmsManager.getDefault', risk:'low', perms:['android.permission.SEND_SMS'] }, { cat:'sms', cls:'Landroid/telephony/SmsMessage;', m:'createFromPdu', label:'SmsMessage.createFromPdu', risk:'med', perms:['android.permission.RECEIVE_SMS','android.permission.READ_SMS'] },
  { cat:'sms', cls:'Landroid/provider/Telephony$Sms;', m:'*', label:'Telephony.Sms', risk:'low', perms:['android.permission.READ_SMS'] },
  { cat:'contacts', cls:'Landroid/provider/ContactsContract$Contacts;', m:'*', label:'ContactsContract.Contacts', risk:'low', perms:['android.permission.READ_CONTACTS'] }, { cat:'contacts', cls:'Landroid/provider/ContactsContract$CommonDataKinds$Phone;', m:'*', label:'ContactsContract.CommonDataKinds.Phone', risk:'low', perms:['android.permission.READ_CONTACTS'] },
  { cat:'location', cls:'Landroid/location/LocationManager;', m:'getLastKnownLocation', label:'LocationManager.getLastKnownLocation', risk:'low', perms:['android.permission.ACCESS_FINE_LOCATION','android.permission.ACCESS_COARSE_LOCATION'] }, { cat:'location', cls:'Landroid/location/LocationManager;', m:'requestLocationUpdates', label:'LocationManager.requestLocationUpdates', risk:'low', perms:['android.permission.ACCESS_FINE_LOCATION','android.permission.ACCESS_COARSE_LOCATION'] },
  { cat:'location', cls:'Lcom/google/android/gms/location/FusedLocationProviderClient;', m:'*', label:'FusedLocationProviderClient', risk:'low', perms:['android.permission.ACCESS_FINE_LOCATION','android.permission.ACCESS_COARSE_LOCATION'] },
  { cat:'device_id', cls:'Landroid/telephony/TelephonyManager;', m:'getDeviceId', label:'TelephonyManager.getDeviceId', risk:'low', perms:['android.permission.READ_PHONE_STATE'] }, { cat:'device_id', cls:'Landroid/telephony/TelephonyManager;', m:'getImei', label:'TelephonyManager.getImei', risk:'low', perms:['android.permission.READ_PHONE_STATE'] },
  { cat:'device_id', cls:'Landroid/telephony/TelephonyManager;', m:'getSubscriberId', label:'TelephonyManager.getSubscriberId', risk:'low', perms:['android.permission.READ_PHONE_STATE'] }, { cat:'device_id', cls:'Landroid/telephony/TelephonyManager;', m:'getLine1Number', label:'TelephonyManager.getLine1Number', risk:'low', perms:['android.permission.READ_PHONE_STATE','android.permission.READ_PHONE_NUMBERS'] },
  { cat:'device_id', cls:'Landroid/os/Build;', m:'getSerial', label:'Build.getSerial', risk:'low', perms:['android.permission.READ_PHONE_STATE'] }, { cat:'device_id', cls:'Landroid/provider/Settings$Secure;', m:'getString', label:'Settings.Secure.getString (ANDROID_ID)', risk:'low' },
  { cat:'clipboard', cls:'Landroid/content/ClipboardManager;', m:'getPrimaryClip', label:'ClipboardManager.getPrimaryClip', risk:'low' }, { cat:'clipboard', cls:'Landroid/content/ClipboardManager;', m:'setPrimaryClip', label:'ClipboardManager.setPrimaryClip', risk:'low' },
  { cat:'overlay', cls:'Landroid/view/WindowManager;', m:'addView', label:'WindowManager.addView', risk:'low', perms:['android.permission.SYSTEM_ALERT_WINDOW'] },
  { cat:'package_manager', cls:'Landroid/content/pm/PackageManager;', m:'getInstalledPackages', label:'PackageManager.getInstalledPackages', risk:'low', perms:['android.permission.QUERY_ALL_PACKAGES'] }, { cat:'package_manager', cls:'Landroid/content/pm/PackageManager;', m:'getInstalledApplications', label:'PackageManager.getInstalledApplications', risk:'low', perms:['android.permission.QUERY_ALL_PACKAGES'] },
  { cat:'package_manager', cls:'Landroid/content/pm/PackageManager;', m:'setComponentEnabledSetting', label:'PackageManager.setComponentEnabledSetting', risk:'med' }, { cat:'package_manager', cls:'Landroid/content/pm/PackageInstaller;', m:'*', label:'PackageInstaller', risk:'low', perms:['android.permission.REQUEST_INSTALL_PACKAGES'] },
  { cat:'device_admin', cls:'Landroid/app/admin/DevicePolicyManager;', m:'lockNow', label:'DevicePolicyManager.lockNow', risk:'med', perms:['android.permission.BIND_DEVICE_ADMIN'] }, { cat:'device_admin', cls:'Landroid/app/admin/DevicePolicyManager;', m:'wipeData', label:'DevicePolicyManager.wipeData', risk:'med', perms:['android.permission.BIND_DEVICE_ADMIN'] },
  { cat:'device_admin', cls:'Landroid/app/admin/DevicePolicyManager;', m:'resetPassword', label:'DevicePolicyManager.resetPassword', risk:'med', perms:['android.permission.BIND_DEVICE_ADMIN'] }, { cat:'device_admin', cls:'Landroid/app/admin/DeviceAdminReceiver;', m:'*', label:'DeviceAdminReceiver', risk:'low', perms:['android.permission.BIND_DEVICE_ADMIN'] },
];
const DEX_SUBCLASS_CATALOG = [ // clases que la app DEFINE extendiendo/implementando estos tipos (class_defined)
  { cat:'accessibility', type:'Landroid/accessibilityservice/AccessibilityService;', label:'extiende AccessibilityService', risk:'low' }, { cat:'tls', type:'Ljavax/net/ssl/X509TrustManager;', label:'implementa X509TrustManager', risk:'low' },
  { cat:'tls', type:'Ljavax/net/ssl/HostnameVerifier;', label:'implementa HostnameVerifier', risk:'low' }, { cat:'device_admin', type:'Landroid/app/admin/DeviceAdminReceiver;', label:'extiende DeviceAdminReceiver', risk:'low' },
  { cat:'webview', type:'Landroid/webkit/WebViewClient;', label:'extiende WebViewClient', risk:'ok' }, { cat:'sms', type:'Landroid/content/BroadcastReceiver;', label:'extiende BroadcastReceiver', risk:'ok', informational:true },
];
const DEX_REFLECTIVE_NAMES = /^(dalvik\.system\.(DexClassLoader|InMemoryDexClassLoader|DexFile|PathClassLoader)|android\.telephony\.(SmsManager|TelephonyManager)|android\.accessibilityservice\.AccessibilityService|java\.lang\.(Runtime|ProcessBuilder)|android\.app\.admin\.DevicePolicyManager|android\.content\.pm\.PackageInstaller)$/;
// anchura (en unidades de 16 bits) de cada opcode Dalvik, para barrer el bytecode sin desalinearse
const DEX_OP_WIDTH = (() => { const w = new Uint8Array(256).fill(1); const set = (arr, n) => arr.forEach(op => { w[op] = n; }); const rng = (a, b) => { const r = []; for(let i = a; i <= b; i++) r.push(i); return r; };
  set([0x02,0x05,0x08,0x13,0x16,0x15,0x19,0x1a,0x1c,0x1f,0x20,0x22,0x23,0x29,0xfe,0xff], 2); set(rng(0x2d,0x31).concat(rng(0x32,0x37), rng(0x38,0x3d), rng(0x44,0x51), rng(0x52,0x5f), rng(0x60,0x6d), rng(0x90,0xaf), rng(0xd0,0xd7), rng(0xd8,0xe2)), 2);
  set([0x03,0x06,0x09,0x14,0x17,0x1b,0x24,0x25,0x26,0x2a,0x2b,0x2c,0xfc,0xfd], 3); set(rng(0x6e,0x72).concat(rng(0x74,0x78)), 3); set([0x18], 5); set([0xfa,0xfb], 4); return w; })();
function dexReadUleb(b, p, end){ let r = 0, shift = 0, n = 0; while(p < end && n < 5){ const v = b[p++]; r |= (v & 0x7f) << shift; n++; if(!(v & 0x80)) return [r >>> 0, p]; shift += 7; } return [null, p]; }
function parseDexStructure(bytes, opts){
  opts = opts || {}; const out = { ok:false, state:'unavailable', anomalies:[], version:null, counts:null, classRefs:new Map(), methodRefs:new Map(), defined:[], nativeMethods:[], reflective:new Map(), insnUnits:0, truncated:false, classesWithCode:0, invokeTotal:0 };
  const n = bytes.length; if(n < 112 || !(bytes[0] === 0x64 && bytes[1] === 0x65 && bytes[2] === 0x78 && bytes[3] === 0x0a)){ out.anomalies.push('cabecera_dex_invalida'); return out; }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, n); out.version = toLatin1String(bytes.subarray(4, 7));
  if(dv.getUint32(40, true) !== 0x12345678){ out.anomalies.push('endian_tag_invalido'); return out; } if(dv.getUint32(36, true) !== 0x70) out.anomalies.push('header_size_inesperado');
  const fileSize = dv.getUint32(32, true); if(fileSize !== n) out.anomalies.push(fileSize > n ? 'file_size_mayor_que_el_archivo' : 'file_size_menor_que_el_archivo');
  const T = { str:[dv.getUint32(56, true), dv.getUint32(60, true)], type:[dv.getUint32(64, true), dv.getUint32(68, true)], proto:[dv.getUint32(72, true), dv.getUint32(76, true)], field:[dv.getUint32(80, true), dv.getUint32(84, true)], meth:[dv.getUint32(88, true), dv.getUint32(92, true)], cls:[dv.getUint32(96, true), dv.getUint32(100, true)] };
  const sz = { str:4, type:4, proto:12, field:8, meth:8, cls:32 }; const cap = { str:DEX_LIMITS.maxStrings, type:DEX_LIMITS.maxTypes, proto:DEX_LIMITS.maxTypes, field:DEX_LIMITS.maxMethods, meth:DEX_LIMITS.maxMethods, cls:DEX_LIMITS.maxClasses };
  for(const k of Object.keys(T)){ const [c, o] = T[k]; if(c > cap[k]){ out.anomalies.push('demasiados_elementos_' + k); out.state = 'partial'; return out; } if(c && (o < 0x70 || o + c * sz[k] > n)){ out.anomalies.push('tabla_fuera_del_archivo_' + k); out.state = 'partial'; return out; } }
  out.counts = { strings:T.str[0], types:T.type[0], methods:T.meth[0], classes:T.cls[0], fields:T.field[0] };
  const strMemo = new Map(); const getStr = idx => { if(idx >= T.str[0]) return null; if(strMemo.has(idx)) return strMemo.get(idx); const off = dv.getUint32(T.str[1] + idx * 4, true); let v = null; if(off > 0 && off < n){ const [len, p] = dexReadUleb(bytes, off, n); if(len !== null && p < n){ let e = p; const lim = Math.min(n, p + Math.min(len * 3 + 3, 4096)); while(e < lim && bytes[e] !== 0) e++; v = new TextDecoder('utf-8').decode(bytes.subarray(p, e)); } } strMemo.set(idx, v); return v; };
  const typeDesc = i => { if(i >= T.type[0]) return null; return getStr(dv.getUint32(T.type[1] + i * 4, true)); };
  // índice del catálogo por «clase->método»
  const catByCls = new Map(); DEX_API_CATALOG.forEach((e, i) => { (catByCls.get(e.cls) || catByCls.set(e.cls, []).get(e.cls)).push(i); });
  const typeMask = new Int32Array(T.type[0]).fill(-1); const typeNames = new Array(T.type[0]);
  for(let i = 0; i < T.type[0]; i++){ const d = typeDesc(i); typeNames[i] = d; if(d && catByCls.has(d)) typeMask[i] = 1; }
  for(let i = 0; i < T.type[0]; i++){ if(typeMask[i] === 1){ out.classRefs.set(typeNames[i], true); } }
  const sensMask = new Int32Array(T.meth[0]).fill(-1); const methName = new Array(T.meth[0]); const methCls = new Int32Array(T.meth[0]);
  for(let i = 0; i < T.meth[0]; i++){ const p = T.meth[1] + i * 8; const ci = dv.getUint16(p, true); methCls[i] = ci; if(typeMask[ci] !== 1){ methName[i] = null; continue; } const nm = getStr(dv.getUint32(p + 4, true)); methName[i] = nm; const list = catByCls.get(typeNames[ci]);
    for(const li of list){ const e = DEX_API_CATALOG[li]; if(e.m === '*' || e.m === nm){ sensMask[i] = li; break; } } if(sensMask[i] >= 0){ const e = DEX_API_CATALOG[sensMask[i]]; const key = e.label; if(!out.methodRefs.has(key)) out.methodRefs.set(key, { cat:e.cat, label:e.label, risk:e.risk, perms:e.perms || [], idxs:[], invoke:0, callersApp:new Set(), callersLib:new Set(), callersUnk:new Set() }); out.methodRefs.get(key).idxs.push(i); } }
  const idxToRef = new Map(); for(const r of out.methodRefs.values()) r.idxs.forEach(i => idxToRef.set(i, r));
  // class_defs → subclases definidas, métodos nativos, barrido de bytecode
  const t0 = performance.now(); const appPrefix = opts.appPackage ? 'L' + String(opts.appPackage).replace(/\./g, '/') + '/' : null; const reflIdx = new Map(); let units = 0;
  const subByType = new Map(); DEX_SUBCLASS_CATALOG.forEach(e => { (subByType.get(e.type) || subByType.set(e.type, []).get(e.type)).push(e); });
  for(let c = 0; c < T.cls[0]; c++){
    if(performance.now() - t0 > DEX_LIMITS.maxMillisTotal / 2 || units > DEX_LIMITS.maxInsnUnitsPerDex){ out.truncated = true; out.anomalies.push('barrido_de_bytecode_truncado_por_limite'); break; }
    const p = T.cls[1] + c * 32; const ci = dv.getUint32(p, true), sup = dv.getUint32(p + 8, true), ifOff = dv.getUint32(p + 12, true), cdOff = dv.getUint32(p + 24, true); const cname = ci < T.type[0] ? typeNames[ci] : null; if(!cname) continue;
    const isApp = appPrefix ? cname.startsWith(appPrefix) : null;
    const supers = []; if(sup !== 0xFFFFFFFF && sup < T.type[0]) supers.push(typeNames[sup]);
    if(ifOff && ifOff + 4 <= n){ const ic = dv.getUint32(ifOff, true); for(let k = 0; k < Math.min(ic, 64) && ifOff + 4 + k * 2 + 2 <= n; k++){ const ti = dv.getUint16(ifOff + 4 + k * 2, true); if(ti < T.type[0]) supers.push(typeNames[ti]); } }
    for(const s of supers){ if(s && subByType.has(s)) for(const e of subByType.get(s)) out.defined.push({ cat:e.cat, label:e.label, risk:e.risk, informational:!!e.informational, cls:cname, app:isApp, type:s }); }
    if(!cdOff || cdOff >= n) continue;
    let q = cdOff; let r; const vals = []; for(let k = 0; k < 4; k++){ [r, q] = dexReadUleb(bytes, q, n); if(r === null){ break; } vals.push(r); } if(vals.length < 4) continue;
    const [sf, inf, dm, vm] = vals; if(sf + inf > 100000 || dm + vm > 100000){ out.anomalies.push('class_data_con_contadores_absurdos'); continue; }
    for(let k = 0; k < sf + inf; k++){ [r, q] = dexReadUleb(bytes, q, n); [r, q] = dexReadUleb(bytes, q, n); if(q >= n) break; }
    let mIdx = 0; for(let k = 0; k < dm + vm; k++){
      if(k === dm) mIdx = 0; let diff, af, co; [diff, q] = dexReadUleb(bytes, q, n); [af, q] = dexReadUleb(bytes, q, n); [co, q] = dexReadUleb(bytes, q, n); if(diff === null || af === null || co === null) break; mIdx += diff;
      if(af & 0x100){ if(out.nativeMethods.length < DEX_LIMITS.maxNative){ const nm = mIdx < T.meth[0] ? getStr(dv.getUint32(T.meth[1] + mIdx * 8 + 4, true)) : null; out.nativeMethods.push({ cls:cname, name:nm, app:isApp }); } }
      if(!co || co + 16 > n) continue;
      const nUnits = dv.getUint32(co + 12, true); if(nUnits === 0 || co + 16 + nUnits * 2 > n){ if(nUnits) out.anomalies.push('code_item_fuera_del_archivo'); continue; }
      out.classesWithCode++; let i = 0; const base = co + 16; const insn = u => dv.getUint16(base + u * 2, true);
      while(i < nUnits){
        const u0 = insn(i); const op = u0 & 0xff; let wd;
        if(op === 0x00 && (u0 >> 8) !== 0){ const hi = u0 >> 8; if(hi === 1 && i + 1 < nUnits) wd = insn(i + 1) * 2 + 4; else if(hi === 2 && i + 1 < nUnits) wd = insn(i + 1) * 4 + 2; else if(hi === 3 && i + 3 < nUnits){ const ew = insn(i + 1); const cnt = insn(i + 2) | (insn(i + 3) << 16); wd = Math.floor((ew * cnt + 1) / 2) + 4; } else wd = 1; }
        else wd = DEX_OP_WIDTH[op];
        if(i + wd > nUnits){ break; }
        if((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78) || op === 0xfa || op === 0xfb){ const mi = insn(i + 1); out.invokeTotal++; const ref = idxToRef.get(mi); if(ref){ ref.invoke++; const set = isApp === true ? ref.callersApp : (isApp === false ? ref.callersLib : ref.callersUnk); if(set.size < DEX_LIMITS.maxCallersPerApi) set.add(cname); } }
        else if((op === 0x1a || op === 0x1b) && reflIdx.size < DEX_LIMITS.maxReflectiveConst){ const si = op === 0x1a ? insn(i + 1) : (insn(i + 1) | (insn(i + 2) << 16)) >>> 0; reflIdx.set(si, (reflIdx.get(si) || 0) + 1); }
        i += wd; units += wd;
      }
    }
  }
  out.insnUnits = units;
  for(const [si, cnt] of reflIdx){ const s = getStr(si); if(s && s.length < 80 && DEX_REFLECTIVE_NAMES.test(s)) out.reflective.set(s, (out.reflective.get(s) || 0) + cnt); }
  out.ok = true; out.state = (out.truncated || out.anomalies.some(a => /fuera_del_archivo|truncado|absurdos/.test(a))) ? 'partial' : 'complete';
  return out;
}

/* ---- v206 fase 4: hallazgos estructurales DEX + correlación (permiso + API + clase + biblioteca nativa) ---- */
const DEX_CAT_LABEL = { dynamic_code:'Carga dinámica de código', reflection:'Reflexión', exec:'Ejecución de procesos/shell', webview:'WebView', jni:'JNI / código nativo', sockets:'Sockets/HTTP', tls:'TLS / validación de certificados', crypto:'Criptografía estándar', accessibility:'Accesibilidad', sms:'SMS', contacts:'Contactos', location:'Ubicación', device_id:'Identificadores del dispositivo', clipboard:'Portapapeles', overlay:'Superposición sobre otras apps', package_manager:'PackageManager / instalación', device_admin:'Administración del dispositivo' };
const DEX_REFLECTIVE_CAT = { 'dalvik.system.DexClassLoader':'dynamic_code', 'dalvik.system.InMemoryDexClassLoader':'dynamic_code', 'dalvik.system.DexFile':'dynamic_code', 'dalvik.system.PathClassLoader':'dynamic_code', 'android.telephony.SmsManager':'sms', 'android.telephony.TelephonyManager':'device_id', 'android.accessibilityservice.AccessibilityService':'accessibility', 'java.lang.Runtime':'exec', 'java.lang.ProcessBuilder':'exec', 'android.app.admin.DevicePolicyManager':'device_admin', 'android.content.pm.PackageInstaller':'package_manager' };
const DEX_LEVEL_RANK = { none:0, class_ref:1, method_ref:2, reflective_const:2, class_defined:3, invoke:4 };
const DEX_LEVEL_TEXT = { class_ref:'clase referenciada (type_ids)', method_ref:'método referenciado (method_ids), sin invocación en el bytecode analizado', reflective_const:'nombre de clase usado como constante en el código (típico de reflexión)', class_defined:'la app DEFINE una clase que la extiende/implementa', invoke:'invocación (invoke-*) encontrada en el bytecode' };
function aggregateDexStructures(dexInventory){
  const parsed = dexInventory.filter(d => d.struct && d.struct.ok); const cats = {};
  const cat = c => cats[c] || (cats[c] = { cat:c, level:'none', items:[], defined:[], reflective:[], classes:new Set(), risk:'ok', perms:new Set(), invokeApp:0, invokeLib:0, invokeUnk:0, callersApp:new Set(), callersLib:new Set() });
  const bump = (a, lvl) => { if(DEX_LEVEL_RANK[lvl] > DEX_LEVEL_RANK[a.level]) a.level = lvl; };
  const riskRank = { ok:0, low:1, med:2 };
  let nativeMethods = [], invokeTotal = 0, insnUnits = 0;
  for(const d of parsed){ const st = d.struct; invokeTotal += st.invokeTotal; insnUnits += st.insnUnits; st.nativeMethods.forEach(m => nativeMethods.push(m));
    for(const r of st.methodRefs.values()){ const a = cat(r.cat); const lvl = r.invoke > 0 ? 'invoke' : 'method_ref'; bump(a, lvl); let it = a.items.find(x => x.label === r.label); if(!it){ it = { label:r.label, risk:r.risk, level:'method_ref', invoke:0, app:0, lib:0, unk:0 }; a.items.push(it); } it.invoke += r.invoke; it.app += r.callersApp.size; it.lib += r.callersLib.size; it.unk += r.callersUnk.size; if(DEX_LEVEL_RANK[lvl] > DEX_LEVEL_RANK[it.level]) it.level = lvl; (r.perms || []).forEach(p => a.perms.add(p)); r.callersApp.forEach(c => a.callersApp.add(c)); r.callersLib.forEach(c => a.callersLib.add(c)); if(riskRank[r.risk] > riskRank[a.risk]) a.risk = r.risk; }
    for(const clsName of st.classRefs.keys()){ DEX_API_CATALOG.filter(e => e.cls === clsName).forEach(e => { const a = cat(e.cat); a.classes.add(e.label); if(!a.items.some(x => x.label === e.label) ) { bump(a, 'class_ref'); } (e.perms || []).forEach(p => a.perms.add(p)); }); }
    for(const df of st.defined){ if(df.informational) continue; const a = cat(df.cat); bump(a, 'class_defined'); a.defined.push(df); if(riskRank[df.risk] > riskRank[a.risk]) a.risk = df.risk; }
    for(const [s, cnt] of st.reflective){ const c = DEX_REFLECTIVE_CAT[s]; if(!c) continue; const a = cat(c); a.reflective.push({ name:s, count:cnt }); bump(a, 'reflective_const'); }
  }
  const allComplete = parsed.length > 0 && parsed.length === dexInventory.filter(d => d.hashStatus !== 'unavailable' || d.struct).length && parsed.every(d => d.struct.state === 'complete');
  return { parsed: parsed.length, total: dexInventory.length, allComplete, cats, nativeMethods, invokeTotal, insnUnits, anomalies: parsed.flatMap(d => d.struct.anomalies.map(a => `${d.name}: ${a}`)), failed: dexInventory.filter(d => !d.struct || !d.struct.ok).map(d => d.name) };
}
function buildDexStructuralFindings(dexInventory, ctx){
  const F = []; if(!dexInventory.length) return { findings:F, agg:null };
  const agg = aggregateDexStructures(dexInventory); const perms = ctx.permissions || new Set(); const declared = p => perms.has(p);
  if(agg.parsed === 0){ F.push({ sev:'low', id:'dex.struct_unavailable', confidence:1, evidence:{ state:'unavailable', failed: agg.failed.slice(0, 10) }, title:'Análisis estructural del DEX no disponible', basic:'Vigía no pudo interpretar la estructura de los .dex (solo se ha mirado texto).', eli5:'Solo se han leído palabras sueltas del código, no su estructura.', desc:`Los hallazgos por cadenas (más abajo) NO prueban uso de ninguna API. ${agg.failed.length ? 'Archivos no interpretables: ' + agg.failed.slice(0, 5).join(', ') + '.' : ''}` }); return { findings:F, agg }; }
  F.push({ sev: agg.allComplete ? 'ok' : 'low', id:'dex.struct_coverage', confidence:1, evidence:{ state: agg.allComplete ? 'complete' : 'partial', parsed:agg.parsed, total:agg.total, invokes:agg.invokeTotal, insnUnits:agg.insnUnits, anomalies:agg.anomalies.slice(0, 10), nativeMethods:agg.nativeMethods.length },
    title:`Análisis estructural DEX: ${agg.parsed}/${agg.total} archivo(s) interpretados, ${agg.invokeTotal} invocaciones revisadas`, basic:'Se ha leído la estructura real de los .dex (clases, métodos y llamadas), no solo su texto.', eli5:'En vez de buscar palabras sueltas, se ha leído el «índice» del código y las llamadas que hace.',
    desc:`Niveles de evidencia: cadena < clase referenciada < método referenciado < invocación en el bytecode. Una invocación prueba que la llamada EXISTE en el código, no que se ejecute ni con qué datos (Vigía no ejecuta ni emula).${agg.allComplete ? '' : ' Cobertura parcial: ' + (agg.anomalies.slice(0, 4).join('; ') || (agg.failed.length ? 'archivos no interpretables: ' + agg.failed.slice(0, 4).join(', ') : 'límite de barrido')) + '. La ausencia de un hallazgo NO descarta uso.'}` });
  const strong = [];
  for(const [c, a] of Object.entries(agg.cats)){
    if(a.level === 'none') continue; const lvlText = DEX_LEVEL_TEXT[a.level]; const appCallers = [...a.callersApp], libCallers = [...a.callersLib];
    const onlyLib = a.level === 'invoke' && appCallers.length === 0 && libCallers.length > 0 && !a.items.some(i => i.unk > 0);
    let sev = 'ok'; if(a.level === 'invoke') sev = a.risk === 'med' ? (onlyLib ? 'low' : 'med') : (a.risk === 'low' ? 'low' : 'ok'); else if(a.level === 'class_defined') sev = a.risk === 'ok' ? 'ok' : 'low'; else if(a.level === 'method_ref' || a.level === 'reflective_const') sev = a.risk === 'ok' ? 'ok' : 'low'; else sev = 'ok';
    const rows = a.items.map(i => `${i.label}: ${DEX_LEVEL_TEXT[i.level]}${i.invoke ? ` (×${i.invoke}${i.app ? `, ${i.app} clase(s) de la app` : ''}${i.lib ? `, ${i.lib} de librerías` : ''})` : ''}`);
    a.defined.slice(0, 4).forEach(df => rows.push(`${df.cls} ${df.label}${df.app === false ? ' (librería)' : df.app ? ' (app)' : ''}`)); a.reflective.slice(0, 4).forEach(r => rows.push(`constante «${r.name}» ×${r.count} en el código (${DEX_LEVEL_TEXT.reflective_const})`));
    const classOnly = [...a.classes].filter(l => !a.items.some(i => i.label === l)); if(classOnly.length && a.items.length === 0 && !a.defined.length) rows.push(`tipo referenciado: ${classOnly.slice(0, 5).join(', ')}`);
    F.push({ sev, dim: sev === 'ok' ? undefined : 'threat', id:'dex.struct_' + c, confidence: a.level === 'invoke' ? 0.75 : 0.5, evidenceGroup:'apk.cap.' + c,
      evidence:{ state:'detected', level:a.level, category:c, items:a.items.map(i => ({ label:i.label, level:i.level, invokes:i.invoke })), defined:a.defined.slice(0, 6).map(d => [d.cls, d.label]), reflective:a.reflective.slice(0, 6), callersApp:appCallers.slice(0, 8), callersLib:libCallers.slice(0, 8), onlyFromLibraries:onlyLib },
      title:`${DEX_CAT_LABEL[c] || c}: ${lvlText}${onlyLib ? ' (solo desde librerías de terceros)' : ''}`, basic:`El código de la app contiene ${a.level === 'invoke' ? 'llamadas reales' : 'referencias'} de la categoría «${DEX_CAT_LABEL[c] || c}».`, eli5: a.level === 'invoke' ? 'No es una palabra suelta: hay una instrucción que llama a esa herramienta. Eso dice que PUEDE usarla, no cuándo ni para qué.' : 'La herramienta aparece en el índice del código, pero no se ha visto ninguna llamada: es menos que usarla.',
      desc:`Nivel de evidencia más alto: ${lvlText}.\n${rows.slice(0, 12).join('\n')}${appCallers.length ? '\nLlamadores de la app: ' + appCallers.slice(0, 4).join(', ') : ''}${libCallers.length ? '\nLlamadores en librerías: ' + libCallers.slice(0, 4).join(', ') : ''}\nUso POTENCIAL: muchas apps legítimas contienen estas llamadas; Vigía no sigue el flujo de datos ni confirma que se ejecuten.` });
    // correlación permiso + API + clase (+ biblioteca nativa)
    const needPerms = [...a.perms]; const havePerms = needPerms.filter(declared);
    if((a.level === 'invoke' || a.level === 'class_defined') && (havePerms.length || (needPerms.length === 0 && false))){
      const medCat = ['sms','overlay','accessibility','device_admin','dynamic_code','exec','package_manager'].includes(c); const csev = (medCat && a.risk !== 'ok' && (appCallers.length || a.defined.some(d => d.app !== false) || a.items.some(i => i.unk))) ? 'med' : 'low';
      if(csev === 'med') strong.push(c);
      F.push({ sev:csev, dim:'privacy', id:'apk.correlation_' + c, confidence: ctx.permissionsInferred ? 0.4 : 0.6, evidenceGroup:'apk.cap.' + c, evidence:{ state:'detected', permissions:havePerms, api:a.items.map(i => i.label), level:a.level, classes:[...appCallers, ...a.defined.map(d => d.cls)].slice(0, 6), permissionsInferred: !!ctx.permissionsInferred },
        title:`Permiso + API + clase coinciden en «${DEX_CAT_LABEL[c] || c}»`, basic:`La app declara ${havePerms.map(p => p.replace('android.permission.', '')).join(', ')} y su código ${a.level === 'invoke' ? 'invoca' : 'define clases de'} la API correspondiente.`, eli5:'El permiso y la herramienta están los dos: sin el permiso la herramienta no funcionaría; con él, podría. No sabemos si lo hace.',
        desc:`Correlación estructural: permiso(s) ${havePerms.join(', ')} · ${a.level === 'invoke' ? 'invocación' : 'clase definida'} de ${a.items.map(i => i.label).concat(a.defined.map(d => d.label)).slice(0, 4).join(', ')}${appCallers.length ? ' desde ' + appCallers.slice(0, 2).join(', ') : ''}.${ctx.permissionsInferred ? ' Los permisos se han INFERIDO por texto del manifiesto (parser AXML no disponible): confianza reducida.' : ''} Indicador de capacidad, no prueba de abuso.` });
    }
  }
  // JNI ↔ bibliotecas nativas
  const jni = agg.cats.jni; const nat = ctx.nativeResult;
  if(jni && jni.level === 'invoke' && nat && nat.libs.some(l => l.state === 'parsed')){
    const sens = nat.sensitiveCats; const hasExec = sens.includes('exec') || sens.includes('debug_anti');
    F.push({ sev: hasExec ? 'med' : 'low', id:'apk.correlation_jni_native', confidence:0.55, evidenceGroup:'apk.cap.jni', evidence:{ state:'detected', libs: nat.libs.filter(l => l.state === 'parsed').map(l => l.path).slice(0, 8), nativeMethodsDefined: agg.nativeMethods.length, nativeSensitive: sens },
      title:`Java carga código nativo (loadLibrary) y el APK trae ${nat.libs.filter(l => l.state === 'parsed').length} biblioteca(s) .so${hasExec ? ' que importan funciones de ejecución/depuración' : ''}`, basic:'El código Java llama a System.loadLibrary y hay bibliotecas nativas dentro del paquete.', eli5:'La parte Java abre una caja de herramientas escrita en otro lenguaje; Vigía ha mirado qué herramientas piden esas cajas.',
      desc:`Métodos nativos declarados en el DEX: ${agg.nativeMethods.length}${agg.nativeMethods.length ? ' (p. ej. ' + agg.nativeMethods.slice(0, 3).map(m => (m.cls || '').replace(/^L|;$/g, '') + '.' + m.name).join(', ') + ')' : ''}. Categorías sensibles importadas por las .so: ${sens.join(', ') || 'ninguna'}. Vigía no desensambla ni sigue el flujo entre Java y nativo.` });
  }
  const bigCombo = strong.filter(c => ['accessibility','overlay','sms','dynamic_code','device_admin','package_manager'].includes(c));
  if(bigCombo.length >= 3) F.push({ sev:'high', dim:'threat', id:'apk.correlation_high_risk_combo', confidence:0.55, evidenceGroup:'apk.high_risk_combo', evidence:{ state:'detected', categories:bigCombo }, title:`Combinación de capacidades sensibles con permiso + API + clase: ${bigCombo.map(c => DEX_CAT_LABEL[c]).join(' · ')}`, basic:'Varias capacidades delicadas coinciden a la vez, cada una respaldada por permiso y por llamadas en el código.', eli5:'Una sola herramienta peligrosa puede ser legítima; varias a la vez, con sus permisos, es una combinación que conviene mirar con lupa.',
    desc:`Categorías con correlación estructural: ${bigCombo.join(', ')}. Es el perfil técnico que comparten ciertas familias de malware bancario/espía, pero también algunas apps legítimas (gestores de dispositivos, lanzadores, apps de accesibilidad). Es un indicador combinado; no un veredicto.` });
  return { findings:F, agg };
}
function applyDexStructToStringFindings(strFindings, dexStruct){
  const MAP = { 'dex.dynamic_code_loading':'dynamic_code', 'dex.dynamic_code_loading_with_network':'dynamic_code', 'dex.api_category_reflection':'reflection', 'dex.api_category_accessibility':'accessibility', 'dex.api_category_overlay':'overlay', 'dex.api_category_webview':'webview', 'dex.api_category_network_security':'tls', 'dex.api_category_crypto':'crypto', 'dex.api_category_device_identifier':'device_id', 'dex.api_category_sms_call':'sms', 'dex.api_category_location_camera_microphone':'location' };
  const agg = dexStruct && dexStruct.agg; if(!agg || !agg.parsed) return;
  for(const f of strFindings){ const c = MAP[f.id]; if(!c) continue; const a = agg.cats[c]; f.evidence = Object.assign({}, f.evidence, { level:'string' });
    if(a && a.level !== 'none'){ f.evidenceGroup = 'apk.cap.' + c; f.desc = (f.desc || '') + '\n\nNivel de evidencia: CADENA. Ver el hallazgo estructural de la misma categoría: confirma al menos «' + DEX_LEVEL_TEXT[a.level] + '».'; continue; }
    if(agg.allComplete){ // estructura completa y sin ninguna referencia: la cadena sola no es evidencia de uso
      f.evidence.level = 'string_only'; f.confidence = Math.min(f.confidence || 0.3, 0.2); f.evidenceGroup = 'apk.cap.' + c; if(f.sev === 'high' || f.sev === 'med') f.sev = 'low';
      f.desc = (f.desc || '') + '\n\nVigía ha leído la estructura completa del DEX y NO hay clase, método ni invocación asociados: la cadena aparece en el texto pero no como referencia de código (puede ser un literal, un nombre construido por reflexión o código muerto). Una cadena no es evidencia de uso; severidad reducida.'; }
    else f.desc = (f.desc || '') + '\n\nAnálisis estructural parcial: no se puede confirmar ni descartar que la cadena corresponda a una referencia real.'; }
}

/* =========================================================================
   v206 FASE 4 — BIBLIOTECAS NATIVAS DEL APK (V206-04). lib/<abi>/*.so se lee como ELF con el parser de la fase 2
   (parseElfDeep): nada se carga, ejecuta ni desensambla. Niveles de evidencia SEPARADOS:
     cadena encontrada → símbolo/import encontrado (tabla dinámica) → referencia estructural (DT_NEEDED, JNI export) → uso probable
   «Uso probable» solo se afirma con correlación (p. ej. Java llama a loadLibrary Y la .so importa la función); nunca por una
   cadena suelta. Si la .so no tiene section headers, los símbolos se declaran NO DISPONIBLES (no «sin imports»).
   ========================================================================= */
const APK_NATIVE_LIMITS = Object.freeze({ maxLibs: 80, maxLibBytes: 48*1024*1024, maxTotalBytes: 160*1024*1024, maxStringScan: 6*1024*1024, maxPayloadScan: 400, maxPayloadBytes: 8*1024*1024, maxPayloadTotal: 64*1024*1024 });
const APK_ABI_MACHINE = { 'arm64-v8a':{ machine:0xB7, cls:64 }, 'armeabi-v7a':{ machine:0x28, cls:32 }, 'armeabi':{ machine:0x28, cls:32 }, 'x86':{ machine:0x03, cls:32 }, 'x86_64':{ machine:0x3E, cls:64 }, 'mips':{ machine:0x08, cls:32 }, 'mips64':{ machine:0x08, cls:64 }, 'riscv64':{ machine:0xF3, cls:64 } };
const APK_NATIVE_IMPORT_CATS = {
  exec:         { label:'ejecución de procesos', sev:'low', syms:['system','popen','execve','execv','execvp','execl','execlp','execle','posix_spawn','fork','vfork'] },
  dyn_loading:  { label:'carga dinámica de bibliotecas', sev:'low', syms:['dlopen','dlsym','android_dlopen_ext'] },
  debug_anti:   { label:'depuración/inspección de procesos', sev:'low', syms:['ptrace','process_vm_readv','process_vm_writev'] },
  privilege:    { label:'privilegios', sev:'low', syms:['setuid','setgid','seteuid','setresuid','setreuid','chroot','capset'] },
  fs_perm:      { label:'permisos de archivos', sev:'ok', syms:['chmod','fchmod','chown','fchown'] },
  memory_prot:  { label:'protección de memoria (mmap/mprotect)', sev:'ok', syms:['mprotect','mmap','mmap64'] },
  network:      { label:'red', sev:'ok', syms:['socket','connect','bind','listen','accept','sendto','recvfrom','getaddrinfo','gethostbyname'] },
};
const APK_SYSTEM_LIBS = new Set(['libc.so','libm.so','libdl.so','liblog.so','libandroid.so','libz.so','libstdc++.so','libGLESv1_CM.so','libGLESv2.so','libGLESv3.so','libEGL.so','libOpenSLES.so','libjnigraphics.so','libvulkan.so','libmediandk.so','libnativewindow.so','libcamera2ndk.so','libaaudio.so','libbinder_ndk.so','libamidi.so','libneuralnetworks.so','libsync.so','libOpenMAXAL.so','libc++.so','libRS.so','libnativehelper.so']);
const APK_PRIVATE_LIBS = new Set(['libandroid_runtime.so','libcutils.so','libutils.so','libbinder.so','libart.so','libnativeloader.so','libhwui.so','libui.so','libgui.so','libssl.so','libcrypto.so']);
const APK_NATIVE_STRING_RE = /\/system\/(?:x?bin)\/su\b|\/sbin\/su\b|magisk|frida(?:-gadget|-server)?|xposed|\/proc\/self\/(?:maps|mem|status)|TracerPid|substrate/gi;
function apkSniffPayload(bytes){ const sig = detectMagicSignature(bytes.subarray(0, 16)); if(sig.type === 'ELF') return 'ELF'; if(sig.type === 'EXE') return 'PE/Windows'; if(sig.type === 'MACHO') return 'Mach-O'; if(sig.type === 'ZIP') return 'ZIP/APK'; if(bytes.length >= 8 && bytes[0] === 0x64 && bytes[1] === 0x65 && bytes[2] === 0x78 && bytes[3] === 0x0a) return 'DEX'; return null; }
async function analyzeApkNativeLibs(zip, names){
  const F = []; const L = APK_NATIVE_LIMITS; const res = { findings:F, libs:[], handled:false, sensitiveCats:[], payloads:[] };
  const libNames = names.filter(n => /^lib\/[^/]+\/[^/]+$/.test(n) && !zip.files[n].dir);
  if(libNames.length){
    res.handled = true; let budget = L.maxTotalBytes; let skipped = 0; const bundledByAbi = {}; libNames.forEach(n => { const [, abi, base] = n.split('/'); (bundledByAbi[abi] = bundledByAbi[abi] || new Set()).add(base); });
    for(const n of libNames){
      const [, abi, base] = n.split('/'); const entry = zip.file(n); const rec = { path:n, abi, name:base, state:'skipped', size:null };
      if(res.libs.length >= L.maxLibs){ skipped++; rec.state = 'skipped_limit'; res.libs.push(rec); continue; }
      const declared = (entry && entry._data && typeof entry._data.uncompressedSize === 'number') ? entry._data.uncompressedSize : null; rec.size = declared;
      if(!entry || zipEntryTooLarge(entry) || declared === null || declared > L.maxLibBytes || declared > budget){ rec.state = 'skipped_size'; skipped++; res.libs.push(rec); continue; }
      try{
        const bytes = new Uint8Array(await entry.async('arraybuffer')); budget -= bytes.length; rec.size = bytes.length;
        if(!/\.so(\.\d+)*$/i.test(base)){ const k = apkSniffPayload(bytes); rec.state = 'not_so'; rec.sniff = k; res.libs.push(rec); continue; }
        if(!(bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46)){ rec.state = 'not_elf'; rec.sniff = apkSniffPayload(bytes) || identifyArtifactType(bytes, base, '').label; res.libs.push(rec); continue; }
        const d = parseElfDeep(bytes); rec.deep = d; rec.state = d.state === 'unavailable' ? 'unreadable' : 'parsed'; rec.partial = d.state === 'partial' || d.anomalies.length > 0;
        if(rec.state === 'parsed'){
          rec.imports = new Set(d.dynsym.imports); rec.exports = d.dynsym.exports; rec.jni = d.dynsym.exports.filter(e => /^Java_/.test(e)); rec.hasJniOnLoad = d.dynsym.exports.includes('JNI_OnLoad') || d.dynsym.exports.includes('JNI_OnUnload');
          rec.nx = d.stack.present ? !d.stack.exec : null; rec.relro = d.relro.present ? (d.bindNow ? 'full' : 'partial') : 'none'; rec.symbols = d.dynsym.available;
          const txt = toLatin1String(bytes.subarray(0, Math.min(bytes.length, L.maxStringScan))); rec.strings = [...new Set((txt.match(APK_NATIVE_STRING_RE) || []).map(s => s.toLowerCase()))].slice(0, 8);
        }
        res.libs.push(rec);
      }catch(e){ rec.state = 'unreadable'; rec.error = String(e && e.message || e).slice(0, 80); res.libs.push(rec); }
    }
    const parsed = res.libs.filter(l => l.state === 'parsed');
    // --- inventario ---
    F.push({ sev: skipped ? 'low' : 'ok', id:'apk.native_libs_inventory', confidence:1, evidence:{ state: skipped ? 'partial' : 'complete', libs: libNames.length, parsed: parsed.length, skipped, abis:Object.keys(bundledByAbi) },
      title:`${libNames.length} archivo(s) nativo(s) en lib/ (${Object.keys(bundledByAbi).join(', ')}): ${parsed.length} analizado(s) como ELF${skipped ? `, ${skipped} sin analizar por límites` : ''}`, basic:'La app incluye código nativo; se ha leído la estructura ELF de cada biblioteca.', eli5:'Son piezas del programa ya traducidas al lenguaje del procesador; aquí se mira de qué están hechas por fuera, sin ejecutarlas.',
      desc: parsed.slice(0, 30).map(l => { const d = l.deep; return `${l.abi}/${l.name}: ELF${d.class}, ${ELF_MACHINE_NAMES[d.machine] || '0x' + d.machine.toString(16)}, ${(l.size / 1024) | 0} KB, NX ${l.nx === null ? '?' : (l.nx ? 'sí' : 'NO')}, RELRO ${l.relro}, símbolos ${l.symbols ? l.imports.size + ' imp/' + l.exports.length + ' exp' : 'no disponibles (sin section headers)'}${l.jni.length ? ', ' + l.jni.length + ' JNI' : ''}`; }).join('\n') + (parsed.length > 30 ? `\n… y ${parsed.length - 30} más.` : '') + (skipped ? `\n${skipped} sin analizar (límite de número/tamaño). Cobertura parcial; no equivale a «seguro».` : '') });
    // --- no ELF / carga camuflada ---
    const notElf = res.libs.filter(l => l.state === 'not_elf'); if(notElf.length) F.push({ sev:'med', dim:'threat', id:'apk.native_not_elf', confidence:0.85, evidence:{ state:'detected', files: notElf.map(l => [l.path, l.sniff]).slice(0, 10) }, title:`${notElf.length} archivo(s) «.so» que NO son ELF: ${notElf.slice(0, 2).map(l => l.name + (l.sniff ? ' (' + l.sniff + ')' : '')).join(', ')}`, basic:'Archivos con nombre de biblioteca nativa cuyo contenido es otra cosa.', eli5:'Una caja etiquetada «herramienta» que por dentro lleva algo distinto: si una app intenta cargarla como biblioteca, falla; pero también se usa para esconder datos o código.', desc:`${notElf.map(l => `${l.path} → ${l.sniff || 'formato desconocido'}`).slice(0, 6).join('\n')}\nAndroid no cargaría un archivo así con System.loadLibrary; suele ser camuflaje de un payload o un recurso mal nombrado.` });
    const oddNames = res.libs.filter(l => l.state === 'not_so'); if(oddNames.length && oddNames.some(l => l.sniff)) F.push({ sev:'med', dim:'threat', id:'apk.native_hidden_payload', confidence:0.75, evidence:{ state:'detected', files: oddNames.filter(l => l.sniff).map(l => [l.path, l.sniff]).slice(0, 10) }, title:`Archivo(s) en lib/ con extensión inusual cuyo contenido es ejecutable/código: ${oddNames.filter(l => l.sniff).slice(0, 2).map(l => l.name + ' (' + l.sniff + ')').join(', ')}`, basic:'Hay código dentro de lib/ con un nombre que no es una biblioteca.', eli5:'Una herramienta guardada en el cajón de las herramientas pero con otra etiqueta.', desc:`${oddNames.filter(l => l.sniff).map(l => `${l.path}: ${l.sniff}`).slice(0, 6).join('\n')}\nPuede ser un ejecutable auxiliar legítimo (p. ej. binarios empaquetados como libfoo.so) o un payload escondido.` });
    // --- ABI/arquitectura ---
    const abiBad = parsed.filter(l => { const exp = APK_ABI_MACHINE[l.abi]; return exp && (exp.machine !== l.deep.machine || exp.cls !== l.deep.class); });
    if(abiBad.length) F.push({ sev:'med', dim:'authenticity', id:'apk.native_abi_mismatch', confidence:0.85, evidence:{ state:'detected', files: abiBad.map(l => [l.path, l.deep.class, ELF_MACHINE_NAMES[l.deep.machine] || l.deep.machine]).slice(0, 10) }, title:`${abiBad.length} biblioteca(s) cuya arquitectura no coincide con su carpeta ABI`, basic:'Una .so está en la carpeta de una arquitectura pero fue compilada para otra.', eli5:'Una pieza de repuesto guardada en el cajón equivocado: no encajaría en ese dispositivo.', desc:`${abiBad.slice(0, 5).map(l => `${l.path} es ELF${l.deep.class} ${ELF_MACHINE_NAMES[l.deep.machine] || '?'}`).join('\n')}\nIncoherencia de empaquetado: puede ser un error de compilación o un binario colocado a mano.` });
    // --- endurecimiento ---
    const hard = parsed.filter(l => l.nx === false || l.relro === 'none' || (l.deep.loads || []).some(x => x.w && x.x)); const partialRelro = parsed.filter(l => l.relro === 'partial');
    F.push({ sev: hard.length ? ((parsed.some(l => l.nx === false)) ? 'med' : 'low') : 'ok', dim:'authenticity', id:'apk.native_hardening', confidence:0.85, evidenceGroup:'apk.native_hardening', evidence:{ state:'parsed', analyzed:parsed.length, noNx: parsed.filter(l => l.nx === false).map(l => l.path).slice(0, 8), noRelro: parsed.filter(l => l.relro === 'none').map(l => l.path).slice(0, 8), partialRelro: partialRelro.length, wxLoads: parsed.filter(l => (l.deep.loads || []).some(x => x.w && x.x)).map(l => l.path).slice(0, 8) },
      title: hard.length ? `Endurecimiento de las .so: ${hard.length} de ${parsed.length} con puntos a revisar` : `Endurecimiento de las .so: sin pila ejecutable ni RELRO ausente (${parsed.length} analizadas)`, basic: hard.length ? 'Algunas bibliotecas nativas carecen de protecciones modernas del compilador.' : 'Las bibliotecas nativas declaran las protecciones habituales.', eli5:'Los cinturones de seguridad de cada pieza nativa: que falten no la hace maliciosa, solo más fácil de atacar si tuviera un fallo.',
      desc:`${hard.slice(0, 6).map(l => `${l.path}: NX ${l.nx === null ? 'no determinable' : (l.nx ? 'sí' : 'NO')}, RELRO ${l.relro}${(l.deep.loads || []).some(x => x.w && x.x) ? ', segmento W+X' : ''}`).join('\n') || 'Sin incidencias.'}${partialRelro.length ? `\n${partialRelro.length} con RELRO parcial (sin BIND_NOW).` : ''}\nPIE no aplica a bibliotecas compartidas. Es lo que declaran las cabeceras ELF.` });
    // --- imports sensibles (símbolo/import encontrado, uso potencial) ---
    const catHits = {}; for(const l of parsed){ if(!l.symbols) continue; for(const [c, def] of Object.entries(APK_NATIVE_IMPORT_CATS)){ const hit = def.syms.filter(s => l.imports.has(s)); if(hit.length) (catHits[c] = catHits[c] || []).push({ lib:l.path, syms:hit }); } }
    for(const [c, list] of Object.entries(catHits)){ const def = APK_NATIVE_IMPORT_CATS[c]; if(def.sev === 'ok' && (c === 'memory_prot' || c === 'network' || c === 'fs_perm')){ continue; } res.sensitiveCats.push(c === 'dyn_loading' ? 'dyn_loading' : (c === 'debug_anti' ? 'debug_anti' : c));
      F.push({ sev:def.sev, dim:'threat', id:'apk.native_import_' + c, confidence:0.6, evidenceGroup:'apk.native_imports.' + c, evidence:{ state:'detected', level:'symbol_import', category:c, libs:list.slice(0, 10) }, title:`Import nativo de ${def.label}: ${[...new Set(list.flatMap(x => x.syms))].slice(0, 4).join(', ')} (${list.length} biblioteca(s))`, basic:`Las bibliotecas nativas declaran importar funciones de «${def.label}».`, eli5:'Ver una herramienta en la lista de la compra dice que el programa PUEDE usarla, no que lo haga.',
        desc:`Nivel de evidencia: símbolo importado (tabla dinámica ELF), no cadena. ${list.slice(0, 5).map(x => `${x.lib}: ${x.syms.join(', ')}`).join('\n')}\nUso POTENCIAL: Vigía no desensambla ni sigue el flujo; muchas bibliotecas legítimas (runtimes, motores de juegos, SDKs) importan estas funciones.` }); }
    const noSym = parsed.filter(l => !l.symbols); if(noSym.length) F.push({ sev:'low', id:'apk.native_symbols_unavailable', confidence:1, evidence:{ state:'unavailable', libs: noSym.map(l => l.path).slice(0, 10) }, title:`${noSym.length} biblioteca(s) sin section headers: símbolos no disponibles`, basic:'No se pueden leer sus imports/exports.', eli5:'La lista de herramientas de esa pieza no está a la vista, así que no se puede decir qué pide.', desc:`${noSym.slice(0, 5).map(l => l.path).join(', ')}. Vigía no reconstruye los símbolos desde DT_HASH/DT_GNU_HASH: «sin hallazgos de imports» NO equivale a «no importa nada».` });
    // --- strings (nivel más bajo) ---
    const strLibs = parsed.filter(l => l.strings && l.strings.length); if(strLibs.length) F.push({ sev:'low', id:'apk.native_strings', confidence:0.3, evidence:{ state:'detected', level:'string', libs: strLibs.map(l => [l.path, l.strings]).slice(0, 8) }, title:`Cadenas relacionadas con root/hooking/anti-depuración en ${strLibs.length} biblioteca(s): ${[...new Set(strLibs.flatMap(l => l.strings))].slice(0, 4).join(', ')}`, basic:'Aparecen textos típicos de comprobaciones de root, inyección o depuración.', eli5:'Palabras sueltas encontradas en el texto de la pieza: pueden ser parte de una defensa anti-trampas o de algo peor. Una palabra no prueba que se use.', desc:`${strLibs.slice(0, 5).map(l => `${l.path}: ${l.strings.join(', ')}`).join('\n')}\nNivel de evidencia: CADENA. Las apps de seguridad, juegos con anti-cheat y SDKs de protección contienen estos textos para DETECTAR esas herramientas.` });
    // --- JNI, rutas de búsqueda, dependencias ---
    const jniLibs = parsed.filter(l => l.jni.length || l.hasJniOnLoad); if(jniLibs.length) F.push({ sev:'ok', id:'apk.native_jni', confidence:0.9, evidence:{ state:'detected', libs: jniLibs.map(l => [l.path, l.jni.length, l.hasJniOnLoad]).slice(0, 10) }, title:`JNI: ${jniLibs.reduce((a, l) => a + l.jni.length, 0)} función(es) Java_* exportadas y ${jniLibs.filter(l => l.hasJniOnLoad).length} JNI_OnLoad en ${jniLibs.length} biblioteca(s)`, basic:'Las bibliotecas exponen funciones para ser llamadas desde Java.', eli5:'Son los enchufes por los que el código Java llama al código nativo.', desc:jniLibs.slice(0, 6).map(l => `${l.path}: ${l.jni.slice(0, 3).join(', ')}${l.jni.length > 3 ? '…' : ''}${l.hasJniOnLoad ? ' · JNI_OnLoad (registro dinámico posible)' : ''}`).join('\n') + '\nReferencia estructural; el registro dinámico con RegisterNatives no se puede ver sin desensamblar.' });
    const rp = parsed.filter(l => l.deep.rpath || l.deep.runpath); if(rp.length) F.push({ sev: rp.some(l => classifyElfRunpath(l.deep.rpath || l.deep.runpath).suspicious.length) ? 'med' : 'low', dim:'threat', id:'apk.native_search_paths', confidence:0.7, evidence:{ state:'detected', libs: rp.map(l => [l.path, l.deep.rpath || l.deep.runpath]).slice(0, 8) }, title:`${rp.length} biblioteca(s) con RPATH/RUNPATH propio`, basic:'Algunas .so indican dónde buscar sus dependencias.', eli5:'Dicen «busca mis herramientas en esta carpeta»: en Android es raro, porque las rutas dentro del APK no son escribibles; en una carpeta externa sí lo serían.', desc:rp.slice(0, 5).map(l => `${l.path}: ${l.deep.rpath || l.deep.runpath}`).join('\n') });
    const priv = new Set(), missing = []; for(const l of parsed){ for(const nd of (l.deep.needed || [])){ if(APK_PRIVATE_LIBS.has(nd)) priv.add(nd); else if(!APK_SYSTEM_LIBS.has(nd) && !(bundledByAbi[l.abi] && bundledByAbi[l.abi].has(nd))) missing.push([l.path, nd]); } }
    if(priv.size) F.push({ sev:'low', id:'apk.native_private_deps', confidence:0.6, evidence:{ state:'detected', libs:[...priv] }, title:`Dependencia de bibliotecas internas de Android no públicas: ${[...priv].slice(0, 4).join(', ')}`, basic:'Algunas .so usan bibliotecas del sistema que no forman parte del NDK público.', eli5:'Usan piezas internas del fabricante que no están pensadas para apps: suele indicar inspección o manipulación del sistema, aunque a veces es solo código antiguo.', desc:`Android restringe el acceso a estas bibliotecas desde la versión 7. Aparecen en herramientas de análisis, motores de juego antiguos y algunos SDK de protección.` });
    if(missing.length) F.push({ sev:'low', id:'apk.native_missing_dependency', confidence:0.5, evidence:{ state:'detected', missing: missing.slice(0, 12) }, title:`${missing.length} dependencia(s) nativa(s) que no están en el APK ni son del sistema`, basic:'Una .so pide otra biblioteca que no viene incluida.', eli5:'Una pieza que necesita otra que no está en la caja: puede venir de otro módulo o descargarse después.', desc:missing.slice(0, 6).map(([p, n]) => `${p} → ${n}`).join('\n') + '\nPuede ser un módulo dinámico (split APK) o una descarga posterior; no es concluyente.' });
  }
  // --- cargas escondidas en assets/ y res/raw/ (ELF/PE/DEX/ZIP con otra extensión) ---
  { const cand = names.filter(n => /^(assets|res\/raw)\//i.test(n) && !zip.files[n].dir); let bud = L.maxPayloadTotal, scanned = 0; const hits = []; let unscanned = 0;
    for(const n of cand){ if(scanned >= L.maxPayloadScan){ unscanned++; continue; } const entry = zip.file(n); const decl = (entry && entry._data && typeof entry._data.uncompressedSize === 'number') ? entry._data.uncompressedSize : null;
      if(decl === null || decl > L.maxPayloadBytes || decl > bud || zipEntryTooLarge(entry)){ unscanned++; continue; }
      try{ const b = new Uint8Array(await entry.async('arraybuffer')); bud -= b.length; scanned++; const k = apkSniffPayload(b); const ext = getExt(n); if(k && !(k === 'ELF' && ext === 'so') && !(k === 'DEX' && ext === 'dex') && !(k === 'ZIP/APK' && ['zip','jar','apk','obb','docx','xlsx','pptx','epub','odt'].includes(ext))) hits.push([n, k, b.length]); }catch(_){ unscanned++; } }
    res.payloads = hits;
    if(hits.length) F.push({ sev: hits.some(h => ['ELF','DEX','PE/Windows','Mach-O'].includes(h[1]) || h[1] === 'ZIP/APK') ? 'med' : 'low', dim:'threat', id:'apk.embedded_payloads', confidence:0.7, evidence:{ state:'detected', files:hits.slice(0, 12), scanned, unscanned },
      title:`${hits.length} archivo(s) de assets/res-raw cuyo contenido es código ejecutable o un paquete: ${hits.slice(0, 2).map(h => h[0].split('/').pop() + ' (' + h[1] + ')').join(', ')}`, basic:'Hay binarios o paquetes escondidos entre los recursos de la app.', eli5:'Programas guardados en el trastero de la app con otro nombre: algunas apps los usan para instalar módulos; el malware, para esconder la parte peligrosa.',
      desc:`${hits.slice(0, 8).map(h => `${h[0]}: ${h[1]} (${(h[2] / 1024) | 0} KB)`).join('\n')}\nSe identifica por la firma del contenido, no por el nombre. Escaneados ${scanned} archivos${unscanned ? `; ${unscanned} sin escanear por límites` : ''}. Indicador de carga posterior de código; no prueba intención.` });
    else if(unscanned) F.push({ sev:'low', id:'apk.embedded_payloads_partial', confidence:1, evidence:{ state:'partial', scanned, unscanned }, title:`Búsqueda de cargas escondidas parcial: ${unscanned} archivo(s) de assets/res-raw sin escanear por límites`, desc:'Cobertura parcial; no equivale a «sin cargas escondidas».' }); }
  return res;
}

/* Categorías de API sensible detectables por presencia de cadenas (documento, punto 4). Cada categoría
   es una lista de fragmentos LITERALES de descriptor de tipo/método Dalvik, elegidos para minimizar
   falsos positivos (nombres de clase/método completos, no palabras sueltas). dynamic_code_loading ya
   existía en v197 con su propia lógica (combinación con APIs de red) y NO se toca aquí. Para el resto:
   una única aparición se reporta siempre como "referencia encontrada" (severidad baja, sin combinar
   señales), NUNCA como "uso confirmado" — Vigía no sigue el flujo real del código. */
const DEX_API_CATEGORIES = {
  reflection: { label:'Reflexión (java.lang.reflect)', sev:'low',
    sigs:[{frag:'Ljava/lang/reflect/Method;', label:'java.lang.reflect.Method'}, {frag:'Ljava/lang/reflect/Field;', label:'java.lang.reflect.Field'},
          {frag:'Ljava/lang/reflect/Proxy;', label:'java.lang.reflect.Proxy'}, {frag:'Ljava/lang/Class;->forName', label:'Class.forName (carga de clases por nombre)'}],
    basic:'La app usa mecanismos de reflexión (leer o invocar código por nombre, en vez de referenciarlo directamente).', eli5:'Es como llamar a alguien buscando su nombre en una lista en vez de marcarlo directamente en la agenda: una forma indirecta y flexible de hacer las cosas, muy habitual en frameworks legítimos.' },
  accessibility: { label:'API de accesibilidad', sev:'low',
    sigs:[{frag:'Landroid/accessibilityservice/AccessibilityService;', label:'AccessibilityService'}, {frag:'Landroid/accessibilityservice/AccessibilityServiceInfo;', label:'AccessibilityServiceInfo'}, {frag:'Landroid/view/accessibility/AccessibilityManager;', label:'AccessibilityManager'}],
    basic:'La app contiene referencias a la API de accesibilidad de Android, pensada para lectores de pantalla y ayudas de accesibilidad, pero también un objetivo habitual de malware bancario para leer la pantalla y simular pulsaciones.', eli5:'Es la misma herramienta que usan las apps de accesibilidad legítimas para leer la pantalla a alguien con dificultad visual — y, por desgracia, la misma puerta que buscan algunos fraudes bancarios. Que exista la referencia no dice cuál de las dos es.' },
  overlay: { label:'Superposición sobre otras apps (overlay)', sev:'low',
    sigs:[{frag:'TYPE_APPLICATION_OVERLAY', label:'WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY'}, {frag:'TYPE_SYSTEM_ALERT', label:'WindowManager.LayoutParams.TYPE_SYSTEM_ALERT'}, {frag:'Landroid/view/WindowManager$LayoutParams;', label:'WindowManager.LayoutParams'}],
    basic:'La app contiene referencias a mecanismos para dibujar contenido por encima de otras apps.', eli5:'Es la técnica de las burbujas flotantes o los avisos que aparecen encima de cualquier app — útil para funciones legítimas (chat flotante) y también para pantallas falsas superpuestas que imitan otra app.' },
  webview: { label:'WebView con puente a JavaScript', sev:'low',
    sigs:[{frag:'Landroid/webkit/WebView;', label:'WebView'}, {frag:'addJavascriptInterface', label:'addJavascriptInterface (puente Java↔JavaScript)'}, {frag:'Landroid/webkit/JavascriptInterface;', label:'@JavascriptInterface'}],
    basic:'La app incluye un navegador embebido (WebView), en algunos casos con un puente que permite que páginas web ejecuten código Java de la app.', eli5:'Es como abrir una ventanita de navegador dentro de la propia app; si además esa ventanita tiene un "walkie-talkie" hacia el código Java (el puente JavaScript), una página cargada de forma insegura podría llegar a darle órdenes a la app.' },
  network_security: { label:'Posible desactivación manual de validación TLS', sev:'low',
    sigs:[{frag:'checkServerTrusted', label:'X509TrustManager.checkServerTrusted'}, {frag:'ALLOW_ALL_HOSTNAME_VERIFIER', label:'ALLOW_ALL_HOSTNAME_VERIFIER'}, {frag:'Ljavax/net/ssl/X509TrustManager;', label:'X509TrustManager'}],
    basic:'La app contiene referencias a las piezas que Android usa para comprobar certificados TLS, que también son las que se sobrescriben para desactivar esa comprobación.', eli5:'Es el mismo mecanismo que valida que un candado del navegador sea de verdad — que aparezca no significa que esté desactivado, pero es la pieza que habría que tocar para hacerlo.' },
  crypto: { label:'Uso de criptografía estándar', sev:'ok',
    sigs:[{frag:'Ljavax/crypto/Cipher;', label:'javax.crypto.Cipher'}, {frag:'Ljava/security/MessageDigest;', label:'java.security.MessageDigest'}, {frag:'Ljavax/crypto/spec/SecretKeySpec;', label:'SecretKeySpec'}],
    basic:'La app usa las APIs criptográficas estándar de Android/Java. Es extremadamente habitual (HTTPS, almacenamiento seguro, tokens…) y no es, por sí solo, una señal de nada.', eli5:'Es como usar un candado de una marca conocida: casi todas las apps lo hacen, para bien.' },
  device_identifier: { label:'Identificadores del dispositivo', sev:'low',
    sigs:[{frag:"getDeviceId", label:'TelephonyManager.getDeviceId (IMEI)'}, {frag:'getSubscriberId', label:'TelephonyManager.getSubscriberId (IMSI)'}, {frag:'getSimSerialNumber', label:'TelephonyManager.getSimSerialNumber'}, {frag:'Landroid/provider/Settings$Secure;', label:'Settings.Secure (puede incluir ANDROID_ID)'}, {frag:'com/google/android/gms/ads/identifier/AdvertisingIdClient', label:'AdvertisingIdClient (ID de publicidad)'}],
    basic:'La app contiene referencias a formas de leer identificadores del dispositivo o de la SIM.', eli5:'Son distintas "matrículas" que identifican el aparato o la tarjeta SIM; usarlas para publicidad o analítica es común, aunque algunos de estos identificadores requieren permisos especiales.' },
  sms_call: { label:'SMS / registro de llamadas', sev:'low',
    sigs:[{frag:'Landroid/telephony/SmsManager;', label:'SmsManager'}, {frag:'content://sms', label:'content://sms (proveedor de contenido de SMS)'}, {frag:'Landroid/provider/CallLog$Calls;', label:'CallLog.Calls'}, {frag:'getLine1Number', label:'TelephonyManager.getLine1Number'}],
    basic:'La app contiene referencias a la lectura o el envío de SMS, o al registro de llamadas.', eli5:'Son las piezas para leer o mandar mensajes de texto, o ver el historial de llamadas — funciones legítimas en apps de mensajería o de gestión de llamadas, y también un objetivo típico del fraude por SMS.' },
  location_camera_microphone: { label:'Ubicación, cámara o micrófono', sev:'low',
    sigs:[{frag:'Landroid/location/LocationManager;', label:'LocationManager'}, {frag:'com/google/android/gms/location/FusedLocationProviderClient', label:'FusedLocationProviderClient'}, {frag:'Landroid/hardware/Camera;', label:'Camera (API clásica)'}, {frag:'Landroid/hardware/camera2/CameraDevice;', label:'Camera2 (CameraDevice)'}, {frag:'Landroid/media/MediaRecorder;', label:'MediaRecorder'}, {frag:'Landroid/media/AudioRecord;', label:'AudioRecord'}],
    basic:'La app contiene referencias a APIs de ubicación, cámara o micrófono.', eli5:'Son los sensores más sensibles del móvil: dónde estás, lo que ve la cámara, lo que oye el micrófono. Usarlos es normal en muchísimas apps (mapas, videollamadas); lo relevante es si encaja con lo que la app dice hacer.' },
};
function findDexApiCategoryHits(haystack){
  const out = {};
  for(const [cat, def] of Object.entries(DEX_API_CATEGORIES)){
    const hits = def.sigs.filter(s=>haystack.includes(s.frag));
    if(hits.length) out[cat] = hits;
  }
  return out;
}
function buildDexApiCategoryFindings(haystack){
  const hitsByCat = findDexApiCategoryHits(haystack);
  const findings = [];
  for(const [cat, hits] of Object.entries(hitsByCat)){
    const def = DEX_API_CATEGORIES[cat];
    findings.push({ sev: def.sev, dim: def.sev==='ok'?undefined:'threat', id:`dex.api_category_${cat}`, confidence:0.35,
      evidence:{ category:cat, state:'detected', apis: hits.map(h=>h.label) },
      title:`${def.label}: referencia(s) encontrada(s) (${hits.map(h=>h.label).join(', ')})`,
      basic: def.basic,
      eli5: def.eli5,
      desc:`Detección por presencia de cadenas (descriptores de tipo/método Dalvik) en el código o los recursos del paquete, NO por análisis de flujo real: esto confirma que la referencia existe en el binario, no que la app la use de verdad, con qué frecuencia, ni con qué datos. Un framework, librería de terceros o el propio SDK de Android pueden incluir estas referencias sin que la app las ejercite. No se combina automáticamente con otras señales para subir la severidad.` });
  }
  return findings;
}


/* v198 — ESTADOS ESTRUCTURADOS DE COBERTURA (documento "Mejoras del analizador de APK v197→v198", punto 8).
   Cada pieza de evidencia declara de qué tipo es: 'structural' (parser AXML real, estructura fiel),
   'inferred_from_strings' (fallback por cadenas sueltas, sin garantía de estructura), 'not_available'
   (no se pudo obtener nada) o 'not_applicable'. buildManifestCoverageInfo() resume esto en un estado
   único ('complete' | 'partial' | 'unavailable') y en un bloque HTML visible desde el principio del
   resultado — no solo un hallazgo más entre otros, para que la limitación salte a la vista incluso en
   Modo Sencillo. */
const MANIFEST_COVERAGE_LABEL = { complete:'Completa', partial:'Parcial', unavailable:'No disponible' };
function buildManifestCoverageInfo(opts){
  const { manifestPresent, tooLarge, parseError, manifestInfo, permissionsInferred, packageInferred } = opts;
  let state, reasonHtml, notCovered = [];
  if(!manifestPresent){
    state = 'unavailable';
    reasonHtml = 'No se ha encontrado <code>AndroidManifest.xml</code> dentro del paquete.';
    notCovered = ['permisos', 'componentes (activities/services/receivers/providers)', 'flags de seguridad (debuggable, allowBackup, usesCleartextTraffic…)', 'deep links / App Links', 'reglas de backup'];
  } else if(tooLarge){
    state = 'unavailable';
    reasonHtml = 'El manifiesto declara un tamaño descomprimido anómalo: Vigía no lo ha abierto, por protección frente a "bombas de descompresión" (ver el hallazgo correspondiente).';
    notCovered = ['permisos', 'componentes', 'flags de seguridad', 'deep links / App Links', 'reglas de backup'];
  } else if(manifestInfo){
    state = 'complete';
    reasonHtml = 'El parser AXML estructural real ha interpretado el manifiesto binario completo: paquete, versión, SDKs, flags de seguridad, permisos, componentes (con <code>exported</code>/<code>permission</code>/intent-filters reales) y deep links proceden de la estructura, no de texto suelto.';
  } else {
    state = 'partial';
    reasonHtml = `<b>Manifiesto analizado parcialmente.</b> El parser AXML no ha podido interpretar estructuralmente el AndroidManifest.xml (motivo técnico: ${parseError ? escapeHtml(String(parseError)) : 'desconocido'}), así que Vigía ha recurrido a una extracción más básica: buscar texto suelto reconocible (nombres con forma de paquete, cadenas <code>android.permission.*</code>) en vez de leer la estructura binaria real. Este fallback por cadenas NO garantiza reconstruir correctamente la jerarquía, los namespaces, los atributos, los intent-filters, el estado <code>exported</code>, los permisos reales ni ningún otro campo: solo encuentra coincidencias de texto sueltas.`;
    notCovered = ['jerarquía y namespaces del árbol XML', 'componentes exportados y sus permisos reales', 'intent-filters y deep links', 'flags de seguridad (debuggable, testOnly, allowBackup, usesCleartextTraffic, Network Security Config)', 'reglas de backup/exfiltración (fullBackupContent, dataExtractionRules)', 'bloque <queries>'];
  }
  const originLine = state === 'partial'
    ? `${packageInferred ? 'El identificador de paquete' : ''}${packageInferred && permissionsInferred ? ' y los permisos' : (permissionsInferred ? 'Los permisos' : '')} mostrados más abajo, si aparecen, están <b>inferidos por búsqueda de texto</b> (sin garantía de exactitud), no leídos de la estructura real.`
    : '';
  const html = `<div class="result-block" data-manifest-coverage="${state}">
    <h3>Cobertura del análisis del manifiesto: <span style="color:var(--text);">${MANIFEST_COVERAGE_LABEL[state]}</span></h3>
    <p class="hint">${reasonHtml}</p>
    ${notCovered.length ? `<p class="hint">Sin cobertura en este análisis: ${notCovered.join(', ')}.</p>` : ''}
    ${originLine ? `<p class="hint">${originLine}</p>` : ''}
  </div>`;
  return { state, html, permissionsInferred: state === 'partial' && permissionsInferred, packageInferred: state === 'partial' && packageInferred };
}


/* v198 — ALCANCE DE INSTALACIÓN DIVIDIDA (split APK / App Bundle) — documento, punto 7. Un Android App
   Bundle se instala como VARIOS archivos .apk (un "base" + splits de arquitectura/densidad/idioma/
   características); herramientas como "APK Extractor" dejan esos splits como ficheros .apk sueltos, cada
   uno perfectamente válido por sí mismo pero SIN representar la app completa. Vigía solo puede leer el
   único archivo recibido: nunca afirma que sea "toda la app" cuando hay señales de que es un split o de
   que su base necesita splits adicionales. Vigía tampoco intenta correlacionar varios archivos entre sí:
   el selector de archivo del formulario admite uno cada vez.
   Señales usadas, de más a menos fiable: (1) atributo estructural android:split del manifiesto (el propio
   Android exige este atributo en cada split: es lo más fiable); (2) atributo estructural isSplitRequired
   en un APK que NO es split (indica que es la base y depende de otros); (3) nombre del archivo recibido
   (convención de bundletool/Play: base.apk, split_config.<qualifier>.apk, config.<qualifier>.apk,
   standalone-<abi>.apk); (4) si el manifiesto no se pudo parsear estructuralmente, una búsqueda de texto
   más débil sobre las cadenas ya extraídas (marcada explícitamente como inferida). */
const SPLIT_QUALIFIER_RE = /^(arm64[_-]v8a|armeabi[_-]v7a|armeabi|x86_64|x86|mips64|mips|xxxhdpi|xxhdpi|xhdpi|hdpi|mdpi|ldpi|nodpi|tvdpi|anydpi)$/i;
function classifySplitApkFilename(name){
  const base = String(name||'').replace(/\.apk$/i, '');
  let m = /^(split_config|split|config)[._-](.+)$/i.exec(base);
  if(m) return { isSplit: true, source: 'filename', kind: m[1].toLowerCase(), qualifier: m[2] };
  if(/^base$/i.test(base)) return { isSplit: false, isBaseNamed: true };
  m = /^standalone[._-](.+)$/i.exec(base);
  if(m && SPLIT_QUALIFIER_RE.test(m[1])) return { isSplit: true, source: 'filename', kind: 'standalone', qualifier: m[1] };
  m = /[._-]([a-z0-9_]+)$/i.exec(base);
  if(m && SPLIT_QUALIFIER_RE.test(m[1])) return { isSplit: true, source: 'filename', kind: 'qualifier-suffix', qualifier: m[1] };
  return { isSplit: false };
}
function classifySplitApkScope(opts){
  const { manifestEl, manifestInfo, fileName, fallbackStrings } = opts;
  const fn = classifySplitApkFilename(fileName);
  if(manifestEl){
    const splitAttr = axmlGetAttr(manifestEl, 'split');
    if(splitAttr){
      return { scope: 'split', source: 'manifest_attribute', splitName: String(splitAttr), qualifierGuess: fn.qualifier || null };
    }
    if(axmlGetAttr(manifestEl, 'isSplitRequired') === true){
      return { scope: 'base_requires_splits', source: 'manifest_attribute', splitName: null, qualifierGuess: null };
    }
  }
  if(fn.isSplit) return { scope: 'split', source: 'filename', splitName: fn.qualifier ? `${fn.kind}.${fn.qualifier}` : fn.kind, qualifierGuess: fn.qualifier || null };
  if(!manifestInfo && Array.isArray(fallbackStrings)){
    const hit = fallbackStrings.find(s => /^(split_config|config)\.[a-z0-9_]+$/i.test(s));
    if(hit) return { scope: 'split', source: 'inferred_from_strings', splitName: hit, qualifierGuess: null };
  }
  return { scope: 'monolithic', source: fn.isBaseNamed ? 'filename' : 'none', splitName: null, qualifierGuess: null };
}
function buildSplitApkSection(info){
  const STATE_LABEL = { split: 'Split de una instalación dividida', base_requires_splits: 'Base que requiere splits adicionales', monolithic: 'Sin señales de instalación dividida' };
  let sev = 'ok', title, basic, eli5, desc;
  if(info.scope === 'split'){
    sev = 'low';
    title = `Este archivo parece ser un split (${info.splitName || 'sin nombre identificado'}), no la app completa`;
    basic = 'El archivo analizado tiene las características de un fragmento de una instalación dividida (Android App Bundle): un paquete de arquitectura, idioma o densidad de pantalla concreta, no la aplicación completa.';
    eli5 = 'Es como analizar solo un capítulo de un libro repartido en varios tomos: lo que se dice de este capítulo es cierto, pero no se puede juzgar el libro entero por él.';
    desc = `Señal: ${info.source === 'manifest_attribute' ? `atributo estructural android:split="${escapeHtml(info.splitName||'')}" del manifiesto (fiable)` : info.source === 'filename' ? `nombre del archivo recibido (heurístico: convención de nombres de bundletool/Play)` : `texto inferido en el manifiesto sin estructura completa (menos fiable)`}. Permisos, componentes, código y recursos del resto de la instalación (el APK base y otros splits) NO están en este archivo y no se han podido analizar. Alcance de este informe: el archivo analizado, no necesariamente la aplicación completa. Vigía analiza un archivo cada vez: no se pueden cruzar varios splits entre sí en este análisis.`;
  } else if(info.scope === 'base_requires_splits'){
    sev = 'low';
    title = 'Este APK declara que necesita splits adicionales para funcionar completamente';
    basic = 'El manifiesto indica que esta es la base de una instalación dividida: por sí sola puede no incluir todo el código, recursos o permisos de la app final tal como llega al dispositivo.';
    eli5 = 'Es como tener las tapas y el índice de un libro, pero sin varios de sus capítulos: hacen falta las otras partes para tener la obra completa.';
    desc = 'Señal: atributo estructural android:isSplitRequired="true" en el elemento <manifest> (fiable). Los splits adicionales (de arquitectura, idioma, densidad o características bajo demanda) no están en este archivo. Alcance de este informe: el archivo analizado, no necesariamente la aplicación completa tal y como se instalaría en un dispositivo.';
  } else {
    title = 'Sin señales de instalación dividida (split APK / App Bundle)';
    basic = 'No se han encontrado indicios de que este archivo sea un fragmento de una instalación dividida ni de que declare necesitar splits adicionales.';
    eli5 = 'Nada indica que falten "capítulos": se ha analizado el archivo tal como ha llegado.';
    desc = 'Sin atributo android:split, sin android:isSplitRequired="true" y sin un nombre de archivo con forma de split conocida (split_config.*, config.*, standalone-<abi>). Esto no descarta con certeza absoluta un formato de split no cubierto por esta heurística; el alcance de este informe sigue siendo el archivo analizado.';
  }
  const finding = { sev, dim: sev==='ok'?undefined:'authenticity', id: 'apk.split_apk_scope', confidence: info.source==='manifest_attribute' ? 0.95 : (info.source==='filename' ? 0.6 : 0.35), evidence: Object.assign({ state: info.scope === 'monolithic' ? 'not_detected' : 'detected', source: info.source }, info), title, basic, eli5, desc };
  const html = `<div class="result-block" data-split-apk-scope="${info.scope}">
    <h3>Alcance: ¿archivo completo o parte de una instalación dividida?</h3>
    <p class="hint"><b>${STATE_LABEL[info.scope]}.</b> ${basic}</p>
  </div>`;
  return { finding, html };
}

async function analyzeApkFileCore(zipCtx, file, opts){
  opts = opts || {};   // v221: { skipExternal } (comparación local: nada sale del dispositivo) · { checkAppLinks } (opt-in: assetlinks.json)
  await ensureJSZip();
  const fileBytes = new Uint8Array(await file.arrayBuffer());
  const zip = vigiaBoundZip(await JSZip.loadAsync(fileBytes), zipCtx);
  const findings = [];
  const names = Object.keys(zip.files);
  let packageName = '', permissions = new Set(), manifestStrings = [], manifestInfo = null;
  let manifestEl = null, manifestTooLarge = false, manifestParseError = null, manifestPresent = false, packageInferred = false, permissionsInferred = false;

  const manifestEntry = zip.file('AndroidManifest.xml');
  manifestPresent = !!manifestEntry;
  if(manifestEntry && zipEntryTooLarge(manifestEntry)){
    manifestTooLarge = true;
    findings.push({ dim:'threat',sev:'high', title:'AndroidManifest.xml con tamaño descomprimido anómalo', basic:'Un archivo interno clave declara un tamaño imposible de grande, un truco típico para saturar quien intenta abrirlo.', eli5:'Es como una maleta que en la etiqueta pesa 2 kilos pero, si la abrieras, pesaría toneladas — por eso Vigía ni siquiera intenta abrirla, y el simple hecho de que mienta sobre su tamaño ya es sospechoso.', desc:'Esta entrada declara, sin necesidad de descomprimirla, un tamaño real muy por encima de lo esperado para un manifiesto de Android. Vigía no la descomprime para no agotar memoria; es en sí misma una señal de "bomba de descompresión" (zip bomb).'});
  } else if(manifestEntry){
    const buf = await manifestEntry.async('arraybuffer');
    // Parser AXML real (estructural) primero: da package/versionCode/versionName/minSdk/targetSdk/
    // debuggable/testOnly/allowBackup/usesCleartextTraffic/networkSecurityConfig/permisos/componentes
    // con sus atributos exported/permission e intent-filters reales, no solo cadenas sueltas.
    try{
      const { tree } = parseAxml(buf);
      manifestInfo = extractManifestInfo(tree);
      manifestEl = axmlChildren(tree, 'manifest')[0] || null; // v198: se conserva para leer android:split/isSplitRequired (alcance de instalación dividida)
      packageName = manifestInfo.package || '';
      (manifestInfo.permissions||[]).forEach(p=>permissions.add(p));
    } catch(e){
      // Fallback: si el binario no sigue el formato esperado (variante rara, AAPT2 con
      // compresión/alineación atípica, o archivo corrupto), no perdemos toda la señal:
      // se recurre a la extracción por cadenas anterior, y se avisa explícitamente
      // de que en este caso el análisis es más limitado (sin exported/intent-filters reales).
      manifestParseError = e.message;
      manifestStrings = await extractStringsAsync(buf, 5); // v213
      for(const s of manifestStrings){
        if(/^android\.permission\.[A-Z_]+$/.test(s)){ permissions.add(s); permissionsInferred = true; }
        if(!packageName && /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,}$/i.test(s) && !s.startsWith('android.') && !s.includes('schemas.android')){ packageName = s; packageInferred = true; }
      }
    }
  }
  const manifestCoverage = buildManifestCoverageInfo({ manifestPresent, tooLarge: manifestTooLarge, parseError: manifestParseError, manifestInfo, permissionsInferred, packageInferred });
  // v198: banner de cobertura SIEMPRE presente (no solo un hallazgo más entre otros) — visible desde el
  // principio del resultado, en Modo Sencillo y Avanzado, con el motivo técnico si el análisis es parcial.
  if(manifestCoverage.state === 'partial') findings.push({sev:'low', id:'manifest.coverage_partial', confidence:1, evidence:{state:'inferred_from_strings', reason:manifestParseError}, title:'No se pudo interpretar la estructura completa del manifiesto', basic:'El archivo AndroidManifest.xml no sigue el formato binario estándar esperado, así que Vigía ha recurrido a una extracción más básica (buscar texto suelto en vez de leer su estructura real).', eli5:'Es como intentar leer los planos de un edificio y encontrarte con que están en un formato distinto al habitual: aún se puede sacar algo de información buscando palabras sueltas, pero ya no se puede saber con precisión qué puerta pertenece a qué habitación.', desc:`Motivo técnico: ${manifestParseError}. Ver el bloque "Cobertura del análisis del manifiesto" más arriba para el detalle de qué no se ha podido comprobar.`});
  else if(manifestCoverage.state === 'unavailable' && manifestPresent) { /* ya cubierto por el hallazgo de tamaño anómalo */ }
  else if(manifestCoverage.state === 'unavailable') findings.push({sev:'med', id:'manifest.not_found', confidence:1, evidence:{state:'not_available'}, title:'No se encontró AndroidManifest.xml', basic:'El archivo no tiene la estructura interna que debería tener un APK de verdad.', eli5:'Es como abrir una caja que dice contener un electrodoméstico y no encontrar ninguna de las piezas que debería traer — algo no encaja en cómo está construido el archivo.', desc:'El archivo no parece un APK válido o está estructurado de forma atípica.'});
  if(packageName) findings.push({sev:'ok', id:'apk.package_detected', evidence:{state: manifestInfo?'structural_manifest':'inferred_from_strings'}, title:`Paquete detectado: ${packageName}`, desc: manifestInfo ? 'Extraído del manifiesto binario mediante parser AXML estructural real.' : 'Extraído por coincidencia de patrón de texto en el manifiesto binario (INFERIDO, sin estructura AXML real: puede no ser exacto).'});

  /* Metadatos y flags de seguridad del manifiesto (solo disponibles con el parser AXML real) */
  if(manifestInfo){
    const mi = manifestInfo;
    const verParts = [];
    if(mi.versionName) verParts.push(`versión ${mi.versionName}`);
    if(mi.versionCode!=null) verParts.push(`versionCode ${mi.versionCode}`);
    if(mi.minSdk!=null) verParts.push(`minSdk ${mi.minSdk}`);
    if(mi.targetSdk!=null) verParts.push(`targetSdk ${mi.targetSdk}`);
    if(verParts.length) findings.push({ dim:'threat',sev:'ok', title:'Metadatos de versión y SDK', desc: verParts.join(' · ')});

    if(mi.debuggable === true) findings.push({sev:'high', dim:'threat', id:'manifest.debuggable_true', confidence:1, title:'android:debuggable="true" en una app distribuida', basic:'La app permite conectarse a ella con un depurador, algo que nunca debería activarse en una versión final.', eli5:'Es como dejar la puerta de servicio de una tienda sin cerrar mientras está abierta al público — un desarrollador nunca debería mandar así una versión definitiva a sus usuarios.', desc:'Permite adjuntar un depurador (ADB) al proceso de la app, exponiendo su memoria y flujo de ejecución en tiempo real a cualquiera con acceso al dispositivo. Habitual en builds de desarrollo filtradas o mal configuradas antes de publicar.'});
    if(mi.testOnly === true) findings.push({sev:'med', dim:'threat', id:'manifest.test_only_true', confidence:1, title:'android:testOnly="true" en el manifiesto', basic:'La app está marcada como "solo para pruebas": el sistema Android normal la rechaza si se instala desde fuera de un entorno de desarrollo.', eli5:'Es como recibir un producto con la etiqueta "prototipo de fábrica, no vender" — si te ha llegado así fuera de ese contexto, algo en cómo se ha generado o distribuido no es el proceso normal.', desc:'Marca de compilación de depuración/prueba, normalmente añadida automáticamente por herramientas de build. Verla en un APK que se distribuye normalmente es una anomalía de empaquetado, no necesariamente maliciosa.'});
    if(mi.usesCleartextTraffic === true) findings.push({sev:'med', dim:'threat', id:'manifest.cleartext_traffic_true', confidence:1, title:'android:usesCleartextTraffic="true" declarado explícitamente', basic:'La app permite explícitamente enviar y recibir datos sin cifrar (HTTP en vez de HTTPS) por defecto.', eli5:'Es como enviar una postal en vez de una carta cerrada: cualquiera que intercepte el camino (misma wifi, proveedor de internet, etc.) puede leer lo que va escrito.', desc:'No implica automáticamente que la app use HTTP en la práctica, pero lo permite globalmente salvo que una Network Security Config más específica lo restrinja después. Contraindicado para apps que manejan datos sensibles.'});
    else if(mi.usesCleartextTraffic == null && typeof mi.targetSdk === 'number' && mi.targetSdk < 28) findings.push({sev:'low', dim:'threat', id:'manifest.cleartext_default_permitted_old_targetsdk', confidence:0.6, title:`Cleartext HTTP permitido por defecto (targetSdk ${mi.targetSdk} < 28)`, basic:'La app no declara nada sobre tráfico sin cifrar, pero al apuntar a una versión de Android anterior a la 9 (API 28), Android permite HTTP igualmente por defecto.', eli5:'Es como no decir nada sobre si aceptas correspondencia sin sobre — antes de cierta fecha esa era la política por defecto en todas partes, así que "no decir nada" equivale a "sí, se acepta".', desc:'Desde Android 9 (API 28), el valor por defecto de cleartextTrafficPermitted cambió a "false". Con targetSdkVersion por debajo de ese umbral, sigue aplicando el valor por defecto anterior ("true") aunque el manifiesto no diga nada explícitamente.'});

    if(mi.networkSecurityConfig){
      findings.push({ dim:'threat',sev:'ok', title:'Declara una Network Security Config personalizada', desc:`Referencia: ${mi.networkSecurityConfig}.`});
      /* Punto D del experto: resolver de verdad esa referencia (resources.arsc -> ruta del
         archivo -> parsear su AXML) en vez de quedarse en "existe una referencia". */
      if(mi.networkSecurityConfigResId != null){
        try{
          const arscEntry = zip.file('resources.arsc');
          if(!arscEntry){
            findings.push({ dim:'threat',sev:'low', title:'No se encontró resources.arsc: no se pudo leer el contenido real de la Network Security Config', desc:'La app declara android:networkSecurityConfig, pero sin resources.arsc no es posible resolver a qué archivo apunta esa referencia.'});
          } else if(zipEntryTooLarge(arscEntry)){
            findings.push({ dim:'threat',sev:'low', title:'resources.arsc con tamaño descomprimido anómalo: se omite el análisis de Network Security Config', desc:'Mismo criterio de protección que con el manifiesto: no se descomprime un archivo que declara un tamaño desproporcionado.'});
          } else {
            const arscBuf = await arscEntry.async('arraybuffer');
            const resTable = parseResourcesArsc(arscBuf);
            const nscPath = resolveResourceId(resTable, mi.networkSecurityConfigResId);
            if(!nscPath){
              findings.push({ dim:'threat',sev:'low', title:'No se pudo resolver la referencia de Network Security Config', desc:'La app declara android:networkSecurityConfig, pero Vigía no ha podido resolver ese resource id contra resources.arsc (formato inesperado, recurso de tipo complejo, o variante no cubierta por este parser mínimo).'});
            } else {
              const nscEntry = zip.file(nscPath);
              if(!nscEntry){
                findings.push({ dim:'threat',sev:'low', title:'No se pudo localizar el archivo de Network Security Config dentro del APK', desc:`Ruta resuelta: ${nscPath}, pero no está presente en este paquete (puede ocurrir en App Bundles/APKs divididos por configuración).`});
              } else if(zipEntryTooLarge(nscEntry)){
                findings.push({ dim:'threat',sev:'low', title:'Archivo de Network Security Config con tamaño descomprimido anómalo', desc:nscPath});
              } else {
                const nscBuf = await nscEntry.async('arraybuffer');
                const { tree: nscTree } = parseAxml(nscBuf);
                const nsc = extractNetworkSecurityConfig(nscTree);
                const nscFindings = buildNetworkSecurityConfigFindings(nsc);
                if(nscFindings.length) findings.push(...nscFindings);
                else findings.push({ dim:'threat',sev:'ok', title:`Network Security Config leída (${nscPath}): sin cleartext ni CAs de usuario permitidos fuera de depuración`, desc:'Configuración restrictiva: solo autoridades de certificación del sistema, sin tráfico sin cifrar permitido explícitamente en base-config ni en ningún domain-config.'});
              }
            }
          }
        } catch(e){
          findings.push({ dim:'threat',sev:'low', title:'No se pudo leer el contenido de la Network Security Config', desc:`Motivo técnico: ${e.message}. Se sabe que la app declara una configuración personalizada, pero no se ha podido interpretar su contenido real.`});
        }
      } else {
        findings.push({ dim:'threat',sev:'low', title:'No se pudo determinar el resource id de la Network Security Config', desc:'El atributo android:networkSecurityConfig está presente pero no se pudo leer como referencia de recurso — no se intentará resolver su contenido.'});
      }
    }
    if(mi.queries && mi.queries.packages && mi.queries.packages.length) findings.push({ dim:'threat',sev:'low', title:`Consulta la presencia de ${mi.queries.packages.length} app(s) instalada(s) (bloque <queries>)`, basic:'La app comprueba si tienes otras apps concretas instaladas en el dispositivo.', eli5:'Es como si alguien mirara qué otras tiendas tienes guardadas en tus favoritos antes de hablarte — a veces es para integrarse mejor con ellas, y a veces (en malware bancario, por ejemplo) es para saber qué apps de banco atacar.', desc: mi.queries.packages.slice(0,20).join(', ') + (mi.queries.packages.length>20?`, y ${mi.queries.packages.length-20} más…`:'')});

    /* Componentes exportados (activity/service/receiver/provider) correlacionados con
       intent-filter + permission + acciones sensibles: auditoría del experto, punto B. */
    if(mi.exportedFindings && mi.exportedFindings.length) findings.push(...mi.exportedFindings);
    const exportedCount = (mi.components||[]).filter(c=>c.exported===true).length;
    if(mi.components && mi.components.length) findings.push({ dim:'threat',sev:'ok', title:`${mi.components.length} componente(s) leído(s) del manifiesto (${exportedCount} exportado(s))`, desc: mi.components.map(c=>`${c.tag}:${c.name}${c.exported===true?' [exportado]':c.exported===false?'':' [exported desconocido]'}`).slice(0,30).join('\n')});
  }

  // v198 (punto 7): alcance de instalación dividida — se calcula ya aquí porque necesita manifestEl/manifestInfo
  // recién obtenidos, y su hallazgo debe aparecer antes que permisos/componentes en la lista de resultados.
  const splitApkInfo = classifySplitApkScope({ manifestEl, manifestInfo, fileName: file.name, fallbackStrings: manifestStrings });
  const splitApkSection = buildSplitApkSection(splitApkInfo);
  findings.push(splitApkSection.finding);

  /* Permisos y permisos peligrosos */
  /* Permisos y permisos peligrosos */
  const DANGEROUS_PERM_RE = /(SMS|CALL_LOG|ACCESSIBILITY|DEVICE_ADMIN|SYSTEM_ALERT_WINDOW|REQUEST_INSTALL_PACKAGES|READ_CONTACTS|WRITE_CONTACTS|RECORD_AUDIO|CAMERA|ACCESS_FINE_LOCATION|ACCESS_BACKGROUND_LOCATION|BIND_ACCESSIBILITY_SERVICE|BIND_DEVICE_ADMIN|READ_PHONE_STATE|READ_CALL_LOG|ANSWER_PHONE_CALLS|BODY_SENSORS|MANAGE_EXTERNAL_STORAGE)/;
  const allPerms = [...permissions];
  if(allPerms.length) findings.push({sev:'ok', id:'apk.permissions_declared', evidence:{state: manifestInfo?'structural_manifest':'inferred_from_strings'}, title:`${allPerms.length} permiso(s) declarado(s) en el manifiesto${manifestInfo?'':' (inferidos por texto, sin estructura AXML)'}`, desc: allPerms.map(p=>p.replace('android.permission.','')).join(', ') + (manifestInfo?'':'\n\nInferidos por coincidencia de patrón de texto (el manifiesto no se pudo interpretar estructuralmente): puede faltar alguno o sobrar algún falso positivo.')});
  const dangerousPerms = allPerms.filter(p=>DANGEROUS_PERM_RE.test(p));
  if(dangerousPerms.length){
    const highest = dangerousPerms.filter(p=>/(ACCESSIBILITY|DEVICE_ADMIN|SYSTEM_ALERT_WINDOW|REQUEST_INSTALL_PACKAGES|MANAGE_EXTERNAL_STORAGE)/.test(p));
    findings.push({sev: highest.length?'high':'med', dim:'privacy', title:`${dangerousPerms.length} permiso(s) peligroso(s) detectado(s)`, basic:'Pide permisos sensibles, como leer tus mensajes, tu ubicación o acceder a funciones del sistema.', eli5:'Son permisos que le dan a la app las llaves de habitaciones normalmente cerradas de tu móvil — tus mensajes, tu cámara, tu ubicación. No es señal automática de fraude, pero conviene que encajen con lo que la app dice hacer.', desc: dangerousPerms.map(p=>p.replace('android.permission.','')).join(', ') + adviceBlock(dangerousPerms.map(p=>p.replace('android.permission.','')), PERMISSION_ADVICE)});
  }

  /* Punto F: backup/exfiltración — android:allowBackup, fullBackupContent, dataExtractionRules,
     y su correlación con permisos sensibles ya detectados (dangerousPerms, arriba). */
  if(manifestInfo){
    const mi2 = manifestInfo;
    const backupOpts = { allowBackup: mi2.allowBackup, sensitivePermissions: dangerousPerms,
      hasFullBackupContent: !!mi2.fullBackupContent, hasDataExtractionRules: !!mi2.dataExtractionRules };
    async function resolveBackupResourceXml(resId, rootTagLabel){
      if(resId == null) return { error: 'sin resource id' };
      const arscEntry = zip.file('resources.arsc');
      if(!arscEntry) return { error: 'sin resources.arsc' };
      if(zipEntryTooLarge(arscEntry)) return { error: 'resources.arsc con tamaño anómalo' };
      const resTable = parseResourcesArsc(await arscEntry.async('arraybuffer'));
      const path = resolveResourceId(resTable, resId);
      if(!path) return { error: 'no se pudo resolver el resource id' };
      const entry = zip.file(path);
      if(!entry) return { error: `ruta resuelta (${path}) no presente en el paquete` };
      if(zipEntryTooLarge(entry)) return { error: `${path} con tamaño anómalo` };
      const { tree } = parseAxml(await entry.async('arraybuffer'));
      return { path, tree };
    }
    if(mi2.fullBackupContentResId != null){
      try{
        const r = await resolveBackupResourceXml(mi2.fullBackupContentResId, 'full-backup-content');
        if(r.tree) backupOpts.fullBackupContentRules = extractFullBackupContent(r.tree);
        else findings.push({ dim:'threat',sev:'low', title:'No se pudo leer el contenido de fullBackupContent', desc:`Motivo: ${r.error}.`});
      } catch(e){ findings.push({ dim:'threat',sev:'low', title:'No se pudo leer el contenido de fullBackupContent', desc:`Motivo técnico: ${e.message}.`}); }
    }
    if(mi2.dataExtractionRulesResId != null){
      try{
        const r = await resolveBackupResourceXml(mi2.dataExtractionRulesResId, 'data-extraction-rules');
        if(r.tree) backupOpts.dataExtractionRulesInfo = extractDataExtractionRules(r.tree);
        else findings.push({ dim:'threat',sev:'low', title:'No se pudo leer el contenido de dataExtractionRules', desc:`Motivo: ${r.error}.`});
      } catch(e){ findings.push({ dim:'threat',sev:'low', title:'No se pudo leer el contenido de dataExtractionRules', desc:`Motivo técnico: ${e.message}.`}); }
    }
    findings.push(...buildBackupExfiltrationFindings(backupOpts));
  }


  // v206-01: la conclusión «sin firma» ya NO se emite aquí (antes de mirar v2/v3). Se decide más abajo, tras detectApkSigningBlock().
  const metaInfPresent = names.some(n=>n.startsWith('META-INF/'));
  const sigFile = names.find(n=>/^META-INF\/.*\.(RSA|DSA|EC)$/i.test(n));
  let certInfo = null; // v221: datos del certificado v1 EXTRAÍDO (no verificado), para el contraste y la comparación de versiones
  let certFingerprint = null; // se rellena si se pudo leer el certificado — reutilizada más abajo para el cruce dominio↔paquete↔certificado (App Links)
  if(sigFile && zipEntryTooLarge(zip.file(sigFile))){
    findings.push({ dim:'threat',sev:'high', title:'Archivo de firma con tamaño descomprimido anómalo', basic:'El archivo de firma declara un tamaño imposible de grande, un truco típico para saturar quien intenta abrirlo.', eli5:'Igual que con el manifiesto: la etiqueta dice un peso pequeño pero por dentro sería enorme — Vigía no lo abre, y esa mentira sobre el tamaño ya es en sí misma una señal de alarma.', desc:`"${sigFile}" declara un tamaño real muy por encima de lo esperado para un certificado de firma. Vigía no lo descomprime; es en sí misma una señal de "bomba de descompresión".`});
  } else if(sigFile){
    try{
      const sigBuf = new Uint8Array(await zip.file(sigFile).async('arraybuffer'));
      const cert = findAndParseCertificate(sigBuf);
      if(cert){
        const fingerprint = await sha256Hex(sigBuf.slice(cert.start, cert.end));
        certFingerprint = fingerprint;
        certInfo = { sha256: fingerprint, sha1: await sha1Hex(sigBuf.slice(cert.start, cert.end)), subject: cert.subject || null, subjectO: cert.subjectO || null, subjectCN: cert.subjectCN || null, issuer: cert.issuer || null, notBefore: cert.notBefore || null, notAfter: cert.notAfter || null, serialHex: cert.serialHex || null, isDebug: !!cert.isDebugCert, source: 'v1_pkcs7_extracted' };
        findings.push({sev:'ok', dim:'authenticity', title:'Certificado de firma (v1) leído', desc:`Emisor: ${cert.issuer}\nSujeto: ${cert.subject}\nValidez: ${cert.notBefore} → ${cert.notAfter}\nSerie: ${cert.serialHex}\nHuella SHA-256: ${fingerprint}${cert.selfSigned?'\n(Autofirmado, normal en Android: no usa una CA como TLS.)':''}`});
        if(cert.isDebugCert) findings.push({sev:'high', dim:'authenticity', title:'Firmado con certificado de depuración (debug) de Android', basic:'La app está firmada con un certificado de pruebas para desarrolladores, no uno real de producción.', eli5:'Es como si un producto llegara a la tienda todavía con la etiqueta de "prototipo de fábrica" pegada — ese certificado es público y cualquiera puede usarlo, así que no demuestra que la app venga de quien dice ser.', desc:'Coincide con el patrón del keystore de depuración por defecto de Android Studio (CN=Android Debug). Una app publicada así nunca debería llegar a producción: cualquiera puede firmar apps con esa misma clave de depuración estándar y hacerlas pasar por actualizaciones.'});
        const notAfterDate = new Date(cert.notAfter.replace(' UTC','Z').replace(' ','T'));
        if(!isNaN(notAfterDate) && notAfterDate < new Date()) findings.push({sev:'med', dim:'authenticity', title:'Certificado de firma caducado', basic:'El certificado con el que se firmó la app ya ha caducado.', eli5:'Es como un carné de identidad vencido: no significa que la persona sea falsa, pero es un descuido de mantenimiento que no debería pasar en algo que se sigue distribuyendo.', desc:`Caducó el ${cert.notAfter}. No impide instalar la app en Android (a diferencia de TLS), pero es una señal de mantenimiento descuidado o de un paquete antiguo.`});
        // Verificación de identidad: ¿el firmante del certificado (Sujeto) coincide con la marca que el paquete dice representar?
        const certIdentity = cert.subjectO || cert.subjectCN || '';
        if(certIdentity && !cert.isDebugCert){
          findings.push(...checkNameImpersonation(certIdentity, 'El firmante del certificado (Sujeto)'));
          if(packageName) findings.push(...checkBrandDeveloperMismatch(packageName, certIdentity));
        }
      } else {
        findings.push({ dim:'threat',sev:'low', title:'No se pudo interpretar el certificado del archivo de firma', basic:'Hay un archivo de firma, pero Vigía no ha conseguido leer su contenido correctamente.', eli5:'Es como encontrar un sello en un documento pero no poder distinguir bien qué pone — no es señal de peligro por sí sola, simplemente esta comprobación concreta no ha podido completarse.', desc:`Se encontró ${sigFile}, pero su estructura PKCS#7/X.509 no coincidió con el patrón esperado (heurístico, puede fallar con variantes poco comunes).`});
      }
    }catch(e){ findings.push({ dim:'threat',sev:'low', title:'Error leyendo el archivo de firma', basic:'No se ha podido leer el archivo de firma de la app.', eli5:'Es como intentar leer un documento dañado: la comprobación de quién firmó la app no se ha podido completar por un problema técnico al leerlo.', desc: sigFile}); }
  }
  // v204-04: sigBlock ahora es un objeto {present, v2, v3, idsFound, parseOk}, no un booleano — ver
  // detectApkSigningBlock() arriba. El texto nunca afirma v2/v3 sin haber visto su ID, y v4 nunca se
  // asocia a este bloque (usa un archivo .idsig separado, fuera del alcance de un único archivo subido).
  const sigBlock = detectApkSigningBlock(fileBytes);
  const hasV1Cert = !!certFingerprint;
  findings.push(buildApkSignatureCombinationFinding({ hasV1: !!sigFile, sigBlock, metaInfPresent }));
  if(sigBlock.present){
    const schemesFound = [sigBlock.v2 ? 'v2' : null, sigBlock.v3 ? 'v3' : null].filter(Boolean);
    const label = schemesFound.length ? `esquema(s) ${schemesFound.join(' y ')} identificado(s)` : (sigBlock.parseOk ? 'no se ha identificado ningún ID de esquema v2/v3 reconocido dentro' : 'no se han podido inspeccionar sus IDs internos');
    findings.push({sev:'ok', dim:'authenticity', id:'apk.sig_block_detected', confidence: schemesFound.length ? 0.9 : 0.7, evidence:{state:'detected', v2:sigBlock.v2, v3:sigBlock.v3, idsFound:sigBlock.idsFound, parseOk:sigBlock.parseOk},
      title: schemesFound.length ? `Se ha detectado un APK Signing Block (esquema ${schemesFound.join(' y ')})` : 'Se ha detectado un APK Signing Block (esquema no identificado)',
      desc:`Además de (o en vez de) la firma clásica v1, el paquete incluye el bloque de firma moderno de Android; ${label}. Esto es una detección ESTRUCTURAL de que el bloque existe y, cuando se ha podido, de qué ID de esquema contiene — no una verificación criptográfica de que las firmas que contiene sean válidas (ver el hallazgo "Verificación criptográfica de la firma" más abajo). La firma v4 de Android NO vive dentro de este bloque: usa un archivo ".idsig" separado que no se sube junto con el APK en un análisis de un solo archivo, así que Vigía nunca puede confirmar ni descartar v4 a partir de esto.`});
  } else findings.push(buildApkSigBlockAbsentFinding());
  findings.push(buildApkSignatureScopeFinding(sigBlock, hasV1Cert));

  /* Deep Links / App Links (auditoría del experto, punto C): custom schemes, dominios web,
     App Links verificados (autoVerify) y patrones de riesgo (host comodín, rutas de
     auth/oauth/callback sobre custom scheme sin verificar). */
  if(manifestInfo && manifestInfo.deepLinkFindings && manifestInfo.deepLinkFindings.length){
    findings.push(...manifestInfo.deepLinkFindings);
  }
  // Cruce dominio ↔ paquete ↔ certificado: para cada App Link declarado (autoVerify=true),
  // se intenta comprobar en vivo si el dominio publica un assetlinks.json que autorice
  // este paquete y esta huella de certificado exactos. Es una comprobación EXTERNA con
  // fetch en directo: puede fallar por falta de conexión o porque el servidor no habilita
  // CORS para este archivo (no todos los sitios lo hacen); un fallo de red no se interpreta
  // como señal negativa, solo como "no se pudo comprobar".
  /* v221 — hallazgo heredado corregido: hasta v220, ANALIZAR un APK hacía hasta 15 peticiones https a los dominios que el propio manifiesto
     declara (fetch directo, sin permiso, sin pasar por el Centro de privacidad, también en «modo exclusivamente local» y con un
     paquete que puede ser hostil: el dominio lo elige quien hizo la app y veía tu IP). Ahora es una comprobación OPCIONAL (casilla
     desmarcada por defecto), nunca en modo local ni en la comparación de versiones, con tiempo máximo, sin cookies ni Referer,
     sin redirecciones y cancelable. */
  const appLinkHosts = (manifestInfo && manifestInfo.appLinkDomains) ? [...new Set(manifestInfo.appLinkDomains.map(d=>d.host))].slice(0, 15) : [];
  const appLinkWanted = opts.checkAppLinks === true && !opts.skipExternal;
  const appLinkAllowed = appLinkWanted && !isLocalOnlyMode();
  if(appLinkHosts.length && packageName && !appLinkAllowed){
    const why = opts.skipExternal ? 'comparación local: no sale nada del dispositivo' : (appLinkWanted ? 'el modo exclusivamente local está activado' : 'no has marcado la casilla «Comprobar también los App Links»');
    findings.push({sev:'low', id:'manifest.applink_assetlinks_not_checked', role:'limitation', confidence:1, evidence:{state:'not_queried', hosts:appLinkHosts.length}, title:`App Links no contrastados con los dominios declarados (${appLinkHosts.length})`, basic:'La app declara enlaces a dominios web, pero Vigía no ha contactado con ellos.', eli5:'Es como ver que un paquete dice venir de una tienda, pero no haber llamado a la tienda para comprobarlo.', desc:`No se ha comprobado /.well-known/assetlinks.json de: ${appLinkHosts.join(', ')}. Motivo: ${why}. Vigía no contacta por su cuenta con dominios elegidos por quien hizo el paquete (verían tu IP). Es una limitación de cobertura, no una señal de riesgo.`});
  }
  if(manifestInfo && manifestInfo.appLinkDomains && manifestInfo.appLinkDomains.length && packageName && appLinkAllowed){
    const uniqueHosts = [...new Set(manifestInfo.appLinkDomains.map(d=>d.host))].slice(0, 15);
    for(const host of uniqueHosts){
      try{
        const r = await verifyAssetLinks(host, packageName, certFingerprint || '', null, opts.signal);
        if(r.status === 'verified'){
          findings.push({sev:'ok', dim:'authenticity', id:'manifest.applink_assetlinks_verified', confidence:0.9, evidence:{host}, title:`App Link confirmado con ${host}`, desc:`El dominio publica un /.well-known/assetlinks.json que autoriza explícitamente a "${packageName}" con la huella de certificado de este APK. La relación dominio↔paquete↔certificado queda verificada.`});
        } else if(r.status === 'fingerprint-mismatch'){
          findings.push({sev:'high', dim:'authenticity', id:'manifest.applink_assetlinks_fp_mismatch', confidence:0.7, evidence:{host}, title:`App Link con huella de certificado que NO coincide: ${host}`, basic:`La web "${host}" autoriza a la app "${packageName}", pero con la huella de OTRO certificado distinto al de este APK concreto.`, eli5:'Es como una lista de invitados que sí incluye tu nombre, pero exige un carné distinto al que llevas encima — puede ser un simple desajuste de versión de compilación, o puede ser una app republicada con otra firma haciéndose pasar por la original.', desc:'Con esta discrepancia, Android NO habría verificado este App Link (fallback a selector de apps o rechazo). Revisar si este APK concreto procede de un canal de distribución distinto al oficial (firma de release distinta a la registrada en el assetlinks.json del dominio).'});
        } else if(r.status === 'package-not-listed'){
          findings.push({sev:'high', dim:'authenticity', id:'manifest.applink_assetlinks_pkg_missing', confidence:0.65, evidence:{host}, title:`App Link declarado, pero "${packageName}" no aparece en assetlinks.json de ${host}`, basic:`La app pide que Android verifique la propiedad de "${host}", pero esa web no autoriza a este paquete en absoluto.`, eli5:'Es como presentarte en la puerta diciendo que trabajas allí, pero tu nombre no está en ninguna lista de personal — Android tampoco lo aceptaría, y esta discrepancia por sí sola merece revisión.', desc:'El android:autoVerify de este intent-filter fallaría en un dispositivo real: Android no otorga el App Link si el dominio no lista este package_name. Puede deberse a un manifiesto desactualizado, un paquete de pruebas, o una app que reclama un dominio que no le pertenece.'});
        } else if(r.status === 'http-error'){
          findings.push({ dim:'threat',sev:'low', title:`No se pudo obtener assetlinks.json de ${host}`, desc:`Código HTTP: ${r.code ?? 'desconocido'}. El dominio no publica el archivo en la ruta estándar, o no es accesible ahora mismo — esto por sí solo no es una señal de nada, solo indica que Vigía no ha podido completar esta comprobación concreta.`});
        } else if(r.status === 'network-error' || r.status === 'parse-error'){
          findings.push({ dim:'threat',sev:'low', title:`No se pudo verificar el App Link con ${host}`, desc:`No ha sido posible comprobar assetlinks.json (fallo de red, sin conexión, o el servidor no permite esta consulta desde el navegador por CORS). No se interpreta como señal negativa: es una limitación de esta comprobación externa concreta, no del análisis del propio APK.`});
        }
      } catch(e){ /* nunca debe romper el análisis por un fallo de red puntual */ }
    }
  }

  // v198 (puntos 4-5): TODOS los classes*.dex se inventarían (nombre+tamaño siempre; hash+cadenas dentro de
  // un presupuesto GLOBAL explícito) — ya no se recortaba en silencio a los 4 primeros. La ausencia total de
  // .dex no se interpreta como "sin código": puede ser un split de recursos (ver el bloque de alcance de
  // instalación dividida, más arriba).
  const dexNames = names.filter(n=>/^classes\d*\.dex$/.test(n));
  if(dexNames.length === 0 && splitApkInfo.scope === 'monolithic') findings.push({sev:'low', id:'apk.no_dex_found', confidence:0.6, evidence:{state:'not_detected'}, title:'No se ha encontrado ningún archivo classes*.dex', basic:'Este paquete no contiene código Dalvik en la ubicación habitual.', eli5:'Es como una caja sin el motor dentro — puede que sea una pieza de repuesto (un split de recursos) más que el aparato entero.', desc:'No implica necesariamente ausencia de código: puede tratarse de un split de recursos/idioma de una instalación dividida, o de un formato atípico. Vigía no ha detectado señales de instalación dividida en este archivo, pero la comprobación es heurística (ver el bloque de alcance más arriba).'});
  else if(dexNames.length === 0) findings.push({sev:'ok', id:'apk.no_dex_found_split', confidence:0.6, evidence:{state:'not_detected'}, title:'No se ha encontrado ningún archivo classes*.dex', desc:'Coherente con que este archivo parece ser un split de una instalación dividida (ver el bloque de alcance más arriba): un split de recursos/idioma/densidad legítimamente no lleva código propio.'});
  const dexInventory = await inventoryDexFiles(zip, dexNames, { appPackage: packageName });
  renderDexInventoryFindings(dexInventory, findings);
  // v206 fase 4: bibliotecas nativas (ELF), cargas escondidas y DEX estructural con correlación permiso+API+clase+nativo
  let nativeResult = { findings:[], libs:[], handled:false, sensitiveCats:[], payloads:[] };
  try{ nativeResult = await analyzeApkNativeLibs(zip, names); findings.push(...nativeResult.findings); }
  catch(e){ findings.push({ sev:'low', id:'apk.native_error', confidence:1, evidence:{ state:'partial' }, title:'Análisis de bibliotecas nativas interrumpido por un error controlado', desc:String(e && e.message || e).slice(0, 160) + ' Resultado parcial.' }); }
  let dexStruct = { findings:[], agg:null };
  try{ dexStruct = buildDexStructuralFindings(dexInventory, { permissions, packageName, nativeResult, permissionsInferred, manifestPresent }); findings.push(...dexStruct.findings); }
  catch(e){ findings.push({ sev:'low', id:'dex.struct_error', confidence:1, evidence:{ state:'partial' }, title:'Análisis estructural DEX interrumpido por un error controlado', desc:String(e && e.message || e).slice(0, 160) + ' Los hallazgos por cadenas siguen disponibles pero NO prueban uso.' }); }
  if(dexNames.length > 3) findings.push({ dim:'threat',sev:'low', title:`App con múltiples archivos .dex (${dexNames.length})`, basic:'El código de la app está dividido en varios archivos, algo habitual en apps grandes.', eli5:'Es como un libro tan largo que viene repartido en varios tomos en vez de uno solo — normal cuando hay mucho contenido, no es en sí una señal de alarma.', desc:'Habitual en apps grandes (multidex). No es señal de riesgo por sí sola, solo un dato informativo.'});

  /* Librerías, SDKs de publicidad, Firebase, dominios y categorías de API sensible (cadenas de TODOS los .dex
     procesados arriba, dentro del presupuesto global, + resources.arsc protegido con zipEntryTooLarge). */
  let haystack = manifestStrings.join('\n') + '\n' + dexInventory.map(d=>d.stringsForHaystack).join('\n');
  const arscEntry = zip.file('resources.arsc');
  if(arscEntry && zipEntryTooLarge(arscEntry)){
    findings.push({ dim:'threat',sev:'low', title:'resources.arsc con tamaño descomprimido anómalo: se omite en la búsqueda de librerías/dominios', desc:'Mismo criterio de protección que con el manifiesto y el certificado: no se descomprime un archivo que declara un tamaño desproporcionado.'});
  } else if(arscEntry){
    try{
      const buf = await arscEntry.async('arraybuffer');
      haystack += '\n' + (await extractStringsAsync(buf.byteLength>3_000_000 ? buf.slice(0,3_000_000) : buf, 6)).join('\n'); // v213
    }catch(e){}
  }
  const libHits = findLibraryHits(haystack, ANDROID_LIB_SIGNATURES);
  if(names.some(n=>n.includes('google-services.json'))) libHits.set('Firebase (google-services.json presente)','firebase');
  renderLibraryFindings(libHits, findings);
  renderDomainFindings(extractDomains(haystack).slice(0,60), findings);
  { const strF = [...buildDynamicCodeLoadingFindings(haystack), ...buildDexApiCategoryFindings(haystack)]; applyDexStructToStringFindings(strF, dexStruct); findings.push(...strF); }

  /* Packers / protectores comerciales y librerías nativas */
  const lowerNames = names.map(n=>n.toLowerCase()).join('\n');
  const packerHits = APK_PACKER_SIGNATURES.filter(p=>lowerNames.includes(p.frag));
  if(packerHits.length) findings.push({sev:'high', dim:'threat', title:`Posible empaquetador/protector comercial: ${packerHits.map(p=>p.name).join(', ')}`, basic:'La app está protegida con una herramienta que oculta cómo funciona por dentro, dificultando también su análisis.', eli5:'Es como una caja envuelta en varias capas de papel opaco: se usa tanto para proteger un regalo legítimo como para esconder algo que no se quiere que se vea a simple vista. No es una condena, pero complica saber con certeza qué hay dentro.', desc:'Se han encontrado archivos característicos de sistemas de "hardening"/empaquetado (加固), usados tanto para proteger apps legítimas contra ingeniería inversa como, en ocasiones, para ocultar código malicioso o apps repaquetadas ilegalmente. No es una condena automática, pero dificulta cualquier análisis estático. Trátalo con más cautela.'});
  const nativeLibs = [...new Set(names.filter(n=>/^lib\/[^/]+\/.+\.so$/.test(n)).map(n=>n.split('/').pop()))];
  if(nativeLibs.length && !nativeResult.handled) findings.push({ dim:'threat',sev:'low', title:`${nativeLibs.length} librería(s) nativa(s) (.so)`, basic:'La app incluye código compilado directamente para el procesador del dispositivo, algo habitual en apps con funciones avanzadas.', eli5:'Es una parte del programa escrita en un lenguaje más cercano a la máquina, normal en apps que necesitan ir rápido (juegos, cámara, etc.) — no es una señal de alarma por sí sola.', desc: nativeLibs.slice(0,25).join(', ') + (nativeLibs.length>25?'…':'')});

  const sizeMB = (file.size/1024/1024).toFixed(1);
  findings.push({ dim:'threat',sev:'ok', title:`Tamaño del paquete: ${sizeMB} MB`, desc:`${names.length} archivos dentro del paquete.`});
  if(findings.filter(f=>f.sev!=='ok').length===0){
    findings.push({ dim:'threat',sev:'ok', title:'Sin señales heurísticas relevantes en la extracción', desc:'Extracción básica de metadatos completada sin patrones de riesgo detectados. No sustituye un análisis estático/dinámico completo.'});
  }
  /* v221: hechos extraídos del paquete para el contraste y la comparación de versiones (solo memoria; nada aquí cambia la puntuación). */
  let appFacts = null;
  try{
    const mi = manifestInfo || {};
    const libList = [...libHits.entries()].slice(0, APP_FACTS_MAX.libs).map(([name, cat]) => ({ name: String(name).slice(0, 80), cat: String(cat).slice(0, 20) }));
    appFacts = {
      platform:'android', packageName: packageName || null, packageSource: manifestInfo ? 'manifest_structural' : (packageInferred ? 'inferred_from_strings' : 'none'),
      versionName: typeof mi.versionName === 'string' ? mi.versionName.slice(0, 80) : null, versionCode: Number.isInteger(mi.versionCode) ? mi.versionCode : null,
      minSdk: Number.isInteger(mi.minSdk) ? mi.minSdk : null, targetSdk: Number.isInteger(mi.targetSdk) ? mi.targetSdk : null,
      permissions: [...permissions].slice(0, APP_FACTS_MAX.perms).sort(), permissionsSource: manifestInfo ? 'structural' : (permissionsInferred ? 'inferred' : 'none'), dangerousPermissions: dangerousPerms.slice(0, APP_FACTS_MAX.perms),
      components: (mi.components || []).slice(0, APP_FACTS_MAX.components).map(c => ({ tag: String(c.tag || '').slice(0, 20), name: String(c.name || '').slice(0, 200), exported: c.exported === true })),
      libs: libList, trackers: libList.filter(l => l.cat === 'ads' || l.cat === 'tracker').map(l => l.name),
      cert: certInfo, sig: { v1: !!sigFile, certRead: !!certInfo, block: !!sigBlock.present, v2: !!sigBlock.v2, v3: !!sigBlock.v3 }, split: splitApkInfo ? splitApkInfo.scope : null,
      manifestCoverage: manifestCoverage ? manifestCoverage.state : null, fileSha256: null
    };
  }catch(_){ appFacts = null; }
  return { findings, subject: packageName || file.name, manifestCoverageHtml: manifestCoverage.html, splitApkHtml: splitApkSection.html, appFacts };
}

/* =========================================================================
   v199 — Parser de binary plist (bplist00), documento "Mejoras del analizador IPA v198→v199", punto 1.
   Formato de Apple (no documentado oficialmente, pero estable desde CFBinaryPList.c/CoreFoundation, código
   abierto): cabecera "bplist00" (8 bytes) + datos de objetos + tabla de offsets + trailer de 32 bytes con
   los tamaños de los campos y dónde empieza cada cosa. TODO se lee en big-endian. Nunca se confía en un
   campo de longitud sin comprobarlo antes contra los límites reales del buffer: cada lectura pasa por
   `need()`, que devuelve null (no lanza) si no hay bytes suficientes, y la anomalía queda registrada.
   ========================================================================= */
const BPLIST_LIMITS = { maxObjects: 200000, maxDepth: 64, maxBytes: 64 * 1024 * 1024, maxCollectionCount: 100000, maxStringChars: 200000, maxDataBytes: 20 * 1024 * 1024 };
function isBinaryPlist(bytes){
  return bytes.length >= 8 && bytes[0]===0x62 && bytes[1]===0x70 && bytes[2]===0x6c && bytes[3]===0x69 && bytes[4]===0x73 && bytes[5]===0x74 && bytes[6]===0x30;
}
function bplistAnomaly(list, code, detail){ const a = { code }; if(detail !== undefined) a.detail = String(detail).slice(0, 200); list.push(a); }
function beUint(bytes, offset, size){
  // Entero big-endian sin signo, hasta 8 bytes (usa BigInt para no perder precisión con size=8, y se
  // reduce a Number solo si cabe con seguridad — offsets/tamaños de plist reales nunca superan 2^53).
  if(offset < 0 || size <= 0 || offset + size > bytes.length) return null;
  let v = 0n;
  for(let i=0;i<size;i++) v = (v << 8n) | BigInt(bytes[offset+i]);
  if(v > BigInt(Number.MAX_SAFE_INTEGER)) return null; // tamaño/offset absurdo: se trata como no fiable, no como "muy grande pero válido"
  return Number(v);
}
function parseBplistTrailer(bytes, anomalies){
  if(bytes.length < 8 + 32){ bplistAnomaly(anomalies, 'trailer_too_short'); return null; }
  const t = bytes.length - 32;
  const offsetIntSize = bytes[t+6], objectRefSize = bytes[t+7];
  const numObjects = beUint(bytes, t+8, 8), topObject = beUint(bytes, t+16, 8), offsetTableOffset = beUint(bytes, t+24, 8);
  if(offsetIntSize < 1 || offsetIntSize > 8 || objectRefSize < 1 || objectRefSize > 8){ bplistAnomaly(anomalies, 'trailer_bad_field_sizes', `offsetIntSize=${offsetIntSize} objectRefSize=${objectRefSize}`); return null; }
  if(numObjects === null || topObject === null || offsetTableOffset === null){ bplistAnomaly(anomalies, 'trailer_fields_out_of_range'); return null; }
  if(numObjects > BPLIST_LIMITS.maxObjects){ bplistAnomaly(anomalies, 'too_many_objects', numObjects); return null; }
  if(topObject >= numObjects){ bplistAnomaly(anomalies, 'top_object_out_of_range', topObject); return null; }
  if(offsetTableOffset < 8 || offsetTableOffset >= t){ bplistAnomaly(anomalies, 'offset_table_out_of_range', offsetTableOffset); return null; }
  return { offsetIntSize, objectRefSize, numObjects, topObject, offsetTableOffset, trailerStart: t };
}
function parseBplistOffsetTable(bytes, trailer, anomalies){
  const { offsetIntSize, numObjects, offsetTableOffset, trailerStart } = trailer;
  const needed = numObjects * offsetIntSize;
  if(offsetTableOffset + needed > trailerStart){ bplistAnomaly(anomalies, 'offset_table_extends_beyond_buffer'); return null; }
  const table = new Array(numObjects);
  for(let i=0;i<numObjects;i++){
    const v = beUint(bytes, offsetTableOffset + i*offsetIntSize, offsetIntSize);
    if(v === null || v < 8 || v >= trailerStart){ bplistAnomaly(anomalies, 'object_offset_out_of_range', `#${i}: ${v}`); table[i] = null; continue; }
    table[i] = v;
  }
  return table;
}
// Longitud "extendida" de marcador (0x_F): el nibble bajo F significa "lee el tamaño real como el objeto
// entero que sigue" (siempre un entero, marcador 0x1_). Devuelve { value, nextOffset } o null si algo falla.
function bplistReadCount(bytes, offset, lowNibble, anomalies){
  if(lowNibble !== 0x0F) return { value: lowNibble, nextOffset: offset + 1 };
  if(offset + 1 >= bytes.length){ bplistAnomaly(anomalies, 'extended_length_out_of_bounds'); return null; }
  const intMarker = bytes[offset+1];
  if((intMarker >> 4) !== 0x1){ bplistAnomaly(anomalies, 'extended_length_not_an_int', intMarker); return null; }
  const size = 1 << (intMarker & 0x0F);
  const v = beUint(bytes, offset+2, size);
  if(v === null){ bplistAnomaly(anomalies, 'extended_length_read_failed'); return null; }
  return { value: v, nextOffset: offset + 2 + size };
}
const BPLIST_EPOCH_MS = Date.UTC(2001, 0, 1); // las fechas de CoreFoundation cuentan segundos desde el 1-ene-2001 UTC
function bplistReadObjectAt(bytes, offset, ctx){
  const { anomalies } = ctx;
  if(offset === null || offset < 0 || offset >= bytes.length){ bplistAnomaly(anomalies, 'object_read_out_of_bounds', offset); return { state:'unavailable' }; }
  const marker = bytes[offset], hi = marker >> 4, lo = marker & 0x0F;
  if(hi === 0x0){
    if(lo === 0x0) return { state:'found', type:'null', value:null };
    if(lo === 0x8) return { state:'found', type:'bool', value:false };
    if(lo === 0x9) return { state:'found', type:'bool', value:true };
    if(lo === 0xF) return { state:'found', type:'fill', value:null };
    bplistAnomaly(anomalies, 'unsupported_marker', marker.toString(16)); return { state:'unavailable' };
  }
  if(hi === 0x1){ // entero: 2^lo bytes, big-endian; el de 8 bytes es con signo (complemento a dos), el resto sin signo
    const size = 1 << lo;
    if(offset + 1 + size > bytes.length){ bplistAnomaly(anomalies, 'int_out_of_bounds'); return { state:'unavailable' }; }
    if(size === 8){
      let v = 0n; for(let i=0;i<8;i++) v = (v << 8n) | BigInt(bytes[offset+1+i]);
      if(v >= (1n<<63n)) v -= (1n<<64n); // con signo
      const num = Number(v);
      return { state:'found', type:'int', value: Number.isSafeInteger(num) ? num : v.toString() };
    }
    const v = beUint(bytes, offset+1, size);
    return v === null ? { state:'unavailable' } : { state:'found', type:'int', value:v };
  }
  if(hi === 0x2){ // real: 4 (float) u 8 (double) bytes
    const size = 1 << lo;
    if(size !== 4 && size !== 8){ bplistAnomaly(anomalies, 'real_unsupported_size', size); return { state:'unavailable' }; }
    if(offset + 1 + size > bytes.length){ bplistAnomaly(anomalies, 'real_out_of_bounds'); return { state:'unavailable' }; }
    const dv = new DataView(bytes.buffer, bytes.byteOffset + offset + 1, size);
    return { state:'found', type:'real', value: size===4 ? dv.getFloat32(0,false) : dv.getFloat64(0,false) };
  }
  if(hi === 0x3){ // fecha: siempre 8 bytes, double, segundos desde 2001-01-01
    if(offset + 9 > bytes.length){ bplistAnomaly(anomalies, 'date_out_of_bounds'); return { state:'unavailable' }; }
    const dv = new DataView(bytes.buffer, bytes.byteOffset + offset + 1, 8);
    const seconds = dv.getFloat64(0, false);
    return { state:'found', type:'date', value: new Date(BPLIST_EPOCH_MS + seconds*1000).toISOString() };
  }
  if(hi === 0x4){ // data binaria
    const c = bplistReadCount(bytes, offset, lo, anomalies);
    if(!c) return { state:'unavailable' };
    if(c.value > BPLIST_LIMITS.maxDataBytes){ bplistAnomaly(anomalies, 'data_too_large', c.value); return { state:'partial' }; }
    if(c.nextOffset + c.value > bytes.length){ bplistAnomaly(anomalies, 'data_out_of_bounds'); return { state:'unavailable' }; }
    return { state:'found', type:'data', value: bytes.slice(c.nextOffset, c.nextOffset + c.value), byteLength: c.value };
  }
  if(hi === 0x5 || hi === 0x6){ // cadena ASCII (1 byte/carácter) o UTF-16BE (2 bytes/carácter) — el conteo es en CARACTERES
    const c = bplistReadCount(bytes, offset, lo, anomalies);
    if(!c) return { state:'unavailable' };
    if(c.value > BPLIST_LIMITS.maxStringChars){ bplistAnomaly(anomalies, 'string_too_long', c.value); return { state:'partial' }; }
    const byteLen = hi === 0x5 ? c.value : c.value * 2;
    if(c.nextOffset + byteLen > bytes.length){ bplistAnomaly(anomalies, 'string_out_of_bounds'); return { state:'unavailable' }; }
    let str;
    if(hi === 0x5){ str = ''; for(let i=0;i<c.value;i++) str += String.fromCharCode(bytes[c.nextOffset+i]); }
    else { const dv = new DataView(bytes.buffer, bytes.byteOffset + c.nextOffset, byteLen); const parts=[]; for(let i=0;i<c.value;i++) parts.push(dv.getUint16(i*2,false)); str = String.fromCharCode.apply(null, parts); }
    return { state:'found', type:'string', value: str };
  }
  if(hi === 0x8){ // UID (poco común en Info.plist; se usa en NSKeyedArchiver) — se trata como un entero etiquetado
    const size = lo + 1;
    const v = beUint(bytes, offset+1, size);
    return v === null ? { state:'unavailable' } : { state:'found', type:'uid', value:v };
  }
  if(hi === 0xA || hi === 0xC){ // array (0xA) o set (0xC, tratado igual: orden de inserción, sin semántica de conjunto)
    const c = bplistReadCount(bytes, offset, lo, anomalies);
    if(!c) return { state:'unavailable' };
    if(c.value > BPLIST_LIMITS.maxCollectionCount){ bplistAnomaly(anomalies, 'array_too_large', c.value); return { state:'partial' }; }
    if(c.nextOffset + c.value * ctx.refSize > bytes.length){ bplistAnomaly(anomalies, 'array_refs_out_of_bounds'); return { state:'unavailable' }; }
    const refs = []; for(let i=0;i<c.value;i++){ const r = beUint(bytes, c.nextOffset + i*ctx.refSize, ctx.refSize); refs.push(r); }
    return { state:'found', type: hi===0xA?'array':'set', refs };
  }
  if(hi === 0xD){ // dict: primero N referencias de CLAVE, luego N referencias de VALOR (no intercaladas)
    const c = bplistReadCount(bytes, offset, lo, anomalies);
    if(!c) return { state:'unavailable' };
    if(c.value > BPLIST_LIMITS.maxCollectionCount){ bplistAnomaly(anomalies, 'dict_too_large', c.value); return { state:'partial' }; }
    const total = c.value * 2 * ctx.refSize;
    if(c.nextOffset + total > bytes.length){ bplistAnomaly(anomalies, 'dict_refs_out_of_bounds'); return { state:'unavailable' }; }
    const keyRefs = [], valRefs = [];
    for(let i=0;i<c.value;i++) keyRefs.push(beUint(bytes, c.nextOffset + i*ctx.refSize, ctx.refSize));
    for(let i=0;i<c.value;i++) valRefs.push(beUint(bytes, c.nextOffset + total/2 + i*ctx.refSize, ctx.refSize));
    return { state:'found', type:'dict', keyRefs, valRefs };
  }
  bplistAnomaly(anomalies, 'unsupported_marker_high_nibble', hi.toString(16));
  return { state:'unavailable' };
}
// Resuelve un objeto por su ÍNDICE (no por offset de bytes): valida el índice contra la tabla de offsets,
// cachea por índice (los plists reales SON grafos, no solo árboles: varias claves pueden compartir el mismo
// objeto de cadena), detecta ciclos con un set "en curso" y respeta el límite de profundidad.
function bplistResolveIndex(bytes, index, offsetTable, ctx){
  if(index === null || index === undefined || index < 0 || index >= offsetTable.length){ bplistAnomaly(ctx.anomalies, 'ref_index_out_of_range', index); return { state:'unavailable' }; }
  if(ctx.cache.has(index)) return ctx.cache.get(index);
  if(ctx.resolving.has(index)){ bplistAnomaly(ctx.anomalies, 'cycle_detected', index); return { state:'unavailable' }; }
  if(ctx.depth >= BPLIST_LIMITS.maxDepth){ bplistAnomaly(ctx.anomalies, 'depth_limit_reached', ctx.depth); return { state:'partial' }; }
  ctx.objectsVisited++;
  if(ctx.objectsVisited > BPLIST_LIMITS.maxObjects){ bplistAnomaly(ctx.anomalies, 'object_visit_limit_reached'); return { state:'partial' }; }
  const raw = bplistReadObjectAt(bytes, offsetTable[index], ctx);
  if(raw.state !== 'found'){ ctx.cache.set(index, raw); return raw; }
  let result;
  if(raw.type === 'array' || raw.type === 'set'){
    ctx.resolving.add(index); ctx.depth++;
    const items = raw.refs.map(r => bplistResolveIndex(bytes, r, offsetTable, ctx));
    ctx.depth--; ctx.resolving.delete(index);
    const partial = items.some(it => it.state !== 'found');
    result = { state: partial ? 'partial' : 'found', type: raw.type, value: items.map(it => it.state==='found' ? it.value : null), itemStates: items.map(it=>it.state) };
  } else if(raw.type === 'dict'){
    ctx.resolving.add(index); ctx.depth++;
    const keys = raw.keyRefs.map(r => bplistResolveIndex(bytes, r, offsetTable, ctx));
    const vals = raw.valRefs.map(r => bplistResolveIndex(bytes, r, offsetTable, ctx));
    ctx.depth--; ctx.resolving.delete(index);
    const obj = {}; let partial = false;
    for(let i=0;i<keys.length;i++){
      if(keys[i].state !== 'found' || keys[i].type !== 'string'){ partial = true; continue; }
      obj[keys[i].value] = vals[i].state === 'found' ? vals[i].value : null;
      if(vals[i].state !== 'found') partial = true;
    }
    result = { state: partial ? 'partial' : 'found', type:'dict', value: obj };
  } else {
    result = raw;
  }
  ctx.cache.set(index, result);
  return result;
}
/* Punto de entrada. Devuelve { state:'found'|'partial'|'unavailable', value, objectCount, anomalies,
   origin:'structural' }. NUNCA lanza: cualquier fallo se convierte en 'unavailable' con la anomalía anotada. */
function parseBinaryPlist(bytes){
  const anomalies = [];
  if(bytes.length > BPLIST_LIMITS.maxBytes){ bplistAnomaly(anomalies, 'file_too_large', bytes.length); return { state:'unavailable', value:null, objectCount:0, anomalies, origin:'structural', format:'binary' }; }
  if(!isBinaryPlist(bytes)){ bplistAnomaly(anomalies, 'not_bplist_magic'); return { state:'unavailable', value:null, objectCount:0, anomalies, origin:'structural', format:'binary' }; }
  try{
    const trailer = parseBplistTrailer(bytes, anomalies);
    if(!trailer) return { state:'unavailable', value:null, objectCount:0, anomalies, origin:'structural', format:'binary' };
    const offsetTable = parseBplistOffsetTable(bytes, trailer, anomalies);
    if(!offsetTable) return { state:'unavailable', value:null, objectCount: trailer.numObjects, anomalies, origin:'structural', format:'binary' };
    const ctx = { anomalies, refSize: trailer.objectRefSize, cache: new Map(), resolving: new Set(), depth: 0, objectsVisited: 0 };
    const root = bplistResolveIndex(bytes, trailer.topObject, offsetTable, ctx);
    return { state: root.state === 'found' ? 'found' : (root.state === 'unavailable' ? 'partial' : root.state), value: root.value !== undefined ? root.value : null, objectCount: trailer.numObjects, anomalies, origin:'structural', format:'binary' };
  }catch(e){
    bplistAnomaly(anomalies, 'unexpected_exception', e && e.message);
    return { state:'unavailable', value:null, objectCount:0, anomalies, origin:'structural', format:'binary' };
  }
}

/* =========================================================================
   v199 — Parser ESTRUCTURAL de plist en XML (documento, punto 1: "normalizar XML y binary plist para que
   produzcan una representación equivalente"). No usa DOMParser (evita depender de un motor XML de
   propósito general, sujeto a comportamientos y límites distintos entre navegadores) ni expresiones
   regulares sueltas por clave (lo que hacía v198): es un tokenizador+parser de descenso recursivo
   acotado, restringido a la DTD real de Apple (plist/dict/array/string/integer/real/true/false/date/data/
   key), con pila explícita de anidamiento, límites de tamaño/profundidad y sin resolución de DTD externa
   ni de entidades más allá de las 5 predefinidas de XML (&amp; &lt; &gt; &quot; &apos;) — así que no hay
   expansión de entidades ni lectura de recursos externos declarados en el propio archivo. */
const XMLPLIST_LIMITS = { maxBytes: 32 * 1024 * 1024, maxDepth: 64, maxNodes: 200000 };
function xmlPlistAnomaly(list, code, detail){ const a = { code }; if(detail !== undefined) a.detail = String(detail).slice(0, 200); list.push(a); }
function decodeXmlEntitiesStrict(s, anomalies){
  return s.replace(/&(#x?[0-9a-fA-F]+|amp|lt|gt|quot|apos);/g, (m, e)=>{
    if(e === 'amp') return '&'; if(e === 'lt') return '<'; if(e === 'gt') return '>'; if(e === 'quot') return '"'; if(e === 'apos') return "'";
    if(e[0] === '#'){
      const cp = e[1] === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      if(Number.isFinite(cp) && cp >= 0 && cp <= 0x10FFFF){ try{ return String.fromCodePoint(cp); }catch(_){ } }
    }
    xmlPlistAnomaly(anomalies, 'unknown_entity', m); return m;
  });
}
// Tokenizador simple: etiquetas de apertura/cierre/autocontenidas y texto entre ellas. No soporta atributos
// (el DTD de plist no los usa en la práctica) ni CDATA (plist no lo usa); si aparecen, se anota y se ignoran.
function xmlPlistTokenize(text, anomalies){
  const toks = []; let i = 0; const n = text.length;
  while(i < n){
    if(text[i] === '<'){
      if(text.startsWith('<!--', i)){ const end = text.indexOf('-->', i+4); if(end < 0){ xmlPlistAnomaly(anomalies, 'unterminated_comment'); break; } i = end + 3; continue; }
      if(text.startsWith('<!DOCTYPE', i)){ let depth = 1, j = i + 9; while(j < n && depth > 0){ if(text[j] === '[') depth++; else if(text[j] === ']') depth--; else if(text[j] === '>' && depth === 1){ j++; break; } j++; } i = j; continue; }
      if(text.startsWith('<?', i)){ const end = text.indexOf('?>', i); if(end < 0){ xmlPlistAnomaly(anomalies, 'unterminated_pi'); break; } i = end + 2; continue; }
      if(text.startsWith('<![CDATA[', i)){ const end = text.indexOf(']]>', i); if(end < 0){ xmlPlistAnomaly(anomalies, 'unterminated_cdata'); break; } xmlPlistAnomaly(anomalies, 'cdata_ignored'); i = end + 3; continue; }
      const close = text.indexOf('>', i);
      if(close < 0){ xmlPlistAnomaly(anomalies, 'unterminated_tag'); break; }
      let raw = text.slice(i+1, close).trim();
      const selfClosing = raw.endsWith('/');
      if(selfClosing) raw = raw.slice(0, -1).trim();
      const isEnd = raw.startsWith('/');
      const name = (isEnd ? raw.slice(1) : raw).split(/\s/)[0];
      toks.push({ kind: isEnd ? 'end' : (selfClosing ? 'empty' : 'start'), name });
      if(toks.length > XMLPLIST_LIMITS.maxNodes){ xmlPlistAnomaly(anomalies, 'node_limit_reached'); return toks; }
      i = close + 1;
    } else {
      const next = text.indexOf('<', i);
      const text_ = next < 0 ? text.slice(i) : text.slice(i, next);
      if(text_.length) toks.push({ kind:'text', value: decodeXmlEntitiesStrict(text_, anomalies) });
      i = next < 0 ? n : next;
    }
  }
  return toks;
}
const XML_PLIST_LEAF_TAGS = new Set(['string','integer','real','date','data','key']);
/* Descenso recursivo sobre la lista de tokens. Devuelve { value, nextIndex } o null si la estructura no es
   interpretable (etiqueta de cierre inesperada, profundidad excedida...) — nunca lanza. */
function xmlPlistParseValue(toks, idx, depth, anomalies){
  if(depth > XMLPLIST_LIMITS.maxDepth){ xmlPlistAnomaly(anomalies, 'depth_limit_reached', depth); return null; }
  while(idx < toks.length && toks[idx].kind === 'text') idx++; // espacios/texto suelto entre etiquetas: se ignora
  if(idx >= toks.length){ xmlPlistAnomaly(anomalies, 'unexpected_end_of_tokens'); return null; }
  const t = toks[idx];
  if(t.kind === 'end'){ xmlPlistAnomaly(anomalies, 'unexpected_close_tag', t.name); return null; }
  if(t.name === 'true' || t.name === 'false'){ return { value: t.name === 'true', nextIndex: idx+1 }; }
  if(t.kind === 'empty'){
    if(t.name === 'string' || t.name === 'key' || t.name === 'data') return { value:'', nextIndex: idx+1 };
    if(t.name === 'array') return { value: [], nextIndex: idx+1 };
    if(t.name === 'dict') return { value: {}, nextIndex: idx+1 };
    return { value: null, nextIndex: idx+1 };
  }
  if(t.kind !== 'start'){ xmlPlistAnomaly(anomalies, 'unexpected_token', t.kind+':'+(t.name||t.value)); return null; }
  if(XML_PLIST_LEAF_TAGS.has(t.name)){
    let text = ''; let j = idx+1;
    while(j < toks.length && toks[j].kind === 'text'){ text += toks[j].value; j++; }
    if(!(j < toks.length && toks[j].kind === 'end' && toks[j].name === t.name)){ xmlPlistAnomaly(anomalies, 'unclosed_leaf_tag', t.name); return null; }
    let value;
    if(t.name === 'integer'){ const n = Number(text.trim()); if(!Number.isFinite(n)){ xmlPlistAnomaly(anomalies, 'bad_integer', text.slice(0,30)); return null; } value = n; }
    else if(t.name === 'real'){ const n = Number(text.trim()); if(!Number.isFinite(n)){ xmlPlistAnomaly(anomalies, 'bad_real', text.slice(0,30)); return null; } value = n; }
    else if(t.name === 'date') value = text.trim();
    else if(t.name === 'data'){ try{ value = b64ToBytes(text.replace(/\s+/g, '')); }catch(e){ xmlPlistAnomaly(anomalies, 'bad_base64_data'); return null; } }
    else value = text; // string / key
    return { value, nextIndex: j+1, isKey: t.name === 'key' };
  }
  if(t.name === 'array'){
    const arr = []; let j = idx+1;
    while(true){
      while(j < toks.length && toks[j].kind === 'text') j++;
      if(j >= toks.length){ xmlPlistAnomaly(anomalies, 'unclosed_array'); return { value: arr, nextIndex: j, partial:true }; }
      if(toks[j].kind === 'end' && toks[j].name === 'array') return { value: arr, nextIndex: j+1 };
      const r = xmlPlistParseValue(toks, j, depth+1, anomalies);
      if(!r) return { value: arr, nextIndex: j+1, partial:true };
      arr.push(r.value); j = r.nextIndex;
      if(arr.length > 100000){ xmlPlistAnomaly(anomalies, 'array_too_large'); return { value: arr, nextIndex: j, partial:true }; }
    }
  }
  if(t.name === 'dict'){
    const obj = {}; let j = idx+1; let partial = false;
    while(true){
      while(j < toks.length && toks[j].kind === 'text') j++;
      if(j >= toks.length){ xmlPlistAnomaly(anomalies, 'unclosed_dict'); return { value: obj, nextIndex: j, partial:true }; }
      if(toks[j].kind === 'end' && toks[j].name === 'dict') return { value: obj, nextIndex: j+1, partial };
      if(!(toks[j].kind === 'start' && toks[j].name === 'key')){ xmlPlistAnomaly(anomalies, 'dict_expected_key', toks[j].name||toks[j].kind); partial = true; j++; continue; }
      const kr = xmlPlistParseValue(toks, j, depth+1, anomalies);
      if(!kr){ partial = true; j++; continue; }
      j = kr.nextIndex;
      while(j < toks.length && toks[j].kind === 'text') j++;
      if(j >= toks.length || (toks[j].kind === 'end' && toks[j].name === 'dict')){ xmlPlistAnomaly(anomalies, 'dict_key_without_value', kr.value); partial = true; break; }
      const vr = xmlPlistParseValue(toks, j, depth+1, anomalies);
      if(!vr){ partial = true; j++; continue; }
      obj[kr.value] = vr.value; j = vr.nextIndex;
      if(Object.keys(obj).length > 100000){ xmlPlistAnomaly(anomalies, 'dict_too_large'); return { value: obj, nextIndex: j, partial:true }; }
    }
  }
  xmlPlistAnomaly(anomalies, 'unsupported_tag', t.name);
  return null;
}
/* Punto de entrada. Igual forma de salida que parseBinaryPlist(): { state, value, anomalies, origin:'structural',
   format:'xml' }. Busca el primer <dict>/<array> tras <plist ...> (el nivel raíz real de Info.plist). */
function parsePlistXmlStructural(text){
  const anomalies = [];
  if(text.length > XMLPLIST_LIMITS.maxBytes){ xmlPlistAnomaly(anomalies, 'file_too_large', text.length); return { state:'unavailable', value:null, anomalies, origin:'structural', format:'xml' }; }
  try{
    const toks = xmlPlistTokenize(text, anomalies);
    let i = toks.findIndex(t => t.kind === 'start' && t.name === 'plist');
    if(i < 0){ xmlPlistAnomaly(anomalies, 'no_plist_root'); return { state:'unavailable', value:null, anomalies, origin:'structural', format:'xml' }; }
    const r = xmlPlistParseValue(toks, i+1, 0, anomalies);
    if(!r) return { state:'unavailable', value:null, anomalies, origin:'structural', format:'xml' };
    return { state: r.partial ? 'partial' : 'found', value: r.value, anomalies, origin:'structural', format:'xml' };
  }catch(e){
    xmlPlistAnomaly(anomalies, 'unexpected_exception', e && e.message);
    return { state:'unavailable', value:null, anomalies, origin:'structural', format:'xml' };
  }
}
/* Detecta el formato (binario vs XML/texto) y despacha al parser correspondiente — punto 1 del documento
   ("detectar automáticamente XML/texto frente a binary plist"). Nunca decide por la extensión del archivo. */
function parsePlistAuto(bytes){
  if(isBinaryPlist(bytes)) return parseBinaryPlist(bytes);
  let text;
  try{ text = new TextDecoder('utf-8', { fatal:false }).decode(bytes); }
  catch(e){ return { state:'unavailable', value:null, anomalies:[{code:'undecodable_bytes'}], origin:'structural', format:'unknown' }; }
  return parsePlistXmlStructural(text);
}
/* Lectura de una clave del NIVEL RAÍZ de un plist ya parseado, con la distinción exigida por el documento
   (punto 5): 'not_found' solo si el dict raíz se interpretó (found/partial) y la clave no está en él;
   'unavailable' si ni siquiera se pudo interpretar el dict raíz (nunca se confunde con ausencia real). */
function plistLookup(parsed, key){
  if(!parsed || parsed.state === 'unavailable') return { state:'unavailable', value:null };
  if(!parsed.value || typeof parsed.value !== 'object' || Array.isArray(parsed.value)) return { state:'unavailable', value:null };
  if(Object.prototype.hasOwnProperty.call(parsed.value, key)) return { state:'found', value: parsed.value[key] };
  return { state: parsed.state === 'partial' ? 'partial' : 'not_found', value: null };
}

/* =========================================================================
   v199 — Análisis estructural de Mach-O (documento, punto 3). Cabeceras, arquitecturas (incluye
   Universal/Fat), load commands reconocidos vs solo detectados, bibliotecas enlazadas y metadatos de
   firma/código LOCALIZABLES ESTRUCTURALMENTE (nunca una verificación criptográfica — eso se declara aparte
   en macho_v199_codesign.js). No hay desensamblador ni análisis de código: solo cabeceras y tablas.
   ========================================================================= */
const MACHO_LIMITS = { maxBytes: 200 * 1024 * 1024, maxLoadCommands: 20000, maxFatArchs: 64, maxLibraries: 5000, maxSegments: 2000 };
const MH_MAGIC = 0xfeedface, MH_CIGAM = 0xcefaedfe, MH_MAGIC_64 = 0xfeedfacf, MH_CIGAM_64 = 0xcffaedfe;
const FAT_MAGIC = 0xcafebabe, FAT_CIGAM = 0xbebafeca, FAT_MAGIC_64 = 0xcafebabf, FAT_CIGAM_64 = 0xbfbafeca;
const CPU_TYPE_NAMES = { 0x7: 'x86', 0x1000007: 'x86_64', 0xc: 'ARM', 0x100000c: 'ARM64', 0x12: 'PowerPC', 0x1000012: 'PowerPC64' };
const CPU_SUBTYPE_ARM64_NAMES = { 0: 'ARM64 (todas)', 1: 'ARM64v8', 2: 'ARM64e' };
function machoAnomaly(list, code, detail){ const a = { code }; if(detail !== undefined) a.detail = String(detail).slice(0, 200); list.push(a); }
function cpuName(cputype, cpusubtype){
  const base = CPU_TYPE_NAMES[cputype >>> 0] || ('desconocido (0x'+(cputype>>>0).toString(16)+')');
  if((cputype >>> 0) === 0x100000c && CPU_SUBTYPE_ARM64_NAMES[cpusubtype & 0x00ffffff] !== undefined) return CPU_SUBTYPE_ARM64_NAMES[cpusubtype & 0x00ffffff];
  return base;
}
// v206 fase 2 (bug corregido): la tabla de v205 tenía varios valores erróneos — 0x18 NO es LC_LOAD_WEAK_DYLIB (es
// 0x80000018), LC_LOAD_UPWARD_DYLIB es 0x80000023, LC_REEXPORT_DYLIB es 0x8000001f, y LC_RPATH (0x8000001c) se contaba
// como biblioteca. Consecuencia: los dylibs weak/upward/reexport NUNCA se listaban (falso negativo) y los rpaths
// aparecían como bibliotecas. Valores tomados de <mach-o/loader.h> (LC_REQ_DYLD = 0x80000000).
const LC_REQ_DYLD = 0x80000000;
const LC_KNOWN = {
  0x1:'LC_SEGMENT', 0x2:'LC_SYMTAB', 0x4:'LC_THREAD', 0x5:'LC_UNIXTHREAD', 0xb:'LC_DYSYMTAB', 0xc:'LC_LOAD_DYLIB', 0xd:'LC_ID_DYLIB', 0xe:'LC_LOAD_DYLINKER', 0xf:'LC_ID_DYLINKER',
  0x10:'LC_PREBOUND_DYLIB', 0x11:'LC_ROUTINES', 0x12:'LC_SUB_FRAMEWORK', 0x13:'LC_SUB_UMBRELLA', 0x14:'LC_SUB_CLIENT', 0x15:'LC_SUB_LIBRARY', 0x16:'LC_TWOLEVEL_HINTS', 0x17:'LC_PREBIND_CKSUM',
  0x80000018:'LC_LOAD_WEAK_DYLIB', 0x19:'LC_SEGMENT_64', 0x1a:'LC_ROUTINES_64', 0x1b:'LC_UUID', 0x8000001c:'LC_RPATH', 0x1d:'LC_CODE_SIGNATURE', 0x1e:'LC_SEGMENT_SPLIT_INFO', 0x8000001f:'LC_REEXPORT_DYLIB',
  0x20:'LC_LAZY_LOAD_DYLIB', 0x21:'LC_ENCRYPTION_INFO', 0x22:'LC_DYLD_INFO', 0x80000022:'LC_DYLD_INFO_ONLY', 0x80000023:'LC_LOAD_UPWARD_DYLIB', 0x24:'LC_VERSION_MIN_MACOSX', 0x25:'LC_VERSION_MIN_IPHONEOS',
  0x26:'LC_FUNCTION_STARTS', 0x27:'LC_DYLD_ENVIRONMENT', 0x80000028:'LC_MAIN', 0x29:'LC_DATA_IN_CODE', 0x2a:'LC_SOURCE_VERSION', 0x2b:'LC_DYLIB_CODE_SIGN_DRS', 0x2c:'LC_ENCRYPTION_INFO_64', 0x2d:'LC_LINKER_OPTION',
  0x2e:'LC_LINKER_OPTIMIZATION_HINT', 0x2f:'LC_VERSION_MIN_TVOS', 0x30:'LC_VERSION_MIN_WATCHOS', 0x31:'LC_NOTE', 0x32:'LC_BUILD_VERSION', 0x80000033:'LC_DYLD_EXPORTS_TRIE', 0x80000034:'LC_DYLD_CHAINED_FIXUPS', 0x80000035:'LC_FILESET_ENTRY',
};
const LC_DYLIB_CMDS = new Set([0xc, 0xd, 0x80000018, 0x8000001f, 0x20, 0x80000023]); // dylib_command: llevan nombre embebido (lc_str)
const LC_LOAD_KIND = { 0xc:'normal', 0x80000018:'weak', 0x8000001f:'reexport', 0x20:'lazy', 0x80000023:'upward' }; // tipos de DEPENDENCIA (0xd = ID propio, no es dependencia)
function u32(dv, off, le){ return dv.getUint32(off, le) >>> 0; }
function readCString(bytes, start, maxLen){
  let end = start; const limit = Math.min(bytes.length, start + maxLen);
  while(end < limit && bytes[end] !== 0) end++;
  if(end >= bytes.length) return null;
  return new TextDecoder('utf-8', { fatal:false }).decode(bytes.slice(start, end));
}
/* Un solo Mach-O "delgado" (no Fat). offsetInFile permite reportar posiciones absolutas cuando viene de un
   slice de un Fat binary. Nunca lanza: cualquier fallo se traduce en anomalía + estado parcial/unavailable. */
function parseThinMachO(bytes, offsetInFile){
  const anomalies = [];
  if(bytes.length < 28){ machoAnomaly(anomalies, 'header_too_short'); return { state:'unavailable', anomalies }; }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  const magicRaw = dv.getUint32(0, false);
  let is64, le;
  if(magicRaw === MH_MAGIC){ is64 = false; le = false; } else if(magicRaw === MH_CIGAM){ is64 = false; le = true; }
  else if(magicRaw === MH_MAGIC_64){ is64 = true; le = false; } else if(magicRaw === MH_CIGAM_64){ is64 = true; le = true; }
  else { machoAnomaly(anomalies, 'bad_magic', '0x'+magicRaw.toString(16)); return { state:'unavailable', anomalies }; }
  const headerSize = is64 ? 32 : 28;
  if(bytes.length < headerSize){ machoAnomaly(anomalies, 'header_truncated'); return { state:'unavailable', anomalies }; }
  const cputype = dv.getInt32(4, le), cpusubtype = dv.getInt32(8, le), filetype = u32(dv, 12, le);
  const ncmds = u32(dv, 16, le), sizeofcmds = u32(dv, 20, le);
  if(ncmds > MACHO_LIMITS.maxLoadCommands){ machoAnomaly(anomalies, 'too_many_load_commands', ncmds); return { state:'unavailable', anomalies, bits: is64?64:32, arch: cpuName(cputype,cpusubtype) }; }
  if(headerSize + sizeofcmds > bytes.length){ machoAnomaly(anomalies, 'load_commands_extend_beyond_buffer'); }
  const loadCommands = []; const libraries = []; const segments = []; let codeSignature = null, uuid = null, encryptionInfo = null;
  const flags = u32(dv, 24, le); const rpaths = []; const segmentProts = []; let installName = null; let dylinker = null; const sectionNames = [];
  let pos = headerSize; let parsedOk = 0, detectedOnly = 0, truncatedCmd = false;
  for(let i = 0; i < ncmds && pos + 8 <= bytes.length; i++){
    const cmd = u32(dv, pos, le), cmdsize = u32(dv, pos+4, le);
    if(cmdsize < 8 || pos + cmdsize > bytes.length){ machoAnomaly(anomalies, 'load_command_out_of_bounds', `#${i} cmd=0x${cmd.toString(16)}`); truncatedCmd = true; break; }
    const name = LC_KNOWN[cmd] || null;
    const entry = { index: i, cmd, cmdName: name || ('desconocido (0x'+cmd.toString(16)+')'), cmdsize, offset: offsetInFile + pos, parsed: false };
    if(LC_DYLIB_CMDS.has(cmd) && cmdsize >= 24){
      const nameOffset = u32(dv, pos+8, le);
      if(nameOffset >= 24 && pos + nameOffset < pos + cmdsize){
        const str = readCString(bytes, pos + nameOffset, cmdsize - nameOffset);
        if(str !== null){ if(cmd === 0xd){ installName = str; } else libraries.push({ path: str, cmdName: entry.cmdName, kind: LC_LOAD_KIND[cmd] || 'normal' }); entry.parsed = true; entry.library = str; parsedOk++; }
        else { machoAnomaly(anomalies, 'dylib_name_unreadable', entry.cmdName); detectedOnly++; }
      } else { machoAnomaly(anomalies, 'dylib_name_offset_out_of_bounds', entry.cmdName); detectedOnly++; }
    } else if(cmd === 0xe && cmdsize >= 12){
      const po = u32(dv, pos+8, le); if(po >= 12 && po < cmdsize){ dylinker = readCString(bytes, pos + po, Math.min(cmdsize - po, 256)); entry.parsed = true; parsedOk++; } else detectedOnly++;
    } else if(cmd === 0x8000001c && cmdsize >= 12){
      const po = u32(dv, pos+8, le); if(po >= 12 && po < cmdsize){ const rp = readCString(bytes, pos + po, cmdsize - po); if(rp !== null && rpaths.length < 64){ rpaths.push(rp); entry.parsed = true; entry.rpath = rp; parsedOk++; } else detectedOnly++; } else detectedOnly++;
    } else if((cmd === 0x1 || cmd === 0x19) && segments.length < MACHO_LIMITS.maxSegments){
      const segname = readCString(bytes, pos+8, 16);
      const protOff = cmd === 0x19 ? pos + 56 : pos + 40; if(protOff + 8 <= pos + cmdsize) segmentProts.push({ name: segname || '?', maxprot: u32(dv, protOff, le), initprot: u32(dv, protOff + 4, le) });
      { const is64s = cmd === 0x19; const nsects = u32(dv, pos + (is64s ? 64 : 48), le); const secBase = pos + (is64s ? 72 : 56); const secSize = is64s ? 80 : 68; for(let k = 0; k < Math.min(nsects, 64) && secBase + (k + 1) * secSize <= pos + cmdsize; k++){ if(sectionNames.length < 200) sectionNames.push([readCString(bytes, secBase + k * secSize + 16, 16) || '', readCString(bytes, secBase + k * secSize, 16) || '']); } }
      segments.push(segname || '?'); entry.parsed = true; entry.segname = segname; parsedOk++;
    } else if(cmd === 0x1d && cmdsize >= 16){
      codeSignature = { dataoff: u32(dv, pos+8, le), datasize: u32(dv, pos+12, le) }; entry.parsed = true; parsedOk++;
    } else if(cmd === 0x1b && cmdsize >= 24){
      uuid = Array.from(bytes.slice(pos+8, pos+24)).map(b=>b.toString(16).padStart(2,'0')).join(''); entry.parsed = true; parsedOk++;
    } else if((cmd === 0x21 || cmd === 0x2c) && cmdsize >= 20){
      const cryptid = u32(dv, pos+16, le); encryptionInfo = { cryptid, encrypted: cryptid !== 0 }; entry.parsed = true; parsedOk++;
    } else if(cmd === 0x25 || cmd === 0x24){
      entry.parsed = true; parsedOk++; // versión mínima de SO: se detecta, no se necesitan más campos ahora mismo
    } else {
      detectedOnly++; // reconocido por número (LC_KNOWN) o no: en cualquier caso, aquí solo se cuenta como "visto", no interpretado en detalle
    }
    loadCommands.push(entry);
    pos += cmdsize;
    if(loadCommands.length >= MACHO_LIMITS.maxLoadCommands){ machoAnomaly(anomalies, 'load_command_limit_reached'); break; }
  }
  return {
    state: truncatedCmd ? 'partial' : 'found', anomalies, bits: is64 ? 64 : 32, littleEndian: le,
    arch: cpuName(cputype, cpusubtype), cputype, cpusubtype, filetype,
    ncmdsDeclared: ncmds, loadCommandsRead: loadCommands.length, loadCommands, libraries, segments,
    codeSignature, uuid, encryptionInfo, headerOffset: offsetInFile, flags, rpaths, segmentProts, installName, dylinker, sectionNames,
    parsedCount: parsedOk, detectedOnlyCount: detectedOnly,
  };
}
/* Punto de entrada: detecta Mach-O delgado vs Fat/Universal, o "no es Mach-O" (not_applicable, no unavailable
   — el documento pide distinguir "no hay Mach-O en el alcance" de "había Mach-O pero no se pudo leer"). */
function parseMachO(bytes){
  if(bytes.length > MACHO_LIMITS.maxBytes) return { state:'unavailable', anomalies:[{code:'file_too_large', detail:String(bytes.length)}], isMachO:true, isFat:false };
  if(bytes.length < 4) return { state:'not_applicable', anomalies:[{code:'too_short_to_identify'}], isMachO:false, isFat:false };
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  const magic = dv.getUint32(0, false);
  if(magic === FAT_MAGIC || magic === FAT_CIGAM || magic === FAT_MAGIC_64 || magic === FAT_CIGAM_64){
    const anomalies = [];
    const is64 = (magic === FAT_MAGIC_64 || magic === FAT_CIGAM_64);
    if(bytes.length < 8){ machoAnomaly(anomalies, 'fat_header_too_short'); return { state:'unavailable', anomalies, isMachO:true, isFat:true }; }
    const nfat = dv.getUint32(4, false); // el fat_header SIEMPRE es big-endian, sea cual sea el binario que contenga
    if(nfat > MACHO_LIMITS.maxFatArchs){ machoAnomaly(anomalies, 'too_many_fat_archs', nfat); return { state:'unavailable', anomalies, isMachO:true, isFat:true }; }
    const archEntrySize = is64 ? 32 : 20;
    const slices = []; let truncated = false;
    for(let i=0;i<nfat;i++){
      const base = 8 + i*archEntrySize;
      if(base + archEntrySize > bytes.length){ machoAnomaly(anomalies, 'fat_arch_table_out_of_bounds', i); truncated = true; break; }
      const cputype = dv.getInt32(base, false), cpusubtype = dv.getInt32(base+4, false);
      // fat_arch (32 bits): cputype(4)@0 cpusubtype(4)@4 offset(4)@8 size(4)@12 align(4)@16 — todo big-endian.
      // fat_arch_64 añade reserved(4) al final; offset/size pasan a 8 bytes: offset(8)@8 size(8)@16 align(4)@24 reserved(4)@28.
      const offset = is64 ? Number(dv.getBigUint64(base+8, false)) : dv.getUint32(base+8, false);
      const size = is64 ? Number(dv.getBigUint64(base+16, false)) : dv.getUint32(base+12, false);
      if(offset < 0 || size < 0 || offset + size > bytes.length){ machoAnomaly(anomalies, 'fat_arch_slice_out_of_bounds', `#${i} off=${offset} size=${size}`); slices.push({ cputype, cpusubtype, arch: cpuName(cputype,cpusubtype), state:'unavailable' }); continue; }
      const slice = parseThinMachO(bytes.slice(offset, offset+size), offset);
      slices.push(Object.assign({ cputype, cpusubtype, offset, size }, slice));
    }
    return { state: truncated ? 'partial' : 'found', isMachO:true, isFat:true, archCount: nfat, slices, anomalies };
  }
  if(magic === MH_MAGIC || magic === MH_CIGAM || magic === MH_MAGIC_64 || magic === MH_CIGAM_64){
    const thin = parseThinMachO(bytes, 0);
    return Object.assign({ isMachO:true, isFat:false }, thin);
  }
  return { state:'not_applicable', anomalies:[{code:'not_macho_magic'}], isMachO:false, isFat:false };
}
function classifyLibraryPath(path){
  if(/^@rpath\//.test(path)) return 'rpath';
  if(/^@executable_path\//.test(path)) return 'executable_path';
  if(/^@loader_path\//.test(path)) return 'loader_path';
  if(/^\/System\/Library\//.test(path) || /^\/usr\/lib\//.test(path)) return 'system';
  if(/\.framework\//.test(path)) return 'framework';
  return 'other';
}

/* =========================================================================
   v199 — Bloque de firma de código de Mach-O (Code Signing SuperBlob), documento puntos 2 y 3. Formato
   de Apple (cs_blobs.h, código abierto en Darwin): en el offset dado por LC_CODE_SIGNATURE hay un
   SuperBlob (magic 0xfade0cc0) con una tabla de sub-blobs. Cada sub-blob tiene su propia cabecera
   magic+length (TODO big-endian). El sub-blob de entitlements (magic 0xfade7171) contiene el plist XML de
   entitlements EN CLARO — leerlo no requiere ninguna verificación criptográfica, y por eso Vigía SÍ puede
   extraerlo de forma estructural real. El CodeDirectory (magic 0xfade0c02) da el identificador y el
   Team ID declarados por el firmante — declarados, no verificados: nada aquí comprueba que la firma CMS
   (blob 0xfade0b01, que NO se interpreta) sea matemáticamente válida. */
const CS_SUPERBLOB_MAGIC = 0xfade0cc0, CS_CODEDIRECTORY_MAGIC = 0xfade0c02, CS_REQUIREMENTS_MAGIC = 0xfade0c01,
      CS_ENTITLEMENTS_MAGIC = 0xfade7171, CS_ENTITLEMENTS_DER_MAGIC = 0xfade7172, CS_BLOBWRAPPER_MAGIC = 0xfade0b01,
      CS_CODEDIRECTORY_MAGIC_ALT = { 0xfade0c02:'CodeDirectory' };
const CS_SLOT_NAMES = { 0:'CodeDirectory', 1:'Requirements', 2:'CMS (firma)', 5:'Entitlements', 7:'Entitlements (DER)', 0x10000: 'CMS (firma, alterno)' };
const CS_HASH_TYPE_NAMES = { 0:'ninguno', 1:'SHA-1', 2:'SHA-256', 3:'SHA-256 (truncado)', 4:'SHA-384' };
function csAnomaly(list, code, detail){ const a = { code }; if(detail !== undefined) a.detail = String(detail).slice(0, 200); list.push(a); }
/* dataoff/datasize vienen de LC_CODE_SIGNATURE (ya validados como dentro del buffer por parseThinMachO al
   construir codeSignature). Devuelve { state, codeDirectory, entitlements, entitlementsDer, requirementsPresent,
   cmsPresent, blobs, anomalies } — nunca lanza, nunca verifica nada criptográficamente. */
function parseCodeSignatureSuperBlob(bytes, dataoff, datasize){
  const anomalies = [];
  if(dataoff < 0 || datasize < 8 || dataoff + datasize > bytes.length){ csAnomaly(anomalies, 'superblob_out_of_bounds'); return { state:'unavailable', anomalies }; }
  const dv = new DataView(bytes.buffer, bytes.byteOffset + dataoff, datasize);
  const magic = dv.getUint32(0, false);
  if(magic !== CS_SUPERBLOB_MAGIC){ csAnomaly(anomalies, 'not_a_superblob', '0x'+magic.toString(16)); return { state:'unavailable', anomalies }; }
  const length = dv.getUint32(4, false), count = dv.getUint32(8, false);
  if(length > datasize){ csAnomaly(anomalies, 'superblob_length_exceeds_declared_size'); }
  if(count > 200){ csAnomaly(anomalies, 'too_many_blobs', count); return { state:'unavailable', anomalies }; }
  const blobs = []; let truncated = false;
  for(let i=0;i<count;i++){
    const idxOff = 12 + i*8;
    if(idxOff + 8 > datasize){ csAnomaly(anomalies, 'blob_index_out_of_bounds', i); truncated = true; break; }
    const type = dv.getUint32(idxOff, false), offset = dv.getUint32(idxOff+4, false);
    if(offset + 8 > datasize){ csAnomaly(anomalies, 'blob_out_of_bounds', `tipo ${type}`); blobs.push({ type, state:'unavailable' }); continue; }
    const bmagic = dv.getUint32(offset, false), blen = dv.getUint32(offset+4, false);
    if(offset + blen > datasize){ csAnomaly(anomalies, 'blob_length_out_of_bounds', `tipo ${type}`); blobs.push({ type, magic:bmagic, state:'partial' }); continue; }
    blobs.push({ type, slotName: CS_SLOT_NAMES[type] || ('tipo desconocido ('+type+')'), magic: bmagic, offset: dataoff+offset, length: blen, state:'found' });
  }
  const cdBlob = blobs.find(b => b.magic === CS_CODEDIRECTORY_MAGIC && b.state === 'found');
  let codeDirectory = null;
  if(cdBlob){
    const cdDv = new DataView(bytes.buffer, bytes.byteOffset + cdBlob.offset, cdBlob.length);
    if(cdBlob.length >= 44){
      const version = cdDv.getUint32(8, false), hashType = cdDv.getUint8(12 + 0) /* placeholder, se ajusta abajo */;
      // Layout real de CS_CodeDirectory (cs_blobs.h): magic(4) length(4) version(4) flags(4) hashOffset(4)
      // identOffset(4) nSpecialSlots(4) nCodeSlots(4) codeLimit(4) hashSize(1) hashType(1) platform(1) pageSize(1) spare2(4)
      const identOffset = cdDv.getUint32(20, false), hType = cdDv.getUint8(37), hSize = cdDv.getUint8(36);
      let identifier = null;
      if(identOffset > 0 && identOffset < cdBlob.length){ identifier = readCString(bytes, cdBlob.offset + identOffset, cdBlob.length - identOffset); }
      let teamId = null;
      if(version >= 0x20200 && cdBlob.length >= 52){ // teamOffset solo existe desde la versión que lo introduce (0x20200)
        const teamOffset = cdDv.getUint32(48, false); // struct-relative absoluto (desde "magic"): spec cs_blobs.h
        if(teamOffset > 0 && teamOffset < cdBlob.length) teamId = readCString(bytes, cdBlob.offset + teamOffset, cdBlob.length - teamOffset);
      }
      codeDirectory = { flags: '0x'+cdDv.getUint32(12, false).toString(16), version: '0x'+version.toString(16), hashType: CS_HASH_TYPE_NAMES[hType] || ('desconocido ('+hType+')'), hashSize: hSize, identifier, teamId: teamId || null, teamIdPresent: !!teamId };
    } else csAnomaly(anomalies, 'codedirectory_too_short');
  }
  const entBlob = blobs.find(b => b.magic === CS_ENTITLEMENTS_MAGIC && b.state === 'found');
  let entitlements = null;
  if(entBlob){
    const plistBytes = bytes.slice(entBlob.offset + 8, entBlob.offset + entBlob.length); // tras magic(4)+length(4) viene el plist XML en claro
    const text = new TextDecoder('utf-8', { fatal:false }).decode(plistBytes);
    entitlements = parsePlistXmlStructural(text);
  }
  const entDerBlob = blobs.find(b => b.magic === CS_ENTITLEMENTS_DER_MAGIC && b.state === 'found');
  const reqBlob = blobs.find(b => b.magic === CS_REQUIREMENTS_MAGIC && b.state === 'found');
  const cmsBlob = blobs.find(b => (b.type === 2 || b.type === 0x10000) && b.state === 'found');
  return {
    state: truncated ? 'partial' : 'found', anomalies, blobCount: count, blobs,
    codeDirectory: codeDirectory || { state:'not_detected' },
    entitlements: entitlements || { state: 'not_detected' },
    entitlementsDerPresent: !!entDerBlob, // formato DER más reciente: se detecta su presencia, no se decodifica (fuera de alcance)
    requirementsPresent: !!reqBlob,
    cmsPresent: !!cmsBlob, // el blob de la firma CMS/PKCS#7 en sí: SOLO presencia, Vigía nunca decodifica ni verifica su contenido
  };
}

/* =========================================================================
   v199 — Entitlements de iOS (documento, punto 2): extracción estructural desde DOS fuentes
   independientes — el perfil de aprovisionamiento embebido (embedded.mobileprovision) y el bloque de
   firma de código del propio ejecutable Mach-O — y clasificación de las que tienen relevancia de
   seguridad conocida. Una entitlement DECLARADA es una autorización real concedida por el sistema si el
   binario se ejecuta con esa firma; a diferencia de una API de Android solo mencionada en el DEX, esto no
   es "podría no usarse": el sistema operativo SÍ la concede. Aun así, Vigía no comprueba si la app la
   EJERCE en tiempo de ejecución, y lo dice explícitamente en cada hallazgo.
   ========================================================================= */
/* =========================================================================
   v206 FASE 4 — IPA: ATS (NSAppTransportSecurity) y catálogo de capacidades de red/seguridad (V206-06).
   Se lee la CONFIGURACIÓN DECLARADA (Info.plist y entitlements); Vigía no observa tráfico real ni comprueba que se
   aplique (NSURLSession personalizado, WKWebView, librerías propias de TLS). No se afirma cobertura total: el catálogo
   es una lista curada y si el parser no pudo leer el plist/entitlements se declara «no determinable».
   ========================================================================= */
const ATS_KEYS_ROOT = ['NSAllowsArbitraryLoads','NSAllowsArbitraryLoadsForMedia','NSAllowsArbitraryLoadsInWebContent','NSAllowsLocalNetworking','NSExceptionDomains','NSRequiresCertificateTransparency'];
function atsClassifyDomain(d){
  const s = String(d).toLowerCase().trim(); if(!s) return 'empty';
  if(s === 'localhost' || /(^|\.)local$/.test(s) || /\.localhost$/.test(s)) return 'local';
  if(/^(127\.|10\.|192\.168\.|169\.254\.)/.test(s) || /^172\.(1[6-9]|2\d|3[01])\./.test(s) || s === '::1' || /^f[cd][0-9a-f]{2}:/.test(s)) return 'local_ip';
  if(/^\d{1,3}(\.\d{1,3}){3}$/.test(s) || /^[0-9a-f:]+:[0-9a-f:]*$/.test(s)) return 'public_ip';
  if(!s.includes('.')) return 'single_label';
  if(/^(com|net|org|io|co|es|de|uk|ru|cn|info|biz|app|dev)$/.test(s.replace(/^\*\./, ''))) return 'tld';
  return 'normal';
}
function analyzeAtsConfiguration(root, plistState, plistPresent, plistTooLarge){
  const F = []; if(!plistPresent || plistTooLarge) return F;
  const notDet = (why) => F.push({ sev:'low', id:'ipa.ats_unavailable', confidence:1, evidence:{ state:'unavailable', reason:why }, title:'No se puede determinar la configuración de ATS', basic:'Vigía no pudo leer el Info.plist con fiabilidad.', eli5:'No se ha podido leer la hoja de ajustes de red de la app.', desc:`${why} No se puede afirmar ni descartar que la app desactive App Transport Security.` });
  if(!root || plistState === 'unavailable'){ notDet('Info.plist no interpretable.'); return F; }
  const partialNote = plistState === 'partial' ? ' El Info.plist se leyó de forma PARCIAL: la ausencia de claves no es concluyente.' : '';
  const ats = root.NSAppTransportSecurity;
  const mk = (id, sev, title, basic, eli5, desc, ev) => F.push({ sev, dim:'privacy', id, confidence:0.9, evidence:Object.assign({ state: plistState === 'partial' ? 'partial' : 'parsed', source:'Info.plist' }, ev), title, basic, eli5, desc: desc + ' Es configuración DECLARADA: Vigía no observa tráfico real.' + partialNote });
  if(ats === undefined){ F.push({ sev: plistState === 'partial' ? 'low' : 'ok', id:'ipa.ats_default', confidence:0.8, evidence:{ state: plistState === 'partial' ? 'partial' : 'parsed', present:false }, title: plistState === 'partial' ? 'ATS: no se encontró NSAppTransportSecurity (lectura parcial)' : 'ATS: sin configuración propia (se aplica el comportamiento predeterminado)', basic:'La app no declara excepciones a App Transport Security.', eli5:'La app no pide saltarse la regla de que las conexiones deben ser cifradas (HTTPS).', desc:`No hay clave NSAppTransportSecurity en Info.plist: la plataforma aplica su configuración predeterminada de ATS (conexiones HTTPS con TLS moderno).${partialNote} Esto no garantiza que la app no use otras vías de red (librerías propias, WebViews con otra configuración).` }); return F; }
  if(ats === null || typeof ats !== 'object' || Array.isArray(ats)){ F.push({ sev:'low', id:'ipa.ats_malformed', confidence:0.8, evidence:{ state:'detected', type: Array.isArray(ats) ? 'array' : typeof ats }, title:'NSAppTransportSecurity con formato inesperado', basic:'La clave existe pero no es un diccionario.', eli5:'La hoja de ajustes de red está mal escrita.', desc:'Info.plist declara NSAppTransportSecurity con un tipo distinto de diccionario; el sistema ignorará o rechazará la configuración. No se puede interpretar.' }); return F; }
  const arb = ats.NSAllowsArbitraryLoads === true, web = ats.NSAllowsArbitraryLoadsInWebContent === true, media = ats.NSAllowsArbitraryLoadsForMedia === true, localNet = ats.NSAllowsLocalNetworking === true;
  const exc = (ats.NSExceptionDomains && typeof ats.NSExceptionDomains === 'object' && !Array.isArray(ats.NSExceptionDomains)) ? ats.NSExceptionDomains : {}; const domains = Object.keys(exc);
  const known = Object.keys(ats); const unknownKeys = known.filter(k => !ATS_KEYS_ROOT.includes(k));
  F.push({ sev:'ok', id:'ipa.ats_config', confidence:0.95, evidence:{ state: plistState === 'partial' ? 'partial' : 'parsed', arbitraryLoads:arb, inWebContent:web, forMedia:media, localNetworking:localNet, exceptionDomains:domains.length, certificateTransparency: ats.NSRequiresCertificateTransparency === true, otherKeys: unknownKeys.slice(0, 10) }, title:`ATS declarado: ArbitraryLoads ${arb ? 'SÍ' : 'no'} · WebContent ${web ? 'sí' : 'no'} · Media ${media ? 'sí' : 'no'} · LocalNetworking ${localNet ? 'sí' : 'no'} · ${domains.length} dominio(s) con excepción`, basic:'Resumen de la configuración de App Transport Security leída del Info.plist.', eli5:'La hoja de ajustes que dice si la app puede usar conexiones sin cifrar y con qué dominios.', desc:`NSAllowsArbitraryLoads=${arb}, NSAllowsArbitraryLoadsInWebContent=${web}, NSAllowsArbitraryLoadsForMedia=${media}, NSAllowsLocalNetworking=${localNet}, NSRequiresCertificateTransparency=${ats.NSRequiresCertificateTransparency === true}. ${unknownKeys.length ? 'Otras claves: ' + unknownKeys.slice(0, 6).join(', ') + '. ' : ''}Configuración declarada; Vigía no observa tráfico real.${partialNote}` });
  if(arb) mk('ipa.ats_arbitrary_loads', 'med', 'ATS desactivado de forma general (NSAllowsArbitraryLoads = true)', 'La app declara que puede conectarse sin exigir HTTPS ni TLS moderno a cualquier servidor.', 'Es como quitar la regla de «solo conexiones cifradas»: la app podría hablar con servidores sin cifrar.', `NSAllowsArbitraryLoads=true desactiva las garantías de ATS para las conexiones sin una excepción más específica${domains.length ? ` (hay ${domains.length} excepción(es) por dominio, que según la documentación de Apple tienen prioridad para ese dominio)` : ''}. Apple lo permite con justificación en revisión; es frecuente en apps antiguas o con SDKs de terceros, pero expone el tráfico a interceptación.`, { key:'NSAllowsArbitraryLoads' });
  if(web && !arb) mk('ipa.ats_web_content', 'low', 'ATS relajado para contenido web (NSAllowsArbitraryLoadsInWebContent)', 'Los WebViews de la app pueden cargar páginas sin HTTPS.', 'Solo la «ventana de navegador» de la app puede abrir páginas sin cifrar.', 'Permite cargas arbitrarias en WKWebView/UIWebView; el resto de conexiones siguen bajo ATS.', { key:'NSAllowsArbitraryLoadsInWebContent' });
  if(media && !arb) mk('ipa.ats_media', 'low', 'ATS relajado para medios (NSAllowsArbitraryLoadsForMedia)', 'El audio/vídeo de la app puede cargarse sin HTTPS.', 'La música o los vídeos pueden venir por una conexión sin cifrar.', 'Permite cargas HTTP para recursos de medios (AVFoundation).', { key:'NSAllowsArbitraryLoadsForMedia' });
  if(localNet){ const hasLocalDesc = typeof root.NSLocalNetworkUsageDescription === 'string'; const bonjour = Array.isArray(root.NSBonjourServices) ? root.NSBonjourServices.length : 0;
    mk('ipa.ats_local_networking', 'low', 'ATS permite conexiones a la red local (NSAllowsLocalNetworking)', 'La app puede conectarse sin HTTPS a direcciones de la red local (.local, IPs privadas).', 'Puede hablar sin cifrar con aparatos de tu casa (impresoras, cámaras).', `Habitual en apps que controlan dispositivos domésticos. ${hasLocalDesc ? 'Declara NSLocalNetworkUsageDescription (iOS 14+).' : 'No se encontró NSLocalNetworkUsageDescription.'} ${bonjour ? `Servicios Bonjour declarados: ${bonjour}.` : ''}`, { key:'NSAllowsLocalNetworking', localNetworkUsageDescription:hasLocalDesc, bonjourServices:bonjour }); }
  if(domains.length){
    const rows = []; const insecure = [], weakTls = [], noFs = [], broad = [], ipd = [], ctOn = [];
    for(const d of domains){ const c = (exc[d] && typeof exc[d] === 'object') ? exc[d] : {}; const kind = atsClassifyDomain(d); const inc = c.NSIncludesSubdomains === true; const http = c.NSExceptionAllowsInsecureHTTPLoads === true; const tls = typeof c.NSExceptionMinimumTLSVersion === 'string' ? c.NSExceptionMinimumTLSVersion : null; const fsOff = c.NSExceptionRequiresForwardSecrecy === false;
      rows.push(`${d} [${kind}]${inc ? ' +subdominios' : ''}${http ? ' · HTTP permitido' : ''}${tls ? ' · TLS mín. ' + tls : ''}${fsOff ? ' · sin forward secrecy' : ''}`);
      if(http) insecure.push([d, kind, inc]); if(tls && /^TLSv1\.[01]$/.test(tls)) weakTls.push([d, tls]); if(fsOff) noFs.push(d); if((kind === 'tld' || kind === 'single_label') && inc) broad.push(d); if(kind === 'public_ip') ipd.push(d); if(c.NSRequiresCertificateTransparency === true) ctOn.push(d); }
    F.push({ sev:'ok', id:'ipa.ats_exception_domains', confidence:0.95, evidence:{ state: plistState === 'partial' ? 'partial' : 'parsed', count:domains.length, domains: domains.slice(0, 30), certificateTransparency: ctOn.length }, title:`${domains.length} dominio(s) con excepción de ATS`, basic:'Lista de dominios para los que la app declara reglas propias de ATS.', eli5:'Los sitios concretos a los que la app tiene permiso especial para conectarse de otra forma.', desc:rows.slice(0, 25).join('\n') + (rows.length > 25 ? `\n… y ${rows.length - 25} más.` : '') });
    if(insecure.length){ const nonLocal = insecure.filter(x => !['local','local_ip'].includes(x[1])); mk('ipa.ats_exception_insecure_http', nonLocal.length ? 'med' : 'low', `HTTP sin cifrar permitido para ${insecure.length} dominio(s)${nonLocal.length ? '' : ' (solo red local)'}: ${insecure.slice(0, 3).map(x => x[0]).join(', ')}`, 'La app declara que puede hablar sin HTTPS con estos dominios.', 'Para estos sitios concretos la app permite conexiones sin cifrar.', `Dominios: ${insecure.map(x => x[0] + (x[2] ? ' (+subdominios)' : '')).slice(0, 10).join(', ')}. Los dominios de red local son esperables; los públicos exponen el tráfico a interceptación.`, { domains: insecure.slice(0, 20), nonLocal: nonLocal.length }); }
    if(weakTls.length) mk('ipa.ats_weak_tls', 'med', `TLS mínimo obsoleto (1.0/1.1) para ${weakTls.length} dominio(s): ${weakTls.slice(0, 3).map(x => x[0] + ' ' + x[1]).join(', ')}`, 'La app acepta versiones antiguas e inseguras de TLS con estos dominios.', 'Acepta un «candado» antiguo y fácil de forzar.', `Versiones: ${weakTls.map(x => x[0] + ' → ' + x[1]).slice(0, 8).join('; ')}. TLS 1.0 y 1.1 están en desuso por debilidades conocidas.`, { domains: weakTls.slice(0, 20) });
    if(noFs.length) mk('ipa.ats_no_forward_secrecy', 'low', `Forward secrecy no exigido para ${noFs.length} dominio(s)`, 'Para estos dominios se admiten suites de cifrado sin secreto perfecto hacia adelante.', 'Si alguien guarda la conversación cifrada hoy, podría descifrarla en el futuro si se filtra la clave del servidor.', `Dominios: ${noFs.slice(0, 8).join(', ')}.`, { domains: noFs.slice(0, 20) });
    if(broad.length) mk('ipa.ats_broad_exception', 'med', `Excepción de ATS demasiado amplia (dominio de nivel superior con subdominios): ${broad.join(', ')}`, 'Una excepción cubre un dominio genérico entero con todos sus subdominios.', 'Un permiso especial para «todo .com»: en la práctica, casi desactiva la regla.', `Dominios: ${broad.join(', ')}. Equivale a abrir ATS para una parte enorme de internet.`, { domains: broad });
    if(ipd.length) mk('ipa.ats_ip_domain', 'low', `Excepción de ATS sobre dirección IP pública: ${ipd.slice(0, 3).join(', ')}`, 'Se declara una dirección IP como dominio de excepción.', 'Un permiso especial para un servidor identificado solo por su número.', 'ATS no valida bien direcciones IP como dominio; suele indicar un servidor de pruebas o un backend sin nombre propio.', { domains: ipd });
    if(domains.length > 15) mk('ipa.ats_many_exceptions', 'low', `Muchas excepciones de ATS (${domains.length})`, 'La app declara reglas especiales para muchos dominios.', 'Muchos permisos especiales: típico de apps con muchos servicios de terceros.', `${domains.length} dominios con excepción; revisar si todos son necesarios.`, { count:domains.length });
  }
  return F;
}
/* Catálogo de capacidades de red/seguridad por entitlement (V206-06). sevOf/extra opcionales; net:true → entra en el resumen de red. */
const IOS_NET_PROVIDER_RISK = /(packet-tunnel|app-proxy|content-filter|dns-proxy|relay)/i;
const IOS_ENTITLEMENT_RULES_V206 = [
  { key:'com.apple.developer.networking.networkextension', net:true, when: v => Array.isArray(v) ? v.length > 0 : !!v, sevOf: v => (Array.isArray(v) && v.some(x => IOS_NET_PROVIDER_RISK.test(String(x)))) ? 'med' : 'low', label:'Network Extension', basic:'La app puede ofrecer extensiones de red del sistema (túnel VPN, proxy, filtro de contenido o DNS).', eli5:'Puede colocarse «en medio» de la conexión del móvil para redirigirla o filtrarla (con tu aprobación en Ajustes).', extra: v => `Proveedores: ${Array.isArray(v) ? v.join(', ') : String(v)}. Tunel/proxy/filtro/DNS permiten ver o redirigir el tráfico del dispositivo tras la aprobación del usuario.` },
  { key:'com.apple.developer.networking.vpn.api', net:true, when: v => Array.isArray(v) ? v.length > 0 : !!v, sev:'med', label:'API de VPN', basic:'La app puede crear y gestionar configuraciones VPN.', eli5:'Puede montar una conexión VPN en tu móvil.', extra: v => `Valor: ${Array.isArray(v) ? v.join(', ') : String(v)}.` },
  { key:'com.apple.developer.networking.multipath', net:true, when: v => !!v, sev:'low', label:'Multipath TCP', basic:'La app puede usar varias redes (Wi-Fi y móvil) a la vez para una misma conexión.', eli5:'Puede repartir una conexión entre el Wi-Fi y los datos móviles.', extra: v => `Modo: ${String(v)}.` },
  { key:'com.apple.developer.networking.HotspotConfiguration', net:true, when: v => v === true, sev:'low', label:'Configuración de puntos Wi-Fi (Hotspot)', basic:'La app puede añadir o conectarse a redes Wi-Fi sin que el usuario las elija en Ajustes.', eli5:'Puede conectar tu móvil a una red Wi-Fi concreta por su cuenta.', extra: () => 'Puede unir el dispositivo a una red Wi-Fi arbitraria; revisar si la app lo necesita.' },
  { key:'com.apple.developer.nfc.readersession.formats', net:true, when: v => Array.isArray(v) && v.length > 0, sev:'low', label:'Lectura NFC', basic:'La app puede leer etiquetas NFC.', eli5:'Puede leer pegatinas y tarjetas NFC al acercar el móvil.', extra: v => `Formatos: ${v.join(', ')}.` },
  { key:'com.apple.developer.nfc.readersession.iso7816.select-identifiers', net:true, when: v => Array.isArray(v) && v.length > 0, sev:'low', label:'Lectura NFC de tarjetas ISO 7816', basic:'La app puede comunicarse con tarjetas NFC identificadas (pago, transporte, identidad).', eli5:'Puede hablar con tarjetas inteligentes por NFC.', extra: v => `Identificadores: ${v.slice(0, 6).join(', ')}${v.length > 6 ? '…' : ''}.` },
  { key:'dynamic-codesigning', when: v => v === true, sev:'med', label:'Código dinámico/JIT (dynamic-codesigning)', basic:'La app puede generar y ejecutar código en memoria (JIT).', eli5:'Puede escribir instrucciones nuevas sobre la marcha y ejecutarlas.', extra: () => 'En iOS esta entitlement está restringida a navegadores/motores aprobados por Apple; en una app ordinaria es atípica.' },
  { key:'com.apple.developer.kernel.extended-virtual-addressing', when: v => v === true, sev:'low', label:'Direccionamiento virtual ampliado', basic:'La app puede usar un espacio de memoria virtual mayor.', eli5:'Tiene permiso para reservar más espacio de memoria virtual.', extra: () => 'Habitual en apps de gráficos o edición.' },
  { key:'com.apple.developer.kernel.increased-debugging-memory-limit', when: v => v === true, sev:'low', label:'Límite de memoria ampliado en depuración', basic:'La app puede usar más memoria al depurarse.', eli5:'Permite más memoria mientras se prueba.', extra: () => 'Propia de builds de desarrollo.' },
];

const IOS_ENTITLEMENT_RULES = [
  { key:'get-task-allow', when: v=>v===true, sev:'med', label:'Build de depuración (get-task-allow)', basic:'La app permite que una herramienta externa se conecte a ella para depurarla o inspeccionarla en tiempo real — propio de una versión de desarrollo, no de una publicada.', eli5:'Es como dejar una puerta de servicio sin cerrar con llave: pensada para el equipo de mantenimiento, no para el público.' },
  { key:'com.apple.security.application-groups', when: v=>Array.isArray(v)&&v.length>0, sev:'low', label:'Grupos de aplicaciones compartidos', basic:'La app puede compartir datos con otras apps del mismo desarrollador a través de un contenedor compartido.', eli5:'Es un cajón compartido entre varias apps de la misma empresa, para pasarse cosas entre ellas.' },
  { key:'keychain-access-groups', when: v=>Array.isArray(v)&&v.length>0, sev:'low', label:'Grupos de llavero compartidos', basic:'La app puede compartir contraseñas/credenciales guardadas con otras apps del mismo desarrollador.', eli5:'Varias apps de la misma empresa pueden usar el mismo llavero de contraseñas guardadas.' },
  { key:'com.apple.developer.associated-domains', when: v=>Array.isArray(v)&&v.length>0, sev:'low', label:'Dominios asociados (Universal Links)', basic:'La app está autorizada a abrirse automáticamente al pulsar enlaces de ciertos dominios web.', eli5:'Es la lista de páginas web que, al tocarlas, abren esta app en vez del navegador.' },
  { key:'com.apple.developer.networking.wifi-info', when: v=>v===true, sev:'low', label:'Acceso a información de la red Wi-Fi', basic:'La app puede consultar datos de la red Wi-Fi a la que está conectado el dispositivo (nombre de la red, entre otros).', eli5:'Puede ver a qué red Wi-Fi estás conectado.' },
  { key:'com.apple.security.cs.allow-jit', when: v=>v===true, sev:'med', label:'Permite compilación JIT (Hardened Runtime)', basic:'La app puede generar y ejecutar código en memoria durante su ejecución — necesario para algunos intérpretes/navegadores, pero también una técnica usada para evadir protecciones.', eli5:'Puede escribir instrucciones nuevas sobre la marcha y ejecutarlas, en vez de traer todo el código ya preparado de fábrica.' },
  { key:'com.apple.security.cs.disable-library-validation', when: v=>v===true, sev:'high', label:'Validación de librerías desactivada (Hardened Runtime)', basic:'La app puede cargar código de terceros SIN comprobar que esté firmado por el mismo desarrollador, debilitando una protección importante contra la inyección de código.', eli5:'Es como quitar el cerrojo que solo dejaba entrar piezas del mismo fabricante: ahora puede montar piezas de cualquiera.' },
  { key:'com.apple.security.cs.allow-unsigned-executable-memory', when: v=>v===true, sev:'high', label:'Permite memoria ejecutable sin firmar (Hardened Runtime)', basic:'La app puede ejecutar código que no pasó por el proceso de firma normal.', eli5:'Permite ejecutar instrucciones que nadie certificó de antemano.' },
  { key:'com.apple.security.cs.disable-executable-page-protection', when: v=>v===true, sev:'high', label:'Protección de páginas ejecutables desactivada (Hardened Runtime)', basic:'Se desactiva una protección de memoria que normalmente impide modificar código ya cargado mientras se ejecuta.', eli5:'Quita una alarma que avisaría si alguien intenta reescribir el programa mientras funciona.' },
  { key:'com.apple.developer.kernel.increased-memory-limit', when: v=>v===true, sev:'low', label:'Límite de memoria ampliado', basic:'La app puede usar más memoria de la habitual.', eli5:'Tiene permiso para ocupar más espacio de trabajo del normal.' },
  { key:'aps-environment', when: v=>true, sev:'low', label:'Notificaciones push (Apple Push)', basic:'La app está configurada para recibir notificaciones push.', eli5:'Puede recibir avisos aunque no la tengas abierta.' },
];
// v206 fase 4: catálogo ampliado (red, NFC, JIT…) y detalle por valor (sevOf/extra)
IOS_ENTITLEMENT_RULES.push(...IOS_ENTITLEMENT_RULES_V206);
(() => { const ex = { 'com.apple.developer.associated-domains': v => { const svc = {}; v.forEach(x => { const m = String(x).match(/^([a-z]+):/i); const k = m ? m[1].toLowerCase() : 'otro'; svc[k] = (svc[k] || 0) + 1; }); const dev = v.filter(x => /\?mode=/.test(String(x))).length; return `Servicios: ${Object.entries(svc).map(([k, n]) => k + ' ×' + n).join(', ')}${dev ? `; ${dev} en modo desarrollador (?mode=…)` : ''}. Dominios: ${v.slice(0, 6).join(', ')}${v.length > 6 ? '…' : ''}.`; },
  'com.apple.security.application-groups': v => `Grupos: ${v.slice(0, 6).join(', ')}${v.length > 6 ? '…' : ''}.`, 'keychain-access-groups': v => `Grupos: ${v.slice(0, 6).join(', ')}${v.length > 6 ? '…' : ''}${v.some(x => /\*/.test(String(x))) ? '. Contiene comodín (*): acceso a un conjunto amplio de llaveros del mismo equipo.' : ''}`,
  'aps-environment': v => `Entorno: ${String(v)}${String(v) === 'development' ? ' (sandbox de desarrollo: típico de builds de prueba, no de la App Store)' : ''}.`, 'com.apple.developer.networking.wifi-info': () => 'Permite leer el SSID/BSSID de la red Wi-Fi actual (requiere además permiso de ubicación en iOS 13+).',
  'com.apple.developer.kernel.increased-memory-limit': () => 'Útil para apps de edición o juegos; también para cargas de datos grandes.', 'com.apple.security.cs.allow-jit': () => 'En macOS (Hardened Runtime).', 'get-task-allow': () => 'Permite que un depurador se adjunte al proceso: propio de builds de desarrollo.' };
  IOS_ENTITLEMENT_RULES.forEach(r => { if(ex[r.key] && !r.extra) r.extra = ex[r.key]; }); })();
function classifyIosEntitlement(key, value){
  if(/^com\.apple\.private\./.test(key)) return { sev:'high', label:'Entitlement privado de Apple ('+key+')', basic:'Esta autorización está normalmente reservada al propio sistema operativo o a binarios firmados directamente por Apple; su presencia en una app de terceros es atípica.', eli5:'Es una llave que normalmente solo tiene el fabricante del edificio, no los inquilinos.' };
  const rule = IOS_ENTITLEMENT_RULES.find(r => r.key === key);
  if(rule && rule.when(value)){ let extra = ''; try{ extra = rule.extra ? rule.extra(value) : ''; }catch(_){ extra = ''; } return Object.assign({}, rule, { sev: rule.sevOf ? rule.sevOf(value) : rule.sev, extra }); }
  return null;
}
/* Combina entitlements de las dos fuentes posibles SIN mezclarlas en una sola "verdad": cada una conserva
   su origen. Si ambas existen y DIFIEREN en alguna clave, se anota (no se asume cuál es la correcta). */
function analyzeIosEntitlements({ fromProfile, fromCodeSignature }){
  const sources = [];
  if(fromProfile && fromProfile.state !== 'not_detected') sources.push({ origin:'provisioning_profile', ...fromProfile });
  if(fromCodeSignature && fromCodeSignature.state !== 'not_detected') sources.push({ origin:'code_signature', ...fromCodeSignature });
  if(!sources.length) return { state:'unavailable', sources:[], findings:[] };
  const findings = [];
  const seen = new Set(); const capabilities = [];
  for(const src of sources){
    if(src.state === 'unavailable' || src.state === 'partial'){
      findings.push({ sev:'low', dim:'authenticity', id:'ipa.entitlements_'+(src.state), confidence:1, evidence:{ origin:src.origin, state:src.state },
        title:`Entitlements (${src.origin === 'provisioning_profile' ? 'perfil de aprovisionamiento' : 'firma del ejecutable'}): ${src.state === 'unavailable' ? 'no se pudieron leer' : 'lectura parcial'}`,
        desc: src.state === 'unavailable' ? 'El bloque existe pero no se pudo interpretar su contenido; esto no implica que la app carezca de entitlements.' : 'Se interpretó parte del contenido; el resto no se pudo procesar con garantías.' });
      continue;
    }
    const dict = src.value || {};
    for(const [k, v] of Object.entries(dict)){
      const cls = classifyIosEntitlement(k, v);
      if(!cls) continue;
      const dupKey = k + '|' + src.origin;
      if(seen.has(dupKey)) continue; seen.add(dupKey);
      findings.push({ sev: cls.sev, dim:'authenticity', id:'ipa.entitlement_'+k.replace(/[^a-z0-9]+/gi,'_').toLowerCase(), confidence:0.9,
        evidence:{ key:k, value: typeof v === 'object' ? JSON.stringify(v).slice(0,200) : v, origin: src.origin, state:'detected' },
        title:`${cls.label} — declarada en ${src.origin === 'provisioning_profile' ? 'el perfil de aprovisionamiento' : 'la firma del ejecutable'}`,
        basic: cls.basic, eli5: cls.eli5,
        desc:`Entitlement "${k}" declarada con valor ${typeof v === 'object' ? JSON.stringify(v) : String(v)}. Esta autorización SÍ la concede el sistema operativo si la app se ejecuta con esta firma — a diferencia de una API solo mencionada en el código, no es una simple posibilidad. Vigía no comprueba si la app la usa realmente en tiempo de ejecución.${cls.extra ? ' ' + cls.extra : ''}` });
      if(cls.net) capabilities.push({ key:k, label:cls.label, value: v, origin: src.origin, sev: cls.sev });
    }
  }
  // Coherencia entre fuentes cuando ambas existen y son interpretables
  if(sources.length === 2 && sources.every(s=>s.state==='found') ){
    const teamA = (sources[0].value||{})['com.apple.developer.team-identifier'], teamB = (sources[1].value||{})['com.apple.developer.team-identifier'];
    if(teamA && teamB && teamA !== teamB){
      findings.push({ sev:'med', dim:'authenticity', id:'ipa.entitlements_team_mismatch', confidence:0.8, evidence:{ profileTeam: teamA, signatureTeam: teamB },
        title:'El Team ID del perfil de aprovisionamiento no coincide con el de la firma del ejecutable', basic:'Dos fuentes distintas dentro del mismo paquete declaran identificadores de equipo distintos.', eli5:'Es como si el remitente escrito en el sobre no coincidiera con el remitente del sello de correos.',
        desc:`Perfil de aprovisionamiento: "${teamA}". Firma del ejecutable: "${teamB}". Puede deberse a un reempaquetado o a una manipulación; también puede tener explicaciones legítimas (apps intermedias de prueba). Ninguna de las dos fuentes está verificada criptográficamente.` });
    }
  }
  // v204-14: declarar EXPRESAMENTE el alcance del catálogo. IOS_ENTITLEMENT_RULES es una lista curada de
  // entitlements con relevancia de seguridad conocida, no la enumeración completa de las que Apple define
  // — en concreto, en materia de RED solo se busca com.apple.developer.networking.wifi-info; entitlements
  // de red distintas (VPN, multipath, HotspotConfiguration, NFC, Network Extension...) y restricciones de
  // Info.plist como NSAppTransportSecurity NO se buscan aquí y no entran en este catálogo. Su ausencia en
  // los hallazgos de abajo NO significa que la app carezca de otras capacidades de red: solo que Vigía no
  // las cataloga actualmente. Se añade siempre que se haya podido leer al menos una fuente de entitlements.
  if(sources.some(s=>s.state==='found')){
    findings.push({ sev:'low', dim:'authenticity', id:'ipa.entitlements_catalog_scope', confidence:1, evidence:{ state:'observed', catalogedKeys: IOS_ENTITLEMENT_RULES.map(r=>r.key) },
      title:'El catálogo de entitlements revisadas es una lista curada, no exhaustiva',
      basic:`Vigía busca específicamente ${IOS_ENTITLEMENT_RULES.length} entitlements con relevancia de seguridad conocida (entre ellas, de red: Network Extension, VPN, multipath, HotspotConfiguration, NFC, Wi-Fi info y dominios asociados; además de grupos, llavero, push, JIT, memoria y Hardened Runtime). Otras entitlements declaradas que no estén en esa lista no generan un hallazgo propio, aunque sí formen parte del paquete.`,
      eli5:'Es como revisar una lista larga pero cerrada de permisos sensibles: lo que está en la lista se comenta; lo que no, no se menciona, pero puede seguir estando ahí.',
      desc:`Esta comprobación es una lista curada, NO una enumeración completa de las entitlements de Apple ni de todas las capacidades de red posibles (existen más, incluidas entitlements privadas y de macOS). La ausencia de un hallazgo sobre una capacidad concreta no equivale a que la app no la tenga. Las restricciones de transporte de Info.plist (NSAppTransportSecurity) se analizan aparte. Vigía no afirma cobertura total.` });
  }
  const anyFound = sources.some(s=>s.state==='found');
  return { state: anyFound ? 'found' : (sources.some(s=>s.state==='partial') ? 'partial' : 'unavailable'), sources, findings, capabilities };
}


/* v199 — localizar y parsear el plist embebido DENTRO de embedded.mobileprovision (el archivo completo es
   un mensaje CMS/PKCS#7, pero Apple incrusta el plist de la carga útil en texto plano dentro de esa
   envoltura — así es como v198 ya podía leer TeamName/ExpirationDate con expresiones regulares sueltas;
   aquí se AÍSLA ese fragmento y se pasa por el parser XML estructural real, en vez de repetir regex por
   cada campo). Nunca se decodifica ni se verifica la envoltura CMS en sí — eso sigue sin hacerse. */
function extractEmbeddedPlistText(bytes){
  const text = new TextDecoder('utf-8', { fatal:false }).decode(bytes);
  const start = text.indexOf('<?xml');
  const startTag = start >= 0 ? start : text.indexOf('<plist');
  if(startTag < 0) return null;
  const end = text.indexOf('</plist>', startTag);
  if(end < 0) return null;
  return text.slice(startTag, end + '</plist>'.length);
}
function parseEmbeddedProvisioningPlist(bytes){
  const frag = extractEmbeddedPlistText(bytes);
  if(frag === null) return { state:'unavailable', value:null, anomalies:[{code:'no_plist_fragment_found'}], origin:'structural', format:'xml_embedded_in_cms' };
  const r = parsePlistXmlStructural(frag);
  r.format = 'xml_embedded_in_cms';
  return r;
}

const MACHO_ARCH_LABEL_CONTEXT = { rpath:'ruta relativa @rpath (dentro del propio paquete)', executable_path:'ruta relativa al ejecutable', loader_path:'ruta relativa al cargador', system:'biblioteca del sistema', framework:'framework embebido', other:'otra' };
/* Construye los hallazgos del bloque Mach-O + firma de código para UN slice ya parseado (thin). No decide
   la severidad de las entitlements aquí (eso ya lo hace analyzeIosEntitlements); esto es solo estructura:
   arquitectura, cifrado FairPlay, UUID, bibliotecas enlazadas, y estado de la firma (declarado, no verificado). */
/* v206 fase 2 — Mach-O: MH_PIE, ejecución de pila/heap, W+X, LC_RPATH y dependencias por tipo (normal/weak/upward/
   reexport/lazy) con rutas anómalas. Solo estructura de cabecera; nada se ejecuta. */
const MH_PIE = 0x200000, MH_ALLOW_STACK_EXECUTION = 0x20000, MH_NO_HEAP_EXECUTION = 0x1000000;
function buildMachOHardeningFindings(thin, archLabel){
  const F = []; const prefix = archLabel ? `[${archLabel}] ` : ''; const arch = archLabel || null;
  if(!thin || thin.state === 'unavailable' || thin.flags === undefined) return F;
  const isExec = thin.filetype === 2; const flags = thin.flags >>> 0;
  const stackExec = !!(flags & MH_ALLOW_STACK_EXECUTION), noHeap = !!(flags & MH_NO_HEAP_EXECUTION), pie = !!(flags & MH_PIE);
  const wx = (thin.segmentProts || []).filter(s => (s.initprot & 2) && (s.initprot & 4));
  const issues = []; if(isExec && !pie) issues.push('sin MH_PIE (dirección base fija)'); if(stackExec) issues.push('permite ejecutar la pila (MH_ALLOW_STACK_EXECUTION)'); if(wx.length) issues.push('segmento(s) escribibles y ejecutables: ' + wx.map(s => s.name).join(', '));
  F.push({ sev: (stackExec || wx.length) ? 'med' : (issues.length ? 'low' : 'ok'), dim:'authenticity', id:'ipa.macho_hardening', confidence:0.9, evidenceGroup:'macho.hardening:' + (arch || 'thin'), evidence:{ state:'parsed', arch, filetype: thin.filetype, pie: isExec ? pie : null, stack_exec: stackExec, no_heap_execution: noHeap, wx_segments: wx.map(s => s.name), flags:'0x' + flags.toString(16) },
    title: `${prefix}${issues.length ? 'Endurecimiento Mach-O: ' + issues.length + ' punto(s) a revisar' : 'Endurecimiento Mach-O: PIE y sin ejecución de pila'}`, basic: issues.length ? 'Al binario le faltan protecciones o permite zonas de memoria ejecutables inusuales.' : 'El binario declara las protecciones modernas habituales.', eli5:'Son los cinturones de seguridad del programa: que falten no lo hace malicioso, solo más fácil de atacar si tuviera un fallo.',
    desc:`Flags 0x${flags.toString(16)}: PIE ${isExec ? (pie ? 'sí' : 'NO') : 'no aplica (no es un ejecutable principal)'} · pila ejecutable ${stackExec ? 'SÍ' : 'no'} · heap ejecutable ${noHeap ? 'bloqueado' : 'no bloqueado explícitamente'}.${wx.length ? ' Segmentos W+X: ' + wx.map(s => s.name).join(', ') + '.' : ''} Es lo que declara la cabecera.` });
  // rpaths
  const rp = thin.rpaths || [];
  if(rp.length){ const bad = rp.filter(p => /^(\/tmp|\/private\/tmp|\/var\/tmp|\/Users\/|\/Volumes\/|\/private\/var\/)/.test(p) || (!/^@(executable_path|loader_path)/.test(p) && /^\.\.?(\/|$)/.test(p)));
    F.push({ sev: bad.length ? 'med' : 'ok', dim:'threat', id:'ipa.macho_rpath', confidence:0.8, evidenceGroup:'macho.dependencies:' + (arch || 'thin'), evidence:{ state:'detected', arch, rpaths: rp.slice(0, 20), suspicious: bad }, title:`${prefix}LC_RPATH: ${rp.length} ruta(s) de búsqueda de bibliotecas${bad.length ? ' (a revisar: ' + bad.slice(0, 2).join(', ') + ')' : ''}`, basic:'El binario indica dónde buscar sus bibliotecas @rpath.', eli5:'Dice «busca mis herramientas primero en estas carpetas»: si una es escribible por cualquiera, alguien podría dejar allí una versión falsa.',
      desc:`Rutas: ${rp.join(', ')}. ${bad.length ? 'A revisar (ubicación temporal, de usuario o relativa al directorio de trabajo): ' + bad.join(', ') + '. ' : 'Rutas habituales (@executable_path/@loader_path y del sistema). '}No se marca como malicioso por sí solo.` }); }
  // dependencias por tipo
  const libs = thin.libraries || []; const byKind = {}; libs.forEach(l => { (byKind[l.kind || 'normal'] = byKind[l.kind || 'normal'] || []).push(l.path); });
  const nonNormal = ['weak','upward','reexport','lazy'].filter(k => (byKind[k] || []).length);
  if(nonNormal.length){ const kindLabel = { weak:'débil (weak)', upward:'ascendente (upward)', reexport:'reexportada', lazy:'de carga perezosa' };
    F.push({ sev: (byKind.upward || []).length ? 'low' : 'ok', id:'ipa.macho_dependency_kinds', confidence:1, evidence:{ state:'parsed', arch, weak: byKind.weak || [], upward: byKind.upward || [], reexport: byKind.reexport || [], lazy: byKind.lazy || [] }, title:`${prefix}Dependencias especiales: ${nonNormal.map(k => byKind[k].length + ' ' + kindLabel[k]).join(', ')}`, basic:'Algunas bibliotecas no son una dependencia normal.', eli5:'Una dependencia «débil» es una herramienta opcional: si no está, el programa arranca igual. Útil legítimamente; también un punto donde se podría colocar una versión falsa.',
      desc:nonNormal.map(k => `${kindLabel[k]}: ${byKind[k].slice(0, 15).join(', ')}`).join('\n') + '\nLas dependencias débiles son habituales para compatibilidad entre versiones de macOS/iOS; las ascendentes y reexportadas son raras en apps normales. No se marca como malicioso por sí solo.' }); }
  const anomalous = libs.filter(l => { const k = classifyLibraryPath(l.path); return k === 'other' && /^\//.test(l.path) && !/^\/(usr\/lib|System\/Library|Library\/Frameworks|usr\/local\/lib|opt\/homebrew)\//.test(l.path); });
  if(anomalous.length) F.push({ sev: anomalous.some(l => /^(\/tmp|\/private\/tmp|\/var\/tmp|\/Users\/|\/Volumes\/)/.test(l.path)) ? 'med' : 'low', dim:'threat', id:'ipa.macho_library_anomalous_path', confidence:0.75, evidenceGroup:'macho.dependencies:' + (arch || 'thin'), evidence:{ state:'detected', arch, paths: anomalous.map(l => l.path).slice(0, 20) }, title:`${prefix}Biblioteca(s) con ruta absoluta fuera de las ubicaciones habituales: ${anomalous.slice(0, 2).map(l => l.path).join(', ')}`, basic:'El binario carga una biblioteca desde una ruta absoluta poco habitual.', eli5:'En vez de pedir una librería al sistema, señala una carpeta concreta: es normal en software propietario, pero también se usa para cargar versiones manipuladas.', desc:`Rutas: ${anomalous.map(l => l.path).join(', ')}. Las rutas temporales o de usuario son las más relevantes; las demás pueden ser software legítimo instalado fuera del sistema.` });
  return F;
}
function buildMachOStructureFindings(thin, archLabel){
  const findings = [];
  const prefix = archLabel ? `[${archLabel}] ` : '';
  if(thin.encryptionInfo && thin.encryptionInfo.encrypted){
    findings.push({ sev:'low', dim:'authenticity', id:'ipa.macho_fairplay_encrypted', confidence:1, evidence:{ state:'detected', arch: archLabel||null },
      title:`${prefix}Binario protegido con FairPlay (cifrado de distribución de la App Store)`,
      basic:'El código principal del ejecutable está cifrado con la protección que aplica la App Store al distribuir apps: solo se descifra en un dispositivo real, con la clave del sistema.',
      eli5:'Es un sobre sellado que solo tu propio iPhone sabe abrir: Vigía no puede ver el contenido real más allá de las cabeceras.',
      desc:'cryptid=1 en LC_ENCRYPTION_INFO/LC_ENCRYPTION_INFO_64. Consecuencia práctica: la extracción de cadenas del binario principal (bibliotecas de terceros mencionadas en el código, señales de hooking, dominios embebidos en el código) queda muy limitada a partir de este punto — la cabecera y los load commands SÍ son legibles (no están cifrados), el segmento de código sí lo está.' });
  }
  const libsByKind = {}; (thin.libraries||[]).forEach(l=>{ const k = classifyLibraryPath(l.path); (libsByKind[k]=libsByKind[k]||[]).push(l.path); });
  if(thin.libraries && thin.libraries.length){
    const summary = Object.entries(libsByKind).map(([k,v])=>`${v.length} ${MACHO_ARCH_LABEL_CONTEXT[k]||k}`).join(', ');
    findings.push({ sev:'ok', id:'ipa.macho_libraries', confidence:1, evidence:{ state:'detected', count: thin.libraries.length, byKind: Object.fromEntries(Object.entries(libsByKind).map(([k,v])=>[k,v.length])) },
      title:`${prefix}${thin.libraries.length} biblioteca(s) dinámica(s) enlazada(s)`, desc: summary + '.\n' + thin.libraries.slice(0,40).map(l=>l.path).join('\n') + (thin.libraries.length>40?`\n… y ${thin.libraries.length-40} más.`:'') });
  }
  findings.push(...buildMachOHardeningFindings(thin, archLabel));
  findings.push(...buildMachOAuditFindings(thin, archLabel));
  if(thin.uuid) findings.push({ sev:'ok', id:'ipa.macho_uuid', confidence:1, evidence:{ state:'detected', uuid: thin.uuid }, title:`${prefix}Identificador de compilación (UUID): ${thin.uuid}`, desc:'Identificador único de esta compilación concreta del binario, asignado por el enlazador. Útil para correlacionar builds, no es una firma.' });
  if(thin.codeSignature){
    findings.push({ sev:'ok', id:'ipa.macho_code_signature_present', confidence:1, evidence:{ state:'detected', arch: archLabel||null }, title:`${prefix}El ejecutable incluye un bloque de firma de código (LC_CODE_SIGNATURE)`, desc:'Presencia detectada estructuralmente. Ver más abajo el detalle del CodeDirectory y las entitlements — ninguno implica verificación criptográfica de la firma.' });
  } else {
    findings.push({ sev:'med', id:'ipa.macho_code_signature_absent', confidence:0.8, evidence:{ state:'not_detected', arch: archLabel||null }, title:`${prefix}El ejecutable NO tiene ningún bloque de firma de código (LC_CODE_SIGNATURE)`, basic:'Un ejecutable de iOS normal, aunque sea de desarrollo, siempre lleva al menos una firma ad-hoc. Su ausencia total es atípica.', eli5:'Es como un documento sin ningún sello, ni siquiera uno provisional — algo fuera de lo normal.', desc:'No se ha encontrado el load command LC_CODE_SIGNATURE en la cabecera. Puede deberse a una modificación posterior a la firma (que la invalidaría de todos modos) o a una compilación atípica.' });
  }
  return findings;
}
/* v206-02 — comparación entre slices de un Mach-O Universal. Una app legítima firma todas las slices con la
   misma identidad; diferencias de Team ID/identificador/entitlements son indicio de binario ensamblado o
   manipulado. La severidad depende del TIPO de inconsistencia. Solo estructural: nada se verifica. */
const IOS_SLICE_SECURITY_KEY = /^(get-task-allow|com\.apple\.private\.|com\.apple\.security\.cs\.|dynamic-codesigning|platform-application|com\.apple\.developer\.kernel\.|com\.apple\.developer\.(web-browser-engine|hypervisor))/i;
const IOS_SLICE_NETWORK_KEY  = /^(com\.apple\.developer\.networking\.|com\.apple\.developer\.associated-domains|com\.apple\.developer\.nfc|com\.apple\.external-accessory|aps-environment)/i;
const IOS_SLICE_GROUP_KEY    = /^(com\.apple\.security\.application-groups|keychain-access-groups|com\.apple\.developer\.ubiquity|com\.apple\.developer\.icloud)/i;
function compareMachOSlices(reps){
  const out = [];
  const mk = (id, sev, title, desc, evidence, group) => ({ sev, dim:'authenticity', id, confidence:0.85, evidenceGroup: group || id, evidence: Object.assign({ state:'detected', slices: reps.map(r=>r.label) }, evidence),
    title, basic: desc, eli5:'Un binario universal contiene varias copias del programa (una por tipo de procesador). Normalmente todas llevan el mismo sello; si no coinciden, alguien las ha podido montar por separado.',
    desc: desc + ' Comparación ESTRUCTURAL de datos declarados en la firma de cada slice; no se ha verificado ninguna firma criptográficamente.' });
  const uniq = a => [...new Set(a)];
  const fmt = (f) => reps.map(r=>`${r.label}: ${f(r)}`).join(' · ');
  // Team ID / identificador
  const teams = reps.filter(r=>r.teamId);
  if(uniq(teams.map(r=>r.teamId)).length > 1) out.push(mk('ipa.macho_slices_teamid_mismatch','high','Las slices del binario universal declaran Team ID distintos', 'Compatible con un binario ensamblado a partir de compilaciones de equipos diferentes. '+fmt(r=>r.teamId||'sin Team ID'), { values: teams.map(r=>r.teamId) }));
  const ids = reps.filter(r=>r.identifier);
  if(uniq(ids.map(r=>r.identifier)).length > 1) out.push(mk('ipa.macho_slices_identifier_mismatch','high','Las slices declaran identificadores de firma (Bundle ID) distintos', 'Indicador de slices procedentes de apps distintas. '+fmt(r=>r.identifier||'sin identificador'), { values: ids.map(r=>r.identifier) }));
  // Presencia/estado de firma
  const signedStates = uniq(reps.map(r=>r.hasSig));
  if(signedStates.length > 1) out.push(mk('ipa.macho_slices_signature_presence_mismatch','med','Solo algunas slices incluyen firma de código', 'No todas las arquitecturas están firmadas. '+fmt(r=>r.hasSig?'con firma':'sin firma'), {}));
  const unreadable = reps.filter(r=>r.sigState === 'unavailable');
  if(unreadable.length) out.push(mk('ipa.macho_slices_signature_unreadable','low','La firma de alguna slice no se pudo interpretar', 'Análisis parcial: no se pudieron comparar todas las slices. '+unreadable.map(r=>r.label).join(', '), {}));
  // Flags de CodeDirectory y cifrado
  const flagged = reps.filter(r=>r.flags);
  if(uniq(flagged.map(r=>r.flags)).length > 1) out.push(mk('ipa.macho_slices_flags_mismatch','low','Las flags del CodeDirectory difieren entre slices', fmt(r=>r.flags||'—'), {}));
  if(uniq(reps.map(r=>r.encrypted)).length > 1) out.push(mk('ipa.macho_slices_encryption_mismatch','med','Solo algunas slices están cifradas (FairPlay)', 'Es atípico en una app distribuida por la App Store. '+fmt(r=>r.encrypted?'cifrada':'sin cifrar'), {}));
  // Entitlements: clave a clave, clasificando por tipo
  const withEnt = reps.filter(r=>r.entitlements);
  if(withEnt.length > 1 || (withEnt.length === 1 && reps.length > 1)){
    const allKeys = uniq(withEnt.flatMap(r=>Object.keys(r.entitlements)));
    const diffs = { security:[], network:[], groups:[], other:[] };
    for(const k of allKeys){
      const vals = reps.map(r => r.entitlements ? (k in r.entitlements ? JSON.stringify(r.entitlements[k]) : '__ausente__') : '__sin_entitlements__');
      if(uniq(vals).length > 1){
        const bucket = IOS_SLICE_SECURITY_KEY.test(k) ? 'security' : IOS_SLICE_NETWORK_KEY.test(k) ? 'network' : IOS_SLICE_GROUP_KEY.test(k) ? 'groups' : 'other';
        diffs[bucket].push(k);
      }
    }
    const sevOf = { security:'high', network:'med', groups:'med', other:'low' };
    const titleOf = { security:'Entitlements de seguridad/privilegios distintas entre slices', network:'Capabilities de red distintas entre slices', groups:'Application/keychain groups distintos entre slices', other:'Otras entitlements distintas entre slices' };
    for(const b of ['security','network','groups','other']){
      if(diffs[b].length) out.push(mk('ipa.macho_slices_entitlements_'+b+'_mismatch', sevOf[b], titleOf[b], 'Claves que difieren: '+diffs[b].slice(0,12).join(', ')+(diffs[b].length>12?` … (+${diffs[b].length-12})`:'')+'.', { keys: diffs[b].slice(0,40) }));
    }
  }
  // Bibliotecas: diferencias normales por arquitectura se muestran como baja; rutas no estándar solo en una slice, media
  const libSets = reps.map(r=>new Set(r.libs));
  const onlySome = uniq(reps.flatMap(r=>r.libs)).filter(l => libSets.some(st=>!st.has(l)));
  if(onlySome.length){
    const odd = onlySome.filter(l => classifyLibraryPath(l) === 'other');
    out.push(mk('ipa.macho_slices_libraries_mismatch', odd.length ? 'med':'low', 'Las slices enlazan bibliotecas distintas', (odd.length?'Incluye rutas no estándar solo en alguna slice: '+odd.slice(0,6).join(', ')+'. ':'Diferencias habituales entre arquitecturas: ')+onlySome.slice(0,8).join(', ')+(onlySome.length>8?' …':''), { count: onlySome.length, nonStandard: odd.slice(0,20) }));
  }
  if(!out.length) out.push(Object.assign(mk('ipa.macho_slices_consistent','ok','Las slices comparten la misma identidad de firma', `Se han comparado ${reps.length} slices (Team ID, identificador, flags, entitlements y bibliotecas) sin diferencias relevantes.`, {}), { confidence:0.9 }));
  return out;
}
function buildCodeDirectoryFindings(cd, archLabel){
  const findings = [];
  const prefix = archLabel ? `[${archLabel}] ` : '';
  if(!cd || cd.state === 'not_detected') return findings;
  if(cd.identifier){
    findings.push({ sev:'ok', id:'ipa.macho_codedirectory_identifier', confidence:1, evidence:{ state:'detected', identifier: cd.identifier, teamId: cd.teamId, hashType: cd.hashType },
      title:`${prefix}Identificador de firma (CodeDirectory): ${cd.identifier}${cd.teamId?` · Equipo: ${cd.teamId}`:''}`,
      desc:`Declarado por el propio CodeDirectory de la firma de código (hash: ${cd.hashType}). Es un dato ESTRUCTURAL leído de la firma, no una verificación de que la firma sea válida — Vigía no comprueba la firma CMS que la acompaña.` });
  }
  return findings;
}


/* v199 — banner de cobertura para Info.plist, visible desde el principio del resultado (mismo patrón que
   la cobertura del manifiesto de Android en v198, para coherencia entre ambos analizadores de paquetes). */
const PLIST_COVERAGE_LABEL = { complete:'Completa', partial:'Parcial', unavailable:'No disponible' };
function buildPlistCoverageInfo(parsed, plistPresent, tooLarge){
  let state, reasonHtml;
  if(!plistPresent){ state = 'unavailable'; reasonHtml = 'No se ha encontrado <code>Info.plist</code> dentro de <code>Payload/*.app/</code>.'; }
  else if(tooLarge){ state = 'unavailable'; reasonHtml = 'Info.plist declara un tamaño descomprimido anómalo: Vigía no lo ha abierto, por protección frente a "bombas de descompresión".'; }
  else if(parsed.state === 'found'){ state = 'complete'; reasonHtml = `Interpretado estructuralmente en formato ${parsed.format === 'binary' ? 'binario (bplist00)' : 'XML'}: bundle ID, permisos declarados y demás campos proceden de la estructura real, no de texto suelto.`; }
  else if(parsed.state === 'partial'){ state = 'partial'; reasonHtml = `Info.plist en formato ${parsed.format === 'binary' ? 'binario' : 'XML'} interpretado solo PARCIALMENTE (parte de su estructura no se pudo procesar con garantías). Los campos mostrados que sí se obtuvieron son fiables; puede faltar información.`; }
  else { state = 'unavailable'; reasonHtml = `Info.plist en formato ${parsed.format === 'binary' ? 'binario' : (parsed.format==='unknown'?'no identificado':'XML')} no se pudo interpretar en absoluto.`; }
  const html = `<div class="result-block" data-plist-coverage="${state}">
    <h3>Cobertura del análisis de Info.plist: <span style="color:var(--text);">${PLIST_COVERAGE_LABEL[state]}</span></h3>
    <p class="hint">${reasonHtml}</p>
  </div>`;
  return { state, html };
}

async function analyzeIpaFileCore(zipCtx, file){
  await ensureJSZip();
  const fileBytes = new Uint8Array(await file.arrayBuffer());
  const zip = vigiaBoundZip(await JSZip.loadAsync(fileBytes), zipCtx);
  const findings = [];
  const names = Object.keys(zip.files);
  const plistEntry = names.find(n=>/^Payload\/[^\/]+\.app\/Info\.plist$/.test(n));
  let bundleId = '', usageDescriptions = [], plistText = '', appFolder = '';
  let plistParsed = null, plistTooLarge = false, plistRootForAts = null;

  if(plistEntry && zipEntryTooLarge(zip.file(plistEntry))){
    plistTooLarge = true;
    findings.push({sev:'high', dim:'authenticity', title:'Info.plist con tamaño descomprimido anómalo', basic:'Un archivo interno clave declara un tamaño imposible de grande, un truco típico para saturar quien intenta abrirlo.', eli5:'Es como una maleta que en la etiqueta pesa 2 kilos pero, si la abrieras, pesaría toneladas — por eso Vigía ni siquiera intenta abrirla.', desc:'Esta entrada declara, sin necesidad de descomprimirla, un tamaño real muy por encima de lo esperado para un Info.plist. Vigía no la descomprime para no agotar memoria; es en sí misma una señal de "bomba de descompresión" (zip bomb).'});
  } else if(plistEntry){
    appFolder = plistEntry.split('/')[1];
    const plistBuf = new Uint8Array(await zip.file(plistEntry).async('arraybuffer'));
    // v199 (punto 1): detección automática XML/binario + parser real de binary plist (bplist00), en vez de
    // "si no empieza por <?xml, formato no soportado". Ambos formatos producen la MISMA representación
    // (un objeto JS), así que todo lo que sigue (bundle ID, permisos, ATS) es independiente del formato.
    plistParsed = parsePlistAuto(plistBuf);
    if(plistParsed.format === 'xml') plistText = new TextDecoder('utf-8', { fatal:false }).decode(plistBuf);
    const idLookup = plistLookup(plistParsed, 'CFBundleIdentifier');
    if(idLookup.state === 'found' && typeof idLookup.value === 'string') bundleId = idLookup.value;
    const rootDict = (plistParsed.value && typeof plistParsed.value === 'object' && !Array.isArray(plistParsed.value)) ? plistParsed.value : {};
    plistRootForAts = rootDict;
    for(const k of Object.keys(rootDict)){
      if(/^NS[A-Za-z]*UsageDescription$/.test(k) && typeof rootDict[k] === 'string') usageDescriptions.push(k.replace('UsageDescription','').replace(/^NS/,''));
    }
  } else {
    findings.push({sev:'med', dim:'authenticity', title:'No se encontró Info.plist dentro de Payload/*.app', basic:'El archivo no tiene la estructura interna que debería tener una app de iOS de verdad.', eli5:'Es como abrir una caja que dice contener un electrodoméstico y no encontrar ninguna de las piezas que debería traer.', desc:'El archivo no parece un .ipa con estructura estándar.'});
  }
  const plistCoverage = buildPlistCoverageInfo(plistParsed || { state:'unavailable', format:'unknown' }, !!plistEntry, plistTooLarge);
  if(plistParsed && plistParsed.state === 'partial') findings.push({sev:'low', id:'ipa.plist_partial', confidence:1, evidence:{state:'partial', format:plistParsed.format}, title:`Info.plist (${plistParsed.format === 'binary' ? 'binario' : 'XML'}) interpretado solo parcialmente`, desc:'Parte de su contenido no se pudo procesar con garantías; ver el bloque de cobertura más arriba. Los datos que sí se obtuvieron (bundle ID, permisos) son fiables.'});
  else if(plistParsed && plistParsed.state === 'unavailable' && plistEntry && !plistTooLarge) findings.push({sev:'low', id:'ipa.plist_unavailable', confidence:1, evidence:{state:'unavailable', format:plistParsed.format}, title:`Info.plist no se pudo interpretar (formato ${plistParsed.format === 'binary' ? 'binario' : (plistParsed.format==='unknown'?'no identificado':'XML')})`, desc:'El archivo existe pero su contenido no siguió una estructura interpretable; bundle ID y permisos no están disponibles en este análisis.'});

  if(bundleId) findings.push({sev:'ok', dim:'authenticity', id:'ipa.bundle_id_detected', evidence:{state:'structural_manifest'}, title:`Bundle ID detectado: ${bundleId}`, desc:`Extraído de Info.plist mediante el parser ${plistParsed && plistParsed.format==='binary' ? 'de binary plist' : 'XML'} estructural real.`});

  /* Permisos y permisos peligrosos (iOS declara el "porqué", no un nombre de permiso técnico) */
  if(usageDescriptions.length){
    const DANGEROUS_IOS = ['Camera','Microphone','LocationAlways','LocationWhenInUse','Contacts','PhotoLibrary','FaceID','Motion','Bluetooth','HealthShare','HealthUpdate','CallKit'];
    const dangerousIos = usageDescriptions.filter(u=>DANGEROUS_IOS.some(d=>u.includes(d)));
    findings.push({sev: usageDescriptions.length>=4?'med':'low', dim:'privacy', title:`${usageDescriptions.length} permiso(s) de privacidad declarado(s)`, basic:'La app declara acceso a varias funciones sensibles del dispositivo, como cámara, micrófono o ubicación.', eli5:'Son las mismas cosas que le pedirías a un invitado antes de dejarle entrar en ciertas habitaciones de tu casa: cuantas más pida sin necesitarlas para su función, más conviene preguntarse por qué.', desc: usageDescriptions.join(', ')});
    if(dangerousIos.length) findings.push({sev:'med', dim:'privacy', title:`${dangerousIos.length} permiso(s) sensible(s) entre los declarados`, basic:'Entre lo que pide hay permisos especialmente delicados, como cámara, micrófono o ubicación constante.', eli5:'Estos son los permisos que dan más acceso a tu vida privada — verlos aquí no es señal de fraude, pero conviene comprobar que tienen sentido para lo que la app dice hacer.', desc: dangerousIos.join(', ') + adviceBlock(dangerousIos, PERMISSION_ADVICE)});
  }

  /* Certificados / firma: en iOS no hay X.509 accesible de forma fiable sin el perfil de aprovisionamiento
     (Apple re-firma las apps de la App Store), así que se usa este como fuente principal. */
  const provEntryName = 'Payload/'+appFolder+'/embedded.mobileprovision';
  const hasProvisioning = names.includes(provEntryName);
  let provisioningEntitlements = { state:'not_detected' };
  if(hasProvisioning){
    findings.push({sev:'med', dim:'authenticity', title:'Incluye perfil de aprovisionamiento embebido', basic:'La app parece una versión de desarrollo o de distribución interna, no una descarga normal de la App Store.', eli5:'Es como un producto que aún no ha pasado por el control de calidad final de la fábrica: puede que esté bien, pero no ha recibido el mismo nivel de revisión que uno que ya salió a la venta oficial.', desc:'Suele indicar una build de desarrollo/ad-hoc distribuida fuera de la App Store (p. ej. TestFlight o distribución empresarial), lo que reduce las revisiones de Apple aplicadas.'});
    const provEntry = zip.file(provEntryName);
    if(provEntry && zipEntryTooLarge(provEntry)){
      // v199: protección que faltaba (auditoría, punto 5) — este archivo se leía sin ningún límite de tamaño.
      findings.push({sev:'high', dim:'authenticity', id:'ipa.provisioning_too_large', evidence:{state:'unavailable'}, title:'embedded.mobileprovision con tamaño descomprimido anómalo', desc:'Se omite su lectura por protección frente a bombas de descompresión, igual que con Info.plist.'});
    } else if(provEntry){
      try{
        const provBytes = new Uint8Array(await provEntry.async('arraybuffer'));
        // v199 (puntos 1-2): el plist embebido en el envoltorio CMS se localiza y se interpreta con el
        // parser XML estructural real — ya no son 5 expresiones regulares sueltas, una por campo. La
        // envoltura CMS en sí NUNCA se decodifica ni se verifica (eso sigue sin implementarse).
        const provPlist = parseEmbeddedProvisioningPlist(provBytes);
        const pDict = (provPlist.value && typeof provPlist.value === 'object' && !Array.isArray(provPlist.value)) ? provPlist.value : {};
        if(provPlist.state === 'unavailable'){
          findings.push({sev:'low', id:'ipa.provisioning_unreadable', evidence:{state:'unavailable'}, title:'No se pudo interpretar el contenido del perfil de aprovisionamiento', desc:'El archivo existe pero no se localizó o no se pudo interpretar su plist embebido.'});
        } else {
          const teamName = typeof pDict.TeamName === 'string' ? pDict.TeamName : null;
          const expDate = typeof pDict.ExpirationDate === 'string' ? pDict.ExpirationDate : null;
          const allDevices = pDict.ProvisionsAllDevices === true;
          const deviceN = Array.isArray(pDict.ProvisionedDevices) ? pDict.ProvisionedDevices.length : 0;
          let provDesc = '';
          if(teamName) provDesc += `Equipo: ${teamName}\n`;
          if(expDate) provDesc += `Caduca: ${expDate}\n`;
          if(deviceN) provDesc += `Dispositivos aprovisionados: ${deviceN}`;
          if(provDesc) findings.push({sev:'ok', dim:'authenticity', id:'ipa.provisioning_data', evidence:{state: provPlist.state==='partial'?'partial':'structural_manifest'}, title:'Datos del perfil de aprovisionamiento', desc: provDesc.trim() + (provPlist.state==='partial' ? '\n\n(interpretación parcial: puede faltar algún campo)' : '')});
          if(allDevices) findings.push({sev:'high', dim:'authenticity', title:'Perfil de distribución empresarial (In-House)', basic:'La app se puede instalar en cualquier iPhone sin pasar por la App Store, usando un permiso pensado para uso interno de empresas.', eli5:'Es como una llave maestra pensada para que una empresa reparta su propia app entre sus empleados, sin pasar por la tienda oficial — legítima en ese contexto, pero también una vía muy usada para distribuir apps fraudulentas fuera de cualquier revisión.', desc:'Permite instalar en cualquier dispositivo sin pasar por la App Store ni un límite de UDIDs registrados, típico de distribución corporativa interna, pero también un vector habitual para distribuir apps fraudulentas fuera de la revisión de Apple.'});
          if(pDict.Entitlements && typeof pDict.Entitlements === 'object') provisioningEntitlements = { state: provPlist.state === 'partial' ? 'partial' : 'found', value: pDict.Entitlements, origin: 'provisioning_profile' };
        }
      }catch(e){ findings.push({sev:'low', id:'ipa.provisioning_error', evidence:{state:'unavailable'}, title:'Error al leer el perfil de aprovisionamiento', desc: String(e && e.message || e)}); }
    }
  } else {
    findings.push({sev:'ok', dim:'authenticity', title:'Sin perfil de aprovisionamiento embebido', desc:'Habitual en una build exportada/reempaquetada desde la App Store. Apple gestiona la firma final de las apps de la tienda. v199: las entitlements aún pueden estar disponibles a través de la firma del propio ejecutable — ver más abajo — aunque no haya perfil de aprovisionamiento.'});
  }

  /* Frameworks / librerías embebidas (rutas literales, más fiable que en Android) */
  let frameworkNames = [];
  if(appFolder){
    const fwRe = new RegExp('^Payload/'+appFolder.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'/Frameworks/([^/]+)\\.framework/');
    frameworkNames = [...new Set(names.map(n=>{ const m=n.match(fwRe); return m?m[1]:null; }).filter(Boolean))];
  }
  const iosHits = new Map();
  for(const fw of frameworkNames){ const cat = IOS_FRAMEWORK_CLASSIFICATION[fw]; if(cat) iosHits.set(fw, cat); }
  if(names.some(n=>n.includes('GoogleService-Info.plist'))) iosHits.set('Firebase (GoogleService-Info.plist presente)','firebase');
  if(frameworkNames.length) findings.push({sev:'ok', dim:'authenticity', title:`${frameworkNames.length} framework(s) embebido(s)`, desc: frameworkNames.slice(0,30).join(', ') + (frameworkNames.length>30?'…':'')});
  renderLibraryFindings(iosHits, findings);

  /* Dominios: Info.plist (incluye excepciones ATS) + cadenas del binario principal */
  let haystack = plistText;
  const execLookup = plistLookup(plistParsed, 'CFBundleExecutable');
  const execName = execLookup.state === 'found' && typeof execLookup.value === 'string' ? execLookup.value : null;
  let codeSigEntitlements = { state:'not_detected' };
  if(execName && appFolder && names.includes(`Payload/${appFolder}/${execName}`)){
    const execEntry = zip.file(`Payload/${appFolder}/${execName}`);
    if(execEntry && zipEntryTooLarge(execEntry)){
      // v199: protección que faltaba (auditoría, punto 5) — el ejecutable principal se leía sin límite alguno.
      findings.push({sev:'high', dim:'authenticity', id:'ipa.executable_too_large', evidence:{state:'unavailable'}, title:'El ejecutable principal declara un tamaño descomprimido anómalo', desc:'Se omite su lectura por protección frente a bombas de descompresión; no se ha podido analizar su estructura Mach-O ni extraer cadenas.'});
    } else if(execEntry){
      try{
        const buf = new Uint8Array(await execEntry.async('arraybuffer'));
        const execStrings = await extractStringsAsync(buf.byteLength>6_000_000 ? buf.slice(0,6_000_000) : buf, 6); // v213
        haystack += '\n' + execStrings.join('\n');
        const hookHits = IOS_HOOK_SIGNATURES.filter(sig=>execStrings.some(s=>s.includes(sig)));
        if(hookHits.length) findings.push({sev:'high', dim:'threat', title:`Señales de instrumentación/hooking en el binario: ${hookHits.join(', ')}`, basic:'El programa contiene rastros de herramientas capaces de modificar cómo funciona una app desde fuera.', eli5:'Es como encontrar herramientas de cerrajero dentro de un producto terminado — a veces son restos olvidados de pruebas internas, pero también son las mismas herramientas que se usarían para manipular una app y hacerla pasar por otra cosa.', desc:'Cadenas asociadas a frameworks de inyección/jailbreak (Frida, Cydia Substrate, etc.). Puede deberse a herramientas de testing dejadas por error, o a una app modificada/repaquetada. Trátalo con cautela si no esperabas verlo aquí.'});

        // v199 (punto 3): análisis estructural Mach-O — cabecera, arquitecturas (incluido Universal/Fat),
        // bibliotecas enlazadas, cifrado FairPlay, y el bloque de firma de código (CodeDirectory +
        // entitlements), nunca una verificación criptográfica de la firma.
        const macho = parseMachO(buf);
        if(macho.isMachO && macho.state !== 'unavailable' && macho.state !== 'not_applicable'){
          const thins = macho.isFat ? macho.slices.filter(s=>s.state && s.state!=='unavailable').map(s=>({thin:s, label:s.arch})) : [{thin:macho, label:null}];
          if(macho.isFat) findings.push({sev:'ok', id:'ipa.macho_universal', confidence:1, evidence:{state:'detected', archCount: macho.archCount}, title:`Binario universal (Fat/Universal) con ${macho.archCount} arquitectura(s)`, desc: macho.slices.map(s=>s.arch+(s.state==='unavailable'?' (no legible)':'')).join(', ')});
          else findings.push({sev:'ok', id:'ipa.macho_arch', confidence:1, evidence:{state:'detected', arch: macho.arch, bits: macho.bits}, title:`Arquitectura del ejecutable: ${macho.arch} (${macho.bits} bits)`, desc:'Leído de la cabecera Mach-O real.'});
          // v206-02: se analizan TODAS las slices (antes un `break` cortaba tras la primera, también para los
          // hallazgos estructurales). Cada slice aporta su informe y después se comparan entre sí.
          const sliceReports = [];
          for(const {thin, label} of thins){
            findings.push(...buildMachOStructureFindings(thin, macho.isFat ? label : null));
            const rep = { label: label || thin.arch || 'único', hasSig: !!thin.codeSignature, sigState: thin.codeSignature ? 'pending' : 'absent',
              encrypted: !!(thin.encryptionInfo && thin.encryptionInfo.encrypted), libs: (thin.libraries||[]).map(l=>l.path),
              teamId: null, identifier: null, flags: null, entitlements: null, entState: 'not_detected' };
            if(thin.codeSignature){
              // En un binario Fat/Universal, dataoff es relativo al INICIO DE LA PORCIÓN (slice), no al
              // fichero completo: hay que sumarle dónde empieza esa porción dentro del binario universal.
              const sliceBase = macho.isFat ? thin.offset : 0;
              const cs = parseCodeSignatureSuperBlob(buf, sliceBase + thin.codeSignature.dataoff, thin.codeSignature.datasize);
              rep.sigState = cs.state === 'unavailable' ? 'unavailable' : 'parsed';
              if(cs.state !== 'unavailable'){
                findings.push(...buildCodeDirectoryFindings(cs.codeDirectory, macho.isFat ? label : null));
                if(cs.codeDirectory && cs.codeDirectory.state !== 'not_detected'){ rep.teamId = cs.codeDirectory.teamId || null; rep.identifier = cs.codeDirectory.identifier || null; rep.flags = cs.codeDirectory.flags || null; }
                if(cs.entitlements && (cs.entitlements.state === 'found' || cs.entitlements.state === 'partial')){
                  rep.entitlements = cs.entitlements.value || {}; rep.entState = cs.entitlements.state;
                  // las entitlements «oficiales» para el resto del análisis siguen siendo las de la primera slice que las tenga
                  if(codeSigEntitlements.state === 'not_detected') codeSigEntitlements = { state: cs.entitlements.state, value: cs.entitlements.value, origin:'code_signature' };
                }
              }
            }
            sliceReports.push(rep);
          }
          if(sliceReports.length > 1) findings.push(...compareMachOSlices(sliceReports));
        } else if(macho.state === 'unavailable'){
          findings.push({sev:'low', id:'ipa.macho_unreadable', evidence:{state:'unavailable'}, title:'No se pudo interpretar la estructura Mach-O del ejecutable', desc:'El archivo existe pero su cabecera no se pudo interpretar con garantías; esto no implica que el ejecutable sea inválido.'});
        }
      }catch(e){ findings.push({sev:'low', id:'ipa.executable_error', evidence:{state:'unavailable'}, title:'Error al leer el ejecutable principal', desc: String(e && e.message || e)}); }
    }
  }
  // v199 (punto 2): entitlements combinadas de las dos fuentes, cada una con su propio origen declarado.
  const entResult = analyzeIosEntitlements({ fromProfile: provisioningEntitlements, fromCodeSignature: codeSigEntitlements });
  findings.push(...entResult.findings);
  // v206 fase 4: ATS (Info.plist) y resumen de capacidades de red declaradas (entitlements + ATS + modos en segundo plano)
  let atsFindings = [];
  try{ atsFindings = analyzeAtsConfiguration(plistRootForAts, plistParsed ? plistParsed.state : 'unavailable', !!plistEntry, plistTooLarge); findings.push(...atsFindings); }
  catch(e){ findings.push({ sev:'low', id:'ipa.ats_error', confidence:1, evidence:{ state:'partial' }, title:'Análisis de ATS interrumpido por un error controlado', desc:String(e && e.message || e).slice(0, 160) + ' No se puede afirmar nada sobre ATS.' }); }
  { const caps = (entResult.capabilities || []).slice(); const bg = (plistRootForAts && Array.isArray(plistRootForAts.UIBackgroundModes)) ? plistRootForAts.UIBackgroundModes.filter(m => /^(voip|external-accessory|network-authentication|bluetooth-central|bluetooth-peripheral|nearby-interaction)$/.test(String(m))) : [];
    const atsCfg = atsFindings.find(f => f.id === 'ipa.ats_config'); const lines = caps.map(c => `${c.label} (${c.key}) — ${typeof c.value === 'object' ? JSON.stringify(c.value).slice(0, 80) : String(c.value)} · ${c.origin === 'provisioning_profile' ? 'perfil' : 'firma'}`);
    if(bg.length) lines.push(`Modos en segundo plano de red: ${bg.join(', ')}`); if(atsCfg) lines.push(`ATS: ArbitraryLoads ${atsCfg.evidence.arbitraryLoads ? 'SÍ' : 'no'}, ${atsCfg.evidence.exceptionDomains} dominio(s) con excepción`);
    const covered = entResult.state === 'found' && !!plistRootForAts; if(entResult.state !== 'unavailable' || plistRootForAts) findings.push({ sev:'ok', id:'ipa.network_capabilities_summary', confidence:0.8, evidenceGroup:'ipa.network_capabilities', evidence:{ state: covered ? 'parsed' : 'partial', capabilities: caps.map(c => [c.key, c.sev]), backgroundModes: bg, ats: atsCfg ? { arbitraryLoads: atsCfg.evidence.arbitraryLoads, exceptions: atsCfg.evidence.exceptionDomains } : null, entitlementsState: entResult.state },
      title: lines.length ? `Capacidades de red declaradas: ${lines.length} (Network Extension/VPN/multipath/Hotspot/NFC/ATS…)` : 'Capacidades de red: ninguna del catálogo declarada', basic:'Resumen de lo que la app declara poder hacer con la red del dispositivo.', eli5:'La lista de «poderes de red» que la app tiene reconocidos oficialmente.',
      desc:(lines.join('\n') || 'Ninguna entitlement de red del catálogo, ni modos de red en segundo plano.') + `\nCobertura: ${covered ? 'se pudieron leer entitlements e Info.plist' : 'NO se pudieron leer ' + (entResult.state !== 'found' ? 'las entitlements' : 'el Info.plist') + ': «ninguna» no es concluyente'}. El catálogo es curado: no se afirma cobertura total de capacidades de red.` }); }
  if(entResult.state === 'unavailable' && (hasProvisioning || execName)) findings.push({sev:'ok', id:'ipa.entitlements_unavailable', evidence:{state:'unavailable'}, title:'No se han podido obtener las entitlements de la app', desc:'Ni el perfil de aprovisionamiento (si existe) ni la firma del ejecutable han producido un bloque de entitlements interpretable. No implica ausencia real de entitlements.'});
  renderDomainFindings(extractDomains(haystack).slice(0,60), findings);

  const sizeMB = (file.size/1024/1024).toFixed(1);
  findings.push({ dim:'threat',sev:'ok', title:`Tamaño del paquete: ${sizeMB} MB`, desc:`${names.length} archivos dentro del paquete.`});
  if(findings.filter(f=>f.sev!=='ok').length===0){
    findings.push({ dim:'threat',sev:'ok', title:'Sin señales heurísticas relevantes en la extracción', desc:'Extracción básica de metadatos completada sin patrones de riesgo detectados.'});
  }
  let appFacts = null;   // v221: hechos para el contraste (solo memoria)
  try{
    const verLk = plistParsed ? plistLookup(plistParsed, 'CFBundleShortVersionString') : null;
    const sensIos = usageDescriptions.filter(u => ['Camera','Microphone','LocationAlways','LocationWhenInUse','Contacts','PhotoLibrary','FaceID','Motion','Bluetooth','HealthShare','HealthUpdate','CallKit'].some(d => u.includes(d)));
    appFacts = { platform:'ios', packageName: bundleId || null, packageSource: bundleId ? 'manifest_structural' : 'none', versionName: (verLk && verLk.state === 'found' && typeof verLk.value === 'string') ? verLk.value.slice(0, 80) : null,
      usageCount: usageDescriptions.length, usageSensitive: sensIos.length, permissionsSource: plistParsed && plistParsed.state === 'found' ? 'structural' : (usageDescriptions.length ? 'inferred' : 'none'),
      plistState: plistParsed ? plistParsed.state : 'unavailable', provisioning: !!hasProvisioning, entitlementsState: entResult.state, trackers: [...iosHits.entries()].filter(([, c]) => c === 'ads' || c === 'tracker').map(([n]) => String(n).slice(0, 80)) };
  }catch(_){ appFacts = null; }
  return { findings, subject: bundleId || file.name, manifestCoverageHtml: plistCoverage.html, appFacts };
}

document.getElementById('appfile-analyze-btn').addEventListener('click', async ()=>{
  const fileInput = document.getElementById('app-file'); const f = fileInput.files[0];
  const status = document.getElementById('appfile-status');
  const out = document.getElementById('apps-results');
  if(!f){ VigiaRuns.say('apps-results', '<p class="hint">Selecciona un archivo .apk o .ipa.</p>'); return; }
  const sizeErr = validateFileSize(f, MAX_GENERIC_FILE_SIZE);
  if(sizeErr){ VigiaRuns.say('apps-results', sizeErr); return; }
  const run = VigiaRuns.begin('apps-results', { key:'appfile', button: document.getElementById('appfile-analyze-btn'), statusEl: status, mode:'file', inputs:[fileInput], label:'Análisis de un paquete de app' });   // v234
  if(!run) return;
  try{
    run.stage('leyendo y analizando el paquete…');
    const isApk = f.name.toLowerCase().endsWith('.apk');
    const appLinksBox = document.getElementById('appfile-applinks');
    const res = await run.guard(isApk ? analyzeApkFile(f, { checkAppLinks: !!(appLinksBox && appLinksBox.checked), signal: run.signal }) : analyzeIpaFile(f, { signal: run.signal }));
    run.stage('calculando la huella del archivo…');
    const hash = await run.guard(computeFileHash(f));
    run.check();   // v234: lo que sigue (hash, historial, informe, resultado) es síncrono y solo si esta ejecución sigue vigente
    checkHashCorrelation(hash, res.findings);
    run.done('listo');
    const brand = extractBrandTag(res.findings);
    checkDomainBrandCorrelation(null, brand, 'app', res.findings);
    const score = computeHeadlineScore(res.findings, 'apps');
    const editorTags = extractEditorTag(res.findings, res.certSubjectCN || res.certSubjectO);
    const trackers = extractTrackerTags(res.findings);
    saveHistory('app', res.subject, score, {hash, tags: Object.assign({}, brand?{brand}:{}, editorTags, trackers.length?{trackers}:{}), findings: res.findings});
    const uid = 'af' + Math.random().toString(36).slice(2,10);
    registerReport(uid, {
      kind: 'app-paquete', title: `Informe de análisis de app móvil (${isApk?'APK':'IPA'})`,
      subject: res.subject, score, findings: res.findings,
      extraTitle: hash ? 'Hash SHA-256 del paquete' : '', extraText: hash || '',
      disclaimer: `Extracción heurística de metadatos del paquete (${isApk?'APK':'IPA'}): permisos, librerías/SDKs, trackers, dominios, certificado/firma y posibles protectores. No incluye análisis de código, comportamiento en ejecución, ni verificación criptográfica completa de la firma.`
    });
    if(res.appFacts){ res.appFacts.fileSha256 = hash || null; appFactsRemember(uid, res.appFacts); }   // v221: solo memoria
    out.innerHTML = `<div class="card">
      <div class="row" style="justify-content:flex-end;margin-bottom:4px;">${exportButtonHtml(uid)}</div>
      ${renderVerdict(score, null, 'apps', res.findings)}
      ${renderAnalyzedSubject('Paquete analizado', res.subject)}
      ${res.manifestCoverageHtml || ''}
      ${res.splitApkHtml || ''}
      ${renderDimensionBars(computeDimensionScores(res.findings, 'app'))}
      <div class="result-block">${renderFindings(res.findings, 'apps')}</div>
      ${renderAppContrast(res.appFacts)}
      ${renderHashBlock(hash, uid, { note: escapeHtml('El hash es el del archivo completo que has cargado. Si es un fragmento de una instalación dividida (split/App Bundle) o una copia re-empaquetada, no coincidirá con el de la app completa ni con el que publica la tienda: una coincidencia o un «desconocido» solo hablan de ESTE archivo.') })}
      ${(isApk && res.appFacts) ? renderExodusPanel(res.appFacts.packageName, uid) + renderApkCompareBox(uid) : ''}
      <p class="disclaimer"><b>Alcance:</b> extracción heurística de metadatos del paquete (${isApk?'APK':'IPA'}): permisos y permisos peligrosos, librerías/SDKs de terceros, trackers, SDKs de publicidad, Firebase, dominios embebidos, certificado de firma y detección de protectores/empaquetadores conocidos. No incluye análisis de código, comportamiento en ejecución, ni verificación criptográfica completa de la firma. Úsalo como apoyo, no como veredicto final de tu MTD.</p>
    </div>`;
    pulseSignal(score);
  }catch(err){
    if(run.isStale(err)) return;
    run.fail(`<p class="hint">No se pudo leer el paquete (${escapeHtml(err.message||'error desconocido')}). Comprueba que sea un .apk/.ipa válido.</p>`);
  }finally{ run.end(); }
});
document.getElementById('appfile-clear-btn').addEventListener('click', ()=>{
  document.getElementById('app-file').value='';
  document.getElementById('appfile-status').textContent='';
  document.getElementById('apps-results').innerHTML='';
  try{ appFactsClearAll(); }catch(_){ /* v221: los hechos de comparación son datos del análisis */ }
});

/* =========================================================================
   v221 — Mobile App Intelligence.
   Qué añade (todo LOCAL salvo la consulta a Apple, que ya existía y ahora es directa y con permiso):
   · «Contraste de la app»: qué parte de la identidad de un APK/IPA (paquete, editor/firmante, permisos, rastreadores) se ha LEÍDO del
     archivo y cuál NO se ha podido verificar. Un permiso sensible o un rastreador conocido no son prueba de malware; que no aparezca
     nada tampoco lo es de legitimidad.
   · εxodus Privacy: acceso MANUAL ampliado + comparación LOCAL de versión/fecha/huella del informe con las del archivo. La API de
     εxodus se usa con una cabecera «Authorization: Token …» en los clientes públicos que la consumen; Vigía no usa ni guarda claves,
     así que NO se integra. Un informe describe UNA versión (los rastreadores cambian entre versiones): sin evidencia de que informe y
     archivo coinciden, no se atribuye nada de uno al otro.
   · Comparación local de dos APK (permisos, componentes, SDK/rastreadores, certificado de firma). El certificado se EXTRAE (v1/PKCS#7);
     no se verifica la firma criptográfica ni la cadena de confianza. No se instala ni se ejecuta nada y no se envía ningún archivo.
   · Búsqueda iOS: se elimina el proxy público allorigins.win (veía cada búsqueda entera). Se consulta a Apple directamente y, si el
     navegador lo bloquea (CORS, que Apple no documenta como permitido), Vigía NO recurre a otro intermediario: ofrece abrirla tú mismo.
   Nada de esto modifica la puntuación local, se guarda en el historial ni sale del dispositivo. Los datos de comparación viven solo en
   memoria (appFactsStore) y se borran con el resto de la sesión. */
const APP_FACTS_MAX = { components:600, libs:80, perms:400 };
const appFactsStore = {};   // uid del informe -> hechos extraídos del paquete. SOLO memoria: ni DOM, ni historial, ni localStorage
function appFactsPrune(){ Object.keys(appFactsStore).forEach(k => { if(typeof reportStore === 'undefined' || !reportStore[k]) delete appFactsStore[k]; }); }
function appFactsClearAll(){ Object.keys(appFactsStore).forEach(k => { delete appFactsStore[k]; }); }
function appFactsRemember(uid, facts){
  if(!uid || !facts || typeof reportStore === 'undefined' || !reportStore[uid] || privSessionBlocked()) return false;
  appFactsPrune(); appFactsStore[uid] = facts;
  const ks = Object.keys(appFactsStore); if(ks.length > 10) ks.slice(0, ks.length - 10).forEach(k => { delete appFactsStore[k]; });
  return true;
}
async function sha1Hex(bytes){   // solo para comparar con la huella que muestra εxodus (SHA-1 del certificado); no es una garantía criptográfica
  if(!(window.crypto && window.crypto.subtle)) return null;
  try{ const d = await crypto.subtle.digest('SHA-1', bytes); return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join(''); }catch(_){ return null; }
}

/* ---------------- Búsqueda iOS: alternativa manual (sin proxy) ---------------- */
function renderIosManualAlternative(parsed, err){
  const id = parsed && parsed.appId ? String(parsed.appId) : '';
  const term = parsed && parsed.term ? String(parsed.term).trim().slice(0, 150) : '';
  const k = ceClassifyError(err || null, null);
  const why = (k.reason === 'cors_or_network')
    ? 'El navegador no ha podido completar la consulta directa a Apple. Lo más probable es que Apple no permita esa consulta desde páginas web (política CORS), aunque también puede ser un fallo de red: desde aquí no se distingue.'
    : ceReasonText(k.reason);
  const links = [];
  if(id){
    links.push({ dest:'appstore', name:'Ficha oficial en la App Store ↗', datum:id, href: d => 'https://apps.apple.com/es/app/id' + encodeURIComponent(d) });
    links.push({ dest:'appstore', name:'Datos públicos de Apple (JSON, se abren en el navegador) ↗', datum:id, href: d => 'https://itunes.apple.com/lookup?id=' + encodeURIComponent(d) + '&country=es' });
  }else if(term){
    links.push({ dest:'appstore', name:'Datos públicos de Apple (JSON, se abren en el navegador) ↗', datum:term, href: d => 'https://itunes.apple.com/search?term=' + encodeURIComponent(d) + '&country=es&entity=software&limit=5' });
  }
  if(id || term) links.push({ dest:'google', name:'Buscar en Google ↗', datum:'site:apps.apple.com ' + (term || ('id' + id)), href: d => 'https://www.google.com/search?q=' + encodeURIComponent(d) });
  return `<div class="card ios-manual-alt"><h3>Consulta a Apple no completada: alternativa manual</h3>
    <p class="hint">${escapeHtml(why)} Vigía <b>no</b> usa un servicio-puente público (veía cada búsqueda entera) ni reintenta por otra vía: la consulta la puedes abrir tú.</p>
    ${links.length ? `<div class="manual-links">${privNavLinks(links, null, '')}</div>` : ''}
    <p class="hint">Qué mirar en la ficha oficial: el nombre del <b>editor</b> (¿es quien esperas?), el identificador de la app y la sección «Privacidad de la app». Después puedes rellenar el formulario manual con esos datos.</p>
    ${(term || id) ? `<div class="row mt"><button class="btn ghost fill-manual-btn" data-name="${escapeHtml(term)}" data-id="" data-publisher="">Rellenar formulario manual →</button></div>` : ''}
  </div>`;
}

/* ---------------- εxodus Privacy: comparación local informe ↔ archivo ---------------- */
const XV_PKG_RE = /^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/;
function xvValidPackage(p){ return typeof p === 'string' && p.length <= 200 && XV_PKG_RE.test(p); }
function xvNormFingerprint(v){
  const s = String(v == null ? '' : v).trim().toLowerCase().replace(/[\s:]/g, '');
  return (/^[0-9a-f]{40}$/.test(s) || /^[0-9a-f]{64}$/.test(s)) ? s : null;
}
function xvParseVersion(v){   // «3.3.1», «3.3.1 (22)», «v3.3.1», «22»
  const s = String(v == null ? '' : v).trim().slice(0, 80); if(!s) return null;
  const m = /^(.*?)\s*\((\d{1,12})\)\s*$/.exec(s);
  const name = (m ? m[1] : s).trim().replace(/^v(?=\d)/i, '').toLowerCase();
  const code = m ? Number(m[2]) : null;
  return (name || code != null) ? { name: name || null, code } : null;
}
function xvParseDate(v, nowMs){
  const s = String(v == null ? '' : v).trim(); if(!s) return null;
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s); if(!m) return { state:'invalid' };
  const t = Date.UTC(+m[1], +m[2] - 1, +m[3]);
  if(!Number.isFinite(t) || new Date(t).getUTCMonth() !== (+m[2] - 1) || t < Date.UTC(2014, 0, 1) || t > nowMs + 86400000) return { state:'invalid' };
  return { state:'ok', iso: s, ageDays: Math.floor((nowMs - t) / 86400000) };
}
const XV_OVERALL_TEXT = Object.freeze({
  mismatch: 'El informe NO parece corresponder a este archivo (otra versión u otra firma). No le atribuyas sus rastreadores ni sus permisos: los de otra versión pueden ser distintos.',
  consistent: 'La versión y la firma coinciden con las del informe: es buena señal de que trata de la misma versión firmada con el mismo certificado. Aun así εxodus analizó SU copia del APK (puede haber compilaciones distintas con el mismo número de versión), y que el informe no liste rastreadores conocidos no significa que no haya ninguno.',
  version_only: 'Coincide la versión, pero no se ha comparado la firma: no se puede saber si es el mismo APK. Prudencia antes de atribuirle nada al archivo.',
  signature_only: 'Coincide la firma, pero no se ha podido comparar la versión: el informe puede ser de otra versión. No le atribuyas sus rastreadores.',
  insufficient: 'Faltan datos para comparar (versión y/o huella de firma). Sin ellos, no atribuyas al archivo los rastreadores del informe.'
});
/* local: { versionName, versionCode, certSha1, certSha256 }   rep: { version, date, fingerprint }  (todo texto que escribe la persona) */
function xvCompareReport(local, rep, nowMs){
  nowMs = Number.isFinite(nowMs) ? nowMs : Date.now(); local = local || {}; rep = rep || {};
  const out = { version:{ state:'not_provided' }, fingerprint:{ state:'not_provided' }, date:{ state:'not_provided' }, overall:'insufficient', notes:[] };
  const rv = xvParseVersion(rep.version);
  if(rv){
    const lv = xvParseVersion(local.versionName), lcode = Number.isInteger(local.versionCode) ? local.versionCode : null;
    if(!lv && lcode == null) out.version = { state:'unknown_local' };
    else{
      const repDigitsOnly = rv.code == null && !!rv.name && /^\d{1,12}$/.test(rv.name);
      let nameEq = null, codeEq = null;
      if(lv && lv.name && rv.name){ if(lv.name === rv.name) nameEq = true; else if(!(repDigitsOnly && lcode != null)) nameEq = false; }
      const repCode = rv.code != null ? rv.code : (repDigitsOnly ? Number(rv.name) : null);
      if(lcode != null && repCode != null) codeEq = (lcode === repCode);
      if(nameEq === false || codeEq === false) out.version = { state:'different' };
      else if(nameEq === true || codeEq === true) out.version = { state:'same' };
      else out.version = { state:'unknown_local' };
    }
  }
  const rawFp = String(rep.fingerprint == null ? '' : rep.fingerprint).trim();
  if(rawFp){
    const nf = xvNormFingerprint(rawFp);
    if(!nf) out.fingerprint = { state:'invalid' };
    else{
      const mine = nf.length === 40 ? local.certSha1 : local.certSha256;
      if(typeof mine !== 'string' || !mine) out.fingerprint = { state:'unknown_local', bits: nf.length === 40 ? 'SHA-1' : 'SHA-256' };
      else out.fingerprint = { state: mine.toLowerCase() === nf ? 'same' : 'different', bits: nf.length === 40 ? 'SHA-1' : 'SHA-256' };
    }
  }
  const d = xvParseDate(rep.date, nowMs);
  if(d){ out.date = d; if(d.state === 'ok' && d.ageDays > 365) out.notes.push('El informe tiene más de un año: la app puede haber cambiado desde entonces.'); }
  const vs = out.version.state, fs = out.fingerprint.state;
  out.overall = (vs === 'different' || fs === 'different') ? 'mismatch'
    : (vs === 'same' && fs === 'same') ? 'consistent'
    : (vs === 'same') ? 'version_only'
    : (fs === 'same') ? 'signature_only' : 'insufficient';
  if(fs === 'different') out.notes.push('La huella no coincide: o es otro certificado, o el informe calcula la huella de otra forma. No concluyas nada más allá de que no se puede dar por el mismo APK.');
  return out;
}
const XV_STATE_TEXT = Object.freeze({ same:'Coincide', different:'No coincide', unknown_local:'No comparable (falta el dato del archivo)', not_provided:'No indicado', invalid:'Formato no válido', ok:'Indicada' });
function xvRenderResult(res, fromFile){
  const row = (k, v) => `<div class="assess-row"><span>${escapeHtml(k)}</span><span>${v}</span></div>`;
  const ageTxt = res.date.state === 'ok' ? 'Indicada (hace ' + res.date.ageDays + ' día(s))' : XV_STATE_TEXT[res.date.state];
  const fpTxt = XV_STATE_TEXT[res.fingerprint.state] + (res.fingerprint.bits ? ' (' + res.fingerprint.bits + ')' : '');
  const rows = [row('Versión', escapeHtml(XV_STATE_TEXT[res.version.state])), row('Huella de la firma', escapeHtml(fpTxt)), row('Fecha del informe', escapeHtml(ageTxt))].join('');
  const origin = fromFile ? '' : '<li>Sin un archivo analizado, solo se puede comparar la versión que tú escribas: no hay certificado que cotejar.</li>';
  return `<div class="ce-box"><p class="hint"><b>${escapeHtml(XV_OVERALL_TEXT[res.overall])}</b></p>
    <div class="assess-panel only-avanzado">${rows}<div class="assess-lim"><b>Límites</b><ul>${origin}${res.notes.map(n => '<li>' + escapeHtml(n) + '</li>').join('')}<li>Comparación local: no se ha consultado nada. Los datos del informe los has escrito tú.</li><li>Un informe de εxodus lista firmas de rastreadores halladas por análisis estático en un APK; no prueba que estén activos y puede omitir rastreadores que no conoce.</li></ul></div></div></div>`;
}
function renderExodusPanel(pkg, uid){
  if(!xvValidPackage(pkg) || !uid) return '';
  const url = d => 'https://reports.exodus-privacy.eu.org/en/reports/search/' + encodeURIComponent(d) + '/';   // v232: se construye tras el consentimiento
  const sid = String(uid).replace(/[^A-Za-z0-9]/g, '');
  const fromFile = !!appFactsStore[uid];
  const localInput = fromFile ? '' : `<label class="field-label" for="xv-lv-${sid}">Versión de tu app (opcional, la de tu móvil)</label><input type="text" class="xv-local-version" id="xv-lv-${sid}" maxlength="80" autocomplete="off" placeholder="p. ej. 3.3.1">`;
  return `<div class="result-block xv-panel" data-xv-uid="${escapeHtml(uid)}">
    <h3>Contraste con el informe de εxodus Privacy (manual)</h3>
    <p class="hint">εxodus es un proyecto sin ánimo de lucro que lista las firmas de rastreadores que encuentra en un APK. Vigía <b>no lo consulta por ti</b>: su API se usa con una clave (token) y Vigía no usa ni guarda claves. El enlace solo lleva el nombre del paquete y lo abres tú.</p>
    <div class="manual-links">${privNavLink('exodus', url, 'Informes de rastreadores en εxodus ↗', { datum: pkg })}</div>
    <p class="hint"><b>Un informe describe UNA versión concreta</b>: los rastreadores y permisos cambian de una versión a otra. Antes de atribuirle nada a ${fromFile ? 'este archivo' : 'tu app'}, comprueba que coinciden versión y firma. Copia del informe lo que indica (versión, fecha y la huella de «Signed by»):</p>
    ${localInput}
    <label class="field-label" for="xv-rv-${sid}">Versión que indica el informe</label><input type="text" class="xv-rep-version" id="xv-rv-${sid}" maxlength="80" autocomplete="off" placeholder="p. ej. 3.3.1 (22)">
    <label class="field-label" for="xv-rd-${sid}">Fecha del informe</label><input type="date" class="xv-rep-date" id="xv-rd-${sid}">
    <label class="field-label" for="xv-rf-${sid}">Huella de la firma que indica el informe (opcional)</label><input type="text" class="xv-rep-fp" id="xv-rf-${sid}" maxlength="120" autocomplete="off" spellcheck="false" placeholder="40 o 64 caracteres hexadecimales">
    <div class="row mt"><button type="button" class="btn ghost xv-compare-btn">Comparar con el archivo (local)</button></div>
    <div class="xv-out mt" aria-live="polite"></div>
  </div>`;
}
document.addEventListener('click', e => {
  const btn = e.target.closest && e.target.closest('.xv-compare-btn'); if(!btn) return;
  const wrap = btn.closest('.xv-panel'); if(!wrap) return;
  const out = wrap.querySelector('.xv-out'), f = appFactsStore[wrap.dataset.xvUid];
  const val = c => { const el = wrap.querySelector('.' + c); return el ? String(el.value || '') : ''; };
  const local = f ? { versionName: f.versionName, versionCode: f.versionCode, certSha1: f.cert && f.cert.sha1, certSha256: f.cert && f.cert.sha256 } : { versionName: val('xv-local-version') };
  out.innerHTML = xvRenderResult(xvCompareReport(local, { version: val('xv-rep-version'), date: val('xv-rep-date'), fingerprint: val('xv-rep-fp') }), !!f);
});

/* ---------------- Contraste de la app: qué se ha leído y qué no se ha podido verificar ---------------- */
const APP_CONTRAST_STATE = Object.freeze({ covered:'Leído del archivo', partial:'Parcial', not_verified:'Extraído, no verificado', not_available:'No disponible', external_manual:'Solo manual (no consultado)' });
function appContrastRows(facts){
  const rows = []; if(!facts) return rows;
  const add = (id, label, state, detail) => rows.push({ id, label, state, detail });
  const isApk = facts.platform === 'android';
  // Paquete
  const idName = isApk ? 'Paquete' : 'Bundle ID';
  if(facts.packageName){
    const st = facts.packageSource === 'inferred_from_strings' ? 'partial' : 'covered';
    add('package', idName, st, `«${facts.packageName}» ${st === 'covered' ? 'leído de la estructura del manifiesto/Info.plist' : 'inferido por texto (el manifiesto no se pudo interpretar entero)'}. Vigía no tiene una lista de identificadores oficiales: que no imite a una marca no prueba que sea el publicado en la tienda; compáralo con la ficha oficial.` + (isApk && facts.split && facts.split !== 'monolithic' ? ' Este archivo parece ser solo una parte de una instalación dividida (split/App Bundle).' : ''));
  }else add('package', idName, 'not_available', 'No se pudo leer el identificador de la app.');
  // Editor / firmante
  if(isApk){
    const s = facts.sig || {};
    if(facts.cert){
      add('publisher', 'Editor / firmante', 'not_verified', `Certificado de firma v1 leído: sujeto «${facts.cert.subjectO || facts.cert.subjectCN || facts.cert.subject || 'sin nombre'}»; huella SHA-256 ${facts.cert.sha256}. Se ha EXTRAÍDO del archivo: no se verifica la firma criptográfica ni la cadena de confianza, y Vigía no sabe si ese certificado es el del editor oficial.`);
    }else if(s.block){
      add('publisher', 'Editor / firmante', 'partial', 'Hay un bloque de firma moderno (v2/v3) pero Vigía no extrae su certificado: no puede mostrar quién firma. No es una señal negativa por sí sola.');
    }else add('publisher', 'Editor / firmante', 'not_available', 'No se ha encontrado ninguna firma legible en el archivo.');
  }else{
    add('publisher', 'Editor / firmante', facts.provisioning ? 'not_verified' : 'not_available', facts.provisioning ? 'Incluye un perfil de aprovisionamiento embebido (distribución de desarrollo o interna). La firma de código nunca se verifica criptográficamente.' : 'Sin perfil de aprovisionamiento: habitual en una exportación de la App Store. La firma de código se detecta pero no se verifica.');
  }
  // Permisos
  const pc = Array.isArray(facts.permissions) ? facts.permissions.length : (facts.usageCount || 0);
  const sens = Array.isArray(facts.dangerousPermissions) ? facts.dangerousPermissions.length : (facts.usageSensitive || 0);
  if(pc || facts.permissionsSource === 'structural' || facts.permissionsSource === 'inferred'){
    add('permissions', 'Permisos', facts.permissionsSource === 'inferred' ? 'partial' : 'covered', `${pc} declarado(s), ${sens} sensible(s). Un permiso sensible indica lo que la app PODRÍA pedir al sistema, no que lo use mal ni que sea malware: lo relevante es si encaja con lo que la app dice hacer.`);
  }else add('permissions', 'Permisos', facts.platform === 'ios' && facts.plistState && facts.plistState !== 'found' ? 'not_available' : 'covered', 'No se han encontrado permisos declarados en las partes leídas.');
  // Rastreadores
  const tn = Array.isArray(facts.trackers) ? facts.trackers : [];
  add('trackers', 'Rastreadores / SDK', 'partial', (tn.length ? `${tn.length} de publicidad/analítica reconocido(s): ${tn.slice(0, 8).join(', ')}${tn.length > 8 ? '…' : ''}. ` : 'Ninguno reconocido de la lista curada. ') + 'La lista de Vigía es corta y por cadenas de texto: no es un catálogo exhaustivo y no prueba que estén activos.');
  // Informe externo
  if(isApk) add('external', 'Informe de εxodus Privacy', 'external_manual', 'No consultado. Cotéjalo a mano con el panel de más abajo (versión y firma).');
  else add('external', 'Informe de rastreadores', 'external_manual', 'εxodus cubre apps Android. Para iOS, la sección «Privacidad de la app» de la ficha de la App Store es lo que declara el editor.');
  return rows;
}
function renderAppContrast(facts){
  const rows = appContrastRows(facts); if(!rows.length) return '';
  const lab = st => rows.filter(r => st.indexOf(r.state) >= 0).map(r => r.label.toLowerCase()).join(', ');
  const ok = lab(['covered']), nv = lab(['not_verified']), no = lab(['partial', 'not_available', 'external_manual']);
  const simple = 'Vigía ha leído del archivo: ' + (ok || 'casi nada') + '.' + (nv ? ' Ha extraído, pero sin poder verificar: ' + nv + '.' : '') + ' No ha podido comprobar del todo: ' + (no || 'nada') + '. Los permisos sensibles y los rastreadores no son, por sí solos, una prueba de malware, y que no aparezca nada tampoco prueba que la app sea legítima.';
  const body = rows.map(r => `<div class="assess-row"><span>${escapeHtml(r.label)}</span><span><b>${escapeHtml(APP_CONTRAST_STATE[r.state])}</b>. ${escapeHtml(r.detail)}</span></div>`).join('');
  return `<div class="result-block app-contrast"><h3>Contraste de la app: qué se ha podido comprobar</h3>
    <p class="hint only-basico">${escapeHtml(simple)}</p>
    <div class="assess-panel only-avanzado">${body}</div></div>`;
}

/* ---------------- Comparación local de dos APK ---------------- */
function appCmpSet(x){ return new Set(Array.isArray(x) ? x : []); }
function compareApkFacts(a, b){
  a = a || {}; b = b || {};
  const strip = p => String(p).replace(/^android\.permission\./, '');
  const sa = appCmpSet(a.permissions), sb = appCmpSet(b.permissions);
  const permAdded = [...sb].filter(p => !sa.has(p)).sort(), permRemoved = [...sa].filter(p => !sb.has(p)).sort();
  const sensB = appCmpSet(b.dangerousPermissions);
  const permAddedSens = permAdded.filter(p => sensB.has(p));
  const ckey = c => c.tag + ':' + c.name;
  const ca = new Map((a.components || []).map(c => [ckey(c), c])), cb = new Map((b.components || []).map(c => [ckey(c), c]));
  const compAdded = [...cb.keys()].filter(k => !ca.has(k)), compRemoved = [...ca.keys()].filter(k => !cb.has(k));
  const newlyExported = [...cb.keys()].filter(k => cb.get(k).exported && (!ca.has(k) || !ca.get(k).exported));
  const la = new Set((a.libs || []).map(l => l.name)), lb = new Set((b.libs || []).map(l => l.name));
  const ta = new Set(a.trackers || []), tb = new Set(b.trackers || []);
  const trkAdded = [...tb].filter(t => !ta.has(t)).sort(), trkRemoved = [...ta].filter(t => !tb.has(t)).sort();
  const libAdded = [...lb].filter(t => !la.has(t)).sort(), libRemoved = [...la].filter(t => !lb.has(t)).sort();
  const sameFile = !!(a.fileSha256 && b.fileSha256 && a.fileSha256 === b.fileSha256);
  const samePackage = !!(a.packageName && b.packageName) ? a.packageName === b.packageName : null;
  let order = 'unknown';
  if(Number.isInteger(a.versionCode) && Number.isInteger(b.versionCode)) order = b.versionCode > a.versionCode ? 'newer' : (b.versionCode < a.versionCode ? 'older' : 'same_code');
  const certState = (a.cert && b.cert) ? (a.cert.sha256 === b.cert.sha256 ? 'same' : 'different') : 'unknown';
  const list = arr => arr.slice(0, 12).join(', ') + (arr.length > 12 ? ' … (+' + (arr.length - 12) + ')' : '');
  const F = [];
  const f = (sev, id, title, desc, dim) => F.push({ sev, dim: dim || 'privacy', id: 'cmp.' + id, confidence: 1, evidence: { state: 'structural_manifest' }, role: 'context', title, desc });
  if(sameFile) f('ok', 'same_file', 'Son exactamente el mismo archivo', 'Mismo hash SHA-256: no hay nada que comparar.');
  if(samePackage === false) f('low', 'package_differs', 'No parecen versiones de la misma app: el paquete es distinto', `A: ${a.packageName} · B: ${b.packageName}. La comparación de permisos y componentes puede no tener sentido entre apps distintas.`, 'authenticity');
  if(order === 'newer') f('ok', 'version_order', 'El archivo comparado es una versión más reciente', `versionCode ${a.versionCode} (${a.versionName || 'sin nombre'}) → ${b.versionCode} (${b.versionName || 'sin nombre'}).`);
  else if(order === 'older') f('low', 'version_order', 'El archivo comparado es una versión anterior', `versionCode ${a.versionCode} (${a.versionName || 'sin nombre'}) → ${b.versionCode} (${b.versionName || 'sin nombre'}). Una versión anterior puede tener fallos de seguridad ya corregidos.`);
  else if(order === 'same_code') f('ok', 'version_order', 'Mismo versionCode en los dos archivos', 'Si los archivos difieren, es la misma versión con compilaciones o firmas distintas.');
  if(permAdded.length) f(permAddedSens.length ? 'low' : 'ok', 'permissions_added', permAddedSens.length ? `${permAddedSens.length} permiso(s) sensible(s) nuevo(s) (de ${permAdded.length} añadidos)` : `${permAdded.length} permiso(s) nuevo(s), ninguno de la lista de sensibles`, `Nuevos: ${list(permAdded.map(strip))}.` + (permAddedSens.length ? ' Un permiso nuevo no significa que la app sea maliciosa: comprueba que encaja con lo que dice hacer esta versión (por ejemplo, en sus notas de la versión).' : ''));
  if(permRemoved.length) f('ok', 'permissions_removed', `${permRemoved.length} permiso(s) menos`, `Ya no están: ${list(permRemoved.map(strip))}.`);
  if(newlyExported.length) f('low', 'components_exported', `${newlyExported.length} componente(s) nuevo(s) o recién exportado(s)`, `Accesibles desde otras apps: ${list(newlyExported)}. Exportar un componente es habitual si hay enlaces o integraciones; conviene saber por qué.`);
  if(compAdded.length || compRemoved.length) f('ok', 'components_changed', `Componentes: +${compAdded.length} / −${compRemoved.length}`, (compAdded.length ? 'Nuevos: ' + list(compAdded) + '. ' : '') + (compRemoved.length ? 'Eliminados: ' + list(compRemoved) + '.' : ''));
  if(trkAdded.length) f('low', 'trackers_added', `${trkAdded.length} SDK de publicidad/analítica nuevo(s)`, `Nuevos: ${list(trkAdded)}. Detección por cadenas de una lista curada y no exhaustiva: no atribuyas a una versión lo que otra no mostraba sin comprobarlo en un informe de esa versión.`);
  if(trkRemoved.length) f('ok', 'trackers_removed', `${trkRemoved.length} SDK de publicidad/analítica menos`, `Ya no se reconocen: ${list(trkRemoved)}.`);
  if(libAdded.length || libRemoved.length) f('ok', 'libs_changed', `Otras librerías reconocidas: +${libAdded.length} / −${libRemoved.length}`, (libAdded.length ? 'Nuevas: ' + list(libAdded) + '. ' : '') + (libRemoved.length ? 'Ya no están: ' + list(libRemoved) + '.' : ''));
  if(certState === 'different') f('low', 'cert_changed', 'Certificado de firma distinto (extraído, no verificado)', `Huella SHA-256 A: ${a.cert.sha256} · B: ${b.cert.sha256}. Puede ser una versión re-firmada o no oficial, pero también una rotación legítima de clave: verifica el origen de cada archivo. No se ha verificado ninguna firma criptográficamente.`, 'authenticity');
  else if(certState === 'same') f('ok', 'cert_same', 'Mismo certificado de firma v1 en los dos archivos (extraído, no verificado)', 'Que coincida no demuestra que el certificado sea el del editor oficial ni que la firma sea válida.', 'authenticity');
  else f('ok', 'cert_unknown', 'No se puede comparar el certificado de firma', 'En uno o en los dos archivos no se ha podido extraer un certificado v1 (los esquemas v2/v3 se detectan, pero Vigía no extrae su certificado).', 'authenticity');
  if(a.targetSdk != null && b.targetSdk != null && a.targetSdk !== b.targetSdk) f('ok', 'target_sdk', `targetSdk: ${a.targetSdk} → ${b.targetSdk}`, 'Nivel de la API de Android para el que declara estar preparada.');
  const review = F.filter(x => x.sev === 'low').length;
  return { sameFile, samePackage, order, perms:{ added:permAdded, removed:permRemoved, addedSensitive:permAddedSens }, components:{ added:compAdded, removed:compRemoved, newlyExported }, trackers:{ added:trkAdded, removed:trkRemoved }, libs:{ added:libAdded, removed:libRemoved }, cert:{ state:certState }, findings:F, reviewPoints:review };
}
function renderApkComparison(cmp){
  const head = cmp.sameFile ? 'Los dos archivos son idénticos.' : (cmp.reviewPoints ? `${cmp.reviewPoints} cambio(s) para revisar entre los dos archivos. «Para revisar» no es «malicioso»: son diferencias que conviene poder explicar.` : 'No se han encontrado diferencias que requieran atención en lo que Vigía compara.');
  return `<div class="ce-box"><p class="hint"><b>${escapeHtml(head)}</b></p>
    <div class="factors-list">${cmp.findings.map(renderFinding).join('')}</div>
    <p class="hint">Comparación local: no se instala ni se ejecuta ningún archivo y no se envía ninguno a ningún sitio. No cambia la puntuación ni se guarda en el historial. Compara solo lo que Vigía extrae (permisos y componentes del manifiesto, SDK por cadenas, certificado v1): no es un análisis de código.</p></div>`;
}
function renderApkCompareBox(uid){
  const sid = String(uid).replace(/[^A-Za-z0-9]/g, '');
  return `<div class="result-block apkcmp" data-apkcmp-uid="${escapeHtml(uid)}">
    <h3>Comparar con otra versión de este APK (local)</h3>
    <p class="hint">Elige otro APK de la misma app para ver qué cambia en permisos, componentes, SDK de publicidad/analítica y certificado de firma. Todo se hace en tu navegador: no se instala, no se ejecuta y no se sube nada. El certificado se <b>extrae</b>; su firma no se verifica criptográficamente.</p>
    <label class="field-label" for="apkcmp-f-${sid}">Segundo archivo .apk</label>
    <input type="file" class="apkcmp-file" id="apkcmp-f-${sid}" accept=".apk">
    <div class="row mt"><button type="button" class="btn ghost apkcmp-run-btn">Comparar</button><span class="hint apkcmp-status"></span></div>
    <div class="apkcmp-out mt" aria-live="polite"></div>
  </div>`;
}
document.addEventListener('click', async e => {
  const btn = e.target.closest && e.target.closest('.apkcmp-run-btn'); if(!btn) return;
  const wrap = btn.closest('.apkcmp'); if(!wrap) return;
  const out = wrap.querySelector('.apkcmp-out'), st = wrap.querySelector('.apkcmp-status'), base = appFactsStore[wrap.dataset.apkcmpUid];
  if(!base){ out.innerHTML = '<p class="hint">Ya no hay datos de este análisis en memoria (se borraron o se limpió la sesión): analiza el primer APK de nuevo.</p>'; return; }
  const inp = wrap.querySelector('.apkcmp-file'), f = inp && inp.files && inp.files[0];
  if(!f){ out.innerHTML = '<p class="hint">Selecciona el segundo archivo .apk.</p>'; return; }
  if(!/\.apk$/i.test(f.name)){ out.innerHTML = '<p class="hint">La comparación solo admite archivos .apk.</p>'; return; }
  const sizeErr = validateFileSize(f, MAX_GENERIC_FILE_SIZE); if(sizeErr){ out.innerHTML = sizeErr; return; }
  const epoch = _privSessionEpoch;
  const run = VigiaRuns.child(btn, { box: out, statusEl: st, inputs:[inp], label:'Comparación de dos APK' }); if(!run) return;   // v234
  run.stage('analizando el segundo archivo…'); out.innerHTML = '';
  try{
    const res = await run.guard(analyzeApkFile(f, { skipExternal:true, signal: run.signal }));
    const h = await run.guard(computeFileHash(f));
    run.check();
    if(epoch !== _privSessionEpoch || privSessionBlocked() || !document.contains(wrap)) return;
    if(!res || !res.appFacts) throw new Error('no se pudieron extraer datos comparables');
    out.innerHTML = renderApkComparison(compareApkFacts(base, Object.assign({}, res.appFacts, { fileSha256: h })));
    run.done('listo');
  }catch(err){
    if(run.isStale(err)) return;
    st.textContent = ''; out.innerHTML = `<p class="hint">No se pudo comparar (${escapeHtml((err && err.message) || 'error desconocido')}). Comprueba que sea un .apk válido.</p>`;
  }finally{ run.end(); }
});
window.VigiaAppIntel = Object.freeze({ compareReport: xvCompareReport, normFingerprint: xvNormFingerprint, parseVersion: xvParseVersion, validPackage: xvValidPackage, contrastRows: appContrastRows,
  compareApk: compareApkFacts, factsCount: () => Object.keys(appFactsStore).length, iosManual: renderIosManualAlternative });

/* ==================== SUB-MÓDULO: BUSCAR APP PÚBLICA (Play Store / App Store) ==================== */

// v221: ya NO hay proxy público (allorigins.win veía cada búsqueda entera). La consulta va directa a Apple; si el navegador la bloquea
// (Apple no documenta CORS para este uso) se ofrece una alternativa manual, nunca otro intermediario.

function checkPackageBrandImpersonation(pkg){
  const findings = [];
  // classifyDomainBrandRelationship() se diseñó para hosts de dominio, pero un identificador de
  // paquete Android (com.marca.app) tiene la misma forma segmentada por puntos/guiones que un
  // dominio, solo que en orden inverso — el propio tokenizado del clasificador (que compara cada
  // segmento suelto contra la marca, no solo el conjunto entero) funciona igual de bien aquí.
  const rel = classifyDomainBrandRelationship(pkg.toLowerCase());
  if(rel && rel.state==='CONFUSABLE_SKELETON_MATCH'){
    findings.push({sev:'high', dim:'threat', id:'apk.package_id_confusable_skeleton', confidence:CORRELATION_CONFIDENCE.CONFUSABLE_SKELETON, indicatorType:'brand_mention', indicatorValue:rel.brand, context:'app_package_id', evidence:{pkg, brand:rel.brand, token:rel.token}, title:`El identificador es visualmente idéntico a la marca "${rel.brand}" (caracteres confundibles)`, basic:`El identificador interno de la app no está escrito con las mismas letras que "${rel.brand}", pero al leerlo es indistinguible.`, eli5:`Es como el nombre de una app escrito cambiando alguna letra por otra que se ve exactamente igual en pantalla — un truco de homógrafos, no una simple errata.`, desc:`"${rel.token}" dentro de "${pkg}" no es idéntico carácter a carácter a "${rel.brand}", pero su esqueleto visual coincide exactamente. Patrón de homógrafos real, más preciso que un simple parecido tipográfico.`});
  } else if(rel && rel.state==='LOOKALIKE_DOMAIN'){
    findings.push({sev:'high', dim:'threat', id:'apk.package_id_brand_lookalike', confidence:CORRELATION_CONFIDENCE.DOMAIN_LOOKALIKE, indicatorType:'brand_mention', indicatorValue:rel.brand, context:'app_package_id', evidence:{pkg, brand:rel.brand, token:rel.token, distance:rel.distance}, title:`El identificador imita a la marca "${rel.brand}"`, basic:`El identificador interno de la app se parece mucho a "${rel.brand}" sin ser exactamente igual.`, eli5:`Es parecido a escribir "${rel.brand}" pero cambiar una letra por otra para que a simple vista parezca la misma, como cambiar una "o" por un cero — un patrón muy usado por apps falsas que quieren pasar por una marca conocida.`, desc:`El fragmento "${rel.token}" dentro de "${pkg}" se parece mucho a "${rel.brand}" (distancia ${rel.distance}). Es un patrón típico de apps falsas que suplantan a una marca conocida en tiendas de terceros o enlaces directos.`});
  }
  return findings;
}

/* ---------------- Verificación de identidad del desarrollador/editor (nueva) ----------------
   Reutiliza el mismo clasificador dominio/marca (punto 15, Fase 3, v123), aplicado al nombre libre
   de editor/desarrollador declarado — sea en un formulario manual, en la ficha de una tienda, o en
   el "Sujeto" (CN/O) del certificado de firma de un APK. */
function checkNameImpersonation(text, fieldLabel){
  const findings = [];
  if(!text || !text.trim()) return findings;
  const rel = classifyDomainBrandRelationship(text.toLowerCase());
  if(rel && rel.state==='CONFUSABLE_SKELETON_MATCH'){
    findings.push({sev:'high', dim:'threat', id:'apk.declared_name_confusable_skeleton', confidence:CORRELATION_CONFIDENCE.CONFUSABLE_SKELETON, indicatorType:'brand_mention', indicatorValue:rel.brand, context:'app_declared_name', evidence:{text, field:fieldLabel||null, brand:rel.brand, token:rel.token}, title:`${fieldLabel||'El nombre declarado'} es visualmente idéntico a la marca "${rel.brand}" (caracteres confundibles)`, basic:`El nombre declarado no está escrito con las mismas letras que "${rel.brand}", pero al leerlo es indistinguible.`, eli5:`Es como una tarjeta de visita con el nombre de una empresa conocida, pero cambiando alguna letra por otra que se ve exactamente igual en pantalla.`, desc:`"${text}" no es idéntico carácter a carácter a "${rel.brand}", pero su esqueleto visual coincide exactamente. Un editor o desarrollador con este patrón es una señal de homógrafos real, no una simple coincidencia.`});
  } else if(rel && rel.state==='LOOKALIKE_DOMAIN'){
    findings.push({sev:'high', dim:'threat', id:'apk.declared_name_brand_lookalike', confidence:CORRELATION_CONFIDENCE.DOMAIN_LOOKALIKE, indicatorType:'brand_mention', indicatorValue:rel.brand, context:'app_declared_name', evidence:{text, field:fieldLabel||null, brand:rel.brand, token:rel.token, distance:rel.distance}, title:`${fieldLabel||'El nombre declarado'} imita a la marca "${rel.brand}"`, basic:`El nombre declarado se parece mucho a "${rel.brand}" sin ser exactamente igual.`, eli5:`Es como una tarjeta de visita casi idéntica a la de una empresa conocida, pero con una letra distinta — un truco habitual para que confundas al vendedor real con uno falso.`, desc:`"${rel.token}" dentro de "${text}" se parece mucho a "${rel.brand}" (distancia ${rel.distance} carácter${rel.distance>1?'es':''}). Un editor o desarrollador con un nombre casi idéntico (pero no exacto) a una marca conocida es un patrón muy habitual en apps falsas.`});
  }
  return findings;
}
// Comprueba la coherencia entre "de qué marca dice tratarse la app" (nombre/paquete) y "quién dice
// publicarla" (editor/desarrollador/certificado) — si el nombre referencia una marca conocida pero
// el editor declarado no la menciona en absoluto, es una señal a verificar (no una condena directa,
// ya que muchos editores legítimos usan razones sociales distintas al nombre comercial).
function checkBrandDeveloperMismatch(nameOrId, developer){
  if(!developer || !developer.trim() || !nameOrId) return [];
  const mention = classifyBrandMention(nameOrId);
  if(mention && !classifyBrandMention(developer)){
    return [{sev:'med', id:'apk.brand_developer_mismatch', confidence:CORRELATION_CONFIDENCE.BRAND_MENTION, indicatorType:'brand_mention', indicatorValue:mention.brand, context:'app_developer_field', evidence:{nameOrId, developer, brand:mention.brand}, title:`Hace referencia a "${mention.brand}", pero el editor declarado no la menciona`, basic:`La app dice tener que ver con ${brandName(mention.brand)}, pero quien la publica no menciona esa marca en ningún sitio.`, eli5:`Es como un puesto de feria con el cartel de una marca famosa, pero cuyo dueño real, cuando le preguntas, no tiene nada que ver con esa marca — no siempre es una estafa, pero conviene comprobarlo antes de confiar.`, desc:`El editor/desarrollador que aparece es "${developer}". Esto no confirma nada por sí solo (algunas empresas usan una razón social distinta a su marca comercial), pero antes de confiar comprueba en la ficha oficial de la tienda que ese editor es realmente quien publica ${mention.brand}.`}];
  }
  return [];
}

function parseStoreQuery(raw, platform){
  const text = raw.trim();
  // URL de Google Play
  let m = text.match(/play\.google\.com\/store\/apps\/details\?[^ ]*\bid=([a-zA-Z0-9._]+)/i);
  if(m) return { platform:'android', packageName: m[1], term:null };
  // URL de App Store
  m = text.match(/apps\.apple\.com\/[a-z]{0,2}\/?app\/[^/]*\/id(\d+)/i) || text.match(/itunes\.apple\.com\/[a-z]{0,2}\/?app\/[^/]*\/id(\d+)/i);
  if(m) return { platform:'ios', appId: m[1], term:null };
  m = text.match(/\bid(\d{6,})\b/);
  if(platform==='ios' && m) return { platform:'ios', appId: m[1], term:null };
  // Parece ya un identificador de paquete Android (com.ejemplo.app)
  if(platform==='android' && /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*){1,}$/.test(text)){
    return { platform:'android', packageName:text, term:null };
  }
  return { platform, term:text };
}

async function lookupIosApp(parsed, ctx){   // v234: ctx.run (opcional) ata la petición a la ejecución: cancelar la aborta y una respuesta tardía se descarta
  const base = parsed.appId
    ? `https://itunes.apple.com/lookup?id=${encodeURIComponent(parsed.appId)}&country=es`
    : `https://itunes.apple.com/search?term=${encodeURIComponent(parsed.term)}&country=es&entity=software&limit=5`;
  const op = ctx && ctx.run ? ctx.run.privOp('App Store · búsqueda de app') : undefined;
  const data = await fetchExternalJson(base, { maxBytes: 1024 * 1024, op });
  // v221: una respuesta sin «results» NO es «sin resultados» (antes se leía como lista vacía → «no se encontró ninguna app»)
  if(!data || typeof data !== 'object' || Array.isArray(data) || !Array.isArray(data.results)) throw extError('unexpected_shape', 'Respuesta de Apple con forma inesperada');
  return sanitizeItunesResults(data.results);
}
/* v208 — la respuesta es de un tercero (Apple; hasta v220 llegaba además por un proxy público, retirado en v221):
   se tratan como NO fiables los campos de iTunes. Solo escalares acotados; valoración numérica 0-5 y recuento entero;
   trackViewUrl solo si es un https:// de apple.com sin credenciales (antes se ponía tal cual en un href: un valor
   javascript: habría ejecutado código al pulsarlo, porque la CSP conserva 'unsafe-inline'). */
function sanitizeItunesResults(results){
  if(!Array.isArray(results)) return [];
  return results.slice(0, 10).filter(r => r && typeof r === 'object' && !Array.isArray(r)).map(r => {
    const app = pickScalars(r, 500);
    const rating = Number(app.averageUserRating); app.averageUserRating = Number.isFinite(rating) && rating >= 0 && rating <= 5 ? rating : 0;
    const cnt = Number(app.userRatingCount); app.userRatingCount = Number.isInteger(cnt) && cnt >= 0 ? cnt : 0;
    app.trackViewUrl = safeHttpUrl(app.trackViewUrl, { hosts:['apple.com'] });
    return app;
  });
}

function renderIosResult(app){
  const findings = [];
  const bundleId = app.bundleId || '';
  if(bundleId){
    findings.push(...checkPackageBrandImpersonation(bundleId));
  }
  if(app.sellerName){
    findings.push(...checkNameImpersonation(app.sellerName, 'El editor declarado en la App Store'));
    findings.push(...checkBrandDeveloperMismatch(`${app.trackName||''} ${bundleId}`, app.sellerName));
  }
  const updated = app.currentVersionReleaseDate ? new Date(app.currentVersionReleaseDate) : null;
  if(updated){
    const monthsSince = (Date.now() - updated.getTime()) / (1000*60*60*24*30);
    if(monthsSince > 18){
      findings.push({ dim:'threat',sev:'low', title:`Sin actualizaciones desde hace ${Math.round(monthsSince)} meses`, basic:'La app lleva mucho tiempo sin recibir ninguna actualización.', eli5:'Es como un local que lleva años sin renovar ni hacer mantenimiento: no significa que dentro pase algo malo, pero un abandono así aumenta el riesgo de que queden fallos sin arreglar.', desc:'Una app que no se actualiza desde hace mucho tiempo puede tener vulnerabilidades sin corregir. No es señal de fraude por sí sola.'});
    }
  }
  if((app.averageUserRating||0) > 0 && (app.userRatingCount||0) < 50){
    findings.push({ dim:'threat',sev:'low', title:'Muy pocas valoraciones', basic:'Muy pocas personas la han valorado todavía, así que es difícil fiarse de su reputación pública.', eli5:'Es como un restaurante nuevo con solo dos reseñas: puede que sea excelente, pero todavía no hay suficiente gente que lo haya probado como para estar seguro.', desc:`Solo ${app.userRatingCount||0} valoraciones registradas. Un número muy bajo dificulta confiar en la reputación pública de la app.`});
  }
  if(findings.length===0){
    findings.push({ dim:'threat',sev:'ok', title:'Sin señales de impersonación en el identificador', desc:'El bundle ID no coincide con patrones de suplantación de marcas conocidas.'});
  }
  const brand = extractBrandTag(findings);
  checkDomainBrandCorrelation(null, brand, 'app', findings);
  const score = computeHeadlineScore(findings, 'apps');
  const editorTags = extractEditorTag(findings, app.sellerName);
  saveHistory('app', app.trackName || bundleId, score, {tags: Object.assign({}, brand?{brand}:{}, editorTags), findings});
  const uid = 'st' + Math.random().toString(36).slice(2,10);
  registerReport(uid, {
    kind:'app-tienda', title:'Informe de verificación de app (App Store)',
    subject:`${app.trackName} · ${app.sellerName} (${bundleId})`, score, findings,
    disclaimer:'Metadatos oficiales obtenidos de la API pública de Apple (iTunes). Los permisos y el detalle de "Privacidad de la app" no son accesibles por API: consulta el enlace oficial más abajo.'
  });
  return `<div class="card">
    <div class="row" style="justify-content:space-between;align-items:flex-start;">
      <div class="hint" style="flex:1;min-width:220px;">
        <b style="color:var(--text);font-size:calc(14px * var(--fs-scale));">${escapeHtml(app.trackName||'')}</b><br>
        Editor: <b style="color:var(--text);">${escapeHtml(app.sellerName||'desconocido')}</b> · Bundle ID: <span style="font-family:var(--mono);">${escapeHtml(bundleId)}</span><br>
        Categoría: ${escapeHtml(app.primaryGenreName||'—')} · Valoración: ${app.averageUserRating?app.averageUserRating.toFixed(1):'—'}/5 (${app.userRatingCount||0}) · Clasificación: ${escapeHtml(app.contentAdvisoryRating||'—')}
      </div>
      ${exportButtonHtml(uid)}
    </div>
    ${renderVerdict(score, null, 'apps', findings)}
    ${renderDimensionBars(computeDimensionScores(findings, 'app'))}
    <div class="result-block">${renderFindings(findings, 'apps')}</div>
    <div class="result-block">
      <h3>Dónde ver los permisos y el rastreo reales</h3>
      <p class="hint">Apple no publica los permisos/rastreadores por API. Ábrelo en la ficha oficial y revisa la sección "Privacidad de la app":</p>
      <div class="manual-links">
        ${app.trackViewUrl && safeHttpUrl(app.trackViewUrl, { hosts:['apple.com'] }) ? `<a href="${escapeHtml(safeHttpUrl(app.trackViewUrl, { hosts:['apple.com'] }))}" target="_blank" rel="noopener noreferrer" data-vg-nav="info">Ficha oficial en App Store ↗</a>` : '<span class="hint">Apple no ha devuelto un enlace verificable a la ficha oficial: búscala manualmente en la App Store.</span>'}
      </div>
    </div>
    <div class="row mt">
      <button class="btn ghost fill-manual-btn" data-name="${escapeHtml(app.trackName||'')}" data-id="${escapeHtml(bundleId)}" data-publisher="${escapeHtml(app.sellerName||'')}">Rellenar formulario manual con estos datos →</button>
    </div>
  </div>`;
}

function renderAndroidResult(parsed){
  const findings = [];
  let pkg = parsed.packageName || '';
  if(pkg) findings.push(...checkPackageBrandImpersonation(pkg));
  if(findings.length===0){
    findings.push({sev:'ok', id:'apk.no_package_impersonation', confidence:1, evidence:{pkg: pkg||null}, title: pkg ? 'Sin señales de impersonación en el identificador de paquete' : 'Sin identificador de paquete para analizar', desc: pkg ? 'El nombre de paquete no coincide con patrones de suplantación de marcas conocidas.' : 'Con solo un nombre/desarrollador no es posible identificar el paquete real sin abrir la ficha de Google Play. Usa los enlaces de abajo.'});
  }
  const brand = extractBrandTag(findings);
  checkDomainBrandCorrelation(null, brand, 'app', findings);
  const score = computeHeadlineScore(findings, 'apps');
  saveHistory('app', pkg || parsed.term || 'búsqueda Android', score, {tags: brand?{brand}:{}, findings});
  const uid = 'st' + Math.random().toString(36).slice(2,10);
  registerReport(uid, {
    kind:'app-tienda', title:'Informe de verificación de app (Google Play)',
    subject: pkg || parsed.term, score, findings,
    disclaimer:'Google no ofrece una API pública de metadatos ni de "Seguridad de los datos". Se han generado enlaces a fuentes oficiales e independientes para verificación manual.'
  });
  const playHref = d => pkg
    ? `https://play.google.com/store/apps/details?id=${encodeURIComponent(d)}`
    : `https://play.google.com/store/search?q=${encodeURIComponent(d)}&c=apps`;   // v232: la dirección se construye tras el consentimiento
  const links = [{dest:'googleplay', name: pkg ? 'Ficha oficial en Google Play ↗' : 'Buscar en Google Play ↗', datum: pkg || parsed.term, href: playHref}];
  links.push({dest:'google', name:'Buscar en Google ↗', datum: pkg || parsed.term || '', href: d => `https://www.google.com/search?q=${encodeURIComponent(d)}`});

  return `<div class="card">
    <div class="row" style="justify-content:space-between;align-items:flex-start;">
      <div class="hint" style="flex:1;min-width:220px;">${pkg ? `Paquete: <span style="font-family:var(--mono);color:var(--text);">${escapeHtml(pkg)}</span>` : `Búsqueda: <b style="color:var(--text);">${escapeHtml(parsed.term||'')}</b>`}</div>
      ${exportButtonHtml(uid)}
    </div>
    ${renderVerdict(score, null, 'apps', findings)}
    ${renderDimensionBars(computeDimensionScores(findings, 'app'))}
    <div class="result-block">${renderFindings(findings, 'apps')}</div>
    <div class="result-block">
      <h3>Dónde ver los permisos y rastreadores reales</h3>
      <p class="hint">Google no expone esta información por API pública. Consulta la sección "Seguridad de los datos" en la ficha oficial, y el informe independiente de εxodus (proyecto sin ánimo de lucro especializado en detectar rastreadores en apps Android):</p>
      <div class="manual-links">${privNavLinks(links, null, '')}</div>
    </div>
    ${renderExodusPanel(pkg, uid)}
    <div class="row mt">
      <button class="btn ghost fill-manual-btn" data-name="${escapeHtml(parsed.term||'')}" data-id="${escapeHtml(pkg)}" data-publisher="">Rellenar formulario manual con estos datos →</button>
    </div>
  </div>`;
}

document.getElementById('store-analyze-btn').addEventListener('click', async ()=>{
  const raw = document.getElementById('store-query').value;
  const platform = document.querySelector('input[name="store-platform"]:checked').value;
  const status = document.getElementById('store-status');
  const out = document.getElementById('apps-results');
  if(!raw.trim()){ VigiaRuns.say('apps-results', '<p class="hint">Escribe un nombre, desarrollador o pega la URL de la tienda.</p>'); return; }
  const parsed = parseStoreQuery(raw, platform);
  const run = VigiaRuns.begin('apps-results', { key:'store', button: document.getElementById('store-analyze-btn'), statusEl: status, mode:'store', inputs:[document.getElementById('store-query')], label:'Búsqueda de una app en la tienda' });   // v234
  if(!run) return;
  try{
    if(parsed.platform === 'ios'){
      run.stage('consultando la API pública de Apple…');
      const results = await run.guard(lookupIosApp(parsed, { run }));
      run.check(); run.done('listo');
      if(!results.length){
        out.innerHTML = '<p class="hint">No se encontró ninguna app con ese nombre/ID en el App Store. Prueba con el nombre exacto o pega la URL completa de la ficha.</p>';
        return;
      }
      out.innerHTML = results.slice(0,5).map(renderIosResult).join('');
    } else {
      run.done('');
      out.innerHTML = renderAndroidResult(parsed);
    }
    pulseSignal();
  }catch(err){
    if(run.isStale(err)) return;   // v234: cancelada, limpiada o sustituida: nada se escribe
    run.done('');
    if(isPrivacyBlockError(err)) out.innerHTML = '<p class="hint">' + escapeHtml(err.message) + '.</p>'; else if(parsed.platform === 'ios') out.innerHTML = renderIosManualAlternative(parsed, err); else out.innerHTML = `<p class="hint">No se pudo completar la búsqueda (${escapeHtml(err.message||'error de red')}). El servicio de consulta pública puede estar limitando peticiones temporalmente. Inténtalo de nuevo en un momento.</p>`;
  }finally{ run.end(); }
});
document.getElementById('store-clear-btn').addEventListener('click', ()=>{
  document.getElementById('store-query').value='';
  document.getElementById('store-status').textContent='';
  document.getElementById('apps-results').innerHTML='';
});

// Puente hacia el formulario manual: precarga nombre/publicador/paquete con los datos verificados
document.addEventListener('click', (e)=>{
  const btn = e.target.closest('.fill-manual-btn');
  if(!btn) return;
  document.querySelector('#panel-apps .tabbtn-inline button[data-mode="manual"]').click();
  document.getElementById('app-name').value = btn.dataset.name || '';
  document.getElementById('app-id').value = btn.dataset.id || '';
  document.getElementById('app-publisher').value = btn.dataset.publisher || '';
  document.getElementById('app-source').value = 'store-oficial';
  document.getElementById('app-name').scrollIntoView({behavior:'smooth', block:'center'});
});

/* ==================== SUB-MÓDULO: CONEXIONES DE RED (registro importado) ==================== */

// Lista ilustrativa y no exhaustiva de dominios de rastreo/publicidad/analítica muy conocidos.
// No implica que sean maliciosos: son señales de privacidad (recopilación/monetización de datos),
// no de amenaza de seguridad. Para un catálogo exhaustivo y mantenido, consulta εxodus Privacy.
const KNOWN_TRACKER_DOMAINS = {
  'google-analytics.com':'Analítica', 'googletagmanager.com':'Analítica', 'app-measurement.com':'Analítica',
  'doubleclick.net':'Publicidad', 'googlesyndication.com':'Publicidad', 'googleadservices.com':'Publicidad',
  'admob.com':'Publicidad', 'facebook.com':'Publicidad/Analítica (Meta)', 'fbcdn.net':'Publicidad/Analítica (Meta)',
  'graph.facebook.com':'Publicidad/Analítica (Meta)', 'appsflyer.com':'Atribución/Marketing',
  'adjust.com':'Atribución/Marketing', 'adjust.net':'Atribución/Marketing', 'branch.io':'Atribución/Marketing',
  'mixpanel.com':'Analítica', 'amplitude.com':'Analítica', 'segment.io':'Analítica', 'segment.com':'Analítica',
  'onesignal.com':'Notificaciones push', 'urbanairship.com':'Notificaciones push', 'airship.com':'Notificaciones push',
  'crashlytics.com':'Diagnóstico/crash', 'flurry.com':'Analítica', 'unity3d.com':'Publicidad (Unity Ads)',
  'unityads.unity3d.com':'Publicidad (Unity Ads)', 'applovin.com':'Publicidad', 'chartboost.com':'Publicidad',
  'ironsrc.com':'Publicidad', 'ironsource.com':'Publicidad', 'vungle.com':'Publicidad', 'tapjoy.com':'Publicidad',
  'adcolony.com':'Publicidad', 'inmobi.com':'Publicidad', 'startapp.com':'Publicidad', 'kochava.com':'Atribución/Marketing',
  'singular.net':'Atribución/Marketing', 'tenjin.io':'Atribución/Marketing', 'scorecardresearch.com':'Analítica',
  'moatads.com':'Publicidad', 'criteo.com':'Publicidad', 'taboola.com':'Publicidad', 'outbrain.com':'Publicidad',
  'hotjar.com':'Analítica', 'newrelic.com':'Diagnóstico/rendimiento', 'bugsnag.com':'Diagnóstico/crash',
  'sentry.io':'Diagnóstico/crash', 'braze.com':'Marketing/notificaciones', 'leanplum.com':'Marketing/notificaciones',
  'clevertap.com':'Marketing/notificaciones', '2o7.net':'Analítica (Adobe)', 'omtrdc.net':'Analítica (Adobe)',
  'bat.bing.com':'Publicidad', 'analytics.tiktok.com':'Analítica', 'ads-api.tiktok.com':'Publicidad',
  'pangleglobal.com':'Publicidad', 'mopub.com':'Publicidad', 'yandex.ru':'Analítica (Yandex Metrica)',
  'mc.yandex.ru':'Analítica (Yandex Metrica)',
};

function classifyHost(hostRaw){
  const host = hostRaw.toLowerCase();
  for(const domain in KNOWN_TRACKER_DOMAINS){
    if(host === domain || host.endsWith('.'+domain)) return KNOWN_TRACKER_DOMAINS[domain];
  }
  return null;
}

// Admite tanto una línea = un host suelto (formato típico de NetGuard/PCAPdroid) como
// una línea CSV con varias columnas (p. ej. la exportación de TrackerControl: fecha, app,
// dominio, empresa, categoría...). No se asume el orden exacto de columnas de ningún
// exportador concreto —así no depende de un formato que la app de turno pueda cambiar—,
// simplemente se busca el primer campo de la línea que sea un dominio o IP real.
function looksLikeHostOrIp(s){
  if(!s) return false;
  if(/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) return true;
  if(!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i.test(s)) return false;
  // Un identificador de paquete tipo "com.ejemplo.app" tiene la misma forma que un
  // dominio (etiquetas separadas por puntos) — para no confundirlo con el dominio real
  // de una fila CSV, se exige que el último segmento sea un TLD real conocido, igual que
  // ya hace extractDomains()/extractBareLinksFromText() en el resto de la app.
  const tld = s.toLowerCase().slice(s.lastIndexOf('.')+1);
  return COMMON_TLDS.has(tld);
}
function extractHostFromLogLine(line){
  // Formato de una sola columna (NetGuard/PCAPdroid): si es lo único en la línea, se
  // acepta aunque tenga forma de paquete (com.ejemplo.app) — no hay otro candidato mejor.
  const simple = line.replace(/^[a-z]+:\/\//i,'').split(/[/:\s]/)[0];
  if(!line.includes(',') && !line.includes(';') && !line.includes('\t') && looksLikeHostOrIp(simple)) return simple;
  const fields = line.split(/[,;\t]/).map(f=>f.trim().replace(/^["']|["']$/g,''));
  const candidates = fields
    .map(f=>f.replace(/^[a-z]+:\/\//i,'').split(/[/:\s]/)[0])
    .filter(looksLikeHostOrIp);
  // Formato CSV (varias columnas): se descartan primero los candidatos con forma de
  // identificador de paquete (com.ejemplo.app) — casi ningún dominio real de internet
  // empieza literalmente por la etiqueta "com."/"org."/"io"... como primer segmento, así
  // que es una señal fiable para no confundirlo con el dominio de destino real de esa
  // misma fila. Si no queda ningún candidato "limpio", se acepta uno con forma de paquete
  // antes que nada.
  const clean = candidates.filter(c=>!looksLikePackageId(c));
  return clean[0] || candidates[0] || null;
}
function looksLikePackageId(s){
  const parts = s.toLowerCase().split('.');
  if(parts.length < 3) return false;
  return ['com','org','net','io','co','edu','gov','app','dev','de','uk','info'].includes(parts[0]);
}
// Dominios de CDN/infraestructura de entrega de contenido conocidos — ni son first-party del
// desarrollador ni son "rastreadores" en el sentido de recolectar datos de uso; es su propia
// categoría porque tratarlos como cualquiera de las otras dos sería engañoso.
const CDN_DOMAINS = ['cloudflare.com','cloudflare.net','cloudfront.net','akamai.net','akamaiedge.net',
  'akamaitechnologies.com','fastly.net','edgekey.net','edgesuite.net','azureedge.net','stackpathdns.com',
  'stackpathcdn.com','cdn77.org','bunnycdn.com','jsdelivr.net','unpkg.com','gstatic.com','googleusercontent.com',
  'amazonaws.com','cdninstagram.com','fbcdn.net'];
// Enriquecimiento opcional de IP/ASN/país para Conexiones de red (v141). Reutiliza
// lookupIpGeoInfo() (ya usado en el sub-módulo de IPs, vía ipapi.co) en vez de duplicar
// lógica de geolocalización. Deliberadamente NO automático: implica una petición externa
// POR CADA conexión única, así que va detrás de su propio botón "enriquecer" separado,
// con límite de peticiones y una pequeña pausa entre ellas para no saturar el servicio ni
// disparar su límite de tasa (ipapi.co es gratuito con cuota limitada).
const NETLOG_GEO_LIMIT = 40;
function classifyCdn(host){
  return CDN_DOMAINS.some(d => host===d || host.endsWith('.'+d));
}
// Agrupa las ~40 etiquetas detalladas de KNOWN_TRACKER_DOMAINS (en español, pensadas para
// mostrarse una a una) en un puñado de categorías amplias para el RESUMEN agregado — sin esto,
// el resumen tendría una fila por cada etiqueta detallada distinta en vez de agrupar lo
// comparable (p. ej. todo lo que es "Publicidad (Unity Ads)"/"Publicidad (X)" cuenta como un
// único cubo "advertising").
function trackerBroadBucket(label){
  const l = label.toLowerCase();
  if(l.includes('publicidad')) return 'advertising';
  if(l.includes('analítica')) return 'analytics';
  if(l.includes('atribución') || l.includes('marketing')) return 'marketing';
  if(l.includes('notificaciones')) return 'notifications';
  if(l.includes('diagnóstico')) return 'diagnostics';
  return 'other';
}

// Parser ampliado: además del host/IP (ya existente), intenta extraer puerto/protocolo/fecha de
// la MISMA línea si el formato pegado los trae como columnas adicionales (p. ej. exportaciones de
// PCAPdroid: fecha, app, protocolo, host, puerto...). Es deliberadamente best-effort y tolerante:
// si una línea no trae esos datos, simplemente se queda sin ellos, nunca se inventa nada.
const PROTOCOL_NAMES = new Set(['tcp','udp','http','https','tls','ssl','quic','dns','dot','doh']);
function parseLogLine(line){
  const host = extractHostFromLogLine(line);
  if(!host) return null;
  const fields = line.split(/[,;\t]/).map(f=>f.trim().replace(/^["']|["']$/g,''));
  let port = null, protocol = null, timestamp = null;
  fields.forEach(f=>{
    if(port===null && /^\d{1,5}$/.test(f)){
      const n = Number(f);
      if(n>0 && n<=65535 && String(n)!==host) port = n;
    }
    if(protocol===null && PROTOCOL_NAMES.has(f.toLowerCase())) protocol = f.toUpperCase();
    if(timestamp===null){
      // ISO 8601 (2026-01-15T10:30:00) o fecha+hora con espacio (2026-01-15 10:30:00); se ignoran
      // números sueltos tipo epoch para no confundir un PID o un contador con una fecha real.
      if(/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(f)) timestamp = f;
    }
  });
  return { host, port, protocol, timestamp };
}

function analyzeConnectionLog(appName, rawText, ownDomain){
  const lines = rawText.split('\n').map(l=>l.trim()).filter(Boolean);
  const own = (ownDomain||'').trim().toLowerCase().replace(/^https?:\/\//,'').replace(/\/$/,'');

  // 1) Agregación por conexión ÚNICA (antes cada línea se trataba como una entrada nueva,
  // repitiendo el mismo host N veces con N hallazgos idénticos en vez de una sola vez con su
  // frecuencia real) — esta es la base para pasar de "qué dominios aparecen" a "qué patrón de
  // comunicaciones tiene esta app", tal como pedía el experto.
  const byHost = new Map();
  lines.forEach(line=>{
    const parsed = parseLogLine(line);
    if(!parsed) return;
    const key = parsed.host.toLowerCase();
    if(!byHost.has(key)) byHost.set(key, { host:key, count:0, ports:new Set(), protocols:new Set(), timestamps:[] });
    const e = byHost.get(key);
    e.count++;
    if(parsed.port) e.ports.add(parsed.port);
    if(parsed.protocol) e.protocols.add(parsed.protocol);
    if(parsed.timestamp) e.timestamps.push(parsed.timestamp);
  });

  const results = [];
  let trackerCount = 0;
  const categoryCounts = {};
  const bucketCounts = { firstParty:0, advertising:0, analytics:0, marketing:0, notifications:0, diagnostics:0, cdn:0, unknown:0 };
  const allPorts = new Set(), allProtocols = new Set(), allTlds = new Set();
  let earliestContact = null, latestContact = null;

  [...byHost.values()].sort((a,b)=>b.count-a.count).forEach(e=>{
    const host = e.host;
    const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
    const category = classifyHost(host);
    const isCdn = !category && classifyCdn(host);
    const isFirstParty = !!own && (host===own || host.endsWith('.'+own));
    const tld = (!isIp && host.includes('.')) ? host.slice(host.lastIndexOf('.')+1) : null;
    if(tld) allTlds.add(tld);
    e.ports.forEach(p=>allPorts.add(p));
    e.protocols.forEach(p=>allProtocols.add(p));
    const first = e.timestamps.length ? e.timestamps.reduce((a,b)=>a<b?a:b) : null;
    const last = e.timestamps.length ? e.timestamps.reduce((a,b)=>a>b?a:b) : null;
    if(first && (!earliestContact || first<earliestContact)) earliestContact = first;
    if(last && (!latestContact || last>latestContact)) latestContact = last;

    if(isFirstParty) bucketCounts.firstParty++;
    else if(isCdn) bucketCounts.cdn++;
    else if(category){ trackerCount++; categoryCounts[category]=(categoryCounts[category]||0)+1; bucketCounts[trackerBroadBucket(category)] = (bucketCounts[trackerBroadBucket(category)]||0)+1; }
    else bucketCounts.unknown++;

    const domainFindings = [];
    if(isIp){
      domainFindings.push({sev:'med', id:'netconn.direct_ip', confidence:0.6, evidence:{host}, title:'Conexión directa a una dirección IP', desc:'Sin pasar por un nombre de dominio. No es necesariamente malicioso (algunas apps usan IPs fijas por rendimiento), pero dificulta saber a qué servicio pertenece realmente esta conexión.'});
    } else if(!isFirstParty){
      const res = analyzeSingleUrl('https://'+host+'/');
      if(!res.error) res.findings.forEach(f=>{ if(f.sev!=='ok') domainFindings.push(f); });
    }
    if(isFirstParty){
      domainFindings.push({sev:'ok', id:'netconn.first_party', confidence:1, evidence:{host}, title:'Dominio propio de la app (first-party)', desc:'Coincide con el dominio que indicaste como propio de la app.'});
    } else if(category){
      domainFindings.push({sev:'low', id:'netconn.known_tracker', confidence:0.9, evidence:{host, category, bucket:trackerBroadBucket(category)}, title:`Rastreador conocido: ${category}`, desc:'Este dominio pertenece a un proveedor de analítica/publicidad/marketing ampliamente documentado. No es malware, pero implica que datos de uso (y potencialmente identificadores del dispositivo) salen hacia un tercero.'});
    } else if(isCdn){
      domainFindings.push({sev:'ok', id:'netconn.cdn', confidence:0.8, evidence:{host}, title:'Infraestructura de CDN conocida', desc:'Este dominio pertenece a una red de entrega de contenido (CDN) ampliamente usada. No es en sí un rastreador ni el backend propio de la app — sirve contenido estático (imágenes, librerías, actualizaciones) para muchísimas apps y webs distintas.'});
    }
    if(domainFindings.length===0){
      domainFindings.push({sev:'ok', id:'netconn.unclassified', confidence:0.5, evidence:{host}, title:'Sin catalogar como rastreador conocido ni con patrones sospechosos', desc:'No aparece en la lista de rastreadores conocidos de Vigía (no exhaustiva) ni activa ninguna heurística de dominio. Esto no confirma que sea first-party/seguro: si conoces el dominio propio de la app, indícalo arriba para distinguirlo con certeza.'});
    }
    results.push({ host, count:e.count, ports:[...e.ports], protocols:[...e.protocols], firstContact:first, lastContact:last, tld, category, isCdn, isFirstParty, findings: domainFindings });
  });

  const uniqueConnections = results.length;
  const thirdPartyCount = uniqueConnections - bucketCounts.firstParty;
  const summary = {
    totalConnections: lines.length,
    uniqueConnections,
    firstParty: bucketCounts.firstParty,
    cdn: bucketCounts.cdn,
    advertising: bucketCounts.advertising,
    analytics: bucketCounts.analytics,
    marketing: bucketCounts.marketing,
    notifications: bucketCounts.notifications,
    diagnostics: bucketCounts.diagnostics,
    unknown: bucketCounts.unknown,
    thirdPartyRatio: uniqueConnections ? thirdPartyCount/uniqueConnections : 0,
    ports: [...allPorts].sort((a,b)=>a-b),
    protocols: [...allProtocols].sort(),
    tlds: [...allTlds].sort(),
    earliestContact, latestContact,
  };

  return { results, trackerCount, categoryCounts, summary, total: lines.length };
}

function renderConnectionResult(r, uid, idx){
  const meta = [];
  if(r.count>1) meta.push(`${r.count}×`);
  if(r.ports.length) meta.push('puerto ' + r.ports.join('/'));
  if(r.protocols.length) meta.push(r.protocols.join('/'));
  if(r.tld) meta.push('.'+r.tld);
  if(r.firstContact) meta.push(`primer contacto: ${r.firstContact}`);
  if(r.lastContact && r.lastContact!==r.firstContact) meta.push(`último: ${r.lastContact}`);
  const geoBoxId = (uid!=null && idx!=null) ? `netconn-geo-${uid}-${idx}` : '';
  return `<div class="finding-wrap" style="margin-bottom:6px;">
    <div class="hint" style="font-family:var(--mono);font-size:calc(12px * var(--fs-scale));margin-bottom:4px;color:var(--text);">${escapeHtml(r.host)}${meta.length?` <span style="opacity:.65;">(${meta.map(escapeHtml).join(' · ')})</span>`:''}</div>
    ${renderFindings(r.findings, 'netlog')}
    ${(uid != null && idx != null && isValidIPv4(r.host)) ? renderNetworkChecks(r.host, uid, { compact:true }) : ''}
    ${geoBoxId ? `<div id="${geoBoxId}" class="hint" style="font-size:calc(11px * var(--fs-scale));margin-top:2px;"></div>` : ''}
  </div>`;
}

document.getElementById('netlog-analyze-btn').addEventListener('click', ()=>{
  const appName = document.getElementById('netlog-appname').value.trim();
  const ownDomain = document.getElementById('netlog-owndomain').value.trim();
  const raw = document.getElementById('netlog-text').value;
  const out = document.getElementById('apps-results');
  if(!raw.trim()){ out.innerHTML = '<p class="hint">Pega al menos un dominio o IP.</p>'; return; }
  if(raw.length > INPUT_LIMITS.netlogChars){ out.innerHTML = `<p class="hint" role="status">⚠ El texto pegado tiene ${raw.length} caracteres y el máximo es ${INPUT_LIMITS.netlogChars}. No se ha analizado nada: divídelo en partes más pequeñas.</p>`; return; }

  const { results, trackerCount, categoryCounts, summary, total } = analyzeConnectionLog(appName, raw, ownDomain);
  const allFindings = results.flatMap(r=>r.findings);
  const score = computeHeadlineScore(allFindings, 'netlog');
  const trackers = Object.keys(categoryCounts);
  saveHistory('app', (appName?appName+' · ':'')+`${summary.uniqueConnections} conexiones únicas`, score, {tags: trackers.length?{trackers}:{}, findings: allFindings});

  const uid = 'nl' + Math.random().toString(36).slice(2,10);
  // Resumen agregado en el formato pedido por el experto: "32 conexiones / 18 first-party / 9
  // analytics / 3 advertising / 2 unknown" — solo se listan los cubos que realmente tienen algo,
  // en vez de forzar todos los campos a la vez aunque estén a cero.
  const bucketLabels = [
    ['firstParty','first-party'], ['advertising','advertising'], ['analytics','analytics'],
    ['marketing','marketing'], ['notifications','notifications'], ['diagnostics','diagnostics'],
    ['cdn','CDN'], ['unknown','unknown'],
  ];
  const summaryLine = `${summary.uniqueConnections} conexiones únicas` + (summary.totalConnections!==summary.uniqueConnections ? ` (${summary.totalConnections} en total)` : '') + '\n' +
    bucketLabels.filter(([k])=>summary[k]>0).map(([k,label])=>`${summary[k]} ${label}`).join('\n');
  const extraFacts = [];
  if(summary.ports.length) extraFacts.push(`Puertos: ${summary.ports.join(', ')}`);
  if(summary.protocols.length) extraFacts.push(`Protocolos: ${summary.protocols.join(', ')}`);
  if(summary.tlds.length) extraFacts.push(`TLD: ${summary.tlds.map(t=>'.'+t).join(', ')}`);
  if(summary.earliestContact) extraFacts.push(`Primer contacto registrado: ${summary.earliestContact}`);
  if(summary.latestContact && summary.latestContact!==summary.earliestContact) extraFacts.push(`Último contacto registrado: ${summary.latestContact}`);
  extraFacts.push(`Ratio de terceros: ${Math.round(summary.thirdPartyRatio*100)}%`);

  registerReport(uid, {
    kind:'conexiones-red', title:'Informe de análisis de conexiones de red',
    subject: (appName || 'app sin nombre') + ` (${summary.uniqueConnections} conexión(es) única(s), ${trackerCount} rastreador(es) conocido(s))`,
    score, findings: allFindings,
    extraTitle: 'Resumen del patrón de comunicaciones', extraText: summaryLine + '\n\n' + extraFacts.join('\n') + '\n\nListado completo analizado:\n' + results.map(r=>`${r.host}${r.count>1?` (×${r.count})`:''}: ${r.findings.map(f=>f.title).join('; ')}`).join('\n'),
    disclaimer:'Análisis de un registro de conexiones importado manualmente (Vigía no captura tráfico de red). La lista de rastreadores conocidos es ilustrativa, no exhaustiva. La IP/ASN/país de cada conexión no se resuelve automáticamente salvo que actives la consulta opcional "IP/ASN/país en vivo"; usa además los enlaces de verificación externa si lo necesitas.'
  });

  const geoLimit = Math.min(results.length, NETLOG_GEO_LIMIT);
  const geoHostsAttr = encodeURIComponent(JSON.stringify(results.map(r=>r.host)));

  out.innerHTML = `<div class="card">
    <div class="row" style="justify-content:space-between;align-items:flex-start;">
      <div class="hint" style="flex:1;min-width:220px;">${appName?`App: <b style="color:var(--text);">${escapeHtml(appName)}</b> · `:''}${summary.uniqueConnections} conexión(es) única(s)${summary.totalConnections!==summary.uniqueConnections?` (${summary.totalConnections} en total)`:''} · ${trackerCount} rastreador(es) conocido(s)</div>
      ${exportButtonHtml(uid)}
    </div>
    ${renderVerdict(score, null, 'netlog', allFindings)}
    ${renderDimensionBars(computeDimensionScores(allFindings, 'app'))}
    <div class="result-block">
      <h3>Patrón de comunicaciones</h3>
      <div class="row" style="flex-wrap:wrap;gap:6px;margin:8px 0;">
        ${bucketLabels.filter(([k])=>summary[k]>0).map(([k,label])=>`<span class="status-chip" style="font-size:calc(12px * var(--fs-scale));">${summary[k]} ${escapeHtml(label)}</span>`).join('')}
      </div>
      ${extraFacts.length?`<p class="hint">${extraFacts.map(escapeHtml).join(' · ')}</p>`:''}
    </div>
    <div class="result-block only-avanzado">
      <h3>IP / ASN / país en vivo (opcional)</h3>
      <p class="hint">Con tu permiso, se consulta un servicio externo (ipapi.co) una vez por cada conexión única, para ver el país, ciudad aproximada y proveedor/organización (ASN). Esto son ${geoLimit} petición(es) externa(s)${results.length>geoLimit?`, limitadas a las ${geoLimit} conexiones más frecuentes de las ${results.length} totales`:''}, una a una y con una pequeña pausa entre ellas para no saturar el servicio. Algunos dominios pueden no resolverse.</p>
      <div class="row mt"><button class="btn ghost netlog-geo-btn" data-uid="${uid}" data-hosts="${geoHostsAttr}">Consultar IP/ASN/país en vivo</button></div>
      <div id="netlog-geo-progress-${uid}" class="hint mt"></div>
    </div>
    <div class="result-block"><h3>Detalle por conexión (${results.length})</h3>${results.map((r,idx)=>renderConnectionResult(r, uid, idx)).join('')}</div>
  </div>
  <p class="disclaimer">Este análisis parte de un registro que tú has obtenido con una herramienta real de monitorización (informe de privacidad de iOS, NetGuard/PCAPdroid en Android, etc.). Vigía no captura tráfico de red por sí misma. La lista de rastreadores conocidos es ilustrativa y no sustituye un catálogo especializado como εxodus Privacy. IP/ASN/país no se resuelven automáticamente salvo que actives la consulta opcional de arriba.</p>`;
  pulseSignal(score);
});

document.addEventListener('click', async (e)=>{
  const btn = e.target.closest('.netlog-geo-btn');
  if(!btn) return;
  const uid = btn.dataset.uid;
  let hosts = [];
  try{ hosts = JSON.parse(decodeURIComponent(btn.dataset.hosts)) || []; }catch(_){ hosts = []; }
  if(!hosts.length) return;
  const progress = document.getElementById('netlog-geo-progress-' + uid);
  const limit = Math.min(hosts.length, NETLOG_GEO_LIMIT);
  const run = VigiaRuns.child(btn, { box: progress, busyHtml:'<span class="spinner" aria-hidden="true"></span> consultando…', label:'IP, ASN y país de las conexiones' });   // v234
  if(!run) return;
  const countryTally = {};
  for(let i=0; i<limit; i++){
    if(!run.alive()) break;   // cancelada, limpiada o sustituida: no se sigue consultando
    const host = hosts[i];
    if(progress) progress.textContent = `Consultando ${i+1}/${limit}: ${host}…`;
    const box = document.getElementById(`netconn-geo-${uid}-${i}`);
    try{
      const geo = await run.guard(lookupIpGeoInfo(host, run.privOp('Geolocalización de conexiones · ' + host)));
      const parts = [geo.city, geo.country_name].filter(Boolean).join(', ');
      if(geo.country_name) countryTally[geo.country_name] = (countryTally[geo.country_name]||0)+1;
      if(box) box.textContent = `📍 ${parts || 'ubicación desconocida'}${geo.org?` · ${geo.org}`:''}${geo.asn?` · ASN ${geo.asn}`:''}${networkTypeSuffix(geo.asn, geo.org)}`;
    }catch(err){
      if(run.isStale(err)) break;
      if(box && isPrivacyBlockError(err)) box.textContent = err.message + '.'; else if(box) box.textContent = `No se pudo resolver (${err.message||'error de red'}).`;
    }
    if(i<limit-1) await new Promise(res=>setTimeout(res, 300));
  }
  if(!run.alive()){ run.end(); return; }
  const tallyEntries = Object.entries(countryTally).sort((a,b)=>b[1]-a[1]);
  if(progress) progress.textContent = `Consulta completada (${limit} de ${hosts.length} conexión(es) única(s))` + (tallyEntries.length ? `. Países detectados: ${tallyEntries.map(([c,n])=>`${c} (${n})`).join(', ')}.` : '.');
  run.end();
});
document.getElementById('netlog-clear-btn').addEventListener('click', ()=>{
  document.getElementById('netlog-appname').value='';
  document.getElementById('netlog-owndomain').value='';
  document.getElementById('netlog-text').value='';
  document.getElementById('apps-results').innerHTML='';
});

// v231 (B03): API pública estable; cada llamada crea su propio contexto de descompresión (opts.signal permite cancelar un APK).
// opts.zipLimits (uso interno/pruebas): sustituye los topes por defecto SOLO para esa operación.
async function analyzeApkFile(file, opts){ return vigiaRunZipOperation(ctx => analyzeApkFileCore(ctx, file, opts), Object.assign({}, opts && opts.zipLimits, { signal: opts && opts.signal })); }
async function analyzeIpaFile(file, opts){ return vigiaRunZipOperation(ctx => analyzeIpaFileCore(ctx, file), Object.assign({}, opts && opts.zipLimits, { signal: opts && opts.signal })); }
