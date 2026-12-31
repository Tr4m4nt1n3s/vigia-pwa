(self.__vigiaParts = self.__vigiaParts || []).push('analyzers/files@v242');
/* =========================================================================
   MÓDULO 5 — Análisis de archivos: imágenes y documentos ofimáticos/PDF
   ========================================================================= */

document.querySelectorAll('#archivos-type-grid button').forEach(btn=>{
  btn.addEventListener('click', ()=>{
    document.querySelectorAll('#archivos-type-grid button').forEach(b=>b.classList.remove('active'));
    btn.classList.add('active');
    setAriaTab(btn);
    const mode = btn.dataset.mode;
    document.getElementById('archivos-image-block').style.display = mode==='image' ? '' : 'none';
    document.getElementById('archivos-qr-block').style.display = mode==='qr' ? '' : 'none';
    document.getElementById('archivos-exe-block').style.display = mode==='exe' ? '' : 'none';
    document.getElementById('archivos-archive-block').style.display = mode==='archive' ? '' : 'none';
    document.getElementById('archivos-doc-block').style.display = mode==='doc' ? '' : 'none';
    document.getElementById('archivos-results').innerHTML = '';
    if(mode !== 'qr' && typeof stopQrCamera === 'function') stopQrCamera();
  });
});

/* ---------------- Utilidades de bytes compartidas ---------------- */
/* Documento del experto "Corrección de límites de tamaño de archivo v193→v194": todos los módulos
   que leen un archivo COMPLETO en memoria (imagen, documento, ejecutable, comprimido, app móvil
   .apk/.ipa, correo .eml/.msg) deben rechazarlo por tamaño ANTES de la primera lectura completa
   (arrayBuffer()/text()/FileReader.readAs*()), no después. Confirmado con grep de TODAS las
   llamadas de lectura de archivo del proyecto: el único módulo que ya lo hacía bien era el OCR de
   capturas (validateOcrFileMeta(), más arriba, comprobado antes de createImageBitmap) — el resto
   (imagen, documento, ejecutable, comprimido, app, correo) no tenía NINGÚN límite de tamaño. No es
   que hubiera un `if(file.size > MAX_SIZE)` mal colocado DESPUÉS de leer — es que no existía la
   comprobación en absoluto en esos 6 puntos de entrada.
   MAX_GENERIC_FILE_SIZE es un límite NUEVO (no sustituye ni cambia ningún valor existente —
   MAX_OCR_FILE_SIZE y MAX_SINGLE_ZIP_ENTRY_BYTES se dejan intactos): 50 MB, en la misma escala que
   MAX_SINGLE_ZIP_ENTRY_BYTES (100 MB, para una única entrada YA dentro de un ZIP abierto) y por
   encima de MAX_OCR_FILE_SIZE (20 MB, para una captura de pantalla) — suficiente para un APK, un
   documento Office o un comprimido reales sin dejar pasar un archivo pensado para agotar memoria.
   validateFileSize() es la ÚNICA función que decide esto — reutilizada en los 6 puntos de entrada,
   con el mismo `<p class="hint">…</p>` que ya usan estos formularios para cualquier otro aviso, así
   que no se introduce una segunda arquitectura de mensajes de error. */
const MAX_GENERIC_FILE_SIZE = 50 * 1024 * 1024; // 50 MB
function validateFileSize(file, maxBytes){
  if(!file || file.size <= maxBytes) return null;
  const mb = (file.size/1024/1024).toFixed(1);
  const maxMb = (maxBytes/1024/1024).toFixed(0);
  return `<p class="hint"><b>Archivo demasiado grande.</b> Este archivo ocupa ${mb} MB y el límite admitido es de ${maxMb} MB. No se ha leído ni analizado su contenido.</p>`;
}
function readFileAsArrayBuffer(file){
  return new Promise((resolve, reject)=>{
    const r = new FileReader();
    r.onload = ()=>resolve(r.result);
    r.onerror = ()=>reject(new Error('No se pudo leer el archivo'));
    r.readAsArrayBuffer(file);
  });
}
function getExt(filename){
  const m = (filename||'').toLowerCase().match(/\.([a-z0-9]+)$/);
  return m ? m[1] : '';
}
function bytesEqual(bytes, offset, pattern){
  if(offset < 0 || offset + pattern.length > bytes.length) return false;
  for(let i=0;i<pattern.length;i++){ if(bytes[offset+i] !== pattern[i]) return false; }
  return true;
}
function toLatin1String(bytes){
  // Cada byte -> mismo code unit (0-255): permite usar indexOf/regex normales
  // sobre contenido binario sin perder ni transformar ningún byte.
  try{ return new TextDecoder('iso-8859-1').decode(bytes); }
  catch(e){
    let s=''; const chunk=8192;
    for(let i=0;i<bytes.length;i+=chunk){ s += String.fromCharCode.apply(null, bytes.subarray(i, i+chunk)); }
    return s;
  }
}
function countOccurrences(haystack, needle){
  if(!needle) return 0;
  let count=0, idx=0;
  while((idx = haystack.indexOf(needle, idx)) !== -1){ count++; idx += needle.length; }
  return count;
}

const MAGIC_SIGNATURES = [
  { label:'JPEG', type:'JPEG', test:b=>bytesEqual(b,0,[0xFF,0xD8,0xFF]) },
  { label:'PNG', type:'PNG', test:b=>bytesEqual(b,0,[0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A]) },
  { label:'GIF', type:'GIF', test:b=>bytesEqual(b,0,[0x47,0x49,0x46,0x38]) },
  { label:'BMP', type:'BMP', test:b=>bytesEqual(b,0,[0x42,0x4D]) },
  { label:'WEBP', type:'WEBP', test:b=>bytesEqual(b,0,[0x52,0x49,0x46,0x46]) && bytesEqual(b,8,[0x57,0x45,0x42,0x50]) },
  { label:'PDF', type:'PDF', test:b=>bytesEqual(b,0,[0x25,0x50,0x44,0x46]) },
  { label:'RAR (v5+)', type:'RAR', test:b=>bytesEqual(b,0,[0x52,0x61,0x72,0x21,0x1A,0x07,0x01,0x00]) },
  { label:'RAR (v4 o anterior)', type:'RAR', test:b=>bytesEqual(b,0,[0x52,0x61,0x72,0x21,0x1A,0x07,0x00]) },
  { label:'7-Zip', type:'7Z', test:b=>bytesEqual(b,0,[0x37,0x7A,0xBC,0xAF,0x27,0x1C]) },
  { label:'GZIP', type:'GZIP', test:b=>bytesEqual(b,0,[0x1F,0x8B]) },
  { label:'TAR (POSIX ustar)', type:'TAR', test:b=>bytesEqual(b,257,[0x75,0x73,0x74,0x61,0x72]) },
  { label:'ELF (ejecutable Linux/Unix)', type:'ELF', test:b=>bytesEqual(b,0,[0x7F,0x45,0x4C,0x46]) },
  { label:'Mach-O (ejecutable macOS)', type:'MACHO', test:b=>bytesEqual(b,0,[0xFE,0xED,0xFA,0xCE]) || bytesEqual(b,0,[0xFE,0xED,0xFA,0xCF]) || bytesEqual(b,0,[0xCE,0xFA,0xED,0xFE]) || bytesEqual(b,0,[0xCF,0xFA,0xED,0xFE]) || bytesEqual(b,0,[0xCA,0xFE,0xBA,0xBE]) },
  { label:'ZIP / OOXML (docx, xlsx, pptx, jar, apk…)', type:'ZIP', test:b=>bytesEqual(b,0,[0x50,0x4B,0x03,0x04]) || bytesEqual(b,0,[0x50,0x4B,0x05,0x06]) },
  { label:'Documento OLE binario antiguo (.doc/.xls/.ppt/.msi)', type:'OLE2', test:b=>bytesEqual(b,0,[0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1]) },
  { label:'Ejecutable de Windows (EXE/DLL)', type:'EXE', test:b=>bytesEqual(b,0,[0x4D,0x5A]) },
  { label:'RTF', type:'RTF', test:b=>bytesEqual(b,0,[0x7B,0x5C,0x72,0x74,0x66,0x31]) },
  { label:'Script con shebang (#!)', type:'SHEBANG', test:b=>bytesEqual(b,0,[0x23,0x21]) },
  { label:'Script/HTML en texto plano', type:'SCRIPT', test:b=>{
      const head = toLatin1String(b.subarray(0, Math.min(b.length,300))).toLowerCase();
      return /<script|<\?php|<html|<!doctype html/.test(head);
    } },
  { label:'SVG (imagen vectorial XML)', type:'SVG', test:b=>{
      const head = toLatin1String(b.subarray(0, Math.min(b.length,600))).toLowerCase();
      return head.includes('<svg') || (head.includes('<?xml') && head.includes('svg'));
    } },
];
function detectMagicSignature(bytes){
  for(const sig of MAGIC_SIGNATURES){
    try{ if(sig.test(bytes)) return sig; }catch(e){ /* ignorar y seguir probando */ }
  }
  return { label:'Formato no reconocido', type:'UNKNOWN', test:()=>false };
}

// Extrae subcadenas legibles (ASCII y UTF-16LE) de un buffer binario — reutilizado
// del módulo de apps para buscar palabras clave dentro de binarios (OLE, vbaProject.bin…).
function extractBinaryStrings(buffer, minLen){
  return extractStrings(buffer, minLen || 4);
}

const OFFICE_AUTOEXEC_KEYWORDS = ['AutoOpen','AutoExec','AutoClose','Auto_Open','Auto_Close',
  'Document_Open','Document_Close','Workbook_Open','Workbook_Close','Workbook_BeforeClose',
  'Shell(','WScript.Shell','CreateObject','PowerShell','cmd.exe','URLDownloadToFile',
  'Chr(','StrReverse','Environ('];

/* ==================== ANÁLISIS DE IMÁGENES ==================== */

function findLastSequence(bytes, seq){
  outer:
  for(let i=bytes.length - seq.length; i>=0; i--){
    for(let j=0;j<seq.length;j++){ if(bytes[i+j]!==seq[j]) continue outer; }
    return i;
  }
  return -1;
}

/* Parser estructural de JPEG (punto del experto, fase 2 de imágenes, v115). El código anterior
   buscaba el ÚLTIMO FF D9 en todo el archivo — un atacante podía burlarlo por completo rematando
   su payload oculto con esos mismos 2 bytes (comprobado: un payload de 10 bytes pasaba
   desapercibido al terminar en FF D9). Este parser camina la estructura real de segmentos JPEG
   (marcador a marcador, respetando la longitud declarada de cada uno y saltando correctamente
   los datos entrópicos tras SOS) hasta llegar al EOI alcanzado por una lectura válida de verdad,
   no al que un atacante pueda fabricar a mano. También reconoce y atraviesa varias imágenes JPEG
   válidas concatenadas (formato MPO/multi-imagen de cámaras con doble lente), para no marcar como
   "datos ocultos" lo que es una segunda foto legítima.
   Devuelve la posición justo tras el EOI de una imagen que empieza en startPos, o null si la
   estructura no se puede interpretar (marcador inesperado, longitud de segmento imposible, o
   archivo truncado a mitad de un segmento). */
function parseJpegImageEnd(bytes, startPos){
  if(!(bytes[startPos]===0xFF && bytes[startPos+1]===0xD8)) return null;
  let pos = startPos + 2;
  const len = bytes.length;
  while(pos + 1 < len){
    if(bytes[pos] !== 0xFF) return null; // se esperaba un marcador (FF) y no lo hay: estructura rota
    let mpos = pos + 1;
    while(mpos < len && bytes[mpos] === 0xFF) mpos++; // bytes de relleno 0xFF antes del marcador real
    if(mpos >= len) return null;
    const marker = bytes[mpos];
    pos = mpos + 1;
    if(marker === 0xD9) return pos; // EOI: fin real de ESTA imagen
    if(marker === 0x01 || (marker >= 0xD0 && marker <= 0xD7)) continue; // TEM / RSTn: sin campo de longitud
    if(pos + 1 >= len) return null;
    const segLen = (bytes[pos] << 8) | bytes[pos+1];
    if(segLen < 2) return null; // longitud imposible: toda cabecera de segmento incluye sus propios 2 bytes
    if(marker === 0xDA){
      // Start of Scan: tras su cabecera vienen los datos entrópicos comprimidos, que terminan en
      // el primer FF seguido de algo que NO sea relleno (00) ni un marcador de resincronización
      // (RSTn, D0-D7) — ambos son bytes legítimos dentro del propio flujo de datos de la imagen.
      pos += segLen;
      while(pos + 1 < len){
        if(bytes[pos] === 0xFF){
          const next = bytes[pos+1];
          if(next !== 0x00 && !(next >= 0xD0 && next <= 0xD7)) break;
        }
        pos++;
      }
      continue;
    }
    pos += segLen;
  }
  return null;
}

function checkJpegTrailer(bytes, findings){
  let pos = 0, lastEnd = null, images = 0;
  while(pos + 1 < bytes.length && bytes[pos]===0xFF && bytes[pos+1]===0xD8){
    const end = parseJpegImageEnd(bytes, pos);
    if(end === null) break;
    lastEnd = end; images++; pos = end;
  }
  if(lastEnd === null){
    findings.push({sev:'med', id:'file.jpeg_no_eoi', confidence:1, evidence:{}, title:'No se pudo interpretar la estructura JPEG hasta su fin (EOI)', basic:'A la imagen le falta la marca técnica que indica dónde termina de verdad, o su estructura interna está rota.', eli5:'Es como un libro sin la última página, o con las páginas desordenadas de una forma que no tiene sentido — puede que solo esté incompleto o dañado, pero también podría significar que algo se ha añadido o cortado de forma anómala.', desc:'No se ha podido recorrer la estructura de segmentos JPEG (marcadores, longitudes) hasta encontrar un marcador de fin de imagen (EOI, FF D9) alcanzado de forma válida. Sugiere un archivo truncado, corrupto, o que no es realmente un JPEG completo.'});
    return;
  }
  const trailing = bytes.length - lastEnd;
  if(trailing > 24){
    findings.push({sev:'high', id:'file.jpeg_trailing_data', confidence:0.95, evidence:{trailingBytes:trailing, images}, title:`${trailing} bytes de datos tras el final real de la imagen`, basic:'Hay datos extra escondidos después del final real de la imagen, invisibles para cualquier visor normal.', eli5:'Es como una postal con un doble fondo: por delante parece una imagen normal, pero tiene algo más pegado por detrás que un visor de fotos no te enseña, aunque otro programa sí podría leerlo.', desc:`Tras recorrer la estructura real de la imagen${images>1?` (se detectaron ${images} imágenes JPEG concatenadas válidas, p. ej. formato multi-imagen de cámara con doble lente)`:''}, quedan bytes adicionales que no pertenecen a ningún segmento reconocible. Datos añadidos aquí son la técnica clásica para ocultar archivos dentro de una imagen (esteganografía simple o "polyglot"): el visor de imágenes ignora ese contenido, pero otro programa puede leerlo perfectamente. A diferencia de una simple búsqueda del último FF D9 del archivo, este recorrido estructural no se deja engañar por un payload oculto que termine deliberadamente en esos mismos bytes.`});
  }
}

const PNG_KNOWN_CHUNKS = new Set(['IHDR','PLTE','IDAT','IEND','tRNS','cHRM','gAMA','iCCP','sBIT','sRGB','tEXt','zTXt','iTXt','bKGD','hIST','pHYs','sPLT','tIME','eXIf','acTL','fcTL','fdAT']);

/* Recorre la estructura de chunks de un PNG una sola vez; lo reutilizan tanto la comprobación
   de datos tras IEND (ya existente) como los nuevos análisis de estructura (v115). */
function parsePngChunks(bytes){
  const chunks = [];
  let pos = 8; // tras la firma PNG
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  while(pos + 8 <= bytes.length){
    const length = dv.getUint32(pos, false);
    const type = String.fromCharCode(bytes[pos+4], bytes[pos+5], bytes[pos+6], bytes[pos+7]);
    const dataOffset = pos + 8;
    const chunkEnd = dataOffset + length + 4; // +4 del CRC final del chunk
    if(chunkEnd <= pos || chunkEnd > bytes.length) return { chunks, endPos: pos }; // chunk corrupto/truncado: se detiene aquí
    chunks.push({ type, length, offset: pos, dataOffset });
    pos = chunkEnd;
    if(type === 'IEND') return { chunks, endPos: pos };
  }
  return { chunks, endPos: pos };
}

function checkPngTrailer(bytes, findings){
  const { chunks, endPos } = parsePngChunks(bytes);
  const foundIEND = chunks.length && chunks[chunks.length-1].type === 'IEND';
  if(!foundIEND){
    findings.push({sev:'med', id:'file.png_no_iend', confidence:1, evidence:{}, title:'No se encontró el chunk final IEND', basic:'A la imagen le falta la marca técnica que indica dónde termina de verdad.', eli5:'Es como un libro sin la última página, o al que le falta la palabra "FIN" al final — puede que solo esté incompleto, pero también podría indicar una estructura manipulada.', desc:'Un PNG válido termina con un chunk IEND. Su ausencia sugiere un archivo truncado, corrupto, o con una estructura de chunks manipulada.'});
    return;
  }
  const trailing = bytes.length - endPos;
  if(trailing > 8){
    findings.push({sev:'high', id:'file.png_trailing_data', confidence:1, evidence:{trailingBytes:trailing}, title:`${trailing} bytes de datos tras el chunk IEND`, basic:'Hay datos extra escondidos después del final real de la imagen, invisibles para cualquier visor normal.', eli5:'Es como una postal con un doble fondo: por delante parece una imagen normal, pero tiene algo más pegado por detrás que un visor de fotos no te enseña.', desc:'Un PNG termina oficialmente en su chunk IEND. Cualquier byte adicional después es contenido "invisible" para un visor de imágenes normal, la misma técnica de esteganografía/polyglot que en JPEG.'});
  }
}

/* Análisis de la estructura interna de chunks PNG (punto del experto, fase 2 de imágenes, v115):
   chunks no estándar, tamaño anómalo en un chunk auxiliar, número de chunks inusualmente alto,
   presencia de chunks de texto (tEXt/zTXt/iTXt), y métodos de compresión/filtrado declarados en
   IHDR fuera de lo que permite la especificación. */
function checkPngStructure(bytes, findings){
  const { chunks } = parsePngChunks(bytes);
  if(!chunks.length) return;

  if(chunks.length > 200){
    findings.push({sev:'med', id:'file.png_chunk_count_high', confidence:0.8, evidence:{chunkCount:chunks.length}, title:`Número de chunks inusualmente alto (${chunks.length})`, basic:'La imagen está dividida internamente en muchísimas más piezas de lo normal.', eli5:'Es como si un mensaje sencillo viniera troceado en cientos de trocitos diminutos en vez de en pocas frases — una forma conocida de esconder algo repartiéndolo en piezas pequeñas para que sea más difícil de notar de un vistazo.', desc:'Un PNG normal suele tener entre 3 y una decena de chunks. Un número muy alto puede ser una forma de repartir contenido oculto en muchos chunks pequeños para dificultar su detección.'});
  }

  const unknown = [...new Set(chunks.map(c=>c.type).filter(t=>!PNG_KNOWN_CHUNKS.has(t)))];
  if(unknown.length){
    findings.push({sev:'med', id:'file.png_unknown_chunks', confidence:0.85, evidence:{unknownTypes:unknown}, title:`Chunk(s) PNG no estándar: ${unknown.join(', ')}`, basic:'La imagen incluye bloques internos que no forman parte del estándar PNG habitual.', eli5:'Es como encontrar una página añadida a mano dentro de un libro impreso normal — puede ser inofensiva (una nota privada de quien lo creó), pero no forma parte del contenido oficial y conviene saber que está ahí.', desc:'PNG permite chunks privados no registrados por convención (letra inicial en minúscula = auxiliar), pero cualquier tipo fuera de la lista estándar merece revisión: es un sitio habitual para ocultar datos arbitrarios dentro de una imagen aparentemente normal.'});
  }

  chunks.filter(c=>c.type!=='IDAT' && c.type!=='PLTE' && (c.length > 200000 || c.length > bytes.length*0.5)).forEach(c=>{
    findings.push({sev:'high', id:'file.png_anomalous_chunk_size', confidence:0.85, evidence:{chunkType:c.type, sizeBytes:c.length}, title:`Chunk "${c.type}" de tamaño anómalo (${c.length.toLocaleString('es-ES')} bytes)`, basic:'Una de las partes internas de la imagen, que normalmente es pequeña, ocupa un tamaño enorme e injustificado.', eli5:'Es como un margen de una página que debería llevar solo una nota breve, pero en su lugar tiene cientos de páginas de texto pegadas — algo no encaja con lo que ese espacio debería contener.', desc:'Este chunk no forma parte de los datos de imagen (IDAT/PLTE) y su tamaño es mucho mayor de lo habitual para su tipo. Es un patrón típico de esteganografía: ocultar un payload dentro de un chunk auxiliar que la mayoría de visores ignoran.'});
  });

  const textChunks = chunks.filter(c=>['tEXt','zTXt','iTXt'].includes(c.type));
  if(textChunks.length){
    const totalBytes = textChunks.reduce((s,c)=>s+c.length,0);
    const tipos = [...new Set(textChunks.map(c=>c.type))].join('/');
    findings.push({sev:'low', id:'file.png_text_chunks', confidence:1, evidence:{count:textChunks.length, totalBytes, types:[...new Set(textChunks.map(c=>c.type))]}, title:`${textChunks.length} chunk(s) de texto (${tipos})`, basic:'La imagen incluye texto o notas guardadas dentro de sus propios datos.', eli5:'Es como una foto que lleva pegada por detrás una nota escrita a mano — normalmente inofensiva (el programa que la creó, un comentario), pero técnicamente puede usarse para esconder cualquier texto, no solo notas.', desc:`Chunks de texto encontrados, con ${totalBytes.toLocaleString('es-ES')} bytes en total tal y como están en el archivo (zTXt/iTXt pueden venir comprimidos, así que el contenido real podría ser mayor). No es necesariamente malicioso: es el mecanismo estándar de PNG para metadatos de texto (autor, programa, comentarios), pero un volumen inesperadamente grande merece revisión.`});
  }

  const ihdr = chunks.find(c=>c.type==='IHDR');
  if(ihdr && ihdr.length >= 13){
    const compressionMethod = bytes[ihdr.dataOffset+10];
    const filterMethod = bytes[ihdr.dataOffset+11];
    const interlaceMethod = bytes[ihdr.dataOffset+12];
    if(compressionMethod !== 0 || filterMethod !== 0 || interlaceMethod > 1){
      findings.push({sev:'high', id:'file.png_invalid_ihdr_methods', confidence:1, evidence:{compressionMethod, filterMethod, interlaceMethod}, title:'Cabecera IHDR con métodos de compresión/filtrado no estándar', basic:'La ficha técnica interna de la imagen declara valores que ningún PNG normal debería tener.', eli5:'Es como una ficha de producto que declara un código de fabricación que no existe en ningún catálogo oficial — un indicio de que algo se ha modificado o construido a mano fuera de las reglas normales.', desc:'La especificación PNG exige que el método de compresión y el de filtrado sean siempre 0, y el de entrelazado 0 o 1. Un valor distinto es, por definición, un archivo no conforme al estándar: o está corrupto, o se ha construido deliberadamente fuera de las reglas para explotar algún lector permisivo.'});
    }
  }
}

function checkGifTrailer(bytes, findings){
  const trailerPos = findLastSequence(bytes, [0x3B]);
  if(trailerPos === -1){
    findings.push({sev:'med', id:'file.gif_no_trailer', confidence:1, evidence:{}, title:'No se encontró el byte de fin de secuencia GIF (0x3B)', basic:'A la imagen le falta la marca técnica que indica dónde termina de verdad.', eli5:'Es como un libro sin la última página — puede que el archivo simplemente esté incompleto o dañado.', desc:'Puede tratarse de un archivo truncado o corrupto.'});
    return;
  }
  const trailing = bytes.length - (trailerPos + 1);
  if(trailing > 24){
    findings.push({sev:'med', id:'file.gif_trailing_data', confidence:0.5, evidence:{trailingBytes:trailing}, title:`${trailing} bytes tras el posible final del GIF`, basic:'Parece haber datos extra después del final real de la imagen, aunque esta comprobación es menos fiable en este formato.', eli5:'Es como sospechar que una postal tiene un doble fondo, pero sin poder estar del todo seguros — un indicio a tener en cuenta, no una confirmación.', desc:'Esta comprobación en GIF es orientativa (el byte 0x3B puede aparecer también dentro de los datos de imagen); un valor alto de bytes sobrantes es indicio, no confirmación, de datos ocultos añadidos al archivo.'});
  }
}

function scanPolyglotSignatures(bytes, findings, scopeLabel){
  const text = toLatin1String(bytes);
  const scope = scopeLabel ? ` (dentro de ${scopeLabel})` : '';
  if(text.includes('PK\x03\x04')){
    findings.push({sev:'high', id:'file.polyglot_zip_embedded', confidence:1, evidence:{scope}, title:`Cabecera de archivo ZIP embebida${scope}`, basic:'El archivo funciona a la vez como imagen y como archivo comprimido, algo que un archivo normal nunca hace.', eli5:'Es como un sobre que, mirado de una forma, parece una foto, y mirado de otra, es en realidad una caja llena de más cosas — un mismo archivo con dos identidades, usado para esconder contenido dentro de lo que parece una imagen inofensiva.', desc:'El archivo contiene en algún punto la firma de un archivo ZIP (PK\\x03\\x04). Es la base de los ataques "polyglot" imagen+ZIP: el mismo archivo es a la vez una imagen válida y un ZIP válido, usado para ocultar contenido dentro de una imagen que parece normal.'});
  }
  if(/MZ.{0,64}This program cannot be run in DOS mode/s.test(text)){
    findings.push({sev:'high', id:'file.polyglot_pe_embedded', confidence:1, evidence:{scope}, title:`Ejecutable de Windows embebido${scope}`, basic:'Dentro del archivo hay un programa de Windows completo escondido.', eli5:'Es como un cuadro que, si lo mirases con rayos X, tuviera un aparato electrónico entero escondido dentro del lienzo — algo que no debería estar ahí en ninguna circunstancia normal.', desc:'Se ha encontrado la cadena característica de un ejecutable PE de Windows dentro del archivo. Esto no debería aparecer nunca dentro de una imagen legítima.'});
  }
  if(/<script[\s>]/i.test(text)){
    findings.push({sev:'high', id:'file.polyglot_script_tag_embedded', confidence:1, evidence:{scope}, title:`Etiqueta <script> embebida${scope}`, basic:'El archivo contiene código capaz de ejecutarse si se abre de la forma equivocada.', eli5:'Es como una imagen que lleva escondido dentro un resorte que solo se activa si alguien la coloca en el sitio equivocado — en ese caso, ese código podría llegar a ejecutarse.', desc:'El archivo contiene código HTML/JavaScript. Si un servidor mal configurado sirviera este archivo como HTML, el script podría ejecutarse.'});
  }
  if(/<\?php/i.test(text)){
    findings.push({sev:'high', id:'file.polyglot_php_embedded', confidence:1, evidence:{scope}, title:`Código PHP embebido${scope}`, basic:'Dentro del archivo hay código de programación de servidor escondido.', eli5:'Es una técnica conocida para esconder un "control remoto" dentro de una imagen aparentemente normal, pensado para activarse si acaba en un servidor mal protegido.', desc:'El archivo contiene una etiqueta de apertura PHP. Es una técnica conocida para ocultar "webshells" dentro de imágenes en servidores vulnerables.'});
  }
}

/* ---- EXIF mínimo: localizar segmento APP1 y detectar presencia de GPS ---- */
function analyzeJpegExif(bytes, findings){
  let pos = 2;
  let app1Start = -1, app1Len = 0;
  while(pos + 4 <= bytes.length){
    if(bytes[pos] !== 0xFF) break;
    const marker = bytes[pos+1];
    if(marker === 0xD8 || marker === 0xD9) { pos += 2; continue; }
    if(marker === 0x01 || (marker >= 0xD0 && marker <= 0xD7)) { pos += 2; continue; }
    if(pos + 4 > bytes.length) break;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const segLen = dv.getUint16(pos+2, false);
    if(marker === 0xE1 && bytesEqual(bytes, pos+4, [0x45,0x78,0x69,0x66,0x00,0x00])){
      app1Start = pos + 4 + 6; app1Len = segLen - 2 - 6;
      break;
    }
    if(marker === 0xDA) break; // inicio de datos de imagen: no hay más segmentos de metadatos
    pos += 2 + segLen;
  }
  if(app1Start === -1){
    findings.push({sev:'ok', id:'file.exif_missing', confidence:1, evidence:{}, title:'Sin metadatos EXIF', desc:'No se encontró un segmento EXIF (APP1) reconocible. No hay metadatos que revisar.'});
    return;
  }
  const exifBytes = bytes.subarray(Math.max(0,app1Start), Math.max(0,app1Start)+Math.max(0,app1Len));
  // Intento mínimo de leer IFD0 para detectar el puntero a GPS IFD (tag 0x8825)
  try{
    const dv2 = new DataView(exifBytes.buffer, exifBytes.byteOffset, exifBytes.byteLength);
    const little = (exifBytes[0]===0x49 && exifBytes[1]===0x49);
    const ifd0Offset = dv2.getUint32(4, little);
    const entryCount = dv2.getUint16(ifd0Offset, little);
    let hasGps = false;
    for(let i=0;i<entryCount;i++){
      const entryOffset = ifd0Offset + 2 + i*12;
      if(entryOffset+2 > exifBytes.length) break;
      const tag = dv2.getUint16(entryOffset, little);
      if(tag === 0x8825){ hasGps = true; break; }
    }
    if(hasGps){
      findings.push({sev:'med', dim:'privacy', id:'file.exif_gps_present', confidence:1, evidence:{}, title:'Metadatos EXIF con datos de ubicación GPS', basic:'La imagen incluye la ubicación exacta donde se tomó, escondida en sus datos internos.', eli5:'Es como si la foto llevara pegada por detrás una nota con la dirección exacta de dónde se hizo, invisible mientras miras la imagen, pero legible por quien sepa buscarla.', desc:'Esta imagen incluye un bloque de coordenadas GPS en sus metadatos. No es "malicioso", pero es una fuga de privacidad frecuente: cualquiera que reciba el archivo original puede ver dónde se tomó. Considera eliminar los metadatos antes de compartirla.'});
    }
  }catch(e){ /* estructura EXIF no estándar: se omite el detalle de GPS, se mantiene el escaneo de cadenas */ }

  scanPolyglotSignatures(exifBytes, findings, 'los metadatos EXIF');
}

/* ---- SVG: análisis como texto/XML ---- */
function analyzeSvgContent(text, findings, out){
  // v202 (IMG-R2): primero la revisión estructural (DOMParser inerte + límites); las regex de abajo se conservan como complemento.
  const structure = analyzeSvgStructure(text);
  if(out) out.coverage = structure.coverage;
  const checks = [
    { id:'file.svg_script_tag', confidence:1, re:/<script[\s>]/i, sev:'high', title:'Etiqueta <script> en el SVG', basic:'El archivo contiene código capaz de ejecutarse por sí solo al abrirlo.', eli5:'Un SVG debería ser solo un dibujo, pero este trae instrucciones activas dentro, como si un cuadro colgado en la pared pudiera moverse solo al mirarlo.', desc:'Los SVG pueden contener JavaScript ejecutable. Si este archivo se abre directamente en un navegador (o se incrusta en una página), ese script puede ejecutarse.' },
    { id:'file.svg_event_handler', confidence:1, re:/\bon(load|error|click|mouseover|mouseenter|focus|begin|end|activate)\s*=/i, sev:'high', title:'Manejador de evento embebido (on*=)', basic:'Tiene instrucciones que se activan solas al cargar o al interactuar con la imagen.', eli5:'Es como un dibujo con un resorte oculto: en cuanto lo abres o pasas el ratón por encima, dispara algo automáticamente sin que lo pidas.', desc:'Atributos como onload= u onclick= ejecutan JavaScript automáticamente al cargar o interactuar con el SVG, sin necesidad de una etiqueta <script>.' },
    { id:'file.svg_javascript_uri', confidence:1, re:/javascript:/i, sev:'high', title:'URI "javascript:" en el SVG', basic:'Contiene un enlace que, en vez de llevar a una web, ejecuta código directamente.', eli5:'Es como un botón que parece un enlace normal pero en realidad activa un mecanismo interno en cuanto lo tocas.', desc:'Un enlace o referencia con el esquema javascript: ejecuta código al activarse.' },
    { id:'file.svg_foreign_object', confidence:1, re:/<foreignObject/i, sev:'med', title:'Elemento <foreignObject>', basic:'La imagen puede incluir contenido de página web completo dentro de sí misma.', eli5:'Es como un cuadro que en realidad tiene una ventanita secreta a otra habitación entera dentro — amplía mucho lo que ese archivo puede llegar a hacer, más allá de ser solo un dibujo.', desc:'Permite incrustar contenido HTML arbitrario dentro del SVG, ampliando mucho la superficie de ataque respecto a un SVG "de imagen" normal.' },
    { id:'file.svg_xxe_system_entity', confidence:1, re:/<!ENTITY[^>]+SYSTEM/i, sev:'high', title:'Entidad externa declarada (posible XXE)', basic:'El archivo intenta hacer referencia a contenido externo de forma técnica avanzada, una vía conocida de ataque.', eli5:'Es una trampa técnica que, si el programa que abre el archivo no está bien protegido, puede usarse para asomarse a archivos de tu ordenador que no deberían ser visibles.', desc:'Una entidad SYSTEM externa puede usarse, con un parser XML vulnerable, para leer archivos locales o hacer peticiones no deseadas (ataque XXE).' },
    // --- Ampliación fase 2 (v115), a partir de lo pedido por el experto ---
    { id:'file.svg_use_external', confidence:1, re:/<use[^>]+(?:xlink:href|href)\s*=\s*["']https?:\/\//i, sev:'high', title:'Elemento <use> referenciando un recurso externo', basic:'Una parte del dibujo se carga automáticamente desde internet en cuanto se abre la imagen.', eli5:'Es como un dibujo que, nada más mirarlo, manda en secreto una señal a otra dirección de internet sin que tú hagas nada — igual que un pequeño chivato escondido dentro del propio cuadro.', desc:'El elemento <use> permite reutilizar una forma definida en otro sitio; si ese sitio es una URL externa, el simple hecho de abrir o mostrar el SVG dispara una petición de red hacia ella, sin que el usuario haga clic en nada. Es una técnica conocida de seguimiento (tracking) o para comprobar si un archivo ha sido abierto.' },
    { id:'file.svg_image_external', confidence:1, re:/<image[^>]+(?:xlink:href|href)\s*=\s*["']https?:\/\//i, sev:'med', title:'Elemento <image> cargando un recurso externo', basic:'La imagen incluye otra imagen que se descarga automáticamente desde internet al abrirla.', eli5:'Es como un cuadro con una ventanita que se rellena sola con lo que haya en otra dirección en el momento de mirarlo, no con algo que ya estuviera pintado.', desc:'Un <image> con una URL externa dispara una petición de red al mostrarse, igual que una imagen remota en un correo. No es necesariamente malicioso, pero sí un vector habitual para confirmar que un archivo ha sido abierto (tracking pixel).' },
    { id:'file.svg_iframe_tag', confidence:1, re:/<iframe[\s>]/i, sev:'high', title:'Etiqueta <iframe> en el SVG', basic:'El archivo intenta incrustar una página web completa dentro de sí mismo.', eli5:'Es como si dentro de un cuadro colgado en la pared hubiera, en realidad, una televisión encendida mostrando otra cosa — un SVG "de imagen" no debería necesitar esto jamás.', desc:'Un <iframe> no forma parte de una imagen legítima; su presencia (normalmente combinada con <foreignObject>) amplía mucho la superficie de ataque, permitiendo cargar contenido web arbitrario.' },
    { id:'file.svg_css_import', confidence:1, re:/@import\b/i, sev:'med', title:'Regla CSS @import', basic:'El archivo carga automáticamente una hoja de estilos adicional desde otro sitio.', eli5:'Es como un dibujo que, al abrirse, manda a buscar instrucciones de "cómo pintarse" a otra dirección en vez de traerlas ya puestas — otra forma de que el archivo llame silenciosamente a internet.', desc:'@import dentro de <style> puede cargar una hoja de estilos externa, otra vía para disparar peticiones de red silenciosas o encadenar más código CSS.' },
    { id:'file.svg_css_url_javascript', confidence:1, re:/url\(\s*["']?\s*javascript:/i, sev:'high', title:'CSS url() con esquema javascript:', basic:'Un estilo del dibujo intenta ejecutar código en vez de cargar una imagen o un color.', eli5:'Es como si la instrucción "usa este color de fondo" en realidad escondiera una orden distinta, activa, en vez de un simple color.', desc:'Técnica antigua (navegadores muy permisivos) donde url() con esquema javascript: ejecuta código en vez de cargar un recurso visual.' },
    { id:'file.svg_css_url_external', confidence:1, re:/url\(\s*["']?\s*https?:\/\//i, sev:'med', title:'CSS url() referenciando un recurso externo', basic:'Un estilo del dibujo carga automáticamente algo desde internet al mostrarse.', eli5:'Es como una instrucción de estilo que, en vez de traer ya el color o la textura, manda a buscarla fuera en el momento de pintarse.', desc:'Un url() de CSS apuntando a una dirección externa dispara una petición de red al renderizarse el SVG, igual que una imagen o fuente remotas — otra vía habitual de tracking o carga de contenido no controlado.' },
    { id:'file.svg_xxe_public_entity', confidence:1, re:/<!ENTITY[^>]+PUBLIC/i, sev:'high', title:'Entidad externa pública declarada (posible XXE)', basic:'El archivo intenta hacer referencia a contenido externo de forma técnica avanzada, una vía conocida de ataque.', eli5:'Es la misma trampa técnica que una entidad SYSTEM, con otra forma de anunciarse: si el programa que abre el archivo no está bien protegido, puede usarse para acceder a contenido que no debería ser visible.', desc:'Una entidad PUBLIC, igual que una SYSTEM, referencia contenido externo. Con un parser XML vulnerable es otra variante del mismo ataque XXE.' },
  ];
  checks.forEach(c=>{
    const rx = c.re.test(text);
    const st = structure.detections.get(c.id);
    if(!rx && !st) return;
    const sources = [rx ? 'text_pattern' : null, st ? 'structure' : null].filter(Boolean);
    let extra = '';
    if(st) extra += ` Detectado en la estructura: ${st.slice(0,4).map(e=>`<${e.element}>${e.attribute ? ' ' + e.attribute : ''} en ${e.path}`).join('; ')}.`;
    if(rx && !st && structure.coverage.state === 'complete') extra += ' Solo se encontró como texto (por ejemplo dentro de un comentario o de otro contenido), no como elemento real del SVG.';
    if(!rx && st) extra += ' No era visible con una búsqueda de texto simple (por ejemplo por usar un prefijo de espacio de nombres o una codificación); la revisión estructural sí lo encontró.';
    extra += ' Inferencia (no comprobada): puede ejecutar o cargar contenido si el SVG se abre directamente en un navegador; Vigía no lo abre ni lo ejecuta.';
    findings.push({sev:c.sev, id:c.id, confidence:c.confidence, evidence:{ state:'detected', sources, locations: st ? st.slice(0,5).map(e=>e.path) : [], samples: st ? st.slice(0,4).map(e=>e.sample) : [] }, title:c.title, basic:c.basic, eli5:c.eli5, desc:c.desc + extra});
  });

  // URIs de datos (data:): las de imagen normal (png/jpeg/gif/webp...) son de uso común y
  // benigno (un icono incrustado); cualquier otro tipo declarado es mucho menos habitual en un
  // SVG legítimo y puede usarse para colar contenido ejecutable u otro SVG anidado con su propio
  // <script>.
  const safeDataMimes = new Set(['image/png','image/jpeg','image/jpg','image/gif','image/webp','image/bmp','image/x-icon','image/vnd.microsoft.icon']);
  const riskyMimes = new Set();
  const dataUriRe = /data:([a-z0-9.+-]+\/[a-z0-9.+-]+)[;,]/gi;
  let dm;
  while((dm = dataUriRe.exec(text))){
    const mime = dm[1].toLowerCase();
    if(!safeDataMimes.has(mime)) riskyMimes.add(mime);
  }
  structure.riskyDataMimes.forEach(m=>riskyMimes.add(m));
  if(riskyMimes.size){
    const lista = [...riskyMimes].join(', ');
    findings.push({sev:'high', id:'file.svg_risky_data_uri', confidence:0.85, evidence:{mimeTypes:[...riskyMimes]}, title:`URI de datos (data:) con tipo poco habitual: ${lista}`, basic:'El archivo lleva contenido codificado internamente de un tipo que no es una simple imagen.', eli5:'Es como una caja dentro de la caja: en vez de llevar pegada una fotito normal, lleva pegado otro documento entero codificado, de un tipo que un dibujo no debería necesitar.', desc:`Se han encontrado URI de datos (data:) con tipo MIME distinto de una imagen habitual (${lista}). Es una vía conocida para incrustar HTML, otro SVG con su propio <script>, o contenido arbitrario directamente dentro del archivo, evitando así una referencia externa visible.`});
  }

  // Entidades XML: más allá de SYSTEM/PUBLIC ya cubiertos arriba, muchas declaraciones de
  // entidad encadenadas entre sí son la firma clásica de un ataque de expansión ("billion
  // laughs"): un archivo diminuto que, al expandirse, consume una cantidad de memoria enorme.
  const entityCount = (text.match(/<!ENTITY\b/gi) || []).length;
  if(entityCount > 5){
    findings.push({sev:'high', id:'file.svg_entity_expansion', confidence:0.85, evidence:{entityCount}, title:`${entityCount} declaraciones de entidad XML (posible expansión "billion laughs")`, basic:'El archivo declara muchísimas variables internas de texto que probablemente se refieren unas a otras.', eli5:'Es como una carta que dice "copia diez veces el párrafo A", y el párrafo A dice "copia diez veces el párrafo B", y así sucesivamente — un archivo diminuto puede acabar convirtiéndose en algo gigantesco al abrirlo, hasta bloquear el programa que lo intenta leer.', desc:'Un número inusualmente alto de declaraciones <!ENTITY>, especialmente si se referencian entre sí, es la firma clásica de un ataque de expansión de entidades ("billion laughs"): un archivo muy pequeño que, al procesarse, se expande hasta un tamaño capaz de agotar la memoria de quien lo abre.'});
  } else if(entityCount > 0 && !/<!ENTITY[^>]+(SYSTEM|PUBLIC)/i.test(text)){
    findings.push({sev:'low', id:'file.svg_internal_entities', confidence:1, evidence:{entityCount}, title:`${entityCount} entidad(es) XML interna(s) declarada(s)`, basic:'El archivo define algunas variables internas de texto propias, sin referenciar nada externo.', eli5:'Es como un documento que se inventa un par de abreviaturas propias para no repetir la misma palabra varias veces — normalmente inofensivo, pero un SVG normal casi nunca necesita esto.', desc:'Declarar entidades XML propias es una función legítima del formato, pero un SVG creado por herramientas de diseño habituales casi nunca las usa. Informativo: no es una señal de riesgo por sí sola, salvo que se combine con SYSTEM/PUBLIC (ya señalado aparte) o con un número muy alto de declaraciones.'});
  }

  const urls = new Set();
  const hrefRe = /(?:xlink:href|href)\s*=\s*["'](https?:\/\/[^"']+)["']/gi;
  let m;
  while((m = hrefRe.exec(text))){ urls.add(m[1]); }
  // Recoge también las URLs externas referenciadas vía CSS url(...), para que se comprueben
  // igual que cualquier otro enlace encontrado en el archivo.
  const cssUrlRe = /url\(\s*["']?(https?:\/\/[^"')]+)["']?\s*\)/gi;
  while((m = cssUrlRe.exec(text))){ urls.add(m[1]); }
  structure.urls.forEach(u=>urls.add(u));
  structure.extraFindings.forEach(f=>findings.push(f));
  return [...urls];
}

/* ==================== v202 — MÓDULO DE IMÁGENES: límites, SVG estructural, indicios heurísticos ====================
   Parche IMG (PATCH_SPEC_IMAGENES_Vigia.md). Nota de versión: el documento decía "v200 → v201", pero v201 ya
   se entregó con el parche de QR; esta entrega es la v202, construida sobre v201.

   IMG-R1 · LÍMITES ANTES DE DECODIFICAR (documentados aquí, en un único sitio; todos ajustables):
     maxFileBytes  50 MB     igual que MAX_GENERIC_FILE_SIZE (no rechaza nada que antes se aceptara por tamaño).
     maxSidePx     30 000    ancho o alto máximo declarado. Cubre panorámicas reales; un PNG diminuto que declare
                             60 000 × 60 000 se bloquea.
     maxPixels     150 000 000 (150 MP) píxeles totales declarados (ancho × alto).
     maxEstimatedDecodedBytes  600 MB  memoria estimada de la imagen decodificada = ancho × alto × 4 (RGBA), 1 fotograma.
                             Coincide a propósito con 150 MP × 4 B; se mantiene como límite propio porque mide otra cosa
                             (memoria, no píxeles) y puede ajustarse por separado. No cuenta los fotogramas de un GIF/WebP animado.
     headerScanBytes  1 MB   cuánto se lee del principio del archivo para validar dimensiones (lectura ACOTADA).
   Orden: (1) file.size, sin leer nada; (2) lectura acotada de la cabecera (file.slice) y dimensiones por formato;
   (3) solo si pasa, se lee el archivo completo. No confiar solo en file.size: un PNG de 200 bytes puede declarar
   60 000 × 60 000. Si las dimensiones no pueden validarse con seguridad (cabecera malformada, formato sin lector de
   cabecera, cabecera más larga que la ventana leída) el estado es 'unavailable': se avisa, la cobertura pasa a
   'partial' y NUNCA se intenta decodificar (este analizador no usa Image, createImageBitmap, canvas ni OCR).
   Fuera de alcance de este parche (otros módulos que SÍ decodifican píxeles): lector de QR por archivo
   (loadImageFromFile/canvas) y OCR de capturas — quedan anotados como limitación, sin tocar.

   IMG-R2 · SVG: DOMParser sobre un documento INERTE (parseFromString no ejecuta scripts ni carga recursos, y el
   resultado nunca se adjunta al DOM de Vigía). El SVG del usuario no se muestra, no se inserta con innerHTML y no se
   ejecuta: política "solo analizar". Límites: svgMaxParseBytes 2 MB, svgMaxNodes 20 000, svgMaxDepth 64,
   svgMaxAttrsPerNode 128, svgMaxEntities 5. Las comprobaciones previas (tamaño, profundidad y nodos por escaneo lineal
   sin construir DOM, entidades externas/expansión) ocurren ANTES de llamar a DOMParser. Las búsquedas por regex
   existentes se conservan como complemento (no se elimina ningún hallazgo previo).
   IMG-R3 · Indicios heurísticos de esteganografía: solo comprobaciones fiables a nivel de bytes, sin decodificar. */
const IMG_LIMITS = Object.freeze({
  maxFileBytes: MAX_GENERIC_FILE_SIZE,
  maxSidePx: 30000,
  maxPixels: 150000000,
  maxEstimatedDecodedBytes: 600 * 1024 * 1024,
  headerScanBytes: 1024 * 1024,
  svgMaxParseBytes: 2 * 1024 * 1024,
  svgMaxNodes: 20000,
  svgMaxDepth: 64,
  svgMaxAttrsPerNode: 128,
  svgMaxEntities: 5,
});
const IMG_RASTER_TYPES = ['JPEG','PNG','GIF','BMP','WEBP'];

function imgNum(n){ return Number(n).toLocaleString('es-ES'); }
function imgMb(bytes){ return (bytes/1024/1024).toFixed(bytes >= 10*1024*1024 ? 0 : 1); }

/* Lee ancho/alto del ENCABEZADO (sin decodificar píxeles). Devuelve
   { status:'known'|'malformed'|'unavailable'|'not_applicable', type, width, height, reason }. */
function readImageDimensionsFromHeader(head, totalSize){
  const sig = detectMagicSignature(head);
  const type = sig.type;
  if(!IMG_RASTER_TYPES.includes(type)) return { status:'not_applicable', type, width:null, height:null, reason:'' };
  const complete = head.length >= totalSize;
  const mk = (status, reason, w, h)=>({ status, type, width: w==null?null:w, height: h==null?null:h, reason: reason||'' });
  const bad = reason => mk('malformed', reason);
  const short = what => complete ? bad(`archivo truncado: no contiene ${what}`) : mk('unavailable', `la parte leída del principio del archivo no incluye ${what}`);
  const dv = new DataView(head.buffer, head.byteOffset, head.byteLength);
  try{
    if(type === 'PNG'){
      if(head.length < 24) return short('la cabecera IHDR');
      const ihdrType = String.fromCharCode(head[12],head[13],head[14],head[15]);
      if(dv.getUint32(8,false) !== 13 || ihdrType !== 'IHDR') return bad('el primer bloque no es una cabecera IHDR válida');
      const w = dv.getUint32(16,false), h = dv.getUint32(20,false);
      if(!w || !h || w > 2147483647 || h > 2147483647) return bad('dimensiones fuera del rango que permite el formato');
      return mk('known','',w,h);
    }
    if(type === 'GIF'){
      if(head.length < 10) return short('la cabecera de pantalla lógica');
      const v = String.fromCharCode(...head.subarray(0,6));
      if(v !== 'GIF87a' && v !== 'GIF89a') return bad('versión de GIF no reconocida');
      const w = dv.getUint16(6,true), h = dv.getUint16(8,true);
      if(!w || !h) return bad('dimensiones 0 en la cabecera');
      return mk('known','',w,h);
    }
    if(type === 'BMP'){
      if(head.length < 26) return short('la cabecera DIB');
      const dib = dv.getUint32(14,true);
      if(dib === 12){
        const w = dv.getUint16(18,true), h = dv.getUint16(20,true);
        if(!w || !h) return bad('dimensiones 0 en la cabecera');
        return mk('known','',w,h);
      }
      if([40,52,56,64,108,124].includes(dib)){
        const w = dv.getInt32(18,true), h0 = dv.getInt32(22,true), h = Math.abs(h0);
        if(w <= 0 || !h) return bad('dimensiones no válidas en la cabecera');
        return mk('known','',w,h);
      }
      return bad('tamaño de cabecera DIB no reconocido');
    }
    if(type === 'WEBP'){
      if(head.length < 30) return short('la cabecera del primer bloque');
      const fourcc = String.fromCharCode(head[12],head[13],head[14],head[15]);
      if(fourcc === 'VP8 '){
        if(!(head[23]===0x9d && head[24]===0x01 && head[25]===0x2a)) return bad('firma de fotograma VP8 no válida');
        const w = dv.getUint16(26,true) & 0x3fff, h = dv.getUint16(28,true) & 0x3fff;
        if(!w || !h) return bad('dimensiones 0 en la cabecera');
        return mk('known','',w,h);
      }
      if(fourcc === 'VP8L'){
        if(head[20] !== 0x2f) return bad('firma VP8L no válida');
        const bits = dv.getUint32(21,true);
        return mk('known','',(bits & 0x3fff) + 1, ((bits >>> 14) & 0x3fff) + 1);
      }
      if(fourcc === 'VP8X'){
        const w = (head[24] | (head[25]<<8) | (head[26]<<16)) + 1;
        const h = (head[27] | (head[28]<<8) | (head[29]<<16)) + 1;
        return mk('known','',w,h);
      }
      return mk('unavailable','tipo de bloque WebP no reconocido para leer dimensiones');
    }
    if(type === 'JPEG'){
      let pos = 2; const len = head.length;
      while(pos + 3 < len){
        if(head[pos] !== 0xFF) return bad('marcador JPEG esperado no encontrado');
        while(pos < len && head[pos] === 0xFF) pos++;
        const marker = head[pos]; pos++;
        if(marker === 0xD8 || marker === 0x01 || (marker >= 0xD0 && marker <= 0xD7)) continue;
        if(marker === 0xD9) return bad('fin de imagen antes de declarar dimensiones');
        if(pos + 1 >= len) return short('las dimensiones (SOF)');
        const segLen = (head[pos] << 8) | head[pos+1];
        if(segLen < 2) return bad('longitud de segmento imposible');
        const isSof = marker >= 0xC0 && marker <= 0xCF && marker !== 0xC4 && marker !== 0xC8 && marker !== 0xCC;
        if(isSof){
          if(pos + 6 >= len) return short('las dimensiones (SOF)');
          const h = (head[pos+3] << 8) | head[pos+4], w = (head[pos+5] << 8) | head[pos+6];
          if(!w) return bad('anchura 0 en la cabecera');
          if(!h) return mk('unavailable','altura 0 en la cabecera (se define más adelante): no verificable');
          return mk('known','',w,h);
        }
        if(marker === 0xDA) return bad('datos de imagen antes de declarar dimensiones');
        pos += segLen;
      }
      return short('las dimensiones (SOF)');
    }
  }catch(_){ return mk('unavailable','no se pudo interpretar la cabecera'); }
  return mk('unavailable','formato sin lector de cabecera');
}

/* Paso 1+2 de R1: valida tamaño (sin leer) y, si procede, lee SOLO el principio del archivo. */
async function checkImageLimits(file){
  const L = IMG_LIMITS;
  const out = { state:'within_limits', sizeBytes:file.size, sig:null, dims:null, pixels:null, estimatedBytes:null, exceeded:[], headerBytesRead:0, reason:'' };
  if(file.size > L.maxFileBytes){
    out.state = 'exceeded';
    out.exceeded.push({ limit:'file_size', value:file.size, max:L.maxFileBytes });
    return out;
  }
  let head;
  try{
    head = new Uint8Array(await readFileAsArrayBuffer(file.slice(0, Math.min(file.size, L.headerScanBytes))));
  }catch(_){
    out.state = 'unavailable'; out.reason = 'no se pudo leer el principio del archivo para validar sus dimensiones';
    return out;
  }
  out.headerBytesRead = head.length;
  out.sig = detectMagicSignature(head);
  const d = readImageDimensionsFromHeader(head, file.size);
  out.dims = d;
  if(d.status === 'not_applicable') return out;
  if(d.status !== 'known'){
    out.state = 'unavailable';
    out.reason = d.status === 'malformed' ? `cabecera malformada (${d.reason})` : d.reason;
    return out;
  }
  out.pixels = d.width * d.height;
  out.estimatedBytes = out.pixels * 4;
  if(d.width > L.maxSidePx || d.height > L.maxSidePx) out.exceeded.push({ limit:'side', value:Math.max(d.width,d.height), max:L.maxSidePx });
  if(out.pixels > L.maxPixels) out.exceeded.push({ limit:'pixels', value:out.pixels, max:L.maxPixels });
  if(out.estimatedBytes > L.maxEstimatedDecodedBytes) out.exceeded.push({ limit:'memory', value:out.estimatedBytes, max:L.maxEstimatedDecodedBytes });
  if(out.exceeded.length) out.state = 'exceeded';
  return out;
}

function buildImageLimitFinding(limits){
  const L = IMG_LIMITS, d = limits.dims;
  const parts = limits.exceeded.map(e=>{
    if(e.limit === 'file_size') return `el archivo pesa ${imgMb(e.value)} MB y el máximo es ${imgMb(e.max)} MB`;
    if(e.limit === 'side') return `un lado mide ${imgNum(e.value)} px y el máximo es ${imgNum(e.max)} px`;
    if(e.limit === 'pixels') return `tiene ${imgNum(e.value)} píxeles y el máximo es ${imgNum(e.max)}`;
    return `decodificarla ocuparía unos ${imgMb(e.value)} MB de memoria y el máximo es ${imgMb(e.max)} MB`;
  });
  const first = limits.exceeded[0];
  const sizeOnly = first.limit === 'file_size';
  const dimText = d && d.status === 'known' ? ` La cabecera declara ${imgNum(d.width)} × ${imgNum(d.height)} píxeles (dato declarado, no verificado contra los datos reales).` : '';
  return { sev:'med', dim:'threat', id:'image.limit_exceeded', confidence:1,
    evidence:{ state:'detected', exceeded:limits.exceeded, declaredWidth: d && d.width || null, declaredHeight: d && d.height || null, sizeBytes:limits.sizeBytes, headerBytesRead:limits.headerBytesRead, decoded:false },
    title: sizeOnly ? `Imagen no analizada: el archivo supera el límite de ${imgMb(first.max)} MB` : 'Imagen no analizada: sus dimensiones declaradas superan los límites de seguridad',
    basic: sizeOnly ? 'El archivo es demasiado grande para analizarlo de forma segura, así que no se ha leído.' : 'La imagen declara un tamaño enorme. Abrirla o decodificarla podría bloquear o ralentizar mucho el dispositivo, así que Vigía no la ha abierto.',
    eli5: sizeOnly ? 'Es como un paquete tan grande que no cabe por la puerta: no lo abrimos para no atascar la entrada.' : 'Es como una caja diminuta que dice contener un edificio entero: por seguridad no la abrimos para comprobarlo.',
    desc: `Se ha superado un límite de seguridad: ${parts.join('; ')}.${dimText} Vigía no ha decodificado la imagen ni ha leído el archivo completo` + (sizeOnly ? ' (no se ha leído nada de su contenido).' : ` (solo se leyeron ${imgNum(limits.headerBytesRead)} bytes del principio para comprobar sus dimensiones).`) + ' Esto no demuestra que sea maliciosa: solo indica que no se ha analizado.' };
}

function buildImageDimsUnavailableFinding(limits){
  return { sev:'low', dim:'threat', id:'image.dimensions_unverifiable', confidence:1,
    evidence:{ state:'unavailable', reason:limits.reason, decoded:false },
    title:'No se pudieron comprobar las dimensiones de la imagen antes de analizarla',
    basic:'No se ha podido leer con seguridad el tamaño declarado en la cabecera de la imagen, así que no se ha comprobado que sea razonable.',
    eli5:'Es como no poder leer la etiqueta de peso de una caja: se revisa por fuera, pero no se abre ni se comprueba lo que hay dentro.',
    desc:`Motivo: ${limits.reason}. Como medida de seguridad Vigía no decodifica los píxeles de ninguna imagen: solo revisa la estructura del archivo. Un encabezado malformado puede ser un error del archivo o un intento de confundir a los programas; con estos datos no se puede saber cuál. El análisis de esta imagen es parcial.` };
}

/* ---------------- IMG-R2: SVG estructural ---------------- */
const SVG_ALLOWED_ELEMENTS = new Set(('svg g defs symbol use switch desc title metadata path rect circle ellipse line polyline polygon text tspan textpath image a view style '
  + 'lineargradient radialgradient stop pattern clippath mask marker filter feblend fecolormatrix fecomponenttransfer fecomposite feconvolvematrix fediffuselighting '
  + 'fedisplacementmap fedistantlight fedropshadow feflood fefunca fefuncb fefuncg fefuncr fegaussianblur feimage femerge femergenode femorphology feoffset fepointlight '
  + 'fespecularlighting fespotlight fetile feturbulence animate animatetransform animatemotion set mpath').split(' '));
// Elementos que incrustan contenido activo o externo, en CUALQUIER espacio de nombres (p. ej. <h:script> con xmlns:h=XHTML).
const SVG_BLOCKED_ELEMENTS = {
  script:'file.svg_script_tag', foreignobject:'file.svg_foreign_object', iframe:'file.svg_iframe_tag',
  embed:'file.svg_active_content_element', object:'file.svg_active_content_element', applet:'file.svg_active_content_element',
  link:'file.svg_active_content_element', meta:'file.svg_active_content_element', base:'file.svg_active_content_element',
  form:'file.svg_active_content_element', input:'file.svg_active_content_element', button:'file.svg_active_content_element',
  textarea:'file.svg_active_content_element', audio:'file.svg_active_content_element', video:'file.svg_active_content_element',
  canvas:'file.svg_active_content_element', frame:'file.svg_active_content_element', frameset:'file.svg_active_content_element',
  handler:'file.svg_active_content_element', listener:'file.svg_active_content_element', html:'file.svg_active_content_element', body:'file.svg_active_content_element',
};
const SVG_KNOWN_EDITOR_NS = new Set([
  'http://www.inkscape.org/namespaces/inkscape','http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd',
  'http://www.w3.org/1999/02/22-rdf-syntax-ns#','http://purl.org/dc/elements/1.1/','http://creativecommons.org/ns#',
  'http://ns.adobe.com/AdobeSVGViewerExtensions/3.0/','http://ns.adobe.com/Extensibility/1.0/','http://ns.adobe.com/AdobeIllustrator/10.0/',
  'http://ns.adobe.com/Graphs/1.0/','http://ns.adobe.com/Variables/1.0/','http://ns.adobe.com/SaveForWeb/1.0/','http://ns.adobe.com/XPath/1.0/',
  'http://www.bohemiancoding.com/sketch/ns','http://www.w3.org/2000/xmlns/','http://www.w3.org/XML/1998/namespace']);
const SVG_NS = 'http://www.w3.org/2000/svg';
const SVG_SAFE_DATA_MIMES = new Set(['image/png','image/jpeg','image/jpg','image/gif','image/webp','image/bmp','image/x-icon','image/vnd.microsoft.icon']);

function svgNormalizeUri(v){
  return String(v == null ? '' : v).slice(0, 4096).replace(/[\u0000-\u0020\u007f-\u009f\u00ad\u200b-\u200f\u2028\u2029\ufeff]+/g, '').toLowerCase();
}
function svgClassifyUri(v){
  const n = svgNormalizeUri(v);
  if(!n) return { kind:'empty', n };
  if(n[0] === '#') return { kind:'local', n };
  if(n.startsWith('javascript:') || n.startsWith('vbscript:')) return { kind:'script', n };
  if(n.startsWith('data:')){ const m = n.match(/^data:([a-z0-9.+\-\/]*)/); return { kind:'data', n, mime: (m && m[1]) || 'text/plain' }; }
  if(/^(https?:)?\/\//.test(n)) return { kind:'external', n };
  if(/^[a-z][a-z0-9+.\-]*:/.test(n)) return { kind:'other_scheme', n };
  return { kind:'relative', n };
}
function svgSample(s, n){ return String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f-\u009f]+/g,' ').slice(0, n || 80); }

/* Escaneo LINEAL previo (sin construir DOM): profundidad máxima, nº de etiquetas, DOCTYPE/entidades. Se hace ANTES de DOMParser. */
function svgPrescan(text){
  const n = text.length; let i = 0, depth = 0, maxDepth = 0, nodes = 0, unterminated = false;
  while(i < n){
    const lt = text.indexOf('<', i); if(lt < 0) break;
    if(text.startsWith('<!--', lt)){ const e = text.indexOf('-->', lt+4); if(e < 0){ unterminated = true; break; } i = e+3; continue; }
    if(text.startsWith('<![CDATA[', lt)){ const e = text.indexOf(']]>', lt+9); if(e < 0){ unterminated = true; break; } i = e+3; continue; }
    if(text.startsWith('<?', lt)){ const e = text.indexOf('?>', lt+2); if(e < 0){ unterminated = true; break; } i = e+2; continue; }
    if(text.startsWith('<!', lt)){
      let j = lt+2, br = 0, q = null, ended = false;
      for(; j < n; j++){ const ch = text[j];
        if(q){ if(ch === q) q = null; continue; }
        if(ch === '"' || ch === "'") q = ch; else if(ch === '[') br++; else if(ch === ']') br--; else if(ch === '>' && br <= 0){ ended = true; break; } }
      if(!ended){ unterminated = true; break; } i = j+1; continue;
    }
    if(text[lt+1] === '/'){ const e = text.indexOf('>', lt); if(e < 0){ unterminated = true; break; } depth = Math.max(0, depth-1); i = e+1; continue; }
    let j = lt+1, q = null, ended = false;
    for(; j < n; j++){ const ch = text[j];
      if(q){ if(ch === q) q = null; continue; }
      if(ch === '"' || ch === "'") q = ch; else if(ch === '>'){ ended = true; break; } }
    if(!ended){ unterminated = true; break; }
    nodes++;
    if(text[j-1] !== '/'){ depth++; if(depth > maxDepth) maxDepth = depth; }
    i = j+1;
  }
  return { nodes, maxDepth, unterminated,
    entities: (text.match(/<!ENTITY\b/gi) || []).length,
    externalEntity: /<!ENTITY[^>]+(SYSTEM|PUBLIC)/i.test(text),
    hasDoctype: /<!DOCTYPE/i.test(text) };
}

const SVG_NOT_INSPECTED_ALWAYS = [
  'Interpretación completa del CSS (solo se buscan patrones como @import, url() externas o javascript:).',
  'Recursos externos a los que apunta el SVG: no se descargan ni se abren.',
  'Referencias relativas a otros archivos y el contenido de los data: URI (no se decodifica ni se recorre).',
  'Cómo lo mostraría o ejecutaría cada navegador o programa.',
];

/* Devuelve { coverage, detections:Map(id -> [evidencia]), extraFindings:[], urls:Set, riskyDataMimes:Set }. Nunca lanza. */
function analyzeSvgStructure(text){
  const L = IMG_LIMITS;
  const res = { coverage:{ state:'unavailable', reason:'', inspected:[], notInspected:SVG_NOT_INSPECTED_ALWAYS.slice(), stats:{ elements:0, maxDepth:0 } },
    detections:new Map(), extraFindings:[], urls:new Set(), riskyDataMimes:new Set() };
  const cov = res.coverage;
  const skip = (state, reason, finding)=>{ cov.state = state; cov.reason = reason; if(finding) res.extraFindings.push(finding); return res; };
  try{
    if(typeof DOMParser === 'undefined') return skip('unavailable','este navegador no ofrece DOMParser');
    if(text.length > L.svgMaxParseBytes){
      return skip('unavailable', `el SVG ocupa ${imgMb(text.length)} MB y el análisis estructural se limita a ${imgMb(L.svgMaxParseBytes)} MB`,
        { sev:'low', dim:'threat', id:'file.svg_structure_limit', confidence:1, evidence:{ state:'unavailable', limit:'svg_bytes', value:text.length, max:L.svgMaxParseBytes },
          title:'SVG demasiado grande para revisar su estructura', basic:'El SVG es muy grande, así que solo se han aplicado búsquedas de texto, no una revisión de su estructura.', eli5:'Es como un libro tan largo que solo se han buscado palabras clave, sin leerlo capítulo a capítulo.',
          desc:`El archivo supera el límite de ${imgMb(L.svgMaxParseBytes)} MB para el análisis estructural. Solo se aplicaron búsquedas por patrones de texto; no se recorrió su estructura, y no se puede afirmar que se haya revisado todo el SVG.` });
    }
    const pre = svgPrescan(text);
    if(pre.externalEntity || pre.entities > L.svgMaxEntities){
      return skip('unavailable', pre.externalEntity ? 'declara entidades externas (SYSTEM/PUBLIC): no se procesa para no expandirlas' : `declara ${pre.entities} entidades XML (límite ${L.svgMaxEntities}): no se procesa para no expandirlas`);
    }
    if(pre.maxDepth > L.svgMaxDepth){
      return skip('unavailable', `anidamiento de ${imgNum(pre.maxDepth)} niveles (límite ${L.svgMaxDepth})`,
        { sev:'med', dim:'threat', id:'file.svg_structure_limit', confidence:1, evidence:{ state:'detected', limit:'depth', value:pre.maxDepth, max:L.svgMaxDepth },
          title:`SVG con un anidamiento de elementos anormalmente profundo (${imgNum(pre.maxDepth)} niveles)`, basic:'La estructura del SVG está anidada de forma poco habitual, así que no se ha revisado en detalle.', eli5:'Es como una caja dentro de una caja dentro de otra, cientos de veces: por seguridad no se abre entera.',
          desc:`Se ha superado el límite de profundidad (${L.svgMaxDepth} niveles). No se construyó la estructura del SVG; solo se aplicaron búsquedas por patrones de texto. Los SVG normales rara vez pasan de unas pocas decenas de niveles, pero esto no demuestra intención maliciosa: puede ser un archivo generado automáticamente.` });
    }
    if(pre.nodes > L.svgMaxNodes){
      return skip('unavailable', `${imgNum(pre.nodes)} elementos (límite ${imgNum(L.svgMaxNodes)})`,
        { sev:'low', dim:'threat', id:'file.svg_structure_limit', confidence:1, evidence:{ state:'detected', limit:'nodes', value:pre.nodes, max:L.svgMaxNodes },
          title:`SVG con muchísimos elementos (${imgNum(pre.nodes)}): estructura no revisada`, basic:'El SVG tiene tantos elementos que no se ha revisado su estructura; solo se han hecho búsquedas de texto.', eli5:'Es como un plano con miles de piezas: por seguridad solo se han buscado palabras clave.',
          desc:`Se ha superado el límite de ${imgNum(L.svgMaxNodes)} elementos. No se recorrió la estructura; solo se aplicaron búsquedas por patrones de texto. Los mapas o ilustraciones muy detalladas pueden ser así de grandes de forma legítima.` });
    }
    if(pre.unterminated){
      return skip('unavailable', 'XML incompleto (una etiqueta, comentario o sección queda sin cerrar)',
        { sev:'low', dim:'threat', id:'file.svg_xml_malformed', confidence:1, evidence:{ state:'detected', reason:'unterminated' },
          title:'SVG con XML mal formado o incompleto', basic:'El archivo no es un XML válido, así que su estructura no se ha podido revisar.', eli5:'Es como un texto con frases cortadas a medias: se pueden buscar palabras, pero no leerlo bien.',
          desc:'Hay una etiqueta, un comentario o una sección sin cerrar. No se pudo interpretar la estructura; solo se aplicaron búsquedas por patrones de texto, así que no se puede afirmar que se haya revisado todo el SVG. Un XML roto puede ser un archivo dañado o generado sin cuidado; con estos datos no se puede saber más.' });
    }

    const doc = new DOMParser().parseFromString(text, 'image/svg+xml');
    const perr = doc.getElementsByTagName('parsererror')[0];
    if(perr || !doc.documentElement){
      const msg = svgSample(perr ? perr.textContent : 'sin elemento raíz', 140);
      return skip('unavailable', 'XML mal formado: ' + msg, { sev:'low', dim:'threat', id:'file.svg_xml_malformed', confidence:1, evidence:{ state:'detected', parserMessage:msg },
        title:'SVG con XML mal formado', basic:'El archivo no es un XML válido, así que su estructura no se ha podido revisar.', eli5:'Es como un texto con frases cortadas a medias: se pueden buscar palabras, pero no leerlo bien.',
        desc:`El analizador XML no pudo interpretarlo (${msg}). Solo se aplicaron búsquedas por patrones de texto; no se puede afirmar que se haya revisado todo el SVG. Un XML roto puede ser un archivo dañado o generado sin cuidado; con estos datos no se puede saber más.` });
    }
    const root = doc.documentElement;
    if(root.localName.toLowerCase() !== 'svg'){
      res.extraFindings.push({ sev:'low', dim:'threat', id:'file.svg_no_svg_namespace', confidence:1, evidence:{ state:'detected', root:root.localName },
        title:'El elemento raíz no es <svg>', basic:'El archivo dice ser un SVG pero su elemento principal es otro.', eli5:'Es como un sobre con el remite de una empresa y dentro una carta de otra.',
        desc:`El elemento raíz es <${svgSample(root.localName,40)}>. Se recorrió igualmente lo que contiene, pero no es un SVG estándar.` });
    } else if(root.namespaceURI !== SVG_NS){
      res.extraFindings.push({ sev:'low', dim:'threat', id:'file.svg_no_svg_namespace', confidence:1, evidence:{ state:'detected', namespace:root.namespaceURI || null },
        title:'El SVG no declara el espacio de nombres estándar', basic:'Al SVG le falta la declaración técnica que lo identifica como tal; muchos programas no lo mostrarían como imagen.', eli5:'Es como un documento sin membrete oficial.',
        desc:'El elemento <svg> no lleva xmlns="http://www.w3.org/2000/svg". Se recorrió igualmente su estructura. Puede ser un archivo mal generado.' });
    }

    const add = (id, item)=>{ if(!res.detections.has(id)) res.detections.set(id, []); const arr = res.detections.get(id); if(arr.length < 8) arr.push(item); };
    const unknownEls = new Set(), foreignNs = new Set(), blockedSeen = new Set();
    let truncatedAttrs = false, hitNodeCap = false, nestedSvgData = 0;
    const stack = [{ el:root, depth:1, parent:null }];
    const pathOf = e=>{ const names = []; for(let p = e; p && names.length < 6; p = p.parent) names.unshift(p.el.localName); return (e.depth > names.length ? '… > ' : '') + names.join(' > '); };
    const checkCss = (css, where)=>{
      const c = String(css).slice(0, 200000);
      if(/@import\b/i.test(c)) add('file.svg_css_import', { path:where, element:'style', sample:'@import' });
      const re = /url\(\s*(["']?)\s*([^"')]*)/gi; let m, guard = 0;
      while((m = re.exec(c)) && guard++ < 200){
        const k = svgClassifyUri(m[2]);
        if(k.kind === 'script') add('file.svg_css_url_javascript', { path:where, element:'style', sample:svgSample(m[2]) });
        else if(k.kind === 'external'){ add('file.svg_css_url_external', { path:where, element:'style', sample:svgSample(m[2]) }); if(/^https?:/.test(k.n)) res.urls.add(String(m[2]).trim()); }
      }
    };
    while(stack.length){
      const cur = stack.pop(), el = cur.el;
      res.coverage.stats.elements++;
      if(cur.depth > res.coverage.stats.maxDepth) res.coverage.stats.maxDepth = cur.depth;
      if(res.coverage.stats.elements > L.svgMaxNodes){ hitNodeCap = true; break; }
      const local = el.localName.toLowerCase(), ns = el.namespaceURI;
      const here = pathOf(cur);
      if(SVG_BLOCKED_ELEMENTS[local]){
        blockedSeen.add(local);
        add(SVG_BLOCKED_ELEMENTS[local], { path:here, element:local, sample:'<' + svgSample(el.tagName, 30) + '>' });
      } else if(ns && SVG_KNOWN_EDITOR_NS.has(ns)){ /* metadatos de editores conocidos (Inkscape, Illustrator…): no se marcan */ }
      else if(!ns || ns === SVG_NS){ if(!SVG_ALLOWED_ELEMENTS.has(local)) unknownEls.add(local); }
      else if(ns === 'http://www.w3.org/1999/xhtml'){ /* HTML dentro de foreignObject: ya marcado por foreignObject */ }
      else { foreignNs.add(ns); }
      const attrs = el.attributes; const nAttr = Math.min(attrs.length, L.svgMaxAttrsPerNode);
      if(attrs.length > L.svgMaxAttrsPerNode) truncatedAttrs = true;
      let animTarget = null;
      if(local === 'set' || local === 'animate' || local === 'animatetransform' || local === 'animatemotion'){
        animTarget = String(el.getAttribute('attributeName') || '').toLowerCase().replace(/^.*:/,'');
      }
      for(let i = 0; i < nAttr; i++){
        const a = attrs[i], aLocal = a.localName.toLowerCase(), val = a.value;
        if(/^on[a-z]+$/.test(aLocal) && !a.namespaceURI){ add('file.svg_event_handler', { path:here, element:local, attribute:a.name, sample:svgSample(val) }); continue; }
        if(aLocal === 'style'){ checkCss(val, here + ' [style]'); continue; }
        if(aLocal === 'href' || aLocal === 'src' || aLocal === 'data' || aLocal === 'action' || aLocal === 'formaction'){
          const k = svgClassifyUri(val);
          if(k.kind === 'script') add('file.svg_javascript_uri', { path:here, element:local, attribute:a.name, sample:svgSample(val) });
          else if(k.kind === 'data'){
            if(!SVG_SAFE_DATA_MIMES.has(k.mime)) res.riskyDataMimes.add(k.mime);
            if(k.mime === 'image/svg+xml') nestedSvgData++;
          } else if(k.kind === 'external' || k.kind === 'other_scheme'){
            if(/^https?:/.test(k.n) || k.n.startsWith('//')) res.urls.add(String(val).trim().startsWith('//') ? 'https:' + String(val).trim() : String(val).trim());
            if(local === 'use') add('file.svg_use_external', { path:here, element:local, attribute:a.name, sample:svgSample(val) });
            else if(local === 'image' || local === 'feimage') add('file.svg_image_external', { path:here, element:local, attribute:a.name, sample:svgSample(val) });
            else if(local !== 'a' && !SVG_BLOCKED_ELEMENTS[local]) add('file.svg_external_reference', { path:here, element:local, attribute:a.name, sample:svgSample(val) });
          }
        }
        if(animTarget !== null && (aLocal === 'to' || aLocal === 'values' || aLocal === 'from' || aLocal === 'by') && (animTarget === 'href' || /^on/.test(animTarget))){
          const danger = svgClassifyUri(String(val).split(';')[0]).kind === 'script' || /^on/.test(animTarget);
          add('file.svg_animation_href_target', { path:here, element:local, attribute:a.name, sample:svgSample(animTarget + ' → ' + val), dangerous:danger });
        }
      }
      if(local === 'style') checkCss(el.textContent || '', here);
      if(res.coverage.stats.elements + stack.length < L.svgMaxNodes){
        for(let c = el.lastElementChild; c; c = c.previousElementSibling) stack.push({ el:c, depth:cur.depth + 1, parent:cur });
      } else hitNodeCap = true;
    }
    // Hallazgos solo estructurales (los que tienen equivalente regex se fusionan en analyzeSvgContent).
    if(res.detections.has('file.svg_animation_href_target')){
      const ev = res.detections.get('file.svg_animation_href_target'); const danger = ev.some(e=>e.dangerous);
      res.extraFindings.push({ sev: danger ? 'high' : 'med', dim:'threat', id:'file.svg_animation_href_target', confidence:0.9,
        evidence:{ state:'detected', sources:['structure'], locations:ev.map(e=>e.path), samples:ev.map(e=>e.sample), inference:'el destino de un enlace o un evento cambia por animación' },
        title:'Animación que modifica un enlace o un evento del SVG', basic:'El SVG usa una animación para cambiar a dónde apunta un enlace o qué evento se dispara, un truco que se usa para esquivar los filtros de texto.', eli5:'Es como un letrero que cambia solo su flecha después de que lo hayas revisado.',
        desc:`Detectado: ${ev.map(e=>`<${e.element}> en ${e.path} (${e.sample})`).join('; ')}. Inferencia (no comprobada): puede redirigir un enlace o activar código al interactuar con la imagen. Vigía no la ejecuta.` });
    }
    if(res.detections.has('file.svg_active_content_element')){
      const ev = res.detections.get('file.svg_active_content_element');
      res.extraFindings.push({ sev:'med', dim:'threat', id:'file.svg_active_content_element', confidence:0.9,
        evidence:{ state:'detected', sources:['structure'], locations:ev.map(e=>e.path), elements:[...new Set(ev.map(e=>e.element))], inference:'puede cargar o incrustar contenido externo o activo' },
        title:`Elemento(s) que pueden incrustar contenido externo o activo: ${[...new Set(ev.map(e=>'<' + e.element + '>'))].join(', ')}`, basic:'El SVG incluye elementos de página web o de plugins que no forman parte de un dibujo normal.', eli5:'Un dibujo debería ser solo un dibujo; esto es como si llevara pegado un pequeño programa o una ventana a otra página.',
        desc:`Detectado: ${ev.map(e=>`${e.sample} en ${e.path}`).join('; ')}. Inferencia (no comprobada): según dónde se abra, podría cargar contenido externo o ejecutar algo. Vigía no lo abre ni lo ejecuta.` });
    }
    if(res.detections.has('file.svg_external_reference')){
      const ev = res.detections.get('file.svg_external_reference');
      res.extraFindings.push({ sev:'low', dim:'threat', id:'file.svg_external_reference', confidence:0.7,
        evidence:{ state:'detected', sources:['structure'], locations:ev.map(e=>e.path), samples:ev.map(e=>e.sample), inference:'el SVG depende de un recurso externo' },
        title:'El SVG hace referencia a un recurso externo', basic:'Una parte del SVG apunta a algo fuera del propio archivo.', eli5:'Es como una receta que dice "ver otro libro" para completarse.',
        desc:`Detectado: ${ev.map(e=>`<${e.element}> ${e.attribute}=${e.sample} (${e.path})`).join('; ')}. Vigía no descarga ni abre esas referencias.` });
    }
    if(unknownEls.size || foreignNs.size){
      const list = [...unknownEls].slice(0,10);
      res.extraFindings.push({ sev:'low', dim:'threat', id:'file.svg_unrecognized_elements', confidence:0.5,
        evidence:{ state:'detected', sources:['structure'], elements:list, foreignNamespaces:[...foreignNs].slice(0,5), inference:'contenido fuera de la lista de elementos habituales' },
        title:'Elementos fuera de la lista habitual de un dibujo SVG', basic:'El SVG incluye elementos poco comunes que no son de dibujo.', eli5:'Es como encontrar herramientas de albañil en una caja de lápices de colores: puede tener explicación, pero merece un vistazo.',
        desc:`Detectado: ${list.length ? 'elementos ' + list.map(x=>'<' + svgSample(x,30) + '>').join(', ') : ''}${list.length && foreignNs.size ? '; ' : ''}${foreignNs.size ? 'espacios de nombres no reconocidos: ' + [...foreignNs].slice(0,5).map(x=>svgSample(x,80)).join(', ') : ''}. Es habitual con herramientas de dibujo o extensiones; por sí solo no indica nada malicioso. La lista de elementos permitidos es la de SVG estándar más los metadatos de editores conocidos.` });
    }
    // Cobertura
    cov.inspected = [`${imgNum(res.coverage.stats.elements)} elemento(s) recorridos, profundidad máxima ${res.coverage.stats.maxDepth}`, 'elementos activos o externos (script, foreignObject, iframe, object…), también con prefijos de espacio de nombres', 'atributos de evento on*, enlaces (href) y esquemas javascript:/data:/externos', 'contenido de <style> y atributos style (por patrones)'];
    const notes = [];
    if(hitNodeCap){ notes.push(`se alcanzó el límite de ${imgNum(L.svgMaxNodes)} elementos: parte del SVG no se recorrió`); cov.notInspected.push('Parte de los elementos del SVG (límite de elementos alcanzado).'); }
    if(truncatedAttrs){ notes.push(`algún elemento tiene más de ${L.svgMaxAttrsPerNode} atributos: solo se revisaron los primeros`); cov.notInspected.push(`Atributos por encima de ${L.svgMaxAttrsPerNode} en algún elemento.`); }
    if(nestedSvgData){ notes.push(`${nestedSvgData} SVG anidado(s) en data: URI sin recorrer`); cov.notInspected.push('SVG anidados dentro de data: URI (no se recorren).'); }
    cov.state = notes.length ? 'partial' : 'complete';
    cov.reason = notes.join('; ');
    res.coverage.nestedSvgData = nestedSvgData;
  }catch(err){
    cov.state = 'unavailable'; cov.reason = 'error interno controlado al recorrer el SVG (' + svgSample(err && err.message, 80) + ')';
  }
  return res;
}

/* ---------------- IMG-R3: posibles indicios de esteganografía (sospecha heurística) ----------------
   Solo comprobaciones fiables a nivel de BYTES, sin decodificar píxeles:
     H1  datos tras el final estructural de la imagen (JPEG/PNG/GIF, y BMP/WebP por su tamaño declarado), con su
         entropía y composición medidas.
     H2  cargas con aspecto de base64/hexadecimal en chunks de texto PNG o comentarios (COM) JPEG.
   NO se hace (requiere decodificar píxeles): análisis de bits menos significativos (LSB), estadística de píxeles,
   esteganografía en el dominio de la frecuencia (DCT) ni ruido de sensor. Se declara en la cobertura.
   Regla del parche: cada indicio es SOLO una "sospecha heurística" (gravedad baja, nunca alta por sí sola), nunca
   "esteganografía confirmada", y explica la señal y sus falsos positivos. */
const IMG_STEGO_NO_HINTS_TEXT = 'No se han observado indicios en las comprobaciones realizadas. Esto no descarta esteganografía ni contenido malicioso oculto o no detectable por este análisis.';
const IMG_STEGO_RELATED_EXISTING = ['file.jpeg_trailing_data','file.png_trailing_data','file.gif_trailing_data','file.png_unknown_chunks','file.png_anomalous_chunk_size','file.polyglot_zip_embedded','file.polyglot_pe_embedded','file.polyglot_script_tag_embedded','file.polyglot_php_embedded'];

function imgRegionStats(bytes, start, end){
  const e = Math.min(end, start + 2*1024*1024), n = e - start;
  if(n <= 0) return { length:0, sampled:0, entropy:0, zeroRatio:0, printableRatio:0 };
  const counts = new Uint32Array(256);
  for(let i = start; i < e; i++) counts[bytes[i]]++;
  let h = 0, printable = 0;
  for(let v = 0; v < 256; v++){ const c = counts[v]; if(!c) continue; const p = c/n; h -= p*Math.log2(p); if((v >= 32 && v <= 126) || v === 9 || v === 10 || v === 13) printable += c; }
  return { length:end - start, sampled:n, entropy:h, zeroRatio:counts[0]/n, printableRatio:printable/n };
}
function imgTrailingRegion(bytes, type){
  try{
    if(type === 'JPEG'){
      let pos = 0, lastEnd = null;
      while(pos + 1 < bytes.length && bytes[pos] === 0xFF && bytes[pos+1] === 0xD8){ const end = parseJpegImageEnd(bytes, pos); if(end === null) break; lastEnd = end; pos = end; }
      return lastEnd === null ? { status:'unknown', reason:'no se pudo recorrer la estructura JPEG hasta su fin' } : { status:'ok', start:lastEnd, min:24 };
    }
    if(type === 'PNG'){
      const { chunks, endPos } = parsePngChunks(bytes);
      return (chunks.length && chunks[chunks.length-1].type === 'IEND') ? { status:'ok', start:endPos, min:8 } : { status:'unknown', reason:'el PNG no termina en un bloque IEND' };
    }
    if(type === 'GIF'){
      const t = findLastSequence(bytes, [0x3B]);
      return t === -1 ? { status:'unknown', reason:'no se encontró el byte de fin del GIF' } : { status:'ok', start:t+1, min:24 };
    }
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if(type === 'BMP'){
      const declared = bytes.length >= 6 ? dv.getUint32(2,true) : 0;
      return (declared >= 54 && declared <= bytes.length) ? { status:'ok', start:declared, min:16 } : { status:'unknown', reason:'el tamaño declarado en la cabecera BMP no es fiable' };
    }
    if(type === 'WEBP'){
      const declared = bytes.length >= 8 ? dv.getUint32(4,true) + 8 : 0;
      return (declared >= 12 && declared <= bytes.length) ? { status:'ok', start:declared + (declared % 2), min:16 } : { status:'unknown', reason:'el tamaño declarado en la cabecera WebP no es fiable' };
    }
  }catch(_){ /* se informa como desconocido */ }
  return { status:'unknown', reason:'formato sin comprobación de datos finales' };
}
function imgLooksEncoded(bytes, start, end){
  const n = Math.min(end - start, 65536); if(n < 256) return null;
  let b64 = 0, hex = 0, spaces = 0;
  for(let i = start; i < start + n; i++){
    const c = bytes[i];
    if((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47 || c === 61 || c === 10 || c === 13) b64++;
    if((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102) || c === 10 || c === 13) hex++;
    if(c === 32) spaces++;
  }
  if(hex/n >= 0.98) return { kind:'hexadecimal', ratio:hex/n };
  if(b64/n >= 0.97 && spaces/n < 0.02) return { kind:'base64', ratio:b64/n };
  return null;
}
function imgStegoDesc(measured, why, falsePos){
  return `Qué se ha medido: ${measured} Por qué podría ser un indicio: ${why} Falsos positivos posibles: ${falsePos} Qué NO significa: es una sospecha heurística, no una detección concluyente; no confirma esteganografía ni permite inferir intención maliciosa.`;
}

/* Devuelve { state:'complete'|'partial'|'unavailable', hints:[finding], checksRun:[], checksNotRun:[], limitation:'' } */
function analyzeStegoHints(bytes, type){
  const out = { state:'unavailable', hints:[], checksRun:[], checksNotRun:['Análisis de bits menos significativos (LSB) y estadística de píxeles (requiere decodificar la imagen).','Esteganografía en el dominio de la frecuencia (DCT/JPEG) y ruido de sensor.'], limitation:'' };
  if(!IMG_RASTER_TYPES.includes(type)){
    out.limitation = type === 'SVG' ? 'Las comprobaciones de indicios se hacen sobre imágenes de mapa de bits (JPG, PNG, GIF, BMP, WEBP); no se aplican a un SVG.' : 'El archivo no se ha reconocido como una imagen de mapa de bits soportada.';
    return out;
  }
  const reasons = [];
  const tr = imgTrailingRegion(bytes, type);
  if(tr.status === 'ok'){
    out.checksRun.push('Datos añadidos tras el final estructural de la imagen (con su entropía y composición).');
    const len = bytes.length - tr.start;
    if(len > tr.min){
      const st = imgRegionStats(bytes, tr.start, bytes.length);
      const zeroPad = st.zeroRatio >= 0.95, compressed = st.entropy >= 7.5 && len >= 64, textual = st.printableRatio >= 0.9;
      const kind = zeroPad ? 'relleno de ceros (suele ser inocuo)' : compressed ? 'datos con aspecto comprimido o cifrado (entropía alta)' : textual ? 'texto legible' : 'contenido binario mixto';
      if(!zeroPad){
        out.hints.push({ sev:'low', dim:'threat', id:'image.stego_hint_trailing_data', confidence:0.35, evidenceGroup:'img_trailing_data',
          evidence:{ state:'detected', heuristic:true, inference:'possible_hidden_data', measured:{ trailingBytes:len, entropyBitsPerByte:Number(st.entropy.toFixed(2)), zeroRatio:Number(st.zeroRatio.toFixed(2)), printableRatio:Number(st.printableRatio.toFixed(2)), sampledBytes:st.sampled, contentKind:kind } },
          title:'Posible indicio (sospecha heurística): datos adicionales al final de la imagen',
          basic:'Al final del archivo hay datos que no forman parte de la imagen. Podría ser contenido oculto, pero también es habitual en fotos de cámaras y móviles.',
          eli5:'Es como una postal con algo pegado por detrás. Puede ser una nota inocente (información de la cámara) o algo escondido: con estos datos no se puede saber cuál.',
          desc:imgStegoDesc(`${imgNum(len)} bytes tras el final de la imagen; entropía ${st.entropy.toFixed(2)} bits por byte${st.sampled < len ? ` (medida sobre los primeros ${imgNum(st.sampled)} bytes)` : ''}; ${Math.round(st.printableRatio*100)} % de bytes legibles; contenido: ${kind}.`,
            'las herramientas de ocultación simples añaden su carga después del final; una entropía alta encaja con datos comprimidos o cifrados.',
            'fotos con vídeo asociado (Motion Photo), mapas de ganancia HDR, miniaturas o metadatos de cámara, y archivos guardados por editores con datos propios.') });
      } else out.checksRun.push('(Los datos finales son relleno de ceros: no se considera indicio.)');
    }
  } else { reasons.push(tr.reason); out.checksRun.push('Datos tras el final de la imagen: NO se pudieron comprobar (' + tr.reason + ').'); }

  if(type === 'PNG'){
    try{
      const { chunks } = parsePngChunks(bytes); let done = 0;
      out.checksRun.push('Cargas con aspecto de base64/hexadecimal en bloques de texto PNG.');
      for(const c of chunks){
        if((c.type !== 'tEXt' && c.type !== 'iTXt') || c.length < 256) continue;
        let z = c.dataOffset; while(z < c.dataOffset + Math.min(c.length,80) && bytes[z] !== 0) z++;
        const keyword = String.fromCharCode(...bytes.subarray(c.dataOffset, z));
        if(/^Raw profile type/i.test(keyword)) continue; // ImageMagick guarda EXIF/ICC en hexadecimal a propósito
        const enc = imgLooksEncoded(bytes, z + 1, c.dataOffset + c.length);
        if(enc && done++ < 3){
          out.hints.push({ sev:'low', dim:'threat', id:'image.stego_hint_encoded_metadata', confidence:0.3,
            evidence:{ state:'detected', heuristic:true, inference:'possible_hidden_data', measured:{ chunkType:c.type, keyword:svgSample(keyword,40), payloadBytes:c.length, looksLike:enc.kind, ratio:Number(enc.ratio.toFixed(3)) } },
            title:'Posible indicio (sospecha heurística): bloque de texto con aspecto de datos codificados',
            basic:'Un bloque de texto de la imagen parece contener datos codificados en lugar de texto normal.', eli5:'Es como una nota de la imagen escrita en un código en vez de en palabras: puede ser inocente (una miniatura o un perfil) o un mensaje oculto.',
            desc:imgStegoDesc(`un bloque ${c.type} (palabra clave "${svgSample(keyword,40)}") de ${imgNum(c.length)} bytes tiene un ${Math.round(enc.ratio*100)} % de caracteres compatibles con ${enc.kind}.`,
              'codificar en base64 o hexadecimal es una forma común de esconder datos dentro de texto de metadatos.',
              'algunas aplicaciones guardan miniaturas, perfiles de color o configuraciones codificadas en estos bloques.') });
        }
      }
    }catch(_){ reasons.push('no se pudieron recorrer los bloques del PNG'); }
  } else if(type === 'JPEG'){
    try{
      out.checksRun.push('Cargas con aspecto de base64/hexadecimal en comentarios (COM) JPEG.');
      let pos = 2, done = 0;
      while(pos + 3 < bytes.length && bytes[pos] === 0xFF){
        while(pos < bytes.length && bytes[pos] === 0xFF) pos++;
        const marker = bytes[pos]; pos++;
        if(marker === 0xD8 || marker === 0x01 || (marker >= 0xD0 && marker <= 0xD7)) continue;
        if(marker === 0xD9 || marker === 0xDA || pos + 1 >= bytes.length) break;
        const segLen = (bytes[pos] << 8) | bytes[pos+1]; if(segLen < 2) break;
        if(marker === 0xFE && segLen - 2 >= 256 && done < 3){
          const enc = imgLooksEncoded(bytes, pos + 2, Math.min(pos + segLen, bytes.length));
          if(enc){ done++;
            out.hints.push({ sev:'low', dim:'threat', id:'image.stego_hint_encoded_metadata', confidence:0.3,
              evidence:{ state:'detected', heuristic:true, inference:'possible_hidden_data', measured:{ segment:'COM', payloadBytes:segLen-2, looksLike:enc.kind, ratio:Number(enc.ratio.toFixed(3)) } },
              title:'Posible indicio (sospecha heurística): comentario de la imagen con aspecto de datos codificados',
              basic:'El comentario de la imagen parece contener datos codificados en lugar de texto normal.', eli5:'Es como una nota dentro de la foto escrita en clave en vez de en palabras.',
              desc:imgStegoDesc(`un comentario JPEG de ${imgNum(segLen-2)} bytes tiene un ${Math.round(enc.ratio*100)} % de caracteres compatibles con ${enc.kind}.`,
                'esconder datos codificados en comentarios es una técnica sencilla de ocultación.', 'algunos programas guardan configuraciones o firmas en comentarios largos.') });
          }
        }
        pos += segLen;
      }
    }catch(_){ reasons.push('no se pudieron recorrer los segmentos del JPEG'); }
  }
  out.state = reasons.length ? 'partial' : 'complete';
  out.limitation = reasons.join('; ');
  return out;
}

/* ---------------- Cobertura y presentación (IMG-R1/R2/R3) ---------------- */
const IMG_COVERAGE_LABEL = { complete:'completa (dentro de los límites)', partial:'parcial', unavailable:'no disponible' };
function buildImageCoverage(ctx){
  const { sig, limits, svg, stego, sizeBytes, blocked } = ctx;
  const L = IMG_LIMITS, rows = [];
  let limText;
  if(limits.state === 'exceeded') limText = 'Superado: ' + limits.exceeded.map(e=>e.limit === 'file_size' ? `tamaño del archivo (${imgMb(e.value)} MB, máximo ${imgMb(e.max)} MB)` : e.limit === 'side' ? `lado de ${imgNum(e.value)} px (máximo ${imgNum(e.max)})` : e.limit === 'pixels' ? `${imgNum(e.value)} píxeles (máximo ${imgNum(e.max)})` : `memoria estimada ${imgMb(e.value)} MB (máximo ${imgMb(e.max)} MB)`).join('; ') + '. No se ha decodificado la imagen.';
  else if(limits.state === 'unavailable') limText = `No verificado: ${limits.reason}. No se ha decodificado la imagen.`;
  else if(limits.dims && limits.dims.status === 'known') limText = `Dentro de los límites: ${imgNum(limits.dims.width)} × ${imgNum(limits.dims.height)} px (${imgNum(Math.round(limits.pixels/1e6*10)/10)} MP), memoria estimada ${imgMb(limits.estimatedBytes)} MB, archivo ${imgMb(sizeBytes)} MB. Dimensiones leídas de la cabecera, sin decodificar.`;
  else limText = `Archivo de ${imgMb(sizeBytes)} MB, dentro del límite de tamaño (${imgMb(L.maxFileBytes)} MB). Las dimensiones no se comprueban para este tipo de archivo.`;
  rows.push(['Límites de seguridad', limText]);
  rows.push(['Formato detectado', sig ? sig.label : 'No leído']);
  let structState, structText, inspected = [], notInspected = [];
  if(blocked){ structState = 'unavailable'; structText = 'No se ha analizado la estructura: se superó un límite de seguridad.'; notInspected = ['Todo el contenido del archivo.']; }
  else if(svg){
    structState = svg.state; structText = `${IMG_COVERAGE_LABEL[svg.state] || svg.state}${svg.reason ? ' — ' + svg.reason : ''}`;
    inspected = svg.inspected.slice(); notInspected = svg.notInspected.slice();
    if(svg.state !== 'complete') inspected.unshift('Búsquedas por patrones de texto sobre todo el archivo (complemento, no una revisión estructural).');
  } else {
    structState = 'partial';
    const byType = {
      JPEG:[['estructura de segmentos hasta el fin de la imagen','metadatos EXIF (GPS)','firmas de archivos incrustados','datos añadidos tras el final'],['Los píxeles: la imagen no se decodifica.','El contenido de los segmentos que no son EXIF (perfiles de color, XMP…).']],
      PNG:[['estructura de bloques (chunks) y cabecera IHDR','datos tras el bloque IEND','firmas de archivos incrustados'],['Los datos de píxeles (IDAT): no se decodifican.','El contenido interno de los bloques de texto (salvo la comprobación de datos codificados).']],
      GIF:[['byte de fin y datos tras el final','firmas de archivos incrustados'],['Los fotogramas y los bloques de extensión (comentarios, aplicación).']],
      BMP:[['firmas de archivos incrustados','datos tras el tamaño declarado'],['La estructura interna del formato y los píxeles.']],
      WEBP:[['firmas de archivos incrustados','datos tras el tamaño declarado'],['La estructura interna del formato y los píxeles.']],
    }[sig && sig.type];
    if(byType){ inspected = byType[0]; notInspected = byType[1]; structText = 'Parcial: se revisa la estructura y el final del archivo, no los píxeles.'; }
    else { structText = 'Parcial: el archivo no se reconoce como una imagen soportada; solo se comprobó su tipo real.'; inspected = ['tipo real del archivo frente a su extensión']; notInspected = ['El contenido interno.']; }
  }
  rows.push(['Estructura', structText]);
  const stText = stego.state === 'unavailable' ? 'No disponible: ' + (stego.limitation || 'no aplicable') : stego.state === 'partial' ? 'Parcial: ' + stego.limitation : 'Comprobaciones a nivel de bytes realizadas (no incluyen análisis de píxeles).';
  rows.push(['Indicios de esteganografía', stText]);
  notInspected = notInspected.concat(stego.checksNotRun || []);
  return { rows, inspected, notInspected, structure:{ state:structState }, summaryText: rows.map(r=>r[0] + ': ' + r[1]).join(' | ') };
}
function buildBlockedImageResult(file, limits){
  // v204-01: 'unavailable' usa su propio hallazgo (cabecera no verificable), distinto del de 'exceeded'
  // (límite superado). Ambos casos bloquean la lectura completa y la decodificación por igual.
  const finding = limits.state === 'unavailable' ? buildImageDimsUnavailableFinding(limits) : buildImageLimitFinding(limits);
  const sig = limits.sig || { label:'No leído', type:'UNKNOWN' };
  const blockReason = limits.state === 'unavailable' ? 'las dimensiones/cabecera de la imagen no se pudieron validar con seguridad' : 'la imagen no se ha analizado porque superó un límite de seguridad';
  const stego = { state:'unavailable', hints:[], checksRun:[], checksNotRun:['Análisis de bits menos significativos (LSB) y estadística de píxeles (requiere decodificar la imagen).','Esteganografía en el dominio de la frecuencia (DCT/JPEG) y ruido de sensor.'], limitation: blockReason };
  return { blocked:true, findings:[finding], urls:[], sig, sizeKB:(file.size/1024).toFixed(1), limits, stego,
    coverage: buildImageCoverage({ sig, limits, svg:null, stego, sizeBytes:file.size, blocked:true }) };
}
function renderImageCoverageBlock(res){
  const c = res && res.coverage; if(!c) return '';
  const rows = c.rows.map(([k,v])=>`<div class="hdr-row"><span class="hdr-name">${escapeHtml(k)}</span><span class="hdr-val">${escapeHtml(v)}</span></div>`).join('');
  const list = arr => arr.map(escapeHtml).join('; ');
  return `<div class="result-block" data-img-coverage="${escapeHtml(c.structure.state)}"><h3>Qué se ha revisado y qué no</h3>
    <div class="headers-table">${rows}</div>
    ${c.inspected.length ? `<p class="hint vg-mt-2"><b>Revisado:</b> ${list(c.inspected)}.</p>` : ''}
    ${c.notInspected.length ? `<p class="hint vg-mt-1-5"><b>No revisado:</b> ${list(c.notInspected)}</p>` : ''}
    <p class="hint vg-mt-1-5">Vigía no abre ni ejecuta el archivo y no afirma que esté libre de malware: solo informa de lo que ha podido comprobar.</p></div>`;
}
function renderImageStegoBlock(res){
  if(!res || !res.stego) return '';
  const st = res.stego;
  const hints = st.hints || [];
  const related = (res.findings || []).filter(f=>IMG_STEGO_RELATED_EXISTING.includes(f.id));
  const head = '<h3>Posibles indicios de esteganografía (sospecha heurística)</h3>';
  if(!hints.length && !related.length){
    let msg;
    if(st.state === 'unavailable') msg = `No se han realizado comprobaciones de esteganografía para este archivo (${st.limitation || 'no aplicable'}). Esto no descarta esteganografía ni contenido malicioso oculto o no detectable por este análisis.`;
    else msg = IMG_STEGO_NO_HINTS_TEXT + (st.state === 'partial' ? ` Además, alguna comprobación fue parcial: ${st.limitation}.` : '');
    return `<div class="result-block" data-img-stego="${st.state === 'unavailable' ? 'unavailable' : 'none'}">${head}<p>${escapeHtml(msg)}</p></div>`;
  }
  const items = hints.map(h=>`<li><b>${escapeHtml(h.title)}</b></li>`).join('') + related.map(f=>`<li>${escapeHtml(f.title)} <span class="hint">(hallazgo ya listado arriba)</span></li>`).join('');
  return `<div class="result-block" data-img-stego="hints">${head}<ul style="margin:6px 0 6px 18px;">${items}</ul>
    <p class="hint">Son sospechas heurísticas: pueden ser falsos positivos y no confirman esteganografía ni intención maliciosa. Los detalles y los falsos positivos posibles están en cada hallazgo. La ausencia de otros indicios no descarta esteganografía ni contenido malicioso oculto o no detectable por este análisis.</p></div>`;
}

/* =========================================================================
   v206 FASE 5 — OCR OPCIONAL EN EL ANALIZADOR DE IMÁGENES (V206-07).
   Imagen → validación estructural (analyzeImageFile, ya existente) → OCR (opt-in) → texto → motores EXISTENTES:
     SMS (URLs, premium, tarjeta+Luhn/BIN, cadenas de acción, Unicode/BIDI), teléfono (analyzePhoneNumber), marca (extractBrandTag +
     checkDomainBrandCorrelation) y los extractores nuevos de IBAN (mod 97), correos e instrucciones de acción.
   · El OCR es OPT-IN: descarga el motor la primera vez y consume CPU; nunca se ejecuta por defecto.
   · Texto reconocido ≠ texto real: puede haber confusiones (0/O, 1/l/I, rn/m). Se declara siempre y se advierte de verificar a mano.
   · «No se pudo leer texto» NUNCA equivale a «sin riesgo». Nada del texto se ejecuta ni se abre.
   ========================================================================= */
let ocrEngineOverride = null; // inyección de motor OCR (pruebas u otros motores): async (imagen) => ({ text, confidence })
function setOcrEngineOverride(fn){ ocrEngineOverride = typeof fn === 'function' ? fn : null; }
async function ocrImageToText(file, opts){
  opts = opts || {}; const run = opts.run || {};
  if(/svg/i.test(file.type || '') || /\.svg$/i.test(file.name || '')){ const e = new Error('Los SVG son código, no píxeles: no se aplica OCR (se analizan como texto en su propio análisis).'); e.ocrErrorType = 'unsupported'; throw e; }
  const bitmap = await validateAndDecodeOcrImage(file); const prepared = preprocessOcrImage(bitmap) || file; try{ bitmap.close(); }catch(_){ /* nada */ }
  if(ocrEngineOverride){ const r = await ocrEngineOverride(prepared); return { text:String(r && r.text || '').slice(0, 50000), confidence: r && r.confidence != null ? Number(r.confidence) : null, engine:'override' }; }
  await ensureTesseract(); let worker = null, timer = null;
  try{
    worker = await Tesseract.createWorker('spa+eng', Tesseract.OEM.LSTM_ONLY, { ...ocrWorkerOptions(), logger: opts.onProgress ? (m => { try{ opts.onProgress(m); }catch(_){ /* nada */ } }) : undefined });
    if(typeof run.onWorker === 'function') run.onWorker(worker);   // v234: la ejecución puede terminar el worker al cancelar
    timer = setTimeout(() => { run.timedOut = true; if(worker) worker.terminate().catch(() => {}); }, OCR_TIMEOUT_MS);
    const { data } = await worker.recognize(prepared); return { text:String(data.text || '').slice(0, 50000), confidence: data.confidence != null ? Number(data.confidence) : null, engine:'tesseract' };
  } finally { if(timer) clearTimeout(timer); if(worker){ try{ await worker.terminate(); }catch(_){ /* ya terminado */ } } }
}
const IBAN_LENGTHS = { AD:24, AT:20, BE:16, BG:22, CH:21, CY:28, CZ:24, DE:22, DK:18, EE:20, ES:24, FI:18, FR:27, GB:22, GR:27, HR:21, HU:28, IE:22, IS:26, IT:27, LI:21, LT:20, LU:20, LV:21, MC:27, MT:31, NL:18, NO:15, PL:28, PT:25, RO:24, SE:24, SI:19, SK:24, SM:27, TR:26, UA:29 };
function ibanChecksumOk(iban){ const s = iban.slice(4) + iban.slice(0, 4); let rem = 0; for(const ch of s){ const v = ch >= 'A' && ch <= 'Z' ? String(ch.charCodeAt(0) - 55) : ch; for(const d of v){ rem = (rem * 10 + (d.charCodeAt(0) - 48)) % 97; } } return rem === 1; }
function extractIbans(text){
  const out = []; const re = /\b([A-Z]{2}\d{2}(?:[ \u00A0-]?[A-Z0-9]{2,4}){3,8})\b/g; let m; const seen = new Set();
  while((m = re.exec(text)) !== null && out.length < 10){ const iban = m[1].replace(/[ \u00A0-]/g, '').toUpperCase(); if(seen.has(iban) || iban.length < 15 || iban.length > 34) continue; seen.add(iban); const cc = iban.slice(0, 2); const expect = IBAN_LENGTHS[cc];
    out.push({ iban, country:cc, knownCountry: !!expect, lengthOk: expect ? iban.length === expect : (iban.length >= 15 && iban.length <= 34), checksumOk: ibanChecksumOk(iban), raw:m[1] }); }
  return out;
}
const OCR_ACTIONS = [
  { k:'call', label:'llamar a un número', re:/\b(llam[ae]\w*|ll[aá]menos|contacte|contact us|call (?:us|now|this)|phone us)\b/i },
  { k:'send_code', label:'facilitar un código/clave', re:/\b(env[ií]e|facilite|comparta|indique|d[ií]ctenos|reenv[ií]e|responda con|reply with|send|provide|share)\b[^.\n]{0,40}\b(c[oó]digo|pin|clave|otp|token|contrase[ñn]a|code|password)\b/i },
  { k:'click_link', label:'pulsar/abrir un enlace', re:/\b(pulse|pincha|haga clic|haz clic|acceda|entre en|abra|ingrese a|click|tap|open)\b[^.\n]{0,30}\b(enlace|link|aqu[ií]|here|url|bot[oó]n|button)\b/i },
  { k:'install_app', label:'instalar una aplicación', re:/\b(instale|instala|descargue|descarga|install|download)\b[^.\n]{0,30}\b(app|aplicaci[oó]n|apk|programa|software|actualizaci[oó]n)\b/i },
  { k:'scan_qr', label:'escanear un QR', re:/\b(escanee|escanea|scan)\b[^.\n]{0,20}\b(qr|c[oó]digo)\b/i },
  { k:'transfer_money', label:'transferir o pagar dinero', re:/\b(transfiera|transfiere|ingrese|abone|pague|pagar|realice un (?:pago|ingreso|bizum)|env[ií]e dinero|send money|wire|bizum|gift ?card|tarjeta regalo)\b/i },
  { k:'credentials', label:'dar credenciales o datos personales', re:/\b(contrase[ñn]a|password|usuario|dni|nie|pasaporte|n[uú]mero de (?:tarjeta|cuenta)|datos (?:bancarios|personales)|cvv|cvc|fecha de caducidad)\b/i },
  { k:'reply', label:'responder al mensaje', re:/\b(responda|conteste|reply|escriba)\b[^.\n]{0,25}\b(s[ií]|si|yes|stop|baja|ok)\b/i },
];
const OCR_URGENCY = /\b(urgente|inmediat\w+|ahora mismo|hoy mismo|[uú]ltimo aviso|en las pr[oó]ximas \d+ horas|24 ?h(?:oras)?|48 ?h(?:oras)?|suspendid\w+|bloquead\w+|cancelad\w+|caduca|expira\w*|immediately|within \d+ hours|final notice|suspended|blocked|expires)\b/i;
function analyzeOcrText(text, meta){
  meta = meta || {}; const F = []; const t = String(text || '').slice(0, 20000); const conf = meta.confidence;
  if(String(text || '').length > 20000) F.push({ sev:'low', role:'limitation', dim:'threat', id:'ocr.text_truncated', confidence:1, evidence:{ state:'partial', analyzed_chars:20000, original_chars:String(text).length }, title:'Texto OCR recortado: solo se ha revisado el principio', desc:'El resto del texto reconocido no se ha examinado.' });
  const tag = f => { f.evidence = Object.assign({}, f.evidence, { source:'ocr' }); if(typeof conf === 'number' && conf < 60 && f.confidence !== undefined) f.confidence = Math.min(f.confidence, 0.4); return f; };
  // 1) Motores existentes: SMS (URLs, premium, tarjeta, cadenas de acción, Unicode…) + correlación de marca
  const sms = analyzeSmsText('', t); const smsF = sms.findings.filter(f => !(f.sev === 'ok' && !f.id)); F.push(...smsF.map(f => tag(Object.assign({}, f))));
  let brand = null; try{ brand = extractBrandTag(F); if(!brand){ const bm = classifyBrandMention(t.toLowerCase()); brand = bm && bm.brand ? bm.brand : null; } if(brand) checkDomainBrandCorrelation(null, brand, 'sms', F); }catch(_){ brand = null; }
  const hasChain = F.some(f => f.id && f.id.startsWith('action_chain.')); const urgent = OCR_URGENCY.test(t);
  // 2) Teléfonos (motor existente de teléfono); se excluyen tramos de IBAN/tarjeta para no confundirlos
  const ibans = extractIbans(t); let scrub = t; ibans.forEach(i => { scrub = scrub.split(i.raw).join(' '); }); scrub = scrub.replace(/\b(?:\d[ -]?){13,19}\b/g, ' ');
  const phones = []; { const re = /(?<![\w.])(?:\+|00)\s?\d[\d\s().-]{7,16}\d|(?<![\w.+])\d{3}[\s.-]\d{2,3}[\s.-]\d{2,3}[\s.-]?\d{0,3}(?![\w])/g; let m; while((m = re.exec(scrub)) !== null && phones.length < 5){ const d = m[0].replace(/\D/g, ''); if(d.length >= 9 && d.length <= 15 && !phones.some(p => p.digits === d)) phones.push({ raw:m[0].trim(), digits:d }); } }
  for(const p of phones){ try{ const pf = analyzePhoneNumber(p.raw); for(const f of pf){ if(f.sev === 'ok') continue; F.push(tag(Object.assign({}, f, { title:`Teléfono del texto (${qrMaskIdentifier ? p.raw : p.raw}): ${f.title}`, evidence:Object.assign({}, f.evidence, { phone:p.raw }) }))); } }catch(_){ /* número no analizable */ } }
  // 3) IBAN: formato por país + mod 97; «petición de pago» solo con instrucciones/urgencia
  const pay = OCR_ACTIONS.find(a => a.k === 'transfer_money').re.test(t);
  for(const i of ibans.slice(0, 5)){ const masked = `${i.iban.slice(0, 4)} •••• •••• ${i.iban.slice(-4)}`; const valid = i.lengthOk && i.checksumOk;
    F.push(tag({ sev: valid ? ((pay && (urgent || brand)) ? 'med' : 'low') : 'low', dim:'privacy', id: valid ? 'ocr.iban' : 'ocr.iban_invalid', confidence: valid ? 0.8 : 0.4, evidence:{ state:'detected', country:i.country, knownCountry:i.knownCountry, lengthOk:i.lengthOk, checksumOk:i.checksumOk, masked, paymentRequest: pay && valid },
      title: valid ? `IBAN válido en el texto (${i.country}): ${masked}${pay && (urgent || brand) ? ' junto a una petición de pago' : ''}` : `Secuencia con forma de IBAN pero inválida (${i.country}): ${masked}`, basic: valid ? 'El texto incluye una cuenta bancaria internacional con formato y dígitos de control correctos.' : 'Hay algo parecido a un IBAN cuyo formato o dígitos de control no cuadran.', eli5: valid ? 'Es un número de cuenta bancaria real en forma: sirve para ingresar dinero.' : 'Parece un número de cuenta pero no pasa la comprobación: puede ser un error del OCR o un dato inventado.',
      desc: valid ? `País ${i.country}, longitud y comprobación mod 97 correctas. ${pay && (urgent || brand) ? 'El texto además pide realizar un pago/ingreso' + (urgent ? ' con urgencia' : '') + (brand ? ' invocando a «' + brand + '»' : '') + ': patrón de fraude de transferencia. ' : 'Que sea un IBAN válido no dice de quién es la cuenta: verifícalo por un canal oficial antes de pagar. '}Mostrado enmascarado.` : `${i.knownCountry ? (i.lengthOk ? '' : 'Longitud incorrecta para ' + i.country + '. ') : 'País no reconocido. '}${i.checksumOk ? '' : 'La comprobación mod 97 falla. '}Con OCR es habitual confundir 0/O o 1/I: comprueba la imagen original.` }));
  }
  // 4) Correos del texto frente a marcas
  const emails = [...new Set((t.match(/[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}/g) || []).map(e => e.toLowerCase()))].slice(0, 8);
  if(emails.length){ const bad = []; for(const e of emails){ const dom = e.split('@')[1]; let rel = null; try{ rel = classifyDomainBrandRelationship(dom); }catch(_){ rel = null; } const free = DN_FREEMAIL.has(dom); const official = brand && isKnownOfficialDomain(dom, brand);
      let urlHigh = null; if(!official && !free){ try{ const ur = analyzeSingleUrl('https://' + dom); const hf = ur && !ur.error ? ur.findings.find(f => f.sev === 'high') : null; if(hf) urlHigh = hf.title; }catch(_){ urlHigh = null; } }
      if(rel && ['CONFUSABLE_SKELETON_MATCH','LOOKALIKE_DOMAIN','THIRD_PARTY_DOMAIN'].includes(rel.state) && !official) bad.push({ e, why:`el dominio imita a ${brandName(rel.brand)} (${rel.state})`, sev:'high' }); else if(brand && urlHigh) bad.push({ e, why:`el motor de URL marca el dominio como sospechoso: ${urlHigh}`, sev:'high' }); else if(brand && free && !official) bad.push({ e, why:`correo gratuito (${dom}) mientras el texto se presenta como «${brand}»`, sev:'med' }); }
    F.push(tag({ sev: bad.some(b => b.sev === 'high') ? 'high' : (bad.length ? 'med' : 'low'), dim:'threat', id: bad.length ? 'ocr.email_brand_mismatch' : 'ocr.emails', confidence: bad.length ? 0.7 : 0.5, evidence:{ state:'detected', emails:emails, suspicious:bad.map(b => [b.e, b.why]) }, title: bad.length ? `Correo(s) del texto que no corresponden a la marca: ${bad.slice(0, 2).map(b => b.e).join(', ')}` : `${emails.length} dirección(es) de correo en el texto`, basic: bad.length ? 'Una dirección de correo del texto no encaja con la entidad que dice enviarlo.' : 'El texto incluye direcciones de correo.', eli5: bad.length ? 'Dice ser un banco pero pide que escribas a una dirección que no es la del banco.' : 'Hay direcciones de correo escritas en la imagen.', desc: (bad.length ? bad.map(b => `${b.e}: ${b.why}`).join('\n') : emails.join(', ')) + '\nTexto reconocido por OCR: verifica cada carácter del dominio en la imagen original.' }));
  }
  // 5) Instrucciones de acción (solo si el motor de SMS no ha construido ya una cadena de acción)
  const acts = OCR_ACTIONS.filter(a => a.re.test(t)); const urgencyHit = urgent;
  if(acts.length){ const strong = acts.some(a => ['send_code','transfer_money','credentials'].includes(a.k)); const sev = (acts.length >= 3 && strong && urgencyHit) ? 'high' : ((acts.length >= 2 || strong) && (urgencyHit || brand) ? 'med' : 'low');
    F.push(tag({ sev, dim:'threat', id:'ocr.action_instructions', evidenceGroup:'ocr.actions', confidence: sev === 'high' ? 0.7 : 0.5, evidence:{ state:'detected', actions:acts.map(a => a.k), urgency:urgencyHit, brand }, title:`El texto da instrucciones de acción: ${acts.map(a => a.label).slice(0, 4).join(', ')}${urgencyHit ? ', con urgencia' : ''}`, basic:'La imagen pide al lector que haga algo concreto (llamar, pagar, dar un código, abrir un enlace…).', eli5:'No solo informa: te dice qué hacer y a menudo con prisa. Los fraudes se apoyan en eso.', desc:`Acciones: ${acts.map(a => a.label).join(', ')}. ${urgencyHit ? 'Lenguaje de urgencia detectado. ' : ''}${brand ? 'Se presenta con la marca «' + brand + '». ' : ''}Una instrucción por sí sola no es prueba de fraude; la combinación de urgencia + datos/pago + marca sí es típica.` })); }
  // 6) Fiabilidad del OCR
  const len = t.trim().length;
  F.push({ sev: (typeof conf === 'number' && conf < 60) ? 'low' : 'ok', id: (typeof conf === 'number' && conf < 60) ? 'ocr.low_confidence' : 'ocr.text_extracted', confidence:0.9, evidence:{ state:'parsed', chars:len, confidence: typeof conf === 'number' ? Math.round(conf) : null, engine: meta.engine || null }, title: (typeof conf === 'number' && conf < 60) ? `OCR de baja fiabilidad (${Math.round(conf)} %): el texto puede tener errores` : `Texto reconocido por OCR: ${len} carácter(es)${typeof conf === 'number' ? ' · fiabilidad ' + Math.round(conf) + ' %' : ''}`, basic:'Se ha leído el texto de la imagen y se ha pasado por los analizadores de SMS, URL, teléfono y marca.', eli5:'Una máquina ha «leído» la imagen: se equivoca a veces con letras parecidas.', desc:'El OCR confunde 0/O, 1/l/I, rn/m y puede inventar o perder caracteres: los dominios, números y cuentas deben verificarse mirando la imagen original. Los hallazgos de abajo se basan en ese texto.' });
  return { findings:F, urls:extractSmsLinks(t), urlSection:sms.urlSection || '', binSection:sms.binSection || '', summary:{ ibans:ibans.length, emails:emails.length, phones:phones.length, actions:acts.map(a => a.k), brand, chars:len } };
}
async function analyzeImageOcr(file, opts){
  opts = opts || {}; const out = { state:'unavailable', findings:[], text:'', confidence:null, urls:[], urlSection:'', binSection:'' };
  const note = (sev, id, title, desc, state) => { out.state = state; out.findings.push({ sev, id, confidence:1, evidence:{ state, source:'ocr' }, title, desc }); return out; };
  let r;
  try{ r = await ocrImageToText(file, opts); }
  catch(e){ const t = (opts.run && opts.run.timedOut) ? 'timeout' : (e && e.ocrErrorType) || 'engine'; const msg = { invalid:'La imagen no se pudo decodificar.', too_large:(e && e.message) || 'La imagen supera el límite para OCR.', unsupported:(e && e.message) || 'Formato sin OCR.', timeout:'El OCR superó el tiempo máximo y se canceló.', engine:'El motor OCR no pudo ejecutarse (se descarga la primera vez: comprueba la conexión).' }[t] || 'OCR no disponible.';
    return note('low', 'ocr.unavailable', `OCR no realizado (${t === 'timeout' ? 'tiempo agotado' : t === 'too_large' ? 'imagen demasiado grande' : t === 'unsupported' ? 'formato sin OCR' : t === 'invalid' ? 'imagen no válida' : 'motor no disponible'})`, msg + ' Esto NO significa que la imagen no contenga texto sospechoso: no se ha analizado.', t === 'unsupported' ? 'unsupported' : (t === 'timeout' ? 'timeout' : 'error')); }
  out.text = r.text; out.confidence = r.confidence;
  if(r.text.trim().length < MIN_OCR_TEXT_LENGTH) return note('low', 'ocr.no_text', 'OCR: no se pudo extraer texto suficiente', 'La imagen puede no contener texto o ser demasiado pequeña/borrosa. «Sin texto reconocido» NO equivale a «sin riesgo»: el contenido visual no se ha interpretado.', 'no_text');
  const a = analyzeOcrText(r.text, { confidence:r.confidence, engine:r.engine }); out.state = 'ok'; out.findings = a.findings; out.urls = a.urls; out.urlSection = a.urlSection; out.binSection = a.binSection; out.summary = a.summary; return out;
}

async function analyzeImageFile(file){
  // v202 (IMG-R1): límites ANTES de cualquier lectura completa o decodificación.
  // v204-01: 'unavailable' (cabecera truncada/corrupta/no reconocible: no se pudo validar tamaño real) se
  // trata IGUAL que 'exceeded' — ni siquiera se hace la lectura completa del archivo (antes sí se hacía,
  // solo se evitaba decodificar píxeles más adelante). Con límites no verificables, no se continúa.
  const limits = await checkImageLimits(file);
  if(limits.state === 'exceeded' || limits.state === 'unavailable') return buildBlockedImageResult(file, limits);
  const buf = await readFileAsArrayBuffer(file);
  const bytes = new Uint8Array(buf);
  const findings = [];
  const ext = getExt(file.name);
  let sig = detectMagicSignature(bytes);
  // v202 (IMG-R2): MAGIC_SIGNATURES prueba "Script/HTML" ANTES que "SVG" sobre los primeros 300 bytes, así que un
  // .svg con <script> al principio (justo el caso más peligroso) se clasificaba como script, se marcaba como
  // "extensión no coincide" y NUNCA llegaba al análisis SVG. Si la extensión es .svg y el archivo tiene un
  // elemento raíz <svg> en sus primeros 4 KB, se trata como SVG. (Cambio documentado en el informe de regresión.)
  if(sig.type === 'SCRIPT' && ext === 'svg' && /<svg[\s>]/i.test(toLatin1String(bytes.subarray(0, 4096)))){
    sig = MAGIC_SIGNATURES.find(s=>s.type === 'SVG') || sig;
  }

  const imageExtToType = { jpg:'JPEG', jpeg:'JPEG', png:'PNG', gif:'GIF', bmp:'BMP', webp:'WEBP', svg:'SVG' };
  const expectedType = imageExtToType[ext];
  const dangerousTypes = ['EXE','SCRIPT','ZIP','OLE2','UNKNOWN','ELF','MACHO','RAR','7Z','GZIP','TAR','SHEBANG'];

  if(expectedType && sig.type !== expectedType){
    if(dangerousTypes.includes(sig.type)){
      findings.push({sev:'high', id:'file.extension_mismatch_not_image', confidence:1, evidence:{ext, realFormat:sig.label}, title:`La extensión dice ".${ext}" pero el contenido real es: ${sig.label}`, basic:'El archivo dice ser una imagen por su nombre, pero por dentro es otra cosa completamente distinta.', eli5:'Es como una caja etiquetada como "juguete" que en realidad contiene otra cosa muy distinta — el nombre del archivo se puede escribir como se quiera, pero lo que hay dentro no engaña a quien mira de verdad.', desc:'El archivo no es una imagen en absoluto, pese a su nombre/extensión. Es la técnica más básica y efectiva para hacer pasar un archivo peligroso por una imagen inofensiva.'});
    } else {
      findings.push({sev:'low', id:'file.image_format_mismatch_benign', confidence:1, evidence:{realFormat:sig.label, expectedType}, title:`Formato real distinto al esperado (${sig.label} en vez de ${expectedType})`, basic:'Sigue siendo una imagen de verdad, pero de un tipo distinto al que indica su nombre.', eli5:'Es como una prenda con la etiqueta cambiada por error: sigue siendo la misma prenda, solo que la talla escrita no es la correcta — normalmente un simple descuido al renombrar el archivo.', desc:'Sigue siendo un formato de imagen válido; probablemente el archivo fue renombrado o reconvertido sin actualizar su extensión. Informativo, no necesariamente malicioso.'});
    }
  } else if(!expectedType && dangerousTypes.includes(sig.type)){
    findings.push({sev:'high', id:'file.not_recognized_as_image', confidence:1, evidence:{detected:sig.label}, title:`Contenido no identificado como imagen: ${sig.label}`, basic:'El archivo no tiene la estructura de ninguna imagen conocida.', eli5:'Es como abrir lo que parecía un álbum de fotos y encontrarte con páginas en blanco que no corresponden a ninguna foto real — algo no encaja con lo que se esperaba.', desc:'El archivo no coincide con ningún formato de imagen conocido.'});
  }

  let urlsToAnalyze = [];
  const svgOut = {};

  if(sig.type === 'SVG'){
    const text = new TextDecoder('utf-8').decode(bytes);
    urlsToAnalyze = analyzeSvgContent(text, findings, svgOut);
  } else if(sig.type === 'JPEG'){
    checkJpegTrailer(bytes, findings);
    analyzeJpegExif(bytes, findings);
    scanPolyglotSignatures(bytes, findings, '');
  } else if(sig.type === 'PNG'){
    checkPngTrailer(bytes, findings);
    checkPngStructure(bytes, findings);
    scanPolyglotSignatures(bytes, findings, '');
  } else if(sig.type === 'GIF'){
    checkGifTrailer(bytes, findings);
    scanPolyglotSignatures(bytes, findings, '');
  } else if(sig.type === 'BMP' || sig.type === 'WEBP'){
    scanPolyglotSignatures(bytes, findings, '');
  }

  // v202 (IMG-R1/R3): aviso de dimensiones no verificables + indicios heurísticos (gravedad baja, agrupados con el hallazgo de datos finales ya existente para no sumar dos veces la misma evidencia).
  if(limits.state === 'unavailable') findings.push(buildImageDimsUnavailableFinding(limits));
  const stego = analyzeStegoHints(bytes, sig.type);
  findings.forEach(f=>{ if(/^file\.(jpeg|png|gif)_trailing_data$/.test(f.id || '')) f.evidenceGroup = 'img_trailing_data'; });
  findings.push(...stego.hints);

  if(findings.filter(f=>f.sev !== 'ok').length === 0){
    findings.push({sev:'ok', id:'file.image_no_manipulation_signs', confidence:1, evidence:{}, title:'No se han observado señales de manipulación en las comprobaciones realizadas', desc:'No se encontraron datos añadidos tras el final del archivo, cabeceras embebidas sospechosas, ni discordancias de formato en las comprobaciones realizadas. ' + IMG_STEGO_NO_HINTS_TEXT + ' No es una garantía de que la imagen esté libre de malware.'});
  }
  const coverage = buildImageCoverage({ sig, limits, svg: svgOut.coverage || null, stego, sizeBytes:file.size, blocked:false });
  return { findings, urls: urlsToAnalyze, sig, sizeKB: (file.size/1024).toFixed(1), limits, stego, coverage };
}

/* ==================== ANÁLISIS DE DOCUMENTOS (Office / PDF / RTF) ==================== */


/* ==================== v203 — MÓDULO DE ARCHIVOS: parser PDF estructural acotado ====================
   Parche FILE (PATCH_SPEC_ARCHIVOS_Vigia.md). Construido sobre v202.
   FILE-PDF: no ejecuta nada (ni JS, ni acciones, ni formularios, ni contenido incrustado): solo localiza
   objetos y resuelve referencias como TEXTO. Límites explícitos (documentados aquí, en un único sitio,
   todos ajustables) antes de recorrer nada:
     maxObjects 20000, maxResolutions 4000 (nº de "N G R" resueltas), maxDepth 12 (referencias anidadas),
     maxObjStm 40 (flujos de objetos a descomprimir), maxObjStmBytes 20 MB (total descomprimido),
     maxNamesEntries 500 (entradas de /Names recorridas), maxEmbeddedList 200, structScanMaxBytes 25 MB
     (por encima de esto no se hace el pase estructural, solo el escaneo de palabras clave ya existente).
   El escaneo de palabras clave (analyzePdfBytes ya existente) NO se toca: sigue funcionando igual como red
   de seguridad. Esto es una capa ADICIONAL que resuelve Catalog→OpenAction/Names/AcroForm/EmbeddedFiles con
   evidencia concreta (número de objeto, clave, tipo de acción), y usa DecompressionStream (API nativa del
   navegador, sin dependencia nueva) para mirar dentro de los object streams comprimidos cuando es posible. */
const PDF_LIMITS = Object.freeze({
  maxObjects: 20000, maxResolutions: 4000, maxDepth: 12,
  maxObjStm: 40, maxObjStmBytes: 20 * 1024 * 1024,
  maxNamesEntries: 500, maxEmbeddedList: 200, structScanMaxBytes: 25 * 1024 * 1024,
});
const PDF_DANGEROUS_ACTIONS = { JavaScript:'high', Launch:'high', ImportData:'med', GoToR:'med', GoToE:'med', SubmitForm:'med', URI:'low', Named:'low', RichMedia:'med', Sound:'low', Movie:'low', Rendition:'med' };
const FILE_SEV_RANK = { ok:0, low:1, med:2, high:3 }; // local a este parche: no toca SEVERITY_WEIGHT global

async function pdfInflateZlib(bytes){
  if(typeof DecompressionStream === 'undefined') return null;
  try{
    const ds = new DecompressionStream('deflate');
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
    const out = new Uint8Array(await new Response(stream).arrayBuffer());
    return out;
  }catch(_){ return null; }
}

/* Localiza "N G obj ... endobj" en TODO el texto (acotado a maxObjects). No decodifica streams (salvo
   ObjStm, ver más abajo): body = el texto entre "obj" y el primer "endobj"/"stream" que le siga, tal cual. */
function pdfScanObjects(text, limits){
  const map = new Map(); // "num" -> { body, hasStream, streamStart, streamDict, source:'plain' }
  const re = /(\d+)\s+(\d+)\s+obj\b/g;
  let m, truncated = false, count = 0;
  while((m = re.exec(text))){
    if(count >= limits.maxObjects){ truncated = true; break; }
    const num = m[1];
    const bodyStart = re.lastIndex;
    const endObj = text.indexOf('endobj', bodyStart);
    const streamKw = text.indexOf('stream', bodyStart);
    const dictEnd = (streamKw !== -1 && (endObj === -1 || streamKw < endObj)) ? streamKw : (endObj === -1 ? Math.min(text.length, bodyStart + 4000) : endObj);
    const body = text.slice(bodyStart, dictEnd);
    let hasStream = false, streamStart = -1, streamLen = -1;
    if(streamKw !== -1 && (endObj === -1 || streamKw < endObj)){
      hasStream = true;
      let s = streamKw + 6;
      if(text[s] === '\r') s++; if(text[s] === '\n') s++;
      streamStart = s;
      const lenM = body.match(/\/Length\s+(\d+)(?!\s+\d+\s+R)/);
      if(lenM) streamLen = parseInt(lenM[1], 10);
    }
    if(!map.has(num) || map.get(num).source !== 'objstm') map.set(num, { body, hasStream, streamStart, streamLen, source:'plain' });
    count++;
  }
  return { map, truncated };
}

/* Resuelve las cabeceras de /Type/ObjStm (N pares "num offset" + /First) y, si DecompressionStream está
   disponible, descomprime e incorpora sus objetos al mapa (con la MISMA prioridad que un objeto normal:
   así Catalog/Names/AcroForm se encuentran aunque el productor los haya comprimido, algo habitual en PDFs
   modernos). Acotado por maxObjStm y maxObjStmBytes; nunca ejecuta nada, solo interpreta bytes. */
async function pdfResolveObjectStreams(bytes, text, objMap, limits){
  const cov = { attempted:0, decompressed:0, skippedLimit:0, failed:0, unavailableApi: typeof DecompressionStream === 'undefined', objectsFound:0 };
  let budget = limits.maxObjStmBytes;
  for(const [num, obj] of objMap){
    if(cov.attempted >= limits.maxObjStm) break;
    if(!obj.hasStream || !/\/Type\s*\/ObjStm\b/.test(obj.body)) continue;
    cov.attempted++;
    if(cov.unavailableApi){ cov.failed++; continue; }
    const nM = obj.body.match(/\/N\s+(\d+)/), firstM = obj.body.match(/\/First\s+(\d+)/);
    if(!nM || !firstM || obj.streamStart < 0){ cov.failed++; continue; }
    let end = obj.streamLen >= 0 ? obj.streamStart + obj.streamLen : text.indexOf('endstream', obj.streamStart);
    if(end === -1 || end <= obj.streamStart){ cov.failed++; continue; }
    const raw = bytes.subarray(obj.streamStart, Math.min(end, bytes.length));
    if(raw.length > budget){ cov.skippedLimit++; continue; }
    const inflated = await pdfInflateZlib(raw);
    if(!inflated){ cov.failed++; continue; }
    budget -= raw.length; cov.decompressed++;
    const n = Math.min(parseInt(nM[1],10) || 0, 2000), first = parseInt(firstM[1],10) || 0;
    const head = toLatin1String(inflated.subarray(0, Math.min(first, inflated.length)));
    const pairs = head.trim().split(/\s+/).map(x=>parseInt(x,10)).filter(x=>!isNaN(x));
    const body = toLatin1String(inflated);
    for(let i = 0; i + 1 < pairs.length && i/2 < 2000; i += 2){
      const objNum = String(pairs[i]), off = first + pairs[i+1];
      if(off < 0 || off >= body.length) continue;
      const nextOff = (i + 3 < pairs.length) ? first + pairs[i+3] : body.length;
      const objBody = body.slice(off, Math.max(off, Math.min(nextOff, body.length)));
      if(!objMap.has(objNum)) objMap.set(objNum, { body: objBody, hasStream:false, streamStart:-1, streamLen:-1, source:'objstm', parentObjStm:num });
      cov.objectsFound++;
    }
  }
  return cov;
}

function pdfResolveRef(objMap, refStr){
  const m = /^\s*(\d+)\s+(\d+)\s+R\s*$/.exec(refStr || '');
  return m ? objMap.get(m[1]) || null : null;
}
// Extrae el valor asociado a /Key dentro de un fragmento de diccionario: una referencia "N G R", un
// nombre "/Foo", una cadena literal "(...)", o un sub-diccionario "<<...>>" (balanceado, acotado).
function pdfDictValue(body, key){
  const re = new RegExp('/' + key + '\\b\\s*');
  const m = re.exec(body); if(!m) return null;
  let i = m.index + m[0].length;
  while(body[i] === ' ' || body[i] === '\n' || body[i] === '\r' || body[i] === '\t') i++;
  if(body.startsWith('<<', i)){
    let depth = 0, j = i;
    for(; j < body.length; j++){
      if(body.startsWith('<<', j)){ depth++; j++; }
      else if(body.startsWith('>>', j)){ depth--; j++; if(depth === 0){ j++; break; } }
    }
    return { kind:'dict', text: body.slice(i, j) };
  }
  if(body[i] === '['){
    let depth = 0, j = i;
    for(; j < body.length; j++){ if(body[j] === '[') depth++; else if(body[j] === ']'){ depth--; if(depth === 0){ j++; break; } } }
    return { kind:'array', text: body.slice(i, j) };
  }
  const refM = /^(\d+\s+\d+\s+R)/.exec(body.slice(i));
  if(refM) return { kind:'ref', text: refM[1] };
  if(body[i] === '('){
    // Cadena literal PDF: paréntesis balanceados, \( \) \\ escapados (acotado a 2000 caracteres).
    let depth = 0, j = i, out = '';
    for(; j < body.length && (j - i) < 2000; j++){
      const c = body[j];
      if(c === '\\' && depth >= 1){ out += body[j+1] || ''; j++; continue; }
      if(c === '('){ depth++; if(depth === 1){ continue; } }
      else if(c === ')'){ depth--; if(depth === 0){ j++; break; } }
      out += c;
    }
    return { kind:'string', text: out };
  }
  const nameM = /^\/([A-Za-z0-9#_.+-]+)/.exec(body.slice(i));
  if(nameM) return { kind:'name', text: nameM[1] };
  const numM = /^-?\d+(\.\d+)?/.exec(body.slice(i));
  if(numM) return { kind:'num', text: numM[0] };
  return null;
}
function pdfResolveDictOrRef(objMap, body, key, depth, limits, budget){
  const v = pdfDictValue(body, key); if(!v) return null;
  if(v.kind === 'dict') return { text:v.text, objNum:null };
  if(v.kind === 'ref'){
    if(depth >= limits.maxDepth || budget.n++ >= limits.maxResolutions) return { text:null, truncated:true };
    const target = pdfResolveRef(objMap, v.text);
    if(!target) return null;
    return { text: target.body, objNum: v.text.split(/\s+/)[0] };
  }
  return { text:v.text, objNum:null };
}

/* Recorre /OpenAction (directo o referenciado) resolviendo la CADENA de /Next si existe, con detección
   de ciclos (visited) y profundidad acotada. Devuelve la lista de acciones encontradas con su tipo /S. */
function pdfWalkActionChain(objMap, startVal, limits, budget){
  const actions = []; const visited = new Set(); let depth = 0;
  let cur = startVal;
  while(cur && depth < limits.maxDepth){
    let body = cur.text, refKey = cur.objNum ? 'obj:' + cur.objNum : null;
    if(refKey){ if(visited.has(refKey)) break; visited.add(refKey); }
    if(!body) break;
    const sM = /\/S\s*\/([A-Za-z0-9#_.+-]+)/.exec(body);
    const type = sM ? sM[1] : 'desconocida';
    let extra = '';
    if(type === 'JavaScript'){ const jsRef = pdfDictValue(body, 'JS'); extra = jsRef ? (jsRef.kind === 'ref' ? ' (código en otro objeto: ' + jsRef.text + ')' : ' (código inline)') : ''; }
    else if(type === 'Launch'){ const f = pdfDictValue(body, 'F'); extra = f ? ' → ' + (f.text || '').slice(0,120) : ''; }
    else if(type === 'URI'){ const u = pdfDictValue(body, 'URI'); extra = u ? ' → ' + (u.text || '').slice(0,200) : ''; }
    else if(type === 'GoToR' || type === 'GoToE'){ const f = pdfDictValue(body, 'F'); extra = f ? ' → ' + (f.text || '').slice(0,120) : ''; }
    actions.push({ type, objNum: cur.objNum, extra });
    if(budget.n++ >= limits.maxResolutions){ actions.truncated = true; break; }
    const next = pdfResolveDictOrRef(objMap, body, 'Next', depth+1, limits, budget);
    if(next && next.truncated){ actions.truncated = true; break; }
    if(!next) break;
    if(depth + 1 >= limits.maxDepth){ actions.truncated = true; }
    cur = next; depth++;
  }
  return actions;
}

/* Recorre el árbol /Names (posiblemente con /Kids anidados, acotado) y devuelve pares [nombre, valorResuelto]. */
function pdfWalkNameTree(objMap, dictText, limits, budget, out, depth){
  depth = depth || 0; if(depth > limits.maxDepth || out.length >= limits.maxNamesEntries) { out.truncated = true; return; }
  const namesArr = pdfDictValue(dictText, 'Names');
  if(namesArr && namesArr.kind === 'array'){
    const inner = namesArr.text.slice(1, -1);
    const re = /\(([^()]*)\)\s*|<([0-9A-Fa-f\s]+)>\s*/g; // nombre como cadena literal o hex
    let m, last = null;
    let tok = inner; let re2 = /\(((?:[^()\\]|\\.)*)\)|<([0-9A-Fa-f\s]*)>|(\d+\s+\d+\s+R)/g; let toks = [];
    while((m = re2.exec(inner)) && toks.length < limits.maxNamesEntries*2) toks.push(m[1] !== undefined ? m[1] : (m[2] !== undefined ? '(hex)' : m[3]));
    for(let i = 0; i + 1 < toks.length && out.length < limits.maxNamesEntries; i += 2){
      const name = toks[i], refStr = toks[i+1];
      if(budget.n++ >= limits.maxResolutions){ out.truncated = true; break; }
      const target = pdfResolveRef(objMap, refStr);
      out.push({ name, objNum: refStr ? refStr.split(/\s+/)[0] : null, body: target ? target.body : null, unresolved: !target });
    }
  }
  const kids = pdfDictValue(dictText, 'Kids');
  if(kids && kids.kind === 'array'){
    const refRe = /(\d+)\s+(\d+)\s+R/g; let km;
    while((km = refRe.exec(kids.text)) && out.length < limits.maxNamesEntries){
      if(budget.n++ >= limits.maxResolutions){ out.truncated = true; break; }
      const kid = objMap.get(km[1]); if(kid) pdfWalkNameTree(objMap, kid.body, limits, budget, out, depth+1);
    }
  }
}

async function analyzePdfStructure(bytes, text){
  const cov = { state:'unavailable', reason:'', objects:0, truncatedObjects:false, catalogFound:false, catalogConfirmedAbsent:false, objstm:null };
  const findings = [];
  if(bytes.length > PDF_LIMITS.structScanMaxBytes){
    cov.reason = `el PDF ocupa ${imgMb(bytes.length)} MB, por encima del límite de ${imgMb(PDF_LIMITS.structScanMaxBytes)} MB para el análisis estructural`;
    return { findings, coverage: cov };
  }
  const { map: objMap, truncated } = pdfScanObjects(text, PDF_LIMITS);
  cov.objects = objMap.size; cov.truncatedObjects = truncated;
  const objstmCov = await pdfResolveObjectStreams(bytes, text, objMap, PDF_LIMITS);
  cov.objstm = objstmCov;
  const budget = { n:0 };

  let catalogNum = null, catalogBody = null;
  for(const [num, obj] of objMap){ if(/\/Type\s*\/Catalog\b/.test(obj.body)){ catalogNum = num; catalogBody = obj.body; break; } }
  const limitsHit = truncated || objstmCov.skippedLimit > 0 || objstmCov.failed > 0 || budget.n >= PDF_LIMITS.maxResolutions;

  if(!catalogBody){
    cov.catalogConfirmedAbsent = !limitsHit;
    cov.state = limitsHit ? 'partial' : 'complete';
    cov.reason = limitsHit ? 'no se encontró /Catalog dentro de los límites de este análisis (puede estar en una parte no recorrida)' : 'no se encontró un objeto /Type /Catalog en todo el documento (ausencia comprobada dentro de los límites aplicados)';
    findings.push({ sev:'low', dim:'threat', id:'file.pdf_catalog_not_resolved', confidence:1, evidence:{ state: limitsHit ? 'unavailable' : 'observed', confirmedAbsent: !limitsHit },
      title: limitsHit ? 'No se pudo localizar el objeto /Catalog dentro de los límites analizados' : 'No se encontró un objeto /Catalog explícito',
      basic: limitsHit ? 'No se ha podido completar la búsqueda del objeto raíz del documento dentro de los límites de este análisis.' : 'El documento no tiene, dentro de lo comprobado, un objeto de catálogo explícito con ese formato.',
      eli5:'El catálogo es como el índice de un libro que dice dónde está cada capítulo; si no se encuentra (o no se ha podido buscar del todo), Vigía no puede seguir el hilo desde ahí.',
      desc: limitsHit ? `Motivo: ${cov.reason}. El resto de comprobaciones de este análisis (escaneo de palabras clave) siguen aplicándose igual.` : 'No implica nada sospechoso por sí solo: puede ser un PDF con una estructura atípica o generado de forma no estándar. El escaneo de palabras clave sigue aplicándose igual.' });
  } else {
    cov.catalogFound = true; cov.state = limitsHit ? 'partial' : 'complete';
    if(limitsHit) cov.reason = 'se encontró /Catalog, pero se alcanzó algún límite al resolver referencias, así que la cobertura de lo que cuelga de él es parcial';

    const openActionVal = pdfResolveDictOrRef(objMap, catalogBody, 'OpenAction', 0, PDF_LIMITS, budget);
    if(openActionVal && openActionVal.text){
      const actions = pdfWalkActionChain(objMap, openActionVal, PDF_LIMITS, budget);
      if(actions.length){
        const worst = actions.reduce((w,a)=>{ const s = PDF_DANGEROUS_ACTIONS[a.type] || 'low'; return (FILE_SEV_RANK[s] > FILE_SEV_RANK[w]) ? s : w; }, 'low');
        const list = actions.map(a=>`/${a.type}${a.objNum ? ' (objeto ' + a.objNum + ')' : ''}${a.extra}`).join(' → ');
        findings.push({ sev: worst, dim:'threat', id:'file.pdf_openaction_resolved', confidence:1, evidenceGroup:'pdf_openaction',
          evidence:{ state:'confirmed', chain: actions.map(a=>a.type), catalogObj: catalogNum, truncated: !!actions.truncated },
          title:`Acción automática al abrir el documento, resuelta estructuralmente: ${actions.map(a=>'/'+a.type).join(' → ')}`,
          basic:'Se ha seguido, objeto por objeto, la acción que el documento ejecuta nada más abrirse, y se sabe exactamente de qué tipo es.', eli5:'Es como haber seguido de verdad el cable desde el interruptor hasta el aparato: no es una sospecha por una palabra suelta, se ha comprobado a dónde lleva.',
          desc:`Catálogo (objeto ${catalogNum}) → /OpenAction → ${list}.${actions.truncated ? ' (Se alcanzó un límite de resolución antes de terminar de seguir la cadena; puede haber más pasos no vistos.)' : ''} Esto se ha resuelto siguiendo referencias reales dentro del archivo, no solo contando palabras clave. Vigía no ejecuta esta acción.` });
      }
    }
    const namesVal = pdfDictValue(catalogBody, 'Names');
    let namesDictText = null;
    if(namesVal){ if(namesVal.kind === 'dict') namesDictText = namesVal.text; else if(namesVal.kind === 'ref'){ const t = objMap.get(namesVal.text.split(/\s+/)[0]); if(t) namesDictText = t.body; } }
    if(namesDictText){
      const jsDictVal = pdfDictValue(namesDictText, 'JavaScript');
      let jsDictText = null;
      if(jsDictVal){ if(jsDictVal.kind === 'dict') jsDictText = jsDictVal.text; else if(jsDictVal.kind === 'ref'){ const t = objMap.get(jsDictVal.text.split(/\s+/)[0]); if(t) jsDictText = t.body; } }
      if(jsDictText){
        const out = []; pdfWalkNameTree(objMap, jsDictText, PDF_LIMITS, budget, out);
        const withJs = out.filter(o=>o.body && /\/S\s*\/JavaScript\b/.test(o.body));
        if(withJs.length){
          findings.push({ sev:'high', dim:'threat', id:'file.pdf_names_javascript_resolved', confidence:1, evidenceGroup:'pdf_javascript',
            evidence:{ state:'confirmed', count: withJs.length, truncated: !!out.truncated, sample: withJs.slice(0,5).map(o=>o.name) },
            title:`${withJs.length} acción(es) JavaScript con nombre, resueltas estructuralmente vía /Names`,
            basic:'Se han localizado, siguiendo la estructura real del documento (no solo contando palabras), scripts con nombre asociados a este PDF.', eli5:'Es como haber abierto de verdad el cajón "JavaScript" del archivador del documento y contar cuántos guiones hay dentro, en vez de suponerlo por encontrar la palabra "JavaScript" escrita en algún sitio.',
            desc:`Catálogo (objeto ${catalogNum}) → /Names → /JavaScript → ${withJs.length} entrada(s) con acción /S /JavaScript confirmada${out.truncated ? ' (lista parcial: se alcanzó un límite antes de terminar)' : ''}. Nombres: ${withJs.slice(0,5).map(o=>o.name||'(sin nombre)').join(', ')}${withJs.length>5?'…':''}. Vigía no ejecuta este código.` });
        }
      }
    }
    const embVal = namesDictText ? pdfDictValue(namesDictText, 'EmbeddedFiles') : null;
    let embDictText = null;
    if(embVal){ if(embVal.kind === 'dict') embDictText = embVal.text; else if(embVal.kind === 'ref'){ const t = objMap.get(embVal.text.split(/\s+/)[0]); if(t) embDictText = t.body; } }
    if(embDictText){
      const out = []; pdfWalkNameTree(objMap, embDictText, PDF_LIMITS, budget, out);
      const files = out.map(o=>{
        let fname = null, subtype = null;
        if(o.body){ const efDict = pdfDictValue(o.body, 'EF'); let efText = o.body;
          if(efDict && efDict.kind === 'dict'){ const fRef = pdfDictValue(efDict.text, 'F'); if(fRef && fRef.kind === 'ref'){ const t = objMap.get(fRef.text.split(/\s+/)[0]); if(t) efText = t.body; } }
          const fM = pdfDictValue(o.body, 'F') || pdfDictValue(o.body, 'UF'); fname = fM ? fM.text : null;
          const stM = pdfDictValue(efText, 'Subtype'); subtype = stM ? stM.text : null;
        }
        return { name: o.name, fname, subtype, unresolved: o.unresolved };
      });
      if(files.length){
        const riskyExt = /\.(exe|scr|js|jse|vbs|vbe|ps1|bat|cmd|hta|wsf|jar|msi|dll|com|lnk|pif)$/i;
        const risky = files.filter(f=>riskyExt.test(f.fname || f.name || ''));
        findings.push({ sev: risky.length ? 'high' : 'med', dim:'threat', id:'file.pdf_embedded_files_resolved', confidence:1, evidenceGroup:'pdf_embedded_files',
          evidence:{ state:'confirmed', count: files.length, truncated: !!out.truncated, names: files.slice(0,8).map(f=>f.fname||f.name), riskyNames: risky.map(f=>f.fname||f.name) },
          title: risky.length ? `Archivo(s) incrustado(s) con extensión ejecutable: ${risky.map(f=>f.fname||f.name).join(', ')}` : `${files.length} archivo(s) incrustado(s), resueltos estructuralmente`,
          basic: risky.length ? 'Al menos uno de los archivos escondidos dentro del PDF tiene el tipo de los que se ejecutan directamente en Windows.' : 'Se han localizado, siguiendo la estructura real del documento, archivos escondidos dentro del PDF, con sus nombres.',
          eli5: risky.length ? 'Es como si dentro del sobre hubiera, además de la carta, una pequeña llave que enciende algo por sí sola en cuanto la sacas.' : 'Es como haber mirado de verdad dentro del sobre y contar los paquetes que trae, con sus etiquetas, en vez de suponerlo.',
          desc:`Catálogo (objeto ${catalogNum}) → /Names → /EmbeddedFiles → ${files.length} entrada(s)${out.truncated?' (lista parcial)':''}: ${files.slice(0,8).map(f=>`"${f.fname||f.name||'(sin nombre)'}"${f.subtype?' ['+f.subtype+']':''}`).join(', ')}${files.length>8?'…':''}. Solo se lee el nombre y el tipo declarados; Vigía no extrae ni abre el contenido.` });
      }
    }
    const acroVal = pdfDictValue(catalogBody, 'AcroForm');
    let acroText = null;
    if(acroVal){ if(acroVal.kind === 'dict') acroText = acroVal.text; else if(acroVal.kind === 'ref'){ const t = objMap.get(acroVal.text.split(/\s+/)[0]); if(t) acroText = t.body; } }
    if(acroText){
      const fieldsArr = pdfDictValue(acroText, 'Fields');
      const fieldCount = fieldsArr && fieldsArr.kind === 'array' ? (fieldsArr.text.match(/\d+\s+\d+\s+R/g) || []).length : null;
      const hasXfa = /\/XFA\b/.test(acroText);
      findings.push({ sev:'low', dim:'threat', id:'file.pdf_acroform_resolved', confidence:1,
        evidence:{ state:'observed', fieldCount, hasXfa, catalogObj: catalogNum },
        title:`El documento tiene un formulario${hasXfa?' (con XFA)':''}${fieldCount!=null?`, con ${fieldCount} campo(s)`:''}`,
        basic:'El documento incluye un formulario interactivo. Por sí solo esto es una característica normal y legítima de PDF, no una prueba de nada malicioso.', eli5:'Muchísimos PDF legítimos llevan formularios para rellenar (impuestos, solicitudes…); tenerlo no dice nada bueno ni malo sobre el documento.',
        desc:`Catálogo (objeto ${catalogNum}) → /AcroForm${fieldCount!=null?` con ${fieldCount} campo(s) en /Fields`:''}${hasXfa?'; incluye formularios XFA (formato más complejo, ya no soportado por todos los lectores modernos)':''}. Riesgo contextual de baja confianza: solo si además hay una acción de envío a una URL externa (/SubmitForm, ya detectada aparte si existe) hay un dato concreto de a dónde podrían ir los datos introducidos.` });
    }
  }
  const os = objstmCov;
  if(os.attempted > 0 || os.unavailableApi){
    const parts = [];
    if(os.unavailableApi) parts.push('el navegador no ofrece la API para descomprimir (DecompressionStream)');
    else { if(os.decompressed) parts.push(`${os.decompressed} descomprimido(s) con éxito (${os.objectsFound} objeto(s) recuperados de dentro)`); if(os.failed) parts.push(`${os.failed} no se pudieron descomprimir`); if(os.skippedLimit) parts.push(`${os.skippedLimit} omitido(s) por superar el límite de tamaño`); }
    const allOk = os.attempted > 0 && os.failed === 0 && os.skippedLimit === 0 && !os.unavailableApi;
    findings.push({ sev: (os.failed || os.skippedLimit || os.unavailableApi) ? 'low' : 'ok', dim:'threat', id:'file.pdf_objstm_resolved', confidence:1,
      evidence:{ state: allOk ? 'observed' : 'unavailable', attempted:os.attempted, decompressed:os.decompressed, failed:os.failed, skippedLimit:os.skippedLimit, objectsFound:os.objectsFound },
      title: allOk ? `${os.decompressed} flujo(s) de objetos comprimidos, descomprimidos y recorridos` : 'Flujos de objetos comprimidos: cobertura parcial',
      basic: allOk ? 'El contenido comprimido internamente del PDF sí se ha podido abrir y revisar en este análisis.' : 'Parte del contenido comprimido internamente del PDF no se ha podido abrir, así que ese contenido no se ha revisado.',
      eli5:'Es como el compartimento sellado de una maleta: aquí sí se ha podido abrir con una herramienta estándar del propio navegador y mirar qué había dentro' + (allOk ? '.' : ', aunque no en todos los casos.'),
      desc:`${parts.join('; ') || 'sin flujos de objetos comprimidos que procesar'}. ${allOk ? 'A diferencia del escaneo de palabras clave (que no puede ver dentro de estos flujos), este pase sí descomprime y busca Catalog/Names/AcroForm ahí dentro, dentro de los límites indicados.' : 'El escaneo de palabras clave por texto simple sigue aplicándose sobre el archivo completo como red de seguridad, aunque no ve el contenido de los flujos no descomprimidos.'}` });
  }
  if(truncated) findings.push({ sev:'low', dim:'threat', id:'file.pdf_object_scan_truncated', confidence:1, evidence:{ state:'unavailable', limit:'maxObjects', max:PDF_LIMITS.maxObjects },
    title:`Documento con más de ${imgNum(PDF_LIMITS.maxObjects)} objetos: análisis estructural parcial`, basic:'El PDF tiene tantos objetos internos que no se han recorrido todos.', eli5:'Es como un archivador con demasiados cajones para revisarlos todos uno a uno en un tiempo razonable: se revisan los primeros y se avisa de que quedan más.',
    desc:`Se alcanzó el límite de ${imgNum(PDF_LIMITS.maxObjects)} objetos. El escaneo de palabras clave sobre el texto completo sigue aplicándose igual; lo que no se garantiza es la resolución estructural completa de Catalog/Names/AcroForm si dependen de un objeto no recorrido.` });
  return { findings, coverage: cov };
}

/* ==================== FILE-OOXML: relaciones OOXML por parser estructural (DOMParser) ====================
   Sustituye la dependencia exclusiva de regex por DOMParser (documento inerte, sin red, sin resolver
   entidades externas: el propio parser del navegador no las resuelve para XML). Detecta variantes de
   codificación (BOM UTF-8/UTF-16, declaración <?xml encoding=...?>), comillas simples, atributos en
   cualquier orden, y entidades XML en el Target (&amp; etc., que el parser decodifica solo). Límites:
   maxRelsFiles 500, maxRelsPerFile 4000. Si el XML no parsea, se conserva el escaneo por regex ya
   existente como respaldo (nunca se pierde cobertura), marcado 'partial'. */
const OOXML_LIMITS = Object.freeze({ maxRelsFiles: 500, maxRelsPerFile: 4000 });
// Tipos de relación con riesgo de ejecución/contenido remoto real (severidad alta si son externos).
const OOXML_HIGH_RISK_REL_TYPES = ['attachedTemplate','oleObject','package','aFChunk','frame','subDocument'];

function ooxmlDecodeBytes(u8){
  if(u8.length >= 3 && u8[0]===0xEF && u8[1]===0xBB && u8[2]===0xBF) return { text: new TextDecoder('utf-8').decode(u8.subarray(3)), enc:'UTF-8 con BOM' };
  if(u8.length >= 2 && u8[0]===0xFF && u8[1]===0xFE) return { text: new TextDecoder('utf-16le').decode(u8.subarray(2)), enc:'UTF-16LE' };
  if(u8.length >= 2 && u8[0]===0xFE && u8[1]===0xFF) return { text: new TextDecoder('utf-16be').decode(u8.subarray(2)), enc:'UTF-16BE' };
  const head = toLatin1String(u8.subarray(0, Math.min(200, u8.length)));
  const encM = head.match(/encoding\s*=\s*["']([\w-]+)["']/i);
  if(encM && /utf-?16/i.test(encM[1])){ try{ return { text: new TextDecoder('utf-16le').decode(u8), enc:'UTF-16 (declarado, sin BOM)' }; }catch(_){ /* sigue con utf-8 */ } }
  try{ return { text: new TextDecoder('utf-8', { fatal:false }).decode(u8), enc: encM ? encM[1] : 'UTF-8' }; }
  catch(_){ return { text: toLatin1String(u8), enc:'latin1 (respaldo)' }; }
}
function ooxmlAttrsLower(el){ const m = {}; for(let i=0;i<el.attributes.length;i++){ const a = el.attributes[i]; m[a.localName.toLowerCase()] = a.value; } return m; }

/* Devuelve { rels:[{id,type,target,externalDeclared,kind}], state:'complete'|'partial'|'unavailable', reason } */
function ooxmlParseRelsFile(u8, relFileName){
  const { text, enc } = ooxmlDecodeBytes(u8);
  let doc = null, perr = false;
  try{ doc = new DOMParser().parseFromString(text, 'application/xml'); perr = !!(doc && doc.getElementsByTagName('parsererror').length); }catch(_){ perr = true; }
  if(!doc || perr || !doc.documentElement){
    // Respaldo: el mismo regex que usaba el analizador anterior a este parche, para no perder cobertura.
    const rels = []; const relTagRe = /<Relationship\b[^>]*\/?>(?:[\s\S]*?<\/Relationship>)?/gi; let m;
    while((m = relTagRe.exec(text))){
      const tag = m[0]; const idM = tag.match(/\bId\s*=\s*["']([^"']+)["']/i), typeM = tag.match(/\bType\s*=\s*["']([^"']+)["']/i), targetM = tag.match(/\bTarget\s*=\s*["']([^"']+)["']/i), tmM = tag.match(/\bTargetMode\s*=\s*["']([^"']+)["']/i);
      if(!targetM) continue;
      rels.push({ id:idM?idM[1]:'', type:typeM?typeM[1]:'', target:targetM[1], externalDeclared: !!(tmM && /external/i.test(tmM[1])), kind:'regex_fallback' });
    }
    return { rels, state:'partial', reason:`XML no interpretable (${relFileName}): se usó una búsqueda por patrones de texto como respaldo, no una revisión estructural`, enc };
  }
  const els = doc.getElementsByTagName('Relationship');
  const rels = []; const cap = Math.min(els.length, OOXML_LIMITS.maxRelsPerFile);
  for(let i = 0; i < cap; i++){
    const a = ooxmlAttrsLower(els[i]);
    if(!a.target) continue;
    rels.push({ id:a.id||'', type:a.type||'', target:a.target, externalDeclared: !!(a.targetmode && /^external$/i.test(a.targetmode)), kind:'dom' });
  }
  return { rels, state: els.length > OOXML_LIMITS.maxRelsPerFile ? 'partial' : 'complete', reason: els.length > OOXML_LIMITS.maxRelsPerFile ? `${relFileName}: más de ${OOXML_LIMITS.maxRelsPerFile} relaciones, solo se procesaron las primeras` : '', enc };
}

async function analyzeOoxmlRelationships(zip, names){
  const findings = [], hyperlinks = new Set();
  const relFiles = names.filter(n=>/_rels\/[^/]+\.rels$/i.test(n));
  const cov = { filesTotal: relFiles.length, filesParsedDom:0, filesFallback:0, filesSkippedLimit:0, filesTooLarge:0, state:'unavailable', notes:[] };
  const cap = relFiles.slice(0, OOXML_LIMITS.maxRelsFiles);
  if(relFiles.length > cap.length) findings.push({ sev:'low', role:'limitation', dim:'threat', id:'ooxml.relationships_omitted', confidence:1, evidence:{ state:'exceeded', analyzed:cap.length, total:relFiles.length }, title:'Relaciones del documento revisadas solo en parte', desc:'El resto no se ha examinado.' });
  if(relFiles.length > OOXML_LIMITS.maxRelsFiles) cov.filesSkippedLimit = relFiles.length - OOXML_LIMITS.maxRelsFiles;
  const seenExternal = []; // {relFile,id,type,target,externalDeclared}
  for(const relFile of cap){
    const entry = zip.file(relFile);
    if(zipEntryTooLarge(entry)){ cov.filesTooLarge++; cov.notes.push(`${relFile}: omitido por tamaño descomprimido anómalo`); continue; }
    const u8 = new Uint8Array(await entry.async('arraybuffer'));
    const parsed = ooxmlParseRelsFile(u8, relFile);
    if(parsed.state === 'partial') cov.filesFallback++; else cov.filesParsedDom++;
    if(parsed.reason) cov.notes.push(parsed.reason);
    for(const r of parsed.rels){
      const typeShort = (r.type || '').split('/').pop() || '(sin tipo)';
      const isHyperlink = /\/hyperlink$/i.test(r.type || '');
      const looksExternalUri = /^[a-z][a-z0-9+.\-]*:\/\//i.test(r.target) || /^\/\//.test(r.target);
      if(isHyperlink && r.externalDeclared){ hyperlinks.add(r.target); continue; }
      if(r.externalDeclared) seenExternal.push({ relFile, id:r.id, type:typeShort, target:r.target, mode:'declared' });
      else if(looksExternalUri) seenExternal.push({ relFile, id:r.id, type:typeShort, target:r.target, mode:'inferred' });
    }
  }
  cov.state = cov.filesTotal === 0 ? 'complete' : (cov.filesFallback > 0 || cov.filesTooLarge > 0 || cov.filesSkippedLimit > 0 ? 'partial' : 'complete');

  const declared = seenExternal.filter(e=>e.mode==='declared');
  const inferred = seenExternal.filter(e=>e.mode==='inferred');
  if(declared.length){
    const high = declared.filter(e=>OOXML_HIGH_RISK_REL_TYPES.includes(e.type));
    const rest = declared.filter(e=>!OOXML_HIGH_RISK_REL_TYPES.includes(e.type));
    if(high.length) findings.push({ sev:'high', dim:'threat', id:'file.ooxml_remote_template', confidence:0.85, evidenceGroup:'ooxml_external_rel',
      evidence:{ state:'confirmed', items: high.slice(0,8) },
      title:'Referencia externa remota a contenido que el documento puede cargar al abrirse', basic:'El documento puede descargar contenido de internet automáticamente al abrirlo, sin avisar.', eli5:'Es como una carta que, al abrirla, envía en secreto un mensajero a buscar algo más en otro sitio antes de que termines de leerla — puede traer contenido adicional, incluidas macros, sin que te des cuenta.',
      desc:`Relación(es) con destino externo declarado (TargetMode="External") de un tipo asociado a carga remota al abrir: ${high.slice(0,8).map(e=>`${e.type} → ${e.target}`).join('; ')}. Es la técnica conocida como "inyección de plantilla remota". Vigía no descarga ni sigue estos destinos.` });
    if(rest.length) findings.push({ sev:'med', dim:'threat', id:'file.ooxml_external_relationship_other', confidence:0.6, evidenceGroup:'ooxml_external_rel_other',
      evidence:{ state:'observed', items: rest.slice(0,8) },
      title:`Relación(es) externas declaradas de tipo no crítico (${[...new Set(rest.map(e=>e.type))].slice(0,5).join(', ')})`, basic:'El documento declara referencias a recursos externos que no son de los tipos habitualmente usados para cargar contenido peligroso al abrir.', eli5:'No todo lo que apunta "hacia fuera" es un truco: algunos documentos legítimos enlazan recursos externos para cosas normales, como la configuración de una impresora o un recurso de una plantilla de diseño.',
      desc:`${rest.slice(0,8).map(e=>`${e.type} → ${e.target}`).join('; ')}. Riesgo potencial de baja confianza: el tipo de relación no está entre los que suelen usarse para ejecutar código o inyectar plantillas remotas al abrir el documento. No se declara esto ni "seguro" ni "malicioso" solo por existir.` });
  }
  if(inferred.length) findings.push({ sev:'med', dim:'threat', id:'file.ooxml_relationship_target_no_mode', confidence:0.5, evidenceGroup:'ooxml_external_rel',
    evidence:{ state:'inferred', items: inferred.slice(0,8) },
    title:'Relación con una URL como destino pero sin declarar explícitamente TargetMode="External"', basic:'Una relación interna del documento apunta a una dirección de internet, pero sin marcar correctamente que es un destino externo.', eli5:'Es como una nota que apunta a una dirección de fuera de casa, pero sin el sello de "esto es de fuera" — el formato exige ese sello para tratarlo como externo, y aquí falta, aunque el destino en sí sea una dirección de internet.',
    desc:`${inferred.slice(0,8).map(e=>`${e.type} → ${e.target}`).join('; ')}. Según la norma OOXML, sin TargetMode="External" el destino debería tratarse como interno (una ruta dentro del propio archivo); que el texto del destino sea en realidad una URL absoluta es, como mínimo, una relación mal formada, y una forma conocida de intentar evadir filtros que solo buscan TargetMode="External" literal. Es una inferencia, no una confirmación de intención maliciosa: puede deberse a un generador de documentos con un error.` });

  return { findings, hyperlinks, coverage: cov };
}

/* ==================== FILE-RTF: campos, OLE y URLs con contexto estructural ====================
   Antes: INCLUDEPICTURE/INCLUDETEXT + "hay un http en TODO el documento" (falso positivo con cualquier
   enlace en el cuerpo del texto, y falso negativo de DDEAUTO, el vector real más usado en RTF malicioso).
   Ahora: escáner de grupos {..} con llaves balanceadas y profundidad acotada (nunca ejecuta nada; solo
   localiza texto), que aísla cada \fldinst y cada \object, y clasifica por SU PROPIO contenido, no por lo
   que haya en cualquier otra parte del documento. Límites: maxGroupScan 4000 grupos, maxGroupLen 500 KB,
   maxDepth 60. */
const RTF_LIMITS = Object.freeze({ maxGroupScan: 4000, maxGroupLen: 500 * 1024, maxDepth: 60 });
const RTF_RISKY_OBJCLASS = /equation|package|shockwave|activex|adobe\s*acrobat|winword\.document\.\d|packager/i;

// Extrae grupos {\keyword ...} de nivel superior que EMPIEZAN por uno de los keywords dados, con llaves
// balanceadas (cuenta '{'/'}' fuera de literales; RTF no tiene comillas que las contengan, así que basta
// contar llaves, saltando '\{' '\}' '\\' escapados). Acotado y tolerante a truncamiento.
function rtfExtractGroups(text, keywords){
  const groups = []; let truncated = false;
  const kwRe = new RegExp('\\\\(' + keywords.join('|') + ')\\b');
  for(let i = 0; i < text.length && groups.length < RTF_LIMITS.maxGroupScan; i++){
    if(text[i] !== '{') continue;
    // ¿Contiene este grupo, cerca de su apertura, uno de los keywords? (evita escanear cada '{' del documento)
    const peek = text.slice(i, i + 40);
    if(!kwRe.test(peek) && !/^\{\\\*?\\?(object|field|fldinst)/.test(peek)) continue;
    let depth = 0, j = i, end = -1;
    for(; j < text.length && j < i + RTF_LIMITS.maxGroupLen; j++){
      const c = text[j];
      if(c === '\\' ){ j++; continue; } // salta el carácter escapado (incluye \{ \} \\)
      if(c === '{') depth++;
      else if(c === '}'){ depth--; if(depth === 0){ end = j; break; } }
    }
    if(end === -1){ truncated = true; continue; }
    groups.push(text.slice(i, end + 1));
    i = end;
  }
  return { groups, truncated };
}

function rtfClassifyField(fieldGroup){
  const instM = /\\fldinst\b([\s\S]*?)(?:\\fldrslt\b|\}(?:\s*\{)?$)/.exec(fieldGroup) || /\\fldinst\b([\s\S]*)/.exec(fieldGroup);
  const inst = instM ? instM[1].replace(/\\'[0-9a-f]{2}/gi,' ').replace(/[{}]/g,' ').replace(/\\[a-z]+-?\d*\s?/gi,' ').trim() : '';
  const kwM = /^\s*(DDEAUTO|DDE|INCLUDEPICTURE|INCLUDETEXT|HYPERLINK|MACROBUTTON|REF|AUTOTEXT)\b/i.exec(inst);
  const kw = kwM ? kwM[1].toUpperCase() : (inst ? 'OTRO' : null);
  const urls = extractUrls(inst);
  return { instruction: inst.slice(0,300), keyword: kw, urls };
}

function analyzeRtfFieldsAndObjects(text){
  const findings = []; const cov = { fieldsScanned:0, fieldsTruncated:false, objectsScanned:0, objectsTruncated:false };
  const docUpdateFields = /\\updatefields\s*1\b/i.test(text) || /\{\\\*\\updatefields\s*1\}/i.test(text);

  const { groups: fieldGroups, truncated: ft } = rtfExtractGroups(text, ['field']);
  cov.fieldsScanned = fieldGroups.length; cov.fieldsTruncated = ft;
  const ddeauto = [], dde = [], includeWithUrl = [], macrobutton = [];
  for(const g of fieldGroups){
    const f = rtfClassifyField(g);
    if(f.keyword === 'DDEAUTO') ddeauto.push(f);
    else if(f.keyword === 'DDE') dde.push(f);
    else if((f.keyword === 'INCLUDEPICTURE' || f.keyword === 'INCLUDETEXT') && f.urls.length) includeWithUrl.push(f);
    else if(f.keyword === 'MACROBUTTON') macrobutton.push(f);
  }
  if(ddeauto.length) findings.push({ sev:'high', dim:'threat', id:'file.rtf_ddeauto_field', confidence:0.9, evidenceGroup:'rtf_dde',
    evidence:{ state:'confirmed', count:ddeauto.length, samples: ddeauto.slice(0,3).map(f=>f.instruction), autoUpdate: docUpdateFields },
    title:`Campo DDEAUTO: ejecuta un comando automáticamente al abrir el documento (${ddeauto.length})`,
    basic:'El documento contiene un campo que, en programas que lo soporten, lanza un comando externo en cuanto se abre o se actualiza, sin que hagas nada.', eli5:'Es como una carta con un resorte escondido que, nada más abrirla, aprieta un botón de otra máquina por su cuenta — no necesitas hacer clic en nada para que actúe.',
    desc:`${ddeauto.length} campo(s) con instrucción DDEAUTO, inspeccionado(s) dentro de su propio grupo {\\field...}, no por una palabra suelta en el documento: ${ddeauto.slice(0,3).map(f=>'"'+f.instruction+'"').join(' | ')}. DDEAUTO es un mecanismo de intercambio dinámico de datos que se ejecuta automáticamente al abrir/actualizar campos, y es la técnica documentada detrás de campañas reales de RTF/DOC maliciosos para lanzar cmd.exe o PowerShell.${docUpdateFields?' El documento además fuerza la actualización automática de campos al abrir (\\updatefields1), lo que hace más probable que se dispare sin interacción.':''} Vigía no ejecuta este campo.` });
  if(dde.length) findings.push({ sev:'med', dim:'threat', id:'file.rtf_dde_field', confidence:0.7, evidenceGroup:'rtf_dde',
    evidence:{ state:'observed', count:dde.length, samples: dde.slice(0,3).map(f=>f.instruction) },
    title:`Campo DDE (no automático) (${dde.length})`, basic:'El documento contiene un campo de intercambio de datos con otro programa, que normalmente requiere que el usuario confirme su actualización.', eli5:'Es parecido a DDEAUTO, pero esta variante suele pedir confirmación antes de actuar, así que por sí sola es menos peligrosa.',
    desc:`${dde.slice(0,3).map(f=>'"'+f.instruction+'"').join(' | ')}. A diferencia de DDEAUTO, un campo DDE simple normalmente necesita que el usuario acepte actualizarlo. Riesgo contextual: presente, pero menor que DDEAUTO.` });
  if(includeWithUrl.length) findings.push({ sev:'med', dim:'threat', id:'file.rtf_remote_template', confidence:0.75, evidenceGroup:'rtf_remote_include',
    evidence:{ state:'observed', count:includeWithUrl.length, samples: includeWithUrl.slice(0,3).map(f=>({instruction:f.instruction, urls:f.urls})), autoUpdate: docUpdateFields },
    title:'Campo de plantilla remota (INCLUDEPICTURE/INCLUDETEXT con una URL en su propia instrucción)', basic:'El documento puede cargar contenido de internet automáticamente al abrirlo, sin avisar.', eli5:'Es como una carta que, al abrirla, envía en secreto un mensajero a buscar algo más a una dirección concreta — la dirección está escrita dentro del propio campo, no es una coincidencia con un enlace suelto del texto.',
    desc:`${includeWithUrl.slice(0,3).map(f=>`"${f.instruction}"`).join(' | ')}. La URL se ha encontrado DENTRO de la instrucción del propio campo (no en otra parte del documento), así que la correlación es real, no una coincidencia de que ambas cosas existan en el mismo archivo. Es una técnica conocida para rastrear la apertura del archivo o encadenar un ataque posterior.` });
  if(macrobutton.length) findings.push({ sev:'low', dim:'threat', id:'file.rtf_macrobutton_field', confidence:0.5, evidenceGroup:'rtf_macrobutton',
    evidence:{ state:'observed', count:macrobutton.length, samples: macrobutton.slice(0,3).map(f=>f.instruction) },
    title:`Campo MACROBUTTON (${macrobutton.length})`, basic:'El documento tiene un botón asociado a una macro con nombre.', eli5:'Es un botón que, si el programa lo permite y hay macros habilitadas, ejecutaría una acción con ese nombre al pulsarlo — no actúa solo, necesita que alguien haga clic.',
    desc:`${macrobutton.slice(0,3).map(f=>'"'+f.instruction+'"').join(' | ')}. Requiere una macro con ese nombre y que el usuario pulse el botón; riesgo contextual de baja confianza por sí solo.` });
  if(docUpdateFields && !ddeauto.length) findings.push({ sev:'low', dim:'threat', id:'file.rtf_updatefields_flag', confidence:0.4, evidence:{ state:'observed' },
    title:'El documento fuerza la actualización automática de campos al abrirse', basic:'El documento está configurado para recalcular todos sus campos nada más abrirse, sin preguntar.', eli5:'Es un ajuste que dice "actualiza todo automáticamente al entrar", como una lista de la compra que se autorrellena sola en cuanto la abres.',
    desc:'Se encontró la marca \\updatefields1. Por sí sola es una característica legítima habitual (por ejemplo, para que un índice se actualice solo); solo se vuelve relevante si se combina con campos de riesgo (ya evaluados por separado).' });

  const { groups: objGroups, truncated: ot } = rtfExtractGroups(text, ['object']);
  cov.objectsScanned = objGroups.length; cov.objectsTruncated = ot;
  const embedded = [], linked = [], linkedAuto = [];
  for(const g of objGroups){
    const isLinked = /\\objlink\b/.test(g), isAutoLink = /\\objautlink\b/.test(g), isEmb = /\\objemb\b/.test(g) || (!isLinked && !isAutoLink);
    const clsM = /\\objclass\s+([^\\{}\s;]+)/.exec(g) || /\{\\\*\\objclass\s+([^\\{}\s;]+)/.exec(g);
    const cls = clsM ? clsM[1] : null;
    const risky = cls && RTF_RISKY_OBJCLASS.test(cls);
    const hasData = /\\objdata\b/.test(g);
    const item = { class: cls, risky, hasData };
    if(isAutoLink) linkedAuto.push(item); else if(isLinked) linked.push(item); else embedded.push(item);
  }
  if(linkedAuto.length) findings.push({ sev:'high', dim:'threat', id:'file.rtf_ole_linked_autoupdate', confidence:0.8, evidenceGroup:'rtf_ole',
    evidence:{ state:'confirmed', count:linkedAuto.length, classes: linkedAuto.map(o=>o.class).filter(Boolean) },
    title:`Objeto OLE VINCULADO con actualización automática (${linkedAuto.length})`, basic:'El documento enlaza a un objeto externo que se actualiza solo, sin preguntar, cada vez que se abre.', eli5:'En vez de traer una copia pegada, este documento trae un enlace en directo a otra cosa, y encima está configurado para refrescarse solo — así que lo que se muestra puede cambiar sin que hagas nada.',
    desc:`Detectado por \\objautlink dentro de su propio grupo {\\object...}${linkedAuto.some(o=>o.class)?`; tipo(s) declarado(s): ${linkedAuto.map(o=>o.class).filter(Boolean).join(', ')}`:''}. Es la variante de "vinculado" (no incrustado) con actualización automática: el contenido real vive fuera del archivo y se recarga solo. Vigía no sigue ni abre este vínculo.` });
  if(linked.length) findings.push({ sev:'med', dim:'threat', id:'file.rtf_ole_linked', confidence:0.7, evidenceGroup:'rtf_ole',
    evidence:{ state:'observed', count:linked.length, classes: linked.map(o=>o.class).filter(Boolean) },
    title:`Objeto OLE vinculado (no incrustado) (${linked.length})`, basic:'El documento enlaza a un objeto que vive fuera del archivo, en vez de llevar una copia dentro.', eli5:'Es como un marco de foto vacío con una nota que dice "la foto real está en otra casa": lo que se muestra depende de algo externo, no de una copia local.',
    desc:`Detectado por \\objlink dentro de su propio grupo {\\object...}${linked.some(o=>o.class)?`; tipo(s): ${linked.map(o=>o.class).filter(Boolean).join(', ')}`:''}. A diferencia de un objeto incrustado, este depende de un recurso externo. Vigía no lo sigue ni lo abre.` });
  const riskyEmb = embedded.filter(o=>o.risky);
  if(riskyEmb.length) findings.push({ sev:'high', dim:'threat', id:'file.rtf_ole_embedded_risky_class', confidence:0.75, evidenceGroup:'rtf_ole',
    evidence:{ state:'inferred', count:riskyEmb.length, classes: riskyEmb.map(o=>o.class) },
    title:`Objeto OLE incrustado de un tipo asociado a vulnerabilidades conocidas (${riskyEmb.map(o=>o.class).join(', ')})`, basic:'Dentro del documento hay un objeto incrustado de un tipo (editor de ecuaciones, "Package"…) que en el pasado se ha usado para aprovechar fallos de seguridad reales.', eli5:'Es como encontrar, dentro del sobre, justo el tipo de paquete que en el pasado se ha usado para colar sorpresas desagradables — no significa que este en concreto lo sea, pero es la clase de objeto a la que conviene prestar más atención.',
    desc:`Clase declarada (\\objclass): ${riskyEmb.map(o=>o.class).join(', ')}. Objetos de tipo "Equation"/"Package" y similares han sido el vector de exploits reales conocidos en RTF/Office (p. ej. CVE-2017-11882). Es una inferencia por el tipo declarado, no una confirmación de que el contenido concreto sea malicioso: Vigía no abre ni ejecuta el objeto.` });
  const restEmb = embedded.filter(o=>!o.risky && o.hasData);
  if(restEmb.length) findings.push({ sev:'med', dim:'threat', id:'file.rtf_ole_embedded', confidence:0.6, evidenceGroup:'rtf_ole',
    evidence:{ state:'observed', count:restEmb.length, classes: restEmb.map(o=>o.class).filter(Boolean) },
    title:`Objeto(s) OLE incrustado(s) (${restEmb.length})`, basic:'El documento incluye otro archivo escondido dentro, un tipo de contenido que se ha usado antes para aprovechar fallos de seguridad conocidos.', eli5:'Es como un documento con otro más pequeño pegado por dentro, invisible hasta que se activa.',
    desc:`Detectado(s) por \\objemb/\\objdata dentro de su(s) propio(s) grupo(s) {\\object...}${restEmb.some(o=>o.class)?`; tipo(s): ${restEmb.map(o=>o.class).filter(Boolean).join(', ')}`:''}. Revisa el origen del archivo antes de abrirlo si no lo esperabas. Vigía no extrae ni abre este contenido.` });

  cov.state = (ft || ot) ? 'partial' : 'complete';
  return { findings, coverage: cov };
}

/* ==================== FILE-FP + cobertura: orquestación y presentación ==================== */
function buildDocCoverage(kind, data){
  const rows = [];
  if(kind === 'pdf'){
    const c = data.structCoverage;
    rows.push(['Escaneo de palabras clave', 'Completo sobre el texto completo del archivo (metodología tipo "pdfid"; no ve dentro de flujos comprimidos no descomprimidos).']);
    let struct;
    if(c.reason && !c.catalogFound && !c.objects) struct = `No realizado: ${c.reason}.`;
    else struct = `${{complete:'Completo',partial:'Parcial',unavailable:'No disponible'}[c.state]}: ${imgNum(c.objects)} objeto(s) localizados${c.truncatedObjects?' (límite alcanzado, puede haber más)':''}. Catálogo: ${c.catalogFound ? 'encontrado y recorrido' : (c.catalogConfirmedAbsent ? 'ausencia comprobada dentro de los límites' : 'no localizado dentro de los límites, cobertura no garantizada')}.`;
    rows.push(['Resolución estructural (Catalog/OpenAction/Names/AcroForm)', struct]);
    if(c.encrypted) rows.push(['Contenido cifrado', 'No legible: textos y flujos protegidos con contraseña quedan fuera de la revisión. Solo se examina la estructura visible.']);
    if(c.objstm) rows.push(['Flujos de objetos comprimidos (/ObjStm)', c.objstm.unavailableApi ? 'No disponible en este navegador.' : `${c.objstm.attempted} encontrado(s), ${c.objstm.decompressed} descomprimido(s) (${c.objstm.objectsFound} objeto(s) recuperados)${c.objstm.failed?`, ${c.objstm.failed} fallido(s)`:''}${c.objstm.skippedLimit?`, ${c.objstm.skippedLimit} omitido(s) por tamaño`:''}.`]);
  } else if(kind === 'ooxml'){
    const c = data.relCoverage;
    rows.push(['Relaciones OOXML (_rels/*.rels)', `${c.filesTotal} archivo(s) de relaciones; ${c.filesParsedDom} interpretado(s) con analizador XML estructural, ${c.filesFallback} con búsqueda de texto de respaldo (XML no válido)${c.filesTooLarge?`, ${c.filesTooLarge} omitido(s) por tamaño anómalo`:''}${c.filesSkippedLimit?`, ${c.filesSkippedLimit} no procesado(s) por superar el límite de archivos`:''}.`]);
    rows.push(['Macros / objetos incrustados / discordancias', 'No se ejecutan. Los hallazgos de esta revisión, si los hay, figuran en las evidencias; esta fila no acredita una revisión completa.']);
  } else if(kind === 'rtf'){
    const c = data.fieldCoverage;
    rows.push(['Campos ({\\field...\\fldinst...})', `${c.fieldsScanned} grupo(s) de campo localizados y clasificados por su propio contenido${c.fieldsTruncated?' (algún grupo no se pudo delimitar del todo: cobertura parcial)':''}.`]);
    rows.push(['Objetos OLE ({\\object...})', `${c.objectsScanned} grupo(s) de objeto localizados y clasificados (incrustado/vinculado/vinculado con actualización automática)${c.objectsTruncated?' (algún grupo no se pudo delimitar del todo: cobertura parcial)':''}.`]);
  }
  const state = kind === 'pdf' ? data.structCoverage.state : kind === 'ooxml' ? data.relCoverage.state : (data.fieldCoverage.fieldsTruncated || data.fieldCoverage.objectsTruncated ? 'partial' : 'complete');
  return { rows, state };
}
function renderDocCoverageBlock(cov){
  if(!cov || !cov.rows || !cov.rows.length) return '';
  const rows = cov.rows.map(([k,v])=>`<div class="hdr-row"><span class="hdr-name">${escapeHtml(k)}</span><span class="hdr-val">${escapeHtml(v)}</span></div>`).join('');
  return `<div class="result-block" data-doc-coverage="${escapeHtml(cov.state)}"><h3>Qué se ha revisado y qué no</h3><div class="headers-table">${rows}</div>
    <p class="hint vg-mt-1-5">Vigía no ejecuta macros, JavaScript, acciones, formularios, campos, objetos OLE ni destinos externos: solo analiza la estructura del archivo. No se declara este archivo "limpio", "seguro" ni "malicioso" únicamente a partir de estas comprobaciones.</p></div>`;
}

// Cifrado declarado en la estructura (diccionario trailer o XRef), no por una mención de /Encrypt en el texto.
function pdfDeclaresEncryption(text){
  const sinFlujos = text.replace(/\bstream\r?\n[\s\S]*?endstream/g, '');
  const dicts = (sinFlujos.match(/(?:^|[\r\n])trailer\s*<<[\s\S]{0,4000}?startxref/g) || []).concat((sinFlujos.match(/\d+\s+\d+\s+obj\s*<<[\s\S]{0,2000}?>>\s*(?=stream|endobj)/g) || []).filter(d => /\/Type\s*\/XRef\b/.test(d)));
  return dicts.some(d => /\/Encrypt\s+\d+\s+\d+\s+R/.test(d.replace(/\((?:\\.|[^\\)])*\)/g, '')));
}
async function analyzePdfBytesFull(bytes){
  const kw = analyzePdfBytes(bytes); // escaneo de palabras clave (sin cambios: red de seguridad ya validada)
  const groupShare = { '/JavaScript':'pdf_javascript', '/JS':'pdf_javascript', '/OpenAction':'pdf_openaction', '/EmbeddedFile':'pdf_embedded_files' };
  kw.findings.forEach(f=>{ if(f.evidence && groupShare[f.evidence.key]) f.evidenceGroup = groupShare[f.evidence.key]; });
  const text = toLatin1String(bytes);
  const struct = await analyzePdfStructure(bytes, text);
  const findings = kw.findings.filter(f=>f.sev !== 'ok').concat(struct.findings);
  const hyperlinks = new Set([...kw.hyperlinks]);
  const cifrado = pdfDeclaresEncryption(text);
  if(cifrado){
    struct.coverage.state = 'partial'; struct.coverage.encrypted = true;
    findings.push({ sev:'ok', id:'file.pdf_encrypted', confidence:1, evidence:{ state:'encrypted' }, title:'Revisión parcial del PDF protegido con contraseña',
      desc:'Solo hemos podido revisar parte del PDF. El contenido está protegido con contraseña. Confirma con quien te lo envió que esperabas este documento.' });
  }
  if(!cifrado && findings.filter(f=>f.sev !== 'ok').length === 0){
    findings.push({ sev:'ok', id:'file.pdf_no_risk_keywords', confidence:1, evidence:{}, title:'Sin señales de riesgo en las comprobaciones realizadas',
      desc:'No se encontraron referencias a JavaScript, acciones automáticas, archivos incrustados u otros elementos de riesgo típicos, ni en el escaneo de palabras clave ni en la resolución estructural de Catalog/Names/AcroForm dentro de los límites aplicados. Esto no declara el archivo "limpio" ni "seguro": solo que estas comprobaciones concretas no encontraron nada.' });
  }
  return { findings, hyperlinks:[...hyperlinks], meta:kw.meta, structCoverage: struct.coverage };
}

/* =========================================================================
   v206 FASE 5 — OOXML / OFFICE PROFUNDO (V206-09). Cinco niveles SEPARADOS para macros (la presencia de VBA NO equivale a malware):
     presencia → extracción → contenido → autoexec → comportamiento sospechoso
   · presencia: existe vbaProject.bin / xl/macrosheets.  · extracción: se pudo leer el contenedor OLE y descomprimir el código (MS-OVBA).
   · contenido: módulos y procedimientos encontrados.  · autoexec: procedimientos que Office ejecuta solo (AutoOpen, Workbook_Open…).
   · comportamiento: el código llama a shell/descarga/escritura/ofuscación… Todo estructural y acotado: nada se ejecuta ni se evalúa.
   ========================================================================= */
const CFB_LIMITS = Object.freeze({ maxSectors: 400000, maxStreamBytes: 24*1024*1024, maxEntries: 4000, maxModules: 250, maxModuleSource: 3*1024*1024, maxTotalSource: 10*1024*1024, maxFormulasPerSheet: 20000 });
function parseCfb(bytes){
  const out = { ok:false, state:'unavailable', anomalies:[], entries:[], streams:new Map() }; const n = bytes.length;
  if(n < 512 || !(bytes[0] === 0xD0 && bytes[1] === 0xCF && bytes[2] === 0x11 && bytes[3] === 0xE0 && bytes[4] === 0xA1 && bytes[5] === 0xB1 && bytes[6] === 0x1A && bytes[7] === 0xE1)){ out.anomalies.push('no_es_cfb'); return out; }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, n); const sectorShift = dv.getUint16(30, true), miniShift = dv.getUint16(32, true);
  if(sectorShift !== 9 && sectorShift !== 12){ out.anomalies.push('tamano_de_sector_invalido'); return out; } const ss = 1 << sectorShift, mss = 1 << miniShift; const cutoff = dv.getUint32(56, true) || 4096;
  const secOff = s => (s + 1) * ss; const nSectorsFile = Math.max(0, Math.floor((n - ss) / ss) + 1);
  if(nSectorsFile > CFB_LIMITS.maxSectors){ out.anomalies.push('demasiados_sectores'); out.state = 'partial'; return out; }
  const nFat = dv.getUint32(44, true), firstDir = dv.getUint32(48, true), firstMiniFat = dv.getUint32(60, true), nMiniFat = dv.getUint32(64, true), firstDifat = dv.getUint32(68, true), nDifat = dv.getUint32(72, true);
  const difat = []; for(let i = 0; i < 109; i++){ const v = dv.getUint32(76 + i * 4, true); if(v < 0xFFFFFFFA) difat.push(v); }
  { let d = firstDifat, guard = 0; while(d < 0xFFFFFFFA && guard++ < Math.min(nDifat, 2000) && secOff(d) + ss <= n){ const base = secOff(d); for(let i = 0; i < ss / 4 - 1; i++){ const v = dv.getUint32(base + i * 4, true); if(v < 0xFFFFFFFA) difat.push(v); } d = dv.getUint32(base + ss - 4, true); } }
  const fat = []; for(const fs of difat.slice(0, Math.max(nFat, difat.length))){ const base = secOff(fs); if(base + ss > n){ out.anomalies.push('sector_fat_fuera_del_archivo'); continue; } for(let i = 0; i < ss / 4; i++) fat.push(dv.getUint32(base + i * 4, true)); }
  const chain = (start, limit) => { const res = []; let s = start, guard = 0; const seen = new Set(); while(s < 0xFFFFFFFA && guard++ < CFB_LIMITS.maxSectors){ if(seen.has(s)){ out.anomalies.push('ciclo_en_cadena_fat'); break; } seen.add(s); res.push(s); if(limit && res.length * ss >= limit) break; s = fat[s] === undefined ? 0xFFFFFFFE : fat[s]; } return res; };
  const readChain = (start, size) => { const secs = chain(start, size); const need = Math.min(size, CFB_LIMITS.maxStreamBytes); const buf = new Uint8Array(need); let w = 0; for(const s of secs){ const o = secOff(s); if(o + ss > n && o >= n) break; const len = Math.min(ss, need - w, Math.max(0, n - o)); buf.set(bytes.subarray(o, o + len), w); w += len; if(w >= need) break; } return w < need ? buf.subarray(0, w) : buf; };
  // directorio
  const dirBytes = readChain(firstDir, Math.min(CFB_LIMITS.maxEntries * 128, nSectorsFile * ss)); const nEnt = Math.min(CFB_LIMITS.maxEntries, Math.floor(dirBytes.length / 128)); const ddv = new DataView(dirBytes.buffer, dirBytes.byteOffset, dirBytes.byteLength);
  const ents = []; for(let i = 0; i < nEnt; i++){ const p = i * 128; const nl = ddv.getUint16(p + 64, true); const type = dirBytes[p + 66]; if(type === 0){ ents.push(null); continue; } const name = nl >= 2 ? new TextDecoder('utf-16le').decode(dirBytes.subarray(p, p + Math.min(64, nl - 2))) : ''; ents.push({ i, name, type, left:ddv.getUint32(p + 68, true), right:ddv.getUint32(p + 72, true), child:ddv.getUint32(p + 76, true), start:ddv.getUint32(p + 116, true), size:ddv.getUint32(p + 120, true) }); }
  if(!ents[0] || ents[0].type !== 5){ out.anomalies.push('sin_entrada_raiz'); out.state = 'partial'; return out; }
  const root = ents[0]; let miniStream = null; let miniFat = null;
  const getMini = () => { if(miniStream) return miniStream; miniStream = readChain(root.start, root.size); const mf = []; const secs = chain(firstMiniFat, nMiniFat * ss); for(const s of secs){ const o = secOff(s); if(o + ss > n) break; for(let i = 0; i < ss / 4; i++) mf.push(dv.getUint32(o + i * 4, true)); } miniFat = mf; return miniStream; };
  const readStream = e => { if(e.size > CFB_LIMITS.maxStreamBytes) return null; if(e.size < cutoff){ const ms = getMini(); const res = new Uint8Array(e.size); let s = e.start, w = 0, guard = 0; while(s < 0xFFFFFFFA && w < e.size && guard++ < 200000){ const o = s * mss; if(o >= ms.length) break; const len = Math.min(mss, e.size - w, ms.length - o); res.set(ms.subarray(o, o + len), w); w += len; s = miniFat[s] === undefined ? 0xFFFFFFFE : miniFat[s]; } return w < e.size ? res.subarray(0, w) : res; } return readChain(e.start, e.size); };
  // recorrido del árbol de directorios → rutas
  const paths = []; const visit = (idx, prefix, depth) => { if(idx >= 0xFFFFFFFA || depth > 64 || !ents[idx] || paths.length > CFB_LIMITS.maxEntries) return; const e = ents[idx]; visit(e.left, prefix, depth + 1); const full = prefix ? prefix + '/' + e.name : e.name; paths.push({ path:full, e }); if(e.type === 1) visit(e.child, full, depth + 1); visit(e.right, prefix, depth + 1); };
  visit(root.child, '', 0);
  out.entries = paths.map(p => ({ path:p.path, type:p.e.type, size:p.e.size })); out.readByPath = path => { const f = paths.find(p => p.path.toLowerCase() === String(path).toLowerCase()); return f && f.e.type === 2 ? readStream(f.e) : null; };
  out.ok = true; out.state = out.anomalies.length ? 'partial' : 'complete'; return out;
}
function ovbaDecompress(buf, start, maxOut){
  const out = []; let pos = start || 0; maxOut = maxOut || CFB_LIMITS.maxModuleSource; if(buf[pos] !== 0x01) return null; pos++;
  while(pos + 2 <= buf.length && out.length < maxOut){
    const header = buf[pos] | (buf[pos + 1] << 8); const size = (header & 0x0FFF) + 3; const compressed = (header >> 15) & 1; const chunkEnd = Math.min(buf.length, pos + size); pos += 2; const chunkStart = out.length;
    if(!compressed){ for(let i = 0; i < 4096 && pos < chunkEnd; i++) out.push(buf[pos++]); continue; }
    while(pos < chunkEnd){ const fb = buf[pos++]; for(let bit = 0; bit < 8 && pos < chunkEnd; bit++){
      if(((fb >> bit) & 1) === 0){ out.push(buf[pos++]); }
      else { if(pos + 2 > chunkEnd) { pos = chunkEnd; break; } const token = buf[pos] | (buf[pos + 1] << 8); pos += 2; const diff = out.length - chunkStart; let bits = 4; while((1 << bits) < diff && bits < 12) bits++; const lenMask = 0xFFFF >> bits; const length = (token & lenMask) + 3; const offset = ((token & (~lenMask & 0xFFFF)) >> (16 - bits)) + 1; if(offset > out.length) return Uint8Array.from(out); for(let k = 0; k < length && out.length < maxOut; k++) out.push(out[out.length - offset]); } } }
  }
  return Uint8Array.from(out);
}
const VBA_AUTOEXEC = /^(AutoOpen|AutoClose|AutoExec|AutoExit|AutoNew|Auto_Open|Auto_Close|Document_Open|Document_Close|Document_New|Workbook_Open|Workbook_BeforeClose|Workbook_Activate|Workbook_Deactivate|Presentation_Open|Presentation_Close|Auto_Activate|Auto_Deactivate)$/i;
const VBA_BEHAVIORS = [
  { k:'shell_exec', label:'ejecución de comandos (Shell / WScript.Shell / cmd / PowerShell)', re:/\b(?:Shell\s*\(|Shell\s+["'(\w]|WScript\.Shell|\.Run\s*\(|\.Exec\s*\(|cmd(?:\.exe)?\s*\/c|powershell|mshta|rundll32|regsvr32|wmic)\b/i, w:3 },
  { k:'download', label:'descarga de red (XMLHTTP / WinHttp / URLDownloadToFile / ADODB.Stream)', re:/(?:MSXML2\.(?:Server)?XMLHTTP|Microsoft\.XMLHTTP|WinHttp\.WinHttpRequest|URLDownloadToFile|ADODB\.Stream|InternetOpenUrl|\.Open\s*["']GET)/i, w:3 },
  { k:'file_write', label:'escritura de archivos/ejecutables (Open … For Output, SaveToFile, FileSystemObject)', re:/(?:For\s+(?:Output|Binary)\s+As|\.SaveToFile|Scripting\.FileSystemObject|CreateTextFile|\bKill\s+|Environ\s*\(\s*["'](?:TEMP|TMP|APPDATA|USERPROFILE))/i, w:2 },
  { k:'winapi_declare', label:'declaración de API de Windows (Declare Function/Sub)', re:/\bDeclare\s+(?:PtrSafe\s+)?(?:Function|Sub)\s+\w+\s+Lib\s+["'](?:kernel32|user32|urlmon|shell32|ntdll|advapi32|wininet)/i, w:2 },
  { k:'shellcode', label:'memoria ejecutable / shellcode (VirtualAlloc, RtlMoveMemory, CreateThread)', re:/\b(?:VirtualAlloc|RtlMoveMemory|CreateThread|WriteProcessMemory|CallWindowProc|EnumSystemLocales)\b/i, w:4 },
  { k:'wmi_object', label:'objetos del sistema (GetObject winmgmts / Shell.Application / CreateObject)', re:/\b(?:GetObject\s*\(\s*["']winmgmts|Shell\.Application|CreateObject\s*\(\s*["'](?:WScript|Scripting|MSXML2|Microsoft\.XMLHTTP|WinHttp|ADODB|Shell))/i, w:2 },
  { k:'obfuscation', label:'ofuscación (Chr()/StrReverse/concatenaciones masivas)', re:null, w:2 },
];
function analyzeVbaModules(mods){
  const autoexec = [], behaviors = {}, procs = []; let chr = 0, rev = 0;
  for(const m of mods){ const code = m.source || ''; const lines = code.split(/\r?\n/);
    for(const ln of lines){ const t = ln.trim(); const pm = t.match(/^(?:(?:Public|Private|Friend)\s+)?(?:Static\s+)?(Sub|Function)\s+([A-Za-z_]\w*)/i); if(pm){ procs.push({ module:m.name, name:pm[2], kind:pm[1] }); if(VBA_AUTOEXEC.test(pm[2])) autoexec.push({ module:m.name, proc:pm[2], docModule: m.type === 'document' || /^(ThisDocument|ThisWorkbook|Sheet\d+|Hoja\d+)$/i.test(m.name) }); } }
    const noComments = lines.filter(l => !/^\s*(?:'|Rem\b)/i.test(l)).join('\n');
    for(const b of VBA_BEHAVIORS){ if(b.re && b.re.test(noComments)){ (behaviors[b.k] = behaviors[b.k] || { label:b.label, w:b.w, modules:[] }).modules.push(m.name); } }
    chr += (noComments.match(/\bChrW?\s*\(/gi) || []).length; rev += (noComments.match(/\bStrReverse\s*\(/gi) || []).length; }
  if(chr >= 25 || rev >= 2) behaviors.obfuscation = { label:VBA_BEHAVIORS[6].label, w:2, modules:[], detail:{ chr, strReverse:rev } };
  return { autoexec, behaviors, procs };
}
function parseVbaProject(bytes){
  const out = { state:'unavailable', anomalies:[], modules:[], projectStreams:[], pcodeOnly:[], cfb:null };
  const cfb = parseCfb(bytes); out.cfb = { state:cfb.state, anomalies:cfb.anomalies, entries:cfb.entries.length }; if(!cfb.ok){ out.anomalies.push(...cfb.anomalies); return out; }
  const dirPath = cfb.entries.map(e => e.path).find(p => /(^|\/)VBA\/dir$/i.test(p)); if(!dirPath){ out.anomalies.push('sin_flujo_VBA_dir'); out.state = 'partial'; out.projectStreams = cfb.entries.filter(e => e.type === 2).map(e => e.path).slice(0, 30); return out; }
  const vbaPrefix = dirPath.replace(/dir$/i, ''); const dirRaw = cfb.readByPath(dirPath); const dir = dirRaw ? ovbaDecompress(dirRaw, 0, 4 * 1024 * 1024) : null; if(!dir){ out.anomalies.push('dir_no_descomprimible'); out.state = 'partial'; return out; }
  const dv = new DataView(dir.buffer, dir.byteOffset, dir.byteLength); let p = 0; const mods = []; let cur = null; let guard = 0;
  while(p + 6 <= dir.length && guard++ < 20000){ const id = dv.getUint16(p, true); let size = dv.getUint32(p + 2, true); if(id === 0x09){ p += 6 + 4 + 2; continue; } // PROJECTVERSION: size=4 y 6 bytes de datos
    if(size > dir.length - p - 6){ out.anomalies.push('registro_dir_truncado'); break; } const data = dir.subarray(p + 6, p + 6 + size); const str = () => new TextDecoder('latin1').decode(data);
    switch(id){ case 0x19: cur = { name:str(), stream:null, offset:0, type:'procedural' }; if(mods.length < CFB_LIMITS.maxModules) mods.push(cur); break; case 0x47: if(cur) cur.nameUnicode = new TextDecoder('utf-16le').decode(data); break; case 0x1A: if(cur) cur.stream = str(); break; case 0x32: if(cur && !cur.stream) cur.stream = new TextDecoder('utf-16le').decode(data); break; case 0x31: if(cur && size >= 4) cur.offset = new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(0, true); break; case 0x21: if(cur) cur.type = 'procedural'; break; case 0x22: if(cur) cur.type = 'document'; break; }
    p += 6 + size; }
  let total = 0; for(const m of mods){ const sname = m.stream || m.name; const raw = cfb.readByPath(vbaPrefix + sname); if(!raw){ m.source = null; m.state = 'stream_ausente'; out.anomalies.push('modulo_sin_flujo:' + m.name); continue; }
    const dec = ovbaDecompress(raw, m.offset, CFB_LIMITS.maxModuleSource); if(!dec){ m.source = null; m.state = 'no_descomprimible'; if(raw.length > 200) out.pcodeOnly.push(m.name); continue; } total += dec.length; if(total > CFB_LIMITS.maxTotalSource){ out.anomalies.push('limite_total_de_codigo'); break; }
    m.source = new TextDecoder('latin1').decode(dec); m.state = 'ok'; m.size = dec.length; m.rawSize = raw.length; if(dec.length === 0 && raw.length > 1500) out.pcodeOnly.push(m.name); }
  out.modules = mods; out.state = mods.length && mods.every(m => m.state === 'ok') && !out.anomalies.length ? 'complete' : (mods.some(m => m.state === 'ok') ? 'partial' : 'partial'); return out;
}
function xmlAttr(tag, name){ const m = new RegExp('\\b' + name + '\\s*=\\s*("([^"]*)"|\'([^\']*)\')', 'i').exec(tag); return m ? (m[2] !== undefined ? m[2] : m[3]) : null; }
const AX_RISKY = { '{0E59F1D5-1FBE-11D0-8FF2-00A0D10038BC}':'Microsoft Script Control (ejecuta VBScript/JScript)', '{8856F961-340A-11D0-A96B-00C04FD705A2}':'WebBrowser (Shell.Explorer)', '{D27CDB6E-AE6D-11CF-96B8-444553540000}':'Shockwave Flash', '{5220CB21-C88D-11CF-B347-00AA00A28331}':'Microsoft Licensed Class Manager', '{00024500-0000-0000-C000-000000000046}':'Excel.Application' };
async function analyzeOoxmlDeep(zip, names, ctx){
  const F = []; const out = { findings:F, vba:null, state:{ vba:{ presence:false, extraction:'not_attempted' }, xlm:{ presence:false }, activex:{ presence:false }, customUI:{ presence:false }, dde:{ presence:false } } };
  const readStr = async n => { const e = zip.file(n); if(!e || zipEntryTooLarge(e)) return null; return await e.async('string'); };
  const readBytes = async n => { const e = zip.file(n); if(!e || zipEntryTooLarge(e)) return null; return new Uint8Array(await e.async('arraybuffer')); };
  const group = 'ooxml.macros';
  // ---------- VBA: presencia → extracción → contenido → autoexec → comportamiento ----------
  const vbaName = names.find(n => /(^|\/)vbaProject\.bin$/i.test(n));
  if(vbaName){ out.state.vba.presence = true; const vb = await readBytes(vbaName);
    if(!vb){ out.state.vba.extraction = 'skipped_size'; F.push({ sev:'low', id:'ooxml.vba_extraction', confidence:1, evidenceGroup:group, evidence:{ state:'exceeded' }, title:'VBA presente pero NO se ha intentado extraer (tamaño por encima del límite)', basic:'El proyecto de macros es demasiado grande para leerlo con seguridad.', eli5:'La caja de macros es tan grande que no se ha abierto.', desc:'Solo se confirma la presencia. «Sin comportamiento sospechoso detectado» no es aplicable: no se leyó el código.' }); }
    else { const proj = parseVbaProject(vb); out.vba = proj; out.state.vba.extraction = proj.state;
      const ok = proj.modules.filter(m => m.state === 'ok'); const ana = ok.length ? analyzeVbaModules(ok) : { autoexec:[], behaviors:{}, procs:[] }; if(ok.length) out.vbaAnalysis = ana; // sin módulos extraídos NO hay análisis de contenido (no se presenta «sin comportamiento»)
      F.push({ sev: proj.state === 'unavailable' ? 'low' : (proj.state === 'complete' ? 'ok' : 'low'), id:'ooxml.vba_extraction', confidence:0.95, evidenceGroup:group, evidence:{ state:proj.state, modules:proj.modules.length, extracted:ok.length, anomalies:proj.anomalies.slice(0, 8), pcodeOnly:proj.pcodeOnly.slice(0, 8), cfb:proj.cfb },
        title: proj.state === 'unavailable' ? 'VBA presente: no se pudo leer el contenedor OLE (extracción NO disponible)' : `Extracción de VBA: ${ok.length}/${proj.modules.length} módulo(s) descomprimidos (${proj.state})`, basic:'Se ha intentado leer el código de las macros del documento.', eli5:'Se abrió la caja de macros para ver qué instrucciones lleva dentro.',
        desc:`Estado: ${proj.state}. ${proj.anomalies.length ? 'Anomalías: ' + proj.anomalies.slice(0, 5).join(', ') + '. ' : ''}${proj.pcodeOnly.length ? 'Módulos cuyo código fuente está vacío pero llevan datos compilados (p-code): posible «VBA stomping» (' + proj.pcodeOnly.slice(0, 3).join(', ') + '). ' : ''}Si la extracción no es completa, la ausencia de hallazgos sobre el contenido NO descarta comportamiento.` });
      if(ok.length){ F.push({ sev:'ok', id:'ooxml.vba_contents', confidence:0.95, evidenceGroup:group, evidence:{ state:'parsed', modules: ok.map(m => [m.name, m.type, m.size]).slice(0, 30), procedures: ana.procs.length }, title:`Contenido VBA: ${ok.length} módulo(s), ${ana.procs.length} procedimiento(s)`, basic:'Lista de módulos y procedimientos del código de macros.', eli5:'El índice de lo que hay dentro de la caja de macros.', desc:ok.slice(0, 15).map(m => `${m.name} (${m.type}, ${m.size} B): ${ana.procs.filter(x => x.module === m.name).map(x => x.name).slice(0, 6).join(', ') || '—'}`).join('\n') + '\nPresencia de macros no equivale a malware: muchas hojas de cálculo legítimas las usan.' }); }
      const behKeys = Object.keys(ana.behaviors); const behScore = behKeys.reduce((a, k) => a + ana.behaviors[k].w, 0);
      if(ana.autoexec.length) F.push({ sev:'med', dim:'threat', id:'ooxml.vba_autoexec', confidence:0.9, evidenceGroup:group, evidence:{ state:'detected', level:'procedure_defined', procedures: ana.autoexec.slice(0, 10) }, title:`Autoejecución VBA: ${ana.autoexec.map(a => a.proc).slice(0, 4).join(', ')}`, basic:'El código define procedimientos que Office ejecuta solo al abrir/cerrar el documento.', eli5:'Instrucciones programadas para ponerse en marcha en cuanto abres el documento (si activas las macros).', desc:`Procedimientos DEFINIDOS en el código extraído (no palabras sueltas): ${ana.autoexec.map(a => a.module + '.' + a.proc).slice(0, 6).join(', ')}. Sigue necesitando que el usuario habilite el contenido/macros, salvo documentos de confianza.` });
      if(behKeys.length) F.push({ sev: (ana.autoexec.length && behScore >= 3) ? 'high' : (behScore >= 3 ? 'med' : 'low'), dim:'threat', id:'ooxml.vba_behavior_suspicious', confidence: ana.autoexec.length && behScore >= 3 ? 0.85 : 0.6, evidenceGroup:group, evidence:{ state:'detected', level:'code_pattern', behaviors: behKeys.map(k => [k, ana.behaviors[k].modules]), score:behScore, autoexec:ana.autoexec.length > 0 }, title: `${ana.autoexec.length && behScore >= 3 ? 'Autoejecución + ' : ''}comportamiento sospechoso en el código VBA: ${behKeys.map(k => ana.behaviors[k].label.split(' (')[0]).slice(0, 3).join(', ')}`, basic:'El código extraído llama a funciones típicas de descarga, ejecución o escritura de archivos.', eli5:'Las instrucciones de la caja no solo calculan: piden cosas a internet o lanzan programas.',
        desc:`${behKeys.map(k => '• ' + ana.behaviors[k].label + ' en ' + [...new Set(ana.behaviors[k].modules)].slice(0, 3).join(', ')).join('\n')}\nNivel de evidencia: patrón en el CÓDIGO EXTRAÍDO (no cadena suelta del binario). ${ana.autoexec.length ? 'Combinado con autoejecución es el perfil típico de un dropper de macros; ' : ''}también lo usan macros corporativas legítimas (informes que llaman a servicios, exportaciones). Es indicador, no veredicto.` });
      if(proj.pcodeOnly.length) F.push({ sev:'med', dim:'threat', id:'ooxml.vba_stomping', confidence:0.55, evidenceGroup:group, evidence:{ state:'detected', modules:proj.pcodeOnly.slice(0, 8) }, title:`Posible «VBA stomping»: ${proj.pcodeOnly.length} módulo(s) con código fuente vacío y datos compilados`, basic:'El código legible de algún módulo está vacío pero conserva el compilado.', eli5:'Borraron las instrucciones legibles pero dejaron las ya traducidas a lenguaje máquina: pasa el escáner pero sigue funcionando.', desc:`Módulos: ${proj.pcodeOnly.slice(0, 4).join(', ')}. Es una técnica para esquivar análisis estáticos; también puede ser un fichero dañado. Vigía no analiza el p-code.` }); } }
  // ---------- XLM / Excel 4: macrosheets ----------
  const macroSheets = names.filter(n => /^xl\/macrosheets\/sheet\d+\.xml$/i.test(n));
  if(macroSheets.length){ out.state.xlm.presence = true; const wb = await readStr('xl/workbook.xml'); const hidden = []; let autoOpen = false; if(wb){ for(const m of wb.matchAll(/<sheet\b[^>]*>/gi)){ const st = xmlAttr(m[0], 'state'); if(st && /hidden/i.test(st)) hidden.push([xmlAttr(m[0], 'name'), st]); } autoOpen = /<definedName\b[^>]*name\s*=\s*"(?:_xlnm\.)?Auto_Open"/i.test(wb); }
    const XLM_FN = /\b(EXEC|CALL|REGISTER|RUN|FORMULA\.FILL|FORMULA|HALT|URLDownloadToFile\w*|GET\.WORKSPACE|ALERT|WAIT|ECHO|OPEN|SAVE\.AS)\s*\(/gi; const fnHits = {}; let formulas = 0; let urls = new Set(); const exeStrings = [];
    for(const n of macroSheets.slice(0, 10)){ const xml = await readStr(n); if(!xml) continue; for(const fm of xml.matchAll(/<f\b[^>]*>([\s\S]*?)<\/f>/gi)){ if(++formulas > CFB_LIMITS.maxFormulasPerSheet) break; const f = fm[1].replace(/&quot;/g, '"').replace(/&amp;/g, '&'); for(const hm of f.matchAll(XLM_FN)){ const k = hm[1].toUpperCase().replace(/\w{0,64}DownloadToFile\w{0,64}/i, 'URLDownloadToFile'); fnHits[k] = (fnHits[k] || 0) + 1; } extractUrls(f).slice(0, 3).forEach(u => urls.add(u)); if(/\.(exe|dll|bat|vbs|ps1)\b/i.test(f)) exeStrings.push(f.slice(0, 80)); } }
    const danger = ['EXEC','CALL','REGISTER','URLDownloadToFile','RUN'].filter(k => fnHits[k]); const behavior = danger.length >= 1 && (fnHits.EXEC || fnHits.CALL || fnHits.URLDownloadToFile);
    out.state.xlm = { presence:true, sheets:macroSheets.length, hidden:hidden.length, autoOpen, formulas, fnHits };
    F.push({ sev: (autoOpen && behavior) ? 'high' : (behavior || hidden.length ? 'high' : 'med'), dim:'threat', id:'ooxml.xlm_macrosheets', confidence: behavior ? 0.85 : 0.65, evidenceGroup:group, evidence:{ state:'detected', levels:{ presence:true, extraction: formulas > 0 ? 'parsed' : 'empty', autoexec: autoOpen ? 'defined_name_Auto_Open' : 'not_found', behavior: danger }, sheets:macroSheets.length, hiddenSheets:hidden.slice(0, 5), formulas, functions:fnHits, urls:[...urls].slice(0, 5) },
      title:`Macros XLM (Excel 4.0): ${macroSheets.length} hoja(s) de macros${hidden.length ? `, ${hidden.length} oculta(s)/muy ocultas` : ''}${autoOpen ? ', con Auto_Open' : ''}${behavior ? ', con EXEC/CALL/REGISTER/descarga' : ''}`, basic:'El libro incluye hojas de macros del formato antiguo de Excel (XLM), muy usado en documentos maliciosos.', eli5:'Una hoja especial con instrucciones del formato antiguo: ya casi nadie la usa a propósito, y por eso se la mira con lupa.',
      desc:`Presencia: sí (${macroSheets.length}). Extracción: ${formulas} fórmula(s) leídas. Autoejecución: ${autoOpen ? 'nombre definido Auto_Open' : 'no hallada'}. Funciones sensibles: ${Object.entries(fnHits).map(([k, v]) => k + '×' + v).join(', ') || 'ninguna'}. ${urls.size ? 'URLs en fórmulas: ' + [...urls].slice(0, 3).join(', ') + '. ' : ''}${hidden.length ? 'Hojas ocultas: ' + hidden.map(h => h[0] + ' (' + h[1] + ')').join(', ') + '. ' : ''}Las hojas XLM no necesitan VBA y Excel las ejecuta con las macros habilitadas; en .xlsx/.xlsm son poco habituales fuera del malware.` }); }
  // ---------- ActiveX ----------
  const ax = names.filter(n => /^(word|xl|ppt)\/activeX\/activeX\d+\.(xml|bin)$/i.test(n)); const axXml = ax.filter(n => /\.xml$/i.test(n));
  if(ax.length){ out.state.activex.presence = true; const classes = []; for(const n of axXml.slice(0, 30)){ const x = await readStr(n); if(!x) continue; const cid = xmlAttr(x.match(/<ax:ocx\b[^>]*>/i) ? x.match(/<ax:ocx\b[^>]*>/i)[0] : x, 'ax:classid') || xmlAttr(x, 'classid'); if(cid) classes.push(cid.toUpperCase()); }
    const risky = classes.filter(c => AX_RISKY[c]); out.state.activex = { presence:true, files:ax.length, classes };
    F.push({ sev: risky.length ? 'med' : 'low', dim:'threat', id:'ooxml.activex', confidence:0.7, evidenceGroup:'ooxml.activex', evidence:{ state:'detected', files:ax.length, classes:classes.slice(0, 10), risky: risky.map(c => AX_RISKY[c]) }, title:`${ax.length} archivo(s) ActiveX en el documento${risky.length ? ': ' + risky.map(c => AX_RISKY[c]).slice(0, 2).join(', ') : ''}`, basic:'El documento incluye controles ActiveX (componentes interactivos de Windows).', eli5:'Piezas de Windows incrustadas en el documento (botones, listas, visores): casi siempre son botones normales, pero es un mecanismo que se ha usado para ejecutar código.', desc:`Controles: ${classes.slice(0, 6).join(', ') || '(sin classid legible)'}. Los controles de formulario habituales (casillas, botones) son inocuos; ScriptControl o WebBrowser merecen revisión. Presencia ≠ ejecución.` }); }
  // ---------- customUI (cinta personalizada) y callbacks ----------
  const cui = names.filter(n => /^customUI\/customUI(14)?\.xml$/i.test(n));
  if(cui.length){ out.state.customUI.presence = true; const callbacks = []; let onLoad = null; for(const n of cui){ const x = await readStr(n); if(!x) continue; const root = x.match(/<customUI\b[^>]*>/i); if(root){ onLoad = xmlAttr(root[0], 'onLoad') || onLoad; } for(const m of x.matchAll(/\b(on[A-Z]\w*|get[A-Z]\w*)\s*=\s*"([^"]+)"/g)){ if(callbacks.length < 200) callbacks.push([m[1], m[2]]); } }
    const names2 = [...new Set(callbacks.map(c => c[1]))]; const vbaProcs = out.vbaAnalysis ? out.vbaAnalysis.procs.map(p => p.name.toLowerCase()) : null; const matched = vbaProcs ? names2.filter(c => vbaProcs.includes(String(c).toLowerCase())) : [];
    out.state.customUI = { presence:true, callbacks:callbacks.length, onLoad, matched };
    F.push({ sev: (onLoad && matched.includes(onLoad)) ? 'med' : 'low', dim:'threat', id:'ooxml.custom_ui', confidence:0.7, evidenceGroup:group, evidence:{ state:'detected', files:cui, onLoad, callbacks:callbacks.slice(0, 12), matchedVbaProcs: matched.slice(0, 10), vbaExtracted: !!vbaProcs }, title:`Cinta personalizada (customUI) con ${callbacks.length} callback(s)${onLoad ? `, onLoad="${onLoad}"` : ''}${matched.length ? `: ${matched.length} coinciden con procedimientos VBA` : ''}`, basic:'El documento modifica la cinta de Office y enlaza botones/eventos con macros.', eli5:'Añade botones propios y puede avisar a una macro en cuanto se carga la cinta.', desc:`Callbacks: ${callbacks.slice(0, 8).map(c => c[0] + '→' + c[1]).join(', ')}. ${onLoad ? 'onLoad se invoca al cargar el documento (vía de autoejecución alternativa a AutoOpen). ' : ''}${vbaProcs ? (matched.length ? 'Procedimientos VBA llamados por callbacks: ' + matched.slice(0, 6).join(', ') + '. ' : 'Ningún callback coincide con procedimientos del VBA extraído. ') : 'VBA no extraído: no se pudo comprobar a qué macros llaman. '}Habitual en complementos corporativos; presencia ≠ malicia.` }); }
  // ---------- Enlaces externos, DDE, datos externos ----------
  const ext = names.filter(n => /^xl\/externalLinks\/externalLink\d+\.xml$/i.test(n)); const dde = [], oleLinks = [], extTargets = [];
  for(const n of ext.slice(0, 40)){ const x = await readStr(n); if(!x) continue; for(const m of x.matchAll(/<ddeLink\b[^>]*>/gi)) dde.push({ service:xmlAttr(m[0], 'ddeService'), topic:xmlAttr(m[0], 'ddeTopic'), part:n }); for(const m of x.matchAll(/<oleLink\b[^>]*>/gi)) oleLinks.push({ prog:xmlAttr(m[0], 'progId'), part:n });
    const relName = n.replace(/externalLinks\//, 'externalLinks/_rels/') + '.rels'; const rel = await readStr(relName); if(rel) for(const m of rel.matchAll(/<Relationship\b[^>]*>/gi)){ if(/External/i.test(xmlAttr(m[0], 'TargetMode') || '')) extTargets.push({ type:(xmlAttr(m[0], 'Type') || '').split('/').pop(), target:xmlAttr(m[0], 'Target') }); } }
  const docParts = names.filter(n => /^word\/(document|header\d*|footer\d*|footnotes|endnotes)\.xml$/i.test(n)); const fields = [];
  for(const n of docParts.slice(0, 12)){ const x = await readStr(n); if(!x) continue; for(const m of x.matchAll(/<w:fldSimple\b[^>]*w:instr\s*=\s*"([^"]*)"/gi)) fields.push([n, m[1]]); const instr = [...x.matchAll(/<w:instrText\b[^>]*>([\s\S]*?)<\/w:instrText>/gi)].map(m => m[1]).join(''); // los campos pueden partirse en varias runs: se concatenan y se separan por «fldChar begin»
    const frags = x.split(/<w:fldChar\b[^>]*w:fldCharType\s*=\s*"begin"/i).slice(1); for(const fr of frags.slice(0, 400)){ const end = fr.search(/<w:fldChar\b[^>]*w:fldCharType\s*=\s*"(?:separate|end)"/i); const seg = end >= 0 ? fr.slice(0, end) : fr; const t = [...seg.matchAll(/<w:instrText\b[^>]*>([\s\S]*?)<\/w:instrText>/gi)].map(m => m[1]).join('').trim(); if(t) fields.push([n, t]); } }
  if(macroSheets.length > 10 || axXml.length > 30 || ext.length > 40 || docParts.length > 12) F.push({ sev:'low', role:'limitation', dim:'threat', id:'ooxml.parts_omitted', confidence:1, evidence:{ state:'exceeded' }, title:'Documento con más partes de las que se revisan', desc:'Parte de las hojas de macros, controles, vínculos o secciones no se ha examinado.' });
  const fieldHits = fields.map(([n, t]) => ({ part:n, instr:t.replace(/&quot;/g, '"').replace(/&amp;/g, '&').slice(0, 160), kw: (/^\s*(DDEAUTO|DDE|INCLUDEPICTURE|INCLUDETEXT|MACROBUTTON|AUTOTEXT|LINK)\b/i.exec(t) || [])[1] })).filter(f => f.kw);
  const ddeAuto = fieldHits.filter(f => /^DDEAUTO$/i.test(f.kw)), ddeSimple = fieldHits.filter(f => /^DDE$/i.test(f.kw)), remoteInc = fieldHits.filter(f => /^(INCLUDEPICTURE|INCLUDETEXT|LINK)$/i.test(f.kw) && /https?:|\\\\|file:/i.test(f.instr)), macrobtn = fieldHits.filter(f => /^MACROBUTTON$/i.test(f.kw));
  if(dde.length || ddeAuto.length || ddeSimple.length){ out.state.dde.presence = true; const strong = dde.some(d => /^(cmd|powershell|mshta|wscript|cscript|regsvr32)/i.test(d.service || '') || /\/c\s|powershell|mshta/i.test(d.topic || '')) || ddeAuto.length;
    F.push({ sev: strong ? 'high' : 'med', dim:'threat', id:'ooxml.dde', confidence: strong ? 0.85 : 0.6, evidenceGroup:'ooxml.dde', evidence:{ state:'detected', ddeLinks:dde.slice(0, 5), fields:[...ddeAuto, ...ddeSimple].slice(0, 5) }, title:`DDE en el documento: ${dde.length} enlace(s) en libro, ${ddeAuto.length} DDEAUTO y ${ddeSimple.length} DDE en campos`, basic:'El documento usa Dynamic Data Exchange, una vía antigua para ejecutar comandos desde un campo.', eli5:'Un campo del documento que, al actualizarse, pide a otro programa (como la consola) que haga algo.', desc:`${[...dde.map(d => `ddeLink service=${d.service} topic=${d.topic}`), ...ddeAuto.map(f => 'DDEAUTO: ' + f.instr), ...ddeSimple.map(f => 'DDE: ' + f.instr)].slice(0, 5).join('\n')}\nOffice pide confirmación al usuario antes de actualizar enlaces/campos DDE; los servicios cmd/powershell/mshta son el vector clásico de documentos maliciosos sin macros.` }); }
  if(remoteInc.length) F.push({ sev:'med', dim:'threat', id:'ooxml.field_remote_content', confidence:0.7, evidenceGroup:'ooxml.external', evidence:{ state:'detected', fields:remoteInc.slice(0, 5) }, title:`${remoteInc.length} campo(s) INCLUDEPICTURE/INCLUDETEXT/LINK que cargan contenido remoto`, basic:'Un campo del texto trae contenido desde internet o una ruta de red al actualizarse.', eli5:'Una imagen o un trozo de texto que se descarga cada vez que se abre.', desc:remoteInc.slice(0, 4).map(f => f.instr).join('\n') + '\nPuede revelar la IP del lector o robar credenciales NTLM con rutas UNC.' });
  if(macrobtn.length) F.push({ sev:'low', dim:'threat', id:'ooxml.field_macrobutton', confidence:0.5, evidenceGroup:group, evidence:{ state:'detected', fields:macrobtn.slice(0, 5) }, title:`${macrobtn.length} campo(s) MACROBUTTON`, basic:'Un campo del texto ejecuta una macro al hacer doble clic.', eli5:'Un texto que, si le haces doble clic, lanza una macro.', desc:macrobtn.slice(0, 3).map(f => f.instr).join('\n') + '\nRequiere macros y una acción del usuario.' });
  if(extTargets.length || oleLinks.length){ const bad = extTargets.filter(e => /^(file:|\\\\|\/\/|[a-zA-Z]:\\|https?:)/i.test(e.target || '')); F.push({ sev: bad.some(e => /^(\\\\|\/\/|file:)/i.test(e.target || '')) ? 'med' : 'low', dim:'privacy', id:'ooxml.external_links', confidence:0.7, evidenceGroup:'ooxml.external', evidence:{ state:'detected', targets:extTargets.slice(0, 10), oleLinks:oleLinks.slice(0, 5) }, title:`${extTargets.length} vínculo(s) a libros/archivos externos${oleLinks.length ? ' y ' + oleLinks.length + ' vínculo(s) OLE' : ''}`, basic:'El libro se alimenta de archivos externos al abrirse.', eli5:'Celdas que leen datos de otro archivo o de una carpeta de red.', desc:extTargets.slice(0, 5).map(e => `${e.type}: ${e.target}`).join('\n') + (oleLinks.length ? '\nOLE: ' + oleLinks.map(o => o.prog).join(', ') : '') + '\nUna ruta UNC o file:// puede filtrar credenciales NTLM; la mayoría son consolidaciones de hojas legítimas.' }); }
  const conn = await readStr('xl/connections.xml'); if(conn){ const webs = [...conn.matchAll(/<webPr\b[^>]*>/gi)].map(m => xmlAttr(m[0], 'url')).filter(Boolean); const dbs = [...conn.matchAll(/<dbPr\b[^>]*>/gi)].map(m => xmlAttr(m[0], 'connection')).filter(Boolean); const txt = [...conn.matchAll(/<textPr\b[^>]*>/gi)].map(m => xmlAttr(m[0], 'sourceFile')).filter(Boolean);
    if(webs.length || dbs.length || txt.length) F.push({ sev: webs.length ? 'med' : 'low', dim:'privacy', id:'ooxml.data_connections', confidence:0.65, evidenceGroup:'ooxml.external', evidence:{ state:'detected', web:webs.slice(0, 5), db:dbs.length, text:txt.slice(0, 3) }, title:`Conexiones de datos externas: ${webs.length} web, ${dbs.length} base de datos, ${txt.length} texto`, basic:'El libro puede traer datos de internet o de bases de datos al actualizar.', eli5:'Tablas que se rellenan solas desde una página web o una base de datos.', desc:`${webs.slice(0, 3).join('\n')}${dbs.length ? '\nConexiones de base de datos: ' + dbs.length + ' (cadena no mostrada).' : ''}\nSe actualizan al abrir solo si el usuario lo acepta.` }); }
  // ---------- resumen de niveles ----------
  const vbaS = out.state.vba, xl = out.state.xlm; const hasAny = vbaS.presence || xl.presence;
  if(hasAny){ const behaviorVba = out.vbaAnalysis ? Object.keys(out.vbaAnalysis.behaviors).length : 0; const lv = (a) => a;
    F.push({ sev:'ok', id:'ooxml.macro_summary', confidence:0.9, evidenceGroup:group, evidence:{ state:'detected', vba:{ presence:vbaS.presence, extraction:vbaS.extraction, modules: out.vba ? out.vba.modules.length : 0, autoexec: out.vbaAnalysis ? out.vbaAnalysis.autoexec.length : null, behavior: out.vbaAnalysis ? behaviorVba : null }, xlm:{ presence:xl.presence, autoOpen: xl.autoOpen || false, behavior: xl.fnHits ? Object.keys(xl.fnHits).length : null } },
      title:'Macros: presencia → extracción → contenido → autoexec → comportamiento', basic:'Resumen separado de lo que se ha comprobado en cada nivel.', eli5:'Una escalera de cinco peldaños: tener macros es el primero; que hagan algo dañino, el último.',
      desc:`VBA: presencia ${vbaS.presence ? 'sí' : 'no'} · extracción ${vbaS.extraction} · módulos ${out.vba ? out.vba.modules.length : '—'} · autoexec ${out.vbaAnalysis ? (out.vbaAnalysis.autoexec.length ? 'sí' : 'no') : 'no determinable'} · comportamiento ${out.vbaAnalysis ? (behaviorVba ? 'sospechoso' : 'no detectado') : 'no determinable'}.\nXLM: presencia ${xl.presence ? 'sí' : 'no'}${xl.presence ? ` · fórmulas ${xl.formulas} · Auto_Open ${xl.autoOpen ? 'sí' : 'no'}` : ''}.\nLa presencia de macros NO equivale a malware.` }); }
  return out;
}

async function analyzeOoxmlZipCore(zipCtx, file, bytes){
  const findings = [];
  await ensureJSZip();
  const zip = vigiaBoundZip(await JSZip.loadAsync(bytes), zipCtx);
  const names = Object.keys(zip.files);
  const ext = getExt(file.name);
  let hyperlinks = new Set();

  const vbaEntry = names.find(n=>/vbaProject\.bin$/i.test(n));
  if(vbaEntry && zipEntryTooLarge(zip.file(vbaEntry))){
    findings.push({sev:'high', id:'file.ooxml_zipbomb_vba', confidence:0.95, evidence:{}, title:'vbaProject.bin con tamaño descomprimido anómalo', basic:'Un archivo interno de macros declara un tamaño imposible de grande, un truco típico para saturar quien intenta abrirlo.', eli5:'Es como una maleta que en la etiqueta pesa 2 kilos pero, si la abrieras, pesaría toneladas — por eso Vigía ni siquiera intenta abrirla.', desc:'Esta entrada declara, sin necesidad de descomprimirla, un tamaño real muy por encima de lo esperado para un proyecto de macros. Vigía no la descomprime para no agotar memoria; es en sí misma una señal de "bomba de descompresión" (zip bomb).'});
  } else if(vbaEntry){
    const vbaBuf = await zip.file(vbaEntry).async('arraybuffer');
    const strings = extractBinaryStrings(vbaBuf, 4);
    const upperJoined = strings.join(' ').toUpperCase();
    const hits = OFFICE_AUTOEXEC_KEYWORDS.filter(k=>upperJoined.includes(k.toUpperCase()));
    if(hits.length){
      findings.push({sev:'high', id:'file.vba_autoexec_keywords', confidence:0.8, evidence:{matches:hits}, title:`Macros VBA con posibles palabras clave de autoejecución/sistema`, basic:'El documento incluye macros con palabras clave típicas de ejecución automática o acceso al sistema.', eli5:'Es como un documento que trae instrucciones para activarse solo en cuanto lo abres y, además, hablar directamente con el sistema operativo — algo que un documento normal no necesita hacer.', desc:`Coincidencias encontradas en un escaneo de texto del proyecto de macros: ${hits.slice(0,8).join(', ')}. El código VBA suele comprimirse internamente, así que esta búsqueda es orientativa (puede haber falsos negativos si el texto está comprimido), pero cualquier coincidencia aquí es una señal fuerte de riesgo.`});
    } else {
      findings.push({sev:'med', id:'file.vba_macros_present', confidence:1, evidence:{}, title:'El documento contiene macros VBA', basic:'El documento incluye macros, pequeños programas que se ejecutan dentro del propio archivo.', eli5:'Es como un documento con un pequeño motor integrado capaz de hacer cosas por su cuenta, no solo mostrar texto — no es peligroso automáticamente, pero conviene tratarlo con cuidado si no esperabas que llevara macros.', desc:'Se detectó un proyecto de macros (vbaProject.bin). No se encontraron palabras clave de autoejecución en un escaneo de texto simple, pero el código VBA suele estar comprimido internamente, por lo que esto no descarta que existan macros automáticas. Trata cualquier documento con macros de origen desconocido con precaución.'});
    }
  }

  // v206 fase 5: análisis profundo (VBA extraído, XLM, ActiveX, customUI, DDE, enlaces externos) con niveles separados
  let deepOoxml = null;
  try{ deepOoxml = await analyzeOoxmlDeep(zip, names, {}); findings.push(...deepOoxml.findings); }
  catch(e){ findings.push({ sev:'low', id:'ooxml.deep_error', confidence:1, evidence:{ state:'partial' }, title:'Análisis profundo de Office interrumpido por un error controlado', desc:String(e && e.message || e).slice(0, 160) + ' Resultado parcial: los hallazgos estructurales previos siguen disponibles.' }); }
  if(deepOoxml && deepOoxml.vba && deepOoxml.vbaAnalysis){ // los hallazgos antiguos por CADENAS se contrastan con el código realmente extraído
    const okMods = deepOoxml.vba.modules.some(m => m.state === 'ok'); const ana = deepOoxml.vbaAnalysis; const noBeh = Object.keys(ana.behaviors).length === 0;
    const fKw = findings.find(f => f.id === 'file.vba_autoexec_keywords'), fPres = findings.find(f => f.id === 'file.vba_macros_present');
    if(okMods){ if(fKw){ fKw.evidenceGroup = 'ooxml.macros'; fKw.evidence = Object.assign({}, fKw.evidence, { level:'string' }); if(!ana.autoexec.length && noBeh){ fKw.sev = 'low'; fKw.confidence = 0.3; fKw.desc = (fKw.desc || '') + '\n\nVigía extrajo el código VBA y NO hay procedimientos de autoejecución ni llamadas sospechosas: las palabras clave aparecen en el binario pero no como comportamiento. Una cadena no es evidencia de uso; severidad reducida.'; } }
      if(fPres){ fPres.evidenceGroup = 'ooxml.macros'; if(!ana.autoexec.length && noBeh){ fPres.sev = 'low'; fPres.desc = (fPres.desc || '') + '\n\nCódigo extraído sin autoejecución ni comportamiento sospechoso. La presencia de macros no equivale a malware.'; } } }
    else { if(fKw) fKw.evidenceGroup = 'ooxml.macros'; if(fPres) fPres.evidenceGroup = 'ooxml.macros'; } }
  const contentTypesEntry = names.find(n=>n === '[Content_Types].xml');
  if(contentTypesEntry && zipEntryTooLarge(zip.file(contentTypesEntry))){
    findings.push({sev:'high', id:'file.ooxml_zipbomb_content_types', confidence:0.95, evidence:{}, title:'[Content_Types].xml con tamaño descomprimido anómalo', basic:'Un archivo interno de metadatos declara un tamaño imposible de grande, un truco típico para saturar quien intenta abrirlo.', eli5:'Es como una maleta que en la etiqueta pesa 2 kilos pero, si la abrieras, pesaría toneladas — por eso Vigía ni siquiera intenta abrirla.', desc:'Esta entrada declara, sin necesidad de descomprimirla, un tamaño real muy por encima de lo esperado para este archivo de metadatos. Vigía no la descomprime; es en sí misma una señal de "bomba de descompresión".'});
  } else if(contentTypesEntry){
    const ct = await zip.file(contentTypesEntry).async('string');
    const macroEnabled = /macroEnabled/i.test(ct);
    const nonMacroExt = ['docx','xlsx','pptx','dotx','xltx','potx'];
    if(macroEnabled && nonMacroExt.includes(ext)){
      findings.push({sev:'high', id:'file.ooxml_extension_macro_mismatch', confidence:0.9, evidence:{ext}, title:`Extensión ".${ext}" pero contenido declarado como "habilitado para macros"`, basic:'El nombre del archivo dice que no lleva macros, pero por dentro está preparado para tenerlas.', eli5:'Es como una caja etiquetada "sin pilas" que por dentro sí las lleva — un truco pensado para pasar desapercibido ante filtros que bloquean archivos con macros solo mirando el nombre.', desc:'El archivo se nombra con una extensión que en teoría no admite macros, pero su declaración interna de tipos de contenido indica lo contrario. Es un patrón usado para intentar burlar filtros que bloquean adjuntos .docm/.xlsm/.pptm por nombre.'});
    }
  }

  // v203 (FILE-OOXML): antes, un bucle regex propio; ahora, analizador estructural con DOMParser
  // (con respaldo por regex si el XML no parsea). Ver analyzeOoxmlRelationships() arriba.
  const relRes = await analyzeOoxmlRelationships(zip, names);
  findings.push(...relRes.findings);
  relRes.hyperlinks.forEach(u=>hyperlinks.add(u));

  // Objetos OLE incrustados
  const embeddings = names.filter(n=>/^(word|xl|ppt)\/embeddings\//i.test(n));
  if(embeddings.length){
    const dangerousEmbeds = [];
    // v204-03: antes se leía CADA entrada entera (async('arraybuffer')) y solo DESPUÉS se hubiera podido
    // notar que era excesiva — con entradas de metadatos de ZIP falseadas (tamaño real distinto del
    // declarado) eso ya habría materializado el contenido en memoria. Ahora se comprueba el tamaño
    // declarado (zipEntryTooLarge, mismo límite global MAX_SINGLE_ZIP_ENTRY_BYTES ya usado en las
    // relaciones OOXML) ANTES de llamar a .async(), y una entrada excesiva se refleja como hallazgo
    // 'unavailable', no como ausencia silenciosa de riesgo.
    const skippedEmbeds = [];
    for(const name of embeddings){
      const entry = zip.file(name);
      if(zipEntryTooLarge(entry)){ skippedEmbeds.push(name); continue; }
      const embBytes = new Uint8Array(await entry.async('arraybuffer'));
      const embSig = detectMagicSignature(embBytes);
      if(['EXE','SCRIPT','ZIP'].includes(embSig.type)){
        dangerousEmbeds.push(`${name} (${embSig.label})`);
      }
    }
    if(skippedEmbeds.length){
      findings.push({sev:'low', dim:'threat', id:'file.ole_embedded_skipped_size', confidence:1, evidence:{ state:'unavailable', names:skippedEmbeds, max:MAX_SINGLE_ZIP_ENTRY_BYTES },
        title:`${skippedEmbeds.length} objeto(s) incrustado(s) no inspeccionado(s) por tamaño anómalo`, basic:'Uno o más archivos escondidos dentro del documento son demasiado grandes (según su tamaño declarado) para revisarlos con seguridad, así que no se han abierto.', eli5:'Es como un paquete que ya solo por su etiqueta de peso hace saltar la alarma: no hace falta abrirlo para saber que es más pesado de lo razonable.', desc:`${skippedEmbeds.join('; ')}. Tamaño declarado por encima de ${imgMb(MAX_SINGLE_ZIP_ENTRY_BYTES)} MB. No se ha leído su contenido, así que esto NO es una comprobación de ausencia de riesgo: es una cobertura no disponible para estas entradas en concreto.` });
    }
    if(dangerousEmbeds.length){
      findings.push({sev:'high', id:'file.ole_embedded_executable', confidence:0.9, evidence:{details:dangerousEmbeds}, title:'Objeto(s) incrustado(s) con contenido ejecutable', basic:'Dentro del documento hay un archivo escondido que en realidad es un programa ejecutable.', eli5:'Es como un documento que lleva pegado, camuflado como un simple icono, un botón que en realidad instala algo en tu ordenador en cuanto lo pulsas.', desc:`${dangerousEmbeds.join('; ')}. Un objeto OLE incrustado que en realidad es un ejecutable o script es una técnica directa para conseguir que la víctima lo ejecute con un doble clic sobre lo que parece un icono o documento.`});
    } else if(embeddings.length > skippedEmbeds.length){
      const inspectedCount = embeddings.length - skippedEmbeds.length;
      findings.push({sev:'med', id:'file.ole_embedded_objects', confidence:1, evidence:{count:inspectedCount, skipped:skippedEmbeds.length}, title:`${inspectedCount} objeto(s) OLE incrustado(s) inspeccionado(s)${skippedEmbeds.length?` (${skippedEmbeds.length} más sin inspeccionar por tamaño)`:''}`, basic:'El documento lleva otros archivos adjuntos escondidos dentro.', eli5:'Es como un documento con otros pequeños documentos pegados por dentro, invisibles hasta que los abres uno a uno — no parecen peligrosos a primera vista, pero conviene comprobarlos antes de abrirlos por separado.', desc:'El documento contiene objetos incrustados. Su contenido inmediato no parece ejecutable, pero revisa igualmente qué son antes de abrirlos por separado.'});
    }
  }

  if(hyperlinks.size === 0){
    // Red de seguridad: busca URLs en texto plano dentro de los XML de contenido principal
    for(const name of names.filter(n=>/\.xml$/i.test(n) && /document\.xml$|sheet\d+\.xml$|slide\d+\.xml$/i.test(n))){
      const xml = await zip.file(name).async('string');
      // Las declaraciones xmlns son estructura XML, no enlaces del usuario.
      extractUrls(xml.replace(/<[^>]*>/g, t=>t.replace(/\sxmlns(:[\w.-]+)?\s*=\s*("[^"]*"|'[^']*')/g,''))).forEach(u=>hyperlinks.add(u));
    }
  }

  if(findings.length === 0){
    findings.push({sev:'ok', id:'file.ooxml_no_risk_detected', confidence:1, evidence:{}, title:'Sin macros, plantillas remotas ni objetos ejecutables detectados', desc:'El documento no contiene un proyecto de macros VBA, ni relaciones externas remotas sospechosas, ni objetos incrustados ejecutables detectables mediante este análisis.'});
  }

  return { findings, hyperlinks: [...hyperlinks], meta: `${names.length} archivos internos`, relCoverage: relRes.coverage };
}

function analyzeOle2Legacy(bytes, ext){
  const findings = [];
  findings.push({sev:'low', id:'file.ole_old_binary_format', confidence:1, evidence:{}, title:'Formato binario antiguo (OLE Compound File)', basic:'Es un documento del formato clásico de Office, más antiguo y más difícil de inspeccionar a fondo que el actual.', eli5:'Es como un armario antiguo con cajones sellados, más difícil de mirar por dentro que uno moderno de puertas transparentes — no significa que esconda algo malo, pero Vigía puede ver menos detalles que en un documento actual.', desc:'Los documentos .doc/.xls/.ppt clásicos usan un formato binario que Vigía no puede inspeccionar tan a fondo como el formato moderno (.docx/.xlsx/.pptx, basado en ZIP+XML). Trátalos con precaución adicional si vienen de un remitente desconocido.'});

  const modernExt = ['docx','xlsx','pptx','dotx'];
  if(modernExt.includes(ext)){
    findings.push({sev:'high', id:'file.extension_ole_mismatch', confidence:0.9, evidence:{ext}, title:`Extensión moderna ".${ext}" pero contenido binario antiguo (OLE)`, basic:'El nombre del archivo dice ser del formato moderno, pero por dentro es del formato antiguo, algo que no encaja.', eli5:'Es como una caja con la etiqueta de un modelo nuevo, pero que al abrirla contiene la versión vieja del producto — esa incoherencia entre el nombre y el contenido real suele ser señal de que alguien ha tocado el archivo.', desc:'El archivo lleva una extensión de formato moderno (ZIP+XML) pero su contenido real es el formato binario antiguo. Esta discordancia es una señal de posible manipulación del nombre del archivo.'});
  }

  const strings = extractBinaryStrings(bytes.buffer, 4);
  const upperJoined = strings.join(' ').toUpperCase();
  const hasMacroMarkers = ['VBA','MACROS','THISDOCUMENT','THISWORKBOOK'].some(k=>upperJoined.includes(k));
  if(hasMacroMarkers){
    const hits = OFFICE_AUTOEXEC_KEYWORDS.filter(k=>upperJoined.includes(k.toUpperCase()));
    findings.push({sev: hits.length?'high':'med', id:'file.ole_binary_vba_indicators', confidence: hits.length?0.8:0.6, evidence:{matches:hits}, title:'Indicios de macros VBA en el binario', basic:'El documento incluye macros, pequeños programas que se ejecutan dentro del propio archivo.', eli5:'Es como un documento con un pequeño motor integrado capaz de hacer cosas por su cuenta, no solo mostrar texto — conviene tratarlo con cuidado si no esperabas que llevara macros.', desc: hits.length
      ? `Se detectaron marcadores típicos de almacenamiento de macros junto a posibles palabras clave de autoejecución: ${hits.slice(0,8).join(', ')}.`
      : 'Se detectaron marcadores típicos de almacenamiento de macros (VBA/Macros/ThisDocument), aunque no palabras clave concretas de autoejecución en este escaneo de texto simple.'});
  }

  const urls = extractUrls(toLatin1String(bytes));
  return { findings, hyperlinks: [...new Set(urls)], meta: 'documento OLE binario' };
}

function analyzePdfBytes(bytes){
  const findings = [];
  const text = toLatin1String(bytes);
  const keywordMeta = [
    { id:'file.pdf_javascript', key:'/JavaScript', sev:'high', title:n=>`Contiene JavaScript embebido (${n} referencia/s)`, basic:'El PDF incluye código capaz de ejecutarse por sí solo al abrirlo.', eli5:'Un PDF debería ser un documento estático para leer, pero este trae instrucciones activas dentro, como si las páginas de un libro pudieran moverse solas en cuanto lo abres.', desc:'El JavaScript en PDF puede ejecutarse automáticamente al abrir el documento (o al interactuar con un campo/página) y es uno de los vectores de ataque más comunes en PDFs maliciosos.' },
    { id:'file.pdf_js_marker', key:'/JS', sev:'high', title:n=>`Entradas "/JS" detectadas (${n})`, basic:'Se han encontrado marcas técnicas asociadas a código ejecutable dentro del documento.', eli5:'Es otra forma de detectar el mismo tipo de código activo escondido dentro de un documento que debería ser solo texto e imágenes.', desc:'Marcador asociado a código JavaScript embebido en el documento.' },
    { id:'file.pdf_openaction', key:'/OpenAction', sev:'high', title:n=>`Acción automática al abrir el documento (${n})`, basic:'El documento ejecuta algo automáticamente en el mismo instante en que lo abres, sin que hagas nada.', eli5:'Es como una carta que, en cuanto rasgas el sobre, dispara sola un mecanismo interno antes de que llegues a leer una sola palabra.', desc:'El PDF ejecuta algo en el instante en que se abre, sin ninguna interacción del usuario. Combinado con JavaScript o /Launch, es un patrón de alto riesgo.' },
    { id:'file.pdf_additional_actions', key:'/AA', sev:'med', title:n=>`Acciones adicionales vinculadas a eventos (${n})`, basic:'El documento puede activar acciones automáticas al cambiar de página o al cerrarlo.', eli5:'Es como un libro con trampas escondidas entre ciertas páginas: algo se dispara solo al pasar de una a otra, sin que lo pidas.', desc:'Pueden disparar JavaScript u otras acciones al cambiar de página, cerrar el documento, etc., sin que el usuario lo espere.' },
    { id:'file.pdf_launch_action', key:'/Launch', sev:'high', title:n=>`Acción /Launch detectada (${n})`, basic:'El documento puede intentar abrir o ejecutar otro programa de tu ordenador.', eli5:'Es como si un documento de texto, al leerlo, intentara encender por su cuenta otro aparato de la casa sin que se lo hayas pedido — algo que un documento normal jamás debería hacer.', desc:'Puede indicar al lector que ejecute un programa o archivo externo. Extremadamente inusual en un PDF legítimo.' },
    { id:'file.pdf_embedded_file', key:'/EmbeddedFile', sev:'med', title:n=>`${n} archivo(s) incrustado(s)`, basic:'El documento lleva otro archivo escondido dentro, adjunto de forma invisible.', eli5:'Es como una carta con un sobre secreto pegado por dentro que no se ve a simple vista — conviene comprobar qué es antes de sacarlo.', desc:'Comprueba la extensión real de cualquier archivo incrustado antes de extraerlo: puede ser un ejecutable disfrazado.' },
    { id:'file.pdf_richmedia', key:'/RichMedia', sev:'med', title:n=>`Contenido RichMedia incrustado (${n})`, basic:'El documento incluye contenido multimedia interactivo incrustado.', eli5:'Es un tipo de contenido "enriquecido" (vídeo, animación) metido dentro del documento, una vía que en el pasado se ha aprovechado para colar código dañino en lectores antiguos.', desc:'Multimedia/Flash incrustado, un vector de exploits históricamente relevante en lectores de PDF antiguos.' },
    { id:'file.pdf_jbig2', key:'/JBIG2Decode', sev:'low', title:n=>`Usa el filtro JBIG2Decode (${n})`, basic:'Usa una técnica de compresión de imagen que en el pasado ha tenido fallos de seguridad conocidos.', eli5:'Es como un método antiguo de comprimir maletas que, en algunos modelos de cerradura, se ha demostrado que se puede forzar — no significa que este documento en concreto sea peligroso, pero es un dato a tener en cuenta.', desc:'Este filtro de compresión ha estado asociado en el pasado a vulnerabilidades de corrupción de memoria en algunos lectores de PDF.' },
    { id:'file.pdf_xfa_forms', key:'/XFA', sev:'low', title:n=>`Contiene formularios XFA (${n})`, basic:'El documento incluye formularios interactivos de un tipo más complejo de lo habitual.', eli5:'Son formularios "inteligentes" que reaccionan mientras los rellenas — añaden complejidad interna al documento, aunque no son señal de peligro por sí solos.', desc:'Formularios dinámicos de Adobe; superficie de código adicional que algunos lectores modernos ya no soportan del todo.' },
    { id:'file.pdf_gotor', key:'/GoToR', sev:'med', title:n=>`Referencia a otro PDF externo (${n})`, basic:'El documento puede enlazar y abrir otro archivo PDF externo al interactuar con él.', eli5:'Es como una nota dentro de un libro que te manda directamente a otro libro distinto en cuanto la tocas, sin avisarte de a dónde vas.', desc:'Una acción /GoToR enlaza a un archivo externo al abrirse o al hacer clic.' },
    { id:'file.pdf_submit_form', key:'/SubmitForm', sev:'med', title:n=>`El formulario puede enviarse a una URL externa (${n})`, basic:'Si rellenas el formulario del documento, tus datos podrían enviarse a una dirección externa.', eli5:'Es como rellenar un papel que, sin que lo veas, tiene un buzón trasero conectado a otra parte, y lo que escribes en él viaja hacia allí en vez de quedarse contigo.', desc:'Al rellenar y enviar el formulario, los datos introducidos podrían viajar a un servidor externo.' },
  ];
  let objStmCount = 0;
  keywordMeta.forEach(k=>{
    const n = countOccurrences(text, k.key);
    if(k.key === '/ObjStm') objStmCount = n;
    if(n>0) findings.push({sev:k.sev, id:k.id, confidence:1, evidence:{key:k.key, count:n}, title:k.title(n), basic:k.basic, eli5:k.eli5, desc:k.desc});
  });
  objStmCount = countOccurrences(text, '/ObjStm');

  const uriMatches = new Set();
  const uriRe = /\/URI\s*\(([^)]*)\)/g;
  let m;
  while((m = uriRe.exec(text))){ if(m[1]) uriMatches.add(m[1]); }

  if(objStmCount > 0){
    findings.push({sev:'low', id:'file.pdf_compressed_object_streams', confidence:1, evidence:{objStmCount}, title:`El documento usa flujos de objetos comprimidos (/ObjStm: ${objStmCount})`, basic:'Parte del contenido del PDF está comprimido internamente, así que este análisis no puede verlo todo.', eli5:'Es como revisar el interior de una maleta pero encontrarte con un compartimento sellado que no se puede abrir sin herramientas especiales — puede que dentro no haya nada raro, pero esta comprobación no llega a mirar ahí.', desc:'Un escaneo de texto simple como este no puede ver el contenido dentro de esos flujos comprimidos. Los resultados anteriores podrían no ser exhaustivos si el PDF oculta palabras clave dentro de un /ObjStm. Esta es la misma limitación que tienen herramientas de triage como "pdfid".'});
  }

  if(findings.length === 0){
    findings.push({sev:'ok', id:'file.pdf_no_risk_keywords', confidence:1, evidence:{}, title:'Sin palabras clave de riesgo detectadas', desc:'No se encontraron referencias a JavaScript, acciones automáticas, archivos incrustados u otros elementos de riesgo típicos en un escaneo de texto del PDF (metodología similar a la herramienta "pdfid").'});
  }
  return { findings, hyperlinks: [...uriMatches], meta:'análisis de palabras clave (estilo pdfid)' };
}

function analyzeRtfBytes(bytes){
  const text = toLatin1String(bytes);
  // v203 (FILE-RTF): antes, dos comprobaciones por palabra clave sobre TODO el documento (incluida la
  // que mezclaba INCLUDEPICTURE con cualquier URL del cuerpo del texto, sin relación real entre ambas).
  // Ahora, análisis estructural por grupo {\field.../\object...} — ver analyzeRtfFieldsAndObjects() arriba.
  const struct = analyzeRtfFieldsAndObjects(text);
  const findings = struct.findings.slice();
  // Red de seguridad: si el escáner de grupos no encontró NINGÚN grupo de objeto pero el texto sí
  // contiene \object/\objdata (RTF con llaves mal balanceadas u otra anomalía), no perder la señal.
  if(struct.coverage.objectsScanned === 0 && (/\\object\b/i.test(text) || /\\objdata\b/i.test(text))){
    findings.push({sev:'low', id:'file.rtf_ole_marker_unstructured', confidence:0.4, evidence:{state:'observed'}, title:'Marcador \\object/\\objdata presente, pero fuera de un grupo interpretable', basic:'El texto contiene la palabra clave de un objeto OLE, pero no se ha podido analizar su estructura (llaves mal formadas u otra anomalía).', eli5:'Se ha visto la palabra, pero no se ha podido seguir la estructura completa alrededor para saber más — como oír una palabra suelta sin poder leer la frase entera.', desc:'Detección por texto simple, sin correlación estructural (a diferencia de los hallazgos de objetos OLE de arriba, que si existen, sí están confirmados sobre un grupo bien formado). Puede deberse a un RTF truncado o mal generado.'});
  }
  const urls = extractUrls(text);
  if(findings.filter(f=>f.sev!=='ok').length===0){
    findings.push({sev:'ok', id:'file.rtf_no_risk_detected', confidence:1, evidence:{}, title:'Sin campos ni objetos de riesgo detectados', desc:'No se encontraron campos DDEAUTO/DDE, plantillas remotas correlacionadas ni objetos OLE vinculados o de tipo sensible en el análisis estructural por grupos. Esto no declara el archivo "limpio" ni "seguro": solo que estas comprobaciones concretas no encontraron nada.'});
  }
  return { findings, hyperlinks: [...new Set(urls)], meta:'documento RTF', fieldCoverage: struct.coverage };
}

async function analyzeDocumentFile(file, opts){   // v234: opts.signal llega al lector de ZIP/OOXML
  const buf = await readFileAsArrayBuffer(file);
  const bytes = new Uint8Array(buf);
  const sig = detectMagicSignature(bytes);
  const ext = getExt(file.name);
  let result;

  if(sig.type === 'ZIP'){
    result = await analyzeOoxmlZip(file, bytes, { signal: opts && opts.signal });
  } else if(sig.type === 'OLE2'){
    result = analyzeOle2Legacy(bytes, ext);
  } else if(sig.type === 'PDF'){
    result = await analyzePdfBytesFull(bytes);
  } else if(sig.type === 'RTF'){
    result = analyzeRtfBytes(bytes);
  } else {
    result = { findings:[{ dim:'threat',sev:'high', title:`Contenido no reconocido como documento: ${sig.label}`, desc:'El archivo no coincide con la estructura esperada de Office (ZIP/OLE), PDF, ni RTF, pese a su nombre o extensión.'}], hyperlinks:[], meta:'' };
  }
  return { ...result, sig, sizeKB:(file.size/1024).toFixed(1) };
}

/* ---------------- Interfaz: botones y renderizado ---------------- */

/* v227: las limitaciones y destinos ocultos de los hipervínculos llegan al veredicto del archivo. */
function noteFileLinks(findings, links){
  if(!links || !links.length) return;
  const analyzed = links.slice(0,LINK_MAX_ANALYZED).map(u=>analyzeSingleUrl(u));
  correlateLinkContext(analyzed, '').forEach(f=>{ if(!findings.some(o=>o.id===f.id)) findings.push(f); });
  if(links.length > LINK_MAX_ANALYZED) findings.push(omittedLinksFinding('file', LINK_MAX_ANALYZED, links.length));
}
// Riesgo de los enlaces de un documento, aparte de la puntuación del archivo. Origen único para historial e informes. No incluye direcciones.
function fileLinkRisk(links){
  if(!links || !links.length) return null;
  const niveles = links.slice(0,LINK_MAX_ANALYZED).map(u=>{ const r = analyzeSingleUrl(u), s = computeHeadlineScore(r.findings,'url'); return { s, host: r.host, level: presentationFromAssessment(assessFindings(r.findings,'url'), s).level }; });
  const peor = niveles.reduce((a,b)=>b.s>a.s?b:a);
  return { level: peor.level, score: peor.s, analyzed: niveles.length, total: links.length, domains: [...new Set([peor.host, ...niveles.map(n=>n.host)].filter(Boolean))].slice(0,20) };
}
const fileLinkWarning = x => x && (x.level === 'critico' || x.level === 'alto') ? 'Aviso: contiene un enlace peligroso. No lo abras' : x && x.level === 'medio' ? 'Conviene revisar un enlace del documento. Comprueba quién lo envía' : '';
function renderFileHyperlinks(hyperlinks){
  if(!hyperlinks || !hyperlinks.length) return '';
  // Se ordenan por gravedad antes de recortar: el enlace más grave siempre tiene tarjeta, sin subir el límite.
  const analyzed = hyperlinks.slice(0,LINK_MAX_ANALYZED).map(u=>analyzeSingleUrl(u)).map((r,i)=>({ r, i, s:computeHeadlineScore(r.findings,'url') })).sort((a,b)=>b.s-a.s).slice(0,LINK_MAX_CARDS);
  const nota = hyperlinks.length > analyzed.length ? `<p class="hint" role="status">Se muestran ${analyzed.length} de ${hyperlinks.length} enlaces, primero los de más riesgo. Revisados: ${Math.min(hyperlinks.length,LINK_MAX_ANALYZED)}.</p>` : '';
  return `<div class="result-block"><h3>Hipervínculos encontrados en el documento (${hyperlinks.length})</h3>${nota}${analyzed.map(x=>`<div data-pos="${x.i+1}" data-total="${hyperlinks.length}">${renderUrlResult(x.r, { desdeDocumento:true, posicion:`${x.i+1} de ${hyperlinks.length}` })}</div>`).join('')}</div>`;
}

document.getElementById('image-analyze-btn').addEventListener('click', async ()=>{
  const fileInput = document.getElementById('image-file'); const f = fileInput.files[0];
  const status = document.getElementById('image-status');
  const out = document.getElementById('archivos-results');
  if(!f){ VigiaRuns.say('archivos-results', '<p class="hint">Selecciona una imagen.</p>'); return; }
  const sizeErr = validateFileSize(f, MAX_GENERIC_FILE_SIZE);
  if(sizeErr){ VigiaRuns.say('archivos-results', sizeErr); return; }
  const run = VigiaRuns.begin('archivos-results', { key:'image', button: document.getElementById('image-analyze-btn'), statusEl: status, mode:'image', inputs:[fileInput], label:'Análisis de imagen' });   // v234
  if(!run) return;
  try{
    run.stage('analizando cabeceras y contenido…');
    const res = await run.guard(analyzeImageFile(f));
    let ocrRes = null;
    if(document.getElementById('image-ocr-opt') && document.getElementById('image-ocr-opt').checked && !res.blocked){
      run.stage('reconociendo el texto de la imagen (OCR)…');
      const ocrState = { onWorker: w => run.onCancel(() => { try{ w.terminate(); }catch(_){ /* ya terminado */ } }) };
      ocrRes = await run.guard(analyzeImageOcr(f, { run: ocrState, onProgress: m => { if(m && m.status === 'recognizing text') run.stage('reconociendo texto…', { pct: (m.progress || 0) * 100 }); } }));
      res.findings = res.findings.concat(ocrRes.findings); if(ocrRes.urls && ocrRes.urls.length) res.urls = [...new Set([...(res.urls || []), ...ocrRes.urls])];
    }
    if(res.blocked){
      // v202 (IMG-R1): límite superado -> no se calcula hash (leería el archivo completo), ni puntuación, ni historial.
      run.check(); run.done('listo');
      out.innerHTML = `<div class="card">
        ${renderAnalyzedSubject('Archivo', `${f.name} (${res.sizeKB} KB)`)}
        <div class="result-block"><h3>Análisis detenido por seguridad</h3><p>Esta imagen no se ha analizado porque supera un límite de seguridad. No se ha abierto, decodificado ni leído por completo.</p>
        <div class="factors-list">${res.findings.map(renderFinding).join('')}</div></div>
        ${renderImageCoverageBlock(res)}${renderImageStegoBlock(res)}</div>`;
      return;
    }
    const hash = await run.guard(computeFileHash(f));
    run.check();   // v234: a partir de aquí todo es síncrono (historial, informe y resultado) y solo si esta ejecución sigue vigente
    checkHashCorrelation(hash, res.findings);
    noteFileLinks(res.findings, res.urls);
    run.done('listo');
    const score = computeHeadlineScore(res.findings, 'archivos');
    saveHistory('archivo', f.name, score, {hash, findings: res.findings});
    const uid = 'im' + Math.random().toString(36).slice(2,10);
    registerReport(uid, {
      kind:'imagen', title:'Informe de análisis de imagen', subject:`${f.name} (${res.sig.label}, ${res.sizeKB} KB)`,
      score, findings: res.findings,
      extraTitle: hash ? 'Hash SHA-256' : '', extraText: hash || '',
      disclaimer:'Análisis heurístico de cabeceras, final de archivo y metadatos. No sustituye un escáner antivirus ni una sandbox de análisis de esteganografía avanzada. Cobertura — ' + res.coverage.summaryText
    });
    out.innerHTML = `<div class="card">
      <div class="row vg-row-end">${exportButtonHtml(uid)}</div>
      ${renderVerdict(score, null, 'archivos', res.findings)}
      ${renderAnalyzedSubject('Archivo analizado', `${f.name} (${res.sig.label}, ${res.sizeKB} KB)`)}
      ${renderDimensionBars(computeDimensionScores(res.findings, 'imagen'))}
      <div class="result-block">${renderFindings(res.findings, 'archivos')}</div>
      ${renderImageCoverageBlock(res)}${renderImageStegoBlock(res)}
      ${ocrRes && ocrRes.text ? `<div class="result-block"><h3>Texto reconocido por OCR</h3><textarea rows="5" readonly>${escapeHtml(ocrRes.text.slice(0, 5000))}</textarea><p class="hint">Puede contener errores de lectura (0/O, 1/l): verifica dominios, números y cuentas en la imagen original.</p></div>${ocrRes.urlSection || ''}${ocrRes.binSection || ''}` : ''}
      ${renderHashBlock(hash, uid)}
    </div>${renderFileHyperlinks(res.urls)}
    <p class="disclaimer">Análisis heurístico local: cabeceras, datos tras el final del archivo, metadatos EXIF y (en SVG) estructura y código fuente. No sustituye un antivirus ni una sandbox especializada en esteganografía.</p>`;
    pulseSignal(score);
  }catch(err){
    if(run.isStale(err)) return;   // v234: cancelada, limpiada o sustituida: no se escribe nada
    run.fail(`<p class="hint">No se pudo analizar la imagen (${escapeHtml(err.message||'error desconocido')}).</p>`);
  }finally{ run.end(); }
});
document.getElementById('image-clear-btn').addEventListener('click', ()=>{
  document.getElementById('image-file').value='';
  document.getElementById('image-status').textContent='';
  document.getElementById('archivos-results').innerHTML='';
});

document.getElementById('doc-analyze-btn').addEventListener('click', async ()=>{
  const fileInput = document.getElementById('doc-file'); const f = fileInput.files[0];
  const status = document.getElementById('doc-status');
  const out = document.getElementById('archivos-results');
  if(!f){ VigiaRuns.say('archivos-results', '<p class="hint">Selecciona un documento.</p>'); return; }
  const sizeErr = validateFileSize(f, MAX_GENERIC_FILE_SIZE);
  if(sizeErr){ VigiaRuns.say('archivos-results', sizeErr); return; }
  const run = VigiaRuns.begin('archivos-results', { key:'doc', button: document.getElementById('doc-analyze-btn'), statusEl: status, mode:'doc', inputs:[fileInput], label:'Análisis de documento' });   // v234
  if(!run) return;
  try{
    run.stage('analizando documento…');
    const res = await run.guard(analyzeDocumentFile(f, { signal: run.signal }));
    run.stage('calculando la huella del archivo…');
    const hash = await run.guard(computeFileHash(f));
    run.check();   // v234: lo que sigue es síncrono y solo si esta ejecución sigue vigente
    checkHashCorrelation(hash, res.findings);
    noteFileLinks(res.findings, res.hyperlinks);
    run.done('listo');
    const score = computeHeadlineScore(res.findings, 'archivos');
    const enlaces = fileLinkRisk(res.hyperlinks), aviso = fileLinkWarning(enlaces);
    saveHistory('archivo', f.name, score, {hash, findings: res.findings, enlaces, tags: enlaces && enlaces.domains[0] ? { domain: enlaces.domains[0] } : undefined});
    const uid = 'doc' + Math.random().toString(36).slice(2,10);
    registerReport(uid, {
      kind:'documento', linkedRisk: enlaces && { level:enlaces.level, score:enlaces.score, analyzed:enlaces.analyzed, total:enlaces.total }, title: aviso ? aviso + '. Informe de análisis de documento' : 'Informe de análisis de documento', subject:`${f.name} (${res.sig.label}, ${res.sizeKB} KB)`,
      score, findings: res.findings,
      extraTitle: hash ? 'Hash SHA-256' : '', extraText: hash || '',
      disclaimer:'Análisis heurístico de macros, acciones automáticas, relaciones externas e hipervínculos. No sustituye un antivirus ni un sandbox de detonación de documentos.'
    });
    // v203 (FILE-FP): bloque de cobertura ("qué se ha revisado y qué no"), por tipo de documento.
    const docKind = res.structCoverage ? 'pdf' : res.relCoverage ? 'ooxml' : res.fieldCoverage ? 'rtf' : null;
    const docCov = docKind ? buildDocCoverage(docKind, res) : null;
    out.innerHTML = `<div class="card">
      <div class="row vg-row-end">${exportButtonHtml(uid)}</div>
      ${renderVerdict(score, null, 'archivos', res.findings)}
      ${renderAnalyzedSubject('Archivo analizado', `${f.name} (${res.sig.label}, ${res.sizeKB} KB)`)}
      ${renderDimensionBars(computeDimensionScores(res.findings, 'documento'))}
      <div class="result-block">${renderFindings(res.findings, 'archivos')}</div>
      ${docCov ? renderDocCoverageBlock(docCov) : ''}
      ${renderHashBlock(hash, uid)}
    </div>${renderFileHyperlinks(res.hyperlinks)}
    <p class="disclaimer">Análisis heurístico local: macros, acciones automáticas, plantillas/objetos remotos e hipervínculos. No sustituye un antivirus ni un sandbox de detonación de documentos. Trata con especial cautela cualquier documento con macros de origen desconocido.</p>`;
    pulseSignal(score);
  }catch(err){
    if(run.isStale(err)) return;
    run.fail(`<p class="hint">No se pudo analizar el documento (${escapeHtml(err.message||'error desconocido')}).</p>`);
  }finally{ run.end(); }
});
document.getElementById('doc-clear-btn').addEventListener('click', ()=>{
  document.getElementById('doc-file').value='';
  document.getElementById('doc-status').textContent='';
  document.getElementById('archivos-results').innerHTML='';
});

/* ==================== SUB-MÓDULO: CÓDIGOS QR ==================== */

let jsQRLoaded = false;
async function ensureJsQR(){
  if(jsQRLoaded || window.jsQR){ jsQRLoaded = true; return; }
  await vigiaEnsureVendor('jsqr'); // v213: copia local (vendor/) primero; el CDN solo como respaldo y con consentimiento (v209)
  jsQRLoaded = true;
}

function loadImageFromFile(file){
  return new Promise((resolve, reject)=>{
    const img = new Image();
    const blobUrl = trackObjectUrl(URL.createObjectURL(file)); // v209: se revoca en cuanto la imagen termina de cargar (o falla)
    img.onload = ()=>{ releaseObjectUrl(blobUrl); resolve(img); };
    img.onerror = ()=>{ releaseObjectUrl(blobUrl); reject(new Error('No se pudo cargar la imagen')); };
    img.src = blobUrl;
  });
}

async function decodeQrFromFile(file){
  // v206: primero el detector nativo (BarcodeDetector); jsQR solo si no existe o no decodifica (evita descargar el script cuando no hace falta)
  // v204-02: mismo preflight que el módulo de imágenes (checkImageLimits, V204-01) ANTES de Image/canvas/
  // getImageData. El límite de tamaño de archivo específico del lector QR (MAX_OCR_FILE_SIZE, comprobado
  // en el manejador del botón antes de llamar aquí) se mantiene como defensa adicional; este preflight
  // añade lo que aquel no cubre: dimensiones declaradas, píxeles totales y memoria estimada de decodificar.
  const limits = await checkImageLimits(file);
  if(limits.state === 'exceeded'){
    const reasons = limits.exceeded.map(e=>
      e.limit === 'file_size' ? `el archivo pesa ${imgMb(e.value)} MB (máximo ${imgMb(e.max)} MB)` :
      e.limit === 'side' ? `un lado mide ${imgNum(e.value)} px (máximo ${imgNum(e.max)} px)` :
      e.limit === 'pixels' ? `tiene ${imgNum(e.value)} píxeles (máximo ${imgNum(e.max)})` :
      `decodificarla ocuparía unos ${imgMb(e.value)} MB de memoria (máximo ${imgMb(e.max)} MB)`).join('; ');
    throw new Error(`imagen no decodificada: supera un límite de seguridad (${reasons})`);
  }
  if(limits.state === 'unavailable'){
    throw new Error(`imagen no decodificada: sus dimensiones no se pudieron validar con seguridad (${limits.reason})`);
  }
  const img = await loadImageFromFile(file);
  const canvas = document.createElement('canvas');
  canvas.width = img.naturalWidth; canvas.height = img.naturalHeight;
  const ctx = canvas.getContext('2d');
  ctx.drawImage(img, 0, 0);
  const nativeDet = await qrCreateNativeDetector();
  if(nativeDet){ try{ const r = await nativeDet.detect(canvas); if(r && r[0] && r[0].rawValue) return { data: r[0].rawValue, backend:'native' }; }catch(_){ /* se prueba jsQR */ } }
  await ensureJsQR();
  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  return jsQR(imageData.data, imageData.width, imageData.height);
}

/* Interpreta el contenido decodificado del QR y reutiliza los motores de
   los módulos de URL, teléfono y correo según el tipo de dato detectado. */
// Helper compartido (auditoría del experto, punto 8.B): varios formatos de QR (vCard, MECARD,
// MATMSG, VEVENT/vCalendar, el fallback de un intent://, los parámetros de un esquema personalizado...)
// pueden llevar enlaces embebidos en algún campo de texto. En vez de repetir la lógica de
// "analizar cada URL + resumir en un finding agregado + renderizarla" en cada rama, se centraliza
// aquí una sola vez — mismo patrón ya usado en Correo/SMS, y el que corrigió el bug de vCard del
// punto 8.A.
//
// Corrección de inconsistencia QR/URL (documento del experto "QR y doble cómputo", v189):
// verificado en el código real que NO existía un doble cómputo literal (la misma evidencia sumada
// dos veces en una sola puntuación) — antes de esta corrección, esta función añadía SOLO un
// hallazgo-resumen binario (alto si algún enlace tenía un 'high', bajo si no) a `findings`, y los
// hallazgos reales de analyzeSingleUrl() nunca se copiaban ahí (solo se veían, sin contar para la
// puntuación del QR, en la tarjeta de detalle de abajo). El problema real y verificable era otro:
// esa URL puntuaba de forma DISTINTA según llegara "suelta" al QR (rama de más abajo: hereda TODOS
// sus hallazgos, mismo criterio que el módulo de URL) o "incrustada" en una vCard/MECARD/VEVENT/
// intent/esquema personalizado (heredaba solo un resumen binario que colapsa varios 'high' en uno
// solo) — justo la incoherencia que pide evitar la prueba de regresión 6 del documento ("comparar
// el mismo enlace analizado directamente en URL y desde QR"). Ahora ambas rutas heredan los
// hallazgos REALES con el mismo criterio; el resumen se conserva solo como cabecera informativa
// explícitamente NO puntuable (sev:'ok') — mecanismo ya existente en toda la app (computeScore
// ignora 'ok' por diseño, no hace falta ningún mecanismo nuevo). Los hallazgos 'ok' de cada URL
// (p. ej. "sin patrones heurísticos", "huella estructural") no se copian al listado PRINCIPAL del
// QR, para no llenarlo de entradas repetidas sin riesgo alguno por cada uno de hasta 8 enlaces —
// pero siguen totalmente visibles en la tarjeta de detalle de cada enlace, renderizada más abajo.
function analyzeEmbeddedQrUrls(text, findings, contextLabel, idPrefix){
  const structured = /^qr\.(vcard|mecard|calendar|matmsg)$/.test(idPrefix);
  const capsBefore = linkCapHits;
  const urls = extractLinks(text, { structured, semicolon: idPrefix==='qr.mecard' }).map(l=>l.url);
  if(linkCapHits > capsBefore) findings.push(omittedLinksFinding('qr', urls.length, null));
  if(!urls.length) return '';
  if(urls.length > LINK_MAX_ANALYZED) findings.push(omittedLinksFinding('qr', LINK_MAX_ANALYZED, urls.length));
  const analyzed = urls.slice(0,LINK_MAX_ANALYZED).map(u=>analyzeSingleUrl(u));
  const capLabel = contextLabel.charAt(0).toUpperCase() + contextLabel.slice(1);
  // renderUrlResult() dispara checkDomainBrandCorrelation(), que AÑADE hallazgos a r.findings (si
  // la correlación entre módulos está activada). Se renderiza ANTES de heredar los hallazgos para
  // no perder ninguno — el mismo motivo por el que la rama "QR = URL" de más abajo también se
  // reordenó en esta corrección.
  const renderedCards = analyzed.slice(0,LINK_MAX_CARDS).map(renderUrlResult);
  analyzed.forEach(r => findings.push(...r.findings.filter(f=>f.sev!=='ok' || limitsCoverage(f))));
  findings.push({sev:'ok', id:`${idPrefix}.links_found`, confidence:1, evidence:{count:urls.length}, title:`${urls.length} enlace(s) detectado(s) en ${contextLabel}`, basic:`${capLabel} incluye enlaces; están analizados por separado más abajo, con el mismo criterio de puntuación que si se hubieran analizado sueltos.`, eli5:'Se han revisado los enlaces con el mismo detector que usa Vigía para direcciones web, uno por uno — el resultado de arriba ya tiene en cuenta lo que hayan encontrado.', desc:'Se listan y analizan por separado abajo con el mismo motor de URLs. Este aviso es solo informativo (no puntúa): son los hallazgos propios de cada enlace, mostrados arriba en este mismo listado, los que contribuyen a la puntuación de este QR.'});
  return `<div class="result-block"><h3>Enlace(s) dentro de ${contextLabel} (${urls.length})</h3>${renderedCards.join('')}</div>`;
}


// v201 (R4): coincidencia de marca en un SSID con límite de palabra (no por subcadena) y solo con marcas
// de 4+ caracteres, para evitar falsos positivos con nombres genéricos ("MOVISTAR_1234" sigue siendo una
// mención, pero "Cobbvation" o "Casa_Wifi" no). Devuelve null si no hay mención.
function qrSsidBrandMention(ssid){
  const flat = String(ssid||'').toLowerCase();
  for(const brand of BRANDS){
    if(brand.length < 4) continue;
    const esc = brand.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
    if(new RegExp('(^|[^a-z0-9])'+esc+'([^a-z]|$)').test(flat)) return { state:'BRAND_MENTION', brand };
  }
  return null;
}

// Parser best-effort del formato WIFI: (estándar de facto zxing). No es un parser RFC estricto:
// desescapa \; \, \" \\ como marca el estándar, pero campos exóticos fuera de lo documentado
// pueden no capturarse — igual de "best-effort" que el resto de parsers de QR de esta app
// (vCard/MECARD/MATMSG), nunca inventa un valor que no esté literalmente en el texto.
function parseWifiQrFields(body){
  const fields = {};
  const re = /([A-Za-z0-9]{1,32}):((?:\\.|[^\\;]){0,3000});/g;
  let m;
  while((m = re.exec(body))){
    fields[m[1].toUpperCase()] = m[2].replace(/\\(.)/g, '$1');
  }
  return fields;
}

/* ---------------------------------------------------------------------------
   Parche QR v201 (R3): decodificación tolerante. decodeURIComponent() lanza URIError con un "%"
   incompleto, una secuencia % no hexadecimal o UTF-8 porcentual inválido. Esta versión nunca lanza:
   decodifica los tramos válidos, deja intactos los inválidos y devuelve el estado real
   ('ok' | 'partial' | 'invalid') + qué no pudo interpretarse, para que NUNCA se presente un error
   como un resultado válido. */
function safeDecodeURIComponent(input){
  const s = String(input == null ? '' : input);
  try{ return { value: decodeURIComponent(s), state:'ok', issues:[] }; }catch(_){ /* se sigue tramo a tramo */ }
  const issues = [];
  if(/%(?![0-9A-Fa-f]{2})/.test(s)) issues.push('secuencia "%" incompleta o no hexadecimal');
  let badUtf8 = false, decodedAny = false;
  const value = s.replace(/(?:%[0-9A-Fa-f]{2})+/g, m=>{
    try{ const d = decodeURIComponent(m); decodedAny = true; return d; }catch(_){ badUtf8 = true; return m; }
  });
  if(badUtf8) issues.push('UTF-8 porcentual inválido');
  if(!issues.length) issues.push('escape no interpretable');
  const changed = value !== s;
  return { value, state: (changed || decodedAny) ? 'partial' : 'invalid', issues };
}

// Enmascarado para la vista previa: nunca muestra números tipo tarjeta/cuenta completos ni valores de
// campos con pinta de secreto (contraseña, PIN, token...). Solo para MOSTRAR; el análisis usa el texto real.
/* =========================================================================
   v206 FASE 5 — QR otpauth:// (TOTP/HOTP), exportación de Google Authenticator y perfiles eSIM «LPA:1$…» (V206-10).
   Reglas: el SECRETO del autenticador y el ID de activación eSIM NUNCA se muestran, ni en pantalla, ni en el historial, ni en el
   informe exportado: solo su longitud y validez. Vigía NO abre, instala ni registra nada: describe lo que el QR PROPONE.
   ========================================================================= */
function qrB32Info(secret){
  const s = String(secret || '').replace(/[\s-]/g, '').replace(/=+$/g, '').toUpperCase(); const valid = s.length > 0 && /^[A-Z2-7]+$/.test(s);
  return { length: s.length, valid, bits: valid ? s.length * 5 : 0, weak: valid && s.length < 16, empty: s.length === 0 };
}
function qrParseQuery(q){ const out = {}; const dup = []; String(q || '').split('&').forEach(pair => { if(!pair) return; const e = pair.indexOf('='); const k = safeDecodeURIComponent(e >= 0 ? pair.slice(0, e) : pair).value.toLowerCase(); const v = safeDecodeURIComponent((e >= 0 ? pair.slice(e + 1) : '').replace(/\+/g, ' ')).value; if(k in out) dup.push(k); out[k] = v; }); out.__dup = dup; return out; }
function parseOtpauthUri(raw){
  const t = String(raw).trim(); const m = t.match(/^otpauth:\/\/([a-z]+)\/([^?]*)(?:\?(.*))?$/i); const res = { ok:false, type:null, issues:[], label:'', issuerLabel:'', account:'', params:{}, secret:null, unknownParams:[] };
  if(!m){ res.issues.push('formato otpauth no reconocido (se esperaba otpauth://totp|hotp/Etiqueta?secret=…)'); return res; }
  res.type = m[1].toLowerCase(); if(res.type !== 'totp' && res.type !== 'hotp') res.issues.push(`tipo «${res.type}» no estándar (solo totp y hotp)`);
  const lab = safeDecodeURIComponent(m[2]); res.label = lab.value.slice(0, 200); if(lab.state !== 'ok') res.issues.push('etiqueta con escapes % inválidos');
  const ci = res.label.indexOf(':'); if(ci > 0){ res.issuerLabel = res.label.slice(0, ci).trim(); res.account = res.label.slice(ci + 1).trim(); } else res.account = res.label.trim();
  const p = qrParseQuery(m[3]); const known = ['secret','issuer','algorithm','digits','period','counter','image','lock','encoder','__dup']; res.unknownParams = Object.keys(p).filter(k => !known.includes(k)).slice(0, 8);
  res.secret = qrB32Info(p.secret); if(!('secret' in p)) res.issues.push('falta el parámetro secret'); else if(res.secret.empty) res.issues.push('secret vacío'); else if(!res.secret.valid) res.issues.push('el secret no es Base32 válido (A-Z, 2-7)'); else if(res.secret.weak) res.issues.push(`secret corto (${res.secret.bits} bits): se recomiendan ≥ 128 bits`);
  const algo = (p.algorithm || 'SHA1').toUpperCase(); const digits = p.digits === undefined ? 6 : parseInt(p.digits, 10); const period = p.period === undefined ? 30 : parseInt(p.period, 10); const counter = p.counter === undefined ? null : parseInt(p.counter, 10);
  res.params = { algorithm:algo, digits:Number.isFinite(digits) ? digits : null, period:Number.isFinite(period) ? period : null, counter, issuer:p.issuer || '' };
  if(!['SHA1','SHA256','SHA512'].includes(algo)) res.issues.push(`algoritmo no estándar (${algo.slice(0, 12)}): muchas apps no lo admiten`);
  if(![6, 7, 8].includes(res.params.digits)) res.issues.push(`número de dígitos inusual (${String(p.digits).slice(0, 6)})`);
  if(res.type === 'totp' && (res.params.period === null || res.params.period < 10 || res.params.period > 120)) res.issues.push(`periodo inusual (${String(p.period).slice(0, 6)} s)`);
  if(res.type === 'hotp' && (counter === null || !Number.isFinite(counter))) res.issues.push('hotp sin counter válido'); if(res.type === 'totp' && counter !== null) res.issues.push('totp con counter: parámetro sobrante');
  if(res.issuerLabel && p.issuer && res.issuerLabel.toLowerCase() !== String(p.issuer).toLowerCase()) res.issues.push(`el emisor de la etiqueta («${res.issuerLabel.slice(0, 30)}») no coincide con el parámetro issuer («${String(p.issuer).slice(0, 30)}»)`);
  if(p.__dup && p.__dup.length) res.issues.push('parámetros repetidos: ' + [...new Set(p.__dup)].join(', '));
  res.ok = res.type === 'totp' || res.type === 'hotp'; return res;
}
function qrB64ToBytes(s){ const t = String(s).replace(/-/g, '+').replace(/_/g, '/').replace(/\s/g, '+'); const pad = t + '==='.slice((t.length + 3) % 4); try{ const bin = atob(pad); return Uint8Array.from(bin, c => c.charCodeAt(0)); }catch(_){ return null; } }
function qrPbRead(bytes, start, end, onField){ let p = start; let guard = 0; while(p < end && guard++ < 5000){ let tag = 0, shift = 0, b; do{ b = bytes[p++]; tag |= (b & 0x7f) << shift; shift += 7; }while((b & 0x80) && p < end && shift < 35); const field = tag >>> 3, wt = tag & 7;
    if(wt === 0){ let v = 0, sh = 0; do{ b = bytes[p++]; v += (b & 0x7f) * Math.pow(2, sh); sh += 7; }while((b & 0x80) && p < end && sh < 63); onField(field, wt, v); }
    else if(wt === 2){ let len = 0, sh = 0; do{ b = bytes[p++]; len |= (b & 0x7f) << sh; sh += 7; }while((b & 0x80) && p < end && sh < 35); if(len < 0 || p + len > end) return false; onField(field, wt, bytes.subarray(p, p + len)); p += len; }
    else if(wt === 1){ p += 8; } else if(wt === 5){ p += 4; } else return false; } return true; }
function parseOtpMigration(raw){
  const m = String(raw).trim().match(/^otpauth-migration:\/\/offline\?(.*)$/i); const res = { ok:false, accounts:[], batch:null, issues:[] }; if(!m){ res.issues.push('formato de migración no reconocido'); return res; }
  const q = qrParseQuery(m[1]); if(!q.data){ res.issues.push('falta el parámetro data'); return res; } if(q.data.length > 90000){ res.issues.push('datos demasiado grandes: no se interpretan'); return res; }
  const bytes = qrB64ToBytes(q.data); if(!bytes){ res.issues.push('data no es Base64 válido'); return res; }
  const dec = new TextDecoder('utf-8'); let okAll = qrPbRead(bytes, 0, bytes.length, (f, wt, v) => {
    if(f === 1 && wt === 2 && res.accounts.length < 200){ const a = { name:'', issuer:'', secretLen:0, type:null, algorithm:null, digits:null }; qrPbRead(v, 0, v.length, (ff, w2, vv) => { if(ff === 1 && w2 === 2) a.secretLen = vv.length; else if(ff === 2 && w2 === 2) a.name = dec.decode(vv).slice(0, 80); else if(ff === 3 && w2 === 2) a.issuer = dec.decode(vv).slice(0, 60); else if(ff === 4 && w2 === 0) a.algorithm = ({ 1:'SHA1', 2:'SHA256', 3:'SHA512', 4:'MD5' })[vv] || String(vv); else if(ff === 5 && w2 === 0) a.digits = ({ 1:6, 2:8 })[vv] || null; else if(ff === 6 && w2 === 0) a.type = ({ 1:'hotp', 2:'totp' })[vv] || null; }); res.accounts.push(a); }
    else if(f === 3 && wt === 0) res.batch = Object.assign(res.batch || {}, { size:v }); else if(f === 4 && wt === 0) res.batch = Object.assign(res.batch || {}, { index:v }); });
  if(!okAll) res.issues.push('estructura protobuf incompleta o dañada'); res.ok = res.accounts.length > 0; if(!res.ok && !res.issues.length) res.issues.push('sin cuentas dentro de la exportación'); return res;
}
function parseLpaUri(raw){
  const t = String(raw).trim(); const res = { ok:false, issues:[], format:null, smdp:'', matchingId:'', oid:'', confirmation:false, host:'' };
  const parts = t.split('$'); const head = parts[0].match(/^LPA:(\d+)?$/i); if(!head){ res.issues.push('formato LPA no reconocido (se esperaba LPA:1$servidor$id)'); return res; }
  res.format = head[1] || null; if(res.format !== '1') res.issues.push(res.format ? `versión de formato LPA «${res.format}» no estándar (esperada 1)` : 'falta la versión de formato (LPA:1)');
  res.smdp = (parts[1] || '').trim(); res.matchingId = (parts[2] || '').trim(); res.oid = (parts[3] || '').trim(); res.confirmation = (parts[4] || '').trim() === '1';
  if(!res.smdp) res.issues.push('falta la dirección SM-DP+'); else { let h = res.smdp; if(/^[a-z]+:\/\//i.test(h)) res.issues.push('la dirección SM-DP+ incluye esquema (https://): no es estándar'); h = h.replace(/^[a-z]+:\/\//i, ''); const at = h.indexOf('@'); if(at >= 0){ res.issues.push('la dirección SM-DP+ lleva credenciales o «@»'); h = h.slice(at + 1); } h = h.split(/[\/:?#]/)[0].toLowerCase(); res.host = h;
    if(/^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(':')) res.issues.push('la dirección SM-DP+ es una IP: los operadores usan nombres de dominio'); else if(!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(h)) res.issues.push('la dirección SM-DP+ no es un dominio válido'); }
  if(res.matchingId && !/^[A-Za-z0-9._-]{1,64}$/.test(res.matchingId)) res.issues.push('el ID de activación contiene caracteres inusuales'); if(!res.matchingId) res.issues.push('sin ID de activación (matching ID): puede ser un perfil de descarga manual');
  res.badServer = res.issues.some(i => /dirección SM-DP\+/.test(i)); // IP, no dominio, esquema o credenciales: servidor anómalo → «mal formado»
  res.ok = !!res.host && !res.badServer; return res;
}
const qrMaskSecretValue = (v, unit) => '••••••••' + (unit ? ` (${v.length} ${unit})` : '');
function qrDisplaySafe(raw){
  let t = String(raw == null ? '' : raw);
  if(/^otpauth-migration:/i.test(t.trim())) return t.replace(/([?&]data=)[^&\s]*/i, (m, k, off) => { const val = m.slice(k.length); return k + qrMaskSecretValue(val, 'caracteres'); });
  if(/^otpauth:/i.test(t.trim())) return t.replace(/([?&]secret=)[^&\s]*/gi, (m, k) => k + qrMaskSecretValue(m.slice(k.length), 'caracteres'));
  if(/^LPA:/i.test(t.trim())){ const parts = t.split('$'); if(parts.length >= 3 && parts[2]) parts[2] = qrMaskSecretValue(parts[2], 'caracteres'); if(parts.length >= 5 && parts[4]) parts[4] = parts[4] === '1' ? '1' : '••'; return parts.join('$'); }
  return t;
}
function qrBuildOtpFindings(trimmed, findings){
  const mig = /^otpauth-migration:/i.test(trimmed);
  if(mig){ const r = parseOtpMigration(trimmed); const n = r.accounts.length; const list = r.accounts.slice(0, 8).map(a => `${a.issuer || '(sin emisor)'} · ${qrMaskIdentifier(a.name)}${a.type ? ' · ' + a.type : ''}`);
    findings.push({ sev: n ? 'med' : 'low', dim:'privacy', id:'qr.otp_migration_export', confidence: n ? 0.9 : 0.5, evidence:{ state: r.ok ? 'parsed' : 'partial', accounts:n, services: r.accounts.slice(0, 20).map(a => a.issuer || null), batch:r.batch, issues:r.issues, secretsShown:false }, title: n ? `Exportación de cuentas del autenticador: ${n} cuenta(s) con sus secretos` : 'Exportación de autenticador (otpauth-migration) no interpretable', basic:'Este QR contiene las claves secretas de varias cuentas de verificación en dos pasos.', eli5:'Es como una llavero completo en una foto: quien la vea puede generar los códigos de todas esas cuentas.',
      desc:`${n ? 'Cuentas: ' + list.join('; ') + (n > 8 ? '…' : '') + '. ' : ''}${r.issues.length ? 'Problemas: ' + r.issues.join('; ') + '. ' : ''}Las claves NO se muestran (solo cuántas hay). No compartas ni publiques esta imagen: quien la fotografíe puede clonar tu segundo factor. Escanéala solo con tu propia app autenticadora y borra la captura después. Vigía no importa nada.` }); return 'Exportación de autenticador (Google Authenticator)'; }
  const r = parseOtpauthUri(trimmed); const label = r.issuerLabel || r.params.issuer || '(sin emisor)';
  findings.push({ sev:'low', dim:'privacy', id:'qr.otp_enrollment', confidence: r.ok ? 0.9 : 0.5, evidence:{ state: r.ok ? 'parsed' : 'partial', type:r.type, issuer:label, account: r.account ? qrMaskIdentifier(r.account) : null, algorithm:r.params.algorithm, digits:r.params.digits, period: r.type === 'totp' ? r.params.period : null, counter: r.type === 'hotp' ? r.params.counter : null, secret: r.secret ? { shown:false, valid:r.secret.valid, chars:r.secret.length, bits:r.secret.bits } : null, issues:r.issues },
    title:`Alta de cuenta 2FA (${(r.type || '?').toUpperCase()}) para «${label.slice(0, 40)}»`, basic:'Este QR da de alta una cuenta en una app autenticadora: contiene su clave secreta.', eli5:'Es la «semilla» de los códigos de seguridad de una cuenta: sirve para configurar tu app una vez; después no debe compartirse.',
    desc:`Servicio: ${label.slice(0, 60)} · cuenta: ${r.account ? qrMaskIdentifier(r.account) : '(no indicada)'} · algoritmo ${r.params.algorithm} · ${r.params.digits} dígitos${r.type === 'totp' ? ' · periodo ' + r.params.period + ' s' : ' · contador ' + r.params.counter}. Secreto: ${r.secret && r.secret.valid ? r.secret.length + ' caracteres Base32 (' + r.secret.bits + ' bits), NO mostrado' : 'no válido'}. ${r.issues.length ? 'Observaciones: ' + r.issues.join('; ') + '. ' : ''}Escanéalo solo si TÚ estás activando la verificación en dos pasos de ese servicio y el QR lo muestra su propia página. Si te lo envía otra persona o aparece en un mensaje, puede ser un intento de que registres un autenticador ajeno. Vigía no añade nada a ninguna app.` });
  if(r.ok && (r.secret.weak || !r.secret.valid || r.issues.some(i => /no estándar|inusual/.test(i)))) findings.push({ sev:'low', dim:'threat', id:'qr.otp_weak_parameters', confidence:0.6, evidence:{ state:'detected', issues:r.issues }, title:'Parámetros 2FA débiles o inusuales en el QR', basic:'Algún parámetro del QR no sigue lo habitual.', eli5:'La configuración del código tiene algo raro: puede ser un servicio mal hecho.', desc:r.issues.join('; ') + '.' });
  return `Alta de autenticador (${(r.type || 'otpauth').toUpperCase()})`;
}
function qrBuildEsimFindings(trimmed, findings){
  const r = parseLpaUri(trimmed);
  findings.push({ sev: r.ok ? 'low' : 'med', dim:'threat', id: r.ok ? 'qr.esim_profile' : 'qr.esim_malformed', confidence: r.ok ? 0.8 : 0.6, evidence:{ state: r.ok ? 'parsed' : 'partial', format:r.format, smdp:r.host || null, matchingId: r.matchingId ? { shown:false, chars:r.matchingId.length } : null, confirmationCodeRequired:r.confirmation, issues:r.issues },
    title: r.ok ? `Perfil eSIM (LPA): servidor ${r.host}` : 'Código eSIM (LPA) mal formado o con servidor no válido', basic:'Este QR descarga e instala el perfil de un operador móvil (eSIM) en el dispositivo.', eli5:'Es como un código de activación para una SIM virtual: al aceptarlo, tu móvil se registra con ese operador.',
    desc:`Servidor SM-DP+: ${r.host || '(no válido)'} · ID de activación: ${r.matchingId ? 'oculto (' + r.matchingId.length + ' caracteres)' : '(no indicado)'} · código de confirmación: ${r.confirmation ? 'se pedirá' : 'no requerido'}. ${r.issues.length ? 'Observaciones: ' + r.issues.join('; ') + '. ' : ''}Instala solo perfiles que te dé TU operador o un proveedor de confianza: un eSIM ajeno puede quedarse con tus llamadas y SMS (incluidos los códigos de verificación). El sistema te pedirá confirmación; Vigía no instala nada ni contacta con el servidor.` });
  return r;
}

function qrMaskText(text, max){
  let t = String(text == null ? '' : text);
  t = t.replace(/\b(?:\d[ -]?){13,19}\b/g, m=>{ const d = m.replace(/[^\d]/g,''); return d.slice(0,4)+'••••'+d.slice(-4); });
  t = t.replace(/\b(contrase[ñn]a|password|pass|pin|token|clave|c[oó]digo|otp)\s*[:=]\s*\S+/gi, (m,k)=>k+': ••••');
  if(max && t.length > max) t = t.slice(0,max) + '…';
  return t;
}
function qrMaskIdentifier(v){
  const t = String(v||'');
  if(t.length <= 8) return t ? t.slice(0,2)+'•••' : '';
  return t.slice(0,4)+'•••'+t.slice(-4);
}
function qrSafeUrlText(u, max){
  let t = String(u||'');
  try{ t = maskSensitiveInUrlString(t); }catch(_){ t = qrMaskText(t); }
  t = qrMaskText(t);
  return max && t.length > max ? t.slice(0,max)+'…' : t;
}

/* Parche QR v201 (R2): «Qué ocurrirá si lo escaneas». Función PURA: solo lee el texto decodificado y
   describe la acción que el QR PROPONE. No abre, marca, redacta, conecta ni paga nada, no consulta la red,
   y no garantiza lo que hará el dispositivo (depende de la app lectora). Estados separados:
   contentState  = 'recognized' | 'partial' | 'ambiguous' | 'unsupported'  (qué es el contenido)
   actionState   = 'inferred' | 'unavailable'                               (la acción se INFIERE)
   verification  = 'not_verified' siempre (Vigía no verifica destino ni autenticidad). */
function buildQrActionPreview(raw){
  const t = String(raw == null ? '' : raw).trim();
  const P = (o)=>Object.assign({ contentState:'recognized', action:null, actionLabel:'', actionState:'inferred', verification:'not_verified', summary:'', rows:[], issues:[], notes:[] }, o);
  if(!t) return P({ contentState:'unsupported', actionState:'unavailable', summary:'El QR está vacío: no propone ninguna acción.' });
  const sec = { open:'Sin contraseña (red abierta)', wep:'WEP (obsoleto)', wpa:'WPA/WPA2/WPA3', eap:'EAP empresarial' };

  if(/^https?:\/\//i.test(t) || /^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(t)){
    const hasScheme = /^https?:\/\//i.test(t);
    let host = '(no se pudo extraer)';
    try{ host = new URL(hasScheme ? t : 'https://'+t).hostname; }catch(_){ /* se deja el texto neutro */ }
    const p = P({ action:'open_web', actionLabel:'Abrir una página web',
      summary:'Este QR propone abrir una página web en el navegador.',
      rows:[['Destino (dominio)', host], ['Dirección', qrSafeUrlText(t,160)]],
      notes:['El destino no está autenticado: un dominio que parece legítimo puede no serlo.'] });
    if(!hasScheme){ p.contentState='ambiguous'; p.notes.push('El texto no incluye "https://": cómo lo trate el lector (web, búsqueda o texto) depende de la app.'); }
    return p;
  }
  if(/^intent:\/\//i.test(t)){
    const g = re => { const m = t.match(re); return m ? m[1] : null; };
    const rows = [['Paquete', g(/;package=([^;]+)/i) || '(no indicado)'], ['Acción', g(/;action=([^;]+)/i) || '(no indicada)'], ['Esquema', g(/;scheme=([^;]+)/i) || '(no indicado)']];
    const fb = g(/;S\.browser_fallback_url=([^;]+)/i);
    const issues = [];
    if(fb){ const d = safeDecodeURIComponent(fb); rows.push(['URL de reserva', qrSafeUrlText(d.value,140)]); if(d.state!=='ok') issues.push('URL de reserva: '+d.issues.join(', ')); }
    if(!/;end\s*$/i.test(t)) issues.push('el intent no termina en ";end": posiblemente truncado');
    return P({ contentState: issues.length?'partial':'recognized', action:'open_app', actionLabel:'Abrir una app o enlace profundo', summary:'Este QR propone abrir directamente una app del dispositivo (enlace profundo/intent), sin pasar por el navegador.', rows, issues, notes:['La app de destino no se abre ni se inspecciona; qué haga después no se puede prever.'] });
  }
  if(/^upi:\/\//i.test(t) || /^(bitcoin|litecoin|ethereum|monero|bitcoincash):/i.test(t) || /^BCD\r?\n/.test(t)){
    const issues = [];
    let kind, rows = [];
    if(/^upi:\/\//i.test(t)){
      kind = 'Pago UPI';
      const q = t.indexOf('?') >= 0 ? t.slice(t.indexOf('?')+1) : '';
      const prm = {};
      q.split('&').forEach(pair=>{ if(!pair) return; const e = pair.indexOf('='); const k = safeDecodeURIComponent(e>=0?pair.slice(0,e):pair); const v = safeDecodeURIComponent((e>=0?pair.slice(e+1):'').replace(/\+/g,' '));
        if(k.state!=='ok'||v.state!=='ok') issues.push('parámetro con escapes inválidos ('+(k.value||'?').slice(0,12)+')'); prm[k.value.toLowerCase()] = v.value; });
      rows = [['Beneficiario', prm.pn ? qrMaskText(prm.pn,60) : '(no indicado)'], ['Cuenta UPI', prm.pa ? qrMaskIdentifier(prm.pa) : '(no indicada)'], ['Importe', prm.am ? qrMaskText(prm.am,20)+(prm.cu?' '+qrMaskText(prm.cu,6):'') : '(no indicado)']];
      if(prm.tn) rows.push(['Concepto', qrMaskText(prm.tn,60)]);
      if(!prm.pa) issues.push('falta el campo pa (cuenta del beneficiario)');
    } else if(/^BCD\r?\n/.test(t)){
      kind = 'Transferencia SEPA (EPC/GiroCode)';
      const L = t.split(/\r?\n/);
      rows = [['Beneficiario', L[5] ? qrMaskText(L[5],60) : '(no indicado)'], ['IBAN', L[6] ? qrMaskIdentifier(L[6].replace(/\s/g,'')) : '(no indicado)'], ['Importe', L[7] ? qrMaskText(L[7],20) : '(no indicado)']];
      if(L[10]) rows.push(['Concepto', qrMaskText(L[10],60)]);
      if(L.length < 8) issues.push('faltan líneas del formato EPC: posiblemente truncado');
    } else {
      const m = t.match(/^([a-z]+):([^?]*)(?:\?(.*))?$/i);
      kind = 'Pago en criptomoneda ('+(m?m[1].toLowerCase():'?')+')';
      const am = (m && m[3] || '').match(/(?:^|&)(?:amount|value)=([^&]*)/i);
      rows = [['Dirección de destino', m && m[2] ? qrMaskIdentifier(m[2]) : '(no indicada)'], ['Importe', am ? qrMaskText(safeDecodeURIComponent(am[1]).value,30) : '(no indicado)']];
      if(!m || !m[2]) issues.push('no se pudo extraer la dirección de destino');
    }
    rows.unshift(['Tipo', kind]);
    return P({ contentState: issues.length?'partial':'recognized', action:'start_payment', actionLabel:'Iniciar un pago', summary:'Este QR propone iniciar un pago con estos datos precargados.', rows, issues, notes:['No se inicia ningún pago: lo confirmas tú, si quieres, en tu app de pagos. Comprueba beneficiario e importe.'] });
  }
  if(/^otpauth-migration:/i.test(t)){ const r = parseOtpMigration(t); return P({ contentState: r.ok ? (r.issues.length ? 'partial' : 'recognized') : 'partial', action:'import_2fa_accounts', actionLabel:'Importar cuentas de un autenticador', summary:'Este QR propone importar a una app autenticadora las cuentas de verificación en dos pasos de otro dispositivo.', rows:[['Tipo', 'Exportación de Google Authenticator'], ['Cuentas', String(r.accounts.length)], ['Secretos', 'ocultos (no se muestran)']], issues:r.issues, notes:['Las claves permiten generar los códigos de esas cuentas: no compartas esta imagen.'] }); }
  if(/^otpauth:/i.test(t)){ const r = parseOtpauthUri(t); return P({ contentState: r.ok ? (r.issues.length ? 'partial' : 'recognized') : 'partial', action:'add_2fa_account', actionLabel:'Añadir una cuenta de verificación en dos pasos', summary:'Este QR propone dar de alta una cuenta en una app autenticadora.', rows:[['Tipo', (r.type || '?').toUpperCase()], ['Servicio', (r.issuerLabel || r.params.issuer || '(no indicado)').slice(0, 60)], ['Cuenta', r.account ? qrMaskIdentifier(r.account) : '(no indicada)'], ['Algoritmo / dígitos', `${r.params.algorithm} / ${r.params.digits}`], ['Secreto', r.secret && r.secret.valid ? `oculto (${r.secret.length} caracteres)` : 'no válido']], issues:r.issues, notes:['La clave secreta no se muestra. Actívalo solo si eres tú quien configura el 2FA de ese servicio.'] }); }
  if(/^LPA:/i.test(t)){ const r = parseLpaUri(t); return P({ contentState: r.ok && !r.issues.length ? 'recognized' : 'partial', action:'install_esim_profile', actionLabel:'Descargar e instalar un perfil eSIM', summary:'Este QR propone descargar un perfil de operador móvil (eSIM) desde un servidor SM-DP+.', rows:[['Servidor SM-DP+', r.host || '(no válido)'], ['ID de activación', r.matchingId ? `oculto (${r.matchingId.length} caracteres)` : '(no indicado)'], ['Código de confirmación', r.confirmation ? 'se solicitará' : 'no requerido']], issues:r.issues, notes:['Instala solo perfiles de tu operador. Vigía no contacta con el servidor ni instala nada.'] }); }
  if(/^tel:/i.test(t)){
    const num = t.replace(/^tel:/i,'').trim();
    const shown = num.replace(/[^\d+*#;,pw .()-]/gi,'').slice(0,30);
    return P({ contentState: shown ? 'recognized':'partial', action:'call', actionLabel:'Llamar por teléfono', summary:'Este QR propone iniciar una llamada a un número.', rows:[['Número', shown || '(no se pudo extraer)']], issues: shown?[]:['el número está vacío o solo contiene caracteres no válidos'], notes:['No se inicia ninguna llamada; el número mostrado no prueba quién lo atiende.'] });
  }
  if(/^sms:|^smsto:/i.test(t)){
    const parsed = parseQrSmsPayload(t);
    const issues = parsed.issues.slice();
    return P({ contentState: issues.length?'partial':'recognized', action:'send_sms', actionLabel:'Enviar un SMS', summary:'Este QR propone preparar un SMS con destinatario y texto ya escritos.', rows:[['Destinatario', parsed.number ? parsed.number.replace(/[^\d+,;]/g,'').slice(0,40) : '(no indicado)'], ['Texto propuesto', parsed.body ? qrMaskText(parsed.body,160) : '(sin texto)']], issues, notes:['No se redacta ni se envía ningún SMS automáticamente; el envío depende de que tú lo confirmes.'] });
  }
  if(/^wifi:/i.test(t)){
    const body = t.replace(/^wifi:/i,'');
    const truncated = !/;\s*$/.test(body);
    const f = parseWifiQrFields(truncated ? body+';' : body);
    const issues = [];
    if(truncated) issues.push('el payload termina sin ";" final: posiblemente truncado');
    if(!f.S) issues.push('no se pudo extraer el SSID');
    const T = (f.T||'').trim();
    let secLabel;
    if(/eap/i.test(T) || f.E || f.I || f.A) secLabel = sec.eap;
    else if(!T || /^nopass$/i.test(T)) secLabel = T ? sec.open : 'No indicada (se interpretaría como red abierta)';
    else if(/^wep$/i.test(T)) secLabel = sec.wep;
    else if(/^wpa/i.test(T)) secLabel = sec.wpa;
    else secLabel = 'No reconocida ("'+qrMaskText(T,20)+'")';
    return P({ contentState: issues.length?'partial':'recognized', action:'join_wifi', actionLabel:'Conectarse a una red Wi-Fi', summary:'Este QR propone conectar el dispositivo a una red Wi-Fi con esta configuración.', rows:[['SSID (nombre de red)', f.S ? qrMaskText(f.S,60) : '(no extraíble)'], ['Seguridad', secLabel], ['Contraseña', f.P ? 'incluida en el QR (no se muestra aquí)' : 'no incluida']], issues, notes:['No se conecta a ninguna red. El nombre de una red lo elige cualquiera: no prueba de quién es.'] });
  }
  const known = [[/^mailto:/i,'Correo predefinido (mailto)'],[/^matmsg:/i,'Correo predefinido (MATMSG)'],[/^geo:/i,'Ubicación geográfica'],[/^begin:vcard/i,'Tarjeta de contacto (vCard)'],[/^mecard:/i,'Tarjeta de contacto (MECARD)'],[/^begin:(vevent|vcalendar)/i,'Evento de calendario']];
  for(const [re,label] of known) if(re.test(t)) return P({ contentState:'recognized', action:null, actionLabel:'', actionState:'unavailable', summary:'Formato reconocido ('+label+'), pero esta vista solo describe seis acciones (web, app, llamada, SMS, Wi-Fi, pago): no se infiere ninguna aquí.', rows:[['Formato', label]] });
  const scheme = t.match(/^([a-zA-Z][a-zA-Z0-9+.-]{1,30}):\/\//);
  if(scheme) return P({ contentState:'recognized', action:'open_app', actionLabel:'Abrir una app o enlace profundo', summary:'Este QR usa el esquema "'+scheme[1]+'://", propio de una app: propone abrirla con estos datos.', rows:[['Esquema', scheme[1]+'://'], ['Contenido', qrSafeUrlText(t,140)]], notes:['La app de destino no se abre ni se inspecciona; qué haga después no se puede prever.'] });
  return P({ contentState:'ambiguous', action:null, actionState:'unavailable', summary:'Texto sin un formato reconocible: no se puede inferir qué acción propone. Vigía no lo adivina.', rows:[['Contenido (recortado)', qrMaskText(t,120)]], notes:['Depende por completo de la app lectora: puede mostrarlo como texto, buscarlo en internet o ignorarlo.'] });
}

// Interpreta sms:/smsto: sin lanzar. Formatos: sms:NUM?body=..., sms:NUM;body=..., SMSTO:NUM:texto.
function parseQrSmsPayload(t){
  const issues = [];
  let number = '', body = '';
  if(/^smsto:/i.test(t)){
    const rest = t.replace(/^smsto:/i,''); const i = rest.indexOf(':');
    number = i>=0 ? rest.slice(0,i) : rest; body = i>=0 ? rest.slice(i+1) : '';
  } else {
    const rest = t.replace(/^sms:/i,''); const m = rest.match(/^([^?;&]*)(?:[?;&](.*))?$/);
    number = m ? m[1] : rest;
    const bm = (m && m[2] || '').match(/(?:^|[&;])body=([^&;]*)/i);
    if(bm){ const d = safeDecodeURIComponent(bm[1].replace(/\+/g,' ')); body = d.value; if(d.state!=='ok') issues.push('texto del SMS: '+d.issues.join(', ')); }
  }
  if(!number.trim()) issues.push('no se pudo extraer el destinatario');
  return { number: number.trim(), body, issues };
}

function renderQrActionPreview(p){
  const cs = { recognized:'reconocido', partial:'parcial', ambiguous:'ambiguo', unsupported:'no soportado' }[p.contentState] || p.contentState;
  const as = p.actionState === 'inferred' ? 'inferida' : 'no disponible';
  const rows = p.rows.map(([k,v])=>`<div class="hdr-row"><span class="hdr-name">${escapeHtml(k)}</span><span class="hdr-val">${escapeHtml(String(v))}</span></div>`).join('');
  const issues = p.issues.length ? `<p class="hint vg-mt-1-5"><b>No se pudo interpretar por completo:</b> ${p.issues.map(escapeHtml).join('; ')}.</p>` : '';
  const notes = p.notes.map(n=>`<p class="hint vg-mt-1-5">${escapeHtml(n)}</p>`).join('');
  return `<div class="result-block" data-qr-action="${escapeHtml(p.action||'none')}"><h3>Qué ocurrirá si lo escaneas</h3>
    ${p.actionLabel ? `<p style="margin:4px 0;"><b>${escapeHtml(p.actionLabel)}</b></p>` : ''}
    <p style="margin:4px 0;">${escapeHtml(p.summary)}</p>
    ${rows ? `<div class="headers-table">${rows}</div>` : ''}
    ${issues}${notes}
    <p class="hint vg-mt-2">Contenido: <b>${cs}</b> · Acción: <b>${as}</b> · Verificación: <b>no verificada</b>. Es lo que el QR propone, no lo que garantiza que hará tu dispositivo. Vigía no abre, llama, envía, conecta ni paga nada.</p></div>`;
}

/* Envoltorio (R3): ninguna rama de clasificación puede dejar una excepción sin controlar ni bloquear la UI.
   Si algo falla, se devuelve un resultado 'invalid' explícito, no uno "limpio". */
function classifyAndAnalyzeQrContent(raw){
  try{
    return classifyAndAnalyzeQrContentCore(String(raw == null ? '' : raw));
  }catch(err){
    return { subType:'Contenido no interpretable', extraHtml:'', findings:[
      { sev:'low', dim:'threat', id:'qr.analysis_failed', confidence:1, evidence:{ state:'invalid', error:String(err && err.message || err).slice(0,120) },
        title:'No se pudo interpretar el contenido del QR', basic:'El contenido está mal formado o es inesperado y no se pudo analizar por completo.', eli5:'Es como un sobre roto: se ve que hay algo dentro, pero no se puede leer entero, así que no se puede decir que sea seguro.', desc:'Ocurrió un error controlado al interpretar el contenido. Esto NO significa que sea seguro: significa que Vigía no pudo evaluarlo. No lo abras si no confías en su origen.' } ] };
  }
}

function classifyAndAnalyzeQrContentCore(raw){
  const parseIssues = [];
  const dec = (str, label)=>{ const r = safeDecodeURIComponent(str); if(r.state!=='ok') parseIssues.push({ label, state:r.state, issues:r.issues }); return r.value; };
  const findings = [];
  let subType = 'Texto plano';
  let urlToShow = null;
  let extraHtml = '';

  const trimmed = raw.trim();

  if(/^https?:\/\//i.test(trimmed) || /^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(trimmed)){
    subType = 'Enlace (URL)';
    const res = analyzeSingleUrl(trimmed);
    if(!res.error){
      // Orden importante (corrección v189): renderUrlResult() dispara checkDomainBrandCorrelation(),
      // que puede AÑADIR un hallazgo a res.findings (correlación con el Historial, si esa opción
      // está activada). Se renderiza ANTES de heredar los hallazgos en `findings` para que ese
      // hallazgo no se pierda — antes se heredaba primero y se perdía siempre.
      res.findings.enlaceDeQr = true;
      extraHtml = renderUrlResult(res, { desdeQr:true });
      findings.qrDominio = res.host;
      findings.push(...res.findings);
    } else {
      findings.push(...res.findings);
    }
  } else if(/^intent:\/\//i.test(trimmed)){
    // Regla específica pedida por el experto (punto 8.B): un "intent://" no es una URL normal —
    // es una instrucción para que el sistema operativo (típicamente Android) abra una app o
    // componente concreto directamente, sin la vista previa ni los avisos que sí aplica el
    // navegador a un enlace http(s). Por eso se trata con más cautela por defecto que un enlace
    // equivalente, y se extraen sus parámetros reales en vez de tratarlo como texto plano.
    subType = 'Apertura directa de app (intent://)';
    const pkgMatch = trimmed.match(/;package=([^;]+);/i);
    const schemeMatch = trimmed.match(/;scheme=([^;]+);/i);
    const actionMatch = trimmed.match(/;action=([^;]+);/i);
    const fallbackMatch = trimmed.match(/;S\.browser_fallback_url=([^;]+);/i);
    const pkg = pkgMatch ? pkgMatch[1] : null;
    const scheme = schemeMatch ? schemeMatch[1] : null;
    const action = actionMatch ? actionMatch[1] : null;
    findings.push({sev:'med', dim:'threat', id:'qr.intent_uri', confidence:1, evidence:{package:pkg, scheme, action, hasFallback:!!fallbackMatch}, title:`Código QR que abre una app directamente${pkg?` (${pkg})`:''}`, basic:'Este QR no abre una página web: da la orden directa de abrir una aplicación concreta instalada en tu dispositivo.', eli5:'Es como si, en vez de darte una dirección para que decidas tú si entrar, alguien abriera la puerta de una app por ti. No hay forma de previsualizar qué va a pasar antes de que ocurra, así que solo debería escanearse si confías plenamente en el origen del QR.', desc:`Un enlace "intent://" es una instrucción de sistema para abrir una app concreta${pkg?` (paquete: ${pkg})`:''}${action?`, acción: ${action}`:''}, sin pasar por la vista previa ni los avisos de seguridad que un navegador aplica a una URL normal. Si no reconoces o no confías en la app de destino, no lo escanees.`});
    if(fallbackMatch){
      let fallbackUrl = fallbackMatch[1];
      fallbackUrl = dec(fallbackUrl, 'URL de reserva del intent');
      extraHtml += analyzeEmbeddedQrUrls(fallbackUrl, findings, 'la URL de reserva ("fallback") del intent', 'qr.intent_fallback');
    }
  } else if(/^upi:\/\//i.test(trimmed)){
    // UPI (India): escanear este tipo de QR abre la app de pagos con una orden de PAGO precargada.
    // Riesgo real y documentado del ecosistema: mensajes que piden escanear un QR para "recibir"
    // dinero o un "reembolso" son casi siempre fraude, porque recibir dinero por UPI nunca requiere
    // escanear nada ni introducir el PIN — se deja explícito en el propio finding, sin inventar
    // detección de fraude que Vigía no puede confirmar solo con el texto del QR.
    subType = 'Petición de pago (UPI)';
    const qIdx = trimmed.indexOf('?');
    const queryStr = qIdx>=0 ? trimmed.slice(qIdx+1) : '';
    const params = {};
    queryStr.split('&').forEach(pair=>{
      if(!pair) return;
      const eq = pair.indexOf('=');
      const k = eq>=0 ? pair.slice(0,eq) : pair;
      const v = eq>=0 ? pair.slice(eq+1) : '';
      params[dec(k,'parámetro UPI').toLowerCase()] = dec(v.replace(/\+/g,' '), 'parámetro UPI');
    });
    const payee = params.pa || null;
    const payeeName = params.pn || null;
    const amount = params.am || null;
    const currency = params.cu || null;
    findings.push({sev:'low', dim:'threat', id:'qr.upi_payment', confidence:1, evidence:{payee, payeeName, amount, currency}, title:`Código QR de pago UPI${payeeName?` a "${payeeName}"`:''}${amount?` por ${amount}${currency?' '+currency:''}`:''}`, basic:'Este QR abre tu app de pagos UPI con una orden de PAGO ya rellenada.', eli5:'Escanear este código abre tu app de pagos con los datos de a quién y cuánto pagar ya puestos — tú solo confirmas con tu PIN. Es como si alguien te diera un recibo ya relleno para que lo firmes: revisa el nombre y el importe antes de aceptar, y recuerda que "recibir" dinero nunca pide escanear nada ni un PIN.', desc:`Enlace de pago UPI${payee?` hacia "${payee}"`:''}${amount?`, por un importe de ${amount}${currency?' '+currency:''}`:''}. Escanearlo abre la app de pagos con estos datos precargados; introducir el PIN autoriza el pago, no lo recibe. Un mensaje que pide escanear un QR para "recibir" dinero o un "reembolso" es casi siempre un fraude.`});
  } else if(/^otpauth(-migration)?:\/\//i.test(trimmed)){
    subType = qrBuildOtpFindings(trimmed, findings);
  } else if(/^LPA:/i.test(trimmed)){
    subType = 'Perfil eSIM (LPA)';
    const lpa = qrBuildEsimFindings(trimmed, findings);
    if(lpa.ok && lpa.host && !lpa.issues.some(i => /IP|dominio válido/.test(i))) extraHtml += analyzeEmbeddedQrUrls('https://' + lpa.host, findings, 'el servidor SM-DP+ del perfil eSIM', 'qr.esim_smdp');
  } else if(/^tel:/i.test(trimmed)){
    subType = 'Número de teléfono';
    const num = trimmed.replace(/^tel:/i,'');
    const phoneFindings = analyzePhoneNumber(num);
    findings.push(...phoneFindings);
  } else if(/^sms:|^smsto:/i.test(trimmed)){
    subType = 'SMS predefinido';
    // v201 (R3): antes decodeURIComponent() sin protección lanzaba con un "%" malformado, y solo se
    // reconocía "?body="; ahora se usa el parser tolerante (también SMSTO:num:texto y ;body=).
    const smsParsed = parseQrSmsPayload(trimmed);
    smsParsed.issues.forEach(i=>parseIssues.push({ label:'SMS predefinido', state:'partial', issues:[i] }));
    const body = smsParsed.body;
    const numPart = smsParsed.number.split(':')[0].split('?')[0];
    if(numPart) findings.push(...analyzePhoneNumber(numPart));
    if(body){
      const smsRes = analyzeSmsText(numPart, body);
      findings.push(...smsRes.findings);
      extraHtml = smsRes.urlSection;
    }
  } else if(/^mailto:/i.test(trimmed)){
    subType = 'Dirección de correo';
    const addr = trimmed.replace(/^mailto:/i,'').split('?')[0];
    const { findings: senderFindings } = analyzeSenderAddress(addr);
    findings.push(...senderFindings);
  } else if(/^matmsg:/i.test(trimmed)){
    // Formato alternativo de "correo predefinido" (menos común que mailto:, pero generado por
    // algunas apps/librerías de QR). Mismo tratamiento que mailto: para el destinatario, más el
    // cuerpo (BODY) analizado por si trae un enlace de phishing incrustado.
    subType = 'Correo predefinido (MATMSG)';
    const toMatch = trimmed.match(/TO:([^;]*);/i);
    const bodyMatch = trimmed.match(/BODY:([^;]*);/i);
    const to = toMatch ? toMatch[1].trim() : '';
    if(to){
      const { findings: senderFindings } = analyzeSenderAddress(to);
      findings.push(...senderFindings);
    }
    if(bodyMatch && bodyMatch[1].trim()){
      extraHtml += analyzeEmbeddedQrUrls(bodyMatch[1], findings, 'el cuerpo del correo predefinido', 'qr.matmsg');
    }
    if(!to && findings.length===0){
      findings.push({sev:'ok', id:'qr.matmsg_no_recipient', confidence:1, evidence:{}, title:'No se ha podido extraer un destinatario reconocible', desc:'El formato MATMSG de este QR no trae un campo TO: con una dirección reconocible.'});
    }
  } else if(/^wifi:/i.test(trimmed)){
    // Auditoría del experto, punto 8.C: antes CUALQUIER QR WiFi recibía la misma severidad media
    // fija, sin mirar realmente el contenido. Ahora se parsea de verdad (T/S/P/H/E/PH2/I/A) y se
    // clasifica: WPA2/WPA3 personal -> informativo; red abierta -> medio; SSID con patrón
    // sospechoso -> alto; EAP empresarial -> medio, o alto si el "servidor" (dominio de la
    // identidad EAP) da señales del mismo motor de dominios que usa el resto de la app.
    subType = 'Configuración de red WiFi';
    const wifiBody = trimmed.replace(/^wifi:/i,'');
    const wifiTruncated = !/;\s*$/.test(wifiBody);
    // v201 (R3): un payload sin ";" final (truncado) perdía en silencio el último campo; se completa
    // solo para poder leerlo, y se avisa de que el QR parece incompleto.
    if(wifiTruncated) parseIssues.push({ label:'WIFI', state:'partial', issues:['el payload termina sin ";" final: posiblemente truncado'] });
    const wifiFields = parseWifiQrFields(wifiTruncated ? wifiBody+';' : wifiBody);
    if(!wifiFields.S) parseIssues.push({ label:'WIFI', state:'partial', issues:['no se pudo extraer el SSID'] });
    const ssid = wifiFields.S || '';
    const secRaw = (wifiFields.T || '').trim();
    const hidden = wifiFields.H || '';
    const password = wifiFields.P || '';
    const eapMethod = wifiFields.E || '';
    const eapPhase2 = wifiFields.PH2 || '';
    const identity = wifiFields.I || wifiFields.A || '';

    let eapDomainSignals = 0;
    const isEap = /eap/i.test(secRaw) || !!eapMethod || !!wifiFields.I || !!wifiFields.A;
    let securityCategory;
    if(isEap) securityCategory = 'eap';
    else if(!secRaw || /^nopass$/i.test(secRaw)) securityCategory = 'open';
    else if(/^wep$/i.test(secRaw)) securityCategory = 'wep';
    else if(/^wpa/i.test(secRaw)) securityCategory = 'wpa_personal';
    else securityCategory = 'unknown';

    if(securityCategory==='wpa_personal'){
      findings.push({sev:'ok', dim:'threat', id:'qr.wifi_wpa_personal', confidence:1, evidence:{security:secRaw}, title:`Código QR de red WiFi (${secRaw || 'WPA'}, cifrado estándar)`, basic:'Conecta a una red con un cifrado moderno y habitual (WPA/WPA2/WPA3). El propio código puede contener la contraseña en texto, pero el tipo de cifrado en sí no es una señal de alarma.', eli5:'Es como una llave normal de una puerta con una cerradura decente. El QR revela la llave a quien lo escanee, pero el tipo de cerradura no es el problema.', desc:`Red con seguridad "${secRaw || 'WPA'}", el estándar habitual para redes domésticas y de empresa. No representa en sí un riesgo; el mismo cuidado de siempre aplica a quién te dio el QR.`});
    } else if(securityCategory==='open'){
      findings.push({sev:'med', dim:'threat', id:'qr.wifi_open', confidence:1, evidence:{security:secRaw||'nopass'}, title:'Código QR de red WiFi abierta (sin contraseña)', basic:'Esta red no pide ninguna contraseña: cualquiera puede conectarse, incluido quien controle el punto de acceso.', eli5:'Es una puerta sin cerradura. Cualquiera puede entrar, y en una red abierta cualquiera en la misma red puede intentar ver o interferir con tu tráfico si no usas HTTPS. Es la configuración favorita para montar un "evil twin" (un punto de acceso falso con nombre convincente).', desc:'Red WiFi sin cifrado (ni contraseña). Conectar a una red abierta desconocida expone tu tráfico a cualquiera en esa misma red; es la base de los ataques "evil twin" (puntos de acceso falsos que imitan a uno legítimo).'});
    } else if(securityCategory==='wep'){
      findings.push({sev:'med', dim:'threat', id:'qr.wifi_wep', confidence:1, evidence:{security:secRaw}, title:'Código QR de red WiFi con cifrado WEP (obsoleto)', basic:'WEP es un cifrado WiFi roto desde hace más de 15 años: se puede descifrar en minutos con herramientas gratuitas.', eli5:'Es como una cerradura que cualquiera puede abrir con una ganzúa de juguete. Que una red todavía use WEP en 2026 es en sí una señal de que ese punto de acceso no está bien mantenido.', desc:'WEP es un protocolo de cifrado WiFi criptográficamente roto (se recupera la clave en minutos). Su sola presencia es una señal de una red mal mantenida o deliberadamente débil, más allá de quién la ofrezca.'});
    } else if(securityCategory==='eap'){
      findings.push({sev:'med', dim:'threat', id:'qr.wifi_eap', confidence:1, evidence:{security:secRaw||null, eapMethod:eapMethod||null, eapPhase2:eapPhase2||null, hasIdentity:!!identity}, title:`Código QR de red WiFi empresarial (EAP${eapMethod?`, ${eapMethod}`:''})`, basic:'Esta red usa autenticación empresarial (EAP): en vez de una contraseña compartida, valida tu identidad contra un servidor. El QR trae tus credenciales precargadas para ese servidor.', eli5:'En vez de una llave que todo el mundo comparte, aquí te identificas tú personalmente ante un "portero" (el servidor). El QR te da automáticamente tu carné de acceso — conviene saber a qué portero se lo estás enseñando.', desc:`Red WiFi con autenticación empresarial (EAP${eapMethod?`, método ${eapMethod}`:''}). El QR configura tus credenciales para autenticarte contra un servidor concreto; a continuación se analiza el dominio de la identidad indicada, si el QR incluye uno, con el mismo motor de dominios del resto de la app.`});
      // "Servidor" EAP: el formato WIFI: no define un campo estándar para ello, así que se usa
      // como aproximación el dominio de la identidad (I: o A:, tras el "@"), reutilizando el mismo
      // motor de dominios que ya usa Correo (analyzeSenderAddress) — mismo patrón de reuso que el
      // resto del módulo QR, nunca una comprobación nueva e inventada.
      const identityDomainMatch = identity.match(/@([^@\s]+)$/);
      if(identityDomainMatch){
        const identityDomain = identityDomainMatch[1].toLowerCase();
        const domainAnalysis = analyzeSingleUrl('https://'+identityDomain+'/');
        if(!domainAnalysis.error){
          domainAnalysis.findings.forEach(f=>{ if(f.sev!=='ok'){ findings.push(f); eapDomainSignals++; } });
        }
      } else {
        findings.push({sev:'low', id:'qr.wifi_eap_no_identity', confidence:1, evidence:{}, title:'No se puede evaluar el servidor EAP', desc:'El QR no incluye un campo de identidad (I: o A:) del que extraer un dominio que analizar. No es en sí una señal de riesgo, solo una limitación del análisis.'});
      }
    } else {
      findings.push({sev:'med', dim:'threat', id:'qr.wifi_unknown_security', confidence:0.7, evidence:{security:secRaw}, title:'Código QR de red WiFi con tipo de seguridad no reconocido', desc:`El campo de seguridad del QR ("${escapeHtml(secRaw)}") no coincide con ningún tipo conocido (WPA/WPA2/WPA3, WEP, EAP o red abierta). Se trata con cautela por defecto al no poder clasificarlo.`});
    }

    // v201 (R4): el SSID lo elige libremente quien crea la red, así que una MENCIÓN de marca no prueba
    // que la red sea falsa. Antes: cualquier marca en el SSID = 'high' + texto "patrón típico de evil twin",
    // y además la coincidencia era por subcadena (p. ej. "MOVISTAR_1234", un router doméstico normal).
    // Ahora: (1) coincidencia con límite de palabra; (2) por sí sola es informativa ('low', "nombre de red
    // que menciona una marca"); (3) solo sube a 'med' —nunca a 'high'— si el motor YA dispone de otra señal
    // independiente y relacionada (red abierta, o servidor EAP con hallazgos propios), y la evidencia se
    // lista; (4) nunca se afirma "red falsa". La regla de "cebo" (red abierta + nombre genérico) baja de
    // 'high' a 'med' por el mismo motivo: nombre + sin contraseña no demuestra nada verificable.
    if(ssid){
      const brandMention = qrSsidBrandMention(ssid);
      const honeypotWordRe = /\b(free|gratis|libre|wifi[-_ ]?libre|public|p[uú]blic[oa]|airport|aeropuerto|hotel)\b/i;
      const looksHoneypot = securityCategory==='open' && honeypotWordRe.test(ssid);
      if(brandMention){
        const signals = [];
        if(securityCategory==='open') signals.push('red abierta (sin contraseña)');
        if(securityCategory==='eap' && eapDomainSignals>0) signals.push('el dominio del servidor EAP tiene hallazgos propios');
        const contextual = signals.length>0;
        findings.push({sev: contextual?'med':'low', dim:'threat', id:'qr.wifi_ssid_mentions_brand', confidence: contextual?0.5:0.3, indicatorType:'brand_mention', indicatorValue:brandMention.brand, context:'wifi_ssid', evidence:{state:'detected', verified:false, ssid, brand:brandMention.brand, independentSignals:signals}, title:`Nombre de red que menciona la marca "${brandMention.brand}"`, basic: contextual ? `El nombre de la red menciona "${brandMention.brand}" y, además, ${signals.join(' y ')}. Merece cautela, pero no demuestra por sí solo que la red sea falsa.` : `El nombre de la red incluye "${brandMention.brand}". Cualquiera puede poner ese nombre a una red, así que esto es solo un dato informativo.`, eli5:`Es como un cartel con el logo de una marca pegado en la puerta de un local: lo puede poner cualquiera, no significa que sea de esa marca ni que no lo sea. Un nombre de red no prueba quién la controla.`, desc:`El SSID "${escapeHtml(ssid)}" menciona la marca "${brandMention.brand}". El nombre de una red WiFi lo elige libremente quien la crea: esta coincidencia no está verificada y no permite concluir que la red sea falsa ni que sea oficial.${contextual?` Se combina con señales independientes ya detectadas por Vigía: ${signals.join('; ')}.`:' No hay otras señales independientes en este QR que la refuercen.'}`});
      } else if(looksHoneypot){
        findings.push({sev:'med', dim:'threat', id:'qr.wifi_suspicious_ssid_honeypot', confidence:0.4, evidence:{state:'inferred', verified:false, ssid}, title:'Red abierta con un nombre genérico típico ("Free WiFi" y similares)', basic:'Es una red sin contraseña con un nombre genérico como los que también usan los puntos de acceso falsos para atraer conexiones.', eli5:'"WiFi gratis" es exactamente lo que pondría alguien intentando que te conectes a su red — pero muchas redes abiertas legítimas también se llaman así, así que el nombre por sí solo no lo confirma. Combinado con que no pide contraseña, conviene ir con más cuidado.', desc:`El SSID "${escapeHtml(ssid)}" combina un nombre genérico de "wifi gratis" con una red abierta (sin contraseña). No es una prueba (muchas redes legítimas se llaman así), pero merece más cautela de la habitual.`});
      }
    }
    // Tabla de detalles pedida explícitamente por el experto: SSID, seguridad, oculto/no oculto,
    // contraseña, EAP, identidad, servidor — todo lo que el propio QR ya revela a quien lo escanea.
    const securityLabel = {open:'Red abierta (sin contraseña)', wep:'WEP (obsoleto)', wpa_personal: secRaw || 'WPA/WPA2/WPA3', eap:`EAP empresarial${eapMethod?` (${eapMethod})`:''}`, unknown: secRaw ? `Desconocido ("${secRaw}")` : 'Desconocido'}[securityCategory];
    const hiddenLabel = /^true$/i.test(hidden) ? 'Sí' : (/^false$/i.test(hidden) ? 'No' : 'No especificado en el QR');
    const wifiRows = [
      ['SSID (nombre de red)', ssid || '(no especificado en el QR)'],
      ['Seguridad', securityLabel],
      ['Red oculta', hiddenLabel],
      ['Contraseña', password ? password : '(sin contraseña / no incluida)'],
    ];
    if(securityCategory==='eap'){
      wifiRows.push(['Método EAP', eapMethod || '(no especificado)']);
      if(eapPhase2) wifiRows.push(['Fase 2', eapPhase2]);
      wifiRows.push(['Identidad', identity || '(no especificada)']);
      const identityDomainMatch2 = identity.match(/@([^@\s]+)$/);
      wifiRows.push(['Servidor (dominio de la identidad)', identityDomainMatch2 ? identityDomainMatch2[1] : '(no se puede determinar: el QR no incluye una identidad con dominio)']);
    }
    extraHtml += `<div class="result-block"><h3>Detalles de la red WiFi</h3><div class="headers-table">${wifiRows.map(([k,v])=>`<div class="hdr-row"><span class="hdr-name">${escapeHtml(k)}</span><span class="hdr-val">${escapeHtml(String(v))}</span></div>`).join('')}</div><p class="hint vg-mt-1-5">Estos datos ya están dentro del propio código QR: cualquiera que lo escanee los ve igual que Vigía.</p></div>`;
  } else if(/^geo:/i.test(trimmed)){
    subType = 'Ubicación geográfica';
    findings.push({sev:'ok', id:'qr.geo_location', confidence:1, evidence:{}, title:'Código QR de ubicación', desc:'Apunta a unas coordenadas geográficas. No representa en sí un riesgo de seguridad.'});
  } else if(/^begin:vcard/i.test(trimmed)){
    subType = 'Tarjeta de contacto (vCard)';
    findings.push({sev:'low', dim:'privacy', id:'qr.vcard_contact', confidence:1, evidence:{}, title:'Código QR de tarjeta de contacto', basic:'Este QR añade un contacto nuevo a tu agenda.', eli5:'Es como recibir una tarjeta de visita: no hace nada por sí sola, pero conviene comprobar que los datos son reales antes de guardarla, porque cualquiera puede escribir lo que quiera en una.', desc:'Añade un contacto a tu agenda. Revisa los datos antes de guardarlo; no supone ejecución de código, pero podría contener información falsa de contacto.'});
    // Bug real corregido (auditoría del experto, punto 8.A): antes se llamaba a extractUrls(trimmed)
    // y el resultado se descartaba sin usarlo — un enlace peligroso metido en un campo URL/NOTE de
    // la vCard nunca llegaba a analizarse, pese a que el motor de URLs ya estaba disponible. Ahora
    // usa el helper compartido (mismo patrón que MECARD/VEVENT/MATMSG más abajo).
    extraHtml += analyzeEmbeddedQrUrls(trimmed, findings, 'la vCard', 'qr.vcard');
  } else if(/^mecard:/i.test(trimmed)){
    // Variante compacta de tarjeta de contacto (habitual en generadores de QR japoneses/asiáticos).
    subType = 'Tarjeta de contacto (MECARD)';
    findings.push({sev:'low', dim:'privacy', id:'qr.mecard_contact', confidence:1, evidence:{}, title:'Código QR de tarjeta de contacto (MECARD)', basic:'Este QR añade un contacto nuevo a tu agenda.', eli5:'Es la versión más compacta de una tarjeta de contacto por QR — mismo caso que una vCard: no hace nada por sí sola, pero conviene comprobar que los datos son reales antes de guardarla.', desc:'Formato MECARD: variante compacta de tarjeta de contacto. Añade un contacto a tu agenda; revisa los datos antes de guardarlo.'});
    const mecardEmailMatch = trimmed.match(/EMAIL:([^;]*);/i);
    if(mecardEmailMatch && mecardEmailMatch[1].trim()){
      const { findings: senderFindings } = analyzeSenderAddress(mecardEmailMatch[1].trim());
      senderFindings.forEach(f=>{ if(f.sev!=='ok') findings.push(f); });
    }
    extraHtml += analyzeEmbeddedQrUrls(trimmed, findings, 'la tarjeta MECARD', 'qr.mecard');
  } else if(/^begin:(vevent|vcalendar)/i.test(trimmed)){
    // Evento de calendario (VEVENT suelto o VCALENDAR completo). La descripción o el campo URL
    // podrían incluir un enlace de phishing disfrazado de "confirma tu asistencia aquí".
    subType = 'Evento de calendario';
    const summaryMatch = trimmed.match(/^SUMMARY:(.*)$/im);
    const summary = summaryMatch ? summaryMatch[1].trim() : '';
    findings.push({sev:'ok', dim:'privacy', id:'qr.calendar_event', confidence:1, evidence:{summary: summary||null}, title:`Código QR de evento de calendario${summary?`: "${summary}"`:''}`, basic:'Este QR añade un evento a tu calendario.', eli5:'Es como recibir una invitación ya rellenada para tu agenda: no ejecuta nada por sí sola, pero si su descripción o ubicación incluye un enlace, se revisa igual que en cualquier otro texto.', desc:'Añade un evento (fecha, ubicación, descripción) a tu calendario. No supone ejecución de código, pero cualquier enlace incluido en su descripción se analiza igualmente abajo.'});
    extraHtml += analyzeEmbeddedQrUrls(trimmed, findings, 'el evento de calendario', 'qr.calendar');
  } else if(/^[a-zA-Z][a-zA-Z0-9+.-]{1,30}:\/\//.test(trimmed)){
    // Esquema de app personalizado no reconocido específicamente (whatsapp://, fb://, myapp://...).
    // Igual que intent://, esto abre una app directamente en vez de una web — Vigía no puede ver
    // qué pasa dentro de la app de destino, así que se trata con la misma cautela por defecto.
    const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]{1,30}):\/\//);
    const scheme = schemeMatch ? schemeMatch[1] : '?';
    subType = `Esquema de app personalizado (${scheme}://)`;
    findings.push({sev:'med', dim:'threat', id:'qr.custom_uri_scheme', confidence:0.8, evidence:{scheme}, title:`Código QR que abre la app asociada al esquema "${scheme}://"`, basic:'Este QR no es una página web: intenta abrir directamente una app instalada que sepa gestionar este tipo de enlace.', eli5:'Muchas apps (mensajería, redes sociales, bancos...) registran su propio "prefijo" para que ciertos enlaces las abran directamente en vez de en el navegador. Vigía no puede ver qué hace la app una vez abierta, así que solo debería escanearse si confías en el origen del QR.', desc:`El contenido usa el esquema "${scheme}://", propio de una aplicación instalada, no de un navegador. Vigía no puede inspeccionar qué ocurre dentro de la app de destino una vez se abre; trátalo con la misma cautela que un enlace de origen desconocido.`});
    let decodedForUrls = trimmed;
    decodedForUrls = dec(trimmed, 'esquema personalizado');
    extraHtml += analyzeEmbeddedQrUrls(decodedForUrls, findings, `los parámetros del esquema "${scheme}://"`, 'qr.custom_uri');
  } else {
    subType = 'Texto plano';
    const smsLikeRes = analyzeSmsText('', trimmed);
    findings.push(...smsLikeRes.findings.filter(f=>f.sev!=='ok'));
    extraHtml = smsLikeRes.urlSection;
    if(findings.length===0){
      findings.push({sev:'ok', id:'qr.plain_text_no_risk', confidence:1, evidence:{}, title:'Texto sin patrones de riesgo evidentes', desc:'El contenido decodificado es texto simple y no coincide con ningún patrón de phishing conocido ni contiene enlaces.'});
    }
  }

  if(parseIssues.length){
    const anyInvalid = parseIssues.some(p=>p.state==='invalid');
    findings.push({ sev:'low', dim:'threat', id:'qr.decode_partial', confidence:1, evidence:{ state: anyInvalid ? 'invalid' : 'partial', fields: parseIssues.map(p=>p.label) },
      title:'Parte del contenido del QR no se pudo interpretar', basic:'Algunos campos del QR están mal formados o truncados, así que el análisis es parcial.', eli5:'Es como leer una carta con algunas frases borradas: lo que se lee se ha revisado, pero lo borrado no, así que no se puede dar por bueno el conjunto.',
      desc:'No se pudo interpretar: '+parseIssues.map(p=>p.label+' ('+p.issues.join(', ')+')').join('; ')+'. Lo que sí se pudo leer se analizó; lo demás queda sin evaluar, y eso no equivale a que sea seguro.' });
  }
  findings.push({sev:'low', id:'qr.content_was_hidden_reminder', confidence:1, evidence:{}, title:'Recuerda: el QR ocultaba este contenido', basic:'Un código QR no deja ver su contenido hasta que lo escaneas, a diferencia de un enlace escrito.', eli5:'Es como un sobre cerrado que solo puedes leer una vez lo abres: nunca sabes de antemano qué hay dentro. Por eso los QR pegados encima de carteles o menús reales son un truco tan usado para colar enlaces falsos.', desc:'Antes de escanearlo no había forma de saber qué contenía. Es la base de los ataques "quishing": QR pegados sobre carteles, parquímetros o menús legítimos que en realidad apuntan a webs fraudulentas.'});

  return { findings, subType, extraHtml };
}

function renderQrOutcome(decodedText, imgLabel){
  const { findings, subType, extraHtml } = classifyAndAnalyzeQrContent(decodedText);
  findings.coverageOrigin = { type:'qr', detail: subType };
  const score = computeHeadlineScore(findings, 'archivos');
  const shownText = qrDisplaySafe(decodedText); // v206: secretos 2FA / ID de eSIM nunca en pantalla, historial ni informe
  saveHistory('archivo', 'QR: ' + shownText.slice(0,50), score, {origin:'qr', unresolved: hasUnknownDestination(findings), findings, tags: findings.qrDominio ? {domain: findings.qrDominio} : undefined});
  const uid = 'qr' + Math.random().toString(36).slice(2,10);
  registerReport(uid, {
    kind:'qr', title:'Informe de análisis de código QR', subject:`${subType}: ${shownText.slice(0,100)}`,
    score, findings,
    extraTitle: shownText !== decodedText ? 'Contenido decodificado (secretos enmascarados)' : 'Contenido decodificado completo', extraText: shownText,
    disclaimer:'Vigía decodifica y analiza el contenido sin abrirlo ni visitarlo automáticamente.'
  });
  return `<div class="card" data-report-uid="${uid}">
    <div class="row vg-row-between">
      <div class="hint" style="flex:1;min-width:200px;">${imgLabel?escapeHtml(imgLabel)+': ':''}Tipo detectado: <b class="vg-strong">${escapeHtml(subType)}</b></div>
      ${exportButtonHtml(uid)}
    </div>
    ${renderVerdict(score, null, 'archivos', findings)}
    ${renderAnalyzedSubject('Contenido del QR analizado', shownText)}
    ${renderQrActionPreview(buildQrActionPreview(decodedText))}
    ${renderDimensionBars(computeDimensionScores(findings, 'qr'))}
    <div class="result-block">${renderFindings(findings, 'archivos', subType === 'Enlace (URL)' ? 'url' : 'qr')}</div>
  </div>${subType === 'Enlace (URL)' && extraHtml ? '<section class="vg-qr-link"><h3>Enlace incluido en el QR</h3>' + extraHtml + '</section>' : extraHtml}${eiQrSection(uid, decodedText)}`;
}

document.getElementById('qr-analyze-btn').addEventListener('click', async ()=>{
  const qrInputs = [document.getElementById('qr-file'), document.getElementById('qr-camera-file')];
  const f = qrInputs[0].files[0] || qrInputs[1].files[0];
  const status = document.getElementById('qr-status');
  const out = document.getElementById('archivos-results');
  if(!f){ VigiaRuns.say('archivos-results', '<p class="hint">Sube una imagen con un código QR, o haz una foto con el otro campo.</p>'); return; }
  // Mismo riesgo que el OCR de capturas (sección 6 del documento de límites de tamaño): decodificar
  // la imagen y llamar a getImageData() materializa TODOS sus píxeles sin comprimir en memoria.
  // Reutiliza el límite YA EXISTENTE de OCR (misma categoría de archivo: decodificación de imagen),
  // en vez de inventar un tercer valor.
  const sizeErr = validateFileSize(f, MAX_OCR_FILE_SIZE);
  if(sizeErr){ VigiaRuns.say('archivos-results', sizeErr); return; }
  const run = VigiaRuns.begin('archivos-results', { key:'qr-file', button: document.getElementById('qr-analyze-btn'), statusEl: status, mode:'qr', inputs: qrInputs, label:'Lectura de un código QR en una imagen' });   // v234
  if(!run) return;
  const preview = document.getElementById('qr-preview');
  previewFromFile(preview, f); // v209: URL blob: revocada al cargar la vista previa, al sustituirla o al cerrar la página
  try{
    run.stage('decodificando la imagen…');
    const code = await run.guard(decodeQrFromFile(f));
    run.check();
    run.done('listo');
    if(!code){
      out.innerHTML = '<p class="hint">No se detectó ningún código QR legible en esta imagen. Prueba con una foto más nítida, mejor iluminada o más recortada alrededor del código.</p>';
      return;
    }
    out.innerHTML = renderQrOutcome(code.data, f.name);
    pulseSignal();
  }catch(err){
    if(run.isStale(err)) return;
    run.fail(`<p class="hint">No se pudo procesar la imagen (${escapeHtml(err.message||'error desconocido')}).</p>`);
  }finally{ run.end(); }
});
document.getElementById('qr-clear-btn').addEventListener('click', ()=>{
  document.getElementById('qr-file').value='';
  document.getElementById('qr-camera-file').value='';
  document.getElementById('qr-status').textContent='';
  document.getElementById('qr-preview').style.display='none';
  document.getElementById('archivos-results').innerHTML='';
  stopQrCamera();
});

/* ---- Escaneo en directo con la cámara (V206-11: rendimiento y ciclo de vida) ----
   · BarcodeDetector nativo si existe (acelerado, sin canvas ni descarga de jsQR); jsQR como respaldo.
   · Fotograma reducido a ≤ 640 px por lado (jsQR a 1280×720 por fotograma agota CPU y batería), contexto «willReadFrequently» y
     SOLO inversión normal en vivo (attemptBoth duplica el coste).
   · Frecuencia limitada y ADAPTATIVA (≈ 2× lo que tarda un análisis, entre 110 y 500 ms); nunca dos análisis a la vez.
   · requestVideoFrameCallback (un callback por fotograma NUEVO) cuando existe; requestAnimationFrame si no.
   · Un único flujo a la vez; se apaga al detectar, al pulsar «detener», al ocultar la pestaña/app, al cerrar la página y tras
     90 s sin detectar nada. Al parar se liberan las pistas y el <video>. */
const QR_LIVE = { maxSide: 640, minMs: 110, maxMs: 500, idleMs: 90000, idealW: 1280, idealH: 720, idealFps: 24 };
let qrStream = null, qrScanTimer = null, qrLive = null, qrLastStats = null;
function qrScaledSize(w, h, maxSide){ const k = Math.min(1, maxSide / Math.max(w, h, 1)); return [Math.max(1, Math.round(w * k)), Math.max(1, Math.round(h * k))]; }
async function qrCreateNativeDetector(){
  try{ if(typeof BarcodeDetector !== 'undefined'){ const f = await BarcodeDetector.getSupportedFormats(); if(f && f.includes('qr_code')) return new BarcodeDetector({ formats:['qr_code'] }); } }catch(_){ /* sin detector nativo */ }
  return null;
}
function getQrLiveStats(){ const c = qrLive || qrLastStats; return c ? { backend:c.backend, frames:c.frames, processed:c.processed, skipped:c.skipped, lastMs:c.lastMs, interval:c.interval, scaled:c.scaled, active:!!qrLive, stopReason:c.stopReason || null } : null; }
async function startQrCamera(){
  const wrap = document.getElementById('qr-live-wrap'); const video = document.getElementById('qr-video'); const status = document.getElementById('qr-status'); const out = document.getElementById('archivos-results');
  if(qrLive) return; // evita arranques dobles (un segundo clic abría otro flujo de cámara)
  const run = VigiaRuns.begin('archivos-results', { key:'qr-camera', button: document.getElementById('qr-live-btn'), statusEl: status, mode:'qr', label:'Escaneo en directo con la cámara', cancelLabel:'Cancelar el arranque o detener la cámara', cancelMessage:'Cámara detenida. No se ha leído ningún código QR.' });   // v234
  if(!run) return;
  const ctl = { run, stopping:false, backend:null, frames:0, processed:0, skipped:0, busy:false, lastMs:0, interval:QR_LIVE.minMs, lastTickAt:0, scaled:null, stopped:false, stopReason:null, cancel:null, idleTimer:null, stream:null, detector:null };
  qrLive = ctl; run.stage('iniciando la cámara…');
  run.onCancel(() => { if(qrLive === ctl && !ctl.stopping) stopQrCamera(run.reason || 'cancelled'); });   // v234: cancelar, limpiar, sustituir o salir libera la cámara
  run.onEnd(() => { if(qrLive === ctl && !ctl.stopping) stopQrCamera('ended'); });
  try{
    ctl.detector = await qrCreateNativeDetector(); ctl.backend = ctl.detector ? 'native' : 'jsqr'; if(!ctl.detector) await ensureJsQR();
    if(ctl.stopped || !run.alive()) return;
    const stream = await navigator.mediaDevices.getUserMedia({ video:{ facingMode:{ ideal:'environment' }, width:{ ideal:QR_LIVE.idealW }, height:{ ideal:QR_LIVE.idealH }, frameRate:{ ideal:QR_LIVE.idealFps, max:30 } }, audio:false });
    if(ctl.stopped || !run.alive()){ stream.getTracks().forEach(t => t.stop()); return; }
    ctl.stream = stream; qrStream = stream; video.muted = true; video.setAttribute('playsinline', ''); video.srcObject = stream; await video.play();
    if(!run.alive()){ stopQrCamera(run.reason || 'cancelled'); return; }
    wrap.style.display = ''; run.stage(`cámara activa (${ctl.backend === 'native' ? 'detector nativo' : 'jsQR'}), buscando un código QR…`);
    const canvas = document.getElementById('qr-canvas'); const cx = ctl.backend === 'jsqr' ? canvas.getContext('2d', { willReadFrequently:true }) : null;
    ctl.idleTimer = setTimeout(() => { if(qrLive === ctl){ stopQrCamera('idle'); status.textContent = `La cámara se apagó tras ${Math.round(QR_LIVE.idleMs / 1000)} s sin detectar un código QR.`; VigiaRuns.announce(status.textContent); } }, QR_LIVE.idleMs);
    const scanOnce = async () => {
      if(ctl.backend === 'native'){ const r = await ctl.detector.detect(video); return r && r[0] && r[0].rawValue ? r[0].rawValue : null; }
      const [w, h] = qrScaledSize(video.videoWidth || 640, video.videoHeight || 480, QR_LIVE.maxSide); if(canvas.width !== w || canvas.height !== h){ canvas.width = w; canvas.height = h; } ctl.scaled = [w, h];
      cx.drawImage(video, 0, 0, w, h); const img = cx.getImageData(0, 0, w, h); const c = jsQR(img.data, img.width, img.height, { inversionAttempts:'dontInvert' }); return c ? c.data : null; };
    const schedule = () => { if(ctl.stopped) return; if(typeof video.requestVideoFrameCallback === 'function'){ const id = video.requestVideoFrameCallback(loop); ctl.cancel = () => { try{ video.cancelVideoFrameCallback(id); }catch(_){ /* ya cancelado */ } }; } else { const id = requestAnimationFrame(loop); qrScanTimer = id; ctl.cancel = () => cancelAnimationFrame(id); } };
    const loop = () => {
      if(ctl.stopped) return; ctl.frames++; const t = performance.now();
      if(ctl.busy || t - ctl.lastTickAt < ctl.interval || video.readyState < 2){ ctl.skipped++; schedule(); return; }
      ctl.lastTickAt = t; ctl.busy = true; ctl.processed++;
      scanOnce().then(text => { if(text && !ctl.stopped && run.alive()){ run.done('código QR detectado'); out.innerHTML = renderQrOutcome(text, 'captura en directo'); pulseSignal(); stopQrCamera('detected'); } })
        .catch(() => { /* un fotograma fallido no detiene el escaneo */ })
        .finally(() => { ctl.busy = false; ctl.lastMs = performance.now() - t; ctl.interval = Math.min(QR_LIVE.maxMs, Math.max(QR_LIVE.minMs, ctl.lastMs * 2)); if(!ctl.stopped) schedule(); });
    };
    schedule();
  }catch(err){
    if(run.isStale(err) || !run.alive()){ if(qrLive === ctl && !ctl.stopping) stopQrCamera(run.reason || 'cancelled'); return; }   // v234: cancelada mientras se esperaba el permiso o la cámara
    const denied = err && (err.name === 'NotAllowedError' || err.name === 'SecurityError');   // v238
    run.fail(`<p class="hint">${denied ? '<b>Permiso de cámara denegado.</b> Puedes permitirlo en los ajustes del navegador.' : '<b>Cámara no disponible</b> en este dispositivo o en uso por otra aplicación.'} Puedes usar «Hacer una foto» o «Elegir imagen».</p>`);
    if(qrLive === ctl && !ctl.stopping) stopQrCamera('error');
  }
}
function stopQrCamera(reason){
  const ctl = qrLive;
  if(ctl){ ctl.stopping = true; const r = ctl.run; if(r && r.state === 'running'){ if(reason === 'detected') r.end(); else r.cancel(typeof reason === 'string' ? reason : 'user'); } }   // v234: la ejecución y la cámara terminan juntas
  if(qrScanTimer){ try{ cancelAnimationFrame(qrScanTimer); }catch(_){ /* nada */ } qrScanTimer = null; }
  if(ctl){ ctl.stopped = true; ctl.stopReason = typeof reason === 'string' ? reason : 'user'; if(ctl.cancel) ctl.cancel(); if(ctl.idleTimer) clearTimeout(ctl.idleTimer); qrLastStats = ctl; qrLive = null; }
  const stream = (ctl && ctl.stream) || qrStream; if(stream) stream.getTracks().forEach(t => t.stop()); qrStream = null;
  const video = document.getElementById('qr-video'); if(video){ try{ video.pause(); }catch(_){ /* nada */ } video.srcObject = null; }
  const wrap = document.getElementById('qr-live-wrap'); if(wrap) wrap.style.display = 'none';
}
document.getElementById('qr-live-btn').addEventListener('click', startQrCamera);
document.getElementById('qr-live-stop-btn').addEventListener('click', () => stopQrCamera('user'));
// La cámara solo se paraba al detectar un QR, pulsar "detener" o cambiar de sub-pestaña dentro
// del propio módulo. Si el usuario minimizaba la app o cambiaba de pestaña del navegador con el
// escaneo en directo abierto, la cámara seguía grabando en segundo plano (gasto de batería y,
// sobre todo, una cámara encendida sin que el usuario la vea ni la recuerde).
document.addEventListener('visibilitychange', ()=>{
  if(document.hidden) stopQrCamera('hidden');
});
window.addEventListener('pagehide', () => stopQrCamera('pagehide'));

/* ==================== SUB-MÓDULO: EJECUTABLES Y SCRIPTS ==================== */

function shannonEntropy(bytes){
  const freq = new Array(256).fill(0);
  const len = bytes.length;
  for(let i=0;i<len;i++) freq[bytes[i]]++;
  let entropy = 0;
  for(let i=0;i<256;i++){
    if(freq[i]===0) continue;
    const p = freq[i]/len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const PACKER_SECTION_NAMES = ['UPX0','UPX1','UPX2','UPX!','.ASPACK','.ADATA','ASPACK','.VMP0','.VMP1',
  '.THEMIDA','.ENIGMA1','.ENIGMA2','PEC1','PEC2','.PERPLEX','MPRESS1','MPRESS2','.PETITE','FSG!','.NSP0','.NSP1'];

const SUSPICIOUS_PE_APIS = ['VirtualAlloc','WriteProcessMemory','CreateRemoteThread','SetWindowsHookEx',
  'URLDownloadToFile','WinExec','ShellExecute','IsDebuggerPresent','CreateToolhelp32Snapshot',
  'CryptEncrypt','InternetOpenUrl','keybd_event','GetAsyncKeyState','RegSetValue','GetProcAddress',
  'LoadLibrary','NtUnmapViewOfSection','AdjustTokenPrivileges'];

function parsePE(bytes){
  if(bytes.length < 0x40) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const e_lfanew = dv.getUint32(0x3C, true);
  if(e_lfanew + 24 > bytes.length) return null;
  if(!bytesEqual(bytes, e_lfanew, [0x50,0x45,0x00,0x00])) return null; // 'PE\0\0'
  const coffOffset = e_lfanew + 4;
  const machine = dv.getUint16(coffOffset, true);
  const numSections = dv.getUint16(coffOffset+2, true);
  const sizeOfOptionalHeader = dv.getUint16(coffOffset+16, true);
  const characteristics = dv.getUint16(coffOffset+18, true);
  const isDLL = (characteristics & 0x2000) !== 0;
  const optHeaderOffset = coffOffset + 20;
  let magicOpt = 0, is64 = false, subsystem = 0, hasCertTable = false;
  // v205-EXEC-01: campos adicionales (aditivos) necesarios para localizar la Certificate Table y calcular el
  // hash Authenticode. En PE32 y PE32+ CheckSum está SIEMPRE en optHeader+64 y SizeOfHeaders en +60 (las
  // diferencias de ancho entre ambos formatos se compensan antes de ese punto); la entrada de Security
  // Directory es el índice 4 de DataDirectory: +128 (PE32) / +144 (PE32+). OJO: el campo "RVA" de ESA entrada
  // es en realidad un OFFSET DE FICHERO (única excepción en el formato PE), no una dirección virtual.
  let certTableOffset = 0, certTableSize = 0, checksumOffset = -1, certDirOffset = -1, sizeOfHeaders = 0, numRvaAndSizes = 0;
  // v206 fase 2 (aditivo): campos para el análisis profundo (imports, mitigaciones, entry point, Debug, Rich).
  const timestamp = dv.getUint32(coffOffset+4, true); let dllCharacteristics = 0, addressOfEntryPoint = 0, imageBase = 0; const dataDirs = [];
  if(sizeOfOptionalHeader >= 70 && optHeaderOffset+70 <= bytes.length){
    magicOpt = dv.getUint16(optHeaderOffset, true);
    is64 = magicOpt === 0x20b;
    subsystem = dv.getUint16(optHeaderOffset+68, true);
    certDirOffset = optHeaderOffset + (is64 ? 144 : 128);
    checksumOffset = optHeaderOffset + 64;
    if(optHeaderOffset+64 <= bytes.length) sizeOfHeaders = dv.getUint32(optHeaderOffset+60, true);
    const nrsOff = optHeaderOffset + (is64 ? 108 : 92);
    if(nrsOff+4 <= bytes.length) numRvaAndSizes = dv.getUint32(nrsOff, true);
    if(optHeaderOffset+72 <= bytes.length){ dllCharacteristics = dv.getUint16(optHeaderOffset+70, true); addressOfEntryPoint = dv.getUint32(optHeaderOffset+16, true); imageBase = is64 ? Number(dv.getBigUint64(optHeaderOffset+24, true)) : dv.getUint32(optHeaderOffset+28, true); }
    { const ddBase = optHeaderOffset + (is64 ? 112 : 96), ddEnd = Math.min(bytes.length, optHeaderOffset + sizeOfOptionalHeader); const nDd = Math.min(16, numRvaAndSizes);
      for(let d = 0; d < nDd && ddBase + d*8 + 8 <= ddEnd; d++) dataDirs.push({ rva: dv.getUint32(ddBase + d*8, true), size: dv.getUint32(ddBase + d*8 + 4, true) }); }
    if(certDirOffset+8 <= bytes.length){
      certTableOffset = dv.getUint32(certDirOffset, true);
      const certSize = dv.getUint32(certDirOffset+4, true);
      certTableSize = certSize;
      hasCertTable = certSize > 0;
    }
  }
  const machineNames = { 0x14c:'x86 (32-bit)', 0x8664:'x64 (64-bit)', 0x1c0:'ARM', 0xaa64:'ARM64', 0x1c4:'ARMv7 Thumb' };
  const subsystemNames = { 1:'Nativo (driver)', 2:'GUI Windows', 3:'Consola', 5:'OS/2', 7:'POSIX', 9:'Windows CE', 10:'EFI', 14:'Xbox' };

  const sectionHeaderOffset = optHeaderOffset + sizeOfOptionalHeader;
  const sections = [];
  for(let i=0;i<numSections;i++){
    const off = sectionHeaderOffset + i*40;
    if(off+40 > bytes.length) break;
    let name = toLatin1String(bytes.subarray(off, off+8)).replace(/\0.*$/,'');
    sections.push({ name, virtualSize: dv.getUint32(off+8,true), virtualAddress: dv.getUint32(off+12,true), rawSize: dv.getUint32(off+16,true), rawPointer: dv.getUint32(off+20,true), characteristics: dv.getUint32(off+36,true) });
  }
  return { machine, machineName: machineNames[machine]||`0x${machine.toString(16)}`, isDLL, numSections, is64, subsystem, subsystemName: subsystemNames[subsystem]||`código ${subsystem}`, hasCertTable, sections,
    certTableOffset, certTableSize, checksumOffset, certDirOffset, sizeOfHeaders, numRvaAndSizes, e_lfanew, timestamp, dllCharacteristics, addressOfEntryPoint, dataDirs, imageBase };
}

/* =========================================================================
   v206 FASE 2 — PE PROFUNDO (imports, delay imports, API Set, DllCharacteristics, secciones, overlay, Debug/PDB,
   Rich Header). Parser ESTRUCTURAL con límites: nunca ejecuta ni carga el binario. Se separan tres capas de
   evidencia para las APIs: «cadena encontrada» (el texto aparece en cualquier parte del archivo — lo que ya hacía
   Vigía), «import real» (declarada en la tabla de imports/delay imports) y «uso potencial» (una API importada
   puede o no llamarse; Vigía no analiza el código ni el flujo). Nada de esto es veredicto de malware.
   ========================================================================= */
const PE_LIMITS = Object.freeze({ maxDlls: 300, maxImportsPerDll: 4000, maxImportsTotal: 12000, maxSectionEntropyBytes: 4*1024*1024, maxRichEntries: 200, maxDebugEntries: 16 });
const PE_DLLCHAR_FLAGS = [
  { bit:0x0020, key:'HIGH_ENTROPY_VA', label:'ASLR de 64 bits con alta entropía (HIGH_ENTROPY_VA)' }, { bit:0x0040, key:'DYNAMIC_BASE', label:'ASLR (DYNAMIC_BASE)' },
  { bit:0x0080, key:'FORCE_INTEGRITY', label:'Integridad de código forzada' }, { bit:0x0100, key:'NX_COMPAT', label:'DEP/NX (NX_COMPAT)' },
  { bit:0x0200, key:'NO_ISOLATION', label:'Sin aislamiento' }, { bit:0x0400, key:'NO_SEH', label:'Sin SEH (NO_SEH)' }, { bit:0x0800, key:'NO_BIND', label:'No enlazar' },
  { bit:0x1000, key:'APPCONTAINER', label:'AppContainer' }, { bit:0x2000, key:'WDM_DRIVER', label:'Controlador WDM' }, { bit:0x4000, key:'GUARD_CF', label:'Control Flow Guard (GUARD_CF)' },
  { bit:0x8000, key:'TERMINAL_SERVER_AWARE', label:'Terminal Server aware' } ];
// categorías de API: criterio conservador; «GetProcAddress/LoadLibrary» son ubicuas y solo cuentan como resolución dinámica (baja)
const PE_API_CATEGORIES = {
  process_injection: ['VirtualAllocEx','WriteProcessMemory','CreateRemoteThread','CreateRemoteThreadEx','NtUnmapViewOfSection','SetThreadContext','QueueUserAPC','NtCreateThreadEx','RtlCreateUserThread','NtWriteVirtualMemory','NtAllocateVirtualMemory','ZwUnmapViewOfSection','OpenProcess'],
  download_exec:     ['URLDownloadToFileA','URLDownloadToFileW','InternetOpenUrlA','InternetOpenUrlW','InternetReadFile','WinHttpOpen','WinHttpConnect','WinHttpSendRequest','WinExec','ShellExecuteA','ShellExecuteW','ShellExecuteExA','ShellExecuteExW','CreateProcessA','CreateProcessW','HttpSendRequestA','HttpSendRequestW'],
  anti_analysis:     ['IsDebuggerPresent','CheckRemoteDebuggerPresent','NtQueryInformationProcess','OutputDebugStringA','OutputDebugStringW','NtSetInformationThread','GetTickCount','QueryPerformanceCounter'],
  persistence:       ['RegSetValueExA','RegSetValueExW','RegCreateKeyExA','RegCreateKeyExW','CreateServiceA','CreateServiceW','StartServiceA','StartServiceW','SetWindowsHookExA','SetWindowsHookExW'],
  keylogging:        ['GetAsyncKeyState','GetKeyState','GetKeyboardState','keybd_event','SetWindowsHookExA','SetWindowsHookExW','RegisterRawInputDevices'],
  crypto:            ['CryptEncrypt','CryptDecrypt','CryptAcquireContextA','CryptAcquireContextW','BCryptEncrypt','CryptGenKey'],
  privilege:         ['AdjustTokenPrivileges','OpenProcessToken','LookupPrivilegeValueA','LookupPrivilegeValueW','ImpersonateLoggedOnUser','DuplicateTokenEx'],
  dynamic_resolution:['GetProcAddress','LoadLibraryA','LoadLibraryW','LoadLibraryExA','LoadLibraryExW','LdrLoadDll','LdrGetProcedureAddress'],
};
function peRvaToOffset(pe, rva){
  for(const s of pe.sections){ const size = Math.max(s.virtualSize || 0, s.rawSize || 0); if(rva >= s.virtualAddress && rva < s.virtualAddress + size){ const off = s.rawPointer + (rva - s.virtualAddress); return (rva - s.virtualAddress) < s.rawSize ? off : -1; } }
  return (rva > 0 && rva < pe.sizeOfHeaders) ? rva : -1; // las cabeceras se mapean 1:1
}
function peReadCStr(bytes, off, max){ if(off < 0 || off >= bytes.length) return null; let e = off; const lim = Math.min(bytes.length, off + (max || 256)); while(e < lim && bytes[e] !== 0) e++; if(e >= lim && bytes[e] !== 0) return null; return toLatin1String(bytes.subarray(off, e)); }
function parsePeImports(bytes, pe, dirIndex, delay){
  const out = { state:'not_present', dlls:[], truncated:false, anomalies:[] };
  const dir = pe.dataDirs[dirIndex]; if(!dir || !dir.rva || !dir.size) return out;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); const ptrSize = pe.is64 ? 8 : 4; const ordFlag = pe.is64 ? 0x8000000000000000n : 0x80000000n;
  let off = peRvaToOffset(pe, dir.rva); if(off < 0){ out.state = 'unavailable'; out.anomalies.push('directorio_fuera_de_secciones'); return out; }
  out.state = 'parsed'; let total = 0; const descSize = delay ? 32 : 20;
  for(let i = 0; i < PE_LIMITS.maxDlls; i++){
    const p = off + i * descSize; if(p + descSize > bytes.length){ out.anomalies.push('descriptor_truncado'); break; }
    let nameRva, thunkRva;
    if(delay){ const attrs = dv.getUint32(p, true); nameRva = dv.getUint32(p + 4, true); thunkRva = dv.getUint32(p + 16, true); if(!attrs && !nameRva) break; if(!(attrs & 1)){ out.anomalies.push('delay_import_con_VA_antiguas'); out.state = 'partial'; break; } }
    else { const ofts = dv.getUint32(p, true), ts = dv.getUint32(p + 4, true), fwd = dv.getUint32(p + 8, true); nameRva = dv.getUint32(p + 12, true); const ft = dv.getUint32(p + 16, true); thunkRva = ofts || ft; if(!nameRva && !ft && !ofts) break; }
    const nameOff = peRvaToOffset(pe, nameRva); const dll = nameOff >= 0 ? peReadCStr(bytes, nameOff, 260) : null;
    const entry = { dll: dll || '(nombre ilegible)', functions: [], ordinals: [], order: [], count: 0, delay: !!delay, apiSet: /^(api-ms-win-|ext-ms-)/i.test(dll || '') };
    let t = peRvaToOffset(pe, thunkRva);
    if(t >= 0){
      for(let k = 0; k < PE_LIMITS.maxImportsPerDll && total < PE_LIMITS.maxImportsTotal; k++){
        const q = t + k * ptrSize; if(q + ptrSize > bytes.length){ out.anomalies.push('thunk_truncado'); break; }
        const val = pe.is64 ? dv.getBigUint64(q, true) : BigInt(dv.getUint32(q, true)); if(val === 0n) break;
        total++; entry.count++;
        if(val & ordFlag){ const on = Number(val & 0xFFFFn); entry.ordinals.push(on); entry.order.push('ord' + on); }
        else { const o = peRvaToOffset(pe, Number(val & 0x7FFFFFFFn)); const nm = o >= 0 ? peReadCStr(bytes, o + 2, 256) : null; if(nm){ entry.functions.push(nm); entry.order.push(nm.toLowerCase()); } }
      }
      if(total >= PE_LIMITS.maxImportsTotal){ out.truncated = true; out.anomalies.push('limite_total_de_imports'); }
    } else out.anomalies.push('thunk_fuera_de_secciones');
    out.dlls.push(entry); if(out.truncated) break;
  }
  return out;
}
function parsePeRichHeader(bytes, pe){
  const lim = Math.min(pe.e_lfanew, bytes.length); if(lim < 0x90) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let rich = -1; for(let i = lim - 8; i >= 0x40; i -= 4){ if(dv.getUint32(i, true) === 0x68636952){ rich = i; break; } }
  if(rich < 0) return null; const key = dv.getUint32(rich + 4, true);
  let start = -1; for(let i = rich - 4; i >= 0x40; i -= 4){ if((dv.getUint32(i, true) ^ key) >>> 0 === 0x536E6144){ start = i; break; } }
  if(start < 0) return { state:'partial', entries:[] };
  const entries = []; for(let p = start + 16; p < rich && entries.length < PE_LIMITS.maxRichEntries; p += 8){ const comp = (dv.getUint32(p, true) ^ key) >>> 0, cnt = (dv.getUint32(p + 4, true) ^ key) >>> 0; entries.push({ prodId: comp >>> 16, build: comp & 0xFFFF, count: cnt }); }
  return { state:'parsed', entries, key: '0x' + key.toString(16) };
}
function parsePeDebug(bytes, pe){
  const dir = pe.dataDirs[6]; const out = { state:'not_present', entries:[], pdb:null };
  if(!dir || !dir.rva || !dir.size) return out;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); const off = peRvaToOffset(pe, dir.rva); if(off < 0){ out.state = 'unavailable'; return out; }
  out.state = 'parsed'; const n = Math.min(PE_LIMITS.maxDebugEntries, Math.floor(dir.size / 28));
  for(let i = 0; i < n; i++){ const p = off + i * 28; if(p + 28 > bytes.length) break;
    const type = dv.getUint32(p + 12, true), size = dv.getUint32(p + 16, true), raw = dv.getUint32(p + 24, true), ts = dv.getUint32(p + 4, true);
    out.entries.push({ type, timestamp: ts });
    if(type === 2 && raw > 0 && raw + 24 <= bytes.length && size >= 24 && dv.getUint32(raw, true) === 0x53445352){ out.pdb = peReadCStr(bytes, raw + 24, Math.min(520, size - 24)); }
  }
  return out;
}
function parsePeDeep(bytes, pe){
  const deep = { dllChars: [], sections: [], imports: null, delayImports: null, debug: null, rich: null, overlay: null, entryPoint: null, timestamp: pe.timestamp, anomalies: [] };
  deep.dllChars = PE_DLLCHAR_FLAGS.filter(f => (pe.dllCharacteristics & f.bit) !== 0).map(f => f.key);
  const secs = pe.sections.map(s => { const ch = s.characteristics || 0; const rawEnd = s.rawPointer + s.rawSize; let ent = null;
    if(s.rawSize > 0 && s.rawPointer > 0 && s.rawPointer < bytes.length){ const slice = bytes.subarray(s.rawPointer, Math.min(bytes.length, rawEnd, s.rawPointer + PE_LIMITS.maxSectionEntropyBytes)); ent = slice.length ? shannonEntropy(slice) : null; }
    return { name: s.name, rva: s.virtualAddress, virtualSize: s.virtualSize, rawSize: s.rawSize, rawPointer: s.rawPointer, characteristics: ch, r: !!(ch & 0x40000000), w: !!(ch & 0x80000000), x: !!(ch & 0x20000000), code: !!(ch & 0x20), entropy: ent, rawOutOfFile: s.rawSize > 0 && rawEnd > bytes.length }; });
  deep.sections = secs;
  deep.imports = parsePeImports(bytes, pe, 1, false); deep.delayImports = parsePeImports(bytes, pe, 13, true);
  deep.debug = parsePeDebug(bytes, pe); deep.rich = parsePeRichHeader(bytes, pe);
  const ep = pe.addressOfEntryPoint; if(ep){ const sec = secs.find(s => ep >= s.rva && ep < s.rva + Math.max(s.virtualSize, s.rawSize)); deep.entryPoint = { rva: ep, section: sec ? sec.name : null, inLastSection: sec ? sec === secs[secs.length - 1] : false, inExecutable: sec ? sec.x : false }; }
  let lastRawEnd = 0; for(const s of secs){ if(s.rawSize > 0) lastRawEnd = Math.max(lastRawEnd, s.rawPointer + s.rawSize); }
  const endOfData = pe.certTableOffset && pe.certTableOffset >= lastRawEnd ? pe.certTableOffset : bytes.length;
  if(lastRawEnd > 0 && endOfData > lastRawEnd){ const ov = bytes.subarray(lastRawEnd, Math.min(endOfData, lastRawEnd + PE_LIMITS.maxSectionEntropyBytes)); const m = detectMagicSignature(ov); deep.overlay = { offset: lastRawEnd, size: endOfData - lastRawEnd, entropy: shannonEntropy(ov), embeddedType: m.type === 'UNKNOWN' ? null : m.type, embeddedLabel: m.type === 'UNKNOWN' ? null : m.label }; }
  return deep;
}
function peImportedNames(deep){ const set = new Map(); for(const grp of [deep.imports, deep.delayImports]){ if(!grp) continue; for(const d of grp.dlls) for(const f of d.functions) set.set(f, d.dll); } return set; }
function classifyPeApis(importedMap){
  const res = {}; for(const [cat, list] of Object.entries(PE_API_CATEGORIES)){ const hit = list.filter(a => importedMap.has(a)); if(hit.length) res[cat] = hit; } return res;
}
function buildPeDeepFindings(pe, deep, wholeText){
  const F = []; const ev0 = { layer:'structural', state:'parsed' };
  // --- Imports / delay imports / API Set ---
  const impSets = [['imports', deep.imports], ['delay_imports', deep.delayImports]];
  const totalDlls = (deep.imports.dlls.length + deep.delayImports.dlls.length);
  if(deep.imports.state === 'unavailable' || deep.imports.state === 'partial' || deep.imports.anomalies.length){
    F.push({ sev:'low', id:'file.pe_imports_partial', confidence:1, evidence:{ state: deep.imports.state, anomalies: deep.imports.anomalies }, title:'Tabla de imports leída de forma parcial o no legible', basic:'No se ha podido recorrer completa la tabla de imports.', eli5:'La lista de herramientas que pide prestadas el programa está dañada o cortada; no se concluye nada de ello por sí solo.', desc:'Motivos: ' + deep.imports.anomalies.join(', ') + '. Un binario empaquetado puede tener una tabla mínima o ilegible sin ser malicioso; no es veredicto.' });
  }
  if(totalDlls > 0){
    const lines = []; for(const [kind, grp] of impSets){ for(const d of grp.dlls.slice(0, 40)) lines.push(`${kind === 'delay_imports' ? '[delay] ' : ''}${d.dll}${d.apiSet ? ' (API Set)' : ''}: ${d.count} función(es)${d.ordinals.length ? `, ${d.ordinals.length} por ordinal` : ''}`); }
    const nFuncs = deep.imports.dlls.reduce((a, d) => a + d.count, 0) + deep.delayImports.dlls.reduce((a, d) => a + d.count, 0);
    F.push({ sev:'ok', id:'file.pe_imports', confidence:1, evidence:Object.assign({ dlls: totalDlls, functions: nFuncs, delayDlls: deep.delayImports.dlls.length, apiSetDlls: [...deep.imports.dlls, ...deep.delayImports.dlls].filter(d => d.apiSet).length, ordinalImports: [...deep.imports.dlls, ...deep.delayImports.dlls].reduce((a, d) => a + d.ordinals.length, 0) }, ev0),
      title:`Tabla de imports: ${totalDlls} DLL, ${nFuncs} función(es)`, desc:lines.join('\n') + (totalDlls > 40 ? `\n… y ${totalDlls - 40} más.` : '') + '\nLeído de la estructura real (Import/Delay Import Directory), no de cadenas de texto. Una API importada puede o no llegar a llamarse: Vigía no analiza el código.' });
    if(nFuncs < 6 && deep.sections.length) F.push({ sev:'low', id:'file.pe_imports_minimal', confidence:0.6, evidenceGroup:'pe.packing_indicators', evidence:{ state:'detected', functions: nFuncs }, title:'Muy pocos imports declarados', basic:'El programa declara muy pocas funciones del sistema.', eli5:'Casi no pide herramientas prestadas al sistema: puede resolverlas más tarde por su cuenta (típico de empaquetadores, pero también de programas mínimos legítimos).', desc:'Indicador débil de empaquetado o carga dinámica; por sí solo no es evidencia de malware.' });
  } else if(deep.imports.state === 'not_present' && deep.delayImports.state === 'not_present'){
    F.push({ sev:'low', id:'file.pe_no_imports', confidence:0.7, evidenceGroup:'pe.packing_indicators', evidence:{ state:'not_detected' }, title:'El PE no declara tabla de imports', basic:'No hay Import Directory.', eli5:'No pide ninguna herramienta prestada de forma visible.', desc:'Puede ser un binario que resuelve todo dinámicamente, un empaquetado o un controlador/recurso. No es veredicto.' });
  }
  const imported = peImportedNames(deep); const cats = classifyPeApis(imported);
  const sevOf = { process_injection:'med', download_exec:'low', anti_analysis:'low', persistence:'low', keylogging:'med', crypto:'low', privilege:'low', dynamic_resolution:'ok' };
  const labelOf = { process_injection:'Inyección/manipulación de procesos', download_exec:'Descarga/ejecución', anti_analysis:'Anti-depuración', persistence:'Persistencia (registro/servicios/hooks)', keylogging:'Captura de teclado', crypto:'Criptografía', privilege:'Privilegios/tokens', dynamic_resolution:'Resolución dinámica de APIs' };
  for(const [cat, hits] of Object.entries(cats)){
    F.push({ sev: sevOf[cat], dim:'threat', id:'file.pe_import_' + cat, confidence: cat === 'dynamic_resolution' ? 1 : 0.7, evidenceGroup:'pe.imports.' + cat, evidence:Object.assign({ category:cat, apis:hits.slice(0, 30), layer:'real_import', potential_use:true }, { state:'detected' }),
      title:`Import real de ${labelOf[cat].toLowerCase()}: ${hits.slice(0, 4).join(', ')}${hits.length > 4 ? '…' : ''}`, basic:`La tabla de imports declara ${hits.length} función(es) de la categoría «${labelOf[cat]}».`, eli5:'Es como ver en la lista de la compra una herramienta concreta: indica que el programa PUEDE usarla, no que lo haga ni para qué.',
      desc:`Import REAL (declarado en la tabla), no solo texto: ${hits.join(', ')}. Es uso POTENCIAL: muchas aplicaciones legítimas importan estas APIs. ${cat === 'dynamic_resolution' ? 'GetProcAddress/LoadLibrary son ubicuas; solo indican resolución dinámica.' : 'Vigía no analiza el flujo de ejecución, así que no se concluye que se utilicen con fines dañinos.'}` });
  }
  // --- DllCharacteristics / mitigaciones ---
  const has = k => deep.dllChars.includes(k);
  const isDriver = pe.subsystem === 1; const mitig = [];
  if(!has('DYNAMIC_BASE')) mitig.push('sin ASLR (DYNAMIC_BASE ausente)'); else if(pe.is64 && !has('HIGH_ENTROPY_VA')) mitig.push('ASLR sin alta entropía (HIGH_ENTROPY_VA ausente)');
  if(!has('NX_COMPAT')) mitig.push('sin DEP/NX (NX_COMPAT ausente)');
  if(!has('GUARD_CF')) mitig.push('sin Control Flow Guard');
  if(!pe.is64 && !has('NO_SEH') && !deep.safeSeh) mitig.push('32 bits sin NO_SEH (no se determina SafeSEH sin leer la Load Config)');
  F.push({ sev: (!has('DYNAMIC_BASE') || !has('NX_COMPAT')) ? 'low' : 'ok', dim:'authenticity', id:'file.pe_hardening', confidence:0.9, evidenceGroup:'pe.hardening', evidence:{ state:'parsed', dllCharacteristics:'0x' + pe.dllCharacteristics.toString(16), flags: deep.dllChars, aslr: has('DYNAMIC_BASE'), highEntropyVa: has('HIGH_ENTROPY_VA'), dep_nx: has('NX_COMPAT'), cfg: has('GUARD_CF'), noSeh: has('NO_SEH'), appContainer: has('APPCONTAINER'), terminalServerAware: has('TERMINAL_SERVER_AWARE') },
    title: mitig.length ? `Mitigaciones del ejecutable: ${mitig.length} ausente(s)` : 'Mitigaciones del ejecutable: ASLR, DEP/NX y CFG presentes',
    basic: mitig.length ? 'Al ejecutable le faltan protecciones modernas del compilador.' : 'El ejecutable declara las protecciones modernas habituales.', eli5:'Son los cinturones de seguridad del programa: que falten no lo hace malicioso, pero lo hace más fácil de explotar si tuviera un fallo.',
    desc:`DllCharacteristics 0x${pe.dllCharacteristics.toString(16)}: ${deep.dllChars.join(', ') || '(ninguno)'}. ${mitig.length ? 'Ausentes: ' + mitig.join('; ') + '. ' : ''}Es una declaración de cabecera del compilador/enlazador, no una prueba de que la mitigación funcione; software antiguo o de 32 bits sin ellas es muy común. ${isDriver ? 'Es un controlador (subsistema nativo): algunas mitigaciones no aplican igual.' : ''}` });
  // --- Secciones ---
  const wx = deep.sections.filter(s => s.w && s.x); const lines = deep.sections.map(s => `${s.name || '(sin nombre)'}: RVA 0x${s.rva.toString(16)} · virtual ${s.virtualSize} · raw ${s.rawSize} · ${s.r ? 'R' : '-'}${s.w ? 'W' : '-'}${s.x ? 'X' : '-'} · entropía ${s.entropy === null ? 'n/d' : s.entropy.toFixed(2)}`);
  F.push({ sev:'ok', id:'file.pe_sections', confidence:1, evidence:{ state:'parsed', sections: deep.sections.map(s => ({ name:s.name, rva:s.rva, virtualSize:s.virtualSize, rawSize:s.rawSize, perms:(s.r ? 'R' : '-') + (s.w ? 'W' : '-') + (s.x ? 'X' : '-'), entropy: s.entropy === null ? null : +s.entropy.toFixed(2) })) }, title:`${deep.sections.length} sección(es) analizadas (nombre, RVA, tamaños, permisos, entropía)`, desc:lines.join('\n') });
  if(wx.length) F.push({ sev:'med', dim:'threat', id:'file.pe_section_wx', confidence:0.7, evidenceGroup:'pe.packing_indicators', evidence:{ state:'detected', sections: wx.map(s => s.name) }, title:`Sección(es) escribibles y ejecutables a la vez: ${wx.map(s => s.name || '?').join(', ')}`, basic:'Hay memoria que se puede modificar y ejecutar al mismo tiempo.', eli5:'Es una zona donde el programa puede escribir y luego ejecutar lo escrito: lo usan los empaquetadores y también algunos malware, pero también ciertos compiladores y JIT.', desc:'Permisos W+X en la cabecera de sección. Indicador de código que se reescribe a sí mismo (empaquetado/descompresión) o de carga dinámica; no es por sí solo prueba de malware.' });
  const hiEnt = deep.sections.filter(s => s.entropy !== null && s.entropy > 7.2 && s.rawSize > 4096);
  if(hiEnt.length) F.push({ sev:'low', id:'file.pe_section_high_entropy', confidence:0.5, evidenceGroup:'pe.packing_indicators', evidence:{ state:'detected', sections: hiEnt.map(s => [s.name, +s.entropy.toFixed(2)]) }, title:`Sección(es) con entropía alta: ${hiEnt.map(s => s.name || '?').join(', ')}`, basic:'Parte del contenido parece comprimido o cifrado.', eli5:'Contenido muy «mezclado»: puede ser compresión (instaladores, recursos) o cifrado. No indica por sí solo nada dañino.', desc:'Entropía > 7,2 sobre datos crudos de la sección. Es habitual en recursos comprimidos, instaladores y empaquetadores legítimos (UPX, instaladores).' });
  const noRaw = deep.sections.filter(s => s.rawSize === 0 && s.virtualSize > 65536 && s.x);
  if(noRaw.length) F.push({ sev:'low', id:'file.pe_section_virtual_only', confidence:0.6, evidenceGroup:'pe.packing_indicators', evidence:{ state:'detected', sections: noRaw.map(s => s.name) }, title:'Sección ejecutable vacía en disco pero grande en memoria', basic:'Reserva espacio de código que no está en el archivo.', eli5:'Un hueco que se rellena al ejecutar: típico de descompresores (UPX) pero también de algunos enlazadores.', desc:`Secciones: ${noRaw.map(s => s.name).join(', ')}. Indicador de empaquetado; no es veredicto.` });
  if(deep.entryPoint){
    const ep = deep.entryPoint;
    if(!ep.section) F.push({ sev:'med', dim:'threat', id:'file.pe_entrypoint_outside_sections', confidence:0.7, evidenceGroup:'pe.packing_indicators', evidence:{ state:'detected', rva: ep.rva }, title:'El punto de entrada cae fuera de todas las secciones', basic:'La dirección donde empieza el programa no está dentro de ninguna sección declarada.', eli5:'La puerta de entrada está dibujada fuera del plano del edificio: es raro y suele indicar manipulación o formato inusual.', desc:`EntryPoint RVA 0x${ep.rva.toString(16)}. Puede deberse a un PE malformado deliberadamente o a una herramienta de empaquetado.` });
    else if(ep.inLastSection || !ep.inExecutable) F.push({ sev:'low', id:'file.pe_entrypoint_unusual', confidence:0.5, evidenceGroup:'pe.packing_indicators', evidence:{ state:'detected', section: ep.section, inLastSection: ep.inLastSection, inExecutable: ep.inExecutable }, title:`Punto de entrada poco habitual (sección ${ep.section || '?'}${ep.inLastSection ? ', la última' : ''}${!ep.inExecutable ? ', no ejecutable' : ''})`, basic:'El programa empieza en una sección distinta de la habitual.', eli5:'La puerta de entrada está en una habitación inusual: es más típico de programas empaquetados.', desc:'Indicador débil; muchos instaladores y programas con stubs lo presentan sin ser maliciosos.' });
  }
  // --- Overlay ---
  if(deep.overlay && deep.overlay.size > 0){ const o = deep.overlay;
    F.push({ sev: o.embeddedType && ['EXE','ZIP','7Z','RAR','ELF','MACHO'].includes(o.embeddedType) ? 'low' : 'ok', id:'file.pe_overlay', confidence:0.9, evidenceGroup:'pe.overlay', evidence:{ state:'detected', offset:o.offset, size:o.size, entropy:+o.entropy.toFixed(2), embeddedType:o.embeddedType }, title:`Overlay: ${o.size} bytes tras la última sección${o.embeddedLabel ? ` (parece ${o.embeddedLabel})` : ''}`, basic:'Hay datos añadidos al final del ejecutable, fuera de sus secciones.', eli5:'Datos pegados al final del programa: es normal en instaladores y autoextraíbles, pero también un sitio donde se esconden cargas.', desc:`Desde el offset ${o.offset}, tamaño ${o.size} B, entropía ${o.entropy.toFixed(2)}${o.embeddedLabel ? `, firma de contenido: ${o.embeddedLabel}` : ''}. La tabla de certificados (Authenticode) no cuenta como overlay. No se interpreta como malware por sí mismo.` });
  }
  // --- Debug / CodeView / PDB ---
  if(deep.debug.state === 'parsed'){ const d = deep.debug;
    if(d.pdb){ const suspicious = /(\\|\/)(users|desktop|downloads|temp|appdata)(\\|\/)/i.test(d.pdb);
      F.push({ sev:'low', id:'file.pe_pdb_path', confidence:0.9, evidence:{ state:'detected', pdb: d.pdb, personalPathHint: suspicious }, title:`Ruta PDB (CodeView): ${d.pdb.length > 90 ? d.pdb.slice(0, 90) + '…' : d.pdb}`, basic:'El compilador dejó la ruta del archivo de símbolos con la que se construyó el programa.', eli5:'Una nota del fabricante con la carpeta donde se construyó el programa; a veces revela nombres de usuario o proyectos.', desc:`Ruta completa: ${d.pdb}. Dato de procedencia útil para análisis; puede contener datos personales del autor y puede estar falsificado. No es evidencia única.` }); }
    else F.push({ sev:'ok', id:'file.pe_debug_directory', confidence:1, evidence:{ state:'parsed', entries: d.entries.length }, title:`Directorio Debug: ${d.entries.length} entrada(s), sin ruta PDB`, desc:'Hay entradas de depuración pero ninguna CodeView con ruta PDB legible.' });
  }
  // --- Rich Header ---
  if(deep.rich && deep.rich.state === 'parsed'){ const r = deep.rich; const total = r.entries.reduce((a, e) => a + e.count, 0);
    F.push({ sev:'ok', id:'file.pe_rich_header', confidence:0.9, evidence:{ state:'parsed', entries: r.entries.length, xorKey: r.key, tools: r.entries.slice(0, 20).map(e => [e.prodId, e.build, e.count]) }, title:`Rich Header: ${r.entries.length} herramienta(s) de compilación registradas (${total} objetos)`, basic:'Metadatos del compilador/enlazador de Microsoft incrustados en la cabecera.', eli5:'La etiqueta del taller con las máquinas usadas para fabricar el programa.', desc:'Cada entrada es (id de producto, build, nº de objetos). Sirve para agrupar muestras por toolchain; puede falsificarse o estar ausente, y no prueba autoría.' });
  } else if(deep.rich && deep.rich.state === 'partial') F.push({ sev:'low', id:'file.pe_rich_header_corrupt', confidence:0.5, evidence:{ state:'partial' }, title:'Rich Header presente pero no decodificable', desc:'Existe el marcador «Rich» pero la estructura DanS no se pudo reconstruir (posible manipulación o herramienta no estándar).' });
  // --- Timestamp: nunca como evidencia única ---
  if(deep.timestamp){ const ts = deep.timestamp * 1000, now = Date.now(); const d = new Date(ts); const future = ts > now + 86400000, epochish = deep.timestamp < 631152000;
    F.push({ sev: future ? 'low' : 'ok', id:'file.pe_timestamp', confidence:0.4, evidence:{ state:'detected', timestamp: deep.timestamp, iso: isNaN(d) ? null : d.toISOString(), future, reproducibleBuildLikely: epochish || deep.timestamp > 0xF0000000 }, title:`Marca de tiempo de compilación declarada: ${isNaN(d) ? 'ilegible' : d.toISOString().slice(0, 10)}${future ? ' (en el futuro)' : ''}`, basic:'Fecha de compilación que declara la cabecera del ejecutable.', eli5:'La fecha escrita en la etiqueta del programa; cualquiera puede cambiarla.', desc:'Declarada por el enlazador; muchos compiladores modernos usan valores aleatorios o fijos (compilación reproducible) y se puede falsificar. No se usa como evidencia única de nada.' }); }
  return F;
}

/* ---- v206 SEGUNDA AUDITORÍA — PE: lo que un analista de malware echaría de menos ---- */
function md5Hex(bytes){ // MD5 puro (WebCrypto no lo ofrece): solo para imphash, un identificador de agrupación, NO una garantía de integridad
  const K = new Uint32Array(64), S = [7,12,17,22,5,9,14,20,4,11,16,23,6,10,15,21]; for(let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0;
  const n = bytes.length; const padLen = ((n + 8) >> 6 << 6) + 64; const m = new Uint8Array(padLen); m.set(bytes); m[n] = 0x80; const dv = new DataView(m.buffer); dv.setUint32(padLen - 8, (n * 8) >>> 0, true); dv.setUint32(padLen - 4, Math.floor(n / 536870912), true);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  for(let o = 0; o < padLen; o += 64){ const M = new Uint32Array(16); for(let i = 0; i < 16; i++) M[i] = dv.getUint32(o + i * 4, true); let A = a0, B = b0, C = c0, D = d0;
    for(let i = 0; i < 64; i++){ let F, g; if(i < 16){ F = (B & C) | (~B & D); g = i; } else if(i < 32){ F = (D & B) | (~D & C); g = (5 * i + 1) % 16; } else if(i < 48){ F = B ^ C ^ D; g = (3 * i + 5) % 16; } else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = (F + A + K[i] + M[g]) >>> 0; A = D; D = C; C = B; const sh = S[(i >> 4) * 4 + (i % 4)]; B = (B + ((F << sh) | (F >>> (32 - sh)))) >>> 0; }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0; }
  const out = new Uint8Array(16); const odv = new DataView(out.buffer); odv.setUint32(0, a0, true); odv.setUint32(4, b0, true); odv.setUint32(8, c0, true); odv.setUint32(12, d0, true); return Array.from(out).map(x => x.toString(16).padStart(2, '0')).join('');
}
function peImphash(deep){
  const parts = []; let ordinals = 0; for(const grp of [deep.imports, deep.delayImports]){ if(!grp) continue; for(const d of grp.dlls){ const lib = d.dll.toLowerCase().replace(/\.(dll|ocx|sys)$/i, ''); for(const tok of (d.order && d.order.length ? d.order : [...d.functions.map(f => f.toLowerCase()), ...d.ordinals.map(o => 'ord' + o)])){ parts.push(lib + '.' + tok); if(/^ord\d+$/.test(tok)) ordinals++; } } }
  if(!parts.length) return null; return { hash: md5Hex(new TextEncoder().encode(parts.join(','))), count: parts.length, ordinals, approximate: ordinals > 0 };
}
function parsePeExtras(bytes, pe, deep){
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); const out = { tls:null, exports:null, clr:null, embeddedPe:[], execLevel:null };
  // TLS callbacks (directorio 9): los callbacks se ejecutan ANTES del punto de entrada
  try{ const d = pe.dataDirs[9]; if(d && d.rva && d.size >= (pe.is64 ? 40 : 24)){ const o = peRvaToOffset(pe, d.rva); if(o >= 0 && o + (pe.is64 ? 40 : 24) <= bytes.length){ const ps = pe.is64 ? 8 : 4; const cbVa = pe.is64 ? Number(dv.getBigUint64(o + 24, true)) : dv.getUint32(o + 12, true); const cbRva = cbVa - (pe.imageBase || 0); const co = peRvaToOffset(pe, cbRva); const cbs = []; if(cbVa && co >= 0){ for(let i = 0; i < 16 && co + (i + 1) * ps <= bytes.length; i++){ const v = pe.is64 ? Number(dv.getBigUint64(co + i * ps, true)) : dv.getUint32(co + i * ps, true); if(!v) break; cbs.push(v - (pe.imageBase || 0)); } } out.tls = { callbacks: cbs, sections: cbs.map(r => { const s = deep.sections.find(x => r >= x.rva && r < x.rva + Math.max(x.virtualSize, x.rawSize)); return s ? s.name : null; }) }; } } }catch(_){ out.tls = null; }
  // Exports (directorio 0)
  try{ const d = pe.dataDirs[0]; if(d && d.rva && d.size >= 40){ const o = peRvaToOffset(pe, d.rva); if(o >= 0 && o + 40 <= bytes.length){ const nameRva = dv.getUint32(o + 12, true), nFuncs = dv.getUint32(o + 20, true), nNames = dv.getUint32(o + 24, true), namesRva = dv.getUint32(o + 32, true); const dllName = peReadCStr(bytes, peRvaToOffset(pe, nameRva), 128); const no = peRvaToOffset(pe, namesRva); const names = []; let forwarded = 0;
      if(no >= 0) for(let i = 0; i < Math.min(nNames, 600) && no + i * 4 + 4 <= bytes.length; i++){ const nr = dv.getUint32(no + i * 4, true); const s = peReadCStr(bytes, peRvaToOffset(pe, nr), 128); if(s) names.push(s); }
      const fo = peRvaToOffset(pe, dv.getUint32(o + 28, true)); if(fo >= 0) for(let i = 0; i < Math.min(nFuncs, 600) && fo + i * 4 + 4 <= bytes.length; i++){ const fr = dv.getUint32(fo + i * 4, true); if(fr >= d.rva && fr < d.rva + d.size) forwarded++; }
      out.exports = { dllName, functions:nFuncs, named:names.length, names:names.slice(0, 40), forwarded }; } } }catch(_){ out.exports = null; }
  // .NET (directorio 14): cabecera CLR y versión de runtime
  try{ const d = pe.dataDirs[14]; if(d && d.rva && d.size >= 72){ const o = peRvaToOffset(pe, d.rva); if(o >= 0 && o + 72 <= bytes.length){ const mdRva = dv.getUint32(o + 8, true), flags = dv.getUint32(o + 16, true); const mo = peRvaToOffset(pe, mdRva); let ver = null; if(mo >= 0 && mo + 16 <= bytes.length && dv.getUint32(mo, true) === 0x424A5342){ const vl = dv.getUint32(mo + 12, true); ver = toLatin1String(bytes.subarray(mo + 16, mo + 16 + Math.min(vl, 64))).replace(/\0.*$/s, ''); } out.clr = { runtime:`${dv.getUint16(o + 4, true)}.${dv.getUint16(o + 6, true)}`, metadataVersion:ver, ilOnly:!!(flags & 1), required32:!!(flags & 2), strongName:!!(flags & 8), entryToken:'0x' + dv.getUint32(o + 20, true).toString(16) }; } } }catch(_){ out.clr = null; }
  // PE incrustado en recursos (dropper/instalador): MZ + cabecera PE válida dentro de .rsrc
  try{ const rs = deep.sections.find(s => s.name === '.rsrc'); if(rs && rs.rawSize > 0x200 && rs.rawPointer + rs.rawSize <= bytes.length){ const end = Math.min(rs.rawPointer + rs.rawSize, rs.rawPointer + 8 * 1024 * 1024) - 0x80; for(let p = rs.rawPointer; p < end && out.embeddedPe.length < 6; p++){ if(bytes[p] === 0x4D && bytes[p + 1] === 0x5A){ const lf = dv.getUint32(p + 0x3C, true); if(lf > 0x40 && lf < 0x400 && p + lf + 4 <= bytes.length && dv.getUint32(p + lf, true) === 0x00004550){ out.embeddedPe.push({ offset:p, size: Math.max(0, rs.rawPointer + rs.rawSize - p) }); p += 0x200; } } } } }catch(_){ /* nada */ }
  // nivel de ejecución del manifiesto (XML embebido en recursos, texto ASCII/UTF-8)
  try{ const txt = toLatin1String(bytes.subarray(0, Math.min(bytes.length, 16 * 1024 * 1024))); const m = /requestedExecutionLevel[^>]{0,200}?level\s*=\s*["'](asInvoker|highestAvailable|requireAdministrator)["'][^>]{0,200}/i.exec(txt); if(m){ const ui = /uiAccess\s*=\s*["'](true|false)["']/i.exec(m[0]); out.execLevel = { level:m[1], uiAccess: ui ? ui[1].toLowerCase() === 'true' : false }; } }catch(_){ out.execLevel = null; }
  return out;
}
const DOTNET_OBFUSCATORS = /(ConfuserEx|Eazfuscator|\.NET Reactor|SmartAssembly|Dotfuscator|Agile\.NET|ILProtector|Obfuscated with|Costura|Babel Obfuscator|CryptoObfuscator|KoiVM)/i;
function buildPeAuditFindings(pe, deep, extras, imphash, secHashes, wholeText){
  const F = [];
  if(imphash) F.push({ sev:'ok', id:'file.pe_imphash', confidence:0.9, evidenceGroup:'pe.identity', evidence:{ state:'computed', imphash:imphash.hash, imports:imphash.count, approximate:imphash.approximate }, title:`Imphash: ${imphash.hash}`, basic:'Huella de la lista de funciones que importa el programa (sirve para agrupar muestras parecidas).', eli5:'Una «huella» de las herramientas que pide el programa: dos programas del mismo autor suelen tener la misma.', desc:`MD5 de la lista normalizada de imports (${imphash.count}). ${imphash.approximate ? 'Hay imports por ordinal: pueden diferir de la herramienta pefile para ws2_32/oleaut32. ' : ''}Es un identificador de pivotado, no una prueba de maldad: programas legítimos del mismo compilador comparten imphash.` });
  if(secHashes && secHashes.length) F.push({ sev:'ok', id:'file.pe_section_hashes', confidence:1, evidenceGroup:'pe.identity', evidence:{ state:'computed', sections: secHashes.map(s => [s.name, s.sha256]) }, title:`SHA-256 por sección (${secHashes.length})`, basic:'Huella de cada sección del ejecutable.', eli5:'Una huella por cada capítulo del programa: permite reconocer partes reutilizadas.', desc: secHashes.map(s => `${s.name || '(sin nombre)'} (${s.size} B): ${s.sha256}`).join('\n') + '\nÚtil para buscar la misma sección en otras muestras; no indica nada por sí solo.' });
  if(extras.tls && extras.tls.callbacks.length) F.push({ sev:'low', dim:'threat', id:'file.pe_tls_callbacks', confidence:0.5, evidenceGroup:'pe.packing_indicators', evidence:{ state:'detected', callbacks:extras.tls.callbacks.slice(0, 8), sections:extras.tls.sections.slice(0, 8) }, title:`${extras.tls.callbacks.length} callback(s) TLS que se ejecutan antes del punto de entrada`, basic:'El programa tiene código que se ejecuta antes de su «inicio» oficial.', eli5:'Instrucciones que corren antes de que empiece el programa: lo usan las defensas anti-depuración, pero también los lenguajes C++ y Delphi.', desc:`RVAs: ${extras.tls.callbacks.slice(0, 4).map(r => '0x' + r.toString(16)).join(', ')}${extras.tls.sections.some(s => s && s !== '.text') ? ' (alguno fuera de .text)' : ''}. Los analizadores que empiezan en el punto de entrada se saltan este código. Indicador, no veredicto.` });
  if(extras.exports) F.push({ sev:'ok', id:'file.pe_exports', confidence:0.9, evidence:{ state:'parsed', dll:extras.exports.dllName, functions:extras.exports.functions, named:extras.exports.named, forwarded:extras.exports.forwarded, sample:extras.exports.names.slice(0, 20) }, title:`Exportaciones: ${extras.exports.functions} función(es)${extras.exports.dllName ? ' (' + extras.exports.dllName + ')' : ''}${extras.exports.forwarded ? `, ${extras.exports.forwarded} reenviada(s)` : ''}`, basic:'Funciones que este archivo ofrece a otros programas.', eli5:'La carta de servicios que ofrece esta biblioteca.', desc:`${extras.exports.names.slice(0, 15).join(', ') || '(solo por ordinal)'}${extras.exports.named > 15 ? '…' : ''}\nLos exports reenviados (forwarders) apuntan a otra DLL: se usan legítimamente en DLL de compatibilidad y también en secuestro de DLL (proxying).` });
  if(extras.clr){ const obf = DOTNET_OBFUSCATORS.exec(wholeText || ''); F.push({ sev: obf ? 'low' : 'ok', id:'file.pe_dotnet', confidence:0.85, evidence:{ state:'parsed', runtime:extras.clr.runtime, metadataVersion:extras.clr.metadataVersion, ilOnly:extras.clr.ilOnly, strongName:extras.clr.strongName, obfuscatorHint: obf ? obf[1] : null }, title:`Ensamblado .NET (${extras.clr.metadataVersion || 'runtime ' + extras.clr.runtime})${obf ? ' con marca de ofuscador: ' + obf[1] : ''}`, basic:'Es un programa .NET (código intermedio), no código máquina nativo.', eli5:'Un programa escrito para la plataforma .NET: se puede «abrir» y leer con herramientas especiales.', desc:`Runtime CLR ${extras.clr.runtime}, metadatos ${extras.clr.metadataVersion || '?'}, ${extras.clr.ilOnly ? 'solo IL' : 'con código nativo mixto'}, ${extras.clr.strongName ? 'con nombre seguro' : 'sin nombre seguro'}. ${obf ? 'Se encontró la marca «' + obf[1] + '» (cadena): indicio de ofuscación; muchas apps comerciales también se ofuscan. ' : ''}Los imports nativos son mínimos (mscoree.dll) por diseño: eso NO es señal de empaquetado. Vigía no decompila el IL.` }); }
  if(extras.embeddedPe.length) F.push({ sev:'med', dim:'threat', id:'file.pe_embedded_pe_in_resources', confidence:0.6, evidenceGroup:'pe.packing_indicators', evidence:{ state:'detected', count:extras.embeddedPe.length, offsets:extras.embeddedPe.map(e => e.offset) }, title:`${extras.embeddedPe.length} ejecutable(s) PE incrustado(s) en los recursos`, basic:'Dentro de los recursos del programa hay otro programa completo.', eli5:'Un programa escondido dentro de otro, como una muñeca rusa: lo usan los instaladores y los droppers.', desc:`Offsets: ${extras.embeddedPe.map(e => '0x' + e.offset.toString(16)).join(', ')}. Típico de droppers que extraen y ejecutan la carga real, pero también de instaladores legítimos y de programas con módulos incluidos. Vigía no extrae ni ejecuta el contenido.` });
  if(extras.execLevel){ const lvl = extras.execLevel; F.push({ sev: lvl.uiAccess ? 'med' : 'low', id:'file.pe_manifest_execution_level', confidence:0.8, evidence:{ state:'parsed', level:lvl.level, uiAccess:lvl.uiAccess }, title:`Manifiesto: nivel de ejecución ${lvl.level}${lvl.uiAccess ? ' con uiAccess=true' : ''}`, basic: lvl.level === 'requireAdministrator' ? 'El programa pide privilegios de administrador al abrirse.' : (lvl.level === 'highestAvailable' ? 'El programa pide los privilegios más altos disponibles para el usuario.' : 'El programa se ejecuta con los permisos del usuario.'), eli5: lvl.level === 'asInvoker' ? 'Pide los permisos normales.' : 'Pide permisos elevados: Windows mostrará el aviso de control de cuentas (UAC).', desc:`requestedExecutionLevel="${lvl.level}"${lvl.uiAccess ? ', uiAccess="true" (puede interactuar con ventanas de otros programas con privilegios altos; Windows exige que esté firmado e instalado en una ubicación segura)' : ''}. ${lvl.level === 'asInvoker' ? 'Es lo habitual. ' : 'Pedir administrador es normal en instaladores y herramientas de sistema; en un archivo inesperado merece atención. '}Leído del manifiesto XML (cadena en recursos).` }); }
  return F;
}

/* ---- v206 SEGUNDA AUDITORÍA — ELF y Mach-O: secciones, intérprete, empaquetado, toolchain, dyld ---- */
const ELF_STD_INTERP = /^\/(?:lib|lib32|lib64|libx32|usr\/lib|usr\/lib64|usr\/libexec|system\/bin|nix\/store\/[^/]+\/lib)\/(?:ld[-.\w+]*\.so[\w.]*|ld-musl-[\w.-]+\.so\.\d+|linker(?:64)?)$/;
function parseElfSections(bytes, deep){
  // lee nombres (.shstrtab), flags y entropía de cada sección; acotado y solo si hay section headers
  const out = { available:false, list:[], comment:null, buildId:null, go:false, rust:false, upxSections:false };
  if(!deep || deep.state === 'unavailable' || !deep.sections || !deep.sections.present) return out;
  const is64 = deep.class === 64, little = deep.endian === 'little'; const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); const u16 = o => dv.getUint16(o, little), u32 = o => dv.getUint32(o, little), uA = o => is64 ? Number(dv.getBigUint64(o, little)) : dv.getUint32(o, little);
  const shoff = uA(is64 ? 40 : 32), shentsize = u16(is64 ? 58 : 46), shnum = Math.min(u16(is64 ? 60 : 48), 96), shstrndx = u16(is64 ? 62 : 50); if(!shoff || shoff + shnum * shentsize > bytes.length || shstrndx >= shnum) return out;
  const hdr = i => { const p = shoff + i * shentsize; return is64 ? { name:u32(p), type:u32(p + 4), flags:Number(dv.getBigUint64(p + 8, little)), offset:uA(p + 24), size:uA(p + 32) } : { name:u32(p), type:u32(p + 4), flags:u32(p + 8), offset:u32(p + 16), size:u32(p + 20) }; };
  const str = hdr(shstrndx); if(str.offset + str.size > bytes.length) return out;
  for(let i = 1; i < shnum; i++){ const h = hdr(i); const nm = str.offset + h.name < bytes.length ? peReadCStr(bytes, str.offset + h.name, 64) : null; let ent = null; if(h.type !== 8 && h.size > 1024 && h.offset + h.size <= bytes.length && h.size <= 4 * 1024 * 1024) ent = shannonEntropy(bytes.subarray(h.offset, h.offset + h.size));
    out.list.push({ name:nm || '?', type:h.type, w:!!(h.flags & 1), a:!!(h.flags & 2), x:!!(h.flags & 4), size:h.size, entropy:ent });
    if(nm === '.comment' && h.size > 0 && h.offset + Math.min(h.size, 200) <= bytes.length) out.comment = toLatin1String(bytes.subarray(h.offset, h.offset + Math.min(h.size, 200))).replace(/\0+/g, ' | ').trim();
    if(nm === '.note.gnu.build-id' && h.size >= 20 && h.offset + h.size <= bytes.length){ const nsz = u32(h.offset), dsz = u32(h.offset + 4); if(dsz > 0 && dsz <= 64) out.buildId = Array.from(bytes.subarray(h.offset + 12 + ((nsz + 3) & ~3), h.offset + 12 + ((nsz + 3) & ~3) + dsz)).map(b => b.toString(16).padStart(2, '0')).join(''); }
    if(nm === '.go.buildinfo' || nm === '.note.go.buildid' || nm === '.gopclntab') out.go = true; if(/^\.rustc|^\.rust_/.test(nm || '')) out.rust = true; if(/^\.?upx/i.test(nm || '')) out.upxSections = true; }
  out.available = true; return out;
}
function buildElfAuditFindings(deep, sec, wholeText){
  const F = [];
  if(deep && deep.interp){ const std = ELF_STD_INTERP.test(deep.interp); const hot = /^(\/tmp|\/var\/tmp|\/dev\/shm|\/home\/|\/mnt\/|\.|[^/])/.test(deep.interp);
    if(!std) F.push({ sev: hot ? 'med' : 'low', dim:'threat', id:'file.elf_interp_nonstandard', confidence:0.7, evidence:{ state:'detected', interpreter:deep.interp }, title:`Intérprete ELF no estándar: ${deep.interp}`, basic:'El programa pide ser lanzado por un cargador distinto de los del sistema.', eli5:'En vez del «encendedor» oficial del sistema, usa uno propio guardado en otra carpeta.', desc:`PT_INTERP = ${deep.interp}. ${hot ? 'La ruta es temporal, de usuario o relativa: un atacante podría colocar allí su propio cargador. ' : ''}Hay distribuciones y contenedores legítimos (Nix, musl, Android) con otras rutas; no es veredicto.` }); }
  const upxStr = /UPX!/.test(wholeText) && /(This file is packed with the UPX|\$Id: UPX)/.test(wholeText); const noSecs = deep && deep.sections && deep.sections.present === false;
  if(upxStr || sec.upxSections) F.push({ sev:'med', dim:'threat', id:'file.elf_known_packer', confidence:0.75, evidenceGroup:'elf.packing_indicators', evidence:{ state:'detected', packer:'UPX', sections:sec.upxSections, noSectionHeaders:!!noSecs }, title:'Binario ELF empaquetado con UPX', basic:'El programa está comprimido con una herramienta que oculta su contenido real hasta ejecutarse.', eli5:'Está «aplastado» en un paquete que se desinfla al abrirse: se usa para ahorrar espacio y también para esconder código.', desc:'Marca UPX encontrada (cadena + estructura). UPX es legítimo y muy usado en software libre y en malware para Linux (cryptominers, botnets) porque impide leer el código sin desempaquetarlo. Empaquetado ≠ malware: indicador.' });
  if(sec.available){ const wx = sec.list.filter(s => s.a && s.w && s.x); const hi = sec.list.filter(s => s.entropy !== null && s.entropy > 7.3 && s.size > 8192);
    F.push({ sev:'ok', id:'file.elf_sections', confidence:0.95, evidence:{ state:'parsed', count:sec.list.length, sections:sec.list.slice(0, 40).map(s => [s.name, s.size, (s.a ? 'A' : '-') + (s.w ? 'W' : '-') + (s.x ? 'X' : '-'), s.entropy === null ? null : +s.entropy.toFixed(2)]) }, title:`${sec.list.length} sección(es) ELF leídas (nombre, tamaño, permisos, entropía)`, desc:sec.list.slice(0, 24).map(s => `${s.name}: ${s.size} B · ${(s.a ? 'A' : '-') + (s.w ? 'W' : '-') + (s.x ? 'X' : '-')}${s.entropy === null ? '' : ' · entropía ' + s.entropy.toFixed(2)}`).join('\n') });
    if(wx.length) F.push({ sev:'med', dim:'threat', id:'file.elf_section_wx', confidence:0.65, evidenceGroup:'elf.packing_indicators', evidence:{ state:'detected', sections:wx.map(s => s.name) }, title:`Sección(es) ELF escribibles y ejecutables a la vez: ${wx.map(s => s.name).join(', ')}`, basic:'Hay una sección de memoria que se puede modificar y ejecutar.', eli5:'Una zona donde se puede escribir y luego ejecutar lo escrito.', desc:'Indicador de código que se reescribe a sí mismo (empaquetado/descompresión) o de carga dinámica (JIT). No es veredicto.' });
    if(hi.length) F.push({ sev:'low', id:'file.elf_section_high_entropy', confidence:0.5, evidenceGroup:'elf.packing_indicators', evidence:{ state:'detected', sections:hi.map(s => [s.name, +s.entropy.toFixed(2)]) }, title:`Sección(es) ELF con entropía alta: ${hi.map(s => s.name).slice(0, 3).join(', ')}`, basic:'Parte del contenido parece comprimido o cifrado.', eli5:'Contenido muy «mezclado»: compresión o cifrado.', desc:'Entropía > 7,3 en una sección de más de 8 KB. Habitual en recursos comprimidos y en empaquetadores; no indica por sí sola malicia.' });
    if(sec.comment || sec.buildId || sec.go || sec.rust) F.push({ sev:'ok', id:'file.elf_toolchain', confidence:0.8, evidence:{ state:'parsed', comment:sec.comment, buildId:sec.buildId, go:sec.go, rust:sec.rust }, title:`Toolchain: ${[sec.go ? 'Go' : null, sec.rust ? 'Rust' : null, sec.comment ? sec.comment.slice(0, 60) : null].filter(Boolean).join(' · ') || 'sin marcas de compilador'}${sec.buildId ? ' · build-id ' + sec.buildId.slice(0, 16) + '…' : ''}`, basic:'Datos que el compilador dejó en el binario.', eli5:'La etiqueta del taller: qué máquinas lo fabricaron.', desc:`${sec.comment ? '.comment: ' + sec.comment + '\n' : ''}${sec.buildId ? 'build-id: ' + sec.buildId + '\n' : ''}${sec.go ? 'Binario Go (los binarios Go son grandes y estáticos por diseño: eso NO es señal de empaquetado). ' : ''}${sec.rust ? 'Binario Rust. ' : ''}Sirve para agrupar muestras; puede estar ausente o falsificado.` }); }
  if(deep && deep.textrel) F.push({ sev:'low', id:'file.elf_textrel', confidence:0.7, evidence:{ state:'detected' }, title:'Relocaciones en el segmento de código (TEXTREL)', basic:'El cargador debe modificar el código para ajustarlo en memoria.', eli5:'El programa necesita «parchearse» al arrancar: poco habitual y menos seguro.', desc:'DT_TEXTREL / DF_TEXTREL: obliga a que el código sea escribible durante la carga; incompatible con las mitigaciones modernas. Frecuente en binarios antiguos o compilados sin -fPIC.' });
  return F;
}
const MACHO_STD_DYLD = /^\/usr\/lib\/dyld$/;
function buildMachOAuditFindings(thin, archLabel){
  const F = []; if(!thin || thin.state === 'unavailable') return F; const prefix = archLabel ? `[${archLabel}] ` : '';
  if(thin.dylinker && !MACHO_STD_DYLD.test(thin.dylinker)) F.push({ sev: /^(\/tmp|\/private\/tmp|\/var|\/Users\/|\.|[^/])/.test(thin.dylinker) ? 'med' : 'low', dim:'threat', id:'ipa.macho_dylinker_nonstandard', confidence:0.7, evidenceGroup:'macho.loader:' + (archLabel || 'thin'), evidence:{ state:'detected', arch:archLabel || null, dylinker:thin.dylinker }, title:`${prefix}Cargador dinámico no estándar: ${thin.dylinker}`, basic:'El binario pide un enlazador dinámico distinto de /usr/lib/dyld.', eli5:'En vez del encendedor oficial de macOS usa otro propio.', desc:`LC_LOAD_DYLINKER = ${thin.dylinker}. En macOS e iOS legítimos siempre es /usr/lib/dyld; una ruta distinta es muy atípica.` });
  const secs = thin.sectionNames || []; const has = (seg, sec) => secs.some(s => s[0] === seg && s[1] === sec);
  if(has('__DATA', '__interpose') || has('__DATA_CONST', '__interpose')) F.push({ sev:'med', dim:'threat', id:'ipa.macho_interpose', confidence:0.7, evidenceGroup:'macho.loader:' + (archLabel || 'thin'), evidence:{ state:'detected', arch:archLabel || null }, title:`${prefix}Sección __interpose: el binario sustituye funciones de otras bibliotecas`, basic:'Contiene una tabla para interceptar llamadas a funciones del sistema.', eli5:'Cambia el número de teléfono de ciertas funciones para que las llamadas lleguen a él primero.', desc:'__DATA,__interpose se usa para «hooking» de funciones (herramientas de depuración, de seguridad y también malware/inyectores). Indicador, no veredicto.' });
  if(has('__RESTRICT', '__restrict')) F.push({ sev:'low', id:'ipa.macho_restrict_segment', confidence:0.6, evidenceGroup:'macho.loader:' + (archLabel || 'thin'), evidence:{ state:'detected', arch:archLabel || null }, title:`${prefix}Segmento __RESTRICT: ignora variables DYLD_* de inyección`, basic:'El binario se protege contra la inyección de bibliotecas por variables de entorno.', eli5:'Se pone un candado contra quien intente colarle bibliotecas desde fuera.', desc:'Lo usan aplicaciones endurecidas y también malware que quiere dificultar su análisis. Indicador débil.' });
  const inits = secs.filter(s => s[1] === '__mod_init_func' || s[1] === '__init_offsets'); if(inits.length) F.push({ sev:'low', id:'ipa.macho_init_functions', confidence:0.4, evidenceGroup:'macho.loader:' + (archLabel || 'thin'), evidence:{ state:'detected', arch:archLabel || null, sections:inits.length }, title:`${prefix}Funciones de inicialización que se ejecutan antes de main`, basic:'El binario declara código que corre antes de su punto de entrada.', eli5:'Instrucciones que se ejecutan antes de que empiece el programa.', desc:'Normales en C++/Objective-C (constructores estáticos); un analizador que empieza en main las pasaría por alto.' });
  return F;
}

function parseElf(bytes){
  if(bytes.length < 20) return null;
  const is64 = bytes[4] === 2;
  const little = bytes[5] === 1;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const eType = dv.getUint16(16, little);
  const eMachine = dv.getUint16(18, little);
  const typeNames = { 1:'Objeto reubicable (.o)', 2:'Ejecutable', 3:'Compartido/PIE (.so o ejecutable independiente de posición)', 4:'Volcado de núcleo (core dump)' };
  const machineNames = { 0x03:'x86 (32-bit)', 0x3E:'x86-64', 0x28:'ARM', 0xB7:'ARM64', 0x08:'MIPS' };
  return { is64, eType, typeName: typeNames[eType]||`tipo ${eType}`, eMachine, machineName: machineNames[eMachine]||`0x${eMachine.toString(16)}` };
}

/* =========================================================================
   v206 FASE 2 — ELF PROFUNDO: cabecera completa, program headers (PT_INTERP, PT_LOAD, PT_GNU_STACK, PT_GNU_RELRO),
   sección dinámica (DT_NEEDED, SONAME, RPATH, RUNPATH, BIND_NOW, FLAGS/FLAGS_1) y símbolos dinámicos (imports/exports)
   vía section headers cuando existen. Todo con límites y comprobación de rangos; nada se ejecuta ni se carga.
   Endurecimiento determinado SOLO cuando la estructura lo permite; si no, se declara «no determinable».
   ========================================================================= */
const ELF_LIMITS = Object.freeze({ maxPhdrs: 256, maxShdrs: 512, maxDynEntries: 2048, maxSymbols: 20000, maxNeeded: 256 });
const ELF_SENSITIVE_IMPORTS = {
  process_exec:  ['execve','execv','execvp','execl','execlp','system','popen','posix_spawn','fork','vfork','clone'],
  debug_inject:  ['ptrace','process_vm_writev','process_vm_readv','dlopen','dlsym','mprotect','mmap'],
  network:       ['socket','connect','bind','listen','accept','sendto','recvfrom','getaddrinfo','gethostbyname'],
  privilege:     ['setuid','setgid','seteuid','setreuid','setresuid','capset','chroot','unshare','setns'],
  persistence_fs:['chmod','chown','symlink','rename','unlink'],
};
function parseElfDeep(bytes){
  const out = { state:'parsed', anomalies:[], class:null, endian:null, type:null, machine:null, osabi:null, interp:null, hasProgramHeaders:false, loads:[], stack:{ present:false, exec:null }, relro:{ present:false }, dynamic:{ present:false }, needed:[], soname:null, rpath:null, runpath:null, bindNow:false, flags1:0, pie:null, sections:{ present:false, count:0, stripped:null }, dynsym:{ available:false, imports:[], exports:[], total:0 }, hasSymtab:false };
  if(bytes.length < 52 || !(bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46)){ out.state = 'unavailable'; out.anomalies.push('cabecera_elf_invalida'); return out; }
  const is64 = bytes[4] === 2, little = bytes[5] === 1; if(bytes[4] !== 1 && bytes[4] !== 2){ out.state = 'unavailable'; out.anomalies.push('clase_elf_desconocida'); return out; }
  if(bytes[5] !== 1 && bytes[5] !== 2){ out.state = 'unavailable'; out.anomalies.push('endianness_desconocida'); return out; }
  out.class = is64 ? 64 : 32; out.endian = little ? 'little' : 'big'; out.osabi = bytes[7];
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); const u16 = o => dv.getUint16(o, little), u32 = o => dv.getUint32(o, little); const uA = o => is64 ? Number(dv.getBigUint64(o, little)) : dv.getUint32(o, little);
  if(bytes.length < (is64 ? 64 : 52)){ out.state = 'unavailable'; out.anomalies.push('cabecera_truncada'); return out; }
  out.type = u16(16); out.machine = u16(18);
  const phoff = uA(is64 ? 32 : 28), shoff = uA(is64 ? 40 : 32); const phentsize = u16(is64 ? 54 : 42), phnum = u16(is64 ? 56 : 44), shentsize = u16(is64 ? 58 : 46), shnum = u16(is64 ? 60 : 48), shstrndx = u16(is64 ? 62 : 50);
  out.entry = uA(is64 ? 24 : 24);
  // ---- program headers ----
  const ph = []; const expectedPh = is64 ? 56 : 32;
  if(phnum > 0 && phoff > 0){
    if(phentsize !== expectedPh) out.anomalies.push('phentsize_inesperado'); else if(phnum > ELF_LIMITS.maxPhdrs){ out.anomalies.push('demasiados_program_headers'); out.state = 'partial'; }
    else if(phoff + phnum * phentsize > bytes.length){ out.anomalies.push('program_headers_fuera_del_archivo'); out.state = 'partial'; }
    else{ out.hasProgramHeaders = true;
      for(let i = 0; i < phnum; i++){ const p = phoff + i * phentsize; const type = u32(p);
        const e = is64 ? { type, flags: u32(p + 4), offset: uA(p + 8), vaddr: uA(p + 16), filesz: uA(p + 32), memsz: uA(p + 40) } : { type, offset: u32(p + 4), vaddr: u32(p + 8), filesz: u32(p + 16), memsz: u32(p + 20), flags: u32(p + 24) };
        ph.push(e); }
    }
  }
  for(const e of ph){
    if(e.type === 3 && e.offset < bytes.length){ out.interp = peReadCStr(bytes, e.offset, Math.min(e.filesz || 256, 512)); }
    else if(e.type === 1) out.loads.push({ vaddr: e.vaddr, offset: e.offset, filesz: e.filesz, memsz: e.memsz, r: !!(e.flags & 4), w: !!(e.flags & 2), x: !!(e.flags & 1) });
    else if(e.type === 0x6474e551){ out.stack = { present:true, exec: !!(e.flags & 1) }; }
    else if(e.type === 0x6474e552){ out.relro = { present:true }; }
    else if(e.type === 2){ out.dynamic = { present:true, offset: e.offset, size: e.filesz, vaddr: e.vaddr }; }
  }
  const v2o = va => { for(const l of out.loads){ if(va >= l.vaddr && va < l.vaddr + l.filesz) return l.offset + (va - l.vaddr); } return -1; };
  // ---- dynamic ----
  if(out.dynamic.present){
    const entSize = is64 ? 16 : 8; const dOff = out.dynamic.offset; const maxN = Math.min(ELF_LIMITS.maxDynEntries, Math.floor(out.dynamic.size / entSize));
    if(dOff + entSize > bytes.length) out.anomalies.push('dynamic_fuera_del_archivo');
    else { let strtab = 0, neededOffs = [], sonameOff = null, rpathOff = null, runpathOff = null;
      for(let i = 0; i < maxN; i++){ const p = dOff + i * entSize; if(p + entSize > bytes.length){ out.anomalies.push('dynamic_truncada'); break; }
        const tag = is64 ? Number(dv.getBigInt64(p, little)) : dv.getInt32(p, little); const val = uA(p + (is64 ? 8 : 4)); if(tag === 0) break;
        if(tag === 1 && neededOffs.length < ELF_LIMITS.maxNeeded) neededOffs.push(val); else if(tag === 5) strtab = val; else if(tag === 14) sonameOff = val; else if(tag === 15) rpathOff = val; else if(tag === 29) runpathOff = val;
        else if(tag === 24) out.bindNow = true; else if(tag === 22) out.textrel = true; else if(tag === 30 && (val & 0x8)) out.bindNow = true; else if(tag === 30 && (val & 0x4)) out.textrel = true; else if(tag === 0x6ffffffb){ out.flags1 = val; if(val & 0x1) out.bindNow = true; } }
      const so = v2o(strtab); const rd = off => (so >= 0 ? peReadCStr(bytes, so + off, 512) : null);
      if(strtab && so < 0) out.anomalies.push('strtab_fuera_de_PT_LOAD'); else if(so >= 0){ out.needed = neededOffs.map(rd).filter(x => x !== null); out.soname = sonameOff !== null ? rd(sonameOff) : null; out.rpath = rpathOff !== null ? rd(rpathOff) : null; out.runpath = runpathOff !== null ? rd(runpathOff) : null; }
    }
  }
  // ---- PIE ----
  if(out.type === 3) out.pie = out.interp ? true : ((out.flags1 & 0x08000000) ? true : null); else if(out.type === 2) out.pie = false;
  // ---- section headers / símbolos ----
  if(shnum > 0 && shoff > 0 && shentsize >= (is64 ? 64 : 40) && shnum <= ELF_LIMITS.maxShdrs && shoff + shnum * shentsize <= bytes.length){
    out.sections = { present:true, count: shnum, stripped: null }; const sh = []; for(let i = 0; i < shnum; i++){ const p = shoff + i * shentsize;
      sh.push(is64 ? { type: u32(p + 4), offset: uA(p + 24), size: uA(p + 32), link: u32(p + 40), entsize: uA(p + 56) } : { type: u32(p + 4), offset: u32(p + 16), size: u32(p + 20), link: u32(p + 24), entsize: u32(p + 36) }); }
    out.hasSymtab = sh.some(s => s.type === 2); out.sections.stripped = !out.hasSymtab;
    const dynsym = sh.find(s => s.type === 11);
    if(dynsym && dynsym.entsize >= (is64 ? 24 : 16) && dynsym.offset + dynsym.size <= bytes.length && sh[dynsym.link]){
      const str = sh[dynsym.link]; const n = Math.min(ELF_LIMITS.maxSymbols, Math.floor(dynsym.size / dynsym.entsize)); out.dynsym.available = true; out.dynsym.total = n;
      for(let i = 1; i < n; i++){ const p = dynsym.offset + i * dynsym.entsize; const nameIdx = u32(p); const shndx = u16(p + (is64 ? 6 : 14)); const info = bytes[p + (is64 ? 4 : 12)];
        const nm = (str.offset + nameIdx < bytes.length) ? peReadCStr(bytes, str.offset + nameIdx, 256) : null; if(!nm) continue;
        if(shndx === 0) out.dynsym.imports.push(nm); else if((info >> 4) !== 0) out.dynsym.exports.push(nm); }
    }
  } else if(shnum === 0 || shoff === 0){ out.sections = { present:false, count:0, stripped:null }; }
  else out.anomalies.push('section_headers_no_legibles');
  return out;
}
const ELF_MACHINE_NAMES = { 0x03:'x86', 0x3E:'x86-64', 0x28:'ARM', 0xB7:'AArch64', 0x08:'MIPS', 0xF3:'RISC-V', 0x15:'PowerPC64', 0x14:'PowerPC', 0x2B:'SPARC v9' };
function classifyElfRunpath(entry){
  if(!entry) return null; const parts = entry.split(':').filter(Boolean); const bad = [];
  for(const p of parts){ const base = p.replace(/^\$ORIGIN|^\$\{ORIGIN\}/, '');
    if(/^(\/tmp|\/var\/tmp|\/dev\/shm|\/home\/|\/Users\/|\/mnt\/|\/media\/)/.test(p)) bad.push([p, 'ubicación escribible por el usuario o temporal']);
    else if(p === '.' || p === '' || p === '..' || /^\.\.?\//.test(p)) bad.push([p, 'ruta relativa al directorio de trabajo (se resuelve donde se ejecute)']);
    else if(/\$ORIGIN|\$\{ORIGIN\}/.test(p) && /\.\.\//.test(base)) bad.push([p, '$ORIGIN con salto a directorios superiores']);
    else if(/^\/(?!usr\/|lib|opt\/|app\/|nix\/|snap\/|opt$)/.test(p) && !/^\//.test(base === p ? '' : '')) { /* otras absolutas: se listan como informativas abajo */ } }
  return { parts, suspicious: bad };
}
function buildElfDeepFindings(elf, deep){
  const F = []; const arch = ELF_MACHINE_NAMES[deep.machine] || ('0x' + (deep.machine || 0).toString(16));
  if(deep.state === 'unavailable'){ F.push({ sev:'low', id:'file.elf_deep_unavailable', confidence:1, evidence:{ state:'unavailable', anomalies:deep.anomalies }, title:'Estructura ELF no interpretable en profundidad', desc:'Motivos: ' + deep.anomalies.join(', ') + '. No equivale a «sin hallazgos».' }); return F; }
  if(deep.anomalies.length) F.push({ sev:'low', id:'file.elf_partial', confidence:1, evidence:{ state:'partial', anomalies:deep.anomalies }, title:'Análisis ELF parcial: estructura con anomalías', desc:'Anomalías: ' + deep.anomalies.join(', ') + '. Los resultados de endurecimiento pueden estar incompletos.' });
  F.push({ sev:'ok', id:'file.elf_structure', confidence:1, evidence:{ state:'parsed', class:deep.class, endian:deep.endian, machine:arch, type:deep.type, interp:deep.interp, loads:deep.loads.length, hasProgramHeaders:deep.hasProgramHeaders }, title:`ELF${deep.class} ${deep.endian === 'little' ? 'little' : 'big'}-endian, ${arch}${deep.interp ? ', intérprete ' + deep.interp : ''}`,
    desc:`Segmentos PT_LOAD: ${deep.loads.length}${deep.loads.length ? ' (' + deep.loads.map(l => (l.r ? 'R' : '-') + (l.w ? 'W' : '-') + (l.x ? 'X' : '-')).join(', ') + ')' : ''}. Secciones: ${deep.sections.present ? deep.sections.count : 'no hay section headers (normal en binarios muy optimizados o manipulados)'}.` });
  // --- hardening (determinable solo con program headers) ---
  if(deep.hasProgramHeaders && deep.type !== 1){
    const nx = deep.stack.present ? !deep.stack.exec : null; const relro = deep.relro.present ? (deep.bindNow ? 'full' : 'partial') : 'none';
    const issues = []; if(nx === false) issues.push('pila ejecutable (PT_GNU_STACK con X)'); if(nx === null) issues.push('NX no determinable (sin PT_GNU_STACK: el kernel asume pila ejecutable en x86)'); if(relro === 'none') issues.push('sin RELRO'); else if(relro === 'partial') issues.push('RELRO parcial (sin BIND_NOW)'); if(deep.pie === false) issues.push('no es PIE (dirección base fija)');
    const wxLoad = deep.loads.filter(l => l.w && l.x);
    F.push({ sev: (nx === false) ? 'med' : (issues.length ? 'low' : 'ok'), dim:'authenticity', id:'file.elf_hardening', confidence:0.9, evidenceGroup:'elf.hardening', evidence:{ state:'parsed', nx, relro, bind_now: deep.bindNow, pie: deep.pie, stack_present: deep.stack.present, wx_load_segments: wxLoad.length },
      title: issues.length ? `Endurecimiento ELF: ${issues.length} punto(s) a revisar` : 'Endurecimiento ELF: NX, RELRO completo y PIE', basic: issues.length ? 'Al binario le faltan protecciones modernas o no se pueden determinar.' : 'El binario declara las protecciones modernas habituales.', eli5:'Son los cinturones de seguridad del programa: que falten no lo hace malicioso; solo lo hace más fácil de atacar si tuviera un fallo.',
      desc:`NX: ${nx === null ? 'no determinable' : (nx ? 'sí' : 'NO')} · RELRO: ${relro} · BIND_NOW: ${deep.bindNow ? 'sí' : 'no'} · PIE: ${deep.pie === null ? 'no determinable' : (deep.pie ? 'sí' : 'no')}.${issues.length ? ' A revisar: ' + issues.join('; ') + '.' : ''}${wxLoad.length ? ' Hay segmento(s) PT_LOAD escribibles y ejecutables a la vez.' : ''} Es lo que declaran las cabeceras; software antiguo o compilado sin esas opciones es común.` });
    if(wxLoad.length) F.push({ sev:'med', dim:'threat', id:'file.elf_load_wx', confidence:0.7, evidenceGroup:'elf.hardening', evidence:{ state:'detected', segments: wxLoad.length }, title:'Segmento(s) cargables escribibles y ejecutables a la vez', basic:'Hay memoria que se puede modificar y ejecutar a la vez.', eli5:'Una zona donde se puede escribir y luego ejecutar lo escrito: típica de empaquetadores y de código que se reescribe, pero también de ciertos compiladores/JIT.', desc:'Permisos W+X en un PT_LOAD. Indicador, no veredicto.' });
  } else if(deep.type !== 1) F.push({ sev:'low', id:'file.elf_hardening_unavailable', confidence:1, evidence:{ state:'unavailable' }, title:'Endurecimiento ELF no determinable (sin program headers legibles)', desc:'Sin program headers no se pueden determinar NX, RELRO ni PIE. No equivale a «seguro».' });
  // --- dependencias ---
  if(deep.dynamic.present){
    if(deep.needed.length || deep.soname) F.push({ sev:'ok', id:'file.elf_dependencies', confidence:1, evidence:{ state:'parsed', needed: deep.needed.slice(0, 60), soname: deep.soname }, title:`Dependencias dinámicas: ${deep.needed.length} biblioteca(s)${deep.soname ? ' · SONAME ' + deep.soname : ''}`, desc:deep.needed.join('\n') + '\nDT_NEEDED leídos de la sección dinámica. Vigía no comprueba que existan en el sistema.' });
    const odd = deep.needed.filter(n => n.includes('/')); if(odd.length) F.push({ sev: odd.some(n => /^(\/tmp|\/var\/tmp|\/dev\/shm|\/home\/)/.test(n)) ? 'med' : 'low', dim:'threat', id:'file.elf_needed_absolute_path', confidence:0.8, evidenceGroup:'elf.dependencies', evidence:{ state:'detected', paths: odd.slice(0, 20) }, title:`Dependencia(s) por ruta absoluta o relativa: ${odd.slice(0, 3).join(', ')}`, basic:'El programa pide cargar una biblioteca concreta por su ruta, no por nombre.', eli5:'En vez de pedir «la librería X» al sistema, señala una ruta exacta: a veces es legítimo (software propietario) y a veces sirve para cargar una versión manipulada.', desc:`Rutas: ${odd.join(', ')}. Las librerías legítimas también pueden enlazarse así; solo se destaca cuando la ruta es temporal o de usuario.` });
    for(const [kind, val] of [['RPATH', deep.rpath], ['RUNPATH', deep.runpath]]){ if(!val) continue; const c = classifyElfRunpath(val);
      F.push({ sev: c.suspicious.length ? (c.suspicious.some(x => /temporal|escribible/.test(x[1])) ? 'med' : 'low') : 'ok', dim:'threat', id:'file.elf_' + kind.toLowerCase(), confidence:0.8, evidenceGroup:'elf.dependencies', evidence:{ state:'detected', kind, value: val, suspicious: c.suspicious.map(x => x[0]) },
        title: c.suspicious.length ? `${kind} con ruta(s) a revisar: ${c.suspicious.map(x => x[0]).slice(0, 3).join(', ')}` : `${kind}: ${val}`, basic:`El binario indica dónde buscar sus bibliotecas (${kind}).`, eli5:'Dice «busca tus herramientas primero en estas carpetas»: si una es escribible por cualquiera, alguien podría dejar allí una versión falsa.',
        desc:`${kind} = ${val}. ${c.suspicious.length ? 'A revisar: ' + c.suspicious.map(x => x[0] + ' (' + x[1] + ')').join('; ') + '.' : 'Rutas habituales ($ORIGIN y directorios del sistema).'} ${kind === 'RPATH' ? 'DT_RPATH está obsoleto y tiene prioridad sobre LD_LIBRARY_PATH.' : ''} No se marca como malicioso por sí solo.` }); }
  }
  // --- símbolos dinámicos ---
  if(deep.dynsym.available){ const imp = new Set(deep.dynsym.imports); const cats = {};
    for(const [c, list] of Object.entries(ELF_SENSITIVE_IMPORTS)){ const hit = list.filter(a => imp.has(a)); if(hit.length) cats[c] = hit; }
    F.push({ sev:'ok', id:'file.elf_dynsyms', confidence:1, evidence:{ state:'parsed', imports: deep.dynsym.imports.length, exports: deep.dynsym.exports.length }, title:`Símbolos dinámicos: ${deep.dynsym.imports.length} importado(s), ${deep.dynsym.exports.length} exportado(s)`, desc:'Importados (muestra): ' + deep.dynsym.imports.slice(0, 25).join(', ') + (deep.dynsym.imports.length > 25 ? '…' : '') + (deep.dynsym.exports.length ? '\nExportados (muestra): ' + deep.dynsym.exports.slice(0, 15).join(', ') : '') });
    const labels = { process_exec:'ejecución/creación de procesos', debug_inject:'carga dinámica / memoria / depuración', network:'red', privilege:'privilegios', persistence_fs:'modificación de ficheros' }; const sevs = { process_exec:'low', debug_inject:'low', network:'low', privilege:'low', persistence_fs:'ok' };
    for(const [c, hit] of Object.entries(cats)) F.push({ sev: sevs[c], dim:'threat', id:'file.elf_import_' + c, confidence:0.6, evidenceGroup:'elf.imports.' + c, evidence:{ state:'detected', category:c, symbols:hit, layer:'dynamic_symbol_import', potential_use:true }, title:`Import dinámico de ${labels[c]}: ${hit.slice(0, 4).join(', ')}`, basic:`El binario declara importar ${hit.length} símbolo(s) de la categoría «${labels[c]}».`, eli5:'Ver una herramienta en la lista de la compra indica que el programa PUEDE usarla, no que lo haga.', desc:`Símbolos importados (tabla dinámica): ${hit.join(', ')}. Uso POTENCIAL: casi todas las aplicaciones legítimas importan algunos; no se concluye que se usen con fines dañinos.` });
    if(imp.has('ptrace') && (imp.has('execve') || imp.has('fork')) ) F.push({ sev:'low', id:'file.elf_ptrace_exec_combo', confidence:0.5, evidenceGroup:'elf.imports.debug_inject', evidence:{ state:'detected' }, title:'Combinación ptrace + creación de procesos', desc:'Típica de depuradores y herramientas de análisis, pero también de inyectores. Indicador, no veredicto.' });
  } else if(deep.sections.present === false && deep.hasProgramHeaders) F.push({ sev:'low', id:'file.elf_symbols_unavailable', confidence:1, evidence:{ state:'unavailable', reason:'no_section_headers' }, title:'Símbolos dinámicos no disponibles (sin section headers)', desc:'Los section headers no están o no son legibles; Vigía no reconstruye los símbolos desde DT_SYMTAB/DT_HASH. No equivale a «sin imports».' });
  if(deep.sections.present && deep.sections.stripped === false) F.push({ sev:'ok', id:'file.elf_not_stripped', confidence:0.9, evidence:{ state:'detected' }, title:'Binario con tabla de símbolos completa (no stripped)', desc:'Incluye .symtab: facilita el análisis y suele indicar compilación sin optimizar el tamaño.' });
  return F;
}

/* Patrones de riesgo para scripts en texto plano, por familia de lenguaje */
const SCRIPT_PATTERN_GROUPS = {
  powershell: [
    { id:'script.ps_encoded_command', confidence:0.9, re:/-enc(odedcommand)?\b/i, sev:'high', title:'Comando codificado en Base64 (-EncodedCommand)', basic:'El script ejecuta un comando que está oculto, codificado para que no se pueda leer directamente.', eli5:'Es como una instrucción escrita en un código secreto: el ordenador sabe descifrarla y ejecutarla, pero una persona que la mire no puede saber qué hace a simple vista.', desc:'Ejecutar comandos codificados en Base64 es la técnica de ofuscación más común en PowerShell malicioso, precisamente para dificultar este tipo de análisis de texto.' },
    { id:'script.ps_invoke_expression', confidence:0.85, re:/iex\s*\(|invoke-expression/i, sev:'high', title:'Uso de Invoke-Expression / IEX', basic:'El script puede ejecutar como código cualquier texto que reciba, a menudo descargado de internet en el momento.', eli5:'Es como leer en voz alta lo primero que encuentres en un papel sin saber de antemano lo que dice — si el papel trae instrucciones peligrosas, se ejecutan igualmente.', desc:'Ejecuta como código cualquier cadena de texto que reciba, habitualmente descargada de internet. Es la forma más común de "descargar y ejecutar" en PowerShell.' },
    { id:'script.ps_remote_download', confidence:0.85, re:/downloadstring|downloadfile|net\.webclient|invoke-webrequest|start-bitstransfer/i, sev:'high', title:'Descarga de contenido remoto', basic:'El script descarga contenido de internet, normalmente para ejecutarlo justo después.', eli5:'Es como pedir un paquete a un desconocido y abrirlo sin comprobar qué trae dentro antes de usarlo.', desc:'El script descarga contenido de internet, a menudo para ejecutarlo a continuación con IEX.' },
    { id:'script.ps_hidden_window', confidence:0.9, re:/-windowstyle\s+hidden|-w\s+hidden/i, sev:'high', title:'Ejecución con ventana oculta', basic:'El script se ejecuta sin mostrar ninguna ventana, para que no te des cuenta de que está corriendo.', eli5:'Es como alguien que entra en una habitación y apaga la luz para que nadie note que está ahí — un programa legítimo normalmente no necesita esconderse así.', desc:'Oculta la ventana de PowerShell al usuario. No tiene ningún propósito legítimo habitual fuera de tareas de automatización de sistema controladas.' },
    { id:'script.ps_execution_policy_bypass', confidence:0.9, re:/-executionpolicy\s+bypass|-ep\s+bypass/i, sev:'high', title:'Omisión de la política de ejecución', basic:'El script se salta a propósito una protección de Windows que evita ejecutar código no verificado.', eli5:'Es como forzar una cerradura de seguridad diseñada para impedir precisamente que se ejecuten scripts sin comprobar antes — saltársela a propósito es una señal de alarma.', desc:'Se salta deliberadamente la protección que impide ejecutar scripts no firmados.' },
    { id:'script.ps_base64_decode', confidence:0.6, re:/frombase64string/i, sev:'med', title:'Decodificación de Base64', basic:'El script decodifica un texto cifrado para revelar su contenido real justo antes de usarlo.', eli5:'Es como desenvolver un paquete disfrazado justo antes de usarlo — no es peligroso por sí solo, pero combinado con descargas o ejecución automática es un patrón habitual de ocultar código dañino.', desc:'Puede ser legítimo, pero combinado con descargas o IEX es un patrón claro de payload ofuscado.' },
  ],
  batch: [
    { id:'script.bat_powershell_encoded', confidence:0.9, re:/powershell(\.exe)?\s+.*-enc/i, sev:'high', title:'Batch que lanza PowerShell codificado', basic:'Este archivo simple en realidad lanza un comando de PowerShell oculto y codificado.', eli5:'Es como una nota corta que en realidad es la llave para activar otra instrucción mucho más compleja y oculta detrás de ella — un patrón muy típico de programas maliciosos sencillos que abren la puerta a algo mayor.', desc:'Patrón muy común de droppers: un .bat simple que invoca un comando PowerShell ofuscado en Base64.' },
    { id:'script.bat_certutil_abuse', confidence:0.85, re:/certutil.*-decode|certutil.*-urlcache/i, sev:'high', title:'Abuso de certutil.exe', basic:'Usa una herramienta legítima de Windows de forma poco habitual, para descargar o decodificar archivos.', eli5:'Es como usar la llave maestra del portero, pensada para otra cosa, para colarse por una puerta trasera que nadie vigila — la herramienta en sí es de confianza, pero este uso concreto no lo es.', desc:'certutil es una utilidad legítima de Windows reutilizada para descargar o decodificar archivos ("living off the land"), evadiendo así muchas listas de aplicaciones permitidas.' },
    { id:'script.bat_bitsadmin', confidence:0.8, re:/bitsadmin/i, sev:'high', title:'Uso de bitsadmin para transferencias', basic:'Usa una herramienta de Windows para descargar archivos de forma discreta.', eli5:'Es otra "llave maestra" del sistema, legítima, pero muy usada para traer archivos de internet sin que salte ninguna alarma habitual.', desc:'Otra utilidad legítima de Windows frecuentemente abusada para descargar payloads de forma sigilosa.' },
    { id:'script.bat_mshta', confidence:0.8, re:/mshta/i, sev:'high', title:'Uso de mshta.exe', basic:'Usa una herramienta de Windows para ejecutar código de tipo web de forma poco habitual.', eli5:'Es una puerta trasera clásica: una herramienta de Windows pensada para otra cosa, pero muy usada para ejecutar código sin pasar por las protecciones normales del navegador.', desc:'Ejecuta aplicaciones HTA, una vía clásica para ejecutar VBScript/JScript arbitrario evadiendo restricciones del navegador.' },
    { id:'script.bat_regsvr32_squiblydoo', confidence:0.85, re:/regsvr32.*\/i:https?:/i, sev:'high', title:'regsvr32 con carga remota ("Squiblydoo")', basic:'Usa una herramienta de Windows para descargar y ejecutar código directamente desde internet.', eli5:'Es una técnica conocida para colarse usando una herramienta oficial y de confianza de Windows como tapadera, evitando así las listas de programas permitidos.', desc:'Técnica conocida para ejecutar código remoto usando una utilidad de Windows firmada, evadiendo listas de aplicaciones permitidas.' },
  ],
  vbs: [
    { id:'script.vbs_wscript_shell', confidence:0.9, re:/createobject\s*\(\s*["']wscript\.shell["']/i, sev:'high', title:'Creación de WScript.Shell', basic:'El script puede ejecutar comandos directamente en tu sistema operativo.', eli5:'Es como darle a un script el mando a distancia completo de tu ordenador, con capacidad de teclear comandos por su cuenta.', desc:'Permite ejecutar comandos del sistema operativo desde el script.' },
    { id:'script.vbs_adodb_stream', confidence:0.85, re:/adodb\.stream/i, sev:'high', title:'Uso de ADODB.Stream', basic:'El script puede escribir archivos nuevos en tu disco, a menudo contenido descargado o descifrado.', eli5:'Es la herramienta que usaría el script para "materializar" en el disco algo que trae escondido u oculto — el paso típico antes de instalar algo adicional.', desc:'Se usa habitualmente para escribir en disco contenido descargado o decodificado desde Base64, un paso típico para soltar un payload adicional.' },
    { id:'script.vbs_run_call', confidence:0.6, re:/\.run\s*\(/i, sev:'med', title:'Llamada a .Run(', basic:'El script ejecuta otro programa o comando.', eli5:'Es el botón de "ejecutar" apretado desde dentro del propio script, sin que tú lo pulses directamente.', desc:'Ejecuta un programa o comando externo.' },
    { id:'script.vbs_char_obfuscation', confidence:0.6, re:/chr\(\d+\)\s*&|chrw\(/i, sev:'med', title:'Construcción de cadenas carácter a carácter', basic:'El texto del script está construido letra a letra de forma artificial, para que no se pueda leer directamente.', eli5:'Es como escribir una palabra prohibida deletreándola con números de página de un diccionario en vez de escribirla tal cual — un truco para que un buscador de texto no la reconozca a simple vista.', desc:'Técnica de ofuscación habitual para ocultar palabras clave (URLs, comandos) de un escaneo de texto simple.' },
  ],
  jscript: [
    { id:'script.js_activex_wscript_shell', confidence:0.9, re:/activexobject\s*\(\s*["']wscript\.shell["']/i, sev:'high', title:'ActiveXObject("WScript.Shell")', basic:'El script puede ejecutar comandos directamente en tu sistema operativo.', eli5:'Es como darle a un script el mando a distancia completo de tu ordenador, con capacidad de teclear comandos por su cuenta.', desc:'Permite ejecutar comandos del sistema operativo desde JScript.' },
    { id:'script.js_eval', confidence:0.55, re:/eval\s*\(/i, sev:'med', title:'Uso de eval()', basic:'El script ejecuta como código cualquier texto que reciba, sin saber de antemano qué es.', eli5:'Es como leer en voz alta lo primero que encuentres en un papel sin saber de antemano lo que dice — muy usado para desenmascarar y ejecutar código escondido en el momento.', desc:'Ejecuta como código cualquier cadena, una técnica habitual para desofuscar y correr un payload en tiempo de ejecución.' },
    { id:'script.js_unescape', confidence:0.6, re:/unescape\s*\(/i, sev:'med', title:'Uso de unescape()', basic:'El script convierte texto codificado en su forma original justo antes de usarlo.', eli5:'Es como desenvolver un paquete disfrazado justo antes de usarlo — habitual en scripts que esconden su verdadero contenido hasta el último momento.', desc:'Frecuente en cadenas de desofuscación de shellcode o payloads codificados en JScript/HTA.' },
  ],
  shell: [
    { id:'script.sh_curl_pipe_bash', confidence:0.75, re:/curl[^\n]*\|\s*(sh|bash)|wget[^\n]*\|\s*(sh|bash)/i, sev:'high', title:'Descarga y ejecución directa ("curl | bash")', basic:'El script descarga otro script de internet y lo ejecuta de inmediato, sin que nadie lo revise antes.', eli5:'Es como aceptar y comerte al momento lo que trae un repartidor desconocido, sin abrir el paquete para comprobar qué es primero — se usa tanto en instaladores legítimos como en malware.', desc:'Descarga un script de internet y lo ejecuta inmediatamente sin que nadie lo revise antes. Muy usado tanto en instaladores legítimos como en malware.' },
    { id:'script.sh_base64_decode', confidence:0.5, re:base64 => false, re2:/base64\s+-d|base64\s+--decode/i, sev:'med', title:'Decodificación de Base64', basic:'El script decodifica un texto cifrado para revelar su contenido real.', eli5:'Es como desenvolver un paquete disfrazado — puede ocultar un comando o contenido adicional que solo se revela en ese momento.', desc:'Puede ocultar un payload o comando adicional.' },
    { id:'script.sh_dev_tcp', confidence:0.85, re:/\/dev\/tcp\//i, sev:'high', title:'Uso de /dev/tcp (posible shell reversa de Bash)', basic:'El script puede abrir una conexión de red directa hacia otro ordenador, sin usar herramientas normales.', eli5:'Es como si el script tendiera un cable directo hacia otra casa para que alguien pueda controlar la tuya desde fuera — una técnica muy asociada a tomar el control remoto de un equipo.', desc:'Técnica nativa de Bash para abrir conexiones de red sin depender de netcat; muy usada en shells reversas.' },
    { id:'script.sh_netcat_exec', confidence:0.85, re:/nc\s+-e|ncat\s+-e/i, sev:'high', title:'Netcat con ejecución (-e)', basic:'El script conecta un intérprete de comandos de tu sistema con un ordenador remoto.', eli5:'Es como dejar un micrófono y un altavoz conectados a una casa desconocida: quien esté al otro lado puede hablar comandos y tu sistema los obedece.', desc:'Patrón clásico de shell reversa: conecta un intérprete de comandos a un host remoto.' },
    { id:'script.sh_chmod_exec', confidence:0.6, re:/chmod\s+\+x[^\n]*&&[^\n]*\.\//i, sev:'med', title:'Otorga permisos de ejecución y ejecuta inmediatamente', basic:'El script hace que otro archivo sea ejecutable y lo lanza en el mismo paso.', eli5:'Es como desenvolver algo y ponerlo en marcha en el mismo gesto, sin dejar tiempo a que nadie lo revise por el camino — patrón típico de instaladores automáticos de contenido adicional.', desc:'Patrón típico de instaladores automáticos de payloads.' },
  ],
  python: [
    { id:'script.py_os_system', confidence:0.6, re:/os\.system\s*\(|subprocess\.(run|popen|call)/i, sev:'med', title:'Ejecución de comandos del sistema', basic:'El script puede ejecutar cualquier comando de tu sistema operativo.', eli5:'Es como darle a un script el mando a distancia completo de tu ordenador, con capacidad de teclear comandos por su cuenta.', desc:'Permite ejecutar cualquier comando del sistema operativo desde Python.' },
    { id:'script.py_eval_exec', confidence:0.55, re:/\beval\s*\(|\bexec\s*\(/i, sev:'med', title:'Uso de eval()/exec()', basic:'El script ejecuta código construido sobre la marcha, en el propio momento de correr.', eli5:'Es como leer en voz alta lo primero que encuentres en un papel sin saber de antemano lo que dice — una técnica habitual para ocultar el verdadero código hasta el último momento.', desc:'Ejecuta código Python arbitrario construido en tiempo de ejecución, una técnica habitual de ofuscación.' },
    { id:'script.py_base64_decode', confidence:0.5, re:/base64\.b64decode/i, sev:'med', title:'Decodificación de Base64', basic:'El script decodifica un texto cifrado para revelar su contenido real.', eli5:'Es como desenvolver un paquete disfrazado justo antes de usarlo — puede ocultar un contenido adicional que se ejecuta después.', desc:'Puede ocultar un payload adicional que se ejecuta después de decodificarse.' },
    { id:'script.py_socket_connect', confidence:0.7, re:/socket\.socket\s*\([^)]*\)[^\n]*\.connect/i, sev:'high', title:'Apertura de conexión de red tipo socket', basic:'El script puede abrir una conexión directa hacia otro ordenador por internet.', eli5:'Es como tender un cable directo hacia otra casa: combinado con la capacidad de ejecutar comandos, es la base de dar el control remoto de tu equipo a otra persona.', desc:'Combinado con ejecución de comandos, es la base de una shell reversa en Python.' },
    { id:'script.py_pickle_loads', confidence:0.65, re:/pickle\.loads?/i, sev:'med', title:'Deserialización con pickle', basic:'El script reconstruye datos complejos recibidos de una fuente que podría no ser de confianza.', eli5:'Es como montar un mueble a partir de instrucciones que te ha dado un desconocido, sin comprobar antes que las piezas son seguras — con este método, esas "instrucciones" pueden llegar a ejecutar código por su cuenta.', desc:'La deserialización de datos no confiables con pickle puede ejecutar código arbitrario. Es un vector de ataque conocido en Python.' },
  ],
};

/* =========================================================================
   v206 FASE 2 — SCRIPTS POR CONTEXTO. Cuatro niveles de evidencia, SIEMPRE explícitos en evidence.level:
     keyword                  → una palabra suelta (p. ej. «eval» o un patrón que solo aparece en comentarios). Informativo.
     pattern                  → una construcción de sintaxis concreta (regex existente). Hallazgo individual.
     context                  → varias señales relacionadas en el mismo contexto (misma línea / ventana de 3 líneas).
     high_confidence_behavior → combinación que describe un comportamiento (descargar+ejecutar, decodificar+ejecutar,
                                manipulación de defensas…). Es lo único que sube a severidad alta por sí mismo.
   Los comentarios se excluyen del análisis de contexto. Nada se ejecuta, se evalúa ni se decodifica más allá de lo
   que ya hacía Vigía (Base64 de -EncodedCommand, solo lectura). Límite de 1 MB analizado (se declara si se trunca).
   ========================================================================= */
const SCRIPT_CTX_LIMIT = 1024 * 1024;
const SCRIPT_FEATURES = {
  download: /\b(invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer|net\.webclient|downloadstring|downloadfile|wget|curl|bitsadmin|urldownloadtofile|msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest|xmlhttprequest|urllib|requests\.get)\b|certutil[^\n]*-urlcache/i,
  execute: /\b(iex|invoke-expression|start-process)\b|\bcmd(?:\.exe)?\s*\/c\b|\|\s*(?:sh|bash|zsh|python\d?|perl)\b|\bsource\s+<\(|\beval\s*\(|\bexec\s*\(|os\.system|subprocess\.|child_process|\.run\s*\(|wscript\.shell|shell\.application|shellexecute|runtime\.getruntime\(\)\.exec|\bexecuteglobal\b|\bexecute\s*\(|\bnew-object\s+-com/i,
  decode: /\b(frombase64string|atob|b64decode|b64decode)\b|base64\s+(?:-d|--decode)|certutil[^\n]*-decode/i,
  persistence: /schtasks(?:\.exe)?\s+\/create|register-scheduledtask|new-scheduledtask|currentversion\\run(?:once)?|reg(?:\.exe)?\s+add[^\n]*\\run\b|\bcrontab\b|\/etc\/cron|systemctl\s+(?:--user\s+)?enable|launchctl\s+(?:load|bootstrap)|\.bashrc|\.zshrc|\.profile\b|start menu\\programs\\startup|\bsc(?:\.exe)?\s+create\b|\bnew-service\b|authorized_keys|\/etc\/rc\.local|launchagents|launchdaemons/i,
  tamper: /amsiutils|amsiinitfailed|set-mppreference[^\n]*-disable|add-mppreference[^\n]*-exclusion|vssadmin[^\n]*delete\s+shadows|wevtutil\s+cl\b|clear-eventlog|bcdedit[^\n]*recoveryenabled|taskkill[^\n]*(?:msmpeng|defender|avast|kaspersky)|sc\s+(?:stop|config)\s+(?:windefend|wscsvc|sense)/i,
  hidden: /-windowstyle\s+hidden|-w\s+hidden|-executionpolicy\s+bypass|-ep\s+bypass|-noni\b|-nop\b/i,
  child: /\bstart-process\b|\bcmd(?:\.exe)?\s*\/c\b|\bpowershell(?:\.exe)?\s+-|os\.system|subprocess\.|child_process|\.run\s*\(|shellexecute|wscript\.shell|runtime\.getruntime\(\)\.exec|\bspawn\s*\(/i,
};
function stripScriptComments(text, group){
  const lines = text.split('\n'); const out = [];
  for(const ln of lines){ const t = ln.trim();
    if((group === 'shell' || group === 'python' || group === 'powershell') && /^#(?!!)/.test(t)){ out.push(''); continue; }
    if(group === 'batch' && /^(rem\b|::)/i.test(t)){ out.push(''); continue; }
    if((group === 'jscript') && /^\/\//.test(t)){ out.push(''); continue; }
    if(group === 'vbs' && /^('|rem\b)/i.test(t)){ out.push(''); continue; }
    out.push(ln); }
  return out;
}
function analyzeScriptBehaviors(rawText, group){
  const F = []; const truncated = rawText.length > SCRIPT_CTX_LIMIT; const text = truncated ? rawText.slice(0, SCRIPT_CTX_LIMIT) : rawText;
  const lines = stripScriptComments(text, group); const hits = {}; const snippets = {};
  for(const [k, re] of Object.entries(SCRIPT_FEATURES)){ hits[k] = []; for(let i = 0; i < lines.length && hits[k].length < 50; i++){ if(lines[i] && re.test(lines[i])) hits[k].push(i); } }
  const near = (a, b, win) => { for(const i of hits[a]) for(const j of hits[b]) if(Math.abs(i - j) <= win) return [i, j]; return null; };
  const snip = i => (lines[i] || '').trim().slice(0, 90);
  const mk = (id, sev, level, conf, title, basic, eli5, desc, ev, group2) => F.push({ sev, dim:'threat', id, confidence:conf, evidenceGroup: group2 || undefined, evidence:Object.assign({ state:'detected', level, truncated_analysis: truncated }, ev), title, basic, eli5, desc });
  const de = near('download', 'execute', 3);
  if(de) mk('script.behavior_download_execute', 'high', 'high_confidence_behavior', 0.85, 'Comportamiento: descarga contenido y lo ejecuta', 'En el mismo punto del script se descarga algo de internet y se ejecuta.', 'Es como pedir un paquete por correo y abrirlo sin mirarlo en cuanto llega.', `Descarga y ejecución a ≤3 líneas de distancia (líneas ${de[0] + 1} y ${de[1] + 1}): «${snip(de[0])}»${de[0] !== de[1] ? ` … «${snip(de[1])}»` : ''}. Es el patrón típico de los droppers, pero también de instaladores legítimos de herramientas de desarrollo (p. ej. «curl … | bash»): comprueba el origen.`, { lines: [de[0] + 1, de[1] + 1], features: ['download', 'execute'] }, 'script.download_exec');
  const dx = near('decode', 'execute', 3);
  if(dx) mk('script.behavior_decode_execute', 'high', 'high_confidence_behavior', 0.8, 'Comportamiento: decodifica contenido y lo ejecuta', 'El script reconstruye texto oculto (Base64) y lo ejecuta de inmediato.', 'Es como descifrar un mensaje en clave y obedecerlo sin leerlo antes.', `Decodificación y ejecución a ≤3 líneas (líneas ${dx[0] + 1} y ${dx[1] + 1}): «${snip(dx[0])}». Técnica habitual de ofuscación; también la usan algunos instaladores. Vigía no ejecuta ni decodifica el contenido más allá de lo ya mostrado.`, { lines: [dx[0] + 1, dx[1] + 1], features: ['decode', 'execute'] }, 'script.decode_exec');
  if(hits.tamper.length) mk('script.behavior_defense_tampering', 'high', 'high_confidence_behavior', 0.75, 'Comportamiento: intenta debilitar defensas o borrar rastro', 'El script desactiva o excluye protecciones, o borra registros/copias de seguridad.', 'Es como apagar la alarma y borrar las cámaras antes de entrar.', `Líneas ${hits.tamper.slice(0, 4).map(i => i + 1).join(', ')}: «${snip(hits.tamper[0])}». Un administrador puede hacerlo a propósito (mantenimiento), pero en un archivo que no esperabas es una señal fuerte.`, { lines: hits.tamper.slice(0, 10).map(i => i + 1), features: ['tamper'] });
  if(hits.persistence.length){ const withExec = hits.execute.length || hits.download.length || hits.hidden.length || near('persistence', 'hidden', 5);
    mk('script.behavior_persistence', withExec ? 'med' : 'low', withExec ? 'context' : 'keyword', withExec ? 0.65 : 0.4, withExec ? 'Persistencia combinada con ejecución/descarga' : 'Referencia a mecanismos de persistencia', 'El script toca un mecanismo que hace que algo se ejecute en cada arranque o sesión.', 'Es como pegar una nota en la puerta que dice «ejecuta esto cada vez que entres».', `Líneas ${hits.persistence.slice(0, 4).map(i => i + 1).join(', ')}: «${snip(hits.persistence[0])}». ${withExec ? 'Aparece junto a ejecución/descarga/ventana oculta en el mismo script.' : 'Por sí sola es habitual en scripts de administración (cron, .bashrc, servicios); nivel informativo.'}`, { lines: hits.persistence.slice(0, 10).map(i => i + 1), features: ['persistence'].concat(withExec ? ['execute/download/hidden'] : []) }); }
  // ofuscación (puntuación de indicadores independientes)
  const t = lines.join('\n'); let score = 0; const why = [];
  const chr = (t.match(/\bchrw?\s*\(\s*\d+\s*\)|\[char\]\s*\(?\s*\d+|fromcharcode/gi) || []).length; if(chr >= 8){ score++; why.push(`${chr} construcciones de carácter por código`); }
  if(group === 'powershell'){ const bt = (t.match(/`[a-zA-Z]/g) || []).length; if(bt >= 5){ score++; why.push(`${bt} acentos graves intercalados`); } }
  const cat = (t.match(/['"][^'"\n]{1,3}['"]\s*[+&]\s*['"][^'"\n]{1,3}['"]/g) || []).length; if(cat >= 5){ score++; why.push(`${cat} concatenaciones de fragmentos diminutos`); }
  if(/(?:\\x[0-9a-f]{2}){20,}/i.test(t)){ score++; why.push('secuencias largas de escapes hexadecimales'); }
  if(/[A-Za-z0-9+/]{200,}={0,2}/.test(t)){ score++; why.push('bloque largo compatible con Base64'); }
  if(lines.some(l => l.length > 2000 && (l.match(/\s/g) || []).length < l.length / 40)){ score++; why.push('línea de más de 2000 caracteres casi sin espacios'); }
  if(score >= 2){ const withExec = hits.execute.length > 0;
    mk('script.behavior_obfuscation', withExec ? 'high' : 'med', withExec ? 'context' : 'pattern', withExec ? 0.7 : 0.6, withExec ? 'Ofuscación combinada con ejecución dinámica' : 'Indicadores de ofuscación', 'El texto del script está construido para ser difícil de leer.', 'Es como un documento escrito con tinta casi invisible y con las palabras partidas.', `${score} indicadores independientes: ${why.join('; ')}. ${withExec ? 'Además el script ejecuta código dinámicamente.' : ''} También lo hacen herramientas de minificación legítimas; no es veredicto.`, { score, indicators: why }, 'script.obfuscation'); }
  // encadenado de comandos
  const chain = lines.findIndex(l => (l.match(/&&|\|\||;/g) || []).length >= 4 && /\b(curl|wget|chmod|powershell|cmd|bash|sh|rm|nc|python)\b/i.test(l));
  if(chain >= 0) mk('script.behavior_command_chaining', 'low', 'context', 0.45, 'Cadena larga de comandos en una sola línea', 'Varios comandos encadenados en una línea.', 'Una receta entera escrita en una sola frase, dificulta leerla de un vistazo.', `Línea ${chain + 1}: «${snip(chain)}». Es habitual en instaladores y one-liners; solo indica que conviene leerla despacio.`, { line: chain + 1 });
  // procesos hijo: nivel informativo (keyword) solo si no hay nada más fuerte que ya lo explique
  if(hits.child.length && !de && !dx) mk('script.behavior_child_process', 'low', 'keyword', 0.35, 'Lanza otros programas (procesos hijo)', 'El script ejecuta otros programas.', 'El script llama a otros programas para que hagan parte del trabajo.', `Líneas ${hits.child.slice(0, 4).map(i => i + 1).join(', ')}: «${snip(hits.child[0])}». Es normal en la mayoría de los scripts; nivel informativo.`, { lines: hits.child.slice(0, 10).map(i => i + 1) });
  return { findings: F, hits: Object.fromEntries(Object.entries(hits).map(([k, v]) => [k, v.length])), truncated };
}

function scanScriptText(text, ext){
  const findings = [];
  const groupMap = { ps1:'powershell', psm1:'powershell', bat:'batch', cmd:'batch', vbs:'vbs', vbe:'vbs',
    js:'jscript', jse:'jscript', wsf:'jscript', hta:'jscript', sh:'shell', py:'python' };
  const group = groupMap[ext];
  const patterns = group ? (SCRIPT_PATTERN_GROUPS[group]||[]) : [];
  const codeOnly = group ? stripScriptComments(text, group).join('\n') : text; // v206: sin líneas de comentario
  patterns.forEach(p=>{
    const test = (src)=> (p.re2 ? p.re2.test(src) : p.re.test(src));
    const matches = test(text);
    if(matches){
      // v206: si el patrón SOLO aparece en comentarios, no es comportamiento del script: baja a «keyword» informativo
      const inCode = test(codeOnly);
      findings.push(inCode ? {sev:p.sev, id:p.id, confidence:p.confidence, evidence:{ level:'pattern' }, title:p.title, basic:p.basic, eli5:p.eli5, desc:p.desc}
        : {sev:'low', id:p.id, confidence:Math.min(p.confidence, 0.3), evidence:{ level:'keyword', only_in_comments:true }, title:p.title + ' (solo en comentarios)', basic:p.basic, eli5:p.eli5, desc:'El texto aparece únicamente en líneas de comentario, no en código que se ejecute. ' + p.desc});
    }
  });
  // Si es HTA, también aplican los patrones de VBS/JScript ya que puede combinar ambos
  if(ext === 'hta'){
    [...SCRIPT_PATTERN_GROUPS.vbs, ...SCRIPT_PATTERN_GROUPS.jscript].forEach(p=>{
      if(p.re.test(text) && !findings.some(f=>f.title===p.title)) findings.push({sev:p.sev, id:p.id, confidence:p.confidence, evidence:{}, title:p.title, basic:p.basic, eli5:p.eli5, desc:p.desc});
    });
  }
  // Blob de Base64 sospechosamente largo en una sola línea
  const longB64 = text.match(/[A-Za-z0-9+/]{200,}={0,2}/);
  if(longB64){
    findings.push({sev:'med', id:'script.long_base64_block', confidence:0.6, evidence:{length:longB64[0].length}, title:'Bloque de texto largo compatible con Base64', basic:'El archivo contiene un bloque de texto muy largo que parece un dato codificado, no texto normal.', eli5:'Es un paquete envuelto y disfrazado dentro del propio script — habitual para esconder otro programa, un enlace o una instrucción sin que se lea a simple vista.', desc:`Se encontró una cadena de ${longB64[0].length} caracteres consecutivos que parece Base64. Es habitual para incrustar un payload, un ejecutable o una URL ofuscada dentro del script.`});
  }

  // Intento de decodificar un -EncodedCommand de PowerShell (Base64 de UTF-16LE)
  let decodedCommand = '';
  if(group === 'powershell'){
    const encMatch = text.match(/-enc(?:odedcommand)?\s+["']?([A-Za-z0-9+/=]{20,})["']?/i);
    if(encMatch){
      try{
        const bin = atob(encMatch[1]);
        const bytes = new Uint8Array(bin.length);
        for(let i=0;i<bin.length;i++) bytes[i] = bin.charCodeAt(i);
        decodedCommand = new TextDecoder('utf-16le').decode(bytes);
        findings.push({sev:'high', id:'script.encoded_command_decoded', confidence:1, evidence:{}, title:'Comando codificado decodificado con éxito', basic:'Vigía ha conseguido descifrar el comando oculto que el script ejecutaría de verdad.', eli5:'Es como abrir el paquete disfrazado y mostrarte exactamente qué había dentro — lo que ves ahora es la instrucción real que se ejecutaría, sin ningún disfraz encima.', desc:'Vigía ha decodificado el Base64 del -EncodedCommand. Revisa el contenido decodificado más abajo. Es el comando real que se ejecutaría.'});
      }catch(e){ /* no se pudo decodificar: se mantiene solo la alerta de -enc detectada arriba */ }
    }
  }

  // v206 fase 2: capa de contexto/comportamiento (ver analyzeScriptBehaviors)
  let behavior = null;
  try{
    behavior = analyzeScriptBehaviors(text + (decodedCommand ? '\n' + decodedCommand : ''), group);
    // los patrones sueltos que ya explican un comportamiento combinado se agrupan para no inflar el riesgo
    const grp = {}; behavior.findings.forEach(b=>{ if(b.evidenceGroup) grp[b.evidenceGroup] = true; });
    const members = { 'script.download_exec': ['script.ps_remote_download','script.ps_invoke_expression','script.sh_curl_pipe_bash','script.bat_certutil_abuse','script.bat_bitsadmin'], 'script.decode_exec': ['script.ps_base64_decode','script.sh_base64_decode','script.py_base64_decode','script.py_eval_exec','script.js_eval','script.js_unescape'], 'script.obfuscation': ['script.long_base64_block','script.vbs_char_obfuscation'] };
    findings.forEach(f=>{ for(const [g, ids] of Object.entries(members)){ if(grp[g] && ids.includes(f.id) && !f.evidenceGroup) f.evidenceGroup = g; } });
    findings.push(...behavior.findings);
  }catch(e){ findings.push({sev:'low', id:'script.behavior_error', confidence:1, evidence:{ state:'partial' }, title:'Análisis de contexto del script interrumpido por un error controlado', desc:String(e && e.message || e).slice(0,160) + ' Resultado parcial: los patrones individuales sí se evaluaron.'}); }
  const urls = extractUrls(text + ' ' + decodedCommand);
  return { findings, urls: [...new Set(urls)], decodedCommand, behavior };
}

/* ==================== v205-EXEC-01 — Authenticode: metadatos reales + verificación acotada ====================
   Antes (v204): parsePE() solo exponía hasCertTable (¿hay una Certificate Table?) y el hallazgo decía
   "declara una firma digital" sin leer una sola cosa del certificado. Ahora se lee la Certificate Table
   (WIN_CERTIFICATE → PKCS#7 SignedData → certificados X.509) con el MISMO parser DER que ya usa el módulo APK
   (derChildren/derOid/parseDN/findAndParseCertificate: no se escribe un segundo parser X.509), y se separan
   explícitamente cinco cosas que NO son lo mismo:
     1) signature_present        — hay una Certificate Table con un WIN_CERTIFICATE de tipo PKCS#7.
     2) certificate_parsed       — se ha podido leer el certificado (sujeto, emisor, serie, vigencia, huella…).
     3) content_digest_*         — el hash Authenticode del PE (calculado aquí, excluyendo CheckSum, entrada de
                                   Security Directory y la propia Certificate Table) coincide / no coincide
                                   con el digest que la firma declara haber firmado. Detecta modificación
                                   posterior a la firma. No es todavía "firma válida".
     4) signature_verified / verification_failed — la firma RSA/ECDSA del SignerInfo se ha comprobado de verdad
                                   con crypto.subtle contra la clave pública del certificado firmante, sobre
                                   los atributos firmados re-codificados como SET (regla de PKCS#7). Solo se
                                   intenta con claves RSA / ECDSA P-256/P-384 y hash SHA-1/256/384/512; en
                                   cualquier otro caso (o ante cualquier fallo del propio proceso) el estado es
                                   verification_unavailable, NUNCA verificada.
     5) certificate_chain_unverified / revocation_unchecked — SIEMPRE: Vigía no valida la cadena hasta una CA
                                   de confianza ni consulta CRL/OCSP (requeriría red y un almacén de raíces).
   "signature_verified" significa SOLO que la firma es matemáticamente coherente con la clave pública del
   certificado incluido en el propio archivo; no dice nada de si ese certificado es de confianza.
   Límites: maxCertTableBytes 1 MB, maxWinCertificates 8, maxCertificatesInSet 32, maxDerDepthNodes 5000. */
const AUTHENTICODE_LIMITS = Object.freeze({ maxCertTableBytes: 1024*1024, maxWinCertificates: 8, maxCertificatesInSet: 32 });
const WIN_CERT_TYPES = { 0x0001:'X509', 0x0002:'PKCS_SIGNED_DATA', 0x0003:'RESERVED_1', 0x0004:'TS_STACK_SIGNED' };
const OID_SPC_INDIRECT_DATA = '1.3.6.1.4.1.311.2.1.4', OID_SPC_SP_OPUS_INFO = '1.3.6.1.4.1.311.2.1.12', OID_SIGNING_TIME = '1.2.840.113549.1.9.5',
      OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4', OID_PKCS7_SIGNED_DATA = '1.2.840.113549.1.7.2';
const DIGEST_OID_NAMES = { '1.3.14.3.2.26':'SHA-1', '2.16.840.1.101.3.4.2.1':'SHA-256', '2.16.840.1.101.3.4.2.2':'SHA-384', '2.16.840.1.101.3.4.2.3':'SHA-512', '1.2.840.113549.2.5':'MD5' };
const SIGALG_OID_NAMES = {
  '1.2.840.113549.1.1.1':'rsaEncryption', '1.2.840.113549.1.1.5':'sha1WithRSAEncryption', '1.2.840.113549.1.1.11':'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12':'sha384WithRSAEncryption', '1.2.840.113549.1.1.13':'sha512WithRSAEncryption', '1.2.840.113549.1.1.4':'md5WithRSAEncryption',
  '1.2.840.10045.2.1':'ecPublicKey', '1.2.840.10045.4.1':'ecdsa-with-SHA1', '1.2.840.10045.4.3.2':'ecdsa-with-SHA256', '1.2.840.10045.4.3.3':'ecdsa-with-SHA384', '1.2.840.10045.4.3.4':'ecdsa-with-SHA512',
};
const EC_CURVE_OIDS = { '1.2.840.10045.3.1.7':'P-256', '1.3.132.0.34':'P-384' };

function toHex(u8){ return Array.from(u8).map(b=>b.toString(16).padStart(2,'0')).join(''); }

/* Recorrido ESTRUCTURAL (por etiquetas, no por búsqueda de bytes) de ContentInfo → SignedData. Devuelve un
   objeto con lo localizado; cada campo ausente queda en null con la razón en notes. Nunca lanza. */
function parsePkcs7SignedData(b){
  const out = { state:'unavailable', notes:[], digestAlgorithm:null, contentDigest:null, certificatesSet:null, certificateCount:null, signerInfo:null, programName:null, signingTime:null };
  try{
    const top = derChildren(b, 0, b.length);
    if(!top.length || top[0].tag !== 0x30){ out.notes.push('el blob no empieza por una SEQUENCE DER'); return out; }
    const ci = derChildren(b, top[0].contentStart, top[0].contentEnd);               // ContentInfo
    if(ci.length < 2 || ci[0].tag !== 0x06 || derOid(b, ci[0].contentStart, ci[0].contentEnd) !== OID_PKCS7_SIGNED_DATA){ out.notes.push('el contentType no es PKCS#7 signedData'); return out; }
    const expl = derChildren(b, ci[1].contentStart, ci[1].contentEnd);                // [0] EXPLICIT → SignedData
    if(!expl.length || expl[0].tag !== 0x30){ out.notes.push('SignedData ausente o malformado'); return out; }
    const sd = derChildren(b, expl[0].contentStart, expl[0].contentEnd);
    // SignedData ::= SEQ { version, digestAlgorithms SET, contentInfo SEQ, [0] certs?, [1] crls?, signerInfos SET }
    const digestAlgs = sd.find(x=>x.tag === 0x31);
    const contentInfo = sd.find(x=>x.tag === 0x30);
    const certsSet = sd.find(x=>x.tag === 0xA0);
    const signerInfosSet = [...sd].reverse().find(x=>x.tag === 0x31);
    if(digestAlgs){
      const first = derChildren(b, digestAlgs.contentStart, digestAlgs.contentEnd)[0];
      if(first){ const ai = derChildren(b, first.contentStart, first.contentEnd); if(ai[0] && ai[0].tag === 0x06) out.digestAlgorithm = derOid(b, ai[0].contentStart, ai[0].contentEnd); }
    }
    // SpcIndirectDataContent: contentInfo = SEQ{ OID spcIndirectData, [0] EXPLICIT SEQ{ SpcAttributeTypeAndOptionalValue, DigestInfo{ AlgId, OCTET STRING digest } } }
    if(contentInfo){
      const cc = derChildren(b, contentInfo.contentStart, contentInfo.contentEnd);
      if(cc[0] && cc[0].tag === 0x06 && derOid(b, cc[0].contentStart, cc[0].contentEnd) === OID_SPC_INDIRECT_DATA && cc[1]){
        const e2 = derChildren(b, cc[1].contentStart, cc[1].contentEnd)[0];
        if(e2){
          const spc = derChildren(b, e2.contentStart, e2.contentEnd);
          const di = spc[1];
          if(di && di.tag === 0x30){
            const dic = derChildren(b, di.contentStart, di.contentEnd);
            if(dic.length >= 2 && dic[0].tag === 0x30 && dic[1].tag === 0x04){
              const alg = derChildren(b, dic[0].contentStart, dic[0].contentEnd)[0];
              out.contentDigest = { algorithmOid: alg && alg.tag === 0x06 ? derOid(b, alg.contentStart, alg.contentEnd) : null, digest: b.slice(dic[1].contentStart, dic[1].contentEnd) };
            }
          } else out.notes.push('SpcIndirectDataContent sin DigestInfo interpretable');
        }
      } else out.notes.push('el contenido firmado no es SpcIndirectDataContent (no es una firma Authenticode estándar)');
    }
    if(certsSet){
      const certs = derChildren(b, certsSet.contentStart, certsSet.contentEnd);
      out.certificateCount = certs.length;
      out.certificatesSet = { start: certsSet.contentStart, end: certsSet.contentEnd };
    } else out.notes.push('el PKCS#7 no incluye la lista de certificados');
    if(signerInfosSet){
      const sis = derChildren(b, signerInfosSet.contentStart, signerInfosSet.contentEnd);
      if(sis[0] && sis[0].tag === 0x30){
        const sc = derChildren(b, sis[0].contentStart, sis[0].contentEnd);
        // SignerInfo ::= SEQ { version, issuerAndSerialNumber SEQ, digestAlgorithm SEQ, [0] authAttrs?, digestEncryptionAlgorithm SEQ, encryptedDigest OCTET STRING, [1] unauthAttrs? }
        const iasn = sc[1] && sc[1].tag === 0x30 ? sc[1] : null;
        const dAlg = sc[2] && sc[2].tag === 0x30 ? sc[2] : null;
        let idx = 3; let authAttrs = null;
        if(sc[idx] && sc[idx].tag === 0xA0){ authAttrs = sc[idx]; idx++; }
        const sigAlg = sc[idx] && sc[idx].tag === 0x30 ? sc[idx] : null;
        const sigOct = sc[idx+1] && sc[idx+1].tag === 0x04 ? sc[idx+1] : null;
        const si = { digestAlgorithmOid:null, signatureAlgorithmOid:null, authAttrs, signature: sigOct ? b.slice(sigOct.contentStart, sigOct.contentEnd) : null, messageDigest:null, signingTimeRaw:null, issuerSerial:null };
        if(dAlg){ const a = derChildren(b, dAlg.contentStart, dAlg.contentEnd)[0]; if(a && a.tag === 0x06) si.digestAlgorithmOid = derOid(b, a.contentStart, a.contentEnd); }
        if(sigAlg){ const a = derChildren(b, sigAlg.contentStart, sigAlg.contentEnd)[0]; if(a && a.tag === 0x06) si.signatureAlgorithmOid = derOid(b, a.contentStart, a.contentEnd); }
        if(iasn){ const ic = derChildren(b, iasn.contentStart, iasn.contentEnd); if(ic[1] && ic[1].tag === 0x02) si.issuerSerial = toHex(b.slice(ic[1].contentStart, ic[1].contentEnd)); }
        if(authAttrs){
          for(const attr of derChildren(b, authAttrs.contentStart, authAttrs.contentEnd).slice(0, 40)){
            const ac = derChildren(b, attr.contentStart, attr.contentEnd);
            if(!ac[0] || ac[0].tag !== 0x06) continue;
            const oid = derOid(b, ac[0].contentStart, ac[0].contentEnd);
            const valSet = ac[1] ? derChildren(b, ac[1].contentStart, ac[1].contentEnd)[0] : null;
            if(oid === OID_MESSAGE_DIGEST && valSet && valSet.tag === 0x04) si.messageDigest = b.slice(valSet.contentStart, valSet.contentEnd);
            else if(oid === OID_SIGNING_TIME && valSet && (valSet.tag === 0x17 || valSet.tag === 0x18)) si.signingTimeRaw = parseDerTime(b, valSet);
            else if(oid === OID_SPC_SP_OPUS_INFO && valSet){
              // SpcSpOpusInfo ::= SEQ { programName [0] EXPLICIT SpcString OPTIONAL, moreInfo [1] ... } ; SpcString ::= CHOICE { unicode [0] IMPLICIT BMPString, ascii [1] IMPLICIT IA5String }
              try{
                const oc = derChildren(b, valSet.contentStart, valSet.contentEnd);
                const pn = oc.find(x=>x.tag === 0xA0);
                if(pn){ const s = derChildren(b, pn.contentStart, pn.contentEnd)[0];
                  if(s && s.tag === 0x80){ let t=''; for(let i=s.contentStart; i+1<s.contentEnd; i+=2) t += String.fromCharCode((b[i]<<8)|b[i+1]); out.programName = t.slice(0,200); }
                  else if(s && s.tag === 0x81){ out.programName = derText(b, s.contentStart, s.contentEnd).slice(0,200); } }
              }catch(_){ /* se deja null: campo no interpretable */ }
            }
          }
        }
        out.signerInfo = si; out.signingTime = si.signingTimeRaw;
      } else out.notes.push('SignerInfo ausente o malformado');
    } else out.notes.push('el PKCS#7 no incluye SignerInfo');
    out.state = (out.contentDigest && out.signerInfo && out.certificatesSet) ? 'found' : 'partial';
  }catch(e){ out.notes.push('error interno controlado: ' + String(e && e.message || e).slice(0,80)); out.state = 'partial'; }
  return out;
}

/* Hash Authenticode del PE. Rangos EXCLUIDOS (spec "Windows Authenticode PE Signature Format"): el campo CheckSum
   (4 bytes), la entrada de Security Directory (8 bytes) y la Certificate Table. Se hashean las cabeceras (hasta
   SizeOfHeaders) y luego las secciones por orden de PointerToRawData, más cualquier dato entre el final de la
   última sección y el inicio de la Certificate Table. Nunca ejecuta nada; solo concatena rangos de bytes. */
function authenticodeRanges(bytes, pe){
  if(pe.checksumOffset < 0 || pe.certDirOffset < 0) return null;
  const end = (pe.certTableSize > 0 && pe.certTableOffset > 0 && pe.certTableOffset <= bytes.length) ? pe.certTableOffset : bytes.length;
  const ranges = [[0, pe.checksumOffset], [pe.checksumOffset+4, pe.certDirOffset], [pe.certDirOffset+8, Math.min(pe.sizeOfHeaders, end)]];
  let sumHashed = pe.sizeOfHeaders;
  const secs = pe.sections.filter(s=>s.rawSize > 0).sort((a,b)=>a.rawPointer - b.rawPointer);
  for(const s of secs){
    const a = s.rawPointer, bEnd = Math.min(s.rawPointer + s.rawSize, end);
    if(a >= end || a < sumHashed && a + s.rawSize <= sumHashed) continue;
    ranges.push([Math.max(a, sumHashed), bEnd]); sumHashed = Math.max(sumHashed, bEnd);
  }
  if(sumHashed < end) ranges.push([sumHashed, end]);
  return ranges.filter(r=>r[1] > r[0]);
}
async function computeAuthenticodeHash(bytes, pe, hashName){
  const ranges = authenticodeRanges(bytes, pe);
  if(!ranges || typeof crypto === 'undefined' || !crypto.subtle) return null;
  let total = 0; for(const r of ranges) total += r[1]-r[0];
  const buf = new Uint8Array(total); let o = 0;
  for(const r of ranges){ buf.set(bytes.subarray(r[0], r[1]), o); o += r[1]-r[0]; }
  return new Uint8Array(await crypto.subtle.digest(hashName, buf));
}
function bytesEqualArr(a, b){ if(!a || !b || a.length !== b.length) return false; let d = 0; for(let i=0;i<a.length;i++) d |= a[i]^b[i]; return d === 0; }

/* Re-codifica los atributos autenticados ([0] IMPLICIT, 0xA0) como SET OF (0x31): es lo que realmente firma el
   firmante según PKCS#7 — solo cambia la primera etiqueta; longitud y contenido son idénticos. */
function reTagAuthAttrsAsSet(b, tlv){
  const out = b.slice(tlv.tlvStart, tlv.tlvEnd); out[0] = 0x31; return out;
}
async function verifyPkcs7SignatureWithWebCrypto(b, p7, cert){
  // Devuelve { state:'verified'|'failed'|'unavailable', reason }
  try{
    if(typeof crypto === 'undefined' || !crypto.subtle) return { state:'unavailable', reason:'este navegador no ofrece crypto.subtle' };
    const si = p7.signerInfo;
    if(!si || !si.signature || !si.authAttrs) return { state:'unavailable', reason:'el SignerInfo no incluye atributos firmados y firma interpretables' };
    if(!cert || cert.spkiStart == null) return { state:'unavailable', reason:'no se pudo localizar la clave pública del certificado firmante' };
    const hashName = DIGEST_OID_NAMES[si.digestAlgorithmOid];
    if(!hashName || hashName === 'MD5') return { state:'unavailable', reason:`algoritmo de hash no soportado para verificar (${si.digestAlgorithmOid||'desconocido'})` };
    const spki = b.slice(cert.spkiStart, cert.spkiEnd);
    const spkiChildren = derChildren(spki, 0, spki.length)[0];
    const algId = derChildren(spki, spkiChildren.contentStart, spkiChildren.contentEnd)[0];
    const algParts = derChildren(spki, algId.contentStart, algId.contentEnd);
    const keyOid = algParts[0] ? derOid(spki, algParts[0].contentStart, algParts[0].contentEnd) : null;
    const signedBytes = reTagAuthAttrsAsSet(b, si.authAttrs);
    let key, algo;
    if(keyOid === '1.2.840.113549.1.1.1'){
      algo = { name:'RSASSA-PKCS1-v1_5' };
      key = await crypto.subtle.importKey('spki', spki, { name:'RSASSA-PKCS1-v1_5', hash:{ name:hashName } }, false, ['verify']);
    } else if(keyOid === '1.2.840.10045.2.1'){
      const curveOid = algParts[1] && algParts[1].tag === 0x06 ? derOid(spki, algParts[1].contentStart, algParts[1].contentEnd) : null;
      const curve = EC_CURVE_OIDS[curveOid];
      if(!curve) return { state:'unavailable', reason:`curva elíptica no soportada (${curveOid||'desconocida'})` };
      algo = { name:'ECDSA', hash:{ name:hashName } };
      key = await crypto.subtle.importKey('spki', spki, { name:'ECDSA', namedCurve:curve }, false, ['verify']);
    } else return { state:'unavailable', reason:`tipo de clave pública no soportado para verificar (${keyOid||'desconocido'})` };
    let signature = si.signature;
    if(algo.name === 'ECDSA'){ // WebCrypto espera r||s crudo; PKCS#7 trae DER {r,s}
      const rs = derChildren(signature, 0, signature.length)[0]; const parts = derChildren(signature, rs.contentStart, rs.contentEnd);
      const size = (EC_CURVE_OIDS[derOid(spki, algParts[1].contentStart, algParts[1].contentEnd)] === 'P-384') ? 48 : 32;
      const norm = (tlv)=>{ let v = signature.slice(tlv.contentStart, tlv.contentEnd); while(v.length > size && v[0] === 0) v = v.slice(1); const o = new Uint8Array(size); o.set(v, size - v.length); return o; };
      const raw = new Uint8Array(size*2); raw.set(norm(parts[0]), 0); raw.set(norm(parts[1]), size); signature = raw;
    }
    const ok = await crypto.subtle.verify(algo, key, signature, signedBytes);
    // La firma cubre los atributos; el messageDigest de esos atributos debe a su vez coincidir con el hash del contenido firmado (SpcIndirectDataContent).
    return ok ? { state:'verified', reason:'' } : { state:'failed', reason:'la firma no coincide con la clave pública del certificado firmante' };
  }catch(e){ return { state:'unavailable', reason:'no se pudo completar la verificación (' + String(e && e.name || e).slice(0,60) + ')' }; }
}

/* Punto de entrada: dado el PE ya parseado, localiza y recorre la Certificate Table. Nunca lanza. */
async function parseAuthenticodeCertificateTable(bytes, pe){
  const res = { state:'not_applicable', present:false, reason:'', winCertificates:[], certificate:null, certificateCount:null, programName:null, signingTime:null,
    contentDigest:{ state:'unavailable', reason:'' }, signature:{ state:'verification_unavailable', reason:'' }, chain:'certificate_chain_unverified', revocation:'revocation_unchecked', anomalies:[] };
  try{
    if(!pe || !pe.hasCertTable){ res.reason = 'el PE no declara Certificate Table'; return res; }
    res.present = true;
    if(pe.numRvaAndSizes && pe.numRvaAndSizes < 5){ res.state = 'unavailable'; res.reason = 'el PE declara menos de 5 entradas de Data Directory: no incluye Security Directory'; res.anomalies.push('numRvaAndSizes<5'); return res; }
    const off = pe.certTableOffset, size = pe.certTableSize;
    if(off <= 0 || size < 8 || off + size > bytes.length){ res.state = 'unavailable'; res.reason = 'la Certificate Table queda fuera del archivo (truncada o con offset/tamaño incoherentes)'; res.anomalies.push('cert_table_out_of_bounds'); return res; }
    if(size > AUTHENTICODE_LIMITS.maxCertTableBytes){ res.state = 'unavailable'; res.reason = `la Certificate Table (${size} bytes) supera el límite de ${AUTHENTICODE_LIMITS.maxCertTableBytes} bytes`; res.anomalies.push('cert_table_too_large'); return res; }
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let pos = off; const end = off + size; let guard = 0; let pkcs = null;
    while(pos + 8 <= end && guard++ < AUTHENTICODE_LIMITS.maxWinCertificates){
      const dwLength = dv.getUint32(pos, true), rev = dv.getUint16(pos+4, true), type = dv.getUint16(pos+6, true);
      if(dwLength < 8 || pos + dwLength > end){ res.anomalies.push('win_certificate_length_invalid'); res.state = 'partial'; break; }
      const entry = { revision: '0x'+rev.toString(16).padStart(4,'0'), type: WIN_CERT_TYPES[type] || ('0x'+type.toString(16)), typeCode: type, length: dwLength };
      res.winCertificates.push(entry);
      if(type === 0x0002 && !pkcs) pkcs = { start: pos+8, end: pos+dwLength };
      pos += (dwLength + 7) & ~7; // cada WIN_CERTIFICATE se alinea a 8 bytes
    }
    if(!pkcs){ res.state = res.state === 'partial' ? 'partial' : 'unavailable'; res.reason = res.reason || 'no hay ningún WIN_CERTIFICATE de tipo PKCS#7 (WIN_CERT_TYPE_PKCS_SIGNED_DATA)'; return res; }
    const blob = bytes.slice(pkcs.start, pkcs.end);
    const p7 = parsePkcs7SignedData(blob);
    res.certificateCount = p7.certificateCount; res.programName = p7.programName; res.signingTime = p7.signingTime; res.p7Notes = p7.notes;
    res.digestAlgorithm = DIGEST_OID_NAMES[p7.digestAlgorithm] || p7.digestAlgorithm || null;
    res.signerAlgorithms = p7.signerInfo ? { digest: DIGEST_OID_NAMES[p7.signerInfo.digestAlgorithmOid] || p7.signerInfo.digestAlgorithmOid, signature: SIGALG_OID_NAMES[p7.signerInfo.signatureAlgorithmOid] || p7.signerInfo.signatureAlgorithmOid } : null;
    let cert = null;
    if(p7.certificatesSet){
      const region = blob.subarray(p7.certificatesSet.start, p7.certificatesSet.end);
      cert = findAndParseCertificate(region);
      if(cert){
        cert.spkiStart = cert.spkiStart != null ? cert.spkiStart + p7.certificatesSet.start : null; // se devuelve relativo a la región; se reubica al blob completo
        cert.spkiEnd = cert.spkiEnd != null ? cert.spkiEnd + p7.certificatesSet.start : null;
        const der = region.slice(cert.start, cert.end);
        cert.sha256 = await sha256Hex(der);
        cert.sigAlgName = SIGALG_OID_NAMES[cert.sigAlgOid] || cert.sigAlgOid || null;
        res.certificate = { subject: cert.subject, issuer: cert.issuer, serialHex: cert.serialHex, notBefore: cert.notBefore, notAfter: cert.notAfter, sha256: cert.sha256,
          signatureAlgorithm: cert.sigAlgName, commonName: cert.subjectCN || null, organization: cert.subjectO || null, selfSigned: cert.selfSigned };
      }
    }
    // (3) integridad del contenido: hash Authenticode propio vs digest declarado en SpcIndirectDataContent
    if(p7.contentDigest){
      const hn = DIGEST_OID_NAMES[p7.contentDigest.algorithmOid];
      if(!hn || hn === 'MD5'){ res.contentDigest = { state:'unavailable', reason:`algoritmo del digest no soportado (${p7.contentDigest.algorithmOid||'desconocido'})` }; }
      else {
        const mine = await computeAuthenticodeHash(bytes, pe, hn);
        if(!mine) res.contentDigest = { state:'unavailable', reason:'no se pudo calcular el hash Authenticode en este navegador' };
        else res.contentDigest = bytesEqualArr(mine, p7.contentDigest.digest) ? { state:'match', algorithm:hn, computed:toHex(mine), declared:toHex(p7.contentDigest.digest) } : { state:'mismatch', algorithm:hn, computed:toHex(mine), declared:toHex(p7.contentDigest.digest) };
      }
    } else res.contentDigest = { state:'unavailable', reason:'la firma no incluye un digest interpretable (' + (p7.notes.join('; ')||'sin detalle') + ')' };
    // (4) firma criptográfica real, solo con el certificado firmante localizado
    if(p7.signerInfo && p7.signerInfo.messageDigest && p7.contentDigest){
      // messageDigest (atributo firmado) = hash del contenido encapsulado (SpcIndirectDataContent sin su cabecera exterior)
      res.messageDigestAttr = 'present';
    }
    const v = await verifyPkcs7SignatureWithWebCrypto(blob, p7, cert);
    res.signature = v.state === 'verified' ? { state:'signature_verified', reason:'' } : v.state === 'failed' ? { state:'verification_failed', reason:v.reason } : { state:'verification_unavailable', reason:v.reason };
    res.state = (p7.state === 'found' && res.state !== 'partial') ? 'found' : 'partial';
    if(!cert) { res.state = 'partial'; }
  }catch(e){
    res.state = 'partial'; res.reason = 'error interno controlado al interpretar la Certificate Table (' + String(e && e.message || e).slice(0,80) + ')'; res.anomalies.push('internal_error');
  }
  return res;
}

/* Hallazgos de Authenticode. IDs: file.pe_signature_present / file.pe_certificate_parsed / file.pe_certificate_expired /
   file.pe_signature_digest_mismatch / file.pe_signature_verified / file.pe_signature_verification_failed /
   file.pe_signature_unverifiable / file.pe_signature_structure_inconsistent / file.pe_signature_unreadable.
   file.pe_has_signature se conserva (evolucionado, mismo ID) como el hallazgo de presencia. */
function buildAuthenticodeFindings(a){
  const f = [];
  if(!a.present) return f;
  const evBase = { state:'detected', winCertificates:a.winCertificates, certificateCount:a.certificateCount };
  if(a.state === 'unavailable' || (a.state === 'partial' && !a.certificate && !a.winCertificates.length)){
    f.push({ sev:'low', dim:'authenticity', id:'file.pe_signature_unreadable', confidence:1, evidenceGroup:'pe_authenticode', evidence:Object.assign({}, evBase, { state:'unavailable', reason:a.reason, anomalies:a.anomalies }),
      title:'El binario declara una firma digital, pero su Certificate Table no se pudo interpretar',
      basic:'El archivo dice llevar una firma, pero esa zona del archivo está truncada o es incoherente, así que no se ha podido leer nada de ella.',
      eli5:'Es como un sello de garantía en el que el papel está roto: se ve que hubo un sello, pero no se puede leer qué decía.',
      desc:`Motivo: ${a.reason||'estructura incoherente'}. No se ha extraído ningún dato del certificado ni se ha podido comprobar nada de la firma; no se afirma que la firma sea válida ni inválida. Puede deberse a un archivo truncado o manipulado, o simplemente a un formato no estándar.` });
    return f;
  }
  f.push({ sev:'ok', dim:'authenticity', id:'file.pe_has_signature', confidence:1, evidenceGroup:'pe_authenticode', evidence:Object.assign({}, evBase, { signature_present:true }),
    title:'El binario declara una firma digital (Authenticode)',
    desc:`Certificate Table presente con ${a.winCertificates.length} entrada(s) WIN_CERTIFICATE: ${a.winCertificates.map(w=>`${w.type} (rev ${w.revision})`).join(', ')}. Que haya una firma NO significa que sea válida ni que su certificado sea de confianza: ver más abajo qué se ha comprobado y qué no.` });
  if(a.certificate){
    const c = a.certificate;
    f.push({ sev:'ok', dim:'authenticity', id:'file.pe_certificate_parsed', confidence:1, evidenceGroup:'pe_authenticode', evidence:{ state:'parsed', certificate:c, certificateCount:a.certificateCount, programName:a.programName, signingTime:a.signingTime, signerAlgorithms:a.signerAlgorithms },
      title:`Certificado de firma leído: ${c.commonName || c.subject}`,
      desc:`Sujeto: ${c.subject}\nEmisor: ${c.issuer}\nSerie: ${c.serialHex}\nValidez: ${c.notBefore} → ${c.notAfter}\nAlgoritmo de firma del certificado: ${c.signatureAlgorithm||'no identificado'}${a.signerAlgorithms?`\nSignerInfo: hash ${a.signerAlgorithms.digest||'?'}, firma ${a.signerAlgorithms.signature||'?'}`:''}\nHuella SHA-256 del certificado: ${c.sha256}\nCertificados en la firma: ${a.certificateCount==null?'no determinado':a.certificateCount}${a.programName?`\nNombre del programa (SpcSpOpusInfo): ${a.programName}`:''}${a.signingTime?`\nFecha de firma declarada (signingTime): ${a.signingTime}`:''}${c.selfSigned?'\n(Autofirmado.)':''}\nSon datos LEÍDOS del propio archivo; ninguno está verificado contra una autoridad de certificación.` });
    const na = new Date(String(c.notAfter||'').replace(' UTC','Z').replace(' ','T'));
    if(!isNaN(na) && na < new Date()){
      f.push({ sev:'low', dim:'authenticity', id:'file.pe_certificate_expired', confidence:0.8, evidenceGroup:'pe_authenticode_expiry', evidence:{ state:'parsed', notAfter:c.notAfter },
        title:'El certificado de firma ya no está vigente en la fecha actual', basic:'La fecha de caducidad del certificado con el que se firmó es anterior a hoy.',
        eli5:'Es como un carné caducado: pudo ser válido cuando se firmó, y de hecho muchas firmas antiguas siguen siendo legítimas si llevan sello de tiempo.',
        desc:`Caducó el ${c.notAfter}. Esto NO invalida por sí solo una firma hecha mientras el certificado estaba vigente (si la firma incluye sello de tiempo de una autoridad, Windows la sigue aceptando); Vigía no puede comprobar ese sello.` });
    }
  } else {
    f.push({ sev:'low', dim:'authenticity', id:'file.pe_certificate_unparsed', confidence:1, evidenceGroup:'pe_authenticode', evidence:{ state:'partial', notes:a.p7Notes||[] },
      title:'No se pudieron leer los datos del certificado de firma', basic:'Hay una firma, pero no se ha podido extraer el certificado que contiene.', eli5:'Se ve que hay un sello, pero no se consigue leer a nombre de quién está.',
      desc:`${(a.p7Notes||[]).join('; ')||'La estructura PKCS#7 no incluye un certificado interpretable.'} Cobertura parcial: no se afirma nada sobre quién firma.` });
  }
  const cd = a.contentDigest;
  if(cd.state === 'mismatch'){
    f.push({ sev:'high', dim:'authenticity', id:'file.pe_signature_digest_mismatch', confidence:0.95, evidenceGroup:'pe_authenticode', evidence:{ state:'detected', algorithm:cd.algorithm, computed:cd.computed, declared:cd.declared },
      title:'El contenido del ejecutable NO coincide con lo que la firma declara haber firmado', basic:'El hash del programa, calculado aquí, es distinto del que la firma dice cubrir: el archivo se ha modificado después de firmarse, o la firma está mal formada.',
      eli5:'Es como un sobre sellado cuyo contenido ya no es el que se selló: o lo han abierto y cambiado, o el sello nunca correspondió a este contenido.',
      desc:`Hash ${cd.algorithm} calculado: ${cd.computed}\nHash declarado en la firma: ${cd.declared}\nSe calculó excluyendo CheckSum, la entrada de Security Directory y la Certificate Table, como exige el formato Authenticode. Una discrepancia es una señal técnica concreta de modificación posterior a la firma; no se afirma intención maliciosa (también puede deberse a una herramienta que parchea el archivo sin refirmar).` });
  } else if(cd.state === 'match'){
    f.push({ sev:'ok', dim:'authenticity', id:'file.pe_signature_digest_match', confidence:1, evidenceGroup:'pe_authenticode', evidence:{ state:'verified', algorithm:cd.algorithm, computed:cd.computed },
      title:`El hash del ejecutable (${cd.algorithm}) coincide con el declarado en la firma`, desc:`Hash Authenticode calculado: ${cd.computed}. Esto comprueba que el contenido no cambió respecto a lo que la firma declara, pero por sí solo NO verifica la firma criptográfica ni la confianza del certificado.` });
  } else {
    f.push({ sev:'low', dim:'authenticity', id:'file.pe_signature_digest_unchecked', confidence:1, evidenceGroup:'pe_authenticode', evidence:{ state:'unavailable', reason:cd.reason },
      title:'No se pudo comprobar la integridad del contenido frente a la firma', desc:`Motivo: ${cd.reason||'no determinado'}. No se afirma que el contenido coincida ni que no.` });
  }
  const sg = a.signature;
  if(sg.state === 'signature_verified'){
    f.push({ sev:'ok', dim:'authenticity', id:'file.pe_signature_verified', confidence:1, evidenceGroup:'pe_authenticode', evidence:{ state:'verified', signature_verified:true, certificate_chain:'unverified', revocation:'unchecked' },
      title:'La firma criptográfica es coherente con la clave pública del certificado incluido', desc:'Se ha comprobado con crypto.subtle que la firma del SignerInfo corresponde a la clave pública del certificado firmante, sobre los atributos firmados. Esto NO significa que el certificado sea de confianza: Vigía no valida la cadena hasta una autoridad de certificación (certificate_chain_unverified) ni consulta revocación (revocation_unchecked), así que no puede decir "firma confiable".' });
  } else if(sg.state === 'verification_failed'){
    f.push({ sev:'high', dim:'authenticity', id:'file.pe_signature_verification_failed', confidence:0.9, evidenceGroup:'pe_authenticode', evidence:{ state:'detected', reason:sg.reason },
      title:'La firma criptográfica NO coincide con la clave del certificado incluido', basic:'La comprobación matemática de la firma ha fallado.', eli5:'Es como un sello cuya huella no coincide con la del sello oficial que dice ser.',
      desc:`${sg.reason}. Puede deberse a una modificación posterior a la firma o a una firma construida a mano. Vigía no la presenta como válida.` });
  } else {
    f.push({ sev:'low', dim:'authenticity', id:'file.pe_signature_unverifiable', confidence:1, evidenceGroup:'pe_authenticode', evidence:{ state:'verification_unavailable', reason:sg.reason, certificate_chain:'unverified', revocation:'unchecked' },
      title:'Firma presente pero no verificable localmente', basic:'Vigía ha leído la firma, pero no ha podido comprobar criptográficamente que sea válida.', eli5:'Se ha leído el sello pero no hay forma de comprobar aquí que sea auténtico.',
      desc:`verification_unavailable: ${sg.reason||'no determinado'}. Sí se comprobó: estructura de la Certificate Table y lectura de certificado${cd.state==='match'?', y que el hash del ejecutable coincide con el declarado':''}. NO se comprobó: la firma criptográfica, la cadena hasta una CA de confianza (certificate_chain_unverified) ni la revocación (revocation_unchecked). Que no sea verificable aquí no implica que sea inválida.` });
  }
  return f;
}

/* ==================== v205-EXEC-02 — Mach-O dentro del módulo de ejecutables ====================
   Reutiliza parseMachO / buildMachOStructureFindings / parseCodeSignatureSuperBlob / buildCodeDirectoryFindings
   del analizador IPA sin duplicar ningún parser y sin tocar su semántica: aquí solo se llaman y se renombran los
   IDs de sus hallazgos (prefijo ipa. → file.) sobre COPIAS, para que el informe del módulo genérico sea
   coherente. Estados de firma separados: code_signature_present / code_signature_parsed (CodeDirectory leído) /
   verification_unavailable (la firma CMS NUNCA se verifica criptográficamente en Vigía). */
function analyzeMachOExecutable(bytes){
  const findings = [];
  const result = { state:'unavailable', isFat:false, archs:[], dylibs:[], loadCommands:{ detected:0, interpreted:0, unrecognized:0 }, codeSignature:[], encrypted:'no_determinable' };
  const rename = (arr)=>arr.map(x=>Object.assign({}, x, { id: x.id ? String(x.id).replace(/^ipa\./,'file.') : x.id }));
  let macho;
  try{ macho = parseMachO(bytes); }catch(e){ macho = { state:'unavailable', isMachO:true, anomalies:[{code:'internal_error', detail:String(e&&e.message||e).slice(0,80)}] }; }
  if(!macho || !macho.isMachO || macho.state === 'not_applicable'){
    findings.push({ sev:'low', id:'file.macho_unreadable', confidence:1, evidence:{ state:'unavailable' }, title:'No se pudo interpretar el archivo como Mach-O', desc:'La cabecera no es interpretable como Mach-O; no se afirma nada más sobre su contenido.' });
    return { findings, result };
  }
  result.state = macho.state; result.isFat = !!macho.isFat;
  if(macho.state === 'unavailable'){
    findings.push({ sev:'low', id:'file.macho_unreadable', confidence:1, evidence:{ state:'unavailable', anomalies:macho.anomalies }, title:'No se pudo interpretar la estructura Mach-O', desc:`Motivos: ${(macho.anomalies||[]).map(a=>a.code+(a.detail?` (${a.detail})`:'')).join(', ')||'no determinado'}. Esto no implica que el ejecutable sea inválido; cobertura no disponible.` });
    return { findings, result };
  }
  const slices = macho.isFat ? macho.slices : [macho];
  const readable = slices.filter(s=>s.state && s.state !== 'unavailable');
  result.archs = slices.map(s=>s.arch + (s.state==='unavailable' ? ' (no legible)' : ''));
  // Arquitectura(s)
  findings.push({ sev:'low', id:'file.macho_executable', confidence:1, evidence:{ state:'parsed', isFat:!!macho.isFat, sliceCount: slices.length, archs: result.archs },
    title:`Ejecutable Mach-O (macOS/iOS)${macho.isFat?` universal: ${slices.length} arquitectura(s)`:`: ${macho.arch}, ${macho.bits} bits`}`,
    basic:'Es un programa ejecutable para Mac/iOS. Vigía lee su estructura (arquitecturas, bibliotecas, firma de código), pero no analiza su código.',
    eli5:'Vigía lee la ficha técnica del programa (para qué máquina es, qué piezas usa, si lleva sello), pero no lo abre ni lo pone en marcha.',
    desc:`Arquitectura(s): ${result.archs.join(', ')}. Estado del análisis: ${macho.state==='found'?'completo':macho.state}${(macho.anomalies||[]).length?` (anomalías: ${macho.anomalies.map(a=>a.code).join(', ')})`:''}. La presencia de una arquitectura o biblioteca concretas es informativa, no indica por sí sola nada malicioso.` });
  let totalDetected = 0, totalInterpreted = 0, totalUnrec = 0; let anyEncrypted = false, anyEncInfo = false;
  for(const thin of readable){
    const label = macho.isFat ? thin.arch : null;
    totalDetected += thin.loadCommandsRead || 0; totalInterpreted += thin.parsedCount || 0;
    totalUnrec += (thin.loadCommands||[]).filter(c=>/^desconocido/.test(c.cmdName)).length;
    (thin.libraries||[]).forEach(l=>result.dylibs.push(l.path));
    if(thin.encryptionInfo){ anyEncInfo = true; if(thin.encryptionInfo.encrypted) anyEncrypted = true; }
    let sFindings = [];
    try{ sFindings = buildMachOStructureFindings(thin, label); }catch(_){ sFindings = []; }
    // El hallazgo de ausencia de firma del módulo IPA lo recalculo aquí con el vocabulario de estados de este parche.
    sFindings = rename(sFindings).filter(x=>x.id !== 'file.macho_code_signature_present' && x.id !== 'file.macho_code_signature_absent');
    findings.push(...sFindings);
    const prefix = label ? `[${label}] ` : '';
    if(thin.codeSignature){
      const sliceBase = macho.isFat ? (thin.offset||0) : 0;
      let cs = null;
      try{ cs = parseCodeSignatureSuperBlob(bytes, sliceBase + thin.codeSignature.dataoff, thin.codeSignature.datasize); }catch(_){ cs = { state:'unavailable', anomalies:[{code:'internal_error'}] }; }
      const parsed = cs && cs.state !== 'unavailable' && cs.codeDirectory && cs.codeDirectory.state !== 'not_detected';
      result.codeSignature.push({ arch: thin.arch, present:true, parsed: !!parsed, verified:false });
      findings.push({ sev:'ok', dim:'authenticity', id:'file.macho_code_signature', confidence:1, evidenceGroup:'macho_code_signature:'+(label||'thin'),
        evidence:{ state: parsed ? 'parsed' : 'detected', code_signature_present:true, code_signature_parsed: !!parsed, code_signature_verified:false, verification:'verification_unavailable', arch: label },
        title:`${prefix}Firma de código: presente (LC_CODE_SIGNATURE)${parsed?', CodeDirectory leído':', contenido no interpretable'}`,
        desc:`${parsed?`Identificador: ${cs.codeDirectory.identifier||'(no leído)'}${cs.codeDirectory.teamId?` · Equipo: ${cs.codeDirectory.teamId}`:''} · hash ${cs.codeDirectory.hashType}.`:'El bloque existe pero no se pudo interpretar con garantías.'}\ncode_signature_present: sí. code_signature_parsed: ${parsed?'sí':'no'}. code_signature_verified: NO — verification_unavailable: Vigía no verifica criptográficamente la firma CMS ni la cadena de certificados de Apple; que exista LC_CODE_SIGNATURE no significa que la firma sea válida (puede ser incluso una firma ad-hoc, sin identidad).` });
      if(parsed) findings.push(...rename(buildCodeDirectoryFindings(cs.codeDirectory, label)));
    } else {
      result.codeSignature.push({ arch: thin.arch, present:false, parsed:false, verified:false });
      findings.push({ sev:'low', dim:'authenticity', id:'file.macho_code_signature_absent', confidence:0.8, evidence:{ state:'not_detected', code_signature_present:false, arch: label },
        title:`${prefix}Sin bloque de firma de código (no hay LC_CODE_SIGNATURE)`, basic:'No se ha encontrado el load command de firma de código en la cabecera.', eli5:'Es como un documento sin ningún sello, ni siquiera uno provisional.',
        desc:'En macOS reciente y en iOS los ejecutables suelen llevar al menos una firma ad-hoc, pero un binario sin firmar es habitual en compilaciones locales, herramientas de desarrollo o software multiplataforma. Informativo, no concluyente.' });
    }
  }
  result.loadCommands = { detected: totalDetected, interpreted: totalInterpreted, unrecognized: totalUnrec };
  result.encrypted = anyEncrypted ? 'si' : (anyEncInfo ? 'no' : 'no_determinable');
  findings.push({ sev:'ok', id:'file.macho_load_commands', confidence:1, evidence:{ state: macho.state==='found'?'parsed':'partial', detected: totalDetected, interpreted: totalInterpreted, unrecognized: totalUnrec, slicesParsed: readable.length, slicesTotal: slices.length },
    title:`Load commands: ${totalDetected} detectados, ${totalInterpreted} interpretados${totalUnrec?`, ${totalUnrec} no reconocidos`:''}`,
    desc:`"Detectados" = load commands leídos de la cabecera; "interpretados" = aquellos de los que Vigía extrae campos concretos (segmentos, bibliotecas, UUID, firma, cifrado, versión mínima del sistema). El resto se cuenta pero no se interpreta en detalle. Cobertura: ${readable.length} de ${slices.length} arquitectura(s) legibles.` });
  findings.push({ sev:'ok', id:'file.macho_encryption', confidence:1, evidence:{ state:'parsed', encrypted: result.encrypted },
    title:`Código cifrado (LC_ENCRYPTION_INFO): ${result.encrypted==='si'?'sí':result.encrypted==='no'?'no':'no determinable'}`,
    desc: result.encrypted==='si' ? 'cryptid distinto de 0: el segmento de código está cifrado (típico de binarios distribuidos por la App Store); su contenido no es legible aquí.' : result.encrypted==='no' ? 'LC_ENCRYPTION_INFO presente con cryptid = 0: el código no está cifrado.' : 'El binario no incluye LC_ENCRYPTION_INFO ni LC_ENCRYPTION_INFO_64, así que no se puede afirmar cifrado ni lo contrario a partir de la cabecera.' });
  if(result.dylibs.length) findings.push({ sev:'ok', id:'file.macho_dylib_summary', confidence:1, evidence:{ state:'parsed', count: result.dylibs.length }, title:`Dylibs enlazadas: ${result.dylibs.length}`, desc:[...new Set(result.dylibs)].slice(0,40).join('\n') + (result.dylibs.length>40?`\n… y ${result.dylibs.length-40} más.`:'') + '\nLa presencia de una biblioteca concreta es informativa, no maliciosa.' });
  return { findings, result };
}

async function analyzeExecutableFile(file){
  const buf = await readFileAsArrayBuffer(file);
  const bytes = new Uint8Array(buf);
  const findings = [];
  const ext = getExt(file.name);
  const sig = detectMagicSignature(bytes);
  let extraText = '', extraTitle = '', urls = [];
  let authenticodeResult = null, machoResult = null, peDeepResult = null, elfDeepResult = null;

  const scriptExts = ['bat','cmd','vbs','vbe','js','jse','wsf','ps1','psm1','sh','py','hta'];
  const binaryTypes = ['EXE','ELF','MACHO'];

  if(scriptExts.includes(ext) && !binaryTypes.includes(sig.type)){
    let text;
    try{
      text = (bytes[0]===0xFF && bytes[1]===0xFE) ? new TextDecoder('utf-16le').decode(bytes.subarray(2)) : new TextDecoder('utf-8').decode(bytes);
    }catch(e){ text = toLatin1String(bytes); }
    const res = scanScriptText(text, ext);
    findings.push(...res.findings);
    urls = res.urls;
    if(res.decodedCommand){ extraTitle = 'Comando decodificado (desde -EncodedCommand)'; extraText = res.decodedCommand; }
    if(findings.length===0){
      findings.push({sev:'ok', id:'script.no_risk_patterns', confidence:1, evidence:{}, title:'Sin patrones de riesgo detectados en el script', desc:'Un escaneo de texto simple no encontró ninguno de los patrones conocidos de descarga remota, ejecución oculta u ofuscación para este tipo de script. Un atacante decidido siempre puede evadir un escaneo basado en patrones.'});
    }
  } else if(sig.type === 'EXE'){
    const pe = parsePE(bytes);
    if(pe){
      findings.push({sev:'ok', id:'file.pe_valid_header', confidence:1, evidence:{isDLL:pe.isDLL, machine:pe.machineName, subsystem:pe.subsystemName, sections:pe.numSections}, title:`Cabecera PE válida: ${pe.isDLL?'DLL':'EXE'}, ${pe.machineName}, subsistema ${pe.subsystemName}`, desc:`${pe.numSections} sección(es) en el binario.`});
      const packerHits = pe.sections.filter(s=>PACKER_SECTION_NAMES.some(p=>s.name.toUpperCase().includes(p)));
      if(packerHits.length){
        findings.push({sev:'med', dim:'threat', id:'file.pe_known_packer', confidence:0.75, evidenceGroup:'pe.packing_indicators', evidence:{packers:packerHits.map(s=>s.name), note:'v206: antes sev alta; empaquetado ≠ malware'}, title:`Sección(es) de empaquetador/protector conocido: ${packerHits.map(s=>s.name).join(', ')}`, basic:'El programa está protegido con una herramienta que oculta cómo funciona por dentro, dificultando también su análisis.', eli5:'Es como una caja envuelta en varias capas de papel opaco: se usa tanto para proteger un programa legítimo como para esconder algo que no se quiere que se vea a simple vista.', desc:'El binario está comprimido/protegido con un empaquetador conocido. Se usa tanto en software legítimo como en malware, precisamente para dificultar el análisis estático. Trátalo con más cautela si no esperabas este archivo.'});
      }
      if(!pe.hasCertTable){
        findings.push({sev:'med', dim:'authenticity', id:'file.pe_no_signature', confidence:0.9, evidence:{ state:'not_detected' }, title:'Sin firma digital (Authenticode)', basic:'El programa no lleva ninguna firma digital que confirme quién lo ha creado.', eli5:'Es como un paquete sin remitente en la etiqueta: no significa automáticamente que sea peligroso, pero si dice venir de una empresa conocida, sorprende que no lleve su sello de garantía.', desc:'El ejecutable no declara un certificado de firma de código. No es concluyente (mucho software legítimo tampoco firma), pero un archivo sin firmar que dice ser de un editor reconocido es motivo de sospecha adicional.'});
      } else {
        // v205-EXEC-01: antes solo "declara una firma"; ahora se lee la Certificate Table y se separan presencia,
        // certificado, integridad del contenido y verificación criptográfica (ver parseAuthenticodeCertificateTable).
        const auth = await parseAuthenticodeCertificateTable(bytes, pe);
        findings.push(...buildAuthenticodeFindings(auth));
        authenticodeResult = auth;
      }
    } else {
      findings.push({sev:'high', id:'file.pe_invalid_structure', confidence:0.9, evidence:{}, title:'Cabecera "MZ" presente pero sin estructura PE válida', basic:'El archivo empieza como un programa de Windows, pero su estructura interna está rota o no tiene sentido.', eli5:'Es como una caja que por fuera parece un electrodoméstico de una marca conocida, pero cuyas piezas de dentro no encajan como deberían — corrupto, mal construido o manipulado.', desc:'El archivo comienza como un ejecutable DOS/Windows pero su cabecera PE es inválida o está corrupta/manipulada.'});
    }
    const wholeText = toLatin1String(bytes);
    if(pe){
      // v206 fase 2: análisis estructural profundo (imports reales, mitigaciones, secciones, overlay, Debug/PDB, Rich Header).
      try{
        peDeepResult = parsePeDeep(bytes, pe);
        findings.push(...buildPeDeepFindings(pe, peDeepResult, wholeText));
        // v206 segunda auditoría: imphash, hashes por sección, TLS callbacks, exports, .NET, manifiesto, PE incrustado
        { const extras = parsePeExtras(bytes, pe, peDeepResult); const imph = peImphash(peDeepResult); const secH = [];
          for(const sx of peDeepResult.sections.slice(0, 12)){ if(sx.rawSize > 0 && sx.rawPointer > 0 && sx.rawPointer < bytes.length && sx.rawSize <= 16 * 1024 * 1024){ try{ const h = await sha256Hex(bytes.subarray(sx.rawPointer, Math.min(bytes.length, sx.rawPointer + sx.rawSize))); if(h) secH.push({ name:sx.name, size:sx.rawSize, sha256:h }); }catch(_){ /* sin hash */ } } }
          peDeepResult.extras = extras; peDeepResult.imphash = imph ? imph.hash : null; findings.push(...buildPeAuditFindings(pe, peDeepResult, extras, imph, secH, wholeText)); }
        // capas de evidencia: cadena encontrada vs import real vs uso potencial
        const impMap = peImportedNames(peDeepResult);
        const strHits = SUSPICIOUS_PE_APIS.filter(a=>wholeText.includes(a));
        if(strHits.length){
          const real = strHits.filter(a=>[...impMap.keys()].some(n=>n === a || n === a+'A' || n === a+'W'));
          const onlyStr = strHits.filter(a=>!real.includes(a));
          findings.push({ sev:'ok', id:'file.pe_api_evidence_layers', confidence:0.9, evidence:{ state:'parsed', stringsFound: strHits, realImports: real, stringOnly: onlyStr }, title:`APIs sensibles: ${real.length} como import real, ${onlyStr.length} solo como texto`, basic:'Se distingue entre APIs que el programa declara importar y APIs que solo aparecen como texto en el archivo.', eli5:'No es lo mismo que una palabra aparezca escrita en un libro que que el libro la use: aquí se separan las dos cosas.',
            desc:`Import real (tabla de imports): ${real.join(', ') || '—'}. Solo cadena de texto (puede ser un dato, un nombre resuelto dinámicamente en tiempo de ejecución o contenido empaquetado): ${onlyStr.join(', ') || '—'}. «Uso potencial»: una API importada puede o no llamarse; Vigía no ejecuta ni desensambla el programa.` });
        }
      }catch(e){ findings.push({ sev:'low', id:'file.pe_deep_error', confidence:1, evidence:{ state:'partial' }, title:'Análisis profundo de PE interrumpido por un error controlado', desc:String(e && e.message || e).slice(0,160) + ' Resultado parcial: no equivale a «sin hallazgos».' }); }
    }
    const apiHits = SUSPICIOUS_PE_APIS.filter(a=>wholeText.includes(a));
    if(apiHits.length >= 3){
      findings.push({sev:'med', id:'file.pe_sensitive_api_mentions', confidence:0.7, evidence:{matches:apiHits}, title:`${apiHits.length} función(es) de API sensibles mencionadas en el binario`, basic:'El programa hace referencia a funciones del sistema capaces de inyectar código, descargar contenido o registrar lo que escribes.', eli5:'Son las mismas herramientas que usaría alguien para manipular otro programa desde dentro o para espiar lo que tecleas — no confirma que se usen de verdad, pero es una combinación que aparece mucho en software malicioso.', desc:`Incluye: ${apiHits.slice(0,10).join(', ')}. Esto es un escaneo de texto simple (no confirma que se llamen realmente ni cómo), pero esta combinación es típica de inyección de código, descarga remota o registro de teclas.`});
    }
  } else if(sig.type === 'ELF'){
    const elf = parseElf(bytes);
    try{ elfDeepResult = parseElfDeep(bytes); findings.push(...buildElfDeepFindings(elf, elfDeepResult)); }
    catch(e){ findings.push({ sev:'low', id:'file.elf_deep_error', confidence:1, evidence:{ state:'partial' }, title:'Análisis profundo de ELF interrumpido por un error controlado', desc:String(e && e.message || e).slice(0,160) + ' Resultado parcial: no equivale a «sin hallazgos».' }); }
    try{ const secInfo = parseElfSections(bytes, elfDeepResult); findings.push(...buildElfAuditFindings(elfDeepResult, secInfo, toLatin1String(bytes))); if(elfDeepResult) elfDeepResult.sectionsInfo = secInfo; }catch(e){ findings.push({ sev:'low', id:'file.elf_audit_error', confidence:1, evidence:{ state:'partial' }, title:'Auditoría adicional de ELF interrumpida por un error controlado', desc:String(e && e.message || e).slice(0,160) + ' Resultado parcial.' }); }
    if(elf) findings.push({sev:'ok', id:'file.elf_valid_header', confidence:1, evidence:{type:elf.typeName, machine:elf.machineName, bits:elf.is64?64:32}, title:`Cabecera ELF válida: ${elf.typeName}, ${elf.machineName}, ${elf.is64?'64':'32'}-bit`, desc:'Ejecutable/objeto para Linux o Unix.'});
    const wholeText = toLatin1String(bytes);
    if(wholeText.includes('LD_PRELOAD')) findings.push({sev:'med', id:'file.elf_ld_preload', confidence:0.7, evidence:{}, title:'Referencia a LD_PRELOAD', basic:'El programa puede cargar código propio antes que el del propio sistema operativo.', eli5:'Es como colarse el primero en la fila para sustituir una pieza del sistema antes de que este arranque de verdad — una técnica muy usada en Linux tanto legítimamente como para ocultar código malicioso.', desc:'Técnica de persistencia/inyección habitual en Linux para cargar una librería antes que las del sistema.'});
    if(/\/dev\/tcp\/|nc -e/i.test(wholeText)) findings.push({sev:'high', id:'file.elf_reverse_shell_strings', confidence:0.8, evidence:{}, title:'Cadenas asociadas a shell reversa', basic:'El programa contiene fragmentos típicos de una conexión que daría el control remoto de tu equipo a otra persona.', eli5:'Es como encontrar un cable tendido en secreto hacia otra casa: quien esté al otro lado podría acabar controlando tu equipo a distancia.', desc:'Se encontraron cadenas típicas de una conexión de red inversa embebidas en el binario.'});
  } else if(sig.type === 'MACHO'){
    // v205-EXEC-02: análisis propio dentro de este módulo, reutilizando el parser Mach-O del analizador IPA.
    const mo = analyzeMachOExecutable(bytes);
    findings.push(...mo.findings);
    machoResult = mo.result;
  } else if(sig.type === 'ZIP' && ext === 'jar'){
    findings.push({sev:'low', id:'file.jar_archive', confidence:1, evidence:{}, title:'Archivo JAR (Java)', basic:'Es un programa de Java, que por dentro es en realidad un archivo comprimido ejecutable.', eli5:'Es como una caja de herramientas que además de contener piezas, sabe montarse sola cuando la abres — para ver todo su contenido en detalle, usa la pestaña de Comprimidos.', desc:'Es un contenedor ZIP ejecutable con la máquina virtual de Java. Usa la pestaña "Comprimidos" para listar su contenido completo, o revisa aquí solo el aviso general.'});
  } else {
    findings.push({sev:'high', id:'file.exec_content_unrecognized', confidence:0.9, evidence:{detected:sig.label}, title:`Contenido no reconocido como ejecutable/script válido: ${sig.label}`, basic:'El archivo no tiene la estructura que debería tener según lo que su nombre sugiere.', eli5:'Es como abrir una caja que dice contener un electrodoméstico y no encontrar ninguna de las piezas que debería traer — algo no encaja en cómo está construido el archivo.', desc:'El archivo no coincide con la estructura esperada según su extensión.'});
  }

  // Discordancia extensión vs contenido real para binarios
  const expectedBinary = { exe:'EXE', dll:'EXE', scr:'EXE', com:'EXE', elf:'ELF' }[ext];
  if(expectedBinary && sig.type !== expectedBinary && !(expectedBinary==='EXE' && sig.type==='OLE2')){
    findings.push({sev:'high', id:'file.exec_extension_mismatch', confidence:0.9, evidence:{ext, detected:sig.label}, title:`Extensión ".${ext}" pero contenido real: ${sig.label}`, basic:'El archivo dice ser una cosa por su nombre, pero por dentro es otra completamente distinta.', eli5:'Es como una caja etiquetada como "juguete" que en realidad contiene otra cosa muy distinta — el nombre se puede escribir como se quiera, pero lo que hay dentro no engaña a quien mira de verdad.', desc:'La extensión no coincide con el contenido real del archivo.'});
  }

  const entropy = shannonEntropy(bytes.length > 2_000_000 ? bytes.subarray(0,2_000_000) : bytes);
  const entropyNote = bytes.length > 2_000_000 ? ' (calculada sobre los primeros 2 MB)' : '';
  if(entropy > 7.5){
    findings.push({sev:'med', id:'file.exec_high_entropy', confidence:0.6, evidence:{entropy}, title:`Entropía muy alta: ${entropy.toFixed(2)}/8${entropyNote}`, basic:'El contenido del archivo parece datos aleatorios, típico de algo comprimido, cifrado o empaquetado.', eli5:'Es como intentar leer un texto y encontrarte solo con ruido sin ningún patrón reconocible — pasa tanto con programas legítimos comprimidos como con contenido cifrado a propósito para ocultar lo que hay dentro.', desc:'Un valor cercano a 8 indica datos con aspecto aleatorio: típico de contenido comprimido, cifrado o empaquetado. Ni es exclusivo de malware ni lo descarta. Muchos instaladores legítimos también están comprimidos.'});
  }

  if(urls.length){
    extraTitle = extraTitle || 'Enlaces encontrados en el script';
    extraText = extraText ? extraText + '\n\nEnlaces: ' + urls.join(', ') : 'Enlaces: ' + urls.join(', ');
  }

  return { findings, sig, sizeKB:(file.size/1024).toFixed(1), urls, extraTitle, extraText, authenticode: authenticodeResult, macho: machoResult, peDeep: peDeepResult, elfDeep: elfDeepResult };
}

document.getElementById('exe-analyze-btn').addEventListener('click', async ()=>{
  const fileInput = document.getElementById('exe-file'); const f = fileInput.files[0];
  const status = document.getElementById('exe-status');
  const out = document.getElementById('archivos-results');
  if(!f){ VigiaRuns.say('archivos-results', '<p class="hint">Selecciona un ejecutable o script.</p>'); return; }
  const sizeErr = validateFileSize(f, MAX_GENERIC_FILE_SIZE);
  if(sizeErr){ VigiaRuns.say('archivos-results', sizeErr); return; }
  const run = VigiaRuns.begin('archivos-results', { key:'exe', button: document.getElementById('exe-analyze-btn'), statusEl: status, mode:'exe', inputs:[fileInput], label:'Análisis de ejecutable o script' });   // v234
  if(!run) return;
  try{
    run.stage('analizando el archivo…');
    const res = await run.guard(analyzeExecutableFile(f));
    run.stage('calculando la huella del archivo…');
    const hash = await run.guard(computeFileHash(f));
    run.check();   // v234
    checkHashCorrelation(hash, res.findings);
    run.done('listo');
    const score = computeHeadlineScore(res.findings, 'archivos');
    saveHistory('archivo', f.name, score, {hash, findings: res.findings});
    const uid = 'ex' + Math.random().toString(36).slice(2,10);
    const pdfExtraTitle = res.extraTitle || (hash ? 'Hash SHA-256' : '');
    const pdfExtraText = [res.extraText, hash ? ('SHA-256: '+hash) : ''].filter(Boolean).join('\n\n');
    registerReport(uid, {
      kind:'ejecutable', title:'Informe de análisis de ejecutable/script', subject:`${f.name} (${res.sig.label}, ${res.sizeKB} KB)`,
      score, findings: res.findings, extraTitle: pdfExtraTitle, extraText: pdfExtraText,
      disclaimer:'Análisis estático heurístico (cabeceras, entropía, patrones de texto). No ejecuta el archivo ni sustituye un antivirus o una sandbox de análisis dinámico.'
    });
    out.innerHTML = `<div class="card">
      <div class="row vg-row-end">${exportButtonHtml(uid)}</div>
      ${renderVerdict(score, null, 'archivos', res.findings)}
      ${renderAnalyzedSubject('Archivo analizado', `${f.name} (${res.sig.label}, ${res.sizeKB} KB)`)}
      ${renderDimensionBars(computeDimensionScores(res.findings, 'ejecutable'))}
      <div class="result-block">${renderFindings(res.findings, 'archivos')}</div>
      ${res.extraText ? `<div class="result-block"><h3>${escapeHtml(res.extraTitle)}</h3><textarea rows="4" readonly>${escapeHtml(res.extraText)}</textarea></div>` : ''}
      ${renderHashBlock(hash, uid)}
    </div>${renderFileHyperlinks(res.urls)}
    <p class="disclaimer">Análisis estático local (cabeceras binarias, entropía, secciones de empaquetadores, y patrones de texto en scripts). Vigía nunca ejecuta el archivo. Esto no sustituye un antivirus ni una sandbox de análisis dinámico.</p>`;
    pulseSignal(score);
  }catch(err){
    if(run.isStale(err)) return;
    run.fail(`<p class="hint">No se pudo analizar el archivo (${escapeHtml(err.message||'error desconocido')}).</p>`);
  }finally{ run.end(); }
});
document.getElementById('exe-clear-btn').addEventListener('click', ()=>{
  document.getElementById('exe-file').value='';
  document.getElementById('exe-status').textContent='';
  document.getElementById('archivos-results').innerHTML='';
});

/* ==================== SUB-MÓDULO: ARCHIVOS COMPRIMIDOS ==================== */

const DANGEROUS_ARCHIVE_EXTS = ['exe','dll','scr','com','msi','bat','cmd','vbs','vbe','js','jse','wsf',
  'ps1','psm1','hta','jar','lnk','reg','iso','img','apk'];

function checkDoubleExtension(name){
  // v206: también .lnk (Windows oculta SIEMPRE su extensión), .ps1, .msi, .com, .vbe, .wsf y más señuelos (pptx, rtf, csv, zip)
  return /\.(pdf|doc|docx|xls|xlsx|ppt|pptx|rtf|csv|jpg|jpeg|png|gif|txt|mp3|mp4|zip)\.(exe|scr|js|bat|vbs|vbe|wsf|cmd|jar|hta|lnk|ps1|msi|com)$/i.test(name);
}

async function gunzipBytes(bytes){
  if(typeof DecompressionStream === 'undefined') return null;
  try{
    const ds = new DecompressionStream('gzip');
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
    const buf = await new Response(stream).arrayBuffer();
    return new Uint8Array(buf);
  }catch(e){ return null; }
}

function parseTar(bytes){
  const entries = [];
  const blockSize = 512;
  let pos = 0;
  let guard = 0;
  while(pos + blockSize <= bytes.length && guard < 100000){
    guard++;
    let allZero = true;
    for(let i=0;i<blockSize;i++){ if(bytes[pos+i]!==0){ allZero=false; break; } }
    if(allZero) break;
    const name = toLatin1String(bytes.subarray(pos, pos+100)).replace(/\0.*$/,'');
    if(!name){ break; }
    const sizeStr = toLatin1String(bytes.subarray(pos+124, pos+136)).replace(/\0.*$/,'').trim();
    const size = parseInt(sizeStr, 8) || 0;
    const typeflag = String.fromCharCode(bytes[pos+156] || 0x30);
    entries.push({ name, size, dir: typeflag === '5' });
    const dataBlocks = Math.ceil(size / blockSize);
    pos += blockSize + dataBlocks*blockSize;
    if(size < 0 || dataBlocks > 1000000) break; // salvaguarda ante datos corruptos
  }
  return entries;
}

/* =========================================================================
   v206 FASE 3 — COMPRIMIDOS: núcleo de auditoría. Todo es ESTRUCTURAL y acotado: nunca se extrae nada a disco, nunca se
   sigue un enlace, nunca se ejecuta contenido. Los nombres de entrada son datos no confiables.
   ========================================================================= */
const ARCH_ESCAPE_KINDS = ['parent_traversal','absolute','unc','device_path','drive_letter'];
const ARCH_INVISIBLE_RE = /[\u200B-\u200F\u2060\uFEFF\u00AD]/;
const ARCH_BIDI_RE = /[\u202A-\u202E\u2066-\u2069]/;
function archivePathViews(raw){
  const sep = s => s.replace(/\\/g, '/');
  const decode = s => { let cur = s; for(let i = 0; i < 3; i++){ if(!/%[0-9a-f]{2}/i.test(cur)) break; let n; try{ n = decodeURIComponent(cur); }catch(_){ n = cur.replace(/%([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16))); } if(n === cur) break; cur = n; } return cur; };
  const uni = s => { let t = s.replace(/[\uFF0E\u2024\uFE52\u2E2E]/g, '.').replace(/[\uFF0F\u2215\u29F8\u2044\u2571]/g, '/').replace(/[\uFF3C\u29F5\uFE68\u2216\u29F9]/g, '/'); try{ t = t.normalize('NFKC'); }catch(_){ /* sin normalize */ } return t.replace(ARCH_INVISIBLE_RE, '').replace(ARCH_BIDI_RE, ''); };
  const dec = decode(raw);
  return [['literal', sep(raw)], ['percent_encoded', sep(dec)], ['unicode_lookalike', sep(uni(raw))], ['encoded_unicode', sep(uni(dec))]];
}
function archiveEvalPath(p){
  const kinds = []; const segs = p.split('/');
  if(segs.some(s => s.trim() === '..')) kinds.push('parent_traversal');
  if(/^\/\/[?.]\//.test(p)) kinds.push('device_path'); else if(p.startsWith('//')) kinds.push('unc'); else if(p.startsWith('/')) kinds.push('absolute');
  if(/^[a-zA-Z]:/.test(p)) kinds.push('drive_letter');
  if(p === '~' || p.startsWith('~/')) kinds.push('home_tilde');
  if(segs.some((s, i) => s.includes(':') && !(i === 0 && /^[a-zA-Z]:$/.test(s)))) kinds.push('ntfs_ads');
  if(segs.some(s => /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i.test(s))) kinds.push('reserved_device');
  if(segs.some(s => s.length > 1 && s !== '..' && /[ .]$/.test(s))) kinds.push('trailing_dot_space');
  return kinds;
}
/* Clasifica un nombre de entrada. Devuelve { issues:[{kind, variant}], escapes:boolean, normalized:string }.
   variant = en qué «vista» aparece primero el problema: literal (tal cual), percent_encoded, unicode_lookalike,
   encoded_unicode. Si solo aparece tras decodificar/normalizar, además es una DISCREPANCIA DE NORMALIZACIÓN: un
   extractor que decodifica verá otra ruta distinta de la que muestra un listado literal. */
function classifyArchiveEntryPath(name){
  const raw = String(name == null ? '' : name); const issues = []; const seen = new Set(); const add = (k, v) => { if(!seen.has(k)){ seen.add(k); issues.push({ kind:k, variant:v }); } };
  if(raw.indexOf('\0') >= 0) add('null_byte', 'literal');
  if(/[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(raw)) add('control_chars', 'literal');
  if(ARCH_BIDI_RE.test(raw)) add('bidi_override', 'literal'); else if(ARCH_INVISIBLE_RE.test(raw)) add('invisible_chars', 'literal');
  if(raw.length > 1024) add('very_long_name', 'literal');
  const views = archivePathViews(raw.split('\0')[0]);
  for(const [variant, p] of views) for(const k of archiveEvalPath(p)) add(k, variant);
  return { issues, escapes: issues.some(i => ARCH_ESCAPE_KINDS.includes(i.kind)), normalized: views[3][1] };
}
// v206: ya no marca «a..b» (antes name.includes('..') daba falsos positivos); solo segmentos «..» exactos y rutas absolutas/UNC/unidad, también codificadas.
function checkPathTraversal(name){ return classifyArchiveEntryPath(name).escapes; }

/* Resuelve un destino de enlace SIN tocar ningún sistema de ficheros: «inside_tree» / «escapes_tree» / «absolute». */
function resolveArchiveLinkTarget(entryName, target, relativeToRoot){
  const t = String(target || '').replace(/\\/g, '/'); if(!t) return 'empty';
  if(/^\//.test(t) || /^[a-zA-Z]:/.test(t)) return 'absolute';
  const base = relativeToRoot ? [] : String(entryName).replace(/\\/g, '/').split('/').filter(Boolean).slice(0, -1);
  const stack = base.slice();
  for(const seg of t.split('/')){ if(seg === '' || seg === '.') continue; if(seg === '..'){ if(!stack.length) return 'escapes_tree'; stack.pop(); } else stack.push(seg); }
  return 'inside_tree';
}
function archiveCanonicalKey(name){
  let t = String(name).replace(/\\/g, '/'); try{ t = t.normalize('NFKC'); }catch(_){ /* sin normalize */ }
  return t.replace(ARCH_INVISIBLE_RE, '').split('/').filter(s => s !== '' && s !== '.').map(s => s.replace(/[ .]+$/, '')).join('/').toLowerCase();
}
function detectArchiveCollisions(entries, findings){
  if(!entries.length) return;
  const exact = new Map(), fold = new Map();
  for(const e of entries){ const n = String(e.name).replace(/\\/g, '/').replace(/\/$/, ''); (exact.get(n) || exact.set(n, []).get(n)).push(e); }
  for(const [n, list] of exact){ const k = archiveCanonicalKey(n); (fold.get(k) || fold.set(k, []).get(k)).push([n, list]); }
  const dups = [], collisions = [];
  for(const [n, list] of exact){ if(list.length > 1){ const sigs = new Set(list.map(e => `${e.uncSize != null ? e.uncSize : e.size}:${e.crc != null ? e.crc : ''}`)); dups.push({ name:n, count:list.length, differentContent: sigs.size > 1, executable: DANGEROUS_ARCHIVE_EXTS.includes(getExt(n)) }); } }
  for(const [k, groups] of fold){ if(groups.length > 1) collisions.push({ key:k, names: groups.map(g => g[0]).slice(0, 6), executable: groups.some(g => DANGEROUS_ARCHIVE_EXTS.includes(getExt(g[0]))) }); }
  // fichero vs directorio con el mismo nombre (otra extracción puede sobrescribir/ocultar)
  const dirKeys = new Set(); for(const e of entries){ const parts = archiveCanonicalKey(e.name).split('/'); for(let i = 1; i < parts.length; i++) dirKeys.add(parts.slice(0, i).join('/')); if(e.dir) dirKeys.add(archiveCanonicalKey(e.name)); }
  const fileDir = entries.filter(e => !e.dir && dirKeys.has(archiveCanonicalKey(e.name))).map(e => e.name).slice(0, 6);
  if(dups.length) findings.push({ sev: dups.some(d => d.differentContent) ? 'med' : 'low', dim:'threat', id:'file.archive_duplicate_entries', confidence:0.9, evidence:{ state:'detected', count:dups.length, examples:dups.slice(0, 8) },
    title: `${dups.length} nombre(s) repetido(s) dentro del comprimido${dups.some(d => d.differentContent) ? ' con contenido distinto' : ''}`, basic:'Hay varias entradas con exactamente el mismo nombre.', eli5:'Dos cajas con la misma etiqueta: según el programa que abras, verás una u otra, o una machacará a la otra.',
    desc:`Repetidos: ${dups.slice(0, 5).map(d => `${d.name} ×${d.count}${d.differentContent ? ' (contenido distinto)' : ''}`).join('; ')}. Es una técnica de evasión conocida: un visor muestra la primera entrada y un extractor deja en disco la última. Si el contenido es idéntico es solo un archivo mal generado.` });
  if(collisions.length) findings.push({ sev: collisions.some(c => c.executable) ? 'med' : 'low', dim:'threat', id:'file.archive_name_collision', confidence:0.8, evidence:{ state:'detected', count:collisions.length, examples:collisions.slice(0, 6) },
    title:`${collisions.length} grupo(s) de nombres que colisionan al extraerse (mayúsculas/Unicode/puntos finales)`, basic:'Nombres distintos que en Windows o macOS acabarían siendo el mismo archivo.', eli5:'«Foto.jpg» y «foto.JPG» son dos archivos en Linux pero uno solo en Windows: al extraer, uno pisa al otro.',
    desc:`Ejemplos: ${collisions.slice(0, 3).map(c => c.names.join(' ≈ ')).join('; ')}. Puede sobrescribir un archivo por otro al extraer en sistemas insensibles a mayúsculas o que normalizan Unicode.${collisions.some(c => c.executable) ? ' Algún nombre es ejecutable.' : ''}` });
  if(fileDir.length) findings.push({ sev:'low', id:'file.archive_file_dir_conflict', confidence:0.8, evidence:{ state:'detected', names:fileDir }, title:'Un nombre aparece a la vez como archivo y como carpeta', basic:'Hay entradas que se pisan al extraer (archivo frente a carpeta).', eli5:'Una etiqueta que es a la vez una caja y una carpeta: el programa de extracción no sabrá qué hacer.', desc:`Nombres: ${fileDir.join(', ')}. Puede romper la extracción o permitir que una entrada oculte a otra.` });
}
function evaluateArchiveListing(listing, findings){
  const infos = listing.map(e => ({ e, c: classifyArchiveEntryPath(e.name) }));
  const traversal = infos.filter(x => x.c.escapes);
  if(traversal.length){ const variantCount = {}; traversal.forEach(x => { const v = x.c.issues.find(i => ARCH_ESCAPE_KINDS.includes(i.kind)); variantCount[v.variant] = (variantCount[v.variant] || 0) + 1; });
    const kindCount = {}; traversal.forEach(x => x.c.issues.filter(i => ARCH_ESCAPE_KINDS.includes(i.kind)).forEach(i => { kindCount[i.kind] = (kindCount[i.kind] || 0) + 1; }));
    const hidden = traversal.filter(x => !x.c.issues.some(i => ARCH_ESCAPE_KINDS.includes(i.kind) && i.variant === 'literal')).length;
    findings.push({sev:'high', id:'file.zip_path_traversal', confidence: hidden ? 0.85 : 0.9, evidence:{count:traversal.length, example:traversal[0].e.name, kinds:kindCount, variants:variantCount, normalization_discrepancy: hidden}, title:`${traversal.length} entrada(s) con ruta de salida del directorio (\"zip slip\")`, basic:'Algunos archivos dentro del comprimido tienen nombres diseñados para escribir fuera de la carpeta donde deberían descomprimirse.', eli5:'Es como una carta con una dirección de entrega falsificada, pensada para que el cartero la deje en otra casa distinta a la que debería — en un programa mal protegido, ese archivo podría acabar escribiéndose en un lugar del ordenador donde no debería estar.',
      desc:`Ejemplo: ${traversal[0].e.name}. Un nombre de archivo con \"../\" o una ruta absoluta puede, en programas de descompresión mal protegidos, escribir fuera de la carpeta de destino, una vulnerabilidad clásica de archivos comprimidos maliciosos. Tipos detectados: ${Object.entries(kindCount).map(([k, v]) => `${{ parent_traversal:'«..»', absolute:'ruta absoluta', unc:'ruta UNC', device_path:'ruta de dispositivo', drive_letter:'letra de unidad' }[k]} ×${v}`).join(', ')}.${hidden ? ` ${hidden} solo se revela tras decodificar porcentajes/Unicode: un listado literal no lo mostraría pero un extractor sí.` : ''}` });
  }
  const odd = infos.filter(x => x.c.issues.some(i => ['null_byte','control_chars','bidi_override','invisible_chars','ntfs_ads','reserved_device','trailing_dot_space','very_long_name'].includes(i.kind)));
  if(odd.length){ const kinds = {}; odd.forEach(x => x.c.issues.forEach(i => { if(!ARCH_ESCAPE_KINDS.includes(i.kind) && i.kind !== 'home_tilde') kinds[i.kind] = (kinds[i.kind] || 0) + 1; }));
    const strong = !!(kinds.null_byte || kinds.bidi_override);
    findings.push({ sev: strong ? 'high' : 'low', dim:'threat', id:'file.archive_entry_name_oddities', confidence: strong ? 0.8 : 0.5, evidence:{ state:'detected', count:odd.length, kinds, examples: odd.slice(0, 5).map(x => x.e.name.replace(/[\u202A-\u202E\u2066-\u2069\u0000-\u001f]/g, ch => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`)) },
      title:`${odd.length} entrada(s) con nombres de aspecto manipulado${strong ? ' (byte nulo o texto invertido)' : ''}`, basic:'Algunos nombres contienen caracteres de control, invisibles, nombres reservados de Windows o flujos alternativos.', eli5:'Nombres con trucos: letras invisibles, o que se muestran al revés para que «exe» parezca «txt».',
      desc:`Tipos: ${Object.entries(kinds).map(([k, v]) => `${{ null_byte:'byte nulo', control_chars:'caracteres de control', bidi_override:'inversión de texto (RLO/LRO)', invisible_chars:'caracteres invisibles', ntfs_ads:'flujo alternativo NTFS (:)', reserved_device:'nombre de dispositivo Windows', trailing_dot_space:'punto/espacio final', very_long_name:'nombre larguísimo' }[k]} ×${v}`).join(', ')}. Un byte nulo o un RLO pueden hacer que la extensión mostrada no sea la real.` });
  }
  const doubleExt = listing.filter(e => checkDoubleExtension(e.name));
  if(doubleExt.length){
    findings.push({sev:'high', id:'file.zip_double_extension', confidence:0.85, evidence:{count:doubleExt.length, example:doubleExt[0].name}, title:`${doubleExt.length} archivo(s) con doble extensión`, basic:'Hay archivos dentro cuyo nombre está disfrazado para parecer un documento, aunque en realidad son programas.', eli5:'Es como un caramelo envuelto en el papel de otro distinto: \"factura.pdf.exe\" parece un PDF a simple vista, pero el final real \".exe\" es el que manda.', desc:`Ejemplo: ${doubleExt[0].name}. Un nombre como \"factura.pdf.exe\" oculta la extensión ejecutable real tras una extensión de documento conocida.`});
  }
  const dangerous = listing.filter(e => DANGEROUS_ARCHIVE_EXTS.includes(getExt(e.name)));
  if(dangerous.length){
    findings.push({sev:'med', id:'file.zip_executable_entries', confidence:1, evidenceGroup:'archive.nested_exec', evidence:{count:dangerous.length, examples:dangerous.slice(0, 10).map(e => e.name)}, title:`${dangerous.length} archivo(s) ejecutable(s)/script(s) dentro del comprimido`, basic:'El comprimido contiene programas o scripts capaces de ejecutarse.', eli5:'Es como abrir una caja de mudanza y encontrar dentro un aparato eléctrico listo para enchufar — no es raro (muchos programas se reparten así), pero conviene comprobar que esperabas recibir algo ejecutable.', desc:`${dangerous.slice(0, 10).map(e => e.name).join(', ')}${dangerous.length > 10 ? '…' : ''}. No es malicioso en sí (muchos programas se distribuyen en ZIP), pero revisa si esperabas recibir contenido ejecutable en este archivo.`});
  }
}
function analyzeRarBytes(bytes, findings){
  const isV5 = bytesEqual(bytes,0,[0x52,0x61,0x72,0x21,0x1A,0x07,0x01,0x00]);
  findings.push({sev:'low', id:'file.rar_archive', confidence:1, evidence:{isV5}, title:`Archivo RAR (${isV5?'v5+':'v4 o anterior'})`, basic:'Es un archivo comprimido RAR; Vigía puede ver menos detalle de su contenido que con un ZIP normal.', eli5:'Es como mirar dentro de una caja a través de una rendija en vez de abrirla del todo: se puede ver algo, pero no todo con la misma claridad que con otros formatos.', desc:'Vigía no incluye un descompresor RAR completo, así que no puede listar el contenido con precisión total. En su lugar, busca nombres de archivo de riesgo visibles en las cabeceras (que RAR suele almacenar sin comprimir).'});
  const text = toLatin1String(bytes);
  const nameLikeRe = /[\w][\w .\-]{2,60}\.(exe|scr|com|bat|cmd|vbs|vbe|js|jse|wsf|ps1|hta|jar|lnk|docm|xlsm|pptm)\b/gi;
  const hits = new Set();
  let m;
  while((m = nameLikeRe.exec(text)) && hits.size < 20){ hits.add(m[0]); }
  if(hits.size){
    findings.push({sev:'high', id:'file.rar_risky_filenames_visible', confidence:0.8, evidence:{names:[...hits]}, title:`${hits.size} nombre(s) de archivo de riesgo visibles dentro del RAR`, basic:'Se han visto nombres de archivos de riesgo dentro del RAR, aunque no se pueda ver todo su contenido.', eli5:'Es como leer algunas etiquetas a través de la rendija de la caja cerrada: no se ve todo, pero lo que se alcanza a leer ya da motivos para desconfiar.', desc:[...hits].join(', ')});
  }
  if(/password|encrypted/i.test(text.slice(0,200))){
    findings.push({sev:'med', id:'file.rar_possibly_encrypted', confidence:0.6, evidence:{}, title:'Posible archivo protegido con contraseña', basic:'El archivo parece estar protegido con contraseña, lo que impide analizarlo automáticamente.', eli5:'Es como una caja cerrada con candado dentro de otra caja: los sistemas de seguridad automáticos no pueden mirar dentro sin la llave.', desc:'Detección orientativa; RAR cifrado es una técnica de evasión habitual de antivirus.'});
  }
}

function analyze7zBytes(bytes, findings){
  findings.push({sev:'med', id:'file.7z_opaque_format', confidence:1, evidence:{}, title:'Archivo 7-Zip (formato de cabecera comprimida)', basic:'Es un archivo .7z, un formato en el que Vigía no puede ver el contenido interno en absoluto.', eli5:'Es como una caja completamente opaca, sin ninguna rendija: ni siquiera se puede adivinar qué nombres de archivo lleva dentro sin abrirla del todo — trátala con la máxima precaución si no esperabas recibirla, sobre todo si además pide contraseña.', desc:'A diferencia de ZIP/RAR, 7z suele comprimir también los nombres de archivo dentro de su propia cabecera, así que Vigía no puede ni siquiera listar su contenido sin una librería de descompresión completa. Trata cualquier .7z de origen desconocido (y especialmente si está protegido con contraseña) con la máxima precaución: es un formato muy usado precisamente para evadir el análisis automático de antivirus y filtros de correo.'});
}

/* ==================== v205-ARCH — Motor de comprimidos con límites, ratio, recursión y presupuesto ====================
   Antes (v204): analyzeZipArchive() cargaba el ZIP entero con JSZip y llamaba a entry.async() sobre cada entrada
   (descomprimiendo hasta 300 MB declarados sin tope real sobre lo que SALÍA del descompresor), sin ratio, sin
   recursión, sin límite de nº de entradas, y confundía CUALQUIER fallo de descompresión con "protegida con
   contraseña". Ahora:
     - Directorio central leído por Vigía (campos fijos, acotado) → metadatos (nombre, flags, método, tamaños,
       CRC, offset) ANTES de descomprimir nada. El cifrado se decide por la bandera/ método 99 del propio ZIP, no por
       "falló al abrir".
     - Descompresión propia con DecompressionStream('deflate-raw') leída por trozos con un TOPE REAL de bytes de salida
       (los tamaños declarados pueden mentir): se aborta al superarlo. Sin dependencia de JSZip/CDN para este módulo.
     - Un único presupuesto compartido entre niveles (entradas, bytes declarados, bytes realmente descomprimidos).
     - Recursión controlada (ZIP/GZIP/TAR anidados) con profundidad máxima, detección de ciclos por SHA-256 y el mismo
       presupuesto heredado.
   Límites (todos en ARCHIVE_LIMITS, ajustables): maxEntries 5000 · maxRecursionDepth 3 (depth 0 = archivo del usuario)
   · maxEntryUncompressedBytes 150 MB · maxTotalUncompressedBytes 300 MB (mismos valores que ya usaba v204)
   · maxEntryCompressionRatio 100 · maxTotalCompressionRatio 50 · minBytesForRatio 64 KB / minTotalBytesForRatio 1 MB
   (por debajo, un ratio alto es ruido) · peekBytes 512 (firma de cada entrada sin descomprimirla entera).
   Estados por entrada/contenedor (cobertura): complete · partial · unavailable · encrypted · corrupt · unsupported ·
   decompression_error · skipped_due_to_size_limit / _entry_limit / _ratio_limit / _recursion_limit.
   Un ratio alto es un INDICIO (gravedad media como mucho, no 'high' por sí solo); superar un límite absoluto es un
   control de recursos (la entrada no se abre y la cobertura queda 'partial'), no una acusación. RAR y 7z siguen sin
   descompresor (cobertura limitada, declarada). Fuera de alcance: contenido cifrado (no se descifra), formatos
   ZIP con métodos distintos de STORED/DEFLATE (se informa 'unsupported'), RAR/7z internos. */
const ARCHIVE_LIMITS = Object.freeze({
  maxEntries: 5000, maxRecursionDepth: 3,
  maxEntryUncompressedBytes: 150*1024*1024, maxTotalUncompressedBytes: 300*1024*1024,
  maxEntryCompressionRatio: 100, maxTotalCompressionRatio: 50, minBytesForRatio: 64*1024, minTotalBytesForRatio: 1024*1024,
  peekBytes: 512, maxNameLength: 4096, maxListing: 5000,
});
const ARCHIVE_OFFICE_EXTS = ['docx','xlsx','pptx','docm','xlsm','pptm','odt','ods','odp','epub','vsdx'];
const ARCHIVE_STATE_LABELS = { encrypted:'cifradas (no se pueden inspeccionar)', corrupt:'corruptas o truncadas', unsupported:'con un método de compresión no soportado', decompression_error:'con un error de descompresión',
  skipped_size_limit:'omitidas por límite de tamaño', skipped_entry_limit:'omitidas por límite de nº de entradas', skipped_ratio_limit:'omitidas por ratio de compresión', skipped_recursion_limit:'sin descomprimir por límite de anidamiento', skipped_deep_limit:'sin analizar en profundidad por límites' };

const CRC32_TABLE = (function(){ const t = new Uint32Array(256); for(let n=0;n<256;n++){ let c=n; for(let k=0;k<8;k++) c = (c&1) ? (0xEDB88320 ^ (c>>>1)) : (c>>>1); t[n]=c>>>0; } return t; })();
function crc32Bytes(u8){ let c = 0xFFFFFFFF; for(let i=0;i<u8.length;i++) c = CRC32_TABLE[(c ^ u8[i]) & 255] ^ (c>>>8); return (c ^ 0xFFFFFFFF) >>> 0; }

function newArchiveBudget(){ return { entries:0, declaredUncompressed:0, declaredCompressed:0, inflated:0, stopped:null }; }
function newArchiveCoverage(){
  return { state:'complete', containers:0, maxDepthReached:0, entriesInspected:0, notes:[],
    counts:{ encrypted:0, corrupt:0, unsupported:0, decompression_error:0, skipped_size_limit:0, skipped_entry_limit:0, skipped_ratio_limit:0, skipped_recursion_limit:0, skipped_deep_limit:0, unavailable:0 }, formatLimited:null };
}
function covMark(cov, key, detail, path){
  if(key in cov.counts) cov.counts[key]++;
  cov.state = (cov.state === 'unavailable') ? 'unavailable' : 'partial';
  if(detail && cov.notes.length < 40) cov.notes.push((path ? '['+path+'] ' : '') + detail);
}

/* ---- ZIP: directorio central (campos fijos, acotado; no es un parser ZIP completo) ---- */
function readZipCentralDirectory(bytes, maxEntries){
  const out = { state:'ok', declaredEntries:0, entries:[], anomalies:[], zip64:false, shift:0, eocdInfo:null };
  const n = bytes.length;
  if(n < 22){ out.state = 'corrupt'; out.anomalies.push('archivo_demasiado_pequeno'); return out; }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, n);
  let eocd = -1; const lowest = Math.max(0, n - 22 - 65535);
  for(let i = n - 22; i >= lowest; i--){ if(dv.getUint32(i, true) === 0x06054b50){ eocd = i; break; } }
  if(eocd < 0){ out.state = 'corrupt'; out.anomalies.push('eocd_no_encontrado'); return out; }
  let total = dv.getUint16(eocd+10, true), cdSize = dv.getUint32(eocd+12, true), cdOff = dv.getUint32(eocd+16, true);
  { // v206 fase 3: datos del EOCD para auditoría (comentario, bytes finales, discos, EOCD repetidos)
    const commentLen = dv.getUint16(eocd+20, true); let eocdCount = 1; // se recalcula tras conocer el final del directorio central
    out.eocdInfo = { commentText: commentLen ? new TextDecoder('latin1').decode(bytes.subarray(eocd + 22, Math.min(n, eocd + 22 + Math.min(commentLen, 4096)))) : '', eocdOffset: eocd, commentLen, trailing: Math.max(0, n - (eocd + 22 + commentLen)), diskNo: dv.getUint16(eocd+4, true), cdDisk: dv.getUint16(eocd+6, true), entriesOnDisk: dv.getUint16(eocd+8, true), total16: total, cdOff, cdSize, eocdCount, searchLow: lowest };
    if(!(total === 0xFFFF || cdSize === 0xFFFFFFFF || cdOff === 0xFFFFFFFF) && eocd >= 20 && dv.getUint32(eocd-20, true) === 0x07064b50) out.anomalies.push('zip64_localizador_sin_centinelas_en_eocd');
  }
  if(total === 0xFFFF || cdSize === 0xFFFFFFFF || cdOff === 0xFFFFFFFF){
    if(eocd >= 20 && dv.getUint32(eocd-20, true) === 0x07064b50){
      const z = Number(dv.getBigUint64(eocd-12, true));
      if(z >= 0 && z + 56 <= n && dv.getUint32(z, true) === 0x06064b50){
        if(Number(dv.getBigUint64(z+4, true)) < 44) out.anomalies.push('zip64_tamano_de_registro_invalido');
        if(out.eocdInfo.total16 !== 0xFFFF && Number(dv.getBigUint64(z+32, true)) !== out.eocdInfo.total16) out.anomalies.push('zip64_total_distinto_del_eocd');
        total = Number(dv.getBigUint64(z+32, true)); cdSize = Number(dv.getBigUint64(z+40, true)); cdOff = Number(dv.getBigUint64(z+48, true)); out.zip64 = true;
      } else { out.state = 'corrupt'; out.anomalies.push('zip64_invalido'); return out; }
    }
  }
  out.declaredEntries = total;
  let shift = 0;
  // v206 fase 3 (bug): si hay registro/localizador ZIP64 entre el directorio central y el EOCD, esos bytes NO son datos antepuestos
  if(!out.zip64 && cdOff + cdSize < eocd && !(eocd >= 20 && dv.getUint32(eocd-20, true) === 0x07064b50)) shift = eocd - cdSize - cdOff; // datos antepuestos (p. ej. autoextraíble)
  if(out.zip64){ shift = 0; }
  out.shift = shift;
  let p = cdOff + shift;
  if(p < 0 || p >= n){ out.state = 'corrupt'; out.anomalies.push('directorio_central_fuera_del_archivo'); return out; }
  const want = Math.min(total, maxEntries);
  const dec = new TextDecoder('utf-8');
  while(out.entries.length < want){
    if(p + 46 > n || dv.getUint32(p, true) !== 0x02014b50){ out.anomalies.push('directorio_central_mas_corto_que_lo_declarado'); break; }
    const flags = dv.getUint16(p+8, true), method = dv.getUint16(p+10, true), crc = dv.getUint32(p+16, true);
    let comp = dv.getUint32(p+20, true), unc = dv.getUint32(p+24, true), nameLen = dv.getUint16(p+28, true), extraLen = dv.getUint16(p+30, true), commLen = dv.getUint16(p+32, true), lho = dv.getUint32(p+42, true);
    if(p + 46 + nameLen + extraLen + commLen > n){ out.anomalies.push('entrada_truncada_en_directorio_central'); break; }
    const name = dec.decode(bytes.subarray(p+46, p+46+Math.min(nameLen, ARCHIVE_LIMITS.maxNameLength)));
    // v206 fase 3: madeBy/atributos externos (Unix: tipo y permisos), campos extra (Unicode Path 0x7075, malformados)
    const madeBy = dv.getUint16(p+4, true), diskStart = dv.getUint16(p+34, true), extAttr = dv.getUint32(p+38, true);
    let unicodePath = null, extraMalformed = false, sawZip64Tag = false;
    { let q = p + 46 + nameLen; const qEnd = q + extraLen; let guard = 0;
      while(q < qEnd && guard++ < 64){ if(q + 4 > qEnd){ extraMalformed = true; break; } const tag = dv.getUint16(q, true), sz = dv.getUint16(q+2, true); if(q + 4 + sz > qEnd){ extraMalformed = true; break; }
        if(tag === 0x7075 && sz >= 5 && dv.getUint8(q+4) === 1){ unicodePath = dec.decode(bytes.subarray(q+9, q+4+sz)); } else if(tag === 0x0001) sawZip64Tag = true; q += 4 + sz; } }
    if(sawZip64Tag && comp !== 0xFFFFFFFF && unc !== 0xFFFFFFFF && lho !== 0xFFFFFFFF && !out.anomalies.includes('zip64_extra_sin_centinelas')) out.anomalies.push('zip64_extra_sin_centinelas');
    const hostUnix = (madeBy >> 8) === 3; const unixMode = hostUnix ? (extAttr >>> 16) : 0; const linkType = hostUnix ? (ZIP_UNIX_TYPES[unixMode & 0xF000] || null) : null;
    if(comp === 0xFFFFFFFF || unc === 0xFFFFFFFF || lho === 0xFFFFFFFF){
      let q = p + 46 + nameLen; const qEnd = q + extraLen;
      while(q + 4 <= qEnd){ const tag = dv.getUint16(q, true), sz = dv.getUint16(q+2, true);
        if(tag === 0x0001){ let r = q + 4;
          if(unc === 0xFFFFFFFF && r + 8 <= qEnd){ unc = Number(dv.getBigUint64(r, true)); r += 8; }
          if(comp === 0xFFFFFFFF && r + 8 <= qEnd){ comp = Number(dv.getBigUint64(r, true)); r += 8; }
          if(lho === 0xFFFFFFFF && r + 8 <= qEnd){ lho = Number(dv.getBigUint64(r, true)); r += 8; }
          break; }
        q += 4 + sz; }
    }
    const commentLenE = dv.getUint16(p+32, true); const commentTxt = commentLenE ? new TextDecoder('latin1').decode(bytes.subarray(p+46+nameLen+extraLen, Math.min(n, p+46+nameLen+extraLen+Math.min(commentLenE, 1024)))) : '';
    out.entries.push({ comment: commentTxt, name, flags, method, crc, compSize: comp, uncSize: unc, localOffset: lho, dir: name.endsWith('/') || ((unixMode & 0xF000) === 0x4000), encrypted: !!(flags & 0x1) || !!(flags & 0x40) || method === 99, madeBy, extAttr, diskStart, cdPos: p, nameLen, extraLen, unicodePath, extraMalformed, linkType, mode: hostUnix ? (unixMode & 0xFFF) : null });
    p += 46 + nameLen + extraLen + commLen;
  }
  return out;
}
/* ---- v206 fase 3: auditoría estructural ZIP (cabecera local ↔ directorio central, solapes, datos huérfanos, EOCD) ---- */
const ZIP_UNIX_TYPES = { 0xA000:'symlink', 0x6000:'device', 0x2000:'device', 0x1000:'fifo', 0xC000:'socket' };
function zipMagicHint(bytes, off){ if(off < 0 || off + 4 > bytes.length) return null; const m = detectMagicSignature(bytes.subarray(off, Math.min(bytes.length, off + 16))); return m && m.type !== 'UNKNOWN' ? m.label : null; }
function zipBytesEq(a, b){ if(a.length !== b.length) return false; for(let i = 0; i < a.length; i++) if(a[i] !== b[i]) return false; return true; }
function auditZipStructure(bytes, cd){
  const F = []; const n = bytes.length; const dv = new DataView(bytes.buffer, bytes.byteOffset, n); const info = cd.eocdInfo || {};
  const entries = cd.entries.slice(0, 5000); const dec = new TextDecoder('utf-8', { fatal:false });
  const mm = { name:[], method:[], flags:[], crc:[], size:[], badLocal:[], unicode:[], extra:[] }; const ranges = []; const shared = new Map();
  for(const e of entries){
    const off = e.localOffset + cd.shift;
    shared.set(off, (shared.get(off) || 0) + 1);
    if(e.unicodePath != null && e.unicodePath !== e.name) mm.unicode.push({ header:e.name, extra:e.unicodePath });
    if(e.extraMalformed || e.extraLen > 4096) mm.extra.push(e.name);
    if(off < 0 || off + 30 > n || dv.getUint32(off, true) !== 0x04034b50){ mm.badLocal.push(e.name); continue; }
    const lflags = dv.getUint16(off + 6, true), lmethod = dv.getUint16(off + 8, true), lcrc = dv.getUint32(off + 14, true), lcomp = dv.getUint32(off + 18, true), lunc = dv.getUint32(off + 22, true), lnl = dv.getUint16(off + 26, true), lel = dv.getUint16(off + 28, true);
    if(off + 30 + lnl > n){ mm.badLocal.push(e.name); continue; }
    const lname = bytes.subarray(off + 30, off + 30 + lnl), cname = bytes.subarray(e.cdPos + 46, e.cdPos + 46 + e.nameLen);
    if(!zipBytesEq(lname, cname)) mm.name.push({ central:e.name, local:dec.decode(lname) });
    if(lmethod !== e.method) mm.method.push({ name:e.name, central:e.method, local:lmethod });
    if(((lflags ^ e.flags) & 0x0809) !== 0) mm.flags.push({ name:e.name, central:'0x' + e.flags.toString(16), local:'0x' + lflags.toString(16) });
    if(!(e.flags & 8)){
      if(lcrc !== e.crc) mm.crc.push(e.name);
      if(lcomp !== 0xFFFFFFFF && lcomp !== e.compSize || (lunc !== 0xFFFFFFFF && lunc !== e.uncSize)) mm.size.push({ name:e.name, central:`${e.compSize}/${e.uncSize}`, local:`${lcomp}/${lunc}` });
    }
    ranges.push({ start:off, end: off + 30 + lnl + lel + e.compSize, name:e.name, desc: !!(e.flags & 8) });
  }
  const sb = ranges.slice().sort((a, b) => a.start - b.start || a.end - b.end);
  const sharedList = [...shared.entries()].filter(([, c]) => c > 1);
  let overlaps = []; let gapBytes = 0; let firstGap = null; let gapMagic = null; let apkBlock = false;
  for(let i = 1; i < sb.length; i++){
    const prev = sb[i - 1], cur = sb[i]; if(cur.start === prev.start) continue;
    if(cur.start < prev.end){ if(overlaps.length < 10) overlaps.push([prev.name, cur.name]); continue; }
    const allow = prev.desc ? 24 : 0; const gap = cur.start - prev.end - allow;
    if(gap > 0){ gapBytes += gap; if(firstGap === null){ firstGap = prev.end + allow; gapMagic = zipMagicHint(bytes, firstGap); } }
  }
  if(sb.length){ const last = sb[sb.length - 1]; const cdStart = (info.cdOff != null ? info.cdOff : 0) + cd.shift; const allow = last.desc ? 24 : 0; const gap = cdStart - last.end - allow;
    if(gap > 0 && cdStart <= n){ // bloque de firma de APK (v2/v3) entre las entradas y el directorio central: legítimo
      const tail = toLatin1String(bytes.subarray(Math.max(0, cdStart - 16), cdStart));
      if(tail === 'APK Sig Block 42') apkBlock = true; else { gapBytes += gap; if(firstGap === null){ firstGap = last.end + allow; gapMagic = zipMagicHint(bytes, firstGap); } } }
  }
  const ev = base => Object.assign({ state:'detected' }, base);
  if(mm.name.length) F.push({ sev:'high', dim:'authenticity', id:'file.zip_local_central_name_mismatch', confidence:0.9, evidence:ev({ count:mm.name.length, examples:mm.name.slice(0, 5) }), title:`${mm.name.length} entrada(s) con nombre distinto en la cabecera local y en el directorio central`, basic:'Un mismo archivo aparece con dos nombres distintos según qué parte del ZIP se lea.', eli5:'Es como una caja con dos etiquetas diferentes: un programa lee una y otro la otra, y cada uno cree que ve algo distinto.',
    desc:`Ejemplo: directorio central «${mm.name[0].central}» frente a cabecera local «${mm.name[0].local}». Técnica de evasión conocida (diferencial entre analizadores): el listado puede mostrar un documento inofensivo mientras el extractor escribe otro archivo. Vigía no extrae nada.` });
  const other = mm.method.length + mm.flags.length + mm.crc.length + mm.size.length;
  if(other) F.push({ sev:'med', dim:'authenticity', id:'file.zip_local_central_mismatch', confidence:0.8, evidence:ev({ method:mm.method.slice(0, 3), flags:mm.flags.slice(0, 3), crc:mm.crc.length, size:mm.size.slice(0, 3), counts:{ method:mm.method.length, flags:mm.flags.length, crc:mm.crc.length, size:mm.size.length } }), title:`Incoherencias entre cabeceras locales y directorio central en ${new Set([...mm.method.map(x => x.name), ...mm.flags.map(x => x.name), ...mm.crc, ...mm.size.map(x => x.name)]).size} entrada(s)`, basic:'Los datos que declara cada entrada no coinciden entre sus dos copias dentro del ZIP.', eli5:'La misma ficha rellenada dos veces con datos distintos: algo está mal hecho o manipulado.',
    desc:`Método: ${mm.method.length}, banderas: ${mm.flags.length}, CRC: ${mm.crc.length}, tamaños: ${mm.size.length}. Puede ser un ZIP mal generado o un intento de que dos programas lo interpreten de forma distinta; no se concluye intención.` });
  if(mm.badLocal.length) F.push({ sev:'med', id:'file.zip_local_header_invalid', confidence:0.85, evidence:ev({ count:mm.badLocal.length, examples:mm.badLocal.slice(0, 5) }), title:`${mm.badLocal.length} entrada(s) cuyo offset apunta a una cabecera local inválida o fuera del archivo`, basic:'El directorio central señala un sitio donde no hay una entrada válida.', eli5:'El índice dice «está en la página 50» y en la página 50 no hay nada.', desc:`Ejemplos: ${mm.badLocal.slice(0, 3).join(', ')}. ZIP corrupto o manipulado; esas entradas no se pueden revisar (cobertura parcial).` });
  if(overlaps.length) F.push({ sev:'high', dim:'threat', id:'file.zip_overlapping_entries', confidence:0.85, evidence:ev({ pairs:overlaps.slice(0, 5), count:overlaps.length }), title:'Entradas cuyos datos se solapan dentro del ZIP', basic:'Dos o más archivos del ZIP comparten los mismos bytes.', eli5:'Dos archivos que son, en parte, exactamente los mismos bytes: así se fabrica una «bomba» que ocupa poco y se expande muchísimo.', desc:`Ejemplo: ${overlaps[0][0]} y ${overlaps[0][1]}. Un ZIP normal no solapa entradas; es la técnica de las bombas de descompresión «con solape» y de archivos políglotas. No se descomprime sin límites.` });
  if(sharedList.length) F.push({ sev:'high', dim:'threat', id:'file.zip_shared_local_header', confidence:0.8, evidence:ev({ headers:sharedList.length, entries:sharedList.reduce((a, [, c]) => a + c, 0) }), title:`${sharedList.length} cabecera(s) local(es) referenciadas por varias entradas del directorio central`, basic:'Varias entradas del índice apuntan al mismo bloque de datos.', eli5:'Muchas etiquetas distintas pegadas al mismo paquete: inflan el contenido aparente sin añadir datos reales.', desc:`${sharedList.reduce((a, [, c]) => a + c, 0)} entradas comparten ${sharedList.length} cabecera(s). Típico de bombas de descompresión por solape; ningún compresor habitual lo genera.` });
  if(gapBytes > 0) F.push({ sev: (gapBytes >= 1024 || gapMagic) ? 'med' : 'low', dim:'threat', id:'file.zip_unreferenced_data', confidence:0.7, evidence:ev({ bytes:gapBytes, firstOffset:firstGap, magic:gapMagic }), title:`${gapBytes} byte(s) dentro del ZIP que ninguna entrada referencia${gapMagic ? ` (empiezan como ${gapMagic})` : ''}`, basic:'Hay datos entre las entradas que el índice no menciona.', eli5:'Espacio vacío en la caja con algo guardado dentro que no figura en la lista de contenido.', desc:`Desde el offset ${firstGap}. Puede ser relleno, un bloque de firma o contenido oculto que los extractores ignoran (p. ej. un ejecutable incrustado). ${gapMagic ? 'La firma de esos datos corresponde a ' + gapMagic + '. ' : ''}Vigía no lo interpreta.` });
  if(apkBlock) F.push({ sev:'ok', id:'file.zip_apk_sig_block_gap', confidence:0.9, evidence:{ state:'detected' }, title:'Bloque de firma de APK entre las entradas y el directorio central (esperado)', desc:'El hueco que hay antes del directorio central es el APK Signing Block (v2/v3), no datos ocultos.' });
  if(info.trailing > 0){ const tm = zipMagicHint(bytes, n - info.trailing); F.push({ sev: tm ? 'med' : 'low', dim:'threat', id:'file.zip_trailing_data', confidence:0.7, evidence:ev({ bytes:info.trailing, magic:tm }), title:`${info.trailing} byte(s) tras el final del ZIP${tm ? ` (empiezan como ${tm})` : ''}`, basic:'Hay datos añadidos después del final oficial del archivo ZIP.', eli5:'Algo pegado detrás de la última página: los lectores de ZIP lo ignoran, pero otros programas pueden interpretarlo.', desc:`Los lectores de ZIP no ven esos bytes. Es habitual en firmas añadidas o archivos políglotas (ZIP + otro formato); si empiezan como un ejecutable es una combinación a revisar.` }); }
  const lead = cd.shift > 0 ? cd.shift : (sb.length ? sb[0].start : 0); // con offsets ya ajustados (absolutos) el prefijo se ve como «primera cabecera local ≠ 0»
  if(lead > 0){ const pm = zipMagicHint(bytes, 0); F.push({ sev:'low', id:'file.zip_prepended_data', confidence:0.8, evidence:ev({ bytes:lead, magic:pm }), title:`${lead} byte(s) antepuestos al ZIP${pm ? ` (empiezan como ${pm})` : ''}`, basic:'Hay datos antes del inicio del ZIP (autoextraíble u otro contenedor).', eli5:'Algo pegado delante de la primera página: es típico de los instaladores autoextraíbles.', desc:'Habitual en instaladores autoextraíbles (EXE + ZIP), pero también un modo de esconder un archivo dentro de otro. El contenido antepuesto se analiza como su propio tipo cuando es un ejecutable.' }); }
  // v206 fase 3: una marca EOCD dentro de los DATOS de una entrada (p. ej. un ZIP almacenado dentro de otro) o del directorio central NO es ambigüedad;
  // solo cuentan las que quedan en zonas no referenciadas (comentario, bytes finales, huecos), junto con la que usa el lector.
  let eocdSigs = 0;
  { const cdS = (info.cdOff || 0) + cd.shift, cdE = cdS + (info.cdSize || 0); const inEntry = pos => ranges.some(r => pos >= r.start && pos < r.end);
    for(let i = Math.max(0, info.searchLow || 0); i <= n - 22 && eocdSigs < 8; i++){ if(bytes[i] === 0x50 && dv.getUint32(i, true) === 0x06054b50 && !inEntry(i) && !(i >= cdS && i < cdE)) eocdSigs++; } }
  info.eocdCount = Math.max(1, eocdSigs);
  { // comentarios del archivo y de las entradas: URLs, comandos o blobs codificados
    const texts = []; if(info.commentText) texts.push(['(comentario del archivo)', info.commentText]); for(const e of entries){ if(e.comment && texts.length < 60) texts.push([e.name, e.comment]); }
    if(texts.length){ const cmd = /(powershell|cmd(?:\.exe)?\s*\/c|mshta|wscript|cscript|certutil|bitsadmin|regsvr32|curl\s|wget\s|bash\s+-c|\biex\b|invoke-expression)/i; const b64 = /[A-Za-z0-9+/]{100,}={0,2}/; const hits = texts.map(([who, t]) => ({ who, text:t.slice(0, 160), urls:(typeof extractUrls === 'function' ? extractUrls(t) : []).length, cmd:cmd.test(t), b64:b64.test(t) }));
      const strong = hits.filter(h => h.cmd || h.b64); const withUrl = hits.filter(h => h.urls);
      F.push({ sev: strong.length ? 'med' : (withUrl.length ? 'low' : 'ok'), dim:'threat', id:'file.zip_comments', confidence: strong.length ? 0.7 : 0.5, evidence:{ state:'detected', count:texts.length, strong:strong.length, withUrl:withUrl.length, examples:hits.slice(0, 5) }, title:`${texts.length} comentario(s) en el ZIP${strong.length ? ': con comandos o datos codificados' : (withUrl.length ? ': con enlaces' : '')}`, basic:'Los ZIP admiten texto libre (comentarios) que los extractores casi nunca muestran.', eli5:'Notas escritas en los márgenes del paquete: casi nadie las lee, y por eso algunos las usan para esconder cosas.',
        desc:hits.slice(0, 5).map(h => `${h.who}: «${h.text.replace(/\s+/g, ' ')}»${h.cmd ? ' [comando]' : ''}${h.b64 ? ' [bloque codificado]' : ''}${h.urls ? ' [enlace]' : ''}`).join('\n') + '\nLos comentarios son habituales en ZIP de ciertas herramientas (créditos, contraseñas de muestras, avisos). Se marcan solo si contienen comandos o bloques codificados.' }); } }
  if(info.eocdCount > 1) F.push({ sev:'med', dim:'authenticity', id:'file.zip_ambiguous_eocd', confidence:0.75, evidence:ev({ count:info.eocdCount }), title:`${info.eocdCount} marcas de fin de directorio central (EOCD) en el ZIP`, basic:'El ZIP contiene más de una marca de final: distintos programas pueden elegir otra.', eli5:'Dos páginas que dicen «aquí termina el libro»: cada lector se queda con una distinta.', desc:'Un ZIP legítimo tiene una; varias permiten que un analizador y un extractor vean contenidos diferentes (diferencial de parsers). Vigía lee la última.' });
  if(mm.unicode.length) F.push({ sev:'high', dim:'authenticity', id:'file.zip_unicode_path_mismatch', confidence:0.8, evidence:ev({ count:mm.unicode.length, examples:mm.unicode.slice(0, 5) }), title:`${mm.unicode.length} entrada(s) con «Unicode Path» distinto del nombre de cabecera`, basic:'El nombre que muestran algunos programas no es el mismo que usan otros.', eli5:'Una etiqueta pequeña tapa la etiqueta grande y dice otra cosa: según el programa verás un nombre u otro.', desc:`Ejemplo: cabecera «${mm.unicode[0].header}» frente a extra «${mm.unicode[0].extra}». Los extractores que respetan el campo extra 0x7075 escribirán el segundo nombre.` });
  if(mm.extra.length || cd.anomalies.some(a => a.startsWith('zip64_'))) F.push({ sev:'low', id:'file.zip_extra_anomalies', confidence:0.6, evidence:ev({ extra:mm.extra.slice(0, 5), zip64:cd.anomalies.filter(a => a.startsWith('zip64_')) }), title:'Campos «extra» o ZIP64 con anomalías', basic:'Hay metadatos del ZIP mal formados o incoherentes.', eli5:'Notas al margen del archivo mal escritas: suele ser un generador defectuoso, a veces una manipulación.', desc:`Entradas con extra malformado/enorme: ${mm.extra.length}. ZIP64: ${cd.anomalies.filter(a => a.startsWith('zip64_')).join(', ') || 'sin anomalías'}.` });
  if(info.diskNo || info.cdDisk || entries.some(e => e.diskStart)) F.push({ sev:'low', id:'file.zip_multidisk', confidence:0.9, evidence:{ state:'unsupported', diskNo:info.diskNo || 0 }, title:'ZIP multivolumen (partes en varios discos): análisis parcial', basic:'El ZIP está dividido en varios archivos.', eli5:'Un libro partido en tomos: aquí solo se tiene un tomo.', desc:'Vigía solo analiza un archivo; las entradas de otros volúmenes no se pueden revisar. No equivale a «seguro».' });
  const bad = F.filter(f => f.sev !== 'ok' && f.sev !== 'low' || ['file.zip_unreferenced_data','file.zip_trailing_data','file.zip_prepended_data','file.zip_extra_anomalies','file.zip_multidisk'].includes(f.id)).length;
  if(!F.some(f => f.sev !== 'ok')) F.push({ sev:'ok', id:'file.zip_structure_ok', confidence:0.85, evidence:{ state:'parsed', checked:entries.length, declared:cd.declaredEntries }, title:`Estructura ZIP coherente (${entries.length} entrada(s) verificadas)`, desc:`Cabeceras locales y directorio central coinciden en nombre, método, banderas, CRC y tamaños; sin solapes ni datos sin referenciar${entries.length < cd.declaredEntries ? `. Solo se verificaron ${entries.length} de ${cd.declaredEntries} entradas declaradas (límite).` : '.'}` });
  return F;
}
/* Enlaces, dispositivos y permisos peligrosos (ZIP con host Unix y TAR). NUNCA se sigue un enlace: solo se lee su destino declarado. */
function reportArchiveLinks(entries, local){
  const links = entries.filter(e => e.linkType === 'symlink' || e.linkType === 'hardlink');
  if(links.length){
    const info = links.map(e => ({ name:e.name, type:e.linkType, target:e.linkName == null ? null : e.linkName, res: e.linkName == null ? 'unreadable' : resolveArchiveLinkTarget(e.name, e.linkName, e.linkType === 'hardlink') }));
    const bad = info.filter(i => i.res === 'escapes_tree' || i.res === 'absolute');
    local.push({ sev: bad.length ? 'med' : 'low', dim:'threat', id: bad.length ? 'file.archive_links_outside_tree' : 'file.archive_links', confidence:0.8, evidenceGroup:'archive.links', evidence:{ state:'detected', symlinks: info.filter(i => i.type === 'symlink').length, hardlinks: info.filter(i => i.type === 'hardlink').length, outside: bad.length, examples: info.slice(0, 8), followed:false },
      title: bad.length ? `${bad.length} enlace(s) apuntan fuera del árbol del comprimido (de ${links.length})` : `${links.length} enlace(s) simbólico(s)/duro(s) dentro del comprimido`, basic:'El comprimido contiene enlaces a otros archivos.', eli5:'Atajos en vez de archivos: si un atajo apunta a una carpeta del sistema, lo que se «extraiga» después podría acabar escribiéndose allí.',
      desc:`${info.slice(0, 5).map(i => `${i.name} → ${i.target == null ? '(no legible)' : i.target} [${{ inside_tree:'dentro del árbol', escapes_tree:'SALE del árbol', absolute:'ruta absoluta', unreadable:'destino no legible', empty:'vacío' }[i.res]}]`).join('; ')}. Vigía NO sigue los enlaces: solo lee el destino declarado. Los enlaces hacia fuera son la base de ataques de extracción (symlink + escritura a través de él).` });
    const symKeys = info.filter(i => i.type === 'symlink').map(i => archiveCanonicalKey(i.name)).filter(Boolean);
    const through = entries.filter(e => { const k = archiveCanonicalKey(e.name); return symKeys.some(sk => k.startsWith(sk + '/')); }).slice(0, 8);
    if(through.length) local.push({ sev:'high', dim:'threat', id:'file.archive_write_through_symlink', confidence:0.85, evidence:{ state:'detected', examples: through.map(e => e.name) }, title:`${through.length} entrada(s) cuyo camino pasa por un enlace simbólico del propio comprimido`, basic:'Un archivo se escribiría «a través» de un atajo incluido en el mismo comprimido.', eli5:'Primero te dan un atajo a otra carpeta y luego un paquete que se deja dentro del atajo: acaba fuera de donde esperabas.', desc:`Ejemplos: ${through.slice(0, 3).map(e => e.name).join(', ')}. Es el patrón clásico de escape por symlink; un extractor correcto debe rechazarlo. No se ha seguido ningún enlace.` });
  }
  const special = entries.filter(e => e.linkType === 'device' || e.linkType === 'fifo' || e.linkType === 'socket');
  if(special.length) local.push({ sev:'med', id:'file.archive_special_files', confidence:0.8, evidence:{ state:'detected', count:special.length, examples:special.slice(0, 5).map(e => [e.name, e.linkType]) }, title:`${special.length} entrada(s) que son dispositivos/FIFO/sockets`, basic:'El comprimido incluye archivos especiales del sistema, no archivos normales.', eli5:'No son documentos sino «enchufes» del sistema operativo: un comprimido normal no los lleva.', desc:`Ejemplos: ${special.slice(0, 4).map(e => e.name).join(', ')}. Extraerlos como root puede crear nodos de dispositivo. No se crea nada.` });
  const suid = entries.filter(e => !e.dir && e.mode != null && (e.mode & 0o6000));
  if(suid.length) local.push({ sev:'med', id:'file.archive_setuid_entries', confidence:0.7, evidence:{ state:'detected', count:suid.length, examples:suid.slice(0, 5).map(e => [e.name, '0' + (e.mode & 0o7777).toString(8)]) }, title:`${suid.length} archivo(s) con bit setuid/setgid`, basic:'Algunos archivos piden ejecutarse con los privilegios de su propietario.', eli5:'Programas que, si se extraen como administrador, quedan marcados para ejecutarse siempre con sus permisos.', desc:`Ejemplos: ${suid.slice(0, 4).map(e => e.name + ' (0' + (e.mode & 0o7777).toString(8) + ')').join(', ')}. Es normal en paquetes del sistema y raro en un comprimido ordinario.` });
}

function zipLocalRegion(bytes, entry, shift){
  const off = entry.localOffset + shift;
  if(off < 0 || off + 30 > bytes.length) return { state:'corrupt', reason:'offset de cabecera local fuera del archivo' };
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  if(dv.getUint32(off, true) !== 0x04034b50) return { state:'corrupt', reason:'firma de cabecera local no válida' };
  const start = off + 30 + dv.getUint16(off+26, true) + dv.getUint16(off+28, true), end = start + entry.compSize;
  if(start > bytes.length || end > bytes.length) return { state:'corrupt', reason:'datos de la entrada truncados' };
  return { state:'ok', region: bytes.subarray(start, end) };
}
/* Lee un flujo de DecompressionStream por trozos con un tope REAL de salida. prefix>0: solo los primeros 'prefix' bytes. */
async function inflateBounded(region, format, cap, prefix){
  if(typeof DecompressionStream === 'undefined') return { state:'unavailable', reason:'este navegador no ofrece DecompressionStream' };
  let reader;
  try{
    reader = new Blob([region]).stream().pipeThrough(new DecompressionStream(format)).getReader();
    const chunks = []; let total = 0; const limit = prefix || cap;
    for(;;){
      const r = await reader.read(); if(r.done) break;
      total += r.value.length; chunks.push(r.value);
      if(total > limit){ try{ await reader.cancel(); }catch(_){ /* ya cancelado */ } if(prefix) break; return { state:'size_limit', total }; }
    }
    const out = new Uint8Array(Math.min(total, prefix || total)); let o = 0;
    for(const c of chunks){ const take = Math.min(c.length, out.length - o); if(take <= 0) break; out.set(c.subarray(0, take), o); o += take; }
    return { state:'ok', data: out, total };
  }catch(e){ try{ reader && await reader.cancel(); }catch(_){ /* nada */ } return { state:'error', error: String(e && e.name || e) }; }
}
async function zipEntryBytes(bytes, entry, shift, cap, prefix){
  const loc = zipLocalRegion(bytes, entry, shift);
  if(loc.state !== 'ok') return loc;
  if(entry.method === 0){
    const d = prefix ? loc.region.subarray(0, prefix) : loc.region;
    if(!prefix && loc.region.length > cap) return { state:'size_limit', total: loc.region.length };
    return { state:'ok', data: d, total: loc.region.length };
  }
  if(entry.method === 8) return await inflateBounded(loc.region, 'deflate-raw', cap, prefix);
  return { state:'unsupported', reason:`método de compresión ${entry.method}` };
}

/* ---- TAR acotado ---- */
/* ---- v206 fase 3: TAR (PAX/GNU, enlaces, modo, tipos especiales, checksum) ---- */
function parsePaxRecords(buf){
  const out = {}; let p = 0; const td = new TextDecoder('utf-8');
  while(p < buf.length){ let q = p; while(q < buf.length && buf[q] !== 0x20) q++; const len = parseInt(toLatin1String(buf.subarray(p, q)), 10);
    if(!(len > 0) || p + len > buf.length || q >= p + len) break; const rec = td.decode(buf.subarray(q + 1, p + len - 1)); const eq = rec.indexOf('='); if(eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1); p += len; }
  return out;
}
function tarHeaderChecksumOk(bytes, pos){
  let sum = 0; for(let i = 0; i < 512; i++) sum += (i >= 148 && i < 156) ? 0x20 : bytes[pos + i];
  const field = toLatin1String(bytes.subarray(pos + 148, pos + 156)).replace(/\0.*$/s, '').trim(); if(field === '') return false;
  const stored = parseInt(field, 8); return Number.isFinite(stored) && stored === sum;
}
const TAR_TYPE_LINK = { '1':'hardlink', '2':'symlink', '3':'device', '4':'device', '6':'fifo' };
function parseTarBounded(bytes, B, L){
  const entries = []; const out = { entries, state:'ok', anomalies:[], badChecksum:0 };
  let pos = 0, longName = null, longLink = null, pax = null; let totalDeclared = 0;
  while(pos + 512 <= bytes.length){
    let allZero = true; for(let i=0;i<512;i++){ if(bytes[pos+i] !== 0){ allZero = false; break; } }
    if(allZero) break;
    if(entries.length + B.entries >= L.maxEntries){ out.state = 'entry_limit'; break; }
    if(!tarHeaderChecksumOk(bytes, pos)) out.badChecksum++;
    const typeflag = String.fromCharCode(bytes[pos+156] || 0x30);
    let name = toLatin1String(bytes.subarray(pos, pos+100)).replace(/\0.*$/s,'');
    if(bytesEqual(bytes, pos+257, [0x75,0x73,0x74,0x61,0x72])){ const prefix = toLatin1String(bytes.subarray(pos+345, pos+500)).replace(/\0.*$/s,''); if(prefix) name = prefix + '/' + name; }
    let size;
    if(bytes[pos+124] & 0x80){ size = 0; for(let i=125;i<136;i++) size = size*256 + bytes[pos+i]; } // base-256 (GNU)
    else { const s = toLatin1String(bytes.subarray(pos+124, pos+136)).replace(/\0.*$/s,'').trim(); size = s === '' ? 0 : parseInt(s, 8); }
    if(pax && pax.size && /^\d+$/.test(pax.size)) size = parseInt(pax.size, 10);
    if(!Number.isFinite(size) || size < 0){ out.state = 'corrupt'; out.anomalies.push('tamano_de_entrada_invalido'); break; }
    const dataStart = pos + 512;
    if(dataStart + size > bytes.length && typeflag !== '5'){ out.state = 'corrupt'; out.anomalies.push('datos_de_entrada_truncados'); break; }
    if(typeflag === 'L'){ longName = toLatin1String(bytes.subarray(dataStart, dataStart+Math.min(size, L.maxNameLength))).replace(/\0.*$/s,''); pos = dataStart + Math.ceil(size/512)*512; continue; }
    if(typeflag === 'K'){ longLink = toLatin1String(bytes.subarray(dataStart, dataStart+Math.min(size, L.maxNameLength))).replace(/\0.*$/s,''); pos = dataStart + Math.ceil(size/512)*512; continue; }
    if(typeflag === 'x' || typeflag === 'g'){ if(typeflag === 'x') pax = parsePaxRecords(bytes.subarray(dataStart, dataStart + Math.min(size, 65536))); pos = dataStart + Math.ceil(size/512)*512; continue; }
    if(longName){ name = longName; longName = null; } else if(pax && pax.path){ name = pax.path; }
    if(!name){ out.anomalies.push('nombre_vacio'); break; }
    let linkName = (typeflag === '1' || typeflag === '2') ? toLatin1String(bytes.subarray(pos+157, pos+257)).replace(/\0.*$/s,'') : '';
    if(longLink){ linkName = longLink; longLink = null; } else if(pax && pax.linkpath){ linkName = pax.linkpath; }
    pax = null;
    const modeStr = toLatin1String(bytes.subarray(pos+100, pos+108)).replace(/\0.*$/s,'').trim(); const modeN = modeStr === '' ? NaN : parseInt(modeStr, 8);
    totalDeclared += size;
    entries.push({ name, size, dir: typeflag === '5' || name.endsWith('/'), dataStart, linkName, typeflag, linkType: TAR_TYPE_LINK[typeflag] || null, mode: Number.isFinite(modeN) ? (modeN & 0o7777) : null });
    if(totalDeclared > L.maxTotalUncompressedBytes){ out.state = 'size_limit'; break; }
    pos = dataStart + Math.ceil(size/512)*512;
  }
  return out;
}
/* ---- v206 fase 3: cabecera GZIP ---- */
function parseGzipHeader(bytes){
  if(bytes.length < 18 || bytes[0] !== 0x1f || bytes[1] !== 0x8b) return null;
  const flg = bytes[3]; const out = { method: bytes[2], flags: flg, mtime: bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] * 16777216), os: bytes[9], name: null, comment: null, reserved: (flg & 0xE0) !== 0, extraLen: 0, headerEnd: 10 };
  let p = 10; const n = bytes.length - 8;
  if(flg & 4){ if(p + 2 > n) return out; const xl = bytes[p] | (bytes[p+1] << 8); out.extraLen = xl; p += 2 + xl; }
  const cstr = () => { let e = p; while(e < n && bytes[e] !== 0 && e - p < 1024) e++; if(e >= n) return null; const s = new TextDecoder('latin1').decode(bytes.subarray(p, e)); p = e + 1; return s; };
  if(flg & 8){ out.name = cstr(); } if(flg & 16){ out.comment = cstr(); } if(flg & 2) p += 2;
  out.headerEnd = p; const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.length); out.crc = dv.getUint32(bytes.length - 8, true); out.isize = dv.getUint32(bytes.length - 4, true);
  return out;
}
function buildGzipHeaderFindings(gz, data, ctxName){
  const F = []; if(!gz) return F;
  if(gz.reserved || gz.method !== 8) F.push({ sev:'low', id:'file.gzip_header_anomaly', confidence:0.7, evidence:{ state:'detected', method:gz.method, flags:'0x' + gz.flags.toString(16) }, title:'Cabecera GZIP con campos reservados o método inusual', basic:'La cabecera del GZIP tiene valores que no debería.', eli5:'La etiqueta del paquete tiene casillas marcadas que no existen en el formulario.', desc:`Método ${gz.method}, banderas 0x${gz.flags.toString(16)}. Puede ser un generador no estándar o un archivo manipulado.` });
  if((data.length >>> 0) !== gz.isize) F.push({ sev:'med', dim:'authenticity', id:'file.gzip_isize_mismatch', confidence:0.75, evidence:{ state:'detected', declared:gz.isize, real:data.length >>> 0 }, title:'El tamaño final declarado en el GZIP no coincide con lo descomprimido', basic:'El GZIP declara un tamaño distinto del que produce.', eli5:'La etiqueta dice «500 g» y al pesar la caja hay otra cantidad: puede haber varios paquetes pegados o datos añadidos.', desc:`Declara ${gz.isize} B (módulo 2³²) y produce ${data.length >>> 0} B. Típico de GZIP con varios miembros concatenados o datos añadidos al final: un lector puede ver solo parte del contenido.` });
  else if(crc32Bytes(data) !== gz.crc) F.push({ sev:'med', dim:'authenticity', id:'file.gzip_crc_mismatch', confidence:0.8, evidence:{ state:'detected' }, title:'El CRC del GZIP no coincide con el contenido', basic:'El contenido descomprimido no concuerda con su suma de control.', eli5:'La suma de control no cuadra: el archivo está dañado o alterado.', desc:'CRC32 declarado distinto del calculado. Archivo dañado o modificado tras comprimirlo.' });
  if(gz.name){ const ext = getExt(gz.name); const sig = detectMagicSignature(data.subarray(0, 512)); const trusted = ['jpg','jpeg','png','gif','pdf','doc','docx','xls','xlsx','txt']; const mismatch = trusted.includes(ext) && ['EXE','SCRIPT','ELF'].includes(sig.type);
    F.push({ sev: mismatch || checkDoubleExtension(gz.name) ? 'high' : 'ok', id: mismatch || checkDoubleExtension(gz.name) ? 'file.gzip_name_mismatch' : 'file.gzip_original_name', confidence:0.8, evidence:{ state:'detected', originalName:gz.name, content:sig.label }, title: mismatch ? `Nombre original del GZIP «${gz.name}» pero el contenido es ${sig.label}` : (checkDoubleExtension(gz.name) ? `Nombre original con doble extensión: ${gz.name}` : `Nombre original guardado en el GZIP: ${gz.name}`), basic: mismatch ? 'El nombre guardado en la cabecera no corresponde a lo que hay dentro.' : 'El GZIP recuerda el nombre del archivo comprimido.', eli5: mismatch ? 'La etiqueta dice «foto» y dentro hay un programa.' : 'Una nota con el nombre original del archivo.', desc:`FNAME declarado: ${gz.name}. Contenido real: ${sig.label}. El nombre original lo escribe quien comprime y puede ser falso.` }); }
  return F;
}
/* ---- v206 fase 3: DEEP DISPATCH de entradas de comprimidos a los analizadores existentes (sin duplicarlos) ---- */
const ARCHIVE_DEEP = Object.freeze({ maxEntries: 30, maxEntryBytes: 25*1024*1024, maxTotalBytes: 80*1024*1024, maxMillis: 15000 });
const ARCHIVE_ZIPKIND_BY_EXT = { apk:'apk', ipa:'ipa', docx:'ooxml', docm:'ooxml', xlsx:'ooxml', xlsm:'ooxml', pptx:'ooxml', pptm:'ooxml', dotm:'ooxml', xltm:'ooxml', potm:'ooxml' };
function archiveDeepPriority(id, ext){
  if(!id) return null; const k = id.kind;
  if(k === 'script') return (id.via === 'magic' || ARTIFACT_EXT_KINDS[id.ext] === 'script' || ARTIFACT_EXT_KINDS[ext] === 'script') ? 1 : null;
  if(['pe','elf','macho','apk','ipa','lnk'].includes(k)) return 1; if(['ooxml','pdf','rtf','ole'].includes(k)) return 2; if(k === 'image') return 3; return null;
}
function archiveDeepKindFor(peek, name){
  const ext = getExt(name); const sig = detectMagicSignature(peek); const zipKind = sig.type === 'ZIP' ? (ARCHIVE_ZIPKIND_BY_EXT[ext] || null) : null;
  const id = zipKind ? { kind: zipKind, via:'extension', ext } : identifyArtifactType(peek, name, ''); return { id, zipKind, prio: archiveDeepPriority(id, ext) };
}
function archiveBaseName(name){ const b = String(name).replace(/\\/g, '/').split('/').filter(Boolean).pop() || 'entrada'; return b.replace(/[\u0000-\u001f\u202A-\u202E]/g, '_').slice(0, 120); }
const ARCHIVE_SEV_RANK = { ok:0, low:1, med:2, high:3 };
async function archiveRunDeep(ctx, queue){
  if(!queue.length) return; const L = ARCHIVE_LIMITS, D = ARCHIVE_DEEP, B = ctx.totalBudget, cov = ctx.coverage;
  B.deep = B.deep || { entries:0, bytes:0 }; ctx.startedAt = ctx.startedAt || performance.now(); ctx.deepSummary = ctx.deepSummary || [];
  queue.sort((a, b) => a.prio - b.prio || a.idx - b.idx);
  for(const it of queue){
    if(ctx.signal && ctx.signal.aborted) break;   // v234: ejecución cancelada o sustituida; el resultado ya se descarta
    const childPath = (ctx.sourcePath ? ctx.sourcePath + ' › ' : '') + it.name; const skip = why => covMark(cov, 'skipped_deep_limit', `no analizado en profundidad (${why})`, childPath);
    if(B.stopped){ skip('presupuesto global agotado'); continue; }
    if(B.deep.entries >= D.maxEntries){ skip(`límite de ${D.maxEntries} entradas en profundidad`); continue; }
    if(performance.now() - ctx.startedAt > D.maxMillis){ skip('presupuesto de tiempo agotado'); continue; }
    if(it.size > D.maxEntryBytes || B.deep.bytes + it.size > D.maxTotalBytes){ skip('tamaño por encima del límite de análisis profundo'); continue; }
    const cap = Math.min(D.maxEntryBytes, Math.max(0, L.maxTotalUncompressedBytes - B.inflated));
    const full = await it.getFull(cap);
    if(!full || full.state !== 'ok'){ covMark(cov, full && full.state === 'size_limit' ? 'skipped_deep_limit' : (full && full.state === 'corrupt' ? 'corrupt' : 'decompression_error'), `entrada no extraída para análisis profundo (${full && (full.reason || full.state) || 'sin datos'})`, childPath); continue; }
    B.inflated += full.data.length; B.deep.entries++; B.deep.bytes += full.data.length;
    let res;
    try{ res = await analyzeArtifact(new File([full.data], archiveBaseName(it.name)), { depth: ctx.depth + 1, maxDepth: L.maxRecursionDepth + 1, visited: ctx.visited }); }
    catch(e){ covMark(cov, 'decompression_error', `error controlado al analizar en profundidad: ${String(e && e.message || e).slice(0, 80)}`, childPath); continue; }
    let top = 'ok'; const nested = [];
    for(const f of res.findings){ const g = Object.assign({}, f, { title: `${f.title} [dentro de: ${childPath}]`, evidence: Object.assign({}, f.evidence, { sourcePath: childPath, depth: ctx.depth + 1 }) }); nested.push(g); if(ARCHIVE_SEV_RANK[f.sev] > ARCHIVE_SEV_RANK[top]) top = f.sev; }
    ctx.findings.push(...nested);
    ctx.deepSummary.push({ path: childPath, kind: (res.coverage && res.coverage.reason === 'already_analyzed') ? 'duplicado' : res.kind, via: res.identification && res.identification.via, routedTo: res.routedTo, coverage: res.coverage && res.coverage.state, top, findings: res.findings.filter(f => f.sev !== 'ok').length });
  }
}
function buildArchiveDeepSummary(ctx, coverage){
  const F = []; const ds = ctx.deepSummary || []; const skipped = coverage.counts.skipped_deep_limit || 0;
  if(!ds.length && !skipped) return F;
  const byKind = {}; ds.forEach(d => { byKind[d.kind] = (byKind[d.kind] || 0) + 1; });
  F.push({ sev: skipped ? 'low' : 'ok', id:'file.archive_deep_dispatch_summary', confidence:1, evidence:{ state: skipped ? 'partial' : 'complete', analyzed: ds.length, skipped, byKind, items: ds.slice(0, 40).map(d => [d.path, d.kind, d.routedTo, d.top]) },
    title:`Contenido analizado en profundidad: ${ds.length} entrada(s)${skipped ? ` · ${skipped} sin analizar por límites` : ''}`, basic:'Los archivos de dentro del comprimido se han pasado por el analizador de su tipo real (no por su extensión).', eli5:'En vez de fiarse de las etiquetas de las cajas, se ha abierto cada una con la herramienta adecuada.',
    desc: ds.slice(0, 15).map(d => `${d.path}: ${d.kind}${d.via ? ' (por ' + ({ magic:'firma', structure:'estructura', extension:'extensión', mime:'MIME' }[d.via] || d.via) + ')' : ''} → ${d.routedTo || 'sin analizador'} · ${d.findings} hallazgo(s), máx. ${d.top}`).join('\n') + (ds.length > 15 ? `\n… y ${ds.length - 15} más.` : '') + (skipped ? `\nSin analizar por límites (entradas, tamaño, tiempo): ${skipped}. Cobertura parcial; no equivale a «seguro».` : '') });
  const execs = ds.filter(d => ['pe','elf','macho','apk','ipa','script','lnk'].includes(d.kind));
  const worstAll = execs.reduce((m, d) => ARCHIVE_SEV_RANK[d.top] > ARCHIVE_SEV_RANK[m] ? d.top : m, 'ok');
  if(execs.length && ARCHIVE_SEV_RANK[worstAll] >= 1){ const worst = worstAll; // solo si alguno de los ejecutables internos tiene hallazgos; si todos salen limpios no se añade ruido
    F.push({ sev: ARCHIVE_SEV_RANK[worst] >= 2 ? 'med' : 'low', dim:'threat', id:'file.archive_nested_executable', confidence:0.8, evidenceGroup:'archive.nested_exec', evidence:{ state:'detected', count:execs.length, worst, items: execs.slice(0, 10).map(d => [d.path, d.kind, d.top]) }, title:`${execs.length} ejecutable(s)/script(s) dentro del comprimido analizado(s) con su analizador (resultado más grave: ${worst === 'ok' ? 'sin hallazgos' : worst})`, basic:'Los programas del comprimido se han examinado con el analizador de su tipo.', eli5:'Se ha abierto cada programa de la caja con la herramienta correcta; los detalles aparecen marcados «dentro de» el comprimido.', desc:`${execs.slice(0, 6).map(d => `${d.path} (${d.kind}, máx. ${d.top})`).join('; ')}. Se agrupa con el aviso de «ejecutables dentro del comprimido» para no contar dos veces el mismo hecho; los hallazgos concretos de cada archivo sí se muestran por separado.` }); }
  return F;
}

/* ---- motor ---- */
async function analyzeArchiveContainer(bytes, ctx){
  const L = ARCHIVE_LIMITS, cov = ctx.coverage, B = ctx.totalBudget;
  cov.containers++; if(ctx.depth > cov.maxDepthReached) cov.maxDepthReached = ctx.depth;
  let sig = detectMagicSignature(bytes);
  if(sig.type === 'UNKNOWN' && isIsoImage(bytes)) sig = { type:'ISO', label:'Imagen de disco ISO 9660' };
  // ZIP con datos antepuestos (autoextraíble, p. ej. MZ + ZIP): la firma del principio no es PK, pero el EOCD al final sí.
  if(!['ZIP','GZIP','TAR','RAR','7Z','ISO'].includes(sig.type) && !bytesEqual(bytes, 257, [0x75,0x73,0x74,0x61,0x72])){
    for(let i = bytes.length - 22, lo = Math.max(0, bytes.length - 22 - 65535); i >= lo; i--){ if(bytes[i] === 0x50 && bytes[i+1] === 0x4b && bytes[i+2] === 5 && bytes[i+3] === 6){ sig = { type:'ZIP', label:'ZIP (con datos antepuestos)' }; break; } }
  }
  const local = [];
  const emit = (arr)=>{ for(const f of arr){ if(ctx.sourcePath){ f.title = `${f.title} [dentro de: ${ctx.sourcePath}]`; f.evidence = Object.assign({}, f.evidence, { sourcePath: ctx.sourcePath, depth: ctx.depth }); } ctx.findings.push(f); } };
  let meta = '';
  const addListing = (entries)=>{ for(const e of entries){ if(ctx.listing.length >= L.maxListing) break; ctx.listing.push({ name: (ctx.sourcePath ? ctx.sourcePath + ' › ' : '') + e.name, size: e.size != null ? e.size : (e.uncSize != null ? e.uncSize : null) }); } };

  async function handleNested(name, peek, getFull, ownEntry){
    // Devuelve true si se trató como archivo anidado (se haya o no descomprimido).
    const ext = getExt(name); if(ARCHIVE_OFFICE_EXTS.includes(ext)) return false;
    const s = detectMagicSignature(peek);
    const isTarPeek = bytesEqual(peek, 257, [0x75,0x73,0x74,0x61,0x72]);
    if(!(['ZIP','GZIP','RAR','7Z'].includes(s.type) || isTarPeek)) return false;
    const childPath = (ctx.sourcePath ? ctx.sourcePath + ' › ' : '') + name;
    if(s.type === 'RAR' || s.type === '7Z'){
      const tmp = []; const data = await getFull();
      if(data && data.state === 'ok'){ (s.type === 'RAR' ? analyzeRarBytes : analyze7zBytes)(data.data, tmp); }
      else tmp.push({ sev:'low', id:'file.nested_archive_unsupported_format', confidence:1, evidence:{ state:'unsupported', format:s.type }, title:`Archivo ${s.label} anidado sin analizar`, desc:'Se ha detectado un archivo anidado que Vigía no puede abrir.' });
      for(const f of tmp){ f.title = `${f.title} [dentro de: ${childPath}]`; f.evidence = Object.assign({}, f.evidence, { sourcePath: childPath, depth: ctx.depth+1 }); ctx.findings.push(f); }
      covMark(cov, 'unsupported', `${s.label} anidado: solo se ven nombres de cabecera / nada`, childPath); cov.formatLimited = cov.formatLimited || s.type;
      return true;
    }
    if(ctx.depth + 1 > L.maxRecursionDepth){
      covMark(cov, 'skipped_recursion_limit', `archivo anidado no descomprimido: se alcanzó el nivel máximo de anidamiento (${L.maxRecursionDepth})`, childPath);
      ctx.nestedDepthLimit.push(childPath); return true;
    }
    const full = await getFull();
    if(!full || full.state !== 'ok'){ covMark(cov, full && full.state === 'size_limit' ? 'skipped_size_limit' : 'decompression_error', `archivo anidado no extraído (${full && (full.reason || full.state) || 'sin datos'})`, childPath); return true; }
    if(s.type === 'ZIP'){ const idF = identifyArtifactType(full.data, name, ''); if(['apk','ipa','ooxml'].includes(idF.kind)){ await archiveRunDeep(ctx, [{ name, size: full.data.length, kind: idF.kind, prio:1, idx:0, getFull: async()=>({ state:'ok', data: full.data }) }]); return true; } }
    const h = await sha256Hex(full.data);
    if(ctx.visited.has(h)){ local.push({ sev:'low', id:'file.nested_archive_duplicate', confidence:1, evidence:{ state:'skipped', sourcePath: childPath, sha256: h }, title:`Archivo anidado ya analizado (posible ciclo): ${name}`, basic:'Un archivo anidado es idéntico a otro ya revisado, así que no se vuelve a abrir.', eli5:'Es como encontrar dentro de la caja otra caja idéntica a una que ya abriste: no se abre de nuevo para no entrar en un bucle.', desc:`SHA-256 ${h}. Se omite para evitar bucles; los archivos comprimidos que se contienen a sí mismos son una técnica de saturación.` }); return true; }
    ctx.visited.add(h);
    await analyzeArchiveContainer(full.data, Object.assign({}, ctx, { depth: ctx.depth+1, sourcePath: childPath }));
    return true;
  }

  const evaluateEntries = (entries)=>{ evaluateArchiveListing(entries.filter(e=>!e.dir), local); detectArchiveCollisions(entries, local); reportArchiveLinks(entries, local); };

  if(sig.type === 'ZIP'){
    const cd = readZipCentralDirectory(bytes, L.maxEntries);
    if(cd.state === 'corrupt'){
      covMark(cov, 'corrupt', 'directorio central no legible: ' + cd.anomalies.join(', '), ctx.sourcePath);
      local.push({ sev:'low', id:'file.archive_corrupt', confidence:1, evidence:{ state:'corrupt', anomalies:cd.anomalies, format:'ZIP' }, title:'ZIP corrupto o truncado: no se pudo leer su directorio de contenido',
        basic:'El archivo parece un ZIP, pero su índice interno no se puede leer (está cortado o dañado).', eli5:'Es como una caja a la que le falta la hoja con la lista de lo que lleva dentro: no se puede saber qué hay sin abrirla entera, y está dañada.',
        desc:`Motivo: ${cd.anomalies.join(', ')}. No es lo mismo que "protegido con contraseña": aquí el problema es estructural. No se ha analizado nada del contenido. Puede ser una descarga incompleta o un archivo manipulado.` });
      emit(local); return { meta:'ZIP corrupto' };
    }
    const entries = cd.entries; const files = entries.filter(e=>!e.dir);
    // v206 fase 3: destinos de enlaces simbólicos (se LEEN, nunca se siguen) antes de evaluar el listado
    for(const e of entries.filter(x => x.linkType === 'symlink' && !x.encrypted).slice(0, 200)){ const t = await zipEntryBytes(bytes, e, cd.shift, 4096, 4096); e.linkName = t.state === 'ok' ? new TextDecoder('utf-8').decode(t.data) : null; }
    addListing(files); evaluateEntries(entries);
    try{ local.push(...auditZipStructure(bytes, cd)); }catch(err){ local.push({ sev:'low', id:'file.zip_structure_audit_error', confidence:1, evidence:{ state:'partial' }, title:'Auditoría estructural del ZIP interrumpida por un error controlado', desc:String(err && err.message || err).slice(0, 160) + ' Resultado parcial.' }); }
    if(cd.declaredEntries > L.maxEntries){
      covMark(cov, 'skipped_entry_limit', `el ZIP declara ${cd.declaredEntries} entradas (límite ${L.maxEntries}): solo se revisan las primeras`, ctx.sourcePath);
      cov.counts.skipped_entry_limit += Math.max(0, cd.declaredEntries - L.maxEntries - 1); // covMark ya contó 1
      local.push({ sev:'low', id:'file.archive_entry_limit', confidence:1, evidence:{ state:'partial', declaredEntries: cd.declaredEntries, limit:L.maxEntries }, title:`El ZIP declara ${cd.declaredEntries} entradas: solo se revisan las primeras ${L.maxEntries}`,
        basic:'El archivo tiene tantas entradas que Vigía solo revisa las primeras por seguridad.', eli5:'Es como un archivador con miles de cajones: se revisan los primeros y se avisa de que quedan muchos sin mirar.', desc:`Entradas declaradas: ${cd.declaredEntries}; límite: ${L.maxEntries}. Las demás no se han listado ni abierto: cobertura parcial.` });
    }
    if(cd.anomalies.includes('directorio_central_mas_corto_que_lo_declarado') || cd.anomalies.includes('entrada_truncada_en_directorio_central')) covMark(cov, 'corrupt', 'el directorio central tiene menos entradas legibles de las declaradas', ctx.sourcePath);
    const st = { encrypted:[], unsupported:[], corrupt:[], decErr:[], oversized:0, ratio:[], mismatch:[], lying:[], stop:false };
    const deepQueue = [];
    const trusted = ['jpg','jpeg','png','gif','pdf','doc','docx','xls','xlsx','txt'];
    for(const e of files){
      if(B.stopped){ covMark(cov, 'skipped_size_limit', 'procesamiento detenido: presupuesto global agotado', ctx.sourcePath); st.oversized++; continue; }
      if(B.entries >= L.maxEntries){ cov.counts.skipped_entry_limit++; cov.state = 'partial'; continue; }
      B.entries++; cov.entriesInspected++;
      if(e.encrypted){ st.encrypted.push(e.name); covMark(cov, 'encrypted', null); continue; }
      if(e.method !== 0 && e.method !== 8){ st.unsupported.push(`${e.name} (método ${e.method})`); covMark(cov, 'unsupported', null); continue; }
      const unc = e.uncSize, comp = e.compSize;
      // ratio por entrada (solo con ambos tamaños y a partir de un mínimo; compSize 0 con datos = anomalía extrema)
      let ratioHit = false;
      if(unc > 0 && comp === 0 && e.method !== 0){ ratioHit = true; st.ratio.push({ name:e.name, comp, unc, ratio:Infinity }); }
      else if(comp > 0 && unc >= L.minBytesForRatio && unc / comp > L.maxEntryCompressionRatio){ ratioHit = true; st.ratio.push({ name:e.name, comp, unc, ratio: unc/comp }); }
      if(ratioHit){ covMark(cov, 'skipped_ratio_limit', null); continue; }
      if(unc > L.maxEntryUncompressedBytes || B.declaredUncompressed + unc > L.maxTotalUncompressedBytes){
        st.oversized++; covMark(cov, 'skipped_size_limit', null);
        if(B.declaredUncompressed + unc > L.maxTotalUncompressedBytes){ B.stopped = 'size'; }
        continue;
      }
      B.declaredUncompressed += unc; B.declaredCompressed += comp;
      if(B.declaredUncompressed >= L.minTotalBytesForRatio && B.declaredCompressed > 0 && B.declaredUncompressed / B.declaredCompressed > L.maxTotalCompressionRatio){
        B.stopped = 'ratio'; covMark(cov, 'skipped_ratio_limit', 'ratio de compresión total del conjunto por encima del límite: se detiene la inspección', ctx.sourcePath);
        local.push({ sev:'med', id:'file.archive_total_ratio', confidence:0.8, evidence:{ state:'detected', ratio: Math.round(B.declaredUncompressed / B.declaredCompressed), limit:L.maxTotalCompressionRatio }, title:'El conjunto del comprimido tiene un ratio de compresión anómalo', basic:'El contenido, una vez descomprimido, ocuparía muchísimo más de lo normal frente a lo que pesa comprimido.', eli5:'Es como una maleta que pesa poco pero, al abrirla, contiene mucho más de lo que cabría: es la señal típica de una bomba de descompresión, aunque también ocurre con ficheros legítimos muy repetitivos.', desc:`Ratio total declarado ≈ ${Math.round(B.declaredUncompressed / B.declaredCompressed)}:1 (límite ${L.maxTotalCompressionRatio}:1). Es un INDICIO, no una prueba. Vigía detiene la inspección del resto.` });
        continue;
      }
      const peek = await zipEntryBytes(bytes, e, cd.shift, L.maxEntryUncompressedBytes, L.peekBytes);
      if(peek.state === 'corrupt'){ st.corrupt.push(`${e.name} (${peek.reason})`); covMark(cov, 'corrupt', null); continue; }
      if(peek.state === 'unsupported'){ st.unsupported.push(`${e.name} (${peek.reason})`); covMark(cov, 'unsupported', null); continue; }
      if(peek.state === 'unavailable'){ covMark(cov, 'unavailable', peek.reason, ctx.sourcePath); cov.state = 'unavailable'; continue; }
      if(peek.state !== 'ok'){ st.decErr.push(`${e.name} (${peek.error||peek.state})`); covMark(cov, 'decompression_error', null); continue; }
      B.inflated += peek.data.length;
      const ext = getExt(e.name);
      if(trusted.includes(ext) && peek.data.length > 4){
        const innerSig = detectMagicSignature(peek.data);
        if(['EXE','SCRIPT','ELF'].includes(innerSig.type)) st.mismatch.push(`${e.name} (declarado .${ext}, contenido real: ${innerSig.label})`);
      }
      // v206 fase 3: deep dispatch — el tipo real (firma/estructura) decide a qué analizador existente va la entrada
      const dk = archiveDeepKindFor(peek.data, e.name);
      if(dk.prio !== null) deepQueue.push({ name:e.name, size:e.uncSize, kind:dk.id.kind, prio:dk.prio, idx:deepQueue.length, getFull: async(cap)=>{ const f = await zipEntryBytes(bytes, e, cd.shift, cap, 0); if(f.state === 'ok' && crc32Bytes(f.data) !== e.crc) return { state:'corrupt', reason:'CRC no coincide' }; return f; } });
      const isNestedCandidate = (['ZIP','GZIP','RAR','7Z'].includes(detectMagicSignature(peek.data).type) || bytesEqual(peek.data, 257, [0x75,0x73,0x74,0x61,0x72])) && !ARCHIVE_OFFICE_EXTS.includes(ext) && !dk.zipKind;
      if(isNestedCandidate){
        const getFull = async()=>{
          const cap = Math.min(L.maxEntryUncompressedBytes, Math.max(0, L.maxTotalUncompressedBytes - B.inflated));
          const full = await zipEntryBytes(bytes, e, cd.shift, cap, 0);
          if(full.state === 'ok'){
            B.inflated += full.data.length;
            if(full.data.length > unc) st.lying.push(`${e.name} (declara ${unc} B, produce ${full.data.length} B)`);
            if(crc32Bytes(full.data) !== e.crc){ st.corrupt.push(`${e.name} (CRC no coincide)`); covMark(cov, 'corrupt', null); return { state:'corrupt', reason:'CRC no coincide' }; }
          }
          return full;
        };
        await handleNested(e.name, peek.data, getFull, e);
      }
    }
    await archiveRunDeep(ctx, deepQueue);
    if(st.oversized > 0){
      local.push({sev:'high', id:'file.zip_oversized_entries_skipped', confidence:0.9, evidence:{count:st.oversized, state:'skipped_due_to_size_limit'}, title:`${st.oversized} entrada(s) omitida(s) por tamaño descomprimido anómalo`, basic:'Una o más partes del comprimido declaran un tamaño imposible de grande, un truco típico para saturar quien intenta abrirlo.', eli5:'Es como una maleta que en la etiqueta pesa 2 kilos pero, si la abrieras, pesaría toneladas — por eso Vigía ni siquiera intenta abrirla, y esa mentira sobre el tamaño ya es en sí misma una señal de alarma.', desc:'Una o más entradas de este archivo declaran, sin necesidad de descomprimirlas, un tamaño real muy por encima de lo razonable (o el conjunto supera el presupuesto global de descompresión). Vigía no las descomprime para no agotar la memoria del navegador. Esto es en sí mismo una señal a tener en cuenta: es la técnica típica de una "bomba de descompresión" (zip bomb), pensada para bloquear o colgar herramientas de análisis automático como esta.'});
    }
    if(st.ratio.length){
      local.push({ sev:'med', id:'file.zip_high_compression_ratio', confidence:0.8, evidence:{ state:'detected', count:st.ratio.length, limit:L.maxEntryCompressionRatio, examples: st.ratio.slice(0,5).map(r=>({ name:r.name, compressed:r.comp, uncompressed:r.unc, ratio: r.ratio === Infinity ? 'infinito' : Math.round(r.ratio) })) }, title:`${st.ratio.length} entrada(s) con un ratio de compresión anómalo`,
        basic:'Algunas entradas, una vez descomprimidas, ocuparían muchísimo más de lo normal frente a lo que pesan comprimidas; no se han abierto.', eli5:'Es como una bolsa de aire comprimida: pesa poco, pero al soltarla ocupa una habitación. Puede ser una bomba de descompresión, o simplemente un fichero lleno de ceros.',
        desc:`${st.ratio.slice(0,5).map(r=>`${r.name}: ${r.comp} B → ${r.unc} B (${r.ratio===Infinity?'∞':Math.round(r.ratio)}:1)`).join('; ')}. Límite por entrada: ${L.maxEntryCompressionRatio}:1. Un ratio alto es un INDICIO (no una prueba): muchos archivos legítimos muy repetitivos (registros, imágenes de disco vacías) lo superan. Por eso la gravedad es media, y por seguridad no se descomprimen (cobertura parcial).` });
    }
    if(st.encrypted.length) local.push({sev:'med', id:'file.zip_encrypted_entries', confidence:1, evidence:{count:st.encrypted.length, state:'encrypted', names: st.encrypted.slice(0,10)}, title:`${st.encrypted.length} entrada(s) protegida(s) con contraseña`, basic:'Parte del contenido está protegido con contraseña, lo que impide que se analice automáticamente.', eli5:'Es como una caja cerrada con candado dentro de otra caja: los sistemas de seguridad automáticos no pueden mirar dentro sin la llave, así que quien reparte contenido dañino a veces usa este truco para colarlo sin que salte ninguna alarma.', desc:'Marcadas como cifradas en el propio índice del ZIP (bandera de cifrado o método AES). Los archivos comprimidos cifrados son una técnica de evasión muy habitual: impiden que los antivirus de correo/red analicen el contenido automáticamente. No es malicioso por sí solo, pero justifica precaución extra, sobre todo si la contraseña viene en el mismo mensaje que el archivo.'});
    if(st.corrupt.length) local.push({sev:'low', id:'file.zip_corrupt_entries', confidence:1, evidence:{state:'corrupt', count:st.corrupt.length, examples:st.corrupt.slice(0,5)}, title:`${st.corrupt.length} entrada(s) corrupta(s) o truncada(s)`, basic:'Algunas entradas están dañadas o cortadas y no se han podido leer.', eli5:'Es como páginas arrancadas de un libro: no se puede leer lo que había, y eso NO es lo mismo que estar protegido con contraseña.', desc:`${st.corrupt.slice(0,5).join('; ')}. No se afirma que estén cifradas ni que sean maliciosas: su contenido simplemente no se pudo comprobar.` });
    if(st.decErr.length) local.push({sev:'low', id:'file.zip_decompression_errors', confidence:1, evidence:{state:'decompression_error', count:st.decErr.length, examples:st.decErr.slice(0,5)}, title:`${st.decErr.length} entrada(s) con error de descompresión`, basic:'No se ha podido descomprimir alguna entrada, aunque su estructura parecía correcta.', eli5:'Es como un paquete que se rompe al abrirlo: no sabemos qué contenía, y no por eso estaba cerrado con llave.', desc:`${st.decErr.slice(0,5).join('; ')}. Puede deberse a datos dañados o a un flujo de compresión manipulado. Cobertura parcial.` });
    if(st.unsupported.length) local.push({sev:'low', id:'file.zip_unsupported_method_entries', confidence:1, evidence:{state:'unsupported', count:st.unsupported.length, examples:st.unsupported.slice(0,5)}, title:`${st.unsupported.length} entrada(s) con un método de compresión no soportado`, basic:'Vigía solo sabe abrir entradas sin comprimir o con el método estándar (Deflate); estas usan otro.', eli5:'Es como un paquete cerrado con un tipo de cierre para el que Vigía no tiene herramienta: no se ha podido mirar dentro.', desc:`${st.unsupported.slice(0,5).join('; ')}. Cobertura parcial: no se afirma nada de su contenido.` });
    if(st.lying.length) local.push({sev:'med', id:'file.zip_declared_size_mismatch', confidence:0.85, evidence:{state:'detected', examples:st.lying.slice(0,5)}, title:'Entradas cuyo tamaño real no coincide con el declarado', basic:'Una entrada declara un tamaño y al descomprimirla produce otro mayor.', eli5:'Es como una etiqueta de peso falsa: lo declarado y lo real no coinciden, que es justo lo que hace una bomba de descompresión para colarse.', desc:`${st.lying.join('; ')}. Se aplica el tope sobre el tamaño REAL descomprimido, no sobre el declarado.` });
    if(st.mismatch.length) local.push({sev:'high', id:'file.zip_extension_mismatch_entries', confidence:0.85, evidence:{}, title:'Archivo(s) interno(s) con extensión falsificada', basic:'Algunos archivos dentro dicen ser una cosa y en realidad son otra.', eli5:'Es como un paquete etiquetado "libros" que al abrirlo contiene herramientas: lo que dice por fuera no coincide con lo que hay dentro, y eso suele indicar un intento de engaño.', desc:`${st.mismatch.join('; ')}. Un archivo cuyo contenido real es un ejecutable o un script, pero que se hace pasar por una imagen o un documento, es una técnica habitual para engañar al usuario.`});
    meta = `${files.length} entradas${cd.declaredEntries > files.length ? ` (de ${cd.declaredEntries} declaradas)` : ''}${cd.zip64 ? ', ZIP64' : ''}`;
  }
  else if(sig.type === 'GZIP'){
    if(bytes.length < 18 || bytes[2] !== 8){ covMark(cov, 'corrupt', 'cabecera GZIP no válida', ctx.sourcePath); local.push({ sev:'low', id:'file.archive_corrupt', confidence:1, evidence:{state:'corrupt', format:'GZIP'}, title:'GZIP con cabecera no válida o truncado', basic:'El archivo parece GZIP, pero su cabecera no es válida.', eli5:'Es una caja con la tapa rota: no se puede abrir.', desc:'Cabecera o método de compresión incorrectos, o archivo demasiado corto. No se ha analizado el contenido.' }); emit(local); return { meta:'GZIP corrupto' }; }
    const cap = Math.min(L.maxEntryUncompressedBytes, Math.max(0, L.maxTotalUncompressedBytes - B.inflated));
    if(B.stopped || cap <= 0){ covMark(cov, 'skipped_size_limit', 'presupuesto global agotado: GZIP no descomprimido', ctx.sourcePath); emit(local); return { meta:'GZIP no descomprimido' }; }
    let r = await inflateBounded(bytes, 'gzip', cap, 0); let tolerant = false;
    // v206 fase 3: el navegador RECHAZA un GZIP con CRC/ISIZE incorrectos (y no dice cuál). Si el cuerpo deflate es legible, se
    // lee de forma tolerante (sin tráiler) para poder decir QUÉ no cuadra y seguir analizando el contenido (con tope real).
    if(r.state === 'error'){ const g0 = parseGzipHeader(bytes); if(g0 && g0.method === 8 && g0.headerEnd < bytes.length - 8){ const rr = await inflateBounded(bytes.subarray(g0.headerEnd, bytes.length - 8), 'deflate-raw', cap, 0); if(rr.state === 'ok'){ r = rr; tolerant = true; } } }
    const inLen = bytes.length;
    if(r.state === 'size_limit'){
      B.inflated += cap; covMark(cov, 'skipped_size_limit', `GZIP: la salida supera ${Math.round(cap/1048576)} MB`, ctx.sourcePath);
      local.push({ sev:'med', id:'file.gzip_expansion_limit', confidence:0.9, evidence:{ state:'skipped_due_to_size_limit', limitBytes: cap, inputBytes: inLen }, title:'El GZIP se expande por encima del límite de seguridad: no se descomprime del todo', basic:'Al descomprimirlo, el contenido supera lo que Vigía acepta abrir, así que se ha detenido.', eli5:'Es como un paquete que, al abrirlo, no para de crecer: se cierra a tiempo para no llenar la habitación.', desc:`Se detuvo al superar ${Math.round(cap/1048576)} MB de salida (entrada: ${inLen} B; ratio ≥ ${Math.round(cap/inLen)}:1). Es un control de recursos: puede ser una bomba de descompresión o un fichero legítimo enorme. Cobertura parcial.` });
      emit(local); return { meta:'GZIP: expansión limitada' };
    }
    if(r.state === 'unavailable'){ covMark(cov, 'unavailable', r.reason, ctx.sourcePath); cov.state = 'unavailable'; local.push({sev:'low', id:'file.gzip_decompress_failed', confidence:1, evidence:{state:'unavailable', reason:r.reason}, title:'No se pudo descomprimir el GZIP', basic:'No se ha podido abrir el contenido comprimido para revisarlo.', eli5:'Es como intentar abrir una caja con una herramienta que tu navegador no tiene disponible.', desc:`${r.reason}. Cobertura no disponible para el contenido.` }); emit(local); return { meta:'GZIP no analizable' }; }
    if(r.state !== 'ok'){ covMark(cov, 'decompression_error', 'GZIP: error de descompresión', ctx.sourcePath); local.push({sev:'low', id:'file.gzip_decompress_failed', confidence:1, evidence:{state:'decompression_error', error:r.error}, title:'No se pudo descomprimir el GZIP', basic:'No se ha podido abrir el contenido comprimido para revisarlo.', eli5:'Es como encontrarte con que la caja está dañada por dentro: no es lo mismo que estar cerrada con llave.', desc:`Error del descompresor (${r.error}). Datos dañados o truncados; no implica cifrado. Cobertura parcial.` }); emit(local); return { meta:'GZIP con error' }; }
    B.inflated += r.data.length;
    if(r.data.length >= L.minBytesForRatio && r.data.length / inLen > L.maxEntryCompressionRatio){
      local.push({ sev:'med', id:'file.gzip_high_compression_ratio', confidence:0.8, evidence:{ state:'detected', ratio: Math.round(r.data.length / inLen), limit:L.maxEntryCompressionRatio }, title:'El GZIP tiene un ratio de compresión anómalo', basic:'El contenido descomprimido ocupa muchísimo más que el archivo.', eli5:'Una bolsa de aire comprimida: pesa poco pero ocupa mucho al abrirla.', desc:`${inLen} B → ${r.data.length} B (≈ ${Math.round(r.data.length / inLen)}:1; límite ${L.maxEntryCompressionRatio}:1). Indicio, no prueba: el contenido era pequeño y se abrió dentro de los límites.` });
    }
    const un = r.data;
    { const gz = parseGzipHeader(bytes); local.push(...buildGzipHeaderFindings(gz, un, ctx.sourcePath)); ctx.gzName = gz && gz.name;
      if(tolerant) local.push({ sev:'low', id:'file.gzip_tolerant_read', confidence:0.9, evidence:{ state:'partial', tolerant:true }, title:'El navegador rechazó este GZIP, pero su contenido se pudo leer ignorando el tráiler', basic:'El GZIP está dañado o alterado, aunque los datos comprimidos se pueden leer.', eli5:'El sello de seguridad de la caja no cuadra, pero la caja se pudo abrir igualmente.', desc:'Lectura tolerante (solo el cuerpo deflate, con tope de tamaño). El CRC/tamaño final no coinciden con el contenido: archivo dañado o modificado después de comprimirlo.' }); }
    if(bytesEqual(un, 257, [0x75,0x73,0x74,0x61,0x72])){
      const tr = await analyzeTarEntries(un, ctx, local, handleNested, addListing, evaluateEntries);
      meta = `.tar.gz descomprimido: ${tr.count} entradas`;
      local.push({sev:'ok', id:'file.targz_listed_ok', confidence:1, evidence:{state: tr.state}, title:'Contenido .tar.gz listado correctamente', desc:'Se descomprimió con la API nativa del navegador (con tope de tamaño) y se analizó el tar resultante.'});
    } else {
      const innerSig = detectMagicSignature(un);
      const nested = (['ZIP','GZIP','RAR','7Z'].includes(innerSig.type));
      if(nested){
        const childName = (getExt(ctx.sourcePath || '') ? '' : '') + 'contenido.gz';
        await handleNested(childName, un.subarray(0, L.peekBytes), async()=>({ state:'ok', data: un }), null);
        local.push({sev:'low', id:'file.gzip_single_file_content', confidence:1, evidence:{detected:innerSig.label}, title:`Contenido descomprimido: ${innerSig.label}`, basic:'Al descomprimir, dentro hay otro archivo comprimido.', eli5:'Es una caja dentro de otra caja: se ha abierto la primera y se ha revisado también la segunda, dentro de los límites.', desc:'El .gz contiene a su vez un archivo comprimido; se ha analizado como nivel anidado.' });
      } else {
        { const nm = ctx.gzName || (ctx.sourcePath ? archiveBaseName(ctx.sourcePath).replace(/\.gz$/i, '') : 'contenido'); const dk = archiveDeepKindFor(un.subarray(0, Math.min(un.length, 8192)), nm);
          if(dk.prio !== null) await archiveRunDeep(ctx, [{ name:nm, size:un.length, kind:dk.id.kind, prio:dk.prio, idx:0, getFull: async()=>({ state:'ok', data: un }) }]); }
        local.push({sev: ['EXE','SCRIPT','ELF'].includes(innerSig.type)?'high':'low', id:'file.gzip_single_file_content', confidence:1, evidence:{detected:innerSig.label}, title:`Contenido descomprimido: ${innerSig.label}`, basic:'Al descomprimir, dentro hay un único archivo, no una carpeta con varios como suele ser habitual.', eli5:'Es como abrir una caja de mudanza y encontrar un solo objeto suelto en vez de varias cosas organizadas — se identifica qué es realmente ese objeto tras sacarlo de la caja.', desc:'El .gz no contiene un tar, sino un único archivo comprimido. Se identifica su formato real tras descomprimir.'});
      }
    }
  }
  else if(sig.type === 'TAR'){
    const tr = await analyzeTarEntries(bytes, ctx, local, handleNested, addListing, evaluateEntries);
    meta = `${tr.count} entradas`;
  }
  else if(sig.type === 'ISO'){ meta = await analyzeIsoImage(bytes, ctx, local, addListing, evaluateEntries); }
  else if(sig.type === 'RAR'){ analyzeRarBytes(bytes, local); covMark(cov, 'unsupported', 'RAR: no hay descompresor; solo se ven nombres visibles en cabeceras', ctx.sourcePath); cov.formatLimited = cov.formatLimited || 'RAR'; }
  else if(sig.type === '7Z'){ analyze7zBytes(bytes, local); covMark(cov, 'unsupported', '7z: formato opaco, sin listado de contenido', ctx.sourcePath); cov.state = 'unavailable'; cov.formatLimited = cov.formatLimited || '7Z'; }
  else if(ctx.depth === 0){
    local.push({sev:'high', id:'file.archive_content_unrecognized', confidence:0.9, evidence:{detected:sig.label}, title:`Contenido no reconocido como archivo comprimido: ${sig.label}`, basic:'El archivo no tiene la estructura de ningún formato comprimido conocido, pese a lo que indica su nombre.', eli5:'Es como abrir lo que parecía una caja de mudanza y encontrarte con algo que no tiene ninguna de las formas habituales de una caja — algo no encaja con lo que se esperaba.', desc:'El archivo no coincide con ningún formato de archivo comprimido conocido pese a su extensión.'});
    cov.state = 'unavailable';
  }
  emit(local);
  return { meta };
}

async function analyzeTarEntries(bytes, ctx, local, handleNested, addListing, evaluateEntries){
  const L = ARCHIVE_LIMITS, B = ctx.totalBudget, cov = ctx.coverage;
  const tr = parseTarBounded(bytes, B, L);
  const files = tr.entries.filter(e=>!e.dir);
  addListing(files); evaluateEntries(tr.entries);
  B.entries += tr.entries.length; cov.entriesInspected += tr.entries.length;
  if(tr.state === 'entry_limit'){ covMark(cov, 'skipped_entry_limit', `TAR: límite de ${L.maxEntries} entradas alcanzado`, ctx.sourcePath); local.push({ sev:'low', id:'file.archive_entry_limit', confidence:1, evidence:{ state:'partial', limit:L.maxEntries }, title:`El TAR supera el límite de ${L.maxEntries} entradas: solo se revisan las primeras`, basic:'El archivo tiene tantas entradas que Vigía solo revisa las primeras por seguridad.', eli5:'Es como un archivador con miles de cajones: se revisan los primeros.', desc:'Cobertura parcial.' }); }
  if(tr.state === 'size_limit'){ covMark(cov, 'skipped_size_limit', 'TAR: tamaño declarado acumulado por encima del límite', ctx.sourcePath); local.push({ sev:'high', id:'file.zip_oversized_entries_skipped', confidence:0.9, evidence:{ state:'skipped_due_to_size_limit', format:'TAR' }, title:'El TAR declara un tamaño acumulado anómalo: se detiene la lectura', basic:'Las entradas del TAR declaran, sumadas, un tamaño imposible de grande.', eli5:'Es como una maleta que en la etiqueta pesa toneladas: no se intenta abrir.', desc:`Se superó el límite de ${Math.round(L.maxTotalUncompressedBytes/1048576)} MB acumulados declarados; se detuvo la lectura.` }); }
  if(tr.state === 'corrupt'){ covMark(cov, 'corrupt', 'TAR corrupto o truncado: ' + tr.anomalies.join(', '), ctx.sourcePath); local.push({ sev:'low', id:'file.archive_corrupt', confidence:1, evidence:{ state:'corrupt', format:'TAR', anomalies: tr.anomalies }, title:'TAR corrupto o truncado', basic:'El TAR está cortado o tiene una cabecera incoherente.', eli5:'Es una caja a la que le faltan piezas: se ha leído hasta donde se podía.', desc:`Motivo: ${tr.anomalies.join(', ')}. Cobertura parcial; no implica cifrado.` }); }
  if(tr.badChecksum) local.push({ sev:'low', id:'file.tar_header_checksum_mismatch', confidence:0.6, evidence:{ state:'detected', count:tr.badChecksum }, title:`${tr.badChecksum} cabecera(s) TAR con checksum inválido`, basic:'Algunas cabeceras del TAR no cuadran con su suma de control.', eli5:'La suma de control de la ficha no cuadra: puede haberse editado a mano o estar dañada.', desc:'Un TAR generado por una herramienta normal tiene checksums correctos. Puede ser un TAR dañado, generado por una herramienta no estándar o editado a mano.' });
  const trusted = ['jpg','jpeg','png','gif','pdf','doc','docx','xls','xlsx','txt'];
  const mism = []; const deepQueue = [];
  for(const e of files){
    if(e.size <= 0) continue;
    const peek = bytes.subarray(e.dataStart, e.dataStart + Math.min(e.size, L.peekBytes));
    { const dk = archiveDeepKindFor(peek, e.name); if(dk.prio !== null) deepQueue.push({ name:e.name, size:e.size, kind:dk.id.kind, prio:dk.prio, idx:deepQueue.length, getFull: async()=>({ state:'ok', data: bytes.subarray(e.dataStart, e.dataStart + e.size) }) }); }
    const ext = getExt(e.name);
    if(trusted.includes(ext) && peek.length > 4){ const s = detectMagicSignature(peek); if(['EXE','SCRIPT','ELF'].includes(s.type)) mism.push(`${e.name} (declarado .${ext}, contenido real: ${s.label})`); }
    if(e.size > L.maxEntryUncompressedBytes) continue;
    const s2 = detectMagicSignature(peek); const isTar = bytesEqual(peek, 257, [0x75,0x73,0x74,0x61,0x72]);
    if((['ZIP','GZIP','RAR','7Z'].includes(s2.type) || isTar) && !ARCHIVE_OFFICE_EXTS.includes(ext)){
      const slice = bytes.subarray(e.dataStart, e.dataStart + e.size);
      await handleNested(e.name, peek, async()=>({ state:'ok', data: slice }), e);
    }
  }
  await archiveRunDeep(ctx, deepQueue);
  if(mism.length) local.push({sev:'high', id:'file.zip_extension_mismatch_entries', confidence:0.85, evidence:{}, title:'Archivo(s) interno(s) con extensión falsificada', basic:'Algunos archivos dentro dicen ser una cosa y en realidad son otra.', eli5:'Es como un paquete etiquetado "libros" que al abrirlo contiene herramientas.', desc:`${mism.join('; ')}.`});
  return { count: files.length, state: tr.state };
}

function buildArchiveCoverage(cov, budget, topFormat){
  const rows = [];
  const stateLabel = { complete:'Completa', partial:'Parcial', unavailable:'No disponible' }[cov.state] || cov.state;
  rows.push(['Cobertura global', `${stateLabel}. Contenedores revisados: ${cov.containers} (nivel máximo alcanzado: ${cov.maxDepthReached}, límite ${ARCHIVE_LIMITS.maxRecursionDepth}). Entradas inspeccionadas: ${cov.entriesInspected} (límite ${ARCHIVE_LIMITS.maxEntries}).`]);
  rows.push(['Presupuesto de descompresión', `${(budget.declaredUncompressed/1048576).toFixed(1)} MB declarados y ${(budget.inflated/1048576).toFixed(2)} MB realmente descomprimidos, de un máximo de ${Math.round(ARCHIVE_LIMITS.maxTotalUncompressedBytes/1048576)} MB (compartido entre todos los niveles).${budget.stopped ? ' Procesamiento detenido: ' + (budget.stopped === 'ratio' ? 'ratio total anómalo.' : 'presupuesto agotado.') : ''}`]);
  const parts = Object.entries(cov.counts).filter(([k,v])=>v > 0 && ARCHIVE_STATE_LABELS[k === 'skipped_size_limit' ? 'skipped_size_limit' : k]).map(([k,v])=>`${v} entrada(s) ${ARCHIVE_STATE_LABELS[k]}`);
  if(parts.length) rows.push(['No revisado', parts.join('; ') + '.']);
  if(cov.formatLimited) rows.push(['Formato con cobertura limitada', cov.formatLimited === '7Z' ? '7z: contenido opaco (no hay descompresor).' : 'RAR: sin descompresor; solo nombres visibles en cabeceras.']);
  if(cov.notes.length) rows.push(['Detalle', cov.notes.slice(0,8).join(' · ')]);
  return { rows, state: cov.state };
}
function renderArchiveCoverageBlock(c){
  if(!c || !c.rows) return '';
  const rows = c.rows.map(([k,v])=>`<div class="hdr-row"><span class="hdr-name">${escapeHtml(k)}</span><span class="hdr-val">${escapeHtml(v)}</span></div>`).join('');
  return `<div class="result-block" data-archive-coverage="${escapeHtml(c.state)}"><h3>Qué se ha revisado y qué no</h3><div class="headers-table">${rows}</div>
    <p class="hint vg-mt-1-5">Vigía no ejecuta ni extrae nada a disco: solo lee el contenedor dentro de límites de tamaño, entradas, ratio y anidamiento. Ausencia de hallazgos no equivale a ausencia de riesgo en lo que no se ha revisado.</p></div>`;
}

async function analyzeArchiveFile(file, opts){   // v234: opts.signal cancela de forma cooperativa el recorrido profundo
  const buf = await readFileAsArrayBuffer(file);
  const bytes = new Uint8Array(buf);
  const sig = detectMagicSignature(bytes);
  const findings = [], listing = [];
  const coverage = newArchiveCoverage(), budget = newArchiveBudget(), visited = new Set();
  try{ visited.add(await sha256Hex(bytes)); }catch(_){ /* sin hash no hay detección de ciclos exactos; el límite de profundidad sigue protegiendo */ }
  const ctx = { depth:0, totalBudget:budget, visited, sourcePath:'', findings, listing, coverage, nestedDepthLimit:[], deepSummary:[], startedAt: performance.now(), signal: opts && opts.signal };
  let meta = '';
  try{ const r = await analyzeArchiveContainer(bytes, ctx); meta = r.meta || ''; }
  catch(e){ coverage.state = 'partial'; coverage.notes.push('error interno controlado: ' + String(e && e.message || e).slice(0,80)); findings.push({ sev:'low', id:'file.archive_internal_error', confidence:1, evidence:{ state:'unavailable' }, title:'Error interno controlado al analizar el comprimido', basic:'Se produjo un error al leer el archivo; el análisis es parcial.', eli5:'Algo ha fallado a mitad de la lectura de la caja.', desc:'No se afirma nada del contenido que no se pudo leer.' }); }
  findings.push(...buildArchiveDeepSummary(ctx, coverage));
  if(ctx.nestedDepthLimit.length){
    findings.push({ sev:'low', id:'file.nested_archive_depth_limit', confidence:1, evidence:{ state:'skipped_due_to_recursion_limit', limit:ARCHIVE_LIMITS.maxRecursionDepth, paths: ctx.nestedDepthLimit.slice(0,10) }, title:`${ctx.nestedDepthLimit.length} archivo(s) anidado(s) sin abrir: se alcanzó el nivel máximo de anidamiento (${ARCHIVE_LIMITS.maxRecursionDepth})`,
      basic:'Hay comprimidos dentro de comprimidos más allá de lo que Vigía abre, así que el contenido de los niveles más profundos no se ha revisado.', eli5:'Es como una muñeca rusa con demasiadas muñecas: se han abierto unas cuantas y se avisa de que quedan más dentro.',
      desc:`Rutas no abiertas: ${ctx.nestedDepthLimit.slice(0,5).join('; ')}. El anidamiento profundo puede ser legítimo, pero también es una forma de esconder contenido de los análisis. Cobertura parcial.` });
  }
  const real = findings.filter(f=>f.sev !== 'ok');
  if(real.length === 0 && sig.type !== 'RAR' && sig.type !== '7Z'){
    if(coverage.state === 'complete') findings.push({sev:'ok', id:'file.archive_no_risk_detected', confidence:1, evidence:{state:'complete'}, title:'Sin señales de riesgo en las comprobaciones realizadas', desc:'No se detectaron rutas de salida de directorio, dobles extensiones, extensiones falsificadas ni anomalías de tamaño en el listado revisado. Esto no declara el contenido "seguro": solo que estas comprobaciones concretas no encontraron nada.'});
    else findings.push({sev:'ok', id:'file.archive_no_signals_partial', confidence:1, evidence:{state:coverage.state}, title:'Sin señales en la parte revisada; la cobertura es parcial', desc:'No se detectaron señales en lo que se ha podido revisar, pero hay partes sin revisar (ver "Qué se ha revisado y qué no"). No se debe leer esto como "el contenido está limpio".'});
  }
  if(coverage.state !== 'complete') findings.push({ sev:'ok', id:'file.archive_coverage', confidence:1, evidence:{ state: coverage.state, counts: coverage.counts, maxDepthReached: coverage.maxDepthReached }, title:`Cobertura del análisis del comprimido: ${coverage.state === 'unavailable' ? 'no disponible' : 'parcial'}`, desc: coverage.notes.slice(0,10).join(' · ') || 'Parte del contenido no se ha podido revisar.' });
  return { findings, listing, meta, sig, sizeKB:(file.size/1024).toFixed(1), coverage, budget, archiveCoverage: buildArchiveCoverage(coverage, budget, sig.type) };
}

/* =========================================================================
   v206 — DISPATCHER CENTRAL DE ARTEFACTOS (V206-… «Deep dispatch global»).
   identifyArtifactType() decide el tipo con prioridad: 1) magic bytes, 2) estructura interna (directorio
   central ZIP, cabecera PE, firma Java/Mach-O…), 3) MIME, 4) extensión. La extensión NUNCA es la única
   fuente cuando hay contenido que la contradiga: si discrepa, se registra un desajuste (hallazgo), no se
   confía en ella. analyzeArtifact() enruta a los analizadores YA existentes (imágenes, documentos, APK, IPA,
   ejecutables, comprimidos) sin duplicarlos, respetando tamaño máximo, profundidad y ciclos por hash.
   No ejecuta nada del archivo, no sigue URLs, no instala nada. Lo no soportado se declara «No analizado».
   ========================================================================= */
/* v208 — Core Security Hardening: DNSBL en cuatro estados (listado/no listado/no concluyente/error) y SORBS eliminado;
   capa común fetchExternalJson (solo https, tiempo y tamaño máximos, datos planos, validación por proveedor);
   renderChainHops y el enlace de App Store ya no interpolan datos externos sin escapar/validar; esquemas no web
   (javascript:, data:, file:, ftp:...) explicados en vez de «URL no válida»/analizados como web; «HTTPS válido» pasa a
   «usa el esquema https://» (el certificado TLS no se verifica); CSP: sin frame-ancestors (inútil en <meta>), con
   script-src-attr 'none', frame-src 'none', upgrade-insecure-requests y script anti-incrustación; ver comentarios en <head>. */
/* v209 — Privacy Center: registro cerrado de servicios externos con consentimiento centralizado (proveedor, datos, finalidad), modo
   exclusivamente local separado de «no guardar historial», redacción de URLs antes de enviarlas, retención y borrado del historial,
   liberación de datos temporales (URLs blob:, informes, cachés de correo) y PDF con datos enmascarados. Ver el bloque «v209» al inicio de los scripts. */
/* v213 — Technical Consolidation: componentes de terceros autohospedados (vendor/) con respaldo a CDN bajo consentimiento, extracción de cadenas
   en Web Worker para binarios grandes, exportación JSON + indicadores observados (IOC) y pruebas/documentación en tests/ y docs/. Ver el bloque «v213». */
const VIGIA_BUILD = 'v242'; // versión de esta compilación; el nombre de caché del Service Worker (vigia-shell-v241) debe coincidir
try{ const vEl = document.getElementById('vigia-version'); if(vEl) vEl.textContent = 'Vigía ' + VIGIA_BUILD; }catch(_){ /* sin pie */ }
const ARTIFACT_EXT_KINDS = Object.freeze({
  png:'image', jpg:'image', jpeg:'image', gif:'image', bmp:'image', webp:'image', svg:'image',
  pdf:'pdf', rtf:'rtf', doc:'ole', xls:'ole', ppt:'ole', msi:'ole',
  docx:'ooxml', docm:'ooxml', xlsx:'ooxml', xlsm:'ooxml', pptx:'ooxml', pptm:'ooxml', dotm:'ooxml', xltm:'ooxml', potm:'ooxml',
  apk:'apk', ipa:'ipa',
  exe:'pe', dll:'pe', sys:'pe', scr:'pe', ocx:'pe', cpl:'pe', efi:'pe', com:'pe',
  so:'elf', elf:'elf', dylib:'macho', bundle:'macho',
  zip:'archive', jar:'archive', war:'archive', gz:'archive', tgz:'archive', tar:'archive', rar:'archive', '7z':'archive',
  bat:'script', cmd:'script', vbs:'script', vbe:'script', js:'script', jse:'script', wsf:'script', ps1:'script', psm1:'script', sh:'script', py:'script', hta:'script',
  eml:'email', msg:'email', class:'java_class', lnk:'lnk', iso:'archive', txt:'text', csv:'text', log:'text', md:'text', json:'text',
});
const ARTIFACT_MIME_KINDS = Object.freeze({
  'application/pdf':'pdf', 'application/rtf':'rtf', 'text/rtf':'rtf', 'image/png':'image', 'image/jpeg':'image', 'image/gif':'image', 'image/bmp':'image', 'image/webp':'image', 'image/svg+xml':'image',
  'application/vnd.android.package-archive':'apk', 'application/x-msdownload':'pe', 'application/vnd.microsoft.portable-executable':'pe', 'application/x-dosexec':'pe', 'application/x-elf':'elf', 'application/x-mach-binary':'macho',
  'application/zip':'archive', 'application/x-zip-compressed':'archive', 'application/gzip':'archive', 'application/x-gzip':'archive', 'application/x-tar':'archive', 'application/vnd.rar':'archive', 'application/x-7z-compressed':'archive',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document':'ooxml', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet':'ooxml', 'application/vnd.openxmlformats-officedocument.presentationml.presentation':'ooxml',
  'application/msword':'ole', 'application/vnd.ms-excel':'ole', 'application/vnd.ms-powerpoint':'ole', 'message/rfc822':'email', 'application/x-sh':'script', 'text/x-shellscript':'script', 'application/javascript':'script', 'text/javascript':'script',
});
// qué analizador existente atiende cada tipo (nunca se duplica un analizador)
const ARTIFACT_ROUTES = Object.freeze({ image:'analyzeImageFile', pdf:'analyzeDocumentFile', ooxml:'analyzeDocumentFile', rtf:'analyzeDocumentFile', ole:'analyzeDocumentFile',
  apk:'analyzeApkFile', ipa:'analyzeIpaFile', pe:'analyzeExecutableFile', elf:'analyzeExecutableFile', macho:'analyzeExecutableFile', script:'analyzeExecutableFile', lnk:'analyzeLnkFile', archive:'analyzeArchiveFile' });
const ARTIFACT_EXECUTABLE_KINDS = ['pe','elf','macho','script','apk','ipa','lnk'];
const ARTIFACT_ZIP_FAMILY = ['archive','ooxml','apk','ipa'];
function inferScriptExtFromText(text){
  const t = String(text || '').slice(0, 4000);
  if(/^#!.*\bpython/i.test(t)) return 'py';
  if(/^#!/.test(t)) return 'sh';
  if(/\b(Invoke-Expression|IEX\b|Invoke-WebRequest|Write-Host|-EncodedCommand|\$env:|Set-ExecutionPolicy)/i.test(t)) return 'ps1';
  if(/\b(WScript\.|CreateObject\s*\(|Dim\s+\w+|MsgBox)\b/i.test(t)) return 'vbs';
  if(/^\s*@echo\s+off/im.test(t)) return 'bat';
  return null;
}
function identifyArtifactType(bytes, name, mime){
  const ext = getExt(name || ''), extKind = ARTIFACT_EXT_KINDS[ext] || null;
  const mimeKind = ARTIFACT_MIME_KINDS[String(mime || '').toLowerCase().split(';')[0].trim()] || null;
  const out = { kind:'unknown', label:'Formato no reconocido', via:'none', confidence:'none', ext, extKind, mimeKind, magicKind:null, structure:{}, alsoKinds:[], mismatch:[] };
  if(!bytes || !bytes.length){ out.label = 'Archivo vacío'; out.kind = 'empty'; return out; }
  const sig = detectMagicSignature(bytes);
  let kind = null, via = null, conf = 'high', label = sig.label;
  const MAGIC_TO_KIND = { JPEG:'image', PNG:'image', GIF:'image', WEBP:'image', SVG:'image', PDF:'pdf', RAR:'archive', '7Z':'archive', GZIP:'archive', TAR:'archive', ELF:'elf', RTF:'rtf', OLE2:'ole', SHEBANG:'script' };
  if(MAGIC_TO_KIND[sig.type]){ kind = MAGIC_TO_KIND[sig.type]; via = 'magic'; }
  else if(sig.type === 'BMP'){ // 'BM' son solo 2 bytes: débil, necesita respaldo de extensión/MIME
    if(extKind === 'image' || mimeKind === 'image'){ kind = 'image'; via = 'magic'; conf = 'medium'; }
  }
  else if(sig.type === 'MACHO'){
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    // 0xCAFEBABE es a la vez Mach-O universal y .class de Java: la versión mayor de Java (44-80) en el campo nfat_arch lo delata.
    if(bytes.length >= 8 && dv.getUint32(0, false) === 0xCAFEBABE && dv.getUint32(4, false) >= 44 && dv.getUint32(4, false) <= 80){ kind = 'java_class'; via = 'magic'; label = 'Clase Java compilada (.class)'; out.structure.javaMajor = dv.getUint32(4, false); }
    else { kind = 'macho'; via = 'magic'; }
  }
  else if(sig.type === 'EXE'){
    kind = 'pe'; via = 'magic';
    if(bytes.length >= 0x40){
      const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); const lf = dv.getUint32(0x3C, true);
      const okPe = lf > 0 && lf + 4 <= bytes.length && dv.getUint32(lf, true) === 0x00004550;
      out.structure.peHeader = okPe; if(!okPe){ conf = 'medium'; label = 'Ejecutable DOS/MZ (sin cabecera PE válida)'; }
    } else { out.structure.peHeader = false; conf = 'medium'; }
    // MZ + ZIP al final (autoextraíble): el contenedor también se inspecciona como comprimido
    try{ const z = readZipCentralDirectory(bytes, 50); if(z.state === 'ok' && z.entries.length){ out.alsoKinds.push('archive'); out.structure.sfxZipEntries = z.declaredEntries; } }catch(_){}
  }
  else if(sig.type === 'ZIP'){
    let z = null; try{ z = readZipCentralDirectory(bytes, ARCHIVE_LIMITS.maxEntries); }catch(_){ z = null; }
    const names = z && z.entries ? z.entries.map(e=>e.name) : [];
    out.structure.zipState = z ? z.state : 'unavailable'; out.structure.zipEntries = z ? z.declaredEntries : 0;
    if(names.some(n=>n === 'AndroidManifest.xml') && names.some(n=>/^classes\d*\.dex$/.test(n) || n === 'resources.arsc')){ kind = 'apk'; via = 'structure'; label = 'Paquete Android (APK)'; }
    else if(names.some(n=>/^Payload\/[^/]+\.app\//.test(n))){ kind = 'ipa'; via = 'structure'; label = 'Paquete iOS (IPA)'; }
    else if(names.includes('[Content_Types].xml') && names.some(n=>/^(word|xl|ppt)\//.test(n))){ kind = 'ooxml'; via = 'structure'; label = 'Documento Office Open XML'; out.structure.hasVba = names.some(n=>/vbaProject\.bin$/i.test(n)); }
    else { kind = 'archive'; via = z && z.state === 'ok' ? 'structure' : 'magic'; label = 'Comprimido ZIP'; if(z && z.state !== 'ok') conf = 'medium'; }
  }
  else {
    // sin magic reconocible: acceso directo .lnk, imagen ISO 9660 o texto
    if(isLnkHeader(bytes)){ kind = 'lnk'; via = 'magic'; label = 'Acceso directo de Windows (.lnk)'; }
    else if(isIsoImage(bytes)){ kind = 'archive'; via = 'magic'; label = 'Imagen de disco ISO 9660'; }
    const head = toLatin1String(bytes.subarray(0, Math.min(bytes.length, 4096)));
    if(sig.type === 'SCRIPT'){ kind = (extKind === 'script') ? 'script' : null; if(kind){ via = 'magic'; } }
    if(!kind && (head.match(/^(Received|From|To|Subject|Message-ID|Date|MIME-Version|Content-Type|Return-Path|Delivered-To):/gmi) || []).length >= 2){ kind = 'email'; via = 'structure'; label = 'Mensaje de correo (cabeceras RFC 5322)'; conf = 'medium'; }
    if(!kind && extKind === 'script'){ kind = 'script'; via = 'extension'; conf = 'medium'; label = 'Script (por extensión)'; }
    if(!kind && inferScriptExtFromText(head)){ kind = 'script'; via = 'structure'; conf = 'low'; label = 'Posible script (por contenido)'; out.structure.inferredScriptExt = inferScriptExtFromText(head); }
  }
  if(!kind && mimeKind){ kind = mimeKind; via = 'mime'; conf = 'low'; label = 'Según el tipo MIME declarado (sin respaldo de contenido)'; }
  if(!kind && extKind){ kind = extKind; via = 'extension'; conf = 'low'; label = 'Según la extensión (sin respaldo de contenido)'; }
  if(kind){ out.kind = kind; out.via = via; out.confidence = conf; out.label = label; }
  out.magicKind = via === 'magic' || via === 'structure' ? kind : null;
  // desajustes: la extensión/MIME declarados frente a lo que dice el contenido
  if(kind && (via === 'magic' || via === 'structure')){
    // «declarado» genérico (.zip/.jar/.gz…) es compatible con cualquier contenido de la familia ZIP; lo contrario NO: un .docx/.apk/.ipa que por dentro es un ZIP cualquiera sí es un desajuste.
    const compatible = (declared, detected)=> declared === detected || (declared === 'archive' && ARTIFACT_ZIP_FAMILY.includes(detected)) || (declared === 'text' && ['email','script'].includes(detected)); // un texto puede ser un correo o un script, no un binario
    if(extKind && !compatible(extKind, kind)) out.mismatch.push({ source:'extension', declared: extKind, detected: kind, ext });
    if(mimeKind && !compatible(mimeKind, kind)) out.mismatch.push({ source:'mime', declared: mimeKind, detected: kind });
  }
  return out;
}
function buildArtifactMismatchFindings(id, name){
  const out = [];
  for(const m of id.mismatch){
    const execDetected = ARTIFACT_EXECUTABLE_KINDS.includes(id.kind) && !ARTIFACT_EXECUTABLE_KINDS.includes(m.declared);
    out.push({ sev: execDetected ? 'high' : 'low', dim:'threat', id:'file.artifact_type_mismatch', confidence: id.confidence === 'high' ? 0.9 : 0.7,
      evidence:{ state:'detected', source:m.source, declared:m.declared, detected:id.kind, via:id.via, ext:m.ext || null, name:name || null },
      title: execDetected ? `El contenido es ${id.label} aunque el ${m.source === 'extension' ? 'nombre/extensión' : 'tipo MIME'} indica otra cosa` : `El ${m.source === 'extension' ? 'nombre/extensión' : 'tipo MIME'} no coincide con el contenido (${id.label})`,
      basic: execDetected ? 'El archivo se presenta como un tipo inofensivo pero por dentro es código ejecutable.' : 'La extensión o el tipo declarado no concuerdan con la estructura real del archivo.',
      eli5: 'Es como una caja etiquetada «fotos» que por dentro lleva un aparato: Vigía se fía de lo que hay dentro, no de la etiqueta.',
      desc:`Declarado: ${m.declared}. Detectado por ${id.via === 'structure' ? 'estructura interna' : 'firma (magic bytes)'}: ${id.kind}. Indicador de ${execDetected ? 'posible camuflaje de un ejecutable' : 'archivo mal nombrado o manipulado'}; no prueba por sí solo intención maliciosa.` });
  }
  return out;
}
async function analyzeArtifact(file, context){
  const ctx = Object.assign({ depth:0, maxDepth: ARCHIVE_LIMITS.maxRecursionDepth, visited:new Set(), mime: file && file.type }, context || {});
  const findings = [];
  const base = { kind:'unknown', identification:null, routedTo:null, result:null, findings, coverage:{ state:'unavailable', reason:null } };
  if(!file){ base.coverage.reason = 'sin_archivo'; return base; }
  // 1) pre-lectura: tamaño ANTES de leer nada
  if(file.size > MAX_GENERIC_FILE_SIZE){
    base.coverage = { state:'exceeded', reason:'size_limit' };
    findings.push({ sev:'low', id:'file.artifact_size_exceeded', confidence:1, evidence:{ state:'exceeded', size:file.size, limit:MAX_GENERIC_FILE_SIZE }, title:'Archivo por encima del límite: no analizado', desc:'No se ha leído su contenido. Esto NO significa que sea seguro.' });
    return base;
  }
  if(ctx.depth > ctx.maxDepth){
    base.coverage = { state:'exceeded', reason:'depth_limit' };
    findings.push({ sev:'low', id:'file.artifact_depth_exceeded', confidence:1, evidence:{ state:'skipped_due_to_recursion_limit', depth:ctx.depth }, title:'Nivel de anidamiento máximo alcanzado: no analizado', desc:'El contenido de este nivel no se ha revisado. Cobertura parcial; no equivale a «seguro».' });
    return base;
  }
  let bytes;
  try{ bytes = new Uint8Array(await readFileAsArrayBuffer(file)); }
  catch(e){ base.coverage = { state:'unavailable', reason:'read_error' }; findings.push({ sev:'low', id:'file.artifact_read_error', confidence:1, evidence:{ state:'unavailable' }, title:'No se pudo leer el archivo', desc:'No analizado.' }); return base; }
  // 2) ciclos: el mismo contenido (hash) no se vuelve a analizar en esta cadena
  try{
    const h = await sha256Hex(bytes);
    if(ctx.visited.has(h)){ base.coverage = { state:'skipped', reason:'already_analyzed' }; findings.push({ sev:'low', id:'file.artifact_duplicate_or_cycle', confidence:1, evidence:{ state:'skipped', sha256:h }, title:'Contenido ya analizado en esta cadena (duplicado o ciclo)', desc:'Se omite para evitar bucles (p. ej. A.zip → B.zip → A.zip).' }); return base; }
    ctx.visited.add(h); base.sha256 = h;
  }catch(_){ /* sin hash: siguen protegiendo profundidad y presupuesto */ }
  // 3) identificación
  const id = identifyArtifactType(bytes, file.name, ctx.mime);
  base.kind = id.kind; base.identification = id;
  findings.push(...buildArtifactMismatchFindings(id, file.name));
  const routeName = ARTIFACT_ROUTES[id.kind];
  const ROUTE_FUNCS = { analyzeImageFile, analyzeDocumentFile, analyzeApkFile, analyzeIpaFile, analyzeExecutableFile, analyzeArchiveFile, analyzeLnkFile };
  if(!routeName){
    const state = id.kind === 'empty' ? 'unavailable' : 'unsupported';
    base.coverage = { state, reason: id.kind === 'unknown' ? 'unrecognized_format' : 'no_analyzer_for_kind' };
    findings.push({ sev:'low', id:'file.artifact_not_analyzed', confidence:1, evidence:{ state, kind:id.kind, via:id.via }, title:`No analizado: ${id.label}`, desc: id.kind === 'email' ? 'Los correos se analizan desde el módulo de Correo (se necesita su texto/cabeceras).' : 'Vigía no tiene un analizador para este tipo. «No analizado» no equivale a «seguro».' });
    return base;
  }
  // 4) enrutado al analizador existente. Un script detectado por contenido recibe una extensión coherente para su analizador.
  let routed = file;
  if(id.kind === 'script' && !ARTIFACT_EXT_KINDS[id.ext] && id.structure.inferredScriptExt) routed = new File([bytes], `${file.name}.${id.structure.inferredScriptExt}`, { type: file.type });
  else if(id.kind !== id.extKind && ARTIFACT_ZIP_FAMILY.includes(id.kind) && id.kind !== 'archive'){
    const want = { apk:'apk', ipa:'ipa', ooxml:'docx' }[id.kind]; if(want && getExt(file.name) !== want) routed = new File([bytes], `${file.name}.${want}`, { type: file.type });
  }
  try{
    const res = await ROUTE_FUNCS[routeName](routed);
    base.routedTo = routeName; base.result = res;
    if(res && res.findings) findings.push(...res.findings);
    if(id.kind === 'image' && ctx.ocr && !(res && res.blocked)){ const ocr = await analyzeImageOcr(routed, {}); base.ocr = ocr; findings.push(...ocr.findings); } // v206 fase 5: OCR OPT-IN (nunca por defecto)
    base.coverage = { state: (res && res.archiveCoverage && res.archiveCoverage.state) || 'complete', reason:null };
  }catch(e){
    base.coverage = { state:'partial', reason:'analyzer_error' };
    findings.push({ sev:'low', id:'file.artifact_analyzer_error', confidence:1, evidence:{ state:'partial', route:routeName }, title:'Error controlado al analizar el archivo', desc:String(e && e.message || e).slice(0,160) + ' Análisis parcial.' });
  }
  if(id.alsoKinds.includes('archive') && id.kind !== 'archive'){
    findings.push({ sev:'low', id:'file.artifact_dual_container', confidence:0.8, evidence:{ state:'detected', primary:id.kind, also:'archive', entries:id.structure.sfxZipEntries || null }, title:'Ejecutable con un comprimido ZIP al final (posible autoextraíble)', desc:'Además del ejecutable hay un directorio central ZIP válido. Es habitual en instaladores autoextraíbles, pero también un modo de ocultar contenido; indicador, no prueba.' });
  }
  return base;
}

/* ---- v206 SEGUNDA AUDITORÍA — COMPRIMIDOS: .lnk, imágenes ISO 9660 y comentarios ZIP ---- */
function isLnkHeader(b){ return b.length >= 76 && b[0] === 0x4C && b[1] === 0 && b[2] === 0 && b[3] === 0 && b[4] === 0x01 && b[5] === 0x14 && b[6] === 0x02 && b[7] === 0 && b[8] === 0 && b[12] === 0xC0 && b[19] === 0x46; }
const LNK_LOLBINS = /^(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|forfiles|wmic|schtasks|curl|wget|conhost|msbuild|installutil|regasm|regsvcs|cmstp|odbcconf|ieexec|pcalua|scriptrunner|syncappvpublishingserver)\.exe$/i;
function parseLnk(bytes){
  const out = { ok:false, anomalies:[], flags:0, unicode:false, show:null, target:null, relative:null, workdir:null, args:null, icon:null, name:null, env:null, tracker:null, times:null, trailing:0 };
  if(!isLnkHeader(bytes)){ out.anomalies.push('cabecera_lnk_invalida'); return out; }
  const n = bytes.length; const dv = new DataView(bytes.buffer, bytes.byteOffset, n); const flags = dv.getUint32(20, true); out.flags = flags; out.unicode = !!(flags & 0x80); out.show = dv.getUint32(60, true); out.iconIndex = dv.getInt32(56, true);
  const ft = o => { const v = dv.getBigUint64(o, true); if(v === 0n) return null; const ms = Number(v / 10000n) - 11644473600000; return ms > 0 && ms < 4102444800000 ? new Date(ms).toISOString().slice(0, 19) + 'Z' : null; }; out.times = { created: ft(28), accessed: ft(36), written: ft(44) };
  let pos = 76; const str = (off, count, uni) => { const len = uni ? count * 2 : count; if(off + len > n) return null; return uni ? new TextDecoder('utf-16le').decode(bytes.subarray(off, off + len)) : new TextDecoder('latin1').decode(bytes.subarray(off, off + len)); };
  if(flags & 0x1){ if(pos + 2 > n){ out.anomalies.push('idlist_truncada'); return out; } pos += 2 + dv.getUint16(pos, true); }
  if(flags & 0x2){ if(pos + 4 > n){ out.anomalies.push('linkinfo_truncada'); return out; } const sz = dv.getUint32(pos, true); if(sz < 0x1C || pos + sz > n){ out.anomalies.push('linkinfo_invalida'); return out; } const lif = dv.getUint32(pos + 8, true); if(lif & 1){ const bo = dv.getUint32(pos + 16, true); const so = dv.getUint32(pos + 24, true); const rd = (o) => { if(!o || pos + o >= n) return ''; let e = pos + o; while(e < pos + sz && bytes[e] !== 0) e++; return new TextDecoder('latin1').decode(bytes.subarray(pos + o, e)); }; out.target = rd(bo) + rd(so); } pos += sz; }
  const readStr = () => { if(pos + 2 > n){ out.anomalies.push('stringdata_truncada'); return null; } const c = dv.getUint16(pos, true); pos += 2; const s = str(pos, c, out.unicode); if(s === null){ out.anomalies.push('stringdata_truncada'); pos = n; return null; } pos += out.unicode ? c * 2 : c; return s; };
  if(flags & 0x4) out.name = readStr(); if((flags & 0x8) && pos < n) out.relative = readStr(); if((flags & 0x10) && pos < n) out.workdir = readStr(); if((flags & 0x20) && pos < n) out.args = readStr(); if((flags & 0x40) && pos < n) out.icon = readStr();
  // bloques de datos extra
  let guard = 0; while(pos + 4 <= n && guard++ < 32){ const bs = dv.getUint32(pos, true); if(bs < 4){ pos += 4; break; } if(pos + bs > n){ out.anomalies.push('bloque_extra_truncado'); pos = n; break; } const sig = bs >= 8 ? dv.getUint32(pos + 4, true) : 0;
    if(sig === 0xA0000001 && bs >= 0x314){ const a = new TextDecoder('latin1').decode(bytes.subarray(pos + 8, pos + 8 + 260)).replace(/\0.*$/s, ''); out.env = a; }
    else if(sig === 0xA0000003 && bs >= 0x60){ const machine = new TextDecoder('latin1').decode(bytes.subarray(pos + 16, pos + 32)).replace(/\0.*$/s, ''); const droid = bytes.subarray(pos + 32, pos + 64); const g = droid.subarray(16, 32); const ver = g[7] >> 4; const mac = ver === 1 ? Array.from(g.subarray(10, 16)).map(x => x.toString(16).padStart(2, '0')).join(':') : null; out.tracker = { machine, mac }; }
    pos += bs; }
  out.trailing = Math.max(0, n - pos); out.trailingOffset = pos; out.ok = true; return out;
}
async function analyzeLnkFile(file){
  const F = []; const res = { findings:F, urls:[] }; const bytes = new Uint8Array(await readFileAsArrayBuffer(file)); const L = parseLnk(bytes);
  if(!L.ok){ F.push({ sev:'low', id:'file.lnk_unreadable', confidence:1, evidence:{ state:'unavailable', anomalies:L.anomalies }, title:'Acceso directo (.lnk) no interpretable', desc:`Motivos: ${L.anomalies.join(', ')}. No se concluye nada.` }); return res; }
  const target = L.target || L.env || L.relative || ''; const base = (target.split(/[\\/]/).pop() || '').toLowerCase(); const lol = LNK_LOLBINS.test(base); const args = L.args || '';
  const mk = (id, sev, title, basic, eli5, desc, ev) => F.push({ sev, dim:'threat', id, confidence: sev === 'high' ? 0.85 : 0.65, evidence:Object.assign({ state:'detected' }, ev), title, basic, eli5, desc });
  F.push({ sev: lol || args ? 'low' : 'ok', id:'file.lnk_target', confidence:0.95, evidence:{ state:'parsed', target:target.slice(0, 260), relative:L.relative, workdir:L.workdir, args:args.slice(0, 300), argsLength:args.length, icon:L.icon, show:L.show, created:L.times.created, written:L.times.written, unicode:L.unicode },
    title:`Acceso directo a: ${(target || '(destino no legible)').slice(0, 90)}${args ? ' + argumentos (' + args.length + ' car.)' : ''}`, basic:'Un .lnk no contiene un programa: es un atajo que apunta a uno y le pasa argumentos.', eli5:'Un acceso directo del escritorio: lo importante es A DÓNDE apunta y qué órdenes le da.',
    desc:`Destino: ${target || '(no legible)'}\nArgumentos: ${args ? args.slice(0, 300) + (args.length > 300 ? '…' : '') : '(ninguno)'}\nCarpeta de trabajo: ${L.workdir || '—'} · icono: ${L.icon || '—'}${L.iconIndex != null ? ' #' + L.iconIndex : ''} · ventana: ${({ 1:'normal', 3:'maximizada', 7:'minimizada sin activar' }[L.show] || L.show)}\nCreado ${L.times.created || '—'} · modificado ${L.times.written || '—'}` });
  const naughty = [[/-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}/i, 'comando codificado en Base64'], [/downloadstring|invoke-webrequest|iwr\s|iex\b|invoke-expression|start-bitstransfer|net\.webclient/i, 'descarga y ejecución'], [/\bhttps?:\/\//i, 'URL'], [/\\\\[\w.$-]+\\/, 'ruta de red (UNC)'], [/-w(?:indowstyle)?\s+h(?:idden)?|-nop\b|-noni\b|-ep\s+bypass|-executionpolicy\s+bypass/i, 'ventana oculta / sin perfil / política omitida'], [/\/c\s+(?:start|powershell|cmd)|\|\s*(?:cmd|powershell|sh)\b/i, 'encadenado de comandos'], [/certutil[^\n]*-(?:urlcache|decode)|bitsadmin[^\n]*\/transfer|regsvr32[^\n]*\/i:http|mshta\s+(?:https?:|vbscript|javascript)/i, 'LOLBin con descarga']].filter(([re]) => re.test(args + ' ' + target));
  if(lol){ const strong = naughty.length > 0; mk('file.lnk_lolbin_target', strong ? 'high' : 'med', `El acceso directo lanza ${base}${strong ? ' con argumentos sospechosos: ' + naughty.map(x => x[1]).slice(0, 3).join(', ') : ''}`, 'Este atajo no abre un documento: ejecuta una herramienta de Windows que se usa para lanzar comandos.', 'En vez de abrir una foto o un PDF, el atajo le pide a Windows que ejecute órdenes por su cuenta.', `Destino ${base}${args ? ' con argumentos: «' + args.slice(0, 200) + (args.length > 200 ? '…' : '') + '»' : ''}. ${strong ? 'Señales: ' + naughty.map(x => x[1]).join('; ') + '. ' : ''}Los .lnk con cmd/powershell/mshta que llegan por correo o dentro de un comprimido son un vector de entrega muy frecuente (no exigen macros). También los usan instaladores y administradores: comprueba de dónde viene.`, { lolbin:base, signals:naughty.map(x => x[1]), argsLength:args.length }); }
  else if(naughty.length) mk('file.lnk_args_suspicious', 'med', `Argumentos del atajo con señales: ${naughty.map(x => x[1]).slice(0, 3).join(', ')}`, 'El atajo pasa a su destino órdenes con señales de descarga o ejecución encadenada.', 'Le da instrucciones raras al programa que abre.', `Argumentos: «${args.slice(0, 200)}». Señales: ${naughty.map(x => x[1]).join('; ')}.`, { signals:naughty.map(x => x[1]) });
  if(args.length > 260) mk('file.lnk_long_args', args.length > 1000 ? 'med' : 'low', `Argumentos de ${args.length} caracteres`, 'La línea de comandos del atajo es muy larga.', 'Una orden larguísima: así se esconde un comando entero dentro de un «simple» atajo.', 'Los argumentos legítimos rara vez superan unos cientos de caracteres; los largos suelen esconder scripts o datos codificados que el visor de propiedades de Windows trunca (solo muestra ~260).', { argsLength:args.length });
  if(/^\s*(?:-|\/)?(?:e|enc|encodedcommand)\b/i.test(args) || /powershell|pwsh/i.test(base)){ try{ const sc = scanScriptText(args, 'ps1'); const sf = sc.findings.filter(f => f.sev !== 'ok'); if(sf.length) F.push(...sf.map(f => Object.assign({}, f, { title:`[argumentos del .lnk] ${f.title}`, evidenceGroup:'lnk.args' }))); if(sc.decodedCommand) F.push({ sev:'ok', id:'file.lnk_decoded_command', confidence:0.8, evidence:{ state:'decoded', chars:sc.decodedCommand.length }, evidenceGroup:'lnk.args', title:'Comando PowerShell codificado, decodificado para su lectura', desc:sc.decodedCommand.slice(0, 600) + (sc.decodedCommand.length > 600 ? '…' : '') + '\nSolo se decodifica el texto: no se ejecuta.' }); res.urls = sc.urls || []; }catch(_){ /* sin análisis de script */ } }
  const ic = (L.icon || '').toLowerCase(); if((lol || naughty.length) && /(shell32|imageres|moricons|ieframe)\.dll|\.(pdf|docx?|xlsx?|jpg|png|txt)\b|\bfolder\b/.test(ic)) mk('file.lnk_icon_masquerade', 'med', `Icono de documento/carpeta (${L.icon}) en un atajo que ejecuta ${base || 'un programa'}`, 'El atajo imita el aspecto de un documento o carpeta, pero lanza otra cosa.', 'Le han puesto la «cara» de una carpeta o de un PDF a algo que en realidad ejecuta órdenes.', `Icono: ${L.icon}. Disfrazar un ejecutable con el icono de un documento es la técnica típica de los .lnk maliciosos.`, { icon:L.icon });
  if(L.show === 7 && (lol || naughty.length)) mk('file.lnk_minimized', 'low', 'El atajo se lanza con la ventana minimizada', 'Se ejecuta sin mostrar la ventana al usuario.', 'Para que no veas que se abre algo.', 'ShowCommand = SW_SHOWMINNOACTIVE junto a un destino que lanza comandos.', { show:L.show });
  if(checkDoubleExtension(file.name || '')) mk('file.lnk_double_extension', 'high', `El nombre «${file.name}» imita un documento pero es un acceso directo`, 'Windows oculta la extensión .lnk: «factura.pdf.lnk» se ve como «factura.pdf».', 'Te enseñan «factura.pdf» pero lo que abres es un atajo que ejecuta órdenes.', 'Windows no muestra la extensión .lnk ni con «mostrar extensiones»: el nombre real queda disfrazado.', { name:file.name });
  if(L.tracker && (L.tracker.machine || L.tracker.mac)) F.push({ sev:'low', dim:'privacy', id:'file.lnk_tracker', confidence:0.8, evidence:{ state:'detected', machine:L.tracker.machine, mac:L.tracker.mac }, title:`Rastro del equipo que creó el atajo: ${L.tracker.machine || '?'}${L.tracker.mac ? ' · MAC ' + L.tracker.mac : ''}`, basic:'El .lnk guarda el nombre del equipo donde se creó y, a veces, su dirección MAC.', eli5:'Sin querer, el atajo lleva escrito el nombre del ordenador donde se fabricó.', desc:'Metadatos TrackerDataBlock: útiles para atribuir muestras (varios .lnk del mismo equipo) y sensibles si el archivo es tuyo y lo vas a compartir (revelan el nombre de tu equipo). No prueba nada por sí solo.' });
  if(L.trailing > 0){ const tail = new TextDecoder('latin1').decode(bytes.subarray(L.trailingOffset, Math.min(bytes.length, L.trailingOffset + 4096))); const exec = /powershell|cmd(\.exe)?\s|<script|mshta|wscript|MZ\x90|\bhttps?:\/\//i.test(tail); mk('file.lnk_trailing_data', exec ? 'high' : 'med', `${L.trailing} byte(s) añadidos tras la estructura del .lnk${exec ? ' con aspecto de script o ejecutable' : ''}`, 'El atajo lleva datos pegados al final que Windows ignora.', 'Un papel doblado escondido detrás del atajo: Windows no lo lee, pero un script que abra el archivo sí.', `Offset ${L.trailingOffset}. ${exec ? 'El contenido contiene texto que parece un comando, un script o un ejecutable: es la técnica del «.lnk con carga adjunta». ' : 'Puede ser relleno o datos ocultos. '}Vigía no ejecuta ni decodifica ese contenido.`, { bytes:L.trailing, offset:L.trailingOffset, looksExecutable:exec }); }
  if(L.anomalies.length) F.push({ sev:'low', id:'file.lnk_partial', confidence:1, evidence:{ state:'partial', anomalies:L.anomalies }, title:'Estructura del .lnk leída de forma parcial', desc:`Anomalías: ${L.anomalies.join(', ')}. La ausencia de hallazgos no es concluyente.` });
  return res;
}
/* ---- ISO 9660 (+ Joliet): listado sin montar ni extraer. Las imágenes de disco evitan el «Mark of the Web» de Windows. ---- */
function isIsoImage(b){ return b.length > 0x8000 + 2048 && b[0x8001] === 0x43 && b[0x8002] === 0x44 && b[0x8003] === 0x30 && b[0x8004] === 0x30 && b[0x8005] === 0x31; }
function parseIso9660(bytes){
  const SS = 2048, n = bytes.length; const out = { ok:false, joliet:false, volumeId:'', entries:[], anomalies:[], truncated:false, hidden:0 }; const dv = new DataView(bytes.buffer, bytes.byteOffset, n);
  let pvd = -1, svd = -1; for(let s = 16; s < 48 && (s + 1) * SS <= n; s++){ const o = s * SS; if(!(bytes[o + 1] === 0x43 && bytes[o + 2] === 0x44 && bytes[o + 3] === 0x30 && bytes[o + 4] === 0x30 && bytes[o + 5] === 0x31)) break; const t = bytes[o]; if(t === 1 && pvd < 0) pvd = o; else if(t === 2 && svd < 0 && bytes[o + 88] === 0x25 && bytes[o + 89] === 0x2F && [0x40, 0x43, 0x45].includes(bytes[o + 90])) svd = o; else if(t === 255) break; }
  if(pvd < 0){ out.anomalies.push('sin_descriptor_primario'); return out; }
  out.volumeId = new TextDecoder('latin1').decode(bytes.subarray(pvd + 40, pvd + 72)).trim(); const vd = svd >= 0 ? svd : pvd; out.joliet = svd >= 0;
  const dec = (a, b) => { const raw = bytes.subarray(a, b); return out.joliet ? new TextDecoder('utf-16be').decode(raw) : new TextDecoder('latin1').decode(raw); };
  const rootExtent = dv.getUint32(vd + 156 + 2, true), rootSize = dv.getUint32(vd + 156 + 10, true); const stack = [{ extent:rootExtent, size:rootSize, path:'', depth:0 }]; const seen = new Set(); let dirs = 0;
  while(stack.length){ const d = stack.pop(); if(seen.has(d.extent) || d.depth > 8 || dirs++ > 300){ if(seen.has(d.extent)) out.anomalies.push('directorio_repetido_o_circular'); continue; } seen.add(d.extent); const base = d.extent * SS; if(base + Math.min(d.size, SS) > n || d.size > 16 * 1024 * 1024){ out.anomalies.push('directorio_fuera_del_archivo'); continue; } const end = Math.min(n, base + d.size); let p = base;
    while(p < end){ const len = bytes[p]; if(len === 0){ p = (Math.floor((p - base) / SS) + 1) * SS + base; continue; } if(len < 34 || p + len > end){ out.anomalies.push('registro_de_directorio_invalido'); break; }
      const flags = bytes[p + 25], nl = bytes[p + 32]; if(!(nl === 1 && (bytes[p + 33] === 0 || bytes[p + 33] === 1))){ let name = dec(p + 33, p + 33 + nl).replace(/;\d+$/, '').replace(/\.$/, ''); const ext = dv.getUint32(p + 2, true), size = dv.getUint32(p + 10, true); const isDir = !!(flags & 2); const full = d.path ? d.path + '/' + name : name;
        if(out.entries.length >= 3000){ out.truncated = true; stack.length = 0; break; } if(flags & 1) out.hidden++; out.entries.push({ name:full, size: isDir ? 0 : size, dir:isDir, extent:ext, hidden:!!(flags & 1), outside: !isDir && ext * SS + size > n }); if(isDir) stack.push({ extent:ext, size, path:full, depth:d.depth + 1 }); }
      p += len; } }
  out.ok = true; return out;
}
async function analyzeIsoImage(bytes, ctx, local, addListing, evaluateEntries){
  const L = ARCHIVE_LIMITS, cov = ctx.coverage; const iso = parseIso9660(bytes); local.push({ sev:'med', dim:'threat', id:'file.iso_container', confidence:0.7, evidence:{ state: iso.ok ? 'parsed' : 'partial', format:'ISO 9660', joliet:iso.joliet, volume:iso.volumeId, entries:iso.entries.length }, title:`Imagen de disco ISO${iso.volumeId ? ' («' + iso.volumeId + '»)' : ''}: formato que esquiva el «Mark of the Web»`, basic:'Una imagen ISO se monta como un disco: los archivos de dentro pueden no heredar la marca de «descargado de internet».', eli5:'Una caja que, al abrirla, se convierte en una unidad de disco: Windows no vigila lo de dentro con tanto celo.',
    desc:'Windows suele marcar los archivos descargados («Mark of the Web») para mostrar avisos y activar SmartScreen; los ficheros dentro de una ISO montada no siempre la conservan (según versión y parches). Por eso las ISO son un medio de entrega habitual de .lnk, .exe y scripts. Recibir una ISO inesperada es motivo de cautela; no es malicioso en sí.' });
  if(!iso.ok){ covMark(cov, 'unsupported', 'ISO sin descriptor primario ISO 9660 legible (¿solo UDF?): no se puede listar', ctx.sourcePath); local.push({ sev:'low', id:'file.iso_unreadable', confidence:1, evidence:{ state:'unavailable', anomalies:iso.anomalies }, title:'No se pudo leer el contenido de la imagen ISO', desc:`Motivos: ${iso.anomalies.join(', ')}. Una ISO solo UDF no se puede listar. No equivale a «vacía» ni a «segura».` }); return 'ISO sin listado'; }
  const files = iso.entries.filter(e => !e.dir); addListing(files); evaluateEntries(iso.entries); ctx.totalBudget.entries += iso.entries.length; cov.entriesInspected += iso.entries.length;
  if(iso.entries.some(e => e.outside)) iso.anomalies.push('entrada_con_datos_fuera_de_la_imagen');
  if(iso.truncated){ covMark(cov, 'skipped_entry_limit', 'ISO: límite de 3000 entradas', ctx.sourcePath); }
  if(iso.anomalies.length) local.push({ sev:'low', id:'file.iso_anomalies', confidence:0.7, evidence:{ state:'partial', anomalies:[...new Set(iso.anomalies)] }, title:'Estructura ISO con anomalías', desc:`Anomalías: ${[...new Set(iso.anomalies)].join(', ')}. Pueden ser una imagen dañada o construida para confundir a los lectores; el listado puede estar incompleto.` });
  const risky = files.filter(e => DANGEROUS_ARCHIVE_EXTS.includes(getExt(e.name)) || getExt(e.name) === 'lnk'); const hiddenRisky = risky.filter(e => e.hidden);
  if(hiddenRisky.length) local.push({ sev:'med', dim:'threat', id:'file.iso_hidden_entries', confidence:0.7, evidence:{ state:'detected', names:hiddenRisky.slice(0, 8).map(e => e.name) }, title:`${hiddenRisky.length} archivo(s) ejecutable(s) o atajo(s) con el atributo «oculto» dentro de la ISO`, basic:'Hay programas o atajos marcados como ocultos en la imagen de disco.', eli5:'Archivos peligrosos escondidos en el disco para que no se vean al abrirlo.', desc:`Ejemplos: ${hiddenRisky.slice(0, 4).map(e => e.name).join(', ')}. Al montar la ISO, el explorador no los muestra por defecto; a menudo el único archivo visible es un .lnk que los lanza.` });
  const deepQueue = []; for(const e of files){ if(e.outside || e.size <= 0) continue; const peek = bytes.subarray(e.extent * 2048, e.extent * 2048 + Math.min(e.size, L.peekBytes)); const dk = archiveDeepKindFor(peek, e.name); if(dk.prio !== null) deepQueue.push({ name:e.name, size:e.size, kind:dk.id.kind, prio:dk.prio, idx:deepQueue.length, getFull: async()=>({ state:'ok', data: bytes.subarray(e.extent * 2048, e.extent * 2048 + e.size) }) }); }
  await archiveRunDeep(ctx, deepQueue);
  return `ISO 9660${iso.joliet ? ' + Joliet' : ''}: ${files.length} archivo(s)`;
}

function renderArchiveListing(listing){
  if(!listing || !listing.length) return '';
  const rows = listing.slice(0,60).map(e=>`<div class="history-item"><div style="font-family:var(--mono);font-size:calc(12px * var(--fs-scale));word-break:break-all;">${escapeHtml(e.name)}</div>${e.size!=null?`<div class="h-meta">${(e.size/1024).toFixed(1)} KB</div>`:''}</div>`).join('');
  const more = listing.length > 60 ? `<p class="hint mt">…y ${listing.length-60} entrada(s) más.</p>` : '';
  return `<div class="result-block"><h3>Contenido del comprimido (${listing.length} archivo(s))</h3><div class="card" style="padding:10px 14px;">${rows}${more}</div></div>`;
}

document.getElementById('archive-analyze-btn').addEventListener('click', async ()=>{
  const fileInput = document.getElementById('archive-file'); const f = fileInput.files[0];
  const status = document.getElementById('archive-status');
  const out = document.getElementById('archivos-results');
  if(!f){ VigiaRuns.say('archivos-results', '<p class="hint">Selecciona un archivo comprimido.</p>'); return; }
  const sizeErr = validateFileSize(f, MAX_GENERIC_FILE_SIZE);
  if(sizeErr){ VigiaRuns.say('archivos-results', sizeErr); return; }
  const run = VigiaRuns.begin('archivos-results', { key:'archive', button: document.getElementById('archive-analyze-btn'), statusEl: status, mode:'archive', inputs:[fileInput], label:'Análisis de archivo comprimido' });   // v234
  if(!run) return;
  try{
    run.stage('analizando el comprimido…');
    const res = await run.guard(analyzeArchiveFile(f, { signal: run.signal }));
    run.stage('calculando la huella del archivo…');
    const hash = await run.guard(computeFileHash(f));
    run.check();   // v234
    checkHashCorrelation(hash, res.findings);
    run.done('listo');
    const score = computeHeadlineScore(res.findings, 'archivos');
    saveHistory('archivo', f.name, score, {hash, findings: res.findings});
    const uid = 'zp' + Math.random().toString(36).slice(2,10);
    const listingText = res.listing.length ? res.listing.map(e=>e.name).join('\n') : '';
    registerReport(uid, {
      kind:'comprimido', title:'Informe de análisis de archivo comprimido', subject:`${f.name} (${res.sig.label}, ${res.sizeKB} KB)`,
      score, findings: res.findings,
      extraTitle: res.listing.length ? 'Listado de contenido' : (hash ? 'Hash SHA-256' : ''),
      extraText: [listingText, hash ? ('SHA-256: '+hash) : ''].filter(Boolean).join('\n\n'),
      disclaimer:'Análisis heurístico del contenedor (listado, rutas, extensiones, cifrado). No sustituye escanear cada archivo interno individualmente con un antivirus.'
    });
    out.innerHTML = `<div class="card">
      <div class="row vg-row-end">${exportButtonHtml(uid)}</div>
      ${renderVerdict(score, null, 'archivos', res.findings)}
      ${renderAnalyzedSubject('Archivo analizado', `${f.name} (${res.sig.label}, ${res.sizeKB} KB${res.meta?', '+res.meta:''})`)}
      ${renderDimensionBars(computeDimensionScores(res.findings, 'comprimido'))}
      <div class="result-block">${renderFindings(res.findings, 'archivos')}</div>
      ${renderArchiveCoverageBlock(res.archiveCoverage)}
      ${renderHashBlock(hash, uid)}
    </div>${renderArchiveListing(res.listing)}
    <p class="disclaimer">Análisis heurístico local del contenedor. Revisa individualmente cualquier archivo interno sospechoso en el sub-módulo correspondiente (imágenes, ejecutables/scripts, documentos) antes de abrirlo.</p>`;
    pulseSignal(score);
  }catch(err){
    if(run.isStale(err)) return;
    run.fail(`<p class="hint">No se pudo analizar el archivo comprimido (${escapeHtml(err.message||'error desconocido')}).</p>`);
  }finally{ run.end(); }
});
document.getElementById('archive-clear-btn').addEventListener('click', ()=>{
  document.getElementById('archive-file').value='';
  document.getElementById('archive-status').textContent='';
  document.getElementById('archivos-results').innerHTML='';
});

// v231 (B03): contexto de descompresión propio por operación (sin estado global compartido).
async function analyzeOoxmlZip(file, bytes, opts){ return vigiaRunZipOperation(ctx => analyzeOoxmlZipCore(ctx, file, bytes), Object.assign({}, opts && opts.zipLimits, { signal: opts && opts.signal })); }
