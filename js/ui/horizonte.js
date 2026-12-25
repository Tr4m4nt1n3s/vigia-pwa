(self.__vigiaParts = self.__vigiaParts || []).push('ui/horizonte@v238');
/* v238: Comprobar y formularios Horizonte. Solo presentación y entrada de datos: no analiza, no consulta ni pide cámara.
   HELP es la única fuente de «¿Qué se revisa?» para móvil y escritorio. */
(function vgHorizonte(){
  const SHARE = 'En móviles compatibles puedes compartir un enlace o un mensaje directamente con Vigía. Elige Compartir y busca Vigía entre las aplicaciones disponibles. Si no aparece, copia el contenido y pégalo aquí.';
  const HELP = {
    'sms/text':['Mensaje SMS','Vigía busca lenguaje de presión, suplantación del remitente, enlaces acortados u ocultos, números de tarificación especial y datos de tarjeta.','Vigía no lee tu bandeja de SMS.', SHARE],
    'sms/phone':['Número de teléfono','Vigía revisa el prefijo, el formato, la tarificación especial y patrones de estafa telefónica. No puede identificar a quien llamó.','Vigía no consulta tu registro de llamadas.'],
    'url/urls':['Enlace o dominio','Vigía revisa el texto de la dirección y busca señales de engaño, como nombres que imitan a otras webs. No la abre. Las consultas de DNS o WHOIS solo se hacen si las pides.','Un enlace acortado puede ocultar su destino final.', SHARE],
    'url/ip':['IPs públicas','Vigía revisa el formato y si la dirección es pública, privada o reservada. La geolocalización se consulta solo si la pides.','Detectar tu IP pública requiere una consulta externa.'],
    'url/dns':['Fugas de IP y DNS','Compara tu IP pública con la que puede revelar WebRTC. El test DNS completo se hace en un servicio externo.','La comprobación contacta con servidores externos.'],
    'email/eml':['Correo completo','Vigía revisa el remitente, las cabeceras, el contenido, los adjuntos y los enlaces que encuentra. La autenticidad con DNS solo se consulta si la pides.','Con la fuente original hay más datos que con el texto suelto.'],
    'email/shot':['Captura de pantalla','Vigía lee el texto de la imagen en tu navegador y lo analiza. La primera vez descarga el motor de lectura.','Una captura permite revisar el texto visible, pero no las cabeceras originales.'],
    'email/sender':['Solo el remitente','Vigía busca imitaciones de marcas, letras confundibles, correos desechables y marcas en direcciones ajenas.','La dirección sola no demuestra quién envió el mensaje.'],
    'apps/manual':['Datos de la aplicación','Vigía revisa los datos que introduces. Con el nombre solo no puede inspeccionar la aplicación instalada.','La procedencia que indiques no queda verificada.'],
    'apps/file':['Archivo APK o IPA','Vigía lee permisos, bibliotecas, dominios, firma declarada y huella, sin instalar ni ejecutar. No confirma que la firma sea de confianza.','El archivo no se sube. Los App Links salen a internet solo si los marcas.'],
    'apps/store':['Buscar en una tienda','Ayuda a comprobar quién publica la aplicación. No descarga ni analiza la aplicación.','Buscar en una tienda puede requerir una consulta externa.'],
    'apps/netlog':['Registro de conexiones','Vigía clasifica los dominios e IP del registro que pegues. No puede escuchar la red.','Las consultas de IP, red o país son opcionales.'],
    'archivos/image':['Imagen','Vigía busca contenido oculto, archivos disfrazados de imagen y metadatos como la ubicación, según el formato.','El archivo se revisa en tu dispositivo. El análisis tiene límites.'],
    'archivos/qr':['Imagen del QR','Vigía intenta leer el contenido del código. Si encuentra un enlace, lo revisa sin abrirlo.','El escaneo en directo requiere acceso a la cámara.'],
    'archivos/exe':['Programa o script','Vigía revisa la cabecera, la firma declarada, señales de ofuscación y código peligroso, sin ejecutarlo.','El archivo se revisa en tu dispositivo. El análisis tiene límites.'],
    'archivos/archive':['Comprimido','Vigía busca rutas peligrosas, programas disfrazados y bombas de descompresión. RAR y 7z se revisan de forma limitada.','Un contenido cifrado no se puede revisar.'],
    'archivos/doc':['Documento','Vigía busca señales como macros, acciones automáticas o contenido incrustado, según el formato del documento.','El archivo se revisa en tu dispositivo. El análisis tiene límites.']
  };
  const NAMES = { 'email/eml':'Correo completo', 'email/shot':'Captura de pantalla', 'email/sender':'Solo el remitente', 'url/urls':'Enlace o dominio',
    'apps/manual':'Datos de la aplicación', 'apps/file':'Archivo APK o IPA', 'apps/store':'Buscar en una tienda', 'apps/netlog':'Registro de conexiones' };
  const svg = id => '<svg aria-hidden="true"><use href="#'+id+'"></use></svg>';
  const el = (tag, cls, html) => { const e = document.createElement(tag); if(cls) e.className = cls; if(html) e.innerHTML = html; return e; };

  document.querySelectorAll('section.panel.hz-module').forEach(panel=>{
    const id = panel.id.replace('panel-','');
    const back = panel.querySelector(':scope > .contextual-back-btn'), results = panel.querySelector(':scope > [id$="-results"]');
    const layout = el('div','hz-layout'), main = el('div','hz-main'), aside = el('aside','hz-help');
    for(const node of [...panel.childNodes]) if(node !== back && node !== results) main.append(node);
    aside.setAttribute('aria-labelledby','hz-help-title-'+id);
    aside.innerHTML = '<button type="button" class="hz-help-toggle" aria-expanded="false" aria-controls="hz-help-body-'+id+'"><span>¿Qué se revisa?</span><b aria-hidden="true"></b></button>'
      + '<div class="hz-help-art"><h3 id="hz-help-title-'+id+'">¿Qué se revisa?</h3><p class="hz-help-method"></p></div>'
      + '<div class="hz-help-body" id="hz-help-body-'+id+'"><p class="hz-help-text"></p><div class="hz-share" hidden><h4>Compartir desde el móvil</h4><button type="button" aria-expanded="false" aria-controls="hz-share-text-'+id+'"><span>Compartir desde el móvil</span><b aria-hidden="true"></b></button><p id="hz-share-text-'+id+'"></p></div><p class="hz-help-note">'+svg('icon-lock')+'<span></span></p></div>';
    layout.append(main, aside);
    panel.insertBefore(layout, results);
    if(back) layout.before(back);
    const toggle = aside.querySelector('.hz-help-toggle');
    const shareBtn = aside.querySelector('.hz-share button');
    shareBtn.addEventListener('click', ()=>shareBtn.setAttribute('aria-expanded', shareBtn.getAttribute('aria-expanded') !== 'true'));
    toggle.addEventListener('click', ()=>toggle.setAttribute('aria-expanded', toggle.getAttribute('aria-expanded') !== 'true'));

    const list = main.querySelector('.tabbtn-inline'), tabs = [...list.querySelectorAll('[data-mode]')];
    let select = null;
    if(tabs.length > 2){
      /* Tres métodos o más: selector nativo. Las pestañas siguen siendo la fuente de la verdad (ocultas). */
      const wrap = el('div','hz-method', '<label class="vg-sr" for="hz-method-'+id+'">Método de comprobación</label>');
      select = el('select'); select.id = 'hz-method-'+id;
      tabs.forEach(t=>select.add(new Option(NAMES[id+'/'+t.dataset.mode] || t.textContent.trim(), t.dataset.mode)));
      select.addEventListener('change', ()=>{ tabs.find(t=>t.dataset.mode === select.value).click(); });
      wrap.append(select); list.before(wrap); list.hidden = true;
      tabs.forEach(t=>{ const block = document.getElementById(t.getAttribute('aria-controls')); block.setAttribute('role','group'); block.removeAttribute('aria-labelledby'); block.setAttribute('aria-label', NAMES[id+'/'+t.dataset.mode] || t.textContent.trim()); });
    }
    const sync = ()=>{
      const mode = (tabs.find(t=>t.getAttribute('aria-selected') === 'true') || tabs[0]).dataset.mode, help = HELP[id+'/'+mode];
      if(select) select.value = mode;
      aside.querySelector('.hz-help-method').textContent = help[0];
      aside.querySelector('.hz-help-text').textContent = help[1];
      aside.querySelector('.hz-help-note span').textContent = help[2];
      const share = aside.querySelector('.hz-share'); share.querySelector('p').textContent = help[3] || ''; share.hidden = !help[3];
      if(id === 'archivos') main.querySelector('.hz-head h2').textContent = mode === 'qr' ? 'Código QR' : 'Archivo';
    };
    new MutationObserver(sync).observe(list, { subtree:true, attributes:true, attributeFilter:['aria-selected'] });
    sync();
  });

  /* «¿Mensaje o enlace?»: cerrado al entrar. El foco no se mueve. */
  const doubt = document.getElementById('hz-doubt-btn'), doubtText = document.getElementById('hz-doubt-text');
  const setDoubt = open => { doubt.setAttribute('aria-expanded', open); doubtText.hidden = !open; };
  doubt.addEventListener('click', ()=>setDoubt(doubtText.hidden));
  const choose = document.getElementById('panel-analizar');
  let wasActive = choose.classList.contains('active');
  new MutationObserver(()=>{ const on = choose.classList.contains('active'); if(on && !wasActive) setDoubt(false); wasActive = on; }).observe(choose, { attributes:true, attributeFilter:['class'] });

  /* Errores de validación junto al campo. El análisis y sus mensajes los siguen decidiendo los motores.
     Solo se añade y se quita nuestro identificador en aria-describedby: lo que ya hubiera se conserva. */
  const describedBy = (field, id, on) => {
    const ids = (field.getAttribute('aria-describedby') || '').split(/\s+/).filter(x => x && x !== id);
    if(on) ids.push(id);
    if(ids.length) field.setAttribute('aria-describedby', ids.join(' ')); else field.removeAttribute('aria-describedby');
  };
  const clearError = field => {
    const msg = document.getElementById(field.id+'-error'); if(!msg) return;
    msg.remove(); describedBy(field, field.id+'-error', false); field.removeAttribute('aria-invalid'); field.classList.remove('field-error');
  };
  const setError = (field, text) => {
    clearError(field);
    const msg = el('p','field-error-text'); msg.id = field.id+'-error'; msg.textContent = text; msg.setAttribute('role','alert');
    field.setAttribute('aria-invalid','true'); describedBy(field, msg.id, true); field.classList.add('field-error'); field.after(msg);
  };
  [['sms-analyze-btn','sms-text','sms-results','sms-clear-btn'], ['phone-analyze-btn','phone-input','sms-results','phone-clear-btn'],
   ['url-analyze-btn','url-input','url-results','url-clear-btn'], ['ip-analyze-btn','ip-input','url-results','ip-clear-btn'],
   ['sender-analyze-btn','sender-addr','email-results','sender-clear-btn']].forEach(([btn, fieldId, out, clear])=>{
    const field = document.getElementById(fieldId);
    document.getElementById(btn).addEventListener('click', ()=>{
      if(field.value.trim()){ clearError(field); return; }
      const results = document.getElementById(out), said = results.textContent.trim();
      if(said && results.children.length === 1 && results.firstElementChild.matches('p.hint')) results.textContent = '';
      setError(field, said && said.length < 90 ? said : 'Rellena este campo.'); field.focus();
    });
    field.addEventListener('input', ()=>clearError(field));
    document.getElementById(clear).addEventListener('click', ()=>clearError(field));
  });

  /* Pegar: el portapapeles solo se lee al pulsar. No analiza, no guarda y no registra nada.
     Un fallo del portapapeles es un aviso de la acción (ligado al botón), no un error del campo. */
  const MANUAL = ' Puedes pegar con el teclado (Ctrl+V o ⌘V) o con el menú que aparece al mantener pulsado el campo.';
  document.querySelectorAll('[data-paste]').forEach(btn=>{
    const field = document.getElementById(btn.dataset.paste), row = btn.closest('.hz-labelrow');
    const note = el('p','hz-paste-msg'); note.id = field.id+'-paste-msg'; note.setAttribute('role','status'); row.after(note);
    btn.setAttribute('aria-describedby', note.id);
    const say = text => { note.textContent = text; };
    let pending = false, turn = 0;
    field.addEventListener('input', ()=>say(''));
    btn.closest('.card').querySelector('[id$="-clear-btn"]').addEventListener('click', ()=>{ turn++; say(''); });
    btn.addEventListener('click', async ()=>{
      if(pending) return;
      pending = true; const mine = turn; say('');
      let text;
      try{ text = await navigator.clipboard.readText(); }
      catch(_){ say('No se pudo pegar: el navegador no ha permitido leer el portapapeles.' + MANUAL); return; }
      finally{ pending = false; }
      if(mine !== turn || !field.getClientRects().length) return;   // se pulsó Limpiar o se cambió de vista
      if(!text || !text.trim()){ say('No hay texto para pegar.' + MANUAL); return; }
      let start = field.selectionStart ?? field.value.length, end = field.selectionEnd ?? start;
      if(field.type === 'tel'){
        const several = 'El portapapeles parece tener más de un número. Copia solo uno.';
        const lines = text.trim().split(/\r?\n/).filter(x => x.trim());
        if(lines.length > 1){ say(several); return; }
        text = lines[0].replace(/\s+/g,' ').trim();
        if(field.value.trim() && start === end){ say('El campo ya tiene un número. Selecciónalo todo para sustituirlo, o pulsa Limpiar.'); field.focus(); return; }
        if(!field.value.trim()){ start = 0; end = field.value.length; }
        const next = field.value.slice(0, start) + text + field.value.slice(end);
        if(next.replace(/\D/g,'').length > 15 || (next.match(/\+/g) || []).length > 1){ say(several); return; }
      }
      field.focus();
      field.setRangeText(text, start, end, 'end');
      field.dispatchEvent(new Event('input', { bubbles:true }));
    });
  });

  /* Nombre del archivo elegido en la tarjeta (el control sigue siendo el input nativo). */
  const names = ()=>document.querySelectorAll('.hz-input').forEach(input=>{
    const out = document.getElementById(input.id+'-name'), name = input.files?.[0]?.name || '';
    if(out.textContent !== name) out.textContent = name;
  });
  document.addEventListener('change', e=>{ if(e.target.matches?.('.hz-input')) names(); });
  document.addEventListener('click', e=>{ if(e.target.closest?.('.hz-module button')) setTimeout(names, 0); });
})();
