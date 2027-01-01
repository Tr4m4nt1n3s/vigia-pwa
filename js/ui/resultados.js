(self.__vigiaParts = self.__vigiaParts || []).push('ui/resultados@v243');
(function(){
  const el=(t,c,h)=>{const e=document.createElement(t);if(c)e.className=c;if(h)e.textContent=h;return e;};
  const fold=(titulo,nodos)=>{const d=el('details','vg-fold only-avanzado');d.open=matchMedia('(min-width:1024px)').matches;d.append(el('summary','',titulo),...nodos);return d;};
  /* Solo se marcan direcciones literales cuyo análisis propio advierte algo: el motor no da posiciones de otras señales. */
  function marcar(main,enlaces){
    const sujeto=main.querySelector('.analyzed-subject-value'); if(!sujeto||sujeto.querySelector('mark'))return;
    const texto=sujeto.textContent, dudosas=new Set(enlaces.filter(x=>!x.classList.contains('hz-despejado')).map(x=>x.closest('.card').querySelector('.analyzed-subject-value')?.textContent.trim()).filter(Boolean));
    const trozos=texto.split(/(https?:\/\/[^\s<>"]+)/); let n=0;
    const nodos=trozos.map(t=>{const limpio=t.replace(/[.,;:!?)]+$/,''); if(!dudosas.has(limpio))return document.createTextNode(t);
      n++;const m=el('mark','vg-marca');m.textContent=limpio;const f=document.createDocumentFragment();f.append(m,t.slice(limpio.length));return f;});
    if(n){sujeto.replaceChildren(...nodos);sujeto.after(el('p','hint','Marcado: dirección cuestionada por el análisis del enlace.'));}
  }
  // Posición en el documento (no en la pantalla, que va por riesgo) cuando la tarjeta la trae.
  const posicion=(x,lista,unico='incluido')=>{const o=x.closest('[data-pos]')||x.querySelector('[data-pos]');return o?o.dataset.pos+' de '+o.dataset.total:lista.length>1?(lista.indexOf(x)+1)+' de '+lista.length:unico;};
  // La puntuación del titular se rotula como del archivo, para que no parezca el veredicto global.
  const soloArchivo=v=>{const linea=v.querySelector('.verdict-score-line'),n=linea?.querySelector('b')?.textContent.match(/\d+/);if(linea&&n){linea.textContent='Solo el archivo · '+n[0]+'/100';}};
  const nombreObjeto=card=>{const k=reportStore[card.dataset.reportUid||card.querySelector('[data-uid]')?.dataset.uid]?.kind;return k==='qr'?'Código QR':/^app/.test(k)?'Aplicación':card.closest('#archivos-results')?'Archivo':'Elemento analizado';};
  function vista(texto,origen){
    const d=el('dialog','vg-vista'),h=el('h3','','Vista previa del resumen'),t=el('p','',texto),estado=el('p','hint'); h.id='vg-vista-titulo'; d.setAttribute('aria-labelledby',h.id); estado.setAttribute('role','status');
    // Los bloques conservan el mismo texto que recibe el sistema al compartir.
    t.className='vg-resumen';t.replaceChildren();
    texto.split('\n').forEach((linea,i)=>{
      if(i)t.append('\n');
      const tipo=i===0?'titular':linea==='Alcance:'?'alcance':'linea';
      t.append(el('span','vg-resumen-'+tipo,linea));
    });
    const boton=(nombre,fn)=>{const b=el('button','btn',nombre);b.type='button';b.onclick=fn;return b;};
    const fila=el('div','vg-acts'); fila.append(boton('Cancelar',()=>d.close()));
    if(navigator.share)fila.append(boton('Compartir',async()=>{try{await navigator.share({text:texto});d.close();}catch(e){if(e.name!=='AbortError')estado.textContent='No se pudo compartir';}}));
    fila.append(boton('Copiar',async()=>{try{await navigator.clipboard.writeText(texto);estado.textContent='Resumen copiado';}catch(e){estado.textContent='No se pudo copiar';}}));
    d.append(h,t,estado,fila); d.onclose=()=>{d.remove();origen.focus();}; document.body.append(d); d.showModal();
  }
  /* Consultas externas (C): se leen del registro vigente de cada objeto; pintar o desplegar no consulta nada. */
  const ESTADO={completed:'Respondió',partial:'Respuesta parcial',failed:'Sin respuesta',cancelled:'Consulta cancelada',not_requested:'No solicitada',not_applicable:'No aplicable'};
  const etiqueta=id=>id==='url.ipgeo'?'Organización de la IP':Object.values(COVERAGE_CATALOG).flat().find(c=>c.id===id)?.label||id;
  const consultas=uid=>Object.entries(reportStore[uid]?.findings?.checkRuns||{}).filter(([,r])=>String(r.source).startsWith('consulta externa'));
  function pintarConsultas(){
    document.querySelectorAll('[id$="-results"] .vg-grid').forEach(grid=>{
      const uids=[...new Set([...grid.querySelectorAll('.url-intel-btn[data-report-uid]')].map(b=>b.dataset.reportUid))];
      uids.forEach((uid,i)=>{
        const nombre=grid.closest('#url-results')?'Dirección analizada':(uids.length>1?'Enlace '+(i+1)+' de '+uids.length:'Enlace incluido');
        let res=grid.querySelector('.vg-consulta[data-uid="'+uid+'"]'), det=grid.querySelector('.vg-resp[data-uid="'+uid+'"]');
        if(!res){res=el('section','vg-consulta');res.dataset.uid=uid;const p=el('p');p.setAttribute('role','status');res.append(p);
          const host=grid.querySelector(matchMedia('(min-width:1024px)').matches?'.vg-side':'.vg-main');
          let grupo=host.querySelector(':scope > .vg-consultas');
          if(!grupo){grupo=el('div','vg-consultas');host.prepend(grupo);}
          grupo.append(res);}
        const lista=consultas(uid);
        const aplicables=lista.filter(([,r])=>r.state!=='not_applicable');
        const ok=aplicables.filter(([,r])=>r.state==='completed');
        const falta=aplicables.filter(([,r])=>r.state!=='completed');
        const sinIP=lista.some(([id,r])=>id==='url.ipgeo'&&r.state==='not_applicable');
        const cancelada=grid.querySelector('.url-intel-btn[data-report-uid="'+uid+'"]')?.dataset.vgCancelada==='1';
        const anterior=cancelada?'Consulta cancelada tras iniciar las peticiones. Es posible que algún servicio ya recibiera datos.':'';
        let balance=aplicables.length?ok.length+' de '+aplicables.length+' consultas externas respondieron.'+(falta.length?' Falta: '+falta.map(([id])=>etiqueta(id)).join(', ')+'.':''):'';
        // Una sola comprobación de reputación puede agrupar varias fuentes.
        if(aplicables.length===1 && aplicables[0][0]==='url.reputation'){
          const run=aplicables[0][1];
          const fuentes=Object.values(ceStore[uid]||{}).map(x=>x.evidence).filter(Boolean);
          const n=fuentes.filter(e=>e.status==='found'||e.status==='not_found').length;
          if(String(run.source).includes('cancelada')) balance='Cancelaste la consulta. El servicio pudo recibir la solicitud.';
          else if(fuentes.length===2) balance=['Ninguna de las dos fuentes dio una respuesta concluyente.','Solo respondió una de las dos fuentes.','Respondieron las dos fuentes.'][n];
          else if(run.state==='partial') balance='Respuesta parcial de las fuentes consultadas.';
        }
        const reintento=grid.querySelector('[data-ce-uid="'+uid+'"][data-vg-reintento-cancelado="1"]');
        const aviso=reintento?'Cancelaste el último intento. El servicio pudo recibir la solicitud. Resultado anterior: ':'';
        const texto=nombre+': '+aviso+(cancelada?anterior+(balance?' Resultados anteriores: ':''):'')+
          (balance||(!cancelada&&!lista.length?'sin consultas externas realizadas.':''))+
          (sinIP?' Organización de la IP: no aplicable.':'');
        const p=res.querySelector('p'); if(p.textContent!==texto)p.textContent=texto;
        res.classList.toggle('vg-vacia',!lista.length && !cancelada);
        const alcance=grid.querySelector('.vg-scope'); if(alcance){let uno=alcance.querySelector('.vg-sin'); if(!uno){uno=el('p','vg-sin','No has solicitado consultas externas');alcance.append(uno);} uno.hidden=uids.some(u=>consultas(u).length)||!!grid.querySelector('.url-intel-btn[data-vg-cancelada]');}
        let llano=res.querySelector('.vg-llano'); if(!llano){llano=el('div','vg-llano only-basico');p.after(llano);}
        const QUE={'url.dns':['pudimos consultar la dirección del dominio','consultar la dirección del dominio'],'url.rdap':['pudimos consultar el registro del dominio','consultar el registro del dominio'],'url.ipgeo':['pudimos saber a qué organización pertenece la IP','saber a qué organización pertenece la IP']};
        const no=falta.filter(([id,r])=>r.state!=='not_applicable'&&QUE[id]).map(([id])=>'No pudimos '+QUE[id][1]);
        const frase=lista.length?[...ok.map(([id])=>QUE[id]?'Sí '+QUE[id][0]:''),...no].filter(Boolean).join('. ')+(no.length?'. Que un servicio no responda no indica peligro.':'.'):'';
        if(llano.textContent!==frase)llano.textContent=frase;
        if(!lista.length)return;
        if(!det){det=el('details','vg-fold vg-resp');det.dataset.uid=uid;const sm=el('summary','','Respuestas · '+nombre);det.append(sm,el('ul'));grid.querySelector('.vg-main').append(det);
          const b=el('button','btn ghost','Ver detalles');b.type='button';b.onclick=()=>{det.open=true;sm.focus();};res.append(b);}
        const firma=JSON.stringify(lista); if(det.dataset.firma===firma)return; det.dataset.firma=firma;
        let tabla=det.querySelector('.vg-servicios');
        if(!tabla){
          tabla=el('table','vg-servicios');
          tabla.setAttribute('aria-label','Consultas externas · '+nombre);
          const cab=tabla.createTHead().insertRow();
          for(const titulo of ['Comprobación','Fuente','Estado','Resultado']){const th=el('th','',titulo);th.scope='col';cab.append(th);}
          tabla.createTBody();det.append(tabla);
        }
        const body=tabla.tBodies[0];body.replaceChildren();
        for(const [id,r] of lista){
          const fila=body.insertRow(),th=el('th','',etiqueta(id));th.scope='row';fila.append(th);
          const fuentes={'url.dns':'Cloudflare','url.rdap':'rdap.org (RDAP)','url.ipgeo':'ipapi.co'};
          fila.insertCell().textContent=r.state==='not_applicable'?'No consultada':fuentes[id]||'—';
          fila.insertCell().textContent=ESTADO[r.state]||r.state;
          fila.insertCell().textContent=r.note||'Sin detalle adicional.';
        }
        det.querySelector('ul').replaceChildren(...lista.map(([id,r])=>el('li','',etiqueta(id)+': '+(ESTADO[r.state]||r.state)+(r.note?'. '+r.note:''))));
      });
    });
  }
  const flechas=()=>document.querySelectorAll('[id$="-results"] a, [id$="-results"] button').forEach(a=>a.childNodes.forEach(t=>{
    if(t.nodeType!==3||!t.textContent.includes('↗'))return; const s=document.createElementNS('http://www.w3.org/2000/svg','svg'),path=document.createElementNS(s.namespaceURI,'path');
    s.setAttribute('viewBox','0 0 16 16');s.setAttribute('class','vg-ext');s.setAttribute('aria-hidden','true');path.setAttribute('d','M5 3h8v8M13 3L3 13');s.append(path);
    t.textContent=t.textContent.replace('↗','').trimEnd()+' ';t.after(s);}));
  matchMedia('(min-width:1024px)').addEventListener('change',e=>document.querySelectorAll('.vg-consultas').forEach(g=>g.closest('.vg-grid').querySelector(e.matches?'.vg-side':'.vg-main').prepend(g)));
  document.addEventListener('vigia-consulta-cambio',pintarConsultas);
  const registrar=window.recordExternalCheck;
  window.recordExternalCheck=function(...a){registrar.apply(this,a);pintarConsultas();};
  /* Selector de objeto y formato: pulsa el botón original de cada objeto, así que exporta y enmascara igual que antes. */
  // La fila del lote solo reúne las URL con informe. Los botones originales conservan la generación y los permisos.
  function selectorLote(){
    const out=document.getElementById('url-results');
    const all=out?.querySelector(':scope > .row > .export-pdf-all-btn');
    if(!all)return;
    const row=all.parentElement;
    if(row.querySelector('.vg-lote'))return;
    const ids=all.dataset.uids.split(',').filter(Boolean);
    const opciones=[...row.querySelectorAll('.export-pdf-all-btn,.export-json-all-btn')];
    const grupos=ids.map(uid=>[...out.querySelectorAll('.export-pdf-btn,.export-json-btn')].filter(b=>b.dataset.uid===uid));
    if(!ids.length||grupos.some(g=>!g.length))return;
    const zona=el('div','vg-informe vg-lote'),obj=el('select'),fmt=el('select'),go=el('button','btn','Descargar informe');
    go.type='button';
    const formatos=[['pdf',true,'PDF con datos enmascarados (recomendado)'],['pdf',false,'PDF completo'],['json',true,'JSON con datos enmascarados'],['json',false,'JSON completo']];
    obj.add(new Option('Lote completo · '+ids.length+' informes','all'));
    ids.forEach((uid,i)=>{
      let host='';
      try{host=new URL(reportStore[uid].subject).hostname;}catch{}
      const informe=reportStore[uid];
      if(informe?.invalidAddress){obj.add(new Option(informe.subject+' · Sin analizar',uid));return;}
      obj.add(new Option('Dirección '+(informe?.inputNumber||i+1)+(host?' · '+host:''),uid));
    });
    formatos.forEach(([, ,titulo],i)=>fmt.add(new Option(titulo,i)));
    const campo=(texto,control)=>{const label=el('label','',texto);label.append(control);return label;};
    go.onclick=()=>{
      const lote=obj.value==='all',grupo=lote?opciones:grupos[ids.indexOf(obj.value)];
      const [tipo,anon]=formatos[fmt.value];
      const b=grupo?.find(x=>x.classList.contains('export-'+tipo+(lote?'-all':'')+'-btn')&&(x.dataset.anon==='1')===anon);
      if(b&&!b.disabled)b.click();
    };
    zona.append(campo('Objeto',obj),campo('Formato',fmt),go);
    row.classList.add('only-avanzado');
    opciones.forEach(b=>b.classList.add('vg-orig'));
    row.append(zona);
    const total=Number(row.dataset.entradas);
    if(total>ids.length)row.append(el('p','hint','Se incluyen '+ids.length+' informes de '+total+' entradas. Las entradas sin informe se omiten.'));
  }
  function selector(){
    selectorLote();
    document.querySelectorAll('[id$="-results"] .vg-acts').forEach(acts=>{
      const card=acts.parentElement, botones=[...card.querySelectorAll('.export-pdf-btn,.export-json-btn')]; if(!botones.length||acts.dataset.n===String(botones.length))return;
      acts.dataset.n=botones.length; acts.querySelector('.vg-informe')?.remove();
      if(card.closest('#url-results')?.querySelector('.vg-lote')){
        botones.forEach(b=>b.classList.add('vg-orig'));
        return;
      }
      const objetos=[...new Set(botones.map(b=>b.closest('.card')))], enlaces=objetos.filter(o=>o!==card); objetos.sort((a,b)=>(b===card)-(a===card));
      const base=card.querySelector('.verdict.hz')?.dataset.vgModule==='telefono'?'Número':card.closest('#sms-results')?'Mensaje':card.closest('#email-results')?'Correo':card.closest('#url-results')?'Dirección':nombreObjeto(card);
      const caja=el('div','vg-informe only-avanzado'), campo=(nombre,sel)=>{const l=el('label','',nombre+' ');l.append(sel);return l;}, obj=el('select'), fmt=el('select'), ir=el('button','btn','Descargar informe'); ir.type='button';
      objetos.forEach((o,i)=>obj.add(new Option(o===card?base:'Enlace '+posicion(o,enlaces,'1 de 1'),i)));
      const deObjeto=()=>botones.filter(b=>b.closest('.card')===objetos[obj.value]);
      const llenar=()=>fmt.replaceChildren(...deObjeto().map((b,i)=>new Option(b.textContent.trim(),i)));
      obj.onchange=llenar; llenar(); ir.onclick=()=>deObjeto()[fmt.value].click();
      botones.forEach(b=>b.classList.add('vg-orig')); caja.append(campo('Objeto',obj),campo('Formato',fmt),ir); acts.prepend(caja);
    });
  }
  // Agrupar los controles originales conserva sus eventos, identificadores y permisos.
  function opciones(main,card){
    const agrupar=(titulo,nodos,clase='')=>{
      if(!nodos.length)return;
      const d=el('details','vg-fold vg-opciones '+clase);
      nodos[0].before(d);
      d.append(el('summary','',titulo),...nodos);
    };
    if(card.querySelector(':scope > .verdict.hz, .vg-main > .verdict.hz')?.dataset.vgModule==='telefono'){
      agrupar('Comprobar este número en otros sitios',Array.from(main.children).filter(b=>b.querySelector('.manual-links')));
    }
    if(card.parentElement.id==='url-results'){
      const bloques=Array.from(main.querySelectorAll(':scope > .result-block'));
      const herramientas=bloques.filter(b=>b.querySelector('.resolve-chain-btn,.url-intel-btn,.ct-siblings-btn'));
      const enlaces=bloques.filter(b=>b.querySelector('.manual-links'));
      const consultas=bloques.filter(b=>b.hasAttribute('data-ce-uid'));
      agrupar('Redirecciones, DNS y registro',herramientas,'only-avanzado vg-red');
      agrupar('Consultar otros servicios',consultas);
      agrupar('Abrir herramientas externas',enlaces.filter(b=>b.classList.contains('only-avanzado')),'only-avanzado');
      agrupar('Pedir una segunda opinión',enlaces.filter(b=>b.classList.contains('only-sencillo')),'only-basico');
      const sujeto=main.querySelector(':scope > .analyzed-subject');
      if(sujeto)main.prepend(sujeto);
    }
  }
  function ayuda(side,actual,v){
    const bloque=actual||el('div','verdict-incident');
    const btn=bloque.querySelector('button')||el('button','btn ghost ir-open-from-result');
    btn.type='button';
    const modulo=v.dataset.vgModule;
    btn.textContent=modulo==='telefono' ? 'Ya respondí o di datos' :
      ['url','sms','email'].includes(modulo) ? 'Ya hice clic o di datos' : 'Necesito ayuda con un incidente';
    bloque.append(btn);
    side.append(bloque);
  }
  function montar(card){
    const v=card.querySelector(':scope > .verdict.hz'); if(!v||card.dataset.vgRes)return; card.dataset.vgRes='1';
    if(card.parentElement.closest('.card')){v.classList.add('hz-mini');card.querySelector('.result-mode-quick-toggle')?.remove();return;}
    const main=el('div','vg-main'),side=el('div','vg-side'),grid=el('div','vg-grid'); grid.append(main,side);
    const rest=[...card.children].filter(n=>n!==v);
    let sib=card.nextSibling; while(sib){const n=sib.nextSibling; if(sib.matches&&sib.matches('.card:has(> .verdict),.vg-invalid'))break; rest.push(sib); sib=n;}
    const q=s=>rest.find(n=>n.matches&&n.matches(s));
    const list=card.querySelector('.factors-list'), panel=card.querySelector('.assess-panel'), exp=rest.find(n=>n.querySelector&&n.querySelector('.export-pdf-btn')), help=v.querySelector('.verdict-incident');
    if(list){
      const all=[...list.children], h=list.previousElementSibling;
      const prioritarias=all.filter(n=>!n.classList.contains('sev-ok'));
      if(prioritarias.length){const top=el('ul','vg-top only-avanzado');prioritarias.slice(0,3).forEach(n=>top.append(el('li','',(n.querySelector('.f-title-text')||n).textContent.trim().slice(0,120))));main.append(top);}
      const extra=all.slice(8); extra.forEach(n=>n.hidden=true);
      const d=fold('Todas las evidencias ('+all.length+')',[list]); if(h&&h.tagName==='H3')h.remove();
      if(extra.length){const b=el('button','btn ghost vg-mas','Mostrar '+extra.length+' más');b.type='button';b.onclick=()=>{extra.forEach(n=>n.hidden=false);b.remove();setTimeout(()=>{const fila=d.querySelector('.vg-tabla tbody')?.rows[8];const x=fila?.checkVisibility()?fila:extra[0].querySelector('summary')||extra[0];if(x===fila||x===extra[0])x.tabIndex=-1;x.focus();});};d.append(b);}
      const tb=el('table','vg-tabla only-avanzado'),head=tb.createTHead().insertRow(),body=tb.createTBody();
      ['Señal','Evidencia','Procedencia'].forEach(t=>{const th=el('th','',t);th.scope='col';head.append(th);});
      const filas=all.map((n,i)=>{const r=body.insertRow();[n.querySelector('.f-title-text')?.textContent,n.querySelector('.f-desc')?.textContent,n.dataset.basis].forEach(t=>r.insertCell().textContent=t||'');r.hidden=i>=8;return r;});
      d.querySelector('summary').after(tb);
      d.addEventListener('click',e=>{if(e.target.closest('.vg-mas'))filas.forEach(r=>r.hidden=false);});
      main.append(d);
    }
    const dims=q('.dimension-bars')||q('[class*="dim"]'); if(dims)main.append(fold('Autenticidad y privacidad',[dims]));
    const checks=panel?[...panel.querySelectorAll('li')].map(x=>x.textContent.trim().replace(/ \(opcional, /,' (')).filter(t=>!/externa/i.test(t)):[];
    if(checks.length){const box=el('section','vg-scope only-basico'),ul=el('ul');checks.forEach(t=>ul.append(el('li','',t)));box.append(el('h3','','¿Qué se ha comprobado?'),ul);side.append(box);}
    if(panel)side.append(fold('Alcance del análisis',[panel]));
    ayuda(side,help,v);
    const accion=card.querySelector('.result-summary-box > :first-child')||rest.map(n=>n.querySelector&&n.querySelector('.result-summary-box > :first-child')).find(Boolean);
    if(accion){accion.classList.add('vg-accion','only-basico');(v.querySelector('.desc')||v.firstElementChild).after(accion);}
    const uid=exp?.querySelector('[data-uid]')?.dataset.uid||exp?.dataset?.uid;
    if(v.dataset.vgModule==='email'&&reportStore[uid]?.findings.some(f=>f.id==='email.from_header_unrecognized')){
      (v.querySelector('.desc')||v.firstElementChild).after(el('p','vg-limite','No hemos podido identificar al remitente.'));
    }
    const acts=el('div','vg-acts'), tog=card.querySelector('.result-mode-quick-toggle')||rest.map(n=>n.querySelector&&n.querySelector('.result-mode-quick-toggle')).find(Boolean);
    if(exp){exp.classList.add('only-avanzado');acts.append(exp);}
    const comp=el('button','btn only-basico vg-compartir','Compartir resumen');comp.type='button';
    comp.onclick=()=>{const links=[...card.querySelectorAll('.vg-main .verdict.hz')], malos=links.filter(x=>!x.classList.contains('hz-despejado'));
      const tel=v.dataset.vgModule==='telefono';
      const objeto=tel?'Número de teléfono':card.closest('#sms-results')?'Mensaje':card.closest('#url-results')?'Dirección':card.closest('#email-results')?'Correo':nombreObjeto(card);
      const cifrado=[...card.querySelectorAll('[data-doc-coverage] .hdr-name')].some(n=>n.textContent==='Contenido cifrado');
      const lineas=['Vigía. '+objeto+': '+v.querySelector('.verdict-headline').textContent.trim()+'.'];
      if(cifrado) lineas.push('Revisión parcial: el contenido está protegido con contraseña. Confirma con quien te lo envió que esperabas este documento.');
      malos.forEach(x=>lineas.push('Enlace '+posicion(x,links)+': '+x.querySelector('.verdict-headline').textContent.trim()+'.'+(x.classList.contains('hz-peligro')?' No lo abras ni introduzcas datos.':'')));
      if(tel)lineas.push('Comprueba quién llama por un canal oficial.');
      else if(card.closest('#sms-results,#email-results'))lineas.push('Comprueba el aviso por un canal oficial.');
      card.querySelectorAll('.vg-limite').forEach(p=>lineas.push(p.textContent));
      const cob=[...card.querySelectorAll('.vg-scope li')].map(x=>x.textContent.trim().replace(/\s+/g,' '));
      card.querySelectorAll('.vg-consulta:not(.vg-vacia) p,.vg-sin:not([hidden])').forEach(p=>lineas.push(p.textContent));
      lineas.push(cob.length?'Alcance:\n'+cob.join('\n'):'Alcance no disponible.');
      vista(lineas.join('\n'),comp);};
    acts.append(comp); if(tog)acts.append(tog);
    rest.forEach(n=>{if(!grid.contains(n)&&!side.contains(n)&&!main.contains(n)&&n!==panel&&!acts.contains(n)&&n!==dims&&n!==list)main.append(n);});
    opciones(main,card);
    card.prepend(v); card.append(grid,acts);
    let etiquetaBreve=false;
    const enlaces=[...grid.querySelectorAll('.verdict.hz')], avisos=enlaces.filter(x=>!x.classList.contains('hz-despejado'));
    // Enlace que pide revisión sin ser peligro, en un archivo sin señales: precaución en lugar de permiso general.
    if(card.closest('#archivos-results')&&nombreObjeto(card)==='Archivo'&&avisos.length&&v.classList.contains('hz-despejado')&&!avisos.some(x=>x.classList.contains('hz-peligro'))){
      v.querySelectorAll('.vg-accion,.verdict-action').forEach(n=>n.remove());
      const t=v.querySelector('.verdict-headline'),guia=avisos[0].querySelector('.verdict-headline');
      t.textContent='Conviene revisar un enlace del documento';t.className=guia.className;t.style.cssText=guia.style.cssText;
      v.classList.remove(...[...v.classList].filter(c=>c.startsWith('hz-')));v.classList.add(...[...avisos[0].classList].filter(c=>c.startsWith('hz-')));
      const d=v.querySelector('.desc');if(d)d.textContent='El archivo, aparte, no muestra señales en lo revisado.';
      soloArchivo(v);
      etiquetaBreve=enlaces.length===1;
      v.append(el('p','vg-limite','Antes de abrir el archivo o su enlace, comprueba quién lo envía: hay un enlace que conviene revisar.'));}
    const nombre=x=>'Enlace '+posicion(x,enlaces), titular=x=>x.querySelector('.verdict-headline').textContent.trim();
    if(avisos.length){const caja=el('div','vg-avisos');if(avisos.some(x=>x.classList.contains('hz-peligro')))caja.append(el('strong','vg-noabrir','No abras el enlace'));
      avisos.forEach(x=>{const b=el('button','btn ghost vg-aviso '+(x.classList.contains('hz-peligro')?'es-peligro':''),nombre(x)+' · '+titular(x)+' · Ver análisis del enlace →');b.type='button';
        if(etiquetaBreve)b.replaceChildren(el('span','only-basico','Ver por qué conviene revisarlo'),el('span','only-avanzado','Enlace incluido · Conviene revisarlo · Ver análisis →'));
        b.onclick=()=>{let d=x.closest('details');while(d){d.open=true;d=d.parentElement.closest('details');}x.tabIndex=-1;x.focus();};caja.append(b);});
      (v.querySelector('.desc')||v.firstElementChild).after(caja);}
    // Documento con un enlace de peligro: el titular avisa del enlace y el dictamen del archivo se conserva aparte. No cambia puntuaciones.
      // PDF cifrado: la limitación se ve en el propio titular y se retiran las frases que dan el archivo por revisado.
      const cifrado=[...card.querySelectorAll('[data-doc-coverage] .hdr-name')].some(n=>n.textContent==='Contenido cifrado');
      if(cifrado&&!v.classList.contains('hz-peligro')){
        const d=v.querySelector('.desc');if(d)d.textContent='Revisión parcial: solo hemos podido revisar parte del PDF. El contenido está protegido con contraseña. Confirma con quien te lo envió que esperabas este documento.';
        v.querySelectorAll('.vg-accion,.verdict-action').forEach(n=>n.remove());
        if(v.classList.contains('hz-despejado')){v.classList.remove('hz-despejado');const t=v.querySelector('.verdict-headline');t.textContent='Revisión parcial';t.style.cssText='';}
      }
    const malo=avisos.find(x=>x.classList.contains('hz-peligro'));
    if(malo&&card.closest('#archivos-results')&&nombreObjeto(card)==='Archivo'){
      const tit=v.querySelector('.verdict-headline'),delArchivo=tit.textContent.trim(),propio=v.classList.contains('hz-peligro'),limpio=v.classList.contains('hz-despejado');
      tit.textContent=propio?'El archivo y un enlace presentan señales de peligro':'El documento contiene un enlace peligroso';
      v.classList.remove(...[...v.classList].filter(c=>c.startsWith('hz-')));v.classList.add('hz-peligro');
      const d=v.querySelector('.desc');if(d)d.textContent=(propio?'No abras el archivo ni ese enlace.':'No abras ese enlace.')+' Valoración del archivo, aparte: '+delArchivo+'.';
      v.querySelector('.vg-noabrir')?.remove();
      const rojo=malo.querySelector('.verdict-headline');tit.className=rojo.className;tit.style.cssText=rojo.style.cssText;
      // Solo se retiran las recomendaciones del archivo cuando permitirían abrirlo; el resto de su información se conserva.
      // Archivo sin señales: sus recomendaciones sobran. Con riesgo moderado o lectura parcial se conservan, salvo las que permiten abrir.
      if(!propio)v.querySelectorAll('.vg-accion,.verdict-action').forEach(n=>{
        if(limpio)return n.remove();
        n.querySelectorAll('li,p').forEach(x=>{if(/puedes (abrir|continuar)/i.test(x.textContent))x.remove();});
        if(!n.querySelector('li,p'))return n.remove();
        const h=n.querySelector('h3,b');if(h)h.textContent='Qué hacer con el archivo';});
      card.querySelectorAll('h3').forEach(h=>{if(h.textContent==='Cómo se ha valorado')h.textContent='Cómo se ha valorado el archivo';});
      const punt=v.querySelector('.verdict-score-secondary');if(punt)punt.prepend('Archivo (sin contar el enlace): ');
      const why=card.querySelector('.vg-main .result-summary-box');if(why)why.prepend(el('strong','','Sobre el archivo, aparte del enlace'));}
    marcar(main,enlaces);
    const original=grid.querySelector('.analyzed-subject-value')?.parentElement;
    if(original&&card.closest('#sms-results')&&v.dataset.vgModule!=='telefono'){const d=el('details','vg-fold');d.append(el('summary','',original.querySelector('mark')?'Ver las señales en el SMS':'Ver mensaje original'));original.before(d);d.append(original);const motivos=grid.querySelector('.result-summary-box');if(motivos)motivos.after(d);}
  }
  const run=()=>{document.querySelectorAll('[id$="-results"] .card').forEach(montar);pintarConsultas();flechas();selector();};
  new MutationObserver(run).observe(document.body,{childList:true,subtree:true}); run();
})();
