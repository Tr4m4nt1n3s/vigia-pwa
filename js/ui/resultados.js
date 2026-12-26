(self.__vigiaParts = self.__vigiaParts || []).push('ui/resultados@v239');
(function(){
  const el=(t,c,h)=>{const e=document.createElement(t);if(c)e.className=c;if(h)e.textContent=h;return e;};
  const fold=(titulo,nodos)=>{const d=el('details','vg-fold only-avanzado');d.open=matchMedia('(min-width:1024px)').matches;d.append(el('summary','',titulo),...nodos);return d;};
  function montar(card){
    const v=card.querySelector(':scope > .verdict.hz'); if(!v||card.dataset.vgRes)return; card.dataset.vgRes='1';
    const main=el('div','vg-main'),side=el('div','vg-side'),grid=el('div','vg-grid'); grid.append(main,side);
    const rest=[...card.children].filter(n=>n!==v);
    let sib=card.nextSibling; while(sib){const n=sib.nextSibling; if(!sib.matches||!sib.matches('.card:has(> .verdict)'))rest.push(sib); sib=n;}
    const q=s=>rest.find(n=>n.matches&&n.matches(s));
    const list=card.querySelector('.factors-list'), panel=card.querySelector('.assess-panel'), exp=q('.row'), help=v.querySelector('.verdict-incident');
    if(list){
      const all=[...list.children], h=list.previousElementSibling;
      if(all.length){const top=el('div','vg-top only-avanzado');top.append(...all.slice(0,3).map(n=>{const c=n.cloneNode(true);c.querySelectorAll('[id]').forEach(x=>x.removeAttribute('id'));return c;}));main.append(top);}
      const extra=all.slice(8); extra.forEach(n=>n.hidden=true);
      const d=fold('Todas las evidencias ('+all.length+')',[list]); if(h&&h.tagName==='H3')h.remove();
      if(extra.length){const b=el('button','btn ghost','Mostrar '+extra.length+' más');b.type='button';b.onclick=()=>{extra.forEach(n=>n.hidden=false);extra[0].tabIndex=-1;extra[0].focus();b.remove();};d.append(b);}
      main.append(d);
    }
    const dims=q('.dimension-bars')||q('[class*="dim"]'); if(dims)main.append(fold('Autenticidad y privacidad',[dims]));
    if(panel)side.append(fold('Alcance del análisis',[panel]));
    if(help)side.append(help);
    if(exp)side.append(fold('Compartir y exportar',[exp]),);
    rest.forEach(n=>{if(!grid.contains(n)&&!side.contains(n)&&!main.contains(n)&&n!==panel&&n!==exp&&n!==dims&&n!==list)main.append(n);});
    card.prepend(v); card.append(grid);
  }
  const run=()=>document.querySelectorAll('[id$="-results"] .card').forEach(montar);
  new MutationObserver(run).observe(document.body,{childList:true,subtree:true}); run();
})();
