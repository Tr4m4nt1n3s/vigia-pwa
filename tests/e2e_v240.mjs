/* v240: regresiones de las diferencias reproducidas sobre la v239 r14.1 (datos ficticios, red interceptada). */
import {chromium} from 'playwright'; import assert from 'assert/strict'; import path from 'path';
import {startServer} from './static-server.mjs';
const srv=await startServer(path.resolve(process.argv[2]||'.')), base=`http://127.0.0.1:${srv.address().port}/`;
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{});
let n=0, bad=0; const ok=(name,c,extra='')=>{n++; if(!c)bad++; console.log((c?'PASS ':'FAIL ')+name+(c?'':' '+extra));};
async function abrir(mode,ruta,campo,valor,boton,out,ancho=390){
  const p=await b.newPage({viewport:{width:ancho,height:900},serviceWorkers:'block'}); const ext=[];
  await p.route(u=>!u.href.startsWith(base),r=>{ext.push(r.request().url());return r.abort();});
  await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')});
  await p.goto(base);
  await p.evaluate(([m,ruta,campo,valor,boton])=>{document.querySelector(`.mode-switch-btn[data-mode="${m}"]`).click();document.querySelector(`.symptom-card[data-route="${ruta}"]`).click();
    if(boton==='phone-analyze-btn')document.getElementById('sms-tab-phone').click(); document.getElementById(campo).value=valor; document.getElementById(boton).click();},[mode,ruta,campo,valor,boton]);
  await p.waitForSelector(out+' .vg-grid',{state:'attached'}); await p.waitForTimeout(300);
  return {p,ext,r:p.locator(out)};
}
try{
  for(const ancho of [320,390]){
    const {p,r,ext}=await abrir('avanzado','url','url-input','http://paypal.com.verificar-cuenta.example.tk/login','url-analyze-btn','#url-results',ancho);
    await r.locator('summary',{hasText:'Todas las evidencias'}).click();
    const vis=()=>p.evaluate(()=>[...document.querySelector('#url-results .factors-list').children].filter(x=>x.checkVisibility()).length);
    const total=await p.evaluate(()=>document.querySelector('#url-results .factors-list').children.length);
    ok(`${ancho}: la lista móvil muestra 8 antes de «Mostrar más»`,await vis()===8,'visibles='+await vis());
    await r.locator('.vg-mas').click(); ok(`${ancho}: tras «Mostrar más» se ven todas`,await vis()===total);
    ok(`${ancho}: sin consultas externas`,!ext.length,ext.join()); await p.close();
  }
  for(const modo of ['basico','avanzado']){
    const {p,r,ext}=await abrir(modo,'sms','phone-input','+34 803 123 456','phone-analyze-btn','#sms-results');
    const t=await r.innerText();
    ok(`tel ${modo}: sin «Ver mensaje original»`,!/Ver mensaje original/i.test(t));
    ok(`tel ${modo}: número visible`,await r.locator('.analyzed-subject-value').isVisible());
    ok(`tel ${modo}: acción sin indicaciones de enlaces`,!/enlace|dirección web|hagas clic|no lo abras/i.test(await r.locator('.verdict.hz').innerText()));
    ok(`tel ${modo}: comprobaciones externas plegadas`,!await r.locator('a',{hasText:'ListaSpam'}).isVisible());
    ok(`tel ${modo}: bloque CNMC plegado`,!await r.locator('a',{hasText:'Numeración en la CNMC'}).isVisible());
    const s0=r.locator('summary',{hasText:'Comprobar este número'}); if(await s0.count()) await s0.click();
    ok(`tel ${modo}: se pueden desplegar`,await r.locator('a',{hasText:'ListaSpam'}).isVisible());
    if(modo==='avanzado') ok('tel: el informe se llama Número',(await r.locator('.vg-informe select').first().locator('option').allTextContents())[0]==='Número');
    else { await r.locator('.vg-compartir').click(); const s=await p.locator('.vg-resumen').innerText();
      ok('tel: resumen propio de número',/Número de teléfono:/.test(s)&&/quién llama/.test(s)&&!/Mensaje|enlace/i.test(s),s); }
    ok(`tel ${modo}: sin peticiones externas`,!ext.length); await p.close();
  }
  { const {p,r}=await abrir('basico','sms','sms-text','https://uno.example/a y https://dos.example/b','sms-analyze-btn','#sms-results');
    ok('sms: concordancia en el desplegable',/Ver análisis de los enlaces encontrados en el SMS/.test(await r.innerText())); await p.close(); }
  for(const modo of ['basico','avanzado']){
    const {p,r}=await abrir(modo,'email','eml-text','Hola, mira esto https://www.example.com/a','eml-analyze-btn','#email-results');
    ok(`correo parcial ${modo}: limitación junto al dictamen`,await r.locator('.vg-limite').isVisible());
    const t=await r.innerText(); ok(`correo parcial ${modo}: no invita a abrirlo con normalidad`,!/abrir el correo con normalidad|confía en tu instinto/i.test(t));
    ok(`correo parcial ${modo}: acción de confirmar el remitente`,/confirma quién te escribe por un canal oficial/i.test(await r.locator('.verdict.hz').first().innerText()));
    if(modo==='basico'){ await r.locator('.vg-compartir').click(); ok('correo parcial: el resumen conserva la limitación',/identificar al remitente/.test(await p.locator('.vg-resumen').innerText())); }
    await p.close(); }
  { const {p,r}=await abrir('basico','email','eml-text','From: Ana <ana@example.com>\nSubject: Hola\n\nNos vemos.','eml-analyze-btn','#email-results');
    ok('correo con remitente: sin aviso de limitación',await r.locator('.vg-limite').count()===0); await p.close(); }
  for(const modo of ['basico','avanzado']){   // teclado y foco en el desplegable nuevo y en la acción principal
    const {p,r}=await abrir(modo,'sms','phone-input','+34 803 123 456','phone-analyze-btn','#sms-results');
    const sum=r.locator('summary',{hasText:'Comprobar este número'}), link=r.locator('a',{hasText:'Numeración en la CNMC'});
    await sum.focus(); await p.keyboard.press('Shift+Tab'); await p.keyboard.press('Tab');
    ok(`teclado ${modo}: el desplegable recibe el foco`,await sum.evaluate(e=>e===document.activeElement));
    ok(`teclado ${modo}: foco visible`,await sum.evaluate(e=>{const c=getComputedStyle(e);return (c.outlineStyle!=='none'&&parseFloat(c.outlineWidth)>0)||c.boxShadow!=='none';}));
    await p.keyboard.press('Enter'); ok(`teclado ${modo}: Enter despliega`,await link.isVisible());
    await p.keyboard.press('Enter'); ok(`teclado ${modo}: Enter vuelve a plegar`,!await link.isVisible());
    await p.close(); }
  { // v240.1: cobertura coherente en pantalla, historial, resumen, PDF y JSON (se comprueba el contenido)
    const {execFileSync}=await import('child_process'), fs=await import('fs');
    const casos={ sin_cabeceras:['Hola, mira esto https://www.example.com/a',true],
      from_ilegible:['From: ???\nSubject: Hola\n\nMira esto https://www.example.com/a',true],
      remitente_valido:['From: Ana <ana@example.com>\nSubject: Hola\n\nNos vemos.',false],
      grave:['Subject: Aviso\n\nSu cuenta sera bloqueada hoy. Entre en http://paypal.com.verificar-cuenta.example.tk/login y escriba su contrasena',true] };
    for(const [nombre,[texto,falta]] of Object.entries(casos)){
      const {p,r,ext}=await abrir('basico','email','eml-text',texto,'eml-analyze-btn','#email-results');
      const h=await p.evaluate(()=>JSON.parse(localStorage.getItem('vigia_history')||'[]').find(x=>x.kind==='email'));
      ok(`${nombre}: historial ${falta?'parcial':'completo'}`,!!h&&(falta?h.coverage==='partial'&&h.limitations>0:h.coverage==='complete'&&!h.limitations),JSON.stringify(h));
      const dictamen=await r.locator('.verdict.hz').first().innerText();
      ok(`${nombre}: aviso de remitente`,/No hemos podido identificar al remitente/.test(dictamen)===falta,dictamen);
      ok(`${nombre}: sin aviso genérico repetido`,!/Parte del análisis no se pudo completar/.test(dictamen),dictamen);
      if(nombre==='grave') ok('grave: conserva el peligro y su acción',/peligro/i.test(dictamen)&&!/Antes de responder o abrir enlaces, confirma quién/.test(dictamen),dictamen);
      else if(falta) ok(`${nombre}: acción prioritaria`,/confirma quién te escribe por un canal oficial/.test(dictamen),dictamen);
      await r.locator('.vg-compartir').click(); const res=await p.locator('.vg-resumen').innerText(); await p.keyboard.press('Escape');
      ok(`${nombre}: resumen coherente`,/Parcial · local · Cabeceras/.test(res)===falta&&/Completada · local · Cabeceras/.test(res)!==falta,res);
      await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="avanzado"]').click()); // cambio en caliente
      ok(`${nombre}: alcance técnico`,(await p.evaluate(()=>[...document.querySelectorAll('#email-results .assess-panel')].find(x=>/Cabeceras, remitente/.test(x.textContent)).textContent)).includes('parcial ·')===falta);
      for(const fmt of ['json','pdf']) for(const anon of ['1','0']){
        const espera=p.waitForEvent('download',{timeout:15000});
        await p.evaluate(([f,a])=>[...document.querySelectorAll(`#email-results .export-${f}-btn`)].filter(b=>b.closest('.card').parentElement.id==='email-results').find(b=>(b.dataset.anon==='1')===(a==='1')).click(),[fmt,anon]);
        const dlg=p.locator('dialog[open] button'); await p.waitForTimeout(300); if(await dlg.count()) await dlg.last().click();
        const file=await (await espera).path(); let good,t;
        if(fmt==='json'){t=fs.readFileSync(file,'utf8'); const c=JSON.parse(t).assessment.coverage; good=falta?c.state==='partial'&&c.limitations===1&&c.limitation_list[0].id==='email.from_header_unrecognized':c.state==='complete'&&c.limitations===0;}
        else{t=execFileSync('pdftotext',['-layout',file,'-']).toString(); good=/Parcial · local · Cabeceras/.test(t)===falta&&(!falta||/identificar al remitente/.test(t))&&!/\(s\) detectado|abajo/.test(t);}
        ok(`${nombre}: ${fmt} ${anon==="1"?"enmascarado":"completo"}`,good,fmt==="json"?JSON.stringify(JSON.parse(t).assessment.coverage).slice(0,500):t.slice(0,900));
      }
      ok(`${nombre}: sin peticiones externas`,!ext.length); await p.close();
    }
  }
} finally{await b.close();srv.close();}
console.log(`${n} comprobaciones, ${bad} fallos`); process.exit(bad?1:0);
