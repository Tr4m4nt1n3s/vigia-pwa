import {chromium} from 'playwright'; import {mkdirSync} from 'fs'; import {tmpdir} from 'os'; import path from 'path';
import {startServer} from './static-server.mjs';
const out=process.env.OUT||path.join(tmpdir(),'vigia-v239'); mkdirSync(out,{recursive:true});
const srv=await startServer(path.resolve(process.argv[2]||'.')); const url=`http://127.0.0.1:${srv.address().port}/`;
let b,bad=0,n=0; const ok=(c,m)=>{n++; if(!c){bad++;console.log('FAIL '+m);}};
try{ b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{});
 for(const w of [320,390,430,768,1024,1440,1920]) for(const tema of ['claro','oscuro']) for(const modo of ['basico','avanzado']){
  const p=await b.newPage({viewport:{width:w,height:900}}), id=`${modo}_${tema}_${w}`;
  try{ await p.goto(url); await p.getByText('Saltar',{exact:true}).click({timeout:3000}).catch(()=>{});
   await p.evaluate(([m,t])=>{for(const s of [`[data-mode="${m}"]`,`[data-theme="${t}"]`])document.querySelector('.mode-switch-btn'+s).click();document.querySelector('.symptom-card[data-route="sms"]').click();document.getElementById('sms-text').value='Tu cuenta del banco queda bloqueada. Verifica ya en http://banco-seguro.example.top/login';document.getElementById('sms-analyze-btn').click();},[modo,tema]);
   await p.waitForSelector('#sms-results .vg-grid',{timeout:5000});
   const r=await p.evaluate(()=>{const q=s=>document.querySelector('#sms-results '+s);return {over:document.documentElement.scrollWidth>innerWidth,scope:!!q('.vg-scope'),acts:[...document.querySelectorAll(document.body.classList.contains('mode-avanzado')?'#sms-results .vg-informe button':'#sms-results .vg-compartir')].some(e=>e.checkVisibility()),tog:!!q('.vg-acts .result-mode-quick-toggle')};});
   ok(!r.over,id+' desborde'); ok(r.scope,id+' alcance'); ok(r.acts,id+' exportar'); if(modo==='avanzado'){const sel=p.locator('#sms-results .vg-informe select').first(); const op=(await sel.locator('option').allTextContents()).join('|'); if(op!=='Mensaje|Enlace 1 de 1')console.log('opciones='+op); ok(op==='Mensaje|Enlace 1 de 1',id+' objetos del informe'); await sel.selectOption({index:1}); const d=p.waitForEvent('download',{timeout:8000}).then(()=>true,()=>false); await p.locator('#sms-results .vg-informe button').click(); const mas=p.getByRole('button',{name:/Exportar|Descargar|Continuar/}).last(); ok(await d||await mas.isVisible(),id+' exporta');}
   ok(r.tog,id+' cambio de modo');
   const c=await p.evaluate(()=>{const r=document.querySelector('#sms-results');const vis=s=>[...r.querySelectorAll(s)].filter(e=>e.checkVisibility()).length;return {faros:[...r.querySelectorAll('.verdict.hz:not(.hz-mini)')].length,aviso:vis('.vg-aviso'),toggles:vis('.result-mode-quick-toggle'),marca:r.querySelector('mark')?.textContent||'',texto:r.querySelector('.analyzed-subject-value').textContent,plegado:!!r.querySelector('.analyzed-subject-value').closest('details')};});
   ok(c.plegado,id+' original en desplegable'); ok(c.faros===1,id+' un solo faro'); ok(c.aviso===1,id+' aviso del enlace'); ok(c.toggles===1,id+' un solo cambio de modo'); ok(c.marca.startsWith('http'),id+' marca'); ok(c.texto.includes('http://banco-seguro.example.top/login'),id+' texto íntegro');
   if(modo==='basico'){
     await p.evaluate(()=>{window.__s=[];window.__c=[];navigator.share=async a=>{window.__s.push(a.text);throw new DOMException('x','AbortError');};navigator.clipboard.writeText=async t=>{window.__c.push(t);};});
     const abrir=p.locator('#sms-results').getByRole('button',{name:'Compartir resumen'}), dlg=p.getByRole('dialog',{name:'Vista previa del resumen'});
     await abrir.click(); const visto=await dlg.locator('p').first().textContent();
     ok(/No lo abras/.test(visto)&&/Alcance:/.test(visto)&&!/https?:|example/.test(visto),id+' resumen');
     await dlg.getByRole('button',{name:'Cancelar'}).press('Enter'); ok(await abrir.evaluate(e=>e===document.activeElement),id+' foco devuelto');
     ok(await p.evaluate(()=>!__s.length&&!__c.length),id+' cancelar no comparte');
     await abrir.press('Enter'); await dlg.getByRole('button',{name:'Compartir'}).click();
     ok(await p.evaluate(v=>__s[0]===v&&!__c.length,visto),id+' cancelar en el sistema no copia');
     await dlg.getByRole('button',{name:'Copiar'}).click(); ok(await p.evaluate(v=>__c[0]===v,visto),id+' copia explícita');
     await p.keyboard.press('Escape');
   }
   await p.screenshot({path:`${out}/sms_${id}_cerrado.png`,fullPage:true});
   for(const s of await p.locator('summary:visible, .hz-share button:visible').all()) await s.click({timeout:1500}).catch(()=>console.log('no pulsable',id));
   await p.screenshot({path:`${out}/sms_${id}_abierto.png`,fullPage:true});
  }catch(e){ok(false,id+' '+e.message.split('\n')[0]);} finally{await p.close();}
 }
} finally{ await b?.close(); srv.close(); }
console.log(`${n} comprobaciones, ${bad} fallos; capturas en ${out}`); process.exitCode=bad?1:0;
