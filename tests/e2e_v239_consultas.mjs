import {chromium} from 'playwright'; import path from 'path'; import {mkdirSync} from 'fs'; import {tmpdir} from 'os';
import {startServer} from './static-server.mjs';
const out=process.env.OUT||path.join(tmpdir(),'vigia-c'); mkdirSync(out,{recursive:true});
const srv=await startServer(path.resolve(process.argv[2]||'.')), base=`http://127.0.0.1:${srv.address().port}/`;
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{}); let bad=0,n=0; const ok=(c,m)=>{n++;if(!c){bad++;console.log('FAIL '+m);}};
try{ for(const w of [390,1440]){ const p=await b.newPage({viewport:{width:w,height:900},serviceWorkers:'block'}); let externas=0;
 await p.route(u=>!u.href.startsWith(base),r=>{externas++; return r.request().url().includes('cloudflare-dns')?r.fulfill({contentType:'application/dns-json',headers:{'access-control-allow-origin':'*'},body:'{"Status":0,"Answer":[{"type":1,"data":"93.184.216.34"}]}'}):r.abort();});
 await p.goto(base); await p.getByText('Saltar',{exact:true}).click({timeout:3000}).catch(()=>{});
 await p.evaluate(()=>{document.querySelector('.symptom-card[data-route="sms"]').click();document.getElementById('sms-text').value='Aviso de prueba http://banco-seguro.example.top/login';document.getElementById('sms-analyze-btn').click();});
 const res=p.locator('#sms-results .vg-consulta p'); await res.waitFor({state:'attached'});
 ok(/sin consultas externas/.test(await res.textContent())&&externas===0,w+' estado inicial sin peticiones');
 /* Estados simulados sobre el registro real; el recorrido con consentimiento y respuestas queda pendiente. */
 await p.evaluate(()=>{const u=document.querySelector('#sms-results .url-intel-btn').dataset.reportUid;recordExternalCheck(u,'url.dns','completed');recordExternalCheck(u,'url.rdap','failed');});
 await p.waitForTimeout(200); const t=await res.textContent();
 ok(/de \d+ consultas externas respondieron/.test(t),w+' resumen actualizado');
 if(/respondieron/.test(t)){const antes=externas; await p.locator('#sms-results').getByRole('button',{name:'Ver detalles',exact:true}).click();
   const s=p.locator('#sms-results .vg-resp summary'); ok(await s.evaluate(e=>e===document.activeElement),w+' foco'); await s.press('Enter'); await s.press('Enter');
   await p.evaluate(()=>{for(const m of ['avanzado','basico'])document.querySelector(`.mode-switch-btn[data-mode="${m}"]`).click();});
   ok(externas===antes&&(await res.textContent())===t,w+' sin repetir consultas');}
 await p.screenshot({path:`${out}/consultas_${w}.png`,fullPage:true}); await p.close(); }
} finally{await b.close();srv.close();}
console.log(`${n} comprobaciones, ${bad} fallos`); process.exitCode=bad?1:0;
