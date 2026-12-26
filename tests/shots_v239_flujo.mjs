import {chromium} from 'playwright'; import {spawn} from 'child_process'; import {mkdirSync} from 'fs';
const out=process.env.OUT||'capturas'; mkdirSync(out,{recursive:true});
const srv=spawn('python3',['-m','http.server','8240'],{stdio:'ignore'}); let bad=0,b;
try{ await new Promise(r=>setTimeout(r,1200)); b=await chromium.launch();
 for(const w of [390,1440]) for(const tema of ['claro','oscuro']) for(const modo of ['Sencillo','Técnico']){
  const p=await b.newPage({viewport:{width:w,height:900},colorScheme:tema==='oscuro'?'dark':'light'});
  try{ await p.goto('http://localhost:8240/'); await p.getByText('Saltar',{exact:true}).click({timeout:3000}).catch(()=>{});
  await p.evaluate(([m,t])=>{document.querySelector(`.mode-switch-btn[data-mode="${m}"]`).click();document.querySelector(`.mode-switch-btn[data-theme="${t}"]`).click();},[modo==='Técnico'?'avanzado':'basico',tema]);
  await p.evaluate(()=>document.querySelector('.symptom-card[data-route="sms"]').click());
  await p.evaluate(()=>{document.getElementById('sms-text').value='Tu cuenta del banco queda bloqueada. Verifica ya en http://banco-seguro.example.top/login';document.getElementById('sms-analyze-btn').click();});
  await p.waitForSelector('#sms-results .vg-grid',{timeout:5000});
  const over=await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth); if(over){bad++;console.log('desborde',w,modo);}
  await p.screenshot({path:`${out}/flujo_sms_${modo}_${tema}_${w}.png`,fullPage:true});
  }catch(e){bad++;console.log(modo,w,e.message.slice(0,160));} await p.close(); }
} finally{ await b?.close(); srv.kill(); }
console.log('fallos',bad); process.exitCode=bad?1:0;
