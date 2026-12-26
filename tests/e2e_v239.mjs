import {chromium} from 'playwright';
import {spawn} from 'child_process';
import {mkdirSync} from 'fs';
const srv=spawn('python3',['-m','http.server','8239'],{stdio:'ignore'});
await new Promise(r=>setTimeout(r,1200));
const b=await chromium.launch(); let bad=0; mkdirSync('/home/claude/capturas',{recursive:true});
for(const w of [320,390,1440]) for(const dark of [false,true]) for(const tec of [false,true]){
  const p=await b.newPage({viewport:{width:w,height:900}});
  await p.goto('http://localhost:8239/'); await p.waitForTimeout(500);
  const r=await p.evaluate(([dark,tec])=>{
    document.body.classList.toggle('theme-dark',dark);
    document.body.classList.toggle('mode-avanzado',tec); document.body.classList.toggle('mode-basico',!tec);
    const F={id:'x',sev:'low',title:'Dato ficticio'};
    const cases={despejado:[0,null],precaucion:[16,null],peligro:[70,null],parcial:[0,[{id:'url.destination_unknown',sev:'low',title:'Destino oculto'}]],'sin-datos':[0,[]]};
    const d=document.createElement('div'); d.style.cssText='max-width:960px;margin:auto;padding:8px;background:var(--ink)';
    d.innerHTML=Object.values(cases).map(([s,f])=>renderVerdict(s,'','url',f)).join('<br>');
    document.body.replaceChildren(d);
    return {got:[...d.querySelectorAll('.hz')].map(e=>e.className.split('hz-')[1]),want:Object.keys(cases),over:document.documentElement.scrollWidth>innerWidth};
  },[dark,tec]);
  const id=`v239_${tec?'tecnico':'sencillo'}_${dark?'oscuro':'claro'}_${w}`;
  if(String(r.got)!==String(r.want)||r.over){bad++;console.log(id,r);}
  await p.screenshot({path:`/home/claude/capturas/${id}.png`,fullPage:true}); await p.close();
}
await b.close(); srv.kill(); console.log('fallos',bad); process.exit(bad?1:0);
