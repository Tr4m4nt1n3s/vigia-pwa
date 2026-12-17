import { chromium } from 'playwright';
import { startServer } from './static-server.mjs';
import path from 'node:path';
const srv = await startServer(path.resolve(process.argv[2]||'.'));
const b = await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{}); const p = await b.newPage(); const errs=[]; p.on('pageerror',e=>errs.push(e.message));
await p.goto('http://127.0.0.1:'+srv.address().port+'/'); await p.waitForFunction(()=>typeof correlateLinkContext==='function');
const r = await p.evaluate(()=>{
  const url = x => { const r=analyzeSingleUrl(x), a=assessFindings(r.findings,'url'); const d=document.createElement('div'); d.innerHTML=renderVerdict(a.headline,'','url',r.findings);
    return { ids:r.findings.map(f=>f.id), score:a.headline, hidden:/destino oculto/.test(d.textContent) }; };
  const sms = t => { const u=(t.match(/\S+\.\S+\/\S+/g)||[]).map(x=>x.startsWith('http')?x:'https://'+x); return correlateLinkContext(u.map(x=>analyzeSingleUrl(x)),t).map(f=>f.id); };
  return { sn:url('https://snip.ly/Santanderparticulares'), sp:url('https://spoo.me/Correos10'), bare:url('spoo.me/Correos10'), bit:url('https://bit.ly/3xYz'),
    unk:url('https://qz.ly/aB3kd9'), ok:url('https://www.santander.es/particulares'), sub:url('https://notbit.ly.example.com/a'), fake:url('https://xsnip.ly.com/a'),
    lure:sms('Correos: urgente, pague la tasa en spoo.me/Correos10'), calm:sms('Mira las fotos https://bit.ly/3xYz') };
});
const h=(k,i)=>r[k].ids.includes(i); let fail=0;
const chk=(n,c)=>{ console.log((c?'PASS ':'FAIL ')+n); if(!c) fail++; };
for(const k of ['sn','sp','bare']) chk(k+' opaco, con marca, sin verde', h(k,'url.destination_unknown')&&h(k,'url.brand_mention_path')&&r[k].score>0&&r[k].hidden);
chk('acortador conocido', h('bit','url.known_shortener')&&r.bit.hidden);
chk('desconocido: limitación', h('unk','url.destination_unknown')&&!h('unk','url.known_shortener')&&r.unk.hidden);
for(const k of ['ok','sub','fake']) chk(k+' sin falso acortador', !h(k,'url.destination_unknown')&&!h(k,'url.known_shortener'));
chk('SMS con señuelo', r.lure.includes('link.hidden_destination_lure')); chk('SMS neutro', !r.calm.includes('link.hidden_destination_lure'));
chk('sin errores de página', !errs.length);
console.log(JSON.stringify({sn:r.sn.score,bit:r.bit.score,errs}));
await b.close(); srv.close?.(); process.exit(fail?1:0);
