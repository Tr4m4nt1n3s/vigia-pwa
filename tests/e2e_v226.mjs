// v226 — A02, A03, A04, A08. Entradas sintéticas; no se abre ningún destino.
import { chromium } from 'playwright';
import { startServer } from './static-server.mjs';
import path from 'node:path';
const srv = await startServer(path.resolve(process.argv[2]||'.'));
const b = await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{}); const p = await b.newPage(); const errs=[], outside=[];
p.on('pageerror',e=>errs.push(e.message)); p.on('request',r=>{ if(!/^(http:\/\/127\.0\.0\.1|data:|blob:)/.test(r.url())) outside.push(r.url()); });
await p.goto('http://127.0.0.1:'+srv.address().port+'/'); await p.waitForFunction(()=>typeof extractLinks==='function' && typeof classifyAndAnalyzeQrContent==='function' && typeof analyzeSmsText==='function');
const results = await p.evaluate(async()=>{
  const out = []; const chk=(n,c,x)=>out.push({n,c:!!c,x});
  const run = x => { const r=analyzeSingleUrl(x); return { f:r.findings, ids:r.findings.map(f=>f.id), a:assessFindings(r.findings,'url') }; };
  const high = r => r.f.filter(f=>f.sev==='high').map(f=>f.id);
  // A02
  for(const h of ['bbva.es','www.bbva.es/personas.html','caixabank.es','correos.es','correos.com','amazon.es','google.es','www.bancosantander.es/particulares','sede.agenciatributaria.gob.es','paypal.com'])
    { const r=run('https://'+h); chk('oficial sin acusación: '+h, !high(r).length && !r.ids.includes('url.brand_in_foreign_domain'), high(r)); }
  for(const h of ['bbva.xyz','correos.top','amazon.click','bbva.es.acceso-seguro.tk','correos-paquete.com','paypal-login.s3.amazonaws.com','agenciatributaria-pago.com','correos.es.tramites.top'])
    { const r=run('https://'+h); chk('falso sigue detectado: '+h, r.a.headline>=16, r.ids); }
  chk('infraestructura compartida no es identidad', !isKnownOfficialDomain('x.s3.amazonaws.com','amazon'));
  chk('sin marca.com implícito', !isKnownOfficialDomain('dhl.xyz','dhl') && !isKnownOfficialDomain('agenciatributaria.com','agenciatributaria'));
  chk('marca documentada lleva fuente', Object.values(OFFICIAL_DOMAINS_DOCUMENTED).every(e=>/^https:\/\//.test(e.source)));
  // A03
  const ex = (t,o) => extractLinks(t,o).map(l=>l.url);
  chk('sin protocolo con ruta', ex('Recoge en spoo.me/Correos10.')[0]==='https://spoo.me/Correos10');
  chk('www sin esquema', ex('ve a www.example.com')[0]==='https://www.example.com');
  chk('mixtas sin duplicar', ex('https://a.example.com/x y A.example.com/x y bit.ly/q1w2').length===2, ex('https://a.example.com/x y A.example.com/x y bit.ly/q1w2'));
  for(const t of ['escribe a soporte@correos.es','juan.perez@empresa.com','paquete com.whatsapp.app','adjunto informe.pdf y datos.zip','versión 2.0.1 y 10.5 €','Fin de frase.Otra frase','marca.es es el diario','PRODID:-//ejemplo//ES'])
    chk('no es enlace: '+t, !ex(t).length, ex(t));
  chk('SMS conserva dominio sin ruta', ex('entra: seur.comwwy.xyz',{mode:'sms'}).length===1);
  const mail = (body, type='text/plain') => 'From: a@example.org\nTo: b@example.org\nSubject: aviso\nMIME-Version: 1.0\nContent-Type: '+type+'; charset=utf-8\n\n'+body;
  const occ = src => { const h=parseAllHeaders(src); const t=parseMimeTree(h.headers,h.bodyText); return t; };
  const enl = src => { const x=extractEmailUrlsFromText(src); return x; };
  chk('correo texto: enlace sin esquema', enl('Pague en spoo.me/Correos10 hoy')[0]==='https://spoo.me/Correos10');
  chk('correo HTML: texto visible sin esquema', extractEmailUrlsFromHtml('<p>Visite <b>spoo.me/Correos10</b></p>').includes('https://spoo.me/Correos10'));
  const anchor = extractEmailUrlsFromHtml('<a href="https://example.com/a">www.otro.example/b</a><img src="https://img.example.com/i.png">');
  chk('correo HTML: el texto de un enlace no crea otro destino', anchor.length===2 && !anchor.some(u=>u.includes('otro.example')), anchor);
  // QR
  const qr = t => classifyAndAnalyzeQrContent(t);
  const qrHas = (t,id) => qr(t).findings.some(f=>f.id===id);
  for(const [n,t] of [['vCard','BEGIN:VCARD\nVERSION:3.0\nFN:Ana\nURL:spoo.me/Correos10\nEND:VCARD'],['MECARD','MECARD:N:Ana;URL:spoo.me/Correos10;;'],
      ['evento','BEGIN:VEVENT\nSUMMARY:Cita\nDESCRIPTION:Confirma en spoo.me/Correos10\nEND:VEVENT']]) chk('QR '+n+' sin esquema: destino oculto', qrHas(t,'url.destination_unknown'), qr(t).findings.map(f=>f.id));
  chk('QR vCard normal: sin opacidad', !qrHas('BEGIN:VCARD\nVERSION:3.0\nFN:Ana\nEMAIL:ana@example.org\nURL:https://example.org\nEND:VCARD','url.destination_unknown'));
  // A04
  const safe='https://eur01.safelinks.protection.outlook.com/?url=';
  for(const [n,u] of [['urldefense inválido','https://urldefense.com/v3/a?url=NO_VALID'],['safelinks raíz inválido',safe+'NO_VALID'],['sin parámetro','https://urldefense.com/v3/abc'],['esquema no web',safe+'javascript%3Aalert(1)']])
    { const r=run(u); chk(n+': destino desconocido', r.ids.includes('url.destination_unknown') && r.a.status==='indeterminate', r.ids); }
  for(const [n,u] of [['safelinks',safe+encodeURIComponent('https://example.com/a')],['urldefense v3','https://urldefense.com/v3/__https://example.com/a__;!!x$'],['proofpoint v2','https://urldefense.proofpoint.com/v2/url?u=https-3A__example.com_a&d=x']])
    { const r=run(u); chk(n+': destino legible', r.ids.includes('url.redirector_target') && !r.ids.includes('url.destination_unknown'), r.ids); }
  chk('redirector hacia acortador', run(safe+encodeURIComponent('https://bit.ly/abc12')).ids.includes('url.destination_unknown'));
  chk('redirector hacia falso: amenaza', run(safe+encodeURIComponent('https://paypal-login.tk/verify')).a.headline>=35);
  const two = ['https://qz.ly/aB3kd9','https://bit.ly/3xYz'].map(u=>analyzeSingleUrl(u));
  const c = correlateLinkContext(two,'urgente pague la tasa').find(f=>f.id==='url.destination_unknown');
  chk('gana la evidencia fuerte, no la primera', c && c.evidence.kind==='generic' && c.evidence.hosts.length===2, c);
  // A08
  for(const u of ['https://example.com/apple-pie','https://example.com/ups','https://example.com/x']) chk('mención neutra no puntúa: '+u, run(u).a.headline===0, run(u).ids);
  chk('marca en ruta con contexto sí puntúa', run('https://example.com/paypal/login').a.headline>0);
  const sms = t => { const r=analyzeSmsText('',t); return { f:r.findings, a:assessFindings(r.findings,'sms') }; };
  const calm = sms('Mira las fotos https://example.com/album');
  chk('SMS con enlace neutro: 0 puntos', calm.a.headline===0, calm.f.filter(f=>f.sev!=='ok').map(f=>f.title));
  const short = sms('Mira las fotos bit.ly/3xYz');
  chk('SMS neutro acortado: no concluyente sin sumar amenaza', short.a.headline<35 && short.a.status==='indeterminate' && short.a.destination==='unknown', short.a.headline);
  const lure = sms('Correos: urgente, pague la tasa en spoo.me/Correos10');
  chk('SMS señuelo: peligro y destino desconocido', lure.a.headline>=35 && lure.a.destination==='unknown', lure.a.headline);
  chk('SMS presión con enlace: se conserva el peso', sms('Urgente: pague hoy en https://example.com/p').a.headline>0);
  for(const mode of ['sencillo','avanzado']){
    setResultMode(mode);
    const r=analyzeSingleUrl('https://qz.ly/aB3kd9'), d=document.createElement('div'); d.innerHTML=renderVerdict(0,'','url',r.findings);
    const banner=d.querySelector('.verdict.hz.hz-parcial');
    const title=banner?.querySelector('.verdict-headline');
    chk(mode+': destino oculto, titular no concluyente en ámbar y paisaje parcial',
      title && /no es concluyente.*destino oculto/i.test(title.textContent)
      && title.style.color.trim()==='var(--warn)' && !d.querySelector('.ring')
      && !/No vemos señales/i.test(d.textContent), d.textContent);
  }
  chk('historial no lo presenta como tranquilo', historyVerdict({score:0,unresolved:true}).label==='No concluyente' && historyVerdict({score:0,coverage:'complete'}).label!=='No concluyente' && historyVerdict({score:0}).label==='No concluyente' && historyVerdict({score:0}).presentation.coverage==='unknown');   // v233: un registro antiguo sin cobertura registrada ya no se da por completo (antes: label!=='No concluyente')
  chk('historial conserva peligro', historyVerdict({score:80,unresolved:true}).label!=='No concluyente');
  return out;
});
// Formularios reales: correo y SMS, con historial.
await p.evaluate(()=>{ localStorage.removeItem('vigia_history'); localStorage.setItem('vigia_private_mode','0'); setResultMode('avanzado'); });
const ui = async (box, btn, value, out) => { await p.evaluate(([box,btn,value])=>{ document.getElementById(box).value=value; document.getElementById(btn).click(); }, [box,btn,value]);
  await p.waitForFunction(o=>document.querySelector('#'+o+' .verdict'), out, { timeout:15000 }); return p.evaluate(o=>document.getElementById(o).textContent, out); };
const mailText = await ui('eml-text','eml-analyze-btn','From: a@example.org\nTo: b@example.org\nSubject: paquete\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n\nRecoge tu envio en spoo.me/Correos10','email-results');
results.push({ n:'formulario de correo: enlace sin esquema, no concluyente', c:/destino oculto/.test(mailText) });
const smsText = await ui('sms-text','sms-analyze-btn','Mira las fotos bit.ly/3xYz','sms-results');
results.push({ n:'formulario de SMS: acortado neutro, no concluyente', c:/destino oculto/.test(smsText) });
const hist = await p.evaluate(()=>JSON.parse(localStorage.getItem('vigia_history')||'[]').map(h=>[h.kind, !!h.unresolved]));
results.push({ n:'historial guarda el destino sin comprobar', c:['sms','email'].every(k=>hist.some(h=>h[0]===k)) && hist.every(h=>h[1]), x:hist });
let fail=0; for(const r of results){ console.log((r.c?'PASS ':'FAIL ')+r.n+(r.c||r.x===undefined?'':' '+JSON.stringify(r.x))); if(!r.c) fail++; }
if(errs.length || outside.length){ console.log('FAIL errores o peticiones externas', errs, outside); fail++; }
console.log(results.length+' casos, '+fail+' fallos'); await b.close(); srv.close?.(); process.exit(fail?1:0);
