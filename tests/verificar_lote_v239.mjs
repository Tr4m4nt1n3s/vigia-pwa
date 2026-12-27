import {chromium} from 'playwright';
import {startServer} from './static-server.mjs';
import path from 'node:path';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync,mkdirSync} from 'node:fs';
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/';
const out=process.env.OUT||'/tmp/vigia-lotes';mkdirSync(out,{recursive:true});
const b=await chromium.launch({executablePath:process.env.CHROME});
try{
for(const tipo of ['lote','url','email','archivos','doc','archive']){
 const p=await b.newPage({viewport:{width:1440,height:950},serviceWorkers:'block'});p.setDefaultTimeout(15000);
 const archivo=({archivos:'image',doc:'doc',archive:'archive'})[tipo]; const route=archivo?'archivos':tipo==='lote'?'url':tipo,errors=[];
 await p.route(u=>!u.href.startsWith(base),r=>r.abort());
 p.on('pageerror',e=>errors.push(e.message));p.on('dialog',async d=>{console.log(d.message());await d.dismiss()});
 await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1');localStorage.setItem('vigia_result_mode','avanzado')});
 await p.goto(base+'#'+(archivo?'archivos/'+archivo:route));
 await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="avanzado"]').click());
 const uno='https://uno.example/PATHUNO?ref=UNO123',dos='https://dos.example/PATHDOS?ref=DOS456';
 if(route==='url'){await p.fill('#url-input',tipo==='lote'?[uno,dos,uno].join('\n'):uno);await p.click('#url-analyze-btn')}
 if(route==='email'){await p.locator('#eml-text').evaluate(t=>{if(t.closest('details')) t.closest('details').open=true});await p.fill('#eml-text','From: Ana <ana@example.org>\nTo: Bea <bea@example.org>\nSubject: Prueba\n\nConsulta '+uno);await p.click('#eml-analyze-btn')}
 if(tipo==='archivos'){await p.setInputFiles('#image-file',{name:'MARCAOCULTA.png',mimeType:'image/png',buffer:await p.screenshot()});await p.click('#image-analyze-btn')}
 if(tipo==='doc'||tipo==='archive'){
   const doc=tipo==='doc';
   await p.setInputFiles('#'+tipo+'-file',{name:'MARCAOCULTA.'+(doc?'pdf':'zip'),mimeType:doc?'application/pdf':'application/zip',buffer:doc?readFileSync(out+'/url-normal.pdf'):Buffer.from('UEsDBBQAAAAAANwDm12ujg4ODgAAAA4AAAAfAAAAQ0FSUEVUQU9DVUxUQS9JTlRFUk5PT0NVTFRPLnBkZiVQREYtMS40CiUlRU9GUEsDBBQAAAAAANwDm12I+aBvBAAAAAQAAAAfAAAAQ0FSUEVUQU9DVUxUQS9JTlRFUk5PT0NVTFRPLnR4dGhvbGFQSwECFAMUAAAAAADcA5tdro4ODg4AAAAOAAAAHwAAAAAAAAAAAAAAgAEAAAAAQ0FSUEVUQU9DVUxUQS9JTlRFUk5PT0NVTFRPLnBkZlBLAQIUAxQAAAAAANwDm12I+aBvBAAAAAQAAAAfAAAAAAAAAAAAAACAAUsAAABDQVJQRVRBT0NVTFRBL0lOVEVSTk9PQ1VMVE8udHh0UEsFBgAAAAACAAIAmgAAAIwAAAAAAA==','base64')});
   await p.click('#'+tipo+'-analyze-btn');
 }
 const root=p.locator('#'+route+'-results');

 const selector=root.locator('.vg-informe:visible');
 await selector.first().waitFor();
 assert.equal(await selector.count(),1);
 const obj=selector.locator('select').nth(0),fmt=selector.locator('select').nth(1);
 const labels=await obj.locator('option').allTextContents();
 console.log(tipo,labels);
 assert.equal(labels.length,({lote:4,url:1,email:2,archivos:1,doc:1,archive:1})[tipo]);
 assert.equal(await root.locator('[data-uids]:visible').count(),0);
 if(tipo==='lote'){
   await p.setViewportSize({width:390,height:900});
   await p.evaluate(()=>document.fonts.ready);
   assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'desborde en lote');
   await selector.screenshot({path:out+'/selector-movil.png'});
   await p.setViewportSize({width:1440,height:950});
 }
 await selector.screenshot({path:out+'/'+tipo+'-selector.png'});
 const descargar=async(i,j,nombre,ext)=>{
   await obj.selectOption({index:i});await fmt.selectOption({index:j});
   const [dl]=await Promise.all([p.waitForEvent('download',{timeout:20000}),selector.locator('button').press('Enter')]);
   const f=path.join(out,nombre+'.'+ext);await dl.saveAs(f);
   const texto=ext==='json'?readFileSync(f,'utf8'):execFileSync('pdftotext',['-layout',f,'-'],{encoding:'utf8'});
   assert(texto.length>100);
   return texto;
 };
 if(tipo==='lote'){
   for(const [j,ext,anon] of [[0,'pdf',true],[1,'pdf',false],[2,'json',true],[3,'json',false]]){
    const t=await descargar(0,j,'lote-'+(anon?'anon':'normal'),ext);
    const sujetos=ext==='json'?JSON.parse(t).reports.map(r=>r.report.subject):t.split('\n').filter(l=>l.includes('Objeto analizado:')).map(l=>l.split('Objeto analizado:')[1].trim());
    assert.deepEqual(sujetos.map(u=>new URL(u).hostname),['uno.example','dos.example','uno.example']);
    for(const marca of ['PATHUNO','PATHDOS','UNO123','DOS456'])assert.equal(t.includes(marca),!anon);
    console.log('PASS',tipo,ext,anon?'enmascarado':'normal',sujetos.length);
   }
   const individual=JSON.parse(await descargar(2,2,'solo-segundo','json'));
   assert.equal(new URL(individual.report.subject).hostname,'dos.example');
   assert.equal(individual.anonymized,true);
   await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="basico"]').click());
   assert.equal(await selector.count(),0);
   assert.equal(await root.locator('[data-uids]:visible').count(),0);
   console.log('PASS segundo objeto y cambio de modo');
 }else{
   for(const j of [0,1]){
     const pdf=await descargar(0,j,tipo+(j?'-normal':'-anon'),'pdf');
     assert(pdf.toLowerCase().includes('informe de análisis'));
     if(tipo==='archive'&&!j)assert.doesNotMatch(pdf,/INTERNOOCULTO|CARPETAOCULTA/);
     if(archivo)assert.equal(pdf.includes('MARCAOCULTA'),j===1);
     if(tipo==='url')assert.equal(pdf.includes('PATHUNO'),j===1);
     console.log('PASS PDF',tipo,j?'normal':'enmascarado');
   }
   const info=JSON.parse(await descargar(0,2,tipo+'-anon','json'));
   console.log('PASS',tipo,info.report.kind,info.report.title);
   assert.equal(info.anonymized,true);
   assert(info.report.kind);
   if(archivo)assert(!JSON.stringify(info).includes('MARCAOCULTA'));
   if(tipo==='archive'){
     assert.doesNotMatch(JSON.stringify(info),/INTERNOOCULTO|CARPETAOCULTA/);
     const completo=await descargar(0,3,'archive-normal','json');
     assert.match(completo,/INTERNOOCULTO/);
     console.log('PASS nombres internos del ZIP enmascarados en PDF y JSON y presentes en JSON completo');
   }
   if(tipo==='email'){
     assert.equal(info.assessment.coverage.checks.find(c=>c.id==='email.links')?.state,'completed');
     console.log('PASS correo con enlace, cobertura completada en informe');
     const url=JSON.parse(await descargar(1,2,'enlace-correo','json'));
     assert.equal(url.report.kind,'url');assert.equal(new URL(url.report.subject).hostname,'uno.example');
   }
 }
 assert.deepEqual(errors,[]);await p.close();
}
}finally{await b.close();srv.close()}
