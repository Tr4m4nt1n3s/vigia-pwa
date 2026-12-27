import {chromium} from 'playwright';
import {startServer} from './static-server.mjs';
import path from 'node:path';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync,mkdirSync} from 'node:fs';
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/';
const out=process.env.OUT||'/tmp/vigia-invalid';mkdirSync(out,{recursive:true});
const b=await chromium.launch({executablePath:process.env.CHROME});
try{
 const p=await b.newPage({viewport:{width:390,height:900},serviceWorkers:'block'});
 p.setDefaultTimeout(10000);
 const errors=[],external=[];
 p.on('pageerror',e=>errors.push(e.message));
 await p.route(u=>!u.href.startsWith(base),r=>{external.push(r.request().url());return r.abort()});
 await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1')});
 await p.goto(base+'#url');
 const mode=m=>p.evaluate(m=>document.querySelector('.mode-switch-btn[data-mode="'+m+'"]').click(),m);
 const run=async text=>{await p.fill('#url-input',text);await p.click('#url-analyze-btn')};
 const bad='esto no es una direccion', root=p.locator('#url-results');
 await mode('basico');
 for(const text of [bad,'https://mal ejemplo.org','https://mal%20ejemplo.org','https://a\tb.example/x']){
   await run(text);await root.locator('.vg-invalid').waitFor();
   assert(!/100|entropía|riesgo medio/i.test(await root.innerText()));
   assert.equal(await root.locator('.vg-informe:visible,.url-intel-btn').count(),0);
 }
 for(const text of ['https://uno.example/mi documento','  uno.example/?a=texto con espacios  ','https://dos.example/#dos palabras']){
   await run(text);await root.locator('.verdict').first().waitFor();
 }
 console.log('PASS 4 entradas rechazadas y 3 direcciones válidas en Sencillo');
 await mode('avanzado');
 for(const lote of [false,true]){
   await run(lote?['https://uno.example/a',bad,'https://dos.example/b'].join('\n'):bad);
   const inv=root.locator(':scope > .vg-invalid');await inv.waitFor();
   assert.equal(await root.locator(':scope > .card').count(),lote?3:1);
   const sel=root.locator('.vg-informe:visible');await sel.waitFor();
   await inv.screenshot({path:out+'/entrada-'+Number(lote)+'.png'});
   const obj=sel.locator('select').first(),fmt=sel.locator('select').last();
   if(lote)assert.match(await obj.locator('option').nth(2).innerText(),/Dirección 2 · Sin analizar/);
   for(const idx of lote?[2,0]:[0])for(const j of [0,1,2,3]){
     await obj.selectOption({index:idx});await fmt.selectOption({index:j});
     const [dl]=await Promise.all([p.waitForEvent('download'),sel.locator('button').press('Enter')]);
     const f=out+'/'+(lote?'lote':'sola')+idx+'-'+j+(j<2?'.pdf':'.json');await dl.saveAs(f);
     const multi=lote&&idx===0;
     if(j<2){
       const txt=execFileSync('pdftotext',['-layout',f,'-'],{encoding:'utf8'});
       const pag=txt.split('\f').filter(t=>t.includes('No se pudo analizar'));
       assert.equal(pag.length,1);assert.match(pag[0],/Sin puntuación/);assert.doesNotMatch(pag[0],/\/100|Completada|entropía|esto no es/i);
       if(multi)assert(txt.includes('uno.example')&&txt.includes('dos.example'));
     }else{
       const all=JSON.parse(readFileSync(f,'utf8')),item=multi?all.reports[1]:all;
       if(multi)assert.equal(all.reports.length,3);
       assert.equal(item.report.score.value,null);assert.equal(item.assessment.status,'not_analyzed');
       assert.deepEqual(item.iocs,[]);assert(!JSON.stringify(item).includes(bad));
     }
     console.log('PASS',path.basename(f));
   }
 }
 assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
}finally{await b.close();srv.close()}
