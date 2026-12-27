import {chromium} from 'playwright';
import {startServer} from './static-server.mjs';
import assert from 'node:assert/strict';
import {mkdirSync,readFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import path from 'node:path';
const out=process.env.OUT||'/tmp/vigia-mixto';mkdirSync(out,{recursive:true});
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/';
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{});
try {
 const p=await b.newPage({viewport:{width:1440,height:950},serviceWorkers:'block'});p.setDefaultTimeout(20000);
 const errors=[],requests=[];p.on('pageerror',e=>errors.push(e.message));
 let pausa=true,soltar;const espera=new Promise(r=>soltar=r);
 await p.route(u=>!u.href.startsWith(base),async r=>{
   const u=new URL(r.request().url());requests.push(u.hostname);
   if(u.hostname==='rdap.org'&&pausa)await espera;
   if(u.hostname!=='cloudflare-dns.com')return r.abort();
   const Answer=u.searchParams.get('type')==='A' && u.searchParams.get('name')==='uno.example.com'?[{type:1,data:'93.184.216.34'}]:[];
   return r.fulfill({contentType:'application/dns-json',headers:{'access-control-allow-origin':'*'},body:JSON.stringify({Status:0,Answer})});
 });
 await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_done','1');localStorage.setItem('vigia_onboarding_seen','1');localStorage.setItem('vigia_result_mode','avanzado')});
 await p.goto(base+'#url');
 await p.evaluate(()=>document.querySelector('.mode-switch-btn[data-mode="avanzado"]').click());
 await p.fill('#url-input','https://uno.example.com/go?url=https%3A%2F%2Fdestino.example%2Fprueba\nhttps://dos.example.org/segunda');
 await p.click('#url-analyze-btn');
 const root=p.locator('#url-results'),btn=root.locator('.url-intel-btn'),perm=p.getByText('Permitir solo esta consulta',{exact:true});
 for(const summary of await root.locator('.vg-red > summary').all())await summary.press('Enter');
 await btn.first().waitFor();
 assert.equal(await btn.count(),2);
 assert.match(await root.textContent(),/Análisis de la URL anidada/);
 const fin=()=>p.waitForFunction(()=>!document.querySelector('#url-results .url-intel-btn[aria-busy=true]'));
 await btn.first().click();await perm.waitFor();await p.keyboard.press('Escape');await fin();
 assert.equal(requests.length,0);console.log('PASS denegar una vez sin peticiones');
 await btn.first().click();
 const rdap=p.waitForRequest(r=>r.url().startsWith('https://rdap.org/'));
 await perm.click();await rdap;
 assert(requests.includes('ipapi.co'));
 await root.getByRole('button',{name:'Cancelar esta consulta'}).click();pausa=false;soltar();await fin();
 const estado=root.locator('.vg-consulta p');
 assert.match(await estado.first().textContent(),/cancelada tras iniciar/i);
 assert.equal(await perm.isVisible(),false);console.log('PASS reintento y cancelación tras DNS mientras RDAP sigue pendiente');
 for(let i=0;i<2;i++){await btn.nth(i).click();await perm.click();await fin()}
 console.log(await estado.allTextContents());
 assert.match(await estado.first().textContent(),/1 de 3/);assert.match(await estado.nth(1).textContent(),/1 de 2/);
 assert.equal(await root.locator('.vg-lote select').first().locator('option').count(),3);
 for(let i=0;i<2;i++){
   await root.locator('.vg-consulta button').nth(i).click();
   const t=root.locator('.vg-servicios').nth(i);assert.equal(await t.locator('thead th').count(),4);
   assert.equal(await t.locator('tbody tr').count(),3);
   await t.screenshot({path:path.join(out,'tabla-'+i+'.png')});
 }
 const fmt=root.locator('.vg-lote select').nth(1);
 for(const [j,ext] of [[2,'json'],[0,'pdf']]){
   await fmt.selectOption({index:j});const [dl]=await Promise.all([p.waitForEvent('download'),root.locator('.vg-lote button').press('Enter')]);
   const f=path.join(out,'mixto.'+ext);await dl.saveAs(f);
   if(ext==='json'){
     const reports=JSON.parse(readFileSync(f,'utf8')).reports;
     assert.deepEqual(reports.map(r=>new URL(r.report.subject).hostname),['uno.example.com','dos.example.org']);
     assert.deepEqual(reports.map(r=>r.assessment.coverage.checks.find(c=>c.id==='url.ipgeo').state),['failed','not_applicable']);
   }else{
     const txt=execFileSync('pdftotext',['-layout',f,'-'],{encoding:'utf8'});
     assert.equal((txt.match(/Objeto analizado:/g)||[]).length,2);
     assert.match(txt,/Fallida · externa · Organización de la IP[\s\S]+No aplicable · externa · Organización de la IP/);
   }
   console.log('PASS lote con URL anidada y coberturas distintas',ext);
 }
 assert.deepEqual(errors,[]);
}finally{await b.close();srv.close()}
