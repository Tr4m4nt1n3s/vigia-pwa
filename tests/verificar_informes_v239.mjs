// Ejecutar por separado con OUT en un directorio temporal y pdftotext instalado.
import {readFileSync,mkdirSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {tmpdir} from 'node:os';
const destino=process.env.OUT||path.join(tmpdir(),'vigia-informes-v239');
mkdirSync(destino,{recursive:true});
import {chromium} from 'playwright';
import {startServer} from './static-server.mjs';
import assert from 'node:assert/strict';
import path from 'node:path';
const srv=await startServer(path.resolve(process.argv[2]||'.'));
const base='http://127.0.0.1:'+srv.address().port+'/';
let browser;
try {
  browser=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{});
  for(const tipo of ['parcial','sinip','bloqueo']){
    const p=await browser.newPage({viewport:{width:1440,height:900},serviceWorkers:'block'});
    try {
      p.setDefaultTimeout(12000);
      const requests=[],errors=[];
      p.on('pageerror',e=>errors.push(e.message));
      await p.route(u=>!u.href.startsWith(base),route=>{
        const req=route.request(),u=new URL(req.url());
        requests.push({host:u.hostname,op:'op' in req.headers()});
        if(u.hostname!=='cloudflare-dns.com')return route.abort();
        const Answer=tipo!=='sinip'&&u.searchParams.get('type')==='A'?[{type:1,data:'93.184.216.34'}]:[];
        return route.fulfill({contentType:'application/dns-json',headers:{'access-control-allow-origin':'*'},body:JSON.stringify({Status:0,Answer})});
      });
      await p.addInitScript(()=>{localStorage.setItem("vigia_onboarding_done","1");localStorage.setItem("vigia_onboarding_seen","1")});
      const analizar=async()=>{await p.goto(base);
      await p.evaluate(()=>{
        document.querySelector('.symptom-card[data-route="sms"]').click();
        document.getElementById('sms-text').value='Aviso de prueba http://banco-seguro.example.top/login/PRUEBARUTA789?ref=MARCADOR123';
        document.getElementById('sms-analyze-btn').click();
      });
      const root=p.locator('#sms-results'), status=root.locator('.vg-consulta p'),btn=root.locator('.url-intel-btn');
      await status.waitFor({state:'attached'});
      await btn.evaluate(t=>{
        document.querySelector('.mode-switch-btn[data-mode="avanzado"]').click();
        for(let d=t.closest('details');d;d=d.parentElement.closest('details'))d.open=true;
      });
      return {btn,root,status}};
      const {btn,root,status}=await analizar();
      await btn.click();
      const permiso=p.getByText('Permitir solo esta consulta',{exact:true});
      await permiso.waitFor();
      assert.equal(requests.length,0);
      if(tipo==='bloqueo')await p.getByText('Bloquear este servicio',{exact:true}).click();else await permiso.click();
      await p.waitForFunction(()=>!document.querySelector('#sms-results .url-intel-btn').hasAttribute('aria-busy'));
      assert.equal(await permiso.isVisible(),false);
      const resumen=await status.textContent();

      console.log(tipo,resumen);
      if(tipo==='bloqueo'){
        await p.reload();
        const segundo=await analizar();await segundo.btn.click();
        await p.waitForFunction(()=>!document.querySelector('#sms-results .url-intel-btn').hasAttribute('aria-busy'));
        assert.equal(await permiso.isVisible(),false);assert.equal(requests.length,0);
        console.log('PASS bloqueo tras recargar');continue;
      }
      if(tipo==='sinip'){
        assert.match(resumen,/1 de 2 .*Organización de la IP: no aplicable/i);
        assert(!requests.some(r=>r.host==='ipapi.co'));
      }else assert.match(resumen,/1 de 3/);
      const uid=await btn.getAttribute('data-report-uid');
      console.log(await btn.evaluate(b=>assessFindings(reportStore[b.dataset.reportUid].findings,'url').coverage.checks.map(x=>[x.id,x.state])));
      p.on('dialog',async d=>{console.log('DIALOG',d.message());await d.dismiss()});
      for(const fmt of ['json','pdf']) for(const anon of [false,true]){
        const ctrl=p.locator('.export-'+fmt+'-btn[data-uid="'+uid+'"]'+(anon?'[data-anon="1"]':':not([data-anon])'));
        const sel=root.locator('.vg-informe select'), nombre=(await ctrl.textContent()).trim();
        console.log('ESTADO',await p.evaluate(()=>JSON.stringify({m:document.body.className,n:document.querySelectorAll('#sms-results .vg-informe').length,v:[...document.querySelectorAll('#sms-results .vg-informe select')].map(e=>e.checkVisibility())})));await sel.nth(0).selectOption({label:'Enlace 1 de 1'}); const i=await ctrl.evaluate(b=>[...b.closest('.card').querySelectorAll('.export-pdf-btn,.export-json-btn')].indexOf(b)); assert(i>=0,'formato ausente '+nombre); await sel.nth(1).selectOption(String(i));
        const [dl]=await Promise.all([p.waitForEvent('download',{timeout:10000}),root.locator('.vg-informe button').click()]);
        const archivo=path.join(destino,tipo+(anon?'-anon':'-normal')+'.'+fmt);
        await dl.saveAs(archivo);
        const texto=fmt==='pdf'?execFileSync('pdftotext',['-layout',archivo,'-'],{encoding:'utf8'}):readFileSync(archivo,'utf8');
        for(const v of ['PRUEBARUTA789','MARCADOR123'])assert.equal(texto.includes(v),!anon);
        if(fmt==='json'){
          const json=JSON.parse(texto);
          assert.equal(json.anonymized,anon);
          const estados=Object.fromEntries(json.assessment.coverage.checks.map(x=>[x.id,x.state]));
          assert.equal(estados['url.dns'],'completed');
          assert.equal(estados['url.rdap'],'failed');
          assert.equal(estados['url.ipgeo'],tipo==='sinip'?'not_applicable':'failed');
        }else{
          assert(texto.includes('Completada · externa · Resolución DNS'));
          assert(texto.includes('Fallida · externa · RDAP / WHOIS'));
          assert(texto.includes((tipo==='sinip'?'No aplicable':'Fallida')+' · externa · Organización de la IP'));
        }
        console.log('PASS',tipo,fmt,anon?'enmascarado':'normal');

      }
      assert.deepEqual(errors,[]);
    }finally{await p.close()}
  }
}finally{await browser?.close();srv.close()}
