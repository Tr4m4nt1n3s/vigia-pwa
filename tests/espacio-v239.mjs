import {chromium} from 'playwright';
import {startServer} from './static-server.mjs';
import {mkdirSync} from 'node:fs';
mkdirSync('diagnostico',{recursive:true});
const server=await startServer(process.cwd());
let browser;
try {
  browser=await chromium.launch();
  console.log('Chromium',browser.version());
  for(const width of [1024,1440,1920]){
    const p=await browser.newPage({viewport:{width,height:960}});
    p.setDefaultTimeout(8000);
    const shot=name=>p.screenshot({path:'diagnostico/'+width+'-'+name+'.png',fullPage:true});
    try{
      await p.addInitScript(()=>{localStorage.setItem('vigia_onboarding_seen','1');localStorage.setItem('vigia_install_dismissed','1')});
      await p.goto('http://127.0.0.1:'+server.address().port+'/');
      const skip=p.getByText('Saltar',{exact:true});
      if(await skip.isVisible())await skip.click();
      await p.locator('#nav-tab-analizar').click();
      await p.locator('.symptom-card[data-route="sms"]').click();
      await p.locator('#sms-text').fill('Tu cuenta del banco queda bloqueada. Verifica ya en http://banco-seguro.example.top/login');
      await p.locator('#sms-analyze-btn').click();
      const banner=p.locator('#sms-results .verdict.hz').first();
      await banner.waitFor();
      await p.evaluate(()=>document.fonts.ready);
      const tip=p.locator('#panel-sms .hz-main details.eli5-details').filter({hasText:'Por qué no podemos leerlo automáticamente'}).first();
      const share=p.locator('#panel-sms .hz-share button');
      for(const state of ['cerrado','consejo','ambos']){
        if(state==='consejo') await tip.locator('summary').click();
        if(state==='ambos' && await share.getAttribute('aria-expanded')!=='true')await share.click();
        await shot(state);
        const box=await banner.boundingBox();
        for(const [name,node] of [['consejo',tip],['panel lateral',p.locator('#panel-sms .hz-help')]]){
          const b=await node.boundingBox();
          const gap=box.y-b.y-b.height;
          console.log(width,state,name,'distancia vertical al banner en px',gap);
          if(gap<0)process.exitCode=1;
        }
      }
    }catch(e){console.error(e);process.exitCode=1;await shot('incidencia').catch(()=>{});}
    finally{await p.close()}
  }
} finally {await browser?.close();server.closeAllConnections();server.close()}
