// Ensayo aislado del cierre de e2e_update. En Chromium se sustituye solo el registro de prueba.
import {chromium} from 'playwright';
import assert from 'node:assert/strict';
const b=await chromium.launch(process.env.CHROME?{executablePath:process.env.CHROME}:{});
try {
 const p=await b.newPage();
 for(const name of ['correcta','rechazo','pendiente']){
    await p.evaluate(tipo=>Object.defineProperty(navigator,'serviceWorker',{configurable:true,value:{getRegistration:async()=>({
      installing:null,waiting:null,update:()=>tipo==='pendiente'?new Promise(()=>{}):tipo==='rechazo'?Promise.reject(new Error('rechazo de prueba')):Promise.resolve()
    })}}),name);
    const chk=(titulo,cond,datos)=>{
      assert.equal(cond,name==='correcta');
      if(name==='pendiente')assert.match(datos.error,/plazo de update/);
      if(name==='rechazo')assert.match(datos.error,/rechazo de prueba/);
      console.log('PASS',name,'aceptada:',cond);
    };
    const s2 = await p.evaluate(async () => { const r = await navigator.serviceWorker.getRegistration(); const fin = Date.now() + 30000; let error = null;
      await Promise.race([r.update(), new Promise((_, no) => setTimeout(() => no(new Error('plazo de update()')), 30000))]).catch(e => { error = String(e); });
      while(r.installing && Date.now() < fin) await new Promise(ok => setTimeout(ok, 100));
      return { error, installing: !!r.installing, waiting: !!r.waiting }; });
    if(s2.error) console.log(`update() rechazado al cerrar (${name}): ${s2.error}`);
    chk(`rollout interrumpido (${name}): al salir no queda candidata`, !s2.error && !s2.installing && !s2.waiting, s2);
 }
} finally { await b.close(); }
