import fs from 'node:fs'
const root=process.argv[2]||'qr'
function check(ok,msg){console.log(ok?'PASS':'FAIL',msg);if(!ok)process.exitCode=1}
for(const caso of ['completa','parcial','cancelada']){
 for(const obj of [0,1])for(const variante of [2,3]){
  const name=caso+'-'+obj+'-'+variante+'.json'
  const j=JSON.parse(fs.readFileSync(root+'/'+name,'utf8'))
  const checkId=obj?'url.reputation':'qr.reputation'
  const entry=j.assessment.coverage.checks.find(x=>x.id===checkId)
  if(caso!=='cancelada')check(entry?.state===(caso==='completa'?'completed':'partial'),name+' cobertura')
  const ev=j.external_evidence||[]
  if(caso==='cancelada'){check(!ev.length,name+' sin respuestas adjuntas');continue}
  if(!obj)continue
  const prov=ev.map(e=>e.provider).sort().join(',')
  check(prov==='Cloudflare,urlscan.io',name+' ambos proveedores')
  check(ev.map(e=>e.status).sort().join(',')===(caso==='completa'?'not_found,not_found':'inconclusive,not_found'),name+' estados por respuesta')
 }
}
const ui=process.argv[3]
if(ui){
 const leer=x=>fs.readFileSync(ui+'/'+x+'-resumen.txt','utf8')
 check(/cancel/i.test(leer('cancelada')),'Se reconoce la cancelación')
 check(leer('parcial')!==leer('cancelada'),'Respuesta parcial y cancelación distinguibles')
 check(/parcial|uno de dos|1 de 2|una fuente|un servicio respondió/i.test(leer('parcial')),'Se reconoce la respuesta parcial')
}
