import fs from 'node:fs'
import assert from 'node:assert/strict'
const dir=process.argv[2]
assert(dir,'Indica la carpeta OUT de salidas21')
const read=name=>fs.readFileSync(dir+'/'+name,'utf8')
for(const mode of ['basico','avanzado']){
 const hist=JSON.parse(read(mode+'.json'))
 assert.equal(hist.length,1)
 assert.equal(hist[0].coverage,'partial')
 assert.equal(hist[0].status,'indeterminate')
 assert.match(read('hist-'+mode+'.txt'),/Revisión parcial/i)
 assert.match(read('hist-'+mode+'.txt'),/No concluyente/i)
}
const s=read('share.txt')
assert.equal(s.trim(),read('vista.txt').trim())
assert.match(s,/parcial/i)
assert.match(s,/contraseña/i)
assert.doesNotMatch(s,/Alba/)
for(let i=0;i<4;i++){
 const t=read(i+'.txt')
 if(i<2)assert.match(t,/NO CONCLUYENTE.*parcial/i)
 else{
 const j=JSON.parse(t)
 assert.equal(j.anonymized,i===2)
 assert.equal(j.assessment.status,'indeterminate')
 assert.equal(j.assessment.coverage.state,'partial')
 }
 if(i%2===0)assert.doesNotMatch(t,/Alba/)
 else assert.match(t,/Alba/)
 assert.doesNotMatch(t,/contraseña:\s*\[oculto\]\s*(revisado|parcial)/i)
 assert.match(t,/no revisado/i)
}
console.log('PASS Historial en dos modos, resumen y cuatro informes')
