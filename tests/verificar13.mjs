import fs from 'node:fs'
import {execFileSync} from 'node:child_process'
const root=process.argv[2]||'evidencias'
let failures=0
function check(value,label){console.log(value?'PASS':'FAIL',label);if(!value)failures++}
const read=name=>fs.readFileSync(root+'/'+name,'utf8')
const pdf=name=>execFileSync('pdftotext',['-layout',root+'/'+name,'-']).toString().replace(/\s+/g,' ')
const moderate=read('medio.log')
check(moderate.includes('Historial visible')&&!/✓ Sin señales relevantes \(0\)/.test(moderate),'Medio · Historial sin dictamen verde aislado')
check(!/vista Vigía. Archivo: No vemos señales preocupantes/.test(moderate)&&/vista Vigía/.test(moderate),'Medio · primera línea de compartir')
for(const i of [0,1]){
 const doc=pdf('medio/0-'+i+'.pdf')
 check(/16\s*\/\s*100|enlace.{0,30}(?:revisar|medio|precauci)/i.test(doc),'Medio · aviso PDF '+i)
 const link=JSON.parse(read('medio/0-'+(i+2)+'.json')).linked_risk
 check(link?.level==='medio'&&link.score===16,'Medio · datos JSON '+i)
}
for(const i of [1,2]){
 const text=pdf('doble/'+i+'-1.pdf')
 check(new RegExp('(?:enlace|url)\\s*'+(i+7)+'\\s*(?:de|/)\\s*9','i').test(text),'Referencia al enlace '+(i+7)+' de 9 en PDF completo')
}
console.log('Pendientes según criterios propuestos',failures);process.exitCode=Number(failures>0)
