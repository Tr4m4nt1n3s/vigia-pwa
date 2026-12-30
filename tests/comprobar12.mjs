import fs from 'node:fs'
import {execFileSync} from 'node:child_process'
import path from 'node:path'
const root=process.argv[2]||'evidencias'
let failures=0
function check(condition,label){console.log(condition?'PASS':'FAIL',label);if(!condition)failures++}
for (const name of ['marca','parcial']){
 const read=file=>path.join(root,name,file)
 for(const i of [0,1]){
 const text=execFileSync('pdftotext',['-layout',read('0-'+i+'.pdf'),'-']).toString().replace(/\s+/g,' ')
 const prefix=name+(i?' completo':' enmascarado')
 check(/enlace peligroso/i.test(text),prefix+' aviso PDF')
 check(/61\s*\/\s*100/.test(text),prefix+' puntuación de enlace PDF')
 const j=JSON.parse(fs.readFileSync(read('0-'+(i+2)+'.json'),'utf8'))
 const r=j.linked_risk
 check(j.report.score.value===0&&r?.score===61&&r?.level==='critico'&&r?.total===(name==='marca'?1:101)&&r?.analyzed===(name==='marca'?1:100),prefix+' puntuaciones y alcance JSON')
 check(!/example\.org|https?:|domains/i.test(JSON.stringify(r)),prefix+' sin dominios en linked_risk')
 }}
const hist=fs.readFileSync(path.join(root,'datos.log'),'utf8')
check(hist.includes('Historial visible')&&!/Riesgo crítico\s*\(0\)/i.test(hist),'Historial sin riesgo crítico (0)')
const log=fs.readFileSync(path.join(root,'casos.log'),'utf8')
const moderate=log.split('CASO 1--1')[1]
check(!!moderate&&!/Puedes abrirlo con normalidad/i.test(moderate),'Sin permiso general de apertura cuando el enlace requiere revisión')
console.log('Fallos',failures);process.exitCode=Number(failures>0)
