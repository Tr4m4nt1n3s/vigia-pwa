// Ejecuta las sondas y sus verificadores: la recogida de artefactos por sí sola no valida nada.
import {execFileSync} from 'node:child_process'
import {mkdtempSync,rmSync,copyFileSync,writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
const d=mkdtempSync(join(tmpdir(),'vg-'))
const run=(script,out)=>{const r=execFileSync('node',['tests/'+script],{env:{...process.env,OUT:join(d,out)}});writeFileSync(join(d,out+'.log'),r)}
try{
 run('sonda-documento10.mjs','marca');copyFileSync(join(d,'marca.log'),join(d,'datos.log'));run('parcial12.mjs','parcial');run('casos12.mjs','casos');run('medio13.mjs','medio');run('doble13.mjs','doble')
 for(const v of ['comprobar12.mjs','verificar13.mjs'])execFileSync('node',['tests/'+v,d],{stdio:'inherit'})
}finally{rmSync(d,{recursive:true,force:true})}
