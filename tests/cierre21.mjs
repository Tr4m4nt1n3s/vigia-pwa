import {execFileSync} from 'node:child_process'
import {mkdtempSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
const d=mkdtempSync(tmpdir()+'/vg-s21-')
try{execFileSync('node',['tests/salidas21.mjs'],{env:{...process.env,OUT:d},stdio:'inherit'});execFileSync('node',['tests/verificar21.mjs',d],{stdio:'inherit'})}
finally{rmSync(d,{recursive:true,force:true})}
