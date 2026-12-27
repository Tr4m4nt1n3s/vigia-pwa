import {chromium} from 'playwright';
import {startServer} from './static-server.mjs';
import {mkdirSync} from 'node:fs';
import assert from 'node:assert/strict';
const dir=process.env.OUT||'/tmp/vigia14';mkdirSync(dir,{recursive:true});
const srv=await startServer(process.cwd()),base='http://127.0.0.1:'+srv.address().port+'/';
const b=await chromium.launch({executablePath:process.env.CHROME});
const antes=process.env.ANTES==='1';
try{
const p=await b.newPage({serviceWorkers:'block'});await p.route(u=>!u.href.startsWith(base),r=>r.abort());await p.goto(base);
console.log(await p.evaluate(()=>{
 const web='http://banco-seguro.example.top/login',msg='Tu cuenta ha sido bloqueada. Verifica ahora en '+web;
 const ejemplo=analyzeSingleUrl('http://paypa1-secure.example.top/login/verify?account=1');
 const scores=[['url',analyzeSingleUrl(web)],['sms',analyzeSmsText('',msg)],['archivos',classifyAndAnalyzeQrContent(web)],['url',ejemplo]].map(([mod,o])=>[mod,computeHeadlineScore(o.findings,mod)]);
 return {scores,etiquetas:ejemplo.findings.map(f=>f.title)};
}));
}finally{await b.close();srv.close()}
