// Extrae cada <script> inline del HTML y ejecuta `node --check` sobre él (mismo método que en versiones anteriores).
const fs = require('fs'), cp = require('child_process'), os = require('os'), path = require('path');
const html = fs.readFileSync(process.argv[2], 'utf8');
const re = /<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/g;
let m, n = 0, bad = 0;
while ((m = re.exec(html))) {
  n++;
  const f = path.join(os.tmpdir(), `vigia_block_${process.pid}_${n}.js`);
  fs.writeFileSync(f, m[1]);
  const r = cp.spawnSync(process.execPath, ['--check', f], { encoding: 'utf8' });
  if (r.status !== 0) { bad++; console.log(`BLOQUE ${n}: ERROR\n${r.stderr.split('\n').slice(0, 6).join('\n')}`); }
  fs.unlinkSync(f);
}
console.log(`${n} bloques <script>, ${bad} con error de sintaxis`);
process.exit(bad ? 1 : 0);
