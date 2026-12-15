// Servidor estático mínimo para pruebas (sin dependencias). Uso: node static-server.mjs <dir> <puerto>
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path'; import { fileURLToPath } from 'node:url';
const MIME = { '.html':'text/html; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.mjs':'text/javascript; charset=utf-8', '.css':'text/css; charset=utf-8', '.json':'application/json', '.svg':'image/svg+xml', '.png':'image/png', '.woff2':'font/woff2', '.ico':'image/x-icon', '.wasm':'application/wasm', '.gz':'application/gzip' };
export function startServer(root, port, extraHeaders = {}){
  return new Promise(resolve => {
    const srv = http.createServer((req, res) => {
      let p = decodeURIComponent(new URL(req.url, 'http://x').pathname); if(p.endsWith('/')) p += 'index.html';
      const f = path.join(root, p); if(!f.startsWith(root)){ res.writeHead(403); return res.end(); }
      fs.readFile(f, (err, buf) => {
        if(err){ res.writeHead(404, { 'Content-Type':'text/plain' }); return res.end('404'); }
        res.writeHead(200, Object.assign({ 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream' }, typeof extraHeaders === 'function' ? extraHeaders(p) : extraHeaders)); res.end(buf);
      });
    });
    srv.listen(port, '127.0.0.1', () => resolve(srv));
  });
}
if(process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)){ startServer(path.resolve(process.argv[2]), +process.argv[3] || 8080).then(() => console.log('listo')); }

/* Interpreta un archivo «_headers» (Netlify / Cloudflare Pages): bloques «/ruta» o «/prefijo/*» con líneas «  Cabecera: valor». Gana el bloque más específico. */
export function headersFromFile(text){
  const rules = []; let cur = null;
  for(const l of text.split('\n')){
    if(!l.trim() || l.startsWith('#')) continue;
    const m = l.match(/^  ([A-Za-z-]+): (.*)$/);
    if(m && cur) cur.h[m[1]] = m[2]; else if(!m){ cur = { pat: l.trim(), h: {} }; rules.push(cur); }
  }
  const match = (pat, p) => pat.endsWith('*') ? p.startsWith(pat.slice(0, -1)) : p === pat;
  return p => { const out = {}; for(const r of rules.slice().sort((a, b) => a.pat.length - b.pat.length)) if(match(r.pat, p)) Object.assign(out, r.h); return out; };
}
