// Servidor estático de pruebas. server.state permite cambiar de compilación, romper archivos o «cortar la red» en caliente.
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path';
const MIME = { '.html':'text/html; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.mjs':'text/javascript; charset=utf-8', '.css':'text/css; charset=utf-8',
  '.json':'application/json', '.png':'image/png', '.svg':'image/svg+xml', '.ico':'image/x-icon', '.woff2':'font/woff2', '.gz':'application/gzip' };
export function startServer(root, port = 0){
  const state = { root: path.resolve(root), down: false, override: null };
  const server = http.createServer((q, r) => {
    if(state.down) return q.socket.destroy();
    let rel = decodeURIComponent(q.url.split('?')[0]).replace(/^\//, '');
    const o = state.override && state.override(rel);
    if(o){ r.writeHead(o.status || 200, { 'Content-Type': o.type || MIME[path.extname(rel)] || 'text/plain', 'Cache-Control':'no-cache' }); return r.end(o.body || ''); }
    const f = path.join(state.root, rel || 'index.html');
    if(!f.startsWith(state.root + path.sep) || !fs.existsSync(f) || fs.statSync(f).isDirectory()){ r.writeHead(404); return r.end(); }
    r.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream', 'Cache-Control':'no-cache' });
    r.end(fs.readFileSync(f));
  });
  server.state = state;
  return new Promise(res => server.listen(port, '127.0.0.1', () => res(server)));
}
