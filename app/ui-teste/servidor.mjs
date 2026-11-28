// Servidor estático mínimo para ver a tela com dados falsos: node app/ui-teste/servidor.mjs
// Só escuta em 127.0.0.1 e só entrega arquivos de app/ (ui e ui-teste).
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { dirname, extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const raiz = join(dirname(fileURLToPath(import.meta.url)), '..');
const tipos = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml' };
const porta = Number(process.env.PORTA || 5179);

createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/') { res.writeHead(302, { Location: '/ui-teste/index.html' }); res.end(); return; }
  const pedido = decodeURIComponent(url.pathname);
  const caminho = normalize(join(raiz, pedido));
  const permitido = [join(raiz, 'ui') + sep, join(raiz, 'ui-teste') + sep].some((p) => caminho.startsWith(p));
  if (!permitido) { res.writeHead(404); res.end(); return; }
  try {
    const dados = await readFile(caminho);
    res.writeHead(200, { 'Content-Type': tipos[extname(caminho)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(dados);
  } catch {
    res.writeHead(404); res.end();
  }
}).listen(porta, '127.0.0.1', () => console.log(`tela de teste em http://127.0.0.1:${porta}/`));
