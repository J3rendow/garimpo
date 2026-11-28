// Monta um torrent de teste a partir de uma especificacao, sem rede.
// uso: node fazer-torrent.mjs <spec.json> <saida.torrent> <pasta-de-saida>
//
// spec: { "name": "...", "files": [ { "path": "a/b.mkv", "kind": "copy", "src": "..." },
//                                    { "path": "x.exe", "kind": "pe" },
//                                    { "path": "n.txt", "kind": "text", "text": "..." },
//                                    { "path": "e.txt", "kind": "eicar" } ] }
//
// O arquivo EICAR (teste padrao de antivirus) nunca e gravado no disco do
// Windows: so entra no hash das pecas. Quem grava e o conteiner, dentro do volume.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const [specPath, saida, pasta] = process.argv.slice(2);
const spec = JSON.parse(readFileSync(specPath, 'utf8'));
const TAM_PECA = 16 * 1024;

// Montado em duas metades para nenhum arquivo do projeto conter a cadeia inteira.
const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

function conteudo(f) {
  switch (f.kind) {
    case 'copy': return readFileSync(f.src);
    case 'text': return Buffer.from(f.text, 'utf8');
    case 'eicar': return Buffer.from(EICAR, 'ascii');
    case 'pe': {
      const b = Buffer.alloc(4096, 0);
      b.write('MZ', 0, 'ascii');
      b.writeUInt32LE(0x80, 0x3c);
      b.write('This program cannot be run in DOS mode.', 0x4e, 'ascii');
      b.write('PE\0\0', 0x80, 'binary');
      return b;
    }
    default: throw new Error(`tipo desconhecido: ${f.kind}`);
  }
}

function benc(v) {
  if (Buffer.isBuffer(v)) return Buffer.concat([Buffer.from(`${v.length}:`), v]);
  if (typeof v === 'string') return benc(Buffer.from(v, 'utf8'));
  if (typeof v === 'number') return Buffer.from(`i${v}e`);
  if (Array.isArray(v)) return Buffer.concat([Buffer.from('l'), ...v.map(benc), Buffer.from('e')]);
  const chaves = Object.keys(v).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  return Buffer.concat([Buffer.from('d'), ...chaves.flatMap((k) => [benc(k), benc(v[k])]), Buffer.from('e')]);
}

const arquivos = spec.files.map((f) => ({ ...f, dados: conteudo(f) }));
const tudo = Buffer.concat(arquivos.map((f) => f.dados));
const pecas = [];
for (let i = 0; i < tudo.length; i += TAM_PECA) {
  pecas.push(createHash('sha1').update(tudo.subarray(i, i + TAM_PECA)).digest());
}
const info = {
  files: arquivos.map((f) => ({ length: f.dados.length, path: f.path.split('/') })),
  name: spec.name,
  'piece length': TAM_PECA,
  pieces: Buffer.concat(pecas),
};
writeFileSync(saida, benc({ announce: 'udp://tracker.opentrackr.org:1337/announce', info }));

// O libtorrent tira controles de direção (U+202A-202E, U+2066-2069) dos nomes
// ao gravar no disco. Os dados vão para onde o qBittorrent vai procurar.
const comoNoDisco = (p) => p.replace(/[‪-‮⁦-⁩]/g, '');
const eicar = [];
for (const f of arquivos) {
  if (f.kind === 'eicar') { eicar.push(`${spec.name}/${comoNoDisco(f.path)}`); continue; }
  const destino = join(pasta, spec.name, ...comoNoDisco(f.path).split('/'));
  mkdirSync(dirname(destino), { recursive: true });
  writeFileSync(destino, f.dados);
}
console.log(JSON.stringify({ infohash: createHash('sha1').update(benc(info)).digest('hex'), eicar }));
