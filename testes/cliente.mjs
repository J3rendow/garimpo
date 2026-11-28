// Cliente de teste que fala com a API como o celular: chave P-256 e pedidos assinados.
//
//   node cliente.mjs parear <codigo>                  cria a chave e pareia
//   node cliente.mjs <GET|POST|DELETE> <rota> [corpo.json|@arquivo.torrent] [--repetir] [--sem-assinatura] [--adulterar]
//   node cliente.mjs fluxo <rota>                     imprime o NDJSON da busca ao vivo
//
// Imprime {"status":..., "dados":...} (ou as linhas do fluxo). Chave e id em testes/estado/.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const BASE = process.env.GARIMPO_TESTE_URL || 'http://127.0.0.1:18790';
const DIR = join(dirname(fileURLToPath(import.meta.url)), 'estado');
const CHAVE = join(DIR, 'chave-teste.pem');
const APARELHO = join(DIR, 'aparelho-teste.json');

function chave() {
  if (!existsSync(CHAVE)) {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    writeFileSync(CHAVE, privateKey.export({ type: 'pkcs8', format: 'pem' }));
  }
  return createPrivateKey(readFileSync(CHAVE));
}

const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const assinar = (texto) => sign('sha256', Buffer.from(texto), chave()).toString('base64');

async function parear(codigo) {
  const spki = createPublicKey(chave()).export({ type: 'spki', format: 'der' }).toString('base64');
  const r = await fetch(`${BASE}/v1/parear`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ codigo, chave_publica: spki, assinatura: assinar(`GARIMPO-1\nPAREAR\n${codigo}\n${spki}`), tipo: 'software' }),
  });
  const dados = await r.json().catch(() => null);
  if (r.ok) writeFileSync(APARELHO, JSON.stringify(dados));
  return { status: r.status, dados };
}

function cabecalhos(metodo, rota, corpo, opcoes) {
  if (opcoes.semAssinatura) return {};
  const ap = JSON.parse(readFileSync(APARELHO, 'utf8'));
  const ts = Math.floor(Date.now() / 1000);
  const nonce = opcoes.nonce || randomBytes(16).toString('hex');
  let caminho = new URL(BASE + rota);
  caminho = caminho.pathname + (caminho.search || '');
  const texto = `GARIMPO-1\n${metodo}\n${caminho}\n${ts}\n${nonce}\n${sha256(corpo)}`;
  let assinatura = assinar(texto);
  if (opcoes.adulterar) assinatura = assinar(texto + 'x');
  return { 'X-Garimpo-Aparelho': ap.id, 'X-Garimpo-Ts': String(ts), 'X-Garimpo-Nonce': nonce, 'X-Garimpo-Assinatura': assinatura };
}

async function chamar(metodo, rota, arquivoCorpo, opcoes) {
  let corpo = Buffer.alloc(0);
  let tipo = 'application/json';
  if (arquivoCorpo?.startsWith('@')) { corpo = readFileSync(arquivoCorpo.slice(1)); tipo = 'application/x-bittorrent'; }
  else if (arquivoCorpo) corpo = readFileSync(arquivoCorpo);
  else if (metodo === 'POST') corpo = Buffer.from('{}');
  const h = cabecalhos(metodo, rota, corpo, opcoes);
  const init = { method: metodo, headers: { ...h, ...(metodo === 'POST' ? { 'Content-Type': tipo } : {}) } };
  if (metodo === 'POST') init.body = corpo;
  const r = await fetch(BASE + rota, init);
  let dados = null;
  try { dados = await r.json(); } catch { }
  const saida = { status: r.status, dados };
  if (opcoes.repetir) {
    const r2 = await fetch(BASE + rota, init);
    saida.repetido = { status: r2.status, dados: await r2.json().catch(() => null) };
  }
  return saida;
}

async function fluxo(rota) {
  const h = cabecalhos('GET', rota, Buffer.alloc(0), {});
  const r = await fetch(BASE + rota, { headers: h });
  if (!r.ok) { console.log(JSON.stringify({ tipo: 'erro_http', status: r.status, dados: await r.json().catch(() => null) })); return; }
  const leitor = r.body.getReader();
  let buf = '';
  const dec = new TextDecoder();
  for (;;) {
    const { value, done } = await leitor.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const linha = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (linha.trim()) console.log(linha);
    }
  }
}

const [cmd, ...resto] = process.argv.slice(2);
const opcoes = {
  repetir: resto.includes('--repetir'),
  semAssinatura: resto.includes('--sem-assinatura'),
  adulterar: resto.includes('--adulterar'),
};
const args = resto.filter((a) => !a.startsWith('--'));
if (cmd === 'parear') console.log(JSON.stringify(await parear(args[0])));
else if (cmd === 'fluxo') await fluxo(args[0]);
else console.log(JSON.stringify(await chamar(cmd, args[0], args[1], opcoes)));
