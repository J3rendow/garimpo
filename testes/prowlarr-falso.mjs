// Cadastra o indexador Torznab falso no Prowlarr do projeto de teste.
// O Prowlarr só existe na rede interna, então tudo passa por `docker compose exec`
// no contêiner do qBittorrent, que divide a mesma rede (a da "VPN" de teste).
// uso: node prowlarr-falso.mjs <raiz-do-projeto>
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const raiz = process.argv[2];
const compose = ['compose', '-p', 'garimpo-teste', '--project-directory', raiz, '-f', join(raiz, 'docker-compose.yml'), '-f', join(raiz, 'compose.teste.yml'), '--env-file', join(raiz, 'testes', '.env.teste')];
const chave = readFileSync(join(raiz, 'segredos', 'prowlarr_chave'), 'utf8').trim();

function curl(...args) {
  return execFileSync('docker', [...compose, 'exec', '-T', 'qbittorrent', 'curl', '-s', '-H', `X-Api-Key: ${chave}`, ...args], { encoding: 'utf8' });
}

for (let i = 0; ; i++) {
  try {
    const st = JSON.parse(curl('http://127.0.0.1:9696/api/v1/system/status'));
    if (st.version) break;
  } catch { /* ainda subindo */ }
  if (i > 60) { console.error('Prowlarr não subiu'); process.exit(1); }
  await new Promise((ok) => setTimeout(ok, 2000));
}

const existentes = JSON.parse(curl('http://127.0.0.1:9696/api/v1/indexer'));
let falso = existentes.find((x) => x.name === 'Falso');
if (!falso) {
  const esquemas = JSON.parse(curl('http://127.0.0.1:9696/api/v1/indexer/schema'));
  const base = esquemas.find((x) => x.implementation === 'Torznab');
  if (!base) { console.error('esquema Torznab não encontrado'); process.exit(1); }
  const valores = { baseUrl: 'http://indexador-falso', apiPath: '/cgi-bin/api', apiKey: 'teste' };
  const corpo = {
    ...base,
    name: 'Falso',
    enable: true,
    appProfileId: 1,
    priority: 25,
    fields: base.fields.map((f) => (f.name in valores ? { ...f, value: valores[f.name] } : f)),
    tags: [],
  };
  delete corpo.id;
  writeFileSync(join(raiz, 'testes', 'dados', 'qbittorrent', 'indexador.json'), JSON.stringify(corpo));
  const r = curl('-X', 'POST', '-H', 'Content-Type: application/json', '--data-binary', '@/config/indexador.json', 'http://127.0.0.1:9696/api/v1/indexer?forceSave=true');
  try { falso = JSON.parse(r); } catch { console.error('Prowlarr recusou:', r.slice(0, 400)); process.exit(1); }
  if (!falso.id) { console.error('Prowlarr recusou:', r.slice(0, 400)); process.exit(1); }
}
console.log(JSON.stringify({ id: falso.id, nome: falso.name }));
