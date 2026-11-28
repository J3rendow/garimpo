# Garimpo

Busca de torrent pelo celular, download numa pasta do HD e uma quarentena que
verifica cada arquivo antes de ele chegar lá. Feito para uso pessoal, com
conteúdo que você tem direito de baixar.

**Instalar em outro PC:** veja [INSTALAR.md](INSTALAR.md).

## Como funciona

```
celular (app) ──Wi-Fi/Tailscale──► porteiro ──► api ──rede interna──► gluetun (VPN pessoal) ──► internet
                                           │                       ├─ prowlarr    (indexadores)
                                           │ só JSON               ├─ sonda       (peers agora)
                                           │                       └─ qbittorrent (baixa na quarentena)
                                           ▼
                                fila / relatórios ◄── sentinela + clamav (sem rede nenhuma)
                                                           │
                                             ┌─────────────┴─────────────┐
                                             ▼                           ▼
                                  pasta final (HD)                 prisão (volume Docker)
                               só o que passou em tudo        o resto, até você liberar no PC
```

1. Você digita no app. A busca entende o pedido ("duna 2024 4k dublado" vira termos
   "duna 2024" e os filtros 2160p e pt-br). O **índice local** responde na hora com o
   que as fontes já devolveram em buscas passadas, e **cada indexador é consultado em
   paralelo**.
2. Os resultados chegam ao vivo, fonte a fonte, já juntos por infohash, lidos (obra,
   ano, temporada, resolução, codec, HDR, idioma, grupo), pontuados e agrupados por obra.
3. Quando as fontes terminam, a sonda confere **pela VPN** quantos peers os melhores
   resultados têm agora (rastreadores UDP e DHT): o número do indexador costuma estar velho.
4. Ao tocar num resultado, o qBittorrent pega só a lista de arquivos (prévia) e para.
   O app mostra o que tem dentro e os sinais de golpe antes de baixar.
5. Ao terminar o download, a API tira o torrent do cliente e entrega um pedido à
   sentinela, que confere arquivo por arquivo e decide: pasta final ou prisão.

Também dá para colar um magnet ou infohash na busca, ou enviar um arquivo `.torrent`
do celular. "Novidades" lista os lançamentos recentes, sem texto.

## Busca

| Recurso | Como |
|---|---|
| Todas as fontes de uma vez | uma consulta por indexador do Prowlarr, em paralelo, com prazo por fonte |
| Resultado ao vivo | fluxo NDJSON da API até a tela, fonte a fonte, com o estado de cada uma |
| Sem duplicata | o mesmo infohash vindo de várias fontes vira um item, com todas as fontes |
| Pedido entendido | ano, temporada/episódio, resolução, idioma, codec, origem e HDR viram filtro |
| Variante automática | sem acento e sem o ano, quando a fonte devolve pouco |
| Filtros com contagem | qualidade, idioma, origem, codec, data (24 h a 1 ano), seeders, tamanho |
| Versões agrupadas | o mesmo filme ou episódio em várias qualidades vira um grupo |
| Ordem | pontuação (texto, seeders, idade, alertas), seeders, recentes, tamanho |
| Peers agora | rastreadores UDP (BEP 15) e DHT, pela VPN, para os melhores resultados |
| Cache | a mesma busca em 5 minutos volta na hora |
| Índice local | tudo o que as fontes devolvem fica guardado no PC (SQLite com FTS5, sem acento); a busca seguinte já começa com ele |
| Busca sem as fontes | com a guarda travada, o torrent parado ou uma fonte fora do ar, a busca responde só com o índice, sem tocar na rede |
| Novidades no índice (opcional) | `INDICE_NOVIDADES_HORAS` puxa os lançamentos recentes de cada fonte de tantas em tantas horas; desligado por padrão |

## Camadas de segurança

| Camada | O que barra |
|---|---|
| VPN pessoal no contêiner (gluetun), com kill switch | IP de casa exposto no torrent; o qBittorrent não tem rede sem ela |
| Teste de vazamento contínuo | a guarda compara o IP de casa (só o hash) com o IP que a VPN mostra; se forem iguais, tudo trava |
| Guarda do Windows (`ops/garimpo.ps1`) | torrent rodando com VPN de trabalho ligada: derruba as VPNs ao subir, para tudo se uma voltar, religa sozinho depois |
| Batimento da guarda na API | se a guarda parar, a API trava e para os torrents (falha fechada) |
| Travado, a busca só lê o índice local | nenhum pedido sai para indexador, rastreador ou DHT enquanto a guarda não libera |
| Firewall do gluetun sem rede local | torrent alcançando seu roteador ou PC |
| API só em redes internas, atrás do porteiro | API comprometida não tem rota para a internet |
| Sonda resolve o nome e recusa IP privado | rastreador que aponta para a sua rede (DNS rebinding) |
| Magnet remontado | ws, xs, x.pe e trackers de rede local (truques de SSRF) |
| Link de download só do Prowlarr | API buscando URL arbitrária |
| Portas só em 127.0.0.1 + tailscale serve | nada exposto na internet nem na LAN |
| Chave do aparelho no cofre de hardware (AndroidKeyStore, StrongBox quando há) | não existe token ou senha que vaze: a chave privada não sai do celular |
| Cada pedido assinado (método, caminho, hora, número único, hash do corpo) | pedido copiado, alterado, atrasado ou repetido |
| Pareamento com prova da chave e código de 6 dígitos (15 min, uso único, 5 tentativas) | aparelho estranho entrando |
| Revogação na hora (garimpo.ps1 revogar) | celular perdido |
| Quarentena em volume Docker | dois cliques acidentais num arquivo ainda não verificado |
| Sentinela e ClamAV com network_mode: none | arquivo malicioso que explore o leitor não tem para onde mandar nada |
| Nome de preparo neutro antes de abrir | nome com truques chegando ao antivírus ou ao ffprobe |
| Lista do que pode (vídeo, áudio, imagem, legenda, texto, PDF, livro) | malware novo, feito com IA, que o antivírus ainda não conhece |
| Tipo real pelos bytes, não pela extensão | foto.jpg que é executável |
| Regras YARA-X (Rust) além do ClamAV | atalho que chama PowerShell, HTML que contrabandeia arquivo, script disfarçado |
| Índice de compactados sem extrair | senha, executável escondido, caminho ../, bomba de compactação |
| Decodificação de teste da mídia | vídeo feito para derrubar o player |
| Nomes limpos (bidi, invisíveis, tags Unicode, reservados do Windows) | fotogpj.exe aparecendo como exe.jpg, instrução escondida para agentes de IA |
| ClamAV com alerta para senha, macro, PUA e limite de tamanho | compactado com senha, documento com macro, crack/keygen |
| Regra do conjunto | vídeo que veio junto com executável fica preso; torrent com infectado fica todo preso |
| Pasta final sem permissão de executar (NTFS) | executável rodando dali, mesmo se liberado |
| Marca "veio da internet" e verificação do Defender | o Windows avisa antes de abrir o que foi liberado |
| Liberar só no PC, com confirmação digitada | celular roubado tirando algo da prisão |
| Contêineres read_only, cap_drop: ALL, no-new-privileges, limites | escalada dentro do contêiner |
| Imagens externas fixadas por digest | imagem trocada no registro com a mesma tag |
| App: CSP só com IPC, texto sempre como texto, rotas /v1/ só no endereço pareado | título malicioso rodando script na tela |
| Trilha de auditoria encadeada por hash | ação apagada ou alterada sem deixar rastro |
| Nenhuma decisão por IA | prompt injection em título ou nome de arquivo |

### Limites conhecidos

- Assinatura de antivírus não pega malware novo. Por isso a regra é a lista do que
  pode, e o resto fica preso. A decodificação de teste pega vídeo que derruba o
  ffmpeg, não qualquer falha de qualquer player: mantenha o player atualizado.
- PDF é conferido por marcas de conteúdo ativo; objetos comprimidos podem esconder parte.
- A VPN troca a confiança na operadora pela confiança no provedor. Não torna legal o que não é.
- "Qualquer torrent" aqui é qualquer um que algum indexador cadastrado no Prowlarr
  conheça, mais os que você colar ou enviar. O índice local guarda o que passou pelas
  suas buscas; não há robô copiando o catálogo dos sites nem farejador de DHT (escolha sua).
- O índice local revela o que você buscou. Ele fica só no volume da API, no PC.
  Para apagar: `garimpo.ps1 indice-limpar`.
- No Wi-Fi de casa (porta 8798) os pedidos vão assinados, mas sem cifra: quem estiver
  na mesma rede vê o que você busca. Pelo Tailscale vão cifrados.
- Indexadores atrás de desafio anti-robô ficam de fora.

## Instalação

Pré-requisitos: Docker Desktop, Tailscale, Node (só para o app) e uma VPN pessoal
com WireGuard e P2P (ex.: ProtonVPN pago, com encaminhamento de porta).

```powershell
powershell -ExecutionPolicy Bypass -File ops\garimpo.ps1 instalar
```

Isso cria `.env`, os segredos (senha do qBittorrent, chave do Prowlarr, chave da sonda)
e a pasta de destino com execução bloqueada. Depois:

1. Cole a chave privada WireGuard da VPN em `segredos\wireguard_private_key`
   (e, se o provedor pedir, o endereço em `VPN_ENDERECO` no `.env`).
2. `garimpo.ps1 subir`
3. Abra `http://127.0.0.1:9696`, crie usuário e senha do Prowlarr e cadastre os indexadores.
4. `garimpo.ps1 expor` (publica a API só na sua tailnet, na porta `PORTA_API`, padrão 8797).
5. Instale o APK, ligue o Tailscale no celular, rode `garimpo.ps1 parear celular` e digite o código no app (vale 15 minutos). O app cria a chave no cofre do celular e manda só a parte pública.
6. Opcional: `garimpo.ps1 iniciar-com-windows` para a guarda voltar após reiniciar.

## Uso

| Comando | Faz |
|---|---|
| `garimpo.ps1 subir` | derruba VPNs de trabalho, liga a guarda e sobe tudo |
| `garimpo.ps1 descer` | para o torrent (API e verificação continuam) |
| `garimpo.ps1 estado` | guarda, VPNs, contêineres, antivírus |
| `garimpo.ps1 prisao` | lista o que ficou preso, com motivo e SHA-256 |
| `garimpo.ps1 liberar <hash> <n\|todos> [-Forcar]` | tira da prisão para a pasta final |
| `garimpo.ps1 parear <nome>` / `aparelhos` / `revogar <nome>` | acesso dos aparelhos |
| `garimpo.ps1 auditoria` | confere se a trilha de auditoria foi adulterada |
| `garimpo.ps1 indice` / `indice-limpar [fonte]` | tamanho do índice local; apaga tudo ou só o que uma fonte trouxe |
| `garimpo.ps1 logs [serviço]` | logs |

Arquivo infectado não sai pelo garimpo. Bloqueado (executável, disfarçado) só sai
com `-Forcar`; antes, confira o SHA-256 no VirusTotal.

## Estrutura

```
docker-compose.yml        serviços e isolamento
config/                   clamd.conf, destinos.toml, regras/ (YARA extras)
ops/garimpo.ps1           guarda e operação no Windows
servicos/comum            regras: nomes, magnet, .torrent, risco, título do lançamento, busca
servicos/api              API (axum)
servicos/sentinela        verificação (sem rede): conteúdo real, YARA-X, compactados, ClamAV, ffmpeg
servicos/sonda            peers agora, por rastreador UDP e DHT (dentro da VPN)
app/                      APK (Tauri 2): ui/ é a tela, src-tauri/ a casca em Rust
testes/e2e.ps1            teste de ponta a ponta sem internet
```

## Teste

```powershell
powershell -ExecutionPolicy Bypass -File testes\e2e.ps1
```

Sobe tudo num projeto separado (`garimpo-teste`) sem internet, monta torrents com
vídeo real, executável disfarçado, nome com controle bidirecional e o arquivo de
teste EICAR, e confere pareamento, autenticação, trava da guarda, magnet com
armadilhas, veredito de cada arquivo, prisão e liberação manual.

## APK

```bash
cd app && npm install
./node_modules/.bin/tauri android build --apk --target aarch64
```

O APK assinado sai em `app/src-tauri/gen/android/app/build/outputs/apk/universal/release/`.
A chave de assinatura (`gen/android/garimpo.jks` e `keystore.properties`) fica fora do git:
guarde uma cópia, sem ela não há atualização do app.
