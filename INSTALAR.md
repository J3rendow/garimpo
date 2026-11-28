# Instalar o garimpo em outro PC

Guia para quem nunca mexeu no projeto. Leva uns 30 minutos, a maior parte
esperando o Docker baixar e compilar.

## O que você precisa

| Item | Para quê |
|---|---|
| Windows 10 ou 11 | O controle (`ops\garimpo.ps1`) é PowerShell |
| [Docker Desktop](https://www.docker.com/products/docker-desktop/) com WSL 2 | Roda todos os serviços |
| [Git](https://git-scm.com/download/win) | Baixar e atualizar o projeto |
| Uma VPN pessoal com WireGuard e porta liberada (recomendada: ProtonVPN Plus) | O torrent sai por ela, nunca pelo seu IP |
| Uma pasta num HD com espaço (ex.: `D:\Garimpo`) | Onde cai o que passou pela verificação |
| Celular Android no mesmo Wi-Fi do PC | O app |

O repositório é privado: peça ao dono para te adicionar como colaborador no
GitHub antes de clonar.

## 1. Baixar e preparar

```powershell
git clone https://github.com/J3rendow/garimpo.git C:\garimpo
cd C:\garimpo
powershell -ExecutionPolicy Bypass -File ops\garimpo.ps1 instalar
```

O `instalar` cria o `.env`, gera as senhas internas em `segredos\` (fora do
git) e prepara a pasta de destino com execução bloqueada: nada ali dentro roda
com dois cliques.

## 2. Escolher a pasta e a VPN (`.env`)

Abra o `.env` no Bloco de Notas. O que importa:

| Variável | Exemplo | O que é |
|---|---|---|
| `DESTINO_PRINCIPAL` | `D:/Garimpo` | Pasta final. Use `/`, não `\` |
| `VPN_PROVEDOR` | `protonvpn` | Nome do provedor no [gluetun](https://github.com/qdm12/gluetun-wiki/tree/main/setup/providers) |
| `VPN_PAISES` | `Brazil,Switzerland` | Onde procurar servidor |
| `VPN_ENDERECO` | `10.2.0.2/32` | O `Address` do arquivo WireGuard (Proton costuma ser esse) |
| `LIMITE_GB` | `500` | Tamanho máximo somando os downloads |
| `PAREAMENTO_LIVRE` | `1` | 1: celular no mesmo Wi-Fi entra sozinho. 0: pede código |

Trocou a pasta depois de instalar? Rode o `instalar` de novo (ele bloqueia a
execução na pasta nova) e depois o `atualizar`.

## 3. Chave da VPN

Na ProtonVPN: conta no site, **Downloads → WireGuard configuration**, escolha
**Linux**, ligue **NAT-PMP (Port Forwarding)** e um servidor com o ícone P2P.
Baixe o `.conf`, abra no Bloco de Notas e copie só o valor de `PrivateKey`
para o arquivo `segredos\wireguard_private_key` (uma linha, sem mais nada).
Não instale o app da VPN: quem conecta é o contêiner.

Sem VPN ainda? Dá para testar 24 h pelo IP de casa com `subir -SemVpn`. O app
mostra um selo vermelho enquanto isso.

## 4. Subir

```powershell
powershell -ExecutionPolicy Bypass -File ops\garimpo.ps1 subir
powershell -ExecutionPolicy Bypass -File ops\garimpo.ps1 estado
```

A primeira vez compila tudo (uns 10 a 20 minutos). O `estado` deve mostrar
os contêineres de pé e "Guarda: liberado".

A guarda é um processo escondido que fica de olho em VPN de trabalho (Fortinet,
Check Point, Cisco, OpenVPN...): enquanto uma estiver ligada, o torrent para.
Para ela subir junto com o Windows:

```powershell
powershell -ExecutionPolicy Bypass -File ops\garimpo.ps1 iniciar-com-windows
```

## 5. Fontes de busca

Pelo app: **Estado → Fontes de busca e conexão do PC → Adicionar fonte**. O
catálogo traz só fontes públicas (sem login); ao cadastrar, o PC testa a fonte
antes de salvar. Na mesma tela dá para testar cada fonte, ligar, desligar e
tirar, e ver se o PC alcança o Prowlarr, o FlareSolverr (que passa pela barreira
anti-robô da Cloudflare, usada pelo 1337x) e a rede do torrent.

Boas para começar: The Pirate Bay, 1337x, Knaben, TorrentsCSV, LimeTorrents,
YTS (filmes), EZTV (séries) e Nyaa.si (anime).

Também dá pelo próprio Prowlarr, em <http://127.0.0.1:9696> (**Indexers → Add**).

## 6. Celular

1. Instale o APK da aba **Releases** do repositório (no celular, permita
   "instalar apps desconhecidos" quando pedir).
2. Com o celular no mesmo Wi-Fi do PC, abra o app. Ele procura o PC na rede e,
   com `PAREAMENTO_LIVRE=1`, entra sozinho.
3. Com `PAREAMENTO_LIVRE=0`, rode `garimpo.ps1 parear celular` no PC e digite o
   código que aparecer (vale 15 minutos).

Se o app não achar o PC, libere a porta no firewall do Windows (PowerShell como
administrador):

```powershell
New-NetFirewallRule -DisplayName "Garimpo (Wi-Fi de casa)" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8798 -Profile Private,Public
```

Fora de casa: instale o Tailscale no PC e no celular e rode `garimpo.ps1 expor`
no PC. Ele publica a API só na sua tailnet e grava o nome do PC no `.env`
(`ENDERECO_TAILNET`). Da próxima vez que o app abrir em casa, ele aprende esse
nome e, quando o Wi-Fi de casa não responder, troca sozinho para o Tailscale.
Se ainda não aprendeu, toque no selo do topo ("sem conexão com o PC") e digite
`nome-do-pc.xxxx.ts.net:8797`.

Para o APK já sair sabendo o PC (como o cli-bootstrap), compile com
`GARIMPO_ENDERECOS_FIXOS=http://nome-do-pc.xxxx.ts.net:8797,http://100.x.y.z:8797`
no ambiente. O endereço fica só no binário, fora do código.

## Uso do dia a dia

| Comando (`ops\garimpo.ps1 ...`) | O que faz |
|---|---|
| `estado` | Mostra se está tudo de pé |
| `descer` / `subir` | Para e liga o lado do torrent |
| `atualizar` | Depois de um `git pull`: recompila e recria só o que mudou |
| `aparelhos` / `revogar <nome>` | Lista os celulares que entraram e tira um |
| `prisao` / `liberar <hash> <n>` | O que a verificação segurou e como soltar |
| `logs [serviço]` | Log de um serviço |

Apagar pelo app manda para `.lixeira`, uma pasta escondida dentro do destino.
O item some de vez em 7 dias; até lá dá para recuperar pelo Explorer (ative
"itens ocultos").

## Atualizar

```powershell
cd C:\garimpo
git pull
powershell -ExecutionPolicy Bypass -File ops\garimpo.ps1 atualizar
```
