<#
  Teste de ponta a ponta sem internet (projeto docker "garimpo-teste").
  O lado do torrent sobe numa rede sem saida; um indexador Torznab falso
  responde na rede interna; os torrents de download sao montados aqui e os
  arquivos ja vao para a quarentena, como se tivessem sido baixados.
  As chamadas a API passam por testes/cliente.mjs, que assina como o celular.

  uso: powershell -ExecutionPolicy Bypass -File testes\e2e.ps1 [-Manter]
#>
param([switch]$Manter)

$ErrorActionPreference = 'Continue'
$Raiz = Split-Path -Parent $PSScriptRoot
$T = Join-Path $Raiz 'testes'
$P = @('compose', '-p', 'garimpo-teste', '--project-directory', $Raiz, '-f', "$Raiz\docker-compose.yml", '-f', "$Raiz\compose.teste.yml", '--env-file', "$T\.env.teste")
$Api = 'http://127.0.0.1:18790'
$Resultados = New-Object System.Collections.ArrayList

function Conferir([string]$nome, [bool]$ok, [string]$detalhe = '') {
  [void]$Resultados.Add([pscustomobject]@{ ok = $ok; nome = $nome; detalhe = $detalhe })
  $cor = if ($ok) { 'Green' } else { 'Red' }
  $marca = if ($ok) { 'OK  ' } else { 'FALHOU' }
  Write-Host "[$marca] $nome $detalhe" -ForegroundColor $cor
}
function Agora { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
function Gravar([string]$c, [string]$t) { [IO.File]::WriteAllText($c, $t, (New-Object Text.UTF8Encoding $false)) }
function Sha256Hex([string]$t) { ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($t))) -replace '-', '').ToLower() }
# Funcao simples (sem param): argumentos como --repetir chegam intactos ao node.
function Node-Saida { $o = & node "$T\cliente.mjs" @args; return ($o -join "`n") }
[Console]::OutputEncoding = [Text.Encoding]::UTF8

# Chamada assinada pelo cliente de teste. $corpo vira arquivo JSON.
function Chamar([string]$metodo, [string]$rota, $corpo = $null, [string[]]$extra = @()) {
  $args_ = @($metodo, $rota)
  if ($null -ne $corpo) { Gravar "$T\tmp\corpo.json" ($corpo | ConvertTo-Json -Depth 6 -Compress); $args_ += "$T\tmp\corpo.json" }
  $args_ += $extra
  $txt = Node-Saida @args_
  try { return ($txt | ConvertFrom-Json) } catch { return [pscustomobject]@{ status = 0; dados = $null; bruto = $txt } }
}
function Fluxo([string]$rota) {
  $linhas = & node "$T\cliente.mjs" fluxo $rota
  return @($linhas | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
}

# ---------------------------------------------------------------- preparo
Write-Host '== preparando' -ForegroundColor Cyan
if (-not (Test-Path "$Raiz\segredos\qbit_senha") -or -not (Test-Path "$Raiz\segredos\sonda_chave")) {
  & powershell -NoProfile -ExecutionPolicy Bypass -File "$Raiz\ops\garimpo.ps1" instalar | Out-Null
}
New-Item -ItemType Directory -Force "$Raiz\config\regras" | Out-Null
& docker @P down -v --remove-orphans 2>&1 | Out-Null
foreach ($d in 'destino', 'estado', 'tmp', 'dados', 'config') { Remove-Item -Recurse -Force (Join-Path $T $d) -ErrorAction SilentlyContinue }
New-Item -ItemType Directory -Force "$T\destino", "$T\estado", "$T\tmp", "$T\config", "$T\dados\qbittorrent\qBittorrent", "$T\dados\prowlarr" | Out-Null
Copy-Item "$Raiz\dados\qbittorrent\qBittorrent\qBittorrent.conf" "$T\dados\qbittorrent\qBittorrent\"
Copy-Item "$Raiz\dados\prowlarr\config.xml" "$T\dados\prowlarr\"
Copy-Item "$Raiz\config\destinos.toml" "$T\config\"

function Guarda([bool]$liberado, [string]$motivo = $null, [long]$quando = (Agora), [string]$ipCasa = $null) {
  $g = @{ atualizado_em = $quando; liberado = $liberado; vpns_trabalho = @(); motivo = $motivo }
  if ($ipCasa) { $g['ip_casa_sha256'] = Sha256Hex $ipCasa }
  Gravar "$T\estado\guarda.json" ($g | ConvertTo-Json -Compress)
}
Guarda $true
Gravar "$T\estado\pareamento.json" (@{ nome = 'celular-teste'; codigo_sha256 = (Sha256Hex '123456'); expira_em = ((Agora) + 600) } | ConvertTo-Json -Compress)

Write-Host '== subindo (sem internet)' -ForegroundColor Cyan
& docker @P up -d --build 2>&1 | Select-Object -Last 4
$pronto = $false
for ($i = 0; $i -lt 90; $i++) { try { $s = Invoke-RestMethod "$Api/saude" -TimeoutSec 2; if ($s.ok) { $pronto = $true; break } } catch { }; Start-Sleep 2 }
Conferir 'API respondeu /saude (pelo porteiro)' $pronto

# A API nao pode ter rede com saida: todas as redes dela sao internas.
$redes = (& docker inspect garimpo-teste-api-1 --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}').Trim() -split ' '
$todasInternas = $true
foreach ($r in $redes) { if ((& docker network inspect $r --format '{{.Internal}}').Trim() -ne 'true') { $todasInternas = $false } }
Conferir 'API so em redes internas (sem rota para a internet)' ($todasInternas -and $redes.Count -ge 2) "($($redes -join ', '))"

# ---------------------------------------------------------------- pareamento e assinatura
Remove-Item -Force "$T\estado\chave-teste.pem", "$T\estado\aparelho-teste.json" -ErrorAction SilentlyContinue
$r = Node-Saida parear 000000 | ConvertFrom-Json
Conferir 'codigo errado recusado' ($r.status -eq 403) "($($r.status))"
$r = Node-Saida parear 123456 | ConvertFrom-Json
Conferir 'pareia com prova da chave' ($r.status -eq 200 -and $r.dados.id) "aparelho=$($r.dados.aparelho) tipo=$($r.dados.tipo)"
$r = Node-Saida parear 123456 | ConvertFrom-Json
Conferir 'codigo nao serve duas vezes' ($r.status -eq 403)
$r = Chamar 'GET' '/v1/estado' $null @('--sem-assinatura')
Conferir 'pedido sem assinatura recusado' ($r.status -eq 401) "($($r.status))"
$r = Chamar 'GET' '/v1/estado' $null @('--adulterar')
Conferir 'assinatura adulterada recusada' ($r.status -eq 401) "($($r.status))"
$r = Chamar 'GET' '/v1/estado' $null @('--repetir')
Conferir 'pedido repetido (mesmo nonce) recusado' ($r.status -eq 200 -and $r.repetido.status -eq 401) "($($r.status) depois $($r.repetido.status))"
$r = Chamar 'GET' '/v1/estado'
Conferir 'estado com assinatura' ($r.status -eq 200 -and $r.dados.guarda.liberado) "guarda=$($r.dados.guarda.motivo)"

# ---------------------------------------------------------------- busca ao vivo
Write-Host '== indexador falso no Prowlarr' -ForegroundColor Cyan
$ix = & node "$T\prowlarr-falso.mjs" $Raiz
Conferir 'indexador falso cadastrado' ($LASTEXITCODE -eq 0) "$ix"
Start-Sleep 2
$ev = Fluxo '/v1/busca/ao-vivo?q=filme+teste+2024+4k&categoria='
$tipos = @($ev | ForEach-Object { $_.tipo })
$inicio = $ev | Where-Object { $_.tipo -eq 'inicio' } | Select-Object -First 1
Conferir 'fluxo traz inicio, fonte, itens e fim' (($tipos -contains 'inicio') -and ($tipos -contains 'fonte') -and ($tipos -contains 'itens') -and ($tipos -contains 'fim')) "($(($tipos | Select-Object -Unique) -join ','))"
Conferir 'busca entendeu "4k" como 2160p e tirou dos termos' ($inicio.consulta.resolucao -eq '2160p' -and $inicio.consulta.termos -eq 'filme teste 2024') "termos='$($inicio.consulta.termos)'"
$fonte = $ev | Where-Object { $_.tipo -eq 'fonte' -and $_.id -ne 0 } | Select-Object -First 1
Conferir 'fonte respondeu' ($fonte.estado -eq 'ok' -and $fonte.itens -ge 5) "($($fonte.nome): $($fonte.estado), $($fonte.itens) itens, $($fonte.ms) ms)"
$fonteIndice = $ev | Where-Object { $_.tipo -eq 'fonte' -and $_.id -eq 0 } | Select-Object -First 1
Conferir 'indice local responde primeiro (vazio na primeira busca)' ($null -ne $fonteIndice -and $fonteIndice.itens -eq 0 -and $tipos.IndexOf('fonte') -lt $tipos.IndexOf('itens')) "($($fonteIndice.nome): $($fonteIndice.itens) itens, $($fonteIndice.ms) ms)"
$itens = @{}
foreach ($e in ($ev | Where-Object { $_.tipo -eq 'itens' })) { foreach ($it in $e.itens) { $itens[$it.id] = $it } }
$uhd = $itens['1111111111111111111111111111111111111111']
Conferir 'lancamento lido do titulo' ($uhd.lancamento.resolucao -eq '2160p' -and $uhd.lancamento.codec -eq 'HEVC' -and $uhd.lancamento.ano -eq 2024 -and $uhd.lancamento.grupo -eq 'GRUPO') "($($uhd.lancamento.obra) $($uhd.lancamento.resolucao) $($uhd.lancamento.codec))"
$bd = $itens['2222222222222222222222222222222222222222']
Conferir 'versoes da mesma obra agrupam' ($uhd.lancamento.chave -eq $bd.lancamento.chave -and $uhd.lancamento.chave -eq 'filme teste|2024') "($($uhd.lancamento.chave))"
Conferir 'gravacao de cinema marcada' ($itens['3333333333333333333333333333333333333333'].lancamento.cam -eq $true)
Conferir 'isca no titulo vira alerta' (@($itens['5555555555555555555555555555555555555555'].alertas).Count -gt 0)
$serie = $itens['4444444444444444444444444444444444444444']
Conferir 'episodio de serie lido' ($serie.lancamento.temporada -eq 1 -and $serie.lancamento.episodio -eq 2)
Conferir 'data de publicacao veio' ($uhd.publicado -gt ((Agora) - 3 * 86400))
$r = Chamar 'GET' '/v1/busca?q=filme+teste+2024&dias=7'
$ids = @($r.dados.itens | ForEach-Object { $_.id })
Conferir 'filtro por data (7 dias) no servidor' ($r.status -eq 200 -and ($ids -contains '1111111111111111111111111111111111111111') -and -not ($ids -contains '2222222222222222222222222222222222222222')) "($($r.dados.total) itens)"
$ev2 = Fluxo '/v1/busca/ao-vivo?modo=novidades'
Conferir 'novidades sem texto' (@($ev2 | Where-Object { $_.tipo -eq 'itens' }).Count -gt 0)
$ev3 = Fluxo '/v1/busca/ao-vivo?q=filme+teste+2024+4k&categoria='
Conferir 'mesma busca vem do cache' (($ev3 | Where-Object { $_.tipo -eq 'inicio' }).de_cache -eq $true)
# Indice local: o que as fontes devolveram ficou guardado e responde na busca seguinte.
$r = Chamar 'GET' '/v1/indice'
Conferir 'indice local guardou os resultados' ($r.status -eq 200 -and $r.dados.total -ge 5 -and @($r.dados.fontes | Where-Object { $_.nome -eq 'Falso' }).Count -eq 1) "($($r.dados.total) torrents, $($r.dados.bytes) bytes)"
$ev4 = Fluxo '/v1/busca/ao-vivo?q=serie+teste+s01'
$fi4 = $ev4 | Where-Object { $_.tipo -eq 'fonte' -and $_.id -eq 0 } | Select-Object -First 1
$it4 = @{}
foreach ($e in ($ev4 | Where-Object { $_.tipo -eq 'itens' })) { foreach ($it in $e.itens) { $it4[$it.id] = $it } }
Conferir 'busca seguinte acha no indice (sem acento, temporada)' ($fi4.itens -ge 1) "($($fi4.itens) itens em $($fi4.ms) ms)"
Conferir 'item do indice e substituido pelo que a fonte devolve agora' ($it4['4444444444444444444444444444444444444444'].do_indice -ne $true -and $it4['4444444444444444444444444444444444444444'].fontes -contains 'Falso')

# ---------------------------------------------------------------- conteudo de teste
Write-Host '== montando torrents de teste' -ForegroundColor Cyan
$tmp = "$T\tmp"
& docker run --rm --entrypoint ffmpeg -v "${tmp}:/out" garimpo/sentinela:local -v error -f lavfi -i testsrc=duration=4:size=320x240:rate=10 -c:v mpeg4 -y /out/video.mkv
& docker run --rm --entrypoint ffmpeg -v "${tmp}:/out" garimpo/sentinela:local -v error -f lavfi -i testsrc=size=320x240 -frames:v 1 -y /out/capa.png
Conferir 'ffmpeg gerou video e imagem' ((Test-Path "$tmp\video.mkv") -and (Test-Path "$tmp\capa.png"))

$bidi = 'contrato' + [char]0x202E + 'fdp.exe'
$specs = @(
  @{ name = 'Documentario Teste'; files = @(
      @{ path = 'video.mkv'; kind = 'copy'; src = "$tmp\video.mkv" },
      @{ path = 'capa.png'; kind = 'copy'; src = "$tmp\capa.png" },
      @{ path = 'legendas/pt.srt'; kind = 'text'; text = "1`n00:00:01,000 --> 00:00:02,000`nOla`n" },
      @{ path = 'notas.txt'; kind = 'text'; text = 'notas do documentario' }) },
  @{ name = 'Filme Golpe 1080p'; files = @(
      @{ path = 'filme.mkv'; kind = 'copy'; src = "$tmp\video.mkv" },
      @{ path = 'codec.exe'; kind = 'pe' },
      @{ path = 'foto.jpg'; kind = 'pe' },
      @{ path = $bidi; kind = 'pe' },
      @{ path = 'leia.txt'; kind = 'eicar' }) }
)
$torrents = @()
$n = 0
$senha = (Get-Content "$Raiz\segredos\qbit_senha" -Raw).Trim()
foreach ($s in $specs) {
  $n++
  $specF = "$tmp\spec$n.json"; Gravar $specF ($s | ConvertTo-Json -Depth 5)
  New-Item -ItemType Directory -Force "$tmp\t$n\conteudo" | Out-Null
  $saida = & node "$T\fazer-torrent.mjs" $specF "$T\dados\qbittorrent\t$n.torrent" "$tmp\t$n\conteudo" | ConvertFrom-Json
  $h = $saida.infohash
  # Grava os arquivos na quarentena, como o qBittorrent faria. O EICAR e escrito so dentro do volume.
  # Vai num script (e nao em -c) porque o PowerShell 5.1 perde aspas nos argumentos.
  $sh = "set -e`nmkdir -p '/q/$h'`ncp -a /src/conteudo/. '/q/$h/'`n"
  foreach ($e in $saida.eicar) { $sh += "printf '%s%s' `"`$A`" `"`$B`" > '/q/$h/$e'`n" }
  $sh += "chown -R 1500:1500 '/q/$h'`nchmod -R g+rwX '/q/$h'`n"
  Gravar "$tmp\t$n\preparar.sh" $sh
  & docker run --rm --user 0 --network none -e 'A=X5O!P%@AP[4\PZX54(P^)7CC)7}$' -e 'B=EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' `
    -v "garimpo-teste_quarentena:/q" -v "$tmp\t${n}:/src:ro" --entrypoint sh garimpo/sentinela:local /src/preparar.sh
  $add = 'curl -s -c /tmp/c --data-urlencode username=garimpo --data-urlencode "password=$QS" http://127.0.0.1:8080/api/v2/auth/login >/dev/null && ' +
         "curl -s -b /tmp/c -F torrents=@/config/t$n.torrent -F savepath=/quarentena/$h -F tags=garimpo,previa -F stopped=true -F paused=true -F autoTMM=false http://127.0.0.1:8080/api/v2/torrents/add"
  $resp = & docker @P exec -T -e "QS=$senha" qbittorrent sh -c $add
  Conferir "torrent $n adicionado ($h)" ($resp -match 'Ok|"success_count":1') "$resp"
  $torrents += $h
}

# ---------------------------------------------------------------- previa e download
foreach ($h in $torrents) {
  $r = $null
  for ($i = 0; $i -lt 20; $i++) { $r = Chamar 'GET' "/v1/previa/$h"; if ($r.dados.estado -eq 'pronto') { break }; Start-Sleep 1 }
  Conferir "previa de $h pronta" ($r.dados.estado -eq 'pronto') "$(@($r.dados.arquivos).Count) arquivos"
  foreach ($a in $r.dados.arquivos) { Write-Host "      [$($a.indice)] $($a.nivel.PadRight(9)) $($a.caminho)" }
  foreach ($a in $r.dados.alertas) { Write-Host "      alerta ($($a.gravidade)): $($a.texto)" -ForegroundColor Yellow }
  $todos = @($r.dados.arquivos | ForEach-Object { $_.indice })
  if ($h -eq $torrents[1]) {
    $sem = Chamar 'POST' '/v1/downloads' @{ infohash = $h; destino = 'principal'; arquivos = $todos }
    Conferir 'bloqueados exigem confirmacao' ($sem.status -eq 422) "($($sem.status))"
    Conferir 'alerta de video com executavel' (@($r.dados.alertas | Where-Object { $_.gravidade -eq 'bloqueado' }).Count -gt 0)
  }
  $d = Chamar 'POST' '/v1/downloads' @{ infohash = $h; destino = 'principal'; arquivos = $todos; incluir_bloqueados = $true }
  Conferir "download de $h aceito" ($d.status -eq 200) "($($d.status) $($d.dados.erro))"
}

Write-Host '== esperando download (dados locais) e verificacao' -ForegroundColor Cyan
$finais = @{}
foreach ($h in $torrents) {
  $v = $null
  for ($i = 0; $i -lt 120; $i++) {
    $v = Chamar 'GET' "/v1/downloads/$h"
    if ($v.dados.estado -in @('concluido', 'erro')) { break }
    Start-Sleep 2
  }
  $finais[$h] = $v.dados
  Conferir "torrent $h verificado" ($v.dados.estado -eq 'concluido') "estado=$($v.dados.estado) $($v.dados.detalhe)"
  foreach ($a in $v.dados.relatorio.arquivos) {
    Write-Host "      [$($a.indice)] $($a.veredito.PadRight(9)) $($a.caminho)  tipo=$($a.tipo_real) av=$($a.antivirus)"
    foreach ($m in $a.motivos) { Write-Host "            - $m" -ForegroundColor DarkGray }
  }
}

$r1 = $finais[$torrents[0]].relatorio
Conferir 'documentario: tudo liberado' ($r1.resumo.liberados -eq 4) "liberados=$($r1.resumo.liberados)"
Conferir 'documentario: arquivos na pasta final' ((Test-Path "$T\destino\Documentario Teste\video.mkv") -and (Test-Path "$T\destino\Documentario Teste\legendas\pt.srt"))
$r2 = $finais[$torrents[1]].relatorio
$porNome = @{}; foreach ($a in $r2.arquivos) { $porNome[$a.caminho] = $a }
Conferir 'golpe: EICAR infectado' ($porNome['Filme Golpe 1080p/leia.txt'].veredito -eq 'infectado')
Conferir 'golpe: foto.jpg que e executavel bloqueada' ($porNome['Filme Golpe 1080p/foto.jpg'].veredito -eq 'bloqueado')
Conferir 'golpe: codec.exe bloqueado' ($porNome['Filme Golpe 1080p/codec.exe'].veredito -in @('bloqueado', 'infectado'))
$bidiItem = $r2.arquivos | Where-Object { $_.caminho -like '*contrato*' }
Conferir 'golpe: nome com bidi limpo e bloqueado' ($bidiItem.veredito -in @('bloqueado', 'infectado') -and $bidiItem.caminho -notmatch [char]0x202E) "$($bidiItem.caminho)"
Conferir 'golpe: video preso junto' ($porNome['Filme Golpe 1080p/filme.mkv'].veredito -eq 'revisao')
Conferir 'golpe: nada na pasta final' (-not (Test-Path "$T\destino\Filme Golpe 1080p"))

# ---------------------------------------------------------------- prisao e liberacao manual
Write-Host '== prisao' -ForegroundColor Cyan
& docker @P run --rm --no-deps -T sentinela prisao | Select-Object -First 8
$h2 = $torrents[1]
$o = & docker @P run --rm --no-deps -T sentinela liberar $h2 $porNome['Filme Golpe 1080p/leia.txt'].indice --forcar
Conferir 'infectado nao sai nem com --forcar' (($o -join ' ') -match 'infectado') "$o"
$o = & docker @P run --rm --no-deps -T sentinela liberar $h2 $porNome['Filme Golpe 1080p/codec.exe'].indice
Conferir 'bloqueado exige --forcar' (($o -join ' ') -match 'forcar') "$o"
$o = & docker @P run --rm --no-deps -T sentinela liberar $h2 $porNome['Filme Golpe 1080p/filme.mkv'].indice
Conferir 'video em revisao liberado manualmente' (Test-Path "$T\destino\Filme Golpe 1080p\filme.mkv") "$o"

# ---------------------------------------------------------------- .torrent enviado pelo celular
$r = Chamar 'POST' '/v1/torrent' $null @("@$T\dados\qbittorrent\t1.torrent")
Conferir '.torrent enviado vira previa (ja existente)' ($r.status -eq 200 -and $r.dados.infohash -eq $torrents[0]) "($($r.status) $($r.dados.erro))"
Gravar "$tmp\lixo.torrent" 'isto nao e bencode'
$r = Chamar 'POST' '/v1/torrent' $null @("@$tmp\lixo.torrent")
Conferir '.torrent invalido recusado' ($r.status -eq 400) "($($r.status))"

# ---------------------------------------------------------------- magnet com armadilhas
Write-Host '== magnet com armadilhas' -ForegroundColor Cyan
$hm = ((1..40) | ForEach-Object { '0123456789abcdef'[(Get-Random -Maximum 16)] }) -join ''
$mag = "magnet:?xt=urn:btih:$hm&dn=teste&ws=http%3A%2F%2F127.0.0.1%3A8790%2Fv1&x.pe=10.0.0.5%3A6881&tr=http%3A%2F%2F192.168.0.1%2Fannounce&tr=http%3A%2F%2Fmaquina.tail0000.ts.net%2Fa&tr=udp%3A%2F%2Ftracker.opentrackr.org%3A1337%2Fannounce"
$r = Chamar 'POST' '/v1/previa' @{ magnet = $mag }
Conferir 'magnet aceito' ($r.status -eq 200) "($($r.status) $($r.dados.erro))"
$tr = & docker @P exec -T -e "QS=$senha" qbittorrent sh -c ('curl -s -c /tmp/c --data-urlencode username=garimpo --data-urlencode "password=$QS" http://127.0.0.1:8080/api/v2/auth/login >/dev/null && ' + "curl -s -b /tmp/c 'http://127.0.0.1:8080/api/v2/torrents/trackers?hash=$hm'")
$trTxt = $tr -join ''
Conferir 'tracker de rede local descartado' (($trTxt -notmatch '192\.168') -and ($trTxt -notmatch 'ts\.net') -and ($trTxt -match 'opentrackr'))
Conferir 'semente web e peer embutido descartados' ($trTxt -notmatch '127\.0\.0\.1' -and $trTxt -notmatch '10\.0\.0\.5')
$r = Chamar 'DELETE' "/v1/previa/$hm"
Conferir 'previa fechada' ($r.status -eq 200)

# ---------------------------------------------------------------- travas
Guarda $false 'VPN de trabalho ligada: vpn-trabalho'
$r = Chamar 'POST' '/v1/previa' @{ magnet = "magnet:?xt=urn:btih:$hm" }
Conferir 'com VPN de trabalho, a API trava' ($r.status -eq 423) "($($r.status) $($r.dados.erro))"
# Travado, a busca nao vai para a rede: responde so com o indice local e avisa.
$evT = Fluxo '/v1/busca/ao-vivo?q=filme+teste'
$avisoT = $evT | Where-Object { $_.tipo -eq 'aviso' } | Select-Object -First 1
$fontesT = @($evT | Where-Object { $_.tipo -eq 'fonte' })
$itT = @{}
foreach ($e in ($evT | Where-Object { $_.tipo -eq 'itens' })) { foreach ($it in $e.itens) { $itT[$it.id] = $it } }
Conferir 'travado: a busca responde so com o indice local' (("$($avisoT.texto)" -match 'Travado') -and $itT.Count -ge 3 -and $fontesT.Count -eq 1 -and $fontesT[0].id -eq 0 -and $itT['1111111111111111111111111111111111111111'].do_indice -eq $true) "($($itT.Count) itens do indice; aviso: $($avisoT.texto))"
$r = Chamar 'GET' '/v1/busca?q=serie+teste'
Conferir 'travado: busca em paginas tambem vem do indice' ($r.status -eq 200 -and @($r.dados.avisos).Count -ge 1 -and @($r.dados.itens | Where-Object { $_.id -eq '4444444444444444444444444444444444444444' }).Count -eq 1) "($($r.status), $($r.dados.total) itens)"
Guarda $true $null ((Agora) - 999999)
$r = Chamar 'POST' '/v1/previa' @{ magnet = "magnet:?xt=urn:btih:$hm" }
Conferir 'guarda parada (batimento velho) tambem trava' ($r.status -eq 423) "($($r.status) $($r.dados.erro))"
# Vazamento: a VPN informa o mesmo IP que a casa.
& docker run --rm --user 0 -v "garimpo-teste_gluetun-estado:/g" --entrypoint sh garimpo/sentinela:local -c 'echo 203.0.113.9 > /g/ip'
Guarda $true $null (Agora) '203.0.113.9'
$r = Chamar 'POST' '/v1/previa' @{ magnet = "magnet:?xt=urn:btih:$hm" }
Conferir 'VPN vazando trava a API' ($r.status -eq 423 -and "$($r.dados.erro)" -match 'vazando') "($($r.status) $($r.dados.erro))"
Guarda $true $null (Agora) '198.51.100.7'
$r = Chamar 'GET' '/v1/estado'
Conferir 'IP diferente do de casa libera' ($r.dados.guarda.liberado -eq $true) "($($r.dados.guarda.motivo))"

# ---------------------------------------------------------------- auditoria e revogacao
$r = Chamar 'GET' '/v1/eventos'
Conferir 'trilha de auditoria integra' ($r.dados.integra -eq $true -and @($r.dados.eventos).Count -ge 5) "$(@($r.dados.eventos).Count) eventos"
$o = & docker @P exec -T api garimpo-api auditoria
Conferir 'auditoria pela linha de comando' (($o -join ' ') -match 'integra|íntegra') "$o"
$o = & docker @P exec -T api garimpo-api revogar celular-teste
Start-Sleep 6
$r = Chamar 'GET' '/v1/estado'
Conferir 'aparelho revogado perde acesso' ($r.status -eq 401) "($($r.status) $($r.dados.erro))"

# ---------------------------------------------------------------- resumo
$falhas = @($Resultados | Where-Object { -not $_.ok })
Write-Host ''
if ($falhas.Count -eq 0) { Write-Host "TUDO OK ($($Resultados.Count) verificacoes)" -ForegroundColor Green }
else { Write-Host "$($falhas.Count) FALHA(S) de $($Resultados.Count):" -ForegroundColor Red; $falhas | ForEach-Object { Write-Host "  - $($_.nome) $($_.detalhe)" -ForegroundColor Red } }
if (-not $Manter) { & docker @P down -v --remove-orphans 2>&1 | Out-Null }
exit $falhas.Count
