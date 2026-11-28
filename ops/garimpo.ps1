<#
.SYNOPSIS
  Operacao do garimpo no Windows.

.DESCRIPTION
  garimpo.ps1 instalar            gera segredos, configs e a pasta de destino (protegida contra execucao)
  garimpo.ps1 subir               derruba as VPNs de trabalho, liga a guarda e sobe tudo
  garimpo.ps1 descer [-Tudo]      para o lado do torrent (com -Tudo, para tudo)
  garimpo.ps1 atualizar           recompila e recria so o que mudou, sem trocar o modo
  garimpo.ps1 estado              mostra guarda, VPNs, conteineres e antivirus
  garimpo.ps1 parear <nome>       gera codigo de 6 digitos para um aparelho novo (vale 5 min)
  garimpo.ps1 aparelhos           lista aparelhos pareados (e onde a chave de cada um mora)
  garimpo.ps1 revogar <nome>      tira o acesso de um aparelho na hora
  garimpo.ps1 auditoria           confere se a trilha de auditoria foi adulterada
  garimpo.ps1 indice              tamanho e fontes do indice local (o que as buscas ja viram)
  garimpo.ps1 indice-limpar [fonte]  apaga o indice local, ou so o que uma fonte trouxe
  garimpo.ps1 prisao              lista o que ficou preso na verificacao
  garimpo.ps1 liberar <hash> <n|todos> [-Forcar]
  garimpo.ps1 expor               publica a API no Tailscale (so na sua tailnet)
  garimpo.ps1 demo [-Parar]       demonstracao sem VPN: busca com resultados de mentira, na porta 8798
  garimpo.ps1 iniciar-com-windows registra a guarda para rodar ao entrar no Windows
  garimpo.ps1 logs [servico]
  garimpo.ps1 guarda              laco da guarda (o subir ja liga em segundo plano)
#>
param(
  [Parameter(Position = 0)][string]$Comando = 'estado',
  [Parameter(Position = 1)][string]$Arg1,
  [Parameter(Position = 2)][string]$Arg2,
  [switch]$Forcar,
  [switch]$Tudo,
  [switch]$Sim,
  [switch]$Parar,
  # Temporario: torrent sem a VPN pessoal, pelo IP de casa. Vale 24 h.
  [switch]$SemVpn
)

# 'Continue' de proposito: no PowerShell 5.1, 'Stop' transforma qualquer aviso
# de programa externo no stderr em excecao. Os erros que importam usam throw.
$ErrorActionPreference = 'Continue'
$Raiz = Split-Path -Parent $PSScriptRoot
$Estado = Join-Path $Raiz 'estado'
$Segredos = Join-Path $Raiz 'segredos'
$LadoTorrent = @('gluetun', 'qbittorrent', 'prowlarr', 'sonda', 'flaresolverr')
$PrazoSemVpn = 24 * 3600

# Modo do lado do torrent: 'vpn' (padrao) ou 'sem-vpn' (temporario, expira).
function Ler-Modo {
  $f = Join-Path $Estado 'modo.json'
  if (-not (Test-Path $f)) { return [pscustomobject]@{ modo = 'vpn'; expira_em = 0 } }
  try { return (Get-Content $f -Raw | ConvertFrom-Json) } catch { return [pscustomobject]@{ modo = 'vpn'; expira_em = 0 } }
}
function Sem-Vpn-Ativo { $m = Ler-Modo; return ($m.modo -eq 'sem-vpn' -and $m.expira_em -gt [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) }
function Sem-Vpn-Expirado { $m = Ler-Modo; return ($m.modo -eq 'sem-vpn' -and $m.expira_em -le [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) }

# Arquivos do compose conforme o modo. No modo sem VPN entra compose.sem-vpn.yml.
function Atualizar-Compose {
  $script:Compose = @('compose', '--project-directory', $Raiz, '-f', (Join-Path $Raiz 'docker-compose.yml'))
  if (Sem-Vpn-Ativo) { $script:Compose += @('-f', (Join-Path $Raiz 'compose.sem-vpn.yml')) }
}
Atualizar-Compose

# Clientes de VPN de trabalho reconhecidos pelo adaptador de rede.
# A VPN pessoal do garimpo roda dentro do Docker (gluetun) e nao aparece aqui.
$AdaptadoresTrabalho = 'Fortinet|Check Point|Cisco|AnyConnect|GlobalProtect|PANGP|Pulse|Ivanti|SonicWall|Juniper|OpenVPN'

function Escrever([string]$t, [string]$cor = 'Gray') { Write-Host $t -ForegroundColor $cor }
function Agora { [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }

function Rodar-Compose {
  & docker @Compose @args
  if ($LASTEXITCODE -ne 0) { throw "docker $($args -join ' ') falhou ($LASTEXITCODE)" }
}

function Ler-Env {
  $f = Join-Path $Raiz '.env'
  $h = @{}
  if (Test-Path $f) {
    foreach ($l in Get-Content $f) {
      if ($l -match '^\s*([A-Z_]+)\s*=\s*(.*)$') { $h[$Matches[1]] = $Matches[2].Trim() }
    }
  }
  return $h
}

function Gravar-Utf8([string]$caminho, [string]$texto) {
  $tmp = "$caminho.tmp"
  [IO.File]::WriteAllText($tmp, $texto, (New-Object Text.UTF8Encoding $false))
  Move-Item -Force $tmp $caminho
}

function Aleatorio([int]$bytes) {
  $b = New-Object byte[] $bytes
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  return $b
}

function Base64Url([byte[]]$b) { [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }

function Sha256Hex([string]$t) {
  $h = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($t))
  return ([BitConverter]::ToString($h) -replace '-', '').ToLower()
}

# ---------------------------------------------------------------- VPNs de trabalho

function Caminho-VpnCli {
  foreach ($p in @("$env:ProgramFiles\OpenVPN Client\vpn.exe", "$env:LOCALAPPDATA\Programs\OpenVPN Client\vpn.exe")) {
    if (Test-Path $p) { return $p }
  }
  return $null
}

# Devolve a lista de VPNs de trabalho de pe: @{ nome; via; perfil }.
# Na duvida, trava: se nao der para consultar, conta como VPN ligada.
function VPNs-Trabalho {
  $lista = @()
  $cli = Caminho-VpnCli
  if ($cli) {
    try {
      $saida = (& $cli status 2>$null | Out-String).Trim()
      if (-not $saida) { throw 'sem saida' }
      $j = $saida | ConvertFrom-Json
      if ($j.app -eq 'running' -or $j.sessions) {
        foreach ($s in @($j.sessions)) {
          if ($s -and $s.state -and $s.state -ne 'disconnected') {
            $lista += [pscustomobject]@{ nome = "$($s.profile) ($($s.state))"; via = 'vpn-client'; perfil = $s.profile }
          }
        }
      }
    } catch {
      $lista += [pscustomobject]@{ nome = 'vpn-client sem resposta legivel'; via = 'falha'; perfil = $null }
    }
  }
  try {
    $ads = Get-NetAdapter -ErrorAction Stop | Where-Object {
      $_.Status -eq 'Up' -and $_.InterfaceDescription -match $AdaptadoresTrabalho -and $_.InterfaceDescription -notmatch 'Tailscale'
    }
    foreach ($a in $ads) {
      $lista += [pscustomobject]@{ nome = "$($a.Name): $($a.InterfaceDescription)"; via = 'adaptador'; perfil = $null }
    }
  } catch {
    $lista += [pscustomobject]@{ nome = 'nao deu para listar os adaptadores de rede'; via = 'falha'; perfil = $null }
  }
  return , $lista
}

function Derrubar-VPNsTrabalho {
  $vpns = VPNs-Trabalho
  if ($vpns.Count -eq 0) { Escrever 'Nenhuma VPN de trabalho ligada.' 'Green'; return }
  $cli = Caminho-VpnCli
  foreach ($v in $vpns) {
    if ($v.via -eq 'vpn-client' -and $cli) {
      Escrever "Desligando a VPN de trabalho $($v.perfil)..." 'Yellow'
      & $cli disconnect $v.perfil | Out-Null
    }
  }
  Start-Sleep -Seconds 3
  $restantes = VPNs-Trabalho
  if ($restantes.Count -gt 0) {
    $nomes = ($restantes | ForEach-Object { $_.nome }) -join '; '
    throw "Ainda ha VPN de trabalho ligada: $nomes. Desligue no cliente dela e rode de novo."
  }
  Escrever 'VPNs de trabalho desligadas.' 'Green'
}

# ---------------------------------------------------------------- guarda

function Desejado { $f = Join-Path $Estado 'desejado'; if (Test-Path $f) { (Get-Content $f -Raw).Trim() } else { 'desligado' } }
function Definir-Desejado([string]$v) { New-Item -ItemType Directory -Force $Estado | Out-Null; Gravar-Utf8 (Join-Path $Estado 'desejado') $v }

$script:IpCasaHash = $null

# Hash do IP publico de casa. Se a VPN mostrar o mesmo IP, ela esta vazando: a API trava.
function Atualizar-IpCasa {
  try {
    $t = Invoke-RestMethod -Uri 'https://cloudflare.com/cdn-cgi/trace' -TimeoutSec 8 -UseBasicParsing
    $ip = ($t -split "`n" | Where-Object { $_ -like 'ip=*' } | Select-Object -First 1) -replace '^ip=', ''
    if ($ip) { $script:IpCasaHash = Sha256Hex $ip.Trim() }
  } catch { }
}

function Batimento([bool]$liberado, [string[]]$vpns, [string]$motivo) {
  $obj = [ordered]@{ atualizado_em = (Agora); liberado = $liberado; vpns_trabalho = @($vpns); motivo = $motivo; ip_casa_sha256 = $script:IpCasaHash; sem_vpn = (Sem-Vpn-Ativo) }
  Gravar-Utf8 (Join-Path $Estado 'guarda.json') ($obj | ConvertTo-Json -Compress)
}

function Torrent-Rodando {
  $ids = & docker @Compose ps -q --status running @LadoTorrent 2>$null
  return [bool]($ids | Where-Object { $_ })
}

function Registrar([string]$t) {
  $linha = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $t"
  Add-Content -Path (Join-Path $Estado 'guarda.log') -Value $linha -Encoding UTF8
}

function Guarda-Rodando {
  $f = Join-Path $Estado 'guarda.pid'
  if (-not (Test-Path $f)) { return $false }
  $id = [int]((Get-Content $f -Raw).Trim())
  $p = Get-Process -Id $id -ErrorAction SilentlyContinue
  return [bool]($p -and $p.ProcessName -match 'powershell|pwsh')
}

function Iniciar-Guarda {
  if (Guarda-Rodando) { return }
  $p = Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -PassThru -ArgumentList @(
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", 'guarda')
  Gravar-Utf8 (Join-Path $Estado 'guarda.pid') "$($p.Id)"
  Escrever "Guarda ligada (processo $($p.Id))." 'Green'
}

# Marca de "veio da internet" (Mark of the Web) e verificacao do Defender
# em tudo que a sentinela liberou. O Windows passa a avisar antes de abrir.
function Marcar-Liberados([string]$pasta) {
  if (-not $pasta -or -not (Test-Path $pasta)) { return }
  $limite = (Get-Date).AddDays(-2)
  $novos = Get-ChildItem -LiteralPath $pasta -Recurse -File -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -gt $limite -and $_.Name -notlike '.garimpo-*' }
  $pastas = @{}
  foreach ($f in $novos) {
    $tem = Get-Item -LiteralPath $f.FullName -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue
    if ($tem) { continue }
    $soLeitura = $f.IsReadOnly
    try {
      if ($soLeitura) { $f.IsReadOnly = $false }
      Set-Content -LiteralPath $f.FullName -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=about:internet" -Encoding Ascii
      $pastas[$f.DirectoryName] = $true
    } catch { Registrar "nao marcou $($f.FullName): $_" }
    finally { if ($soLeitura) { $f.IsReadOnly = $true } }
  }
  $mp = "$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
  if ((Test-Path $mp) -and $pastas.Count -gt 0) {
    foreach ($d in $pastas.Keys) {
      Start-Process -FilePath $mp -WindowStyle Hidden -ArgumentList @('-Scan', '-ScanType', '3', '-File', "`"$d`"") | Out-Null
      Registrar "defender verificando $d"
    }
  }
}

function Laco-Guarda {
  New-Item -ItemType Directory -Force $Estado | Out-Null
  Gravar-Utf8 (Join-Path $Estado 'guarda.pid') "$PID"
  Registrar "guarda iniciada (pid $PID)"
  $semVpnDesde = $null
  $ultimaMarca = [DateTime]::MinValue
  $ultimoIp = [DateTime]::MinValue
  while ($true) {
    try {
      if (((Get-Date) - $ultimoIp).TotalMinutes -ge 10) { Atualizar-IpCasa; $ultimoIp = Get-Date }
      Atualizar-Compose
      $vpns = VPNs-Trabalho
      $nomes = @($vpns | ForEach-Object { $_.nome })
      $quer = (Desejado) -eq 'ligado'
      if (Sem-Vpn-Expirado) {
        # O modo sem VPN acabou: trava e para o torrent ate um novo `subir`.
        Batimento $false @() 'o modo sem VPN expirou (rode: garimpo.ps1 subir, com a VPN, ou subir -SemVpn de novo)'
        $semVpnDesde = $null
        if (Torrent-Rodando) {
          Registrar 'modo sem VPN expirou; parando o torrent'
          $todos = @('compose', '--project-directory', $Raiz, '-f', (Join-Path $Raiz 'docker-compose.yml'), '-f', (Join-Path $Raiz 'compose.sem-vpn.yml'))
          & docker @todos stop @LadoTorrent 2>&1 | Out-Null
        }
      } elseif ($vpns.Count -gt 0) {
        Batimento $false $nomes "VPN de trabalho ligada: $($nomes -join ', ')"
        $semVpnDesde = $null
        if (Torrent-Rodando) {
          Registrar "VPN de trabalho detectada ($($nomes -join ', ')); parando o torrent"
          & docker @Compose stop @LadoTorrent 2>&1 | Out-Null
        }
      } elseif (-not $quer) {
        Batimento $false @() 'garimpo desligado (rode: garimpo.ps1 subir)'
        $semVpnDesde = $null
      } else {
        Batimento $true @() $null
        if (-not $semVpnDesde) { $semVpnDesde = Get-Date }
        # So religa depois de 30 s sem VPN de trabalho, para nao oscilar.
        if (-not (Torrent-Rodando) -and ((Get-Date) - $semVpnDesde).TotalSeconds -ge 30) {
          Registrar 'sem VPN de trabalho ha 30 s; subindo o torrent'
          & docker @Compose up -d @LadoTorrent 2>&1 | Out-Null
        }
      }
      $p = Join-Path $Estado 'pareamento.json'
      if (Test-Path $p) {
        try { $j = Get-Content $p -Raw | ConvertFrom-Json; if ($j.expira_em -lt (Agora)) { Remove-Item -Force $p } } catch { Remove-Item -Force $p }
      }
      if (((Get-Date) - $ultimaMarca).TotalSeconds -ge 60) {
        $envs = Ler-Env
        Marcar-Liberados $envs['DESTINO_PRINCIPAL']
        $ultimaMarca = Get-Date
      }
    } catch {
      Registrar "erro na guarda: $_"
      try { Batimento $false @() "erro na guarda: $_" } catch { }
    }
    Start-Sleep -Seconds 5
  }
}

# ---------------------------------------------------------------- instalar

function Instalar {
  New-Item -ItemType Directory -Force $Estado, $Segredos, (Join-Path $Raiz 'dados\qbittorrent\qBittorrent'), (Join-Path $Raiz 'dados\prowlarr') | Out-Null

  $envF = Join-Path $Raiz '.env'
  if (-not (Test-Path $envF)) { Copy-Item (Join-Path $Raiz '.env.exemplo') $envF; Escrever 'Criado .env (confira DESTINO_PRINCIPAL).' 'Yellow' }
  $envs = Ler-Env

  # qBittorrent: usuario e senha gerados aqui, guardados como PBKDF2.
  $senhaF = Join-Path $Segredos 'qbit_senha'
  $conf = Join-Path $Raiz 'dados\qbittorrent\qBittorrent\qBittorrent.conf'
  if (-not (Test-Path $senhaF) -or -not (Test-Path $conf)) {
    $senha = Base64Url (Aleatorio 24)
    Gravar-Utf8 $senhaF $senha
    $sal = Aleatorio 16
    $kdf = New-Object Security.Cryptography.Rfc2898DeriveBytes(([Text.Encoding]::UTF8.GetBytes($senha)), $sal, 100000, [Security.Cryptography.HashAlgorithmName]::SHA512)
    $chave = $kdf.GetBytes(64)
    $pbkdf2 = '@ByteArray(' + [Convert]::ToBase64String($sal) + ':' + [Convert]::ToBase64String($chave) + ')'
    $excluidos = '*.exe, *.scr, *.com, *.pif, *.bat, *.cmd, *.vbs, *.vbe, *.js, *.jse, *.wsf, *.hta, *.lnk, *.url, *.ps1, *.msi, *.dll, *.cpl, *.jar, *.reg, *.chm, *.apk'
    $texto = @"
[LegalNotice]
Accepted=true

[BitTorrent]
Session\AnonymousModeEnabled=true
Session\DefaultSavePath=/quarentena
Session\ExcludedFileNames=$excluidos
Session\ExcludedFileNamesEnabled=true
Session\Interface=tun0
Session\InterfaceName=tun0
Session\Port=6881
Session\TorrentContentLayout=Original
Session\TempPathEnabled=false
Session\AddExtensionToIncompleteFiles=false

[Preferences]
Connection\UPnP=false
Downloads\SavePath=/quarentena
General\Locale=pt_BR
WebUI\Address=*
WebUI\AuthSubnetWhitelistEnabled=false
WebUI\CSRFProtection=true
WebUI\ClickjackingProtection=true
WebUI\HostHeaderValidation=false
WebUI\LocalHostAuth=true
WebUI\MaxAuthenticationFailCount=5
WebUI\Password_PBKDF2="$pbkdf2"
WebUI\Port=8080
WebUI\UseUPnP=false
WebUI\Username=garimpo
"@
    Gravar-Utf8 $conf ($texto -replace "`r`n", "`n")
    Escrever 'qBittorrent: usuario garimpo, senha em segredos\qbit_senha.' 'Green'
  }

  # Prowlarr: chave de API gerada aqui. Usuario e senha da interface voce cria no primeiro acesso.
  $chaveF = Join-Path $Segredos 'prowlarr_chave'
  $xml = Join-Path $Raiz 'dados\prowlarr\config.xml'
  if (-not (Test-Path $chaveF) -or -not (Test-Path $xml)) {
    $chave = ([BitConverter]::ToString((Aleatorio 16)) -replace '-', '').ToLower()
    Gravar-Utf8 $chaveF $chave
    Gravar-Utf8 $xml @"
<Config>
  <BindAddress>*</BindAddress>
  <Port>9696</Port>
  <SslPort>6969</SslPort>
  <EnableSsl>False</EnableSsl>
  <LaunchBrowser>False</LaunchBrowser>
  <ApiKey>$chave</ApiKey>
  <AuthenticationMethod>Forms</AuthenticationMethod>
  <AuthenticationRequired>Enabled</AuthenticationRequired>
  <Branch>master</Branch>
  <LogLevel>info</LogLevel>
  <UrlBase></UrlBase>
  <InstanceName>Prowlarr</InstanceName>
  <UpdateMechanism>Docker</UpdateMechanism>
  <AnalyticsEnabled>False</AnalyticsEnabled>
</Config>
"@
    Escrever 'Prowlarr: chave de API gerada.' 'Green'
  }

  $wg = Join-Path $Segredos 'wireguard_private_key'
  if (-not (Test-Path $wg)) { Gravar-Utf8 $wg ''; Escrever 'Falta a chave da VPN: cole a chave privada WireGuard em segredos\wireguard_private_key.' 'Yellow' }

  $sonda = Join-Path $Segredos 'sonda_chave'
  if (-not (Test-Path $sonda)) { Gravar-Utf8 $sonda (Base64Url (Aleatorio 32)); Escrever 'Sonda: chave gerada.' 'Green' }
  New-Item -ItemType Directory -Force (Join-Path $Raiz 'config\regras') | Out-Null

  # Pasta de destino: nada ali dentro executa por clique (nega "executar arquivo" para Todos,
  # so em arquivos, herdado em toda a arvore). Ler, copiar e abrir video continuam normais.
  foreach ($chaveEnv in @('DESTINO_PRINCIPAL', 'QUARENTENA_DIR')) {
    $d = $envs[$chaveEnv]
    if (-not $d) { continue }
    $d = $d -replace '/', '\'
    New-Item -ItemType Directory -Force $d | Out-Null
    & icacls $d /deny '*S-1-1-0:(OI)(IO)(X)' | Out-Null
    if ($LASTEXITCODE -eq 0) { Escrever "Execucao bloqueada em $d." 'Green' } else { Escrever "Nao consegui bloquear execucao em $d." 'Red' }
  }

  Escrever "`nPronto. Passos que faltam:" 'Cyan'
  Escrever '  1. Chave WireGuard da sua VPN pessoal em segredos\wireguard_private_key'
  Escrever '  2. garimpo.ps1 subir'
  Escrever '  3. Indexadores no Prowlarr: http://127.0.0.1:9696'
  Escrever '  4. garimpo.ps1 expor   e   garimpo.ps1 parear celular'
}

# ---------------------------------------------------------------- comandos

function Subir {
  New-Item -ItemType Directory -Force $Estado | Out-Null
  $modoF = Join-Path $Estado 'modo.json'
  if ($SemVpn) {
    Escrever 'MODO SEM VPN: o torrent sai pelo IP de casa. Indexadores e peers veem o seu IP.' 'Yellow'
    Escrever 'As VPNs de trabalho continuam sendo derrubadas e a quarentena continua igual. Vale 24 h.' 'Yellow'
    Gravar-Utf8 $modoF (@{ modo = 'sem-vpn'; expira_em = ((Agora) + $PrazoSemVpn) } | ConvertTo-Json -Compress)
  } else {
    $wg = Join-Path $Segredos 'wireguard_private_key'
    if (-not (Test-Path $wg) -or -not (Get-Content $wg -Raw).Trim()) {
      throw 'Sem chave da VPN pessoal em segredos\wireguard_private_key. Para testar sem VPN, por enquanto: garimpo.ps1 subir -SemVpn'
    }
    Gravar-Utf8 $modoF (@{ modo = 'vpn'; expira_em = 0 } | ConvertTo-Json -Compress)
  }
  Atualizar-Compose
  Derrubar-VPNsTrabalho
  Definir-Desejado 'ligado'
  Batimento $true @() $null
  Iniciar-Guarda
  Escrever 'Subindo os servicos...' 'Cyan'
  # Troca de modo recria o contêiner da rede do torrent e quem depende dele.
  Rodar-Compose up -d --build --force-recreate @LadoTorrent
  Rodar-Compose up -d --build
  Escrever 'No ar. Veja com: garimpo.ps1 estado' 'Green'
}

# Recompila e recria so o que mudou, sem trocar o modo nem o prazo do modo sem VPN.
# Com o torrent desligado, nao religa o lado do torrent.
function Atualizar {
  if ((Desejado) -eq 'ligado' -and -not (Sem-Vpn-Expirado)) { Rodar-Compose up -d --build }
  else { Rodar-Compose up -d --build api porteiro sentinela clamav clamav-atualiza }
  # O compose as vezes recompila a imagem local e deixa o conteiner antigo de pe
  # (api e porteiro dividem a mesma imagem). Recria os nossos para valer o codigo novo.
  Rodar-Compose up -d --no-deps --force-recreate api porteiro sentinela
  Escrever 'Atualizado.' 'Green'
}

function Descer {
  Definir-Desejado 'desligado'
  Batimento $false @() 'garimpo desligado'
  if ($Tudo) {
    Rodar-Compose stop
    $f = Join-Path $Estado 'guarda.pid'
    if (Guarda-Rodando) { Stop-Process -Id ([int](Get-Content $f -Raw).Trim()) -Force; Remove-Item -Force $f }
    Escrever 'Tudo parado.' 'Green'
  } else {
    Rodar-Compose stop @LadoTorrent
    Escrever 'Torrent parado. API e verificacao continuam (para tudo: descer -Tudo).' 'Green'
  }
}

function Mostrar-Estado {
  $vpns = VPNs-Trabalho
  if ($vpns.Count -gt 0) { Escrever "VPNs de trabalho ligadas: $(($vpns | ForEach-Object { $_.nome }) -join '; ')" 'Yellow' }
  else { Escrever 'VPNs de trabalho: nenhuma' 'Green' }
  $g = Join-Path $Estado 'guarda.json'
  if (Test-Path $g) {
    $j = Get-Content $g -Raw | ConvertFrom-Json
    $idade = (Agora) - $j.atualizado_em
    $cor = if ($j.liberado -and $idade -lt 45) { 'Green' } else { 'Yellow' }
    $txt = if ($j.liberado) { 'liberado' } else { "travado ($($j.motivo))" }
    Escrever "Guarda: $txt, batimento ha $idade s, processo rodando: $(Guarda-Rodando)" $cor
  } else { Escrever 'Guarda: nunca rodou' 'Yellow' }
  Escrever "Desejado: $(Desejado)"
  $m = Ler-Modo
  if (Sem-Vpn-Ativo) { Escrever "Modo: SEM VPN (IP de casa exposto) ate $([DateTimeOffset]::FromUnixTimeSeconds($m.expira_em).LocalDateTime.ToString('dd/MM HH:mm'))" 'Yellow' }
  elseif (Sem-Vpn-Expirado) { Escrever 'Modo: sem VPN EXPIRADO (torrent travado)' 'Yellow' }
  else { Escrever 'Modo: com VPN' 'Green' }
  & docker @Compose ps --format 'table {{.Service}}\t{{.State}}\t{{.Status}}'
  $s = & docker @Compose exec -T sentinela sh -c 'cat /relatorios/_sentinela.json' 2>$null
  if ($LASTEXITCODE -eq 0 -and $s) {
    $j = ($s -join "`n") | ConvertFrom-Json
    Escrever "Antivirus: ok=$($j.antivirus_ok) $($j.antivirus_versao), base de $($j.assinaturas_de); presos: $($j.na_prisao)"
  }
}

function Parear([string]$nome) {
  if (-not $nome -or $nome -notmatch '^[a-z0-9-]{1,32}$') { throw 'uso: garimpo.ps1 parear <nome> (letras minusculas, numeros, hifen)' }
  # O celular cria a propria chave no cofre de hardware e manda so a parte publica.
  # Aqui fica so o hash do codigo, que vale 15 minutos e uma vez (5 erros no maximo).
  $codigo = '{0:D6}' -f [int]([BitConverter]::ToUInt32((Aleatorio 4), 0) % 1000000)
  $p = [ordered]@{ nome = $nome; codigo_sha256 = (Sha256Hex $codigo); expira_em = ((Agora) + 900) }
  Gravar-Utf8 (Join-Path $Estado 'pareamento.json') ($p | ConvertTo-Json -Compress)
  $host_ = (& tailscale status --json | ConvertFrom-Json).Self.DNSName.TrimEnd('.')
  Escrever "`nNo celular: Tailscale ligado, abra o app e informe:" 'Cyan'
  Escrever "  Endereco: $($host_):$(Porta-Api)"
  Escrever "  Codigo:   $codigo   (vale 15 minutos, uma vez)" 'Green'
}

function Aparelhos {
  $linhas = & docker @Compose exec -T api garimpo-api aparelhos
  if ($LASTEXITCODE -ne 0) { throw 'a API nao respondeu (ela esta de pe?)' }
  foreach ($l in $linhas) {
    $a = $l | ConvertFrom-Json
    $situacao = if ($a.revogado_em) { 'revogado' } else { 'ativo' }
    $uso = if ($a.ultimo_uso) { [DateTimeOffset]::FromUnixTimeSeconds($a.ultimo_uso).LocalDateTime.ToString('dd/MM HH:mm') } else { 'nunca' }
    Escrever ("{0,-16} {1,-9} chave em {2,-10} ultimo uso {3}" -f $a.nome, $situacao, $a.tipo, $uso)
  }
}

# Vale em ate 5 segundos: a API relê a lista de aparelhos a cada 5 s.
function Revogar([string]$nome) {
  if (-not $nome) { throw 'uso: garimpo.ps1 revogar <nome>' }
  & docker @Compose exec -T api garimpo-api revogar $nome
}

function Liberar([string]$hash, [string]$alvo) {
  if ($hash -notmatch '^[0-9a-f]{40}$' -or -not $alvo) { throw 'uso: garimpo.ps1 liberar <hash> <indice|todos> [-Forcar]' }
  & docker @Compose run --rm --no-deps -T sentinela prisao | Out-String | Write-Host
  if (-not $Sim) {
    Escrever 'O arquivo vai para a pasta final. Ele NAO foi aprovado pela verificacao.' 'Yellow'
    if ($Forcar) { Escrever 'Com -Forcar, ate arquivo bloqueado (executavel, disfarcado) sai. Nao abra antes de conferir o sha256 no VirusTotal.' 'Red' }
    $r = Read-Host 'Digite LIBERAR para confirmar'
    if ($r -ne 'LIBERAR') { Escrever 'Cancelado.'; return }
  }
  $a = @('run', '--rm', '--no-deps', '-T', 'sentinela', 'liberar', $hash, $alvo)
  if ($Forcar) { $a += '--forcar' }
  & docker @Compose @a
}

# Indice local: o que as fontes ja devolveram. Sem argumento, apaga tudo;
# com o nome de uma fonte, esquece so o que apenas ela trouxe.
function Limpar-Indice([string]$fonte) {
  if (-not $Sim) {
    $o = if ($fonte) { "tudo o que so a fonte '$fonte' trouxe" } else { 'o indice local inteiro' }
    $r = Read-Host "Apagar $o? Digite APAGAR para confirmar"
    if ($r -ne 'APAGAR') { Escrever 'Cancelado.'; return }
  }
  if ($fonte) { & docker @Compose exec -T api garimpo-api indice-limpar $fonte }
  else { & docker @Compose exec -T api garimpo-api indice-limpar }
}

function Porta-Api { $p = (Ler-Env)['PORTA_API']; if ($p) { $p } else { '8797' } }

# So na tailnet (HTTP dentro do WireGuard do Tailscale). Desfazer: tailscale serve --http=<porta> off
function Expor {
  $p = Porta-Api
  & tailscale serve --bg "--http=$p" "http://127.0.0.1:$p"
  if ($LASTEXITCODE -ne 0) { throw 'tailscale serve falhou' }
  & tailscale serve status
  # O app aprende este nome em casa e passa a usa-lo sozinho quando sai do Wi-Fi.
  # Nome e IP: o nome so resolve com o DNS do Tailscale ligado no celular; o IP sempre.
  $eu = (& tailscale status --json | ConvertFrom-Json).Self
  $nome = $eu.DNSName.TrimEnd('.')
  $ip4 = @($eu.TailscaleIPs | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })[0]
  if ($nome) {
    $envF = Join-Path $Raiz '.env'
    $linhas = @(Get-Content $envF -Encoding UTF8 | Where-Object { $_ -notmatch '^ENDERECO_TAILNET=' })
    $valor = "$($nome):$p"
    if ($ip4) { $valor += ",$($ip4):$p" }
    $linhas += "ENDERECO_TAILNET=$valor"
    Gravar-Utf8 $envF (($linhas -join "`n") + "`n")
    Rodar-Compose up -d --no-deps --force-recreate api porteiro | Out-Null
    Escrever "O app vai usar $($nome):$p fora de casa." 'Green'
  }
}

# Demonstracao: o ambiente de teste (sem internet, indexador falso) exposto so na tailnet.
# Nao baixa nada de verdade: a previa de um resultado falso fica esperando peers.
function Demo {
  $porta = 8798
  if ($Parar) {
    & tailscale serve "--http=$porta" off | Out-Null
    & docker compose -p garimpo-teste --project-directory $Raiz -f (Join-Path $Raiz 'docker-compose.yml') -f (Join-Path $Raiz 'compose.teste.yml') --env-file (Join-Path $Raiz 'testes\.env.teste') down -v
    Escrever 'Demonstracao desligada.' 'Green'
    return
  }
  Escrever 'Subindo a demonstracao (o teste completo roda antes, leva alguns minutos)...' 'Cyan'
  & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Raiz 'testes\e2e.ps1') -Manter
  if ($LASTEXITCODE -ne 0) { Escrever "O teste teve $LASTEXITCODE falha(s); a demonstracao sobe assim mesmo." 'Yellow' }
  $codigo = '{0:D6}' -f [int]([BitConverter]::ToUInt32((Aleatorio 4), 0) % 1000000)
  $p = [ordered]@{ nome = 'celular'; codigo_sha256 = (Sha256Hex $codigo); expira_em = ((Agora) + 900) }
  Gravar-Utf8 (Join-Path $Raiz 'testes\estado\pareamento.json') ($p | ConvertTo-Json -Compress)
  & tailscale serve --bg "--http=$porta" 'http://127.0.0.1:18790' | Out-Null
  $host_ = (& tailscale status --json | ConvertFrom-Json).Self.DNSName.TrimEnd('.')
  Escrever "`nDemonstracao no ar. No app, pareie com:" 'Cyan'
  Escrever "  Endereco: $($host_):$porta"
  Escrever "  Codigo:   $codigo   (vale 15 minutos, uma vez)" 'Green'
  Escrever 'Busque "filme teste", "serie teste" ou toque em Novidades. Desligar: garimpo.ps1 demo -Parar'
}

function Iniciar-ComWindows {
  $acao = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$PSCommandPath`" guarda"
  $gatilho = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
  $cfg = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 99 -RestartInterval (New-TimeSpan -Minutes 1)
  Register-ScheduledTask -TaskName 'garimpo-guarda' -Action $acao -Trigger $gatilho -Settings $cfg -Force | Out-Null
  Escrever 'Tarefa garimpo-guarda registrada (roda ao entrar no Windows).' 'Green'
}

switch ($Comando) {
  'instalar' { Instalar }
  'subir' { Subir }
  'descer' { Descer }
  'atualizar' { Atualizar }
  'estado' { Mostrar-Estado }
  'parear' { Parear $Arg1 }
  'aparelhos' { Aparelhos }
  'revogar' { Revogar $Arg1 }
  'auditoria' { & docker @Compose exec -T api garimpo-api auditoria }
  'indice' { & docker @Compose exec -T api garimpo-api indice }
  'indice-limpar' { Limpar-Indice $Arg1 }
  'prisao' { & docker @Compose run --rm --no-deps -T sentinela prisao }
  'liberar' { Liberar $Arg1 $Arg2 }
  'expor' { Expor }
  'demo' { Demo }
  'iniciar-com-windows' { Iniciar-ComWindows }
  'logs' { if ($Arg1) { & docker @Compose logs --tail 200 -f $Arg1 } else { & docker @Compose logs --tail 100 } }
  'guarda' { Laco-Guarda }
  default { Get-Help $PSCommandPath -Detailed }
}
