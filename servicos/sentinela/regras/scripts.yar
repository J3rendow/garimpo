// Scripts que baixam, decodificam ou rodam programas. O script com extensão
// de script já fica preso pelo nome; estas regras pegam o mesmo conteúdo
// escondido em texto, página, documento ou arquivo sem extensão conhecida.
// Mídia, PDF e livro ficam de fora: código citado neles não roda.

rule script_base64_e_executa
{
    meta:
        descricao = "script PowerShell que decodifica base64 e executa o resultado"
        gravidade = "bloqueado"
    strings:
        $b64 = "FromBase64String" ascii wide nocase
        $iex1 = "Invoke-Expression" ascii wide nocase
        $iex2 = "iex" ascii wide nocase fullword
        $bloco = "ScriptBlock]::Create" ascii wide nocase
        $carga = "Reflection.Assembly]::Load" ascii wide nocase
    condition:
        not garimpo_nome_so_de_leitura
        and filesize < 20MB
        and $b64 and ($iex1 or $iex2 or $bloco or $carga)
}

rule script_comando_codificado
{
    meta:
        descricao = "chamada do PowerShell com o comando escondido em base64 (-EncodedCommand)"
        gravidade = "bloqueado"
    strings:
        $ps1 = "powershell" ascii wide nocase
        $ps2 = "pwsh" ascii wide nocase fullword
        $enc1 = "-EncodedCommand" ascii wide nocase
        $enc2 = /\s[-\/](e|ec|en|enc|enco|encod|encode|encoded)\s+[A-Za-z0-9+\/]{40}/ ascii wide nocase
    condition:
        not garimpo_nome_so_de_leitura
        and filesize < 20MB
        and ($ps1 or $ps2) and ($enc1 or $enc2)
}

rule script_objetos_que_rodam_programas
{
    meta:
        descricao = "script que usa WScript.Shell ou Shell.Application para rodar programas"
        gravidade = "bloqueado"
    strings:
        $obj1 = "CreateObject" ascii wide nocase
        $obj2 = "ActiveXObject" ascii wide nocase
        $obj3 = "GetObject" ascii wide nocase
        $wsh = "WScript.Shell" ascii wide nocase
        $shell = "Shell.Application" ascii wide nocase
        $run1 = ".Run" ascii wide nocase
        $run2 = ".Exec" ascii wide nocase
        $run3 = "ShellExecute" ascii wide nocase
    condition:
        not garimpo_nome_so_de_leitura
        and filesize < 20MB
        and any of ($obj*)
        and (($wsh and ($run1 or $run2)) or ($shell and $run3))
}

rule script_baixa_e_roda
{
    meta:
        descricao = "script que baixa um programa da internet e roda"
        gravidade = "bloqueado"
    strings:
        $cliente = "Net.WebClient" ascii wide nocase
        $baixa1 = "DownloadString" ascii wide nocase
        $baixa2 = "DownloadFile" ascii wide nocase
        $baixa3 = "DownloadData" ascii wide nocase
        $web1 = "Invoke-WebRequest" ascii wide nocase
        $web2 = "Invoke-RestMethod" ascii wide nocase
        $iex1 = "Invoke-Expression" ascii wide nocase
        $iex2 = "iex" ascii wide nocase fullword
        $certutil = /certutil(\.exe)?\s+[-\/]urlcache/ ascii wide nocase
        $bitsadmin = /bitsadmin(\.exe)?\s+[-\/]transfer/ ascii wide nocase
        $mshta = /mshta(\.exe)?\s+[\x22\x27]?(https?|javascript|vbscript):/ ascii wide nocase
        $regsvr = /regsvr32(\.exe)?\s[^\r\n]{0,60}\/i:\s*https?:/ ascii wide nocase
        $rundll = /rundll32(\.exe)?\s[^\r\n]{0,30}javascript:/ ascii wide nocase
    condition:
        not garimpo_nome_so_de_leitura
        and filesize < 20MB
        and (
            ($cliente and ($baixa1 or $baixa2 or $baixa3))
            or (($web1 or $web2 or $baixa1) and ($iex1 or $iex2))
            or $certutil or $bitsadmin or $mshta or $regsvr or $rundll
        )
}
