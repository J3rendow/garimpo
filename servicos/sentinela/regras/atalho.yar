// Atalho do Windows (LNK) que abre um interpretador de comandos.
// O atalho já fica preso pela extensão ou pelos bytes; a regra diz o que ele faria.

rule atalho_abre_interpretador
{
    meta:
        descricao = "atalho do Windows que abre cmd, PowerShell, mshta, rundll32 ou parecido"
        gravidade = "bloqueado"
    strings:
        $cmd = "cmd.exe" ascii wide nocase
        $comspec = "%comspec%" ascii wide nocase
        $ps = "powershell" ascii wide nocase
        $pwsh = "pwsh.exe" ascii wide nocase
        $mshta = "mshta" ascii wide nocase
        $rundll = "rundll32" ascii wide nocase
        $regsvr = "regsvr32" ascii wide nocase
        $wscript = "wscript" ascii wide nocase
        $cscript = "cscript" ascii wide nocase
        $msiexec = "msiexec" ascii wide nocase
        $certutil = "certutil" ascii wide nocase
        $bitsadmin = "bitsadmin" ascii wide nocase
        $forfiles = "forfiles" ascii wide nocase
        $conhost = "conhost" ascii wide nocase
        $schtasks = "schtasks" ascii wide nocase
    condition:
        // Cabeçalho LNK: tamanho 0x4C e o CLSID 00021401-0000-0000-C000-000000000046.
        filesize < 4MB
        and uint32(0) == 0x0000004C and uint32(4) == 0x00021401
        and uint32(8) == 0 and uint32(12) == 0x000000C0 and uint32(16) == 0x46000000
        and any of them
}
