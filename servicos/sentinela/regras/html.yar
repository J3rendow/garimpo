// HTML smuggling: a página traz um arquivo inteiro em base64, remonta no
// navegador com Blob e oferece para baixar. Passa por filtro de e-mail e de
// proxy porque o arquivo perigoso só existe depois que a página abre.

rule html_contrabando_de_arquivo
{
    meta:
        descricao = "página que remonta um arquivo escondido em base64 e oferece para baixar (HTML smuggling)"
        gravidade = "bloqueado"
    strings:
        $blob = "Blob(" ascii wide
        $salvar = "msSaveOrOpenBlob" ascii wide nocase
        $url = "createObjectURL" ascii wide nocase
        // Começo de arquivo conhecido em base64, logo depois de aspas ou vírgula:
        // zip, executável, 7z, rar, Office antigo, atalho e imagem de disco (zeros).
        $b64_zip = /[\x22\x27\x60,]UEsDB[A-Za-z0-9+\/]{200}/
        $b64_exe = /[\x22\x27\x60,]TV(qQ|pQ|oA)[A-Za-z0-9+\/]{200}/
        $b64_7z = /[\x22\x27\x60,]N3q8ryc[A-Za-z0-9+\/]{200}/
        $b64_rar = /[\x22\x27\x60,]UmFyIRo[A-Za-z0-9+\/]{200}/
        $b64_ole = /[\x22\x27\x60,]0M8R4KGx[A-Za-z0-9+\/]{200}/
        $b64_lnk = /[\x22\x27\x60,]TAAAAAEUAg[A-Za-z0-9+\/]{200}/
        $b64_iso = /[\x22\x27\x60,]A{1000}/
        // Texto longo em base64 passado direto para atob().
        $b64_atob = /atob\(\s*[\x22\x27\x60][A-Za-z0-9+\/]{1000}/
    condition:
        not garimpo_nome_so_de_leitura
        and filesize < 64MB
        and $blob and ($salvar or $url)
        and any of ($b64_*)
}
