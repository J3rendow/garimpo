// Arquivo poliglota: abre como foto, vídeo ou texto, mas carrega um compactado
// ou um programa inteiro dentro. Os padrões exigem a estrutura do cabeçalho,
// não só a assinatura, para não casar por acaso com bytes de vídeo comprimido.

rule poliglota_compactado_escondido
{
    meta:
        descricao = "compactado escondido dentro de arquivo que se apresenta como mídia, imagem ou texto"
        gravidade = "bloqueado"
    strings:
        // Cabeçalho local de zip com versão e método comuns.
        $zip = { 50 4B 03 04 ( 0A | 14 | 2D ) 00 ?? ?? ( 00 | 08 ) 00 }
        $rar = { 52 61 72 21 1A 07 ( 00 | 01 00 ) }
        $sete = { 37 7A BC AF 27 1C 00 ( 02 | 03 | 04 ) }
        $cab = { 4D 53 43 46 00 00 00 00 }
    condition:
        (garimpo_nome_de_midia or garimpo_nome_de_texto)
        and ($zip in (1..filesize) or $rar in (1..filesize) or $sete in (1..filesize) or $cab in (1..filesize))
}

rule poliglota_programa_escondido
{
    meta:
        descricao = "programa escondido dentro de arquivo que se apresenta como mídia, imagem ou texto"
        gravidade = "bloqueado"
    strings:
        $dos1 = "This program cannot be run in DOS mode" ascii
        $dos2 = "This program must be run under Win32" ascii
        // Identificação completa de ELF (16 bytes).
        $elf = { 7F 45 4C 46 ( 01 | 02 ) ( 01 | 02 ) 01 ( 00 | 03 ) 00 00 00 00 00 00 00 00 }
    condition:
        (garimpo_nome_de_midia or garimpo_nome_de_texto)
        and ($dos1 in (1..filesize) or $dos2 in (1..filesize) or $elf in (1..filesize))
}
