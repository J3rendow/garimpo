// Documentos do Office que buscam algo fora do arquivo, rodam comando por DDE,
// trazem controle ActiveX ou macro.
//
// Limite: no .docx/.xlsx/.pptx o XML vai comprimido dentro do zip e só os nomes
// das partes aparecem crus. Modelo externo e DDE são vistos no RTF, no Office
// antigo (.doc, .xls), no XML plano e em planilha CSV.

rule office_rtf_carrega_objeto
{
    meta:
        descricao = "documento RTF que carrega objeto, controle ActiveX ou modelo sozinho ao abrir"
        gravidade = "bloqueado"
    strings:
        $atualiza = "\\objupdate" ascii nocase
        $vinculo = "\\objautlink" ascii nocase
        $ocx = "\\objocx" ascii nocase
        $modelo = /\{\\\*\\template\s+(https?:|file:|\\\\)/ ascii nocase
        $equacao1 = "Equation.3" ascii nocase
        $equacao2 = "4571756174696f6e2e33" ascii nocase
    condition:
        // "{\rt" no começo.
        uint32(0) == 0x74725C7B and any of them
}

rule office_dde
{
    meta:
        descricao = "documento ou planilha que executa comando por DDE"
        gravidade = "bloqueado"
    strings:
        $campo = "DDEAUTO" ascii wide nocase
        $formula = /[=+@\-]\s*(cmd|msexcel|powershell|mshta|rundll32|regsvr32|certutil|wscript|cscript)(\.exe)?\s*\|\s*[\x22\x27]/ ascii wide nocase
    condition:
        not garimpo_nome_so_de_leitura
        and filesize < 100MB
        and any of them
}

rule office_busca_fora_do_arquivo
{
    meta:
        descricao = "documento do Office que busca modelo ou objeto fora do arquivo ao abrir"
        gravidade = "bloqueado"
    strings:
        $externo = "TargetMode=\"External\"" ascii wide nocase
        $modelo = "attachedTemplate" ascii wide nocase
        $objeto = "oleObject" ascii wide nocase
        $quadro = "relationships/frame" ascii wide nocase
    condition:
        not garimpo_nome_so_de_leitura
        and filesize < 100MB
        and $externo and ($modelo or $objeto or $quadro)
}

rule office_activex_ou_macro_escondida
{
    meta:
        descricao = "documento do Office com controle ActiveX ou macro dentro"
        gravidade = "bloqueado"
    strings:
        $tipos = "[Content_Types].xml" ascii
        $activex = "activeX/activeX" ascii nocase
        $macro = "vbaProject.bin" ascii nocase
    condition:
        // Zip do Office: os nomes das partes ficam crus no índice.
        uint32(0) == 0x04034B50 and $tipos and ($activex or $macro)
}

rule office_antigo_com_macro
{
    meta:
        descricao = "documento antigo do Office (.doc, .xls, .ppt) com macro"
        gravidade = "bloqueado"
    strings:
        $projeto = "_VBA_PROJECT" wide
        // "Attribut\0e VB_": marca do código VBA comprimido.
        $codigo = { 41 74 74 72 69 62 75 74 00 65 20 56 42 5F }
    condition:
        uint32be(0) == 0xD0CF11E0 and any of them
}
