// Legenda ou texto com HTML ou JavaScript que roda sozinho.
// Players que mostram legenda como HTML (os feitos com navegador por dentro)
// já foram tomados assim. Marcação comum de legenda (<i>, <b>, <font color>)
// não conta.

rule legenda_com_codigo_ativo
{
    meta:
        descricao = "legenda com HTML ou JavaScript que pode rodar no player"
        gravidade = "bloqueado"
    strings:
        $script = "<script" ascii wide nocase
        $js = "javascript:" ascii wide nocase
        $vbs = "vbscript:" ascii wide nocase
        $evento = /[^a-z0-9]on(error|load|mouseover|focus|begin|end|toggle|animationstart|pageshow)\s*=/ ascii wide nocase
        $iframe = "<iframe" ascii wide nocase
        $objeto = "<object" ascii wide nocase
        $embed = "<embed" ascii wide nocase
        $pagina = "data:text/html" ascii wide nocase
    condition:
        garimpo_categoria == "legenda" and filesize < 50MB and any of them
}

rule texto_com_codigo_ativo
{
    meta:
        descricao = "texto com HTML ou JavaScript embutido, que roda se for aberto num navegador"
        gravidade = "revisao"
    strings:
        $script = "<script" ascii wide nocase
        $js = "javascript:" ascii wide nocase
        $vbs = "vbscript:" ascii wide nocase
        $evento = /[^a-z0-9]on(error|load|mouseover|focus|begin|end|toggle|animationstart|pageshow)\s*=/ ascii wide nocase
        $iframe = "<iframe" ascii wide nocase
        $objeto = "<object" ascii wide nocase
        $embed = "<embed" ascii wide nocase
        $pagina = "data:text/html" ascii wide nocase
    condition:
        garimpo_categoria == "texto" and filesize < 50MB and any of them
}
