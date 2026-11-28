// Regras de apoio usadas pelas outras regras embutidas.
//
// A sentinela define duas variáveis para todas as regras, inclusive as extras
// da pasta SENTINELA_REGRAS:
//   garimpo_categoria  categoria pelo nome do arquivo: "video", "audio",
//                      "imagem", "legenda", "texto", "pdf", "ebook",
//                      "documento", "documento_macro", "pagina", "compactado",
//                      "imagem_disco", "executavel", "script", "atalho",
//                      "desconhecido"
//   garimpo_extensao   última extensão do nome, em minúsculas ("srt", "mkv")
//
// Metadados que a sentinela lê de cada regra:
//   descricao = "texto curto que vai para o relatório"
//   gravidade = "bloqueado" (padrão) ou "revisao"

private rule garimpo_nome_de_midia
{
    condition:
        garimpo_categoria == "video" or garimpo_categoria == "audio" or garimpo_categoria == "imagem"
}

private rule garimpo_nome_de_texto
{
    condition:
        garimpo_categoria == "legenda" or garimpo_categoria == "texto"
}

// Formatos que só são lidos, nunca executados: código citado dentro deles não roda.
private rule garimpo_nome_so_de_leitura
{
    condition:
        garimpo_nome_de_midia or garimpo_categoria == "pdf" or garimpo_categoria == "ebook"
}
