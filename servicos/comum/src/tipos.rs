//! Formatos trocados entre a API e a sentinela por arquivo.
//!
//! A API não toca nos arquivos baixados e a sentinela não tem rede: os dois
//! só conversam por estes JSON, em volumes separados por direção
//! (`/fila`: API → sentinela; `/relatorios`: sentinela → API).

use serde::{Deserialize, Serialize};

use crate::risco::{Categoria, Nivel};

pub const VERSAO_FORMATO: u32 = 1;

/// Pedido da API para a sentinela verificar um torrent já baixado.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PedidoVerificacao {
    pub versao: u32,
    pub infohash: String,
    pub nome_torrent: String,
    pub destino: String,
    pub criado_em: i64,
    /// Só os arquivos que foram escolhidos para baixar.
    pub arquivos: Vec<ArquivoEsperado>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArquivoEsperado {
    pub indice: u32,
    /// Caminho relativo à pasta do torrent na quarentena, com `/`.
    pub caminho: String,
    pub tamanho: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Veredito {
    /// Foi para a pasta final.
    Liberado,
    /// Preso até alguém liberar no PC.
    Revisao,
    /// Preso; liberar exige confirmação explícita no PC.
    Bloqueado,
    /// O antivírus achou ameaça. Não sai pelo garimpo.
    Infectado,
}

impl From<Nivel> for Veredito {
    fn from(n: Nivel) -> Self {
        match n {
            Nivel::Livre => Veredito::Liberado,
            Nivel::Revisao => Veredito::Revisao,
            Nivel::Bloqueado => Veredito::Bloqueado,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoRelatorio {
    Verificando,
    Concluido,
    Erro,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Relatorio {
    pub versao: u32,
    pub infohash: String,
    pub nome_torrent: String,
    pub destino: String,
    pub estado: EstadoRelatorio,
    pub atualizado_em: i64,
    pub erro: Option<String>,
    /// Pasta criada no destino, relativa à raiz do destino.
    pub pasta_final: Option<String>,
    pub resumo: Resumo,
    pub arquivos: Vec<ResultadoArquivo>,
    /// Itens que estavam na pasta sem constar do pedido (pedaços de arquivos
    /// não escolhidos, links simbólicos): apagados sem abrir.
    pub descartados: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Resumo {
    pub liberados: u32,
    pub revisao: u32,
    pub bloqueados: u32,
    pub infectados: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultadoArquivo {
    pub indice: u32,
    pub caminho: String,
    pub tamanho: u64,
    pub sha256: Option<String>,
    pub categoria: Categoria,
    /// Tipo pelo conteúdo (bytes iniciais), não pela extensão.
    pub tipo_real: Option<String>,
    pub veredito: Veredito,
    pub motivos: Vec<String>,
    pub antivirus: Option<String>,
    /// Caminho final relativo ao destino, quando liberado.
    pub caminho_final: Option<String>,
    /// Índice do compactado (zip, 7z, epub), com até 300 itens. Nada foi extraído.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conteudo: Option<Vec<ItemCompactado>>,
}

/// Estado que a sentinela publica de tempos em tempos.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EstadoSentinela {
    pub atualizado_em: i64,
    pub antivirus_ok: bool,
    pub antivirus_versao: Option<String>,
    /// Data da base de assinaturas, como o ClamAV informa.
    pub assinaturas_de: Option<String>,
    pub destinos: Vec<EspacoDestino>,
    pub na_prisao: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspacoDestino {
    pub id: String,
    pub livre: u64,
    pub total: u64,
}

/// Destinos cadastrados (`config/destinos.toml`). O app só vê o id e o nome;
/// o caminho nunca sai do servidor e nunca vem do app.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Destino {
    pub id: String,
    pub nome: String,
    /// Caminho dentro do contêiner da sentinela.
    pub caminho: String,
}

#[derive(Debug, Deserialize)]
struct ArquivoDestinos {
    destino: Vec<Destino>,
}

pub fn ler_destinos(texto: &str) -> Result<Vec<Destino>, String> {
    let a: ArquivoDestinos = toml::from_str(texto).map_err(|e| e.to_string())?;
    for d in &a.destino {
        if d.id.is_empty()
            || d.id.len() > 32
            || !d.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("id de destino inválido: {:?}", d.id));
        }
        if !d.caminho.starts_with("/destinos/") {
            return Err(format!("destino {} precisa ficar em /destinos/", d.id));
        }
    }
    Ok(a.destino)
}

/// Batimento da guarda do Windows (`estado/guarda.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Guarda {
    pub atualizado_em: i64,
    /// Nenhuma VPN de trabalho de pé e torrent permitido.
    pub liberado: bool,
    #[serde(default)]
    pub vpns_trabalho: Vec<String>,
    #[serde(default)]
    pub motivo: Option<String>,
}

pub fn agora() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Item do índice de um compactado, lido pela sentinela sem extrair nada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemCompactado {
    /// Caminho limpo, só para exibir.
    pub caminho: String,
    /// Tamanho declarado depois de descompactado.
    pub tamanho: u64,
    /// Tamanho comprimido declarado (no 7z sólido, só o primeiro item do bloco tem).
    pub comprimido: u64,
    /// Protegido por senha.
    pub cifrado: bool,
}
