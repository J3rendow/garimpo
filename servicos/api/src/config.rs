use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};

#[derive(Clone)]
pub struct Config {
    pub endereco: SocketAddr,
    pub prowlarr_url: String,
    pub prowlarr_chave: String,
    pub qbit_url: String,
    pub qbit_usuario: String,
    pub qbit_senha: String,
    pub tokens: PathBuf,
    pub destinos: PathBuf,
    pub guarda: PathBuf,
    pub fila: PathBuf,
    pub relatorios: PathBuf,
    pub db: PathBuf,
    pub gluetun: PathBuf,
    /// Tamanho máximo de um download (soma dos arquivos escolhidos).
    pub limite_bytes: u64,
    /// 0 = não semeia depois de terminar.
    pub semear_razao: f64,
    pub trackers_extra: Vec<String>,
    /// Prévia sem download é apagada depois deste tempo.
    pub previa_minutos: i64,
    /// Batimento da guarda mais velho que isto trava tudo.
    pub guarda_prazo: i64,
    /// Sonda de peers (rastreadores e DHT), dentro da VPN. Opcional.
    pub sonda_url: Option<String>,
    pub sonda_chave: Option<String>,
    /// Prazo de cada indexador numa busca ao vivo.
    pub prazo_indexador_s: u64,
    /// Interface do torrent: "tun0" (VPN) ou vazio (modo sem VPN).
    pub interface_torrent: String,
    /// Índice local (o que as fontes já devolveram).
    pub indice: PathBuf,
    /// O que nenhuma fonte devolve há mais que isto sai do índice.
    pub indice_dias: i64,
    pub indice_max: i64,
    /// De quantas em quantas horas puxar os lançamentos recentes das fontes. 0 = só nas suas buscas.
    pub indice_novidades_horas: i64,
    /// Aparelho novo entra sem código (escolha do Brendow: a rede é só dele).
    /// O app ainda cria a chave e assina cada pedido; só some o passo do código.
    pub pareamento_livre: bool,
    /// Outros endereços do PC (ex.: o nome no Tailscale), que o app guarda para
    /// quando o do Wi-Fi de casa não responder. Vem de ENDERECO_TAILNET no .env.
    pub enderecos: Vec<String>,
}

fn var(k: &str, padrao: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| padrao.to_string())
}

/// Segredo lido de arquivo (secret do Docker), nunca de variável.
fn segredo(k: &str) -> Result<String> {
    let caminho = std::env::var(k).with_context(|| format!("falta {k}"))?;
    let v = std::fs::read_to_string(&caminho).with_context(|| format!("ler {caminho}"))?;
    Ok(v.trim().to_string())
}

impl Config {
    pub fn do_ambiente() -> Result<Self> {
        let trackers_extra = var(
            "GARIMPO_TRACKERS_EXTRA",
            "udp://tracker.opentrackr.org:1337/announce,udp://open.stealth.si:80/announce,udp://tracker.torrent.eu.org:451/announce",
        )
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
        Ok(Config {
            endereco: var("GARIMPO_ENDERECO", "0.0.0.0:8790").parse()?,
            prowlarr_url: var("GARIMPO_PROWLARR_URL", "http://gluetun:9696").trim_end_matches('/').to_string(),
            prowlarr_chave: segredo("GARIMPO_PROWLARR_CHAVE_ARQUIVO")?,
            qbit_url: var("GARIMPO_QBIT_URL", "http://gluetun:8080").trim_end_matches('/').to_string(),
            qbit_usuario: var("GARIMPO_QBIT_USUARIO", "garimpo"),
            qbit_senha: segredo("GARIMPO_QBIT_SENHA_ARQUIVO")?,
            tokens: var("GARIMPO_TOKENS", "/config/tokens").into(),
            destinos: var("GARIMPO_DESTINOS", "/config/destinos.toml").into(),
            guarda: var("GARIMPO_GUARDA", "/guarda/guarda.json").into(),
            fila: var("GARIMPO_FILA", "/fila").into(),
            relatorios: var("GARIMPO_RELATORIOS", "/relatorios").into(),
            db: var("GARIMPO_DB", "/dados/garimpo.db").into(),
            gluetun: var("GARIMPO_GLUETUN_ESTADO", "/gluetun-estado").into(),
            limite_bytes: var("GARIMPO_LIMITE_GB", "500").parse::<u64>().unwrap_or(500) * 1024 * 1024 * 1024,
            semear_razao: var("GARIMPO_SEMEAR_RAZAO", "0").parse().unwrap_or(0.0),
            trackers_extra,
            previa_minutos: var("GARIMPO_PREVIA_MINUTOS", "30").parse().unwrap_or(30),
            guarda_prazo: var("GARIMPO_GUARDA_PRAZO", "45").parse().unwrap_or(45),
            sonda_url: std::env::var("GARIMPO_SONDA_URL").ok().filter(|s| !s.is_empty()).map(|s| s.trim_end_matches('/').to_string()),
            sonda_chave: segredo("GARIMPO_SONDA_CHAVE_ARQUIVO").ok().filter(|s| s.len() >= 16),
            // Há fonte que leva uns 20 s na primeira vez que vê uma busca nova.
            prazo_indexador_s: var("GARIMPO_PRAZO_INDEXADOR_S", "40").parse().unwrap_or(40),
            interface_torrent: match var("GARIMPO_INTERFACE_TORRENT", "tun0").as_str() {
                "qualquer" => String::new(),
                outra => outra.to_string(),
            },
            indice: var("GARIMPO_INDICE", "/dados/indice.db").into(),
            indice_dias: var("GARIMPO_INDICE_DIAS", "365").parse::<i64>().unwrap_or(365).max(1),
            indice_max: var("GARIMPO_INDICE_MAX", "2000000").parse::<i64>().unwrap_or(2_000_000).max(1_000),
            indice_novidades_horas: var("GARIMPO_INDICE_NOVIDADES_HORAS", "0").parse::<i64>().unwrap_or(0).max(0),
            pareamento_livre: matches!(var("GARIMPO_PAREAMENTO_LIVRE", "0").as_str(), "1" | "true" | "sim"),
            enderecos: var("GARIMPO_ENDERECOS", "")
                .split(',')
                .map(str::trim)
                .filter(|e| !e.is_empty() && e.len() < 256 && e.bytes().all(|b| b.is_ascii_alphanumeric() || b".:-[]".contains(&b)))
                .take(4)
                .map(String::from)
                .collect(),
        })
    }
}
