//! Sonda do garimpo: quantos peers um torrent tem agora.
//!
//! Roda dentro da rede da VPN (`network_mode: service:gluetun`), então tudo o
//! que ela manda para fora sai pelo túnel. A API chama em
//! `http://gluetun:8091`, pela rede interna, com a chave compartilhada no
//! cabeçalho `X-Garimpo-Chave`.
//!
//! Duas fontes, as duas só de leitura:
//! - scrape em rastreadores UDP (BEP 15): seeders, leechers e completos;
//! - busca `get_peers` na DHT Mainline: quantos peers aparecem até o prazo.
//!
//! A sonda não anuncia nada, não baixa nada e não fala com peer nenhum.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod dht;
mod rastreador;
mod rede;
mod rotas;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

/// Corpo máximo de um pedido.
const LIMITE_CORPO: usize = 64 * 1024;
/// Consultas a rastreadores ao mesmo tempo; acima disso, 429.
const RASTREIOS_SIMULTANEOS: usize = 8;
/// Espera antes de responder a uma chave errada.
const ATRASO_RECUSA: Duration = Duration::from_millis(500);
/// Depois do SIGTERM, quanto esperar pelas consultas em andamento.
const PRAZO_DESLIGAR: Duration = Duration::from_secs(5);

pub struct Interno {
    /// Chave compartilhada com a API. Nunca vai para log.
    chave: Vec<u8>,
    pub rastreadores: rastreador::Rastreadores,
    /// Lista usada quando o pedido não traz `trackers`.
    pub padrao: Vec<rastreador::Rastreador>,
    pub dht: dht::Dht,
    pub vagas_rastreio: Semaphore,
}

pub type Estado = Arc<Interno>;

/// Erro com status e mensagem curta para a API.
#[derive(Debug)]
pub struct ErroApi(pub StatusCode, pub String);

impl IntoResponse for ErroApi {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "erro": self.1 }))).into_response()
    }
}

pub fn erro(status: StatusCode, msg: impl Into<String>) -> ErroApi {
    ErroApi(status, msg.into())
}

pub fn milissegundos(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

struct Config {
    endereco: SocketAddr,
    chave: Vec<u8>,
    rastreadores: Vec<rastreador::Rastreador>,
}

fn var(k: &str, padrao: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| padrao.to_string())
}

impl Config {
    fn do_ambiente() -> Result<Self> {
        let endereco = var("SONDA_ENDERECO", "0.0.0.0:8091");
        let endereco: SocketAddr = endereco.parse().with_context(|| format!("SONDA_ENDERECO inválido: {endereco}"))?;
        let chave = ler_chave(&var("SONDA_CHAVE_ARQUIVO", "/run/secrets/sonda_chave"))?;
        let rastreadores = rastreador::lista_padrao(std::env::var("SONDA_RASTREADORES").ok().as_deref());
        Ok(Config { endereco, chave, rastreadores })
    }
}

/// Chave lida de arquivo (secret do Docker), nunca de variável.
fn ler_chave(caminho: &str) -> Result<Vec<u8>> {
    let bruto = std::fs::read(caminho).with_context(|| format!("ler a chave em {caminho}"))?;
    if bruto.len() > 4096 {
        bail!("o arquivo da chave em {caminho} é grande demais");
    }
    let texto = String::from_utf8(bruto).map_err(|_| anyhow!("a chave em {caminho} não é texto"))?;
    validar_chave(texto.trim()).with_context(|| format!("chave em {caminho}"))
}

fn validar_chave(chave: &str) -> Result<Vec<u8>> {
    if chave.chars().count() < 16 {
        bail!("vazia ou com menos de 16 caracteres");
    }
    // O cabeçalho HTTP só leva ASCII visível; outra coisa nunca confere.
    if !chave.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("só pode ter caracteres ASCII visíveis, sem espaço");
    }
    Ok(chave.as_bytes().to_vec())
}

/// Compara em tempo constante. O tamanho da chave não é segredo.
fn chave_confere(recebida: Option<&HeaderValue>, chave: &[u8]) -> bool {
    recebida.is_some_and(|v| bool::from(v.as_bytes().ct_eq(chave)))
}

async fn exigir_chave(State(st): State<Estado>, req: Request, next: Next) -> Response {
    if chave_confere(req.headers().get("x-garimpo-chave"), &st.chave) {
        return next.run(req).await;
    }
    tracing::warn!("chave recusada em {}", req.uri().path());
    tokio::time::sleep(ATRASO_RECUSA).await;
    erro(StatusCode::UNAUTHORIZED, "chave inválida").into_response()
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info,mainline=warn".into()))
        .with_target(false)
        .init();
    let cfg = Config::do_ambiente()?;
    // Poucas threads e com teto: o contêiner tem limite de processos.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(32)
        .thread_name("sonda")
        .enable_all()
        .build()
        .context("iniciar o runtime")?;
    let resultado = rt.block_on(servir(cfg));
    // Resolução de nome presa não segura o desligamento.
    rt.shutdown_timeout(Duration::from_secs(1));
    resultado
}

async fn servir(cfg: Config) -> Result<()> {
    let endereco = cfg.endereco;
    tracing::info!("{} rastreador(es) na lista padrão", cfg.rastreadores.len());
    let estado: Estado = Arc::new(Interno {
        chave: cfg.chave,
        rastreadores: rastreador::Rastreadores::new(),
        padrao: cfg.rastreadores,
        dht: dht::Dht::new(),
        vagas_rastreio: Semaphore::new(RASTREIOS_SIMULTANEOS),
    });

    let protegidas = Router::new()
        .route("/v1/rastreadores", post(rotas::rastreadores))
        .route("/v1/dht", post(rotas::dht_hash))
        .route("/v1/dht/lote", post(rotas::dht_lote))
        .route_layer(axum::middleware::from_fn_with_state(estado.clone(), exigir_chave));

    let app = Router::new()
        .route("/saude", get(|| async { Json(serde_json::json!({ "ok": true })) }))
        .merge(protegidas)
        .fallback(|| async { erro(StatusCode::NOT_FOUND, "rota inexistente") })
        .layer(DefaultBodyLimit::max(LIMITE_CORPO))
        .with_state(estado);

    let ouvinte = tokio::net::TcpListener::bind(endereco)
        .await
        .with_context(|| format!("escutar em {endereco}"))?;
    tracing::info!("garimpo-sonda ouvindo em {endereco}");

    let (avisar, mut aviso) = tokio::sync::watch::channel(false);
    let servidor = axum::serve(ouvinte, app).with_graceful_shutdown(async move {
        desligar().await;
        let _ = avisar.send(true);
    });
    tokio::select! {
        r = std::future::IntoFuture::into_future(servidor) => r.context("servidor HTTP")?,
        _ = async {
            if aviso.wait_for(|pedido| *pedido).await.is_err() {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(PRAZO_DESLIGAR).await;
        } => tracing::warn!("encerrando com consultas ainda em andamento"),
    }
    tracing::info!("garimpo-sonda encerrada");
    Ok(())
}

async fn desligar() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = ctrl_c() => {}
                }
            }
            Err(e) => {
                tracing::warn!("sem aviso de SIGTERM ({e}); só Ctrl+C encerra");
                ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    ctrl_c().await;
    tracing::info!("pedido de desligamento recebido");
}

/// Ctrl+C; se o sinal não puder ser registrado, espera para sempre em vez de
/// desligar na hora.
async fn ctrl_c() {
    if let Err(e) = tokio::signal::ctrl_c().await {
        tracing::warn!("sem aviso de Ctrl+C ({e})");
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn chave_curta_ou_estranha_e_recusada() {
        assert!(validar_chave("").is_err());
        assert!(validar_chave("curta-demais-15").is_err());
        assert!(validar_chave("tem espaço no meio 123").is_err());
        assert!(validar_chave("acentuação-não-vale-aqui").is_err());
        assert_eq!(validar_chave("0123456789abcdef").expect("16 caracteres"), b"0123456789abcdef");
    }

    #[test]
    fn chave_confere_so_identica() {
        let chave = b"0123456789abcdef-chave";
        let v = |s: &str| HeaderValue::from_str(s).expect("cabeçalho de teste");
        assert!(chave_confere(Some(&v("0123456789abcdef-chave")), chave));
        assert!(!chave_confere(Some(&v("0123456789abcdef-chavE")), chave));
        assert!(!chave_confere(Some(&v("0123456789abcdef")), chave));
        assert!(!chave_confere(Some(&v("0123456789abcdef-chave-e-mais")), chave));
        assert!(!chave_confere(Some(&v("")), chave));
        assert!(!chave_confere(None, chave));
    }
}
