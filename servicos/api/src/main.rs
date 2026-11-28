//! API do garimpo: a única porta que o celular enxerga.
//!
//! Ela busca (Prowlarr), manda baixar (qBittorrent) e mostra o que a
//! sentinela decidiu. Não abre arquivo baixado, não tem rota para a internet
//! (só redes internas do Docker) e não tem rota para liberar nada da prisão.
//!
//! Subcomandos (rodam dentro do contêiner):
//!   garimpo-api                       serviço
//!   garimpo-api porteiro <ouvir> <destino>   repassa TCP (a API fica sem internet)
//!   garimpo-api aparelhos | revogar <nome> | auditoria
//!   garimpo-api indice                 tamanho e fontes do índice local
//!   garimpo-api indice-limpar [fonte]  esquece uma fonte, ou o índice inteiro

mod auth;
mod busca;
mod config;
mod db;
mod indice;
mod pasta;
mod fontes;
mod prowlarr;
mod qbit;
mod rotas;
mod sonda;
mod vigia;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::extract::DefaultBodyLimit;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use tower_http::compression::predicate::{DefaultPredicate, NotForContentType, Predicate};
use tower_http::compression::CompressionLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

/// Lista de indexadores (id, nome) com a hora em que foi lida.
pub type ListaIndexadores = Option<(i64, Vec<(i64, String)>)>;

pub struct Interno {
    pub cfg: config::Config,
    pub qbit: qbit::Qbit,
    pub prowlarr: prowlarr::Prowlarr,
    pub db: db::Db,
    pub indice: indice::Indice,
    pub aparelhos: auth::Aparelhos,
    pub origens: Mutex<HashMap<String, busca::Origem>>,
    pub buscas: Mutex<HashMap<String, Arc<busca::Busca>>>,
    pub indexadores: Mutex<ListaIndexadores>,
    /// Última medida de cada fonte (busca ou teste): id → JSON.
    pub medidas: Mutex<HashMap<i64, serde_json::Value>>,
    /// Catálogo de fontes públicas do Prowlarr, com a hora em que foi lido.
    pub catalogo: Mutex<Option<(i64, Arc<Vec<serde_json::Value>>)>>,
    pub porta_vpn: Mutex<Option<u16>>,
    /// (marca do arquivo de pareamento, erros, já usado)
    pub pareamento: Mutex<(String, u32, bool)>,
}

pub type Estado = Arc<Interno>;

/// Erro com status e mensagem curta para o app.
pub struct ErroApi(pub StatusCode, pub String);

impl IntoResponse for ErroApi {
    fn into_response(self) -> Response {
        (self.0, axum::Json(serde_json::json!({ "erro": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ErroApi {
    fn from(e: anyhow::Error) -> Self {
        tracing::warn!("erro: {e:#}");
        ErroApi(StatusCode::BAD_GATEWAY, format!("{e:#}").chars().take(300).collect())
    }
}

pub fn erro(status: StatusCode, msg: impl Into<String>) -> ErroApi {
    ErroApi(status, msg.into())
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info,tower_http=warn".into()))
        .with_target(false)
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rt = || tokio::runtime::Builder::new_multi_thread().enable_all().build();
    match args.first().map(String::as_str) {
        None | Some("servir") => rt()?.block_on(servir()),
        Some("porteiro") => {
            let ouvir = args.get(1).context("uso: porteiro <ouvir> <destino>")?.clone();
            let destino = args.get(2).context("uso: porteiro <ouvir> <destino>")?.clone();
            rt()?.block_on(porteiro(ouvir, destino))
        }
        Some(cmd @ ("aparelhos" | "revogar" | "auditoria")) => {
            let caminho = std::env::var("GARIMPO_DB").unwrap_or_else(|_| "/dados/garimpo.db".into());
            let db = db::Db::abrir(std::path::Path::new(&caminho))?;
            match cmd {
                "aparelhos" => {
                    for a in db.listar_aparelhos()? {
                        println!("{a}");
                    }
                }
                "revogar" => {
                    let nome = args.get(1).context("uso: revogar <nome>")?;
                    if db.revogar_aparelho(nome)? {
                        db.registrar("pc", "revogar", None, Some(nome));
                        println!("acesso de {nome} revogado");
                    } else {
                        println!("nenhum aparelho ativo chamado {nome}");
                    }
                }
                _ => {
                    let (integra, quebra) = db.conferir_trilha()?;
                    if integra {
                        println!("trilha de auditoria íntegra");
                    } else {
                        println!("TRILHA ADULTERADA a partir do evento {}", quebra.unwrap_or(0));
                        std::process::exit(2);
                    }
                }
            }
            Ok(())
        }
        Some(cmd @ ("indice" | "indice-limpar")) => {
            let caminho = std::env::var("GARIMPO_INDICE").unwrap_or_else(|_| "/dados/indice.db".into());
            let indice = indice::Indice::abrir(std::path::Path::new(&caminho))?;
            if cmd == "indice-limpar" {
                let fonte = args.get(1).map(String::as_str);
                let n = indice.esquecer(fonte)?;
                match fonte {
                    Some(f) => println!("{n} torrent(s) que só a fonte {f} trouxe foram esquecidos"),
                    None => println!("índice local apagado ({n} torrents)"),
                }
            }
            let e = indice.estatisticas()?;
            println!("{} torrent(s) no índice local, {:.1} MB", e.total, e.bytes as f64 / 1_048_576.0);
            for (fonte, itens) in &e.fontes {
                println!("  {itens:>8}  {fonte}");
            }
            Ok(())
        }
        Some(outro) => anyhow::bail!("comando desconhecido: {outro}"),
    }
}

async fn servir() -> Result<()> {
    let cfg = config::Config::do_ambiente()?;
    let estado: Estado = Arc::new(Interno {
        qbit: qbit::Qbit::new(cfg.qbit_url.clone(), cfg.qbit_usuario.clone(), cfg.qbit_senha.clone()),
        prowlarr: prowlarr::Prowlarr::new(cfg.prowlarr_url.clone(), cfg.prowlarr_chave.clone()),
        db: db::Db::abrir(&cfg.db)?,
        indice: indice::Indice::abrir(&cfg.indice)?,
        aparelhos: auth::Aparelhos::new(),
        origens: Mutex::new(HashMap::new()),
        buscas: Mutex::new(HashMap::new()),
        indexadores: Mutex::new(None),
        medidas: Mutex::new(HashMap::new()),
        catalogo: Mutex::new(None),
        porta_vpn: Mutex::new(None),
        pareamento: Mutex::new((String::new(), 0, false)),
        cfg,
    });
    if estado.cfg.sonda_url.is_some() && estado.cfg.sonda_chave.is_none() {
        tracing::warn!("sonda configurada sem chave: conferência de peers desligada");
    }

    tokio::spawn(vigia::rodar(estado.clone()));

    let protegidas = Router::new()
        .route("/v1/estado", get(rotas::estado))
        .route("/v1/busca", get(busca::paginada))
        .route("/v1/busca/ao-vivo", get(busca::ao_vivo))
        .route("/v1/indice", get(busca::indice_estatisticas))
        .route("/v1/previa", post(rotas::criar_previa))
        .route("/v1/previa/{hash}", get(rotas::ver_previa).delete(rotas::apagar_previa))
        .route("/v1/torrent", post(rotas::enviar_torrent).layer(DefaultBodyLimit::max(10 * 1024 * 1024)))
        .route("/v1/destinos", get(rotas::destinos))
        .route("/v1/downloads", get(rotas::listar_downloads).post(rotas::baixar))
        .route("/v1/downloads/{hash}", get(rotas::ver_download).delete(rotas::remover_download))
        .route("/v1/downloads/{hash}/pausar", post(rotas::pausar))
        .route("/v1/downloads/{hash}/retomar", post(rotas::retomar))
        .route("/v1/eventos", get(rotas::eventos))
        .route("/v1/pasta", get(pasta::listar).delete(pasta::apagar))
        .route("/v1/pasta/arquivo", get(pasta::arquivo))
        .route("/v1/fontes", get(fontes::listar).post(fontes::adicionar))
        .route("/v1/fontes/catalogo", get(fontes::catalogo))
        .route("/v1/fontes/conexao", get(fontes::conexao))
        .route("/v1/fontes/{id}", post(fontes::ligar).delete(fontes::remover))
        .route("/v1/fontes/{id}/testar", post(fontes::testar))
        .route_layer(axum::middleware::from_fn_with_state(estado.clone(), auth::exigir_assinatura));

    let publicas = Router::new()
        .route("/saude", get(|| async { axum::Json(serde_json::json!({ "ok": true, "servico": "garimpo" })) }))
        .route("/v1/parear", post(rotas::parear))
        .layer(RequestBodyLimitLayer::new(16 * 1024));

    // O fluxo da busca ao vivo não pode passar pelo gzip, que segura as linhas.
    let compressao = CompressionLayer::new().compress_when(DefaultPredicate::new().and(NotForContentType::new("application/x-ndjson")));

    let app = Router::new()
        .merge(publicas)
        .merge(protegidas)
        .fallback(|| async { erro(StatusCode::NOT_FOUND, "rota inexistente") })
        .layer(TimeoutLayer::with_status_code(StatusCode::GATEWAY_TIMEOUT, Duration::from_secs(120)))
        .layer(tower::limit::ConcurrencyLimitLayer::new(64))
        .layer(compressao)
        .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-store")))
        .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        ))
        .with_state(estado.clone());

    let ouvinte = tokio::net::TcpListener::bind(estado.cfg.endereco).await?;
    tracing::info!("garimpo-api ouvindo em {}", estado.cfg.endereco);
    axum::serve(ouvinte, app).with_graceful_shutdown(desligar()).await?;
    Ok(())
}

/// Repasse TCP sem lógica nenhuma. Fica entre a porta publicada e a API, para
/// a API viver só em redes internas, sem rota para a internet.
async fn porteiro(ouvir: String, destino: String) -> Result<()> {
    let ouvinte = tokio::net::TcpListener::bind(&ouvir).await?;
    let vagas = Arc::new(tokio::sync::Semaphore::new(128));
    tracing::info!("porteiro: {ouvir} → {destino}");
    loop {
        tokio::select! {
            _ = desligar() => return Ok(()),
            aceito = ouvinte.accept() => {
                let Ok((mut entrada, _)) = aceito else { continue };
                let Ok(vaga) = vagas.clone().try_acquire_owned() else { continue };
                let destino = destino.clone();
                tokio::spawn(async move {
                    let _vaga = vaga;
                    let Ok(Ok(mut saida)) = tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(&destino)).await else {
                        return;
                    };
                    let _ = tokio::time::timeout(Duration::from_secs(900), tokio::io::copy_bidirectional(&mut entrada, &mut saida)).await;
                });
            }
        }
    }
}

async fn desligar() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("sinal");
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}
