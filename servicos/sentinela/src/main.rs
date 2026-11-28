//! Sentinela: verifica o que foi baixado. Roda sem rede nenhuma.
//!
//! Comandos:
//!   sentinela                         serviço (padrão)
//!   sentinela prisao                  lista o que está preso
//!   sentinela liberar <hash> <n|todos> [--forcar]
//!   sentinela conferir <arquivo> [nome-original]   só mostra a análise de um arquivo

mod arquivos;
mod clamd;
mod compactados;
mod decodifica;
mod lixeira;
mod processo;
mod sonda;
mod yara;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use garimpo_comum::tipos::*;
use tracing::{error, info, warn};

pub struct Config {
    pub fila: PathBuf,
    pub quarentena: PathBuf,
    pub prisao: PathBuf,
    pub relatorios: PathBuf,
    pub destinos: PathBuf,
    pub clamd: String,
    pub ffprobe: String,
    pub ffmpeg: String,
    /// Pasta com regras YARA extras (opcional).
    pub regras: PathBuf,
    pub dias_prisao: i64,
}

impl Config {
    fn do_ambiente() -> Self {
        let v = |k: &str, padrao: &str| std::env::var(k).unwrap_or_else(|_| padrao.to_string());
        Config {
            fila: v("SENTINELA_FILA", "/fila").into(),
            quarentena: v("SENTINELA_QUARENTENA", "/quarentena").into(),
            prisao: v("SENTINELA_PRISAO", "/prisao").into(),
            relatorios: v("SENTINELA_RELATORIOS", "/relatorios").into(),
            destinos: v("SENTINELA_DESTINOS", "/config/destinos.toml").into(),
            clamd: v("SENTINELA_CLAMD", "/run/clamav/clamd.sock"),
            ffprobe: v("SENTINELA_FFPROBE", "/usr/bin/ffprobe"),
            ffmpeg: v("SENTINELA_FFMPEG", "/usr/bin/ffmpeg"),
            regras: v("SENTINELA_REGRAS", "/regras").into(),
            dias_prisao: v("SENTINELA_DIAS_PRISAO", "30").parse().unwrap_or(30),
        }
    }
}

fn carregar_destinos(cfg: &Config) -> Result<Vec<Destino>> {
    let texto = std::fs::read_to_string(&cfg.destinos).with_context(|| format!("ler {}", cfg.destinos.display()))?;
    ler_destinos(&texto).map_err(anyhow::Error::msg)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .with_target(false)
        .init();
    let cfg = Config::do_ambiente();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("servir") => servir(cfg),
        Some("prisao") => listar_prisao(&cfg),
        Some("liberar") => {
            let hash = args.get(1).context("uso: liberar <hash> <indice|todos> [--forcar]")?;
            let alvo = args.get(2).context("uso: liberar <hash> <indice|todos> [--forcar]")?;
            let forcar = args.iter().any(|a| a == "--forcar");
            let destinos = carregar_destinos(&cfg)?;
            for linha in processo::liberar(&cfg, &destinos, hash, alvo, forcar)? {
                println!("{linha}");
            }
            Ok(())
        }
        Some("conferir") => {
            let caminho = args.get(1).context("uso: conferir <arquivo> [nome-original]")?;
            conferir(&cfg, Path::new(caminho), args.get(2).map(String::as_str))
        }
        Some(outro) => anyhow::bail!("comando desconhecido: {outro}"),
    }
}

fn servir(cfg: Config) -> Result<()> {
    for p in [&cfg.fila, &cfg.prisao, &cfg.relatorios] {
        std::fs::create_dir_all(p).with_context(|| format!("criar {}", p.display()))?;
    }
    let clamd = clamd::Clamd::new(cfg.clamd.clone());
    let regras = yara::Regras::carregar(&cfg.regras);
    info!(
        "regras YARA: {} embutidas, {} extras de {} ({} arquivo(s) extra(s) ignorado(s))",
        regras.embutidas,
        regras.extras,
        cfg.regras.display(),
        regras.ignorados
    );
    info!("sentinela de pé; fila em {}", cfg.fila.display());

    let mut ultimo_estado = 0i64;
    let mut ultima_limpeza = 0i64;
    loop {
        let destinos = match carregar_destinos(&cfg) {
            Ok(d) => d,
            Err(e) => {
                error!("destinos inválidos: {e:#}");
                std::thread::sleep(Duration::from_secs(10));
                continue;
            }
        };
        let agora_ = agora();
        if agora_ - ultimo_estado >= 20 {
            publicar_estado(&cfg, &clamd, &destinos);
            ultimo_estado = agora_;
        }
        if agora_ - ultima_limpeza >= 3600 {
            limpar_prisao_antiga(&cfg);
            lixeira::esvaziar_antigos(&destinos, agora_);
            ultima_limpeza = agora_;
        }

        match proximo_pedido(&cfg) {
            // Apagar não depende do antivírus: só move para a lixeira.
            Some(caminho) if caminho.file_name().is_some_and(|n| n.to_string_lossy().starts_with(lixeira::PREFIXO)) => {
                match arquivos::ler_json::<lixeira::PedidoApagar>(&caminho, 64 << 10) {
                    Ok(p) => {
                        if let Err(e) = lixeira::apagar(&destinos, &p, agora_) {
                            warn!("não apaguei {}: {e:#}", p.caminho);
                        }
                    }
                    Err(e) => error!("pedido de apagar ilegível: {e:#}"),
                }
                if let Err(e) = std::fs::remove_file(&caminho) {
                    error!("não apagou o pedido {}: {e}", caminho.display());
                }
            }
            Some(caminho) => {
                // Sem antivírus, nada sai da quarentena: o pedido espera.
                if !clamd.ping() {
                    warn!("antivírus fora do ar; pedido aguardando");
                    std::thread::sleep(Duration::from_secs(10));
                    continue;
                }
                tratar_pedido(&cfg, &clamd, &regras, &destinos, &caminho);
            }
            None => std::thread::sleep(Duration::from_secs(3)),
        }
    }
}

fn proximo_pedido(cfg: &Config) -> Option<PathBuf> {
    let mut itens: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(&cfg.fila)
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            !n.starts_with('.') && n.ends_with(".json")
        })
        .filter_map(|e| {
            let m = std::fs::symlink_metadata(e.path()).ok()?;
            m.is_file().then(|| (m.modified().unwrap_or(std::time::UNIX_EPOCH), e.path()))
        })
        .collect();
    itens.sort();
    itens.into_iter().next().map(|(_, p)| p)
}

fn tratar_pedido(cfg: &Config, clamd: &clamd::Clamd, regras: &yara::Regras, destinos: &[Destino], caminho: &Path) {
    let pedido: Result<PedidoVerificacao> = arquivos::ler_json(caminho, 32 << 20);
    match pedido {
        Ok(p) if p.versao == VERSAO_FORMATO => {
            let hash = p.infohash.clone();
            let nome = p.nome_torrent.clone();
            let destino = p.destino.clone();
            info!(hash, "verificando");
            if let Err(e) = processo::processar(cfg, clamd, regras, destinos, p) {
                error!(hash, "falhou: {e:#}");
                if garimpo_comum::infohash_valido(&hash) {
                    let rel = Relatorio {
                        versao: VERSAO_FORMATO,
                        infohash: hash.clone(),
                        nome_torrent: garimpo_comum::nomes::limpar_texto(&nome, 200).texto,
                        destino,
                        estado: EstadoRelatorio::Erro,
                        atualizado_em: agora(),
                        erro: Some(format!("{e:#}").chars().take(500).collect()),
                        pasta_final: None,
                        resumo: Resumo::default(),
                        arquivos: Vec::new(),
                        descartados: Vec::new(),
                    };
                    let _ = processo::gravar_relatorio(cfg, &rel);
                }
            }
        }
        Ok(p) => error!(versao = p.versao, "pedido em formato desconhecido"),
        Err(e) => error!("pedido ilegível: {e:#}"),
    }
    if let Err(e) = std::fs::remove_file(caminho) {
        error!("não apagou o pedido {}: {e}", caminho.display());
    }
}

fn publicar_estado(cfg: &Config, clamd: &clamd::Clamd, destinos: &[Destino]) {
    let ok = clamd.ping();
    let (versao, base) = if ok { clamd.versao().map(|(v, d)| (Some(v), d)).unwrap_or((None, None)) } else { (None, None) };
    let estado = EstadoSentinela {
        atualizado_em: agora(),
        antivirus_ok: ok,
        antivirus_versao: versao,
        assinaturas_de: base,
        destinos: destinos
            .iter()
            .filter_map(|d| {
                arquivos::espaco(Path::new(&d.caminho)).map(|(livre, total)| EspacoDestino { id: d.id.clone(), livre, total })
            })
            .collect(),
        na_prisao: std::fs::read_dir(&cfg.prisao).map(|r| r.filter_map(|e| e.ok()).count() as u32).unwrap_or(0),
    };
    if let Err(e) = arquivos::gravar_json(&cfg.relatorios.join("_sentinela.json"), &estado) {
        warn!("não publicou o estado: {e:#}");
    }
}

fn limpar_prisao_antiga(cfg: &Config) {
    let limite = agora() - cfg.dias_prisao * 86_400;
    let Ok(itens) = std::fs::read_dir(&cfg.prisao) else { return };
    for item in itens.filter_map(|e| e.ok()) {
        let ficha = item.path().join("ficha.json");
        let preso_em = arquivos::ler_json::<processo::FichaPrisao>(&ficha, 64 << 20).map(|f| f.preso_em).unwrap_or(i64::MAX);
        if preso_em < limite {
            info!("apagando da prisão (mais de {} dias): {}", cfg.dias_prisao, item.file_name().to_string_lossy());
            let _ = std::fs::remove_dir_all(item.path());
        }
    }
}

fn listar_prisao(cfg: &Config) -> Result<()> {
    let mut algum = false;
    for item in std::fs::read_dir(&cfg.prisao)?.filter_map(|e| e.ok()) {
        let Ok(f) = arquivos::ler_json::<processo::FichaPrisao>(&item.path().join("ficha.json"), 64 << 20) else { continue };
        algum = true;
        println!("{}  {}  (destino {})", f.infohash, f.nome_torrent, f.destino);
        for a in &f.arquivos {
            println!("  [{}] {:?}  {}  {} bytes", a.indice, a.veredito, a.caminho, a.tamanho);
            for m in &a.motivos {
                println!("        - {m}");
            }
            if let Some(h) = &a.sha256 {
                println!("        sha256 {h}");
            }
        }
    }
    if !algum {
        println!("prisão vazia");
    }
    Ok(())
}

/// Mesma verificação do serviço, sem mover nada. `nome` é o nome original
/// (o da prisão é só `<n>.bin`), que decide a categoria.
fn conferir(cfg: &Config, caminho: &Path, nome: Option<&str>) -> Result<()> {
    let nome = nome
        .map(str::to_string)
        .unwrap_or_else(|| caminho.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
    let tamanho = std::fs::symlink_metadata(caminho)?.len();
    let regras = yara::Regras::carregar(&cfg.regras);
    let clamd = clamd::Clamd::new(cfg.clamd.clone());
    let esperado = ArquivoEsperado { indice: 0, caminho: nome, tamanho };
    let r = processo::verificar_arquivo(cfg, &clamd, &regras, &esperado, caminho)?;
    println!("nome limpo : {}", r.caminho);
    println!("categoria  : {}", r.categoria.rotulo());
    println!("tipo real  : {}", r.tipo_real.as_deref().unwrap_or("?"));
    println!("antivírus  : {}", r.antivirus.as_deref().unwrap_or("sem resposta"));
    println!("regras YARA: {} embutidas, {} extras", regras.embutidas, regras.extras);
    println!("veredito   : {:?}", r.veredito);
    for m in &r.motivos {
        println!("  - {m}");
    }
    if let Some(itens) = &r.conteudo {
        println!("conteúdo   : {} item(ns) listado(s)", itens.len());
        for i in itens {
            println!("  {}  {} bytes{}", i.caminho, i.tamanho, if i.cifrado { "  (com senha)" } else { "" });
        }
    }
    Ok(())
}
