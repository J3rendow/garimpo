//! Apagar pela pasta do app, sem a API ganhar escrita no HD.
//!
//! A API só deixa na fila um pedido `apagar-<aleatório>.json`. Aqui o caminho é
//! conferido de novo, peça por peça, e o item vai para `<destino>/.lixeira/`
//! (mesmo disco: é só renomear). Ele some de vez depois de `PRAZO_S`. Até lá dá
//! para recuperar no PC, na pasta escondida `.lixeira` do destino.

use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use garimpo_comum::tipos::Destino;
use serde::Deserialize;
use tracing::{info, warn};

pub const PREFIXO: &str = "apagar-";
pub const PRAZO_S: i64 = 7 * 86_400;
const NOME: &str = ".lixeira";

#[derive(Deserialize)]
pub struct PedidoApagar {
    pub destino: String,
    pub caminho: String,
    #[serde(default)]
    pub aparelho: String,
}

/// Mesmas regras da API: sem "..", sem nome com ponto na frente, sem link, dentro do destino.
fn resolver(destino: &Destino, rel: &str) -> Result<PathBuf> {
    let raiz = PathBuf::from(&destino.caminho);
    let mut atual = raiz.clone();
    let mut pedacos = 0;
    for parte in rel.split('/').filter(|p| !p.is_empty()) {
        let um = {
            let mut c = Path::new(parte).components();
            matches!((c.next(), c.next()), (Some(Component::Normal(_)), None))
        };
        if !um || parte.starts_with('.') || parte.contains(['\\', '\0']) {
            bail!("caminho recusado");
        }
        atual.push(parte);
        let meta = std::fs::symlink_metadata(&atual).context("não existe")?;
        if meta.file_type().is_symlink() {
            bail!("link recusado");
        }
        pedacos += 1;
    }
    if pedacos == 0 {
        bail!("não apago a raiz do destino");
    }
    let real = atual.canonicalize()?;
    if !real.starts_with(raiz.canonicalize()?) {
        bail!("fora do destino");
    }
    Ok(real)
}

pub fn apagar(destinos: &[Destino], p: &PedidoApagar, agora: i64) -> Result<()> {
    let destino = destinos.iter().find(|d| d.id == p.destino).context("destino desconhecido")?;
    let alvo = resolver(destino, &p.caminho)?;
    let lixeira = Path::new(&destino.caminho).join(NOME);
    std::fs::create_dir_all(&lixeira)?;
    let nome = alvo.file_name().context("sem nome")?.to_string_lossy().into_owned();
    let mut final_ = lixeira.join(format!("{agora}-{nome}"));
    let mut n = 1;
    while final_.exists() {
        final_ = lixeira.join(format!("{agora}-{n}-{nome}"));
        n += 1;
    }
    std::fs::rename(&alvo, &final_).with_context(|| format!("mover {} para a lixeira", alvo.display()))?;
    info!(destino = %destino.id, aparelho = %p.aparelho, "foi para a lixeira: {}", p.caminho);
    Ok(())
}

/// Some de vez com o que está na lixeira há mais de `PRAZO_S` (pelo número na frente do nome).
pub fn esvaziar_antigos(destinos: &[Destino], agora: i64) {
    for d in destinos {
        let lixeira = Path::new(&d.caminho).join(NOME);
        let Ok(itens) = std::fs::read_dir(&lixeira) else { continue };
        for e in itens.flatten() {
            let nome = e.file_name().to_string_lossy().into_owned();
            let quando: i64 = nome.split('-').next().and_then(|n| n.parse().ok()).unwrap_or(agora);
            if agora - quando < PRAZO_S {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(e.path()) else { continue };
            let r = if meta.is_dir() { std::fs::remove_dir_all(e.path()) } else { std::fs::remove_file(e.path()) };
            match r {
                Ok(()) => info!("lixeira: apagado de vez {nome}"),
                Err(err) => warn!("lixeira: não apaguei {nome}: {err}"),
            }
        }
    }
}
