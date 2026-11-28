//! Pasta final: o celular lista, abre e manda para a lixeira o que já passou pela
//! verificação. Nada aqui grava nem apaga direto: o volume do destino entra
//! como somente leitura e apagar vira pedido na fila para a sentinela.
//!
//! O caminho vem do celular, então cada pedaço é conferido: nada de "..", de
//! nome escondido (".algo", onde a sentinela guarda o que ainda está gravando)
//! nem de link simbólico, e o resultado tem de cair dentro do destino.

use std::path::{Component, Path, PathBuf};

use axum::extract::{Query, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use tower::ServiceExt;
use tower_http::services::ServeFile;

use crate::{erro, ErroApi, Estado};

const MAX_ITENS: usize = 5000;

#[derive(Deserialize)]
pub struct Pedido {
    destino: String,
    #[serde(default)]
    caminho: String,
}

/// Devolve (raiz do destino, caminho pedido) depois de conferir cada pedaço.
fn resolver(st: &Estado, destino: &str, rel: &str) -> Result<(PathBuf, PathBuf), ErroApi> {
    let d = crate::rotas::destinos_cfg(st)?
        .into_iter()
        .find(|d| d.id == destino)
        .ok_or_else(|| erro(StatusCode::NOT_FOUND, "destino desconhecido"))?;
    let raiz = PathBuf::from(&d.caminho);
    if rel.len() > 4096 {
        return Err(erro(StatusCode::BAD_REQUEST, "caminho longo demais"));
    }
    let mut atual = raiz.clone();
    for parte in rel.split('/').filter(|p| !p.is_empty()) {
        let um_pedaco = {
            let mut c = Path::new(parte).components();
            matches!((c.next(), c.next()), (Some(Component::Normal(_)), None))
        };
        if !um_pedaco || parte.starts_with('.') || parte.contains(['\\', '\0']) {
            return Err(erro(StatusCode::BAD_REQUEST, "caminho recusado"));
        }
        atual.push(parte);
        let meta = std::fs::symlink_metadata(&atual).map_err(|_| erro(StatusCode::NOT_FOUND, "não existe mais"))?;
        if meta.file_type().is_symlink() {
            return Err(erro(StatusCode::FORBIDDEN, "link recusado"));
        }
    }
    // Última trava: o caminho real tem de continuar dentro da raiz.
    let real = atual.canonicalize().map_err(|_| erro(StatusCode::NOT_FOUND, "não existe mais"))?;
    let raiz_real = raiz.canonicalize().map_err(|_| erro(StatusCode::SERVICE_UNAVAILABLE, "o HD do destino não está montado"))?;
    if !real.starts_with(&raiz_real) {
        return Err(erro(StatusCode::FORBIDDEN, "fora do destino"));
    }
    Ok((raiz_real, real))
}

fn tipo_por_extensao(nome: &str) -> &'static str {
    let ext = nome.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "mkv" | "mp4" | "m4v" | "avi" | "mov" | "webm" | "ts" | "m2ts" | "wmv" | "flv" | "mpg" | "mpeg" => "video",
        "mp3" | "flac" | "m4a" | "aac" | "ogg" | "opus" | "wav" | "wma" => "audio",
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "bmp" | "heic" => "imagem",
        "srt" | "ass" | "ssa" | "vtt" | "sub" => "legenda",
        "pdf" | "epub" | "mobi" | "azw3" | "cbz" | "cbr" | "txt" | "nfo" => "documento",
        "zip" | "rar" | "7z" | "tar" | "gz" | "xz" => "compactado",
        _ => "outro",
    }
}

/// GET /v1/pasta?destino=principal&caminho=Filme/Extras
pub async fn listar(State(st): State<Estado>, Query(p): Query<Pedido>) -> Result<Json<Value>, ErroApi> {
    let (raiz, pasta) = resolver(&st, &p.destino, &p.caminho)?;
    let resultado = tokio::task::spawn_blocking(move || -> Result<Value, ErroApi> {
        if !pasta.is_dir() {
            return Err(erro(StatusCode::BAD_REQUEST, "não é uma pasta"));
        }
        let mut itens = Vec::new();
        let leitor = std::fs::read_dir(&pasta).map_err(|_| erro(StatusCode::INTERNAL_SERVER_ERROR, "não consegui ler a pasta"))?;
        for e in leitor.flatten().take(MAX_ITENS) {
            let nome = e.file_name().to_string_lossy().into_owned();
            if nome.starts_with('.') {
                continue;
            }
            let Ok(meta) = e.path().symlink_metadata() else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            let modificado = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            let pasta_ = meta.is_dir();
            // Nome vem do torrent: o app mostra como texto, nunca como HTML.
            let nome_limpo = garimpo_comum::nomes::limpar_texto(&nome, 300).texto;
            itens.push(json!({
                "nome": nome,
                "nome_exibido": nome_limpo,
                "pasta": pasta_,
                "tamanho": if pasta_ { None } else { Some(meta.len()) },
                "modificado": modificado,
                "tipo": if pasta_ { "pasta" } else { tipo_por_extensao(&nome) },
            }));
        }
        itens.sort_by(|a, b| {
            let pa = a["pasta"].as_bool().unwrap_or(false);
            let pb = b["pasta"].as_bool().unwrap_or(false);
            pb.cmp(&pa).then_with(|| {
                a["nome"].as_str().unwrap_or("").to_lowercase().cmp(&b["nome"].as_str().unwrap_or("").to_lowercase())
            })
        });
        let rel = pasta.strip_prefix(&raiz).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_default();
        Ok(json!({ "caminho": rel, "itens": itens }))
    })
    .await
    .map_err(|_| erro(StatusCode::INTERNAL_SERVER_ERROR, "falha ao ler a pasta"))??;
    Ok(Json(resultado))
}

/// GET /v1/pasta/arquivo?destino=principal&caminho=Filme/filme.mkv
/// Responde com Range, para o player pular para qualquer ponto do vídeo.
pub async fn arquivo(State(st): State<Estado>, req: Request) -> Response {
    let p: Pedido = match Query::<Pedido>::try_from_uri(req.uri()) {
        Ok(Query(p)) => p,
        Err(_) => return erro(StatusCode::BAD_REQUEST, "pedido inválido").into_response(),
    };
    let caminho = match resolver(&st, &p.destino, &p.caminho) {
        Ok((_, c)) => c,
        Err(e) => return e.into_response(),
    };
    if !caminho.is_file() {
        return erro(StatusCode::BAD_REQUEST, "não é um arquivo").into_response();
    }
    match ServeFile::new(&caminho).oneshot(req).await {
        Ok(r) => r.map(axum::body::Body::new).into_response(),
        Err(_) => erro(StatusCode::INTERNAL_SERVER_ERROR, "não consegui ler o arquivo").into_response(),
    }
}

/// DELETE /v1/pasta?destino=principal&caminho=Filme
/// A API não apaga nada: deixa o pedido na fila e a sentinela move o item para
/// a lixeira do destino, de onde ele some de vez em 7 dias.
pub async fn apagar(
    State(st): State<Estado>,
    axum::Extension(ap): axum::Extension<crate::auth::Aparelho>,
    Query(p): Query<Pedido>,
) -> Result<Json<Value>, ErroApi> {
    if p.caminho.split('/').all(|x| x.is_empty()) {
        return Err(erro(StatusCode::BAD_REQUEST, "escolha um arquivo ou uma pasta"));
    }
    resolver(&st, &p.destino, &p.caminho)?;
    let marca = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let corpo = serde_json::to_vec(&json!({ "destino": p.destino, "caminho": p.caminho, "aparelho": ap.0 }))
        .map_err(|_| erro(StatusCode::INTERNAL_SERVER_ERROR, "pedido inválido"))?;
    let tmp = st.cfg.fila.join(format!(".apagar-{marca}.tmp"));
    let final_ = st.cfg.fila.join(format!("apagar-{marca}.json"));
    std::fs::write(&tmp, corpo)
        .and_then(|_| std::fs::rename(&tmp, &final_))
        .map_err(|_| erro(StatusCode::INTERNAL_SERVER_ERROR, "não consegui pedir para apagar"))?;
    let nome = garimpo_comum::nomes::limpar_texto(&p.caminho, 200).texto;
    st.db.registrar(&ap.0, "apagar", None, Some(&format!("{}: {nome}", p.destino)));
    Ok(Json(json!({ "ok": true, "lixeira_dias": 7 })))
}
