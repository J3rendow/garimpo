//! Fontes de busca (indexadores do Prowlarr) mantidas pelo celular: ver,
//! testar, ligar e desligar, cadastrar uma fonte pública do catálogo e tirar.
//!
//! A API não ganha rede por isso: quem fala com os sites continua sendo o
//! Prowlarr, dentro da VPN. Só entram fontes públicas (sem login), então nada
//! aqui recebe nem guarda senha de site. Nome, descrição e mensagens que vêm do
//! Prowlarr são texto de terceiros e passam pelo `limpar_texto`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use garimpo_comum::nomes::limpar_texto;
use garimpo_comum::tipos::agora;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::Aparelho;
use crate::{erro, ErroApi, Estado};

type Resposta = Result<Json<Value>, ErroApi>;

const CURTO: Duration = Duration::from_secs(10);
/// Teste de fonte: as que passam pelo FlareSolverr levam até uns 40 s.
const TESTE: Duration = Duration::from_secs(70);
/// Catálogo de definições muda pouco; relê a cada 6 h.
const VALIDADE_CATALOGO: i64 = 6 * 3600;

fn texto(v: &Value, max: usize) -> String {
    limpar_texto(v.as_str().unwrap_or_default(), max).texto
}

/// Guarda a última medida de uma fonte (de uma busca ou de um teste).
pub fn medir(st: &Estado, id: i64, origem: &str, ok: bool, ms: u64, itens: Option<usize>, erro: Option<&str>) {
    if id <= 0 {
        return;
    }
    let m = json!({
        "quando": agora(), "origem": origem, "ok": ok, "ms": ms, "itens": itens,
        "erro": erro.map(|e| limpar_texto(e, 200).texto),
    });
    st.medidas.lock().unwrap().insert(id, m);
}

fn esquecer_lista(st: &Estado) {
    *st.indexadores.lock().unwrap() = None;
}

/// Mensagens de validação do Prowlarr ([{errorMessage}]) numa linha só.
fn motivo(v: &Value) -> String {
    let m = match v {
        Value::Array(a) => a.iter().filter_map(|e| e["errorMessage"].as_str()).collect::<Vec<_>>().join("; "),
        Value::Object(_) => v["message"].as_str().unwrap_or_default().to_string(),
        _ => String::new(),
    };
    let m = limpar_texto(&m, 240).texto;
    if m.is_empty() { "a fonte não respondeu como esperado".into() } else { m }
}

fn host(url: &str) -> String {
    reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default()
}

fn campo<'a>(ind: &'a Value, nome: &str) -> Option<&'a Value> {
    ind["fields"].as_array()?.iter().find(|f| f["name"] == nome).map(|f| &f["value"])
}

fn so_publica_torrent(d: &Value) -> bool {
    d["privacy"] == "public" && d["protocol"] == "torrent"
}

// ---------- listar ----------

pub async fn listar(State(st): State<Estado>) -> Resposta {
    let p = &st.prowlarr;
    let (inds, status, saude) = tokio::join!(
        p.chamar(Method::GET, "/indexer", None, CURTO),
        p.chamar(Method::GET, "/indexerstatus", None, CURTO),
        p.chamar(Method::GET, "/health", None, CURTO),
    );
    let (cod, inds) = inds?;
    if cod != 200 {
        return Err(erro(StatusCode::BAD_GATEWAY, format!("Prowlarr respondeu {cod}")));
    }
    let status = status.map(|(_, v)| v).unwrap_or(Value::Null);
    let medidas = st.medidas.lock().unwrap().clone();
    let mut fontes: Vec<Value> = inds
        .as_array()
        .map(|a| a.as_slice())
        .unwrap_or_default()
        .iter()
        .filter(|i| i["protocol"] == "torrent")
        .filter_map(|i| {
            let id = i["id"].as_i64()?;
            let falha = status.as_array().and_then(|a| a.iter().find(|s| s["indexerId"] == id)).map(|s| {
                json!({ "ate": s["disabledTill"], "desde": s["initialFailure"], "ultima": s["mostRecentFailure"] })
            });
            Some(json!({
                "id": id,
                "nome": texto(&i["name"], 60),
                "definicao": texto(&i["definitionName"], 60),
                "ligada": i["enable"].as_bool().unwrap_or(false),
                "endereco": campo(i, "baseUrl").and_then(Value::as_str).or(i["indexerUrls"][0].as_str()).map(host).unwrap_or_default(),
                "prioridade": i["priority"],
                "flaresolverr": i["tags"].as_array().is_some_and(|t| !t.is_empty()),
                "falha": falha,
                "medida": medidas.get(&id),
            }))
        })
        .collect();
    fontes.sort_by_key(|f| f["nome"].as_str().unwrap_or_default().to_lowercase());
    let saude: Vec<Value> = saude
        .ok()
        .and_then(|(_, v)| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .map(|h| json!({ "tipo": texto(&h["type"], 20), "mensagem": texto(&h["message"], 240) }))
        .collect();
    Ok(Json(json!({ "fontes": fontes, "saude": saude })))
}

// ---------- conexão do servidor ----------

pub async fn conexao(State(st): State<Estado>) -> Resposta {
    let p = &st.prowlarr;
    let t = Instant::now();
    let prowlarr = match p.chamar(Method::GET, "/system/status", None, CURTO).await {
        Ok((200, v)) => json!({ "ok": true, "ms": t.elapsed().as_millis() as u64, "versao": texto(&v["version"], 30) }),
        Ok((c, _)) => json!({ "ok": false, "erro": format!("respondeu {c}") }),
        Err(e) => json!({ "ok": false, "erro": limpar_texto(&format!("{e:#}"), 160).texto }),
    };
    let flaresolverr = if prowlarr["ok"] == true {
        match p.chamar(Method::GET, "/indexerproxy", None, CURTO).await {
            Ok((200, Value::Array(a))) => match a.into_iter().find(|x| x["implementation"] == "FlareSolverr") {
                Some(px) => {
                    let t = Instant::now();
                    match p.chamar(Method::POST, "/indexerproxy/test", Some(&px), Duration::from_secs(30)).await {
                        Ok((200, _)) => json!({ "ok": true, "ms": t.elapsed().as_millis() as u64 }),
                        Ok((_, v)) => json!({ "ok": false, "erro": motivo(&v) }),
                        Err(e) => json!({ "ok": false, "erro": limpar_texto(&format!("{e:#}"), 160).texto }),
                    }
                }
                None => Value::Null,
            },
            _ => Value::Null,
        }
    } else {
        Value::Null
    };
    let torrent = st.qbit.servidor().await.ok().map(|s| json!({ "conexao": s["connection_status"], "nos_dht": s["dht_nodes"] }));
    Ok(Json(json!({ "prowlarr": prowlarr, "flaresolverr": flaresolverr, "torrent": torrent })))
}

// ---------- testar ----------

pub async fn testar(State(st): State<Estado>, Path(id): Path<i64>) -> Resposta {
    let p = &st.prowlarr;
    let (cod, ind) = p.chamar(Method::GET, &format!("/indexer/{id}"), None, CURTO).await?;
    if cod != 200 {
        return Err(erro(StatusCode::NOT_FOUND, "fonte não encontrada"));
    }
    let t = Instant::now();
    let r = p.chamar(Method::POST, "/indexer/test", Some(&ind), TESTE).await;
    let ms = t.elapsed().as_millis() as u64;
    let (ok, msg) = match r {
        Ok((200, _)) => (true, None),
        Ok((_, v)) => (false, Some(motivo(&v))),
        Err(e) => (false, Some(if ms >= TESTE.as_millis() as u64 - 500 { "não respondeu a tempo".into() } else { limpar_texto(&format!("{e:#}"), 160).texto })),
    };
    medir(&st, id, "teste", ok, ms, None, msg.as_deref());
    Ok(Json(json!({ "id": id, "ok": ok, "ms": ms, "erro": msg })))
}

// ---------- ligar / desligar ----------

#[derive(Deserialize)]
pub struct PedidoLigar {
    ligada: bool,
}

pub async fn ligar(
    State(st): State<Estado>,
    Extension(ap): Extension<Aparelho>,
    Path(id): Path<i64>,
    Json(p): Json<PedidoLigar>,
) -> Resposta {
    let pr = &st.prowlarr;
    let (cod, mut ind) = pr.chamar(Method::GET, &format!("/indexer/{id}"), None, CURTO).await?;
    if cod != 200 {
        return Err(erro(StatusCode::NOT_FOUND, "fonte não encontrada"));
    }
    ind["enable"] = json!(p.ligada);
    // forceSave: desligar uma fonte quebrada não pode depender de ela responder.
    let (cod, v) = pr.chamar(Method::PUT, &format!("/indexer/{id}?forceSave=true"), Some(&ind), CURTO).await?;
    if !(200..300).contains(&cod) {
        return Err(erro(StatusCode::BAD_GATEWAY, motivo(&v)));
    }
    esquecer_lista(&st);
    let nome = texto(&ind["name"], 60);
    st.db.registrar(&ap.0, if p.ligada { "fonte-ligar" } else { "fonte-desligar" }, None, Some(&nome));
    Ok(Json(json!({ "ok": true, "ligada": p.ligada })))
}

// ---------- remover ----------

pub async fn remover(State(st): State<Estado>, Extension(ap): Extension<Aparelho>, Path(id): Path<i64>) -> Resposta {
    let pr = &st.prowlarr;
    let (cod, ind) = pr.chamar(Method::GET, &format!("/indexer/{id}"), None, CURTO).await?;
    if cod != 200 {
        return Err(erro(StatusCode::NOT_FOUND, "fonte não encontrada"));
    }
    let (cod, v) = pr.chamar(Method::DELETE, &format!("/indexer/{id}"), None, CURTO).await?;
    if !(200..300).contains(&cod) {
        return Err(erro(StatusCode::BAD_GATEWAY, motivo(&v)));
    }
    esquecer_lista(&st);
    st.medidas.lock().unwrap().remove(&id);
    st.db.registrar(&ap.0, "fonte-remover", None, Some(&texto(&ind["name"], 60)));
    Ok(Json(json!({ "ok": true })))
}

// ---------- catálogo e cadastro ----------

async fn definicoes(st: &Estado) -> Result<Arc<Vec<Value>>, ErroApi> {
    if let Some((t, v)) = st.catalogo.lock().unwrap().clone() {
        if agora() - t < VALIDADE_CATALOGO {
            return Ok(v);
        }
    }
    let (cod, v) = st.prowlarr.chamar(Method::GET, "/indexer/schema", None, Duration::from_secs(30)).await?;
    if cod != 200 {
        return Err(erro(StatusCode::BAD_GATEWAY, format!("Prowlarr respondeu {cod}")));
    }
    let lista: Vec<Value> = v.as_array().cloned().unwrap_or_default().into_iter().filter(so_publica_torrent).collect();
    let lista = Arc::new(lista);
    *st.catalogo.lock().unwrap() = Some((agora(), lista.clone()));
    Ok(lista)
}

/// Só categorias adultas (6000–6999): o app esconde essas por padrão.
fn adulta(d: &Value) -> bool {
    let cats: Vec<i64> = d["capabilities"]["categories"]
        .as_array()
        .map(|a| a.iter().filter_map(|c| c["id"].as_i64()).collect())
        .unwrap_or_default();
    !cats.is_empty() && cats.iter().all(|c| (6000..7000).contains(c))
}

pub async fn catalogo(State(st): State<Estado>) -> Resposta {
    let defs = definicoes(&st).await?;
    let (_, ja) = st.prowlarr.chamar(Method::GET, "/indexer", None, CURTO).await?;
    let cadastradas: Vec<&str> = ja.as_array().map(|a| a.iter().filter_map(|i| i["definitionName"].as_str()).collect()).unwrap_or_default();
    let mut itens: Vec<Value> = defs
        .iter()
        .filter(|d| !cadastradas.contains(&d["definitionName"].as_str().unwrap_or_default()))
        .filter(|d| d["indexerUrls"].as_array().is_some_and(|u| !u.is_empty()))
        .map(|d| {
            json!({
                "definicao": texto(&d["definitionName"], 60),
                "nome": texto(&d["name"], 60),
                "idioma": texto(&d["language"], 10),
                "descricao": texto(&d["description"], 200),
                "endereco": d["indexerUrls"][0].as_str().map(host).unwrap_or_default(),
                "adulta": adulta(d),
            })
        })
        .collect();
    itens.sort_by_key(|i| i["nome"].as_str().unwrap_or_default().to_lowercase());
    Ok(Json(json!({ "catalogo": itens })))
}

#[derive(Deserialize)]
pub struct PedidoAdicionar {
    definicao: String,
}

pub async fn adicionar(State(st): State<Estado>, Extension(ap): Extension<Aparelho>, Json(p): Json<PedidoAdicionar>) -> Resposta {
    let defs = definicoes(&st).await?;
    let mut d = defs
        .iter()
        .find(|d| d["definitionName"] == p.definicao.as_str())
        .cloned()
        .ok_or_else(|| erro(StatusCode::NOT_FOUND, "fonte fora do catálogo de fontes públicas"))?;
    let pr = &st.prowlarr;
    let (_, perfis) = pr.chamar(Method::GET, "/appprofile", None, CURTO).await?;
    let perfil = perfis.as_array().and_then(|a| a.first()).and_then(|x| x["id"].as_i64()).unwrap_or(1);
    let (_, tags) = pr.chamar(Method::GET, "/tag", None, CURTO).await?;
    let tag = tags.as_array().and_then(|a| a.iter().find(|t| t["label"] == "flaresolverr")).and_then(|t| t["id"].as_i64());
    d["enable"] = json!(true);
    d["appProfileId"] = json!(perfil);
    d["priority"] = json!(25);
    d["tags"] = json!(tag.into_iter().collect::<Vec<_>>());
    let urls: Vec<String> = d["indexerUrls"].as_array().map(|a| a.iter().filter_map(|u| u.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let inicio = Instant::now();
    let mut ultimo = String::from("nenhum endereço da fonte respondeu");
    // Tenta os endereços conhecidos da fonte até um passar no teste do Prowlarr.
    for url in urls.iter().take(4) {
        if inicio.elapsed() > Duration::from_secs(85) {
            break;
        }
        if let Some(f) = d["fields"].as_array_mut().and_then(|a| a.iter_mut().find(|f| f["name"] == "baseUrl")) {
            f["value"] = json!(url);
        }
        match pr.chamar(Method::POST, "/indexer", Some(&d), Duration::from_secs(30)).await {
            Ok((c, v)) if (200..300).contains(&c) => {
                esquecer_lista(&st);
                let nome = texto(&v["name"], 60);
                st.db.registrar(&ap.0, "fonte-adicionar", None, Some(&format!("{nome} ({})", host(url))));
                return Ok(Json(json!({ "ok": true, "id": v["id"], "nome": nome, "endereco": host(url) })));
            }
            Ok((_, v)) => ultimo = motivo(&v),
            Err(e) => ultimo = limpar_texto(&format!("{e:#}"), 160).texto,
        }
    }
    Err(erro(StatusCode::BAD_GATEWAY, format!("não deu para cadastrar: {ultimo}")))
}
