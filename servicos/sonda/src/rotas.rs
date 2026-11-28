//! Rotas da sonda. A chave já foi conferida antes de chegar aqui.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::rastreador::{self, Placar};
use crate::{dht, erro, milissegundos, ErroApi, Estado};

/// Hashes numa consulta a rastreadores (dois pacotes cheios).
const MAX_HASHES: usize = 2 * rastreador::HASHES_POR_PACOTE;
/// Hashes num lote da DHT.
const MAX_LOTE_DHT: usize = 20;
/// Endereços de rastreador aceitos no pedido, antes da conferência.
const MAX_TRACKERS_PEDIDO: usize = 64;
/// Prazo total de uma consulta a rastreadores.
const PRAZO_RASTREADORES: Duration = Duration::from_secs(6);
const SEGUNDOS_PADRAO: u64 = 6;
const SEGUNDOS_MAX: u64 = 15;
/// Menor fatia de prazo de uma busca dentro de um lote.
const FATIA_MINIMA: Duration = Duration::from_secs(1);
/// Busca de lote que começaria com menos que isto fica de fora.
const SOBRA_MINIMA: Duration = Duration::from_millis(500);

type Resposta<T> = Result<Json<T>, ErroApi>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PedidoRastreadores {
    hashes: Vec<String>,
    #[serde(default)]
    trackers: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PedidoDht {
    hash: String,
    #[serde(default)]
    segundos: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PedidoLote {
    hashes: Vec<String>,
    #[serde(default)]
    segundos: Option<u64>,
}

/// `POST /v1/rastreadores`: scrape em rastreadores UDP, todos ao mesmo tempo.
pub async fn rastreadores(
    State(st): State<Estado>,
    pedido: Result<Json<PedidoRastreadores>, JsonRejection>,
) -> Resposta<Placar> {
    let pedido = corpo(pedido)?;
    let hashes = validar_hashes(&pedido.hashes, MAX_HASHES)?;
    let lista = match pedido.trackers.as_deref() {
        None | Some([]) => st.padrao.clone(),
        Some(urls) => {
            if urls.len() > MAX_TRACKERS_PEDIDO {
                return Err(erro(StatusCode::BAD_REQUEST, format!("trackers demais (máximo {MAX_TRACKERS_PEDIDO})")));
            }
            let lista = rastreador::conferir_lista(urls.iter().map(String::as_str));
            if lista.is_empty() {
                return Err(erro(StatusCode::BAD_REQUEST, "nenhum rastreador udp:// público na lista"));
            }
            lista
        }
    };
    let _vaga = st
        .vagas_rastreio
        .try_acquire()
        .map_err(|_| erro(StatusCode::TOO_MANY_REQUESTS, "a sonda está ocupada com outras consultas; tente de novo"))?;
    let inicio = Instant::now();
    let bytes: Vec<[u8; 20]> = hashes.iter().map(|(_, b)| *b).collect();
    let placar = st.rastreadores.consultar_todos(&lista, Arc::new(bytes), PRAZO_RASTREADORES).await;
    tracing::info!(
        "rastreadores: {} hash(es), {} de {} rastreador(es) responderam, {} hash(es) com resultado, {} ms",
        hashes.len(),
        placar.consultados.iter().filter(|c| c.ok).count(),
        placar.consultados.len(),
        placar.resultados.len(),
        milissegundos(inicio.elapsed())
    );
    Ok(Json(placar))
}

/// `POST /v1/dht`: quantos peers distintos a DHT devolve para um hash.
pub async fn dht_hash(State(st): State<Estado>, pedido: Result<Json<PedidoDht>, JsonRejection>) -> Resposta<Value> {
    let pedido = corpo(pedido)?;
    let (_, bytes) = ler_hash(&pedido.hash)
        .ok_or_else(|| erro(StatusCode::BAD_REQUEST, "hash inválido: use 40 caracteres hexadecimais"))?;
    let prazo = prazo_dht(pedido.segundos)?;
    let inicio = Instant::now();
    let fim = inicio + prazo;
    let _vaga = st.dht.vaga().ok_or_else(ocupada)?;
    let cliente = st.dht.cliente(fim).await.map_err(indisponivel)?;
    let peers = cliente.contar(bytes, fim).await.map_err(indisponivel)?;
    let ms = milissegundos(inicio.elapsed());
    tracing::info!("dht: {peers} peer(s) em {ms} ms");
    Ok(Json(json!({ "peers": peers, "ms": ms })))
}

/// `POST /v1/dht/lote`: até 20 hashes, no máximo 4 buscas por vez, todas
/// dentro de um prazo só. Hash que não coube no prazo fica de fora.
pub async fn dht_lote(State(st): State<Estado>, pedido: Result<Json<PedidoLote>, JsonRejection>) -> Resposta<Value> {
    let pedido = corpo(pedido)?;
    let hashes = validar_hashes(&pedido.hashes, MAX_LOTE_DHT)?;
    let prazo = prazo_dht(pedido.segundos)?;
    let inicio = Instant::now();
    let fim = inicio + prazo;
    let total = hashes.len();
    let mut primeira = Some(st.dht.vaga().ok_or_else(ocupada)?);
    let cliente = st.dht.cliente(fim).await.map_err(indisponivel)?;
    let por_busca = fatia(prazo, total);

    let mut tarefas = JoinSet::new();
    for (hash, bytes) in hashes {
        let vaga = match primeira.take() {
            Some(v) => v,
            None => match st.dht.vaga_ate(fim).await {
                Some(v) => v,
                None => break,
            },
        };
        let agora = Instant::now();
        if fim.saturating_duration_since(agora) < SOBRA_MINIMA {
            break;
        }
        let cliente = cliente.clone();
        let ate = (agora + por_busca).min(fim);
        tarefas.spawn(async move {
            let peers = cliente.contar(bytes, ate).await;
            drop(vaga);
            (hash, peers)
        });
    }
    let mut resultados = BTreeMap::new();
    while let Some(feita) = tarefas.join_next().await {
        match feita {
            Ok((hash, Ok(peers))) => {
                resultados.insert(hash, peers);
            }
            Ok((_, Err(e))) => tracing::warn!("dht: uma busca do lote falhou: {e}"),
            Err(e) => tracing::warn!("dht: uma busca do lote parou: {e}"),
        }
    }
    tracing::info!(
        "dht: lote de {total}, {} respondido(s) em {} ms",
        resultados.len(),
        milissegundos(inicio.elapsed())
    );
    Ok(Json(json!({ "resultados": resultados })))
}

fn ocupada() -> ErroApi {
    erro(
        StatusCode::TOO_MANY_REQUESTS,
        format!("a DHT já está com {} buscas; tente de novo", dht::MAX_SIMULTANEAS),
    )
}

fn indisponivel(motivo: String) -> ErroApi {
    erro(StatusCode::SERVICE_UNAVAILABLE, motivo)
}

/// Corpo JSON ou 400 (413 se passou do limite).
fn corpo<T>(pedido: Result<Json<T>, JsonRejection>) -> Result<T, ErroApi> {
    match pedido {
        Ok(Json(v)) => Ok(v),
        Err(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            Err(erro(StatusCode::PAYLOAD_TOO_LARGE, "corpo grande demais"))
        }
        Err(e) => {
            let detalhe: String = e.body_text().chars().take(200).collect();
            Err(erro(StatusCode::BAD_REQUEST, format!("JSON inválido: {detalhe}")))
        }
    }
}

/// Confere e normaliza (hex minúsculo), sem repetir, na ordem em que vieram.
fn validar_hashes(lista: &[String], limite: usize) -> Result<Vec<(String, [u8; 20])>, ErroApi> {
    if lista.is_empty() {
        return Err(erro(StatusCode::BAD_REQUEST, "mande pelo menos um hash"));
    }
    if lista.len() > limite {
        return Err(erro(StatusCode::BAD_REQUEST, format!("hashes demais (máximo {limite})")));
    }
    let mut vistos = HashSet::new();
    let mut saida = Vec::with_capacity(lista.len());
    for (i, h) in lista.iter().enumerate() {
        let (texto, bytes) = ler_hash(h).ok_or_else(|| {
            erro(StatusCode::BAD_REQUEST, format!("hash inválido na posição {i}: use 40 caracteres hexadecimais"))
        })?;
        if vistos.insert(bytes) {
            saida.push((texto, bytes));
        }
    }
    Ok(saida)
}

/// Infohash v1 em hex, em qualquer caixa: (hex minúsculo, bytes).
fn ler_hash(h: &str) -> Option<(String, [u8; 20])> {
    if h.len() != 40 {
        return None;
    }
    let texto = h.to_ascii_lowercase();
    if !garimpo_comum::infohash_valido(&texto) {
        return None;
    }
    let bytes: [u8; 20] = hex::decode(&texto).ok()?.try_into().ok()?;
    Some((texto, bytes))
}

fn prazo_dht(segundos: Option<u64>) -> Result<Duration, ErroApi> {
    let s = segundos.unwrap_or(SEGUNDOS_PADRAO);
    if !(1..=SEGUNDOS_MAX).contains(&s) {
        return Err(erro(StatusCode::BAD_REQUEST, format!("segundos deve ficar entre 1 e {SEGUNDOS_MAX}")));
    }
    Ok(Duration::from_secs(s))
}

/// Fatia do prazo para cada busca de um lote, para todas caberem nele: com
/// 20 hashes e 4 vagas são 5 rodadas, cada uma com 1/5 do prazo.
fn fatia(prazo: Duration, hashes: usize) -> Duration {
    let rodadas = hashes.div_ceil(dht::MAX_SIMULTANEAS).max(1);
    let rodadas = u32::try_from(rodadas).unwrap_or(u32::MAX);
    (prazo / rodadas).max(FATIA_MINIMA).min(prazo)
}

#[cfg(test)]
mod testes {
    use super::*;

    const H: &str = "c9e15763f722f23e98a29decdfae341b98d53056";

    #[test]
    fn hash_normaliza_caixa() {
        let (texto, bytes) = ler_hash(&H.to_uppercase()).expect("válido");
        assert_eq!(texto, H);
        assert_eq!(bytes[0], 0xc9);
        assert_eq!(bytes[19], 0x56);
        let ruins = [String::new(), "c9e15763".into(), format!("{H}0"), H.replace('c', "g"), format!(" {}", &H[1..])];
        for ruim in &ruins {
            assert_eq!(ler_hash(ruim), None, "{ruim:?}");
        }
    }

    #[test]
    fn lista_de_hashes_sem_repetir_e_com_limite() {
        let a40 = "a".repeat(40);
        let lista = vec![H.to_string(), H.to_uppercase(), a40.clone()];
        let ok = validar_hashes(&lista, 148).expect("válida");
        assert_eq!(ok.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(), vec![H, a40.as_str()]);
        assert!(validar_hashes(&[], 148).is_err());
        assert!(validar_hashes(&vec![H.to_string(); 149], 148).is_err());
        let ruim = validar_hashes(&[H.to_string(), "x".into()], 148).expect_err("inválida");
        assert_eq!(ruim.0, StatusCode::BAD_REQUEST);
        assert!(ruim.1.contains("posição 1"), "{}", ruim.1);
    }

    #[test]
    fn segundos_entre_1_e_15() {
        assert_eq!(prazo_dht(None).ok(), Some(Duration::from_secs(6)));
        assert_eq!(prazo_dht(Some(1)).ok(), Some(Duration::from_secs(1)));
        assert_eq!(prazo_dht(Some(15)).ok(), Some(Duration::from_secs(15)));
        assert!(prazo_dht(Some(0)).is_err());
        assert!(prazo_dht(Some(16)).is_err());
    }

    #[test]
    fn fatia_do_lote() {
        let seis = Duration::from_secs(6);
        assert_eq!(fatia(seis, 1), seis);
        assert_eq!(fatia(seis, 4), seis);
        assert_eq!(fatia(seis, 5), Duration::from_secs(3));
        assert_eq!(fatia(seis, 20), Duration::from_millis(1200));
        // Nunca menos de 1 s, nem mais que o prazo.
        assert_eq!(fatia(Duration::from_secs(2), 20), Duration::from_secs(1));
        assert_eq!(fatia(Duration::from_secs(1), 20), Duration::from_secs(1));
    }

    #[test]
    fn pedido_recusa_campo_desconhecido() {
        assert!(serde_json::from_str::<PedidoDht>(r#"{"hash":"x","segundo":3}"#).is_err());
        let p: PedidoRastreadores = serde_json::from_str(r#"{"hashes":["x"]}"#).expect("sem trackers");
        assert!(p.trackers.is_none());
        let p: PedidoLote = serde_json::from_str(r#"{"hashes":[],"segundos":null}"#).expect("segundos nulo");
        assert!(p.segundos.is_none());
    }
}
