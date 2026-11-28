use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use garimpo_comum::bencode;
use garimpo_comum::magnet::{self, Magnet};
use garimpo_comum::nomes::limpar_texto;
use garimpo_comum::risco::{self, Nivel};
use garimpo_comum::tipos::*;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::auth::Aparelho;
use crate::prowlarr::Link;
use crate::{erro, ErroApi, Estado};

type Resposta = Result<Json<Value>, ErroApi>;

// ---------- utilidades ----------

fn validar_hash(h: &str) -> Result<String, ErroApi> {
    let h = h.to_ascii_lowercase();
    if garimpo_comum::infohash_valido(&h) {
        Ok(h)
    } else {
        Err(erro(StatusCode::BAD_REQUEST, "infohash inválido"))
    }
}

/// IP público que a VPN informa (o gluetun grava em JSON ou texto).
pub fn ip_da_vpn(st: &Estado) -> Option<String> {
    let t = ler_gluetun(st, "ip")?;
    let ip = serde_json::from_str::<Value>(&t)
        .ok()
        .and_then(|v| v["public_ip"].as_str().map(str::to_string))
        .unwrap_or(t);
    let ip = ip.trim().to_string();
    (!ip.is_empty() && ip.len() < 64).then_some(ip)
}

pub fn ler_guarda(st: &Estado) -> (bool, String, Vec<String>) {
    let bruto = std::fs::read(&st.cfg.guarda).ok().filter(|b| b.len() < 64 * 1024);
    let lida = bruto.as_ref().and_then(|b| serde_json::from_slice::<Guarda>(b).ok());
    let extra = bruto.as_ref().and_then(|b| serde_json::from_slice::<Value>(b).ok());
    // A guarda grava o hash do IP de casa; se a VPN disser o mesmo IP, ela está vazando.
    // No modo sem VPN (temporário, pedido no PC) o IP é o de casa de propósito.
    let sem_vpn = extra.as_ref().is_some_and(|v| v["sem_vpn"] == json!(true));
    let ip_casa = extra
        .as_ref()
        .and_then(|v| v["ip_casa_sha256"].as_str().map(str::to_string))
        .filter(|_| !sem_vpn);
    match lida {
        None => (false, "a guarda do Windows não está rodando".into(), vec![]),
        Some(g) if agora() - g.atualizado_em > st.cfg.guarda_prazo => {
            (false, "a guarda do Windows parou de responder".into(), g.vpns_trabalho)
        }
        Some(g) if !g.liberado => (
            false,
            g.motivo.unwrap_or_else(|| "VPN de trabalho ligada".into()),
            g.vpns_trabalho,
        ),
        Some(g) => {
            let vazando = match (ip_casa, ip_da_vpn(st)) {
                (Some(casa), Some(vpn)) => casa == hex::encode(Sha256::digest(vpn.as_bytes())),
                _ => false,
            };
            if vazando {
                (false, "a VPN está vazando: o torrent sairia pelo IP de casa".into(), g.vpns_trabalho)
            } else {
                (true, "liberado".into(), g.vpns_trabalho)
            }
        }
    }
}

/// Modo sem VPN ligado no PC (`garimpo.ps1 subir -SemVpn`): o app avisa o tempo todo.
pub fn modo_sem_vpn(st: &Estado) -> bool {
    std::fs::read(&st.cfg.guarda)
        .ok()
        .filter(|b| b.len() < 64 * 1024)
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .is_some_and(|v| v["sem_vpn"] == json!(true))
}

pub fn exigir_guarda(st: &Estado) -> Result<(), ErroApi> {
    let (ok, motivo, _) = ler_guarda(st);
    if ok {
        Ok(())
    } else {
        Err(erro(StatusCode::LOCKED, format!("travado: {motivo}")))
    }
}

pub fn destinos_cfg(st: &Estado) -> Result<Vec<Destino>, ErroApi> {
    let t = std::fs::read_to_string(&st.cfg.destinos).map_err(|_| erro(StatusCode::INTERNAL_SERVER_ERROR, "sem destinos"))?;
    ler_destinos(&t).map_err(|e| erro(StatusCode::INTERNAL_SERVER_ERROR, e))
}

pub fn estado_sentinela(st: &Estado) -> Option<EstadoSentinela> {
    let b = std::fs::read(st.cfg.relatorios.join("_sentinela.json")).ok()?;
    serde_json::from_slice(&b).ok()
}

pub fn relatorio(st: &Estado, hash: &str) -> Option<Relatorio> {
    let b = std::fs::read(st.cfg.relatorios.join(format!("{hash}.json"))).ok()?;
    if b.len() > 64 << 20 {
        return None;
    }
    serde_json::from_slice(&b).ok()
}

fn ler_gluetun(st: &Estado, nome: &str) -> Option<String> {
    let b = std::fs::read(st.cfg.gluetun.join(nome)).ok()?;
    let t = String::from_utf8_lossy(&b[..b.len().min(4096)]).trim().to_string();
    (!t.is_empty()).then_some(t)
}

// ---------- estado ----------

pub async fn estado(State(st): State<Estado>) -> Resposta {
    let (liberado, motivo, vpns) = ler_guarda(&st);
    let servidor = st.qbit.servidor().await.ok();
    let indexadores = st.prowlarr.indexadores().await.ok();
    let sentinela = estado_sentinela(&st);
    let ip_vpn = ler_gluetun(&st, "ip").map(|t| {
        serde_json::from_str::<Value>(&t)
            .ok()
            .map(|v| json!({ "ip": v["public_ip"], "pais": v["country"], "cidade": v["city"] }))
            .unwrap_or_else(|| json!({ "ip": t }))
    });
    Ok(Json(json!({
        "guarda": { "liberado": liberado, "motivo": motivo, "vpns_trabalho": vpns, "sem_vpn": modo_sem_vpn(&st) },
        "vpn": { "saida": ip_vpn, "porta": ler_gluetun(&st, "forwarded_port") },
        "torrent": servidor.map(|s| json!({
            "conexao": s["connection_status"],
            "nos_dht": s["dht_nodes"],
            "livre_quarentena": s["free_space_on_disk"],
            "baixando_bps": s["dl_info_speed"],
            "enviando_bps": s["up_info_speed"],
        })),
        "indexadores": indexadores,
        "sentinela": sentinela,
        "enderecos": st.cfg.enderecos,
    })))
}

// ---------- prévia ----------

#[derive(Deserialize)]
pub struct PedidoPrevia {
    id: Option<String>,
    magnet: Option<String>,
}

pub async fn criar_previa(
    State(st): State<Estado>,
    Extension(ap): Extension<Aparelho>,
    Json(p): Json<PedidoPrevia>,
) -> Resposta {
    exigir_guarda(&st)?;
    let ativos = st.qbit.torrents(Some("previa"), None).await?;
    if ativos.len() >= 6 {
        return Err(erro(StatusCode::TOO_MANY_REQUESTS, "prévias demais abertas; feche alguma"));
    }

    enum Entrada {
        Magnet(Magnet),
        Torrent(Vec<u8>, String),
    }
    let entrada = match (p.id, p.magnet) {
        (_, Some(m)) => Entrada::Magnet(magnet::ler(&m).map_err(|e| erro(StatusCode::BAD_REQUEST, e.to_string()))?),
        (Some(id), None) => {
            let fonte = st.origens.lock().unwrap().get(&id).cloned();
            let fonte = fonte.ok_or_else(|| erro(StatusCode::GONE, "resultado expirou; busque de novo"))?;
            match (fonte.magnet, fonte.link) {
                (Some(mut m), _) => {
                    if m.nome.is_none() {
                        m.nome = Some(fonte.titulo.clone());
                    }
                    Entrada::Magnet(m)
                }
                (None, Some(link)) => match st.prowlarr.seguir(&link).await? {
                    Link::Magnet(t) => Entrada::Magnet(magnet::ler(&t).map_err(|e| erro(StatusCode::BAD_GATEWAY, e.to_string()))?),
                    Link::Torrent(dados) => {
                        let info = bencode::info_torrent(&dados).map_err(|e| erro(StatusCode::BAD_GATEWAY, e.to_string()))?;
                        if info.arquivos.iter().any(|a| a.link_simbolico) {
                            return Err(erro(StatusCode::UNPROCESSABLE_ENTITY, "o torrent pede link simbólico; recusado"));
                        }
                        Entrada::Torrent(dados, info.infohash)
                    }
                },
                (None, None) => return Err(erro(StatusCode::BAD_REQUEST, "resultado sem link")),
            }
        }
        (None, None) => return Err(erro(StatusCode::BAD_REQUEST, "mande id ou magnet")),
    };

    let hash = match &entrada {
        Entrada::Magnet(m) => m.infohash.clone(),
        Entrada::Torrent(_, h) => h.clone(),
    };
    if st.qbit.torrent(&hash).await?.is_some() {
        return Ok(Json(json!({ "infohash": hash, "ja_existia": true })));
    }
    let caminho = format!("/quarentena/{hash}");
    match entrada {
        Entrada::Magnet(m) => {
            let m = m.com_trackers(&st.cfg.trackers_extra);
            st.qbit.adicionar_magnet(&m.para_uri(), &caminho, "garimpo,previa").await?;
        }
        Entrada::Torrent(dados, _) => st.qbit.adicionar_torrent(dados, &caminho, "garimpo,previa").await?,
    }
    st.db.registrar(&ap.0, "previa", Some(&hash), None);
    Ok(Json(json!({ "infohash": hash, "ja_existia": false })))
}

pub async fn ver_previa(State(st): State<Estado>, Path(hash): Path<String>) -> Resposta {
    let hash = validar_hash(&hash)?;
    let t = st.qbit.torrent(&hash).await?.ok_or_else(|| erro(StatusCode::NOT_FOUND, "prévia não encontrada"))?;
    let nome = limpar_texto(&t.name, 300).texto;
    let base = json!({
        "infohash": hash,
        "nome": nome,
        "conectados": t.num_seeds + t.num_leechs,
        "semeadores_conectados": t.num_seeds,
        "semeadores_tracker": t.num_complete,
        "aguardando_s": agora() - t.added_on,
    });
    if !t.tem_metadados() {
        let mut v = base;
        v["estado"] = json!("buscando");
        return Ok(Json(v));
    }
    let arquivos = st.qbit.arquivos(&hash).await?;
    let analises: Vec<_> = arquivos.iter().map(|a| risco::analisar_arquivo(a.index, &a.name, a.size)).collect();
    let alertas = risco::alertas_do_torrent(&nome, &analises);
    let ja_baixando = st.db.um(&hash)?.is_some_and(|d| d.estado != "removido");
    let mut v = base;
    v["estado"] = json!("pronto");
    v["tamanho_total"] = json!(t.total_size);
    v["arquivos"] = json!(analises);
    v["alertas"] = json!(alertas);
    v["ja_baixando"] = json!(ja_baixando);
    Ok(Json(v))
}

pub async fn apagar_previa(State(st): State<Estado>, Extension(ap): Extension<Aparelho>, Path(hash): Path<String>) -> Resposta {
    let hash = validar_hash(&hash)?;
    if let Some(t) = st.qbit.torrent(&hash).await? {
        if t.tags.split(',').any(|x| x.trim() == "previa") {
            st.qbit.apagar(&hash, true).await?;
            st.db.registrar(&ap.0, "fechar_previa", Some(&hash), None);
        }
    }
    Ok(Json(json!({ "ok": true })))
}

// ---------- destinos ----------

pub async fn destinos(State(st): State<Estado>) -> Resposta {
    let ds = destinos_cfg(&st)?;
    let espaco = estado_sentinela(&st).map(|s| s.destinos).unwrap_or_default();
    let v: Vec<Value> = ds
        .iter()
        .map(|d| {
            let e = espaco.iter().find(|e| e.id == d.id);
            json!({ "id": d.id, "nome": d.nome, "livre": e.map(|e| e.livre), "total": e.map(|e| e.total) })
        })
        .collect();
    Ok(Json(json!(v)))
}

// ---------- downloads ----------

#[derive(Deserialize)]
pub struct PedidoDownload {
    infohash: String,
    destino: String,
    arquivos: Vec<u32>,
    #[serde(default)]
    incluir_bloqueados: bool,
}

pub async fn baixar(State(st): State<Estado>, Extension(ap): Extension<Aparelho>, Json(p): Json<PedidoDownload>) -> Resposta {
    exigir_guarda(&st)?;
    let hash = validar_hash(&p.infohash)?;
    let destino = destinos_cfg(&st)?
        .into_iter()
        .find(|d| d.id == p.destino)
        .ok_or_else(|| erro(StatusCode::BAD_REQUEST, "destino desconhecido"))?;
    if p.arquivos.is_empty() {
        return Err(erro(StatusCode::BAD_REQUEST, "escolha pelo menos um arquivo"));
    }
    if st.db.um(&hash)?.is_some_and(|d| matches!(d.estado.as_str(), "baixando" | "verificando")) {
        return Err(erro(StatusCode::CONFLICT, "esse torrent já está sendo baixado"));
    }
    let t = st.qbit.torrent(&hash).await?.ok_or_else(|| erro(StatusCode::NOT_FOUND, "abra a prévia antes"))?;
    if !t.tem_metadados() {
        return Err(erro(StatusCode::CONFLICT, "ainda sem a lista de arquivos"));
    }
    let arquivos = st.qbit.arquivos(&hash).await?;
    let escolhidos: std::collections::HashSet<u32> = p.arquivos.iter().copied().collect();
    if escolhidos.iter().any(|i| !arquivos.iter().any(|a| a.index == *i)) {
        return Err(erro(StatusCode::BAD_REQUEST, "arquivo inexistente na lista"));
    }

    let mut total: u64 = 0;
    let mut bloqueados = Vec::new();
    for a in arquivos.iter().filter(|a| escolhidos.contains(&a.index)) {
        total += a.size;
        let an = risco::analisar_arquivo(a.index, &a.name, a.size);
        if an.nivel == Nivel::Bloqueado {
            bloqueados.push(an.caminho);
        }
    }
    if !bloqueados.is_empty() && !p.incluir_bloqueados {
        return Err(erro(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("{} arquivo(s) bloqueado(s) na seleção; confirme para baixar mesmo assim (vão para a prisão)", bloqueados.len()),
        ));
    }
    if total > st.cfg.limite_bytes {
        return Err(erro(StatusCode::PAYLOAD_TOO_LARGE, "maior que o limite configurado"));
    }
    if let Ok(s) = st.qbit.servidor().await {
        if let Some(livre) = s["free_space_on_disk"].as_u64() {
            if total + total / 20 > livre {
                return Err(erro(StatusCode::INSUFFICIENT_STORAGE, "sem espaço na quarentena"));
            }
        }
    }
    if let Some(e) = estado_sentinela(&st).and_then(|s| s.destinos.into_iter().find(|e| e.id == destino.id)) {
        if total > e.livre {
            return Err(erro(StatusCode::INSUFFICIENT_STORAGE, format!("sem espaço em {}", destino.nome)));
        }
    }

    let fora: Vec<u32> = arquivos.iter().filter(|a| !escolhidos.contains(&a.index)).map(|a| a.index).collect();
    let dentro: Vec<u32> = escolhidos.iter().copied().collect();
    st.qbit.prioridade(&hash, &fora, 0).await?;
    st.qbit.prioridade(&hash, &dentro, 1).await?;
    st.qbit.trocar_tags(&hash, "previa", "baixando").await?;
    st.qbit.iniciar(&hash).await?;

    let agora_ = agora();
    st.db.inserir(&crate::db::Download {
        infohash: hash.clone(),
        nome: limpar_texto(&t.name, 300).texto,
        destino: destino.id.clone(),
        estado: "baixando".into(),
        tamanho: total as i64,
        arquivos: dentro.len() as i64,
        criado_em: agora_,
        atualizado_em: agora_,
        travado: false,
        pausado: false,
        detalhe: None,
    })?;
    st.db.registrar(
        &ap.0,
        "baixar",
        Some(&hash),
        Some(&format!("{} arquivo(s), {} bytes, destino {}{}", dentro.len(), total, destino.id,
            if bloqueados.is_empty() { "" } else { ", com bloqueados" })),
    );
    Ok(Json(json!({ "ok": true, "infohash": hash })))
}

fn vista(d: &crate::db::Download, t: Option<&crate::qbit::Torrent>, st: &Estado) -> Value {
    let mut v = json!(d);
    if let Some(t) = t {
        v["progresso"] = json!(t.progress);
        v["baixando_bps"] = json!(t.dlspeed);
        v["enviando_bps"] = json!(t.upspeed);
        v["eta_s"] = json!(if t.eta >= 8_640_000 { None } else { Some(t.eta) });
        v["conectados"] = json!(t.num_seeds + t.num_leechs);
        v["estado_torrent"] = json!(t.state);
    } else if d.estado != "baixando" {
        v["progresso"] = json!(1.0);
    }
    if matches!(d.estado.as_str(), "verificando" | "concluido" | "erro") {
        if let Some(r) = relatorio(st, &d.infohash) {
            v["resumo"] = json!(r.resumo);
            v["pasta_final"] = json!(r.pasta_final);
        }
    }
    v
}

pub async fn listar_downloads(State(st): State<Estado>) -> Resposta {
    let lista = st.db.todos(200)?;
    let vivos = st.qbit.torrents(Some("baixando"), None).await.unwrap_or_default();
    let v: Vec<Value> = lista
        .iter()
        .map(|d| vista(d, vivos.iter().find(|t| t.hash == d.infohash), &st))
        .collect();
    Ok(Json(json!(v)))
}

pub async fn ver_download(State(st): State<Estado>, Path(hash): Path<String>) -> Resposta {
    let hash = validar_hash(&hash)?;
    let d = st.db.um(&hash)?.ok_or_else(|| erro(StatusCode::NOT_FOUND, "download não encontrado"))?;
    let t = st.qbit.torrent(&hash).await.ok().flatten();
    let mut v = vista(&d, t.as_ref(), &st);
    if let Some(r) = relatorio(&st, &hash) {
        v["relatorio"] = json!(r);
    }
    Ok(Json(v))
}

pub async fn pausar(State(st): State<Estado>, Extension(ap): Extension<Aparelho>, Path(hash): Path<String>) -> Resposta {
    let hash = validar_hash(&hash)?;
    st.db.um(&hash)?.filter(|d| d.estado == "baixando").ok_or_else(|| erro(StatusCode::CONFLICT, "não está baixando"))?;
    st.qbit.parar(&hash).await?;
    st.db.marcar(&hash, None, Some(true))?;
    st.db.registrar(&ap.0, "pausar", Some(&hash), None);
    Ok(Json(json!({ "ok": true })))
}

pub async fn retomar(State(st): State<Estado>, Extension(ap): Extension<Aparelho>, Path(hash): Path<String>) -> Resposta {
    exigir_guarda(&st)?;
    let hash = validar_hash(&hash)?;
    st.db.um(&hash)?.filter(|d| d.estado == "baixando").ok_or_else(|| erro(StatusCode::CONFLICT, "não está baixando"))?;
    st.qbit.iniciar(&hash).await?;
    st.db.marcar(&hash, None, Some(false))?;
    st.db.registrar(&ap.0, "retomar", Some(&hash), None);
    Ok(Json(json!({ "ok": true })))
}

/// Remove da lista. Se ainda baixando, apaga o parcial da quarentena.
/// Nunca apaga nada da pasta final nem da prisão.
pub async fn remover_download(State(st): State<Estado>, Extension(ap): Extension<Aparelho>, Path(hash): Path<String>) -> Resposta {
    let hash = validar_hash(&hash)?;
    let d = st.db.um(&hash)?.ok_or_else(|| erro(StatusCode::NOT_FOUND, "download não encontrado"))?;
    if d.estado == "verificando" {
        return Err(erro(StatusCode::CONFLICT, "em verificação; espere terminar"));
    }
    if d.estado == "baixando" && st.qbit.torrent(&hash).await?.is_some() {
        st.qbit.apagar(&hash, true).await?;
    }
    st.db.mudar(&hash, "removido", None)?;
    st.db.registrar(&ap.0, "remover", Some(&hash), Some(&d.estado));
    Ok(Json(json!({ "ok": true })))
}

/// Trilha de auditoria, com a conferência da corrente de hashes.
pub async fn eventos(State(st): State<Estado>) -> Resposta {
    let (integra, quebra) = st.db.conferir_trilha()?;
    Ok(Json(json!({ "integra": integra, "adulterado_em": quebra, "eventos": st.db.eventos(100)? })))
}

// ---------- torrent enviado pelo celular ----------

/// POST /v1/torrent: corpo cru do arquivo .torrent. Vira uma prévia, como um resultado de busca.
pub async fn enviar_torrent(State(st): State<Estado>, Extension(ap): Extension<Aparelho>, corpo: Bytes) -> Resposta {
    exigir_guarda(&st)?;
    if corpo.len() > bencode::MAX_TORRENT {
        return Err(erro(StatusCode::PAYLOAD_TOO_LARGE, "arquivo .torrent grande demais"));
    }
    let info = bencode::info_torrent(&corpo).map_err(|e| erro(StatusCode::BAD_REQUEST, format!("não é um .torrent válido: {e}")))?;
    if info.arquivos.iter().any(|a| a.link_simbolico) {
        return Err(erro(StatusCode::UNPROCESSABLE_ENTITY, "o torrent pede link simbólico; recusado"));
    }
    let hash = info.infohash.clone();
    if st.qbit.torrent(&hash).await?.is_some() {
        return Ok(Json(json!({ "infohash": hash, "ja_existia": true })));
    }
    if st.qbit.torrents(Some("previa"), None).await?.len() >= 6 {
        return Err(erro(StatusCode::TOO_MANY_REQUESTS, "prévias demais abertas; feche alguma"));
    }
    st.qbit.adicionar_torrent(corpo.to_vec(), &format!("/quarentena/{hash}"), "garimpo,previa").await?;
    st.db.registrar(&ap.0, "previa_torrent", Some(&hash), Some(&limpar_texto(&info.nome, 120).texto));
    Ok(Json(json!({ "infohash": hash, "ja_existia": false })))
}

// ---------- pareamento ----------

#[derive(Deserialize)]
struct ArquivoPareamento {
    nome: String,
    codigo_sha256: String,
    expira_em: i64,
}

#[derive(Deserialize)]
pub struct PedidoPareamento {
    codigo: String,
    /// Chave pública do aparelho, em base64 (SubjectPublicKeyInfo ou ponto SEC1).
    chave_publica: String,
    /// Assinatura de `GARIMPO-1\nPAREAR\n<codigo>\n<chave_publica>` com a chave nova.
    assinatura: String,
    /// "hardware" (AndroidKeyStore/StrongBox) ou "software".
    #[serde(default)]
    tipo: String,
}

/// Registra um aparelho novo. O código de 6 dígitos vem do PC (`garimpo.ps1 parear`),
/// vale 5 minutos e uma vez. A rota sempre demora 1 s e aceita no máximo 5 erros por código.
pub async fn parear(State(st): State<Estado>, Json(p): Json<PedidoPareamento>) -> Resposta {
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    if st.cfg.pareamento_livre && p.codigo.trim().is_empty() {
        return parear_livre(&st, &p);
    }
    let caminho = st.cfg.guarda.with_file_name("pareamento.json");
    let negar = || erro(StatusCode::FORBIDDEN, "código inválido ou vencido; gere outro no PC");
    let bytes = std::fs::read(&caminho).map_err(|_| negar())?;
    let a: ArquivoPareamento = serde_json::from_slice(&bytes).map_err(|_| negar())?;
    if a.expira_em < agora() {
        return Err(negar());
    }
    let chave_bytes = crate::auth::b64(&p.chave_publica).ok_or_else(|| erro(StatusCode::BAD_REQUEST, "chave pública ilegível"))?;
    let chave = crate::auth::ler_chave(&chave_bytes).ok_or_else(|| erro(StatusCode::BAD_REQUEST, "chave pública não é P-256"))?;
    let assinatura = crate::auth::b64(&p.assinatura).ok_or_else(|| erro(StatusCode::BAD_REQUEST, "assinatura ilegível"))?;
    let marca = hex::encode(Sha256::digest(&bytes));
    {
        let mut tentativas = st.pareamento.lock().unwrap();
        if tentativas.0 != marca {
            *tentativas = (marca.clone(), 0, false);
        }
        if tentativas.2 || tentativas.1 >= 5 {
            return Err(negar());
        }
        let codigo = p.codigo.trim();
        let h = hex::encode(Sha256::digest(codigo.as_bytes()));
        use subtle::ConstantTimeEq;
        if codigo.len() != 6 || !bool::from(h.as_bytes().ct_eq(a.codigo_sha256.as_bytes())) {
            tentativas.1 += 1;
            tracing::warn!(tentativas = tentativas.1, "código de pareamento errado");
            return Err(negar());
        }
        // O aparelho prova que tem a chave privada antes de ela ser aceita.
        let m = crate::auth::mensagem_pareamento(codigo, p.chave_publica.trim());
        if !crate::auth::confere(&chave, &m, &assinatura) {
            tentativas.1 += 1;
            return Err(erro(StatusCode::FORBIDDEN, "o aparelho não provou ter a chave"));
        }
        tentativas.2 = true; // usado: o mesmo código não serve de novo
    }
    let tipo = match p.tipo.as_str() {
        "hardware" | "strongbox" => p.tipo.as_str(),
        _ => "software",
    };
    let id = st
        .db
        .inserir_aparelho(&a.nome, &chave_bytes, tipo)
        .map_err(|e| erro(StatusCode::CONFLICT, format!("{e:#}")))?;
    st.aparelhos.esquecer_cache();
    st.db.registrar(&a.nome, "parear", None, Some(&format!("chave {tipo}")));
    Ok(Json(json!({ "aparelho": a.nome, "id": id, "tipo": tipo })))
}

/// Sem código: o aparelho só prova que tem a chave (assinatura com código vazio).
/// Fica na trilha de auditoria e em `garimpo.ps1 aparelhos`, e sai com `revogar`.
fn parear_livre(st: &Estado, p: &PedidoPareamento) -> Resposta {
    let chave_bytes = crate::auth::b64(&p.chave_publica).ok_or_else(|| erro(StatusCode::BAD_REQUEST, "chave pública ilegível"))?;
    let chave = crate::auth::ler_chave(&chave_bytes).ok_or_else(|| erro(StatusCode::BAD_REQUEST, "chave pública não é P-256"))?;
    let assinatura = crate::auth::b64(&p.assinatura).ok_or_else(|| erro(StatusCode::BAD_REQUEST, "assinatura ilegível"))?;
    let m = crate::auth::mensagem_pareamento("", p.chave_publica.trim());
    if !crate::auth::confere(&chave, &m, &assinatura) {
        return Err(erro(StatusCode::FORBIDDEN, "o aparelho não provou ter a chave"));
    }
    let tipo = match p.tipo.as_str() {
        "hardware" | "strongbox" => p.tipo.as_str(),
        _ => "software",
    };
    let nome = format!("celular-{}", &hex::encode(Sha256::digest(&chave_bytes))[..6]);
    let id = st
        .db
        .inserir_aparelho(&nome, &chave_bytes, tipo)
        .map_err(|e| erro(StatusCode::CONFLICT, format!("{e:#}")))?;
    st.aparelhos.esquecer_cache();
    st.db.registrar(&nome, "parear", None, Some(&format!("chave {tipo}, sem código")));
    tracing::warn!(aparelho = %nome, "aparelho novo entrou sem código (pareamento livre)");
    Ok(Json(json!({ "aparelho": nome, "id": id, "tipo": tipo })))
}
