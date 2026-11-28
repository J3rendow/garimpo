//! Busca ao vivo, com o índice local na frente.
//!
//! Primeiro responde o índice local (o que as fontes já devolveram em buscas
//! passadas), na hora e sem tocar na rede. Depois cada indexador do Prowlarr é
//! consultado em separado e em paralelo, e o que cada um devolve vai para o
//! app linha a linha (NDJSON). Resultados repetidos viram um só (mesmo
//! infohash), e tudo o que chega das fontes é guardado no índice. No fim, a
//! sonda confere pela VPN quantos peers os melhores resultados têm agora.
//!
//! Com a guarda travada, sem fontes cadastradas ou com o lado do torrent
//! parado, a busca continua valendo: responde só com o índice e avisa.
//!
//! Eventos, um JSON por linha:
//!   inicio      {consulta, fontes:[{id,nome}], de_cache, so_indice}
//!   aviso       {texto}                    ex.: travado, fontes fora do ar
//!   fonte       {id, nome, estado: ok|erro|tempo, itens, ms, erro}   id 0 = índice local
//!   itens       {itens:[ItemBusca]}        novos ou atualizados
//!   buscas_fim  {total, ms}               todas as fontes responderam
//!   saude       {saude:{id: Saude}}        peers conferidos agora
//!   fim         {total, ms}
//!   erro        {erro}

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{header, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::stream::{FuturesUnordered, StreamExt};
use garimpo_comum::consulta::{self, Consulta};
use garimpo_comum::magnet::{self, Magnet};
use garimpo_comum::nomes::limpar_texto;
use garimpo_comum::risco;
use garimpo_comum::tipos::agora;
use garimpo_comum::titulo::{self, Lancamento};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Semaphore};

use crate::indice::{Entrada, Registro};
use crate::prowlarr::Item;
use crate::rotas::ler_guarda;
use crate::{erro, ErroApi, Estado};

/// Nome da fonte de id 0 nos eventos.
pub const NOME_INDICE: &str = "Índice local";
/// Por quanto tempo os peers conferidos numa busca anterior ainda valem como "agora".
const SAUDE_VALE_S: i64 = 30 * 60;

/// De onde veio um resultado: fica no servidor. O app só devolve o id.
#[derive(Clone)]
pub struct Origem {
    pub titulo: String,
    pub magnet: Option<Magnet>,
    pub link: Option<String>,
    pub expira: i64,
}

#[derive(Clone, Copy, Default, Serialize)]
pub struct Saude {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seeders: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leechers: Option<u32>,
    /// Peers achados no DHT (semeadores e baixadores juntos).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peers_dht: Option<u32>,
    pub em: i64,
}

#[derive(Clone, Serialize)]
pub struct ItemBusca {
    pub id: String,
    pub titulo: String,
    pub tamanho: i64,
    pub seeders: Option<i64>,
    pub leechers: Option<i64>,
    pub fontes: Vec<String>,
    pub publicado: Option<i64>,
    pub categoria: Option<String>,
    pub alertas: Vec<String>,
    pub lancamento: Lancamento,
    pub pontuacao: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saude: Option<Saude>,
    /// Nenhuma fonte devolveu nesta busca: veio só do índice local.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub do_indice: bool,
    /// Última vez que uma fonte devolveu este torrent (nos que vêm do índice).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visto_em: Option<i64>,
    // Só para gravar no índice; não vão para o app.
    #[serde(skip)]
    cat: Option<i64>,
    #[serde(skip)]
    oculto: bool,
    #[serde(skip)]
    link: Option<String>,
}

/// Resultado guardado por alguns minutos: reabrir a busca é instantâneo.
pub struct Busca {
    pub em: i64,
    pub consulta: Consulta,
    pub fontes: Vec<Value>,
    pub avisos: Vec<String>,
    pub itens: Vec<ItemBusca>,
}

#[derive(Deserialize)]
pub struct Params {
    q: Option<String>,
    categoria: Option<String>,
    /// "novidades": sem texto, os lançamentos mais recentes.
    modo: Option<String>,
}

#[derive(Clone)]
struct Pedido {
    q: String,
    categoria: String,
    novidades: bool,
    /// Guarda travada (motivo): responde só com o índice local, sem tocar na rede.
    travado: Option<String>,
}

fn categorias(nome: &str) -> Vec<u32> {
    match nome {
        "filmes" => vec![2000],
        "series" => vec![5000],
        "anime" => vec![5070],
        "musica" => vec![3000],
        "livros" => vec![7000],
        "software" => vec![4000],
        "jogos" => vec![1000, 4050],
        "outros" => vec![8000],
        _ => vec![],
    }
}

fn normalizar(p: Params, travado: Option<String>) -> Result<Pedido, ErroApi> {
    let novidades = p.modo.as_deref() == Some("novidades");
    let q = limpar_texto(p.q.as_deref().unwrap_or(""), 200).texto;
    if !novidades && q.chars().count() < 2 {
        return Err(erro(StatusCode::BAD_REQUEST, "digite pelo menos 2 letras"));
    }
    let categoria = p.categoria.unwrap_or_default();
    if categoria.len() > 20 {
        return Err(erro(StatusCode::BAD_REQUEST, "categoria inválida"));
    }
    Ok(Pedido { q: if novidades { String::new() } else { q }, categoria, novidades, travado })
}

const CACHE_S: i64 = 300;

/// Manda eventos para o app; se o app fechou a conexão, a busca para.
struct Emissor(Option<mpsc::Sender<Bytes>>);

impl Emissor {
    async fn enviar(&self, v: Value) {
        if let Some(tx) = &self.0 {
            let mut linha = serde_json::to_vec(&v).unwrap_or_default();
            linha.push(b'\n');
            let _ = tx.send(Bytes::from(linha)).await;
        }
    }
    fn desistiu(&self) -> bool {
        self.0.as_ref().is_some_and(|tx| tx.is_closed())
    }
}

fn pontuar(it: &mut ItemBusca, c: &Consulta, novidades: bool, agora_: i64) {
    let texto = if novidades || c.palavras.is_empty() {
        1.0
    } else {
        let ws: HashSet<String> = titulo::palavras(&it.titulo).into_iter().collect();
        let achadas = c.palavras.iter().filter(|p| ws.contains(*p)).count();
        let frac = achadas as f32 / c.palavras.len() as f32;
        let obra = titulo::palavras(&it.lancamento.obra);
        let comeca = obra.len() >= c.palavras.len() && obra[..c.palavras.len()] == c.palavras[..];
        (frac + if comeca { 0.15 } else { 0.0 }).min(1.0)
    };
    let seeds = it
        .saude
        .and_then(|s| s.seeders.map(i64::from))
        .or(it.seeders)
        .unwrap_or(0)
        .max(0) as f32;
    let s = ((1.0 + seeds).ln() / 2001f32.ln()).min(1.0);
    let recencia = match it.publicado {
        Some(p) => 1.0 / (1.0 + ((agora_ - p).max(0) as f32 / 86_400.0) / 180.0),
        None => 0.3,
    };
    let mut nota = 0.55 * texto + 0.30 * s + 0.15 * recencia;
    if !it.alertas.is_empty() {
        nota *= 0.6;
    }
    if it.lancamento.cam {
        nota *= 0.7;
    }
    // Nenhuma fonte devolveu agora: pode não existir mais.
    if it.do_indice {
        nota *= 0.9;
    }
    if seeds == 0.0 && it.saude.and_then(|s| s.peers_dht).unwrap_or(0) == 0 {
        nota *= 0.5;
    }
    if let Some(a) = c.ano {
        match it.lancamento.ano {
            Some(x) if x == a => nota += 0.05,
            Some(_) => nota *= 0.8,
            None => {}
        }
    }
    if let Some(s) = c.temporada {
        if it.lancamento.temporada == Some(s) && (c.episodio.is_none() || it.lancamento.episodio == c.episodio) {
            nota += 0.05;
        }
    }
    it.pontuacao = (nota * 100.0).clamp(0.0, 100.0);
}

/// Converte um item do Prowlarr no nosso formato e guarda a origem.
fn converter(it: Item, fonte: &str, agora_: i64) -> Option<(ItemBusca, Origem)> {
    let titulo = limpar_texto(&it.title, 300);
    let magnet = it
        .info_hash
        .as_deref()
        .and_then(|h| Magnet::so_hash(h).ok())
        .or_else(|| it.magnet_url.as_deref().filter(|m| m.starts_with("magnet:")).and_then(|m| magnet::ler(m).ok()));
    let link = it.magnet_url.clone().filter(|m| !m.starts_with("magnet:")).or(it.download_url.clone());
    if magnet.is_none() && link.is_none() {
        return None;
    }
    let id = match &magnet {
        Some(m) => m.infohash.clone(),
        None => {
            use sha2::Digest;
            format!("u{}", &hex::encode(sha2::Sha256::digest(it.guid.as_bytes()))[..39])
        }
    };
    let mut alertas = risco::alertas_do_titulo(&titulo.texto);
    if titulo.tinha_ocultos {
        alertas.push("título com caracteres invisíveis".into());
    }
    let lancamento = titulo::analisar(&titulo.texto);
    let item = ItemBusca {
        do_indice: false,
        visto_em: None,
        cat: it.categories.first().map(|c| c.id),
        oculto: titulo.tinha_ocultos,
        link: link.clone(),
        id,
        titulo: titulo.texto.clone(),
        tamanho: it.size.max(0),
        seeders: it.seeders.filter(|s| *s >= 0),
        leechers: it.leechers.filter(|s| *s >= 0),
        fontes: vec![limpar_texto(fonte, 60).texto],
        publicado: it.publish_date.as_deref().and_then(garimpo_comum::data::unix).filter(|t| *t <= agora_ + 86_400),
        categoria: it.categories.first().map(|c| limpar_texto(&c.name, 40).texto),
        alertas,
        lancamento,
        pontuacao: 0.0,
        saude: None,
    };
    let origem = Origem { titulo: titulo.texto, magnet, link, expira: agora_ + 7200 };
    Some((item, origem))
}

/// Junta o mesmo torrent vindo de outra fonte.
fn juntar(atual: &mut ItemBusca, novo: ItemBusca) {
    for f in novo.fontes {
        if !atual.fontes.contains(&f) {
            atual.fontes.push(f);
        }
    }
    atual.seeders = atual.seeders.max(novo.seeders);
    atual.leechers = atual.leechers.max(novo.leechers);
    atual.publicado = match (atual.publicado, novo.publicado) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    if atual.tamanho == 0 {
        atual.tamanho = novo.tamanho;
    }
    if atual.categoria.is_none() {
        atual.categoria = novo.categoria;
    }
    if atual.cat.is_none() {
        atual.cat = novo.cat;
    }
    if atual.link.is_none() {
        atual.link = novo.link;
    }
    atual.oculto |= novo.oculto;
    for a in novo.alertas {
        if !atual.alertas.contains(&a) {
            atual.alertas.push(a);
        }
    }
}

/// Converte um registro do índice local em item de busca, com a origem para a prévia.
fn do_registro(r: Registro, agora_: i64) -> (ItemBusca, Origem) {
    let mut alertas = risco::alertas_do_titulo(&r.titulo);
    if r.oculto {
        alertas.push("título com caracteres invisíveis".into());
    }
    let positivo = |v: Option<i64>| v.and_then(|n| u32::try_from(n).ok());
    let saude = r.conferido_em.filter(|t| agora_ - *t <= SAUDE_VALE_S).map(|em| Saude {
        seeders: positivo(r.seeders_agora),
        leechers: positivo(r.leechers_agora),
        peers_dht: positivo(r.peers_dht),
        em,
    });
    let origem = Origem {
        titulo: r.titulo.clone(),
        // Com o infohash dá para remontar o magnet mesmo que a fonte tenha sumido.
        magnet: Magnet::so_hash(&r.id).ok(),
        link: r.link.clone(),
        expira: agora_ + 7200,
    };
    let lancamento = titulo::analisar(&r.titulo);
    let item = ItemBusca {
        id: r.id,
        titulo: r.titulo,
        tamanho: r.tamanho,
        seeders: r.seeders,
        leechers: r.leechers,
        fontes: r.fontes,
        publicado: r.publicado,
        categoria: r.categoria,
        alertas,
        lancamento,
        pontuacao: 0.0,
        saude,
        do_indice: true,
        visto_em: Some(r.visto_ultimo),
        cat: r.cat,
        oculto: r.oculto,
        link: r.link,
    };
    (item, origem)
}

fn para_indice(it: &ItemBusca) -> Entrada {
    Entrada {
        id: it.id.clone(),
        titulo: it.titulo.clone(),
        tamanho: it.tamanho,
        publicado: it.publicado,
        categoria: it.categoria.clone(),
        cat: it.cat,
        oculto: it.oculto,
        fontes: it.fontes.clone(),
        seeders: it.seeders,
        leechers: it.leechers,
        link: it.link.clone(),
    }
}

/// Palavras que o índice precisa achar no título: as da obra e o episódio.
/// O ano e a qualidade ficam para a pontuação e os filtros.
fn palavras_do_indice(c: &Consulta) -> Vec<String> {
    let mut v = if c.palavras.is_empty() { titulo::palavras(&c.termos) } else { c.palavras.clone() };
    match (c.temporada, c.episodio) {
        (Some(s), Some(e)) => v.push(format!("s{s:02}e{e:02}")),
        (Some(s), None) => v.push(format!("s{s:02}")),
        _ => {}
    }
    v
}

fn guardar_origens(st: &Estado, novas: Vec<(String, Origem)>, agora_: i64, substituir: bool) {
    let mut o = st.origens.lock().unwrap();
    if o.len() > 50_000 {
        o.retain(|_, v| v.expira > agora_);
    }
    for (k, v) in novas {
        if substituir {
            o.insert(k, v);
        } else {
            o.entry(k).or_insert(v);
        }
    }
}

async fn indexadores(st: &Estado) -> Result<Vec<(i64, String)>, ErroApi> {
    let agora_ = agora();
    if let Some((t, v)) = st.indexadores.lock().unwrap().clone() {
        if agora_ - t < 60 {
            return Ok(v);
        }
    }
    let v = st.prowlarr.indexadores_ativos().await?;
    *st.indexadores.lock().unwrap() = Some((agora_, v.clone()));
    Ok(v)
}

async fn executar(st: Estado, p: Pedido, saida: Emissor) -> Result<Arc<Busca>, ErroApi> {
    let t0 = Instant::now();
    let agora_ = agora();
    let consulta = if p.novidades { Consulta::default() } else { consulta::interpretar(&p.q) };
    let chave = format!("{}|{}|{}", p.novidades, p.categoria, titulo::dobrar(&p.q));

    if p.travado.is_none() {
        let em_cache = st.buscas.lock().unwrap().get(&chave).filter(|b| agora_ - b.em < CACHE_S).cloned();
        if let Some(b) = em_cache {
            saida.enviar(json!({ "tipo": "inicio", "consulta": b.consulta, "fontes": b.fontes, "de_cache": true, "so_indice": false })).await;
            for a in &b.avisos {
                saida.enviar(json!({ "tipo": "aviso", "texto": a })).await;
            }
            for f in &b.fontes {
                let mut f = f.clone();
                f["tipo"] = json!("fonte");
                saida.enviar(f).await;
            }
            for lote in b.itens.chunks(100) {
                saida.enviar(json!({ "tipo": "itens", "itens": lote })).await;
            }
            saida.enviar(json!({ "tipo": "buscas_fim", "total": b.itens.len(), "ms": 0 })).await;
            saida.enviar(json!({ "tipo": "fim", "total": b.itens.len(), "ms": t0.elapsed().as_millis() as u64 })).await;
            return Ok(b);
        }
    }

    let cats = categorias(&p.categoria);

    // 1. Índice local: na hora, sem rede.
    let t_indice = Instant::now();
    let registros: Vec<Registro> = {
        let st2 = st.clone();
        let palavras = palavras_do_indice(&consulta);
        let cats2 = cats.clone();
        let novidades = p.novidades;
        let r = tokio::task::spawn_blocking(move || {
            if novidades {
                st2.indice.recentes(&cats2, 300)
            } else {
                st2.indice.buscar(&palavras, &cats2, 400)
            }
        })
        .await;
        match r {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                tracing::warn!("índice local: {e:#}");
                Vec::new()
            }
            Err(e) => {
                tracing::warn!("índice local: {e}");
                Vec::new()
            }
        }
    };
    let ms_indice = t_indice.elapsed().as_millis() as u64;

    // 2. Fontes ao vivo. Sem elas, a busca segue só com o índice.
    let mut avisos: Vec<String> = Vec::new();
    let lista: Vec<(i64, String)> = match &p.travado {
        Some(motivo) => {
            avisos.push(format!("Travado: {motivo}. Mostrando só o índice local."));
            Vec::new()
        }
        None => match indexadores(&st).await {
            Ok(l) => {
                if l.is_empty() {
                    avisos.push("Nenhuma fonte cadastrada no Prowlarr (no PC: http://127.0.0.1:9696). Mostrando só o índice local.".into());
                }
                l
            }
            Err(e) => {
                avisos.push(format!("As fontes estão fora do ar ({}). Mostrando só o índice local.", e.1));
                Vec::new()
            }
        },
    };
    let so_indice = lista.is_empty();

    let mut fontes_json: Vec<Value> = vec![json!({ "id": 0, "nome": NOME_INDICE })];
    fontes_json.extend(lista.iter().map(|(id, nome)| json!({ "id": id, "nome": limpar_texto(nome, 60).texto })));
    saida.enviar(json!({ "tipo": "inicio", "consulta": consulta, "fontes": fontes_json, "de_cache": false, "so_indice": so_indice })).await;
    for a in &avisos {
        saida.enviar(json!({ "tipo": "aviso", "texto": a })).await;
    }

    let mut itens: HashMap<String, ItemBusca> = HashMap::new();
    let mut estados_fontes: Vec<Value> = Vec::new();
    {
        let n = registros.len();
        let mut origens = Vec::with_capacity(n);
        let mut lote: Vec<ItemBusca> = Vec::with_capacity(n);
        for r in registros {
            let (mut item, origem) = do_registro(r, agora_);
            pontuar(&mut item, &consulta, p.novidades, agora_);
            origens.push((item.id.clone(), origem));
            lote.push(item.clone());
            itens.insert(item.id.clone(), item);
        }
        guardar_origens(&st, origens, agora_, false);
        let ev = json!({ "id": 0, "nome": NOME_INDICE, "estado": "ok", "itens": n, "ms": ms_indice, "erro": null });
        estados_fontes.push(ev.clone());
        let mut ev = ev;
        ev["tipo"] = json!("fonte");
        saida.enviar(ev).await;
        for parte in lote.chunks(100) {
            saida.enviar(json!({ "tipo": "itens", "itens": parte })).await;
        }
    }

    if !so_indice {
        let termos: Vec<String> = if p.novidades {
            vec![String::new()]
        } else {
            std::iter::once(consulta.termos.clone()).chain(consulta.variantes.iter().take(1).cloned()).collect()
        };
        let prazo = Duration::from_secs(st.cfg.prazo_indexador_s);
        let limite = Arc::new(Semaphore::new(16));

        let mut tarefas = FuturesUnordered::new();
        for (id, nome) in lista.iter().cloned() {
            let st = st.clone();
            let termos = termos.clone();
            let cats = cats.clone();
            let limite = limite.clone();
            tarefas.push(async move {
                let _vaga = limite.acquire_owned().await;
                let t = Instant::now();
                let mut itens = Vec::new();
                let mut falha: Option<(&'static str, String)> = None;
                for (i, termo) in termos.iter().enumerate() {
                    // A variante (sem acento, sem ano) só quando a principal trouxe pouco.
                    if i > 0 && itens.len() >= 10 {
                        break;
                    }
                    match tokio::time::timeout(prazo, st.prowlarr.buscar_em(id, termo, &cats, prazo)).await {
                        Ok(Ok(v)) => itens.extend(v),
                        Ok(Err(e)) => falha = Some(("erro", format!("{e:#}").chars().take(160).collect())),
                        Err(_) => falha = Some(("tempo", "não respondeu a tempo".into())),
                    }
                }
                (id, nome, itens, falha, t.elapsed().as_millis() as u64)
            });
        }

        let prazo_total = prazo * (termos.len() as u32) + Duration::from_secs(12);
        let resultado = tokio::time::timeout(prazo_total, async {
            while let Some((id, nome, brutos, falha, ms)) = tarefas.next().await {
                let mut mudados: Vec<String> = Vec::new();
                let mut origens = Vec::new();
                let n = brutos.len();
                for b in brutos {
                    let Some((item, origem)) = converter(b, &nome, agora_) else { continue };
                    let chave_item = item.id.clone();
                    origens.push((chave_item.clone(), origem));
                    match itens.get_mut(&chave_item) {
                        // Estava só no índice: o que a fonte diz agora vale mais.
                        Some(atual) if atual.do_indice => *atual = item,
                        Some(atual) => juntar(atual, item),
                        None => {
                            itens.insert(chave_item.clone(), item);
                        }
                    }
                    if !mudados.contains(&chave_item) {
                        mudados.push(chave_item);
                    }
                }
                guardar_origens(&st, origens, agora_, true);
                // Se a variante falhou mas a principal trouxe resultado, a fonte respondeu.
                let estado = if n > 0 { "ok" } else { falha.as_ref().map(|(e, _)| *e).unwrap_or("ok") };
                let ev = json!({
                    "id": id, "nome": limpar_texto(&nome, 60).texto, "estado": estado,
                    "itens": n, "ms": ms, "erro": falha.as_ref().filter(|_| n == 0).map(|(_, m)| m.clone()),
                });
                estados_fontes.push(ev.clone());
                crate::fontes::medir(&st, id, "busca", estado == "ok", ms, Some(n), ev["erro"].as_str());
                let mut ev = ev;
                ev["tipo"] = json!("fonte");
                saida.enviar(ev).await;
                if !mudados.is_empty() {
                    let mut lote: Vec<ItemBusca> = Vec::with_capacity(mudados.len());
                    for k in &mudados {
                        if let Some(it) = itens.get_mut(k) {
                            pontuar(it, &consulta, p.novidades, agora_);
                            lote.push(it.clone());
                        }
                    }
                    for parte in lote.chunks(100) {
                        saida.enviar(json!({ "tipo": "itens", "itens": parte })).await;
                    }
                }
                if saida.desistiu() {
                    break;
                }
            }
        })
        .await;
        if resultado.is_err() {
            // As fontes que não responderam ficam marcadas como tempo esgotado.
            for (id, nome) in &lista {
                if !estados_fontes.iter().any(|f| f["id"] == json!(id)) {
                    let ev = json!({ "id": id, "nome": limpar_texto(nome, 60).texto, "estado": "tempo", "itens": 0, "ms": prazo_total.as_millis() as u64, "erro": "não respondeu a tempo" });
                    estados_fontes.push(ev.clone());
                    crate::fontes::medir(&st, *id, "busca", false, prazo_total.as_millis() as u64, Some(0), Some("não respondeu a tempo"));
                    let mut ev = ev;
                    ev["tipo"] = json!("fonte");
                    saida.enviar(ev).await;
                }
            }
        }
        drop(tarefas);

        // 3. O que as fontes devolveram entra no índice local.
        let vivos: Vec<Entrada> = itens.values().filter(|i| !i.do_indice).map(para_indice).collect();
        if !vivos.is_empty() {
            let st2 = st.clone();
            match tokio::task::spawn_blocking(move || st2.indice.gravar(&vivos, agora_)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => tracing::warn!("não gravou no índice local: {e:#}"),
                Err(e) => tracing::warn!("não gravou no índice local: {e}"),
            }
        }
    }
    saida.enviar(json!({ "tipo": "buscas_fim", "total": itens.len(), "ms": t0.elapsed().as_millis() as u64 })).await;

    // 4. Peers agora, pela VPN. Com a guarda travada, nada vai para a rede.
    if p.travado.is_none() {
        if let (Some(url), Some(chave_sonda)) = (st.cfg.sonda_url.clone(), st.cfg.sonda_chave.clone()) {
            if !saida.desistiu() {
                conferir_saude(&st, &url, &chave_sonda, &mut itens, &consulta, p.novidades, agora_, &saida).await;
                let conferidos: Vec<(String, Option<i64>, Option<i64>, Option<i64>)> = itens
                    .values()
                    .filter_map(|i| {
                        i.saude.filter(|s| s.em == agora_).map(|s| {
                            (i.id.clone(), s.seeders.map(i64::from), s.leechers.map(i64::from), s.peers_dht.map(i64::from))
                        })
                    })
                    .collect();
                if !conferidos.is_empty() {
                    let st2 = st.clone();
                    let _ = tokio::task::spawn_blocking(move || st2.indice.gravar_saude(&conferidos, agora_)).await;
                }
            }
        }
    }

    let mut finais: Vec<ItemBusca> = itens.into_values().collect();
    finais.sort_by(|a, b| b.pontuacao.total_cmp(&a.pontuacao));
    saida.enviar(json!({ "tipo": "fim", "total": finais.len(), "ms": t0.elapsed().as_millis() as u64 })).await;

    let busca = Arc::new(Busca { em: agora_, consulta, fontes: estados_fontes, avisos, itens: finais });
    // Resposta só do índice não vai para o cache: quando as fontes voltarem, a busca refaz.
    if !so_indice {
        let mut b = st.buscas.lock().unwrap();
        b.retain(|_, v| agora_ - v.em < CACHE_S);
        if b.len() > 200 {
            b.clear();
        }
        b.insert(chave, busca.clone());
    }
    Ok(busca)
}

/// Puxa os lançamentos recentes de cada fonte para o índice (opcional, pelo laço de fundo).
pub async fn puxar_novidades(st: &Estado) -> usize {
    let pedido = Pedido { q: String::new(), categoria: String::new(), novidades: true, travado: None };
    match executar(st.clone(), pedido, Emissor(None)).await {
        Ok(b) => b.itens.iter().filter(|i| !i.do_indice).count(),
        Err(e) => {
            tracing::warn!("novidades: {}", e.1);
            0
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn conferir_saude(
    st: &Estado,
    url: &str,
    chave: &str,
    itens: &mut HashMap<String, ItemBusca>,
    consulta: &Consulta,
    novidades: bool,
    agora_: i64,
    saida: &Emissor,
) {
    let sonda = crate::sonda::Sonda::new(url.to_string(), chave.to_string());
    let mut ordem: Vec<(&String, f32)> = itens
        .iter()
        .filter(|(k, _)| garimpo_comum::infohash_valido(k))
        .map(|(k, v)| (k, v.pontuacao))
        .collect();
    ordem.sort_by(|a, b| b.1.total_cmp(&a.1));
    let alvo: Vec<String> = ordem.iter().take(148).map(|(k, _)| (*k).clone()).collect();
    if alvo.is_empty() {
        return;
    }
    let _ = st;
    let mut mapa: HashMap<String, Saude> = HashMap::new();
    let rede_ok = match sonda.rastreadores(&alvo).await {
        Ok(r) => {
            for (h, c) in r.contagens {
                mapa.insert(h, Saude { seeders: Some(c.seeders), leechers: Some(c.leechers), peers_dht: None, em: agora_ });
            }
            r.rastreadores_ok > 0
        }
        Err(e) => {
            tracing::warn!("sonda (rastreadores): {e:#}");
            false
        }
    };
    // Nenhum rastreador respondeu: a rede da VPN está fora. Perguntar ao DHT
    // só daria "0 peers" para tudo; fica valendo o número do indexador.
    if !rede_ok {
        return;
    }
    let sem_resposta: Vec<String> = alvo
        .iter()
        .filter(|h| mapa.get(*h).is_none_or(|s| s.seeders.unwrap_or(0) == 0))
        .take(12)
        .cloned()
        .collect();
    if !mapa.is_empty() {
        aplicar_saude(itens, &mapa, consulta, novidades, agora_, saida).await;
    }
    if !sem_resposta.is_empty() && !saida.desistiu() {
        match sonda.dht(&sem_resposta, 6).await {
            Ok(r) => {
                let mut dht: HashMap<String, Saude> = HashMap::new();
                for (h, n) in r {
                    let mut s = mapa.get(&h).copied().unwrap_or(Saude { em: agora_, ..Default::default() });
                    s.peers_dht = Some(n);
                    dht.insert(h, s);
                }
                aplicar_saude(itens, &dht, consulta, novidades, agora_, saida).await;
            }
            Err(e) => tracing::warn!("sonda (DHT): {e:#}"),
        }
    }
}

async fn aplicar_saude(
    itens: &mut HashMap<String, ItemBusca>,
    mapa: &HashMap<String, Saude>,
    consulta: &Consulta,
    novidades: bool,
    agora_: i64,
    saida: &Emissor,
) {
    let mut evento = serde_json::Map::new();
    for (h, s) in mapa {
        if let Some(it) = itens.get_mut(h) {
            it.saude = Some(*s);
            pontuar(it, consulta, novidades, agora_);
            evento.insert(h.clone(), json!({ "saude": s, "pontuacao": it.pontuacao }));
        }
    }
    saida.enviar(json!({ "tipo": "saude", "saude": evento })).await;
}

/// GET /v1/busca/ao-vivo: resposta em fluxo, um evento por linha.
pub async fn ao_vivo(State(st): State<Estado>, Query(p): Query<Params>) -> Result<Response, ErroApi> {
    // Travado não é erro: a busca responde com o índice local, que não usa a rede.
    let (liberado, motivo, _) = ler_guarda(&st);
    let pedido = normalizar(p, (!liberado).then_some(motivo))?;
    let (tx, rx) = mpsc::channel::<Bytes>(64);
    tokio::spawn(async move {
        let saida = Emissor(Some(tx));
        if let Err(e) = executar(st, pedido, Emissor(saida.0.clone())).await {
            saida.enviar(json!({ "tipo": "erro", "erro": e.1 })).await;
        }
    });
    let fluxo = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|b| (Ok::<Bytes, std::convert::Infallible>(b), rx))
    });
    let mut r = Body::from_stream(fluxo).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-ndjson; charset=utf-8"));
    h.insert(HeaderName::from_static("x-accel-buffering"), HeaderValue::from_static("no"));
    Ok(r)
}

#[derive(Deserialize)]
pub struct ParamsPaginado {
    q: Option<String>,
    categoria: Option<String>,
    modo: Option<String>,
    min_seeders: Option<i64>,
    tam_min_mb: Option<i64>,
    tam_max_mb: Option<i64>,
    /// Só publicados nos últimos N dias.
    dias: Option<i64>,
    ordem: Option<String>,
    pagina: Option<usize>,
}

/// GET /v1/busca: a mesma busca, esperando terminar, com filtros e páginas no servidor.
pub async fn paginada(State(st): State<Estado>, Query(p): Query<ParamsPaginado>) -> Result<Json<Value>, ErroApi> {
    let (liberado, motivo, _) = ler_guarda(&st);
    let pedido = normalizar(Params { q: p.q, categoria: p.categoria, modo: p.modo }, (!liberado).then_some(motivo))?;
    let busca = executar(st, pedido, Emissor(None)).await?;
    let agora_ = agora();
    let min_seed = p.min_seeders.unwrap_or(0);
    let tmin = p.tam_min_mb.unwrap_or(0) * 1024 * 1024;
    let tmax = p.tam_max_mb.map(|m| m * 1024 * 1024).unwrap_or(i64::MAX);
    let desde = p.dias.map(|d| agora_ - d * 86_400);
    let mut filtrados: Vec<&ItemBusca> = busca
        .itens
        .iter()
        .filter(|i| i.saude.and_then(|s| s.seeders.map(i64::from)).or(i.seeders).unwrap_or(0) >= min_seed)
        .filter(|i| i.tamanho >= tmin && i.tamanho <= tmax)
        .filter(|i| desde.is_none_or(|d| i.publicado.is_some_and(|p| p >= d)))
        .collect();
    match p.ordem.as_deref() {
        Some("tamanho") => filtrados.sort_by_key(|i| std::cmp::Reverse(i.tamanho)),
        Some("data") => filtrados.sort_by_key(|i| std::cmp::Reverse(i.publicado.unwrap_or(0))),
        Some("seeders") => filtrados.sort_by_key(|i| std::cmp::Reverse(i.seeders.unwrap_or(-1))),
        _ => {} // já vem pela pontuação
    }
    let por_pagina = 40;
    let pagina = p.pagina.unwrap_or(0);
    let total = filtrados.len();
    let itens: Vec<&ItemBusca> = filtrados.into_iter().skip(pagina * por_pagina).take(por_pagina).collect();
    Ok(Json(json!({
        "total": total, "pagina": pagina, "por_pagina": por_pagina,
        "consulta": busca.consulta, "fontes": busca.fontes, "avisos": busca.avisos, "itens": itens,
    })))
}

/// GET /v1/indice: tamanho e origem do índice local.
pub async fn indice_estatisticas(State(st): State<Estado>) -> Result<Json<Value>, ErroApi> {
    let st2 = st.clone();
    let e = tokio::task::spawn_blocking(move || st2.indice.estatisticas())
        .await
        .map_err(|e| erro(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    Ok(Json(json!({
        "total": e.total,
        "desde": e.desde,
        "bytes": e.bytes,
        "fontes": e.fontes.iter().map(|(nome, itens)| json!({ "nome": nome, "itens": itens })).collect::<Vec<_>>(),
        "guarda_dias": st.cfg.indice_dias,
        "novidades_horas": st.cfg.indice_novidades_horas,
    })))
}

#[cfg(test)]
mod testes {
    use super::*;
    use crate::prowlarr::{CategoriaItem, Item};

    fn item(titulo: &str, hash: &str, seeders: i64, data: &str) -> Item {
        Item {
            guid: format!("g-{hash}"),
            title: titulo.into(),
            size: 1_000_000_000,
            seeders: Some(seeders),
            leechers: Some(1),
            indexer: "X".into(),
            info_hash: Some(hash.into()),
            magnet_url: None,
            download_url: None,
            publish_date: Some(data.into()),
            categories: vec![CategoriaItem { id: 2000, name: "Movies".into() }],
            protocol: "torrent".into(),
        }
    }

    const H1: &str = "1111111111111111111111111111111111111111";
    const H2: &str = "2222222222222222222222222222222222222222";

    #[test]
    fn junta_o_mesmo_torrent_de_duas_fontes() {
        let agora_ = garimpo_comum::data::unix("2026-11-27T00:00:00Z").unwrap();
        let (mut a, _) = converter(item("Filme 2024 1080p", H1, 10, "2026-11-20T00:00:00Z"), "Fonte A", agora_).unwrap();
        let (b, _) = converter(item("Filme 2024 1080p", H1, 50, "2026-11-10T00:00:00Z"), "Fonte B", agora_).unwrap();
        juntar(&mut a, b);
        assert_eq!(a.fontes, vec!["Fonte A".to_string(), "Fonte B".to_string()]);
        assert_eq!(a.seeders, Some(50));
        assert_eq!(a.publicado, garimpo_comum::data::unix("2026-11-10T00:00:00Z"));
    }

    #[test]
    fn pontuacao_prefere_texto_certo_e_seeders() {
        let agora_ = garimpo_comum::data::unix("2026-11-27T00:00:00Z").unwrap();
        let c = garimpo_comum::consulta::interpretar("duna parte dois 2024");
        let (mut certo, _) = converter(item("Duna Parte Dois 2024 1080p WEB-DL", H1, 300, "2026-11-01T00:00:00Z"), "A", agora_).unwrap();
        let (mut errado, _) = converter(item("Outro Filme 2019 1080p", H2, 300, "2026-11-01T00:00:00Z"), "A", agora_).unwrap();
        pontuar(&mut certo, &c, false, agora_);
        pontuar(&mut errado, &c, false, agora_);
        assert!(certo.pontuacao > errado.pontuacao + 20.0, "{} vs {}", certo.pontuacao, errado.pontuacao);
        // Peers conferidos agora valem mais que o número do indexador.
        let antes = certo.pontuacao;
        certo.saude = Some(Saude { seeders: Some(0), leechers: Some(0), peers_dht: None, em: agora_ });
        pontuar(&mut certo, &c, false, agora_);
        assert!(certo.pontuacao < antes);
    }

    #[test]
    fn registro_do_indice_vira_item_com_magnet() {
        let agora_ = 2_000_000;
        let r = Registro {
            id: H1.into(),
            titulo: "Filme 2024 1080p WEB-DL".into(),
            tamanho: 10,
            publicado: Some(1_000_000),
            categoria: Some("Movies".into()),
            cat: Some(2040),
            oculto: true,
            fontes: vec!["Fonte A".into()],
            seeders: Some(7),
            leechers: Some(1),
            seeders_agora: Some(5),
            leechers_agora: None,
            peers_dht: None,
            conferido_em: Some(agora_ - 60),
            link: None,
            visto_ultimo: agora_ - 86_400,
        };
        let (item, origem) = do_registro(r.clone(), agora_);
        assert!(item.do_indice);
        assert_eq!(item.visto_em, Some(agora_ - 86_400));
        assert_eq!(item.saude.and_then(|s| s.seeders), Some(5));
        assert!(item.alertas.iter().any(|a| a.contains("invisíveis")));
        assert_eq!(origem.magnet.map(|m| m.infohash), Some(H1.to_string()));
        // Peers conferidos há muito tempo não valem como "agora".
        let velho = Registro { conferido_em: Some(agora_ - 7200), ..r };
        assert!(do_registro(velho, agora_).0.saude.is_none());
        // O que não é infohash não vira magnet.
        let sem_hash = Registro {
            id: format!("u{}", "a".repeat(39)),
            titulo: "X".into(),
            tamanho: 0,
            publicado: None,
            categoria: None,
            cat: None,
            oculto: false,
            fontes: vec![],
            seeders: None,
            leechers: None,
            seeders_agora: None,
            leechers_agora: None,
            peers_dht: None,
            conferido_em: None,
            link: Some("http://gluetun:9696/1/download?x".into()),
            visto_ultimo: 0,
        };
        assert!(do_registro(sem_hash, agora_).1.magnet.is_none());
    }

    #[test]
    fn palavras_para_o_indice() {
        let c = garimpo_comum::consulta::interpretar("the bear s03e05 1080p");
        assert_eq!(palavras_do_indice(&c), vec!["the", "bear", "s03e05"]);
        let c = garimpo_comum::consulta::interpretar("duna parte dois 2024 4k");
        assert_eq!(palavras_do_indice(&c), vec!["duna", "parte", "dois"]);
    }

    #[test]
    fn sem_magnet_nem_link_fica_de_fora() {
        let mut i = item("X", H1, 1, "2026-11-01");
        i.info_hash = None;
        assert!(converter(i, "A", 0).is_none());
    }
}
