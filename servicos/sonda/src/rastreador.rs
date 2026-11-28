//! Scrape em rastreador UDP (BEP 15).
//!
//! Só leitura: pergunta quantos seeders, leechers e downloads completos cada
//! infohash tem. Não faz announce, então a sonda nunca aparece como peer.
//!
//! O que volta da rede é dado hostil: pacote curto, de outra transação ou com
//! ação inesperada é ignorado, e nenhum campo é lido sem conferir o tamanho.
//! O endereço passa por duas conferências: a URL (nome de rede local, IP
//! privado) e cada IP que o DNS devolver, contra DNS rebinding.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use garimpo_comum::magnet::tracker_publico;
use garimpo_comum::nomes::limpar_texto;
use serde::Serialize;
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio::time::{timeout_at, Instant};

use crate::milissegundos;
use crate::rede::ip_aceito;

/// Constante do pedido de conexão (0x41727101980).
const PROTOCOLO: u64 = 0x0417_2710_1980;
const ACAO_CONECTAR: u32 = 0;
const ACAO_SCRAPE: u32 = 2;
const ACAO_ERRO: u32 = 3;

/// Máximo de infohashes num pacote de scrape (BEP 15).
pub const HASHES_POR_PACOTE: usize = 74;
/// Maior pacote lido. A resposta a 74 hashes tem 896 bytes.
const TAMANHO_BUFFER: usize = 2048;
/// O BEP 15 garante o id de conexão por um minuto.
const VALIDADE_CONEXAO: Duration = Duration::from_secs(60);
/// Espera por resposta a cada envio.
const PRAZO_TENTATIVA: Duration = Duration::from_millis(2500);
/// Rastreadores numa consulta.
pub const MAX_RASTREADORES: usize = 12;
/// Ids de conexão guardados, um por rastreador.
const MAX_CONEXOES_GUARDADAS: usize = 512;
/// Folga do prazo de segurança sobre o prazo da consulta.
const FOLGA: Duration = Duration::from_millis(250);

/// Lista embutida, usada quando `SONDA_RASTREADORES` não vem.
const PADRAO: [&str; 7] = [
    "udp://tracker.opentrackr.org:1337/announce",
    "udp://open.stealth.si:80/announce",
    "udp://tracker.torrent.eu.org:451/announce",
    "udp://exodus.desync.com:6969/announce",
    "udp://open.demonii.com:1337/announce",
    "udp://tracker.dler.org:6969/announce",
    "udp://explodie.org:6969/announce",
];

/// Rastreador UDP já conferido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rastreador {
    /// URL como aparece no relatório.
    pub url: String,
    host: String,
    porta: u16,
}

/// Números de um hash num rastreador.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Contagem {
    pub seeders: u32,
    pub completos: u32,
    pub leechers: u32,
}

/// Maior número visto entre os rastreadores que responderam por um hash.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Agregado {
    pub seeders: u32,
    pub leechers: u32,
    pub completos: u32,
    /// Quantos rastreadores responderam por este hash.
    pub rastreadores: u32,
}

/// Como foi a conversa com um rastreador.
#[derive(Debug, Clone, Serialize)]
pub struct Consulta {
    pub tracker: String,
    pub ok: bool,
    pub ms: u64,
    pub erro: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Placar {
    pub resultados: BTreeMap<String, Agregado>,
    pub consultados: Vec<Consulta>,
}

#[derive(Debug, PartialEq, Eq)]
enum Resposta {
    Conexao(u64),
    Scrape(Vec<Contagem>),
    Erro(String),
}

/// O que um rastreador devolveu: a contagem de cada hash que ele respondeu e,
/// se parou no meio, o motivo.
struct Retorno {
    contagens: Vec<Option<Contagem>>,
    erro: Option<String>,
}

impl Retorno {
    fn falha(motivo: impl Into<String>) -> Self {
        Retorno { contagens: Vec::new(), erro: Some(motivo.into()) }
    }
}

/// Conversa com um rastreador dentro de uma consulta.
struct Sessao {
    /// Socket conectado: o sistema só entrega pacote vindo do rastreador.
    sock: UdpSocket,
    destino: SocketAddr,
    /// Id de conexão já confirmado nesta consulta.
    conexao: Option<u64>,
}

/// Guarda os ids de conexão entre consultas (valem um minuto).
#[derive(Clone)]
pub struct Rastreadores {
    conexoes: Arc<Mutex<HashMap<SocketAddr, (u64, Instant)>>>,
}

impl Rastreadores {
    pub fn new() -> Self {
        Rastreadores { conexoes: Arc::new(Mutex::new(HashMap::new())) }
    }

    fn guardada(&self, destino: SocketAddr) -> Option<u64> {
        let c = self.conexoes.lock().unwrap_or_else(PoisonError::into_inner);
        c.get(&destino).filter(|(_, vence)| *vence > Instant::now()).map(|(id, _)| *id)
    }

    fn guardar(&self, destino: SocketAddr, id: u64) {
        let mut c = self.conexoes.lock().unwrap_or_else(PoisonError::into_inner);
        let agora = Instant::now();
        if c.len() >= MAX_CONEXOES_GUARDADAS {
            c.retain(|_, (_, vence)| *vence > agora);
            if c.len() >= MAX_CONEXOES_GUARDADAS {
                c.clear();
            }
        }
        c.insert(destino, (id, agora + VALIDADE_CONEXAO));
    }

    fn esquecer(&self, destino: SocketAddr) {
        self.conexoes.lock().unwrap_or_else(PoisonError::into_inner).remove(&destino);
    }

    /// Pergunta a todos os rastreadores ao mesmo tempo, com um prazo só.
    pub async fn consultar_todos(&self, lista: &[Rastreador], hashes: Arc<Vec<[u8; 20]>>, prazo: Duration) -> Placar {
        let fim = Instant::now() + prazo;
        let mut tarefas = JoinSet::new();
        for (i, r) in lista.iter().cloned().enumerate() {
            let eu = self.clone();
            let hashes = hashes.clone();
            tarefas.spawn(async move {
                let inicio = Instant::now();
                // Os prazos de dentro já param em `fim` e guardam o que chegou;
                // este só segura o caso que fugir à regra.
                let retorno = timeout_at(fim + FOLGA, eu.consultar(&r, &hashes, fim))
                    .await
                    .unwrap_or_else(|_| Retorno::falha("prazo esgotado"));
                (i, inicio.elapsed(), retorno)
            });
        }
        let mut feitos: Vec<Option<(Duration, Retorno)>> = (0..lista.len()).map(|_| None).collect();
        while let Some(feita) = tarefas.join_next().await {
            match feita {
                Ok((i, tempo, retorno)) => {
                    if let Some(lugar) = feitos.get_mut(i) {
                        *lugar = Some((tempo, retorno));
                    }
                }
                Err(e) => tracing::warn!("consulta a rastreador parou: {e}"),
            }
        }
        let mut consultados = Vec::with_capacity(lista.len());
        let mut respostas = Vec::with_capacity(lista.len());
        for (r, feito) in lista.iter().zip(feitos) {
            let (tempo, retorno) = feito.unwrap_or_else(|| (Duration::ZERO, Retorno::falha("falha interna")));
            if let Some(e) = &retorno.erro {
                tracing::debug!("rastreador {}: {e}", r.url);
            }
            consultados.push(Consulta {
                tracker: r.url.clone(),
                ok: retorno.erro.is_none(),
                ms: milissegundos(tempo),
                erro: retorno.erro,
            });
            respostas.push(retorno.contagens);
        }
        Placar { resultados: agregar(&hashes, &respostas), consultados }
    }

    async fn consultar(&self, r: &Rastreador, hashes: &[[u8; 20]], fim: Instant) -> Retorno {
        let destino = match resolver(r, fim).await {
            Ok(d) => d,
            Err(e) => return Retorno::falha(e),
        };
        match abrir(destino).await {
            Ok(sock) => self.consultar_em(sock, destino, hashes, fim).await,
            Err(e) => Retorno::falha(e),
        }
    }

    /// Scrape num destino já conferido, em blocos de até 74 hashes. Se um
    /// bloco falha, o que os anteriores trouxeram continua valendo.
    async fn consultar_em(&self, sock: UdpSocket, destino: SocketAddr, hashes: &[[u8; 20]], fim: Instant) -> Retorno {
        let mut retorno = Retorno { contagens: vec![None; hashes.len()], erro: None };
        let mut sessao = Sessao { sock, destino, conexao: None };
        for (b, bloco) in hashes.chunks(HASHES_POR_PACOTE).enumerate() {
            match self.scrape_bloco(&mut sessao, bloco, fim).await {
                Ok(lista) => {
                    let lugares = retorno.contagens.iter_mut().skip(b * HASHES_POR_PACOTE);
                    for (lugar, c) in lugares.zip(lista) {
                        *lugar = Some(c);
                    }
                }
                Err(e) => {
                    retorno.erro = Some(e);
                    break;
                }
            }
        }
        retorno
    }

    async fn scrape_bloco(&self, s: &mut Sessao, bloco: &[[u8; 20]], fim: Instant) -> Result<Vec<Contagem>, String> {
        if let Some(id) = s.conexao {
            return pedir_scrape(&s.sock, id, bloco, 2, fim).await;
        }
        if let Some(id) = self.guardada(s.destino) {
            // Uma tentativa só: se o id venceu do lado do rastreador, ele erra
            // ou fica calado, e o certo é conectar de novo.
            match pedir_scrape(&s.sock, id, bloco, 1, fim).await {
                Ok(lista) => {
                    s.conexao = Some(id);
                    return Ok(lista);
                }
                Err(e) => {
                    tracing::debug!("conexão guardada não serviu ({e}); conectando de novo");
                    self.esquecer(s.destino);
                }
            }
        }
        let id = conectar(&s.sock, fim).await?;
        self.guardar(s.destino, id);
        s.conexao = Some(id);
        pedir_scrape(&s.sock, id, bloco, 2, fim).await
    }
}

/// Lê a URL de um rastreador UDP público. `None` para o que não serve: outro
/// esquema, sem porta, nome de rede local ou IP fora da internet pública.
pub fn ler_rastreador(url: &str) -> Option<Rastreador> {
    let url = tracker_publico(url)?;
    // `tracker_publico` devolve o esquema em minúsculas.
    let resto = url.strip_prefix("udp://")?;
    let autoridade = resto.split(['/', '?', '#']).next()?;
    let (host, porta) = separar_host_porta(autoridade)?;
    let porta: u16 = porta.parse().ok().filter(|p| *p != 0)?;
    let host = host.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !ip_aceito(ip) {
            return None;
        }
    }
    Some(Rastreador { url, host, porta })
}

fn separar_host_porta(a: &str) -> Option<(&str, &str)> {
    if let Some(r) = a.strip_prefix('[') {
        let (h, depois) = r.split_once(']')?;
        return Some((h, depois.strip_prefix(':')?));
    }
    let (h, p) = a.rsplit_once(':')?;
    (!h.contains(':')).then_some((h, p))
}

/// Confere a lista na ordem dada, sem repetir rastreador (mesmo host e porta)
/// e até o limite. O que não serve é deixado de fora.
pub fn conferir_lista<'a>(urls: impl IntoIterator<Item = &'a str>) -> Vec<Rastreador> {
    let mut vistos = HashSet::new();
    let mut lista = Vec::new();
    for url in urls {
        if lista.len() >= MAX_RASTREADORES {
            break;
        }
        if let Some(r) = ler_rastreador(url) {
            if vistos.insert((r.host.clone(), r.porta)) {
                lista.push(r);
            }
        }
    }
    lista
}

/// Lista padrão: a da variável (separada por vírgula) ou a embutida.
pub fn lista_padrao(variavel: Option<&str>) -> Vec<Rastreador> {
    if let Some(texto) = variavel.map(str::trim).filter(|t| !t.is_empty()) {
        let urls: Vec<&str> = texto.split(',').map(str::trim).filter(|u| !u.is_empty()).collect();
        let lista = conferir_lista(urls.iter().copied());
        if lista.len() < urls.len() {
            tracing::warn!(
                "SONDA_RASTREADORES: {} endereço(s) ignorado(s); só vale udp:// público, sem repetir, até {MAX_RASTREADORES}",
                urls.len() - lista.len()
            );
        }
        if !lista.is_empty() {
            return lista;
        }
        tracing::warn!("SONDA_RASTREADORES não tem rastreador udp:// público; usando a lista embutida");
    }
    conferir_lista(PADRAO)
}

/// Por hash, o maior número de cada campo entre os rastreadores que
/// responderam. Hash sem resposta nenhuma fica de fora.
fn agregar(hashes: &[[u8; 20]], respostas: &[Vec<Option<Contagem>>]) -> BTreeMap<String, Agregado> {
    let mut saida: BTreeMap<String, Agregado> = BTreeMap::new();
    for contagens in respostas {
        for (hash, contagem) in hashes.iter().zip(contagens) {
            let Some(c) = contagem else { continue };
            let a = saida.entry(hex::encode(hash)).or_default();
            a.seeders = a.seeders.max(c.seeders);
            a.leechers = a.leechers.max(c.leechers);
            a.completos = a.completos.max(c.completos);
            a.rastreadores += 1;
        }
    }
    saida
}

/// Resolve o nome e fica com o primeiro endereço aceito, IPv4 antes. IP
/// privado vindo do DNS é descartado: é assim que um DNS rebinding tentaria
/// levar a sonda para dentro da rede local.
async fn resolver(r: &Rastreador, fim: Instant) -> Result<SocketAddr, String> {
    let achados: Vec<SocketAddr> = timeout_at(fim, tokio::net::lookup_host((r.host.as_str(), r.porta)))
        .await
        .map_err(|_| "o nome não resolveu a tempo".to_string())?
        .map_err(|e| format!("o nome não resolveu: {e}"))?
        .collect();
    let escolhido = achados.iter().copied().filter(|a| ip_aceito(a.ip())).min_by_key(|a| !a.is_ipv4());
    if escolhido.is_none() && !achados.is_empty() {
        tracing::warn!("rastreador {} resolveu só para endereços fora da internet pública; ignorado", r.host);
    }
    escolhido.ok_or_else(|| "o nome não aponta para nenhum endereço público".into())
}

async fn abrir(destino: SocketAddr) -> Result<UdpSocket, String> {
    let local = if destino.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    let sock = UdpSocket::bind(local).await.map_err(|e| format!("não abriu o socket UDP: {e}"))?;
    sock.connect(destino).await.map_err(|e| format!("não alcançou o rastreador: {e}"))?;
    Ok(sock)
}

async fn conectar(sock: &UdpSocket, fim: Instant) -> Result<u64, String> {
    let t = transacao()?;
    match trocar(sock, &pedido_conexao(t), t, ACAO_CONECTAR, 0, 2, fim).await? {
        Resposta::Conexao(id) => Ok(id),
        _ => Err("resposta inesperada ao pedido de conexão".into()),
    }
}

async fn pedir_scrape(
    sock: &UdpSocket,
    conexao: u64,
    bloco: &[[u8; 20]],
    tentativas: u32,
    fim: Instant,
) -> Result<Vec<Contagem>, String> {
    let t = transacao()?;
    match trocar(sock, &pedido_scrape(conexao, t, bloco), t, ACAO_SCRAPE, bloco.len(), tentativas, fim).await? {
        Resposta::Scrape(lista) => Ok(lista),
        _ => Err("resposta inesperada ao scrape".into()),
    }
}

/// Manda o pedido e espera a resposta da mesma transação, em até
/// `tentativas` envios de 2,5 s cada, sem passar de `fim`. Pacote que não
/// serve é ignorado sem gastar tentativa.
async fn trocar(
    sock: &UdpSocket,
    pedido: &[u8],
    transacao: u32,
    acao: u32,
    pedidos: usize,
    tentativas: u32,
    fim: Instant,
) -> Result<Resposta, String> {
    let mut buf = [0u8; TAMANHO_BUFFER];
    for _ in 0..tentativas {
        let agora = Instant::now();
        if agora >= fim {
            break;
        }
        sock.send(pedido).await.map_err(|e| erro_de_rede(&e))?;
        let limite = (agora + PRAZO_TENTATIVA).min(fim);
        while let Ok(lido) = timeout_at(limite, sock.recv(&mut buf)).await {
            let n = lido.map_err(|e| erro_de_rede(&e))?;
            match buf.get(..n).and_then(|p| ler_resposta(p, transacao, acao, pedidos)) {
                Some(Resposta::Erro(m)) => return Err(format!("o rastreador recusou: {m}")),
                Some(r) => return Ok(r),
                None => {} // curto, estranho ou de outra transação
            }
        }
    }
    Err("sem resposta".into())
}

fn erro_de_rede(e: &std::io::Error) -> String {
    match e.kind() {
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => "porta fechada no rastreador".into(),
        _ => format!("erro de rede: {e}"),
    }
}

fn transacao() -> Result<u32, String> {
    let mut b = [0u8; 4];
    getrandom::getrandom(&mut b).map_err(|e| format!("sem fonte de aleatoriedade: {e}"))?;
    Ok(u32::from_be_bytes(b))
}

fn pedido_conexao(transacao: u32) -> [u8; 16] {
    let mut p = [0u8; 16];
    p[..8].copy_from_slice(&PROTOCOLO.to_be_bytes());
    p[8..12].copy_from_slice(&ACAO_CONECTAR.to_be_bytes());
    p[12..].copy_from_slice(&transacao.to_be_bytes());
    p
}

fn pedido_scrape(conexao: u64, transacao: u32, hashes: &[[u8; 20]]) -> Vec<u8> {
    let mut p = Vec::with_capacity(16 + 20 * hashes.len());
    p.extend_from_slice(&conexao.to_be_bytes());
    p.extend_from_slice(&ACAO_SCRAPE.to_be_bytes());
    p.extend_from_slice(&transacao.to_be_bytes());
    for h in hashes {
        p.extend_from_slice(h);
    }
    p
}

/// Lê a resposta a um pedido. `None` quando o pacote deve ser ignorado: curto,
/// de outra transação ou com ação que não responde a este pedido.
///
/// No scrape, cada entrada tem 12 bytes, na ordem seeders, completos,
/// leechers. Valem as entradas completas, até o número de hashes pedidos.
fn ler_resposta(pacote: &[u8], transacao: u32, acao: u32, pedidos: usize) -> Option<Resposta> {
    let recebida = u32_em(pacote, 0)?;
    if u32_em(pacote, 4)? != transacao {
        return None;
    }
    if recebida == ACAO_ERRO {
        return Some(Resposta::Erro(texto_limpo(pacote.get(8..).unwrap_or_default())));
    }
    if recebida != acao {
        return None;
    }
    match acao {
        ACAO_CONECTAR => u64_em(pacote, 8).map(Resposta::Conexao),
        ACAO_SCRAPE => {
            let entradas: Vec<Contagem> = pacote
                .get(8..)?
                .chunks_exact(12)
                .take(pedidos)
                .map(|e| Contagem { seeders: contador(e, 0), completos: contador(e, 4), leechers: contador(e, 8) })
                .collect();
            (!entradas.is_empty()).then_some(Resposta::Scrape(entradas))
        }
        _ => None,
    }
}

fn u32_em(p: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(p.get(i..i.checked_add(4)?)?.try_into().ok()?))
}

fn u64_em(p: &[u8], i: usize) -> Option<u64> {
    Some(u64::from_be_bytes(p.get(i..i.checked_add(8)?)?.try_into().ok()?))
}

/// O BEP 15 manda int32; número negativo não faz sentido e vira zero.
fn contador(e: &[u8], i: usize) -> u32 {
    u32_em(e, i).map_or(0, |v| (v as i32).max(0) as u32)
}

/// Mensagem de erro do rastreador: texto de fora, então sem caracteres de
/// controle ou invisíveis e com no máximo 200 caracteres.
fn texto_limpo(bytes: &[u8]) -> String {
    let bruto = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]);
    let limpo = limpar_texto(&bruto, 200).texto;
    if limpo.is_empty() {
        "sem mensagem".into()
    } else {
        limpo
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    /// Hash de teste: o rastreador falso responde seeders = n, completos =
    /// n + 1 e leechers = n + 2.
    fn hash(n: u8) -> [u8; 20] {
        let mut h = [0xee; 20];
        h[0] = n;
        h[1] = n + 1;
        h[2] = n + 2;
        h
    }

    fn resposta_scrape(tid: u32, entradas: &[(u32, u32, u32)]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend(ACAO_SCRAPE.to_be_bytes());
        p.extend(tid.to_be_bytes());
        for (s, c, l) in entradas {
            p.extend(s.to_be_bytes());
            p.extend(c.to_be_bytes());
            p.extend(l.to_be_bytes());
        }
        p
    }

    fn resposta_conexao(tid: u32, id: u64) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend(ACAO_CONECTAR.to_be_bytes());
        p.extend(tid.to_be_bytes());
        p.extend(id.to_be_bytes());
        p
    }

    #[test]
    fn pedido_de_conexao() {
        assert_eq!(
            pedido_conexao(0x1234_5678),
            [0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0, 0x12, 0x34, 0x56, 0x78]
        );
    }

    #[test]
    fn pedido_de_scrape_com_varios_hashes() {
        let p = pedido_scrape(0x0102_0304_0506_0708, 0xdead_beef, &[[0xaa; 20], [0xbb; 20], [0xcc; 20]]);
        assert_eq!(p.len(), 16 + 3 * 20);
        assert_eq!(p[..8], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(p[8..12], [0, 0, 0, 2]);
        assert_eq!(p[12..16], [0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(p[16..36], [0xaa; 20]);
        assert_eq!(p[36..56], [0xbb; 20]);
        assert_eq!(p[56..76], [0xcc; 20]);
    }

    #[test]
    fn le_resposta_de_conexao() {
        let p = resposta_conexao(5, 0x0bad_cafe_0000_0001);
        assert_eq!(ler_resposta(&p, 5, ACAO_CONECTAR, 0), Some(Resposta::Conexao(0x0bad_cafe_0000_0001)));
    }

    #[test]
    fn le_resposta_de_scrape_na_ordem_do_bep() {
        // Cada entrada: seeders, completos, leechers.
        let p = resposta_scrape(7, &[(10, 200, 3), (0, 5, 1)]);
        assert_eq!(
            ler_resposta(&p, 7, ACAO_SCRAPE, 2),
            Some(Resposta::Scrape(vec![
                Contagem { seeders: 10, completos: 200, leechers: 3 },
                Contagem { seeders: 0, completos: 5, leechers: 1 },
            ]))
        );
    }

    #[test]
    fn le_resposta_de_erro() {
        let mut p = vec![0, 0, 0, 3, 0, 0, 0, 9];
        p.extend(b"Connection ID missmatch.\x1b[2J\x07\xe2\x80\xae");
        let Some(Resposta::Erro(m)) = ler_resposta(&p, 9, ACAO_SCRAPE, 1) else { panic!("esperava erro") };
        assert!(m.starts_with("Connection ID missmatch."), "{m}");
        assert!(!m.chars().any(|c| c.is_control() || c == '\u{202e}'), "{m:?}");
        // O erro também vale como resposta ao pedido de conexão.
        assert!(matches!(ler_resposta(&p, 9, ACAO_CONECTAR, 0), Some(Resposta::Erro(_))));
        // Erro sem texto.
        assert_eq!(ler_resposta(&[0, 0, 0, 3, 0, 0, 0, 1], 1, ACAO_SCRAPE, 1), Some(Resposta::Erro("sem mensagem".into())));
    }

    #[test]
    fn recusa_transacao_diferente() {
        assert_eq!(ler_resposta(&resposta_scrape(7, &[(1, 2, 3)]), 8, ACAO_SCRAPE, 1), None);
        assert_eq!(ler_resposta(&resposta_conexao(1, 42), 2, ACAO_CONECTAR, 0), None);
        let mut erro = vec![0, 0, 0, 3, 0, 0, 0, 1];
        erro.extend(b"x");
        assert_eq!(ler_resposta(&erro, 2, ACAO_SCRAPE, 1), None);
    }

    #[test]
    fn ignora_pacote_curto_ou_estranho() {
        assert_eq!(ler_resposta(&[], 0, ACAO_CONECTAR, 0), None);
        assert_eq!(ler_resposta(&[0, 0, 0, 0, 0, 0, 0], 0, ACAO_CONECTAR, 0), None);
        // Conexão sem os 8 bytes do id.
        assert_eq!(ler_resposta(&[0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3], 1, ACAO_CONECTAR, 0), None);
        // Scrape sem entrada nenhuma, ou com entrada pela metade.
        assert_eq!(ler_resposta(&resposta_scrape(1, &[]), 1, ACAO_SCRAPE, 1), None);
        let mut curta = resposta_scrape(1, &[]);
        curta.extend([0; 11]);
        assert_eq!(ler_resposta(&curta, 1, ACAO_SCRAPE, 1), None);
        // Announce (ação 1) com a transação certa.
        assert_eq!(ler_resposta(&[0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0], 1, ACAO_SCRAPE, 1), None);
        // Resposta de conexão quando se esperava scrape.
        assert_eq!(ler_resposta(&resposta_conexao(5, 9), 5, ACAO_SCRAPE, 1), None);
    }

    #[test]
    fn resposta_parcial_vale_so_entradas_completas() {
        let mut p = resposta_scrape(3, &[(4, 5, 6)]);
        p.extend([0, 0, 0, 9]);
        assert_eq!(
            ler_resposta(&p, 3, ACAO_SCRAPE, 2),
            Some(Resposta::Scrape(vec![Contagem { seeders: 4, completos: 5, leechers: 6 }]))
        );
        // Entrada além do que foi pedido é descartada.
        let p = resposta_scrape(3, &[(1, 1, 1), (2, 2, 2), (3, 3, 3)]);
        assert!(matches!(ler_resposta(&p, 3, ACAO_SCRAPE, 2), Some(Resposta::Scrape(v)) if v.len() == 2));
    }

    #[test]
    fn contador_negativo_vira_zero() {
        let p = resposta_scrape(1, &[(u32::MAX, 7, 0x8000_0000)]);
        assert_eq!(
            ler_resposta(&p, 1, ACAO_SCRAPE, 1),
            Some(Resposta::Scrape(vec![Contagem { seeders: 0, completos: 7, leechers: 0 }]))
        );
    }

    #[test]
    fn le_url_de_rastreador() {
        let r = ler_rastreador("udp://tracker.opentrackr.org:1337/announce").expect("válido");
        assert_eq!((r.host.as_str(), r.porta), ("tracker.opentrackr.org", 1337));
        assert_eq!(r.url, "udp://tracker.opentrackr.org:1337/announce");
        let r = ler_rastreador("UDP://Open.Stealth.SI:80/announce?passkey=x").expect("caixa misturada");
        assert_eq!((r.host.as_str(), r.porta), ("open.stealth.si", 80));
        let r = ler_rastreador("udp://[2606:4700:4700::1111]:6969/announce").expect("ipv6");
        assert_eq!((r.host.as_str(), r.porta), ("2606:4700:4700::1111", 6969));
        let r = ler_rastreador("udp://93.184.216.34:6969").expect("ip sem caminho");
        assert_eq!((r.host.as_str(), r.porta), ("93.184.216.34", 6969));
        for ruim in [
            "http://tracker.opentrackr.org:1337/announce",
            "https://tracker.opentrackr.org/announce",
            "udp://tracker.opentrackr.org/announce",
            "udp://tracker.opentrackr.org:0/announce",
            "udp://tracker.opentrackr.org:99999/announce",
            "udp://tracker.opentrackr.org:abc/announce",
            "udp://:6969/announce",
            "udp://usuario@tracker.opentrackr.org:1337/",
            "udp://tracker opentrackr.org:1337/",
            "tracker.opentrackr.org:1337",
            "",
        ] {
            assert_eq!(ler_rastreador(ruim), None, "{ruim}");
        }
    }

    #[test]
    fn recusa_rastreador_em_ip_privado_ou_rede_local() {
        for ruim in [
            "udp://10.0.0.1:6969/announce",
            "udp://192.168.0.1:80/",
            "udp://172.16.5.4:1337",
            "udp://127.0.0.1:6969",
            "udp://169.254.1.1:6969",
            "udp://100.100.100.100:6969",
            "udp://0.0.0.0:6969",
            "udp://[::1]:6969",
            "udp://[fd7a:115c:a1e0::1]:6969",
            "udp://[fe80::1]:6969",
            "udp://[::ffff:10.0.0.1]:6969",
            // Passam pela regra comum, mas embutem um IPv4 qualquer.
            "udp://[64:ff9b::a00:1]:6969",
            "udp://[2002:a00:1::1]:6969",
            "udp://[2001:db8::1]:6969",
            "udp://localhost:6969",
            "udp://roteador.lan:6969",
            "udp://nas.local:6969",
            "udp://maquina.tail0000.ts.net:6969",
            "udp://10.0.0.1.nip.io:6969",
        ] {
            assert_eq!(ler_rastreador(ruim), None, "{ruim}");
        }
    }

    #[test]
    fn lista_sem_repetir_e_com_teto() {
        let extras: Vec<String> = (0..20).map(|i| format!("udp://t{i}.exemplo.com.br:6969/announce")).collect();
        let mut urls = vec![
            "udp://tracker.opentrackr.org:1337/announce",
            "udp://TRACKER.opentrackr.org:1337/outro",
            "http://tracker.opentrackr.org:1337/announce",
            "udp://10.0.0.1:1",
        ];
        urls.extend(extras.iter().map(String::as_str));
        let lista = conferir_lista(urls);
        assert_eq!(lista.len(), MAX_RASTREADORES);
        assert_eq!(lista[0].host, "tracker.opentrackr.org");
        assert_eq!(lista[1].host, "t0.exemplo.com.br");
    }

    #[test]
    fn lista_padrao_embutida_ou_da_variavel() {
        assert_eq!(lista_padrao(None).len(), PADRAO.len());
        assert_eq!(lista_padrao(Some("  ")).len(), PADRAO.len());
        let l = lista_padrao(Some("udp://a.exemplo.com.br:1, http://b.exemplo.com.br/x ,udp://c.exemplo.com.br:3"));
        let hosts: Vec<&str> = l.iter().map(|r| r.host.as_str()).collect();
        assert_eq!(hosts, ["a.exemplo.com.br", "c.exemplo.com.br"]);
        // Nada aproveitável: volta à lista embutida.
        assert_eq!(lista_padrao(Some("udp://10.0.0.1:80")).len(), PADRAO.len());
    }

    #[test]
    fn agrega_maximo_e_conta_rastreadores() {
        let hs = [hash(1), hash(2), hash(3)];
        let respostas = vec![
            vec![Some(Contagem { seeders: 10, completos: 1, leechers: 5 }), None, None],
            vec![Some(Contagem { seeders: 7, completos: 9, leechers: 8 }), Some(Contagem::default()), None],
            vec![], // rastreador que falhou
        ];
        let r = agregar(&hs, &respostas);
        assert_eq!(r.len(), 2);
        assert_eq!(r[&hex::encode(hash(1))], Agregado { seeders: 10, leechers: 8, completos: 9, rastreadores: 2 });
        assert_eq!(r[&hex::encode(hash(2))], Agregado { rastreadores: 1, ..Agregado::default() });
        assert!(!r.contains_key(&hex::encode(hash(3))));
    }

    /// Rastreador falso em 127.0.0.1. Antes de cada resposta ele manda lixo e
    /// um pacote de outra transação, que a sonda tem de ignorar.
    struct Falso {
        endereco: SocketAddr,
        /// Id de conexão que ele aceita no scrape.
        aceita: u64,
        conexoes: Arc<AtomicUsize>,
        /// Quantos hashes veio em cada pacote de scrape.
        pacotes: Arc<Mutex<Vec<usize>>>,
    }

    async fn rastreador_falso() -> Falso {
        let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let endereco = sock.local_addr().expect("endereço");
        let aceita: u64 = 0x00c0_ffee;
        let conexoes = Arc::new(AtomicUsize::new(0));
        let pacotes = Arc::new(Mutex::new(Vec::new()));
        let (c, s) = (conexoes.clone(), pacotes.clone());
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let (n, de) = match sock.recv_from(&mut buf).await {
                    Ok(lido) => lido,
                    // No Windows, um ICMP de porta fechada aparece aqui uma vez.
                    Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
                    Err(_) => return,
                };
                if n < 16 {
                    continue;
                }
                let p = &buf[..n];
                let tid = [p[12], p[13], p[14], p[15]];
                let acao = u32::from_be_bytes([p[8], p[9], p[10], p[11]]);
                let _ = sock.send_to(b"lixo", de).await;
                let mut outra = acao.to_be_bytes().to_vec();
                outra.extend(tid.map(|b| !b));
                outra.extend([0; 12]);
                let _ = sock.send_to(&outra, de).await;
                let mut r = Vec::new();
                if acao == ACAO_CONECTAR && p[..8] == PROTOCOLO.to_be_bytes() {
                    c.fetch_add(1, SeqCst);
                    r.extend(ACAO_CONECTAR.to_be_bytes());
                    r.extend(tid);
                    r.extend(aceita.to_be_bytes());
                } else if acao == ACAO_SCRAPE && p[..8] == aceita.to_be_bytes() {
                    let hashes: Vec<&[u8]> = p[16..].chunks(20).collect();
                    s.lock().expect("trava").push(hashes.len());
                    r.extend(ACAO_SCRAPE.to_be_bytes());
                    r.extend(tid);
                    for h in hashes {
                        for v in [h[0], h[1], h[2]] {
                            r.extend(u32::from(v).to_be_bytes());
                        }
                    }
                } else if acao == ACAO_SCRAPE {
                    r.extend(ACAO_ERRO.to_be_bytes());
                    r.extend(tid);
                    r.extend(b"Connection ID missmatch.");
                }
                let _ = sock.send_to(&r, de).await;
            }
        });
        Falso { endereco, aceita, conexoes, pacotes }
    }

    async fn socket_para(destino: SocketAddr) -> UdpSocket {
        let s = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        s.connect(destino).await.expect("connect");
        s
    }

    fn em(segundos: u64) -> Instant {
        Instant::now() + Duration::from_secs(segundos)
    }

    #[tokio::test]
    async fn consulta_rastreador_falso_e_guarda_a_conexao() {
        let f = rastreador_falso().await;
        let cache = Rastreadores::new();
        let hs = [hash(1), hash(40)];
        let r = cache.consultar_em(socket_para(f.endereco).await, f.endereco, &hs, em(5)).await;
        assert_eq!(r.erro, None);
        assert_eq!(
            r.contagens,
            vec![
                Some(Contagem { seeders: 1, completos: 2, leechers: 3 }),
                Some(Contagem { seeders: 40, completos: 41, leechers: 42 }),
            ]
        );
        assert_eq!(f.conexoes.load(SeqCst), 1);
        assert_eq!(cache.guardada(f.endereco), Some(f.aceita));
        // A segunda consulta usa a conexão guardada.
        let r = cache.consultar_em(socket_para(f.endereco).await, f.endereco, &hs, em(5)).await;
        assert_eq!(r.erro, None);
        assert_eq!(f.conexoes.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn reconecta_quando_a_conexao_guardada_venceu() {
        let f = rastreador_falso().await;
        let cache = Rastreadores::new();
        cache.guardar(f.endereco, 0x0bad);
        let r = cache.consultar_em(socket_para(f.endereco).await, f.endereco, &[hash(9)], em(5)).await;
        assert_eq!(r.erro, None);
        assert_eq!(r.contagens, vec![Some(Contagem { seeders: 9, completos: 10, leechers: 11 })]);
        assert_eq!(f.conexoes.load(SeqCst), 1);
        assert_eq!(cache.guardada(f.endereco), Some(f.aceita));
    }

    #[tokio::test]
    async fn divide_em_pacotes_de_74() {
        let f = rastreador_falso().await;
        let hs: Vec<[u8; 20]> = (0..148u8).map(hash).collect();
        let r = Rastreadores::new().consultar_em(socket_para(f.endereco).await, f.endereco, &hs, em(5)).await;
        assert_eq!(r.erro, None);
        assert!(r.contagens.iter().all(Option::is_some));
        assert_eq!(r.contagens[147], Some(Contagem { seeders: 147, completos: 148, leechers: 149 }));
        assert_eq!(*f.pacotes.lock().expect("trava"), vec![74, 74]);
    }

    #[tokio::test]
    async fn sem_resposta_respeita_o_prazo() {
        let mudo = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let sock = socket_para(mudo.local_addr().expect("endereço")).await;
        let inicio = Instant::now();
        let r = trocar(&sock, &pedido_conexao(1), 1, ACAO_CONECTAR, 0, 2, inicio + Duration::from_millis(300)).await;
        assert_eq!(r, Err("sem resposta".into()));
        assert!(inicio.elapsed() < Duration::from_secs(1));
    }

    /// Scrape de verdade num rastreador público. Sai pela rede da máquina,
    /// então só rode de dentro da VPN (por exemplo, no contêiner da sonda).
    #[tokio::test]
    #[ignore = "usa a internet; rode só dentro da VPN"]
    async fn scrape_em_rastreador_publico() {
        let lista = conferir_lista(["udp://tracker.opentrackr.org:1337/announce"]);
        // Big Buck Bunny (Creative Commons), o torrent de demonstração do WebTorrent.
        let h: [u8; 20] = hex::decode("dd8255ecdc7ca55fb0bbf81323d87062db1f6d1c")
            .expect("hex")
            .try_into()
            .expect("20 bytes");
        let placar = Rastreadores::new().consultar_todos(&lista, Arc::new(vec![h]), Duration::from_secs(6)).await;
        assert!(placar.consultados[0].ok, "{:?}", placar.consultados[0]);
        assert_eq!(placar.resultados.get(&hex::encode(h)).map(|a| a.rastreadores), Some(1));
    }
}
