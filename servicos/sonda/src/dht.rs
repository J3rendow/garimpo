//! Contagem de peers pela DHT Mainline (BEP 5), com a crate `mainline`.
//!
//! Um cliente só, criado na primeira busca e mantido vivo: a tabela de rotas
//! se forma uma vez e as buscas seguintes já partem de nós próximos. Ele só
//! pergunta (`get_peers`, em modo somente leitura do BEP 43): não anuncia nada
//! e não guarda nada para ninguém.
//!
//! Os nós de entrada são resolvidos aqui, com o filtro de endereço público dos
//! rastreadores, e passados prontos à `mainline` (ela mesma não filtra). Os
//! nós que a própria DHT indica depois não passam por filtro nenhum, porque a
//! `mainline` não oferece gancho para isso: quem segura é o firewall do
//! gluetun, que não deixa nada sair para a rede local.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use mainline::Id;
use tokio::sync::{mpsc, Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at, Instant};

use crate::rede::ip_aceito;

/// Buscas ao mesmo tempo; acima disso a rota responde 429.
pub const MAX_SIMULTANEAS: usize = 4;
/// Teto de peers contados numa busca.
const MAX_PEERS: usize = 10_000;
/// Prazo para resolver cada nó de entrada.
const PRAZO_ENTRADA: Duration = Duration::from_secs(3);

pub struct Dht {
    cliente: Mutex<Option<Arc<Cliente>>>,
    vagas: Arc<Semaphore>,
}

impl Dht {
    pub fn new() -> Self {
        Dht { cliente: Mutex::new(None), vagas: Arc::new(Semaphore::new(MAX_SIMULTANEAS)) }
    }

    /// Uma vaga agora, ou `None` se todas estão em uso.
    pub fn vaga(&self) -> Option<OwnedSemaphorePermit> {
        self.vagas.clone().try_acquire_owned().ok()
    }

    /// Espera uma vaga até `fim`.
    pub async fn vaga_ate(&self, fim: Instant) -> Option<OwnedSemaphorePermit> {
        timeout_at(fim, self.vagas.clone().acquire_owned()).await.ok()?.ok()
    }

    /// O cliente de sempre, criado na primeira chamada. Se a criação falha
    /// (VPN ou DNS fora), a próxima chamada tenta de novo.
    pub async fn cliente(&self, fim: Instant) -> Result<Arc<Cliente>, String> {
        let mut atual = timeout_at(fim, self.cliente.lock())
            .await
            .map_err(|_| "a DHT ainda está iniciando; tente de novo".to_string())?;
        if let Some(c) = atual.as_ref() {
            if !c.parou() {
                return Ok(c.clone());
            }
            tracing::warn!("o cliente da DHT parou; criando outro");
            *atual = None;
        }
        let novo = timeout_at(fim, criar())
            .await
            .map_err(|_| "a DHT não iniciou dentro do prazo".to_string())??;
        *atual = Some(novo.clone());
        Ok(novo)
    }
}

pub struct Cliente {
    dht: mainline::Dht,
    /// A thread da `mainline` morreu: o próximo pedido cria outro cliente.
    parou: Arc<AtomicBool>,
    /// Que peer entra na contagem.
    aceitar: fn(SocketAddrV4) -> bool,
}

impl Cliente {
    fn novo(dht: mainline::Dht, aceitar: fn(SocketAddrV4) -> bool) -> Self {
        Cliente { dht, parou: Arc::new(AtomicBool::new(false)), aceitar }
    }

    fn parou(&self) -> bool {
        self.parou.load(Ordering::SeqCst)
    }

    /// Conta os peers distintos (IP e porta) que a busca devolver até `ate`,
    /// ou até ela terminar sozinha.
    pub async fn contar(&self, hash: [u8; 20], ate: Instant) -> Result<usize, String> {
        let (tx, mut rx) = mpsc::channel::<Vec<SocketAddrV4>>(64);
        let dht = self.dht.clone();
        let parou = self.parou.clone();
        let id = Id::from(hash);
        std::thread::Builder::new()
            .name("sonda-dht".into())
            .spawn(move || {
                // Cada resposta chega por aqui até a busca acabar. Se o lado de
                // cá desistiu (prazo), o envio falha e a thread sai.
                let caiu = catch_unwind(AssertUnwindSafe(|| {
                    for lote in pedir_peers(&dht, id) {
                        if tx.blocking_send(lote).is_err() {
                            break;
                        }
                    }
                }))
                .is_err();
                if caiu {
                    parou.store(true, Ordering::SeqCst);
                }
                // Só fecha o canal depois de marcar a queda.
                drop(tx);
            })
            .map_err(|e| format!("não abriu a thread da busca: {e}"))?;

        let mut vistos = HashSet::new();
        'busca: while let Ok(Some(lote)) = timeout_at(ate, rx.recv()).await {
            for peer in lote {
                if (self.aceitar)(peer) {
                    vistos.insert(peer);
                    if vistos.len() >= MAX_PEERS {
                        break 'busca;
                    }
                }
            }
        }
        if vistos.is_empty() && self.parou() {
            return Err("o cliente da DHT parou; tente de novo".into());
        }
        Ok(vistos.len())
    }
}

/// A busca síncrona da `mainline`. A assíncrona devolve um `Stream`, que
/// pediria mais uma dependência só para ser lido; esta roda numa thread
/// própria e entrega cada resposta por um canal.
#[allow(deprecated)]
fn pedir_peers(dht: &mainline::Dht, id: Id) -> impl Iterator<Item = Vec<SocketAddrV4>> {
    dht.get_peers(id)
}

/// Peer que entra na conta: porta válida e IP da internet pública.
fn peer_contavel(p: SocketAddrV4) -> bool {
    p.port() != 0 && ip_aceito(IpAddr::V4(*p.ip()))
}

async fn criar() -> Result<Arc<Cliente>, String> {
    let entrada = nos_de_entrada().await;
    if entrada.is_empty() {
        return Err("nenhum nó de entrada da DHT resolveu para endereço público (VPN ou DNS fora?)".into());
    }
    let n = entrada.len();
    let dht = tokio::task::spawn_blocking(move || {
        // Porta efêmera: a 6881, padrão da mainline, é a do qBittorrent na
        // mesma rede da VPN.
        mainline::Dht::builder().bootstrap(&entrada).port(0).build()
    })
    .await
    .map_err(|e| format!("falha ao iniciar a DHT: {e}"))?
    .map_err(|e| format!("a DHT não abriu o socket UDP: {e}"))?;
    tracing::info!("cliente da DHT criado com {n} nó(s) de entrada");
    Ok(Arc::new(Cliente::novo(dht, peer_contavel)))
}

/// Resolve os nós de entrada padrão da `mainline` e fica só com IPv4 público.
async fn nos_de_entrada() -> Vec<SocketAddrV4> {
    let mut tarefas = JoinSet::new();
    for nome in mainline::DEFAULT_BOOTSTRAP_NODES {
        tarefas.spawn(async move { (nome, timeout(PRAZO_ENTRADA, tokio::net::lookup_host(nome)).await) });
    }
    let mut nos = Vec::new();
    while let Some(feita) = tarefas.join_next().await {
        let Ok((nome, resolvido)) = feita else { continue };
        match resolvido {
            Ok(Ok(enderecos)) => {
                for e in enderecos {
                    match e {
                        SocketAddr::V4(v4) if peer_contavel(v4) => nos.push(v4),
                        SocketAddr::V4(v4) => {
                            tracing::warn!("nó de entrada {nome} apontou para {v4}, fora da internet pública; ignorado")
                        }
                        SocketAddr::V6(_) => {} // a mainline só fala IPv4
                    }
                }
            }
            Ok(Err(e)) => tracing::warn!("nó de entrada {nome} não resolveu: {e}"),
            Err(_) => tracing::warn!("nó de entrada {nome} não resolveu a tempo"),
        }
    }
    nos.sort();
    nos.dedup();
    nos
}

#[cfg(test)]
mod testes {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn so_conta_peer_publico_com_porta() {
        let p = |s: &str| s.parse::<SocketAddrV4>().expect("endereço de teste");
        assert!(peer_contavel(p("93.184.216.34:6881")));
        for ruim in ["93.184.216.34:0", "10.0.0.1:6881", "192.168.0.10:51413", "127.0.0.1:6881", "100.100.1.1:6881", "0.0.0.0:6881"] {
            assert!(!peer_contavel(p(ruim)), "{ruim}");
        }
    }

    /// DHT de teste presa a 127.0.0.1: nenhum pacote sai da máquina.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn conta_peers_numa_dht_local() {
        let rede = mainline::Testnet::builder(10).build().expect("dht local");
        let no = || {
            mainline::Dht::builder()
                .bootstrap(&rede.bootstrap)
                .bind_address(Ipv4Addr::LOCALHOST)
                .build()
                .expect("nó de teste")
        };
        let hash = [0x5a; 20];
        no().as_async().announce_peer(Id::from(hash), Some(45555)).await.expect("anúncio");

        // Na rede de teste tudo é 127.0.0.1; aqui só a porta decide.
        let cliente = Cliente::novo(no(), |p| p.port() != 0);
        let peers = cliente.contar(hash, Instant::now() + Duration::from_secs(10)).await.expect("busca");
        assert_eq!(peers, 1, "o mesmo peer volta de vários nós e conta uma vez");

        // Hash que ninguém anunciou: a busca acaba sozinha (uns 2 s, o prazo
        // de resposta da mainline), bem antes do prazo dado.
        let inicio = Instant::now();
        let vazio = cliente.contar([0x11; 20], inicio + Duration::from_secs(10)).await.expect("busca");
        assert_eq!(vazio, 0);
        assert!(inicio.elapsed() < Duration::from_secs(9));
    }

    /// Sem nó nenhum para perguntar, a busca termina na hora, com zero.
    #[tokio::test]
    async fn busca_sem_nos_termina_logo() {
        let isolado =
            mainline::Dht::builder().no_bootstrap().bind_address(Ipv4Addr::LOCALHOST).port(0).build().expect("nó");
        let cliente = Cliente::novo(isolado, peer_contavel);
        let inicio = Instant::now();
        let n = cliente.contar([0x22; 20], inicio + Duration::from_secs(5)).await.expect("busca");
        assert_eq!(n, 0);
        assert!(inicio.elapsed() < Duration::from_secs(2));
    }
}
