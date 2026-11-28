//! Casca do app: guarda a identidade do aparelho e faz todas as chamadas HTTP.
//!
//! - A tela (WebView) não tem rede: a CSP só permite IPC. Ela pede aqui
//!   "chame /v1/busca", e este código só aceita rotas /v1/ no endereço
//!   pareado, que precisa estar na tailnet.
//! - Não existe token. Cada pedido é assinado com uma chave P-256 gerada no
//!   cofre de chaves do Android (AndroidKeyStore, com StrongBox quando o
//!   aparelho tem). A chave privada nunca sai do hardware, nem para este código.
//! - Um título de torrent malicioso que conseguisse rodar script na tela não
//!   teria para onde mandar nada nem como assinar pedido para outro lugar.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tauri::ipc::Channel;
use tauri::{Manager, State};

mod ponte;

const VERSAO: &str = "GARIMPO-1";

#[derive(Serialize, Deserialize, Clone)]
struct Config {
    endereco: String,
    aparelho: String,
    id: String,
    tipo: String,
    /// Outros endereços do mesmo PC (o nome no Tailscale, o IP antigo de casa).
    /// Quando o endereço atual não responde, o app tenta estes.
    #[serde(default)]
    reservas: Vec<String>,
}

impl Config {
    fn guardar_reserva(&mut self, endereco: &str) -> bool {
        if endereco == self.endereco || self.reservas.iter().any(|r| r == endereco) {
            return false;
        }
        self.reservas.insert(0, endereco.to_string());
        self.reservas.truncate(5);
        true
    }

    fn usar(&mut self, endereco: String) {
        let antigo = std::mem::replace(&mut self.endereco, endereco);
        self.reservas.retain(|r| *r != self.endereco);
        self.guardar_reserva(&antigo);
    }
}

/// Onde a chave privada mora.
enum Cofre {
    #[cfg(target_os = "android")]
    Android(tauri::plugin::PluginHandle<tauri::Wry>),
    Software(PathBuf),
}

struct Estado {
    http: reqwest::Client,
    /// Sem prazo total: um filme pode levar horas tocando. Cai se o PC ficar mudo por 60 s.
    http_fluxo: reqwest::Client,
    cfg: Mutex<Option<Config>>,
    arquivo: PathBuf,
    cofre: Cofre,
    /// Cada busca nova cancela a anterior.
    geracao: AtomicU64,
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn de_b64(texto: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD.decode(texto.trim()).map_err(|_| "base64 inválido".to_string())
}

// ---------------------------------------------------------------- chave

#[cfg(target_os = "android")]
#[derive(Deserialize)]
struct RespChave {
    chave: String,
    tipo: String,
}

#[cfg(target_os = "android")]
#[derive(Deserialize)]
struct RespAssinatura {
    assinatura: String,
}

fn chave_software(caminho: &PathBuf) -> Result<p256::ecdsa::SigningKey, String> {
    if let Ok(b) = std::fs::read(caminho) {
        if let Ok(k) = p256::ecdsa::SigningKey::from_slice(&b) {
            return Ok(k);
        }
    }
    let mut semente = [0u8; 32];
    loop {
        getrandom::getrandom(&mut semente).map_err(|e| e.to_string())?;
        if let Ok(k) = p256::ecdsa::SigningKey::from_slice(&semente) {
            if let Some(p) = caminho.parent() {
                std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            std::fs::write(caminho, semente).map_err(|e| e.to_string())?;
            return Ok(k);
        }
    }
}

impl Cofre {
    /// (chave pública SPKI em base64, tipo de armazenamento)
    async fn chave_publica(&self) -> Result<(String, String), String> {
        match self {
            #[cfg(target_os = "android")]
            Cofre::Android(h) => {
                let h = h.clone();
                tauri::async_runtime::spawn_blocking(move || h.run_mobile_plugin::<RespChave>("chavePublica", ()))
                    .await
                    .map_err(|e| e.to_string())?
                    .map(|r| (r.chave, r.tipo))
                    .map_err(|e| format!("cofre de chaves: {e}"))
            }
            Cofre::Software(c) => {
                use p256::pkcs8::EncodePublicKey;
                let k = chave_software(c)?;
                let der = p256::ecdsa::VerifyingKey::from(&k).to_public_key_der().map_err(|e| e.to_string())?;
                Ok((b64(der.as_bytes()), "software".into()))
            }
        }
    }

    async fn assinar(&self, mensagem: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            #[cfg(target_os = "android")]
            Cofre::Android(h) => {
                let h = h.clone();
                let m = b64(mensagem);
                let r = tauri::async_runtime::spawn_blocking(move || {
                    h.run_mobile_plugin::<RespAssinatura>("assinar", json!({ "mensagem": m }))
                })
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("cofre de chaves: {e}"))?;
                de_b64(&r.assinatura)
            }
            Cofre::Software(c) => {
                use p256::ecdsa::signature::Signer;
                let k = chave_software(c)?;
                let s: p256::ecdsa::Signature = k.sign(mensagem);
                Ok(s.to_der().as_bytes().to_vec())
            }
        }
    }

    async fn apagar(&self) {
        match self {
            #[cfg(target_os = "android")]
            Cofre::Android(h) => {
                let h = h.clone();
                let _ = tauri::async_runtime::spawn_blocking(move || h.run_mobile_plugin::<Value>("apagar", ())).await;
            }
            Cofre::Software(c) => {
                let _ = std::fs::remove_file(c);
            }
        }
    }
}

// ---------------------------------------------------------------- validação

/// Aceita endereços da tailnet (`*.ts.net`, 100.64.0.0/10, fd7a:115c:a1e0::/48)
/// e da rede de casa (192.168/16, 10/8, 172.16/12). Nunca um endereço da internet.
fn validar_endereco(texto: &str) -> Result<String, String> {
    let texto = texto.trim().trim_end_matches('/');
    let texto = if texto.contains("://") { texto.to_string() } else { format!("http://{texto}") };
    let u = url::Url::parse(&texto).map_err(|_| "endereço inválido".to_string())?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err("use http:// ou https://".into());
    }
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || !matches!(u.path(), "" | "/") {
        return Err("informe só o endereço, sem caminho".into());
    }
    let host = u.host_str().ok_or("endereço sem host")?.trim_matches(['[', ']']).to_ascii_lowercase();
    let na_tailnet = match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            (o[0] == 100 && (o[1] & 0xc0) == 64) || v4.is_private()
        }
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
        }
        Err(_) => host.ends_with(".ts.net") && host.len() > 7,
    };
    if !na_tailnet {
        return Err("use o IP do PC na rede de casa (192.168...) ou o nome do Tailscale (.ts.net)".into());
    }
    let porta = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    let host_fmt = if host.contains(':') { format!("[{host}]") } else { host };
    Ok(format!("{}://{}{}", u.scheme(), host_fmt, porta))
}

fn validar_rota(rota: &str) -> Result<(), String> {
    let ok = rota.starts_with("/v1/")
        && rota.len() < 2048
        && !rota.contains("..")
        && !rota.contains("//")
        && rota.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_-.?=&%+~".contains(&b));
    if ok { Ok(()) } else { Err("rota recusada".into()) }
}

fn salvar(caminho: &PathBuf, cfg: Option<&Config>) -> Result<(), String> {
    match cfg {
        Some(c) => {
            if let Some(p) = caminho.parent() {
                std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            let tmp = caminho.with_extension("tmp");
            std::fs::write(&tmp, serde_json::to_vec(c).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            std::fs::rename(&tmp, caminho).map_err(|e| e.to_string())
        }
        None => {
            let _ = std::fs::remove_file(caminho);
            Ok(())
        }
    }
}

fn agora() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// URL e cabeçalhos assinados de um pedido. O texto assinado usa o caminho exatamente como sai na rede.
async fn assinar_pedido(st: &Estado, metodo: &str, rota: &str, corpo: &[u8]) -> Result<(url::Url, [(&'static str, String); 4]), String> {
    validar_rota(rota)?;
    let cfg = st.cfg.lock().unwrap().clone().ok_or("app não pareado")?;
    let url = url::Url::parse(&format!("{}{}", cfg.endereco, rota)).map_err(|_| "rota inválida".to_string())?;
    let caminho = match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    };
    let ts = agora();
    let mut n = [0u8; 16];
    getrandom::getrandom(&mut n).map_err(|e| e.to_string())?;
    let nonce = hex::encode(n);
    let mensagem = format!("{VERSAO}\n{metodo}\n{caminho}\n{ts}\n{nonce}\n{}", hex::encode(Sha256::digest(corpo)));
    let assinatura = st.cofre.assinar(mensagem.as_bytes()).await?;
    Ok((
        url,
        [
            ("X-Garimpo-Aparelho", cfg.id),
            ("X-Garimpo-Ts", ts.to_string()),
            ("X-Garimpo-Nonce", nonce),
            ("X-Garimpo-Assinatura", b64(&assinatura)),
        ],
    ))
}

fn erro_de_rede(e: reqwest::Error) -> String {
    if e.is_timeout() { "o PC demorou demais para responder".to_string() } else { format!("sem conexão com o PC: {e}") }
}

async fn pedido(st: &Estado, metodo: &str, rota: &str, corpo: Vec<u8>, tipo: Option<&str>) -> Result<reqwest::Response, String> {
    let (url, cabecalhos) = assinar_pedido(st, metodo, rota, &corpo).await?;
    let mut req = match metodo {
        "GET" => st.http.get(url),
        "DELETE" => st.http.delete(url),
        "POST" => st.http.post(url).header("Content-Type", tipo.unwrap_or("application/json")).body(corpo),
        _ => return Err("método recusado".into()),
    };
    for (k, v) in cabecalhos {
        req = req.header(k, v);
    }
    req.send().await.map_err(erro_de_rede)
}

/// Pedido de arquivo para a ponte do player: GET ou HEAD, repassando o Range.
async fn pedido_fluxo(st: &Estado, metodo: &str, rota: &str, range: Option<&str>) -> Result<reqwest::Response, String> {
    if !rota.starts_with("/v1/pasta/arquivo?") {
        return Err("rota recusada".into());
    }
    let (url, cabecalhos) = assinar_pedido(st, metodo, rota, &[]).await?;
    let mut req = match metodo {
        "GET" => st.http_fluxo.get(url),
        "HEAD" => st.http_fluxo.head(url),
        _ => return Err("método recusado".into()),
    };
    for (k, v) in cabecalhos {
        req = req.header(k, v);
    }
    if let Some(r) = range {
        req = req.header("Range", r);
    }
    req.send().await.map_err(erro_de_rede)
}

/// Tipo que o Android usa para escolher o app. Sem tipo, vai para o navegador,
/// que mostra o texto ou baixa o arquivo para o celular.
fn tipo_mime(nome: &str) -> Option<&'static str> {
    let ext = nome.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    Some(match ext.as_str() {
        "mp4" | "m4v" => "video/mp4",
        "mkv" => "video/x-matroska",
        "webm" => "video/webm",
        "avi" => "video/x-msvideo",
        "mov" => "video/quicktime",
        "ts" | "m2ts" => "video/mp2t",
        "wmv" | "flv" | "mpg" | "mpeg" => "video/*",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "m4a" | "aac" => "audio/mp4",
        "ogg" | "opus" => "audio/ogg",
        "wav" => "audio/wav",
        "wma" => "audio/*",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        _ => return None,
    })
}

async fn resposta_json(r: reqwest::Response) -> Result<Value, String> {
    let status = r.status().as_u16();
    let bytes = r.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err("resposta grande demais".into());
    }
    let dados: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok(json!({ "status": status, "dados": dados }))
}

// ---------------------------------------------------------------- comandos

#[tauri::command]
fn configuracao(st: State<'_, Estado>) -> Option<Value> {
    st.cfg.lock().unwrap().as_ref().map(|c| json!({ "endereco": c.endereco, "aparelho": c.aparelho, "tipo": c.tipo, "reservas": c.reservas }))
}

/// Diz se o endereço responde como o garimpo. Só toca em /saude, que é pública.
/// A tela de pareamento usa para avisar "ligue o Tailscale" antes do código.
#[tauri::command]
async fn sondar(st: State<'_, Estado>, endereco: String) -> Result<bool, String> {
    let base = validar_endereco(&endereco)?;
    let r = st
        .http
        .get(format!("{base}/saude"))
        .timeout(Duration::from_secs(4))
        .send()
        .await
        .map_err(|e| format!("não alcancei o PC: {e}"))?;
    let v: Value = r.json().await.unwrap_or(Value::Null);
    Ok(v["servico"] == "garimpo")
}

#[tauri::command]
async fn parear(st: State<'_, Estado>, endereco: String, codigo: String) -> Result<Value, String> {
    let base = validar_endereco(&endereco)?;
    let codigo = codigo.trim().to_string();
    // Vazio = entrada sem código, quando o PC aceita (pareamento livre).
    if !codigo.is_empty() && (codigo.len() != 6 || !codigo.bytes().all(|b| b.is_ascii_digit())) {
        return Err("o código tem 6 dígitos".into());
    }
    // Primeiro confere se do outro lado está mesmo o garimpo.
    let saude: Value = st
        .http
        .get(format!("{base}/saude"))
        .timeout(Duration::from_secs(8))
        .send()
        .await
        .map_err(|e| format!("não alcancei o PC: {e}"))?
        .json()
        .await
        .map_err(|_| "o endereço respondeu, mas não é o garimpo".to_string())?;
    if saude["servico"] != "garimpo" {
        return Err("o endereço respondeu, mas não é o garimpo".into());
    }
    let (chave, tipo) = st.cofre.chave_publica().await?;
    let prova = st.cofre.assinar(format!("{VERSAO}\nPAREAR\n{codigo}\n{chave}").as_bytes()).await?;
    let r = st
        .http
        .post(format!("{base}/v1/parear"))
        .json(&json!({ "codigo": codigo, "chave_publica": chave, "assinatura": b64(&prova), "tipo": tipo }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let ok = r.status().is_success();
    let v: Value = r.json().await.unwrap_or_default();
    if !ok {
        return Err(v["erro"].as_str().unwrap_or("pareamento recusado").to_string());
    }
    let cfg = Config {
        endereco: base.clone(),
        aparelho: v["aparelho"].as_str().unwrap_or("celular").to_string(),
        id: v["id"].as_str().ok_or("resposta sem id do aparelho")?.to_string(),
        tipo: v["tipo"].as_str().unwrap_or(&tipo).to_string(),
        reservas: Vec::new(),
    };
    salvar(&st.arquivo, Some(&cfg))?;
    let resposta = json!({ "endereco": base, "aparelho": cfg.aparelho, "tipo": cfg.tipo });
    *st.cfg.lock().unwrap() = Some(cfg);
    Ok(resposta)
}

#[tauri::command]
async fn esquecer(st: State<'_, Estado>) -> Result<(), String> {
    salvar(&st.arquivo, None)?;
    *st.cfg.lock().unwrap() = None;
    // Chave nova no próximo pareamento.
    st.cofre.apagar().await;
    Ok(())
}

/// Chamada assinada. Devolve `{status, dados}` para qualquer resposta HTTP; erro só quando a rede falha.
#[tauri::command]
async fn chamar(st: State<'_, Estado>, metodo: String, rota: String, corpo: Option<Value>) -> Result<Value, String> {
    let bytes = match (&metodo[..], corpo) {
        ("POST", Some(c)) => serde_json::to_vec(&c).map_err(|e| e.to_string())?,
        ("POST", None) => b"{}".to_vec(),
        _ => Vec::new(),
    };
    resposta_json(pedido(&st, &metodo, &rota, bytes, None).await?).await
}

/// Busca ao vivo: cada linha do fluxo vira uma mensagem no canal da tela.
#[tauri::command]
async fn buscar_ao_vivo(st: State<'_, Estado>, rota: String, canal: Channel<Value>) -> Result<(), String> {
    if !rota.starts_with("/v1/busca/ao-vivo?") {
        return Err("rota recusada".into());
    }
    let minha = st.geracao.fetch_add(1, Ordering::SeqCst) + 1;
    let r = pedido(&st, "GET", &rota, Vec::new(), None).await?;
    if !r.status().is_success() {
        let v = resposta_json(r).await?;
        let msg = v["dados"]["erro"].as_str().unwrap_or("a busca falhou").to_string();
        let _ = canal.send(json!({ "tipo": "erro", "erro": msg, "status": v["status"] }));
        return Ok(());
    }
    let mut fluxo = r.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(pedaco) = fluxo.next().await {
        if st.geracao.load(Ordering::SeqCst) != minha {
            return Ok(()); // outra busca começou: larga esta
        }
        buf.extend_from_slice(&pedaco.map_err(|e| format!("a conexão caiu: {e}"))?);
        if buf.len() > 32 * 1024 * 1024 {
            return Err("resposta grande demais".into());
        }
        while let Some(i) = buf.iter().position(|b| *b == b'\n') {
            let linha: Vec<u8> = buf.drain(..=i).collect();
            if let Ok(v) = serde_json::from_slice::<Value>(&linha[..linha.len() - 1]) {
                if canal.send(v).is_err() {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

#[tauri::command]
fn cancelar_busca(st: State<'_, Estado>) {
    st.geracao.fetch_add(1, Ordering::SeqCst);
}

/// Envia um arquivo .torrent escolhido no celular; o PC abre como prévia.
#[tauri::command]
async fn enviar_torrent(st: State<'_, Estado>, dados: String) -> Result<Value, String> {
    let bytes = de_b64(&dados)?;
    if bytes.is_empty() || bytes.len() > 8 * 1024 * 1024 {
        return Err("arquivo vazio ou grande demais para um .torrent".into());
    }
    resposta_json(pedido(&st, "POST", "/v1/torrent", bytes, Some("application/x-bittorrent")).await?).await
}

/// Porta que o PC publica no Wi-Fi de casa (`PORTA_LAN` no .env do PC).
const PORTA_LAN: u16 = 8798;

/// IP do celular na rede de casa. O socket UDP "conectado" só escolhe a rota:
/// não sai pacote nenhum.
fn ip_local() -> Option<std::net::Ipv4Addr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(v) if v.is_private() => Some(v),
        _ => None,
    }
}

/// Procura o PC do garimpo no Wi-Fi: pergunta /saude em toda a /24 do celular.
/// Leva uns 2 s; devolve os endereços que responderam como o garimpo.
#[tauri::command]
async fn descobrir() -> Result<Vec<String>, String> {
    let ip = ip_local().ok_or("o celular não está numa rede de casa (Wi-Fi)")?;
    let o = ip.octets();
    let cliente = reqwest::Client::builder()
        .connect_timeout(Duration::from_millis(500))
        .timeout(Duration::from_millis(1200))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let alvos: Vec<String> = (1..=254u8)
        .filter(|i| *i != o[3])
        .map(|i| format!("http://{}.{}.{}.{}:{PORTA_LAN}", o[0], o[1], o[2], i))
        .collect();
    let achados: Vec<String> = futures_util::stream::iter(alvos)
        .map(|base| {
            let c = cliente.clone();
            async move {
                let r = c.get(format!("{base}/saude")).send().await.ok()?;
                let v: Value = r.json().await.ok()?;
                (v["servico"] == "garimpo").then_some(base)
            }
        })
        .buffer_unordered(48)
        .filter_map(|x| async move { x })
        .collect()
        .await;
    Ok(achados)
}

/// O PC mudou de IP (o roteador deu outro): grava o endereço novo, se ele responder como o garimpo.
#[tauri::command]
async fn trocar_endereco(st: State<'_, Estado>, endereco: String) -> Result<(), String> {
    let base = validar_endereco(&endereco)?;
    let v: Value = st
        .http
        .get(format!("{base}/saude"))
        .timeout(Duration::from_secs(4))
        .send()
        .await
        .map_err(|e| format!("não alcancei o PC: {e}"))?
        .json()
        .await
        .map_err(|_| "o endereço respondeu, mas não é o garimpo".to_string())?;
    if v["servico"] != "garimpo" {
        return Err("o endereço respondeu, mas não é o garimpo".into());
    }
    let mut guarda = st.cfg.lock().unwrap();
    let cfg = guarda.as_mut().ok_or("app não pareado")?;
    cfg.usar(base);
    salvar(&st.arquivo, Some(cfg))
}

/// Guarda os outros endereços que o PC informa (o nome no Tailscale), para
/// usar quando o do Wi-Fi não responder. Só aceita endereço de casa ou da tailnet.
#[tauri::command]
fn lembrar_enderecos(st: State<'_, Estado>, lista: Vec<String>) -> Result<(), String> {
    let mut guarda = st.cfg.lock().unwrap();
    let cfg = guarda.as_mut().ok_or("app não pareado")?;
    let mut mudou = false;
    for e in lista.iter().take(4) {
        if let Ok(base) = validar_endereco(e) {
            mudou |= cfg.guardar_reserva(&base);
        }
    }
    if mudou { salvar(&st.arquivo, Some(cfg)) } else { Ok(()) }
}

/// Responde como o garimpo?
async fn e_o_garimpo(cliente: &reqwest::Client, base: &str) -> bool {
    match cliente.get(format!("{base}/saude")).timeout(Duration::from_secs(4)).send().await {
        Ok(r) => r.json::<Value>().await.is_ok_and(|v| v["servico"] == "garimpo"),
        Err(_) => false,
    }
}

/// O endereço atual não respondeu: tenta os guardados (primeiro o Tailscale,
/// que já confere quem é o PC) e depois procura no Wi-Fi. Devolve o que passou a valer.
#[tauri::command]
async fn reconectar(st: State<'_, Estado>) -> Result<Option<String>, String> {
    let (atual, mut candidatos) = {
        let g = st.cfg.lock().unwrap();
        let c = g.as_ref().ok_or("app não pareado")?;
        (c.endereco.clone(), c.reservas.clone())
    };
    // Endereços que vêm de fábrica no APK (GARIMPO_ENDERECOS_FIXOS na hora de compilar),
    // como o cli-bootstrap faz: o APK pessoal já sai sabendo o PC no Tailscale.
    for f in option_env!("GARIMPO_ENDERECOS_FIXOS").unwrap_or("").split(',') {
        if let Ok(base) = validar_endereco(f) {
            if !candidatos.contains(&base) {
                candidatos.push(base);
            }
        }
    }
    candidatos.sort_by_key(|c| !c.contains(".ts.net") && !c.contains("://100."));
    for c in candidatos.iter().filter(|c| **c != atual) {
        if e_o_garimpo(&st.http, c).await {
            return usar_endereco(&st, c.clone()).map(Some);
        }
    }
    if let Ok(achados) = descobrir().await {
        if let Some(c) = achados.into_iter().find(|c| *c != atual) {
            return usar_endereco(&st, c).map(Some);
        }
    }
    Ok(None)
}

fn usar_endereco(st: &Estado, base: String) -> Result<String, String> {
    let mut guarda = st.cfg.lock().unwrap();
    let cfg = guarda.as_mut().ok_or("app não pareado")?;
    cfg.usar(base.clone());
    salvar(&st.arquivo, Some(cfg))?;
    Ok(base)
}

/// Abre um arquivo da pasta final no app do celular que souber tocar o tipo
/// (vídeo vai em streaming, pela ponte). Devolve o link local.
#[tauri::command]
async fn abrir_arquivo(app: tauri::AppHandle, destino: String, caminho: String, nome: String) -> Result<String, String> {
    if destino.is_empty() || destino.len() > 64 || caminho.is_empty() || caminho.len() > 4096 || nome.len() > 1024 {
        return Err("pedido inválido".into());
    }
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>().replace('*', "%2A");
    let rota = format!("/v1/pasta/arquivo?destino={}&caminho={}", enc(&destino), enc(&caminho));
    validar_rota(&rota)?;
    let ponte = app.state::<ponte::Ponte>();
    let token = ponte.registrar(rota)?;
    // O nome no fim do link é só para o player mostrar o título e reconhecer a extensão.
    let url = format!("http://127.0.0.1:{}/{}/{}", ponte.porta, token, enc(&nome).replace('+', "%20"));
    #[cfg(target_os = "android")]
    {
        let h = app.state::<ChaveAndroid>().0.clone();
        let args = json!({ "url": url, "tipo": tipo_mime(&nome) });
        tauri::async_runtime::spawn_blocking(move || h.run_mobile_plugin::<Value>("abrir", args))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
    }
    #[cfg(not(target_os = "android"))]
    let _ = tipo_mime(&nome);
    Ok(url)
}

fn plugin_chave() -> tauri::plugin::TauriPlugin<tauri::Wry> {
    tauri::plugin::Builder::new("chave")
        .setup(|_app, _api| {
            #[cfg(target_os = "android")]
            {
                let h = _api.register_android_plugin("dev.brendow.garimpo", "ChavePlugin")?;
                _app.manage(ChaveAndroid(h));
            }
            Ok(())
        })
        .build()
}

#[cfg(target_os = "android")]
struct ChaveAndroid(tauri::plugin::PluginHandle<tauri::Wry>);

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(plugin_chave())
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            let arquivo = dir.join("garimpo.json");
            let cfg = std::fs::read(&arquivo).ok().and_then(|b| serde_json::from_slice::<Config>(&b).ok());
            #[cfg(target_os = "android")]
            let cofre = match app.try_state::<ChaveAndroid>() {
                Some(c) => Cofre::Android(c.0.clone()),
                None => Cofre::Software(dir.join("chave.bin")),
            };
            #[cfg(not(target_os = "android"))]
            let cofre = Cofre::Software(dir.join("chave.bin"));
            let http = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(6))
                .timeout(Duration::from_secs(120))
                .pool_idle_timeout(Duration::from_secs(60))
                .redirect(reqwest::redirect::Policy::none())
                .build()?;
            let http_fluxo = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(6))
                .read_timeout(Duration::from_secs(60))
                .redirect(reqwest::redirect::Policy::none())
                .build()?;
            app.manage(Estado { http, http_fluxo, cfg: Mutex::new(cfg), arquivo, cofre, geracao: AtomicU64::new(0) });
            ponte::iniciar(app.handle().clone())?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            configuracao,
            sondar,
            parear,
            esquecer,
            chamar,
            buscar_ao_vivo,
            cancelar_busca,
            enviar_torrent,
            abrir_arquivo,
            descobrir,
            trocar_endereco,
            lembrar_enderecos,
            reconectar
        ])
        .run(tauri::generate_context!())
        .expect("erro ao iniciar o garimpo");
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn troca_guarda_o_endereco_antigo() {
        let mut c = Config { endereco: "http://192.168.3.134:8798".into(), aparelho: "c".into(), id: "1".into(), tipo: "t".into(), reservas: vec![] };
        assert!(c.guardar_reserva("http://pc.tail0.ts.net:8797"));
        assert!(!c.guardar_reserva("http://pc.tail0.ts.net:8797"));
        c.usar("http://pc.tail0.ts.net:8797".into());
        assert_eq!(c.endereco, "http://pc.tail0.ts.net:8797");
        assert_eq!(c.reservas, vec!["http://192.168.3.134:8798".to_string()]);
        let velho: Config = serde_json::from_str(r#"{"endereco":"http://192.168.3.134:8798","aparelho":"c","id":"1","tipo":"t"}"#).unwrap();
        assert!(velho.reservas.is_empty());
    }

    #[test]
    fn so_tailnet() {
        assert_eq!(validar_endereco("maquina.tail0000.ts.net:8797").unwrap(), "http://maquina.tail0000.ts.net:8797");
        assert!(validar_endereco("http://100.120.192.104:8797").is_ok());
        assert!(validar_endereco("http://192.168.0.10:8798").is_ok());
        assert!(validar_endereco("http://8.8.8.8:8798").is_err());
        assert!(validar_endereco("http://exemplo.com").is_err());
        assert!(validar_endereco("http://x.ts.net/v1/algo").is_err());
        assert!(validar_rota("/v1/busca/ao-vivo?q=duna+2024&categoria=filmes").is_ok());
        assert!(validar_rota("/v1/../saude").is_err());
        assert!(validar_rota("http://outro/v1/x").is_err());
    }

    #[test]
    fn chave_de_software_assina() {
        let dir = std::env::temp_dir().join(format!("garimpo-teste-{}", agora()));
        let cofre = Cofre::Software(dir.join("chave.bin"));
        let (chave, tipo) = tauri::async_runtime::block_on(cofre.chave_publica()).unwrap();
        assert_eq!(tipo, "software");
        let sig = tauri::async_runtime::block_on(cofre.assinar(b"ola")).unwrap();
        use p256::ecdsa::signature::Verifier;
        use p256::pkcs8::DecodePublicKey;
        let vk = p256::ecdsa::VerifyingKey::from_public_key_der(&de_b64(&chave).unwrap()).unwrap();
        let s = p256::ecdsa::Signature::from_der(&sig).unwrap();
        assert!(vk.verify(b"ola", &s).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

}
