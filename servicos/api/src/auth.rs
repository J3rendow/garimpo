//! Autenticação por aparelho: cada pedido vem assinado pela chave do celular.
//!
//! A chave privada (P-256) é gerada dentro do hardware de segurança do Android
//! (AndroidKeyStore) e não sai de lá; o servidor guarda só a chave pública.
//! Cada pedido assina método, caminho com a consulta, hora, um número único e
//! o SHA-256 do corpo. Pedido copiado, alterado, atrasado ou repetido é recusado.
//! Não existe senha nem token que possa vazar de um log ou de um print.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};

use crate::Estado;

pub const VERSAO: &str = "GARIMPO-1";
const JANELA_S: i64 = 90;

/// Nome do aparelho autenticado, para a trilha de auditoria.
#[derive(Clone)]
pub struct Aparelho(pub String);

/// Texto que o aparelho assina em cada pedido.
pub fn mensagem(metodo: &str, caminho: &str, ts: i64, nonce: &str, corpo: &[u8]) -> String {
    format!("{VERSAO}\n{metodo}\n{caminho}\n{ts}\n{nonce}\n{}", hex::encode(Sha256::digest(corpo)))
}

/// Texto assinado no pareamento: prova que o celular tem a chave privada.
pub fn mensagem_pareamento(codigo: &str, chave_b64: &str) -> String {
    format!("{VERSAO}\nPAREAR\n{codigo}\n{chave_b64}")
}

pub fn b64(texto: &str) -> Option<Vec<u8>> {
    let t = texto.trim();
    base64::engine::general_purpose::STANDARD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t))
        .ok()
}

/// Chave pública em SubjectPublicKeyInfo (Android, Node) ou ponto SEC1 (65 bytes).
pub fn ler_chave(bytes: &[u8]) -> Option<VerifyingKey> {
    VerifyingKey::from_public_key_der(bytes).ok().or_else(|| VerifyingKey::from_sec1_bytes(bytes).ok())
}

/// Assinatura em DER (Android) ou r||s de 64 bytes.
pub fn ler_assinatura(bytes: &[u8]) -> Option<Signature> {
    let s = if bytes.len() == 64 { Signature::from_slice(bytes).ok()? } else { Signature::from_der(bytes).ok()? };
    Some(s.normalize_s())
}

pub fn confere(chave: &VerifyingKey, mensagem: &str, assinatura: &[u8]) -> bool {
    ler_assinatura(assinatura).is_some_and(|s| chave.verify(mensagem.as_bytes(), &s).is_ok())
}

struct Ativo {
    nome: String,
    chave: VerifyingKey,
}

pub struct Aparelhos {
    cache: Mutex<(i64, HashMap<String, Ativo>)>,
    vistos: Mutex<HashMap<String, i64>>,
}

impl Aparelhos {
    pub fn new() -> Self {
        Self { cache: Mutex::new((0, HashMap::new())), vistos: Mutex::new(HashMap::new()) }
    }

    /// Revogação no PC vale em até 5 s.
    fn buscar(&self, st: &Estado, id: &str) -> Option<(String, VerifyingKey)> {
        let agora = garimpo_comum::tipos::agora();
        let mut c = self.cache.lock().unwrap();
        if agora - c.0 > 5 {
            let mut novo = HashMap::new();
            for (id, nome, chave) in st.db.aparelhos_ativos().unwrap_or_default() {
                if let Some(vk) = ler_chave(&chave) {
                    novo.insert(id, Ativo { nome, chave: vk });
                }
            }
            *c = (agora, novo);
        }
        c.1.get(id).map(|a| (a.nome.clone(), a.chave))
    }

    /// Número único por aparelho dentro da janela de tempo.
    fn primeira_vez(&self, id: &str, nonce: &str, agora: i64) -> bool {
        let mut v = self.vistos.lock().unwrap();
        if v.len() > 20_000 {
            v.retain(|_, t| agora - *t <= JANELA_S * 2);
        }
        let k = format!("{id}:{nonce}");
        if v.contains_key(&k) {
            return false;
        }
        v.insert(k, agora);
        true
    }

    pub fn esquecer_cache(&self) {
        self.cache.lock().unwrap().0 = 0;
    }
}

fn recusar(motivo: &'static str) -> Response {
    (StatusCode::UNAUTHORIZED, axum::Json(serde_json::json!({ "erro": motivo }))).into_response()
}

pub async fn exigir_assinatura(State(st): State<Estado>, req: Request, next: Next) -> Response {
    // Copia os cabeçalhos antes de qualquer await: a requisição não pode ficar emprestada.
    let cabecalhos = {
        let cab = |n: &str| req.headers().get(n).and_then(|v| v.to_str().ok()).map(str::to_string);
        (cab("x-garimpo-aparelho"), cab("x-garimpo-ts"), cab("x-garimpo-nonce"), cab("x-garimpo-assinatura"))
    };
    let (Some(id), Some(ts), Some(nonce), Some(assinatura)) = cabecalhos else {
        tokio::time::sleep(Duration::from_millis(800)).await;
        return recusar("pedido sem assinatura do aparelho");
    };
    let agora = garimpo_comum::tipos::agora();
    let ts: i64 = ts.parse().unwrap_or(0);
    if (agora - ts).abs() > JANELA_S {
        return recusar("relógio do celular fora de hora, ou pedido repetido");
    }
    if nonce.len() < 16 || nonce.len() > 64 || !nonce.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return recusar("pedido malformado");
    }
    let Some((nome, chave)) = st.aparelhos.buscar(&st, &id) else {
        tracing::warn!("aparelho desconhecido ou revogado");
        tokio::time::sleep(Duration::from_millis(800)).await;
        return recusar("aparelho não pareado ou revogado");
    };

    let caminho = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
    let metodo = req.method().as_str().to_string();
    let limite = if req.uri().path() == "/v1/torrent" { 10 * 1024 * 1024 } else { 64 * 1024 };
    let (partes, corpo) = req.into_parts();
    let Ok(bytes) = axum::body::to_bytes(corpo, limite).await else {
        return (StatusCode::PAYLOAD_TOO_LARGE, axum::Json(serde_json::json!({ "erro": "pedido grande demais" }))).into_response();
    };
    let Some(sig) = b64(&assinatura) else { return recusar("assinatura ilegível") };
    if !confere(&chave, &mensagem(&metodo, &caminho, ts, &nonce, &bytes), &sig) {
        tracing::warn!(aparelho = nome, "assinatura não confere");
        tokio::time::sleep(Duration::from_millis(800)).await;
        return recusar("assinatura não confere");
    }
    if !st.aparelhos.primeira_vez(&id, &nonce, agora) {
        tracing::warn!(aparelho = nome, "pedido repetido");
        return recusar("pedido repetido");
    }
    st.db.tocar_aparelho(&id, agora);
    let mut req = Request::from_parts(partes, Body::from(bytes));
    req.extensions_mut().insert(Aparelho(nome));
    next.run(req).await
}

#[cfg(test)]
mod testes {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::EncodePublicKey;

    #[test]
    fn assina_e_confere() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let vk = VerifyingKey::from(&sk);
        let der = vk.to_public_key_der().unwrap();
        let chave = ler_chave(der.as_bytes()).unwrap();
        let m = mensagem("GET", "/v1/estado", 1_700_000_000, "abcdefghijklmnop", b"");
        let s: Signature = sk.sign(m.as_bytes());
        assert!(confere(&chave, &m, s.to_der().as_bytes()));
        assert!(confere(&chave, &m, &s.to_bytes()));
        let outra = mensagem("GET", "/v1/estado?x=1", 1_700_000_000, "abcdefghijklmnop", b"");
        assert!(!confere(&chave, &outra, s.to_der().as_bytes()));
    }
}
