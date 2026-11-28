//! Confere o conteúdo real do arquivo, sem confiar na extensão.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use garimpo_comum::risco::{Categoria, Nivel};

pub struct Sonda {
    pub tipo_real: Option<String>,
    pub problemas: Vec<(Nivel, String)>,
    /// A mídia abriu no ffprobe com a trilha esperada.
    pub midia_ok: bool,
}

const CABECA: usize = 64 * 1024;

pub fn ler_cabeca(caminho: &Path) -> std::io::Result<Vec<u8>> {
    let mut f = File::open(caminho)?;
    let mut buf = vec![0u8; CABECA];
    let mut lidos = 0;
    while lidos < CABECA {
        let n = f.read(&mut buf[lidos..])?;
        if n == 0 {
            break;
        }
        lidos += n;
    }
    buf.truncate(lidos);
    Ok(buf)
}

/// Assinaturas de formatos que executam algo. Independe do `infer`.
fn executavel_por_bytes(c: &[u8]) -> Option<&'static str> {
    let comeca = |p: &[u8]| c.starts_with(p);
    if comeca(b"MZ") {
        return Some("executável do Windows (PE)");
    }
    if comeca(b"\x7fELF") {
        return Some("executável Linux (ELF)");
    }
    if comeca(&[0xfe, 0xed, 0xfa, 0xce])
        || comeca(&[0xfe, 0xed, 0xfa, 0xcf])
        || comeca(&[0xce, 0xfa, 0xed, 0xfe])
        || comeca(&[0xcf, 0xfa, 0xed, 0xfe])
    {
        return Some("executável macOS (Mach-O)");
    }
    if comeca(&[0xca, 0xfe, 0xba, 0xbe]) {
        return Some("executável Java ou macOS universal");
    }
    if comeca(b"dex\n") {
        return Some("código Android (DEX)");
    }
    if comeca(b"\0asm") {
        return Some("WebAssembly");
    }
    if comeca(&[0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0]) {
        return Some("atalho do Windows (LNK)");
    }
    if comeca(b"#!") {
        return Some("script com interpretador (#!)");
    }
    if comeca(b"ITSF") {
        return Some("ajuda compilada (CHM)");
    }
    let inicio = String::from_utf8_lossy(&c[..c.len().min(512)]).to_lowercase();
    if inicio.contains("<hta:application") {
        return Some("aplicativo HTML (HTA)");
    }
    if inicio.trim_start().starts_with("[internetshortcut]") || inicio.contains("[.shellclassinfo]") {
        return Some("atalho de internet ou de pasta");
    }
    if inicio.trim_start().starts_with("@echo off") || inicio.contains("powershell -") {
        return Some("script de linha de comando");
    }
    None
}

fn parece_texto(c: &[u8]) -> bool {
    if c.is_empty() {
        return true;
    }
    if c.contains(&0) {
        // UTF-16 com BOM é texto legítimo em legendas antigas.
        return c.starts_with(&[0xff, 0xfe]) || c.starts_with(&[0xfe, 0xff]);
    }
    let controle = c
        .iter()
        .filter(|b| **b < 0x20 && !matches!(**b, b'\n' | b'\r' | b'\t' | 0x0c | 0x1b))
        .count();
    controle * 100 <= c.len()
}

fn tem_html_ativo(c: &[u8]) -> bool {
    let t = String::from_utf8_lossy(c).to_lowercase();
    ["<script", "javascript:", "<iframe", "<object", "<embed", "onerror=", "onload="]
        .iter()
        .any(|p| t.contains(p))
}

pub fn sondar(caminho: &Path, categoria: Categoria, ext: &str, ffprobe: &str) -> Sonda {
    let mut s = Sonda { tipo_real: None, problemas: Vec::new(), midia_ok: false };
    let cabeca = match ler_cabeca(caminho) {
        Ok(c) => c,
        Err(e) => {
            s.problemas.push((Nivel::Revisao, format!("não deu para ler o arquivo: {e}")));
            return s;
        }
    };
    let tipo = infer::get(&cabeca);
    s.tipo_real = tipo.map(|t| t.mime_type().to_string());
    let familia = tipo.map(|t| t.matcher_type());

    if let Some(exe) = executavel_por_bytes(&cabeca) {
        s.tipo_real = Some(exe.to_string());
        if !categoria.perigosa() {
            s.problemas.push((Nivel::Bloqueado, format!("o conteúdo é {exe}, disfarçado de {}", categoria.rotulo())));
        }
        return s;
    }
    if matches!(familia, Some(infer::MatcherType::App)) && !categoria.perigosa() {
        s.problemas.push((Nivel::Bloqueado, format!("o conteúdo é programa ({}), disfarçado de {}", s.tipo_real.clone().unwrap_or_default(), categoria.rotulo())));
        return s;
    }

    use infer::MatcherType as M;
    match categoria {
        Categoria::Video | Categoria::Audio => {
            let sem_assinatura_ok = matches!(ext, "ts" | "m2ts" | "mts" | "vob" | "mpg" | "mpeg" | "aac" | "mp3" | "dsf" | "wv" | "ape");
            match familia {
                Some(M::Video) | Some(M::Audio) => {}
                None if sem_assinatura_ok => {}
                None => s.problemas.push((Nivel::Revisao, "conteúdo sem assinatura de mídia conhecida".into())),
                Some(_) => {
                    s.problemas.push((Nivel::Bloqueado, format!(
                        "o conteúdo real é {}, não {}",
                        s.tipo_real.clone().unwrap_or_default(),
                        categoria.rotulo()
                    )));
                    return s;
                }
            }
            match ffprobe_ok(caminho, categoria, ffprobe) {
                Ok(()) => s.midia_ok = true,
                Err(motivo) => s.problemas.push((Nivel::Revisao, motivo)),
            }
        }
        Categoria::Imagem => match familia {
            Some(M::Image) => {}
            Some(M::Archive) | Some(M::Doc) => s.problemas.push((Nivel::Bloqueado, format!(
                "o conteúdo real é {}, não imagem",
                s.tipo_real.clone().unwrap_or_default()
            ))),
            _ => s.problemas.push((Nivel::Revisao, "não tem assinatura de imagem".into())),
        },
        Categoria::Legenda | Categoria::Texto => {
            let binario_aceito = match ext {
                "sup" => cabeca.starts_with(b"PG"),
                "sub" => cabeca.starts_with(&[0, 0, 1, 0xba]),
                _ => false,
            };
            if !binario_aceito {
                if !parece_texto(&cabeca) {
                    s.problemas.push((Nivel::Bloqueado, format!(
                        "deveria ser texto, mas o conteúdo é binário{}",
                        s.tipo_real.as_ref().map(|t| format!(" ({t})")).unwrap_or_default()
                    )));
                } else if tem_html_ativo(&cabeca) {
                    s.problemas.push((Nivel::Revisao, "texto com HTML ou script embutido".into()));
                }
            }
        }
        Categoria::Pdf => {
            if !cabeca[..cabeca.len().min(1024)].windows(5).any(|w| w == b"%PDF-") {
                s.problemas.push((Nivel::Bloqueado, "não é PDF de verdade".into()));
            } else {
                for p in pdf_ativo(caminho) {
                    s.problemas.push((Nivel::Revisao, p));
                }
            }
        }
        Categoria::Ebook => {
            let ok = match ext {
                "epub" => cabeca.starts_with(b"PK") && cabeca.windows(20).take(200).any(|w| w == b"application/epub+zip"),
                "mobi" | "azw3" => cabeca.len() > 68 && &cabeca[60..68] == b"BOOKMOBI",
                "djvu" => cabeca.starts_with(b"AT&TFORM"),
                "fb2" => parece_texto(&cabeca) && !tem_html_ativo(&cabeca),
                _ => false,
            };
            if !ok {
                s.problemas.push((Nivel::Revisao, "o conteúdo não confere com o formato de livro".into()));
            }
        }
        _ => {}
    }
    s
}

/// Procura no PDF marcas de conteúdo que executa ou abre algo.
fn pdf_ativo(caminho: &Path) -> Vec<String> {
    const MARCAS: &[(&[u8], &str)] = &[
        (b"/JavaScript", "PDF com JavaScript"),
        (b"/JS", "PDF com JavaScript"),
        (b"/Launch", "PDF que tenta abrir outro programa"),
        (b"/EmbeddedFile", "PDF com arquivo embutido"),
        (b"/OpenAction", "PDF com ação automática ao abrir"),
        (b"/AA", "PDF com ação automática"),
        (b"/RichMedia", "PDF com mídia ativa (Flash)"),
        (b"/XFA", "PDF com formulário XFA"),
        (b"/Encrypt", "PDF criptografado: não dá para conferir o conteúdo"),
        (b"/ObjStm", "PDF com objetos comprimidos: parte do conteúdo não foi conferida"),
    ];
    const LIMITE: u64 = 300 * 1024 * 1024;
    let mut achados: Vec<String> = Vec::new();
    let Ok(f) = File::open(caminho) else { return vec!["não deu para ler o PDF".into()] };
    let tamanho = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut r = BufReader::with_capacity(1 << 20, f.take(LIMITE));
    let mut janela: Vec<u8> = Vec::new();
    let mut bloco = vec![0u8; 1 << 20];
    loop {
        let n = match r.read(&mut bloco) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        let inicio = janela.len().saturating_sub(16);
        janela.drain(..inicio);
        janela.extend_from_slice(&bloco[..n]);
        for (marca, texto) in MARCAS {
            if !achados.iter().any(|a| a == texto) && janela.windows(marca.len()).any(|w| w == *marca) {
                // "/JS" dentro de "/JSxxx" não interessa; "/AA" idem.
                achados.push(texto.to_string());
            }
        }
    }
    // Ação ao abrir (ex.: abrir na página 1) e objetos comprimidos são comuns
    // em PDF legítimo; só contam junto com algo que executa ou embute.
    let fracas = ["ação automática", "objetos comprimidos"];
    let tem_forte = achados.iter().any(|a| !fracas.iter().any(|f| a.contains(f)));
    if !tem_forte {
        achados.clear();
    }
    if tamanho > LIMITE {
        achados.push("PDF grande demais: só o começo foi conferido".into());
    }
    achados.dedup();
    achados
}

/// Demuxers aceitos pelo ffprobe e pelo teste de decodificação.
pub(crate) const DEMUXERS: &str = "matroska,webm,mov,mp4,m4a,avi,mpegts,mpeg,mpegvideo,flv,asf,ogg,mp3,flac,wav,aac,ape,aiff,wv,dsf,h264,hevc,m4v,vob";

fn ffprobe_ok(caminho: &Path, categoria: Categoria, ffprobe: &str) -> Result<(), String> {
    let mut cmd = Command::new(ffprobe);
    cmd.args([
            "-v", "error", "-hide_banner",
            "-protocol_whitelist", "file",
            "-format_whitelist", DEMUXERS,
            "-show_entries", "format=format_name,duration:stream=codec_type",
            "-of", "json",
        ])
        .arg(caminho)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    crate::decodifica::endurecer(&mut cmd);
    let mut filho = cmd.spawn().map_err(|e| format!("ffprobe não rodou: {e}"))?;

    let prazo = Instant::now() + Duration::from_secs(90);
    loop {
        match filho.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() > prazo => {
                let _ = filho.kill();
                let _ = filho.wait();
                return Err("a leitura da mídia travou (possível arquivo malformado)".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(format!("ffprobe falhou: {e}")),
        }
    }
    let mut saida = String::new();
    if let Some(mut out) = filho.stdout.take() {
        let _ = out.by_ref().take(1 << 20).read_to_string(&mut saida);
    }
    let status = filho.wait().map_err(|e| e.to_string())?;
    if !status.success() {
        return Err("não abriu como mídia (formato desconhecido ou corrompido)".into());
    }
    let v: serde_json::Value = serde_json::from_str(&saida).map_err(|_| "resposta estranha do ffprobe".to_string())?;
    let trilhas: Vec<&str> = v["streams"]
        .as_array()
        .map(|a| a.iter().filter_map(|s| s["codec_type"].as_str()).collect())
        .unwrap_or_default();
    let precisa = if categoria == Categoria::Video { "video" } else { "audio" };
    if !trilhas.contains(&precisa) {
        return Err(format!("não tem trilha de {}", if precisa == "video" { "vídeo" } else { "áudio" }));
    }
    let duracao: f64 = v["format"]["duration"].as_str().and_then(|d| d.parse().ok()).unwrap_or(0.0);
    if duracao <= 0.5 && categoria == Categoria::Video {
        return Err("vídeo sem duração".into());
    }
    Ok(())
}
