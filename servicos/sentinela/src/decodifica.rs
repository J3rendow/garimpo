//! Teste de decodificação: o ffmpeg decodifica de verdade os primeiros 20 s da
//! mídia que já passou pelo ffprobe. Arquivo feito para explorar player costuma
//! derrubar o decodificador; aqui ele cai sem rede e sem poder gravar arquivo.

use std::io::Read;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use garimpo_comum::nomes;
use garimpo_comum::risco::Nivel;
use tracing::info;

use crate::sonda::DEMUXERS;

const PRAZO: Duration = Duration::from_secs(120);
/// Do stderr só o começo fica guardado; o resto é lido e descartado.
const MAX_SAIDA: usize = 64 * 1024;

/// Limites aplicados no processo filho antes do exec: sem arquivo de core e sem
/// poder gravar conteúdo em arquivo comum (o ffmpeg e o ffprobe só escrevem no
/// stdout e no stderr).
pub fn endurecer(cmd: &mut Command) {
    // SAFETY: o fecho roda entre o fork e o exec e só chama setrlimit, que não
    // aloca nem trava nada.
    unsafe {
        cmd.pre_exec(|| {
            let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            libc::setrlimit(libc::RLIMIT_CORE, &zero);
            libc::setrlimit(libc::RLIMIT_FSIZE, &zero);
            Ok(())
        });
    }
}

/// `None` quando a mídia decodificou sem erro; senão, o nível e o motivo.
pub fn testar(caminho: &Path, ffmpeg: &str) -> Option<(Nivel, String)> {
    testar_com_prazo(caminho, ffmpeg, PRAZO)
}

enum Fim {
    Terminou(ExitStatus),
    Travou,
    Falhou(String),
}

fn testar_com_prazo(caminho: &Path, ffmpeg: &str, prazo: Duration) -> Option<(Nivel, String)> {
    let mut cmd = Command::new(ffmpeg);
    cmd.args(["-nostdin", "-hide_banner", "-v", "error", "-threads", "1"])
        .args(["-protocol_whitelist", "file", "-format_whitelist", DEMUXERS, "-t", "20", "-i"])
        .arg(caminho)
        .args(["-f", "null", "-"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    endurecer(&mut cmd);
    let mut filho = match cmd.spawn() {
        Ok(f) => f,
        Err(e) => return Some((Nivel::Revisao, format!("não deu para testar a decodificação: {e}"))),
    };

    // O stderr é lido o tempo todo: erro em excesso não enche o cano nem trava o ffmpeg.
    let leitor = filho.stderr.take().map(|mut saida| {
        std::thread::spawn(move || {
            let mut guardado = Vec::new();
            let mut bloco = [0u8; 8192];
            while let Ok(n) = saida.read(&mut bloco) {
                if n == 0 {
                    break;
                }
                let cabe = MAX_SAIDA.saturating_sub(guardado.len()).min(n);
                guardado.extend_from_slice(&bloco[..cabe]);
            }
            guardado
        })
    });

    let limite = Instant::now() + prazo;
    let fim = loop {
        match filho.try_wait() {
            Ok(Some(status)) => break Fim::Terminou(status),
            Ok(None) if Instant::now() < limite => std::thread::sleep(Duration::from_millis(100)),
            Ok(None) => {
                let _ = filho.kill();
                let _ = filho.wait();
                break Fim::Travou;
            }
            Err(e) => {
                let _ = filho.kill();
                let _ = filho.wait();
                break Fim::Falhou(e.to_string());
            }
        }
    };
    let saida = leitor.and_then(|t| t.join().ok()).unwrap_or_default();
    avaliar(fim, &saida, prazo)
}

fn avaliar(fim: Fim, saida: &[u8], prazo: Duration) -> Option<(Nivel, String)> {
    let status = match fim {
        Fim::Terminou(s) => s,
        Fim::Travou => {
            return Some((Nivel::Revisao, format!("a decodificação da mídia travou ou passou de {} s", prazo.as_secs())))
        }
        Fim::Falhou(e) => return Some((Nivel::Revisao, format!("não deu para acompanhar a decodificação: {e}"))),
    };
    if let Some(sinal) = status.signal() {
        return Some(match sinal_de_queda(sinal) {
            Some(nome) => (
                Nivel::Bloqueado,
                format!("o decodificador caiu ao ler o arquivo: indício de arquivo feito para explorar players ({nome})"),
            ),
            None => (Nivel::Revisao, format!("o decodificador foi interrompido pelo sinal {sinal}")),
        });
    }
    if status.success() {
        return None;
    }
    let primeira = String::from_utf8_lossy(saida)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| nomes::limpar_texto(l, 200).texto);
    match primeira {
        Some(linha) => {
            // A mensagem do ffmpeg pode trazer texto do arquivo: fica só no log, limpa.
            info!("ffmpeg terminou com erro: {linha}");
            Some((Nivel::Revisao, "erros ao decodificar a mídia".into()))
        }
        None => Some((
            Nivel::Revisao,
            format!("o decodificador terminou com erro (código {})", status.code().unwrap_or(-1)),
        )),
    }
}

/// Sinais de queda: acesso inválido à memória, abort, instrução ilegal, conta impossível.
fn sinal_de_queda(sinal: i32) -> Option<&'static str> {
    match sinal {
        libc::SIGSEGV => Some("SIGSEGV"),
        libc::SIGABRT => Some("SIGABRT"),
        libc::SIGBUS => Some("SIGBUS"),
        libc::SIGILL => Some("SIGILL"),
        libc::SIGFPE => Some("SIGFPE"),
        _ => None,
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// Troca o ffmpeg por um script que imita cada desfecho.
    fn falso_ffmpeg(pasta: &Path, nome: &str, corpo: &str) -> PathBuf {
        let caminho = pasta.join(nome);
        std::fs::write(&caminho, format!("#!/bin/sh\n{corpo}\n")).unwrap();
        std::fs::set_permissions(&caminho, std::fs::Permissions::from_mode(0o755)).unwrap();
        caminho
    }

    #[test]
    fn desfechos_do_decodificador() {
        let mut b = [0u8; 6];
        getrandom::getrandom(&mut b).unwrap();
        let pasta = std::env::temp_dir().join(format!("garimpo-teste-ffmpeg-{}", hex::encode(b)));
        std::fs::create_dir_all(&pasta).unwrap();
        let midia = pasta.join("0.bin");
        std::fs::write(&midia, b"qualquer coisa").unwrap();

        // Todos os scripts são gravados e fechados antes do primeiro exec.
        let ok = falso_ffmpeg(&pasta, "ok", "echo 'aviso qualquer' >&2\nexit 0");
        let caiu = falso_ffmpeg(&pasta, "caiu", "kill -11 $$");
        let abortou = falso_ffmpeg(&pasta, "abortou", "kill -6 $$");
        let erro = falso_ffmpeg(&pasta, "erro", "echo '[matroska @ 0x1] Invalid data found' >&2\nexit 183");
        let mudo = falso_ffmpeg(&pasta, "mudo", "exit 1");
        let trava = falso_ffmpeg(&pasta, "trava", "exec /bin/sleep 30");
        let grava = falso_ffmpeg(&pasta, "grava", &format!("echo x > '{}/saida.txt'", pasta.display()));
        let curto = Duration::from_secs(2);

        assert_eq!(testar_com_prazo(&midia, ok.to_str().unwrap(), curto), None);

        let (n, m) = testar_com_prazo(&midia, caiu.to_str().unwrap(), curto).unwrap();
        assert_eq!(n, Nivel::Bloqueado);
        assert!(m.starts_with("o decodificador caiu ao ler o arquivo"), "{m}");
        assert!(m.contains("SIGSEGV"));
        let (n, m) = testar_com_prazo(&midia, abortou.to_str().unwrap(), curto).unwrap();
        assert_eq!(n, Nivel::Bloqueado);
        assert!(m.contains("SIGABRT"));

        assert_eq!(
            testar_com_prazo(&midia, erro.to_str().unwrap(), curto),
            Some((Nivel::Revisao, "erros ao decodificar a mídia".to_string()))
        );
        let (n, m) = testar_com_prazo(&midia, mudo.to_str().unwrap(), curto).unwrap();
        assert_eq!(n, Nivel::Revisao);
        assert!(m.contains("código 1"), "{m}");

        let inicio = Instant::now();
        let (n, m) = testar_com_prazo(&midia, trava.to_str().unwrap(), curto).unwrap();
        assert_eq!(n, Nivel::Revisao);
        assert!(m.contains("travou"), "{m}");
        assert!(inicio.elapsed() < Duration::from_secs(20));

        // Com RLIMIT_FSIZE em zero, gravar em arquivo comum falha.
        let r = testar_com_prazo(&midia, grava.to_str().unwrap(), curto);
        assert!(r.is_some(), "o filho conseguiu gravar");
        assert_eq!(std::fs::metadata(pasta.join("saida.txt")).map(|m| m.len()).unwrap_or(0), 0);

        let (n, m) = testar_com_prazo(&midia, "/nao/existe/ffmpeg", curto).unwrap();
        assert_eq!(n, Nivel::Revisao);
        assert!(m.contains("não deu para testar"));
        let _ = std::fs::remove_dir_all(&pasta);
    }
}
