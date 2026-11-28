//! Operações de arquivo que não seguem links simbólicos.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub struct Entrada {
    /// Caminho relativo com `/`, como aparece no disco.
    pub relativo: String,
    pub caminho: PathBuf,
    pub tamanho: u64,
}

pub struct Varredura {
    pub arquivos: Vec<Entrada>,
    /// Links simbólicos, dispositivos, sockets: nunca são abertos.
    pub estranhos: Vec<String>,
}

/// Lista tudo sob `raiz` sem seguir links. Limita a quantidade de itens.
pub fn varrer(raiz: &Path, limite: usize) -> Result<Varredura> {
    let meta = fs::symlink_metadata(raiz).with_context(|| format!("sem acesso a {}", raiz.display()))?;
    if !meta.is_dir() {
        bail!("{} não é uma pasta comum", raiz.display());
    }
    let mut v = Varredura { arquivos: Vec::new(), estranhos: Vec::new() };
    let mut pilha = vec![(raiz.to_path_buf(), String::new())];
    let mut vistos = 0usize;
    while let Some((dir, prefixo)) = pilha.pop() {
        for item in fs::read_dir(&dir)? {
            let item = item?;
            vistos += 1;
            if vistos > limite {
                bail!("itens demais na pasta do torrent");
            }
            let nome = item.file_name().to_string_lossy().into_owned();
            let relativo = if prefixo.is_empty() { nome.clone() } else { format!("{prefixo}/{nome}") };
            let m = fs::symlink_metadata(item.path())?;
            let ft = m.file_type();
            if ft.is_dir() {
                pilha.push((item.path(), relativo));
            } else if ft.is_file() {
                v.arquivos.push(Entrada { relativo, caminho: item.path(), tamanho: m.len() });
            } else {
                v.estranhos.push(relativo);
            }
        }
    }
    Ok(v)
}

pub fn sha256(caminho: &Path) -> Result<String> {
    let mut f = File::open(caminho)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

fn sufixo_aleatorio() -> String {
    let mut b = [0u8; 6];
    let _ = getrandom::getrandom(&mut b);
    hex::encode(b)
}

/// Copia sem seguir links, grava em nome temporário e renomeia no fim.
/// Devolve o caminho final (com " (2)" se já existia).
pub fn copiar_para(origem: &Path, destino: &Path) -> Result<PathBuf> {
    let pasta = destino.parent().context("destino sem pasta")?;
    fs::create_dir_all(pasta)?;
    let tmp = pasta.join(format!(".garimpo-{}.parcial", sufixo_aleatorio()));
    {
        let mut entrada = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(origem)
            .with_context(|| format!("abrir {}", origem.display()))?;
        let mut saida = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        std::io::copy(&mut entrada, &mut saida)?;
        saida.flush()?;
        saida.sync_all()?;
    }
    let final_ = livre(destino);
    if let Err(e) = fs::rename(&tmp, &final_) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    // Somente leitura: o arquivo liberado não deve ser alterado por engano.
    let _ = fs::set_permissions(&final_, fs::Permissions::from_mode(0o444));
    Ok(final_)
}

/// Move (renomeia; entre volumes, copia e apaga).
pub fn mover(origem: &Path, destino: &Path) -> Result<()> {
    if let Some(p) = destino.parent() {
        fs::create_dir_all(p)?;
    }
    match fs::rename(origem, destino) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            let tmp = destino.with_extension(format!("parcial-{}", sufixo_aleatorio()));
            {
                let mut entrada = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(origem)?;
                let mut saida = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
                std::io::copy(&mut entrada, &mut saida)?;
                saida.sync_all()?;
            }
            fs::rename(&tmp, destino)?;
            fs::remove_file(origem)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Primeiro nome livre: `a.mkv`, `a (2).mkv`, `a (3).mkv`...
fn livre(alvo: &Path) -> PathBuf {
    if fs::symlink_metadata(alvo).is_err() {
        return alvo.to_path_buf();
    }
    let pasta = alvo.parent().unwrap_or(Path::new("."));
    let haste = alvo.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = alvo.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    for n in 2..10_000 {
        let c = pasta.join(format!("{haste} ({n}){ext}"));
        if fs::symlink_metadata(&c).is_err() {
            return c;
        }
    }
    pasta.join(format!("{haste}-{}{ext}", sufixo_aleatorio()))
}

pub fn gravar_json<T: Serialize>(caminho: &Path, valor: &T) -> Result<()> {
    let pasta = caminho.parent().context("sem pasta")?;
    fs::create_dir_all(pasta)?;
    let tmp = pasta.join(format!(".{}.tmp", sufixo_aleatorio()));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(valor)?)?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
    fs::rename(&tmp, caminho)?;
    Ok(())
}

pub fn ler_json<T: serde::de::DeserializeOwned>(caminho: &Path, limite: u64) -> Result<T> {
    let m = fs::symlink_metadata(caminho)?;
    if !m.is_file() || m.len() > limite {
        bail!("{} inválido ou grande demais", caminho.display());
    }
    Ok(serde_json::from_slice(&fs::read(caminho)?)?)
}

/// Espaço livre e total do sistema de arquivos onde está `caminho`.
pub fn espaco(caminho: &Path) -> Option<(u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(caminho.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
    if r != 0 {
        return None;
    }
    let bloco = st.f_frsize as u64;
    Some((st.f_bavail as u64 * bloco, st.f_blocks as u64 * bloco))
}
