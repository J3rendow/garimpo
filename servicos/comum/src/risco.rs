//! Classificação de risco por nome e pelo conjunto de arquivos do torrent.
//!
//! A regra é lista do que pode, não lista do que não pode: malware feito
//! com IA muda a cada cópia e escapa de assinatura, então o que não é
//! claramente mídia, texto ou documento simples não sai sozinho da quarentena.

use serde::{Deserialize, Serialize};

use crate::nomes::{self, Alerta};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Categoria {
    Video,
    Audio,
    Imagem,
    Legenda,
    Texto,
    Pdf,
    Ebook,
    Documento,
    DocumentoMacro,
    Pagina,
    Compactado,
    ImagemDisco,
    Executavel,
    Script,
    Atalho,
    Desconhecido,
}

impl Categoria {
    /// Executa algo se a pessoa abrir.
    pub fn perigosa(self) -> bool {
        matches!(
            self,
            Categoria::Executavel | Categoria::Script | Categoria::Atalho | Categoria::DocumentoMacro
        )
    }

    pub fn e_midia(self) -> bool {
        matches!(self, Categoria::Video | Categoria::Audio)
    }

    pub fn rotulo(self) -> &'static str {
        match self {
            Categoria::Video => "vídeo",
            Categoria::Audio => "áudio",
            Categoria::Imagem => "imagem",
            Categoria::Legenda => "legenda",
            Categoria::Texto => "texto",
            Categoria::Pdf => "PDF",
            Categoria::Ebook => "livro digital",
            Categoria::Documento => "documento de escritório",
            Categoria::DocumentoMacro => "documento com macro",
            Categoria::Pagina => "página web",
            Categoria::Compactado => "compactado",
            Categoria::ImagemDisco => "imagem de disco",
            Categoria::Executavel => "executável",
            Categoria::Script => "script",
            Categoria::Atalho => "atalho",
            Categoria::Desconhecido => "tipo desconhecido",
        }
    }
}

/// Até onde o arquivo pode ir sem uma pessoa decidir no PC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Nivel {
    /// Pode ir para a pasta final depois de verificado.
    Livre,
    /// Fica preso até alguém liberar no PC.
    Revisao,
    /// Fica preso; liberar exige confirmação explícita no PC.
    Bloqueado,
}

pub fn categoria_por_extensao(ext: &str) -> Categoria {
    use Categoria::*;
    match ext {
        "mkv" | "mp4" | "m4v" | "avi" | "webm" | "mov" | "wmv" | "mpg" | "mpeg" | "ts" | "m2ts"
        | "mts" | "flv" | "ogv" | "3gp" | "vob" => Video,
        "mp3" | "flac" | "ogg" | "oga" | "opus" | "m4a" | "m4b" | "aac" | "wav" | "wma" | "ape"
        | "aiff" | "aif" | "mka" | "wv" | "dsf" => Audio,
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "bmp" | "tif" | "tiff" | "heic" | "avif" => {
            Imagem
        }
        "srt" | "ass" | "ssa" | "vtt" | "sub" | "idx" | "sup" => Legenda,
        "txt" | "nfo" | "md" | "sfv" | "md5" | "sha1" | "sha256" | "sha512" | "csv" | "cue"
        | "m3u" | "log" => Texto,
        "pdf" => Pdf,
        "epub" | "mobi" | "azw3" | "fb2" | "djvu" => Ebook,
        "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "odp" | "rtf" => {
            Documento
        }
        "docm" | "dotm" | "xlsm" | "xltm" | "xlam" | "xlsb" | "pptm" | "potm" | "ppam" | "ppsm"
        | "sldm" => DocumentoMacro,
        "html" | "htm" | "xhtml" | "mht" | "mhtml" | "svg" | "xml" => Pagina,
        "zip" | "rar" | "7z" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "lz" | "lzma"
        | "cab" | "arj" | "cbz" | "cbr" | "cb7" => Compactado,
        "iso" | "img" | "dmg" | "vhd" | "vhdx" | "vmdk" | "nrg" | "mdf" | "mds" | "bin" | "wim"
        | "esd" => ImagemDisco,
        "exe" | "com" | "scr" | "pif" | "cpl" | "msc" | "dll" | "sys" | "ocx" | "drv" | "efi"
        | "msi" | "msix" | "msixbundle" | "appx" | "appxbundle" | "msp" | "mst" | "apk"
        | "xapk" | "apks" | "ipa" | "jar" | "class" | "dex" | "deb" | "rpm" | "appimage"
        | "run" | "elf" | "so" | "dylib" | "app" | "pkg" | "xll" | "xbap" | "gadget"
        | "application" | "wasm" | "node" => Executavel,
        "bat" | "cmd" | "ps1" | "psm1" | "psd1" | "ps1xml" | "vbs" | "vbe" | "js" | "jse"
        | "mjs" | "wsf" | "wsh" | "wsc" | "hta" | "py" | "pyw" | "pyc" | "pl" | "rb" | "sh"
        | "bash" | "zsh" | "fish" | "command" | "reg" | "inf" | "chm" | "scf" | "jnlp" | "lua"
        | "ahk" | "au3" | "applescript" | "scpt" | "workflow" | "desktop" | "xsl" => Script,
        "lnk" | "url" | "website" | "library-ms" | "search-ms" | "searchconnector-ms"
        | "settingcontent-ms" | "appref-ms" | "webloc" | "pif2" => Atalho,
        _ if ext.len() == 3 && ext.starts_with('r') && ext[1..].bytes().all(|b| b.is_ascii_digit()) => {
            Compactado // .r00, .r01: partes de RAR
        }
        _ if ext.len() == 3 && ext.bytes().all(|b| b.is_ascii_digit()) => Compactado, // .001
        _ => Desconhecido,
    }
}

pub fn nivel_da_categoria(c: Categoria) -> Nivel {
    use Categoria::*;
    match c {
        Video | Audio | Imagem | Legenda | Texto | Pdf | Ebook => Nivel::Livre,
        Documento | Pagina | Compactado | ImagemDisco | Desconhecido => Nivel::Revisao,
        DocumentoMacro | Executavel | Script | Atalho => Nivel::Bloqueado,
    }
}

/// Análise de um arquivo só pelo nome e tamanho, antes de baixar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnaliseArquivo {
    pub indice: u32,
    /// Caminho limpo, só para exibir.
    pub caminho: String,
    pub tamanho: u64,
    pub categoria: Categoria,
    pub nivel: Nivel,
    pub motivos: Vec<String>,
    /// Se o app deve deixar marcado por padrão.
    pub marcado: bool,
}

pub fn analisar_arquivo(indice: u32, caminho: &str, tamanho: u64) -> AnaliseArquivo {
    let (partes, alertas) = nomes::caminho_seguro(caminho);
    let nome = partes.last().cloned().unwrap_or_default();
    let ext = nomes::extensao(&nome);
    let categoria = categoria_por_extensao(&ext);
    let mut nivel = nivel_da_categoria(categoria);
    let mut motivos = Vec::new();

    if nivel != Nivel::Livre {
        motivos.push(format!("{} não sai da quarentena sem você liberar no PC", categoria.rotulo()));
    }
    for a in &alertas {
        motivos.push(a.descricao().to_string());
        if a.e_engano() {
            nivel = Nivel::Bloqueado;
        }
    }
    if alertas.contains(&Alerta::ExtensaoDupla) || alertas.contains(&Alerta::ExtensaoNaoAscii) {
        nivel = Nivel::Bloqueado;
    }
    let marcado = nivel == Nivel::Livre;
    AnaliseArquivo { indice, caminho: partes.join("/"), tamanho, categoria, nivel, motivos, marcado }
}

/// Alerta sobre o torrent inteiro, calculado só com os nomes e tamanhos.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlertaTorrent {
    pub gravidade: Nivel,
    pub texto: String,
}

const PISTAS_DE_VIDEO: &[&str] = &[
    "1080p", "720p", "2160p", "4k", "x264", "x265", "h264", "h265", "hevc", "bluray", "bdrip",
    "brrip", "web-dl", "webdl", "webrip", "hdrip", "dvdrip", "remux", "hdtv",
];

const ISCAS: &[&str] = &[
    "password", "senha", "codec", "keygen", "crack", "activator", "ativador", "patch.exe",
    "click here", "clique aqui", "readme.exe", "leia-me.exe", "setup.exe", "install.exe",
    "player.exe", "unlock",
];

pub fn alertas_do_torrent(titulo: &str, arquivos: &[AnaliseArquivo]) -> Vec<AlertaTorrent> {
    let mut alertas = Vec::new();
    let titulo_min = titulo.to_lowercase();
    let tem_video = arquivos.iter().any(|a| a.categoria == Categoria::Video);
    let perigosos = arquivos.iter().filter(|a| a.categoria.perigosa()).count();
    let promete_video = PISTAS_DE_VIDEO.iter().any(|p| titulo_min.contains(p));

    if perigosos > 0 && (tem_video || promete_video) {
        alertas.push(AlertaTorrent {
            gravidade: Nivel::Bloqueado,
            texto: "vídeo acompanhado de executável ou atalho: é o formato mais comum de torrent falso".into(),
        });
    } else if perigosos > 0 {
        alertas.push(AlertaTorrent {
            gravidade: Nivel::Revisao,
            texto: format!("{perigosos} arquivo(s) executável(is), script ou atalho"),
        });
    }

    if promete_video && !tem_video {
        let tem_pacote = arquivos
            .iter()
            .any(|a| matches!(a.categoria, Categoria::Compactado | Categoria::ImagemDisco));
        alertas.push(AlertaTorrent {
            gravidade: Nivel::Revisao,
            texto: if tem_pacote {
                "o nome promete vídeo, mas o conteúdo é um pacote compactado".into()
            } else {
                "o nome promete vídeo, mas não há arquivo de vídeo".into()
            },
        });
    }

    if tem_video {
        let maior_video = arquivos
            .iter()
            .filter(|a| a.categoria == Categoria::Video)
            .map(|a| a.tamanho)
            .max()
            .unwrap_or(0);
        if promete_video && maior_video < 30 * 1024 * 1024 {
            alertas.push(AlertaTorrent {
                gravidade: Nivel::Revisao,
                texto: "vídeo pequeno demais para a qualidade anunciada".into(),
            });
        }
    }

    let iscas: Vec<&str> = arquivos
        .iter()
        .filter_map(|a| {
            let c = a.caminho.to_lowercase();
            ISCAS.iter().find(|i| c.contains(*i)).copied()
        })
        .collect();
    if !iscas.is_empty() {
        alertas.push(AlertaTorrent {
            gravidade: Nivel::Revisao,
            texto: "arquivo que pede senha, codec ou ativação: isca comum de golpe".into(),
        });
    }

    if arquivos.iter().any(|a| a.motivos.iter().any(|m| m.contains("invisíveis"))) {
        alertas.push(AlertaTorrent {
            gravidade: Nivel::Bloqueado,
            texto: "nomes com caracteres invisíveis: alguém tentou disfarçar arquivos".into(),
        });
    }

    if arquivos.len() > 5000 {
        alertas.push(AlertaTorrent {
            gravidade: Nivel::Revisao,
            texto: format!("{} arquivos: difícil de conferir", arquivos.len()),
        });
    }
    alertas
}

/// Alertas só pelo título, para a lista de busca (ainda sem a lista de arquivos).
pub fn alertas_do_titulo(titulo: &str) -> Vec<String> {
    let t = titulo.to_lowercase();
    let mut v = Vec::new();
    for ext in [".exe", ".scr", ".bat", ".lnk", ".msi", ".apk", ".cmd", ".vbs", ".js"] {
        if t.ends_with(ext) || t.contains(&format!("{ext} ")) {
            v.push(format!("título cita {ext}"));
        }
    }
    if ISCAS.iter().any(|i| t.contains(i)) {
        v.push("título com isca (crack, keygen, codec, senha)".into());
    }
    v
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn categorias_basicas() {
        assert_eq!(categoria_por_extensao("mkv"), Categoria::Video);
        assert_eq!(categoria_por_extensao("r07"), Categoria::Compactado);
        assert_eq!(categoria_por_extensao("001"), Categoria::Compactado);
        assert_eq!(categoria_por_extensao("lnk"), Categoria::Atalho);
        assert_eq!(categoria_por_extensao("xyz"), Categoria::Desconhecido);
    }

    #[test]
    fn video_com_exe_e_falso() {
        let arqs = vec![
            analisar_arquivo(0, "Filme/Filme.1080p.mkv", 2_000_000_000),
            analisar_arquivo(1, "Filme/codec.exe", 300_000),
        ];
        assert!(arqs[0].marcado);
        assert!(!arqs[1].marcado);
        assert_eq!(arqs[1].nivel, Nivel::Bloqueado);
        let a = alertas_do_torrent("Filme 1080p", &arqs);
        assert!(a.iter().any(|x| x.gravidade == Nivel::Bloqueado));
    }

    #[test]
    fn extensao_dupla_bloqueia() {
        let a = analisar_arquivo(0, "Fatura.pdf.exe", 100);
        assert_eq!(a.nivel, Nivel::Bloqueado);
    }

    #[test]
    fn promete_video_entrega_zip() {
        let arqs = vec![analisar_arquivo(0, "Filme.2160p.zip", 50_000_000)];
        let a = alertas_do_torrent("Filme 2160p WEB-DL", &arqs);
        assert!(a.iter().any(|x| x.texto.contains("pacote")));
    }
}
