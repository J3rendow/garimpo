//! Índice de compactados (zip, cbz, epub e 7z). Só o diretório central do zip
//! e o cabeçalho do 7z são lidos: nada é extraído nem descompactado.
//!
//! O índice mostra o que a pessoa vai encontrar ao abrir, e é ali que ficam os
//! truques clássicos: senha (nem o antivírus abre), executável dentro, caminho
//! que sai da pasta ao extrair, link para fora e bomba de compactação.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant};

use garimpo_comum::nomes;
use garimpo_comum::risco::{self, Categoria, Nivel};
use garimpo_comum::tipos::ItemCompactado;
use sevenz_rust2::{Archive, EncoderMethod, Password};

/// Itens que vão para o relatório.
pub const MAX_LISTADOS: usize = 300;
/// Itens conferidos. Acima disso o resto fica sem conferir, e o compactado, preso.
const MAX_LIDOS: u64 = 200_000;
const PRAZO: Duration = Duration::from_secs(30);
const GIB: u64 = 1 << 30;
/// Teto do cabeçalho do 7z, e do dicionário para descomprimi-lo, em KiB.
const MEMORIA_7Z_KIB: usize = 4 * 1024;
const ASSINATURA_7Z: [u8; 6] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];
/// Identificador do AES-256 no 7z.
const AES_7Z: [u8; 4] = [0x06, 0xF1, 0x07, 0x01];

pub struct Indice {
    /// Até `MAX_LISTADOS` arquivos, com nome limpo.
    pub itens: Vec<ItemCompactado>,
    pub problemas: Vec<(Nivel, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Formato {
    Zip,
    SeteZip,
    Rar,
}

/// Lê o índice se o arquivo for um compactado que se sabe ler. Nunca entra em pânico:
/// compactado quebrado vira motivo para revisão.
pub fn inspecionar(caminho: &Path, categoria: Categoria, ext: &str) -> Option<Indice> {
    let cabeca = ler_comeco(caminho);
    let formato = formato(&cabeca, categoria, ext)?;
    if formato == Formato::Rar {
        return Some(Indice {
            itens: Vec::new(),
            problemas: vec![(Nivel::Revisao, "compactado RAR: o conteúdo não foi listado".into())],
        });
    }
    let tamanho_arquivo = std::fs::symlink_metadata(caminho).map(|m| m.len()).unwrap_or(0);
    let mut c = Coleta::default();
    let leitura = match formato {
        Formato::Zip => ler_zip(caminho, &mut c),
        _ => ler_7z(caminho, &mut c),
    };
    if let Err(motivo) = leitura {
        c.falha = Some(motivo);
    }
    // Zip cujo primeiro item não começa no início, mas o arquivo começa com outro
    // cabeçalho de zip: dois compactados colados, e cada programa abre um.
    if formato == Formato::Zip
        && !c.incompleto()
        && c.primeiro_cabecalho.is_some_and(|p| p > 0)
        && cabeca.starts_with(b"PK\x03\x04")
    {
        c.colado = true;
    }
    Some(c.concluir(categoria == Categoria::Compactado, tamanho_arquivo))
}

fn ler_comeco(caminho: &Path) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8);
    if let Ok(f) = File::open(caminho) {
        let _ = f.take(8).read_to_end(&mut buf);
    }
    buf
}

fn formato(cabeca: &[u8], categoria: Categoria, ext: &str) -> Option<Formato> {
    if categoria != Categoria::Compactado && ext != "epub" {
        return None;
    }
    let pelos_bytes = if cabeca.starts_with(b"PK\x03\x04") || cabeca.starts_with(b"PK\x05\x06") {
        Some(Formato::Zip)
    } else if cabeca.starts_with(&ASSINATURA_7Z) {
        Some(Formato::SeteZip)
    } else if cabeca.starts_with(b"Rar!\x1a\x07") {
        Some(Formato::Rar)
    } else {
        None
    };
    let pelo_nome = match ext {
        "zip" | "cbz" | "epub" => Some(Formato::Zip),
        "7z" | "cb7" => Some(Formato::SeteZip),
        _ => None,
    };
    pelos_bytes.or(pelo_nome)
}

fn curto(texto: &str) -> String {
    nomes::limpar_texto(texto, 120).texto
}

fn ler_zip(caminho: &Path, c: &mut Coleta) -> Result<(), String> {
    let arquivo = File::open(caminho).map_err(|e| format!("não deu para abrir o compactado: {e}"))?;
    // Percorre o diretório central item a item, sem guardar o índice inteiro na memória.
    let mut zip = zip::unstable::read::ZipIterable::try_new(BufReader::with_capacity(64 << 10, arquivo), zip::read::Config::default())
        .map_err(|e| format!("não deu para ler o índice do zip ({})", curto(&e.to_string())))?;
    let inicio = Instant::now();
    let itens = zip.files().map_err(|e| format!("não deu para ler o índice do zip ({})", curto(&e.to_string())))?;
    for item in itens {
        if c.parar(inicio) {
            break;
        }
        let e = item.map_err(|e| format!("índice do zip com defeito ({})", curto(&e.to_string())))?;
        let nome = match e.name() {
            Ok(n) => n.into_owned(),
            Err(_) => String::from_utf8_lossy(e.name_raw()).into_owned(),
        };
        c.primeiro_cabecalho = Some(c.primeiro_cabecalho.map_or(e.header_start(), |p| p.min(e.header_start())));
        // Bit 0: senha; bit 6: cifra forte; bit 13: índice mascarado; método 99: AES.
        let bandeiras = e.flags().as_u16();
        let cifrado = e.encrypted() || bandeiras & (0x0040 | 0x2000) != 0 || e.compression() == zip::CompressionMethod::AES;
        c.anotar(&nome, e.is_dir(), e.is_symlink(), e.size(), e.compressed_size(), cifrado);
    }
    Ok(())
}

fn ler_7z(caminho: &Path, c: &mut Coleta) -> Result<(), String> {
    let mut arquivo = File::open(caminho).map_err(|e| format!("não deu para abrir o compactado: {e}"))?;
    if cabecalho_7z_cifrado(&mut arquivo) {
        c.lista_cifrada = true;
        return Ok(());
    }
    let mut leitor = BufReader::with_capacity(64 << 10, arquivo);
    let indice = match Archive::read_with_memory_limit(&mut leitor, &Password::empty(), MEMORIA_7Z_KIB) {
        Ok(a) => a,
        Err(sevenz_rust2::Error::PasswordRequired | sevenz_rust2::Error::MaybeBadPassword(_)) => {
            c.lista_cifrada = true;
            return Ok(());
        }
        Err(sevenz_rust2::Error::UnsupportedCompressionMethod(m)) if m.contains("AES") => {
            c.lista_cifrada = true;
            return Ok(());
        }
        Err(sevenz_rust2::Error::MaxMemLimited { .. }) => return Err("índice do 7z grande demais para ler com segurança".into()),
        Err(sevenz_rust2::Error::BadSignature(_)) => return Err("não é um 7z de verdade".into()),
        Err(e) => return Err(format!("não deu para ler o índice do 7z ({})", curto(&e.to_string()))),
    };
    let blocos_cifrados = indice
        .blocks
        .iter()
        .any(|b| b.coders.iter().any(|k| k.encoder_method_id() == EncoderMethod::ID_AES256_SHA256));
    let inicio = Instant::now();
    for (i, e) in indice.files.iter().enumerate() {
        if c.parar(inicio) {
            break;
        }
        // Item "anti" só marca exclusão numa atualização; não vira arquivo.
        if e.is_anti_item() {
            continue;
        }
        let cifrado = indice.is_file_encrypted(i) || (blocos_cifrados && e.has_stream());
        c.anotar(e.name(), e.is_directory(), link_no_7z(e.windows_attributes()), e.size(), e.compressed_size, cifrado);
    }
    Ok(())
}

/// O 7z com `-mhe` cifra até a lista de arquivos: o cabeçalho vem comprimido
/// (kEncodedHeader) e o bloco dele passa pelo AES.
fn cabecalho_7z_cifrado(f: &mut File) -> bool {
    let mut inicio = [0u8; 32];
    if f.seek(SeekFrom::Start(0)).is_err() || f.read_exact(&mut inicio).is_err() || inicio[..6] != ASSINATURA_7Z {
        return false;
    }
    let u64_em = |i: usize| <[u8; 8]>::try_from(&inicio[i..i + 8]).map(u64::from_le_bytes).unwrap_or(0);
    let (deslocamento, tamanho) = (u64_em(12), u64_em(20));
    if tamanho == 0 || tamanho > 64 << 10 {
        return false;
    }
    let Some(posicao) = deslocamento.checked_add(32) else { return false };
    let mut cabecalho = vec![0u8; tamanho as usize];
    if f.seek(SeekFrom::Start(posicao)).is_err() || f.read_exact(&mut cabecalho).is_err() {
        return false;
    }
    cabecalho.first() == Some(&0x17) && cabecalho.windows(AES_7Z.len()).any(|w| w == AES_7Z)
}

/// No 7z, o modo Unix vem nos 16 bits altos (marcado com 0x8000); o Windows
/// marca link com o atributo de ponto de reparse (0x400).
fn link_no_7z(atributos: u32) -> bool {
    let modo = atributos >> 16;
    atributos & 0x400 != 0 || (atributos & 0x8000 != 0 && modo & 0o170000 == 0o120000)
}

/// Caminho absoluto, com letra de unidade ou com `..`: ao extrair, grava fora da pasta.
fn sai_da_pasta(nome: &str) -> bool {
    let n = nome.replace('\\', "/");
    let b = n.as_bytes();
    let absoluto = n.starts_with('/') || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':');
    // O Windows tira pontos e espaços do fim: "... " e ".. " também sobem uma pasta.
    let sobe = n.split('/').any(|p| p.contains("..") && p.chars().all(|ch| ch == '.' || ch == ' '));
    absoluto || sobe
}

/// Alguns nomes de exemplo e quantos são no total.
#[derive(Default)]
struct Exemplos {
    total: u64,
    nomes: Vec<String>,
}

impl Exemplos {
    fn anotar(&mut self, nome: &str) {
        self.total += 1;
        if self.nomes.len() < 3 {
            self.nomes.push(nomes::limpar_texto(nome, 80).texto);
        }
    }

    fn tem(&self) -> bool {
        self.total > 0
    }

    /// "a.exe, b.exe e mais 4"
    fn texto(&self) -> String {
        let mut t = self.nomes.join(", ");
        let resto = self.total.saturating_sub(self.nomes.len() as u64);
        if resto > 0 {
            t.push_str(&format!(" e mais {resto}"));
        }
        t
    }
}

#[derive(Default)]
struct Coleta {
    itens: Vec<ItemCompactado>,
    lidos: u64,
    arquivos: u64,
    /// Total declarado depois de descompactado.
    soma: u64,
    por_categoria: HashMap<Categoria, u64>,
    vistos: HashSet<String>,
    cifrados: Exemplos,
    perigosos: Exemplos,
    rotulos_perigosos: Vec<&'static str>,
    disfarcados: Exemplos,
    fora: Exemplos,
    links: Exemplos,
    aninhados: Exemplos,
    repetidos: Exemplos,
    lista_cifrada: bool,
    colado: bool,
    cortado: bool,
    demorou: bool,
    falha: Option<String>,
    primeiro_cabecalho: Option<u64>,
}

impl Coleta {
    fn parar(&mut self, inicio: Instant) -> bool {
        if self.lidos >= MAX_LIDOS {
            self.cortado = true;
        } else if inicio.elapsed() > PRAZO {
            self.demorou = true;
        }
        self.cortado || self.demorou
    }

    fn incompleto(&self) -> bool {
        self.cortado || self.demorou || self.falha.is_some()
    }

    fn anotar(&mut self, bruto: &str, pasta: bool, link: bool, tamanho: u64, comprimido: u64, cifrado: bool) {
        self.lidos += 1;
        let (partes, alertas) = nomes::caminho_seguro(bruto);
        let caminho = nomes::limpar_texto(&partes.join("/"), 300).texto;
        if sai_da_pasta(bruto) {
            self.fora.anotar(&caminho);
        }
        if alertas.iter().any(|a| a.e_engano()) {
            self.disfarcados.anotar(&caminho);
        }
        if link {
            self.links.anotar(&caminho);
        }
        if cifrado {
            self.cifrados.anotar(&caminho);
        }
        if !self.vistos.insert(bruto.replace('\\', "/")) {
            self.repetidos.anotar(&caminho);
        }
        if pasta {
            return;
        }
        self.arquivos += 1;
        self.soma = self.soma.saturating_add(tamanho);
        let ext = nomes::extensao(partes.last().map(String::as_str).unwrap_or(""));
        let cat = risco::categoria_por_extensao(&ext);
        *self.por_categoria.entry(cat).or_default() += 1;
        if cat.perigosa() {
            self.perigosos.anotar(&caminho);
            if !self.rotulos_perigosos.contains(&cat.rotulo()) {
                self.rotulos_perigosos.push(cat.rotulo());
            }
        }
        if matches!(cat, Categoria::Compactado | Categoria::ImagemDisco) {
            self.aninhados.anotar(&caminho);
        }
        if self.itens.len() < MAX_LISTADOS {
            self.itens.push(ItemCompactado { caminho, tamanho, comprimido, cifrado });
        }
    }

    fn concluir(self, resumir: bool, tamanho_arquivo: u64) -> Indice {
        use Nivel::*;
        let mut p: Vec<(Nivel, String)> = Vec::new();
        if self.lista_cifrada {
            p.push((Bloqueado, "compactado com senha que esconde até a lista de arquivos: nada dentro dele pode ser conferido, e é assim que muito malware chega".into()));
            return Indice { itens: self.itens, problemas: p };
        }
        if resumir && self.lidos > 0 {
            p.push((Livre, resumo(&self.por_categoria, self.arquivos)));
        }
        if self.cifrados.tem() {
            p.push((Bloqueado, format!("compactado com senha ({}): o conteúdo não pode ser conferido, e é assim que muito malware chega", self.cifrados.texto())));
        }
        if self.perigosos.tem() {
            p.push((Bloqueado, format!("dentro do compactado há {}: {}", juntar(&self.rotulos_perigosos), self.perigosos.texto())));
        }
        if self.disfarcados.tem() {
            p.push((Bloqueado, format!("nome disfarçado dentro do compactado (caracteres invisíveis ou extensão falsa): {}", self.disfarcados.texto())));
        }
        if self.fora.tem() {
            p.push((Bloqueado, format!("item que sai da pasta ao extrair ({}): truque para gravar arquivo em outro lugar do disco", self.fora.texto())));
        }
        if self.links.tem() {
            p.push((Bloqueado, format!("link simbólico dentro do compactado ({}): pode fazer a extração gravar fora da pasta", self.links.texto())));
        }
        if self.colado {
            p.push((Bloqueado, "há outro compactado escondido no começo do arquivo: cada programa mostra um conteúdo diferente".into()));
        }
        if let Some(m) = bomba(self.soma, tamanho_arquivo) {
            p.push((Bloqueado, m));
        }
        if self.aninhados.tem() {
            p.push((Revisao, format!("compactado dentro de compactado ({}): o que está dentro dele não foi conferido", self.aninhados.texto())));
        }
        if self.repetidos.tem() {
            p.push((Revisao, format!("nomes repetidos dentro do compactado ({}): cada programa extrai um diferente", self.repetidos.texto())));
        }
        if self.cortado {
            p.push((Revisao, format!("mais de {MAX_LIDOS} itens: só os primeiros foram conferidos")));
        }
        if self.demorou {
            p.push((Revisao, "o índice do compactado demorou demais para ler: só parte foi conferida".into()));
        }
        match &self.falha {
            Some(f) if self.lidos == 0 => p.push((Revisao, f.clone())),
            Some(f) => p.push((Revisao, format!("{f}: só os primeiros {} itens foram conferidos", self.lidos))),
            None if self.lidos == 0 => p.push((Livre, "compactado vazio".into())),
            None => {}
        }
        Indice { itens: self.itens, problemas: p }
    }
}

/// Declarado depois de descompactado contra o tamanho real do arquivo.
fn bomba(total: u64, tamanho_arquivo: u64) -> Option<String> {
    let vezes = total / tamanho_arquivo.max(1);
    if total > GIB && vezes > 200 {
        Some(format!(
            "bomba de compactação: diz ter {} depois de descompactado, {vezes} vezes o tamanho do arquivo",
            legivel(total)
        ))
    } else if total > 50 * GIB {
        Some(format!("diz ter {} depois de descompactado (mais de 50 GiB): pode ser bomba de compactação", legivel(total)))
    } else {
        None
    }
}

fn legivel(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    const UNIDADES: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let mut v = bytes as f64 / 1024.0;
    let mut i = 0;
    while v >= 1024.0 && i < UNIDADES.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", UNIDADES[i]).replace('.', ",")
}

const ORDEM: [Categoria; 16] = [
    Categoria::Video,
    Categoria::Audio,
    Categoria::Imagem,
    Categoria::Legenda,
    Categoria::Texto,
    Categoria::Pdf,
    Categoria::Ebook,
    Categoria::Documento,
    Categoria::DocumentoMacro,
    Categoria::Pagina,
    Categoria::Compactado,
    Categoria::ImagemDisco,
    Categoria::Executavel,
    Categoria::Script,
    Categoria::Atalho,
    Categoria::Desconhecido,
];

fn nome_no_plural(c: Categoria, n: u64) -> &'static str {
    let (um, varios) = match c {
        Categoria::Video => ("vídeo", "vídeos"),
        Categoria::Audio => ("áudio", "áudios"),
        Categoria::Imagem => ("imagem", "imagens"),
        Categoria::Legenda => ("legenda", "legendas"),
        Categoria::Texto => ("texto", "textos"),
        Categoria::Pdf => ("PDF", "PDFs"),
        Categoria::Ebook => ("livro digital", "livros digitais"),
        Categoria::Documento => ("documento de escritório", "documentos de escritório"),
        Categoria::DocumentoMacro => ("documento com macro", "documentos com macro"),
        Categoria::Pagina => ("página web", "páginas web"),
        Categoria::Compactado => ("compactado", "compactados"),
        Categoria::ImagemDisco => ("imagem de disco", "imagens de disco"),
        Categoria::Executavel => ("executável", "executáveis"),
        Categoria::Script => ("script", "scripts"),
        Categoria::Atalho => ("atalho", "atalhos"),
        Categoria::Desconhecido => ("arquivo de outro tipo", "arquivos de outros tipos"),
    };
    if n == 1 { um } else { varios }
}

/// "contém 12 imagens e 1 texto"
fn resumo(por_categoria: &HashMap<Categoria, u64>, arquivos: u64) -> String {
    if arquivos == 0 {
        return "contém só pastas vazias".into();
    }
    let mut grupos: Vec<(Categoria, u64)> = ORDEM.iter().filter_map(|c| por_categoria.get(c).map(|n| (*c, *n))).collect();
    grupos.sort_by(|a, b| b.1.cmp(&a.1));
    let partes: Vec<String> = grupos.iter().map(|(c, n)| format!("{n} {}", nome_no_plural(*c, *n))).collect();
    format!("contém {}", juntar(&partes))
}

/// "a, b e c"
fn juntar<S: AsRef<str>>(partes: &[S]) -> String {
    match partes {
        [] => String::new(),
        [um] => um.as_ref().to_string(),
        [inicio @ .., ultimo] => {
            let inicio: Vec<&str> = inicio.iter().map(AsRef::as_ref).collect();
            format!("{} e {}", inicio.join(", "), ultimo.as_ref())
        }
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use std::io::{Cursor, Write};
    use std::path::PathBuf;
    use zip::write::SimpleFileOptions;

    fn pasta_temporaria() -> PathBuf {
        let mut b = [0u8; 6];
        getrandom::getrandom(&mut b).unwrap();
        let p = std::env::temp_dir().join(format!("garimpo-teste-compactados-{}", hex::encode(b)));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn guardado() -> SimpleFileOptions {
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)
    }

    fn zip_com(itens: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (nome, dados) in itens {
            w.start_file(*nome, guardado()).unwrap();
            w.write_all(dados).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn inspecionar_bytes(bytes: &[u8], nome: &str) -> Option<Indice> {
        let pasta = pasta_temporaria();
        let caminho = pasta.join("0.bin");
        std::fs::write(&caminho, bytes).unwrap();
        let a = risco::analisar_arquivo(0, nome, bytes.len() as u64);
        let ext = nomes::extensao(nome);
        let r = inspecionar(&caminho, a.categoria, &ext);
        let _ = std::fs::remove_dir_all(&pasta);
        r
    }

    fn pior(i: &Indice) -> Nivel {
        i.problemas.iter().map(|(n, _)| *n).max().unwrap_or(Nivel::Livre)
    }

    fn tem_motivo(i: &Indice, nivel: Nivel, trecho: &str) -> bool {
        i.problemas.iter().any(|(n, m)| *n == nivel && m.contains(trecho))
    }

    #[test]
    fn zip_limpo_com_imagens() {
        let z = zip_com(&[("capa.jpg", b"x"), ("pag/01.png", b"x"), ("pag/02.png", b"x"), ("leia.txt", b"oi")]);
        let i = inspecionar_bytes(&z, "album.cbz").unwrap();
        assert_eq!(i.problemas, vec![(Nivel::Livre, "contém 3 imagens e 1 texto".to_string())]);
        assert_eq!(i.itens.len(), 4);
        assert_eq!(i.itens[1], ItemCompactado { caminho: "pag/01.png".into(), tamanho: 1, comprimido: 1, cifrado: false });
    }

    #[test]
    fn zip_com_executavel_bloqueia() {
        let z = zip_com(&[("filme.mkv", b"x"), ("setup.exe", b"MZ")]);
        let i = inspecionar_bytes(&z, "filme.zip").unwrap();
        assert_eq!(pior(&i), Nivel::Bloqueado);
        assert!(tem_motivo(&i, Nivel::Bloqueado, "executável: setup.exe"));
    }

    #[test]
    fn zip_com_caminho_que_sobe_bloqueia() {
        for nome in ["../evil.txt", "a/../../evil.txt", "/etc/cron.d/x", "C:/Windows/x.txt", "..\\..\\x.txt", "a/.. /x.txt"] {
            let z = zip_com(&[(nome, b"x")]);
            let i = inspecionar_bytes(&z, "x.zip").unwrap();
            assert!(tem_motivo(&i, Nivel::Bloqueado, "sai da pasta"), "{nome}: {:?}", i.problemas);
        }
        let z = zip_com(&[("a..b/c...txt", b"x")]);
        let i = inspecionar_bytes(&z, "x.zip").unwrap();
        assert!(!tem_motivo(&i, Nivel::Bloqueado, "sai da pasta"));
    }

    #[test]
    fn zip_dentro_de_zip_fica_em_revisao() {
        let dentro = zip_com(&[("a.txt", b"x")]);
        let z = zip_com(&[("extras/outro.zip", &dentro), ("capa.jpg", b"x")]);
        let i = inspecionar_bytes(&z, "x.zip").unwrap();
        assert_eq!(pior(&i), Nivel::Revisao);
        assert!(tem_motivo(&i, Nivel::Revisao, "compactado dentro de compactado (extras/outro.zip)"));
    }

    #[test]
    fn zip_com_senha_bloqueia() {
        use zip::unstable::write::FileOptionsExt;
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let cifrado = FileOptionsExt::with_deprecated_encryption(guardado(), b"senha").unwrap();
        w.start_file("segredo.txt", cifrado).unwrap();
        w.write_all(b"conteudo").unwrap();
        let z = w.finish().unwrap().into_inner();
        let i = inspecionar_bytes(&z, "x.zip").unwrap();
        assert!(tem_motivo(&i, Nivel::Bloqueado, "com senha (segredo.txt)"), "{:?}", i.problemas);
        assert!(i.itens[0].cifrado);
    }

    #[test]
    fn zip_com_link_bloqueia() {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        w.add_symlink("atalho", "/etc", guardado()).unwrap();
        let z = w.finish().unwrap().into_inner();
        let i = inspecionar_bytes(&z, "x.zip").unwrap();
        assert!(tem_motivo(&i, Nivel::Bloqueado, "link simbólico"), "{:?}", i.problemas);
    }

    #[test]
    fn zip_bomba_bloqueia() {
        let mut z = zip_com(&[("a.bin", b"abc"), ("b.bin", b"abc")]);
        // Tamanho descompactado declarado no diretório central: ~3,75 GiB cada.
        let posicoes: Vec<usize> = z.windows(4).enumerate().filter(|(_, w)| *w == b"PK\x01\x02").map(|(i, _)| i).collect();
        assert_eq!(posicoes.len(), 2);
        for p in posicoes {
            z[p + 24..p + 28].copy_from_slice(&0xF000_0000u32.to_le_bytes());
        }
        let i = inspecionar_bytes(&z, "x.zip").unwrap();
        assert!(tem_motivo(&i, Nivel::Bloqueado, "bomba de compactação"), "{:?}", i.problemas);
    }

    #[test]
    fn regra_da_bomba() {
        assert!(bomba(60 * GIB, 60 * GIB).is_some());
        assert!(bomba(2 * GIB, 1 << 20).is_some());
        assert!(bomba(2 * GIB, GIB).is_none());
        assert!(bomba(500 << 20, 1024).is_none());
        assert_eq!(legivel(3 * GIB / 2), "1,5 GiB");
    }

    #[test]
    fn dois_zips_colados_bloqueiam() {
        let mut z = zip_com(&[("escondido.exe", b"MZ")]);
        z.extend(zip_com(&[("capa.jpg", b"x")]));
        let i = inspecionar_bytes(&z, "x.zip").unwrap();
        assert!(tem_motivo(&i, Nivel::Bloqueado, "outro compactado escondido"), "{:?}", i.problemas);
    }

    #[test]
    fn nomes_repetidos_e_disfarcados() {
        let z = zip_com(&[("leia.txt", b"a"), ("foto\u{202E}gpj.exe", b"MZ")]);
        let i = inspecionar_bytes(&z, "x.zip").unwrap();
        assert!(tem_motivo(&i, Nivel::Bloqueado, "nome disfarçado"));
        assert!(i.itens.iter().all(|it| !it.caminho.contains('\u{202E}')));

        // O escritor recusa nome repetido; troca o segundo nome nos bytes.
        let mut z = zip_com(&[("a.txt", b"1"), ("b.txt", b"2")]);
        let mut i = 0;
        while let Some(p) = z[i..].windows(5).position(|w| w == b"b.txt") {
            z[i + p] = b'a';
            i += p + 5;
        }
        let i = inspecionar_bytes(&z, "x.zip").unwrap();
        assert!(tem_motivo(&i, Nivel::Revisao, "nomes repetidos"), "{:?}", i.problemas);
    }

    #[test]
    fn epub_limpo_nao_prende() {
        let z = zip_com(&[
            ("mimetype", b"application/epub+zip"),
            ("META-INF/container.xml", b"<x/>"),
            ("OEBPS/content.opf", b"<x/>"),
            ("OEBPS/cap1.xhtml", b"<x/>"),
            ("OEBPS/capa.jpg", b"x"),
            ("OEBPS/estilo.css", b"p{}"),
        ]);
        let i = inspecionar_bytes(&z, "livro.epub").unwrap();
        assert!(i.problemas.is_empty(), "{:?}", i.problemas);
        assert_eq!(i.itens.len(), 6);

        let z = zip_com(&[("mimetype", b"application/epub+zip"), ("OEBPS/rodar.js", b"x")]);
        let i = inspecionar_bytes(&z, "livro.epub").unwrap();
        assert_eq!(pior(&i), Nivel::Bloqueado);
    }

    #[test]
    fn lista_para_em_300() {
        let nomes: Vec<String> = (0..350).map(|n| format!("p{n:03}.jpg")).collect();
        let itens: Vec<(&str, &[u8])> = nomes.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
        let i = inspecionar_bytes(&zip_com(&itens), "x.cbz").unwrap();
        assert_eq!(i.itens.len(), MAX_LISTADOS);
        assert!(tem_motivo(&i, Nivel::Livre, "contém 350 imagens"));
    }

    #[test]
    fn compactado_quebrado_vira_revisao() {
        let i = inspecionar_bytes(b"isto nao e um zip, so parece pelo nome", "x.zip").unwrap();
        assert_eq!(pior(&i), Nivel::Revisao);
        assert!(i.itens.is_empty());

        let z = zip_com(&[("a.txt", b"conteudo"), ("b.txt", b"conteudo")]);
        let i = inspecionar_bytes(&z[..z.len() / 2], "x.zip").unwrap();
        assert_eq!(pior(&i), Nivel::Revisao);

        let i = inspecionar_bytes(&ASSINATURA_7Z, "x.7z").unwrap();
        assert_eq!(pior(&i), Nivel::Revisao);

        let mut lixo = ASSINATURA_7Z.to_vec();
        lixo.extend([0, 4, 1, 2, 3, 4]);
        lixo.resize(200, 0xAB);
        let i = inspecionar_bytes(&lixo, "x.7z").unwrap();
        assert_eq!(pior(&i), Nivel::Revisao);
    }

    #[test]
    fn nao_inspeciona_o_que_nao_e_compactado() {
        let z = zip_com(&[("a.txt", b"x")]);
        assert!(inspecionar_bytes(&z, "filme.mkv").is_none());
        assert!(inspecionar_bytes(b"texto", "leia.txt").is_none());
        let i = inspecionar_bytes(b"Rar!\x1a\x07\x00resto", "x.rar").unwrap();
        assert!(tem_motivo(&i, Nivel::Revisao, "RAR"));
    }

    // ---------- 7z montado à mão: só arquivos vazios, cabeçalho sem compressão ----------

    fn crc32(dados: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in dados {
            crc ^= b as u32;
            for _ in 0..8 {
                let mascara = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mascara);
            }
        }
        !crc
    }

    fn numero(v: &mut Vec<u8>, x: usize) {
        if x < 0x80 {
            v.push(x as u8);
        } else {
            assert!(x < 0x4000);
            v.push(0x80 | (x >> 8) as u8);
            v.push(x as u8);
        }
    }

    fn sete_z_com_cabecalho(cab: &[u8]) -> Vec<u8> {
        let mut inicio = Vec::new();
        inicio.extend(0u64.to_le_bytes());
        inicio.extend((cab.len() as u64).to_le_bytes());
        inicio.extend(crc32(cab).to_le_bytes());
        let mut arq = ASSINATURA_7Z.to_vec();
        arq.extend([0, 4]);
        arq.extend(crc32(&inicio).to_le_bytes());
        arq.extend(&inicio);
        arq.extend(cab);
        arq
    }

    fn sete_z(nomes_itens: &[&str], atributos: Option<&[u32]>) -> Vec<u8> {
        let n = nomes_itens.len();
        let mut todos = vec![0u8; n.div_ceil(8)];
        for i in 0..n {
            todos[i / 8] |= 0x80 >> (i % 8);
        }
        let mut cab = vec![0x01, 0x05];
        numero(&mut cab, n);
        // kEmptyStream e kEmptyFile: todos são arquivos vazios.
        for prop in [0x0E, 0x0F] {
            cab.push(prop);
            numero(&mut cab, todos.len());
            cab.extend(&todos);
        }
        let mut nomes_bytes = Vec::new();
        for nome in nomes_itens {
            nomes_bytes.extend(nome.encode_utf16().flat_map(u16::to_le_bytes));
            nomes_bytes.extend([0, 0]);
        }
        cab.push(0x11);
        numero(&mut cab, nomes_bytes.len() + 1);
        cab.push(0);
        cab.extend(&nomes_bytes);
        if let Some(at) = atributos {
            cab.push(0x15);
            numero(&mut cab, 2 + 4 * n);
            cab.extend([1, 0]);
            for a in at {
                cab.extend(a.to_le_bytes());
            }
        }
        cab.extend([0x00, 0x00]);
        sete_z_com_cabecalho(&cab)
    }

    #[test]
    fn sete_z_limpo_e_com_executavel() {
        let i = inspecionar_bytes(&sete_z(&["capa.jpg", "notas.txt"], None), "x.7z").unwrap();
        assert_eq!(i.problemas, vec![(Nivel::Livre, "contém 1 imagem e 1 texto".to_string())]);
        assert_eq!(i.itens.len(), 2);

        let i = inspecionar_bytes(&sete_z(&["capa.jpg", "setup.exe", "../fora.txt"], None), "x.7z").unwrap();
        assert!(tem_motivo(&i, Nivel::Bloqueado, "executável: setup.exe"), "{:?}", i.problemas);
        assert!(tem_motivo(&i, Nivel::Bloqueado, "sai da pasta"));
    }

    #[test]
    fn sete_z_com_link_bloqueia() {
        let link: u32 = 0x8000 | (0o120777 << 16);
        let i = inspecionar_bytes(&sete_z(&["a.txt", "atalho"], Some(&[0x20, link])), "x.7z").unwrap();
        assert!(tem_motivo(&i, Nivel::Bloqueado, "link simbólico dentro do compactado (atalho)"), "{:?}", i.problemas);
    }

    #[test]
    fn sete_z_com_lista_cifrada_bloqueia() {
        // kEncodedHeader com um bloco AES-256: até os nomes estão cifrados.
        let cab = [
            0x17, 0x06, 0x00, 0x01, 0x09, 0x10, 0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x24, 0x06, 0xF1, 0x07, 0x01,
            0x02, 0x00, 0x00, 0x0C, 0x10, 0x00, 0x00,
        ];
        let i = inspecionar_bytes(&sete_z_com_cabecalho(&cab), "x.7z").unwrap();
        assert!(tem_motivo(&i, Nivel::Bloqueado, "esconde até a lista"), "{:?}", i.problemas);
    }
}
