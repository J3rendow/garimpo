//! Datas sem dependência: RFC 3339 ("2024-05-01T12:34:56Z") para segundos Unix.

/// Dias desde 1970-01-01 para uma data do calendário gregoriano.
fn dias_desde_epoca(ano: i64, mes: u32, dia: u32) -> i64 {
    let y = if mes <= 2 { ano - 1 } else { ano };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = mes as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + dia as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Aceita "AAAA-MM-DD", "AAAA-MM-DDTHH:MM:SS", com fração e fuso (Z, +HH:MM, -HH:MM).
pub fn unix(texto: &str) -> Option<i64> {
    let t = texto.trim();
    let num = |s: &str| s.parse::<i64>().ok();
    let ano = num(t.get(0..4)?)?;
    if t.get(4..5)? != "-" || t.get(7..8)? != "-" {
        return None;
    }
    let mes = num(t.get(5..7)?)? as u32;
    let dia = num(t.get(8..10)?)? as u32;
    if !(1..=12).contains(&mes) || !(1..=31).contains(&dia) || !(1970..=2200).contains(&ano) {
        return None;
    }
    let mut seg = dias_desde_epoca(ano, mes, dia) * 86_400;
    let resto = &t[10..];
    if resto.is_empty() {
        return Some(seg);
    }
    let resto = resto.strip_prefix(['T', 't', ' '])?;
    let h = num(resto.get(0..2)?)?;
    let mi = num(resto.get(3..5)?)?;
    let s = resto.get(6..8).and_then(num).unwrap_or(0);
    if h > 23 || mi > 59 || s > 60 {
        return None;
    }
    seg += h * 3600 + mi * 60 + s;
    // Fuso: procura Z ou +/- depois da hora.
    let depois = &resto[5.min(resto.len())..];
    if let Some(i) = depois.find(['+', '-']) {
        let f = &depois[i..];
        let sinal = if f.starts_with('-') { -1 } else { 1 };
        let fh = f.get(1..3).and_then(num).unwrap_or(0);
        let fm = f.get(4..6).and_then(num).unwrap_or(0);
        seg -= sinal * (fh * 3600 + fm * 60);
    }
    Some(seg)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn converte() {
        assert_eq!(unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix("2024-05-01T12:34:56Z"), Some(1_714_566_896));
        assert_eq!(unix("2024-05-01T12:34:56.123+03:00"), Some(1_714_566_896 - 3 * 3600));
        assert_eq!(unix("2024-02-29"), Some(1_709_164_800));
        assert_eq!(unix("ontem"), None);
        assert_eq!(unix("2024-13-01"), None);
    }
}
