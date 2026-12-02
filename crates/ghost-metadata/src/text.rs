//! Limpieza de texto y normalización de fechas.

/// Quita caracteres de control (y el byte nulo de relleno de EXIF), normaliza espacios y recorta
/// a `max` caracteres.
pub(crate) fn clean(value: &str, max: usize) -> String {
    let collapsed = value
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let collapsed: String = collapsed
        .chars()
        .filter(|c| !matches!(c, '\u{feff}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'))
        .collect();
    if collapsed.chars().count() <= max {
        collapsed
    } else {
        let mut cut: String = collapsed.chars().take(max).collect();
        cut.push('…');
        cut
    }
}

/// Texto de bytes en UTF-8 con sustitución de secuencias no válidas.
pub(crate) fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Latin-1 (y PDFDocEncoding, que coincide en los caracteres imprimibles habituales).
pub(crate) fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// UTF-16 big-endian sin BOM.
pub(crate) fn utf16_be(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Convierte las fechas de metadatos habituales a ISO 8601:
/// - EXIF `2023:05:01 10:20:30`
/// - PDF `D:20230501102030+02'00'`
/// - ISO/XMP `2023-05-01T10:20:30Z`, `2023-05-01`
///
/// Devuelve `None` si no se reconoce o la fecha no es plausible.
pub(crate) fn normalize_date(value: &str) -> Option<String> {
    let value = value.trim();
    let value = value.strip_prefix("D:").unwrap_or(value);
    let digits: Vec<u32> = value
        .chars()
        .take_while(|c| !matches!(c, 'Z' | '+' | 'z'))
        .filter_map(|c| c.to_digit(10))
        .collect();
    let number = |range: std::ops::Range<usize>| -> Option<u32> {
        digits
            .get(range)
            .map(|d| d.iter().fold(0, |acc, x| acc * 10 + x))
    };
    let year = number(0..4)?;
    let month = number(4..6).unwrap_or(1);
    let day = number(6..8).unwrap_or(1);
    if !(1970..=2100).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let date = format!("{year:04}-{month:02}-{day:02}");
    let (Some(hour), Some(minute)) = (number(8..10), number(10..12)) else {
        return Some(date);
    };
    let second = number(12..14).unwrap_or(0);
    if hour > 23 || minute > 59 || second > 60 {
        return Some(date);
    }
    Some(format!(
        "{date}T{hour:02}:{minute:02}:{second:02}{}",
        offset(value).unwrap_or_default()
    ))
}

/// Zona horaria al final del valor (`Z`, `+02:00`, `+02'00'`, `-0500`).
fn offset(value: &str) -> Option<String> {
    if value.ends_with('Z') || value.ends_with("Z'") {
        return Some("Z".into());
    }
    // La parte de la hora empieza tras la fecha; buscamos el último signo después de la «T» o
    // del bloque de 14 dígitos.
    let time_start = value.find(['T', ' ']).unwrap_or(8.min(value.len()));
    let tail = &value[time_start..];
    let sign_pos = tail.rfind(['+', '-'])?;
    let sign = &tail[sign_pos..=sign_pos];
    let digits: String = tail[sign_pos + 1..]
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    if digits.len() < 2 {
        return None;
    }
    let minutes = digits.get(2..4).unwrap_or("00");
    Some(format!("{sign}{}:{minutes}", &digits[..2]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_controls_and_whitespace() {
        assert_eq!(clean("  Canon\0\0 EOS\t5D \n", 100), "Canon EOS 5D");
        assert_eq!(clean("abcdef", 3), "abc…");
        assert_eq!(clean("a\u{202e}b", 10), "ab");
    }

    #[test]
    fn normalizes_common_date_formats() {
        assert_eq!(
            normalize_date("2023:05:01 10:20:30").as_deref(),
            Some("2023-05-01T10:20:30")
        );
        assert_eq!(
            normalize_date("D:20230501102030+02'00'").as_deref(),
            Some("2023-05-01T10:20:30+02:00")
        );
        assert_eq!(
            normalize_date("D:20230501102030Z").as_deref(),
            Some("2023-05-01T10:20:30Z")
        );
        assert_eq!(
            normalize_date("2023-05-01T10:20:30Z").as_deref(),
            Some("2023-05-01T10:20:30Z")
        );
        assert_eq!(
            normalize_date("2023-05-01T10:20:30-05:00").as_deref(),
            Some("2023-05-01T10:20:30-05:00")
        );
        assert_eq!(normalize_date("2023-05-01").as_deref(), Some("2023-05-01"));
        assert_eq!(normalize_date("0000:00:00 00:00:00"), None);
        assert_eq!(normalize_date("hola"), None);
    }

    #[test]
    fn decodes_pdf_text_encodings() {
        assert_eq!(utf16_be(&[0, b'A', 0, 0xF1]), "Añ");
        assert_eq!(latin1(&[0x41, 0xF1]), "Añ");
    }
}
