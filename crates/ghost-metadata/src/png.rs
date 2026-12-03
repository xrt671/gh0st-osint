//! Fragmentos de texto de PNG (`tEXt`, `zTXt`, `iTXt`) y fecha de modificación (`tIME`). El
//! EXIF (`eXIf`) lo lee `exif.rs`.

use crate::{Collector, Role, text, xmp};

const MAX_CHUNKS: usize = 10_000;

fn role(keyword: &str) -> Option<Role> {
    Some(match keyword.to_ascii_lowercase().as_str() {
        "author" => Role::Author,
        "software" => Role::Software,
        "creation time" => Role::Created,
        "title" => Role::Title,
        "description" => Role::Subject,
        "source" => Role::Device,
        _ => return None,
    })
}

pub(crate) fn extract(bytes: &[u8], out: &mut Collector) {
    let mut pos = 8;
    let mut raw = Vec::new();
    let mut texts: Vec<(String, String)> = Vec::new();
    let mut modified = None;
    for _ in 0..MAX_CHUNKS {
        let Some(header) = bytes.get(pos..pos + 8) else {
            break;
        };
        let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let kind = &header[4..8];
        let Some(data) = bytes.get(pos + 8..(pos + 8).saturating_add(len)) else {
            out.warn(ghost_core::tr!("PNG truncado", "truncated PNG"));
            break;
        };
        match kind {
            b"tEXt" => {
                if let Some((key, value)) = split_keyword(data) {
                    texts.push((key, text::latin1(value)));
                    raw.extend_from_slice(&header[4..8]);
                    raw.extend_from_slice(data);
                }
            }
            b"zTXt" => {
                if let Some((key, rest)) = split_keyword(data)
                    && let Some((_method, compressed)) = rest.split_first()
                    && let Some(inflated) = out.inflate(compressed, true)
                {
                    texts.push((key, text::latin1(&inflated)));
                    raw.extend_from_slice(&header[4..8]);
                    raw.extend_from_slice(data);
                }
            }
            b"iTXt" => {
                if let Some((key, value)) = itxt(data, out) {
                    raw.extend_from_slice(&header[4..8]);
                    raw.extend_from_slice(data);
                    if key == "XML:com.adobe.xmp" {
                        xmp::parse(value.as_bytes(), "xmp", out);
                    } else {
                        texts.push((key, value));
                    }
                }
            }
            b"tIME" if data.len() == 7 => {
                let year = u16::from_be_bytes([data[0], data[1]]);
                modified = Some(format!(
                    "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                    data[2], data[3], data[4], data[5], data[6]
                ));
            }
            b"IEND" => break,
            _ => {}
        }
        pos = pos + 12 + len;
    }
    if texts.is_empty() && modified.is_none() {
        return;
    }
    let segment = out.segment("png-text", "application/octet-stream", &raw);
    for (key, value) in texts {
        let role = role(&key);
        out.field(segment, format!("png.{key}"), &value, role);
    }
    if let Some(modified) = modified {
        out.field(segment, "png.tIME", &modified, Some(Role::Modified));
    }
}

/// `palabra clave\0resto`. La palabra clave es Latin-1 de 1 a 79 caracteres.
fn split_keyword(data: &[u8]) -> Option<(String, &[u8])> {
    let nul = data.iter().position(|&b| b == 0)?;
    if nul == 0 || nul > 79 {
        return None;
    }
    Some((text::latin1(&data[..nul]), &data[nul + 1..]))
}

fn itxt(data: &[u8], out: &mut Collector) -> Option<(String, String)> {
    let (key, rest) = split_keyword(data)?;
    let (&compressed, rest) = rest.split_first()?;
    let (_method, rest) = rest.split_first()?;
    let lang_end = rest.iter().position(|&b| b == 0)?;
    let rest = &rest[lang_end + 1..];
    let translated_end = rest.iter().position(|&b| b == 0)?;
    let body = &rest[translated_end + 1..];
    let body = if compressed == 1 {
        out.inflate(body, true)?
    } else {
        body.to_vec()
    };
    Some((key, text::lossy(&body)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Limits;

    pub(crate) fn chunk(kind: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&[0, 0, 0, 0]); // CRC: no se comprueba.
        out
    }

    #[test]
    fn reads_text_chunks_and_time() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend(chunk(b"tEXt", b"Author\0Ana"));
        png.extend(chunk(b"iTXt", b"Software\0\0\0\0\0GIMP 2.10"));
        png.extend(chunk(b"tIME", &[0x07, 0xE8, 3, 4, 5, 6, 7]));
        png.extend(chunk(b"IEND", b""));
        let mut out = Collector::new(Limits::default());
        extract(&png, &mut out);
        let get = |k: &str| {
            out.fields
                .iter()
                .find(|f| f.key == k)
                .map(|f| (f.value.clone(), f.role))
        };
        assert_eq!(get("png.Author"), Some(("Ana".into(), Some(Role::Author))));
        assert_eq!(
            get("png.Software"),
            Some(("GIMP 2.10".into(), Some(Role::Software)))
        );
        assert_eq!(
            get("png.tIME").map(|v| v.0),
            Some("2024-03-04T05:06:07Z".into())
        );
    }

    #[test]
    fn length_overflow_is_reported_not_panicking() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, b't', b'E', b'X', b't', 1, 2]);
        let mut out = Collector::new(Limits::default());
        extract(&png, &mut out);
        assert!(out.fields.is_empty());
        assert_eq!(out.warnings.len(), 1);
    }
}
