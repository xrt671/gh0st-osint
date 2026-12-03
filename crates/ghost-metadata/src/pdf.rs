//! PDF: diccionario de información (`/Info`), flujos XMP (`/Type /Metadata`), versión, cifrado y
//! revisiones incrementales.
//!
//! No es un lector de PDF completo: busca los objetos por su cabecera (`N G obj`), lo que
//! también funciona con tablas de referencias dañadas, y descomprime solo los flujos de objetos
//! (`/ObjStm`) y de metadatos, con los límites de [`crate::Limits`]. Las versiones anteriores
//! del diccionario `Info` que dejan las actualizaciones incrementales se conservan: suelen
//! revelar autores o programas que la última versión ya no muestra.

use std::collections::BTreeSet;

use regex::bytes::Regex;

use crate::{Collector, Role, find, find_all, text, xmp};

const MAX_OBJECTS: usize = 200_000;
const MAX_DEPTH: usize = 32;
const MAX_ITEMS: usize = 4_096;

fn role(key: &str) -> Option<Role> {
    Some(match key {
        "Author" => Role::Author,
        "Creator" | "Producer" => Role::Software,
        "CreationDate" => Role::Created,
        "ModDate" => Role::Modified,
        "Title" => Role::Title,
        "Subject" => Role::Subject,
        "Keywords" => Role::Keywords,
        "Company" => Role::Organization,
        "SourceModified" => Role::Modified,
        _ => return None,
    })
}

#[derive(Debug, Clone, PartialEq)]
enum Obj {
    Dict(Vec<(String, Obj)>),
    Array(Vec<Obj>),
    Str(Vec<u8>),
    Name(String),
    Int(i64),
    Ref(u32),
    Other,
}

impl Obj {
    fn get(&self, key: &str) -> Option<&Obj> {
        match self {
            Self::Dict(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn is_name(&self, name: &str) -> bool {
        matches!(self, Self::Name(n) if n == name)
    }

    fn int(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            _ => None,
        }
    }
}

/// Lector de objetos PDF sobre un fragmento de bytes.
struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
    items: usize,
}

const fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'\0')
}

const fn is_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

impl<'a> Parser<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Self {
            data,
            pos,
            items: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if is_ws(b) {
                self.pos += 1;
            } else if b == b'%' {
                while let Some(c) = self.peek() {
                    if c == b'\n' || c == b'\r' {
                        break;
                    }
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn token(&mut self) -> &'a [u8] {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if is_ws(b) || is_delim(b) {
                break;
            }
            self.pos += 1;
        }
        &self.data[start..self.pos]
    }

    fn object(&mut self, depth: usize) -> Option<Obj> {
        self.items += 1;
        if depth > MAX_DEPTH || self.items > MAX_ITEMS {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'<' if self.data.get(self.pos + 1) == Some(&b'<') => {
                self.pos += 2;
                let mut entries = Vec::new();
                loop {
                    self.skip_ws();
                    match self.peek()? {
                        b'>' => {
                            self.pos += 2;
                            return Some(Obj::Dict(entries));
                        }
                        b'/' => {
                            self.pos += 1;
                            let key = name(self.token());
                            let value = self.object(depth + 1)?;
                            entries.push((key, value));
                        }
                        _ => {
                            // Basura dentro del diccionario: se salta un token.
                            self.pos += 1;
                            self.token();
                        }
                    }
                }
            }
            b'<' => {
                self.pos += 1;
                let start = self.pos;
                let end = start + self.data[start..].iter().position(|&b| b == b'>')?;
                self.pos = end + 1;
                Some(Obj::Str(hex_string(&self.data[start..end])))
            }
            b'(' => self.literal().map(Obj::Str),
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_ws();
                    if self.peek()? == b']' {
                        self.pos += 1;
                        return Some(Obj::Array(items));
                    }
                    items.push(self.object(depth + 1)?);
                }
            }
            b'/' => {
                self.pos += 1;
                Some(Obj::Name(name(self.token())))
            }
            b'>' | b')' | b']' | b'{' | b'}' => {
                self.pos += 1;
                Some(Obj::Other)
            }
            _ => {
                let token = self.token();
                if token.is_empty() {
                    self.pos += 1;
                    return Some(Obj::Other);
                }
                let Some(number) = std::str::from_utf8(token)
                    .ok()
                    .and_then(|t| t.parse::<i64>().ok())
                else {
                    return Some(Obj::Other);
                };
                // ¿Referencia `N G R`?
                let save = self.pos;
                self.skip_ws();
                let generation = self.token();
                if !generation.is_empty() && generation.iter().all(u8::is_ascii_digit) {
                    self.skip_ws();
                    if self.peek() == Some(b'R')
                        && self
                            .data
                            .get(self.pos + 1)
                            .is_none_or(|&b| is_ws(b) || is_delim(b))
                    {
                        self.pos += 1;
                        return Some(u32::try_from(number).map_or(Obj::Other, Obj::Ref));
                    }
                }
                self.pos = save;
                Some(Obj::Int(number))
            }
        }
    }

    /// Cadena literal con paréntesis anidados y escapes (PDF 32000-1 §7.3.4.2).
    fn literal(&mut self) -> Option<Vec<u8>> {
        self.pos += 1;
        let mut out = Vec::new();
        let mut depth = 1;
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'\\' => {
                    let escaped = self.peek()?;
                    self.pos += 1;
                    match escaped {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'\r' => {
                            if self.peek() == Some(b'\n') {
                                self.pos += 1;
                            }
                        }
                        b'\n' => {}
                        b'0'..=b'7' => {
                            let mut value = u32::from(escaped - b'0');
                            for _ in 0..2 {
                                match self.peek() {
                                    Some(d @ b'0'..=b'7') => {
                                        value = value * 8 + u32::from(d - b'0');
                                        self.pos += 1;
                                    }
                                    _ => break,
                                }
                            }
                            out.push((value & 0xFF) as u8);
                        }
                        other => out.push(other),
                    }
                }
                b'(' => {
                    depth += 1;
                    out.push(b);
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(out);
                    }
                    out.push(b);
                }
                _ => out.push(b),
            }
            if out.len() > 64 * 1024 {
                return None;
            }
        }
        None
    }
}

/// Nombre con escapes `#xx` resueltos.
fn name(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'#'
            && let Some(byte) = raw
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(byte);
            i += 3;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_string(raw: &[u8]) -> Vec<u8> {
    let digits: Vec<u8> = raw
        .iter()
        .filter_map(|&b| char::from(b).to_digit(16).map(|d| d as u8))
        .collect();
    digits
        .chunks(2)
        .map(|pair| (pair[0] << 4) | pair.get(1).copied().unwrap_or(0))
        .collect()
}

/// Texto de una cadena PDF: UTF-16BE o UTF-8 con BOM, o PDFDocEncoding.
fn decode_string(bytes: &[u8]) -> String {
    match bytes {
        [0xFE, 0xFF, rest @ ..] => text::utf16_be(rest),
        [0xEF, 0xBB, 0xBF, rest @ ..] => text::lossy(rest),
        _ => text::latin1(bytes),
    }
}

/// Objeto indirecto encontrado en el archivo.
struct Located {
    number: u32,
    /// Posición del diccionario (tras `obj`).
    body: usize,
    /// Posición de la cabecera `N G obj`.
    header: usize,
}

fn locate_objects(bytes: &[u8]) -> Vec<Located> {
    #[allow(clippy::unwrap_used)] // Expresión constante.
    let pattern =
        Regex::new(r"(?-u)(?:^|[^0-9])(\d{1,10})[ \t\r\n\f\x00]+\d{1,5}[ \t\r\n\f\x00]+obj\b")
            .unwrap();
    pattern
        .captures_iter(bytes)
        .take(MAX_OBJECTS)
        .filter_map(|c| {
            let number = std::str::from_utf8(c.get(1)?.as_bytes())
                .ok()?
                .parse()
                .ok()?;
            Some(Located {
                number,
                body: c.get(0)?.end(),
                header: c.get(1)?.start(),
            })
        })
        .collect()
}

/// Datos de un flujo cuyo diccionario termina en `after_dict`.
fn stream_data<'a>(bytes: &'a [u8], dict: &Obj, after_dict: usize) -> Option<&'a [u8]> {
    let mut p = Parser::new(bytes, after_dict);
    p.skip_ws();
    if !bytes.get(p.pos..)?.starts_with(b"stream") {
        return None;
    }
    let mut start = p.pos + b"stream".len();
    if bytes.get(start) == Some(&b'\r') {
        start += 1;
    }
    if bytes.get(start) == Some(&b'\n') {
        start += 1;
    }
    let declared = dict
        .get("Length")
        .and_then(Obj::int)
        .and_then(|l| usize::try_from(l).ok())
        .filter(|&l| bytes.get(start..start.saturating_add(l)).is_some());
    let end = match declared {
        Some(length) => start + length,
        None => start + find(&bytes[start..], b"endstream")?,
    };
    Some(&bytes[start..end])
}

/// Descomprime un flujo si su filtro es Flate (o no tiene filtro). Otros filtros se ignoran.
fn decode_stream(dict: &Obj, data: &[u8], out: &mut Collector) -> Option<Vec<u8>> {
    let flate = match dict.get("Filter") {
        None => false,
        Some(f) if f.is_name("FlateDecode") || f.is_name("Fl") => true,
        Some(Obj::Array(filters))
            if filters.len() == 1
                && (filters[0].is_name("FlateDecode") || filters[0].is_name("Fl")) =>
        {
            true
        }
        Some(_) => return None,
    };
    if flate {
        out.inflate(data, true)
    } else {
        Some(data.to_vec())
    }
}

/// Diccionario `Info` y su texto original.
struct InfoDict {
    dict: Obj,
    raw: Vec<u8>,
}

pub(crate) fn extract(bytes: &[u8], out: &mut Collector) {
    if let Some(at) = find(&bytes[..bytes.len().min(1024)], b"%PDF-") {
        let version: String = bytes[at + 5..]
            .iter()
            .take(4)
            .take_while(|b| b.is_ascii_digit() || **b == b'.')
            .map(|&b| char::from(b))
            .collect();
        if !version.is_empty() {
            out.property("pdf.version", version);
        }
    }
    let eofs = find_all(bytes, b"%%EOF").len();
    if eofs > 1 {
        out.property("pdf.incremental_updates", (eofs - 1).to_string());
    }
    let encrypted = find(bytes, b"/Encrypt").is_some();
    if encrypted {
        out.property("pdf.encrypted", "true");
        out.warn(ghost_core::tr!(
            "PDF cifrado: el diccionario Info no se puede leer sin descifrarlo",
            "encrypted PDF: the Info dictionary cannot be read without decrypting it"
        ));
    }

    let objects = locate_objects(bytes);
    let info_refs = info_references(bytes);

    // Diccionarios Info: objetos directos con ese número (todas sus versiones) y, si no hay,
    // los que están dentro de flujos de objetos comprimidos.
    let mut infos: Vec<InfoDict> = Vec::new();
    let mut xmp_streams = 0;
    for located in &objects {
        let mut parser = Parser::new(bytes, located.body);
        let Some(dict) = parser.object(0) else {
            continue;
        };
        if !encrypted && info_refs.contains(&located.number) && matches!(dict, Obj::Dict(_)) {
            infos.push(InfoDict {
                raw: bytes[located.header..parser.pos].to_vec(),
                dict,
            });
            continue;
        }
        let is_metadata = dict.get("Type").is_some_and(|t| t.is_name("Metadata"));
        let is_objstm = dict.get("Type").is_some_and(|t| t.is_name("ObjStm"));
        if !(is_metadata || is_objstm) {
            continue;
        }
        let Some(data) = stream_data(bytes, &dict, parser.pos) else {
            continue;
        };
        if is_metadata && xmp_streams < 8 {
            if let Some(decoded) = decode_stream(&dict, data, out) {
                xmp_streams += 1;
                xmp::scan(&decoded, "xmp", out);
            }
        } else if is_objstm
            && !encrypted
            && !info_refs.is_empty()
            && let Some(decoded) = decode_stream(&dict, data, out)
        {
            infos.extend(from_object_stream(&dict, &decoded, &info_refs));
        }
    }

    let count = infos.len();
    for (index, info) in infos.into_iter().enumerate() {
        let current = index + 1 == count;
        let segment_name = if current {
            "pdf-info"
        } else {
            "pdf-info-previous"
        };
        let segment = out.segment(segment_name, "text/plain", &info.raw);
        let Obj::Dict(entries) = info.dict else {
            continue;
        };
        for (key, value) in entries {
            let Obj::Str(raw) = value else {
                continue;
            };
            let prefix = if current { "pdf" } else { "pdf.previous" };
            out.field(
                segment,
                format!("{prefix}.{key}"),
                &decode_string(&raw),
                role(&key),
            );
        }
    }
    if count > 1 {
        out.property("pdf.info_versions", count.to_string());
    }
}

/// Números de objeto a los que apunta `/Info` en los trailers (todas las revisiones).
fn info_references(bytes: &[u8]) -> BTreeSet<u32> {
    #[allow(clippy::unwrap_used)] // Expresión constante.
    let pattern =
        Regex::new(r"(?-u)/Info[ \t\r\n\f\x00]*(\d{1,10})[ \t\r\n\f\x00]+\d{1,5}[ \t\r\n\f\x00]+R")
            .unwrap();
    pattern
        .captures_iter(bytes)
        .take(64)
        .filter_map(|c| std::str::from_utf8(c.get(1)?.as_bytes()).ok()?.parse().ok())
        .collect()
}

/// Objetos `Info` dentro de un flujo de objetos: cabecera de pares «número desplazamiento» y
/// objetos a partir de `/First`.
fn from_object_stream(dict: &Obj, data: &[u8], wanted: &BTreeSet<u32>) -> Vec<InfoDict> {
    let (Some(n), Some(first)) = (
        dict.get("N").and_then(Obj::int),
        dict.get("First").and_then(Obj::int),
    ) else {
        return Vec::new();
    };
    let (Ok(n), Ok(first)) = (usize::try_from(n), usize::try_from(first)) else {
        return Vec::new();
    };
    let mut header = Parser::new(data, 0);
    let mut found = Vec::new();
    for _ in 0..n.min(MAX_OBJECTS) {
        let (Some(Obj::Int(number)), Some(Obj::Int(offset))) = (header.object(0), header.object(0))
        else {
            break;
        };
        header.items = 0;
        let (Ok(number), Ok(offset)) = (u32::try_from(number), usize::try_from(offset)) else {
            break;
        };
        if !wanted.contains(&number) {
            continue;
        }
        let start = first.saturating_add(offset);
        if start >= data.len() {
            continue;
        }
        let mut parser = Parser::new(data, start);
        if let Some(obj @ Obj::Dict(_)) = parser.object(0) {
            found.push(InfoDict {
                raw: data[start..parser.pos].to_vec(),
                dict: obj,
            });
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Limits;

    fn run(pdf: &[u8]) -> Collector {
        let mut out = Collector::new(Limits::default());
        extract(pdf, &mut out);
        out
    }

    fn get<'a>(out: &'a Collector, key: &str) -> Option<&'a str> {
        out.fields
            .iter()
            .find(|f| f.key == key)
            .map(|f| f.value.as_str())
    }

    #[test]
    fn reads_info_dictionary_with_escapes_and_utf16() {
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n\
            2 0 obj\n<< /Author (Ana \\(QA\\) Garc\\355a) /Producer <FEFF004C0069006200720065> \
            /CreationDate (D:20240102030405+01'00') /Custom#20Key (x) >>\nendobj\n\
            trailer\n<< /Root 1 0 R /Info 2 0 R >>\n%%EOF\n";
        let out = run(pdf);
        assert_eq!(get(&out, "pdf.Author"), Some("Ana (QA) García"));
        assert_eq!(get(&out, "pdf.Producer"), Some("Libre"));
        assert_eq!(get(&out, "pdf.Custom Key"), Some("x"));
        let created = out
            .fields
            .iter()
            .find(|f| f.key == "pdf.CreationDate")
            .unwrap();
        assert_eq!(
            created.normalized.as_deref(),
            Some("2024-01-02T03:04:05+01:00")
        );
        assert!(
            out.properties
                .contains(&("pdf.version".into(), "1.7".into()))
        );
    }

    #[test]
    fn keeps_previous_info_versions_from_incremental_updates() {
        let pdf = b"%PDF-1.4\n2 0 obj\n<< /Author (Old Author) >>\nendobj\ntrailer\n<< /Info 2 0 R >>\n%%EOF\n\
            2 0 obj\n<< /Author (New Author) >>\nendobj\ntrailer\n<< /Info 2 0 R /Prev 9 >>\n%%EOF\n";
        let out = run(pdf);
        assert_eq!(get(&out, "pdf.Author"), Some("New Author"));
        assert_eq!(get(&out, "pdf.previous.Author"), Some("Old Author"));
        assert!(
            out.properties
                .contains(&("pdf.incremental_updates".into(), "1".into()))
        );
    }

    #[test]
    fn reads_info_inside_compressed_object_stream() {
        use std::io::Write;
        let objects = b"5 0 << /Author (Hidden) /Creator (Word) >>";
        let header_len = 4; // "5 0 "
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(objects).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut pdf = format!(
            "%PDF-1.5\n7 0 obj\n<< /Type /ObjStm /N 1 /First {header_len} /Filter /FlateDecode /Length {} >>\nstream\n",
            compressed.len()
        )
        .into_bytes();
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(
            b"\nendstream\nendobj\n8 0 obj\n<< /Type /XRef /Info 5 0 R >>\nendobj\n%%EOF\n",
        );
        let out = run(&pdf);
        assert_eq!(get(&out, "pdf.Author"), Some("Hidden"));
        assert_eq!(get(&out, "pdf.Creator"), Some("Word"));
    }

    #[test]
    fn reads_compressed_xmp_metadata_stream() {
        use std::io::Write;
        let xmp = br#"<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="r"><rdf:Description xmlns:pdf="p" pdf:Producer="Skia/PDF"/></rdf:RDF></x:xmpmeta>"#;
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(xmp).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut pdf = format!(
            "%PDF-1.6\n3 0 obj\n<</Type/Metadata/Subtype/XML/Filter/FlateDecode/Length {}>>stream\r\n",
            compressed.len()
        )
        .into_bytes();
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"endstream\nendobj\n%%EOF");
        let out = run(&pdf);
        assert_eq!(get(&out, "xmp.pdf:Producer"), Some("Skia/PDF"));
    }

    #[test]
    fn encrypted_documents_are_flagged() {
        let pdf = b"%PDF-1.7\n2 0 obj\n<< /Author (\x8a\x91) >>\nendobj\ntrailer\n<< /Info 2 0 R /Encrypt 9 0 R >>\n%%EOF";
        let out = run(pdf);
        assert!(get(&out, "pdf.Author").is_none());
        assert!(
            out.properties
                .contains(&("pdf.encrypted".into(), "true".into()))
        );
    }
}
