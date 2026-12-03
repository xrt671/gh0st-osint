//! Extracción local de metadatos de archivos.
//!
//! - Sin red: nada de lo que hay aquí abre conexiones.
//! - Solo lectura: se analiza una copia en memoria; el archivo nunca se modifica ni se ejecuta, y
//!   no se resuelve ninguna referencia externa (enlaces, plantillas, XInclude, entidades XML).
//! - Entradas hostiles: cada parser tiene límites de tamaño y de número de elementos, y se
//!   ejecuta aislado con `catch_unwind`; un fallo en uno no impide los demás y se informa como
//!   aviso.
//!
//! Formatos: imágenes con EXIF (JPEG, TIFF, PNG, WebP, HEIF), fragmentos de texto PNG, XMP en
//! cualquier archivo, PDF (diccionario `Info`, también dentro de flujos de objetos), OOXML
//! (DOCX, XLSX, PPTX) y OpenDocument.

mod exif;
mod office;
mod pdf;
mod png;
mod sensitive;
mod text;
mod xml;
mod xmp;

use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};

use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub use sensitive::{Finding, FindingKind};

/// Límites de análisis. Los valores por defecto son suficientes para documentos reales y cortan
/// las bombas de descompresión.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Archivos mayores solo se identifican por sus hashes.
    pub max_parse_bytes: u64,
    /// Bytes descomprimidos en total (ZIP, flujos PDF, zTXt).
    pub max_inflated_bytes: u64,
    /// Tamaño máximo de una parte descomprimida.
    pub max_part_bytes: u64,
    pub max_zip_entries: usize,
    pub max_fields: usize,
    /// Caracteres de un valor.
    pub max_value_chars: usize,
    /// Bytes de un bloque de metadatos conservado como artefacto.
    pub max_segment_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_parse_bytes: 128 * 1024 * 1024,
            max_inflated_bytes: 64 * 1024 * 1024,
            max_part_bytes: 16 * 1024 * 1024,
            max_zip_entries: 20_000,
            max_fields: 2_000,
            max_value_chars: 2_000,
            max_segment_bytes: 1024 * 1024,
        }
    }
}

/// Tipo de archivo, según su contenido (no según la extensión).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Jpeg,
    Png,
    Tiff,
    Webp,
    Heif,
    Gif,
    Pdf,
    Docx,
    Xlsx,
    Pptx,
    /// OOXML de otro tipo (p. ej. Visio).
    Ooxml,
    Odt,
    Ods,
    Odp,
    /// OpenDocument de otro tipo.
    Odf,
    Zip,
    Unknown,
}

impl Format {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jpeg => "jpeg",
            Self::Png => "png",
            Self::Tiff => "tiff",
            Self::Webp => "webp",
            Self::Heif => "heif",
            Self::Gif => "gif",
            Self::Pdf => "pdf",
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
            Self::Ooxml => "ooxml",
            Self::Odt => "odt",
            Self::Ods => "ods",
            Self::Odp => "odp",
            Self::Odf => "odf",
            Self::Zip => "zip",
            Self::Unknown => "unknown",
        }
    }

    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Tiff => "image/tiff",
            Self::Webp => "image/webp",
            Self::Heif => "image/heif",
            Self::Gif => "image/gif",
            Self::Pdf => "application/pdf",
            Self::Docx => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            Self::Xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            Self::Pptx => {
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            }
            Self::Odt => "application/vnd.oasis.opendocument.text",
            Self::Ods => "application/vnd.oasis.opendocument.spreadsheet",
            Self::Odp => "application/vnd.oasis.opendocument.presentation",
            Self::Ooxml | Self::Odf | Self::Zip => "application/zip",
            Self::Unknown => "application/octet-stream",
        }
    }

    const fn is_image(self) -> bool {
        matches!(
            self,
            Self::Jpeg | Self::Png | Self::Tiff | Self::Webp | Self::Heif
        )
    }
}

/// Qué representa un campo, cuando se sabe. Permite agrupar campos equivalentes de formatos
/// distintos (`Artist` de EXIF, `dc:creator` de XMP, `/Author` de PDF).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Autor declarado.
    Author,
    /// Última persona que lo guardó.
    LastEditor,
    /// Otras personas: autores de comentarios o revisiones, responsable, quien lo imprimió.
    Person,
    /// Programa que lo creó o modificó.
    Software,
    Organization,
    Created,
    Modified,
    Title,
    Subject,
    Keywords,
    /// Cámara, escáner o equipo.
    Device,
    /// Número de serie del equipo o del objetivo.
    Serial,
    /// Plantilla del documento (puede revelar rutas locales).
    Template,
    /// Recurso externo enlazado (URL o ruta).
    ExternalLink,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Author => "author",
            Self::LastEditor => "last_editor",
            Self::Person => "person",
            Self::Software => "software",
            Self::Organization => "organization",
            Self::Created => "created",
            Self::Modified => "modified",
            Self::Title => "title",
            Self::Subject => "subject",
            Self::Keywords => "keywords",
            Self::Device => "device",
            Self::Serial => "serial",
            Self::Template => "template",
            Self::ExternalLink => "external_link",
        }
    }
}

/// Un valor de metadatos tal como aparece en el archivo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    /// Nombre en su formato de origen (`exif.Model`, `pdf.Producer`, `core.creator`).
    pub key: String,
    pub value: String,
    pub role: Option<Role>,
    /// Bloque del que procede (índice en [`Report::segments`]).
    pub segment: usize,
    /// Para fechas reconocidas: forma ISO 8601.
    pub normalized: Option<String>,
}

/// Bloque de metadatos original (EXIF, XMP, `docProps/core.xml`…), conservado como evidencia.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    /// Nombre estable (`exif`, `xmp`, `pdf-info`, `docProps/core.xml`).
    pub name: String,
    pub media_type: String,
    pub bytes: Vec<u8>,
    /// El bloque superaba el máximo y se ha recortado.
    pub truncated: bool,
}

/// Posición GPS declarada (grados decimales, WGS 84).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Gps {
    pub latitude: f64,
    pub longitude: f64,
    pub altitude: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
}

/// Resultado del análisis de un archivo. Serializable: el análisis puede hacerse en un
/// subproceso aislado que lo devuelve en JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub format: Format,
    pub size: u64,
    pub hashes: Hashes,
    pub fields: Vec<Field>,
    pub segments: Vec<Segment>,
    pub gps: Option<Gps>,
    pub findings: Vec<Finding>,
    /// Hechos del formato: versión de PDF, cifrado, revisiones incrementales…
    pub properties: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

/// Calcula MD5, SHA-1 y SHA-256 en una sola lectura.
pub fn hash_reader(mut reader: impl Read) -> std::io::Result<(Hashes, u64)> {
    let (mut md5, mut sha1, mut sha256) = (Md5::new(), Sha1::new(), Sha256::new());
    let mut buffer = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        md5.update(chunk);
        sha1.update(chunk);
        sha256.update(chunk);
        total += read as u64;
    }
    Ok((
        Hashes {
            md5: hex::encode(md5.finalize()),
            sha1: hex::encode(sha1.finalize()),
            sha256: hex::encode(sha256.finalize()),
        },
        total,
    ))
}

/// Identifica el formato por su firma.
pub fn detect(bytes: &[u8]) -> Format {
    let starts = |magic: &[u8]| bytes.starts_with(magic);
    if starts(b"\xFF\xD8\xFF") {
        Format::Jpeg
    } else if starts(b"\x89PNG\r\n\x1a\n") {
        Format::Png
    } else if starts(b"II*\0") || starts(b"MM\0*") {
        Format::Tiff
    } else if starts(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        Format::Webp
    } else if bytes.get(4..8) == Some(b"ftyp") && is_heif_brand(bytes.get(8..12)) {
        Format::Heif
    } else if starts(b"GIF87a") || starts(b"GIF89a") {
        Format::Gif
    } else if bytes
        .get(..1024.min(bytes.len()))
        .is_some_and(|head| find(head, b"%PDF-").is_some())
    {
        Format::Pdf
    } else if starts(b"PK\x03\x04") {
        office::detect_zip(bytes)
    } else {
        Format::Unknown
    }
}

fn is_heif_brand(brand: Option<&[u8]>) -> bool {
    matches!(
        brand,
        Some(b"heic" | b"heix" | b"hevc" | b"heim" | b"heis" | b"mif1" | b"msf1" | b"avif")
    )
}

/// Analiza un archivo ya leído en memoria. `hashes` se calculan sobre el archivo completo (puede
/// ser mayor que `bytes` si se superó [`Limits::max_parse_bytes`]).
pub fn analyze(bytes: &[u8], size: u64, hashes: Hashes, limits: &Limits) -> Report {
    let format = detect(bytes);
    let mut out = Collector::new(*limits);
    if size > limits.max_parse_bytes || bytes.len() as u64 > limits.max_parse_bytes {
        out.warn(ghost_core::tr!("archivo de {size} bytes: supera el máximo analizable ({} bytes); solo se calculan sus hashes", "{size}-byte file: over the maximum that can be analyzed ({} bytes); only its hashes are computed",
            limits.max_parse_bytes
        ));
    } else {
        if format.is_image() {
            guarded(&mut out, "EXIF", |out| exif::extract(bytes, out));
        }
        match format {
            Format::Png => guarded(&mut out, "PNG", |out| png::extract(bytes, out)),
            Format::Pdf => guarded(&mut out, "PDF", |out| pdf::extract(bytes, out)),
            Format::Docx
            | Format::Xlsx
            | Format::Pptx
            | Format::Ooxml
            | Format::Odt
            | Format::Ods
            | Format::Odp
            | Format::Odf => guarded(&mut out, "Office", |out| office::extract(bytes, out)),
            _ => {}
        }
        // XMP puede ir en casi cualquier formato. En PDF y PNG comprimido ya lo han buscado
        // sus parsers; en ZIP está dentro de las partes.
        if !matches!(
            format,
            Format::Pdf
                | Format::Png
                | Format::Docx
                | Format::Xlsx
                | Format::Pptx
                | Format::Ooxml
                | Format::Odt
                | Format::Ods
                | Format::Odp
                | Format::Odf
                | Format::Zip
        ) {
            guarded(&mut out, "XMP", |out| xmp::scan(bytes, "xmp", out));
        }
        let fields = out.fields.clone();
        out.findings = sensitive::detect(&fields, out.gps);
    }
    Report {
        format,
        size,
        hashes,
        fields: out.fields,
        segments: out.segments,
        gps: out.gps,
        findings: out.findings,
        properties: out.properties,
        warnings: out.warnings,
    }
}

/// Ejecuta un parser aislado: un pánico se convierte en aviso y no afecta al resto.
fn guarded(out: &mut Collector, name: &str, parse: impl FnOnce(&mut Collector)) {
    let mut scratch = Collector::new(out.limits);
    scratch.inflated = out.inflated;
    let result = catch_unwind(AssertUnwindSafe(|| {
        parse(&mut scratch);
        scratch
    }));
    match result {
        Ok(done) => out.merge(done),
        Err(_) => out.warn(ghost_core::tr!(
            "{name}: el analizador falló con este archivo",
            "{name}: the parser failed on this file"
        )),
    }
}

/// Acumula lo que encuentran los parsers respetando los límites.
#[derive(Debug)]
pub(crate) struct Collector {
    pub limits: Limits,
    pub fields: Vec<Field>,
    pub segments: Vec<Segment>,
    pub gps: Option<Gps>,
    pub findings: Vec<Finding>,
    pub properties: Vec<(String, String)>,
    pub warnings: Vec<String>,
    /// Bytes descomprimidos hasta ahora.
    pub inflated: u64,
    fields_dropped: bool,
}

impl Collector {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            fields: Vec::new(),
            segments: Vec::new(),
            gps: None,
            findings: Vec::new(),
            properties: Vec::new(),
            warnings: Vec::new(),
            inflated: 0,
            fields_dropped: false,
        }
    }

    fn merge(&mut self, other: Self) {
        let offset = self.segments.len();
        self.segments.extend(other.segments);
        for mut field in other.fields {
            field.segment += offset;
            self.push_field(field);
        }
        if self.gps.is_none() {
            self.gps = other.gps;
        }
        self.properties.extend(other.properties);
        self.warnings.extend(other.warnings);
        self.inflated = self.inflated.max(other.inflated);
    }

    pub fn warn(&mut self, message: impl Into<String>) {
        if self.warnings.len() < 50 {
            self.warnings.push(message.into());
        }
    }

    pub fn property(&mut self, key: &str, value: impl Into<String>) {
        self.properties.push((key.to_owned(), value.into()));
    }

    /// Registra un bloque original y devuelve su índice.
    pub fn segment(&mut self, name: &str, media_type: &'static str, bytes: &[u8]) -> usize {
        let max = self.limits.max_segment_bytes;
        self.segments.push(Segment {
            name: name.to_owned(),
            media_type: media_type.to_owned(),
            bytes: bytes[..bytes.len().min(max)].to_vec(),
            truncated: bytes.len() > max,
        });
        self.segments.len() - 1
    }

    /// Añade un campo con su valor limpio (sin controles, espacios normalizados, recortado).
    /// Los valores vacíos se descartan.
    pub fn field(
        &mut self,
        segment: usize,
        key: impl Into<String>,
        value: &str,
        role: Option<Role>,
    ) {
        let value = text::clean(value, self.limits.max_value_chars);
        if value.is_empty() {
            return;
        }
        let normalized = match role {
            Some(Role::Created | Role::Modified) => text::normalize_date(&value),
            _ => None,
        };
        self.push_field(Field {
            key: key.into(),
            value,
            role,
            segment,
            normalized,
        });
    }

    fn push_field(&mut self, field: Field) {
        if self.fields.len() >= self.limits.max_fields {
            if !self.fields_dropped {
                self.fields_dropped = true;
                self.warn(ghost_core::tr!(
                    "demasiados campos: solo se conservan los {} primeros",
                    "too many fields: only the first {} are kept",
                    self.limits.max_fields
                ));
            }
            return;
        }
        if !self.fields.contains(&field) {
            self.fields.push(field);
        }
    }

    /// Reserva `bytes` del presupuesto de descompresión. `false` si se ha agotado.
    pub fn budget(&mut self, bytes: u64) -> bool {
        if self.inflated.saturating_add(bytes) > self.limits.max_inflated_bytes {
            return false;
        }
        self.inflated += bytes;
        true
    }

    /// Descomprime un flujo zlib/deflate respetando los límites.
    pub fn inflate(&mut self, data: &[u8], zlib: bool) -> Option<Vec<u8>> {
        let cap = self
            .limits
            .max_part_bytes
            .min(self.limits.max_inflated_bytes.saturating_sub(self.inflated));
        let mut out = Vec::new();
        let result = if zlib {
            flate2::read::ZlibDecoder::new(data)
                .take(cap + 1)
                .read_to_end(&mut out)
        } else {
            flate2::read::DeflateDecoder::new(data)
                .take(cap + 1)
                .read_to_end(&mut out)
        };
        // Un flujo truncado o con basura al final se acepta con lo que se haya podido leer.
        if result.is_err() && out.is_empty() {
            return None;
        }
        if out.len() as u64 > cap {
            self.warn(ghost_core::tr!(
                "flujo comprimido demasiado grande: se ignora",
                "compressed stream too large: ignored"
            ));
            return None;
        }
        self.inflated += out.len() as u64;
        Some(out)
    }
}

/// Primera aparición de `needle` en `haystack`.
pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Todas las apariciones de `needle`, sin solaparse.
pub(crate) fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut start = 0;
    while let Some(pos) = haystack.get(start..).and_then(|h| find(h, needle)) {
        positions.push(start + pos);
        start += pos + needle.len();
    }
    positions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_known_vector() {
        let (hashes, size) = hash_reader(&b"abc"[..]).unwrap();
        assert_eq!(size, 3);
        assert_eq!(hashes.md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hashes.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            hashes.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn detects_by_content_not_extension() {
        assert_eq!(detect(b"\xFF\xD8\xFF\xE0rest"), Format::Jpeg);
        assert_eq!(detect(b"\x89PNG\r\n\x1a\nrest"), Format::Png);
        assert_eq!(detect(b"%PDF-1.7\n"), Format::Pdf);
        assert_eq!(detect(b"GIF89a"), Format::Gif);
        assert_eq!(detect(b"hello"), Format::Unknown);
    }

    #[test]
    fn oversized_files_are_hashed_only() {
        let limits = Limits {
            max_parse_bytes: 4,
            ..Limits::default()
        };
        let (hashes, size) = hash_reader(&b"%PDF-1.4 /Author (x)"[..]).unwrap();
        let report = analyze(b"%PDF-1.4 /Author (x)", size, hashes, &limits);
        assert!(report.fields.is_empty());
        assert_eq!(report.warnings.len(), 1);
    }
}
