//! Documentos ofimáticos en ZIP: OOXML (DOCX, XLSX, PPTX) y OpenDocument (ODT, ODS, ODP).
//!
//! Se leen solo partes conocidas de metadatos, con límites de tamaño por parte y en total
//! (bombas ZIP). Nunca se extrae nada a disco ni se siguen las relaciones externas: solo se
//! registran.

use std::io::{Cursor, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};

use zip::ZipArchive;

use crate::xml::{self, Item};
use crate::{Collector, Format, Role};

type Archive<'a> = ZipArchive<Cursor<&'a [u8]>>;

/// Tipo de documento según su contenido.
pub(crate) fn detect_zip(bytes: &[u8]) -> Format {
    catch_unwind(AssertUnwindSafe(|| {
        let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
            return Format::Unknown;
        };
        if archive.index_for_name("[Content_Types].xml").is_some() {
            return if archive.index_for_name("word/document.xml").is_some() {
                Format::Docx
            } else if archive.index_for_name("xl/workbook.xml").is_some() {
                Format::Xlsx
            } else if archive.index_for_name("ppt/presentation.xml").is_some() {
                Format::Pptx
            } else {
                Format::Ooxml
            };
        }
        let mut mimetype = String::new();
        if let Ok(file) = archive.by_name("mimetype") {
            let _ = file.take(200).read_to_string(&mut mimetype);
        }
        match mimetype.trim() {
            "application/vnd.oasis.opendocument.text" => Format::Odt,
            "application/vnd.oasis.opendocument.spreadsheet" => Format::Ods,
            "application/vnd.oasis.opendocument.presentation" => Format::Odp,
            m if m.starts_with("application/vnd.oasis.opendocument.") => Format::Odf,
            _ => Format::Zip,
        }
    }))
    .unwrap_or(Format::Unknown)
}

pub(crate) fn extract(bytes: &[u8], out: &mut Collector) {
    let mut archive = match ZipArchive::new(Cursor::new(bytes)) {
        Ok(a) => a,
        Err(error) => {
            out.warn(ghost_core::tr!(
                "ZIP ilegible: {error}",
                "unreadable ZIP: {error}"
            ));
            return;
        }
    };
    if archive.len() > out.limits.max_zip_entries {
        out.warn(ghost_core::tr!(
            "ZIP con {} entradas: demasiadas, no se analiza",
            "ZIP with {} entries: too many, not analyzed",
            archive.len()
        ));
        return;
    }
    if archive.index_for_name("[Content_Types].xml").is_some() {
        ooxml(&mut archive, out);
    } else {
        odf(&mut archive, out);
    }
}

/// Lee una parte respetando los límites. `None` si no existe o es demasiado grande.
fn read_part(archive: &mut Archive<'_>, name: &str, out: &mut Collector) -> Option<Vec<u8>> {
    let file = archive.by_name(name).ok()?;
    let declared = file.size();
    let max = out.limits.max_part_bytes;
    if declared > max || !out.budget(declared) {
        out.warn(ghost_core::tr!(
            "{name}: demasiado grande, no se analiza",
            "{name}: too large, not analyzed"
        ));
        return None;
    }
    let mut data = Vec::new();
    // El tamaño declarado puede mentir: se lee como mucho el máximo.
    if file.take(max + 1).read_to_end(&mut data).is_err() {
        out.warn(ghost_core::tr!(
            "{name}: no se pudo descomprimir",
            "{name}: could not be decompressed"
        ));
        return None;
    }
    if data.len() as u64 > max {
        out.warn(ghost_core::tr!(
            "{name}: demasiado grande, no se analiza",
            "{name}: too large, not analyzed"
        ));
        return None;
    }
    Some(data)
}

fn names(archive: &Archive<'_>) -> Vec<String> {
    archive
        .file_names()
        .filter_map(Result::ok)
        .map(|n| n.to_string())
        .collect()
}

fn ooxml(archive: &mut Archive<'_>, out: &mut Collector) {
    let core_role = |name: &str| {
        Some(match name {
            "creator" => Role::Author,
            "lastModifiedBy" => Role::LastEditor,
            "created" => Role::Created,
            "modified" => Role::Modified,
            "title" => Role::Title,
            "subject" | "description" => Role::Subject,
            "keywords" => Role::Keywords,
            _ => return None,
        })
    };
    if let Some(data) = read_part(archive, "docProps/core.xml", out) {
        let segment = out.segment("docProps/core.xml", "application/xml", &data);
        for (path, value) in texts(&data, out) {
            let Some(name) = path.last().map(|n| xml::local(n).to_owned()) else {
                continue;
            };
            out.field(segment, format!("core.{name}"), &value, core_role(&name));
        }
    }

    if let Some(data) = read_part(archive, "docProps/app.xml", out) {
        let segment = out.segment("docProps/app.xml", "application/xml", &data);
        for (path, value) in texts(&data, out) {
            // Propiedad = hijo directo de la raíz (`TitlesOfParts` aunque el valor esté en un
            // `vt:vector`).
            let Some(name) = path.get(1).map(|n| xml::local(n).to_owned()) else {
                continue;
            };
            if name == "HeadingPairs" {
                continue;
            }
            let role = match name.as_str() {
                "Application" => Some(Role::Software),
                "Company" => Some(Role::Organization),
                "Manager" => Some(Role::Person),
                "Template" => Some(Role::Template),
                _ => None,
            };
            out.field(segment, format!("app.{name}"), &value, role);
        }
    }

    if let Some(data) = read_part(archive, "docProps/custom.xml", out) {
        let segment = out.segment("docProps/custom.xml", "application/xml", &data);
        let text = xml::decode(&data);
        let mut current = String::new();
        let mut found = Vec::new();
        let _ = xml::walk(&text, out.limits.max_fields, |item| match item {
            Item::Attr {
                name: "name",
                value,
                ..
            } => current = value,
            Item::Text { text, .. } if !current.is_empty() => found.push((current.clone(), text)),
            _ => {}
        });
        for (name, value) in found {
            out.field(segment, format!("custom.{name}"), &value, None);
        }
    }

    // Personas que han comentado o revisado: no siempre coinciden con el autor declarado.
    let all = names(archive);
    let people_parts: Vec<String> = all
        .iter()
        .filter(|n| {
            matches!(
                n.as_str(),
                "word/comments.xml"
                    | "word/people.xml"
                    | "word/document.xml"
                    | "ppt/commentAuthors.xml"
                    | "ppt/authors.xml"
            ) || (n.starts_with("xl/comments") && n.ends_with(".xml"))
                || (n.starts_with("xl/persons/") && n.ends_with(".xml"))
        })
        .cloned()
        .collect();
    for part in people_parts {
        let Some(data) = read_part(archive, &part, out) else {
            continue;
        };
        let mut people: Vec<String> = Vec::new();
        let text = xml::decode(&data);
        let _ = xml::walk(&text, 200_000, |item| match item {
            Item::Attr { name, value, path } => {
                let element = path.last().map(|e| xml::local(e)).unwrap_or_default();
                let person = matches!(name, "w:author" | "w15:author" | "displayName")
                    || (name == "name" && matches!(element, "cmAuthor" | "author"));
                if person && !people.contains(&value) {
                    people.push(value);
                }
            }
            Item::Text { path, text } => {
                if path.last().is_some_and(|e| xml::local(e) == "author") && !people.contains(&text)
                {
                    people.push(text);
                }
            }
            Item::Open { .. } => {}
        });
        if people.is_empty() {
            continue;
        }
        // De `document.xml` no se guarda la parte (es el contenido): solo los nombres.
        let segment = if part == "word/document.xml" {
            let listing = people.join("\n");
            out.segment(
                "word/document.xml (autores de revisiones)",
                "text/plain",
                listing.as_bytes(),
            )
        } else {
            out.segment(&part, "application/xml", &data)
        };
        for person in people.into_iter().take(200) {
            out.field(
                segment,
                format!("people.{part}"),
                &person,
                Some(Role::Person),
            );
        }
    }

    // Relaciones externas: hipervínculos, plantillas adjuntas, objetos vinculados. Suelen
    // revelar rutas locales, servidores internos y nombres de usuario.
    let rels: Vec<String> = all
        .iter()
        .filter(|n| n.ends_with(".rels"))
        .take(500)
        .cloned()
        .collect();
    let mut external: Vec<(String, String)> = Vec::new();
    for part in rels {
        let Some(data) = read_part(archive, &part, out) else {
            continue;
        };
        let text = xml::decode(&data);
        let mut attrs: Vec<(String, String)> = Vec::new();
        let mut flush = |attrs: &mut Vec<(String, String)>| {
            let get = |k: &str| attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
            if get("TargetMode").as_deref() == Some("External")
                && let Some(target) = get("Target")
            {
                let kind = get("Type")
                    .map(|t| t.rsplit('/').next().unwrap_or_default().to_owned())
                    .unwrap_or_default();
                if !external.iter().any(|(_, t)| *t == target) && external.len() < 500 {
                    external.push((kind, target));
                }
            }
            attrs.clear();
        };
        let _ = xml::walk(&text, 100_000, |item| match item {
            Item::Open { .. } => flush(&mut attrs),
            Item::Attr { name, value, .. } => attrs.push((name.to_owned(), value)),
            Item::Text { .. } => {}
        });
        flush(&mut attrs);
    }
    if !external.is_empty() {
        let listing: String = external
            .iter()
            .map(|(kind, target)| format!("{kind}\t{target}\n"))
            .collect();
        let segment = out.segment(
            "relaciones externas (*.rels)",
            "text/plain",
            listing.as_bytes(),
        );
        for (kind, target) in external {
            let role = if kind == "attachedTemplate" {
                Role::Template
            } else {
                Role::ExternalLink
            };
            let key = if kind.is_empty() {
                "rels.external".to_owned()
            } else {
                format!("rels.{kind}")
            };
            out.field(segment, key, &target, Some(role));
        }
    }
}

fn odf(archive: &mut Archive<'_>, out: &mut Collector) {
    if let Some(data) = read_part(archive, "meta.xml", out) {
        let segment = out.segment("meta.xml", "application/xml", &data);
        let text = xml::decode(&data);
        let mut found: Vec<(String, String, Option<Role>)> = Vec::new();
        let mut user_defined = String::new();
        let _ = xml::walk(&text, out.limits.max_fields, |item| match item {
            Item::Text { path, text } => {
                let Some(name) = path.last() else {
                    return;
                };
                let role = match name.as_str() {
                    "meta:initial-creator" => Some(Role::Author),
                    "dc:creator" => Some(Role::LastEditor),
                    "meta:printed-by" => Some(Role::Person),
                    "meta:generator" => Some(Role::Software),
                    "meta:creation-date" => Some(Role::Created),
                    "dc:date" => Some(Role::Modified),
                    "dc:title" => Some(Role::Title),
                    "dc:subject" | "dc:description" => Some(Role::Subject),
                    "meta:keyword" => Some(Role::Keywords),
                    _ => None,
                };
                let key = if name == "meta:user-defined" && !user_defined.is_empty() {
                    format!("odf.user.{user_defined}")
                } else {
                    format!("odf.{name}")
                };
                found.push((key, text, role));
            }
            Item::Attr { path, name, value } => {
                let element = path.last().map(String::as_str).unwrap_or_default();
                match (element, name) {
                    ("meta:user-defined", "meta:name") => user_defined = value,
                    ("meta:template", "xlink:href") => {
                        found.push(("odf.meta:template".into(), value, Some(Role::Template)));
                    }
                    ("meta:template", "xlink:title") => {
                        found.push(("odf.meta:template-title".into(), value, None));
                    }
                    _ => {}
                }
            }
            Item::Open { .. } => {}
        });
        for (key, value, role) in found {
            out.field(segment, key, &value, role);
        }
    }

    // Autores de cambios registrados y de anotaciones.
    if let Some(data) = read_part(archive, "content.xml", out) {
        let text = xml::decode(&data);
        let mut people: Vec<String> = Vec::new();
        let _ = xml::walk(&text, 500_000, |item| {
            if let Item::Text { path, text } = item
                && path.last().is_some_and(|e| e == "dc:creator")
                && !people.contains(&text)
                && people.len() < 200
            {
                people.push(text);
            }
        });
        if !people.is_empty() {
            let listing = people.join("\n");
            let segment = out.segment(
                "content.xml (autores de cambios y notas)",
                "text/plain",
                listing.as_bytes(),
            );
            for person in people {
                out.field(
                    segment,
                    "odf.content.dc:creator",
                    &person,
                    Some(Role::Person),
                );
            }
        }
    }
}

/// Textos de una parte XML con su ruta.
fn texts(data: &[u8], out: &mut Collector) -> Vec<(Vec<String>, String)> {
    let text = xml::decode(data);
    let mut found = Vec::new();
    if let Err(error) = xml::walk(&text, out.limits.max_fields, |item| {
        if let Item::Text { path, text } = item {
            found.push((path.to_vec(), text));
        }
    }) {
        out.warn(ghost_core::tr!(
            "XML mal formado: {error}",
            "malformed XML: {error}"
        ));
    }
    found
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;

    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::Limits;

    pub(crate) fn zip(parts: &[(&str, &str)]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, content) in parts {
            writer
                .start_file(*name, SimpleFileOptions::default())
                .unwrap();
            writer.write_all(content.as_bytes()).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    pub(crate) fn docx() -> Vec<u8> {
        zip(&[
            ("[Content_Types].xml", "<Types/>"),
            (
                "word/document.xml",
                r#"<w:document xmlns:w="w"><w:body><w:ins w:id="1" w:author="Luis Pérez"/></w:body></w:document>"#,
            ),
            (
                "docProps/core.xml",
                r#"<cp:coreProperties xmlns:cp="c" xmlns:dc="d" xmlns:dcterms="t">
                <dc:creator>Ana García</dc:creator><cp:lastModifiedBy>jdoe</cp:lastModifiedBy>
                <dcterms:created>2024-01-02T03:04:05Z</dcterms:created><cp:revision>7</cp:revision></cp:coreProperties>"#,
            ),
            (
                "docProps/app.xml",
                r#"<Properties xmlns:vt="v"><Application>Microsoft Office Word</Application>
                <Company>ACME S.A.</Company><TotalTime>42</TotalTime>
                <TitlesOfParts><vt:vector><vt:lpstr>Informe</vt:lpstr></vt:vector></TitlesOfParts></Properties>"#,
            ),
            (
                "word/comments.xml",
                r#"<w:comments xmlns:w="w"><w:comment w:author="Marta" w:initials="M"/></w:comments>"#,
            ),
            (
                "word/_rels/settings.xml.rels",
                r#"<Relationships><Relationship Id="rId1" Type="http://schemas/attachedTemplate" Target="file:///C:\Users\jdoe\AppData\Roaming\Microsoft\Templates\Normal.dotm" TargetMode="External"/><Relationship Id="rId2" Type="http://schemas/styles" Target="styles.xml"/></Relationships>"#,
            ),
        ])
    }

    fn get<'a>(out: &'a Collector, key: &str) -> Vec<&'a str> {
        out.fields
            .iter()
            .filter(|f| f.key == key)
            .map(|f| f.value.as_str())
            .collect()
    }

    #[test]
    fn detects_office_types() {
        assert_eq!(detect_zip(&docx()), Format::Docx);
        assert_eq!(
            detect_zip(&zip(&[(
                "mimetype",
                "application/vnd.oasis.opendocument.text"
            )])),
            Format::Odt
        );
        assert_eq!(detect_zip(&zip(&[("a.txt", "x")])), Format::Zip);
        assert_eq!(detect_zip(b"PK\x03\x04garbage"), Format::Unknown);
    }

    #[test]
    fn reads_core_app_people_and_external_relationships() {
        let mut out = Collector::new(Limits::default());
        extract(&docx(), &mut out);
        assert_eq!(get(&out, "core.creator"), ["Ana García"]);
        assert_eq!(get(&out, "core.lastModifiedBy"), ["jdoe"]);
        assert_eq!(get(&out, "app.Company"), ["ACME S.A."]);
        assert_eq!(get(&out, "app.TitlesOfParts"), ["Informe"]);
        assert_eq!(get(&out, "people.word/comments.xml"), ["Marta"]);
        assert_eq!(get(&out, "people.word/document.xml"), ["Luis Pérez"]);
        let template = get(&out, "rels.attachedTemplate");
        assert_eq!(template.len(), 1);
        assert!(template[0].contains("jdoe"));
        assert!(get(&out, "rels.styles").is_empty());
    }

    #[test]
    fn reads_opendocument_meta() {
        let odt = zip(&[
            ("mimetype", "application/vnd.oasis.opendocument.text"),
            (
                "meta.xml",
                r#"<office:document-meta><office:meta><meta:initial-creator>Ana</meta:initial-creator>
               <dc:creator>Bob</dc:creator><meta:generator>LibreOffice/7.6</meta:generator>
               <meta:user-defined meta:name="Proyecto">Atlas</meta:user-defined>
               <meta:template xlink:href="/home/ana/plantillas/base.ott"/></office:meta></office:document-meta>"#,
            ),
            (
                "content.xml",
                r#"<office:document-content><office:annotation><dc:creator>Carla</dc:creator></office:annotation></office:document-content>"#,
            ),
        ]);
        let mut out = Collector::new(Limits::default());
        extract(&odt, &mut out);
        assert_eq!(get(&out, "odf.meta:initial-creator"), ["Ana"]);
        assert_eq!(get(&out, "odf.dc:creator"), ["Bob"]);
        assert_eq!(get(&out, "odf.user.Proyecto"), ["Atlas"]);
        assert_eq!(
            get(&out, "odf.meta:template"),
            ["/home/ana/plantillas/base.ott"]
        );
        assert_eq!(get(&out, "odf.content.dc:creator"), ["Carla"]);
    }

    #[test]
    fn oversized_parts_are_skipped() {
        let big = "x".repeat(2048);
        let doc = zip(&[
            ("[Content_Types].xml", "<Types/>"),
            ("docProps/core.xml", &big),
        ]);
        let mut out = Collector::new(Limits {
            max_part_bytes: 1024,
            ..Limits::default()
        });
        extract(&doc, &mut out);
        assert!(out.fields.is_empty());
        assert!(!out.warnings.is_empty());
    }
}
