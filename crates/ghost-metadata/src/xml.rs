//! Recorrido seguro de XML: no se resuelven DTD ni entidades externas (solo las cinco
//! predefinidas y las referencias numéricas), así que no hay XXE ni «billion laughs».

use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};

/// Un dato encontrado al recorrer el documento.
pub(crate) enum Item<'a> {
    /// Apertura de un elemento (antes de sus atributos).
    Open,
    /// Texto de un elemento. `path`: nombres cualificados desde la raíz hasta el elemento.
    Text { path: &'a [String], text: String },
    /// Atributo de un elemento (el último de `path`).
    Attr {
        path: &'a [String],
        name: &'a str,
        value: String,
    },
}

const MAX_DEPTH: usize = 256;

/// Recorre `xml` y llama a `visit` con cada texto y atributo. Se detiene tras `max_items`.
pub(crate) fn walk(
    xml: &str,
    max_items: usize,
    mut visit: impl FnMut(Item<'_>),
) -> Result<(), String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().check_end_names = false;
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut items = 0usize;

    let flush =
        |path: &[String], text: &mut String, items: &mut usize, visit: &mut dyn FnMut(Item<'_>)| {
            if !text.trim().is_empty() && !path.is_empty() {
                *items += 1;
                visit(Item::Text {
                    path,
                    text: std::mem::take(text),
                });
            }
            text.clear();
        };

    loop {
        if items >= max_items {
            return Ok(());
        }
        let event = reader.read_event().map_err(|e| e.to_string())?;
        match event {
            Event::Start(start) | Event::Empty(start) if path.len() >= MAX_DEPTH => {
                let _ = start;
                return Err("anidamiento XML excesivo".into());
            }
            Event::Start(start) => {
                flush(&path, &mut text, &mut items, &mut visit);
                path.push(start.name().0.to_owned());
                visit(Item::Open);
                attributes(&start, &path, &mut items, &mut visit);
            }
            Event::Empty(start) => {
                flush(&path, &mut text, &mut items, &mut visit);
                path.push(start.name().0.to_owned());
                visit(Item::Open);
                attributes(&start, &path, &mut items, &mut visit);
                path.pop();
            }
            Event::End(_) => {
                flush(&path, &mut text, &mut items, &mut visit);
                path.pop();
            }
            Event::Text(t) => text.push_str(&t.xml10_content()),
            Event::CData(c) => text.push_str(&c.into_inner()),
            Event::GeneralRef(r) => {
                if let Ok(Some(c)) = r.resolve_char_ref() {
                    text.push(c);
                } else {
                    match &*r.into_inner() {
                        "amp" => text.push('&'),
                        "lt" => text.push('<'),
                        "gt" => text.push('>'),
                        "quot" => text.push('"'),
                        "apos" => text.push('\''),
                        _ => {}
                    }
                }
            }
            Event::Eof => return Ok(()),
            _ => {}
        }
    }
}

fn attributes(
    start: &quick_xml::events::BytesStart<'_>,
    path: &[String],
    items: &mut usize,
    visit: &mut dyn FnMut(Item<'_>),
) {
    for attr in start.attributes().with_checks(false).flatten() {
        let name = attr.key.0.to_owned();
        if name.starts_with("xmlns") {
            continue;
        }
        let Ok(value) = attr.normalized_value(XmlVersion::Implicit1_0) else {
            continue;
        };
        if value.trim().is_empty() {
            continue;
        }
        *items += 1;
        visit(Item::Attr {
            path,
            name: &name,
            value: value.into_owned(),
        });
    }
}

/// Parte local de un nombre cualificado (`dc:creator` → `creator`).
pub(crate) fn local(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, l)| l)
}

/// Decodifica una parte XML (UTF-8 o UTF-16 con BOM).
pub(crate) fn decode(bytes: &[u8]) -> String {
    match bytes {
        [0xFF, 0xFE, rest @ ..] => {
            let units: Vec<u16> = rest
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes(*p))
                .collect();
            String::from_utf16_lossy(&units)
        }
        [0xFE, 0xFF, rest @ ..] => crate::text::utf16_be(rest),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(xml: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        walk(xml, 100, |item| match item {
            Item::Text { path, text } => out.push((path.join("/"), text)),
            Item::Attr { path, name, value } => {
                out.push((format!("{}@{name}", path.join("/")), value))
            }
            Item::Open { .. } => {}
        })
        .unwrap();
        out
    }

    #[test]
    fn collects_texts_and_attributes_with_entities() {
        let items =
            collect(r#"<a x="1 &amp; 2" xmlns:y="u"><b>Tom &amp; Jerry &#241;</b><c/></a>"#);
        assert_eq!(
            items,
            vec![
                ("a@x".to_owned(), "1 & 2".to_owned()),
                ("a/b".to_owned(), "Tom & Jerry ñ".to_owned()),
            ]
        );
    }

    #[test]
    fn does_not_expand_custom_or_external_entities() {
        let xml = r#"<!DOCTYPE a [<!ENTITY e SYSTEM "file:///etc/passwd"><!ENTITY l "lol">]><a>&e;&l;x</a>"#;
        assert_eq!(collect(xml), vec![("a".to_owned(), "x".to_owned())]);
    }
}
