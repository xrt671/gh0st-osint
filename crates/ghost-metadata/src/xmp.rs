//! XMP (Adobe Extensible Metadata Platform): paquetes RDF/XML incrustados en imágenes, PDF y
//! otros formatos.

use crate::xml::{self, Item};
use crate::{Collector, Role, find};

const START: &[u8] = b"<x:xmpmeta";
const END: &[u8] = b"</x:xmpmeta>";
const MAX_PACKETS: usize = 8;

/// Elementos contenedores de RDF: el valor pertenece a la propiedad que los envuelve.
const CONTAINERS: &[&str] = &[
    "x:xmpmeta",
    "rdf:RDF",
    "rdf:Description",
    "rdf:Seq",
    "rdf:Bag",
    "rdf:Alt",
    "rdf:li",
];
const IGNORED_ATTRS: &[&str] = &["rdf:about", "rdf:parseType", "xml:lang", "rdf:resource"];

fn role(name: &str) -> Option<Role> {
    Some(match name {
        "dc:creator" | "xmpRights:Owner" | "photoshop:AuthorsPosition" => Role::Author,
        "xmp:CreatorTool" | "pdf:Producer" | "stEvt:softwareAgent" | "xmp:CreatorToolVersion" => {
            Role::Software
        }
        "xmp:CreateDate" | "photoshop:DateCreated" | "exif:DateTimeOriginal" => Role::Created,
        "xmp:ModifyDate" => Role::Modified,
        "dc:title" => Role::Title,
        "dc:description" => Role::Subject,
        "pdf:Keywords" | "dc:subject" => Role::Keywords,
        "tiff:Make" | "tiff:Model" | "aux:Lens" | "exifEX:LensModel" => Role::Device,
        "aux:SerialNumber" | "exifEX:BodySerialNumber" | "aux:LensSerialNumber" => Role::Serial,
        _ => return None,
    })
}

/// Busca paquetes XMP en `bytes` y extrae sus propiedades.
pub(crate) fn scan(bytes: &[u8], segment_name: &str, out: &mut Collector) {
    let mut offset = 0;
    for _ in 0..MAX_PACKETS {
        let Some(start) = bytes.get(offset..).and_then(|b| find(b, START)) else {
            return;
        };
        let start = offset + start;
        let Some(end) = find(&bytes[start..], END) else {
            return;
        };
        let end = start + end + END.len();
        parse(&bytes[start..end], segment_name, out);
        offset = end;
    }
}

/// Analiza un paquete XMP completo.
pub(crate) fn parse(packet: &[u8], segment_name: &str, out: &mut Collector) {
    let segment = out.segment(segment_name, "application/rdf+xml", packet);
    let text = xml::decode(packet);
    let max = out.limits.max_fields;
    let mut found: Vec<(String, String)> = Vec::new();
    let result = xml::walk(&text, max, |item| match item {
        Item::Text { path, text } => {
            if let Some(property) = path
                .iter()
                .rev()
                .find(|p| !CONTAINERS.contains(&p.as_str()))
            {
                found.push((property.clone(), text));
            }
        }
        Item::Attr { path, name, value } => {
            if IGNORED_ATTRS.contains(&name) || name.starts_with("rdf:") {
                return;
            }
            // Atributos de un elemento estructurado (`stEvt:softwareAgent` dentro del
            // historial): se nombran por el atributo.
            let _ = path;
            found.push((name.to_owned(), value));
        }
        Item::Open { .. } => {}
    });
    if let Err(error) = result {
        out.warn(ghost_core::tr!(
            "XMP mal formado: {error}",
            "malformed XMP: {error}"
        ));
    }
    for (name, value) in found {
        out.field(segment, format!("xmp.{name}"), &value, role(&name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Limits;

    #[test]
    fn extracts_properties_from_elements_and_attributes() {
        let packet =
            r#"junk<?xpacket begin=""?><x:xmpmeta xmlns:x="adobe:ns:meta/" x:xmptk="XMP Core 5.6">
          <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
            <rdf:Description rdf:about="" xmlns:xmp="http://ns.adobe.com/xap/1.0/"
                 xmp:CreatorTool="Adobe Photoshop 25.0" xmp:CreateDate="2024-02-03T10:00:00+01:00">
              <dc:creator><rdf:Seq><rdf:li>Ana García</rdf:li></rdf:Seq></dc:creator>
              <dc:title><rdf:Alt><rdf:li xml:lang="x-default">Informe</rdf:li></rdf:Alt></dc:title>
            </rdf:Description>
          </rdf:RDF></x:xmpmeta><?xpacket end="w"?>more"#
                .as_bytes();
        let mut out = Collector::new(Limits::default());
        scan(packet, "xmp", &mut out);
        let get = |k: &str| {
            out.fields
                .iter()
                .find(|f| f.key == k)
                .map(|f| (f.value.as_str(), f.role))
        };
        assert_eq!(
            get("xmp.dc:creator"),
            Some(("Ana García", Some(Role::Author)))
        );
        assert_eq!(
            get("xmp.xmp:CreatorTool"),
            Some(("Adobe Photoshop 25.0", Some(Role::Software)))
        );
        assert_eq!(get("xmp.dc:title"), Some(("Informe", Some(Role::Title))));
        assert_eq!(get("xmp.x:xmptk"), Some(("XMP Core 5.6", None)));
        let created = out
            .fields
            .iter()
            .find(|f| f.key == "xmp.xmp:CreateDate")
            .unwrap();
        assert_eq!(
            created.normalized.as_deref(),
            Some("2024-02-03T10:00:00+01:00")
        );
        assert_eq!(out.segments.len(), 1);
    }
}
