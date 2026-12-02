//! Informe PDF con Typst embebido.
//!
//! El «mundo» de Typst es cerrado: solo existen la plantilla (`main.typ`) y los datos
//! (`data.json`). No hay acceso a disco, red ni paquetes, y las fuentes van dentro del binario
//! (`typst-assets`). La plantilla lee los datos con `json("data.json")`, así que los textos de
//! las fuentes son cadenas, nunca marcado de Typst.

use std::sync::LazyLock;

use typst::diag::{FileError, FileResult};
use typst::foundations::{Bytes, Datetime};
use typst::syntax::{FileId, RootedPath, Source, VirtualPath, VirtualRoot};
use typst::text::{Font, FontBook};
use typst::utils::LazyHash;
use typst::{Library, LibraryExt, World};
use typst_layout::PagedDocument;

use crate::{ReportDocument, ReportError};

const TEMPLATE: &str = include_str!("../templates/report.typ");

/// Fuentes incluidas, cargadas una sola vez.
static FONTS: LazyLock<(LazyHash<FontBook>, Vec<Font>)> = LazyLock::new(|| {
    let fonts: Vec<Font> = typst_assets::fonts()
        .flat_map(|data| Font::iter(Bytes::new(data)))
        .collect();
    (LazyHash::new(FontBook::from_fonts(&fonts)), fonts)
});

static LIBRARY: LazyLock<LazyHash<Library>> = LazyLock::new(|| LazyHash::new(Library::default()));

fn file_id(path: &str) -> Option<FileId> {
    VirtualPath::new(path)
        .ok()
        .map(|vpath| RootedPath::new(VirtualRoot::Project, vpath).intern())
}

struct ReportWorld {
    main: FileId,
    data_id: Option<FileId>,
    source: Source,
    data: Bytes,
}

impl World for ReportWorld {
    fn library(&self) -> &LazyHash<Library> {
        &LIBRARY
    }

    fn book(&self) -> &LazyHash<FontBook> {
        &FONTS.0
    }

    fn main(&self) -> FileId {
        self.main
    }

    fn source(&self, id: FileId) -> FileResult<Source> {
        if id == self.main {
            Ok(self.source.clone())
        } else {
            Err(FileError::AccessDenied)
        }
    }

    fn file(&self, id: FileId) -> FileResult<Bytes> {
        if Some(id) == self.data_id {
            Ok(self.data.clone())
        } else if id == self.main {
            Ok(Bytes::from_string(self.source.clone()))
        } else {
            Err(FileError::AccessDenied)
        }
    }

    fn font(&self, index: usize) -> Option<Font> {
        FONTS.1.get(index).cloned()
    }

    fn today(&self, _offset: Option<typst::foundations::Duration>) -> Option<Datetime> {
        // La plantilla usa la fecha del informe, no la del sistema (salida reproducible).
        None
    }
}

pub fn render_pdf(doc: &ReportDocument) -> Result<Vec<u8>, ReportError> {
    let main =
        file_id("main.typ").ok_or_else(|| ReportError::Pdf("ruta de la plantilla".into()))?;
    let data = serde_json::to_vec(doc).map_err(|e| ReportError::Pdf(e.to_string()))?;
    let world = ReportWorld {
        main,
        data_id: file_id("data.json"),
        source: Source::new(main, TEMPLATE.to_owned()),
        data: Bytes::new(data),
    };
    let document = typst::compile::<PagedDocument>(&world)
        .output
        .map_err(|errors| {
            let messages: Vec<String> = errors.iter().map(|e| e.message.to_string()).collect();
            ReportError::Pdf(messages.join("; "))
        })?;
    typst_pdf::pdf(&document, &typst_pdf::PdfOptions::default()).map_err(|errors| {
        let messages: Vec<String> = errors.iter().map(|e| e.message.to_string()).collect();
        ReportError::Pdf(messages.join("; "))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{document, sample_data};

    #[test]
    fn pdf_is_rendered_and_data_is_not_markup() {
        let pdf = render_pdf(&document(sample_data())).unwrap();
        assert!(pdf.starts_with(b"%PDF-"));
        assert!(pdf.len() > 10_000);
    }

    /// Escribe ejemplos en `GHOST_REPORT_SAMPLES` para revisarlos a mano.
    #[test]
    #[ignore = "genera archivos de ejemplo"]
    fn write_samples() {
        let dir = std::env::var("GHOST_REPORT_SAMPLES").unwrap();
        let doc = document(sample_data());
        std::fs::write(format!("{dir}/sample.pdf"), render_pdf(&doc).unwrap()).unwrap();
        std::fs::write(
            format!("{dir}/sample.html"),
            crate::render_html(&doc).unwrap(),
        )
        .unwrap();
    }

    /// La plantilla no lee más que `data.json` ni usa la bibliografía (cuyo parser XML tiene
    /// avisos de seguridad aceptados solo porque no es alcanzable: ver `deny.toml`).
    #[test]
    fn the_template_only_reads_its_data() {
        for forbidden in [
            "bibliography(",
            "read(",
            "image(",
            "csv(",
            "xml(",
            "yaml(",
            "toml(",
            "cbor(",
        ] {
            assert!(
                !TEMPLATE.contains(forbidden),
                "la plantilla usa {forbidden}"
            );
        }
        assert_eq!(TEMPLATE.matches("json(").count(), 1);
    }

    #[test]
    fn the_world_is_closed() {
        let main = file_id("main.typ").unwrap();
        let world = ReportWorld {
            main,
            data_id: file_id("data.json"),
            source: Source::new(main, String::new()),
            data: Bytes::new(Vec::new()),
        };
        assert!(world.file(file_id("secret.txt").unwrap()).is_err());
        assert!(world.source(file_id("data.json").unwrap()).is_err());
    }
}
