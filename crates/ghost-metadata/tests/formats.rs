//! Pruebas de extremo a extremo con archivos construidos en la prueba y robustez frente a
//! entradas dañadas u hostiles.

#![allow(clippy::unwrap_used)]

use ghost_metadata::{FindingKind, Format, Limits, Report, Role, analyze, hash_reader};

fn run(bytes: &[u8]) -> Report {
    let (hashes, size) = hash_reader(bytes).unwrap();
    analyze(bytes, size, hashes, &Limits::default())
}

/// TIFF little-endian mínimo: IFD0 con etiquetas ASCII y un IFD GPS.
fn tiff() -> Vec<u8> {
    let ascii = [
        (0x010F_u16, "Canon"),
        (0x0110, "Canon EOS 5D"),
        (0x013B, "Ana Fotógrafa"),
        (0x0131, "Adobe Lightroom"),
        (0x0132, "2023:05:01 10:20:30"),
    ];
    let mut out = b"II*\0\x08\0\0\0".to_vec();
    let ifd0_entries = ascii.len() + 1;
    let ifd0_size = 2 + ifd0_entries * 12 + 4;
    let mut data_offset = 8 + ifd0_size;
    let mut entries = Vec::new();
    let mut data = Vec::new();
    for (tag, value) in ascii {
        let mut bytes = value.as_bytes().to_vec();
        bytes.push(0);
        entries.extend_from_slice(&tag.to_le_bytes());
        entries.extend_from_slice(&2u16.to_le_bytes());
        entries.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        entries.extend_from_slice(&((data_offset + data.len()) as u32).to_le_bytes());
        data.extend_from_slice(&bytes);
    }
    data_offset += data.len();
    // Puntero al IFD GPS.
    entries.extend_from_slice(&0x8825u16.to_le_bytes());
    entries.extend_from_slice(&4u16.to_le_bytes());
    entries.extend_from_slice(&1u32.to_le_bytes());
    entries.extend_from_slice(&(data_offset as u32).to_le_bytes());

    out.extend_from_slice(&(ifd0_entries as u16).to_le_bytes());
    out.extend_from_slice(&entries);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&data);

    // IFD GPS: 4 entradas; los racionales van detrás.
    let gps_size = 2 + 4 * 12 + 4;
    let rationals = data_offset + gps_size;
    let rational = |values: [(u32, u32); 3]| -> Vec<u8> {
        values
            .iter()
            .flat_map(|(n, d)| [n.to_le_bytes(), d.to_le_bytes()].concat())
            .collect()
    };
    let mut gps = 4u16.to_le_bytes().to_vec();
    let entry = |tag: u16, kind: u16, count: u32, value: [u8; 4]| -> Vec<u8> {
        [
            tag.to_le_bytes().to_vec(),
            kind.to_le_bytes().to_vec(),
            count.to_le_bytes().to_vec(),
            value.to_vec(),
        ]
        .concat()
    };
    gps.extend(entry(1, 2, 2, *b"N\0\0\0"));
    gps.extend(entry(2, 5, 3, (rationals as u32).to_le_bytes()));
    gps.extend(entry(3, 2, 2, *b"W\0\0\0"));
    gps.extend(entry(4, 5, 3, ((rationals + 24) as u32).to_le_bytes()));
    gps.extend_from_slice(&0u32.to_le_bytes());
    out.extend(gps);
    out.extend(rational([(40, 1), (25, 1), (0, 1)]));
    out.extend(rational([(3, 1), (42, 1), (36, 1)]));
    out
}

fn jpeg() -> Vec<u8> {
    let tiff = tiff();
    let mut app1 = b"Exif\0\0".to_vec();
    app1.extend_from_slice(&tiff);
    let mut out = vec![0xFF, 0xD8, 0xFF, 0xE1];
    out.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(&app1);
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

#[test]
fn jpeg_exif_with_gps() {
    let report = run(&jpeg());
    assert_eq!(report.format, Format::Jpeg);
    let get = |k: &str| report.fields.iter().find(|f| f.key == k);
    assert_eq!(
        get("exif.Model").map(|f| f.value.as_str()),
        Some("Canon EOS 5D")
    );
    assert_eq!(get("exif.Artist").and_then(|f| f.role), Some(Role::Author));
    assert_eq!(
        get("exif.DateTime").and_then(|f| f.normalized.as_deref()),
        Some("2023-05-01T10:20:30")
    );
    let gps = report.gps.expect("gps");
    assert!((gps.latitude - 40.416_667).abs() < 1e-5);
    assert!((gps.longitude + 3.71).abs() < 1e-5);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::Location)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::Person && f.value == "Ana Fotógrafa")
    );
    assert_eq!(
        report.segments.first().map(|s| s.name.as_str()),
        Some("exif")
    );
}

/// Generador pseudoaleatorio determinista (xorshift) para mutaciones reproducibles.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn samples() -> Vec<Vec<u8>> {
    let pdf = b"%PDF-1.7\n2 0 obj\n<< /Author (Ana) /Producer (X) >>\nendobj\ntrailer\n<< /Info 2 0 R >>\n%%EOF\n".to_vec();
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&[0, 0, 0, 10]);
    png.extend_from_slice(b"tEXtAuthor\0Ana");
    png.extend_from_slice(&[0; 4]);
    vec![jpeg(), tiff(), pdf, png, b"PK\x03\x04\x14\0\0\0".to_vec()]
}

/// Ningún archivo truncado o con bytes alterados debe hacer fallar el análisis: como mucho,
/// avisos. Tampoco deben llegar a saltar las protecciones contra pánicos de los parsers.
fn assert_no_panic(report: &Report) {
    assert!(
        !report
            .warnings
            .iter()
            .any(|w| w.contains("analizador falló")),
        "{:?}",
        report.warnings
    );
}

#[test]
fn damaged_inputs_never_panic() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for sample in samples() {
        for cut in 0..sample.len() {
            assert_no_panic(&run(&sample[..cut]));
        }
        for _ in 0..300 {
            let mut mutated = sample.clone();
            for _ in 0..1 + rng.next() % 8 {
                let i = (rng.next() as usize) % mutated.len();
                mutated[i] = rng.next() as u8;
            }
            assert_no_panic(&run(&mutated));
        }
    }
}

#[test]
fn deeply_nested_pdf_and_xml_are_bounded() {
    let mut pdf = b"%PDF-1.7\n2 0 obj\n".to_vec();
    pdf.extend(std::iter::repeat_n(b"<< /A ".as_slice(), 10_000).flatten());
    pdf.extend_from_slice(b"\ntrailer << /Info 2 0 R >>\n%%EOF");
    let report = run(&pdf);
    assert!(report.fields.is_empty());

    let mut xmp = b"<x:xmpmeta>".to_vec();
    xmp.extend(std::iter::repeat_n(b"<a>".as_slice(), 10_000).flatten());
    xmp.extend_from_slice(b"</x:xmpmeta>");
    let report = run(&xmp);
    assert!(report.warnings.iter().any(|w| w.contains("XMP")));
}
