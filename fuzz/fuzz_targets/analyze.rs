//! Cualquier secuencia de bytes debe analizarse sin pánico, sin bucles infinitos y respetando
//! los límites (la detección de formato elige el parser: PDF, OOXML, ODF, JPEG/EXIF, PNG, XMP).
#![no_main]

use ghost_metadata::{Hashes, Limits, analyze};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let hashes = Hashes {
        md5: String::new(),
        sha1: String::new(),
        sha256: String::new(),
    };
    let report = analyze(data, data.len() as u64, hashes, &Limits::default());
    // Los límites se respetan también con entradas hostiles.
    let limits = Limits::default();
    assert!(report.fields.len() <= limits.max_fields);
    assert!(report.segments.iter().all(|s| s.bytes.len() <= limits.max_segment_bytes));
});
