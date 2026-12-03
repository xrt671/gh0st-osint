//! EXIF de imágenes (JPEG, TIFF, PNG, WebP, HEIF) con `kamadak-exif`.

use std::io::Cursor;

use exif::{Context, In, Reader, Tag, Value};

use crate::{Collector, Gps, Role};

/// Etiquetas binarias o sin interés para el analista: se conservan en el artefacto, no como
/// campos.
const SKIPPED: &[Tag] = &[
    Tag::MakerNote,
    Tag::JPEGInterchangeFormat,
    Tag::JPEGInterchangeFormatLength,
    Tag::StripOffsets,
    Tag::StripByteCounts,
    Tag::ExifVersion,
    Tag::FlashpixVersion,
    Tag::ComponentsConfiguration,
    Tag::InteroperabilityIndex,
    Tag::InteroperabilityVersion,
    Tag::GPSVersionID,
];

fn role(tag: Tag) -> Option<Role> {
    Some(match tag {
        Tag::Artist | Tag::CameraOwnerName => Role::Author,
        Tag::Software => Role::Software,
        Tag::Make | Tag::Model | Tag::LensMake | Tag::LensModel => Role::Device,
        Tag::BodySerialNumber | Tag::LensSerialNumber => Role::Serial,
        Tag::DateTimeOriginal | Tag::DateTimeDigitized => Role::Created,
        Tag::DateTime => Role::Modified,
        Tag::ImageDescription => Role::Title,
        // Etiquetas sin constante en kamadak-exif: ProcessingSoftware (0x000b) y
        // HostComputer (0x013c).
        Tag(Context::Tiff, 0x000b) => Role::Software,
        Tag(Context::Tiff, 0x013c) => Role::Device,
        _ => return None,
    })
}

pub(crate) fn extract(bytes: &[u8], out: &mut Collector) {
    let mut reader = Cursor::new(bytes);
    let exif = match Reader::new()
        .continue_on_error(true)
        .read_from_container(&mut reader)
        .or_else(|error| error.distill_partial_result(|_| {}))
    {
        Ok(exif) => exif,
        // Sin EXIF no es un error: muchas imágenes no lo llevan.
        Err(exif::Error::NotFound(_)) => return,
        Err(error) => {
            out.warn(ghost_core::tr!(
                "EXIF ilegible: {error}",
                "unreadable EXIF: {error}"
            ));
            return;
        }
    };
    let segment = out.segment("exif", "image/tiff", exif.buf());

    for field in exif.fields() {
        if SKIPPED.contains(&field.tag) || field.ifd_num != In::PRIMARY {
            continue;
        }
        // Valores binarios largos (tablas, miniaturas) no aportan como texto.
        if let Value::Undefined(data, _) | Value::Byte(data) = &field.value
            && data.len() > 64
        {
            continue;
        }
        let group = match field.tag.context() {
            Context::Gps => "gps",
            Context::Interop => "interop",
            _ => "exif",
        };
        let value = match &field.value {
            Value::Ascii(parts) => parts
                .iter()
                .map(|p| crate::text::lossy(p))
                .collect::<Vec<_>>()
                .join(" "),
            _ => field.display_value().with_unit(&exif).to_string(),
        };
        // Cadenas de relleno que algunas cámaras dejan («    », «Unknown»).
        let value = value.trim().trim_matches('"').trim().to_owned();
        out.field(
            segment,
            format!("{group}.{}", field.tag),
            &value,
            role(field.tag),
        );
    }

    if let Some(gps) = gps(&exif) {
        out.gps = Some(gps);
    }
}

fn gps(exif: &exif::Exif) -> Option<Gps> {
    let coordinate = |value_tag: Tag, ref_tag: Tag, negative: &[u8]| -> Option<f64> {
        let field = exif.get_field(value_tag, In::PRIMARY)?;
        let Value::Rational(parts) = &field.value else {
            return None;
        };
        let part = |i: usize| parts.get(i).filter(|r| r.denom != 0).map(|r| r.to_f64());
        let degrees = part(0)? + part(1).unwrap_or(0.0) / 60.0 + part(2).unwrap_or(0.0) / 3600.0;
        let sign = match exif.get_field(ref_tag, In::PRIMARY).map(|f| &f.value) {
            Some(Value::Ascii(r)) if r.first().is_some_and(|r| r.as_slice() == negative) => -1.0,
            _ => 1.0,
        };
        Some(sign * degrees)
    };
    let latitude = coordinate(Tag::GPSLatitude, Tag::GPSLatitudeRef, b"S")?;
    let longitude = coordinate(Tag::GPSLongitude, Tag::GPSLongitudeRef, b"W")?;
    if !(-90.0..=90.0).contains(&latitude)
        || !(-180.0..=180.0).contains(&longitude)
        || (latitude == 0.0 && longitude == 0.0)
    {
        return None;
    }
    let altitude = exif
        .get_field(Tag::GPSAltitude, In::PRIMARY)
        .and_then(|f| match &f.value {
            Value::Rational(r) => r.first().filter(|r| r.denom != 0).map(|r| r.to_f64()),
            _ => None,
        })
        .map(|alt| {
            let below = exif
                .get_field(Tag::GPSAltitudeRef, In::PRIMARY)
                .and_then(|f| f.value.get_uint(0))
                == Some(1);
            if below { -alt } else { alt }
        });
    Some(Gps {
        latitude,
        longitude,
        altitude,
    })
}
