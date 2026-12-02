//! Marcas de tiempo: RFC 3339 en UTC, con milisegundos. Se guardan como TEXT y se ordenan bien
//! lexicográficamente.

use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

pub(crate) fn now() -> String {
    let now = OffsetDateTime::now_utc().to_offset(UtcOffset::UTC);
    let truncated = now
        .replace_nanosecond(now.millisecond() as u32 * 1_000_000)
        .unwrap_or(now);
    truncated
        .format(&Rfc3339)
        .unwrap_or_else(|_| now.unix_timestamp().to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn is_rfc3339_utc() {
        let ts = super::now();
        assert!(ts.ends_with('Z'), "{ts}");
        assert!(
            time::OffsetDateTime::parse(&ts, &time::format_description::well_known::Rfc3339)
                .is_ok()
        );
    }
}
