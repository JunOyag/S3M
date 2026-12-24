//! Version et date de compilation d'un exécutable
//! (`deploiement.packaging#version`). Aussi inclus par les scripts de
//! compilation du Nœud et du Connecteur : sans dépendance.

/// Version et date de compilation du crate qui appelle
/// [`crate::build_info!`].
#[derive(Clone, Copy, Debug)]
pub struct BuildInfo {
    /// Version du paquet Cargo.
    pub version: &'static str,
    /// Date de compilation, instant Unix.
    pub unix: u64,
}

impl std::fmt::Display for BuildInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (build {})", self.version, utc(self.unix))
    }
}

/// Instant Unix écrit par le script de compilation.
pub const fn parse_unix(s: &str) -> u64 {
    let (b, mut i, mut n) = (s.as_bytes(), 0, 0);
    while i < b.len() {
        n = n * 10 + (b[i] - b'0') as u64;
        i += 1;
    }
    n
}

/// Date UTC lisible : « 2026-12-24 15:30 UTC ».
pub fn utc(t: u64) -> String {
    // Jours depuis 1970 → date civile (algorithme de H. Hinnant).
    let z = t / 86_400 + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", t % 86_400 / 3_600, t % 3_600 / 60)
}

/// [`BuildInfo`] du crate appelant (variable posée par son `build.rs`).
#[macro_export]
macro_rules! build_info {
    () => {
        $crate::build_info::BuildInfo {
            version: env!("CARGO_PKG_VERSION"),
            unix: $crate::build_info::parse_unix(env!("S3M_BUILD_UNIX")),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_build_date_is_a_readable_utc_date() {
        for (t, s) in [
            (0, "1970-01-01 00:00 UTC"),
            (951_782_400, "2000-02-29 00:00 UTC"),
            (1_798_124_779, "2026-12-24 15:06 UTC"),
            (1_798_761_599, "2026-12-31 23:59 UTC"),
        ] {
            assert_eq!(utc(t), s);
        }
        assert_eq!(parse_unix("1798124779"), 1_798_124_779);
        assert_eq!(BuildInfo { version: "1.2.3", unix: 0 }.to_string(), "1.2.3 (build 1970-01-01 00:00 UTC)");
    }
}
