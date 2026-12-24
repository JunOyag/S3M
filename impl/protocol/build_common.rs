// Version et date de compilation des exécutables
// (`deploiement.packaging#version`). Inclus par `node/build.rs` et
// `connector/build.rs`.

/// Date de compilation, reprise à chaque changement des sources : instant
/// Unix dans `S3M_BUILD_UNIX`. `SOURCE_DATE_EPOCH` la fixe (compilation
/// reproductible).
fn build_date() -> u64 {
    for p in ["build.rs", "Cargo.toml", "Cargo.lock", "src", "dashboard", "../protocol/src", "../protocol/Cargo.toml", "../protocol/build_common.rs", "../core/src", "../core/Cargo.toml"] {
        if std::path::Path::new(p).exists() {
            println!("cargo:rerun-if-changed={p}");
        }
    }
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let unix = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(v) => v.trim().parse().expect("SOURCE_DATE_EPOCH : secondes depuis 1970"),
        Err(_) => std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
    };
    println!("cargo:rustc-env=S3M_BUILD_UNIX={unix}");
    unix
}

/// Propriétés Windows de l'exécutable `bin` (Explorateur > Propriétés >
/// Détails) ; `extra` : autres ressources à y joindre.
#[cfg(windows)]
fn windows_version(bin: &str, description: &str, unix: u64, extra: &str) {
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let numbers = ["MAJOR", "MINOR", "PATCH"].map(|n| std::env::var(format!("CARGO_PKG_VERSION_{n}")).unwrap()).join(",");
    let date = build_info::utc(unix);
    let rc = format!(
        r#"{extra}
1 VERSIONINFO
FILEVERSION {numbers},0
PRODUCTVERSION {numbers},0
FILEOS 0x40004L
FILETYPE 0x1L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "FileDescription", "{description}"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "{bin}"
      VALUE "OriginalFilename", "{bin}.exe"
      VALUE "ProductName", "S3m"
      VALUE "ProductVersion", "{version} (build {date})"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0409, 0x04B0
  END
END
"#
    );
    let file = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join(format!("{bin}.rc"));
    std::fs::write(&file, rc).unwrap();
    if let Err(e) = embed_resource::compile_for(&file, [bin], embed_resource::NONE).manifest_required() {
        println!("cargo:warning={bin}.exe sans version dans ses propriétés : {e}");
    }
}
