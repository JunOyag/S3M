//! Version et date de compilation (`deploiement.packaging#version`),
//! liaison différée à la DLL WinFsp (feature `mount`) et icône des
//! exécutables (feature `tray`).
include!("../protocol/build_common.rs");
#[cfg(windows)]
#[allow(dead_code)]
#[path = "../protocol/src/build_info.rs"]
mod build_info;

fn main() {
    let _unix = build_date();
    #[cfg(all(windows, feature = "mount"))]
    winfsp::build::winfsp_link_delayload();
    #[cfg(windows)]
    {
        let tray = std::env::var_os("CARGO_FEATURE_TRAY").is_some();
        let extra = if tray {
            for f in ["s3m.ico", "s3m.manifest"] {
                println!("cargo:rerun-if-changed=assets/{f}");
            }
            let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap().replace('\\', "/");
            format!("1 ICON \"{dir}/assets/s3m.ico\"\n// Common Controls v6 (TaskDialogIndirect).\n1 24 \"{dir}/assets/s3m.manifest\"")
        } else {
            String::new()
        };
        windows_version("s3m-connector", "S3m Connector", _unix, &extra);
        if tray {
            windows_version("S3m", "S3m", _unix, &extra);
        }
    }
}
