//! Version et date de compilation de `s3m-node`
//! (`deploiement.packaging#version`).
include!("../protocol/build_common.rs");
#[cfg(windows)]
#[allow(dead_code)]
#[path = "../protocol/src/build_info.rs"]
mod build_info;

fn main() {
    let _unix = build_date();
    #[cfg(windows)]
    windows_version("s3m-node", "S3m Node", _unix, "");
}
