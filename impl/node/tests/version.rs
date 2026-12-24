//! Version et date de compilation (`deploiement.packaging#version`).
use std::process::Command;

#[test]
fn the_executable_gives_its_version_and_build_date() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    assert!(s3m_node::BUILD.unix > 1_798_000_000 && s3m_node::BUILD.unix <= now);
    for flag in ["--version", "-V"] {
        let o = Command::new(env!("CARGO_BIN_EXE_s3m-node")).arg(flag).output().unwrap();
        assert!(o.status.success());
        assert_eq!(String::from_utf8(o.stdout).unwrap().trim(), format!("s3m-node {}", s3m_node::BUILD));
    }
}
