//! Console du Nœud (`deploiement.packaging#langue-console`) : `s3m-node`
//! écrit en anglais par défaut, dans la langue de `--lang` sinon ; une
//! langue inconnue est refusée au lancement. Tableau de bord du Nœud :
//! anglais par défaut (`#langue-tableau-de-bord`).

use std::process::Command;

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_s3m-node"))
        .args(args)
        .output()
        .expect("s3m-node lancé");
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code().unwrap_or(-1), text)
}

#[test]
fn node_console_is_english_by_default_and_follows_the_lang_option() {
    // Sans argument : réseau puis usage, en anglais.
    let (code, out) = run(&["--net", "testnet"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Network: testnet"), "{out}");
    assert!(out.contains("error: usage: s3m-node [--net mainnet|testnet] [--lang fr|en|ko] init"), "{out}");

    let (_, out) = run(&["--lang", "fr", "--net", "testnet"]);
    assert!(out.contains("Réseau : testnet"), "{out}");
    assert!(out.contains("erreur : usage : s3m-node"), "{out}");

    let (_, out) = run(&["--lang=ko", "--net", "testnet"]);
    assert!(out.contains("네트워크: testnet"), "{out}");

    // Langue inconnue : refusée, avec les valeurs admises.
    let (code, out) = run(&["--lang", "kr"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("--lang: unknown language “kr” (fr, en or ko)"), "{out}");
}

#[test]
fn node_dashboard_defaults_to_english() {
    assert_eq!(s3m_node::local_http::DEFAULT_LANG_JS, "window.S3M_DEFAULT_LANG = \"en\";\n");
    let index = include_str!("../dashboard/index.html");
    assert!(index.find("lang.js").unwrap() < index.find("i18n.js").unwrap());
}
