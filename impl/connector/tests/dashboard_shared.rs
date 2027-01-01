//! Le tableau de bord du Connecteur sert aussi celui du Nœud administré à
//! distance : les deux copies doivent rester identiques.

#[test]
fn node_and_connector_dashboards_are_identical() {
    for f in ["app.js", "index.html"] {
        let mine = std::fs::read(format!("dashboard/{f}")).unwrap();
        let node = std::fs::read(format!("../node/dashboard/{f}")).unwrap();
        assert!(
            mine == node,
            "dashboard/{f} diffère de celui du Nœud : recopiez-le"
        );
    }
}

/// Un bouton de ligne dit quel élément il vise (`fixes`) : sans cela,
/// « Révoquer » une clé d'accès S3 n'avait aucun effet.
#[test]
fn row_buttons_send_what_they_target() {
    let out = match std::process::Command::new("node").arg("dashboard/test.js").output() {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return eprintln!("node absent : essai non mené"),
        Err(e) => panic!("{e}"),
    };
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}
