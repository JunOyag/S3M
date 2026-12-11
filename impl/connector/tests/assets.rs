//! Pages servies par le Connecteur (`deploiement.packaging#langues`) : tout
//! fichier chargé par `index.html` (dont `i18n.js`, la traduction) est servi.
//! Sans `i18n.js`, la page affiche les clés brutes (`⟦msg.…⟧`).

use s3m_connector::local_http::Asset;

fn check(name: &str, assets: &[Asset]) {
    let has = |f: &str| assets.iter().any(|(p, _, _)| *p == f);
    let Some((_, _, index)) = assets.iter().find(|(p, _, _)| *p == "index.html") else {
        return;
    };
    let html = std::str::from_utf8(index).unwrap();
    for part in html.split("<script src=\"").skip(1) {
        let file = &part[..part.find('"').unwrap()];
        // Langue par défaut : produite par le serveur local à chaque requête
        // (`local_http`, `deploiement.packaging#langue-tableau-de-bord`).
        if file == "lang.js" {
            continue;
        }
        assert!(has(file), "{name} : {file} chargé par index.html mais non servi");
    }
    assert!(has("i18n.js"), "{name} : i18n.js absent");
}

#[test]
fn every_page_serves_the_scripts_of_its_index_including_the_translation() {
    check("tableau de bord", s3m_connector::daemon::ASSETS);
    check("assistant de premier lancement", s3m_connector::setup::ASSETS);
    check("Nœud à distance", s3m_connector::remote::ASSETS);
}
