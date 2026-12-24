//! Dashboard d'un Nœud administré à distance — id `deploiement.appairage-admin`
//! § Canal. Servi sur `localhost` par le Connecteur (règles de l'API locale),
//! il relaie `status` et `action` par une session du canal d'administration.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use crate::admin_client::RemoteSession;
use crate::local_http::{self, ActionFn, Asset, StatusFn};

// Les écrans en cadre (carte, flux, monitoring, planification) sont ceux du
// dashboard du Nœud (mêmes fichiers).
/// Fichiers de la page : `index.html` charge `app.js` et `i18n.js` (traduction).
pub const ASSETS: &[Asset] = &[
    (
        "map.html",
        "text/html; charset=utf-8",
        include_bytes!("../../node/dashboard/map.html"),
    ),
    (
        "monitoring.html",
        "text/html; charset=utf-8",
        include_bytes!("../../node/dashboard/monitoring.html"),
    ),
    (
        "monitoring.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../../node/dashboard/monitoring.js"),
    ),
    (
        "planification.html",
        "text/html; charset=utf-8",
        include_bytes!("../../node/dashboard/planification.html"),
    ),
    (
        "planification.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../../node/dashboard/planification.js"),
    ),
    (
        "flux.html",
        "text/html; charset=utf-8",
        include_bytes!("../../node/dashboard/flux.html"),
    ),
    (
        "flux.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../../node/dashboard/flux.js"),
    ),
    (
        "map.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../../node/dashboard/map.js"),
    ),
    (
        "world.json",
        "application/json",
        include_bytes!("../../node/dashboard/world.json"),
    ),
    (
        "logo.png",
        "image/png",
        include_bytes!("../dashboard/logo.png"),
    ),
    (
        "index.html",
        "text/html; charset=utf-8",
        include_bytes!("../dashboard/index.html"),
    ),
    (
        "app.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/app.js"),
    ),    (
        "i18n.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/i18n.js"),
    ),
    (
        "bip39.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/bip39.js"),
    ),
];

fn decorate(mut v: Value, addr: &str) -> Value {
    let title = v
        .get("titre")
        .and_then(|t| t.as_str())
        .unwrap_or("S3m Nœud")
        .to_string();
    if let Some(o) = v.as_object_mut() {
        o.insert("titre".into(), json!(format!("{title} (à distance)")));
        o.insert(
            "connexion".into(),
            json!({ "Nœud": addr, "canal": "chiffré, authentifié" }),
        );
    }
    v
}

/// Sert le dashboard distant de `session` ; rend son URL.
pub async fn serve_remote(session: RemoteSession) -> Result<String, String> {
    let addr = session.addr.to_string();
    let first = session.status().await?;
    let cache = Arc::new(Mutex::new(decorate(first, &addr)));
    {
        let (cache, session, addr) = (cache.clone(), session.clone(), addr.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3)).await;
                match session.status().await {
                    Ok(v) => *cache.lock().unwrap() = decorate(v, &addr),
                    Err(e) => {
                        // Identité confirmée : le Nœud redémarre sous son
                        // identité définitive, l'identité temporaire visée ne
                        // répond plus (`deploiement.appairage-admin`). Cas
                        // normal, pas une panne.
                        let etat = if e.contains("Unexpected peer ID") {
                            "Le Nœud a redémarré avec son identité définitive : administrez-le désormais depuis le tableau de bord de S3m avec le code 2FA.".to_string()
                        } else {
                            format!("{e}. Un Nœud qui vient d'être configuré redémarre avec son identité définitive : administrez-le ensuite depuis le tableau de bord de S3m avec le code 2FA.")
                        };
                        *cache.lock().unwrap() = json!({
                            "titre": "S3m Nœud (à distance) — connexion terminée",
                            "état": etat,
                        });
                        return;
                    }
                }
            }
        });
    }
    let st_fn: StatusFn = {
        let cache = cache.clone();
        Arc::new(move || cache.lock().unwrap().clone())
    };
    let act_fn: ActionFn = {
        let session = session.clone();
        Arc::new(move |name, body| {
            // Appel depuis un fil bloquant (local_http) : attente de la réponse.
            tokio::runtime::Handle::current().block_on(async {
                match name {
                    "mfa_challenge" => session.key_challenge(&body).await,
                    _ => session.action(name, body).await,
                }
            })
        })
    };
    let map_fn: StatusFn = {
        let session = session.clone();
        Arc::new(move || {
            tokio::runtime::Handle::current()
                .block_on(session.map())
                .unwrap_or_else(|e| json!({ "points": [], "erreur": e }))
        })
    };
    local_http::serve_with_map(0, st_fn, act_fn, Some(map_fn), ASSETS, None)
        .await
        .map(|(url, _)| url)
        .map_err(|e| e.to_string())
}
