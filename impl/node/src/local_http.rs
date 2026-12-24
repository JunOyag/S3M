//! Serveur de l'API locale du dashboard — id `deploiement.packaging`.
//! Réf. spec : docs/07-deploiement/packaging.md § API locale. Les règles de
//! protection sont celles de `s3m_protocol::local_api`.
//!
//! Routes : fichiers statiques du dashboard, `GET /api/status`,
//! `POST /api/action/<nom>` (JSON), `GET /api/ws` (état poussé toutes les
//! 5 s après le jeton du premier message).

use std::future::IntoFuture;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use s3m_protocol::local_api::{bind_loopback, ApiRejection, LocalApiGuard};
use serde_json::Value;

/// État courant, sérialisé pour le dashboard.
pub type StatusFn = Arc<dyn Fn() -> Value + Send + Sync>;
/// Action du dashboard : `(nom, paramètres) → résultat`.
pub type ActionFn = Arc<dyn Fn(&str, Value) -> Result<Value, String> + Send + Sync>;

/// Fichier statique : `(chemin, type MIME, contenu)`.
pub type Asset = (&'static str, &'static str, &'static [u8]);

#[derive(Clone)]
struct AppState {
    guard: LocalApiGuard,
    status: StatusFn,
    map: Option<StatusFn>,
    action: ActionFn,
    assets: &'static [Asset],
}

fn hdr(h: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn reject(e: ApiRejection) -> Response {
    (StatusCode::FORBIDDEN, e.to_string()).into_response()
}

#[allow(clippy::result_large_err)]
fn check(st: &AppState, h: &HeaderMap) -> Result<(), Response> {
    st.guard
        .check_http(
            hdr(h, header::ORIGIN),
            hdr(h, header::HOST),
            hdr(h, header::AUTHORIZATION),
        )
        .map_err(reject)
}

/// `lang.js` servi par le Nœud.
pub const DEFAULT_LANG_JS: &str = "window.S3M_DEFAULT_LANG = \"en\";\n";

async fn asset(State(st): State<AppState>, h: HeaderMap, path: Option<Path<String>>) -> Response {
    let want = path.map(|p| p.0).unwrap_or_default();
    if let Some(to) = st.guard.moved(hdr(&h, header::HOST), &want) {
        return ([(header::CACHE_CONTROL, "no-store")], Redirect::temporary(&to)).into_response();
    }
    // Les fichiers statiques ne portent aucun secret : seuls Origin/Host
    // sont contrôlés (le jeton arrive par le fragment d'URL).
    if let Err(e) = st
        .guard
        .check_ws_handshake(hdr(&h, header::ORIGIN), hdr(&h, header::HOST))
    {
        return reject(e);
    }
    let want = if want.is_empty() { "index.html".into() } else { want };
    // Langue par défaut du tableau de bord du Nœud, faute de choix dans le
    // navigateur : l'anglais (`deploiement.packaging#langue-tableau-de-bord`).
    if want == "lang.js" {
        return (
            [
                (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            DEFAULT_LANG_JS,
        )
            .into_response();
    }
    match st.assets.iter().find(|(p, _, _)| *p == want) {
        Some((_, mime, body)) => (
            [
                (header::CONTENT_TYPE, *mime),
                (header::CACHE_CONTROL, "no-store"),
                (
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self' ws://localhost:*",
                ),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
            *body,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn status(State(st): State<AppState>, h: HeaderMap) -> Response {
    if let Err(r) = check(&st, &h) {
        return r;
    }
    Json(keyed_value((st.status)())).into_response()
}

async fn map(State(st): State<AppState>, h: HeaderMap) -> Response {
    if let Err(r) = check(&st, &h) {
        return r;
    }
    match &st.map {
        Some(f) => Json(keyed_value(f())).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn action(
    State(st): State<AppState>,
    h: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err(r) = check(&st, &h) {
        return r;
    }
    match (st.action)(&name, body) {
        Ok(v) => Json(keyed_value(v)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, s3m_protocol::i18n::keyed(&e)).into_response(),
    }
}

async fn ws(State(st): State<AppState>, h: HeaderMap, upgrade: WebSocketUpgrade) -> Response {
    if let Err(e) = st
        .guard
        .check_ws_handshake(hdr(&h, header::ORIGIN), hdr(&h, header::HOST))
    {
        return reject(e);
    }
    upgrade.on_upgrade(move |mut socket| async move {
        let Some(Ok(Message::Text(token))) = socket.recv().await else {
            return;
        };
        if st.guard.check_ws_first_message(&token).is_err() {
            let _ = socket.close().await;
            return;
        }
        loop {
            let msg = Message::Text(keyed_value((st.status)()).to_string());
            if socket.send(msg).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    })
}

/// Port et jeton du dashboard conservés dans `<dir>/dashboard.json`, pour
/// que l'adresse reste la même d'un démarrage à l'autre (favoris). Le
/// port configuré l'emporte ; à défaut, le port conservé, ou un port libre
/// s'il est pris.
fn bind_kept(
    port: u16,
    keep: Option<&std::path::Path>,
) -> std::io::Result<(Vec<tokio::net::TcpListener>, [u8; 32])> {
    let file = keep.map(|d| d.join("dashboard.json"));
    let saved: Option<Value> = file
        .as_ref()
        .and_then(|f| std::fs::read(f).ok())
        .and_then(|b| serde_json::from_slice(&b).ok());
    let saved_port = saved
        .as_ref()
        .and_then(|v| v.get("port")?.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(0);
    let want = if port != 0 { port } else { saved_port };
    let bound = match bind_loopback(want) {
        Err(_) if port == 0 && want != 0 => bind_loopback(0)?,
        r => r?,
    };
    let bound_port = bound[0].local_addr()?.port();
    let listeners = bound
        .into_iter()
        .map(|l| {
            l.set_nonblocking(true)?;
            tokio::net::TcpListener::from_std(l)
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    let kept: Option<[u8; 32]> = saved
        .as_ref()
        .and_then(|v| v.get("token")?.as_str().map(str::to_owned))
        .and_then(|t| hex::decode(t).ok()?.try_into().ok());
    let token = match kept.filter(|_| file.is_some()) {
        Some(t) => t,
        None => {
            let mut t = [0u8; 32];
            getrandom::getrandom(&mut t).map_err(std::io::Error::other)?;
            t
        }
    };
    if let Some(f) = &file {
        let v = serde_json::json!({ "port": bound_port, "token": hex::encode(token) });
        let tmp = f.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&v).expect("sérialisable"))?;
        std::fs::rename(&tmp, f)?;
    }
    Ok((listeners, token))
}

/// Lie `localhost:<port>` (0 : port libre), tire un jeton de 256 bits
/// (conservé dans `keep` s'il est donné) et sert le dashboard. Rend l'URL
/// d'ouverture (jeton dans le fragment).
pub async fn serve(
    port: u16,
    status_fn: StatusFn,
    action_fn: ActionFn,
    map_fn: Option<StatusFn>,
    assets: &'static [Asset],
    keep: Option<&std::path::Path>,
) -> std::io::Result<String> {
    let (listeners, token) = bind_kept(port, keep)?;
    let guard = LocalApiGuard::new(token, listeners[0].local_addr()?).map_err(std::io::Error::other)?;
    let url = guard.dashboard_url();
    let st = AppState {
        guard,
        status: status_fn,
        map: map_fn,
        action: action_fn,
        assets,
    };
    let app = Router::new()
        .route("/", get(asset))
        .route("/api/status", get(status))
        .route("/api/map", get(map))
        .route("/api/action/:name", post(action))
        .route("/api/ws", get(ws))
        .route("/:file", get(asset))
        .with_state(st);
    tokio::spawn(async move {
        futures::future::join_all(listeners.into_iter().map(|l| axum::serve(l, app.clone()).into_future())).await;
    });
    Ok(url)
}

/// Fonctions du dashboard remplaçables à chaud : l'assistant de premier
/// lancement puis le Nœud servent la même adresse avec le même jeton
/// (`deploiement.appairage-admin` § Identité temporaire).
pub struct Switch {
    inner: std::sync::RwLock<(StatusFn, ActionFn, Option<StatusFn>)>,
    port: std::sync::atomic::AtomicU16,
}

impl Switch {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: std::sync::RwLock::new((
                Arc::new(|| serde_json::json!({ "titre": "S3m — démarrage…" })),
                Arc::new(|_, _| Err("démarrage en cours".into())),
                None,
            )),
            port: Default::default(),
        })
    }

    /// Port servi ; 0 tant que [`Self::serve`] n'a pas été appelé.
    pub fn port(&self) -> u16 {
        self.port.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set(&self, status: StatusFn, action: ActionFn, map: Option<StatusFn>) {
        *self.inner.write().unwrap() = (status, action, map);
    }

    pub fn status_fn(self: &Arc<Self>) -> StatusFn {
        let me = self.clone();
        Arc::new(move || {
            let f = me.inner.read().unwrap().0.clone();
            f()
        })
    }

    pub fn action_fn(self: &Arc<Self>) -> ActionFn {
        let me = self.clone();
        Arc::new(move |n, v| {
            let f = me.inner.read().unwrap().1.clone();
            f(n, v)
        })
    }

    pub fn map_fn(self: &Arc<Self>) -> StatusFn {
        let me = self.clone();
        Arc::new(move || {
            let f = me.inner.read().unwrap().2.clone();
            f.map(|f| f()).unwrap_or(Value::Null)
        })
    }

    /// Sert le dashboard sur `localhost:<port>` ; rend l'URL d'ouverture.
    pub async fn serve(
        self: &Arc<Self>,
        port: u16,
        assets: &'static [Asset],
        keep: Option<&std::path::Path>,
    ) -> std::io::Result<String> {
        let url = serve(port, self.status_fn(), self.action_fn(), Some(self.map_fn()), assets, keep).await?;
        let bound = url.split('#').next().and_then(|u| u.trim_end_matches('/').rsplit(':').next()?.parse().ok());
        self.port.store(bound.unwrap_or(0), std::sync::atomic::Ordering::Relaxed);
        Ok(url)
    }
}

/// Aucun texte français en sortie : clés du catalogue (`s3m_protocol::i18n`).
fn keyed_value(mut v: Value) -> Value {
    s3m_protocol::i18n::keyify(&mut v);
    v
}
