//! Serveur de l'API locale du dashboard — id `deploiement.packaging`.
//! (Copie de `impl/node/src/local_http.rs` : les deux binaires sont
//! indépendants ; toute modification s'applique aux deux.)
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
    action: ActionFn,
    map: Option<StatusFn>,
    assets: &'static [Asset],
    /// Langue choisie dans l'assistant pour cette identité
    /// ([`DASHBOARD_LANG_FILE`] du dossier de données), s'il y en a une.
    lang_file: Option<std::path::PathBuf>,
    /// Adresse d'ouverture à usage unique ([`Opener`]).
    opener: Opener,
    /// Passe à `true` à l'arrêt du serveur ([`ServerStop`]).
    stop: tokio::sync::watch::Receiver<bool>,
}

/// Langue du tableau de bord choisie dans l'assistant de premier lancement
/// (`deploiement.packaging#langue-tableau-de-bord`), dans le dossier de
/// données de l'identité.
pub const DASHBOARD_LANG_FILE: &str = "langue-tableau-de-bord";

/// Contenus admis dans les pages servies.
const CSP: &str = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self' ws://localhost:*; frame-ancestors 'self'; base-uri 'none'; form-action 'self'";
/// Explorateur : affiche aussi un fichier lu en mémoire (`blob:`) comme image,
/// son, vidéo ou PDF, jamais comme script.
const EXPLORER_CSP: &str = "default-src 'self'; img-src 'self' data: blob:; media-src blob:; frame-src blob:; style-src 'self' 'unsafe-inline'; connect-src 'self' ws://localhost:*; frame-ancestors 'self'; base-uri 'none'; form-action 'self'";

/// Langue par défaut d'un tableau de bord : celle choisie dans l'assistant
/// pour cette identité, sinon celle du processus (langue de S3m).
pub fn default_dashboard_lang(data_dir: Option<&std::path::Path>) -> s3m_protocol::i18n::Lang {
    data_dir
        .and_then(|d| std::fs::read_to_string(d.join(DASHBOARD_LANG_FILE)).ok())
        .and_then(|s| s3m_protocol::i18n::Lang::parse(&s))
        .unwrap_or_else(s3m_protocol::i18n::ui_lang)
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
    // Langue par défaut du tableau de bord, faute de choix dans le
    // navigateur (`deploiement.packaging#langue-tableau-de-bord`).
    if want == "lang.js" {
        let lang = default_dashboard_lang(st.lang_file.as_deref().and_then(std::path::Path::parent));
        let body = format!("window.S3M_DEFAULT_LANG = \"{}\";\n", lang.code());
        return (
            [
                (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response();
    }
    match st.assets.iter().find(|(p, _, _)| *p == want) {
        Some((path, mime, body)) => (
            [
                (header::CONTENT_TYPE, *mime),
                (header::CACHE_CONTROL, "no-store"),
                (header::CONTENT_SECURITY_POLICY, if *path == "explorer.html" { EXPLORER_CSP } else { CSP }),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
            *body,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// État calculé sur un fil bloquant : il attend l'espace local, qu'une
/// synchronisation garde en attendant le réseau (voir `daemon::with_drive`).
async fn status_value(st: &AppState) -> Result<Value, tokio::task::JoinError> {
    let f = st.status.clone();
    tokio::task::spawn_blocking(move || keyed_value(f())).await
}

async fn status(State(st): State<AppState>, h: HeaderMap) -> Response {
    if let Err(r) = check(&st, &h) {
        return r;
    }
    match status_value(&st).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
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
    // Fil bloquant : une action peut attendre une réponse du réseau.
    let f = st.action.clone();
    match tokio::task::spawn_blocking(move || f(&name, body)).await {
        Ok(Ok(v)) => Json(keyed_value(v)).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, s3m_protocol::i18n::keyed(&e)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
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
        let push = async {
            loop {
                let Ok(v) = status_value(&st).await else {
                    return;
                };
                let msg = Message::Text(v.to_string());
                if socket.send(msg).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        };
        tokio::select! {
            _ = push => {}
            _ = stopped(st.stop.clone()) => {}
        }
    })
}

/// Lie `localhost:<port>` (0 : port libre), tire un jeton de 256 bits
/// (conservé dans `keep` s'il est donné) et sert le dashboard. Rend l'URL
/// d'ouverture (jeton dans le fragment).
pub async fn serve(
    port: u16,
    status_fn: StatusFn,
    action_fn: ActionFn,
    assets: &'static [Asset],
    keep: Option<&std::path::Path>,
) -> std::io::Result<String> {
    serve_with_map(port, status_fn, action_fn, None, assets, keep)
        .await
        .map(|(url, _)| url)
}

async fn map(State(st): State<AppState>, h: HeaderMap) -> Response {
    if let Err(r) = check(&st, &h) {
        return r;
    }
    let Some(f) = st.map.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // Fil bloquant : la carte peut venir du réseau (Nœud administré à distance).
    match tokio::task::spawn_blocking(move || f()).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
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
        s3m_protocol::vault::write_private(f, &serde_json::to_vec_pretty(&v).expect("sérialisable"))?;
    }
    Ok((listeners, token))
}

/// Arrêt du serveur (identité arrêtée ou redémarrée sans quitter S3m) :
/// libère le port **et ferme les connexions déjà ouvertes**. Sinon une page
/// ouverte resterait servie par l'instance arrêtée, avec ses anciens
/// réglages, au lieu de se rebrancher sur la nouvelle.
pub struct ServerStop(tokio::sync::watch::Sender<bool>, Opener);

impl ServerStop {
    pub fn stop(&self) {
        self.0.send_replace(true);
    }

    pub fn opener(&self) -> Opener {
        self.1.clone()
    }
}

/// Durée de validité d'une adresse d'ouverture.
const OPEN_FOR: Duration = Duration::from_secs(60);

/// Code, instant de création et écran à ouvrir.
type OpenCode = (String, std::time::Instant, Option<&'static str>);

/// Adresses à donner à un navigateur en argument de commande : sous Linux et
/// macOS, les autres comptes de l'ordinateur voient les arguments des
/// programmes. Elles portent un code à usage unique, valable une minute, et
/// non le jeton (`deploiement.packaging#api-locale`).
#[derive(Clone)]
pub struct Opener {
    guard: LocalApiGuard,
    code: Arc<std::sync::Mutex<Option<OpenCode>>>,
}

impl Opener {
    /// Nouvelle adresse ; la précédente ne vaut plus.
    pub fn url(&self) -> std::io::Result<String> {
        self.url_of(None)
    }

    /// Comme [`Opener::url`], sur l'écran `page` du tableau de bord.
    pub fn url_of(&self, page: Option<&'static str>) -> std::io::Result<String> {
        let mut c = [0u8; 16];
        getrandom::getrandom(&mut c).map_err(std::io::Error::other)?;
        let c = hex::encode(c);
        let url = format!("{}/ouvrir/{c}", self.guard.origin());
        *self.code.lock().unwrap() = Some((c, std::time::Instant::now(), page));
        Ok(url)
    }

    /// Adresse du tableau de bord contre un code valable, qui ne sert plus.
    fn take(&self, code: &str) -> Option<String> {
        let mut c = self.code.lock().unwrap();
        let page = match c.as_ref() {
            Some((x, at, page)) if x == code && at.elapsed() < OPEN_FOR => *page,
            _ => return None,
        };
        *c = None;
        let url = self.guard.dashboard_url();
        Some(page.map_or(url.clone(), |p| format!("{url}&page={p}")))
    }
}

/// Code à usage unique contre le jeton, dans le fragment de la redirection.
async fn open_once(State(st): State<AppState>, h: HeaderMap, Path(code): Path<String>) -> Response {
    if let Err(e) = st
        .guard
        .check_ws_handshake(hdr(&h, header::ORIGIN), hdr(&h, header::HOST))
    {
        return reject(e);
    }
    let to = st.opener.take(&code).unwrap_or_else(|| format!("{}/", st.guard.origin()));
    (
        [(header::CACHE_CONTROL, "no-store"), (header::REFERRER_POLICY, "no-referrer")],
        Redirect::temporary(&to),
    )
        .into_response()
}

/// Attend [`ServerStop::stop`] ; sans fin si l'arrêt n'est plus possible.
async fn stopped(mut rx: tokio::sync::watch::Receiver<bool>) {
    if rx.wait_for(|s| *s).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Comme [`serve`], avec la carte du monde (`GET /api/map`).
pub async fn serve_with_map(
    port: u16,
    status_fn: StatusFn,
    action_fn: ActionFn,
    map_fn: Option<StatusFn>,
    assets: &'static [Asset],
    keep: Option<&std::path::Path>,
) -> std::io::Result<(String, ServerStop)> {
    let (listeners, token) = bind_kept(port, keep)?;
    let guard = LocalApiGuard::new(token, listeners[0].local_addr()?).map_err(std::io::Error::other)?;
    let url = guard.dashboard_url();
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    let opener = Opener { guard: guard.clone(), code: Default::default() };
    let st = AppState {
        guard,
        status: status_fn,
        action: action_fn,
        map: map_fn,
        assets,
        lang_file: keep.map(|d| d.join(DASHBOARD_LANG_FILE)),
        opener: opener.clone(),
        stop: stop.clone(),
    };
    let app = Router::new()
        .route("/", get(asset))
        .route("/api/status", get(status))
        .route("/api/action/:name", post(action))
        .route("/api/map", get(map))
        .route("/api/ws", get(ws))
        .route("/ouvrir/:code", get(open_once))
        .route("/:file", get(asset))
        .with_state(st);
    tokio::spawn(async move {
        futures::future::join_all(listeners.into_iter().map(|l| {
            axum::serve(l, app.clone())
                .with_graceful_shutdown(stopped(stop.clone()))
                .into_future()
        }))
        .await;
    });
    Ok((url, ServerStop(stop_tx, opener)))
}

/// Aucun texte français en sortie : clés du catalogue (`s3m_protocol::i18n`).
fn keyed_value(mut v: Value) -> Value {
    s3m_protocol::i18n::keyify(&mut v);
    v
}
