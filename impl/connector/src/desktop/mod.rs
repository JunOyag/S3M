//! `S3m` sous Linux — id `deploiement.packaging` § Application de bureau
//! (Linux) : identités lancées ensemble, icône de la zone de notification,
//! page « Mes identités », notifications.
//!
//! Une seule tâche ([`Engine::run`]) possède les identités. L'icône et la page
//! lisent la même [`View`] et envoient les mêmes [`Cmd`].

mod page;
mod session;
mod tray;

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use s3m_protocol::i18n::{self, english, tr, Lang};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};

use crate::daemon::{self, Config, Shared, TrayState, TrayView};
use crate::identities::{self, Archived};
use crate::local_http::{Opener, ServerStop};
use crate::{app_lang, cli, setup};
pub use session::{autostart_entry, autostart_file};
use session::{log, notify, open};

/// Intervalle entre deux relevés de l'état des identités.
const TICK: Duration = Duration::from_secs(2);
/// Délai laissé à l'envoi des dernières modifications avant de quitter.
const QUIT_LIMIT: Duration = Duration::from_secs(20);
/// Une identité prête mais injoignable aussi longtemps : signalée.
const OFFLINE_AFTER_S: u64 = 600;

fn clock() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Séparateur « nom : texte » de la langue de S3m.
fn colon() -> &'static str {
    if i18n::ui_lang() == Lang::Fr { " : " } else { ": " }
}

/// Étape d'une identité.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Unmounted,
    /// Assistant ouvert.
    Setup,
    Starting,
    Running,
    /// Arrêt en cours.
    Stopping,
    Failed,
}

/// Une identité telle que l'icône et la page l'affichent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentView {
    pub key: u64,
    /// Nom traduit, ou pseudo et empreinte.
    pub name: String,
    /// État, texte français du catalogue.
    pub text: String,
    pub phase: Phase,
    pub paused: bool,
    /// Dossier des fichiers ; `None` : accès par la page web.
    pub files: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub overall: TrayState,
    /// Texte de l'état d'ensemble, dans la langue de S3m.
    pub text: String,
    pub idents: Vec<IdentView>,
    pub archived: Vec<Archived>,
    pub autostart: bool,
    pub lang: Lang,
    /// Icône affichée par le bureau ; `None` : pas encore su.
    pub icon: Option<bool>,
    pub quitting: bool,
}

/// Action sur une identité.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Files,
    Dash,
    Sync,
    Pause,
    Mount,
    Unmount,
    Retry,
    Change,
    Archive,
}

impl Act {
    /// Actions proposées à cette étape ; `many` : d'autres identités existent.
    pub fn offered(phase: Phase, many: bool) -> Vec<Act> {
        use Act::*;
        let mut v = match phase {
            Phase::Running => vec![Files, Dash, Sync, Pause, Unmount, Change],
            Phase::Setup => vec![Dash, Unmount],
            Phase::Failed => vec![Retry, Unmount, Change],
            Phase::Unmounted => vec![Mount],
            Phase::Starting => vec![Unmount],
            Phase::Stopping => return vec![],
        };
        // La seule identité ne se retire pas.
        if many {
            v.push(Archive);
        }
        v
    }

    /// Libellé, texte français du catalogue.
    pub fn label(self, id: &IdentView) -> &'static str {
        match self {
            Act::Files => "Ouvrir mes fichiers",
            Act::Dash if id.phase == Phase::Setup => "Ouvrir l'assistant de configuration",
            Act::Dash => "Ouvrir le tableau de bord",
            Act::Sync => "Synchroniser maintenant",
            Act::Pause if id.paused => "Reprendre la synchronisation",
            Act::Pause => "Suspendre la synchronisation",
            Act::Mount => "Monter cette identité",
            Act::Unmount => "Démonter cette identité",
            Act::Retry => "Réessayer",
            Act::Change => "Changer de Nœud…",
            Act::Archive => "Archiver cette identité",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    Ident(u64, Act),
    Add,
    /// Dossier d'une identité archivée.
    Restore(PathBuf),
    /// Suppression définitive : demandée par la page seulement.
    Purge(PathBuf),
    Lang(Lang),
    Autostart(bool),
    Logs,
    /// Ouvre la page « Mes identités ».
    Page,
    Quit,
}

type Answer = Result<Value, String>;

/// Suite d'un arrêt d'identité.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    Unmount,
    Archive,
    Change,
    Relaunch,
}

enum Msg {
    /// Commande ; avec une réponse, elle vient de la page.
    Cmd(Cmd, Option<oneshot::Sender<Answer>>),
    /// Assistant servi ; état affiché et message d'ouverture.
    Setup(u64, String, Arc<ServerStop>, (&'static str, &'static str)),
    ConfigReady(u64),
    Started(u64, Arc<Shared>, String),
    Failed(u64, String),
    View(u64, Box<TrayView>),
    /// Identité arrêtée, avec le nombre de modifications restées en attente.
    Stopped(u64, Next, usize),
    /// Icône affichée ou non par le bureau.
    Icon(bool),
    /// Second lancement : adresse à ouvrir par le programme qui la demande.
    PageUrl(oneshot::Sender<String>),
}

type Tx = mpsc::UnboundedSender<Msg>;

struct Ident {
    key: u64,
    num: u32,
    dir: PathBuf,
    phase: Phase,
    text: String,
    /// Arrêt demandé pendant le démarrage.
    then: Option<Next>,
    shared: Option<Arc<Shared>>,
    /// Adresse (avec jeton) du tableau de bord ou de l'assistant.
    url: Option<String>,
    setup: Option<Arc<ServerStop>>,
    /// Identité réservée à ce programme.
    lock: Option<std::fs::File>,
    last: Option<TrayView>,
    asked: bool,
    offline_notified: bool,
}

impl Ident {
    fn new(key: u64, num: u32, dir: PathBuf) -> Self {
        Ident {
            key,
            num,
            dir,
            phase: Phase::Unmounted,
            text: UNMOUNTED.into(),
            then: None,
            shared: None,
            url: None,
            setup: None,
            lock: None,
            last: None,
            asked: false,
            offline_notified: false,
        }
    }

    fn name(&self) -> String {
        match &self.shared {
            Some(sh) => daemon::identity_label(sh),
            None => tr(&format!("Identité {}", self.num)),
        }
    }

    fn state(&self) -> TrayState {
        match self.phase {
            Phase::Unmounted => TrayState::Ok,
            Phase::Failed => TrayState::Error,
            _ => self.last.as_ref().map_or(TrayState::Starting, |v| v.state),
        }
    }

    fn set(&mut self, phase: Phase, text: &str) {
        self.phase = phase;
        self.text = text.into();
    }

    fn opener(&self) -> Option<Opener> {
        match (&self.shared, &self.setup) {
            (Some(sh), _) => sh.opener.lock().unwrap().clone(),
            (None, Some(s)) => Some(s.opener()),
            _ => None,
        }
    }
}

const UNMOUNTED: &str = "Démontée : fichiers inaccessibles sur cet ordinateur";

struct Engine {
    app: PathBuf,
    tx: Tx,
    idents: Vec<Ident>,
    next_key: u64,
    view: Arc<Mutex<View>>,
    icon: Option<ksni::Handle<tray::Icon>>,
    /// Ce que montre l'icône.
    shown: Option<View>,
    page: Opener,

    /// Lancé avec la session : rien ne s'ouvre tout seul.
    quiet: bool,
}

/// Options de lancement.
pub struct Options {
    pub lang: Option<Lang>,
    /// Lancé à l'ouverture de la session (`--session`).
    pub session: bool,
}

/// Lance l'application ; rend la main une fois tout arrêté.
pub async fn run(app: PathBuf, opt: Options) -> Result<(), String> {
    s3m_protocol::vault::private_dir(&app).map_err(|e| e.to_string())?;
    i18n::set_ui_lang(opt.lang.or_else(|| app_lang::load(&app)).unwrap_or_default());
    let Some(_lock) = cli::single_instance(&app).map_err(|e| e.to_string())? else {
        // Déjà lancé : sa page s'ouvre.
        return match session::ask_running(&app).await {
            Some(url) => open(&app, &url).map_err(|e| format!("navigateur : {e}")),
            None => Err("S3m est déjà lancé sous ce compte.".into()),
        };
    };
    if !session::headless() && !cli::has_screen(|k| std::env::var(k).ok()) {
        return Err("Pas d'écran dans cette session : lancez « s3m-connector », qui affiche l'adresse à ouvrir depuis un autre ordinateur.".into());
    }
    session::start_log(&app);
    log(&format!("S3m {}", crate::BUILD));
    if let Some(l) = opt.lang {
        let _ = app_lang::save(&app, l);
    }
    match identities::arrange(&app) {
        Ok(Some(to)) => log(&format!("original identity moved to {}", to.display())),
        Ok(None) => {}
        Err(e) => log(&format!("moving the original identity postponed to the next start: {}", english(&e))),
    }
    let (tx, rx) = mpsc::unbounded_channel();
    let view = Arc::new(Mutex::new(View {
        overall: TrayState::Starting,
        text: String::new(),
        idents: vec![],
        archived: identities::archived(&app),
        autostart: session::autostart_enabled(),
        lang: i18n::ui_lang(),
        icon: None,
        quitting: false,
    }));
    let (_, server) = page::serve(&app, view.clone(), tx.clone()).await.map_err(|e| e.to_string())?;
    session::listen(&app, tx.clone());
    let mut engine = Engine {
        idents: vec![],
        next_key: 0,
        page: server.opener(),

        view,
        icon: None,
        shown: None,
        quiet: opt.session,
        tx,
        app,
    };
    for (n, d) in identities::list(&engine.app) {
        let i = engine.push(n, d);
        if identities::is_mounted(&engine.idents[i].dir) {
            engine.launch(i);
        }
    }
    engine.icon = tray::spawn(engine.snapshot(), engine.tx.clone()).await;
    if engine.icon.is_none() {
        let _ = engine.tx.send(Msg::Icon(false));
    }
    engine.run(rx).await;
    Ok(())
}

impl Engine {
    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Msg>) {
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut stop = Box::pin(session::stop_signal());
        loop {
            tokio::select! {
                m = rx.recv() => match m {
                    Some(Msg::Cmd(Cmd::Quit, reply)) => {
                        if let Some(r) = reply {
                            let _ = r.send(Ok(json!({ "ok": true, "message": "S3m s'arrête : dossiers démontés, dernières modifications envoyées." })));
                        }
                        break;
                    }
                    Some(m) => self.handle(m),
                    None => break,
                },
                _ = tick.tick() => self.tick(),
                _ = &mut stop => break,
            }
            self.publish().await;
        }
        self.quit().await;
    }

    fn push(&mut self, num: u32, dir: PathBuf) -> usize {
        self.next_key += 1;
        self.idents.push(Ident::new(self.next_key, num, dir));
        self.idents.len() - 1
    }

    fn at(&self, key: u64) -> Option<usize> {
        self.idents.iter().position(|id| id.key == key)
    }

    /// Notification, préfixée du nom de l'identité s'il y en a plusieurs.
    fn say(&self, i: usize, text: &str) {
        let many = self.idents.len() > 1;
        notify(many.then(|| self.idents[i].name()).as_deref(), text);
    }

    /// Lance le Connecteur de l'identité, ou son assistant.
    fn launch(&mut self, i: usize) {
        let id = &mut self.idents[i];
        id.then = None;
        id.last = None;
        id.url = None;
        let key = id.key;
        if id.lock.is_none() {
            match cli::lock_identity(&id.dir) {
                Ok(l) => id.lock = Some(l),
                Err(e) => {
                    id.set(Phase::Starting, "Démarrage…");
                    let _ = self.tx.send(Msg::Failed(key, e));
                    return;
                }
            }
        }
        id.set(Phase::Starting, "Démarrage…");
        let (tx, dir) = (self.tx.clone(), id.dir.clone());
        let path = setup::config_path(&dir);
        tokio::spawn(async move {
            // Un trousseau verrouillé peut attendre son mot de passe : hors
            // du moteur, les autres identités continuent.
            let d = dir.clone();
            let look = move || (setup::needs_assistant(&d), setup::assistant_texts(&d));
            let (assistant, texts) = tokio::task::spawn_blocking(look).await.unwrap_or((true, ("", "")));
            if !assistant {
                let r = match Config::load(&path) {
                    Err(e) => Err(e.to_string()),
                    Ok(c) => {
                        // Liste d'amorçage de confiance du réseau (`network.reseaux`).
                        let c = c.with_trusted_bootstrap(s3m_protocol::network::current());
                        s3m_protocol::vault::auto_protect(&c.seed_file);
                        daemon::start(c, Arc::new(clock)).await.map_err(|e| e.to_string())
                    }
                };
                let _ = tx.send(match r {
                    Ok((sh, url)) => Msg::Started(key, sh, url),
                    Err(e) => Msg::Failed(key, e),
                });
                return;
            }
            // Servi à l'adresse du futur tableau de bord : la page ouverte
            // passe de l'un à l'autre.
            let (url, done, server) = match setup::serve_setup_in_place(dir).await {
                Ok(r) => r,
                Err(e) => {
                    let _ = tx.send(Msg::Failed(key, e));
                    return;
                }
            };
            let server = Arc::new(server);
            let _ = tx.send(Msg::Setup(key, url.clone(), server.clone(), texts));
            if done.await.is_ok() {
                cli::release(&url, &server).await;
                let _ = tx.send(Msg::ConfigReady(key));
            }
        });
    }

    /// Arrête l'identité, puis fait `next`.
    fn stop(&mut self, i: usize, next: Next) {
        let id = &mut self.idents[i];
        let text = match next {
            Next::Unmount => "Démontage : libération des copies locales…",
            Next::Archive => "Archivage : arrêt de l'identité…",
            Next::Change => "Changement de Nœud : arrêt de l'identité…",
            Next::Relaunch => "Accès aux fichiers : redémarrage de l'identité…",
        };
        let starting = id.phase == Phase::Starting;
        id.set(Phase::Stopping, text);
        id.last = None;
        id.url = None;
        if starting {
            // Traité à la fin du démarrage.
            id.then = Some(next);
            return;
        }
        let (shared, server) = (id.shared.take(), id.setup.take());
        let (tx, key, dir) = (self.tx.clone(), id.key, id.dir.clone());
        tokio::spawn(async move {
            if let Some(s) = server {
                s.stop();
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            let mut pending = 0;
            if let Some(sh) = shared {
                if next == Next::Unmount {
                    let s2 = sh.clone();
                    let (p, _, msg) = tokio::task::spawn_blocking(move || daemon::prepare_unmount(&s2)).await.unwrap_or_default();
                    log(&format!("unmount: {}", english(&msg)));
                    pending = p;
                }
                daemon::stop(sh).await;
            }
            if next == Next::Change {
                if let Err(e) = setup::set_aside_config(&dir, clock()) {
                    let _ = tx.send(Msg::Failed(key, e.to_string()));
                    return;
                }
            }
            let _ = tx.send(Msg::Stopped(key, next, pending));
        });
    }

    fn handle(&mut self, m: Msg) {
        match m {
            Msg::Cmd(c, reply) => {
                let from_page = reply.is_some();
                let r = self.command(c, from_page);
                match (reply, r) {
                    (Some(tx), r) => {
                        let _ = tx.send(r);
                    }
                    (None, Err(e)) => notify(None, &e),
                    (None, Ok(_)) => {}
                }
            }
            Msg::Setup(key, url, server, (status, opened)) => {
                let Some(i) = self.at(key) else { return server.stop() };
                self.idents[i].setup = Some(server.clone());
                if let Some(next) = self.idents[i].then.take() {
                    self.idents[i].phase = Phase::Setup;
                    return self.stop(i, next);
                }
                log(&format!("setup wizard (identity {})", self.idents[i].num));
                self.idents[i].set(Phase::Setup, status);
                self.idents[i].url = Some(url);
                if self.quiet {
                    return self.say(i, status);
                }
                match server.opener().url().and_then(|u| open(&self.app, &u)) {
                    Ok(()) => notify(None, opened),
                    Err(e) => log(&format!("browser: {e}")),
                }
            }
            Msg::ConfigReady(key) => {
                let Some(i) = self.at(key) else { return };
                if self.idents[i].phase != Phase::Setup {
                    return;
                }
                log(&format!("configuration written (identity {})", self.idents[i].num));
                self.idents[i].setup = None;
                self.adopt_lang(i);
                self.launch(i);
            }
            Msg::Started(key, sh, url) => {
                let Some(i) = self.at(key) else {
                    tokio::spawn(daemon::stop(sh));
                    return;
                };
                let id = &mut self.idents[i];
                id.shared = Some(sh);
                id.phase = Phase::Running;
                if let Some(next) = id.then.take() {
                    return self.stop(i, next);
                }
                id.url = Some(url);
                log(&format!("connector started (identity {}: {})", id.num, id.name()));
            }
            Msg::Failed(key, e) => {
                let Some(i) = self.at(key) else { return };
                log(&format!("failure (identity {}): {}", self.idents[i].num, english(&e)));
                self.idents[i].lock = None;
                if let Some(next) = self.idents[i].then.take() {
                    self.idents[i].phase = Phase::Failed;
                    return self.stop(i, next);
                }
                self.idents[i].set(Phase::Failed, "Erreur au démarrage (voir les journaux)");
                self.say(i, &format!("S3m n'a pas pu démarrer : {e}"));
            }
            Msg::Stopped(key, next, pending) => {
                let Some(i) = self.at(key) else { return };
                self.idents[i].lock = None;
                self.stopped(i, next, pending);
            }
            Msg::View(key, v) => {
                let Some(i) = self.at(key) else { return };
                self.idents[i].asked = false;
                if self.idents[i].phase == Phase::Running {
                    self.follow(i, *v);
                }
            }
            Msg::Icon(shown) => {
                let first = self.view.lock().unwrap().icon.replace(shown).is_none();
                log(if shown { "icon shown" } else { "no notification area for the icon" });
                // Seul accès sans icône ; l'assistant s'ouvre déjà de lui-même.
                if first && !shown && !self.quiet && self.idents.iter().all(|id| setup::config_path(&id.dir).exists()) {
                    if let Err(e) = self.open_page() {
                        log(&format!("browser: {e}"));
                    }
                }
            }
            Msg::PageUrl(tx) => {
                if let Ok(u) = self.page.url() {
                    let _ = tx.send(u);
                }
            }
        }
    }

    fn stopped(&mut self, i: usize, next: Next, pending: usize) {
        let num = self.idents[i].num;
        match next {
            Next::Unmount => {
                log(&format!("identity {num} unmounted"));
                self.idents[i].set(Phase::Unmounted, UNMOUNTED);
                self.say(i, &if pending > 0 {
                    format!("Identité démontée. {pending} modification(s) pas encore envoyée(s) restent sur cet ordinateur : elles partiront au prochain montage.")
                } else {
                    "Identité démontée : ses fichiers ne sont plus accessibles sur cet ordinateur et elle ne sera pas lancée au démarrage. « Monter cette identité » pour y revenir.".to_string()
                });
            }
            Next::Archive => match identities::set_aside(&self.app, &self.idents[i].dir, clock()) {
                Ok(to) => {
                    log(&format!("identity archived: {}", to.display()));
                    self.idents.remove(i);
                    self.view.lock().unwrap().archived = identities::archived(&self.app);
                    notify(None, "Identité archivée. Rien n'est effacé : retrouvez-la dans « Identités archivées » pour la réactiver.");
                }
                Err(e) => {
                    log(&format!("identity archiving: {}", english(&e)));
                    self.idents[i].set(Phase::Failed, "Erreur au démarrage (voir les journaux)");
                    notify(None, &e);
                }
            },
            Next::Change | Next::Relaunch => {
                log(&format!("restarting (identity {num})"));
                // Demandé à l'instant : l'assistant s'ouvre.
                self.quiet &= next != Next::Change;
                self.launch(i);
            }
        }
    }

    /// Langue choisie dans le premier assistant : celle de S3m, si rien n'a
    /// encore été choisi.
    fn adopt_lang(&mut self, i: usize) {
        if app_lang::load(&self.app).is_some() {
            return;
        }
        let file = self.idents[i].dir.join("data").join(crate::local_http::DASHBOARD_LANG_FILE);
        if let Some(l) = std::fs::read_to_string(file).ok().and_then(|s| Lang::parse(&s)) {
            self.set_lang(l);
        }
    }

    fn set_lang(&mut self, l: Lang) {
        i18n::set_ui_lang(l);
        if let Err(e) = app_lang::save(&self.app, l) {
            log(&format!("language: {e}"));
        }
        log(&format!("language: {}", l.code()));
    }

    fn open_page(&self) -> Result<(), String> {
        self.page.url().and_then(|u| open(&self.app, &u)).map_err(|e| format!("navigateur : {e}"))
    }

    fn command(&mut self, c: Cmd, from_page: bool) -> Answer {
        let done = |m: &str| Ok(json!({ "ok": true, "message": m }));
        match c {
            Cmd::Ident(key, act) => {
                let i = self.at(key).ok_or("cette identité n'est plus dans la liste")?;
                if !Act::offered(self.idents[i].phase, self.idents.len() > 1).contains(&act) {
                    return Err("action indisponible pour l'instant : réessayez dans quelques secondes".into());
                }
                self.act(i, act, from_page)
            }
            Cmd::Add => {
                let waiting = |id: &Ident| matches!(id.phase, Phase::Setup | Phase::Starting) && !setup::config_path(&id.dir).exists();
                if self.idents.iter().any(waiting) {
                    return Err("un assistant est déjà ouvert pour une nouvelle identité : terminez-le d'abord".into());
                }
                let (n, d) = identities::next_dir(&self.app).map_err(|e| format!("Impossible d'ajouter une identité : {e}"))?;
                // Dossier sans phrase d'une identité démontée ou en échec.
                self.idents.retain(|id| id.dir != d);
                log(&format!("adding identity {n}"));
                self.quiet = false;
                let i = self.push(n, d);
                self.launch(i);
                done("L'assistant de la nouvelle identité s'ouvre dans votre navigateur.")
            }
            Cmd::Restore(dir) => {
                let (n, d) = identities::restore(&self.app, &dir).map_err(|e| format!("Restauration impossible : {e}"))?;
                log(&format!("identity restored: {}", d.display()));
                self.view.lock().unwrap().archived = identities::archived(&self.app);
                let i = self.push(n, d);
                if identities::is_mounted(&self.idents[i].dir) {
                    self.launch(i);
                }
                done(&format!("identité restaurée (identité {n})."))
            }
            Cmd::Purge(dir) => {
                identities::purge(&self.app, &dir).map_err(|e| format!("Suppression impossible : {e}"))?;
                log(&format!("archived identity deleted: {}", dir.display()));
                self.view.lock().unwrap().archived = identities::archived(&self.app);
                done("Identité supprimée de cet ordinateur.")
            }
            Cmd::Lang(l) => {
                self.set_lang(l);
                Ok(json!({ "ok": true }))
            }
            Cmd::Autostart(on) => {
                session::set_autostart(on).map_err(|e| format!("démarrage avec la session : {e}"))?;
                log(&format!("start with the session: {on}"));
                self.view.lock().unwrap().autostart = session::autostart_enabled();
                Ok(json!({ "ok": true }))
            }
            Cmd::Logs => {
                open(&self.app, &self.app.join("logs").display().to_string()).map_err(|e| e.to_string())?;
                Ok(json!({ "ok": true }))
            }
            Cmd::Page => self.open_page().map(|()| json!({ "ok": true })),
            Cmd::Quit => Ok(Value::Null),
        }
    }

    fn act(&mut self, i: usize, act: Act, from_page: bool) -> Answer {
        let num = self.idents[i].num;
        let id = &mut self.idents[i];
        let ok = Ok(json!({ "ok": true }));
        match act {
            Act::Files | Act::Dash => {
                let folder = (act == Act::Files).then(|| id.shared.as_ref().and_then(|s| daemon::files_location(s))).flatten();
                if let Some(f) = folder {
                    open(&self.app, &f).map_err(|e| e.to_string())?;
                    return ok;
                }
                // Accès web : l'Explorateur du tableau de bord.
                let page = (act == Act::Files).then_some("explorateur");
                if from_page {
                    let url = id.url.clone().ok_or("tableau de bord pas encore prêt")?;
                    let url = page.map_or(url.clone(), |p| format!("{url}&page={p}"));
                    return Ok(json!({ "ok": true, "ouvrir": url }));
                }
                let o = id.opener().ok_or("tableau de bord pas encore prêt")?;
                o.url_of(page).and_then(|u| open(&self.app, &u)).map_err(|e| format!("navigateur : {e}"))?;
                ok
            }
            Act::Sync => {
                if let Some(sh) = &id.shared {
                    daemon::sync_now(sh);
                }
                ok
            }
            Act::Pause => {
                if let Some(sh) = &id.shared {
                    let now = !sh.paused.fetch_xor(true, SeqCst);
                    log(if now { "sync paused" } else { "sync resumed" });
                }
                ok
            }
            Act::Mount | Act::Retry => {
                log(&format!("mount requested (identity {num})"));
                identities::set_mounted(&id.dir, true).map_err(|e| e.to_string())?;
                self.quiet = false;
                self.launch(i);
                ok
            }
            Act::Unmount => {
                log(&format!("unmount requested (identity {num})"));
                identities::set_mounted(&id.dir, false).map_err(|e| e.to_string())?;
                self.stop(i, Next::Unmount);
                ok
            }
            Act::Change => {
                log(&format!("node change requested (identity {num})"));
                self.say(i, "Changement de Nœud : cette identité s'arrête puis l'assistant s'ouvre ; votre identité est conservée, les autres continuent.");
                self.stop(i, Next::Change);
                ok
            }
            Act::Archive => {
                log(&format!("archiving requested (identity {num})"));
                self.stop(i, Next::Archive);
                ok
            }
        }
    }

    /// Relevé de l'état des identités, hors de cette tâche : il peut attendre
    /// une synchronisation en cours.
    fn tick(&mut self) {
        for i in 0..self.idents.len() {
            let id = &mut self.idents[i];
            if id.phase != Phase::Running {
                continue;
            }
            let Some(sh) = id.shared.clone() else { continue };
            if sh.change_node.load(SeqCst) {
                log(&format!("node change requested (dashboard, identity {})", id.num));
                self.stop(i, Next::Change);
            } else if sh.restart_identity.load(SeqCst) {
                self.stop(i, Next::Relaunch);
            } else if !id.asked {
                id.asked = true;
                let (tx, key) = (self.tx.clone(), id.key);
                tokio::task::spawn_blocking(move || {
                    let _ = tx.send(Msg::View(key, Box::new(daemon::tray_view(&sh))));
                });
            }
        }
    }

    /// Nouvel état d'une identité : texte, et notifications des transitions.
    fn follow(&mut self, i: usize, v: TrayView) {
        let prev = self.idents[i].last.take();
        if prev.as_ref() != Some(&v) {
            for text in transitions(prev.as_ref(), &v) {
                self.say(i, &text);
            }
            if prev.as_ref().map(|p| &p.text) != Some(&v.text) {
                log(&format!("state (identity {}): {}", self.idents[i].num, english(&v.text)));
            }
        }
        if v.reachable == Some(true) && std::mem::take(&mut self.idents[i].offline_notified) {
            self.say(i, "Votre Nœud est de nouveau joignable.");
        }
        if v.offline_since.is_some_and(|s| clock().saturating_sub(s) >= OFFLINE_AFTER_S) && !self.idents[i].offline_notified {
            self.idents[i].offline_notified = true;
            self.say(i, "Votre Nœud est injoignable depuis plus de 10 minutes. Vos modifications sont conservées localement.");
        }
        self.idents[i].text = v.text.clone();
        self.idents[i].last = Some(v);
    }

    fn snapshot(&self) -> View {
        let old = self.view.lock().unwrap().clone();
        let states: Vec<TrayState> = self.idents.iter().map(Ident::state).collect();
        let overall = identities::worst(&states);
        let others = identities::needing_attention(&states).saturating_sub(1);
        let text = match self.idents.iter().find(|id| id.state() == overall) {
            None => tr("Démarrage…"),
            Some(id) if self.idents.len() < 2 => tr(&id.text),
            Some(id) => {
                let more = if others > 0 { format!(" ({})", tr(&format!("+{others} autre(s)"))) } else { String::new() };
                format!("{}{}{}{more}", id.name(), colon(), tr(&id.text))
            }
        };
        View {
            overall,
            text,
            lang: i18n::ui_lang(),
            idents: self
                .idents
                .iter()
                .map(|id| IdentView {
                    key: id.key,
                    name: id.name(),
                    text: id.text.clone(),
                    phase: id.phase,
                    paused: id.shared.as_ref().is_some_and(|s| s.paused.load(SeqCst)),
                    files: id.shared.as_ref().and_then(|s| daemon::files_location(s)),
                })
                .collect(),
            ..old
        }
    }

    /// Met à jour la page et l'icône si quelque chose a changé.
    async fn publish(&mut self) {
        let v = self.snapshot();
        *self.view.lock().unwrap() = v.clone();
        if let Some(h) = self.icon.as_ref().filter(|_| self.shown.as_ref() != Some(&v)) {
            self.shown = Some(v.clone());
            h.update(|t| t.view = v).await;
        }
    }

    /// Dossiers démontés, dernières modifications envoyées.
    async fn quit(self) {
        log("stopping");
        self.view.lock().unwrap().quitting = true;
        if let Some(h) = &self.icon {
            h.update(|t| t.view.quitting = true).await;
        }
        let all = self.idents.iter().filter_map(|id| id.shared.clone()).map(daemon::shutdown);
        if tokio::time::timeout(QUIT_LIMIT, futures::future::join_all(all)).await.is_err() {
            log("stop: delay exceeded, pending changes will be sent at the next start");
        }
        session::forget_socket(&self.app);
        log("stopped");

    }
}

/// Notifications à montrer quand l'état passe de `prev` à `v` : mêmes
/// événements que sous Windows.
pub fn transitions(prev: Option<&TrayView>, v: &TrayView) -> Vec<String> {
    let mut out = Vec::new();
    let was = |f: fn(&TrayView) -> bool| prev.is_some_and(f);
    if v.conflict && !was(|p| p.conflict) {
        out.push("Conflit de synchronisation : un autre appareil a modifié vos fichiers. Ouvrez le tableau de bord.".into());
    }
    if v.attached_quota.is_some() && was(|p| p.attached_quota.is_none()) {
        out.push("Rattachement automatique accepté par votre Nœud.".into());
    }
    if let Some(e) = v.attach_error.as_ref().filter(|_| prev.is_none_or(|p| p.attach_error != v.attach_error)) {
        out.push(format!("Rattachement refusé : {e}"));
    }
    for t in [daemon::ROLLBACK_TEXT, daemon::MASS_CHANGE_TEXT] {
        if v.text == t && prev.is_none_or(|p| p.text != v.text) {
            out.push(t.into());
        }
    }
    if v.audit_alert && !was(|p| p.audit_alert) {
        out.push(crate::audit::ALERT_TEXT.into());
    }
    if v.files_missing && !was(|p| p.files_missing) {
        out.push(daemon::FILES_MISSING.into());
    }
    if let Some(e) = v.sync_error.as_ref().filter(|_| !was(|p| p.sync_error.is_some())) {
        out.push(format!("Erreur de synchronisation : {e}"));
    }
    if v.twofa_missing == Some(true) && !was(|p| p.twofa_missing == Some(true)) {
        out.push("Sécurité : activez la double authentification (2FA). Sans elle, quelqu'un qui obtiendrait vos 24 mots pourrait agir sur votre compte. Tableau de bord, « Mon compte ».".into());
    }
    if prev.is_none() && v.unread_messages > 0 {
        out.push(format!("Vous avez {} message(s) non lu(s) de votre Nœud.", v.unread_messages));
    }
    if prev.is_some_and(|p| v.messages_received > p.messages_received) {
        let text: String = v.last_message.clone().unwrap_or_default().chars().take(120).collect();
        out.push(format!("Nouveau message de votre Nœud : {text}"));
    }
    out
}

/// Nom d'une identité archivée : pseudo, sinon « Identité n ».
fn archived_name(a: &Archived) -> String {
    if a.pseudo.is_empty() { tr(&format!("Identité {}", a.num)) } else { a.pseudo.clone() }
}

/// Dossier archivé désigné par son nom.
fn archived_dir(list: &[Archived], name: &str) -> Option<PathBuf> {
    list.iter().map(|a| &a.dir).find(|d| dir_name(d) == name).cloned()
}

fn dir_name(d: &Path) -> String {
    d.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}
