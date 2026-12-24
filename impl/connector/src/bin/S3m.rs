//! `S3m.exe` — application de la barre des tâches du Connecteur
//! (`deploiement.packaging` § Application de la barre des tâches).
//!
//! Application de session (pas un service Windows), sans console, une seule
//! instance par utilisateur. Démarre l'assistant de premier lancement s'il
//! n'y a pas de configuration dans `%APPDATA%\S3m`, sinon le Connecteur (lecteur
//! monté, synchronisation, dashboard). Icône colorée selon l'état, menu de
//! pilotage, notifications Windows.
#![cfg_attr(not(test), windows_subsystem = "windows")]

use std::cell::RefCell;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use s3m_connector::daemon::{self, Config, Shared, TrayState, TrayView};
use s3m_connector::setup::{app_dir, config_path, serve_setup};
use s3m_protocol::i18n::{self, Lang};
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::menu::ContextMenu;
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "S3m";

static LOG: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// Journal toujours en anglais : texte français du catalogue traduit.
fn en(s: &str) -> String {
    s3m_protocol::i18n::english(s)
}

/// Texte français du catalogue dans la langue de S3m
/// (`deploiement.packaging#langue-application`).
fn t(s: &str) -> String {
    i18n::tr(s)
}

/// Séparateur « nom : texte » de la langue de S3m.
fn colon() -> &'static str {
    if i18n::ui_lang() == Lang::Fr {
        " : "
    } else {
        ": "
    }
}

/// Un élément de menu et le texte source de son libellé (`None` : nom
/// propre, jamais traduit), pour le changement de langue à chaud.
enum Label {
    Item(MenuItem),
    Check(CheckMenuItem),
    Sub(Submenu),
}

impl Label {
    fn id(&self) -> &MenuId {
        match self {
            Label::Item(m) => m.id(),
            Label::Check(m) => m.id(),
            Label::Sub(m) => m.id(),
        }
    }

    fn set(&self, text: &str) {
        match self {
            Label::Item(m) => m.set_text(text),
            Label::Check(m) => m.set_text(text),
            Label::Sub(m) => m.set_text(text),
        }
    }
}

thread_local! {
    static LABELS: RefCell<Vec<(Label, Option<String>)>> = const { RefCell::new(Vec::new()) };
}

fn remember(l: Label, src: Option<&str>) {
    LABELS.with(|v| {
        let mut v = v.borrow_mut();
        v.retain(|(x, _)| x.id() != l.id());
        v.push((l, src.map(str::to_string)));
    });
}

/// Libellés de menu dans la langue de S3m.
trait Tr {
    /// Texte source français, traduit et retraduit au changement de langue.
    fn tr(&self, src: &str);
    /// Texte affiché tel quel (pseudo, empreinte).
    fn raw(&self, text: &str);
}

macro_rules! tr_impl {
    ($t:ty, $v:ident) => {
        impl Tr for $t {
            fn tr(&self, src: &str) {
                self.set_text(t(src));
                remember(Label::$v(self.clone()), Some(src));
            }
            fn raw(&self, text: &str) {
                self.set_text(text);
                remember(Label::$v(self.clone()), None);
            }
        }
    };
}
tr_impl!(MenuItem, Item);
tr_impl!(CheckMenuItem, Check);
tr_impl!(Submenu, Sub);

fn item(src: &str, enabled: bool) -> MenuItem {
    let m = MenuItem::new(t(src), enabled, None);
    remember(Label::Item(m.clone()), Some(src));
    m
}

fn submenu(src: &str, enabled: bool) -> Submenu {
    let m = Submenu::new(t(src), enabled);
    remember(Label::Sub(m.clone()), Some(src));
    m
}

/// Tous les libellés retraduits (langue changée).
fn retranslate() {
    LABELS.with(|v| {
        for (l, src) in v.borrow().iter() {
            if let Some(s) = src {
                l.set(&t(s));
            }
        }
    });
}

/// Boîte de dialogue du premier lancement : langue de S3m, English
/// présélectionné ; `None` si elle est fermée sans choix.
fn ask_language() -> Option<Lang> {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Controls::{
        TaskDialogIndirect, TASKDIALOGCONFIG, TASKDIALOG_BUTTON, TDCBF_OK_BUTTON,
        TDF_ALLOW_DIALOG_CANCELLATION,
    };
    use windows::Win32::UI::WindowsAndMessaging::IDOK;
    if headless() {
        return None;
    }
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    // Langue encore inconnue : textes dans les trois langues.
    let title = wide("S3m");
    let main = wide("Choose your language · Choisissez votre langue · 언어를 선택하세요");
    let content = wide(
        "You can change it later: S3m icon menu, Language.
         Modifiable ensuite : menu de l'icône S3m, Langue.
         나중에 S3m 아이콘 메뉴의 언어에서 바꿀 수 있습니다.",
    );
    let order = [Lang::En, Lang::Fr, Lang::Ko];
    let names: Vec<Vec<u16>> = order.iter().map(|l| wide(l.name())).collect();
    let radios: Vec<TASKDIALOG_BUTTON> = names
        .iter()
        .enumerate()
        .map(|(i, n)| TASKDIALOG_BUTTON { nButtonID: 100 + i as i32, pszButtonText: PCWSTR(n.as_ptr()) })
        .collect();
    let cfg = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION,
        dwCommonButtons: TDCBF_OK_BUTTON,
        pszWindowTitle: PCWSTR(title.as_ptr()),
        pszMainInstruction: PCWSTR(main.as_ptr()),
        pszContent: PCWSTR(content.as_ptr()),
        cRadioButtons: radios.len() as u32,
        pRadioButtons: radios.as_ptr(),
        nDefaultRadioButton: 100,
        ..Default::default()
    };
    let (mut button, mut radio) = (0i32, 0i32);
    unsafe { TaskDialogIndirect(&cfg, Some(&mut button as *mut i32), Some(&mut radio as *mut i32), None) }.ok()?;
    if button != IDOK.0 {
        return None;
    }
    order.get(usize::try_from(radio - 100).ok()?).copied()
}

/// Intervalle entre deux relevés de l'état des identités.
const TICK: Duration = Duration::from_secs(2);

fn log(msg: &str) {
    if let Some(f) = LOG.lock().unwrap().as_mut() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "{now} {msg}");
    }
}

fn icon(state: TrayState) -> Icon {
    let raw: &[u8] = match state {
        TrayState::Ok => include_bytes!("../../assets/tray-ok.rgba"),
        TrayState::Syncing => include_bytes!("../../assets/tray-sync.rgba"),
        TrayState::Paused | TrayState::Starting => include_bytes!("../../assets/tray-paused.rgba"),
        TrayState::Offline => include_bytes!("../../assets/tray-offline.rgba"),
        TrayState::Error => include_bytes!("../../assets/tray-error.rgba"),
    };
    Icon::from_rgba(raw.to_vec(), 32, 32).expect("icône 32×32 RGBA")
}

/// Mode d'essai (`S3M_HEADLESS`) : ni navigateur ni notification ; l'URL
/// de l'assistant est écrite dans `setup.url` pour les scripts d'essai.
fn headless() -> bool {
    std::env::var_os("S3M_HEADLESS").is_some()
}

/// Notification Windows dans la langue de S3m (journal en anglais).
fn notify(text: &str) {
    notify_as(None, text);
}

/// Notification préfixée d'un nom (identité), jamais traduit.
fn notify_as(prefix: Option<&str>, text: &str) {
    let (shown, logged) = match prefix {
        Some(p) => (format!("{p}{}{}", colon(), t(text)), format!("{p}: {}", en(text))),
        None => (t(text), en(text)),
    };
    log(&format!("notification: {logged}"));
    if headless() {
        return;
    }
    let _ =
        tauri_winrt_notification::Toast::new(tauri_winrt_notification::Toast::POWERSHELL_APP_ID)
            .title("S3m")
            .text1(&shown)
            .show();
}

/// Ouvre une URL (le fragment `#token=…` est conservé) ou un dossier.
fn open(target: &str) {
    if headless() {
        if target.starts_with("http") {
            let _ = std::fs::write(app_dir().join("setup.url"), target);
        }
        return;
    }
    let _ = std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", target])
        .spawn();
}

/// Valeur de démarrage automatique, une par réseau (`S3m`, `S3m testnet`).
fn run_value() -> String {
    match s3m_protocol::network::current() {
        s3m_protocol::network::Network::Mainnet => RUN_VALUE.to_string(),
        n => format!("{RUN_VALUE} {n}"),
    }
}

fn autostart_enabled() -> bool {
    winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
        .open_subkey(RUN_KEY)
        .and_then(|k| k.get_value::<String, _>(run_value()))
        .is_ok()
}

fn set_autostart(on: bool) {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    if let Ok((key, _)) = hkcu.create_subkey(RUN_KEY) {
        if on {
            if let Ok(exe) = std::env::current_exe() {
                let _ = key.set_value(
                    run_value(),
                    &format!("\"{}\" --net {}", exe.display(), s3m_protocol::network::current()),
                );
            }
        } else {
            let _ = key.delete_value(run_value());
        }
    }
}

/// Variable d'environnement du redémarrage « Changer de Nœud » : dossier de
/// l'identité concernée (`1` : identité d'origine, anciennes versions).
const CHANGE_NODE_ENV: &str = "S3M_CHANGE_NODE";
/// Variable d'environnement du redémarrage « Archiver cette identité ».
const REMOVE_ENV: &str = "S3M_REMOVE_IDENTITY";

/// Relance S3m avec `(variable, dossier)` ; l'instance courante doit
/// ensuite quitter.
fn restart_with(var: &str, dir: &Path) {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe)
            .arg("--net")
            .arg(s3m_protocol::network::current().name())
            .env(var, dir)
            .spawn();
    }
}

/// Verrou d'instance unique : fichier ouvert en exclusivité.
fn single_instance(dir: &Path) -> Option<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .share_mode(0)
        .open(dir.join("s3m.lock"))
        .ok()
}

enum UserEvent {
    Menu(MenuEvent),
    /// Clic droit sur l'icône : menu ouvert par S3m (sens choisi).
    TrayMenu(i32, i32),
    Started(usize, Arc<Shared>, String),
    Setup(usize, String),
    ConfigReady(usize, PathBuf),
    Failed(usize, String),
    /// Identité arrêtée pour un changement de Nœud : configuration mise de
    /// côté (`Ok`), ou échec (redémarrage complet).
    Restarted(usize, Result<(), String>),
    /// Identité arrêtée pour appliquer un nouvel accès aux fichiers.
    Relaunch(usize),
    /// Identité démontée (modifications restées en attente).
    Unmounted(usize, usize),
    /// Espace libéré avant de quitter : modifications pas encore envoyées
    /// (`None` : délai dépassé).
    QuitReady(Option<(usize, usize)>),
}

/// Délai de la libération à la fermeture, et à la fin de session Windows.
const QUIT_FREE_LIMIT: Duration = Duration::from_secs(30);
const SESSION_END_FREE_LIMIT: Duration = Duration::from_secs(4);

/// Libère le contenu local des identités `todo` (« Toujours libérer
/// l'espace »), en parallèle et dans la limite `limit` ; rend le nombre de
/// modifications pas encore envoyées et celui des fichiers gardés en
/// attente de dispersion, `None` si le délai est dépassé.
fn free_before_quit(todo: Vec<Arc<Shared>>, limit: Duration) -> Option<(usize, usize)> {
    let (tx, rx) = std::sync::mpsc::channel();
    let n = todo.len();
    for sh in todo {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let (pending, waiting, msg) = daemon::prepare_unmount(&sh);
            log(&format!("free on quit: {}", en(&msg)));
            let _ = tx.send((pending, waiting));
        });
    }
    let deadline = Instant::now() + limit;
    let (mut pending, mut waiting) = (0, 0);
    for _ in 0..n {
        let (p, w) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok()?;
        pending += p;
        waiting += w;
    }
    Some((pending, waiting))
}

/// Menu de l'icône, aligné à droite du curseur (il s'ouvre vers la gauche,
/// sous-menus compris) quand l'icône est dans la moitié droite de l'écran.
fn show_menu(hwnd: isize, menu: isize, x: i32, y: i32) {
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, PostMessageW, SetForegroundWindow, TrackPopupMenu, HMENU, SM_CXSCREEN,
        TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTALIGN, WM_NULL,
    };
    unsafe {
        let w = HWND(hwnd as _);
        let right = x > GetSystemMetrics(SM_CXSCREEN) / 2;
        let flags = TPM_BOTTOMALIGN | if right { TPM_RIGHTALIGN } else { TPM_LEFTALIGN };
        let _ = SetForegroundWindow(w);
        let _ = TrackPopupMenu(HMENU(menu as _), flags, x, y, None, w, None);
        let _ = PostMessageW(Some(w), WM_NULL, WPARAM(0), LPARAM(0));
    }
}

fn clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Une identité et son sous-menu.
struct Ident {
    num: u32,
    dir: PathBuf,
    sub: Submenu,
    status: MenuItem,
    files: MenuItem,
    dash: MenuItem,
    sync: MenuItem,
    pause: MenuItem,
    change: MenuItem,
    /// « Démonter » / « Monter cette identité ».
    mount: MenuItem,
    mounted: bool,
    remove: Option<MenuItem>,
    shared: Option<Arc<Shared>>,
    url: Option<String>,
    last: Option<TrayView>,
    failed: bool,
    offline_notified: bool,
    after_setup: bool,
    /// Nom affiché du sous-menu (pseudo · empreinte), suivi à chaque tour.
    label: String,
}

impl Ident {
    fn new(num: u32, dir: PathBuf) -> Self {
        let status = item("Démarrage…", false);
        let files = item("Ouvrir mes fichiers", false);
        let dash = item("Ouvrir le tableau de bord", false);
        let sync = item("Synchroniser maintenant", false);
        let pause = item("Suspendre la synchronisation", false);
        let change = item("Changer de Nœud…", true);
        let mounted = s3m_connector::identities::is_mounted(&dir);
        let mount = item(if mounted { UNMOUNT_TEXT } else { MOUNT_TEXT }, true);
        // L'identité d'origine ne se retire que s'il en reste une autre
        // (activé à chaque tour).
        let remove = Some(item(ARCHIVE_TEXT, num > 1));
        let sub = submenu(&format!("Identité {num}"), true);
        let _ = sub.append_items(&[
            &status,
            &PredefinedMenuItem::separator(),
            &files,
            &dash,
            &PredefinedMenuItem::separator(),
            &sync,
            &pause,
            &PredefinedMenuItem::separator(),
            &mount,
            &change,
        ]);
        if let Some(r) = &remove {
            let _ = sub.append(r);
        }
        Ident {
            num,
            dir,
            sub,
            status,
            files,
            dash,
            sync,
            pause,
            change,
            mount,
            mounted,
            remove,
            shared: None,
            url: None,
            last: None,
            failed: false,
            offline_notified: false,
            after_setup: false,
            label: String::new(),
        }
    }

    fn name(&self) -> String {
        match &self.shared {
            Some(sh) => daemon::identity_label(sh),
            None => t(&format!("Identité {}", self.num)),
        }
    }

    /// Démontée : affichée comme telle, menu réduit à « Monter ».
    fn show_unmounted(&self) {
        self.status.tr("Démontée : fichiers inaccessibles sur cet ordinateur");
        for item in [&self.files, &self.dash, &self.sync, &self.pause, &self.change] {
            item.set_enabled(false);
        }
        self.mount.tr(MOUNT_TEXT);
        self.mount.set_enabled(true);
    }

    fn state(&self) -> TrayState {
        if !self.mounted {
            return TrayState::Ok;
        }
        match (&self.last, self.failed) {
            (_, true) => TrayState::Error,
            (Some(v), _) => v.state,
            (None, _) => TrayState::Starting,
        }
    }
}

/// Lance le Connecteur de l'identité `i`, ou son assistant s'il n'est pas
/// configuré.
fn launch(
    rt: &tokio::runtime::Runtime,
    i: usize,
    dir: PathBuf,
    proxy: tao::event_loop::EventLoopProxy<UserEvent>,
) {
    let cfg = config_path(&dir);
    if cfg.exists() {
        start_connector(rt, i, cfg, proxy);
        return;
    }
    rt.spawn(async move {
        match serve_setup(dir).await {
            Err(e) => {
                let _ = proxy.send_event(UserEvent::Failed(i, e));
            }
            Ok((url, done)) => {
                let _ = proxy.send_event(UserEvent::Setup(i, url));
                if let Ok(path) = done.await {
                    let _ = proxy.send_event(UserEvent::ConfigReady(i, path));
                }
            }
        }
    });
}

fn start_connector(
    rt: &tokio::runtime::Runtime,
    i: usize,
    path: PathBuf,
    proxy: tao::event_loop::EventLoopProxy<UserEvent>,
) {
    rt.spawn(async move {
        let r = match Config::load(&path) {
            Err(e) => Err(e.to_string()),
            Ok(c) => {
                // Liste d'amorçage de confiance du réseau (`network.reseaux`).
                let c = c.with_trusted_bootstrap(s3m_protocol::network::current());
                // Coffre local : phrase en clair rangée dans celui du système.
                s3m_protocol::vault::auto_protect(&c.seed_file);
                daemon::start(c, Arc::new(clock)).await.map_err(|e| e.to_string())
            }
        };
        let _ = proxy.send_event(match r {
            Ok((sh, url)) => UserEvent::Started(i, sh, url),
            Err(e) => UserEvent::Failed(i, e),
        });
    });
}

const ARCHIVE_TEXT: &str = "Archiver cette identité";
const UNMOUNT_TEXT: &str = "Démonter cette identité";
const MOUNT_TEXT: &str = "Monter cette identité";

/// Démonte une identité : contenu local libéré, Connecteur arrêté (lecteur
/// ou dossier fermé), marqueur écrit — elle ne sera pas lancée au prochain
/// démarrage de S3m.
fn begin_unmount(
    rt: &tokio::runtime::Runtime,
    i: usize,
    id: &mut Ident,
    proxy: tao::event_loop::EventLoopProxy<UserEvent>,
) {
    let _ = s3m_connector::identities::set_mounted(&id.dir, false);
    id.mounted = false;
    id.url = None;
    id.last = None;
    id.failed = false;
    id.status.tr("Démontage : libération des copies locales…");
    for item in [&id.files, &id.dash, &id.sync, &id.pause, &id.change, &id.mount] {
        item.set_enabled(false);
    }
    let Some(sh) = id.shared.take() else {
        id.show_unmounted();
        return;
    };
    rt.spawn(async move {
        let s2 = sh.clone();
        let (pending, _, msg) = tokio::task::spawn_blocking(move || daemon::prepare_unmount(&s2))
            .await
            .unwrap_or_default();
        log(&format!("unmount: {}", en(&msg)));
        daemon::stop(sh).await;
        let _ = proxy.send_event(UserEvent::Unmounted(i, pending));
    });
}

/// Entrée du menu « Identités archivées ».
struct ArchivedItem {
    ar: s3m_connector::identities::Archived,
    sub: Submenu,
    restore: MenuItem,
    purge: MenuItem,
}

/// Fenêtre de confirmation de la suppression définitive (Oui / Non, « Non »
/// par défaut) ; acceptée d'office en mode d'essai.
fn confirm_purge(label: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST,
        MB_YESNO,
    };
    if headless() {
        return true;
    }
    let text = [
        format!("Supprimer définitivement « {label} » de ce poste ?"),
        "Le dossier de cette identité est effacé, y compris sa phrase de récupération (24 mots). \
         Seule cette phrase, si vous l'avez notée, permettra ensuite de retrouver l'accès à vos données."
            .to_string(),
        "Sans aucun appareil connecté sous cette identité, ses entrées dans l'annuaire du réseau S3m \
         expirent au bout de 6 mois : restaurez-la avec sa phrase avant ce délai pour retrouver vos données."
            .to_string(),
        "Cette suppression est irréversible.".to_string(),
    ]
    .iter()
    .map(|x| t(x))
    .collect::<Vec<_>>()
    .join("\n\n");
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (body, c) = (wide(&text), wide(&t("S3m — suppression définitive")));
    let r = unsafe {
        MessageBoxW(
            None,
            PCWSTR(body.as_ptr()),
            PCWSTR(c.as_ptr()),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST,
        )
    };
    r == IDYES
}

/// Nom d'une identité archivée : pseudo, sinon « Identité n ».
fn archived_who(ar: &s3m_connector::identities::Archived) -> String {
    if ar.pseudo.is_empty() {
        t(&format!("Identité {}", ar.num))
    } else {
        ar.pseudo.clone()
    }
}

/// Libellé d'une identité archivée, dans la langue de S3m.
fn archived_label(ar: &s3m_connector::identities::Archived) -> String {
    let date = s3m_connector::identities::date_fr(ar.retired_at);
    format!("{} — {}", archived_who(ar), t(&format!("archivée le {date}")))
}

/// (Re)construit le menu « Identités archivées » (grisé s'il est vide).
fn fill_archives(menu: &Submenu, items: &mut Vec<ArchivedItem>, app: &Path) {
    for it in items.drain(..) {
        let _ = menu.remove(&it.sub);
    }
    for ar in s3m_connector::identities::archived(app) {
        let sub = Submenu::new(archived_label(&ar), true);
        remember(Label::Sub(sub.clone()), None);
        let restore = item("Réactiver", true);
        let purge = item("Supprimer définitivement…", true);
        let _ = sub.append_items(&[&restore, &purge]);
        let _ = menu.append(&sub);
        items.push(ArchivedItem {
            ar,
            sub,
            restore,
            purge,
        });
    }
    menu.set_enabled(!items.is_empty());
}

/// Changement de Nœud d'une seule identité, sans arrêter les autres :
/// identité arrêtée, configuration mise de côté, puis assistant.
fn begin_change(
    rt: &tokio::runtime::Runtime,
    i: usize,
    id: &mut Ident,
    proxy: tao::event_loop::EventLoopProxy<UserEvent>,
) {
    let Some(sh) = id.shared.take() else {
        return;
    };
    id.url = None;
    id.last = None;
    id.failed = false;
    id.status.tr("Changement de Nœud : arrêt de l'identité…");
    for item in [&id.files, &id.dash, &id.sync, &id.pause, &id.change] {
        item.set_enabled(false);
    }
    let dir = id.dir.clone();
    rt.spawn(async move {
        daemon::stop(sh).await;
        // Fichiers relâchés en quelques instants : quelques essais.
        let stamp = clock();
        let mut r = Err(String::new());
        for _ in 0..20 {
            match s3m_connector::setup::set_aside_config(&dir, stamp) {
                Ok(()) => {
                    r = Ok(());
                    break;
                }
                Err(e) => {
                    r = Err(e.to_string());
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
        let _ = proxy.send_event(UserEvent::Restarted(i, r));
    });
}

/// Redémarrage d'une seule identité (accès aux fichiers changé).
fn begin_relaunch(
    rt: &tokio::runtime::Runtime,
    i: usize,
    id: &mut Ident,
    proxy: tao::event_loop::EventLoopProxy<UserEvent>,
) {
    let Some(sh) = id.shared.take() else {
        return;
    };
    id.last = None;
    id.status.tr("Accès aux fichiers : redémarrage de l'identité…");
    for item in [&id.files, &id.sync, &id.pause] {
        item.set_enabled(false);
    }
    rt.spawn(async move {
        daemon::stop(sh).await;
        let _ = proxy.send_event(UserEvent::Relaunch(i));
    });
}

/// Retrait demandé au redémarrage précédent : dossier synchronisé
/// déconnecté, dossier de l'identité mis de côté.
fn remove_identity(app: &Path, dir: &Path) {
    if let Ok(c) = Config::load(&config_path(dir)) {
        if daemon::access_mode(&c) == "dossier" {
            let _ = s3m_connector::cloud_folder::unregister(&daemon::folder_path(&c));
        }
    }
    match s3m_connector::identities::set_aside(app, dir, clock()) {
        Ok(to) => log(&format!("identity archived: {}", to.display())),
        Err(e) => log(&format!("identity archiving: {}", en(&e.to_string()))),
    }
}

fn main() {
    // Réseau (`network.reseaux`) : `--net <mainnet|testnet>`, mainnet par défaut.
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // Langue de S3m (`deploiement.packaging#langue-application`) :
    // `--lang <fr|en|ko>`, sinon fichier `langue`, sinon boîte de dialogue.
    let lang_arg = match i18n::take_lang_arg(&mut args) {
        Ok(l) => l,
        Err(e) => {
            notify_as(Some("S3m"), &e);
            return;
        }
    };
    if let Err(e) = daemon::take_network(&mut args) {
        notify_as(Some("S3m"), &e);
        return;
    }
    let dir = app_dir();
    i18n::set_ui_lang(lang_arg.or_else(|| s3m_connector::app_lang::load(&dir)).unwrap_or_default());
    let _ = std::fs::create_dir_all(dir.join("logs"));
    *LOG.lock().unwrap() = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("logs").join("s3m.log"))
        .ok();
    std::panic::set_hook(Box::new(|p| log(&format!("panic: {p}"))));
    // Journal : lignes au-delà de la conservation retirées au démarrage,
    // puis chaque jour.
    let logs = dir.join("logs");
    let purge = move || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut f = LOG.lock().unwrap();
        let _ = daemon::purge_log(&logs.join("s3m.log"), daemon::log_days(&logs), now);
        // Fichier remplacé : réouvert en ajout.
        *f = std::fs::OpenOptions::new().create(true).append(true).open(logs.join("s3m.log")).ok();
    };
    purge();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(86_400));
        purge();
    });
    // Redémarrage demandé (changement de Nœud, retrait d'identité) :
    // l'ancienne instance libère le verrou en quittant.
    let changing = std::env::var_os(CHANGE_NODE_ENV).map(|v| {
        if v == "1" {
            dir.clone()
        } else {
            PathBuf::from(v)
        }
    });
    let removing = std::env::var_os(REMOVE_ENV).map(PathBuf::from);
    let mut lock = single_instance(&dir);
    for _ in 0..60 {
        if lock.is_some() || (changing.is_none() && removing.is_none()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
        lock = single_instance(&dir);
    }
    let Some(_lock) = lock else {
        notify("S3m est déjà lancé (icône dans la barre des tâches).");
        return;
    };
    log("starting");
    let lang = s3m_connector::app_lang::resolve(&dir, lang_arg, ask_language);
    i18n::set_ui_lang(lang);
    log(&format!("S3m {}", s3m_connector::BUILD));
    log(&format!("language: {}", lang.code()));
    if let Some(d) = &changing {
        match s3m_connector::setup::set_aside_config(d, clock()) {
            Ok(()) => log(&format!("node change ({}): previous configuration set aside", d.display())),
            Err(e) => log(&format!("node change: {}", en(&e.to_string()))),
        }
    }
    if let Some(d) = &removing {
        remove_identity(&dir, d);
    }
    // Identité d'origine rangée dans `identites` comme les autres.
    match s3m_connector::identities::arrange(&dir) {
        Ok(Some(to)) => log(&format!("original identity moved to {}", to.display())),
        Ok(None) => {}
        Err(e) => log(&format!("moving the original identity postponed to the next start: {}", en(&e.to_string()))),
    }
    let rt = tokio::runtime::Runtime::new().expect("runtime tokio");

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    {
        let proxy = proxy.clone();
        MenuEvent::set_event_handler(Some(move |e| {
            let _ = proxy.send_event(UserEvent::Menu(e));
        }));
    }
    {
        let proxy = proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |e| {
            if let TrayIconEvent::Click { button: MouseButton::Right, button_state: MouseButtonState::Up, position, .. } = e {
                let _ = proxy.send_event(UserEvent::TrayMenu(position.x as i32, position.y as i32));
            }
        }));
    }

    let status = item("Démarrage…", false);
    let add = item("Ajouter une identité…", true);
    let archive_menu = submenu("Identités archivées", false);
    let mut archives: Vec<ArchivedItem> = Vec::new();
    fill_archives(&archive_menu, &mut archives, &dir);
    let autostart = CheckMenuItem::new(t("Démarrer avec Windows"), true, autostart_enabled(), None);
    remember(Label::Check(autostart.clone()), Some("Démarrer avec Windows"));
    // Langue de S3m : une coche sur la langue courante.
    let lang_menu = submenu("Langue", true);
    let lang_items: Vec<(Lang, CheckMenuItem)> = Lang::ALL
        .into_iter()
        .map(|l| (l, CheckMenuItem::new(l.name(), true, l == lang, None)))
        .collect();
    for (_, c) in &lang_items {
        let _ = lang_menu.append(c);
    }
    let logs = item("Ouvrir les journaux", true);
    let quit = item("Quitter S3m", true);
    let menu = Menu::new();
    let mut idents: Vec<Ident> = s3m_connector::identities::list(&dir)
        .into_iter()
        .map(|(n, d)| Ident::new(n, d))
        .collect();
    let _ = menu.append_items(&[&status, &PredefinedMenuItem::separator()]);
    for id in &idents {
        let _ = menu.append(&id.sub);
    }
    let _ = menu.append_items(&[
        &PredefinedMenuItem::separator(),
        &add,
        &archive_menu,
        &autostart,
        &lang_menu,
        &logs,
        &PredefinedMenuItem::separator(),
        &quit,
    ]);
    for (i, id) in idents.iter().enumerate() {
        if id.mounted {
            launch(&rt, i, id.dir.clone(), proxy.clone());
        } else {
            id.show_unmounted();
        }
    }

    let mut tray: Option<TrayIcon> = None;
    let mut last_overall: Option<(TrayState, String)> = None;
    // Fermeture en cours (libération de l'espace), puis faite.
    let (mut quitting, mut freed) = (false, false);
    // Prochain relevé de l'état : échéance fixe. Repoussée à chaque événement,
    // elle n'arriverait jamais quand ils se suivent de près, et plus aucune
    // alerte ne s'afficherait.
    let mut next_tick = Instant::now() + TICK;
    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::WaitUntil(next_tick);
        let many = idents.len() > 1;
        // Notification préfixée du nom de l'identité s'il y en a plusieurs.
        let say = |id: &Ident, text: &str| {
            if many {
                notify_as(Some(&id.name()), text)
            } else {
                notify(text)
            }
        };
        match event {
            Event::NewEvents(StartCause::Init) => {
                tray = TrayIconBuilder::new()
                    .with_menu(Box::new(menu.clone()))
                    // Ouvert par S3m (UserEvent::TrayMenu) : vers la gauche
                    // quand l'icône est dans la moitié droite de l'écran.
                    .with_menu_on_right_click(false)
                    .with_tooltip(format!("S3m — {}", t("démarrage…")))
                    .with_icon(icon(TrayState::Starting))
                    .build()
                    .ok();
            }
            Event::UserEvent(UserEvent::Setup(i, url)) => {
                let id = &mut idents[i];
                log(&format!("setup wizard (identity {})", id.num));
                id.status.tr("Configuration initiale à terminer");
                id.dash.tr("Ouvrir l'assistant de configuration");
                id.dash.set_enabled(true);
                id.url = Some(url.clone());
                open(&url);
                notify("Bienvenue ! Terminez la configuration dans la page qui vient de s'ouvrir.");
            }
            Event::UserEvent(UserEvent::ConfigReady(i, path)) => {
                let id = &mut idents[i];
                log(&format!("configuration written (identity {})", id.num));
                id.dash.tr("Ouvrir le tableau de bord");
                id.after_setup = true;
                start_connector(&rt, i, path, proxy.clone());
            }
            Event::UserEvent(UserEvent::Started(i, sh, url)) if !idents[i].mounted => {
                // Démontée pendant son démarrage : arrêtée aussitôt.
                let _ = url;
                rt.spawn(daemon::stop(sh));
                idents[i].show_unmounted();
            }
            Event::UserEvent(UserEvent::Started(i, sh, url)) => {
                let id = &mut idents[i];
                // Premier lancement : le tableau de bord suit l'assistant.
                if std::mem::take(&mut id.after_setup) {
                    open(&url);
                }
                id.url = Some(url);
                // Fermeture brutale précédente : contenu encore présent libéré.
                if daemon::frees_on_quit(&sh) {
                    let s2 = sh.clone();
                    rt.spawn_blocking(move || {
                        let (_, _, msg) = daemon::prepare_unmount(&s2);
                        log(&format!("free at start: {}", en(&msg)));
                    });
                }
                id.shared = Some(sh);
                id.failed = false;
                id.sub.raw(&id.name());
                log(&format!("connector started (identity {}: {})", id.num, id.name()));
                for item in [&id.dash, &id.sync, &id.pause] {
                    item.set_enabled(true);
                }
            }
            Event::UserEvent(UserEvent::Relaunch(i)) => {
                let id = &idents[i];
                log(&format!("file access changed: restarting (identity {})", id.num));
                start_connector(&rt, i, config_path(&id.dir), proxy.clone());
            }
            Event::UserEvent(UserEvent::Restarted(i, r)) => {
                let id = &mut idents[i];
                match r {
                    Ok(()) => {
                        log(&format!("node change: configuration set aside (identity {})", id.num));
                        id.change.set_enabled(true);
                        launch(&rt, i, id.dir.clone(), proxy.clone());
                    }
                    Err(e) => {
                        // Fichiers encore ouverts : redémarrage complet, qui
                        // achève la mise de côté.
                        log(&format!("node change without restart impossible (identity {}): {}", id.num, en(&e.to_string())));
                        restart_with(CHANGE_NODE_ENV, &id.dir);
                        freed = true;
                        *flow = ControlFlow::Exit;
                    }
                }
            }
            Event::UserEvent(UserEvent::Unmounted(i, pending)) => {
                let id = &mut idents[i];
                id.show_unmounted();
                log(&format!("identity {} unmounted", id.num));
                say(id, &if pending > 0 {
                    format!("Identité démontée. {pending} modification(s) pas encore envoyée(s) restent sur cet ordinateur : elles partiront au prochain montage.")
                } else {
                    "Identité démontée : ses fichiers ne sont plus accessibles sur cet ordinateur et elle ne sera pas lancée au démarrage. « Monter cette identité » pour y revenir.".to_string()
                });
            }
            Event::UserEvent(UserEvent::Failed(i, e)) => {
                let id = &mut idents[i];
                log(&format!("failure (identity {}): {}", id.num, en(&e.to_string())));
                id.failed = true;
                id.status.tr("Erreur au démarrage (voir les journaux)");
                say(id, &format!("S3m n'a pas pu démarrer : {e}"));
            }
            Event::UserEvent(UserEvent::QuitReady(r)) => {
                match r {
                    Some((pending, waiting)) => {
                        if pending > 0 {
                            notify(&format!(
                                "{pending} modification(s) pas encore envoyée(s) restent lisibles sur cet ordinateur jusqu'à leur envoi."
                            ));
                        }
                        if waiting > 0 {
                            notify(&format!(
                                "{waiting} fichier(s) sans deuxième copie restent lisibles sur cet ordinateur jusqu'au prochain lancement de S3m."
                            ));
                        }
                    }
                    None => notify("Libération de l'espace interrompue après 30 s : des fichiers restent lisibles sur cet ordinateur."),
                }
                freed = true;
                *flow = ControlFlow::Exit;
            }
            // Fin de session Windows (et fermeture) : dernière libération.
            Event::LoopDestroyed if !freed => {
                freed = true;
                let todo: Vec<Arc<Shared>> =
                    idents.iter().filter_map(|id| id.shared.clone()).filter(|s| daemon::frees_on_quit(s)).collect();
                if !todo.is_empty() {
                    log("session end: freeing local content");
                    let _ = free_before_quit(todo, SESSION_END_FREE_LIMIT);
                }
            }
            Event::UserEvent(UserEvent::TrayMenu(x, y)) => {
                if let Some(t) = &tray {
                    show_menu(t.window_handle() as isize, menu.hpopupmenu(), x, y);
                }
            }
            Event::UserEvent(UserEvent::Menu(e)) => {
                if e.id == quit.id() {
                    if quitting {
                        return;
                    }
                    log("stop requested");
                    let todo: Vec<Arc<Shared>> =
                        idents.iter().filter_map(|id| id.shared.clone()).filter(|s| daemon::frees_on_quit(s)).collect();
                    if todo.is_empty() {
                        freed = true;
                        *flow = ControlFlow::Exit;
                        return;
                    }
                    // « Toujours libérer l'espace » : rien de lisible une fois S3m quitté.
                    quitting = true;
                    status.tr("Libération de l'espace…");
                    let proxy = proxy.clone();
                    std::thread::spawn(move || {
                        let r = free_before_quit(todo, QUIT_FREE_LIMIT);
                        let _ = proxy.send_event(UserEvent::QuitReady(r));
                    });
                    return;
                } else if let Some(&(l, _)) = lang_items.iter().find(|(_, c)| c.id() == &e.id) {
                    for (x, c) in &lang_items {
                        c.set_checked(*x == l);
                    }
                    if l != i18n::ui_lang() {
                        i18n::set_ui_lang(l);
                        let _ = s3m_connector::app_lang::save(&dir, l);
                        log(&format!("language: {}", l.code()));
                        retranslate();
                        for id in &idents {
                            id.sub.raw(&id.name());
                        }
                        fill_archives(&archive_menu, &mut archives, &dir);
                        last_overall = None;
                    }
                    return;
                } else if e.id == logs.id() {
                    open(&dir.join("logs").display().to_string());
                    return;
                } else if e.id == autostart.id() {
                    set_autostart(autostart.is_checked());
                    log(&format!("start with Windows: {}", autostart.is_checked()));
                    return;
                } else if e.id == add.id() {
                    match s3m_connector::identities::next_dir(&dir) {
                        Ok((n, d)) => {
                            log(&format!("adding identity {n}"));
                            let id = Ident::new(n, d.clone());
                            let _ = menu.insert(&id.sub, 2 + idents.len());
                            idents.push(id);
                            launch(&rt, idents.len() - 1, d, proxy.clone());
                        }
                        Err(e) => notify(&format!("Impossible d'ajouter une identité : {e}")),
                    }
                    return;
                }
                // Identités archivées : restaurer, supprimer définitivement.
                if let Some(k) = archives.iter().position(|a| a.restore.id() == &e.id) {
                    let ar = archives[k].ar.clone();
                    match s3m_connector::identities::restore(&dir, &ar.dir) {
                        Ok((n, d)) => {
                            log(&format!("identity restored: {} -> {}", ar.dir.display(), d.display()));
                            notify_as(Some(&archived_who(&ar)), &format!("identité restaurée (identité {n})."));
                            let id = Ident::new(n, d.clone());
                            let _ = menu.insert(&id.sub, 2 + idents.len());
                            idents.push(id);
                            launch(&rt, idents.len() - 1, d, proxy.clone());
                        }
                        Err(e) => notify(&format!("Restauration impossible : {e}")),
                    }
                    fill_archives(&archive_menu, &mut archives, &dir);
                    return;
                }
                if let Some(k) = archives.iter().position(|a| a.purge.id() == &e.id) {
                    let ar = archives[k].ar.clone();
                    if !confirm_purge(&ar.label()) {
                        return;
                    }
                    match s3m_connector::identities::purge(&dir, &ar.dir) {
                        Ok(()) => log(&format!("archived identity deleted: {}", ar.dir.display())),
                        Err(e) => notify(&format!("Suppression impossible : {e}")),
                    }
                    fill_archives(&archive_menu, &mut archives, &dir);
                    return;
                }
                let Some(i) = idents.iter().position(|id| {
                    [&id.files, &id.dash, &id.sync, &id.pause, &id.change, &id.mount]
                        .iter()
                        .any(|m| m.id() == &e.id)
                        || id.remove.as_ref().is_some_and(|r| r.id() == &e.id)
                }) else {
                    return;
                };
                let id = &mut idents[i];
                if e.id == *id.mount.id() {
                    if id.mounted {
                        log(&format!("unmount requested (identity {})", id.num));
                        begin_unmount(&rt, i, id, proxy.clone());
                    } else {
                        log(&format!("mount requested (identity {})", id.num));
                        let _ = s3m_connector::identities::set_mounted(&id.dir, true);
                        id.mounted = true;
                        id.mount.tr(UNMOUNT_TEXT);
                        id.status.tr("Démarrage…");
                        id.change.set_enabled(true);
                        launch(&rt, i, id.dir.clone(), proxy.clone());
                    }
                } else if e.id == *id.change.id() {
                    log(&format!("node change requested (identity {})", id.num));
                    say(id, "Changement de Nœud : cette identité s'arrête puis l'assistant s'ouvre ; votre identité est conservée, les autres continuent.");
                    begin_change(&rt, i, id, proxy.clone());
                } else if id.remove.as_ref().is_some_and(|r| r.id() == &e.id) {
                    log(&format!("archiving requested (identity {})", id.num));
                    say(id, "Identité archivée : S3m redémarre sans elle. Rien n'est effacé ; menu « Identités archivées » pour la réactiver.");
                    restart_with(REMOVE_ENV, &id.dir);
                    freed = true;
                    *flow = ControlFlow::Exit;
                } else if e.id == *id.dash.id() {
                    if let Some(u) = &id.url {
                        open(u);
                    }
                } else if e.id == *id.files.id() {
                    if let Some(m) = id.shared.as_ref().and_then(|s| daemon::files_location(s)) {
                        open(&m);
                    } else if let Some(u) = &id.url {
                        // Accès web : l'Explorateur du tableau de bord.
                        let sep = if u.contains('#') { '&' } else { '#' };
                        open(&format!("{u}{sep}page=explorateur"));
                    }
                } else if let Some(sh) = &id.shared {
                    if e.id == *id.sync.id() {
                        let _g = rt.enter();
                        daemon::sync_now(sh);
                    } else if e.id == *id.pause.id() {
                        let now = !sh.paused.load(Ordering::Relaxed);
                        sh.paused.store(now, Ordering::Relaxed);
                        id.pause.tr(if now { "Reprendre la synchronisation" } else { "Suspendre la synchronisation" });
                        log(if now { "sync paused" } else { "sync resumed" });
                    }
                }
            }
            Event::NewEvents(_) if Instant::now() >= next_tick => {
                next_tick = Instant::now() + TICK;
                *flow = ControlFlow::WaitUntil(next_tick);
                for (i, id) in idents.iter_mut().enumerate() {
                    if id.num == 1 {
                        if let Some(r) = &id.remove {
                            r.set_enabled(many);
                        }
                    }
                    let Some(sh) = id.shared.clone() else { continue };
                    // Pseudo changé depuis le tableau de bord : nom du sous-menu.
                    let name = id.name();
                    if name != id.label {
                        id.sub.raw(&name);
                        id.label = name;
                    }
                    if sh.change_node.load(Ordering::SeqCst) {
                        log(&format!("node change requested (dashboard, identity {})", id.num));
                        drop(sh);
                        begin_change(&rt, i, id, proxy.clone());
                        continue;
                    }
                    if sh.restart_identity.load(Ordering::SeqCst) {
                        drop(sh);
                        begin_relaunch(&rt, i, id, proxy.clone());
                        continue;
                    }
                    let v = daemon::tray_view(&sh);
                    if id.last.as_ref() != Some(&v) {
                        id.status.tr(&v.text);
                        id.files.set_enabled(v.mounted);
                        id.sub.raw(&id.name());
                        // Notifications sur les transitions importantes.
                        let prev = id.last.clone();
                        if v.conflict && !prev.as_ref().is_some_and(|p| p.conflict) {
                            say(id, "Conflit de synchronisation : un autre appareil a modifié vos fichiers. Ouvrez le tableau de bord.");
                        }
                        if v.attached_quota.is_some() && prev.as_ref().is_some_and(|p| p.attached_quota.is_none()) {
                            say(id, "Rattachement automatique accepté par votre Nœud.");
                        }
                        if v.attach_error.is_some() && prev.as_ref().is_none_or(|p| p.attach_error != v.attach_error) {
                            say(id, &format!("Rattachement refusé : {}", v.attach_error.clone().unwrap_or_default()));
                        }
                        if v.text == s3m_connector::daemon::ROLLBACK_TEXT
                            && prev.as_ref().is_none_or(|p| p.text != v.text)
                        {
                            say(id, s3m_connector::daemon::ROLLBACK_TEXT);
                        }
                        if v.text == s3m_connector::daemon::MASS_CHANGE_TEXT
                            && prev.as_ref().is_none_or(|p| p.text != v.text)
                        {
                            say(id, s3m_connector::daemon::MASS_CHANGE_TEXT);
                        }
                        // Audit de la dispersion non fiable (`securite.audit-dispersion`).
                        if v.audit_alert && prev.as_ref().is_none_or(|p| !p.audit_alert) {
                            say(id, s3m_connector::audit::ALERT_TEXT);
                        }
                        if v.files_missing && prev.as_ref().is_none_or(|p| !p.files_missing) {
                            say(id, s3m_connector::daemon::FILES_MISSING);
                        }
                        if v.sync_error.is_some() && prev.as_ref().is_none_or(|p| p.sync_error.is_none()) {
                            say(id, &format!("Erreur de synchronisation : {}", v.sync_error.clone().unwrap_or_default()));
                        }
                        // Rappel au lancement : 2FA non activé.
                        if v.twofa_missing == Some(true) && prev.as_ref().is_none_or(|p| p.twofa_missing != Some(true)) {
                            say(id, "Sécurité : activez la double authentification (2FA). Sans elle, quelqu'un qui obtiendrait vos 24 mots pourrait agir sur votre compte. Tableau de bord, « Mon compte ».");
                        }
                        // Au démarrage : messages non lus en attente.
                        if prev.is_none() && v.unread_messages > 0 {
                            let n = v.unread_messages;
                            say(id, &format!("Vous avez {n} message(s) non lu(s) de votre Nœud."));
                        }
                        if prev.as_ref().is_some_and(|p| v.messages_received > p.messages_received) {
                            let text: String = v.last_message.clone().unwrap_or_default().chars().take(120).collect();
                            say(id, &format!("Nouveau message de votre Nœud : {text}"));
                        }
                        if v.reachable == Some(true) && id.offline_notified {
                            id.offline_notified = false;
                            say(id, "Votre Nœud est de nouveau joignable.");
                        }
                        log(&format!("state (identity {}): {}", id.num, en(&v.text)));
                        id.last = Some(v.clone());
                    }
                    if let (Some(since), false) = (v.offline_since, id.offline_notified) {
                        if clock().saturating_sub(since) >= 600 {
                            id.offline_notified = true;
                            say(id, "Votre Nœud est injoignable depuis plus de 10 minutes. Vos modifications sont conservées localement.");
                        }
                    }
                }
                // Icône et infobulle : identité dans le pire état.
                let states: Vec<TrayState> = idents.iter().map(Ident::state).collect();
                let worst = s3m_connector::identities::worst(&states);
                // Texte : l'identité dans le pire état, et combien d'autres
                // demandent aussi attention.
                let others = s3m_connector::identities::needing_attention(&states).saturating_sub(1);
                let text = match idents.iter().find(|id| id.state() == worst) {
                    Some(id) => {
                        let text = t(id.last.as_ref().map(|v| v.text.as_str()).unwrap_or("démarrage…"));
                        match (many, others) {
                            (false, _) => text,
                            (true, 0) => format!("{}{}{text}", id.name(), colon()),
                            (true, n) => format!("{}{}{text} ({})", id.name(), colon(), t(&format!("+{n} autre(s)"))),
                        }
                    }
                    None => t("démarrage…"),
                };
                if last_overall.as_ref() != Some(&(worst, text.clone())) {
                    status.raw(&if many { format!("{} — {text}", t(&format!("{} identités", idents.len()))) } else { text.clone() });
                    if let Some(t) = &tray {
                        let _ = t.set_icon(Some(icon(worst)));
                        let tip: String = format!("S3m — {text}").chars().take(120).collect();
                        let _ = t.set_tooltip(Some(tip));
                    }
                    last_overall = Some((worst, text));
                }
            }
            _ => {}
        }
    });
}
