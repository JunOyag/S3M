//! Trousseau du bureau Linux (GNOME Keyring, KWallet, KeePassXC) par
//! l'interface D-Bus `org.freedesktop.secrets` — id `deploiement.packaging`
//! § Trousseau du bureau. Appels bloquants, un à la fois ; le mot de passe du
//! trousseau est demandé par le bureau, jamais par S3m.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use zbus::{Connection, OwnedObjectPath, OwnedVariant, Variant};

const NAME: &str = "org.freedesktop.secrets";
const ROOT: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const PROMPT: &str = "org.freedesktop.Secret.Prompt";

/// Temps laissé pour saisir le mot de passe du trousseau.
const PROMPT_LIMIT: Duration = Duration::from_secs(120);
/// Après un refus, plus de demande d'office pendant ce temps : une identité
/// lit sa phrase plusieurs fois au démarrage.
const REFUSED_FOR: Duration = Duration::from_secs(30);
/// Durée de validité de la réponse à [`available`].
const AVAILABLE_FOR: Duration = Duration::from_secs(60);

type Secret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

/// Un appel à la fois : une seule fenêtre de mot de passe.
static ONE: Mutex<()> = Mutex::new(());
static REFUSED: Mutex<Option<Instant>> = Mutex::new(None);
static AVAILABLE: Mutex<Option<(Instant, bool)>> = Mutex::new(None);

fn text(e: zbus::Error) -> String {
    e.to_string()
}

/// La session a un écran : le bureau peut y demander un mot de passe.
fn has_screen() -> bool {
    ["DISPLAY", "WAYLAND_DISPLAY"].iter().any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
}

/// Exécute `f` à part : appelable depuis un programme asynchrone.
fn run<T: Send>(limit: Duration, f: impl Future<Output = Result<T, String>> + Send) -> Result<T, String> {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    std::thread::scope(|s| {
        s.spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
            rt.block_on(async { tokio::time::timeout(limit, f).await.unwrap_or_else(|_| Err("pas de réponse du trousseau".into())) })
        })
        .join()
        .unwrap_or_else(|_| Err("pas de réponse du trousseau".into()))
    })
}

/// L'utilisateur demande un nouvel essai : le bureau peut le solliciter.
pub fn retry() {
    *REFUSED.lock().unwrap() = None;
}

/// Un trousseau est joignable dans une session avec écran.
pub fn available() -> bool {
    if !has_screen() {
        return false;
    }
    if let Some((at, yes)) = *AVAILABLE.lock().unwrap() {
        if at.elapsed() < AVAILABLE_FOR {
            return yes;
        }
    }
    // Mot de passe en cours de saisie : le trousseau est là, on ne l'attend pas.
    if ONE.try_lock().is_err() {
        return true;
    }
    let yes = run(Duration::from_secs(5), async {
        let bus = Connection::session().await.map_err(text)?;
        let bus = zbus::fdo::DBusProxy::new(&bus).await.map_err(text)?;
        if bus.name_has_owner(NAME.try_into().map_err(|_| "nom")?).await.map_err(|e| e.to_string())? {
            return Ok(true);
        }
        let names = bus.list_activatable_names().await.map_err(|e| e.to_string())?;
        Ok(names.iter().any(|n| n.as_str() == NAME))
    })
    .unwrap_or(false);
    *AVAILABLE.lock().unwrap() = Some((Instant::now(), yes));
    yes
}

struct Store {
    bus: Connection,
    session: OwnedObjectPath,
}

impl Store {
    async fn open() -> Result<Self, String> {
        let bus = Connection::session().await.map_err(text)?;
        // Secret transmis tel quel sur le bus, réservé au compte.
        let (_, session): (OwnedVariant, OwnedObjectPath) = bus
            .call_method(Some(NAME), ROOT, Some(SERVICE), "OpenSession", &("plain", Variant::from("")))
            .await
            .and_then(|m| m.body().deserialize())
            .map_err(text)?;
        Ok(Store { bus, session })
    }

    /// Demande du bureau (mot de passe, création) ; `None` : rien à demander.
    async fn prompt(&self, path: &OwnedObjectPath) -> Result<Option<OwnedVariant>, String> {
        if path.as_str() == "/" {
            return Ok(None);
        }
        let refused = REFUSED.lock().unwrap().is_some_and(|t| t.elapsed() < REFUSED_FOR);
        if refused || !has_screen() {
            return Err("trousseau verrouillé".into());
        }
        let p = zbus::Proxy::new(&self.bus, NAME, path.as_str(), PROMPT).await.map_err(text)?;
        let mut done = p.receive_signal("Completed").await.map_err(text)?;
        p.call::<_, _, ()>("Prompt", &("",)).await.map_err(text)?;
        let r = tokio::time::timeout(PROMPT_LIMIT, done.next()).await;
        let (dismissed, v) = match r {
            Ok(Some(m)) => m.body().deserialize::<(bool, OwnedVariant)>().map_err(text)?,
            _ => {
                let _ = p.call::<_, _, ()>("Dismiss", &()).await;
                *REFUSED.lock().unwrap() = Some(Instant::now());
                return Err("trousseau verrouillé".into());
            }
        };
        if dismissed {
            *REFUSED.lock().unwrap() = Some(Instant::now());
            return Err("trousseau verrouillé".into());
        }
        Ok(Some(v))
    }

    async fn unlock(&self, what: &OwnedObjectPath) -> Result<(), String> {
        let (_, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = self
            .bus
            .call_method(Some(NAME), ROOT, Some(SERVICE), "Unlock", &(vec![what],))
            .await
            .and_then(|m| m.body().deserialize())
            .map_err(text)?;
        self.prompt(&prompt).await.map(drop)
    }

    /// Entrées de ce nom : `(chemin, verrouillée)`.
    async fn find(&self, acc: &str) -> Result<Vec<(OwnedObjectPath, bool)>, String> {
        let (open, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = self
            .bus
            .call_method(Some(NAME), ROOT, Some(SERVICE), "SearchItems", &(attributes(acc),))
            .await
            .and_then(|m| m.body().deserialize())
            .map_err(text)?;
        Ok(open.into_iter().map(|p| (p, false)).chain(locked.into_iter().map(|p| (p, true))).collect())
    }

    /// Trousseau par défaut, créé s'il n'y en a pas, déverrouillé.
    async fn collection(&self) -> Result<OwnedObjectPath, String> {
        let c: OwnedObjectPath = self
            .bus
            .call_method(Some(NAME), ROOT, Some(SERVICE), "ReadAlias", &("default",))
            .await
            .and_then(|m| m.body().deserialize())
            .map_err(text)?;
        if c.as_str() != "/" {
            self.unlock(&c).await?;
            return Ok(c);
        }
        let props: HashMap<&str, Variant> = [("org.freedesktop.Secret.Collection.Label", Variant::from("Default"))].into();
        let (c, prompt): (OwnedObjectPath, OwnedObjectPath) = self
            .bus
            .call_method(Some(NAME), ROOT, Some(SERVICE), "CreateCollection", &(props, "default"))
            .await
            .and_then(|m| m.body().deserialize())
            .map_err(text)?;
        match self.prompt(&prompt).await? {
            None => Ok(c),
            Some(v) => OwnedObjectPath::try_from(v).map_err(text),
        }
    }
}

fn attributes(acc: &str) -> HashMap<&str, &str> {
    [("application", "S3m"), ("compte", acc)].into()
}

const LIMIT: Duration = Duration::from_secs(150);

pub fn get(acc: &str) -> Result<String, String> {
    run(LIMIT, async {
        let s = Store::open().await?;
        let (path, locked) = s.find(acc).await?.into_iter().next().ok_or("entrée absente du trousseau")?;
        if locked {
            s.unlock(&path).await?;
        }
        let (secret,): (Secret,) = s
            .bus
            .call_method(Some(NAME), path.as_str(), Some(ITEM), "GetSecret", &(&s.session,))
            .await
            .and_then(|m| m.body().deserialize())
            .map_err(text)?;
        String::from_utf8(secret.2).map_err(|e| e.to_string())
    })
}

pub fn set(acc: &str, words: &str) -> Result<(), String> {
    run(LIMIT, async {
        let s = Store::open().await?;
        let c = s.collection().await?;
        let props: HashMap<&str, Variant> = [
            ("org.freedesktop.Secret.Item.Label", Variant::from("S3m")),
            ("org.freedesktop.Secret.Item.Attributes", Variant::from(attributes(acc))),
        ]
        .into();
        let secret = (&s.session, Vec::<u8>::new(), words.as_bytes(), "text/plain; charset=utf8");
        let (_, prompt): (OwnedObjectPath, OwnedObjectPath) = s
            .bus
            .call_method(Some(NAME), c.as_str(), Some(COLLECTION), "CreateItem", &(props, secret, true))
            .await
            .and_then(|m| m.body().deserialize())
            .map_err(text)?;
        s.prompt(&prompt).await.map(drop)
    })
}

pub fn delete(acc: &str) -> Result<(), String> {
    run(LIMIT, async {
        let s = Store::open().await?;
        for (path, locked) in s.find(acc).await? {
            if locked {
                s.unlock(&path).await?;
            }
            let prompt: OwnedObjectPath = s
                .bus
                .call_method(Some(NAME), path.as_str(), Some(ITEM), "Delete", &())
                .await
                .and_then(|m| m.body().deserialize())
                .map_err(text)?;
            s.prompt(&prompt).await?;
        }
        Ok(())
    })
}
