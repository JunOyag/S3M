//! Trousseau du bureau Linux (`deploiement.packaging#trousseau-linux`) avec un
//! vrai GNOME Keyring. Lancé par `impl/linux/essai-trousseau.sh`, qui crée une
//! session et un trousseau jetables ; ignoré ailleurs, pour ne rien écrire
//! dans celui du développeur.
#![cfg(all(target_os = "linux", feature = "secret-service"))]

use std::process::{Command, Stdio};

use s3m_protocol::vault::*;

fn lock() {
    let c = |m: &str, a: &str| {
        let o = Command::new("gdbus")
            .args(["call", "--session", "-d", "org.freedesktop.secrets", "-o", "/org/freedesktop/secrets", "-m"])
            .args([format!("org.freedesktop.Secret.Service.{m}").as_str(), a])
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        String::from_utf8(o.stdout).unwrap()
    };
    let alias = c("ReadAlias", "default");
    let path = alias.split('\'').nth(1).unwrap().to_string();
    c("Lock", &format!("[objectpath '{path}']"));
}

fn unlock() {
    use std::io::Write;
    let mut p = Command::new("gnome-keyring-daemon").args(["--replace", "--unlock", "--components=secrets"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
    p.stdin.take().unwrap().write_all(b"essai").unwrap();
    assert!(p.wait().unwrap().success());
}

#[test]
fn the_desktop_keyring_keeps_the_phrase_by_choice() {
    if std::env::var_os("S3M_ESSAI_TROUSSEAU").is_none() {
        eprintln!("ignoré : lancer impl/linux/essai-trousseau.sh");
        return;
    }
    let dir = std::env::temp_dir().join(format!("s3m-trousseau-{}", std::process::id())).join("1");
    std::fs::create_dir_all(&dir).unwrap();
    let seed = dir.join("user.seed");
    std::fs::write(&seed, "abandon ability able\n").unwrap();
    assert!(system_available() && !automatic());
    // Au choix : rien n'est déplacé d'office.
    assert_eq!(auto_protect(&seed), Storage::Plain);
    protect_system(&seed, "abandon ability able").unwrap();
    assert_eq!(storage(&seed), Storage::System);
    assert!(!seed.exists());
    assert_eq!(read(&seed).unwrap(), "abandon ability able");
    write(&seed, "zoo zoo wrong").unwrap();
    // Appelable depuis un programme asynchrone.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    assert_eq!(rt.block_on(async { read(&seed).unwrap() }), "zoo zoo wrong");
    // Phrase d'un changement d'identité en attente : rangée de même.
    let next = dir.join("rotation.seed");
    write_like(&seed, &next, "able able").unwrap();
    assert_eq!((storage(&next), read(&next).unwrap().as_str()), (Storage::System, "able able"));
    remove(&next);
    // Trousseau verrouillé, demande de mot de passe sans réponse possible :
    // erreur, rien n'est perdu ni remplacé.
    lock();
    let file = std::fs::read(dir.join("user.seed.coffre")).unwrap();
    assert!(matches!(read(&seed), Err(VaultError::System(_))));
    assert!(protect_system(&seed, "autre").is_err());
    assert_eq!(std::fs::read(dir.join("user.seed.coffre")).unwrap(), file);
    unlock();
    // Le remplaçant prend le nom sur le bus un peu après.
    std::thread::sleep(std::time::Duration::from_secs(2));
    retry();
    assert_eq!(read(&seed).unwrap(), "zoo zoo wrong");
    // Retour au fichier, puis suppression : plus aucune entrée.
    to_plain(&seed, "zoo zoo wrong").unwrap();
    assert_eq!((storage(&seed), read(&seed).unwrap().trim()), (Storage::Plain, "zoo zoo wrong"));
    let o = Command::new("gdbus")
        .args(["call", "--session", "-d", "org.freedesktop.secrets", "-o", "/org/freedesktop/secrets"])
        .args(["-m", "org.freedesktop.Secret.Service.SearchItems", "{'application': 'S3m'}"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "(@ao [], @ao [])");
    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
}
