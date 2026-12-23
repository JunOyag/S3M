//! Secrets chiffrés du Nœud et configuration publiée
//! (`deploiement.configuration-noeud`).

use std::path::{Path, PathBuf};

use s3m_node::alerts::AlertConfig;
use s3m_node::config_backup::{collect, merge, Debounce, MACHINE, MAX_WAIT_S, PUBLISHED, QUIET_S};
use s3m_node::daemon::*;
use s3m_node::exchange::NodeService;
use s3m_node::secrets::{enrol, open, Legacy};
use s3m_node::user2fa::TwoFa;
use s3m_protocol::mfa::SecurityKey;
use s3m_protocol::node_config::NodeConfig;
use serde_json::{json, Value};

const SEED: [u8; 32] = [3; 32];
const NOW: u64 = 1_797_000_000;
const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("p2p-secrets-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("data")).unwrap();
    d
}

/// `node.json` d'une version antérieure : alertes en clair.
fn old_config(dir: &Path) -> PathBuf {
    std::fs::write(dir.join("node.seed"), MNEMONIC).unwrap();
    let v = json!({
        "seed_file": "node.seed", "data_dir": "data", "api_port": 0, "history_days": 12,
        "volumes": [{ "volume_id": 1, "mount_path": "vol", "max_capacity_bytes": 1u64 << 33 }],
        "listen": "/ip4/127.0.0.1/tcp/0", "admin_listen": "/ip4/127.0.0.1/tcp/0",
        "trusted_bootstrap": false, "upnp": false, "mdns": false, "remote_admin": false,
        "alerts": { "popup": false, "smtp_server": "smtp.example.org:587", "smtp_password": "motdepasse-smtp" },
        "admin_totp_serial": 2,
    });
    let path = dir.join("node.json");
    std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    path
}

fn mfa() -> TwoFa {
    TwoFa { secret: "5a".repeat(20), recovery: vec!["7b".repeat(32)], ..Default::default() }
}

fn old_state(dir: &Path, users: &[(u8, Option<TwoFa>)]) -> SavedState {
    let mut s = NodeService::new(SEED);
    for (id, m) in users {
        s.users.insert(
            [*id; 32],
            s3m_node::exchange::UserAccount { salt: vec![1; 16], quota_bytes: 1 << 20, used_bytes: 0, root: [0; 32] },
        );
        if let Some(m) = m {
            s.twofa.insert([*id; 32], m.clone());
        }
    }
    let st = SavedState::capture(&s, &Default::default());
    save_state(&dir.join("data/state.json"), &st).unwrap();
    st
}

/// Aucun fichier du Nœud ne contient l'un de ces textes.
fn assert_absent(dir: &Path, needles: &[&str]) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            assert_absent(&p, needles);
        } else if let Ok(b) = std::fs::read(&p) {
            for n in needles {
                assert!(!b.windows(n.len()).any(|w| w == n.as_bytes()), "« {n} » dans {}", p.display());
            }
        }
    }
}

fn legacy<'a>(cfg: &'a Config, state: Option<&'a mut SavedState>) -> Legacy<'a> {
    Legacy { config_file: cfg.source.as_deref(), alerts: &cfg.alerts, totp_serial: cfg.admin_totp_serial, state }
}

#[test]
fn plain_secrets_of_an_older_version_are_encrypted_then_removed() {
    let dir = temp_dir("conversion");
    let (path, data) = (old_config(&dir), dir.join("data"));
    old_state(&dir, &[(1, Some(mfa())), (2, None)]);
    std::fs::write(data.join("operations-noeud.json"), r#"{"enabled_serial":2,"last_step":9,"next_id":1,"pending":[]}"#).unwrap();
    let cfg = Config::load(&path).unwrap();
    let mut state = load_state(&data.join("state.json")).unwrap();
    let (store, _) = open(&data, &SEED, legacy(&cfg, Some(&mut state)), NOW).unwrap();
    let s = store.get();
    assert_eq!(s.alerts.smtp_password.as_deref(), Some("motdepasse-smtp"));
    assert!(s.smtp_was_plain && s.recovery.is_none() && s.unknown_users.is_empty());
    // L'ancien code reste valable : secret dérivé copié.
    let derived = s3m_core::symmetric_suite::derive_admin_totp_secret(&SEED, 2).unwrap();
    assert_eq!(s.operator.secret(), Some(derived));
    assert!(s.operator.totp_on && s.operator.totp_derived && s.operator.last_step == 9);
    // Rendu en mémoire, retiré du disque.
    assert_eq!(state.users[0].twofa, Some(mfa()));
    assert_absent(&dir, &["motdepasse-smtp", &mfa().secret, "smtp.example.org", "enabled_serial"]);
    let file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!((file.get("alerts"), file.get("admin_totp_serial")), (None, None));
    assert_eq!(file["history_days"], 12, "le reste du fichier est gardé");
    // Second démarrage : identique.
    let cfg = Config::load(&path).unwrap();
    let mut again = load_state(&data.join("state.json")).unwrap();
    assert!(again.mfa_in_secrets);
    let (store2, _) = open(&data, &SEED, legacy(&cfg, Some(&mut again)), NOW + 1).unwrap();
    assert_eq!(store2.get(), store.get());
    assert_eq!(again.users[0].twofa, Some(mfa()));
}

/// Arrêt juste après l'écriture chiffrée : rien n'est perdu, et la conversion
/// recommence.
#[test]
fn an_interrupted_conversion_starts_again() {
    let dir = temp_dir("interruption");
    let (path, data) = (old_config(&dir), dir.join("data"));
    old_state(&dir, &[(1, Some(mfa()))]);
    let plain = (std::fs::read(&path).unwrap(), std::fs::read(data.join("state.json")).unwrap());
    let run = || {
        let cfg = Config::load(&path).unwrap();
        let mut state = load_state(&data.join("state.json")).unwrap();
        open(&data, &SEED, legacy(&cfg, Some(&mut state)), NOW).unwrap().0.get().clone()
    };
    let first = run();
    std::fs::write(&path, &plain.0).unwrap();
    std::fs::write(data.join("state.json"), &plain.1).unwrap();
    assert_eq!(run(), first);
    assert_absent(&dir, &["motdepasse-smtp", &mfa().secret]);
}

/// Fichier abîmé, d'une autre phrase ou effacé : mis de côté, et jamais pris
/// pour « pas de MFA ».
#[test]
fn a_lost_file_never_means_no_mfa() {
    for case in ["abime", "autre-phrase", "efface"] {
        let dir = temp_dir(case);
        let (path, data) = (old_config(&dir), dir.join("data"));
        old_state(&dir, &[(1, Some(mfa())), (2, None)]);
        let start = |seed: [u8; 32]| {
            let cfg = Config::load(&path).unwrap();
            let mut state = load_state(&data.join("state.json")).unwrap();
            let r = open(&data, &seed, legacy(&cfg, Some(&mut state)), NOW).unwrap();
            (r.0.get().clone(), state)
        };
        start(SEED);
        let file = data.join("secrets.bin");
        let mut seed = SEED;
        match case {
            "abime" => {
                let mut b = std::fs::read(&file).unwrap();
                b[40] ^= 1;
                std::fs::write(&file, b).unwrap();
            }
            "autre-phrase" => seed = [4; 32],
            _ => std::fs::remove_file(&file).unwrap(),
        }
        let (s, state) = start(seed);
        assert_eq!(s.unknown_users.len(), 2, "{case} : on ignore qui avait un MFA");
        assert!(s.recovery.as_ref().is_some_and(|r| r.pending()), "{case}");
        assert_eq!(s.operator.secret(), None, "{case}");
        assert!(state.users.iter().all(|u| u.twofa.is_none()));
        let aside = std::fs::read_dir(&data).unwrap().filter(|e| {
            e.as_ref().unwrap().file_name().to_string_lossy().starts_with("secrets.bin.illisible")
        });
        assert_eq!(aside.count(), usize::from(case != "efface"), "{case} : jamais effacé");
        // La perte survit à un redémarrage.
        assert_eq!(start(seed).0, s, "{case}");
    }
}

#[test]
fn an_unknown_mfa_follows_the_account_until_its_delayed_removal() {
    let mut s = NodeService::new(SEED);
    s.attach_policy.enabled = true;
    s.twofa_unknown.insert([1; 32]);
    s.twofa_unknown.insert([2; 32]);
    // Le changement d'identité et l'oubli suivent l'ensemble.
    s.users.insert([1; 32], s3m_node::exchange::UserAccount { salt: vec![1; 16], quota_bytes: 1, used_bytes: 0, root: [0; 32] });
    s.rotate_user([1; 32], [5; 32], vec![2; 16], NOW);
    assert!(s.twofa_unknown.contains(&[5; 32]) && !s.twofa_unknown.contains(&[1; 32]));
    // Un retrait différé de 7 jours reste la sortie de l'Utilisateur.
    s.pending_ops.insert([2; 32], vec![s3m_node::user2fa::Pending {
        id: 1, kind: s3m_node::user2fa::PendingKind::Remove2fa, created_at: NOW, due_at: NOW + 1,
    }]);
    s.run_due_ops(NOW + 2);
    assert!(!s.twofa_unknown.contains(&[2; 32]));
}

#[test]
fn the_first_launch_assistant_keeps_the_scanned_secret() {
    let dir = temp_dir("assistant");
    enrol(&dir.join("data"), &SEED, [9; 20]).unwrap();
    let alerts = AlertConfig::default();
    let l = Legacy { config_file: None, alerts: &alerts, totp_serial: 0, state: None };
    let (s, _) = open(&dir.join("data"), &SEED, l, NOW).unwrap();
    assert_eq!(s.get().operator.secret(), Some([9; 20]));
    assert!(!s.get().operator.totp_on, "à confirmer par un code");
}

/// Tout nouveau réglage est à classer « publié » ou « propre à la machine ».
#[test]
fn every_setting_is_published_or_machine_specific() {
    let dir = temp_dir("classement");
    let mut cfg = Config::load(&old_config(&dir)).unwrap();
    cfg.dht_listen = Some("x".into());
    cfg.blocks_listen = Some("x".into());
    let v = serde_json::to_value(&cfg).unwrap();
    for k in v.as_object().unwrap().keys() {
        let n = usize::from(PUBLISHED.contains(&k.as_str())) + usize::from(MACHINE.contains(&k.as_str()));
        assert_eq!(n, 1, "réglage « {k} » à classer dans config_backup.rs");
    }
    assert_eq!(v.as_object().unwrap().len(), PUBLISHED.len() + MACHINE.len());
    assert!(v.get("alerts").is_none(), "jamais réécrites en clair");
}

fn published(cfg: &Config, password: &str) -> NodeConfig {
    let mut op = s3m_node::node2fa::State::default();
    op.set_totp([0x5a; 20]);
    op.confirm_totp();
    op.keys.push(SecurityKey { credential_id: vec![1; 16], public_key: vec![2; 77], sign_count: 41, name: "clé".into(), added_at: 5 });
    let alerts = AlertConfig { smtp_password: Some(password.into()), popup: false, ..Default::default() };
    collect(cfg, &alerts, cfg.attach, &op)
}

#[test]
fn the_published_settings_hold_alerts_and_keys_but_never_the_totp() {
    let dir = temp_dir("publie");
    let cfg = Config::load(&old_config(&dir)).unwrap();
    let c = published(&cfg, "smtp-1");
    let v: Value = serde_json::from_str(&c.settings_json).unwrap();
    assert_eq!((&v["alerts"]["smtp_password"], &v["history_days"]), (&json!("smtp-1"), &json!(12)));
    assert!(MACHINE.iter().all(|k| v.get(k).is_none()));
    assert_eq!(c.security_keys[0].sign_count, 0, "compteur trop changeant");
    let all = serde_json::to_string(&c).unwrap();
    assert!(!all.contains(&"5a".repeat(20)) && !all.contains("totp_secret"));
    assert!(s3m_protocol::node_config::encode(&c).is_some_and(|b| b.len() == 4_096), "tient en un bloc");
}

#[test]
fn close_changes_are_published_together() {
    let dir = temp_dir("rythme");
    let cfg = Config::load(&old_config(&dir)).unwrap();
    let mut d = Debounce::default();
    let first = d.next(published(&cfg, "a"), None, NOW).expect("première publication sans attendre");
    assert_eq!(first.updated_at, NOW);
    assert_eq!(d.next(published(&cfg, "a"), Some(&first), NOW + 5), None, "rien de changé");
    // 1 min après le dernier changement.
    assert_eq!(d.next(published(&cfg, "b"), Some(&first), NOW + 100), None);
    assert_eq!(d.next(published(&cfg, "c"), Some(&first), NOW + 130), None);
    assert_eq!(d.next(published(&cfg, "c"), Some(&first), NOW + 100 + QUIET_S), None);
    let c = d.next(published(&cfg, "c"), Some(&first), NOW + 130 + QUIET_S).unwrap();
    assert_eq!(c.updated_at, NOW + 130);
    // Changements sans fin : 10 min au plus.
    let mut at = NOW + 1_000;
    let published_at = loop {
        if d.next(published(&cfg, &at.to_string()), Some(&c), at).is_some() {
            break at;
        }
        at += 30;
    };
    assert_eq!(published_at, NOW + 1_000 + MAX_WAIT_S);
    // Trop grande : la dernière qui tenait est gardée, et c'est signalé.
    let mut big = cfg.clone();
    big.relays = vec!["/ip4/203.0.113.1/tcp/4001".repeat(10); 80];
    assert_eq!(d.next(published(&big, "c"), Some(&c), at + 10), None);
    assert_eq!(d.next(published(&big, "c"), Some(&c), at + 10 + QUIET_S), None);
    assert!(d.too_large);
    assert_eq!(d.next(published(&cfg, "c"), Some(&c), at + 80), None);
    assert!(!d.too_large);
}

#[test]
fn an_unknown_or_invalid_setting_does_not_stop_the_others() {
    let dir = temp_dir("fusion");
    let path = old_config(&dir);
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let r = merge(file, &json!({
        "history_days": 45, "journal_days": "beaucoup", "reglage_futur": 1, "api_port": 9999,
        "partner_policy": { "max_partners": 7, "accept": "peut-être" },
        "alerts": { "email_to": "ops@example.org" },
    }).to_string());
    assert_eq!((&r.file["history_days"], &r.file["partner_policy"]["max_partners"]), (&json!(45), &json!(7)));
    assert_eq!(r.file["api_port"], 0, "propre à la machine");
    assert_eq!(r.alerts.unwrap().email_to.as_deref(), Some("ops@example.org"));
    let mut ignored = r.ignored;
    ignored.sort();
    assert_eq!(ignored, ["api_port", "journal_days", "partner_policy.accept", "reglage_futur"]);
    assert_eq!(merge(json!({}), "pas du JSON").ignored.len(), 1);
}

/// Du démarrage d'un Nœud ancien à la reprise de sa configuration par une
/// installation neuve.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_installation_gets_the_published_settings_back() {
    let old = temp_dir("ancien");
    let (sh, _) = start(Config::load(&old_config(&old)).unwrap()).await.unwrap();
    save(&sh).unwrap();
    assert_absent(&old, &["motdepasse-smtp"]);
    let st = status(&sh, NOW);
    s3m_protocol::i18n::assert_no_french(&st);
    assert!(st["bandeau"].to_string().contains("SMTP"), "mot de passe à changer");
    // Réglage d'alerte changé au tableau de bord : appliqué, jamais en clair.
    act(&sh, "set_config", json!({ "mot de passe SMTP": "nouveau-smtp", "conservation des versions": "33" })).unwrap();
    assert_eq!(sh.alert_cfg.lock().unwrap().smtp_password.as_deref(), Some("nouveau-smtp"));
    assert_absent(&old, &["nouveau-smtp"]);
    assert!(!status(&sh, NOW)["bandeau"].to_string().contains("SMTP"), "changé : conseil retiré");
    let file = Config::load(&old.join("node.json")).unwrap();
    let c = collect(&file, &sh.alert_cfg.lock().unwrap(), file.attach, &sh.node2fa.lock().unwrap());

    let new = temp_dir("neuf");
    let path = old_config(&new);
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("alerts");
    v["history_days"] = json!(1);
    std::fs::write(&path, v.to_string()).unwrap();
    let (sh2, _) = start(Config::load(&path).unwrap()).await.unwrap();
    assert_eq!(admin_secret(&sh2), None, "installation neuve : aucun TOTP");
    assert_eq!(merge(serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap(), &c.settings_json).ignored, Vec::<String>::new());
    assert_eq!(apply_restored_config(&sh2, &c).unwrap(), 0);
    assert_eq!(sh2.alert_cfg.lock().unwrap().smtp_password.as_deref(), Some("nouveau-smtp"));
    assert_eq!(sh2.service.lock().unwrap().history_retention_s, 33 * 86_400, "à chaud");
    assert_eq!(Config::load(&path).unwrap().history_days, 33);
    assert_absent(&new, &["nouveau-smtp"]);
    let st = status(&sh2, NOW);
    s3m_protocol::i18n::assert_no_french(&st);
    assert!(st["2FA du nœud"].to_string().contains("à activer"), "nouveau QR code demandé");
}
