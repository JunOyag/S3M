//! `protocols.historique-versions#blocage` (partie node) : blocage de
//! l'espace après une modification massive, poste d'origine, retour
//! arrière pendant le blocage, validation, persistance.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use s3m_node::exchange::*;
use s3m_protocol::exchange::*;
use s3m_protocol::message::verify_message;

const NODE: [u8; 32] = [0x10; 32];
const USER: [u8; 32] = [0x40; 32];
const SALT: [u8; 16] = [7; 16];
const NOW: u64 = 1_000_000;
/// Deux appareils de l'Utilisateur : le poste d'origine et un autre.
const ORIGIN: &[u8] = b"poste-origine";
const OTHER: &[u8] = b"autre-appareil";

fn pk(s: &[u8; 32]) -> Id {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

fn service() -> NodeService {
    let mut s = NodeService::new(NODE);
    s.users.insert(pk(&USER), UserAccount { salt: attach::attachment(&USER, &NODE, &SALT), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] });
    s
}

fn call(s: &mut NodeService, from: &[u8], body: Body, now: u64) -> Response {
    let k = attach::k_attach(&USER, &NODE, &SALT);
    let req = Request {
        credential: Some(Credential::User { user_id: pk(&USER).to_vec(), proof: connector_proof(&k, from, b"n").to_vec() }),
        body,
    };
    s.handle(from, None, b"n", req, now)
}

fn commit(base: u8, new: u8) -> Body {
    Body::CommitRoot { base_root: vec![base; 32], new_root: vec![new; 32], root_seal: vec![] }
}

fn neutral() -> Body {
    Body::CommitRoot { base_root: vec![0; 32], new_root: vec![0; 32], root_seal: vec![] }
}

fn state(r: Response) -> (bool, u8, Option<MassChangeAlert>, Vec<u8>) {
    match r {
        Response::RootState { committed, current_root, alert, approved_root, .. } => (committed, current_root[0], alert, approved_root),
        other => panic!("RootState attendu : {other:?}"),
    }
}

fn messages(s: &mut NodeService) -> Vec<String> {
    let Response::Messages { messages, .. } = call(s, OTHER, Body::ReadMessages { since_info: 0, since_alert: 0 }, NOW) else {
        panic!("messages attendus")
    };
    // Textes à clés du catalogue : relus en français.
    messages.iter().map(|m| s3m_protocol::i18n::render_fr(&verify_message(m, &pk(&NODE), None, None).unwrap().text)).collect()
}

/// Racines 1 → 2 (validées par l'autre appareil) → 3 (poste d'origine, massive).
fn with_suspect_root() -> NodeService {
    let mut s = service();
    assert!(state(call(&mut s, OTHER, commit(0, 1), NOW)).0);
    assert!(state(call(&mut s, OTHER, commit(1, 2), NOW + 1)).0);
    assert!(state(call(&mut s, ORIGIN, commit(2, 3), NOW + 2)).0);
    s
}

#[test]
fn a_remote_mass_change_freezes_the_space_and_names_the_origin_device() {
    let mut s = with_suspect_root();
    // Version validée par chaque appareil, gardée dans l'historique.
    let Response::RootList { versions, .. } = call(&mut s, OTHER, Body::ListRoots, NOW + 3) else { panic!() };
    assert!(versions.iter().all(|v| v.committed_by == OTHER));
    // L'autre appareil constate 312 fichiers touchés et demande le blocage.
    let (_, cur, alert, _) = state(call(&mut s, OTHER, Body::FreezeSpace { suspect_root: vec![3; 32], changed: 312 }, NOW + 4));
    assert_eq!(cur, 3);
    let a = alert.expect("espace bloqué");
    assert_eq!(a.origin_peer_id, ORIGIN, "poste d'origine : celui qui a validé la racine suspecte");
    assert_eq!(a.reported_by, OTHER);
    assert_eq!((a.changed, a.frozen_at), (312, NOW + 4));
    // Tous les appareils l'apprennent : Info adressé avec l'empreinte du poste.
    let tag = s3m_protocol::pseudo::fingerprint(ORIGIN);
    assert!(messages(&mut s).iter().any(|t| t.contains("Modification massive") && t.contains(&tag)));
    // Une lecture neutre (relève toutes les 30 s) rend l'alerte.
    assert_eq!(state(call(&mut s, ORIGIN, neutral(), NOW + 5)).2, Some(a.clone()));
    // Plus aucune écriture, poste d'origine compris : refus avec l'alerte.
    assert_eq!(call(&mut s, ORIGIN, commit(3, 4), NOW + 6), Response::SpaceFrozen(a.clone()));
    assert_eq!(call(&mut s, OTHER, commit(3, 5), NOW + 6), Response::SpaceFrozen(a.clone()));
    // Un second signalement ne change pas le premier.
    let (_, _, again, _) = state(call(&mut s, ORIGIN, Body::FreezeSpace { suspect_root: vec![3; 32], changed: 1 }, NOW + 7));
    assert_eq!(again, Some(a));
}

#[test]
fn a_restore_goes_through_the_freeze_which_stays_until_lifted() {
    let mut s = with_suspect_root();
    call(&mut s, OTHER, Body::FreezeSpace { suspect_root: vec![3; 32], changed: 150 }, NOW + 3);
    // Retour arrière vers la version 1 depuis un appareil resté sur 2 :
    // accepté quelle que soit la base.
    let (committed, cur, alert, _) = state(call(&mut s, OTHER, commit(2, 1), NOW + 4));
    assert!(committed);
    assert_eq!(cur, 1);
    assert!(alert.is_some(), "le blocage reste le temps de nettoyer le poste");
    // La racine suspecte entre dans l'historique ; une racine inconnue
    // reste refusée.
    assert!(matches!(call(&mut s, ORIGIN, commit(3, 9), NOW + 5), Response::SpaceFrozen(_)));
    // Levée sans acceptation : écriture normale ensuite, rien d'accepté.
    let (_, _, alert, approved) = state(call(&mut s, OTHER, Body::UnfreezeSpace { approve: false }, NOW + 6));
    assert!(alert.is_none() && approved.is_empty());
    assert!(state(call(&mut s, ORIGIN, commit(1, 4), NOW + 7)).0);
    assert!(messages(&mut s).iter().any(|t| t.contains("levé")));
}

#[test]
fn the_origin_device_may_approve_and_the_root_is_not_frozen_again() {
    let mut s = with_suspect_root();
    call(&mut s, OTHER, Body::FreezeSpace { suspect_root: vec![3; 32], changed: 150 }, NOW + 3);
    let (_, _, alert, approved) = state(call(&mut s, ORIGIN, Body::UnfreezeSpace { approve: true }, NOW + 4));
    assert!(alert.is_none());
    assert_eq!(approved, vec![3; 32], "les autres appareils l'adoptent sans nouveau contrôle");
    // Un appareil en retard qui la signale encore : sans effet.
    let (_, _, alert, _) = state(call(&mut s, OTHER, Body::FreezeSpace { suspect_root: vec![3; 32], changed: 150 }, NOW + 5));
    assert!(alert.is_none());
    // Racine déjà remplacée : signalement sans effet non plus.
    assert!(state(call(&mut s, OTHER, commit(3, 4), NOW + 6)).0);
    let (_, _, alert, _) = state(call(&mut s, ORIGIN, Body::FreezeSpace { suspect_root: vec![2; 32], changed: 150 }, NOW + 7));
    assert!(alert.is_none());
}

#[test]
fn a_held_local_change_freezes_then_its_next_commit_is_approved() {
    let mut s = with_suspect_root();
    // Garde-fou du poste d'origine : rien de validé, racine vide.
    let (_, _, alert, _) = state(call(&mut s, ORIGIN, Body::FreezeSpace { suspect_root: vec![], changed: 120 }, NOW + 3));
    let a = alert.unwrap();
    assert_eq!((a.origin_peer_id.as_slice(), a.suspect_root.is_empty()), (ORIGIN, true));
    // Validé depuis l'autre appareil : la prochaine racine du poste
    // d'origine devient l'acceptée, pas celle d'un autre appareil.
    state(call(&mut s, OTHER, Body::UnfreezeSpace { approve: true }, NOW + 4));
    assert!(state(call(&mut s, OTHER, commit(3, 4), NOW + 5)).0);
    let (_, _, _, approved) = state(call(&mut s, ORIGIN, commit(4, 5), NOW + 6));
    assert_eq!(approved, vec![5; 32]);
}

/// `#decision` : le poste d'origine sait si sa modification retenue est
/// validée (il l'envoie) ou si le blocage est seulement levé (il la garde).
#[test]
fn only_an_approval_is_announced_to_the_origin_device() {
    let held = |s: &mut NodeService, from: &[u8], now: u64| match call(s, from, neutral(), now) {
        Response::RootState { held_approved, .. } => held_approved,
        other => panic!("RootState attendu : {other:?}"),
    };
    let mut s = with_suspect_root();
    let freeze = || Body::FreezeSpace { suspect_root: vec![], changed: 120 };
    call(&mut s, ORIGIN, freeze(), NOW + 3);
    assert!(!held(&mut s, ORIGIN, NOW + 4));
    call(&mut s, OTHER, Body::UnfreezeSpace { approve: false }, NOW + 5);
    assert!(!held(&mut s, ORIGIN, NOW + 6), "levé sans valider");
    call(&mut s, ORIGIN, freeze(), NOW + 7);
    call(&mut s, OTHER, Body::UnfreezeSpace { approve: true }, NOW + 8);
    assert!(held(&mut s, ORIGIN, NOW + 9));
    assert!(!held(&mut s, OTHER, NOW + 9), "l'autre appareil n'est pas concerné");
    // Une fois la modification validée chez le Nœud, l'accord est consommé.
    assert!(state(call(&mut s, ORIGIN, commit(3, 4), NOW + 10)).0);
    assert!(!held(&mut s, ORIGIN, NOW + 11));
}

#[test]
fn the_freeze_and_the_committing_device_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("s3m-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut s = service();
    s.root_log = Some(s3m_node::root_log::RootLog::new(&dir));
    call(&mut s, OTHER, commit(0, 1), NOW);
    call(&mut s, ORIGIN, commit(1, 3), NOW + 1);
    call(&mut s, OTHER, Body::FreezeSpace { suspect_root: vec![3; 32], changed: 150 }, NOW + 3);
    // Blocage écrit avant la réponse.
    let back = s3m_node::space_guard::load(&dir);
    assert_eq!(back.get(&pk(&USER)).and_then(|g| g.alert.clone()).map(|a| a.origin_peer_id), Some(ORIGIN.to_vec()));
    // Arrêt brutal : l'état d'avant les validations, le journal rejoué ;
    // l'appareil de chaque validation est retenu.
    let mut r = service();
    r.root_log = Some(s3m_node::root_log::RootLog::new(&dir));
    r.space_guards = s3m_node::space_guard::load(&dir);
    assert_eq!(r.replay_root_log(), 2);
    assert_eq!(r.root_by.get(&pk(&USER)).map(Vec::as_slice), Some(ORIGIN));
    assert!(matches!(call(&mut r, ORIGIN, commit(3, 4), NOW + 5), Response::SpaceFrozen(_)));
    std::fs::remove_dir_all(&dir).ok();
}
