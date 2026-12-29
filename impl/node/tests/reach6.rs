//! Vérification d'une adresse IPv6 avant publication
//! (`network.traversee-nat#verification-ipv6`).

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use libp2p::{Multiaddr, PeerId};
use s3m_node::net::other_family;
use s3m_node::reach6::*;

fn m(s: &str) -> Multiaddr {
    s.parse().unwrap()
}

const S: Duration = Duration::from_secs(1);

/// Adresse stable retenue ; temporaire à défaut ; jamais une adresse périmée,
/// locale ou IPv4.
#[test]
fn a_stable_address_is_preferred_and_an_expired_one_is_never_kept() {
    let (stable, temp, old, local) = (m("/ip6/2001:db8::1/tcp/4001"), m("/ip6/2001:db8::2/tcp/4001"), m("/ip6/2001:db8::3/tcp/4001"), m("/ip6/fe80::1/tcp/4001"));
    let quic = m("/ip6/2001:db8::1/udp/4001/quic-v1");
    let listened = [quic.clone(), temp.clone(), old, local, m("/ip4/203.0.113.9/tcp/4001"), stable.clone()];
    let ip = |s: &str| s.parse::<Ipv6Addr>().unwrap();
    let mut flags = HashMap::from([
        (ip("2001:db8::2"), Flags { temporary: true, unusable: false }),
        (ip("2001:db8::3"), Flags { temporary: false, unusable: true }),
    ]);
    assert_eq!(candidates(&listened, &flags, false), [stable, quic], "TCP puis QUIC");
    flags.insert(ip("2001:db8::1"), Flags { temporary: false, unusable: true });
    assert_eq!(candidates(&listened, &flags, false), [temp]);
}

#[test]
fn linux_address_flags_are_read() {
    let s = "20010db8000000000000000000000001 02 40 00 80     eth0\n\
             20010db8000000000000000000000002 02 40 00 01     eth0\n\
             20010db8000000000000000000000003 02 40 00 21     eth0\nabîmée\n";
    let f = parse_if_inet6(s);
    let of = |s: &str| f[&s.parse::<Ipv6Addr>().unwrap()];
    assert_eq!(f.len(), 3);
    assert_eq!(of("2001:db8::1"), Flags { temporary: false, unusable: false });
    assert_eq!(of("2001:db8::2"), Flags { temporary: true, unusable: false });
    assert_eq!(of("2001:db8::3"), Flags { temporary: true, unusable: true });
}

/// Relevé réel du système : la boucle locale y est, sans être temporaire.
#[test]
fn the_system_knows_its_loopback_address() {
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        return; // machine sans IPv6
    }
    assert_eq!(system_flags().get(&Ipv6Addr::LOCALHOST), Some(&Flags::default()));
}

/// Publiée seulement si le pair dit s'être connecté **et** que sa connexion
/// est arrivée ; retirée après deux échecs de suite.
#[test]
fn an_address_is_published_once_reached_and_withdrawn_after_two_failures() {
    let (a, b) = (PeerId::random(), PeerId::random());
    let addr = m("/ip6/2001:db8::1/tcp/4001");
    let t = Instant::now();
    let mut q = Asker::default();
    assert_eq!(q.set(vec![addr.clone()], t), []);
    assert_eq!(q.next(&[], t), None, "aucun pair capable");
    let (p, asked) = q.next(&[a, b], t).unwrap();
    assert_eq!((p, &asked), (a, &addr));
    assert_eq!(q.next(&[a, b], t), None, "un essai à la fois");
    assert_eq!(q.on_reply(&b, Some(Verdict::Ok), t), None, "un autre pair ne prouve rien");
    assert_eq!(q.on_reply(&a, Some(Verdict::Ok), t), None, "aucune connexion arrivée");
    assert_eq!(q.on_inbound(&b, t), None);
    assert_eq!(q.on_inbound(&a, t), Some(Change::Publish(addr.clone())));
    assert_eq!(q.summary(), "joignable en IPv6");

    // Revérifiée après une heure, auprès d'un autre pair.
    assert_eq!(q.next(&[a, b], t + RECHECK - S), None);
    let t1 = t + RECHECK;
    assert_eq!(q.next(&[a, b], t1).unwrap().0, b);
    assert_eq!(q.on_reply(&b, Some(Verdict::Failed), t1), None, "un échec isolé ne retire rien");
    let t2 = t1 + RETRY;
    assert_eq!(q.next(&[a, b], t2).unwrap().0, a);
    assert_eq!(q.on_reply(&a, Some(Verdict::Failed), t2), Some(Change::Withdraw(addr.clone())));
    assert!(q.summary().starts_with("non joignable"));
}

/// Refus, silence ou connexion perdue : aucune preuve, nouvel essai bientôt.
#[test]
fn a_refusal_or_a_silent_peer_proves_nothing() {
    let a = PeerId::random();
    let addr = m("/ip6/2001:db8::1/tcp/4001");
    let mut t = Instant::now();
    let mut q = Asker::default();
    q.set(vec![addr.clone()], t);
    for r in [Some(Verdict::Refused), None] {
        assert!(q.next(&[a], t).is_some());
        assert_eq!(q.on_reply(&a, r, t), None);
        assert_eq!(q.next(&[a], t + AGAIN - S), None);
        t += AGAIN;
    }
    assert!(q.next(&[a], t).is_some());
    assert_eq!(q.next(&[a], t + 2 * TRY), None, "muet : mis de côté");
    assert!(q.next(&[a], t + 2 * TRY + AGAIN).is_some());
    assert!(q.summary().contains("en attente"));
}

/// Changement de préfixe : l'ancienne adresse est retirée aussitôt.
#[test]
fn an_address_gone_from_the_machine_is_withdrawn() {
    let a = PeerId::random();
    let (old, new) = (m("/ip6/2001:db8:1::1/tcp/4001"), m("/ip6/2001:db8:2::1/tcp/4001"));
    let t = Instant::now();
    let mut q = Asker::default();
    q.set(vec![old.clone()], t);
    q.next(&[a], t);
    q.on_inbound(&a, t);
    q.on_reply(&a, Some(Verdict::Ok), t);
    assert_eq!(q.set(vec![new.clone()], t), [Change::Withdraw(old)]);
    assert_eq!(q.next(&[a], t).unwrap().1, new, "vérifiée sans attendre");
    assert_eq!(q.set(vec![], t), [], "jamais confirmée : rien à retirer");
    assert_eq!(q.summary(), "aucune adresse IPv6 publique");
}

/// Un Nœud ne se laisse pas envoyer vers n'importe quoi, ni trop souvent.
#[test]
fn the_helper_only_tries_public_ipv6_addresses_and_not_too_often() {
    let t = Instant::now();
    let p = PeerId::random();
    let mut j = Judge::default();
    for bad in [
        "/ip4/203.0.113.9/tcp/4001",
        "/ip6/fe80::1/tcp/4001",
        "/ip6/::1/tcp/4001",
        "/ip6/::ffff:192.168.1.1/tcp/4001",
        "/ip6/2001:db8::1/tcp/22",
        "/ip6/2001:db8::1/udp/4001",
        "/dns6/x.org/tcp/4001",
        "/ip6/2001:db8::1/tcp/4001/ws",
        "n'importe quoi",
    ] {
        assert_eq!(j.admit(&p, bad, false, t), None, "{bad}");
    }
    let circuit = format!("/ip6/2001:db8::1/tcp/4001/p2p/{p}/p2p-circuit");
    assert_eq!(j.admit(&p, &circuit, false, t), None);
    let good = "/ip6/2001:db8::1/tcp/4001";
    assert_eq!(j.admit(&p, &format!("{good}/p2p/{p}"), false, t), Some(m(good)), "un refus ne consomme pas le droit");
    assert_eq!(j.admit(&p, good, false, t + WINDOW - S), None, "un par minute");
    for _ in 1..PER_WINDOW {
        assert!(j.admit(&PeerId::random(), good, false, t).is_some());
    }
    assert_eq!(j.admit(&PeerId::random(), good, false, t), None, "borne globale");
    assert!(j.admit(&p, good, false, t + WINDOW).is_some());
}

/// Un relais qui a les deux familles donne deux adresses.
#[test]
fn a_relay_is_announced_in_both_families() {
    let r = PeerId::random();
    let known = [
        m("/ip6/fe80::1/tcp/4001"),
        m("/ip6/2001:db8::9/udp/4001/quic-v1"),
        m("/ip6/2001:db8::9/tcp/4001"),
        m("/ip4/203.0.113.9/tcp/4001"),
    ];
    let v4 = m(&format!("/ip4/203.0.113.9/tcp/4001/p2p/{r}/p2p-circuit"));
    let v6 = m(&format!("/ip6/2001:db8::9/tcp/4001/p2p/{r}/p2p-circuit"));
    let public = |a: &Multiaddr| s3m_node::net::is_public(a);
    assert_eq!(other_family(&v4, &known, public), Some(v6.clone()));
    assert_eq!(other_family(&v6, &known, public), Some(v4.clone()));
    assert_eq!(other_family(&v4, &known[3..], public), None, "relais en IPv4 seulement");
}
