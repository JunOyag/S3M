//! Nœuds d'amorçage désignés par un nom (`network.bootstrap#noms`).

use s3m_protocol::boot_names::*;
use s3m_protocol::i18n::{localize, Lang};

const PEER: &str = "12D3KooWR7WEoLMhreDWAf4KSnZuY2BYYYNeSH69Xpb4vLBAHH8d";

fn named(host: &str) -> String {
    format!("/dns4/{host}/tcp/24500/p2p/{PEER}")
}

/// Invariant 1 : une adresse `/ip4` par IPv4, port et `PeerId` inchangés.
#[test]
fn a_name_gives_one_ip4_address_per_public_ipv4() {
    let n = BootName::parse(&named("boot.example.org")).unwrap();
    let ips = ["203.0.113.4", "198.51.100.7", "203.0.113.4"].map(|i| i.parse().unwrap());
    assert_eq!(
        n.addresses(&ips, false),
        [
            format!("/ip4/203.0.113.4/tcp/24500/p2p/{PEER}"),
            format!("/ip4/198.51.100.7/tcp/24500/p2p/{PEER}"),
        ]
    );
}

/// Invariant 1, IPv6 : `/dns4`, `/dns6` et `/dns` choisissent la famille.
#[test]
fn the_name_form_chooses_the_address_family() {
    let ips = ["203.0.113.4", "2001:db8::7", "fe80::1", "::ffff:10.0.0.1"].map(|i| i.parse().unwrap());
    let v4 = format!("/ip4/203.0.113.4/tcp/24500/p2p/{PEER}");
    let v6 = format!("/ip6/2001:db8::7/tcp/24500/p2p/{PEER}");
    for (form, want) in [("dns4", vec![&v4]), ("dns6", vec![&v6]), ("dns", vec![&v4, &v6])] {
        let n = BootName::parse(&format!("/{form}/boot.example.org/tcp/24500/p2p/{PEER}")).unwrap();
        assert_eq!(n.addresses(&ips, false).iter().collect::<Vec<_>>(), want, "{form}");
    }
}

/// Invariant 2 : un nom ne dirige jamais vers le réseau local.
#[test]
fn a_name_never_leads_to_the_local_network() {
    let n = BootName::parse(&named("boot.example.org")).unwrap();
    let ips = [
        "10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "100.127.255.254",
        "0.0.0.0", "255.255.255.255",
    ]
    .map(|i| i.parse().unwrap());
    assert!(n.addresses(&ips, false).is_empty());
    // Bornes du CGNAT : adresses voisines publiques.
    let near = ["100.63.255.255", "100.128.0.1"].map(|i| i.parse().unwrap());
    assert_eq!(n.addresses(&near, false).len(), 2);
}

/// Invariant 5 : `PeerId` obligatoire ; les autres formes sont refusées.
#[test]
fn a_name_without_peer_id_is_refused() {
    for a in [
        "/dns4/boot.example.org/tcp/24500".to_string(),
        "/dns4/boot.example.org/tcp/24500/p2p".into(),
        "/dns4/boot.example.org/tcp/24500/p2p/".into(),
        "/dns4/boot.example.org/tcp/24500/p2p/QmAutre".into(),
    ] {
        let e = BootName::parse(&a).unwrap_err();
        assert!(e.starts_with("adresse nommée sans PeerId valide"), "{e}");
    }
    for a in [
        format!("/dnsaddr/boot.example.org/p2p/{PEER}"),
        format!("/dns4/boot.example.org/udp/1/p2p/{PEER}"),
        format!("/dns4/boot.example.org/tcp/0/p2p/{PEER}"),
        format!("/dns4//tcp/1/p2p/{PEER}"),
        format!("/dns4/-a.org/tcp/1/p2p/{PEER}"),
        format!("/dns4/a b.org/tcp/1/p2p/{PEER}"),
        format!("/dns4/boot.example.org/tcp/1/p2p/{PEER}/p2p-circuit"),
    ] {
        assert!(is_named(&a), "{a}");
        assert!(BootName::parse(&a).unwrap_err().starts_with("adresse nommée invalide"), "{a}");
    }
}

/// Un nom ENS ne passe jamais par le DNS (`network.bootstrap#noms`).
#[test]
fn an_ens_name_is_set_aside() {
    for h in ["boot.eth", "a.boot.ETH"] {
        assert!(BootName::parse(&named(h)).unwrap_err().starts_with("nom web3"), "{h}");
    }
    assert!(BootName::parse(&named("eth.example.org")).is_ok());
}

#[test]
fn a_bootstrap_list_is_split_and_nothing_is_lost() {
    let ip = format!("/ip4/203.0.113.4/tcp/24500/p2p/{PEER}");
    let l = split(&[named("boot.example.org"), ip.clone(), named("boot.eth"), "/dns4/x/tcp/1".into()]);
    assert_eq!(l.direct, [ip]);
    assert_eq!(l.names.len(), 1);
    assert_eq!(l.names[0].host, "boot.example.org");
    assert_eq!(l.refused.len(), 2);
}

/// `network.reseaux`, invariant 8 : les listes du code gardent une adresse
/// `/ip4` de secours pour chaque Nœud nommé.
#[test]
fn every_named_trusted_node_keeps_an_ip4_fallback() {
    use s3m_protocol::network::{bootstrap, Network};
    for n in [Network::Mainnet, Network::Testnet] {
        assert!(without_fallback(bootstrap(n)).is_empty(), "{n:?}");
    }
    let name = named("boot.example.org");
    let ip = format!("/ip4/203.0.113.4/tcp/1/p2p/{PEER}");
    let other = "/ip4/203.0.113.4/tcp/1/p2p/12D3KooWT2HJdHinj8k6yQb4k62tTmCGErYCv79WYfmCF9srEpWN";
    assert!(without_fallback(&[&name, &ip]).is_empty());
    assert_eq!(without_fallback(&[&name, other]), [name.as_str()]);
}

/// Refus affichés dans la langue choisie, journal en anglais.
#[test]
fn refusals_are_translated() {
    for a in ["/dns4/x.org/tcp/1".to_string(), "/dns6/x.org/tcp/1".into(), named("boot.eth")] {
        let e = BootName::parse(&a).unwrap_err();
        for lang in [Lang::En, Lang::Ko] {
            let t = localize(&e, lang);
            assert_ne!(t, e);
            assert!(t.contains(&a), "{t}");
        }
    }
}
