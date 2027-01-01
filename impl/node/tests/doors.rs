//! Connexions entrantes (`network.traversee-nat#connexions-entrantes`) : une
//! machine n'occupe pas toute la place.

use libp2p::swarm::ConnectionId;
use libp2p::Multiaddr;
use s3m_node::doors::{Doors, Limits};

fn id(n: usize) -> ConnectionId {
    ConnectionId::new_unchecked(n)
}

fn from(a: &str) -> Multiaddr {
    a.parse().unwrap()
}

#[test]
fn one_public_address_cannot_take_every_connection() {
    let mut d = Doors::new(Limits { total: 10, per_source: 3 });
    for n in 0..3 {
        assert!(d.enter(id(n), &from(&format!("/ip4/8.8.8.8/tcp/{}", 1000 + n))).is_ok());
    }
    assert!(d.enter(id(3), &from("/ip4/8.8.8.8/udp/5/quic-v1")).is_err());
    assert!(d.enter(id(4), &from("/ip4/8.8.4.4/tcp/5")).is_ok(), "une autre adresse passe");
    d.leave(&id(0));
    assert!(d.enter(id(5), &from("/ip4/8.8.8.8/tcp/6")).is_ok(), "place rendue");
}

#[test]
fn an_ipv6_home_network_counts_as_one() {
    let mut d = Doors::new(Limits { total: 10, per_source: 2 });
    assert!(d.enter(id(0), &from("/ip6/2a01:e0a:1:2::1/tcp/5")).is_ok());
    assert!(d.enter(id(1), &from("/ip6/2a01:e0a:1:2:aaaa::1/tcp/5")).is_ok());
    assert!(d.enter(id(2), &from("/ip6/2a01:e0a:1:2:bbbb::1/tcp/5")).is_err());
    assert!(d.enter(id(3), &from("/ip6/2a01:e0a:1:3::1/tcp/5")).is_ok());
}

/// Conteneur derrière une traduction d'adresses : tous les clients ont la
/// même adresse privée ; seul le total compte.
#[test]
fn private_addresses_are_only_bound_by_the_total() {
    let mut d = Doors::new(Limits { total: 5, per_source: 2 });
    for n in 0..5 {
        assert!(d.enter(id(n), &from("/ip4/172.17.0.1/tcp/5")).is_ok());
    }
    assert!(d.enter(id(5), &from("/ip4/172.17.0.1/tcp/5")).is_err());
    assert!(d.enter(id(6), &from("/ip4/8.8.8.8/tcp/5")).is_err());
}
