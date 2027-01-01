//! Connexions entrantes acceptées — id `network.traversee-nat`.
//! Réf. spec : docs/01-network-dht/traversee-nat.md#connexions-entrantes.
//!
//! Une connexion occupe un descripteur et de la mémoire avant toute preuve
//! d'identité. Décompte par origine (la box d'où elle vient), dès l'arrivée :
//! une machine ne prend pas toute la place. Une adresse non publique peut
//! cacher beaucoup de monde (Nœud en conteneur derrière une traduction
//! d'adresses, relais) : seul le total la borne.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::task::{Context, Poll};

use libp2p::core::transport::PortUse;
use libp2p::core::Endpoint;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{
    dummy, ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent, THandlerOutEvent,
    ToSwarm,
};
use libp2p::{Multiaddr, PeerId};

/// Connexions entrantes ouvertes ou en cours d'établissement.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub total: usize,
    /// Par adresse IPv4 publique ou réseau /64 IPv6 public.
    pub per_source: usize,
}

/// Réseau d'échange et annuaire.
pub const NODE: Limits = Limits { total: 1024, per_source: 128 };
/// Administration à distance.
pub const ADMIN: Limits = Limits { total: 128, per_source: 16 };

#[derive(Debug, thiserror::Error)]
#[error("trop de connexions entrantes")]
pub struct TooMany;

pub struct Doors {
    limits: Limits,
    /// Connexions comptées ; origine, si elle est publique.
    open: HashMap<ConnectionId, Option<String>>,
}

impl Doors {
    pub fn new(limits: Limits) -> Self {
        Self { limits, open: HashMap::new() }
    }

    /// Une connexion de plus venant de `remote` ?
    pub fn enter(&mut self, id: ConnectionId, remote: &Multiaddr) -> Result<(), TooMany> {
        let source = public_source(remote);
        let same = || self.open.values().filter(|s| **s == source).count();
        if self.open.len() >= self.limits.total || source.is_some() && same() >= self.limits.per_source {
            return Err(TooMany);
        }
        self.open.insert(id, source);
        Ok(())
    }

    pub fn leave(&mut self, id: &ConnectionId) {
        self.open.remove(id);
    }
}

fn public_source(a: &Multiaddr) -> Option<String> {
    if a.iter().any(|p| matches!(p, Protocol::P2pCircuit)) {
        return None;
    }
    let ip = a.iter().find_map(|p| match p {
        Protocol::Ip4(v) => Some(IpAddr::V4(v)),
        Protocol::Ip6(v) => Some(IpAddr::V6(v).to_canonical()),
        _ => None,
    })?;
    s3m_protocol::network::is_public_ip(&ip).then(|| s3m_protocol::network::home_of(&ip))
}

impl NetworkBehaviour for Doors {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_inbound_connection(&mut self, id: ConnectionId, _: &Multiaddr, remote: &Multiaddr) -> Result<(), ConnectionDenied> {
        self.enter(id, remote).map_err(ConnectionDenied::new)
    }

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionClosed(c) => self.leave(&c.connection_id),
            FromSwarm::ListenFailure(f) => self.leave(&f.connection_id),
            _ => {}
        }
    }

    fn on_connection_handler_event(&mut self, _: PeerId, _: ConnectionId, event: THandlerOutEvent<Self>) {
        match event {}
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}
