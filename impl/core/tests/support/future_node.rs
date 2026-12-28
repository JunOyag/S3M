// Nœud d'essai « du futur » (`agilite.migration-vehicule`) : sert un vrai
// service, puis, sur commande, répond « mise à jour nécessaire » à tout sauf
// à la demande de ses clés. Inclus par les tests du Nœud et du Connecteur.

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;

use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, StreamProtocol};
use s3m_protocol::exchange::{decode_request, encode_response, Body, Refusal, Response};

/// Réponse à une requête : `(PeerId du demandeur, PeerId du Nœud, requête)`.
pub type Handler = Box<dyn FnMut(&[u8], &[u8], s3m_protocol::exchange::Request) -> Response + Send>;

#[derive(Clone, Default)]
pub struct Codec;

async fn read(io: &mut (impl futures::AsyncRead + Unpin + Send)) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    io.read_exact(&mut len).await?;
    let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
    io.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn write(io: &mut (impl futures::AsyncWrite + Unpin + Send), d: Vec<u8>) -> std::io::Result<()> {
    io.write_all(&(d.len() as u32).to_be_bytes()).await?;
    io.write_all(&d).await?;
    io.close().await
}

#[async_trait::async_trait]
impl request_response::Codec for Codec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T: futures::AsyncRead + Unpin + Send>(&mut self, _: &StreamProtocol, io: &mut T) -> std::io::Result<Vec<u8>> {
        read(io).await
    }

    async fn read_response<T: futures::AsyncRead + Unpin + Send>(&mut self, _: &StreamProtocol, io: &mut T) -> std::io::Result<Vec<u8>> {
        read(io).await
    }

    async fn write_request<T: futures::AsyncWrite + Unpin + Send>(&mut self, _: &StreamProtocol, io: &mut T, d: Vec<u8>) -> std::io::Result<()> {
        write(io, d).await
    }

    async fn write_response<T: futures::AsyncWrite + Unpin + Send>(&mut self, _: &StreamProtocol, io: &mut T, d: Vec<u8>) -> std::io::Result<()> {
        write(io, d).await
    }
}

#[derive(libp2p::swarm::NetworkBehaviour)]
pub struct Net {
    rr: request_response::Behaviour<Codec>,
    identify: libp2p::identify::Behaviour,
}

/// Démarre le Nœud ; `too_old` passe à `true` quand il n'accepte plus les
/// logiciels d'aujourd'hui. Rend son adresse, suffixée de `/p2p/<PeerId>`.
pub async fn start(
    seed: [u8; 32],
    noise: impl Fn(&libp2p::identity::Keypair) -> Result<libp2p::noise::Config, libp2p::noise::Error>,
    mut handler: Handler,
    too_old: Arc<AtomicBool>,
) -> Multiaddr {
    let net = s3m_protocol::network::current();
    let key = libp2p::identity::Keypair::ed25519_from_bytes(seed).unwrap();
    let me = key.public().to_peer_id();
    let mut sw = libp2p::SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(Default::default(), noise, libp2p::yamux::Config::default)
        .unwrap()
        .with_behaviour(|key| Net {
            rr: request_response::Behaviour::new(
                [(StreamProtocol::new(s3m_protocol::network::blocks_protocol(net)), ProtocolSupport::Full)],
                Default::default(),
            ),
            identify: libp2p::identify::Behaviour::new(libp2p::identify::Config::new(
                s3m_protocol::network::identify_protocol(net).into(),
                key.public(),
            )),
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(std::time::Duration::from_secs(60)))
        .build();
    sw.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
    let addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = sw.select_next_some().await {
            break address.with(libp2p::multiaddr::Protocol::P2p(me));
        }
    };
    tokio::spawn(async move {
        loop {
            let SwarmEvent::Behaviour(NetEvent::Rr(request_response::Event::Message {
                peer,
                message: request_response::Message::Request { request, channel, .. },
            })) = sw.select_next_some().await
            else {
                continue;
            };
            let r = match decode_request(&request) {
                Err(e) => Response::Failure(e),
                Ok(r) if too_old.load(Relaxed) && r.body != Body::NodeKeys => Response::Failure(Refusal::UpgradeRequired),
                Ok(r) => handler(&peer.to_bytes(), &me.to_bytes(), r),
            };
            let _ = sw.behaviour_mut().rr.send_response(channel, encode_response(&r));
        }
    });
    addr
}
