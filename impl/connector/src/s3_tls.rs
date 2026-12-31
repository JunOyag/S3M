//! Connexions d'autres machines à l'API S3 — id `protocols.api-s3`.
//! Réf. spec : docs/04-protocols/api-s3.md, § Accès distant. HTTPS seul
//! (TLS 1.3, échange de clés hybride X25519 + ML-KEM-768 si le client le
//! connaît), certificat signé par une autorité propre à cet appareil.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls;
use tokio_rustls::server::TlsStream;
use tokio_rustls::LazyConfigAcceptor;

const FILE: &str = "api-s3-tls.json";
/// Temps laissé à une machine pour établir la connexion chiffrée.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// Premier octet d'une connexion TLS.
const TLS_RECORD: u8 = 0x16;
const DAY: Duration = Duration::from_secs(86_400);
/// Fermeture d'une connexion : silence toléré, et durée totale.
const QUIET: Duration = Duration::from_secs(2);
const LINGER: Duration = Duration::from_secs(30);

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Serialize, Deserialize)]
struct Saved {
    certificat: String,
    clé: String,
}

/// Ouverture aux autres machines.
pub struct Remote {
    pub authority: Authority,
    /// Réseau local seulement : les adresses d'Internet sont refusées.
    pub local_only: bool,
    /// Adresse ou nom public, porté par le certificat : derrière une box,
    /// l'adresse jointe par le client n'est pas celle de cette machine.
    pub public: Option<String>,
}

/// `peer` est-il sur le réseau de `here`, l'adresse jointe de cette machine ?
/// Réseaux privés et lien local ; même /64 en IPv6 ; plage partagée
/// 100.64.0.0/10 seulement si elle a été jointe (VPN qui l'emploie).
pub fn nearby(here: IpAddr, peer: IpAddr) -> bool {
    let shared = |v: Ipv4Addr| v.octets()[0] == 100 && v.octets()[1] & 0xc0 == 64;
    let (here, peer) = (here.to_canonical(), peer.to_canonical());
    if here == peer || peer.is_loopback() {
        return true;
    }
    match (here, peer) {
        (IpAddr::V4(h), IpAddr::V4(p)) => p.is_private() || p.is_link_local() || shared(p) && shared(h),
        (IpAddr::V6(h), IpAddr::V6(p)) => {
            let s = p.segments();
            s[0] & 0xfe00 == 0xfc00 || s[0] & 0xffc0 == 0xfe80 || s[..4] == h.segments()[..4]
        }
        _ => false,
    }
}

/// Autorité de cet appareil : les logiciels distants ne font confiance qu'à
/// elle, et les adresses de la machine peuvent changer.
pub struct Authority {
    issuer: Issuer<'static, KeyPair>,
    pem: String,
}

fn authority_params() -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, "S3m API S3");
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.not_before = rcgen::date_time_ymd(2020, 1, 1);
    p.not_after = rcgen::date_time_ymd(2120, 1, 1);
    p
}

impl Authority {
    /// Lue sur l'appareil, ou créée au premier usage.
    pub fn open(dir: &Path) -> Result<Self, String> {
        let path = dir.join(FILE);
        let text = |e: &dyn std::fmt::Display| format!("certificat de l'API S3 : {e}");
        match std::fs::read(&path) {
            Ok(b) => {
                let s: Saved = serde_json::from_slice(&b).map_err(|e| text(&e))?;
                let key = KeyPair::from_pem(&s.clé).map_err(|e| text(&e))?;
                Ok(Authority { issuer: Issuer::new(authority_params(), key), pem: s.certificat })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| text(&e))?;
                let params = authority_params();
                let pem = params.self_signed(&key).map_err(|e| text(&e))?.pem().replace("\r\n", "\n");
                let s = Saved { certificat: pem.clone(), clé: key.serialize_pem() };
                s3m_protocol::vault::write_private(&path, &serde_json::to_vec_pretty(&s).expect("sérialisable")).map_err(|e| text(&e))?;
                Ok(Authority { issuer: Issuer::new(params, key), pem })
            }
            Err(e) => Err(text(&e)),
        }
    }

    /// Certificat public, à donner aux logiciels distants.
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// Réglages TLS d'une connexion : certificat au nom demandé par le
    /// client, à l'adresse de la machine qu'il a jointe, à l'adresse publique.
    fn config(&self, name: Option<&str>, ip: IpAddr, public: Option<&str>) -> Result<Arc<rustls::ServerConfig>, Error> {
        let mut p = CertificateParams::default();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, "S3m");
        p.subject_alt_names = vec![SanType::IpAddress(ip)];
        if let Some(n) = name {
            p.subject_alt_names.push(SanType::DnsName(n.try_into()?));
        }
        // Un nom public est déjà celui demandé par le client.
        p.subject_alt_names.extend(public.and_then(|a| a.parse().ok()).filter(|a| *a != ip).map(SanType::IpAddress));
        p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let now = rcgen::date_time_ymd(1970, 1, 1) + std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        p.not_before = now - DAY;
        p.not_after = now + DAY * 30;
        let leaf = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let chain = vec![p.signed_by(&leaf, &self.issuer)?.der().clone()];
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(leaf.serialize_der()).into();
        let mut c = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(c))
    }

    async fn accept(&self, s: TcpStream, public: Option<&str>) -> Result<TlsStream<TcpStream>, Error> {
        let ip = s.local_addr()?.ip().to_canonical();
        let hello = LazyConfigAcceptor::new(Default::default(), s).await?;
        let config = self.config(hello.client_hello().server_name(), ip, public)?;
        Ok(hello.into_stream(config).await?)
    }
}

/// Connexion acceptée.
pub enum Accepted {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

/// Reçoit une connexion : HTTP simple pour cet ordinateur seulement, HTTPS
/// pour tous. `None` : refusée.
pub async fn receive(remote: &Remote, mut s: TcpStream, peer: SocketAddr) -> Option<Accepted> {
    if remote.local_only && !nearby(s.local_addr().ok()?.ip(), peer.ip()) {
        return None;
    }
    let open = async {
        let mut first = [0u8];
        if s.peek(&mut first).await.ok()? == 0 {
            return None;
        }
        if first[0] == TLS_RECORD {
            return remote.authority.accept(s, remote.public.as_deref()).await.ok().map(|t| Accepted::Tls(Box::new(t)));
        }
        if peer.ip().to_canonical().is_loopback() {
            return Some(Accepted::Plain(s));
        }
        // Rien de ce que le client a envoyé n'est regardé.
        let text = "S3m: use https:// from another machine\n";
        let _ = s
            .write_all(format!("HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{text}", text.len()).as_bytes())
            .await;
        close(s).await;
        None
    };
    tokio::time::timeout(HANDSHAKE, open).await.ok()?
}

/// Ferme une connexion après la réponse. Fermer pendant que le client envoie
/// encore son fichier la romprait, et la réponse serait perdue avant d'être
/// lue : la suite est jetée jusqu'à ce qu'il ait fini, sans l'attendre plus
/// que `QUIET` en silence ni `LINGER` en tout.
pub(crate) async fn close<S: AsyncRead + AsyncWrite + Unpin>(mut s: S) {
    let rest = async {
        s.shutdown().await.ok()?;
        let mut waste = vec![0; 16 << 10];
        while tokio::time::timeout(QUIET, s.read(&mut waste)).await.ok()?.ok()? > 0 {}
        Some(())
    };
    let _ = tokio::time::timeout(LINGER, rest).await;
}

/// Écoute sur toutes les adresses de la machine, IPv4 et IPv6.
pub fn bind_all(port: u16) -> std::io::Result<Vec<TcpListener>> {
    use socket2::{Domain, Socket, Type};
    let v4 = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))?;
    let at = SocketAddr::from((Ipv6Addr::UNSPECIFIED, v4.local_addr()?.port()));
    // Machine sans IPv6 : IPv4 seul.
    let Ok(s) = Socket::new(Domain::IPV6, Type::STREAM, None) else { return Ok(vec![v4]) };
    s.set_only_v6(true)?;
    #[cfg(unix)]
    s.set_reuse_address(true)?;
    match s.bind(&at.into()).and_then(|()| s.listen(128)) {
        Ok(()) => Ok(vec![v4, s.into()]),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Err(e),
        Err(_) => Ok(vec![v4]),
    }
}
