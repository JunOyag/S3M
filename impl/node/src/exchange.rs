//! Protocole d'échange de blocs — id `protocols.echange-blocs`, partie
//! `node` : service (règles, état) et transport libp2p requête/réponse.
//! Réf. spec : docs/04-protocols/echange-blocs.md.
//!
//! - [`NodeService`] : traitement d'une requête, sans I/O. Côté Connecteur
//!   (blocs, racine, incidents, autorisations, délégations) et côté
//!   partenaire (dépôt de fragments avec reçu signé, challenges PoS,
//!   récupération, avis de suppression, lecture de secours).
//! - [`BlockServer`] : écoute `/s3m/blocks/1` et émet des requêtes
//!   vers d'autres Nœuds (identité libp2p dérivée de `priv_node`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, OutboundRequestId, ProtocolSupport};
use libp2p::swarm::SwarmEvent;
use libp2p::{identity, tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm};
use s3m_core::k_attach::{attachment_signer, derive_k_attach_as_node, ATTACHMENT_LEN, SALT_LEN};
use s3m_core::symmetric_suite::hash_sha256;
use s3m_protocol::dht::verify_migration_pointer;
use s3m_protocol::exchange::*;
use s3m_protocol::fb::dht as fbd;
use s3m_protocol::mfa::{self, MfaOperation};
use s3m_protocol::webauthn;
use std::net::IpAddr;
use tokio::sync::{mpsc, oneshot};

use crate::chunk_store::{ChunkStore, MemoryStore, Space, StoreError};
use crate::pos::challenge_response;
use crate::tombstones::{apply_received, PartnerLedger, TombstoneError, TombstoneNotice};

/// Utilisateur rattaché (`node.AttachedUser`), vu du service d'échange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAccount {
    /// Attachement : sel ‖ `kem_ciphertext` ; vide : ajouté par l'opérateur,
    /// en attente du premier contact (`protocols.partenariat-automatique#manuel`).
    pub salt: Vec<u8>,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    /// Racine courante du système de fichiers (`[0; 32]` : vide).
    pub root: Id,
}

/// Partenaire d'échange (`node.PartnerAccount`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PartnerState {
    pub ledger: PartnerLedger,
    /// Dernier échange (secondes Unix).
    pub last_seen: u64,
    /// Quota égal Q négocié (fragments) ; 0 : pas encore négocié
    /// (confiance initiale).
    pub quota: u64,
    /// Confiance de ce Nœud envers le partenaire (fragments) ; 0 : initiale.
    pub trust: u64,
    /// Début de la période de confiance en cours.
    pub trust_since: u64,
    /// Dernier contrôle de stockage réussi chez lui.
    pub proved_at: u64,
    /// Manquements dans la période en cours.
    pub failures: u32,
    /// Plus aucun nouveau placement chez lui avant cet instant.
    pub suspended_until: u64,
    /// Dernière négociation du quota.
    pub negotiated_at: u64,
    /// Début et dernière réponse de la maintenance qu'il déclare
    /// (`node.PartnerAccount#manquements`).
    pub maint_since: u64,
    pub maint_last: u64,
    /// Clé de signature hybride constatée au premier échange signé ; nulle :
    /// aucune encore (`agilite.signature-mldsa#identites`).
    pub signer: Id,
}

impl PartnerState {
    /// La clé hybride `signer` est-elle celle du partenaire ? La première
    /// constatée est retenue.
    pub fn recognizes(&mut self, signer: &Id) -> bool {
        if self.signer == [0; 32] {
            self.signer = *signer;
        }
        self.signer == *signer
    }
}

/// Suit un avis de changement de clé d'un partenaire
/// (`agilite.migration-vehicule#avis`) : seule la clé retenue change, le
/// compte reste. Sans clé retenue, l'avis n'apporte rien.
pub fn follow_key_upgrade(
    st: &mut PartnerState,
    partner: &Id,
    list: &[s3m_protocol::key_upgrade::SignedKeyUpgrade],
    transition: Option<&s3m_protocol::key_upgrade::Transition>,
    now: u64,
) -> bool {
    match s3m_protocol::key_upgrade::successor(list, partner, &st.signer, transition, now) {
        Some(new) if st.signer != [0; 32] => {
            st.signer = new;
            true
        }
        _ => false,
    }
}

/// Durée maximale d'une maintenance déclarée par un partenaire (s).
pub const MAINTENANCE_MAX_S: u64 = 86_400;
/// Une maintenance au plus par cette période (s).
pub const MAINTENANCE_PERIOD_S: u64 = 7 * 86_400;
/// Purge des fragments des partenaires silencieux
/// (`protocols.echange-blocs`, conservation) : une fois par jour.
pub const SILENT_PURGE_PERIOD_S: u64 = 86_400;
/// Contrôle de la base du stockage : une fois par jour.
pub const STORE_CHECK_PERIOD_S: u64 = 86_400;
/// Sans réponse « en maintenance » depuis ce délai, l'épisode est clos (s).
const MAINTENANCE_GAP_S: u64 = 3_600;

/// Conservation par défaut de l'historique des versions (jours).
pub const HISTORY_DAYS: u64 = 30;

/// Taille d'un fragment (octets).
pub const FRAGMENT_BYTES: u64 = 65_536;
/// Manquements dans une période qui font passer un partenaire en retrait.
pub const MAX_FAILURES: u32 = 3;

/// Politique de rattachement automatique (`protocols.partenariat-automatique`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AttachPolicy {
    pub enabled: bool,
    /// Quota attribué à chaque Utilisateur rattaché automatiquement.
    pub quota_bytes: u64,
    pub max_users: usize,
    /// Somme maximale des quotas attribués automatiquement.
    pub budget_bytes: u64,
    /// Durée d'inactivité avant suppression (jours) ; 0 : éternel
    /// (`protocols.partenariat-automatique#inactivite`).
    #[serde(default = "default_inactivity_days")]
    pub inactivity_days: u64,
}

fn default_inactivity_days() -> u64 {
    crate::inactivity::DEFAULT_DAYS
}

impl Default for AttachPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            quota_bytes: 10 << 30,
            max_users: 10,
            budget_bytes: 100 << 30,
            inactivity_days: crate::inactivity::DEFAULT_DAYS,
        }
    }
}

/// Politique des partenariats : échange sur l'offre
/// (`node.PartnerAccount#equilibre`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PartnerPolicy {
    pub accept: bool,
    pub max_partners: usize,
    /// Espace offert aux partenaires (octets) ; recalculé par le Nœud tant
    /// que `offer_auto` (`node.PartnerAccount#dimensionnement`).
    pub offer_bytes: u64,
    /// Espace offert calculé : coef × données des utilisateurs, plafonné à
    /// coef / (1 + coef) de la capacité des volumes.
    pub offer_auto: bool,
    /// Confiance initiale envers un partenaire (fragments).
    pub trust_initial_blocks: u64,
    /// Période de confiance (secondes).
    pub trust_period_s: u64,
    /// Remplissage de l'espace promis (preuve d'espace).
    pub filler: bool,
    /// Partenaires au plus par sous-réseau /24 ou /48 ; 0 : désactivé.
    pub subnet_limit: usize,
}

impl Default for PartnerPolicy {
    fn default() -> Self {
        Self {
            accept: true,
            max_partners: 32,
            offer_bytes: 10 << 30,
            offer_auto: true,
            trust_initial_blocks: 256,
            trust_period_s: 7 * 86_400,
            filler: true,
            subnet_limit: 2,
        }
    }
}

impl PartnerPolicy {
    /// Quota que ce Nœud peut promettre à chaque partenaire (fragments).
    pub fn per_partner(&self) -> u64 {
        self.offer_bytes / FRAGMENT_BYTES / self.max_partners.max(1) as u64
    }

    /// Confiance effective envers un partenaire.
    pub fn trust_of(&self, st: &PartnerState) -> u64 {
        if st.trust == 0 {
            self.trust_initial_blocks
        } else {
            st.trust
        }
    }

    /// Ce que ce Nœud promet à un partenaire : `min(q, T)`.
    pub fn promise(&self, st: &PartnerState) -> u64 {
        self.per_partner().min(self.trust_of(st))
    }

    /// Quota en vigueur avec un partenaire (confiance initiale tant qu'il
    /// n'est pas négocié).
    pub fn limit(&self, st: &PartnerState) -> u64 {
        if st.quota == 0 {
            self.per_partner().min(self.trust_initial_blocks)
        } else {
            st.quota
        }
    }
}

/// Sous-réseau d'une adresse IP : /24 (IPv4) ou /48 (IPv6).
pub fn subnet(ip: &str) -> Option<String> {
    match ip.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(v) => {
            let o = v.octets();
            Some(format!("{}.{}.{}", o[0], o[1], o[2]))
        }
        std::net::IpAddr::V6(v) => {
            let s = v.segments();
            Some(format!("{:x}:{:x}:{:x}", s[0], s[1], s[2]))
        }
    }
}

/// Sous-réseaux des adresses directes d'un Nœud, IPv4 et IPv6, sans doublon.
pub fn subnets_of(addrs: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in addrs.iter().filter_map(|a| subnet(&crate::partnering::ip_of(a)?)) {
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

/// Vérificateur VDF synchrone (vrai si la preuve est valide).
pub type VdfCheck =
    std::sync::Arc<dyn Fn(&[u8; 33], &s3m_core::vdf::VdfProof) -> bool + Send + Sync>;

/// État et règles du service d'échange d'un Nœud.
/// `(partenaire demandeur, hashes)` → pour chacun, placé chez lui et
/// toujours tenu pour sien ? `None` : réessayer plus tard.
/// Pays d'une adresse IP.
pub type Locate = std::sync::Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

pub type PlacementCheck = std::sync::Arc<dyn Fn(&Id, &[Id]) -> Option<Vec<bool>> + Send + Sync>;

/// Taille maximale d'une `OwnershipQuery` (hashes).
pub const MAX_OWNERSHIP_HASHES: usize = 1024;

/// Bits `owned` d'une `OwnershipAnswer` (bit `i % 8` de l'octet `i / 8`).
pub fn pack_bits(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, b) in bits.iter().enumerate() {
        if *b {
            out[i / 8] |= 1 << (i % 8);
        }
    }
    out
}

/// Inverse de [`pack_bits`] pour `n` hashes.
pub fn unpack_bits(bytes: &[u8], n: usize) -> Vec<bool> {
    (0..n)
        .map(|i| bytes.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0))
        .collect()
}

/// Sel seul d'un attachement `sel ‖ kem_ciphertext` : ce que le Nœud rend aux
/// appareils, qui recalculent le reste.
fn salt_only(attachment: &[u8]) -> Vec<u8> {
    attachment[..attachment.len().min(SALT_LEN)].to_vec()
}

pub struct NodeService {
    priv_node: [u8; 32],
    node_id: Id,
    /// Réponse à `NodeKeys`, signée une fois.
    node_keys: Response,
    /// Anciens `node_id` couverts par les autorisations émises (migration).
    pub previous_node_ids: Vec<Id>,
    pub users: HashMap<Id, UserAccount>,
    /// Blocs de données des Utilisateurs et fragments des partenaires.
    pub store: Box<dyn ChunkStore>,
    pub partners: HashMap<Id, PartnerState>,
    /// Pointeurs de migration valides lus dans la DHT : ancien → nouveau.
    pub successors: HashMap<Id, Id>,
    pub incidents: Vec<Id>,
    /// Instants des altérations constatées (scrubbing, rapports des
    /// Connecteurs) : une série déclenche la maintenance
    /// (`securite.integrite-autoreparation#alteration-massive`).
    pub corruption_events: Vec<u64>,
    /// Délégations reçues (lecture chez les partenaires de l'ancien Nœud).
    pub delegations: Vec<Delegation>,
    /// Blocs reçus à disperser : `(pub_user, hash)` (moteur de dispersion).
    pub dispersal_queue: Vec<(Id, Id)>,
    /// Après restauration, la racine courante de ces Utilisateurs est
    /// inconnue : leur prochaine validation est adoptée telle quelle.
    pub adopt_next_root: std::collections::HashSet<Id>,
    /// Descripteur scellé de la racine courante de chaque Utilisateur, gardé
    /// sans pouvoir le lire (`crypto.k-self#k-root`).
    pub root_seals: HashMap<Id, Vec<u8>>,
    /// Dernière requête d'un Connecteur de chaque Utilisateur.
    pub last_active: HashMap<Id, u64>,
    /// Versions passées de la racine, la plus récente en dernier
    /// (`protocols.historique-versions`).
    pub root_history: HashMap<Id, Vec<s3m_protocol::exchange::RootVersion>>,
    /// Instant de validation de la racine courante.
    pub root_since: HashMap<Id, u64>,
    /// `PeerId` de l'appareil qui a validé la racine courante
    /// (`protocols.historique-versions#blocage`).
    pub root_by: HashMap<Id, Vec<u8>>,
    /// Blocage après une modification massive, par Utilisateur.
    pub space_guards: HashMap<Id, crate::space_guard::Guard>,
    /// Conservation de l'historique (s) ; 0 : aucun.
    pub history_retention_s: u64,
    /// Journal des validations de racine, écrit avant chaque réponse
    /// (`root_log`) ; aucun dans les tests en mémoire.
    pub root_log: Option<crate::root_log::RootLog>,
    /// Blocs reçus pas encore dispersés, par Utilisateur (recopiés par le
    /// moteur de dispersion à chaque cycle).
    pub undispersed: HashMap<Id, std::collections::HashSet<Id>>,
    /// Identités révoquées après rotation : plus jamais rattachées
    /// (`securite.incidents-compromissions#rotation-user`).
    pub revoked_users: std::collections::HashSet<Id>,
    /// Rotations d'identité, par ancienne identité : enveloppes des autres
    /// appareils (`securite.incidents-compromissions#autres-appareils`).
    pub rotations: HashMap<Id, crate::rotation::Rotated>,
    /// Rotations à reporter dans l'état de dispersion : `(ancienne, nouvelle)`.
    pub renamed_users: Vec<(Id, Id)>,
    /// 2FA des Utilisateurs et opérations différées
    /// (`securite.incidents-compromissions#2fa`).
    pub twofa: HashMap<Id, crate::user2fa::TwoFa>,
    /// MFA perdu avec les secrets locaux et pas encore relu : opérations
    /// protégées refusées (`deploiement.configuration-noeud#disque`).
    pub twofa_unknown: std::collections::HashSet<Id>,
    pub pending_ops: HashMap<Id, Vec<crate::user2fa::Pending>>,
    /// Défis des clés de sécurité en cours (`securite.mfa#verification`).
    pub mfa_challenges: crate::mfa::Challenges,
    /// Appareils (`PeerId` du Connecteur) déjà vus par Utilisateur, avec
    /// leur première connexion : un nouveau est signalé aux autres (U4).
    pub devices: HashMap<Id, Vec<(String, u64)>>,
    /// Dernière connexion de chaque appareil : `PeerId hex → (instant, IP)`
    /// (IP vide si `record_user_ips` est désactivé).
    pub device_seen: HashMap<Id, HashMap<String, (u64, String)>>,
    /// Pays d'une adresse IP (carte de géolocalisation du dashboard).
    pub locate: Option<Locate>,
    /// Saut d'horloge : suppressions liées au temps gelées
    /// (`deploiement.packaging#horloge`).
    pub clock_freeze: Option<crate::clock_guard::Freeze>,
    /// Dernière purge des partenaires silencieux (0 : jamais), gardée dans
    /// l'état pour rester due après un redémarrage.
    pub last_silent_purge: u64,
    /// Dernier contrôle quotidien de la base (0 : jamais), gardé de même.
    pub last_store_check: u64,
    /// Durée d'inactivité fixée par l'opérateur pour un Utilisateur (jours,
    /// 0 : éternel) ; absente : celle de la politique.
    pub inactivity_days: HashMap<Id, u64>,
    pub attach_policy: AttachPolicy,
    pub partner_policy: PartnerPolicy,
    /// Vérification des preuves VDF (rattachement et partenariat
    /// automatiques) ; `None` : ces demandes sont refusées.
    pub vdf: Option<VdfCheck>,
    /// Fragments placés par ce Nœud chez un partenaire
    /// (`protocols.gestion-volumes` § OwnershipQuery) : `None` si
    /// l'information est momentanément indisponible.
    pub placements: Option<PlacementCheck>,
    /// Miroir de la liste noire (`upkeep`), pour refuser les propositions.
    pub blacklisted: std::collections::HashSet<Id>,
    /// Utilisateurs rattachés automatiquement.
    pub auto_attached: std::collections::HashSet<Id>,
    /// Identités VDF déjà utilisées pour un rattachement automatique.
    pub used_attach_identities: std::collections::HashSet<Id>,
    /// Partenariats acceptés à traiter par le démon : `(node_id, adresses)`.
    pub new_partners: Vec<(Id, Vec<String>)>,
    /// Fragments de parité du dernier stripe restés sans partenaire : la
    /// recherche de partenaires relève sa cible d'autant.
    pub missing_partners: usize,
    /// Capacité des volumes actifs (octets ; 0 : inconnue, aucun plafond).
    pub capacity_bytes: u64,
    /// Partages retirés par leur propriétaire (`protocols.partage`).
    pub revoked_shares: HashMap<Id, std::collections::HashSet<Id>>,
    /// Sous-réseau de chaque partenaire (diversité des adresses).
    pub subnets: HashMap<Id, Vec<String>>,
    /// Sous-réseau d'où un partenaire a demandé son accord, constaté et non
    /// déclaré.
    pub seen_subnets: HashMap<Id, String>,
    /// Adresse TCP directe de chaque partenaire inscrite au catalogue de
    /// dispersion : IPv4 s'il en a une, sinon IPv6.
    pub catalog_addrs: HashMap<Id, (String, u16)>,
    /// Partenaires qui refusent un vrai fragment à quota atteint : du
    /// remplissage y sera libéré.
    pub need_room: std::collections::HashSet<Id>,
    /// Stripes dispersés depuis le début du cycle en cours (avancement
    /// affiché par le dashboard).
    pub cycle_stripes: usize,
    /// Maintenance après la perte d'un volume : dépôts des partenaires
    /// refusés, fragments perdus signalés `Maintenance`
    /// (`securite.integrite-autoreparation#maintenance`).
    pub maintenance: bool,
    /// Utilisateurs dont la copie locale est en cours de restauration :
    /// hors des cycles de dispersion (`deploiement.disaster-recovery`).
    pub restoring: std::collections::HashSet<Id>,
    /// Avancement de la reconstruction de chaque Utilisateur (affichage).
    pub rebuild: HashMap<Id, crate::recovery::Rebuild>,
    /// Demandes de rattachement à vérifier pour une reprise : `(utilisateur,
    /// sel)` dont la preuve est valide (`deploiement.disaster-recovery`
    /// § Reprise à la reconnexion).
    pub reclaim: Vec<Reclaim>,
    /// Adresse du pair dont la requête est en cours, si elle est connue.
    pub caller_ip: Option<IpAddr>,
    /// Blocs libérés par leur Utilisateur, encore sur disque :
    /// `utilisateur → (hash → instant de libération)`
    /// (`protocols.echange-blocs` § Libération).
    pub released: HashMap<Id, std::collections::BTreeMap<Id, u64>>,
    /// Débit servi par partage : `(minute, blocs)`.
    share_rate: HashMap<Id, (u64, u32)>,
    /// Délégations et annulations de migration acceptées par Utilisateur.
    daily: Daily,
    /// Dernière adresse IP vue par Utilisateur (carte du dashboard).
    pub last_user_ip: HashMap<Id, String>,
    pub record_user_ips: bool,
    /// Réserve de secours pour tiers en détresse (`protocols.espace-secours`).
    pub emergency: crate::emergency::EmergencyReserve,
    /// Canal Nœud ↔ Utilisateurs (`protocols.canal-noeud`).
    pub channel: crate::channel::Channel,
    /// Nom publié du Nœud et étiquettes locales des Utilisateurs
    /// (`deploiement.pseudos`).
    pub name: Option<String>,
    pub user_labels: HashMap<Id, String>,
    /// Noms lus dans les entrées Node des partenaires.
    pub partner_names: HashMap<Id, String>,
    /// Migrations sortantes (gel, départs) et entrantes
    /// (`protocols.migration-noeud`).
    pub migrations: crate::migration::MigrationBook,
    /// Rotations du sel d'attachement (`securite.rotation-attachement`).
    pub salts: crate::salt_rotation::SaltBook,
    /// Mesures de flux et d'espace (`protocols.mesures-flux`), sous leur
    /// propre verrou (pris après celui du service, jamais avant).
    pub usage: std::sync::Arc<std::sync::Mutex<crate::usage::UsageBook>>,
    /// Identités VDF déjà vérifiées pour un dépôt d'urgence.
    emergency_verified: std::collections::HashSet<Id>,
    /// Preuves VDF fausses reçues.
    false_proofs: crate::vdf_guard::Failures,
    limiter: RescueLimiter,
}

/// Demande de reprise à vérifier (`deploiement.disaster-recovery#reprise`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reclaim {
    pub user: Id,
    pub salt: Vec<u8>,
    /// Identité VDF vérifiée du demandeur ; une seule demande par identité.
    pub identity: Option<Id>,
}

/// Demandes de reprise en attente au plus.
pub const MAX_RECLAIM: usize = 64;

/// Actes gardés en mémoire par le Nœud pour un Utilisateur, par jour.
#[derive(Default)]
struct Daily(HashMap<Id, std::collections::VecDeque<u64>>);

/// Actes de [`Daily`] par Utilisateur et par jour.
pub const DAILY_ACTS: usize = 32;

impl Daily {
    fn allow(&mut self, u: &Id, now: u64) -> bool {
        self.0.retain(|_, q| {
            q.retain(|t| now < t.saturating_add(86_400));
            !q.is_empty()
        });
        let q = self.0.entry(*u).or_default();
        if q.len() >= DAILY_ACTS {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// Versions gardées par espace (`protocols.historique-versions`).
pub const MAX_ROOT_VERSIONS: usize = 20_000;
/// Opérations différées en attente par Utilisateur.
pub const MAX_PENDING_OPS: usize = 8;
/// Longueur d'une adresse d'ancien Nœud.
const MAX_ADDR: usize = 256;

fn store_refusal(e: StoreError) -> Refusal {
    match e {
        StoreError::BadSize => Refusal::Malformed,
        StoreError::Conflict => Refusal::Unauthorized,
        StoreError::Storage(_) => Refusal::QuotaExceeded,
    }
}

fn mfa_scope(from: &[u8], user: &Id, op: MfaOperation, binding: [u8; 32]) -> crate::mfa::Scope {
    crate::mfa::Scope { peer: from.to_vec(), user: user.to_vec(), operation: op.name().into(), binding, context: Vec::new() }
}

fn id32(v: &[u8]) -> Result<Id, Refusal> {
    v.try_into().map_err(|_| Refusal::Malformed)
}

/// Partages retirés gardés par Utilisateur.
const MAX_REVOKED_SHARES: usize = 10_000;

impl NodeService {
    /// Service en mémoire (tests).
    pub fn new(priv_node: [u8; 32]) -> Self {
        Self::with_store(priv_node, Box::<MemoryStore>::default())
    }

    pub fn with_store(priv_node: [u8; 32], store: Box<dyn ChunkStore>) -> Self {
        let node_id = ed25519_dalek::SigningKey::from_bytes(&priv_node)
            .verifying_key()
            .to_bytes();
        Self {
            priv_node,
            node_id,
            node_keys: s3m_protocol::exchange::signed_node_keys(&priv_node).expect("clé ML-KEM dérivable"),
            previous_node_ids: Vec::new(),
            users: HashMap::new(),
            store,
            partners: HashMap::new(),
            successors: HashMap::new(),
            incidents: Vec::new(),
            corruption_events: Vec::new(),
            delegations: Vec::new(),
            dispersal_queue: Vec::new(),
            adopt_next_root: Default::default(),
            root_seals: Default::default(),
            last_active: Default::default(),
            root_history: Default::default(),
            root_since: Default::default(),
            root_by: Default::default(),
            space_guards: Default::default(),
            history_retention_s: HISTORY_DAYS * 86_400,
            root_log: None,
            undispersed: Default::default(),
            revoked_users: Default::default(),
            rotations: Default::default(),
            renamed_users: Vec::new(),
            twofa: Default::default(),
            mfa_challenges: Default::default(),
            twofa_unknown: Default::default(),
            pending_ops: Default::default(),
            devices: Default::default(),
            device_seen: Default::default(),
            locate: None,
            clock_freeze: None,
            last_silent_purge: 0,
            last_store_check: 0,
            inactivity_days: Default::default(),
            attach_policy: AttachPolicy::default(),
            partner_policy: PartnerPolicy::default(),
            vdf: None,
            placements: None,
            blacklisted: Default::default(),
            auto_attached: Default::default(),
            used_attach_identities: Default::default(),
            new_partners: Vec::new(),
            last_user_ip: HashMap::new(),
            record_user_ips: true,
            emergency: Default::default(),
            channel: Default::default(),
            name: None,
            user_labels: HashMap::new(),
            partner_names: HashMap::new(),
            emergency_verified: Default::default(),
            missing_partners: 0,
            capacity_bytes: 0,
            revoked_shares: Default::default(),
            subnets: HashMap::new(),
            seen_subnets: HashMap::new(),
            catalog_addrs: HashMap::new(),
            need_room: Default::default(),
            cycle_stripes: 0,
            maintenance: false,
            restoring: Default::default(),
            rebuild: Default::default(),
            reclaim: Default::default(),
            caller_ip: None,
            released: HashMap::new(),
            share_rate: HashMap::new(),
            daily: Daily::default(),
            migrations: Default::default(),
            salts: Default::default(),
            usage: Default::default(),
            false_proofs: Default::default(),
            limiter: RescueLimiter::default(),
        }
    }

    /// Pays d'une adresse IP, vide si inconnu.
    pub fn country_of(&self, ip: &str) -> String {
        self.locate
            .as_ref()
            .filter(|_| !ip.is_empty())
            .and_then(|f| f(ip))
            .unwrap_or_default()
    }

    /// Rôle de ce Nœud dans une migration de `u`.
    pub fn migration_role(&self, u: &Id) -> s3m_protocol::exchange::MigrationRole {
        use s3m_protocol::exchange::MigrationRole;
        let k = hex::encode(u);
        if self.migrations.incoming.contains_key(&k) {
            MigrationRole::MovingIn
        } else if self.migrations.frozen.contains_key(&k) {
            MigrationRole::MovingOut
        } else {
            MigrationRole::None
        }
    }

    /// `UsageReport` de `u` pour l'appareil `from`
    /// (`protocols.mesures-flux#getusage`) ; servi aussi en maintenance.
    pub fn usage_report(
        &mut self,
        u: &Id,
        from: &[u8],
        subject: s3m_protocol::exchange::UsageSubject,
        latency_ms: u32,
        now: u64,
    ) -> Result<s3m_protocol::exchange::UsageReport, Refusal> {
        use crate::usage::{blocks, BLOCK_BYTES};
        let acc = self.users.get(u).ok_or(Refusal::NotFound)?;
        let device_ip = self
            .device_seen
            .get(u)
            .and_then(|m| m.get(&hex::encode(from)))
            .map(|e| e.1.clone())
            .unwrap_or_default();
        let base = s3m_protocol::exchange::UsageReport {
            maintenance: self.maintenance,
            migration: self.migration_role(u),
            device_country: self.country_of(&device_ip),
            device_ip,
            used_blocks: blocks(acc.used_bytes),
            quota_blocks: acc.quota_bytes / BLOCK_BYTES,
            undispersed_blocks: self.undispersed.get(u).map_or(0, |v| v.len() as u64),
            ..Default::default()
        };
        let locate = |ip: &str| self.country_of(ip);
        let mut book = self.usage.lock().unwrap();
        book.device_latency(u, from, now, latency_ms);
        book.report(u, subject, now, base, &self.partner_names, &locate)
    }

    pub fn node_id(&self) -> Id {
        self.node_id
    }

    /// Réservé système (index, sauvegarde du Nœud, journal) : 2 % de la
    /// capacité, 1 Gio au moins.
    pub fn system_reserve(&self) -> u64 {
        (self.capacity_bytes / 50).max(1 << 30).min(self.capacity_bytes)
    }

    /// Espace de secours promis aux utilisateurs en détresse : taux × volume
    /// total (`protocols.espace-secours#dimensionnement`).
    pub fn emergency_reserve(&self) -> u64 {
        self.emergency.reserved_bytes
    }

    /// Place encore libre sur les volumes actifs ; sans stockage physique
    /// (tests), illimitée.
    pub fn free_volume_bytes(&mut self) -> u64 {
        match self.store.physical() {
            Some(p) => p
                .volume_usage()
                .iter()
                .filter(|u| !u.draining)
                .map(|u| u.max_capacity_bytes.saturating_sub(u.used_bytes))
                .sum(),
            None => u64::MAX,
        }
    }

    /// Part des utilisateurs : 1 / (1 + coef) de ce qui reste après le
    /// secours et le système (`node.PartnerAccount#dimensionnement`) ;
    /// `None` : capacité inconnue.
    pub fn users_cap(&self) -> Option<u64> {
        (self.capacity_bytes > 0).then(|| {
            self.capacity_bytes.saturating_sub(self.emergency_reserve() + self.system_reserve())
                / (1 + crate::dispersal_engine::COEF as u64)
        })
    }

    /// Quota à disposition des partenaires : capacité − quotas des
    /// utilisateurs − secours − système.
    pub fn partners_room(&self) -> u64 {
        self.capacity_bytes
            .saturating_sub(self.quotas_total(None) + self.emergency_reserve() + self.system_reserve())
    }

    /// Rattachement automatique ouvert, avec de la place pour un utilisateur
    /// de plus (nombre maxi, budget, part des utilisateurs des volumes).
    pub fn accepting_users(&self) -> bool {
        let p = self.attach_policy;
        let used: u64 = self
            .auto_attached
            .iter()
            .filter_map(|u| self.users.get(u))
            .map(|u| u.quota_bytes)
            .sum();
        p.enabled
            && self.auto_attached.len() < p.max_users
            && used + p.quota_bytes <= p.budget_bytes
            && self.user_room(None).is_none_or(|r| p.quota_bytes <= r)
    }

    /// Quotas accordés, hors `except`.
    pub fn quotas_total(&self, except: Option<&Id>) -> u64 {
        self.users.iter().filter(|(i, _)| Some(*i) != except).map(|(_, u)| u.quota_bytes).sum()
    }

    /// Place encore attribuable aux quotas (hors `except`) ; `None` : sans plafond.
    pub fn user_room(&self, except: Option<&Id>) -> Option<u64> {
        self.users_cap().map(|c| c.saturating_sub(self.quotas_total(except)))
    }

    /// Espace offert calculé (`offer_auto`) : le quota à disposition des
    /// partenaires ; capacité inconnue : coef × max(quotas, utilisé), 10 Gio
    /// au moins.
    pub fn refresh_offer(&mut self) {
        if !self.partner_policy.offer_auto {
            return;
        }
        let coef = crate::dispersal_engine::COEF as u64;
        self.partner_policy.offer_bytes = if self.capacity_bytes > 0 {
            self.partners_room()
        } else {
            let used: u64 = self.users.values().map(|u| u.used_bytes).sum();
            (coef * self.quotas_total(None).max(used)).max(10 << 30)
        };
    }

    /// Graine `priv_node` (signatures du moteur de dispersion).
    pub fn priv_node(&self) -> [u8; 32] {
        self.priv_node
    }

    /// Traite une requête. `from` / `local` : octets des `PeerId` de la
    /// connexion ; `from_node` : `pub_node` du demandeur s'il est un Nœud.
    /// Fragment lu sous autorisation de secours (`FetchFragment` du chemin
    /// de secours, `Challenge` de l'audit) : identifiant contrôlé avant tout
    /// accès disque, débit borné, propriétaire couvert par l'autorisation.
    fn rescue_fragment(
        &mut self,
        cred: Option<&Credential>,
        from: &[u8],
        from_node: Option<&Id>,
        local: &[u8],
        hash: &[u8],
        now: u64,
    ) -> Result<Vec<u8>, Refusal> {
        let grant = authorize_rescue(cred, from, from_node, local, now)?;
        let known = self.partners.get_mut(&grant.issuer_node_id);
        if known.is_some_and(|st| !st.recognizes(&grant.issuer_signer)) {
            return Err(Refusal::Unauthorized);
        }
        if !self.limiter.allow(&grant.grant_pub, now) {
            return Err(Refusal::RateLimited);
        }
        let (owner, data) = self
            .store
            .get(Space::Fragment, &id32(hash)?)
            .ok_or(self.missing())?;
        let successors = &self.successors;
        if !covers(&grant, &owner, &|o| successors.get(o).copied()) {
            return Err(Refusal::Unauthorized);
        }
        Ok(data)
    }

    pub fn handle(
        &mut self,
        from: &[u8],
        from_node: Option<Id>,
        local: &[u8],
        req: Request,
        now: u64,
    ) -> Response {
        let user = match &req.credential {
            Some(Credential::User { user_id, .. }) => id32(user_id).ok(),
            _ => None,
        };
        // Utilisateur parti vers un autre Nœud : l'avis, à ses seuls appareils
        // (`protocols.echange-blocs#migration`) ; un nouveau rattachement
        // reste possible.
        if let (Some(u), false) = (user, matches!(req.body, Body::Attach { .. })) {
            if let Some(d) = self.migrations.departed.get(&hex::encode(u)) {
                let Some(Credential::User { proof, .. }) = &req.credential else {
                    return Response::Failure(Refusal::Unauthorized);
                };
                let salt = hex::decode(&d.salt).unwrap_or_default();
                let ok = derive_k_attach_as_node(&self.priv_node, &u, &salt)
                    .is_ok_and(|k| verify_connector_proof(&k, from, local, proof));
                return if ok {
                    Response::Migrated {
                        notice: hex::decode(&d.notice).unwrap_or_default(),
                    }
                } else {
                    Response::Failure(Refusal::Unauthorized)
                };
            }
        }
        let cred = req.credential.clone();
        let r = self.dispatch(from, from_node, local, req, now);
        // Preuve sous l'ancien sel, pendant la transition : le sel courant
        // (`securite.rotation-attachement#transition`).
        if let (Err(Refusal::Unauthorized), Some(u), Some(Credential::User { proof, .. })) = (&r, user, &cred) {
            if let (Some(old), Some(acc)) = (self.salts.previous_salt(&hex::encode(u), now), self.users.get(&u)) {
                let ok = derive_k_attach_as_node(&self.priv_node, &u, &old)
                    .is_ok_and(|k| verify_connector_proof(&k, from, local, proof));
                if ok {
                    return Response::SaltRotated { new_salt: salt_only(&acc.salt) };
                }
            }
        }
        // Activité de l'Utilisateur (`protocols.partenariat-automatique#inactivite`).
        if let Some(u) = user {
            if !matches!(r, Err(Refusal::Unauthorized)) && self.users.contains_key(&u) {
                self.last_active.insert(u, now);
                self.note_device(u, from, now);
            }
        }
        r.unwrap_or_else(Response::Failure)
    }

    /// Appareil de `u` : un nouveau (après le premier) est annoncé à tous
    /// ses appareils (`securite.incidents-compromissions#nouvel-appareil`).
    /// Adresse IP de la dernière connexion d'un appareil.
    pub fn note_device_ip(&mut self, u: &Id, from: &[u8], ip: &str) {
        if let Some(e) = self.device_seen.get_mut(u).and_then(|m| m.get_mut(&hex::encode(from))) {
            e.1 = ip.to_string();
        }
    }

    fn note_device(&mut self, u: Id, from: &[u8], now: u64) {
        const MAX: usize = 32;
        let peer = hex::encode(from);
        {
            let seen = self.device_seen.entry(u).or_default();
            let ip = seen.get(&peer).map(|e| e.1.clone()).unwrap_or_default();
            seen.insert(peer.clone(), (now, ip));
            if seen.len() > MAX {
                if let Some(old) = seen.iter().min_by_key(|(_, e)| e.0).map(|(k, _)| k.clone()) {
                    seen.remove(&old);
                }
            }
        }
        let list = self.devices.entry(u).or_default();
        if list.iter().any(|(p, _)| *p == peer) {
            return;
        }
        let first = list.is_empty();
        list.push((peer, now));
        if list.len() > MAX {
            list.remove(0);
        }
        if first {
            return;
        }
        let tag = s3m_protocol::pseudo::fingerprint(from);
        let text = format!(
            "Sécurité : un nouvel appareil s'est connecté à votre compte (appareil {tag}). Si ce n'est pas vous, quelqu'un utilise votre phrase de récupération : activez le 2FA et changez d'identité (page « Mon compte »)."
        );
        let priv_node = self.priv_node();
        let _ = self.channel.post_info_to(&priv_node, &u, &text, now);
    }

    /// Lecteur d'un partage : autorisation signée par un Utilisateur de ce
    /// Nœud, pour ce Nœud, non expirée, non retirée, débit limité. Rend le
    /// propriétaire (`protocols.partage#lecture`).
    fn share_reader(&mut self, cred: Option<&Credential>, now: u64) -> Result<Id, Refusal> {
        let Some(Credential::Share { grant, signature }) = cred else {
            return Err(Refusal::Unauthorized);
        };
        let (g, signer) = s3m_protocol::share::verify_grant(grant, signature)
            .map_err(|_| Refusal::Unauthorized)?;
        if g.node_id != self.node_id()
            || self.signer_of(&g.owner_user_id) != Some(signer)
            || (g.expires_at != 0 && now >= g.expires_at)
            || self.revoked_shares.get(&g.owner_user_id).is_some_and(|r| r.contains(&g.share_id))
        {
            return Err(Refusal::Unauthorized);
        }
        let minute = now / 60;
        if self.share_rate.len() >= 1024 {
            self.share_rate.retain(|_, r| r.0 == minute);
        }
        let r = self.share_rate.entry(g.share_id).or_insert((minute, 0));
        if r.0 != minute {
            *r = (minute, 0);
        }
        if r.1 >= s3m_protocol::share::BLOCKS_PER_MINUTE {
            return Err(Refusal::RateLimited);
        }
        r.1 += 1;
        Ok(g.owner_user_id)
    }

    /// Avis de migration du propriétaire d'un partage, au destinataire qui
    /// vérifie un changement de Nœud (`protocols.partage#changement-noeud`) :
    /// ce Nœud atteste ainsi que l'avis lui a été remis.
    fn share_owner_notice(&mut self, from: &[u8], grant: &[u8], signature: &[u8], now: u64) -> Result<Response, Refusal> {
        let (g, _) = s3m_protocol::share::verify_grant(grant, signature).map_err(|_| Refusal::Unauthorized)?;
        if !self.limiter.allow(&requester_key(from), now) {
            return Err(Refusal::RateLimited);
        }
        let (owner, _) = self.current_identity(&g.owner_user_id);
        let departed = self.migrations.departed.get(&hex::encode(owner)).and_then(|d| hex::decode(&d.notice).ok());
        let notice = departed.or_else(|| self.migrations.frozen_notice(&owner)).ok_or(Refusal::NotFound)?;
        Ok(Response::Migrated { notice })
    }

    /// Nouveau Nœud lisant chez l'ancien sous l'autorisation de
    /// l'Utilisateur : vérifications avant tout accès disque, débit borné
    /// par `migration_id` (`protocols.echange-blocs#migration`).
    fn migration_reader(&mut self, cred: Option<&Credential>, from_node: Option<Id>, now: u64) -> Result<Id, Refusal> {
        let Some(Credential::Migration(g)) = cred else {
            return Err(Refusal::Unauthorized);
        };
        let requester = from_node.ok_or(Refusal::Unauthorized)?;
        let grant = s3m_protocol::migration::verify_grant(g, |u| self.signer_of(u), &self.node_id, &requester, now)?;
        if !self.users.contains_key(&grant.user_id)
            || self.migrations.revoked.contains_key(&hex::encode(grant.migration_id))
        {
            return Err(Refusal::Unauthorized);
        }
        if !self.limiter.allow(&hash_sha256(&grant.migration_id), now) {
            return Err(Refusal::RateLimited);
        }
        Ok(grant.user_id)
    }

    /// Écriture refusée après le gel : l'avis de migration.
    fn frozen(&self, u: &Id) -> Option<Response> {
        self.migrations.frozen_notice(u).map(|notice| Response::Migrated { notice })
    }

    /// Clé de signature hybride d'un Utilisateur, liée à son attachement.
    fn signer_of(&self, u: &Id) -> Option<Id> {
        attachment_signer(&self.users.get(u)?.salt)
    }

    fn user(&self, cred: Option<&Credential>, from: &[u8], local: &[u8]) -> Result<Id, Refusal> {
        let Some(Credential::User { user_id, proof }) = cred else {
            return Err(Refusal::Unauthorized);
        };
        let pub_user = id32(user_id)?;
        let acc = self.users.get(&pub_user).ok_or(Refusal::Unauthorized)?;
        let k = derive_k_attach_as_node(&self.priv_node, &pub_user, &acc.salt)
            .map_err(|_| Refusal::Unauthorized)?;
        if !verify_connector_proof(&k, from, local, proof) {
            return Err(Refusal::Unauthorized);
        }
        Ok(pub_user)
    }

    fn partner(&mut self, from_node: Option<Id>, now: u64) -> Result<Id, Refusal> {
        let p = from_node.ok_or(Refusal::Unauthorized)?;
        let st = self.partners.get_mut(&p).ok_or(Refusal::Unauthorized)?;
        st.last_seen = now;
        Ok(p)
    }

    fn dispatch(
        &mut self,
        from: &[u8],
        from_node: Option<Id>,
        local: &[u8],
        req: Request,
        now: u64,
    ) -> Result<Response, Refusal> {
        let cred = req.credential.as_ref();
        match req.body {
            Body::GetBlock { hash } if matches!(cred, Some(Credential::Migration(_))) => {
                let u = self.migration_reader(cred, from_node, now)?;
                match self.store.get(Space::UserBlock, &id32(&hash)?) {
                    Some((o, d)) if o == u => Ok(Response::BlockData(d)),
                    _ => Err(Refusal::NotFound),
                }
            }
            Body::ListBlocks { after, limit } if matches!(cred, Some(Credential::Migration(_))) => {
                let u = self.migration_reader(cred, from_node, now)?;
                let (list, more) = self.list_user_blocks(&u, &after, (limit as usize).min(MAX_RELEASE_BLOCKS));
                Ok(Response::BlockList { hashes: list.concat(), more })
            }
            Body::StartMigration { grant, old_node_addrs } => {
                let u = self.user(cred, from, local)?;
                let g = s3m_protocol::migration::verify_grant_as_new_node(&grant, &u, self.signer_of(&u), &self.node_id, now)?;
                if old_node_addrs.len() > 16 || old_node_addrs.iter().any(|a| a.len() > MAX_ADDR) {
                    return Err(Refusal::Malformed);
                }
                let mid = hex::encode(g.migration_id);
                let m = self.migrations.incoming.entry(hex::encode(u)).or_default();
                if m.migration_id != mid {
                    // Nouvelle migration (ou une autre la remplace) : à zéro.
                    *m = crate::migration::Incoming {
                        migration_id: mid,
                        old_node_id: hex::encode(g.old_node_id),
                        started_at: now,
                        ..Default::default()
                    };
                }
                // Renouvellement : autorisation et adresses à jour, avancement gardé.
                m.grant = hex::encode(&grant.grant);
                m.signature = hex::encode(&grant.signature);
                m.expires_at = m.expires_at.max(g.expires_at);
                if !old_node_addrs.is_empty() {
                    m.old_addrs = old_node_addrs;
                }
                Ok(Response::MigrationProgress(m.progress(now)))
            }
            Body::MigrationStatus => {
                if let Some(Credential::Share { grant, signature }) = cred {
                    return self.share_owner_notice(from, grant, signature, now);
                }
                let u = self.user(cred, from, local)?;
                let m = self.migrations.incoming.get(&hex::encode(u)).ok_or(Refusal::NotFound)?;
                Ok(Response::MigrationProgress(m.progress(now)))
            }
            Body::HandoffDispersal { dispersal_root_pointer, k_dispersal_content } => {
                let u = self.user(cred, from, local)?;
                if k_dispersal_content.len() != 32
                    || s3m_protocol::dispersal::decode_root_pointer(&dispersal_root_pointer).is_err()
                {
                    return Err(Refusal::Malformed);
                }
                let m = self.migrations.incoming.get_mut(&hex::encode(u)).ok_or(Refusal::NotFound)?;
                m.handoff_pointer = hex::encode(&dispersal_root_pointer);
                m.handoff_key = hex::encode(&k_dispersal_content);
                m.rebuild_done = false;
                Ok(Response::Ack { freed: 0 })
            }
            Body::CancelMigration { migration_id } => {
                let u = self.user(cred, from, local)?;
                let mid = hex::encode(&migration_id);
                let key = hex::encode(u);
                if self.migrations.incoming.get(&key).is_some_and(|m| m.migration_id == mid) {
                    // Nouveau Nœud : transfert abandonné, blocs et compte libérés.
                    self.migrations.incoming.remove(&key);
                    self.migrations.cancelled.insert(key.clone());
                    if !self.migrations.forget.contains(&key) {
                        self.migrations.forget.push(key);
                    }
                } else {
                    // Ancien Nœud : autorisation révoquée, gel levé.
                    if migration_id.len() != 16 {
                        return Err(Refusal::Malformed);
                    }
                    if !self.migrations.revoked.contains_key(&mid) && !self.daily.allow(&u, now) {
                        return Err(Refusal::RateLimited);
                    }
                    self.migrations.revoked.insert(mid.clone(), now);
                    let thaw = self
                        .migrations
                        .frozen_notice(&u)
                        .and_then(|n| s3m_protocol::migration::open_notice(&n, &u, None).ok())
                        .is_some_and(|n| hex::encode(n.migration_id) == mid);
                    if thaw {
                        self.migrations.frozen.remove(&key);
                    }
                }
                Ok(Response::Ack { freed: 0 })
            }
            Body::FreezeForMigration { notice } => {
                let u = self.user(cred, from, local)?;
                let n = s3m_protocol::migration::open_notice(&notice, &u, self.signer_of(&u).as_ref())?;
                if n.old_node_id != self.node_id || n.new_node_id == self.node_id {
                    return Err(Refusal::Unauthorized);
                }
                self.migrations.frozen.insert(hex::encode(u), hex::encode(&notice));
                Ok(Response::Ack { freed: 0 })
            }
            Body::ConcludeMigration { migration_id } => {
                let u = self.user(cred, from, local)?;
                let notice = self.migrations.frozen_notice(&u).ok_or(Refusal::Unauthorized)?;
                let n = s3m_protocol::migration::open_notice(&notice, &u, self.signer_of(&u).as_ref())?;
                if n.migration_id.as_slice() != migration_id.as_slice() {
                    return Err(Refusal::Unauthorized);
                }
                let key = hex::encode(u);
                let salt = self.users.get(&u).map(|a| hex::encode(&a.salt)).unwrap_or_default();
                let freed = self.list_user_blocks(&u, &[], usize::MAX).0.len() as u64;
                self.migrations.frozen.remove(&key);
                self.migrations.departed.insert(
                    key.clone(),
                    crate::migration::Departed { salt, notice: hex::encode(&notice), at: now },
                );
                if !self.migrations.forget.contains(&key) {
                    self.migrations.forget.push(key);
                }
                Ok(Response::Ack { freed })
            }
            Body::RotateAttachment { new_salt } => {
                let u = self.user(cred, from, local)?;
                if let Some(r) = self.frozen(&u) {
                    return Ok(r);
                }
                let key = hex::encode(u);
                let acc = self.users.get_mut(&u).ok_or(Refusal::Unauthorized)?;
                // Jamais un sel déjà utilisé (`#transition`).
                if attachment_signer(&new_salt).is_none_or(|s| Some(s) != attachment_signer(&acc.salt))
                    || salt_only(&new_salt) == salt_only(&acc.salt)
                    || self.salts.was_used(&key, &new_salt) {
                    return Err(Refusal::Malformed);
                }
                let old = std::mem::replace(&mut acc.salt, new_salt);
                self.salts.rotated(&key, &old, now);
                let pn = self.priv_node;
                let _ = self.channel.post_info_to(&pn, &u, crate::salt_rotation::RENEWED_TEXT, now);
                Ok(Response::Ack { freed: 0 })
            }
            Body::GetBlock { hash } if matches!(cred, Some(Credential::Share { .. })) => {
                let u = self.share_reader(cred, now)?;
                match self.store.get(Space::UserBlock, &id32(&hash)?) {
                    Some((o, d)) if o == u => Ok(Response::BlockData(d)),
                    _ => Err(Refusal::NotFound),
                }
            }
            Body::RevokeShare { share_id } => {
                // Rangé sous son auteur : seuls ses propres partages sont retirés.
                let u = self.user(cred, from, local)?;
                let id = id32(&share_id)?;
                let mine = self.revoked_shares.entry(u).or_default();
                if mine.len() >= MAX_REVOKED_SHARES && !mine.contains(&id) {
                    return Err(Refusal::QuotaExceeded);
                }
                mine.insert(id);
                Ok(Response::Ack { freed: 0 })
            }
            Body::GetBlock { hash } => {
                let u = self.user(cred, from, local)?;
                match self.store.get(Space::UserBlock, &id32(&hash)?) {
                    Some((o, d)) if o == u => Ok(Response::BlockData(d)),
                    _ => Err(Refusal::NotFound),
                }
            }
            Body::ReadMessages {
                since_info,
                since_alert,
            } => {
                let u = self.user(cred, from, local)?;
                Ok(Response::Messages {
                    messages: self.channel.read(&u, since_info, since_alert),
                    node_name: self.name.clone(),
                })
            }
            Body::PostMessage { text } => {
                let u = self.user(cred, from, local)?;
                let cost = s3m_protocol::message::MESSAGE_COST_BYTES;
                let acc = self.users.get(&u).ok_or(Refusal::Unauthorized)?;
                if acc.used_bytes + cost > acc.quota_bytes {
                    return Err(Refusal::QuotaExceeded);
                }
                self.channel.receive(&u, &text, now)?;
                if let Some(acc) = self.users.get_mut(&u) {
                    acc.used_bytes += cost;
                }
                Ok(Response::Ack { freed: 0 })
            }
            Body::PutBlock { data } => {
                let u = self.user(cred, from, local)?;
                if let Some(r) = self.frozen(&u) {
                    return Ok(r);
                }
                Ok(Response::Stored(self.put_user_block(&u, &data)?.to_vec()))
            }
            Body::ReleaseBlocks { hashes } => {
                let u = self.user(cred, from, local)?;
                if let Some(r) = self.frozen(&u) {
                    return Ok(r);
                }
                let list: Vec<Id> = hashes
                    .chunks(32)
                    .filter_map(|c| c.try_into().ok())
                    .collect();
                Ok(Response::Ack {
                    freed: self.release_user_blocks(&u, &list, now),
                })
            }
            Body::RotateUser {
                new_user_id,
                new_salt,
                code,
                assertion,
                envelopes,
            } => {
                let old = self.user(cred, from, local)?;
                if envelopes.iter().any(|e| !e.well_formed()) {
                    return Err(Refusal::Malformed);
                }
                let new = id32(&new_user_id)?;
                if new_salt.len() != ATTACHMENT_LEN
                    || new == old
                    || self.users.contains_key(&new)
                    || self.revoked_users.contains(&new)
                {
                    return Err(Refusal::Unauthorized);
                }
                // MFA : un facteur exigé ; sans MFA : différé et annulable.
                let params = [&new[..], &new_salt[..SALT_LEN]].concat();
                match self.mfa_check(&old, from, MfaOperation::Rotate, &params, &code, assertion.as_ref(), now) {
                    Some(Ok(())) => {
                        self.rotate_user(old, new, new_salt, now);
                        self.keep_envelopes(&old, envelopes);
                        Ok(self.succession(&old))
                    }
                    Some(Err(e)) => Err(e),
                    None => Ok(self.defer(
                        old,
                        crate::user2fa::PendingKind::Rotate { new_user: hex::encode(new), salt: hex::encode(&new_salt), envelopes: envelopes.iter().map(Into::into).collect() },
                        crate::user2fa::DEFER_S,
                        now,
                    )),
                }
            }
            Body::FetchRotation => self.fetch_rotation(cred, from, local, now),
            Body::Set2fa { secret, code, recovery, current, assertion } => {
                let u = self.user(cred, from, local)?;
                if secret.len() < 16 || recovery.len() % 32 != 0 || recovery.len() > 32 * crate::user2fa::MAX_RECOVERY {
                    return Err(Refusal::Malformed);
                }
                if let Some(r) = self.mfa_check(&u, from, MfaOperation::SetTotp, &secret, &current, assertion.as_ref(), now) {
                    r?;
                }
                // Le premier code prouve que l'application est configurée.
                let step = crate::user2fa::totp_step(&secret, &code, 0, now).ok_or(Refusal::Unauthorized)?;
                let t = self.twofa.entry(u).or_default();
                t.secret = hex::encode(&secret);
                t.last_step = step;
                t.unlock();
                t.replace_recovery(&recovery);
                Ok(Response::Ack { freed: 0 })
            }
            Body::Remove2fa { code, assertion, totp_only } => {
                let u = self.user(cred, from, local)?;
                let unknown = self.twofa_unknown.contains(&u);
                if !unknown && !self.twofa.contains_key(&u) {
                    return Ok(Response::Ack { freed: 0 });
                }
                if code.is_empty() && assertion.is_none() && !totp_only {
                    return Ok(self.defer(u, crate::user2fa::PendingKind::Remove2fa, crate::user2fa::REMOVE_DEFER_S, now));
                }
                self.mfa_check(&u, from, MfaOperation::RemoveMfa, &[u8::from(totp_only)], &code, assertion.as_ref(), now)
                    .ok_or(Refusal::Unauthorized)??;
                match self.twofa.get_mut(&u) {
                    Some(t) if totp_only => {
                        // Dernier facteur : c'est le MFA entier qu'il faut retirer.
                        if t.keys.is_empty() {
                            return Err(Refusal::Malformed);
                        }
                        t.secret.clear();
                        t.last_step = 0;
                    }
                    _ => {
                        self.twofa.remove(&u);
                    }
                }
                Ok(Response::Ack { freed: 0 })
            }
            Body::GetMfaChallenge { operation, binding } => {
                let u = self.user(cred, from, local)?;
                let scope = mfa_scope(from, &u, operation, binding);
                let (nonce, expires_at) = self.mfa_challenges.issue(scope, now).map_err(|_| Refusal::Maintenance)?;
                Ok(Response::MfaChallenge { nonce: nonce.to_vec(), expires_at })
            }
            Body::AddSecurityKey { nonce, attestation_object, client_data_json, name, recovery, code, assertion } => {
                let u = self.user(cred, from, local)?;
                if recovery.len() % 32 != 0 || recovery.len() > 32 * crate::user2fa::MAX_RECOVERY {
                    return Err(Refusal::Malformed);
                }
                // La clé d'abord, sans rien changer : une réponse illisible ne
                // consomme pas un code de secours.
                let params = name.as_bytes();
                let node = self.node_id();
                let scope = mfa_scope(from, &u, MfaOperation::AddKey, mfa::binding(params));
                let challenge = self.mfa_challenges.take(&node, &scope, &nonce, now).map_err(|_| Refusal::Unauthorized)?;
                let mut key = webauthn::register(&attestation_object, &client_data_json, &challenge, webauthn::Port::Any)
                    .map_err(|_| Refusal::Malformed)?;
                if let Some(r) = self.mfa_check(&u, from, MfaOperation::AddKey, params, &code, assertion.as_ref(), now) {
                    r?;
                }
                let t = self.twofa.get(&u);
                let known = t.is_some_and(|t| t.keys.iter().any(|k| k.credential_id == key.credential_id));
                if known || t.is_some_and(|t| t.keys.len() >= mfa::MAX_KEYS) {
                    return Err(Refusal::QuotaExceeded);
                }
                key.name = s3m_protocol::pseudo::sanitize(&name);
                key.added_at = now;
                let t = self.twofa.entry(u).or_default();
                t.keys.push(key);
                t.replace_recovery(&recovery);
                Ok(Response::Ack { freed: 0 })
            }
            Body::RemoveSecurityKey { credential_id, code, assertion } => {
                let u = self.user(cred, from, local)?;
                if !self.twofa.get(&u).is_some_and(|t| t.keys.iter().any(|k| k.credential_id == credential_id)) {
                    return Err(Refusal::NotFound);
                }
                self.mfa_check(&u, from, MfaOperation::RemoveKey, &credential_id, &code, assertion.as_ref(), now)
                    .ok_or(Refusal::Unauthorized)??;
                if let Some(t) = self.twofa.get_mut(&u) {
                    t.keys.retain(|k| k.credential_id != credential_id);
                    if !t.active() {
                        self.twofa.remove(&u);
                    }
                }
                Ok(Response::Ack { freed: 0 })
            }
            Body::ListPending => {
                let u = self.user(cred, from, local)?;
                let ops = self
                    .pending_ops
                    .get(&u)
                    .map(|v| {
                        v.iter()
                            .map(|p| s3m_protocol::exchange::PendingOp {
                                id: p.id,
                                // Clé du catalogue : aucun texte français en transit.
                                kind: s3m_protocol::i18n::keyed(p.kind.label()),
                                created_at: p.created_at,
                                due_at: p.due_at,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(Response::PendingList {
                    twofa: self.twofa.contains_key(&u) || self.twofa_unknown.contains(&u),
                    ops,
                    keys: self.twofa.get(&u).map(|t| t.keys.iter().map(Into::into).collect()).unwrap_or_default(),
                    totp: self.twofa.get(&u).is_some_and(|t| t.has_totp()),
                })
            }
            Body::ListDevices => {
                let u = self.user(cred, from, local)?;
                let mut devices: Vec<s3m_protocol::exchange::DeviceSeen> = self
                    .device_seen
                    .get(&u)
                    .map(|m| {
                        m.iter()
                            .filter_map(|(p, (t, ip))| {
                                Some(s3m_protocol::exchange::DeviceSeen {
                                    peer_id: hex::decode(p).ok()?,
                                    last_at: *t,
                                    ip: ip.clone(),
                                    country: self
                                        .locate
                                        .as_ref()
                                        .filter(|_| !ip.is_empty())
                                        .and_then(|f| f(ip))
                                        .unwrap_or_default(),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                devices.sort_by_key(|d| std::cmp::Reverse(d.last_at));
                Ok(Response::DeviceList { devices })
            }
            Body::GetUsage { subject, latency_ms } => {
                let u = self.user(cred, from, local)?;
                Ok(Response::Usage(self.usage_report(&u, from, subject, latency_ms, now)?))
            }
            Body::CancelPending { id } => {
                let u = self.user(cred, from, local)?;
                if let Some(v) = self.pending_ops.get_mut(&u) {
                    v.retain(|p| p.id != id);
                }
                Ok(Response::Ack { freed: 0 })
            }
            Body::BlockStatus { hashes } => {
                let u = self.user(cred, from, local)?;
                let mut present = Vec::new();
                let mut pending = Vec::new();
                for c in hashes.chunks(32) {
                    let h: Id = c.try_into().map_err(|_| Refusal::Malformed)?;
                    let here = self
                        .store
                        .get(Space::UserBlock, &h)
                        .is_some_and(|(o, _)| o == u);
                    present.push(here);
                    pending.push(
                        here && (self.dispersal_queue.contains(&(u, h))
                            || self.undispersed.get(&u).is_some_and(|s| s.contains(&h))),
                    );
                }
                Ok(Response::BlockStatusAnswer {
                    present: pack_bits(&present),
                    pending: pack_bits(&pending),
                })
            }
            Body::ListRoots => {
                let u = self.user(cred, from, local)?;
                self.prune_history(&u, now);
                let mut versions = self.root_history.get(&u).cloned().unwrap_or_default();
                versions.reverse();
                Ok(Response::RootList {
                    versions,
                    retention_s: self.history_retention_s,
                })
            }
            Body::PurgeRoots { before, code, assertion } => {
                let u = self.user(cred, from, local)?;
                match self.mfa_check(&u, from, MfaOperation::Purge, &before.to_be_bytes(), &code, assertion.as_ref(), now) {
                    Some(Ok(())) => {}
                    Some(Err(e)) => return Err(e),
                    None => {
                        // Une purge déjà programmée : pas de seconde.
                        let queued = self.pending_ops.get(&u).and_then(|v| {
                            v.iter().find(|p| matches!(p.kind, crate::user2fa::PendingKind::Purge { .. })).cloned()
                        });
                        return Ok(match queued {
                            Some(p) => Response::Deferred { id: p.id, due_at: p.due_at },
                            None => self.defer(u, crate::user2fa::PendingKind::Purge { before }, crate::user2fa::DEFER_S, now),
                        });
                    }
                }
                // Code 2FA valide : purge immédiate, purges programmées retirées.
                self.purge_history(&u, before);
                if let Some(v) = self.pending_ops.get_mut(&u) {
                    v.retain(|p| !matches!(p.kind, crate::user2fa::PendingKind::Purge { .. }));
                }
                Ok(Response::Ack { freed: 0 })
            }
            Body::ListFragments { after, limit } => {
                let p = self.partner(from_node, now)?;
                let mut all: Vec<Id> = self
                    .store
                    .hashes(Space::Fragment, &p)
                    .into_iter()
                    .filter(|h| h.as_slice() > after.as_slice())
                    .collect();
                all.sort();
                let more = all.len() > limit as usize;
                all.truncate(limit as usize);
                Ok(Response::BlockList { hashes: all.concat(), more })
            }
            Body::ListBlocks { after, limit } => {
                let u = self.user(cred, from, local)?;
                let (list, more) = self.list_user_blocks(&u, &after, limit as usize);
                Ok(Response::BlockList {
                    hashes: list.concat(),
                    more,
                })
            }
            Body::CommitRoot {
                base_root,
                new_root,
                root_seal,
            } => {
                let u = self.user(cred, from, local)?;
                if let Some(r) = self.frozen(&u) {
                    return Ok(r);
                }
                let (base, new) = (id32(&base_root)?, id32(&new_root)?);
                if root_seal.len() > s3m_protocol::exchange::MAX_ROOT_SEAL {
                    return Err(Refusal::Malformed);
                }
                // Une lecture neutre d'un appareil sans racine (`0 → 0`) ne
                // consomme pas l'adoption.
                let cur = self.users.get(&u).ok_or(Refusal::Unauthorized)?.root;
                // Espace bloqué après une modification massive : seul un
                // retour arrière vers une version gardée change la racine,
                // quelle que soit la base (`protocols.historique-versions#blocage`).
                let mut restore = false;
                if let Some(a) = self.space_guards.get(&u).and_then(|g| g.alert.clone()) {
                    let neutral = base == [0; 32] && new == [0; 32];
                    restore = new != cur
                        && new != [0; 32]
                        && self.root_history.get(&u).is_some_and(|h| h.iter().any(|v| v.root == new));
                    if !neutral && new != cur && !restore {
                        return Ok(Response::SpaceFrozen(a));
                    }
                }
                let adopt = new != [0; 32] && self.adopt_next_root.contains(&u);
                // Aucune racine connue (Utilisateur restauré ou repris, même
                // après un redémarrage du Nœud) : la sienne est adoptée.
                let committed = restore || adopt || cur == base || cur == [0; 32];
                if committed {
                    // Sur disque avant la réponse : un arrêt brutal ne fait
                    // jamais reculer une racine confirmée (`root_log`).
                    if let Some(log) = &self.root_log {
                        if cur != new || !root_seal.is_empty() {
                            log.append(&crate::root_log::RootRecord {
                                user: hex::encode(u),
                                base: hex::encode(cur),
                                root: hex::encode(new),
                                seal: hex::encode(&root_seal),
                                at: now,
                                by: hex::encode(from),
                            })
                            .map_err(|_| Refusal::Maintenance)?;
                        }
                    }
                    if adopt {
                        self.adopt_next_root.remove(&u);
                    }
                    self.apply_root(u, new, root_seal, now, from);
                    // Modification retenue acceptée : cette racine du poste
                    // d'origine est l'acceptée.
                    if cur != new && new != [0; 32] {
                        let approved = self.space_guards.get_mut(&u).filter(|g| g.approve_next == from).map(|g| {
                            g.approve_next.clear();
                            g.approved_root = new.to_vec();
                        });
                        if approved.is_some() {
                            self.save_guards()?;
                        }
                    }
                    // Bascule faite (`protocols.migration-noeud#bascule`, étape 4) :
                    // la migration entrante est close, sa transmission oubliée.
                    if new != [0; 32] {
                        self.migrations.incoming.remove(&hex::encode(u));
                    }
                }
                Ok(self.root_state(&u, from, committed))
            }
            Body::FreezeSpace { suspect_root, changed } => {
                let u = self.user(cred, from, local)?;
                let cur = self.users.get(&u).ok_or(Refusal::Unauthorized)?.root;
                let g = self.space_guards.entry(u).or_default();
                // Déjà bloqué, version déjà remplacée ou déjà acceptée : rien.
                let freeze = g.alert.is_none()
                    && (suspect_root.is_empty() || (suspect_root == cur && suspect_root != g.approved_root));
                if freeze {
                    let origin = if suspect_root.is_empty() {
                        from.to_vec()
                    } else {
                        self.root_by.get(&u).cloned().unwrap_or_default()
                    };
                    let a = s3m_protocol::exchange::MassChangeAlert {
                        suspect_root,
                        origin_peer_id: origin,
                        reported_by: from.to_vec(),
                        frozen_at: now,
                        changed,
                    };
                    let text = crate::space_guard::freeze_notice(&a);
                    self.space_guards.entry(u).or_default().alert = Some(a);
                    self.save_guards()?;
                    let priv_node = self.priv_node();
                    let _ = self.channel.post_info_to(&priv_node, &u, &text, now);
                }
                Ok(self.root_state(&u, from, false))
            }
            Body::UnfreezeSpace { approve } => {
                let u = self.user(cred, from, local)?;
                let g = self.space_guards.entry(u).or_default();
                if let Some(a) = g.alert.take() {
                    if approve {
                        if a.suspect_root.is_empty() {
                            g.approve_next = a.origin_peer_id;
                        } else {
                            g.approved_root = a.suspect_root;
                        }
                    }
                    self.save_guards()?;
                    let priv_node = self.priv_node();
                    let _ = self.channel.post_info_to(&priv_node, &u, &crate::space_guard::unfreeze_notice(approve), now);
                }
                Ok(self.root_state(&u, from, false))
            }
            Body::ReportIncident { hash } => {
                let u = self.user(cred, from, local)?;
                let h = id32(&hash)?;
                // Vérifié sur place : ni un bloc sain, ni un bloc étranger, ni
                // un bloc signalé deux fois ne comptent comme altération.
                let altered = self
                    .store
                    .get(Space::UserBlock, &h)
                    .is_some_and(|(o, b)| o == u && hash_sha256(&b) != h);
                if altered && !self.incidents.contains(&h) {
                    self.incidents.push(h);
                    self.corruption_events.push(now);
                    if let Some(p) = self.store.physical() {
                        p.note_corrupted(&h);
                    }
                }
                Ok(Response::Ack { freed: 0 })
            }
            Body::RenewGrant { grant_pub } => {
                self.user(cred, from, local)?;
                Ok(Response::GrantIssued(issue_grant(
                    &self.priv_node,
                    &id32(&grant_pub)?,
                    now,
                    &self.previous_node_ids,
                )))
            }
            Body::Delegate(d) => {
                let u = self.user(cred, from, local)?;
                open_delegation(&d, now)?;
                if d.delegate_node_id != self.node_id {
                    return Err(Refusal::Unauthorized);
                }
                self.delegations.retain(|x| now < x.expires_at);
                if !self.delegations.contains(&d) {
                    if !self.daily.allow(&u, now) {
                        return Err(Refusal::RateLimited);
                    }
                    self.delegations.push(d);
                }
                Ok(Response::Ack { freed: 0 })
            }
            Body::StoreFragment { data } => {
                let p = self.partner(from_node, now)?;
                if self.maintenance {
                    return Err(Refusal::Maintenance);
                }
                let hash = hash_sha256(&data);
                if !self.store.contains(&hash) {
                    let st = self.partners.get(&p).ok_or(Refusal::Unauthorized)?;
                    // Échange sur l'offre (`node.PartnerAccount#equilibre`).
                    if st.ledger.hosted_by_partner >= self.partner_policy.limit(st) {
                        return Err(Refusal::QuotaExceeded);
                    }
                    self.store
                        .put(Space::Fragment, &p, &hash, &data)
                        .map_err(store_refusal)?;
                    if let Some(st) = self.partners.get_mut(&p) {
                        st.ledger.hosted_by_partner += 1;
                    }
                } else if self.store.get(Space::Fragment, &hash).map(|(o, _)| o) != Some(p) {
                    return Err(Refusal::Unauthorized);
                }
                Ok(Response::FragmentReceipt {
                    hash: hash.to_vec(),
                    signature: sign_receipt(&self.priv_node, &hash, &p),
                })
            }
            Body::Challenge { hash, nonce } => {
                let nonce: [u8; 32] = nonce.try_into().map_err(|_| Refusal::Malformed)?;
                let f = if cred.is_none() {
                    let p = self.partner(from_node, now)?;
                    self.owned_fragment(&hash, &p)?
                } else {
                    // Audit du Connecteur (`securite.audit-dispersion`).
                    self.rescue_fragment(cred, from, from_node.as_ref(), local, &hash, now)?
                };
                Ok(Response::ChallengeResponse(
                    challenge_response(&f, &nonce).to_vec(),
                ))
            }
            Body::FetchFragment { hash } => {
                if cred.is_none() {
                    let p = self.partner(from_node, now)?;
                    return Ok(Response::BlockData(self.owned_fragment(&hash, &p)?));
                }
                let data = self.rescue_fragment(cred, from, from_node.as_ref(), local, &hash, now)?;
                Ok(Response::BlockData(data))
            }
            Body::Tombstone {
                timestamp,
                hashes,
                signature,
            } => {
                let p = self.partner(from_node, now)?;
                if !hashes.len().is_multiple_of(32) {
                    return Err(Refusal::Malformed);
                }
                let notice = TombstoneNotice {
                    timestamp,
                    block_hashes: hashes.chunks(32).map(|c| c.try_into().unwrap()).collect(),
                    signature,
                };
                let store = &mut self.store;
                let st = self.partners.get_mut(&p).ok_or(Refusal::Unauthorized)?;
                let freed = apply_received(st, &p, &notice, &mut |h| {
                    store.remove(Space::Fragment, &p, h)
                })
                .map_err(|e| match e {
                    TombstoneError::Replay => Refusal::Replayed,
                    TombstoneError::Signature(_) => Refusal::Unauthorized,
                })?;
                Ok(Response::Ack { freed })
            }
            Body::OwnershipQuery { hashes } => {
                let p = from_node.ok_or(Refusal::Unauthorized)?;
                if hashes.len() % 32 != 0 || hashes.len() > 32 * MAX_OWNERSHIP_HASHES {
                    return Err(Refusal::Malformed);
                }
                let list: Vec<Id> = hashes
                    .chunks(32)
                    .map(|c| c.try_into().expect("32 octets"))
                    .collect();
                let check = self.placements.as_ref().ok_or(Refusal::RateLimited)?;
                let bits = check(&p, &list).ok_or(Refusal::RateLimited)?;
                Ok(Response::OwnershipAnswer {
                    owned: pack_bits(&bits),
                })
            }
            Body::NodeKeys => Ok(self.node_keys.clone()),
            Body::Probe { nonce } => Ok(Response::ProbeReply {
                nonce,
                node_name: self.name.clone(),
                accepting_partners: self.partner_policy.accept
                    && self.partners.len() < self.partner_policy.max_partners,
                accepting_users: self.accepting_users(),
            }),
            Body::ProposePartnership {
                allowance_blocks,
                node_entry,
            } => Ok(Response::PartnershipAnswer {
                granted_blocks: self.propose(from_node, &node_entry, allowance_blocks, now),
            }),
            Body::Attach {
                salt,
                sig_pub_user,
                vdf_y,
                vdf_pi,
                signature,
            } => {
                let Some(Credential::User { user_id, proof }) = cred else {
                    return Err(Refusal::Unauthorized);
                };
                let pub_user = id32(user_id)?;
                if self.revoked_users.contains(&pub_user) {
                    return Err(Refusal::Unauthorized);
                }
                // Ajouté par l'opérateur : le premier attachement prouvé par cet
                // Utilisateur est retenu (`#manuel`).
                if self.users.get(&pub_user).is_some_and(|a| a.salt.is_empty()) {
                    let k = derive_k_attach_as_node(&self.priv_node, &pub_user, &salt)
                        .map_err(|_| Refusal::Unauthorized)?;
                    if !verify_connector_proof(&k, from, local, proof) {
                        return Err(Refusal::Unauthorized);
                    }
                    let acc = self.users.get_mut(&pub_user).ok_or(Refusal::Unauthorized)?;
                    acc.salt = salt;
                    return Ok(Response::Attached { quota_bytes: acc.quota_bytes, salt: Vec::new() });
                }
                if self.users.contains_key(&pub_user) {
                    // Déjà rattaché : réponse idempotente si l'identifiant est bon.
                    if self.user(cred, from, local).is_ok() {
                        self.migrations.keep_on_return(&pub_user);
                        return Ok(Response::Attached {
                            quota_bytes: self.users[&pub_user].quota_bytes,
                            salt: Vec::new(),
                        });
                    }
                    // Autre sel (appareil neuf sans entrée User) : la preuve,
                    // qui exige priv_user, désigne bien cet Utilisateur ; le
                    // sel enregistré lui est rendu, rien n'est modifié
                    // (`protocols.partenariat-automatique#sel-retrouve`).
                    let k = derive_k_attach_as_node(&self.priv_node, &pub_user, &salt)
                        .map_err(|_| Refusal::Unauthorized)?;
                    if !verify_connector_proof(&k, from, local, proof) {
                        return Err(Refusal::Unauthorized);
                    }
                    self.migrations.keep_on_return(&pub_user);
                    let acc = &self.users[&pub_user];
                    return Ok(Response::Attached {
                        quota_bytes: acc.quota_bytes,
                        salt: salt_only(&acc.salt),
                    });
                }
                let p = self.attach_policy;
                let k = derive_k_attach_as_node(&self.priv_node, &pub_user, &salt)
                    .map_err(|_| Refusal::Unauthorized)?;
                if !verify_connector_proof(&k, from, local, proof) {
                    return Err(Refusal::Unauthorized);
                }
                let sig_pub = id32(&sig_pub_user)?;
                let vdf_proof = s3m_core::vdf::VdfProof { y: vdf_y, pi: vdf_pi };
                // Reprise possible : vérifiée hors de la requête (fiche de
                // dispersion de cet Utilisateur pour ce Nœud dans l'annuaire).
                let needed = p.enabled || self.reclaim.len() >= MAX_RECLAIM;
                let proven = if needed && verify_attach_signature(&sig_pub, &pub_user, &self.node_id, &signature) {
                    self.proven(&sig_pub, &vdf_proof, now)
                } else {
                    Ok(false)
                };
                self.note_reclaim(pub_user, &salt, (proven == Ok(true)).then_some(sig_pub));
                if !p.enabled {
                    return Err(Refusal::Unauthorized);
                }
                // Migration annulée : l'Utilisateur peut se rattacher de nouveau.
                let retry = self.migrations.cancelled.contains(&hex::encode(pub_user));
                if (self.used_attach_identities.contains(&sig_pub) && !retry) || !proven? {
                    return Err(Refusal::Unauthorized);
                }
                let used: u64 = self
                    .auto_attached
                    .iter()
                    .filter_map(|u| self.users.get(u))
                    .map(|u| u.quota_bytes)
                    .sum();
                let room = self.user_room(None).is_none_or(|r| p.quota_bytes <= r);
                if self.auto_attached.len() >= p.max_users || used + p.quota_bytes > p.budget_bytes || !room
                {
                    return Err(Refusal::QuotaExceeded);
                }
                self.users.insert(
                    pub_user,
                    UserAccount {
                        salt,
                        quota_bytes: p.quota_bytes,
                        used_bytes: 0,
                        root: [0; 32],
                    },
                );
                self.auto_attached.insert(pub_user);
                self.used_attach_identities.insert(sig_pub);
                self.migrations.departed.remove(&hex::encode(pub_user));
                self.migrations.cancelled.remove(&hex::encode(pub_user));
                Ok(Response::Attached {
                    quota_bytes: p.quota_bytes,
                    salt: Vec::new(),
                })
            }
            Body::EmergencyPut { data } => {
                let Some(Credential::Emergency {
                    sig_pub_user,
                    vdf_y,
                    vdf_pi,
                    emergency_pub,
                    signature,
                }) = cred
                else {
                    return Err(Refusal::Unauthorized);
                };
                let (identity, depositor) = (id32(sig_pub_user)?, id32(emergency_pub)?);
                // Signature d'abord (aucun accès disque ni calcul VDF sinon).
                if !verify_emergency_deposit(&identity, &depositor, from, local, signature) {
                    return Err(Refusal::Unauthorized);
                }
                if !self.emergency_verified.contains(&identity) {
                    let proof = s3m_core::vdf::VdfProof {
                        y: vdf_y.clone(),
                        pi: vdf_pi.clone(),
                    };
                    if !self.proven(&identity, &proof, now)? {
                        return Err(Refusal::Unauthorized);
                    }
                    self.emergency_verified.insert(identity);
                }
                let hash = hash_sha256(&data);
                if self.store.contains(&hash) {
                    return match self.store.get(Space::Emergency, &hash) {
                        Some((o, _)) if o == depositor => Ok(Response::Stored(hash.to_vec())),
                        _ => Err(Refusal::Unauthorized),
                    };
                }
                let size = data.len() as u64;
                // Réserve, plafond du déposant et place libre : sinon
                // `QuotaExceeded`, le Connecteur passe au candidat suivant.
                let free = self.free_volume_bytes();
                self.emergency
                    .admit(depositor, &identity, size, free, now)
                    .map_err(|_| Refusal::QuotaExceeded)?;
                if let Err(e) = self.store.put(Space::Emergency, &depositor, &hash, &data) {
                    self.emergency.freed(&depositor, size);
                    return Err(store_refusal(e));
                }
                Ok(Response::Stored(hash.to_vec()))
            }
            Body::EmergencyGet {
                emergency_pub,
                hash,
            } => {
                let depositor = id32(&emergency_pub)?;
                // `emergency_pub` n'est pas prouvée ici : débit par demandeur.
                if !self.limiter.allow(&requester_key(from), now) {
                    return Err(Refusal::RateLimited);
                }
                match self.store.get(Space::Emergency, &id32(&hash)?) {
                    Some((o, d)) if o == depositor => Ok(Response::BlockData(d)),
                    _ => Err(Refusal::NotFound),
                }
            }
            Body::EmergencyRelease {
                emergency_pub,
                timestamp,
                hashes,
                signature,
            } => {
                let depositor = id32(&emergency_pub)?;
                if !hashes.len().is_multiple_of(32) || hashes.len() > 32 * MAX_RELEASE_HASHES {
                    return Err(Refusal::Malformed);
                }
                if !verify_emergency_release(&depositor, timestamp, &hashes, &signature) {
                    return Err(Refusal::Unauthorized);
                }
                if !self.emergency.check_release(&depositor, timestamp) {
                    return Err(Refusal::Replayed);
                }
                let mut freed = 0;
                for h in hashes.chunks(32) {
                    let h: Id = h.try_into().expect("32 octets");
                    let size = match self.store.get(Space::Emergency, &h) {
                        Some((o, d)) if o == depositor => d.len() as u64,
                        _ => continue,
                    };
                    if self.store.remove(Space::Emergency, &depositor, &h) {
                        self.emergency.freed(&depositor, size);
                        freed += 1;
                    }
                }
                Ok(Response::Ack { freed })
            }
        }
    }

    /// Rend à chaque auteur la part de quota d'un message reçu disparu.
    fn refund_messages(&mut self, authors: &[Id]) {
        for u in authors {
            if let Some(acc) = self.users.get_mut(u) {
                acc.used_bytes = acc
                    .used_bytes
                    .saturating_sub(s3m_protocol::message::MESSAGE_COST_BYTES);
            }
        }
    }

    /// Conservation des messages du canal, quota rendu aux auteurs.
    pub fn prune_channel(&mut self, now: u64) {
        let gone = self.channel.prune(now);
        self.refund_messages(&gone);
    }

    /// Suppression par l'opérateur d'un message reçu, quota rendu.
    pub fn delete_user_message(&mut self, user: &Id, timestamp: u64) -> bool {
        let found = self.channel.inbox.remove(user, timestamp);
        if found {
            self.refund_messages(&[*user]);
        }
        found
    }

    /// Bloc déjà rangé dont la copie locale est altérée ou illisible :
    /// remplacée par `data`, dont `hash` vient d'être calculé
    /// (`securite.integrite-autoreparation#auto-reparation`).
    fn mend(&mut self, u: &Id, hash: &Id, data: &[u8]) {
        if !self.store.contains(hash) {
            return;
        }
        let bad = match self.store.get(Space::UserBlock, hash) {
            Some((o, b)) => o == *u && hash_sha256(&b) != *hash,
            // Secteur illisible, ou bloc d'un autre espace : le stockage
            // physique vérifie le propriétaire avant d'écrire.
            None => self.store.physical().is_some(),
        };
        if bad && self.store.replace(Space::UserBlock, u, hash, data).is_ok() {
            self.incidents.retain(|h| h != hash);
        }
    }

    /// Range un bloc de données de l'Utilisateur `u` dans la limite de son
    /// quota (`PutBlock`, intégration des blocs de secours) ; rend son hash.
    pub fn put_user_block(&mut self, u: &Id, data: &[u8]) -> Result<Id, Refusal> {
        let hash = hash_sha256(data);
        self.mend(u, &hash, data);
        // Bloc libéré mais encore là : il sert de nouveau, recompté.
        if self.released.get(u).is_some_and(|r| r.contains_key(&hash)) {
            let acc = self.users.get(u).ok_or(Refusal::Unauthorized)?;
            let used = acc.used_bytes + data.len() as u64;
            if used > acc.quota_bytes {
                return Err(Refusal::QuotaExceeded);
            }
            if let Some(r) = self.released.get_mut(u) {
                r.remove(&hash);
            }
            if let Some(acc) = self.users.get_mut(u) {
                acc.used_bytes = used;
            }
            return Ok(hash);
        }
        if !self.store.contains(&hash) {
            let acc = self.users.get(u).ok_or(Refusal::Unauthorized)?;
            let used = acc.used_bytes + data.len() as u64;
            if used > acc.quota_bytes {
                return Err(Refusal::QuotaExceeded);
            }
            self.store
                .put(Space::UserBlock, u, &hash, data)
                .map_err(store_refusal)?;
            if let Some(acc) = self.users.get_mut(u) {
                acc.used_bytes = used;
            }
            self.dispersal_queue.push((*u, hash));
        } else if self.store.get(Space::UserBlock, &hash).map(|(o, _)| o) != Some(*u) {
            return Err(Refusal::Unauthorized);
        }
        Ok(hash)
    }

    /// Libère des blocs de l'Utilisateur `u` : quota rendu aussitôt, bloc
    /// gardé jusqu'à l'effacement différé. Hash inconnu, étranger ou déjà
    /// libéré : ignoré. Rend le nombre de blocs libérés.
    pub fn release_user_blocks(&mut self, u: &Id, hashes: &[Id], now: u64) -> u64 {
        let mut freed = 0;
        for h in hashes {
            if self.released.get(u).is_some_and(|r| r.contains_key(h)) {
                continue;
            }
            let Some((owner, data)) = self.store.get(Space::UserBlock, h) else {
                continue;
            };
            if owner != *u {
                continue;
            }
            self.released.entry(*u).or_default().insert(*h, now);
            if let Some(acc) = self.users.get_mut(u) {
                acc.used_bytes = acc.used_bytes.saturating_sub(data.len() as u64);
            }
            freed += 1;
        }
        freed
    }

    /// Blocs de `u` encore comptés, par hash croissant, après `after` ;
    /// `(page, encore des pages)`.
    pub fn list_user_blocks(&self, u: &Id, after: &[u8], limit: usize) -> (Vec<Id>, bool) {
        let released = self.released.get(u).cloned().unwrap_or_default();
        let mut all: Vec<Id> = self
            .store
            .hashes(Space::UserBlock, u)
            .into_iter()
            .filter(|h| !released.contains_key(h) && h.as_slice() > after)
            .collect();
        all.sort();
        let more = all.len() > limit;
        all.truncate(limit);
        (all, more)
    }

    /// Purge les dépôts de secours jamais libérés ; rend leur nombre.
    pub fn purge_emergency(&mut self, now: u64) -> usize {
        if self.clock_freeze.is_some() {
            return 0;
        }
        let expired = self.emergency.expired(now);
        for d in &expired {
            self.store.remove_owner(Space::Emergency, d);
            self.emergency.release(d);
        }
        expired.len()
    }

    /// Recale la réserve de secours sur le stockage (démarrage).
    pub fn rebuild_emergency(&mut self, now: u64) {
        let stored: Vec<(Id, u64)> = self
            .store
            .owners(Space::Emergency)
            .into_iter()
            .map(|o| {
                let n = self.store.hashes(Space::Emergency, &o).len() as u64;
                (o, n * crate::BLOCK_SIZE as u64)
            })
            .collect();
        self.emergency.rebuild(&stored, now);
    }

    /// Proposition de partenariat : 1 = accepté, 0 = refus (aucun solde,
    /// `node.PartnerAccount#equilibre`).
    /// Quota accordé à un partenaire qui propose `allowance` :
    /// `max(min(allowance, promesse), ce que ce Nœud stocke chez lui)`.
    fn grant(&self, st: &PartnerState, allowance: u64) -> u64 {
        allowance
            .min(self.partner_policy.promise(st))
            .max(st.ledger.hosted_for_partner)
    }

    /// Enregistre le quota accordé par un partenaire (négociation à
    /// l'initiative de ce Nœud).
    pub fn set_quota(&mut self, p: &Id, granted: u64, now: u64) {
        if let Some(st) = self.partners.get_mut(p) {
            st.quota = granted.max(st.ledger.hosted_for_partner);
            st.negotiated_at = now;
        }
    }

    /// Manquement d'un partenaire (`node.PartnerAccount#manquements`) :
    /// confiance initiale, plus de nouveau placement jusqu'à la fin de la
    /// période. Rend le nombre de manquements de la période.
    pub fn record_failure(&mut self, p: &Id, now: u64) -> u32 {
        let period = self.partner_policy.trust_period_s;
        let Some(st) = self.partners.get_mut(p) else {
            return 0;
        };
        if st.failures == 0 {
            st.trust_since = now;
        }
        st.failures += 1;
        st.trust = 0;
        st.suspended_until = st.trust_since + period;
        st.failures
    }

    /// Partenaires suspendus (manquement) : exclus des placements.
    pub fn suspended(&self, now: u64) -> std::collections::HashSet<Id> {
        self.partners
            .iter()
            .filter(|(_, s)| s.suspended_until > now)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Fin de période de confiance : doublement si aucun manquement, un
    /// contrôle réussi et (remplissage actif) le quota tenu.
    pub fn ramp_trust(&mut self, now: u64) {
        let pol = self.partner_policy;
        for st in self.partners.values_mut() {
            if st.trust_since == 0 {
                st.trust_since = now;
                continue;
            }
            if now < st.trust_since + pol.trust_period_s {
                continue;
            }
            let held = !pol.filler || st.ledger.hosted_for_partner >= pol.limit(st);
            if st.failures == 0 && st.proved_at >= st.trust_since && held {
                st.trust = (pol.trust_of(st) * 2).min(pol.per_partner());
            }
            st.failures = 0;
            st.trust_since = now;
        }
    }

    /// La preuve VDF de `sig_pub` est-elle valide ? `RateLimited` si la même
    /// origine vient d'en envoyer trop de fausses
    /// (`network.vdf-identity#cout-du-controle`).
    fn proven(&mut self, sig_pub: &Id, proof: &s3m_core::vdf::VdfProof, now: u64) -> Result<bool, Refusal> {
        let Some(vdf) = self.vdf.clone() else { return Ok(false) };
        let from = crate::dht_guard::source_of(self.caller_ip);
        if !self.false_proofs.allowed(&from, now) {
            return Err(Refusal::RateLimited);
        }
        let ok = s3m_core::vdf::tagged_identity(s3m_core::vdf::KEY_ALGORITHM_HYBRID, sig_pub).is_ok_and(|id| vdf(&id, proof));
        if !ok {
            self.false_proofs.failed(&from);
        }
        Ok(ok)
    }

    /// Demande de reprise rangée. File pleine : une identité prouvée prend la
    /// place d'une demande qui ne l'est pas, pour qu'une rafale d'identités
    /// gratuites n'empêche pas un Utilisateur de revenir.
    fn note_reclaim(&mut self, user: Id, salt: &[u8], identity: Option<Id>) {
        if self.reclaim.iter().any(|r| r.user == user) {
            return;
        }
        let known = identity.is_none() || self.reclaim.iter().any(|r| r.identity == identity);
        // Une identité déjà dans la file ne protège pas une seconde demande.
        let entry = Reclaim { user, salt: salt.to_vec(), identity: identity.filter(|_| !known) };
        if self.reclaim.len() >= MAX_RECLAIM {
            let Some(i) = self.reclaim.iter().position(|r| r.identity.is_none()).filter(|_| !known) else { return };
            self.reclaim.remove(i);
        }
        self.reclaim.push(entry);
    }

    fn propose(&mut self, from_node: Option<Id>, entry: &[u8], allowance: u64, now: u64) -> u64 {
        let Some(p) = from_node else { return 0 };
        if self.blacklisted.contains(&p) {
            return 0;
        }
        let seen = self
            .caller_ip
            .map(|i| i.to_canonical())
            .filter(s3m_protocol::network::is_public_ip)
            .and_then(|i| subnet(&i.to_string()));
        if let Some(st) = self.partners.get(&p) {
            // Renégociation.
            if let Some(n) = seen {
                self.seen_subnets.insert(p, n);
            }
            let q = self.grant(st, allowance);
            let st = self.partners.get_mut(&p).expect("partenaire");
            st.quota = q;
            st.negotiated_at = now;
            return q;
        }
        let pol = self.partner_policy;
        if !pol.accept || self.partners.len() >= pol.max_partners {
            return 0;
        }
        let Some(vdf) = self.vdf.clone() else {
            return 0;
        };
        let from = crate::dht_guard::source_of(self.caller_ip);
        if !self.false_proofs.allowed(&from, now) {
            return 0;
        }
        let check = |id: &[u8; 33], proof: &s3m_core::vdf::VdfProof| Ok(vdf(id, proof));
        if let Err(e) = s3m_protocol::dht::accept_record(&p, entry, None, now, &check) {
            if matches!(e, s3m_protocol::dht::DhtError::InvalidVdf) {
                self.false_proofs.failed(&from);
            }
            return 0;
        }
        let addrs = entry_multiaddrs(&p, entry);
        if addrs.is_empty() {
            return 0;
        }
        // Diversité des adresses (`protocols.partenariat-automatique#negociation`).
        // Les adresses publiées sont déclaratives : celle d'où vient la demande
        // compte aussi.
        let mut nets = subnets_of(&addrs);
        nets.extend(seen.clone().filter(|n| !nets.contains(n)));
        let full = |n: &String| self.subnets.values().filter(|s| s.contains(n)).count() >= pol.subnet_limit;
        if pol.subnet_limit > 0 && nets.iter().any(full) {
            return 0;
        }
        let mut st = PartnerState {
            last_seen: now,
            trust_since: now,
            negotiated_at: now,
            ..Default::default()
        };
        st.quota = self.grant(&st, allowance);
        if st.quota == 0 {
            return 0;
        }
        let q = st.quota;
        self.partners.insert(p, st);
        self.subnets.insert(p, nets);
        self.seen_subnets.extend(seen.map(|n| (p, n)));
        self.new_partners.push((p, addrs));
        q
    }

    fn owned_fragment(&self, hash: &[u8], owner: &Id) -> Result<Vec<u8>, Refusal> {
        match self.store.get(Space::Fragment, &id32(hash)?) {
            Some((o, d)) if o == *owner => Ok(d),
            _ => Err(self.missing()),
        }
    }

    /// Facteur d'authentification présenté pour `op` : clé de sécurité, ou
    /// code. `None` : pas de MFA. MFA perdu et pas encore relu : refusé.
    #[allow(clippy::too_many_arguments)]
    fn mfa_check(
        &mut self,
        u: &Id,
        from: &[u8],
        op: MfaOperation,
        params: &[u8],
        code: &str,
        assertion: Option<&mfa::Assertion>,
        now: u64,
    ) -> Option<Result<(), Refusal>> {
        if self.twofa_unknown.contains(u) {
            return Some(Err(Refusal::Unauthorized));
        }
        let node = self.node_id();
        let t = self.twofa.get_mut(u)?;
        let Some(a) = assertion else {
            return Some(t.verify(code, now));
        };
        let scope = mfa_scope(from, u, op, mfa::binding(params));
        match self.mfa_challenges.verify(&node, &scope, &mut t.keys, a, webauthn::Port::Any, now) {
            Ok(()) => {
                t.unlock();
                Some(Ok(()))
            }
            Err(e) => {
                if e == webauthn::WebauthnError::Cloned {
                    let priv_node = self.priv_node();
                    let _ = self.channel.post_info_to(&priv_node, u, crate::mfa::CLONED_NOTICE, now);
                }
                Some(Err(Refusal::Unauthorized))
            }
        }
    }

    /// Opération sensible différée ; tous les appareils de l'Utilisateur
    /// sont prévenus (message adressé) et peuvent l'annuler.
    fn defer(&mut self, u: Id, kind: crate::user2fa::PendingKind, delay: u64, now: u64) -> Response {
        let list = self.pending_ops.entry(u).or_default();
        // Retrait du MFA déjà programmé : pas de second.
        if let Some(p) = list.iter().find(|p| p.kind == kind && kind == crate::user2fa::PendingKind::Remove2fa) {
            return Response::Deferred { id: p.id, due_at: p.due_at };
        }
        if list.len() >= MAX_PENDING_OPS {
            return Response::Failure(Refusal::RateLimited);
        }
        let id = now.saturating_mul(100) + list.len() as u64 % 100;
        let due = now + delay;
        let text = kind.notice(delay / 3_600);
        list.push(crate::user2fa::Pending { id, kind, created_at: now, due_at: due });
        let priv_node = self.priv_node();
        let _ = self.channel.post_info_to(&priv_node, &u, &text, now);
        Response::Deferred { id, due_at: due }
    }

    /// Versions passées oubliées avant `before` (0 : toutes).
    pub fn purge_history(&mut self, u: &Id, before: u64) {
        if let Some(h) = self.root_history.get_mut(u) {
            h.retain(|v| before != 0 && v.replaced_at >= before);
        }
    }

    /// Exécute les opérations différées arrivées à échéance.
    pub fn run_due_ops(&mut self, now: u64) -> usize {
        let due: Vec<(Id, crate::user2fa::Pending)> = self
            .pending_ops
            .iter()
            .flat_map(|(u, v)| v.iter().filter(|p| p.due_at <= now).map(move |p| (*u, p.clone())))
            .collect();
        for (u, p) in &due {
            if let Some(v) = self.pending_ops.get_mut(u) {
                v.retain(|x| x.id != p.id);
            }
            match &p.kind {
                crate::user2fa::PendingKind::Rotate { new_user, salt, envelopes } => {
                    let (Ok(new), Ok(salt)) = (hex::decode(new_user), hex::decode(salt)) else { continue };
                    let Ok(new) = <Id>::try_from(new) else { continue };
                    if self.users.contains_key(u) && !self.users.contains_key(&new) {
                        self.rotate_user(*u, new, salt, now);
                        self.keep_envelopes(u, envelopes.iter().filter_map(|e| e.open()).collect());
                    }
                }
                crate::user2fa::PendingKind::Purge { before } => self.purge_history(u, *before),
                crate::user2fa::PendingKind::Remove2fa => {
                    self.twofa.remove(u);
                    self.twofa_unknown.remove(u);
                }
            }
        }
        self.pending_ops.retain(|_, v| !v.is_empty());
        for r in self.rotations.values_mut() {
            r.expire(now);
        }
        due.len()
    }

    /// Enveloppes de la rotation de `old`, gardées 30 jours.
    fn keep_envelopes(&mut self, old: &Id, envelopes: Vec<s3m_protocol::rotation::RotationEnvelope>) {
        if let Some(r) = self.rotations.get_mut(old) {
            r.envelopes = envelopes.iter().map(Into::into).collect();
        }
    }

    /// Enveloppe d'un appareil d'une identité révoquée par rotation, remise
    /// une fois (`securite.incidents-compromissions#autres-appareils`).
    /// Sans enveloppe (ou déjà remise) : la succession signée.
    fn fetch_rotation(&mut self, cred: Option<&Credential>, from: &[u8], local: &[u8], now: u64) -> Result<Response, Refusal> {
        let Some(Credential::User { user_id, proof }) = cred else {
            return Err(Refusal::Unauthorized);
        };
        let old = id32(user_id)?;
        let r = self.rotations.get_mut(&old).ok_or(Refusal::Unauthorized)?;
        let known = r.salts.iter().filter_map(|s| hex::decode(s).ok()).any(|s| {
            derive_k_attach_as_node(&self.priv_node, &old, &s).is_ok_and(|k| verify_connector_proof(&k, from, local, proof))
        });
        if !known {
            return Err(Refusal::Unauthorized);
        }
        r.expire(now);
        Ok(match r.take(from) {
            Some(e) => Response::RotationEnvelope(e),
            None => self.succession(&old),
        })
    }

    /// Identité actuelle d'une identité remplacée, et date du dernier
    /// remplacement ; elle-même sinon.
    fn current_identity(&self, u: &Id) -> (Id, u64) {
        let (mut cur, mut at) = (*u, 0);
        // Une identité révoquée ne revient jamais : pas de cycle.
        while let Some((r, to)) = self.rotations.get(&cur).and_then(|r| Some((r, unhex_id(&r.to)?))) {
            (cur, at) = (to, r.at);
        }
        (cur, at)
    }

    /// Succession « `old` → identité actuelle », signée par ce Nœud, même
    /// après plusieurs rotations (`protocols.partage#apres-rotation`).
    fn succession(&self, old: &Id) -> Response {
        let (new_user_id, rotated_at) = self.current_identity(old);
        let s = s3m_protocol::share::Succession { old_user_id: *old, new_user_id, rotated_at };
        Response::UserSuccession(s3m_protocol::share::sign_succession(&self.priv_node, &s))
    }

    /// Transfère le compte de `old` à `new` et révoque `old`.
    pub fn rotate_user(&mut self, old: Id, new: Id, new_salt: Vec<u8>, now: u64) {
        let Some(mut acc) = self.users.remove(&old) else {
            return;
        };
        // Ancien sel : il authentifie encore `FetchRotation`.
        let mut salts = vec![hex::encode(&acc.salt)];
        salts.extend(self.salts.previous_salt(&hex::encode(old), now).map(hex::encode));
        self.rotations.insert(old, crate::rotation::Rotated { salts, at: now, to: hex::encode(new), envelopes: Vec::new() });
        acc.salt = new_salt;
        self.users.insert(new, acc);
        self.usage.lock().unwrap().rename_user(&old, &new);
        self.store.rename_owner(Space::UserBlock, &old, &new);
        fn mv<V>(m: &mut HashMap<Id, V>, old: &Id, new: Id) {
            if let Some(v) = m.remove(old) {
                m.insert(new, v);
            }
        }
        // Descripteur gardé, encore scellé par l'ancienne identité : l'appareil
        // qui change d'identité l'ouvre et le scelle pour la nouvelle.
        mv(&mut self.root_seals, &old, new);
        mv(&mut self.root_history, &old, new);
        mv(&mut self.root_since, &old, new);
        mv(&mut self.root_by, &old, new);
        mv(&mut self.space_guards, &old, new);
        mv(&mut self.inactivity_days, &old, new);
        mv(&mut self.user_labels, &old, new);
        mv(&mut self.last_user_ip, &old, new);
        mv(&mut self.released, &old, new);
        mv(&mut self.undispersed, &old, new);
        mv(&mut self.twofa, &old, new);
        mv(&mut self.devices, &old, new);
        mv(&mut self.device_seen, &old, new);
        mv(&mut self.revoked_shares, &old, new);
        if self.twofa_unknown.remove(&old) {
            self.twofa_unknown.insert(new);
        }
        self.pending_ops.remove(&old);
        self.last_active.remove(&old);
        self.last_active.insert(new, now);
        if self.auto_attached.remove(&old) {
            self.auto_attached.insert(new);
        }
        if self.adopt_next_root.remove(&old) {
            self.adopt_next_root.insert(new);
        }
        for (u, _) in self.dispersal_queue.iter_mut() {
            if *u == old {
                *u = new;
            }
        }
        self.reclaim.retain(|r| r.user != old);
        self.revoked_users.insert(old);
        self.renamed_users.push((old, new));
    }

    /// État de la racine renvoyé au Connecteur, avec le blocage en cours.
    fn root_state(&self, u: &Id, from: &[u8], committed: bool) -> Response {
        let acc = &self.users[u];
        let g = self.space_guards.get(u);
        Response::RootState {
            committed,
            current_root: acc.root.to_vec(),
            quota_bytes: acc.quota_bytes,
            used_bytes: acc.used_bytes,
            current_root_seal: self.root_seals.get(u).cloned().unwrap_or_default(),
            alert: g.and_then(|g| g.alert.clone()),
            approved_root: g.map(|g| g.approved_root.clone()).unwrap_or_default(),
            held_approved: !from.is_empty() && g.is_some_and(|g| g.approve_next == from),
        }
    }

    /// Blocages écrits sur disque avant la réponse (`space_guard`) ; aucun
    /// dans les tests en mémoire.
    fn save_guards(&self) -> Result<(), Refusal> {
        match &self.root_log {
            Some(log) => crate::space_guard::save(log.dir(), &self.space_guards).map_err(|_| Refusal::Maintenance),
            None => Ok(()),
        }
    }

    /// Applique une validation de racine acceptée : version remplacée
    /// gardée dans l'historique, descripteur mis à jour ; `by` : `PeerId`
    /// de l'appareil qui l'a validée (vide : inconnu).
    fn apply_root(&mut self, u: Id, new: Id, root_seal: Vec<u8>, now: u64, by: &[u8]) {
        let Some(acc) = self.users.get_mut(&u) else { return };
        let changed = acc.root != new;
        let old = acc.root;
        acc.root = new;
        // Version remplacée gardée (`protocols.historique-versions`).
        if changed && old != [0; 32] && self.history_retention_s > 0 {
            let from = self.root_since.get(&u).copied().unwrap_or(0);
            let seal = self.root_seals.get(&u).cloned().unwrap_or_default();
            self.root_history.entry(u).or_default().push(
                s3m_protocol::exchange::RootVersion {
                    root: old.to_vec(),
                    root_seal: seal,
                    valid_from: from,
                    replaced_at: now,
                    committed_by: self.root_by.get(&u).cloned().unwrap_or_default(),
                },
            );
            // Trop de versions : la plus brève part. Une rafale de versions
            // ne chasse donc jamais celles qui ont duré.
            let h = self.root_history.entry(u).or_default();
            if h.len() > MAX_ROOT_VERSIONS {
                let brief = (0..h.len()).min_by_key(|i| h[*i].replaced_at.saturating_sub(h[*i].valid_from));
                brief.map(|i| h.remove(i));
            }
        }
        if changed {
            self.root_since.insert(u, now);
            if by.is_empty() {
                self.root_by.remove(&u);
            } else {
                self.root_by.insert(u, by.to_vec());
            }
        }
        self.prune_history(&u, now);
        // Descripteur : remplacé s'il est fourni ; effacé si la
        // racine change sans lui (jamais de descripteur périmé).
        if !root_seal.is_empty() {
            self.root_seals.insert(u, root_seal);
        } else if changed {
            self.root_seals.remove(&u);
        }
    }

    /// Rejoue le journal des validations sur l'état chargé au démarrage
    /// (`root_log`) ; rend le nombre de validations rétablies.
    pub fn replay_root_log(&mut self) -> usize {
        let Some(log) = self.root_log.clone() else { return 0 };
        let mut n = 0;
        let id = |x: &str| hex::decode(x).ok().and_then(|b| <Id>::try_from(b).ok());
        for r in log.read_all() {
            let (Some(u), Some(base), Some(root), Ok(seal)) =
                (id(&r.user), id(&r.base), id(&r.root), hex::decode(&r.seal))
            else {
                continue;
            };
            let Some(acc) = self.users.get(&u) else { continue };
            // Seule la suite exacte de l'état chargé s'applique : une
            // validation déjà comprise dans l'état est ignorée.
            if acc.root != base {
                continue;
            }
            if base == root && (seal.is_empty() || self.root_seals.get(&u) == Some(&seal)) {
                continue;
            }
            self.adopt_next_root.remove(&u);
            self.apply_root(u, root, seal, r.at, &hex::decode(&r.by).unwrap_or_default());
            n += 1;
        }
        n
    }

    /// Versions au-delà de la durée de conservation oubliées.
    fn prune_history(&mut self, u: &Id, now: u64) {
        if self.clock_freeze.is_some() {
            return;
        }
        let keep = self.history_retention_s;
        if let Some(h) = self.root_history.get_mut(u) {
            h.retain(|v| keep > 0 && v.replaced_at.saturating_add(keep) > now);
            if h.is_empty() {
                self.root_history.remove(u);
            }
        }
    }

    /// Réponse « en maintenance » d'un partenaire : tolérée (sans
    /// manquement) pour un épisode de 24 h au plus et un épisode par
    /// période de 7 jours ; au-delà, elle vaut manquement.
    pub fn maintenance_tolerated(&mut self, p: &Id, now: u64) -> bool {
        let Some(st) = self.partners.get_mut(p) else {
            return false;
        };
        let ongoing = st.maint_since != 0 && now <= st.maint_last.saturating_add(MAINTENANCE_GAP_S);
        if !ongoing {
            if st.maint_since != 0 && now < st.maint_since.saturating_add(MAINTENANCE_PERIOD_S) {
                st.maint_last = now;
                return false;
            }
            st.maint_since = now;
        }
        st.maint_last = now;
        now <= st.maint_since.saturating_add(MAINTENANCE_MAX_S)
    }

    /// Fragment absent : perdu avec un volume pendant la maintenance.
    fn missing(&self) -> Refusal {
        if self.maintenance {
            Refusal::Maintenance
        } else {
            Refusal::NotFound
        }
    }

    /// Purge les fragments des Nœuds silencieux depuis au moins
    /// `SILENT_NODE_RETENTION_SECONDS` ; rend le nombre de Nœuds purgés.
    pub fn purge_silent_partners(&mut self, now: u64) -> usize {
        if self.clock_freeze.is_some() {
            return 0;
        }
        let silent: Vec<Id> = self
            .partners
            .iter()
            .filter(|(_, s)| s.last_seen + SILENT_NODE_RETENTION_SECONDS <= now)
            .map(|(id, _)| *id)
            .collect();
        let owners = self.store.owners(Space::Fragment);
        let mut purged = 0;
        for p in silent.iter().filter(|p| owners.contains(p)) {
            self.store.remove_owner(Space::Fragment, p);
            if let Some(st) = self.partners.get_mut(p) {
                st.ledger.hosted_by_partner = 0;
            }
            purged += 1;
        }
        purged
    }

    /// Contrôle de la base dû (`protocols.stockage-physique#surveillance-base`) ?
    /// Vrai une fois par [`STORE_CHECK_PERIOD_S`] ; le premier, 24 h après
    /// l'installation.
    pub fn store_check_if_due(&mut self, now: u64) -> bool {
        let last = self.last_store_check;
        if last != 0 && last <= now && now - last < STORE_CHECK_PERIOD_S {
            return false;
        }
        self.last_store_check = now;
        last != 0
    }

    /// [`Self::purge_silent_partners`] une fois toutes les
    /// [`SILENT_PURGE_PERIOD_S`]. `None` : pas dû, ou horloge douteuse.
    pub fn purge_silent_if_due(&mut self, now: u64) -> Option<usize> {
        let last = self.last_silent_purge;
        if self.clock_freeze.is_some() || (last <= now && now - last < SILENT_PURGE_PERIOD_S) {
            return None;
        }
        self.last_silent_purge = now;
        Some(self.purge_silent_partners(now))
    }
}

/// Multiaddrs d'échange de blocs d'un Nœud depuis son entrée DHT : adresse
/// TCP directe d'abord, puis les adresses publiées (QUIC, relais).
pub fn entry_multiaddrs(node_id: &Id, envelope: &[u8]) -> Vec<String> {
    let Some((addrs, direct)) = s3m_protocol::entries::node_entry_addrs(envelope) else {
        return Vec::new();
    };
    let mut out: Vec<String> = direct
        .and_then(|(ip, port)| crate::partnering::multiaddr(node_id, &ip, port))
        .into_iter()
        .collect();
    for a in addrs {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// `ip/port` d'une entrée DHT Node.
pub fn entry_addr(envelope: &[u8]) -> Option<(String, u16)> {
    let env = flatbuffers::root::<fbd::DhtEnvelope>(envelope).ok()?;
    let e = fbd::root_as_node_entry(env.payload()?.bytes()).ok()?;
    Some((e.ip()?.to_string(), e.port()))
}

/// Successeur annoncé par l'entrée DHT Node (enveloppe déjà validée par
/// l'adaptateur DHT) de `node_id`, si son `migration_pointer` est valide.
pub fn successor_from_node_entry(envelope: &[u8], node_id: &Id) -> Option<Id> {
    let env = flatbuffers::root::<fbd::DhtEnvelope>(envelope).ok()?;
    let e = fbd::root_as_node_entry(env.payload()?.bytes()).ok()?;
    let p = e.migration_pointer()?;
    let rec = e.pub_node_recovery()?;
    verify_migration_pointer(p, rec.bytes(), node_id, None)
        .ok()?
        .try_into()
        .ok()
}

/// Rafraîchit [`NodeService::successors`] depuis la DHT pour tous les Nœuds
/// propriétaires de fragments hébergés.
pub async fn refresh_successors(
    service: &crate::service_lock::ServiceLock<NodeService>,
    dht: &crate::dht_directory::DhtNode,
) -> Result<(), crate::dht_directory::DhtNodeError> {
    let owners: Vec<Id> = {
        let s = service.lock().unwrap();
        s.store.owners(Space::Fragment)
    };
    for owner in owners {
        let env = dht.get(owner.to_vec()).await?;
        let name = env
            .as_deref()
            .and_then(s3m_protocol::entries::node_entry_name);
        let next = env.and_then(|env| successor_from_node_entry(&env, &owner));
        let mut s = service.lock().unwrap();
        match name {
            Some(n) => s.partner_names.insert(owner, n),
            None => s.partner_names.remove(&owner),
        };
        match next {
            Some(n) => s.successors.insert(owner, n),
            None => s.successors.remove(&owner),
        };
    }
    Ok(())
}

// ---------------------------------------------------------------- transport

/// `pub_node` d'un `PeerId` Ed25519 (Nœud), sinon `None` (Connecteur
/// éphémère compris : il n'est pas partenaire).
pub fn node_id_of(peer: &PeerId) -> Option<Id> {
    let mh = peer.as_ref();
    if mh.code() != 0 {
        return None;
    }
    identity::PublicKey::try_decode_protobuf(mh.digest())
        .ok()?
        .try_into_ed25519()
        .ok()
        .map(|k| k.to_bytes())
}

/// Trame préfixée `u32be` ; au-delà de `MAX_MESSAGE_BYTES`, le corps n'est
/// pas lu.
#[derive(Debug, Clone)]
pub enum Frame {
    Data(Vec<u8>),
    TooLarge,
}

/// Codec `/s3m/blocks/1`.
#[derive(Debug, Clone, Default)]
pub struct FrameCodec;

async fn read_frame<T: futures::AsyncRead + Unpin + Send>(io: &mut T) -> std::io::Result<Frame> {
    let mut len = [0u8; 4];
    io.read_exact(&mut len).await?;
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_MESSAGE_BYTES {
        return Ok(Frame::TooLarge);
    }
    // Mémoire prise au fil des octets reçus, jamais sur la seule annonce.
    let mut buf = Vec::new();
    io.take(n as u64).read_to_end(&mut buf).await?;
    if buf.len() < n {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Frame::Data(buf))
}

async fn write_frame<T: futures::AsyncWrite + Unpin + Send>(
    io: &mut T,
    f: Frame,
) -> std::io::Result<()> {
    let Frame::Data(d) = f else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    io.write_all(&(d.len() as u32).to_be_bytes()).await?;
    io.write_all(&d).await?;
    io.close().await
}

impl request_response::Codec for FrameCodec {
    type Protocol = StreamProtocol;
    type Request = Frame;
    type Response = Frame;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> std::io::Result<Frame>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        read_frame(io).await
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> std::io::Result<Frame>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        read_frame(io).await
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        f: Frame,
    ) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        write_frame(io, f).await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        f: Frame,
    ) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        write_frame(io, f).await
    }
}

/// Erreurs de transport.
#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    #[error("réseau : {0}")]
    Network(String),
    #[error("adresse sans /p2p/<PeerId>")]
    NoPeerId,
    #[error("réponse refusée : {0}")]
    Refused(#[from] Refusal),
    #[error("service arrêté")]
    Stopped,
}

pub(crate) type Reply = oneshot::Sender<Result<Response, ExchangeError>>;

pub(crate) enum Cmd {
    ListenAddr(oneshot::Sender<Option<Multiaddr>>),
    /// Requête, avec l'Utilisateur auquel ses octets sont attribués
    /// (`crate::usage::attribute`).
    Request(Box<(Multiaddr, Request, Reply, Option<Id>)>),
}

#[derive(libp2p::swarm::NetworkBehaviour)]
struct Behaviour {
    rr: request_response::Behaviour<FrameCodec>,
    identify: libp2p::identify::Behaviour,
}

/// Construit un swarm d'échange de blocs (partagé avec le Connecteur par
/// copie de ce motif : identité fournie, TCP + Noise + Yamux, prologue et
/// protocoles du réseau courant, `network.reseaux`).
fn build_swarm(keypair: identity::Keypair) -> Result<Swarm<Behaviour>, ExchangeError> {
    let net = |e: &dyn std::fmt::Display| ExchangeError::Network(e.to_string());
    let n = s3m_protocol::network::current();
    Ok(libp2p::SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(tcp::Config::default(), crate::net::noise_upgrade(n), yamux::Config::default)
        .map_err(|e| net(&e))?
        .with_behaviour(|key| Behaviour {
            rr: request_response::Behaviour::new(
                [(StreamProtocol::new(s3m_protocol::network::blocks_protocol(n)), ProtocolSupport::Full)],
                request_response::Config::default().with_request_timeout(Duration::from_secs(30)),
            ),
            identify: crate::net::identify_behaviour(key, n),
        })
        .map_err(|e| net(&e))?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build())
}

/// Serveur d'échange de blocs d'un Nœud (et client vers ses partenaires).
pub struct BlockServer {
    peer_id: PeerId,
    tx: mpsc::Sender<Cmd>,
}

impl BlockServer {
    /// Démarre l'écoute sur `listen` avec l'identité `priv_node` du service.
    pub async fn start(
        node_seed: [u8; 32],
        listen: Multiaddr,
        service: Arc<crate::service_lock::ServiceLock<NodeService>>,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Result<Self, ExchangeError> {
        let net = |e: &dyn std::fmt::Display| ExchangeError::Network(e.to_string());
        let secret =
            identity::ed25519::SecretKey::try_from_bytes(node_seed).map_err(|e| net(&e))?;
        let keypair = identity::Keypair::from(identity::ed25519::Keypair::from(secret));
        let peer_id = keypair.public().to_peer_id();
        let mut swarm = build_swarm(keypair)?;
        swarm.listen_on(listen).map_err(|e| net(&e))?;
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(run(swarm, rx, Some(service), clock));
        Ok(Self { peer_id, tx })
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Poignée sur une boucle réseau existante (`crate::net`).
    pub(crate) fn from_parts(peer_id: PeerId, tx: mpsc::Sender<Cmd>) -> Self {
        Self { peer_id, tx }
    }

    /// Première adresse d'écoute, suffixée de `/p2p/<PeerId>`.
    pub async fn listen_addr(&self) -> Option<Multiaddr> {
        listen_addr(&self.tx, self.peer_id).await
    }

    /// Envoie une requête à un pair (`addr` suffixée de `/p2p/<PeerId>`).
    pub async fn request(&self, addr: Multiaddr, req: Request) -> Result<Response, ExchangeError> {
        request(&self.tx, addr, req).await
    }
}

async fn listen_addr(tx: &mpsc::Sender<Cmd>, peer_id: PeerId) -> Option<Multiaddr> {
    for _ in 0..50 {
        let (r, rx) = oneshot::channel();
        tx.send(Cmd::ListenAddr(r)).await.ok()?;
        if let Some(a) = rx.await.ok()? {
            return Some(a.with(Protocol::P2p(peer_id)));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    None
}

async fn request(
    tx: &mpsc::Sender<Cmd>,
    addr: Multiaddr,
    req: Request,
) -> Result<Response, ExchangeError> {
    let (r, rx) = oneshot::channel();
    tx.send(Cmd::Request(Box::new((addr, req, r, crate::usage::attributed()))))
        .await
        .map_err(|_| ExchangeError::Stopped)?;
    rx.await.map_err(|_| ExchangeError::Stopped)?
}

fn peer_of(addr: &Multiaddr) -> Option<PeerId> {
    match addr.iter().last() {
        Some(Protocol::P2p(p)) => Some(p),
        _ => None,
    }
}

/// Réponse décodée et taille reçue.
fn decode_frame_sized(f: Frame) -> (Result<Response, ExchangeError>, u64) {
    match f {
        Frame::TooLarge => (Err(Refusal::TooLarge.into()), 0),
        Frame::Data(d) => (decode_response(&d).map_err(Into::into), d.len() as u64),
    }
}

/// Opérations du swarm nécessaires à l'échange de blocs (swarm dédié, ou
/// swarm unique du Nœud : `crate::net`).
pub(crate) trait RrHost {
    fn rr(&mut self) -> &mut request_response::Behaviour<FrameCodec>;
    fn connected(&self, peer: &PeerId) -> bool;
    fn dial_addr(&mut self, addr: Multiaddr) -> Result<(), String>;
    fn listen_addr(&self) -> Option<Multiaddr>;
}

impl RrHost for Swarm<Behaviour> {
    fn rr(&mut self) -> &mut request_response::Behaviour<FrameCodec> {
        &mut self.behaviour_mut().rr
    }
    fn connected(&self, peer: &PeerId) -> bool {
        self.is_connected(peer)
    }
    fn dial_addr(&mut self, addr: Multiaddr) -> Result<(), String> {
        self.dial(addr).map_err(|e| e.to_string())
    }
    fn listen_addr(&self) -> Option<Multiaddr> {
        self.listeners().next().cloned()
    }
}

/// Réponse calculée hors de la boucle réseau, à envoyer par le swarm.
pub(crate) type Done = (request_response::ResponseChannel<Frame>, Frame);

/// Requête dont le service dépasse cette durée : signalée au journal.
pub const SLOW_REQUEST: Duration = Duration::from_secs(2);

/// Nom du type de requête (journal des requêtes lentes).
pub fn body_kind(b: &Body) -> &'static str {
    match b {
        Body::GetBlock { .. } => "GetBlock",
        Body::PutBlock { .. } => "PutBlock",
        Body::CommitRoot { .. } => "CommitRoot",
        Body::ReportIncident { .. } => "ReportIncident",
        Body::RenewGrant { .. } => "RenewGrant",
        Body::Delegate(_) => "Delegate",
        Body::StoreFragment { .. } => "StoreFragment",
        Body::Challenge { .. } => "Challenge",
        Body::FetchFragment { .. } => "FetchFragment",
        Body::Tombstone { .. } => "Tombstone",
        Body::OwnershipQuery { .. } => "OwnershipQuery",
        Body::Probe { .. } => "Probe",
        Body::NodeKeys => "NodeKeys",
        Body::ProposePartnership { .. } => "ProposePartnership",
        Body::Attach { .. } => "Attach",
        Body::EmergencyPut { .. } => "EmergencyPut",
        Body::EmergencyGet { .. } => "EmergencyGet",
        Body::EmergencyRelease { .. } => "EmergencyRelease",
        Body::ReadMessages { .. } => "ReadMessages",
        Body::PostMessage { .. } => "PostMessage",
        Body::RevokeShare { .. } => "RevokeShare",
        Body::ReleaseBlocks { .. } => "ReleaseBlocks",
        Body::ListBlocks { .. } => "ListBlocks",
        Body::ListFragments { .. } => "ListFragments",
        Body::ListRoots => "ListRoots",
        Body::PurgeRoots { .. } => "PurgeRoots",
        Body::BlockStatus { .. } => "BlockStatus",
        Body::RotateUser { .. } => "RotateUser",
        Body::FetchRotation => "FetchRotation",
        Body::Set2fa { .. } => "Set2fa",
        Body::Remove2fa { .. } => "Remove2fa",
        Body::GetMfaChallenge { .. } => "GetMfaChallenge",
        Body::AddSecurityKey { .. } => "AddSecurityKey",
        Body::RemoveSecurityKey { .. } => "RemoveSecurityKey",
        Body::ListPending => "ListPending",
        Body::CancelPending { .. } => "CancelPending",
        Body::ListDevices => "ListDevices",
        Body::StartMigration { .. } => "StartMigration",
        Body::MigrationStatus => "MigrationStatus",
        Body::HandoffDispersal { .. } => "HandoffDispersal",
        Body::CancelMigration { .. } => "CancelMigration",
        Body::FreezeForMigration { .. } => "FreezeForMigration",
        Body::ConcludeMigration { .. } => "ConcludeMigration",
        Body::RotateAttachment { .. } => "RotateAttachment",
        Body::GetUsage { .. } => "GetUsage",
        Body::FreezeSpace { .. } => "FreezeSpace",
        Body::UnfreezeSpace { .. } => "UnfreezeSpace",
    }
}

fn unhex_id(s: &str) -> Option<Id> {
    hex::decode(s).ok()?.try_into().ok()
}

/// Sert une requête entrante (hors de la boucle réseau : l'attente du
/// verrou du service ne bloque ni les connexions ni les autres échanges).
fn serve(
    service: &crate::service_lock::ServiceLock<NodeService>,
    peer: PeerId,
    local: PeerId,
    ip: Option<IpAddr>,
    data: &[u8],
    now: u64,
) -> Vec<u8> {
    let req = match decode_request(data) {
        Err(e) => return encode_response(&Response::Failure(e)),
        Ok(r) => r,
    };
    let user = match &req.credential {
        Some(Credential::User { user_id, .. }) => <[u8; 32]>::try_from(user_id.as_slice()).ok(),
        _ => None,
    };
    let kind = body_kind(&req.body);
    let start = std::time::Instant::now();
    let mut sv = service.lock().unwrap();
    let waited = start.elapsed();
    let upgrades = s3m_protocol::exchange::request_key_upgrades(data);
    if let (false, Some(st), Some(n)) =
        (upgrades.is_empty(), node_id_of(&peer).and_then(|n| sv.partners.get_mut(&n)), node_id_of(&peer))
    {
        follow_key_upgrade(st, &n, &upgrades, s3m_protocol::key_upgrade::current().as_ref(), now);
    }
    sv.caller_ip = ip;
    let r = sv.handle(&peer.to_bytes(), node_id_of(&peer), &local.to_bytes(), req, now);
    sv.caller_ip = None;
    let accepted = !matches!(r, Response::Failure(_));
    if let (Some(u), Some(ip), true) = (user, ip, accepted) {
        if sv.record_user_ips && sv.users.contains_key(&u) {
            sv.last_user_ip.insert(u, ip.to_string());
            sv.note_device_ip(&u, &peer.to_bytes(), &ip.to_string());
        }
    }
    // Mesures (`protocols.mesures-flux#noeud`) : appareil d'un Utilisateur
    // rattaché, ou partenaire (total seulement).
    let book = sv.usage.clone();
    let device = user.filter(|u| sv.users.contains_key(u));
    let partner = node_id_of(&peer).filter(|n| device.is_none() && sv.partners.contains_key(n));
    drop(sv);
    let out = encode_response(&r);
    if let Some(u) = device {
        // Un pair refusé n'est pas un appareil de l'Utilisateur qu'il nomme.
        let mut b = book.lock().unwrap();
        if accepted || b.has_device(&u, &peer.to_bytes()) {
            b.device(&u, &peer.to_bytes(), now, data.len() as u64, out.len() as u64);
        }
    } else if let Some(n) = partner {
        book.lock().unwrap().link(&n, None, now, out.len() as u64, data.len() as u64);
    }
    let total = start.elapsed();
    if total >= SLOW_REQUEST {
        use crate::service_lock::secs;
        crate::service_lock::report(format!(
            "requête lente ({kind}) : {} s, dont {} s d'attente du verrou",
            secs(total),
            secs(waited)
        ));
    }
    out
}

/// Requête en vol : réponse attendue, pair, octets envoyés, Utilisateur
/// attribué.
type Inflight = (Reply, PeerId, u64, Option<Id>);
/// Requête en attente de connexion : trame, réponse, Utilisateur attribué.
type Waiting = (Vec<u8>, Reply, Option<Id>);

/// Machine d'état de l'échange de blocs, indépendante du swarm.
pub(crate) struct ExchangeLoop {
    local: PeerId,
    service: Option<Arc<crate::service_lock::ServiceLock<NodeService>>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    waiting: HashMap<PeerId, Vec<Waiting>>,
    /// Requêtes en vol : réponse attendue, pair, octets envoyés, Utilisateur
    /// attribué.
    inflight: HashMap<OutboundRequestId, Inflight>,
    /// Mesures de flux (verrou propre, jamais celui du service).
    usage: Option<Arc<std::sync::Mutex<crate::usage::UsageBook>>>,
    peer_ips: HashMap<PeerId, IpAddr>,
    done_tx: mpsc::UnboundedSender<Done>,
    done_rx: Option<mpsc::UnboundedReceiver<Done>>,
}

impl ExchangeLoop {
    pub(crate) fn new(
        local: PeerId,
        service: Option<Arc<crate::service_lock::ServiceLock<NodeService>>>,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        let (done_tx, done_rx) = mpsc::unbounded_channel();
        let usage = service.as_ref().map(|s| s.lock().unwrap().usage.clone());
        Self {
            usage,
            local,
            service,
            clock,
            waiting: HashMap::new(),
            inflight: HashMap::new(),
            peer_ips: HashMap::new(),
            done_tx,
            done_rx: Some(done_rx),
        }
    }

    /// Réponses prêtes, à faire suivre par [`Self::on_done`] (pris une fois,
    /// par la boucle réseau).
    pub(crate) fn take_done(&mut self) -> mpsc::UnboundedReceiver<Done> {
        self.done_rx.take().expect("réponses prises une seule fois")
    }

    pub(crate) fn on_done(&mut self, sw: &mut dyn RrHost, (channel, frame): Done) {
        let _ = sw.rr().send_response(channel, frame);
    }

    pub(crate) fn on_cmd(&mut self, sw: &mut dyn RrHost, cmd: Cmd) {
        match cmd {
            Cmd::ListenAddr(r) => {
                let _ = r.send(sw.listen_addr());
            }
            Cmd::Request(b) => {
                let (addr, req, reply, user) = *b;
                let Some(peer) = peer_of(&addr) else {
                    let _ = reply.send(Err(ExchangeError::NoPeerId));
                    return;
                };
                let bytes = encode_request(&req);
                if bytes.len() > MAX_MESSAGE_BYTES {
                    let _ = reply.send(Err(Refusal::TooLarge.into()));
                    return;
                }
                if sw.connected(&peer) {
                    let n = bytes.len() as u64;
                    let id = sw.rr().send_request(&peer, Frame::Data(bytes));
                    self.inflight.insert(id, (reply, peer, n, user));
                } else {
                    let first = !self.waiting.contains_key(&peer);
                    self.waiting.entry(peer).or_default().push((bytes, reply, user));
                    if first {
                        if let Err(e) = sw.dial_addr(addr) {
                            self.unreachable(&peer);
                            for (_, r, _) in self.waiting.remove(&peer).unwrap_or_default() {
                                let _ = r.send(Err(ExchangeError::Network(e.clone())));
                            }
                        }
                    }
                }
            }
        }
    }

    /// Connexion établie : adresse IP du pair (hors relais), requêtes en attente.
    pub(crate) fn on_connected(&mut self, sw: &mut dyn RrHost, peer: PeerId, remote: &Multiaddr) {
        if !remote.iter().any(|p| matches!(p, Protocol::P2pCircuit)) {
            for p in remote.iter() {
                match p {
                    Protocol::Ip4(v) => {
                        self.peer_ips.insert(peer, IpAddr::V4(v));
                    }
                    Protocol::Ip6(v) => {
                        self.peer_ips.insert(peer, IpAddr::V6(v));
                    }
                    _ => {}
                }
            }
        }
        for (bytes, r, user) in self.waiting.remove(&peer).unwrap_or_default() {
            let n = bytes.len() as u64;
            let id = sw.rr().send_request(&peer, Frame::Data(bytes));
            self.inflight.insert(id, (r, peer, n, user));
        }
    }

    /// Adresse IP d'un pair connecté (hors relais).
    pub(crate) fn ip_of(&self, peer: &PeerId) -> Option<IpAddr> {
        self.peer_ips.get(peer).copied()
    }

    /// Plus aucune connexion avec `peer`.
    pub(crate) fn on_gone(&mut self, peer: &PeerId) {
        self.peer_ips.remove(peer);
    }

    /// Dernier échange avec `peer` en échec : injoignable.
    fn unreachable(&self, peer: &PeerId) {
        if let (Some(b), Some(n)) = (&self.usage, node_id_of(peer)) {
            b.lock().unwrap().set_reachable(&n, false);
        }
    }

    pub(crate) fn on_dial_error(&mut self, peer: PeerId, error: String) {
        if self.waiting.contains_key(&peer) {
            self.unreachable(&peer);
        }
        for (_, r, _) in self.waiting.remove(&peer).unwrap_or_default() {
            let _ = r.send(Err(ExchangeError::Network(error.clone())));
        }
    }

    pub(crate) fn on_event(
        &mut self,
        sw: &mut dyn RrHost,
        ev: request_response::Event<Frame, Frame>,
    ) {
        match ev {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request {
                    request, channel, ..
                } => {
                    let resp = match (&self.service, request) {
                        (None, _) => Response::Failure(Refusal::Unauthorized),
                        (Some(_), Frame::TooLarge) => Response::Failure(Refusal::TooLarge),
                        (Some(s), Frame::Data(d)) => {
                            // Servie hors de la boucle : la réponse revient
                            // par `done_tx` (`on_done`).
                            let (s, clock, tx) = (s.clone(), self.clock.clone(), self.done_tx.clone());
                            let (local, ip) = (self.local, self.peer_ips.get(&peer).copied());
                            tokio::task::spawn_blocking(move || {
                                let out = serve(&s, peer, local, ip, &d, clock());
                                let _ = tx.send((channel, Frame::Data(out)));
                            });
                            return;
                        }
                    };
                    let _ = sw
                        .rr()
                        .send_response(channel, Frame::Data(encode_response(&resp)));
                }
                request_response::Message::Response {
                    request_id,
                    response,
                } => {
                    if let Some((r, peer, sent, user)) = self.inflight.remove(&request_id) {
                        let response = decode_frame_sized(response);
                        if let (Some(b), Some(n)) = (&self.usage, node_id_of(&peer)) {
                            let mut b = b.lock().unwrap();
                            b.link(&n, user.as_ref(), (self.clock)(), sent, response.1);
                            b.set_reachable(&n, true);
                            let refused = matches!(response.0, Ok(Response::Failure(Refusal::UpgradeRequired)));
                            b.set_update_required(&n, refused);
                        }
                        let _ = r.send(response.0);
                    }
                }
            },
            request_response::Event::OutboundFailure {
                request_id, error, ..
            } => {
                if let Some((r, peer, _, _)) = self.inflight.remove(&request_id) {
                    self.unreachable(&peer);
                    let _ = r.send(Err(ExchangeError::Network(error.to_string())));
                }
            }
            _ => {}
        }
    }
}

async fn run(
    mut swarm: Swarm<Behaviour>,
    mut rx: mpsc::Receiver<Cmd>,
    service: Option<Arc<crate::service_lock::ServiceLock<NodeService>>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
) {
    let mut el = ExchangeLoop::new(*swarm.local_peer_id(), service, clock);
    let mut done = el.take_done();
    loop {
        tokio::select! {
            cmd = rx.recv() => match cmd {
                None => return,
                Some(c) => el.on_cmd(&mut swarm, c),
            },
            Some(d) = done.recv() => el.on_done(&mut swarm, d),
            event = swarm.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                    el.on_connected(&mut swarm, peer_id, endpoint.get_remote_address());
                }
                SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } => el.on_gone(&peer_id),
                SwarmEvent::OutgoingConnectionError { peer_id: Some(p), error, .. } => {
                    el.on_dial_error(p, error.to_string());
                }
                SwarmEvent::Behaviour(BehaviourEvent::Rr(ev)) => el.on_event(&mut swarm, ev),
                _ => {}
            }
        }
    }
}



#[cfg(test)]
mod tests {
    use super::*;

    /// Un pair qui nomme un Utilisateur sans preuve ne compte pas comme l'un de
    /// ses appareils (`protocols.mesures-flux#noeud`).
    #[test]
    fn a_refused_peer_is_not_counted_as_a_device() {
        let user = [7u8; 32];
        let mut s = NodeService::new([1; 32]);
        let acc = UserAccount { salt: vec![1; s3m_core::k_attach::ATTACHMENT_LEN], quota_bytes: 1, used_bytes: 0, root: [0; 32] };
        s.users.insert(user, acc);
        let book = s.usage.clone();
        let service = crate::service_lock::ServiceLock::new(s);
        let cred = Credential::User { user_id: user.to_vec(), proof: vec![0; 32] };
        let data = s3m_protocol::exchange::encode_request(&Request { credential: Some(cred), body: Body::ListDevices });
        for _ in 0..3 {
            let out = serve(&service, PeerId::random(), PeerId::random(), None, &data, 1_000);
            assert!(matches!(decode_response(&out), Ok(Response::Failure(Refusal::Unauthorized))));
        }
        assert!(book.lock().unwrap().users.get(&hex::encode(user)).is_none_or(|u| u.devices.is_empty()));
    }
}
