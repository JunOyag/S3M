# SPEC_GAPS.md — Ambiguïtés ou incohérences découvertes en implémentant

Voir `AGENTS.md` §5 pour le protocole d'utilisation de ce fichier : un
agent qui rencontre un cas non couvert par `docs/` ajoute une entrée ici et
attend l'arbitrage de l'orchestrateur — il ne comble jamais le vide par une
improvisation silencieuse.

## Questions encore ouvertes (relevé du 2026-12-16)

Liste tenue à jour à chaque arbitrage ; le détail est dans l'entrée citée.

Arbitré le 2026-12-16, confirmé et fait le 2026-12-28 : **`network.reseaux` —
Protocoles libp2p standard sur QUIC** (un relais est servi avant Identify,
10 à 12 s ; règle gardée, filtrage seulement si un abus est constaté).

Arbitré le 2026-12-16 et fait le 2026-12-28 : **Modules testés mais jamais
appelés par les binaires** (cinq modules, quatre ids).

Arbitré et fait le 2026-12-22 : **`protocols.echange-blocs` — Purge des
partenaires silencieux jamais atteinte si le Nœud redémarre chaque jour** ;
**`protocols.stockage-physique` — Contrôle quotidien de la base jamais atteint
si le Nœud redémarre chaque jour**.

Arbitrés le 2026-12-16 et faits (fusionnés dans `main` le même jour) :
**Campagne de bout en bout du 2026-12-09 : correctifs non intégrés**
(`1f106a3` ; campagne rejouée, ABS-03 et ROT-01 intermittents) ; **Texte
système Windows en transit** (`613bf95`).

Arbitré et fait le 2026-12-17 : **`protocols.migration-noeud` —
Changement de Nœud sans aucune donnée récupérable** (spec, Nœud et
Connecteur ; scénario de bout en bout 5/5).

Arbitré et fait le 2026-12-23 : **`network.reseaux` — PeerId du Nœud
d'amorçage testnet** (`PeerId` mainnet fourni, testnet confirmé).

Arbitrés le 2026-12-23 et faits (2026-12-24) :
**`deploiement.configuration-noeud`, `deploiement.monitoring`, `securite.mfa`
— Trois ajouts**. Restent à essayer sur du matériel réel : Safari et Firefox,
une clé USB FIDO2, température et limite de conteneur sous Linux.

Encore ouvertes : aucune.

Format d'entrée :

```markdown
## <id concerné> — <titre court>
**Constat** : ...
**Question** : ...
**Impact si non résolu** : ...
**Résolution** : *(rempli par l'orchestrateur une fois tranché, avec la
référence du commit qui met à jour docs/ en conséquence)*
```

---

## `protocols.partage`, `deploiement.packaging` — QR code de contact illisible par une vraie caméra

**Constat** (2027-01-01, signalé par l'utilisateur) : depuis les invitations
hybrides, un code de contact (2 061 caractères) donne un QR code de 125 × 125
points. Il n'avait été lu que sur une image parfaite ; avec un peu de flou, d'angle
ou de bruit, jamais.
**Question** : comment l'échanger par caméra, sans annuaire ni perte de la clé ML-KEM ?
**Impact si non résolu** : ajout d'un contact par copier-coller seulement.
**Résolution** (2027-01-01 ; validée par l'utilisateur) : `protocols.partage#qr-anime`.
12 petits QR codes qui défilent, réunis par le lecteur ; format du code de contact
inchangé. Écarté : clé cherchée dans l'annuaire (format et publication à ajouter).

## `deploiement.packaging`, `crypto.identity-derivation`, `network.PhraseEvent` — Sauvegarde de la phrase de récupération

**Constat** (2027-01-01) : la phrase est affichée à la création, avec le conseil de
la noter, mais rien ne vérifie qu'elle l'est, et elle ne peut plus être revue sans
changer d'identité.
**Question** : comment aider l'utilisateur à la sauvegarder sans l'exposer ?
**Impact si non résolu** : identité perdue avec le dernier appareil.
**Résolution** (2027-01-01 ; validée par l'utilisateur, qui a demandé l'historique
des affichages et sa protection) : `deploiement.packaging#sauvegarde-phrase`.
Affichage possible jusqu'à la vérification, 4 mots ou 24, « Plus tard » permis.
Historique scellé et publié dans la fiche chiffrée ; code, empreinte ou mot de
passe Windows avant l'affichage. Écartés : phrase coupée en deux, « 25ᵉ mot »,
partage en parts (SLIP-39), phrase de passe sur le Connecteur.

## `network.dht-directory`, `deploiement.disaster-recovery`, `network.traversee-nat`, `protocols.echange-blocs` — Seconde passe de durcissement

**Constat** (2027-01-01) : relecture de sécurité. Les clés de recherche de
l'annuaire ne dépendaient pas toutes de la clé qui signe l'entrée ; la page
`#reprise` tenait la fiche de dispersion pour une preuve de rattachement, alors
que l'Utilisateur connaît aussi `K_attach` ; plusieurs pages ne bornaient pas ce
qu'un pair fait garder à un Nœud.
**Question** : quelles règles, sans gêner un usage normal ni attendre une
identité VDF pour chaque entrée ?
**Impact si non résolu** : un tiers peut gêner le service d'un Nœud ou l'accès
d'un autre Utilisateur.
**Résolution** (2027-01-01 ; corrections demandées par l'utilisateur, valeurs
choisies par l'orchestrateur) : clé de recherche dérivée du signataire
(`#cle-de-recherche`), champ `node_proof` ajouté à `DispersalEntry`
(`#reprise`), place de l'annuaire partagée par origine (`#place`), réponse la
plus récente retenue (`#lecture`), connexions entrantes bornées
(`#connexions-entrantes`), limites par Utilisateur
(`protocols.echange-blocs#limites`). Les anciennes clés de recherche ne sont pas
relues : le projet n'est pas en production.

## `network.dht-directory`, `deploiement.appairage-admin`, `protocols.partage`, `protocols.espace-secours`, `protocols.acces-applicatif` — Durcissement des entrées

**Constat** (2026-12-31) : relecture de sécurité. Plusieurs pages ne disaient
pas quoi faire d'une valeur choisie par un tiers : date future d'une entrée
d'annuaire, décompte des essais du canal d'administration, auteur d'un retrait
de partage, débit d'une relecture de secours, noms contenus dans un partage.
**Question** : quelles bornes, sans gêner un usage normal ?
**Impact si non résolu** : un tiers peut gêner le service d'un Nœud ou l'accès
d'un autre Utilisateur.
**Résolution** (2026-12-31 ; corrections demandées par l'utilisateur, valeurs
choisies par l'orchestrateur) : règles écrites dans les cinq pages. Essais
d'administration comptés par adresse et non par `PeerId` (il se remplace à
volonté), avec un total quotidien pour les adresses inconnues : un code à
6 chiffres se devinerait sinon depuis assez d'adresses.

## `protocols.api-s3` — Portée : ce PC, réseau local ou Internet

**Constat** (2026-12-31) : l'utilisateur demande de choisir sur un schéma qui
peut joindre l'API S3, avec les conséquences de chaque choix. L'interrupteur
unique ouvrait à la fois au réseau local et à Internet.
**Question** : qu'est-ce qui distingue les deux, S3m ne réglant pas la box ?
**Impact si non résolu** : utilisateur exposé à Internet en croyant n'ouvrir
qu'à son réseau.
**Résolution** (2026-12-31 ; validée par l'utilisateur) : « Réseau local »
refuse les adresses extérieures ; « Internet » demande l'adresse publique et
affiche la redirection à faire à la main. L'ancien interrupteur allumé devient
« Réseau local ». Le droit par défaut d'une clé ne vaut plus que pour les
nouveaux buckets de `/S3` (`docs/04-protocols/api-s3.md#portee`, `#droits`).

## `protocols.api-s3` — Buckets hors de `/S3`, droits par clé et par bucket

**Constat** (2026-12-30) : l'utilisateur demande qu'un bucket puisse désigner un
dossier quelconque, avec des droits par clé et par bucket. La page disait :
« Une clé donne accès à tout le dossier `/S3`, et à rien d'autre. »
**Question** : comment ouvrir un dossier hors de `/S3` sans exposer le reste ?
**Impact si non résolu** : fonction impossible, ou clés existantes étendues en
silence à d'autres dossiers.
**Résolution** (2026-12-30 ; validée par l'utilisateur) : lecture seule
proposée d'abord, aucune clé admise d'office, jamais l'espace entier, retrait
sans effet sur les fichiers (`docs/04-protocols/api-s3.md#buckets-relies`,
`#droits`). Les clés existantes gardent leur accès à `/S3`, et rien de plus.

## `protocols.api-s3` — Accès distant à l'API S3

**Constat** (2026-12-30) : l'utilisateur demande un interrupteur pour joindre
l'API S3 depuis une autre machine. La page disait : « Aucun réglage n'ouvre
l'API au réseau local. »
**Question** : quelle protection, sachant qu'une requête S3 signée circule en
clair sur HTTP ?
**Impact si non résolu** : fichiers lisibles sur le réseau, ou règle contournée
en silence.
**Résolution** (2026-12-30 ; accès distant décidé par l'utilisateur, moyens
choisis par l'orchestrateur) : interrupteur éteint par défaut ; HTTPS
obligatoire hors de cet ordinateur, TLS 1.3, autorité de certification propre à
l'appareil (`docs/04-protocols/api-s3.md#acces-distant`).

## `protocols.api-s3` — Exception à « aucun service réseau pour l'accès aux fichiers »

**Constat** (2026-12-30) : l'utilisateur demande une API compatible S3 pour
les logiciels de sauvegarde. `protocols.acces-applicatif` interdit tout
service réseau d'accès aux fichiers (WebDAV retiré en V3).
**Question** : refuser, ou admettre une exception, et avec quelles limites ?
**Impact si non résolu** : fonction impossible, ou règle contournée en silence.
**Résolution** (2026-12-30, validée par l'utilisateur) : exception écrite dans
les deux pages. Désactivée par défaut, boucle locale seulement, requêtes
signées, accès limité au dossier `/S3` (`docs/04-protocols/api-s3.md`).

## `protocols.integrite-lecture` — Lecture refusée au tout début d'une panne du Nœud

**Constat** (2026-12-30) : à la perte du Nœud, l'état des partenaires n'était
pas encore connu et valait « aucun en ligne ». Un fichier absent de l'appareil
était refusé jusqu'au premier sondage, fait partenaire par partenaire. La page
ne disait rien de cet intervalle.
**Question** : refuser, attendre le sondage, ou tenter la lecture ?
**Impact si non résolu** : message faux (« partenaires injoignables ») au
moment où la lecture de secours est la plus utile.
**Résolution** (2026-12-30, orchestrateur) : tenter la lecture ; état inconnu
distinct d'« aucun » ; partenaires sondés plusieurs à la fois
(`docs/04-protocols/integrite-lecture.md#noeud-hors-ligne`).

## `agilite.*` — Post-quantique : format, clés et bibliothèque

**Constat** (2026-12-28) : la Phase 7, reportée le 2026-11-19, est ouverte à
la demande de l'utilisateur. Les pages décrivaient une bascule avec période de
transition, un secret ML-KEM conservé par le Connecteur, et une clé ML-DSA-65
de « ~2,6 Ko » (c'est ML-DSA-87 ; ML-DSA-65 : 1 952 octets). Rien ne disait
comment lier la clé ML-DSA à une identité, ni ce que deviennent les tailles
publiées. Aucune bibliothèque post-quantique Rust n'a d'audit publié.
**Question** : quel format, quelles clés publiées, quelle bibliothèque ?
**Impact si non résolu** : une clé ML-DSA simplement signée par Ed25519
n'apporterait rien contre qui casse Ed25519.
**Résolution** (orchestrateur, 2026-12-28) :

1. **Hybride (tag 2) seul accepté**, sans option ni double format : projet pas
   en production, pas de compatibilité à garder (décision de l'utilisateur).
   Identités et Nœuds d'essai à recréer.
2. Aléa d'encapsulation **dérivé** de `priv_user` : aucun secret à conserver ;
   le champ `wrapped_shared_secret` devient inutile.
3. Clé de signature désignée par un **identifiant de 32 octets** engageant les
   deux clés publiques, celles-ci étant jointes à la signature : les champs
   `sig_pub_*` et les clés de recherche gardent leur taille.
4. Bibliothèque `aws-lc-rs`, dérogation au critère « auditée » notée dans
   `impl/TECH_STACK.md`, contrôle croisé par une seconde implémentation.
5. Rattachement manuel : l'opérateur ne saisit plus que l'identifiant. Le
   chiffré ML-KEM (1 088 octets) ne se recopie pas ; l'attachement vient du
   Connecteur, prouvé par `priv_user`
   (`protocols.partenariat-automatique#manuel`).
6. Invitations de partage, enveloppes de rotation et transport `libp2p` restent
   en X25519 (`agilite.k-attach-kem#limites`).
7. `node_id` et `user_id` restent la clé Ed25519, car `libp2p` n'authentifie
   que celle-ci (`PeerId`). La clé hybride d'une identité est jointe à ses
   signatures et **retenue au premier contact**. Une empreinte à la place de
   `node_id` aurait levé la limite du premier contact, mais demandé partout
   une correspondance `PeerId` ↔ identifiant, pour un transport qui reste
   classique (`agilite.signature-mldsa#identites`).
8. Ordre : briques du noyau, puis `K_attach`, puis signatures. Une page de
   spec passe au tag 2 avec l'étape qui la met en service.

## `agilite.migration-vehicule` — Changement d'algorithme sans changer d'identité

**Constat** (2026-12-28) : la page renvoyait à la procédure d'une identité
compromise : nouvelle phrase, nouvel identifiant de Nœud. Rien sur la
coexistence de logiciels à jour et anciens, alors que `agilite.tag-hybride`
excluait tout double format.
**Question** : quelle procédure simple pour l'Utilisateur, comment le Nœud
l'informe-t-il, que deviennent les partenaires non migrés ?
**Impact si non résolu** : un logiciel déjà installé ne peut pas apprendre ces
règles après coup.
**Résolution** (validée par l'utilisateur, 2026-12-28) : même identité, clés
dérivées des mêmes graines, avis signé par l'ancienne et la nouvelle clé, date
unique au moins 6 mois après la mise à jour, sans négociation. Un Connecteur à
jour garde 6 mois un Nœud en retard, avec avertissement. Un partenaire en
retard est traité comme silencieux. Précisé à la rédaction : la clé de secours
signe son propre avis ; un partenaire en retard peut toujours relire ses
fragments. Remplacer Ed25519 reste hors de cette page.

## Phases 3 à 5 — Protocole d'échange de blocs non spécifié

**Constat** (2026-11-19) : la spec décrit ce que s'échangent le Connecteur,
le Nœud et les partenaires (blocs, confirmations, tombstones, challenges
PoS, ordres de migration) mais **aucun format de message ni protocole
réseau** pour ces échanges — seule la DHT a un transport défini
(`network.dht-directory`).

**Question** : comment implémenter les ids qui en dépendent ?

**Impact si non résolu** : bloquant pour toute communication de blocs.

**Résolution** (orchestrateur, sur délégation de l'utilisateur, 2026-11-19) :
chaque id livre sa **logique** (règles, états, calculs, messages signés)
testée sans réseau ; le transport (messages libp2p requête/réponse entre
Connecteur, Nœud et partenaires) est une fonctionnalité à spécifier puis
implémenter, rattachée à `protocols.acces-applicatif`. Les notes de
`impl/status.yml` de chaque id concerné le rappellent.

**Mise à jour** (validée par l'utilisateur, 2026-11-20) : protocole spécifié
par `protocols.echange-blocs` (libp2p requête/réponse, authentification
Connecteur par `K_attach`, autorisation de secours signée par le Nœud avec
délégation et révocation par pointeur de migration, conservation de 6 mois
des fragments d'un Nœud silencieux).

---

## network.bootstrap — Rendezvous/STUN/TURN, `UserManifest`, récupération du bloc racine

**Constat** (2026-11-19) : la page cite les protocoles de rendez-vous libp2p
(Rendezvous / STUN / TURN) sans dire qui les opère ni où ; elle s'appuie sur
un cache `UserManifest` qu'aucun schéma ne définit ; son étape 4 suppose un
protocole d'échange de blocs Connecteur ↔ Nœud qui n'existe pas encore.

**Question** : que livre `network.bootstrap` en Phase 2 ?

**Impact si non résolu** : bloquant pour l'id.

**Résolution** (validée par l'utilisateur le 2026-11-19) : (1) liste de
Nœuds d'amorçage en configuration, traversée de NAT reportée à une
fonctionnalité séparée ; (2) cache local minimal (`node_id`, `fs_root_hash`,
horodatage) ; (3) étapes 1 à 3 livrées, étape 4 rattachée à
`protocols.acces-applicatif`. Précision ajoutée : le Node courant est
l'attachement au `timestamp` le plus récent. Page mise à jour.

---

## network.dht-directory — Identité libp2p du Connecteur

**Constat** (2026-11-19, en implémentant) : la page ne dit pas sous quelle
identité réseau le Connecteur se connecte à la DHT. Réutiliser `priv_user`
ou `sig_priv_user` comme clé libp2p publierait un `PeerId` reliant chaque
session à l'identité User, ce que la page cherche justement à éviter
(`pub_user` jamais publiée).

**Question** : quelle identité libp2p pour le Connecteur ?

**Impact si non résolu** : bloquant pour l'adaptateur Connecteur.

**Résolution** (orchestrateur, 2026-11-19) : identité **éphémère**, tirée
au hasard à chaque démarrage ; mode Kademlia client, aucune adresse
d'écoute. Page `network.dht-directory` mise à jour (« Rôles réseau et
identité libp2p »).

---

## network.vdf-verifier-pure — Fixture à `T = 100` : `π` non vérifiable

**Constat** (2026-11-19, en implémentant) : à `T = 100`, `chiavdf` accepte la
fixture quel que soit le contenu de `π` (200 positions × 2 bits testées).
Cause : `π = g^⌊2^T/ℓ⌋` avec `ℓ` premier d'environ 264 bits, donc `π` est
trivial pour `T < 264`. Le critère « rejet d'un `π` altéré » de la page est
intenable à ce `T`.

**Question** : quel `T` pour les fixtures ?

**Impact si non résolu** : bloquant pour clore `network.vdf-verifier-pure`.
Aucun impact sur le `T` de protocole (5 400 000), vérifié correct dès
`T = 1000`.

**Résolution** (orchestrateur, 2026-11-19) : fixtures à `T = 1000` (vérification
en ~6 ms). Page `network.vdf-verifier-pure` mise à jour (encadré « Pourquoi
pas `T = 100` »).

---

## Spec V3 — Intégration de `ST-S3M-2026-V3-modifications.md` et arbitrages

**Constat** : un document de modifications V2 → V3 (20/10/2026) était resté
hors dépôt, non intégré, en contradiction avec `impl/TECH_STACK.md`
(Connecteur TypeScript/Bun), avec l'arbitrage « vérification VDF native,
sans WASM » du 17/10 (contourné par `network.vdf-verifier-pure`) et avec
plusieurs pages Phase 0 marquées `done` (convention KDF, `K_block`, nonce
synthétique). Plusieurs points y étaient marqués ⚠ (précision à confirmer)
ou ❓ (ouvert).

**Question** : adopter la V3, et sous quelle forme figer ses points ⚠ et ❓ ?

**Impact si non résolu** : bloquant pour la Phase 2 (`network.dht-directory`)
et pour toute écriture de bloc.

**Résolution** (orchestrateur, validée par l'utilisateur le 2026-11-19) :

1. **Stack** : Connecteur en **Rust natif** ; dashboards en TypeScript
   statique ; plus aucune cible WASM ; nouveau crate `impl/protocol`
   (component `protocol`). `impl/TECH_STACK.md` réécrit.
2. **VDF** : `chiavdf` seul prouveur et vérificateur ; le vérificateur
   Wesolowski maison (`vdf_pure.rs`) et le harnais WASM sont retirés
   (règle « ne pas réimplémenter le VDF ») ; `network.vdf-verifier-pure`
   devient « Instrumentation et fixtures VDF ». λ = 1024 maintenu (la V3
   §2.1 citait 2048 par erreur).
3. **Convention KDF** : `info = "s3m/kdf/v1" ‖ L(label) ‖
   L(entrées publiques…)`, `L` = longueur sur 4 o big-endian, IKM = secret
   seul, sortie 32 o. `K_attach` reçoit l'étiquette `"attach"`. `K_wrap`
   entre dans la convention (`"master-key-wrap"`, versions en entrées
   publiques) — la V3 l'avait omis.
4. **`K_block`** = `KDF(master_key[version], "block", encryption_salt,
   u32(index))`, sel neuf à chaque réémission, trame de 65 536 o, nonce
   aléatoire, AAD = en-tête de version. **Le nonce synthétique est retiré**,
   ce qui lève aussi la revue cryptographique qu'il exigeait (entrée
   « Circularité » ci-dessous).
5. **❓1 `K_dispersal_block`** = `KDF(K_dispersal_content,
   "dispersal-block", sel_du_nœud)` : sel de 16 o neuf par émission d'un
   `IndexNode`, porté par le `Stripe` parent (`encryption_salt`, champ
   additif) et, pour la racine, par `DispersalRootPointer.dispersal_root_salt`.
6. **❓2** : la preuve VDF d'une entrée User porte sur `0x00 ‖ sig_pub_user`.
7. **❓3** : séparation de contexte uniforme — toute signature DHT porte sur
   `L("s3m/sig/<type>/v1") ‖ payload`, `migration_pointer` compris.
8. **❓4** (neutralisation d'un `EmergencyManifest` réconcilié) : reporté ;
   la réconciliation idempotente suffit.
9. **⚠ confirmés** : `file_identifier` par type d'entrée (`NODE`, `USER`,
   `DISP`, `EMRG`, d'où un `.fbs` par entrée), AAD des blobs DHT =
   `L(libellé) ‖ u16be(schema_version)`, lissage ancré sur l'époque Unix,
   jeton d'API locale de 256 bits remis par fragment d'URL, jeton WebSocket
   dans le premier message, **mêmes protections pour le dashboard Nœud**.
10. **Écarté** : la ligne « graine de `priv_node_recovery` =
    `KDF(seed, "node-recovery-signing")` » de la table V3 §3.1 —
    `priv_node_recovery` reste un chemin SLIP-0010 durci, comme arbitré pour
    `crypto.identity-derivation` (id `done`, non rouvert).

Ids rouverts : `crypto.symmetric-suite`, `crypto.k-attach`,
`crypto.k-block`, `crypto.k-dispersal`, `crypto.k-self`,
`crypto.k-node-self`, `crypto.master-key-chain`, `network.vdf-identity`,
`network.vdf-verifier-pure`. Nouveaux ids : 12 schémas `network.*`,
`protocols.ecriture-differee`. Commits doc : branche `docs/spec-v3`.

---

## crypto.k-attach — Chemin de dérivation BIP-39 → graine Ed25519 (32 octets)

**Constat** : `docs/03-crypto/k-attach.md` (et la note « seed BIP-39 » de sa
section Dérivation) suppose des identités Ed25519 de 32 octets dérivées d'une
seed BIP-39, mais aucune page `docs/` ne fixe le chemin de dérivation exact
(SLIP-0010 Ed25519 ? HKDF-SHA-512 ? autre ?), ni le préfixe de classe, ni le
chemin de nœud utilisé.

**Question** : quel chemin standard retenir pour aller de la phrase mnémonique
BIP-39 aux graines `priv_user` / `priv_node` de 32 octets ?

**Impact si non résolu** : **non bloquant** pour `impl/core` — les fonctions de
Phase 0 prennent la graine 32 octets en entrée, quelle que soit sa provenance.
À trancher avant l'implémentation de la génération d'identités côté Connecteur
et de `crypto.k-self` (récupération depuis la seed), sous peine de divergences
inter-implémentations sur la dérivation elle-même.

**Résolution** : tranché par l'orchestrateur le 2026-10-10 — schéma de
chemins BIP-39 → SLIP-0010 (ed25519, durci, `m/0x703270'/{0'|1'|2'}/<index>',
passphrase vide par défaut). Commit : a0dd36b (branche
`docs/identity-derivation`, doc seule — séparée de `feat/crypto-k-attach`
par la règle « une branche, un id »).


## crypto.master-key-chain — Chemin de dérivation de `master_key[version]`

**Constat** : `crypto.master-key-chain` promet qu'après une rotation, la
clé maîtresse est `mathématiquement indépendante` de l'ancienne, mais
aucune page ne dit d'où dérive `master_key[version]`. Avec le schéma de
chemins `m/<purpose>'/<role>'/<index>'` (`crypto.identity-derivation`),
si `master_key` ne dépend pas de l'index d'identité, l'incrément
d'index ne la change pas et l'indépendance promise ne tient pas.

**Question** : fixer un rôle dédié — piste : `m/<purpose>'/3'/version'`— un index par version de clé maîtresse — ou dériver `master_key[version]`
d'une autre branche ?

**Impact si non résolu** : non bloquant pour `crypto.identity-derivation`
(identités et clé de secours définies sans elle) ; bloquant pour
`crypto.master-key-chain` et toute rotation d'identité User (Phase 0).

**Résolution** : `master_key[version]` = clé enfant SLIP-0010 ed25519 durcie au chemin
`m/0x703270'/3'/version'` (même seed, même passphrase que l'identité). `version` est un
compteur indépendant de l'index d'identité, démarre à 0, borné par `uint16`. Le rôle 3'
ne signe jamais et ne sert à aucun échange DH. `master_key_chain` reste l'unique
mécanisme de lecture des versions antérieures (pas de re-dérivation depuis la seed).
Rotation d'identité seule : pas de nouvelle version ; nouvelle seed ou fuite de
`master_key` : nouvelle version + re-wrap de la chaîne. Documenté dans
`crypto.identity-derivation`, liens depuis `crypto.master-key-chain` et
`securite.incidents-compromissions`. Commit : a0dd36b (branche
`docs/identity-derivation`).

## crypto.k-block / crypto.k-dispersal — Circularité `block_hash` ↔ `K_block` / `K_dispersal_block` et taille utile du bloc

**Constat** : `docs/03-crypto/k-block.md` publie
`K_block = KDF(master_key[version], block_hash, encryption_salt)`, mais
`docs/04-protocols/integrite-lecture.md` décrit le Connecteur qui « recalcule
le hash du contenu (**ciphertext**) reçu et le compare au `block_hash`
attendu » — `block_hash` est donc le hash du **chiffré**, lequel est produit
avec `K_block` lui-même. La formule exige le hash du résultat du chiffrement
qui produit ce résultat : cercle vicieux, impossible à évaluer au moment de
l'écriture d'un bloc. **La même circularité frappe `crypto.k-dispersal`** :
`K_dispersal_block = KDF(K_dispersal_content, block_hash)`
(`docs/03-crypto/k-dispersal.md`) chiffre les blocs internes de l'arbre
d'index « sur le principe de `k-block` » — si `block_hash` y désigne comme en
lecture d'intégrité le hash du chiffré, la dérivation est circulaire pour la
même raison ; la page ne précise d'ailleurs pas quel `block_hash` (clair ?
chiffré ? quel niveau de l'arbre ?). Second constat : `overview.architecture`
fixe une taille
de bloc de 64 KiO avec « en-tête fixe » et `deploiement.formats-serialisation`
un en-tête de 2 octets ; avec la tag AEAD de 16 octets retenue pour
`crypto.symmetric-suite`, la place utile dans les 65 536 octets n'est pas
explicitée — 64 KiO de clair (chiffré à 65 536 + 18 o ?) ou 64 KiO de chiffré
(clair à 65 518 o ?), sachant que `fs.FileBlock` impose un padding « jusqu'à
la taille fixe du bloc » sans préciser de quel côté.

**Question** : (1) remplacer `block_hash` dans les deux formules par un
identifiant **calculable avant chiffrement** — piste : dérivation par **rang**
du bloc (position dans le fichier / niveau de l'arbre d'index) +
`encryption_salt` **neuf à chaque réémission** du
bloc (le salt réelant le hasard du chiffrement et restant porté par
`fs.DirectoryEntry`) ; ou un autre préfixe/champ déjà disponible avant
chiffrement ? Quel `block_hash` exact pour les niveaux de l'arbre d'index
dispersal ? (2) Les 64 KiO désignent-ils le clair ou le chiffré — la tag
(16 o) et l'en-tête (2 o) sont-elles déduites de cette taille, et que vaut
donc la taille utile par bloc ?

**Impact si non résolu** : **bloquant** pour l'écriture de blocs via
`crypto.k-block` **et** `crypto.k-dispersal` (formules publiées non
évaluables) et pour la
composition clé+AEAD de `crypto.symmetric-suite` (AAD, budget de taille du
bloc). Non détecté par les tests existants : `k_block_vectors` et
`k_dispersal_vectors` tiennent `block_hash` en
entrée opaque, la circularité n'apparaît qu'à
l'intégration écriture→lecture.

**Résolution** : tranché par l'orchestrateur le 2026-10-11 (date corrigée : la
version précédente indiquait 2026-11-10) — *doc d'abord,
code ensuite*.

1. **Blocs adressés par contenu → chiffrement déterministe.** Le nonce est
   **synthétique** : `nonce = 12 premiers octets de HMAC-SHA256(K_nonce,
   u32(len(AAD)) ‖ AAD ‖ clair)` (encodage canonique, u32 gros-boutiste),
   **stocké en préfixe** de la trame. `K_nonce = HKDF-SHA256(K_enc,
   info = "s3m/synthetic-nonce/v1")` sans sel — règle générique de
   `crypto.symmetric-suite`, appliquée à `K_block` et `K_dispersal_block` ;
   l'AAD porte l'étiquette de contexte de l'usage. Borne de collision du
   nonce synthétique : ~2^48 messages distincts par clé (birthday sur
   96 bits), documentée à côté de la borne 2^32 du nonce aléatoire. La piste
   « dérivation par rang » proposée dans la Question est abandonnée.
2. **Clés indépendantes de `block_hash`** : `K_block = KDF(master_key[version],
   encryption_salt)` (suppression de `block_hash` de l'entrée du KDF) ;
   `K_dispersal_block = KDF(K_dispersal_content, "dispersal-block")`
   (étiquette de domaine fixe). Ni le KDF ni le nonce ne dépendent du hash du
   chiffré → circularité levée ; le `block_hash` (y compris celui des
   niveaux de l'arbre d'index dispersal) est calculé **après** chiffrement,
   comme en lecture d'intégrité.
3. **`encryption_salt` tiré d'un CSPRNG à chaque émission**, conservé dans
   la `WriteQueue` pendant l'attente de synchronisation, puis porté par
   `fs.DirectoryEntry`.
4. **Taille de bloc** : les 64 KiO désignent le bloc **complet** — surcoût
   de trame 30 o (en-tête 2 o + nonce 12 o + tag 16 o), **65 506 o de
   clair** par bloc, padding zéro du clair jusqu'à 65 506 o. Les deux
   sous-questions de taille sont ainsi tranchées.
5. Pages mises à jour par ce même chantier : `docs/03-crypto/k-block.md`,
   `docs/03-crypto/k-dispersal.md`, `docs/03-crypto/master-key-chain.md`,
   `docs/03-crypto/symmetric-suite.md`. **Code à revoir ensuite** :
   `impl/core/src/k_block.rs`, `impl/core/src/k_dispersal.rs`, leurs tests
   et les notes `impl/status.yml` encodent encore l'ancienne formule —
   l'entrée reste ouverte jusqu'à cette passe code (doc d'abord, code
   ensuite).
6. La politique de nonce synthétique est **à faire relire par un
   cryptographe** avant gel (mention également portée dans
   `crypto.symmetric-suite`).

**Commit doc** : `d9f3c2d` (branche `docs/symmetric-suite`, doc seule —
code `impl/core` et cette entrée SPEC_GAPS traités séparément, règle
« une branche, un id »).

**Clôture** (2026-11-19) : la résolution ci-dessus (commit doc `d9f3c2d`)
est **remplacée par la spec V3** — `K_block` par sel et par position, nonce
aléatoire, plus de nonce synthétique ni de revue cryptographique associée.
Voir l'entrée « Spec V3 » en tête de fichier.

## crypto.identity-derivation — Découverte de l'index courant après perte totale

**Constat** : après une perte totale, la seed seule (même avec la bonne
passphrase) ne désigne pas le bon `<index>'` — ni pour le User ni pour le
Node. La restauration à froid (§2.2 / §7.1) suppose pourtant de retrouver
l'identité courante.

**Question** : fixer une règle de restauration — piste : balayage des index
croissants contre la DHT avec une limite d'écart (analogie découverte de
comptes BIP-44) ; côté User, préciser aussi le choix de l'entrée courante
parmi les entrées DHT anciennes (durée de vie 10 ans).

**Impact si non résolu** : non bloquant pour l'intégration documentaire du
schéma de chemins ; bloquant pour le bootstrap à froid complet
(`network.bootstrap`, `deploiement.disaster-recovery`).

**Résolution** : l'index courant est le plus haut index ayant une entrée DHT valide
(signature correcte, durée de vie non expirée). Balayage des index croissants à partir
de 0, arrêt après 20 index consécutifs sans entrée (valeur configurable). Pas de tri par
horodatage : une clé dérivée compromise permet de rafraîchir une ancienne entrée, mais
pas d'en créer une à un index supérieur. Côté User, la version de `master_key` se lit
dans `master_key_chain` (pas de balayage). Côté Node, seules les entrées < 6 mois sont
découvrables (§3.9). Avant de créer l'index k, balayage préalable pour s'assurer qu'aucune
entrée vivante n'y est déjà. Si rien n'est trouvé : message « vérifier la passphrase ».
Limite documentée : si toutes les entrées ont expiré, un index compromis peut être
retrouvé par erreur ; recommander de conserver l'index courant avec la sauvegarde de la
phrase. Documenté dans `crypto.identity-derivation`, liens depuis
`deploiement.disaster-recovery`. Commit : a0dd36b (branche
`docs/identity-derivation`).


## crypto.master-key-chain — Clé de wrap de `wrapped_key` : directe ou KDF ?

**Constat** : l'inventaire du registre des étiquettes KDF
(`crypto.symmetric-suite`) ne trouve **aucune étiquette de dérivation** pour
le wrap de `master_key[version]` : `crypto.master-key-chain` dit seulement
« chiffrée sous la `master_key` courante », `crypto.symmetric-suite` nomme
un domaine **AAD** `« master-key-wrap »` et une « clé de wrap » à usage
unique (nonce nul), sans formule `K_wrap = KDF(…)` ; le stub
`impl/core/src/master_key_chain.rs` (`todo!` — « wrap symétrique sous
new_master_key ») suggère un chiffrement direct sous la clé courante. La
mention `master-key-wrap/v1` n'apparaît nulle part dans `docs/`.

**Question** : le wrap est-il un AEAD **direct** sous `master_key[version]`
(donc sans étiquette KDF, `master-key-wrap` restant une simple étiquette
AAD) — ou faut-il une dérivation du type
`K_wrap = KDF(master_key[version], "master-key-wrap/v1")`, à ajouter au
registre de `crypto.symmetric-suite` ?

**Impact si non résolu** : contournable — le registre reste tel quel et le
stub `rewrap_chain_on_rotation` est de toute façon `todo!` ; bloquant pour
la passe code de `crypto.master-key-chain` (impossible d'implémenter un
wrap sans savoir s'il y a un KDF intermédiaire).

**Résolution** : tranché par l'arbitre — dérivation intermédiaire, pas de
chiffrement direct. La clé de wrap est une **dérivée HKDF-SHA256** ajoutée
au registre des étiquettes de `crypto.symmetric-suite` comme 13ᵉ étiquette :

```
K_wrap = HKDF-SHA256(ikm = master_key[version_courante], salt = ∅,
                      info = encodage canonique("s3m/master-key-wrap/v1"
                                                ‖ u16(version_wrappée)
                                                ‖ u16(version_courante)))
```

Le préfixe fixe `s3m/master-key-wrap/v1` est l'**étiquette** ; les
deux `u16` (version wrappée, version courante) portés en `info` garantissent
l'unicité par couple de versions. Chiffrement : **ChaCha20-Poly1305**, clé à
usage unique → nonce nul, trame `chiffré ‖ tag`, `wrapped_key = 48 o` (32 o
chiffrés ‖ 16 o tag). `AAD = en-tête (2 o) ‖ "master-key-wrap" ‖
u16(version_wrappée) ‖ u16(version_courante)` — un wrap ne se transplante
pas d'une version à une autre. `crypto.master-key-chain` renvoie à cette
règle pour l'étape « déchiffrer `wrapped_key` ». Commit doc : `4fbc611`
(branche `docs/symmetric-suite`).


## network.vdf-identity — Dérivation de Δ : λ = 2048 bits (spec) vs plafond 1024 bits de chiavdf

**Constat** : `docs/01-network-dht/vdf-identity.md` (§ « Setup ») fixe
λ = 2048 bits (« plus petit nombre premier `p > 2^λ` »), soit `|Δ| ≥ 2048
bits`. La bibliothèque imposée (CLAUDE.md règle 5, `impl/TECH_STACK.md`) — la
crate `chiavdf` 1.1.14, bindings officiels du projet Chia — plafonne les
discriminants à **1024 bits** : `#define BQFC_MAX_D_BITS 1024` dans `bqfc.h`,
`CreateDiscriminant` refuse `length > 1024`, `bqfc_serialize`/`bqfc_deserialize`
échouent au-delà, et le vérificateur (`IsDiscSizeBitsInRange`) rejette toute
preuve dont `disc_size_bits > 1024` — un `prove(..., 2048, T)` échoue à la
désérialisation et le `verify` correspondant renvoie toujours `false`. Deux
écarts de formulation en sus, à trancher dans la même passe : (a) l'instance
chiavdf de la procédure (`HashPrime`) ne cherche pas « le plus petit premier »
mais le premier candidat d'une **chaîne de SHA-256** du seed incrémenté qui
passe le test de primalité, avec masque de bits {0, 1, 2, λ−1} (donc
`p ≡ 7 mod 8` ⇒ `p ≡ 3 mod 4` conforme, et `p ≥ 2^(λ−1)` au lieu de
`p > 2^λ`) ; (b) la page ne nomme pas le hash de cette dérivation (SHA-256 du
suite `crypto.symmetric-suite` en toute vraisemblance — à confirmer par la doc).

**Question** : (1) λ = 1024 bits (paramètres Chia retenus en production) ou
λ = 2048 bits — auquel cas une fourche/extension de chiavdf avec
`BQFC_MAX_D_BITS` porté ≥ 2048 est nécessaire (modification d'une bibliothèque
auditée, décision à prendre en connaissance de cause) ; (2) valider `HashPrime`
(SHA-256 incrémenté, masque {0, 1, 2, λ−1}) comme instance de la phrase « en
partant du hash d'une chaîne fixe publique et en incrémentant », ou exiger une
autre procédure ; (3) confirmer SHA-256 comme hash de cette dérivation et
reformuler `p > 2^λ` si nécessaire.

**Impact si non résolu** : **bloquant** pour `network.vdf-identity` —
`DISCRIMINANT_BITS` est une constante de protocole partagée par générateurs et
vérificateurs ; l'implémenter « à 1024 quand même » (ou « à 2048 avec un
patch maison ») serait un choix de protocole improvisé (AGENTS.md §5).

**Résolution** (orchestrateur, 17/10/2026) : **λ = 1024 bits** (paramètre Chia en production). Pas de fourche de chiavdf.
- `docs/01-network-dht/vdf-identity.md`, § « Setup » : remplacer « λ = 2048 bits » et « plus petit nombre premier `p > 2^λ` » par la procédure effective de chiavdf : `p` est le premier candidat, dans la chaîne SHA-256 du seed incrémenté, qui passe le test de primalité, avec masque de bits {0, 1, 2, λ−1} (donc `p ≡ 7 mod 8`, donc `p ≡ 3 mod 4`, et `p ≥ 2^(λ−1)`). `Δ = −p`.
- Hash de la dérivation : SHA-256 (d'après l'analyse de `create_discriminant.h` faite par l'agent). Validation empirique : `create_discriminant` reproduit le vecteur Python de référence de la crate (seed `6c3b9aa7…`, 512 bits), et un discriminant de 1024 bits se calcule en ~10 ms.
- `DISCRIMINANT_BITS = 1024` devient une constante de protocole.
- Référence commit docs : `8d1a703`.


## network.vdf-identity — Mapping `x = H(pub_key)` → forme réduite `g ∈ Cl(Δ)`

**Constat** : la page dit seulement que « le challenge `x = H(pub_key)` est
mappé en une forme quadratique `g ∈ Cl(Δ)` » — aucune page `docs/` ne donne la
procédure de mapping (comment dériver une forme réduite `(a, b, c)` de
`SHA-256(pub_key)` ?). Côté binding, l'API C de `chiavdf` exige que `x_s` soit
**déjà** la sérialisation BQFC canonique (taille fixe `BQFC_FORM_SIZE`,
100 octets) d'une forme *réduite* : `prove_wrapper` appelle `DeserializeForm`,
qui lève une exception si les octets ne décodent pas en une forme réduite
(`bqfc_verify_canon` impose `encode(decode(x)) == x`), et le vérificateur
consomme `x_s` à taille fixe sans en accepter d'autre. Un hash brut de
32 octets n'est donc pas une entrée valide, et la façade C de chiavdf n'expose
ni hash-to-form ni réduction/composition de formes (uniquement
`create_discriminant`, `prove`, `verify_n_wesolowski`).

**Question** : définir dans `docs/01-network-dht/vdf-identity.md` la procédure
déterministe exacte `H(pub_key)` → `g` réduit. Pistes à arbitrer : (1)
construction explicite hash → petit module `a` (nombre premier dérivé) puis
résolution de `b² ≡ Δ (mod 4a)` avec `c = (b² − Δ)/(4a)`, forme déjà réduite
sous conditions — arithmétique à écrire hors de chiavdf, à valider
attentivement ; (2) `g = g₀^{H(pub_key)}` par exponentiation de formes via
chiavdf — nécessite d'exposer un helper C++ supplémentaire dans notre propre
wrapper FFI ; (3) retenir la forme identité comme `g` et lier `pub_key`
autrement — écart explicite avec le texte actuel de la page.

**Impact si non résolu** : **bloquant** — sans forme `g` valide, `prove` échoue
dès la désérialisation et aucune preuve d'identité n'est générable ; choisir
une construction non documentée revient à improviser une primitive de groupe
(AGENTS.md §5, CLAUDE.md règle 5).

**Résolution** (orchestrateur, 17/10/2026) : **Δ par identité, forme de départ fixe** (option 3 du constat, retenue en connaissance de cause). Aucune arithmétique de formes écrite hors chiavdf, aucun helper FFI supplémentaire (options 1 et 2 écartées).
- `challenge = SHA-256(pub_key)`, où `pub_key` inclut son tag `key_algorithm` (§8.4).
- `Δ = −HashPrime(challenge, 1024)` (voir entrée précédente).
- Forme de départ `x_s` : l'élément par défaut de chiavdf, sérialisation BQFC de 100 octets `0x08 ‖ 99 × 0x00`. **À confirmer dans `bqfc.h`** : si ce codage désigne l'élément neutre et non la forme génératrice `(2, 1, c)`, la doc doit le nommer exactement ainsi (nos tests sont cohérents avec un départ non trivial : la preuve est valide et non rejouable, mais la nomenclature n'a pas été relue dans la source).
- Génération : `prove(challenge, x_s, 1024, T)` renvoie `y ‖ π`, soit **200 octets**.
- Vérification : le vérificateur **recalcule Δ lui-même** à partir de `pub_key` et ne reçoit jamais Δ du prouveur. Le tuple publié devient `(pub_key, y ‖ π)`.
- `docs/…/vdf-identity.md` : retirer « Δ global, pas un module N par identité » et « Δ n'a pas besoin d'être porté par le tuple » (révision du 05 Sept). Ajouter une ligne d'addendum à l'en-tête de ST-S3M-2026-V2.
- Propriétés validées en CI (vdf-smoke) : preuve rejetée avec une autre identité, octet altéré, mauvais T.
- Référence commit docs : `8d1a703`.


## network.vdf-identity — Valeur de T (durée de la VDF) non fixée

**Constat** : la page affirme que « `Δ`, `T` et la procédure de mise en groupe
sont fixés une fois par la spécification », mais ne donne pour `T` que « ~1
minute sur une machine de référence » — aucun nombre d'itérations ni machine
de référence nommée. Or `T` (`num_iterations` de chiavdf) est une constante de
protocole : générateurs et vérificateurs doivent s'y accorder. Précision utile
: ℓ (le degré de Wesolowski) n'est pas une constante à arbitrer côté binding —
chiavdf le recalcule déterministement à partir de `T`
(`ApproximateParameters`) ; le vérificateur ne prend que `T` et `recursion`
en entrée.

**Question** : fixer `T` en itérations dans la page (piste : 5 400 000 ≈
paramètre de référence Chia pour ~1 minute — à recalibrer selon λ retenu, à
confirmer par mesure, et à documenter avec sa machine de référence).

**Impact si non résolu** : non bloquant pour l'ossature du binding et des
tests de roundtrip (les tests peuvent passer un petit `T` arbitraire), mais
**bloquant pour le gel du protocole** et pour toute revendication de « ~1
minute » ; une valeur choisie dans le code sans arbitrage serait un paramètre
de protocole improvisé.

**Résolution** (orchestrateur, 17/10/2026) : **T = 5 400 000 itérations**, `recursion = 0`.
- Constantes de protocole à inscrire dans `docs/01-network-dht/vdf-identity.md` : `DISCRIMINANT_BITS = 1024`, `T = 5 400 000`, `recursion = 0`.
- Mesures de référence (CI GitHub, médiane de 5 preuves à T = 1 000 000, chiavdf 1.1.14, détail dans `calibration-T-vdf.xlsx`) :
  Linux ARM Neoverse-N2 175 606 it/s, soit 31 s ; Linux x86 Xeon Platinum 8573C 131 254 it/s, soit 41 s ; macOS M1 virtuel 124 828 it/s, soit 43 s ; Windows AMD EPYC 7763 65 068 it/s, soit 83 s.
- Le texte « ~1 minute sur une machine de référence » devient : « de l'ordre de 30 s à 1,5 min selon la plateforme (mesures ci-dessus) ». Aucune machine unique n'est désignée comme référence : les durées sont données par plateforme.
- Limites documentées dans la page : une seule série de mesures par plateforme, sur des runners cloud partagés ; écart Windows ≈ 2× non isolé (MPIR/MSVC contre GMP) ; Raspberry Pi non mesuré.
- Critères de réexamen : mesure sur un vrai Raspberry Pi, ou écart Windows élucidé, ou variation importante lors de runs ultérieurs. Tout changement de T invalide les identités déjà générées (le vérificateur utilise la valeur de protocole), donc il passe par une version de spécification.
- Référence commit docs : `8d1a703`.


## network.vdf-identity — Vérification WASM promise par TECH_STACK et outillage de build du binding

**Constat** : (1) `impl/TECH_STACK.md` (table « Bibliothèques ») promet le VDF
« via WASM — vérification uniquement » pour le Connecteur, mais la crate
`chiavdf` 1.1.14 compile du C++/GMP via CMake et ne peut pas produire
d'artefact `wasm32-unknown-unknown` (la cible WASM de `impl/core` /
`impl/connector`) — l'ajout de la dépendance sans condition ferait échouer le
build `--features wasm`. (2) Sur la machine de développement, l'outillage
nécessaire au build **natif** de la crate est absent : `cmake` (invoqué par
`build.rs`), un compilateur C++ (la crate lie `mpir.lib` MSVC sous Windows —
ni Visual Studio/Build Tools, ni MinGW installés), et `libclang` (bindgen
0.72) ; la session ne dispose pas des droits Administrateur pour installer
ces composants (winget présent, mais élévation requise pour ces paquets).

**Question** : (1) côté Connecteur : feature-gating
`cfg(not(target_arch = "wasm32"))` en attendant, quelle solution finale —
vérification déléguée à un pair Nœud, compilation emscripten/wasi de chiavdf,
autre ? — à arbitrer et à refléter dans `impl/TECH_STACK.md` ; (2) qui installe
l'outillage natif (cmake + toolchain C++ compatible mpir + LLVM/libclang) sur
la machine de build, et avec quels droits ?

**Impact si non résolu** : (1) **bloquant** pour la vérification VDF côté
Connecteur (TECH_STACK, section « Noyau partagé »), contournable en Phase 0
par un gating natif — à documenter alors dans la page et le TECH_STACK ;
(2) **bloquant** dès la première compilation de `chiavdf` — aucune passe code
ni test vert `cargo test` possible tant que l'outillage manque, le binding
restant le seul chemin autorisé (CLAUDE.md règle 5).

**Résolution** (orchestrateur, 17/10/2026) : **vérification native, sans WASM**.
- Connecteur : chiavdf natif par plateforme, via `bun:ffi` ou binaire sidecar. `impl/TECH_STACK.md` : retirer « via WASM ». Gating `cfg(not(target_arch = "wasm32"))` pour la feature `wasm` jusqu'à nouvel ordre.
- Outillage : la crate n'est supportée sous Windows qu'avec MSVC (elle embarque `mpir_gc_x64`). MinGW est exclu : le build exige un `mpir` MSVC, et le prouveur reste bloqué sous MinGW avec un contournement de bibliothèque. Les builds et tests de cet id tournent donc **en CI** (validé : windows-latest, ubuntu x86 et ARM, macOS).
- Dépendances de build : Linux `cmake libgmp-dev libclang-dev` ; macOS `brew install gmp cmake` avec `CPATH` et `LIBRARY_PATH` vers le préfixe gmp ; Windows MSVC + cmake + LLVM, `LIBCLANG_PATH=C:\Program Files\LLVM\bin`, sans surcharge de `INCLUDE`.
- Exécution sous Windows : copier à côté du binaire `mpir.dll` **et** ses variantes CPU (`mpir_*.dll`), et exiger le runtime Visual C++ (MSVCP140, VCRUNTIME140, VCRUNTIME140_1). Licence de MPIR : LGPL-3.0 ou ultérieure, voir `LICENCES.md`.
- Garde-fous du wrapper Rust : `verify_n_wesolowski` transmet `x_s` sans sa longueur à la couche C++. Le wrapper doit imposer `x_s.len() == 100`, `proof.len() == 200`, `discriminant.len() == 128` avant tout appel.
- À ajouter aux tests : preuve vide ou tronquée, octets aléatoires, `T = 0`, `T = u64::MAX`, `recursion ≠ 0`, avec borne de temps. Les négatifs actuels (octet altéré, mauvais T, autre identité) passent tous.
- Référence commit docs : `8d1a703`.

---

## deploiement.packaging / protocols.acces-applicatif — Assemblage des exécutables

**Constat** (2026-11-20, en implémentant) : la spec ne décrit ni la
procédure de rattachement d'un Utilisateur à un Nœud, ni l'établissement
d'un partenariat de troc, ni la technologie des dashboards au-delà de
« fichiers statiques ». La publication de l'entrée DHT User (racine du
système de fichiers, sel et version du répertoire racine) exige une preuve
VDF, que le Connecteur Windows ne produit pas encore.

**Question** : comment livrer des exécutables utilisables sans ces éléments ?

**Impact si non résolu** : bloquant pour un premier déploiement.

**Résolution** (orchestrateur, sur délégation de l'utilisateur, 2026-11-20) :
(1) rattachement et partenariat **manuels** depuis le dashboard du Nœud
(`user_id` + sel affichés par `s3m-connector init` ; `node_id` +
adresse + solde pour un partenaire) ; (2) dashboards en HTML/JavaScript
sans étape de build (le TypeScript n'est pas exigé par la spec), un même
fichier pour les deux binaires, état poussé par WebSocket ; (3) le
Connecteur conserve sa racine (hash, sel, version) dans son journal local et
valide le hash auprès du Nœud (`CommitRoot`) ; la publication de l'entrée
User attend la production de preuves VDF sous Windows (chiavdf : MSVC +
CMake + LLVM, voir `impl/TECH_STACK.md`) — d'ici là, la restauration du
Connecteur depuis la seule seed n'est pas possible ; (4) lecteur WinFsp
sensible à la casse, comme le moteur. Le Nœud ne lance pas encore de
lui-même la dispersion de la parité vers ses partenaires (orchestration de
`protocols.dispersion-transactionnelle` dans l'exécutable) : à faire.

---

## protocols.dispersion-transactionnelle — Amorçage du stripe racine et stripes d'index

**Constat** (2026-11-20, en implémentant la dispersion automatique) : (1) le
`DispersalRootPointer` publie les partenaires du stripe racine mais pas les
hashes de ses fragments, alors que les fragments se demandent par hash ;
l'arbre d'index serait illisible après la perte du Nœud. (2) La spec dit que
chaque enfant de l'arbre est « un Stripe complet (k fragments de données +
coef×k de parité) » alors qu'un `IndexNode` tient dans un seul bloc.

**Question** : comment amorcer la lecture et former un stripe d'index ?

**Impact si non résolu** : bloquant pour la restauration depuis la parité.

**Résolution** (orchestrateur, sur délégation de l'utilisateur, 2026-11-20) :
(1) champ **additif** `dispersal_root_stripe: Stripe` dans
`DispersalRootPointer` (§3.5 respecté) ; (2) le bloc d'index chiffré est le
bloc 0 de son stripe, les k−1 autres sont du padding. Autres valeurs
retenues : placement par distance XOR au `stripe_id` (SHA-256 des hashes de
données), arbre réémis entier à chaque changement, purge des anciens stripes
d'index après 3 600 s. Pages `network.DispersalRootPointer` et
`protocols.dispersion-transactionnelle` mises à jour.

---

## Contrôles et réparation automatiques — choix d'orchestration

**Constat** (2026-11-20) : les pages PoS, liste noire, volatilité et
auto-réparation fixent les règles mais pas leur ordonnancement, ni le sort
des fragments d'un partenaire absent une fois réparés, ni le traitement des
stripes d'index (sans copie locale).

**Question** : comment les orchestrer dans l'exécutable du Nœud ?

**Impact si non résolu** : bloquant pour la fiabilité en production.

**Résolution** (orchestrateur, sur délégation de l'utilisateur, 2026-11-20) :
cycle de 30 s, 16 challenges par cycle à tour de rôle ; `NotFound` = fraude ;
disponibilité mesurée par partenaire (fenêtre 1 j) ; analyse de volatilité et
scrubbing quotidiens (configurables, section `upkeep` de `node.json`) ;
réparation définitive chez le nouveau partenaire, purge de l'ancienne copie
quand l'absent revient ; stripes d'index : réémission de l'arbre ; le Nœud
reconstruit lui-même un bloc local altéré depuis la parité. Pages
`securite.pos-challenges`, `protocols.volatilite-reparation`,
`securite.integrite-autoreparation` mises à jour.

**Mise à jour** (2026-11-20) : chiavdf compile et prouve nativement sous
Windows (MSVC + CMake + LLVM) ; le Nœud publie son entrée Node et le
Connecteur son entrée User (racine, sel, version, attachement), relue sur un
nouvel appareil : la restauration du Connecteur depuis la seule phrase est
désormais possible. Reste : le `NodeSnapshotPointer` (snapshot du
NodeManifest non dispersé), donc la restauration du **Nœud** depuis sa seule
seed ne retrouve pas encore ses Utilisateurs et partenaires.

---

## deploiement.disaster-recovery — Snapshot du NodeManifest

**Constat** (2026-11-20, en implémentant) : (1) le `NodeSnapshotPointer`
publie les partenaires du stripe du snapshot mais ni les hashes de ses
fragments ni de sel ; (2) aucune clé n'est définie pour chiffrer les blocs
du snapshot (`K_node_self` protège le pointeur DHT) ; (3) `PartnerAccount`
ne porte pas le solde de troc accordé ; (4) le format (un ou plusieurs blocs)
n'est pas fixé.

**Question** : comment disperser et relire le snapshot ?

**Impact si non résolu** : bloquant pour la restauration du Nœud depuis la
seed.

**Résolution** (orchestrateur, sur délégation de l'utilisateur, 2026-11-20) :
champs **additifs** `node_snapshot_root_salt`, `node_snapshot_root_stripe`
(`NodeSnapshotPointer`) et `allowance_blocks` (`PartnerAccount`) ; nouvelle
étiquette KDF `"node-snapshot"` (IKM `priv_node`, sel 16 o, entrée
`u32(index)`) ; clair `u32be(len) ‖ NodeManifest` réparti sur les k blocs de
données d'un stripe ; réémission à chaque changement ; restauration
automatique au démarrage d'une installation vide. Page
`deploiement.disaster-recovery` § Snapshot.

**Mise à jour** (2026-11-20) : snapshot livré ; restauration automatique
d'une installation vide (seed + `bootstrap` DHT). La racine courante de
chaque Utilisateur n'étant pas dans le NodeManifest, sa première validation
après restauration est adoptée telle quelle.

## securite.blacklist-fraude — Fragment introuvable : fraude ou perte ?

**Constat** (2026-11-23) : la page ne qualifie de fraude que la « réponse
PoS incorrecte (hash renvoyé ≠ attendu) » ; l'implémentation traite aussi
un fragment **introuvable** (refus `NotFound`) comme une fraude, et c'est
ce cas qui porte la « réciprocité différée ». Sur le réseau d'essai, une
seule perte non frauduleuse (erreur d'implémentation : avis d'effacement
envoyé pour un fragment encore attendu, corrigée en d163fb1) a suffi à
déclencher des ruptures en cascade : chaque rupture efface en silence les
fragments du partenaire, qui accuse à son tour, et ainsi de suite.
Une liste noire vidée à la main (dashboard, `blacklist-clear`) ne casse pas
la chaîne : le partenaire, lui, ne sait rien et accuse au contrôle suivant.

**Question** : un fragment introuvable doit-il rester une fraude (rupture
immédiate, liste noire permanente) ? Options :
1. **Perte, pas fraude** (recommandé) : fragment replacé ailleurs, échec
   PoS compté dans le score (fiabilité), retrait du partenariat par le
   score s'il se répète ; seule une réponse au hash incorrect reste une
   fraude. La réciprocité passe alors par les échecs comptés, sans cascade.
2. **Rupture notifiée** : garder la rupture, mais l'annoncer au partenaire
   par un avis signé, pour qu'il oublie les fragments qu'il nous avait
   confiés au lieu de nous accuser.
3. **Statu quo** : cascade possible après toute perte accidentelle.

**Impact si non résolu** : une perte accidentelle (disque, erreur) se
propage en ruptures sur tout le voisinage ; réseau d'essai réparé à la main
par `impl/essais/reconcilier-noeuds.ps1`.

**Résolution** (utilisateur, 2026-11-23) : option 1 — perte, pas fraude. `docs/05-securite/blacklist-fraude.md` § Fragment introuvable et `docs/05-securite/pos-challenges.md` mis à jour ; `impl/node/src/upkeep.rs` replace le fragment et compte l'échec, sans liste noire.

## protocols.echange-blocs / protocols.ecriture-differee — Effacement des anciennes versions par l'Utilisateur

**Constat** (2026-11-23) : `protocols.ecriture-differee` § Ordre d'envoi
veut que l'ancienne chaîne d'un fichier soit « tombstonée » une fois la
nouvelle confirmée, mais `protocols.echange-blocs` ne définit aucune
requête Connecteur → Nœud pour cela : l'avis `Tombstone` existant est signé
par `priv_node` et ne vaut qu'entre Nœuds partenaires (fragments). Le Nœud
ne libère donc jamais les blocs d'un Utilisateur : chaque modification
ajoute des blocs (copie sur écriture) et `used_bytes` croît jusqu'au quota.
Observé : 260 Mio occupés pour 1,3 Mo de fichiers, puis refus
« quota dépassé » qui bloque toute synchronisation.

**Question** : comment l'Utilisateur fait-il libérer ses anciens blocs ?
Options :
1. **Requête `ReleaseBlocks`** (recommandé) : Connecteur → Nœud, sous
   `Credential::User`, liste de hashes de l'ancienne racine qui ne sont plus
   référencés par la nouvelle, envoyée après un `CommitRoot` confirmé (et
   gardée en file jusqu'à l'accusé). Le Nœud ne libère que les blocs de cet
   Utilisateur, rend le quota, et retire les blocs de ses stripes (purge des
   fragments chez les partenaires par `Tombstone`, comme aujourd'hui).
2. **Ramasse-miettes côté Nœud** : à chaque `CommitRoot`, le Nœud libère
   ce qui n'est plus atteignable depuis la nouvelle racine. Impossible en
   l'état : les blocs sont chiffrés, le Nœud ne peut pas parcourir
   l'arborescence.
3. **Différé** : relever le quota à la main en attendant.

**Impact si non résolu** : tout Utilisateur actif finit bloqué par son
quota, quelle que soit la taille réelle de ses fichiers.

**Résolution** (utilisateur, 2026-11-23) : option 1 — requête
`ReleaseBlocks` après chaque `CommitRoot` confirmé, quota rendu aussitôt,
effacement physique après 24 h et seulement quand tout le stripe est
libéré ; rattrapage manuel par `ListBlocks`. Spécifié dans
`docs/04-protocols/echange-blocs.md` § Libération des blocs.

## network.traversee-nat / network.bootstrap — Adresses publiées, mDNS et amorçage du Nœud

**Constat** (2026-11-30) : les adresses directes et via relais d'un Nœud
reprenaient l'IP de son Nœud d'amorçage (adresse observée par un pair du
même réseau local, relais d'adresse privée) ; les adresses de réseau local
étaient publiées dans l'annuaire (ajout du 2026-11-22) ; tout Nœud
configuré s'annonçait par mDNS.

**Résolution** (utilisateur, 2026-11-30) :
1. Configuration initiale d'un Nœud à configurer : UPnP désactivé, mDNS
   activé ; dès l'identité fixée dans l'assistant : UPnP activé, mDNS
   désactivé, `node.json` sauvegardé. `s3m-node init --identite` et les
   Nœuds existants gardent leur configuration.
2. Seul un Nœud à configurer s'annonce sur le réseau local ; il ne publie
   rien. Plus de détection de jumeau par mDNS (relecture de l'annuaire
   seule).
3. Publication : adresse/port publics paramétrés, sinon adresse publique de
   la box et port ouverts par UPnP, sinon aucune adresse directe ; relais
   d'adresse publique gardés ; jamais d'adresse de réseau local, sans
   exception (essais compris).
4. Adresses d'amorçage : uniquement pour rejoindre le réseau (Kademlia de
   proche en proche, entrées locales remplacées par les plus récentes de
   l'annuaire), jamais comme adresses du Nœud.

Spécifié dans `network.traversee-nat` § Annonce des adresses,
`network.bootstrap` § Découverte sur le réseau local et § Amorçage d'un
Nœud, `deploiement.appairage-admin` § Identité temporaire.

**Remplacé par** (points 1 et 2, mDNS seulement) « network.decouverte-noeuds —
Découverte de Nœuds ; mDNS des Nœuds configurés rétabli » (utilisateur,
2026-11-30) : l'annonce mDNS d'un Nœud configuré est rétablie et activée par
défaut ; la détection de jumeau par mDNS aussi. Renvoi ajouté le 2026-12-16.

## network.bootstrap (connector) — Point d'entrée d'un Connecteur neuf

**Constat** (2026-11-30) : conséquence du point 2 ci-dessus. L'assistant de
premier lancement du Connecteur prenait comme points d'entrée de l'annuaire
les Nœuds configurés du réseau local ; ils ne s'annoncent plus. Sur un poste
neuf (aucune autre identité, donc aucun `dht_peers.json`), seule une adresse
saisie à la main permet de joindre l'annuaire. La recherche d'un Nœud par
son identité sur le réseau local (`find_node`, fichier `node.addr`) ne
trouve plus rien.

**Question** : faut-il une liste d'amorçage par défaut livrée avec le
Connecteur (Nœuds publics connus), ou l'adresse saisie suffit-elle ? Faut-il
retirer du Connecteur la recherche mDNS de Nœuds configurés, devenue inutile ?

**Impact si non résolu** : contournable — saisie de l'adresse du Nœud dans
l'assistant.

**Résolution** (utilisateur, 2026-11-30) : le Connecteur neuf doit détecter
un Nœud temporaire du même réseau. La recherche mDNS du Connecteur est
donc gardée : elle trouve les Nœuds à configurer, confirmés par le `hello`
du canal d'administration, lié au réseau (un Nœud temporaire de l'autre
réseau est écarté). Pour un Nœud configuré, la liste d'amorçage de confiance
inscrite dans le code (`network.reseaux`) donne l'accès à l'annuaire ; une
adresse saisie reste possible. Test : `lan_setup::a_new_connector_finds_a_temporary_node_of_its_own_network_only`.
Précision (utilisateur, 2026-11-30) : la recherche des Nœuds temporaires est
**permanente**, y compris pour un Connecteur configuré et en marche (toutes
les 2 min, avec « Ouvrir son assistant » dans son tableau de bord), en plus
de l'annuaire joint par la liste de confiance du réseau sélectionné.

## network.reseaux — Réseaux mainnet et testnet hermétiques

**Arbitrage** (utilisateur, 2026-11-30) : deux réseaux, `mainnet` (défaut)
et `testnet`, choisis par `--net`. Identité distincte par réseau (indice
dans le chemin de dérivation) ; **les deux réseaux marqués explicitement**
(toute chaîne `s3m/…` devient `s3m/<réseau>/…`) — toutes les identités,
entrées et données antérieures deviennent invalides ; transport isolé par
prologue Noise et protocoles préfixés, QUIC gardé. Listes d'amorçage en dur
(`boot_mainnet.rs`, `boot_testnet.rs`). Spécifié dans `network.reseaux`.

## network.reseaux — PeerId du Nœud d'amorçage testnet

**Constat** (2026-11-30) : les deux adresses d'amorçage fournies portent le
même `PeerId` (`12D3KooWR7WE…`). Avec une identité distincte par réseau, un
même Nœud a deux `PeerId` différents ; et le chemin de dérivation changeant,
le `PeerId` mainnet changera lui aussi.

**Question** : quels `PeerId` inscrire, une fois le Nœud d'amorçage relancé
sur chaque réseau avec les nouveaux formats ?

**Impact si non résolu** : bloquant pour l'amorçage automatique (le pair ne
présente pas le `PeerId` attendu, connexion refusée) ; contournable par une
adresse `bootstrap` dans la configuration.

**Résolution partielle** (utilisateur, 2026-11-30) : testnet —
`12D3KooWCtudj9sVgBHZg3hgxh3qvAnEKojWLurU87ELeMBANL4Q` (Nœud relancé sur
testnet), inscrit dans `boot_testnet.rs`. Mainnet : `PeerId` encore à fournir
(l'ancien `12D3KooWR7WE…` date d'avant le marquage des réseaux).
**Mise à jour** (utilisateur, 2026-12-16) : le `PeerId` mainnet sera fourni
plus tard.
**Mise à jour** (2026-12-23) : le `PeerId` testnet a changé le 2026-12-11
(`2843598`) : `12D3KooWT2HJdHinj8k6yQb4k62tTmCGErYCv79WYfmCF9srEpWN`. La page
`network.reseaux`, restée sur l'ancien, est alignée sur `boot_testnet.rs`.
**Résolution** (utilisateur, 2026-12-23) : mainnet —
`12D3KooWEZBK2i3RmuB4RnbVxz6mHYVNcXNjMVDdavUqSpbxVY8D`, inscrit dans
`boot_mainnet.rs` et dans la page ; testnet confirmé.

## network.bootstrap / network.noms-web3 — Nœuds d'amorçage désignés par un nom

**Constat** (2026-12-23) : les adresses d'amorçage sont des IP inscrites dans
le code ; changer d'hébergeur impose une nouvelle version des exécutables.

**Arbitrage** (utilisateur, 2026-12-23) : deux lots. (1) `/dns4/…`, pour
l'amorçage seulement, résolu par S3m et non par libp2p, entrée `/ip4` gardée
en secours (`network.bootstrap#noms`, `network.reseaux#amorcage`). (2) Noms
ENS en dernier recours (`network.noms-web3`), à coder une fois le premier lot
éprouvé.

**Nom inscrit** (utilisateur, 2026-12-23) : `tse.freeboxos.fr`, pour les deux
réseaux. Il suit la Freebox : un bootstrap hébergé ailleurs demandera un autre
nom.

**Abandon du lot 2** (utilisateur, 2026-12-23) : les noms web3 (ENS) ne
seront pas implémentés. Id `network.noms-web3` retiré (page, `manifest.yml`,
`layers.yml`, `status.yml`) ; un nom en `.eth` reste ignoré.

## network.reseaux — Protocoles libp2p standard sur QUIC

**Constat** (2026-11-30) : sur QUIC (sans Noise), les protocoles libp2p
standard (relais circuit v2, AutoNAT, DCUtR) ont des noms fixes, non
préfixables par le réseau. Règle retenue : fermeture des connexions sans
Identify du même réseau (10 s), aucune requête relais/AutoNAT servie avant.

**Question** : la fenêtre avant Identify suffit-elle, ou faut-il un filtrage
en amont (comportement libp2p dédié qui refuse les flux standard des pairs
non identifiés) ? À trancher à l'implémentation de la partie node.

**Impact si non résolu** : contournable — fenêtre courte, aucune donnée S3m
échangée (protocoles S3m préfixés).

**Résolution** (utilisateur, 2026-12-16) : la fenêtre avant Identify suffit
(fermeture à `IDENTIFY_DEADLINE` = 10 s, `impl/node/src/net.rs`). À faire :
un test qui vérifie qu'aucun service relais ni AutoNAT n'est rendu à un pair
avant son Identify (non vérifié au 2026-12-16). Filtrage en amont seulement
si un abus est constaté.

**Vérifié** (2026-12-28) : c'est faux, un service est rendu. Un pair sans
Identify, joint en QUIC, obtient une réservation de relais en 20 ms et une
réponse d'AutoNAT ; il est coupé vers 12 s, et peut revenir. Le test écrit
couvre donc ce qui est garanti (coupure à l'échéance, réservation comprise),
pas l'absence de service. Le filtrage en amont n'est pas ajouté : la décision
ci-dessus le réserve à un abus constaté. S'il est voulu, retenir les flux
relais et AutoNAT entrants jusqu'à l'Identify, sans les refuser (un pair
légitime demande sa réservation dès la connexion).

**Confirmé** (utilisateur, 2026-12-28, au vu de cette mesure) : règle gardée.

**Constaté au passage** : le test « même réseau, QUIC » passait par la
connexion TCP déjà ouverte, sur une adresse QUIC inexistante. Corrigé.

## network.decouverte-noeuds — Découverte de Nœuds ; mDNS des Nœuds configurés rétabli

**Arbitrage** (utilisateur, 2026-11-30) : le Connecteur propose les Nœuds
du réseau local, de la même adresse IP publique (fournisseurs Kademlia sur
`SHA-256("s3m/<réseau>/ip-publique/v1" ‖ IP)`, vérifiés par l'entrée Node)
et les 20 plus proches de `pub_user` ; dans l'assistant et le tableau de
bord ; Nœud de la même box joint par adresse locale (mDNS), puis publique,
puis relais. **Révision de l'arbitrage « adresses publiées, mDNS » du même
jour** : l'annonce mDNS d'un Nœud configuré est rétablie, réglable
(`mdns`, activé par défaut, plus coupé à la confirmation de l'identité),
confinée au réseau local (jamais dans l'annuaire ni dans la table de
routage) ; recherche du Nœud par son identité sur le réseau local et
détection de jumeau au démarrage rétablies. Spécifié dans
`network.decouverte-noeuds`, `network.bootstrap`, `deploiement.appairage-admin`,
`securite.incidents-compromissions`.

## protocols.migration-noeud — Migration testée seule, jamais assemblée dans les binaires

**Constat** (2026-12-09, campagne de bout en bout, cas MIG-02) : la page décrit
la reprise des fichiers par un nouveau Nœud, sans l'ancien. `prepare_handoff`,
`delegate_to` et `rebuild_stripe` ne sont appelés que par des tests ;
`impl/status.yml` marque l'id `done`. Une identité pointée vers un autre Nœud
(adresse changée dans `connector.json`) s'y rattache, mais après 300 s ses
fichiers restent introuvables et le Connecteur affiche « ils sont perdus :
créez une nouvelle identité », alors que l'ancien Nœud les détient toujours.

**Question** : (1) l'id repasse-t-il `in_progress` jusqu'à l'assemblage ?
(2) le message doit-il cesser de conseiller une nouvelle identité tant que
l'ancien catalogue de dispersion peut exister ?

**Impact si non résolu** : changer de Nœud fait perdre l'accès aux fichiers,
et le conseil affiché peut faire abandonner des données récupérables.

**Résolution** (utilisateur, 2026-12-09) : une page spécifique « Changer de Nœud »,
avec retour arrière vers l'ancien Nœud, et une page de démarrage qui propose
une identité aléatoire ou la reprise d'une phrase secrète. Cadrage en cours
(skill `new-feature`, phase 1) ; l'id reste à rouvrir à son issue.

## deploiement.disaster-recovery — Utilisateur rattaché depuis le dernier snapshot

**Constat** (2026-12-08, campagne de bout en bout) : le snapshot est réémis au
plus toutes les 10 min (`MIN_INTERVAL_S`), délai absent de la page (« réémission
à chaque changement »). Nœud détruit dans cette fenêtre : 0 utilisateur
restauré, puis fragments jugés orphelins et libérés chez 15 partenaires ;
l'utilisateur, repris plus tard à sa reconnexion, n'avait plus assez de
fragments (« moins de k blocs disponibles »). Observé avec un délai de grâce
réduit à 60 s par le test (1 h par défaut).

**Question** : faut-il émettre sans délai au rattachement d'un Utilisateur, ou
interdire au Nœud restauré de libérer des fragments inconnus pendant une durée
fixée (laquelle ?) ?

**Impact si non résolu** : perte définitive possible des fichiers d'un
Utilisateur récent si le Nœud est perdu, puis restauré.

**Résolution** (utilisateur, 2026-12-09) : snapshot émis après 1 minute sans
modification de son contenu. Précisions de l'orchestrateur : le premier
snapshot part sans attendre ; si le contenu ne cesse de changer, émission au
plus tard 10 minutes après la première modification non sauvegardée.
`docs/07-deploiement/disaster-recovery.md#snapshot` mis à jour ;
`impl/node/src/snapshot_engine.rs` (`IDLE_S`, `MAX_DELAY_S`), test dans
`impl/node/tests/recovery.rs`.

## protocols.write-queue — Modifications d'un autre appareil, appareil au repos

**Constat** (2026-12-09, campagne de bout en bout, cas DEV-01) : la spec décrit
la résolution de conflit quand les deux appareils écrivent, et
`protocols.acces-applicatif` la mise à jour des dossiers ouverts pour les
« modifications distantes ». Rien ne dit quand un appareil qui n'écrit pas
adopte la nouvelle racine. Constaté : un fichier écrit sur le premier appareil
n'est pas visible sur le second après 300 s (`adopt_root` refuse dès que
l'espace local a déjà une racine).

**Question** : quel déclencheur et quel délai (sonde du Nœud, entrée User), et
que faire si des modifications locales sont en attente à ce moment ?

**Impact si non résolu** : deux appareils de la même identité divergent
jusqu'à ce que le second écrive.

**Résolution** (utilisateur, 2026-12-09) : à corriger. Règle retenue par
l'orchestrateur : un appareil sans modification en attente relève la
racine du Nœud toutes les 30 s et l'adopte ; avec des modifications en
attente, la résolution de conflit existante s'applique ; version ancienne
servie par le Nœud : alerte, rien n'est adopté.
`docs/04-protocols/write-queue.md#appareil-au-repos` ajouté ;
`Drive::follow_root` et `daemon::follow_remote_root` dans `impl/connector`,
test dans `impl/connector/tests/drive.rs`.

## deploiement.packaging — API locale du Connecteur et fichiers de l'utilisateur

**Constat** (2026-12-08, lecture) : la page affirme que l'API locale du
Connecteur ne sert pas les fichiers de l'utilisateur ; sa section sur
l'Explorateur, et le code (`explorer_read`, `explorer_write`), les servent.

**Question** : la première phrase est-elle périmée ?

**Impact si non résolu** : contournable ; le périmètre de sécurité de l'API
est décrit de deux façons opposées.

**Résolution** (utilisateur, 2026-12-09) : clarifier d'après l'implémentation.
La phrase était périmée : l'API locale du Connecteur sert les fichiers
(actions `explorer_*`) sous les mêmes protections que le reste de l'API.
`docs/07-deploiement/packaging.md#api-locale` corrigé.

## securite.incidents-compromissions — Autres appareils après une rotation d'identité

**Constat** (2026-12-09, lecture du code) : après `RotateUser`, le Nœud
refuse l'ancienne identité et ne la rattache plus jamais
(`revoked_users`). Les autres appareils de l'identité ne reçoivent pas la
nouvelle phrase (voulu) ; leur rattachement automatique échoue sans
message qui explique la rotation. Leurs modifications pas encore envoyées
restent dans l'espace local de l'ancienne identité ; rien ne les rejoue
sous la nouvelle. La page ne décrit pas ce cas. Non vérifié de bout en bout.

**Question** : (1) quel message sur ces appareils (« identité remplacée sur
un autre appareil : saisissez la nouvelle phrase ») et comment le
détecter (refus dédié du Nœud, ou entrée User) ? (2) les modifications en
attente doivent-elles être reprises dans l'espace de la nouvelle identité
une fois la phrase saisie ?

**Impact si non résolu** : appareil bloqué sans explication ; perte
possible des modifications non envoyées.

**Résolution** (orchestrateur, sur délégation de l'utilisateur : « l'utilisation la
plus simple possible », 2026-12-09) : mise à jour automatique sans
ressaisir la phrase. Nouvelle identité chiffrée pour la clé locale de
chaque appareil coché d'office (connu, jamais signalé), gardée 30 jours
par le Nœud et remise au seul appareil destinataire (`FetchRotation`) ;
rotation appliquée sur place, modifications en attente conservées. Sans
enveloppe : message explicite et reprise des modifications après saisie.
`docs/05-securite/incidents-compromissions.md#autres-appareils` ; schémas
`RotationEnvelope`, `FetchRotation`.

## securite.incidents-compromissions — Enveloppe de rotation non authentifiée

**Constat** (2026-12-28, avant l'écriture du code) : `RotationEnvelope`
n'était que chiffrée pour la clé publique de l'appareil, que le Nœud
connaît (`PeerId`). Un Nœud malveillant pouvait donc refuser l'ancienne
identité, remettre une enveloppe de sa fabrication, faire adopter une
phrase qu'il connaît et lire les fichiers écrits ensuite.

**Question** : comment l'appareil sait-il que l'enveloppe vient de son
propriétaire ?

**Impact si non résolu** : le Nœud principal pourrait lire les données de
ses Utilisateurs (invariant NOD-14).

**Résolution** (orchestrateur, 2026-12-28) : signature Ed25519 de l'ancienne
identité dans le contenu chiffré, vérifiée avant toute application ; aucune
structure du schéma ne change. Reste assumé : la personne qui détient
l'ancienne phrase peut signer (limite déjà admise par la page, atténuée par
le 2FA et le délai de 72 h). Précision de lecture : « signalé par une
alerte » se lit à la lettre, tout appareil annoncé par un message
« nouvel appareil » est décoché d'office, même s'il porte un nom.

## protocols.partage — Invitations exposées à un ordinateur quantique

**Constat** (2026-12-29) : une invitation, souvent envoyée par courriel et
gardée des années, était chiffrée par X25519 seul. La spec l'écrivait en
« base64url », le code en base32.

**Question** : comment l'invitant obtient-il la clé ML-KEM du destinataire, et
que se passe-t-il au prochain changement d'algorithme ?

**Impact si non résolu** : contenu partagé lisible plus tard, mises à jour
comprises, par qui garde une copie de l'invitation.

**Résolution** (validée par l'utilisateur, 2026-12-29) : code de contact signé
portant une liste de clés, invitation X25519 et ML-KEM au format unique, code du
propriétaire joint à chaque partage, clés gardées dans le dossier masqué. Écarté :
une entrée d'annuaire publique, qui révélerait l'existence de l'Utilisateur et
demanderait une protection contre les abus. Base32 gardé et inscrit dans la
spec : un QR code le code plus densément.

## securite.incidents-compromissions — Enveloppe de rotation exposée à un ordinateur quantique

**Constat** (2026-12-29) : l'enveloppe était chiffrée par X25519 seul, et le
Nœud la garde. Une copie ouverte plus tard donnerait la nouvelle phrase, donc
les fichiers ; `agilite.k-attach-kem#limites` disait le contraire.

**Question** : ML-KEM par appareil, ou un moyen plus simple ?

**Impact si non résolu** : perte de confidentialité différée pour qui a changé
d'identité.

**Résolution** (validée par l'utilisateur, 2026-12-29) : secret de l'ancienne
phrase mêlé à X25519, sans nouveau champ ni changement du Nœud. Écarté : une
clé ML-KEM par appareil, car 32 clés de 1 184 octets ne tiennent pas dans
l'entrée User avec 200 contacts (64 Kio), et qui détient l'ancienne phrase
pourrait publier de fausses clés. Une enveloppe écrite par la 0.1.0-beta.8 est
ignorée : la nouvelle phrase est alors demandée.

## securite.incidents-compromissions — Aucun geste pour annoncer un Nœud de remplacement

**Constat** (2026-12-28) : la page dit que l'opérateur « signe et publie »
le pointeur de migration, sans dire où ni comment ; aucun binaire ne
l'émettait (entrée « Modules testés mais jamais appelés par les binaires »).

**Question** : quel geste, avec quelle protection, et que devient l'ancien
Nœud ?

**Impact si non résolu** : mécanisme de remplacement inutilisable.

**Résolution** (orchestrateur, 2026-12-28, en application de l'arbitrage de
l'utilisateur du 2026-12-16 « à implémenter et tester ») : action critique du
tableau de bord, retrait possible, ancien Nœud laissé en service.
`docs/05-securite/incidents-compromissions.md#annonce-remplacement`.

## protocols.partage — Partages faits avant une rotation d'identité

**Constat** (2026-12-09, lecture du code) : `share_reader` exige que
`owner_user_id` du `ShareGrant` soit un Utilisateur actuel du Nœud. Après
`RotateUser`, le compte porte la nouvelle identité : tous les partages
signés par l'ancienne sont refusés (`Unauthorized`), sans que le
propriétaire ni les destinataires en soient prévenus. Ni
`protocols.partage` ni `securite.incidents-compromissions#rotation-user`
n'en parlent. Les contacts gardent aussi l'ancien identifiant.

**Question** : les partages de l'ancienne identité doivent-ils suivre le
compte (Nœud qui accepte `owner_user_id` d'une identité renommée vers un
Utilisateur actuel), être re-signés par le Connecteur après la rotation,
ou s'arrêter, avec un avertissement avant la rotation ?

**Impact si non résolu** : les destinataires perdent l'accès sans
explication après toute rotation d'identité.

**Résolution** (utilisateur, 2026-12-09 : re-signer pour ne pas interrompre ; détails
par l'orchestrateur sur délégation) : autorisations re-signées par la
nouvelle identité, graines `sig_priv_share` gardées pour le pointeur,
succession d'identité signée par le Nœud dans le pointeur et vérifiée par
les destinataires (parade contre un pointeur forgé avec l'ancienne
phrase) ; « Renouveler les partages » proposé une fois.
`docs/04-protocols/partage.md#apres-rotation` ; schémas `UserSuccession`,
`SharePointer.owner_successions`, `Ack.user_succession`.

**Fait et précisé** (orchestrateur, 2026-12-28) :

- La succession n'était remise que dans la réponse à un `RotateUser` exécuté
  aussitôt : jamais après une rotation différée, ni aux autres appareils, qui
  ont chacun leurs partages. `FetchRotation` la remet aussi, sans changement
  de schéma.
- La page demandait « un avis de migration valide » pour accepter un autre
  Nœud, sans dire comment le destinataire l'obtient : il le demande à
  l'ancien Nœud (`partage.md#changement-noeud`).
- Après un changement de Nœud, un partage n'était republié qu'à la
  modification de l'élément ou au bout de 30 jours : corrigé.
- Les contacts gardaient encore l'ancien identifiant : réglé le 2026-12-28,
  voir « `deploiement.contacts` — Cas non couverts par la page ».

## deploiement.contacts — Cas non couverts par la page

**Constat** (2026-12-28, implémentation) : la page ne disait pas quoi faire
quand la fusion dépasse 200 contacts, quand deux appareils publient au même
moment, quand un contact renouvelle son identité, ni quelle racine publier
quand seul un contact change. Elle demandait une relecture toutes les
10 minutes, alors que la même entrée est déjà relue toutes les 5 minutes
pour les appareils.

**Arbitrage** (2026-12-28, orchestrateur) :

- Au-delà de 200, l'appareil garde tout et publie les 200 plus récents ;
  supprimer des contacts sans le dire serait pire.
- Une entrée à laquelle il manque un changement local est republiée ; une
  entrée plus fournie ne l'est pas (sinon, republication sans fin).
- Un contact suit la succession signée par son Nœud, comme les partages.
- Une racine locale inchangée cède à celle déjà publiée par un autre
  appareil.
- Une seule relecture, toutes les 5 minutes.

**Constaté au passage et corrigé** : un changement de pseudo, de nom
d'appareil ou de seuil n'était publié qu'à la prochaine modification de
fichier ; la limite de 64 Kio par message, inscrite dans la spec depuis le
2026-11-23, n'était réglée ni sur le Nœud ni sur le Connecteur.

## protocols.echange-blocs — Validation confirmée perdue après un arrêt brutal du Nœud

**Constat** (2026-12-09, campagne de bout en bout, cas CHA-01 et CHA-03,
intermittent, présent dans le code d'origine) : le Nœud confirmait un
`CommitRoot` avant de l'écrire sur disque (état sauvegardé toutes les
30 s). Tué entre les deux, il redémarrait sur une racine antérieure ; le
Connecteur, qui avait déjà vidé sa file, se recalait dessus comme sur
l'écriture d'un autre appareil : les derniers fichiers écrits devenaient
introuvables.

**Question** : la page dit-elle qu'une validation confirmée est durable ?

**Impact si non résolu** : perte silencieuse des écritures des dernières
30 s à chaque arrêt brutal du Nœud.

**Résolution** (orchestrateur, 2026-12-09, sur accord de l'utilisateur) :
oui. `docs/04-protocols/echange-blocs.md#commitroot-durable` ; journal des
validations écrit avant la réponse et rejoué au démarrage
(`impl/node/src/root_log.rs`), test
`exchange::confirmed_commit_survives_a_crash_through_the_commit_log` ;
`chaos` 5/5 sur quatre passages consécutifs. Une détection côté Connecteur
a été essayée puis retirée : sans historique complet (purge), elle
confondait la perte avec l'écriture d'un autre appareil (cas MAS-01 et
ROT-01 bloqués).

## securite.rotation-attachement — Nœud détruit pendant une rotation du sel

**Constat** (2026-12-09, question de l'utilisateur avant l'implémentation) :
un Nœud restauré reprend le sel de chaque Utilisateur dans son dernier
snapshot (émis après 1 minute sans modification). Détruit pendant une
rotation, il peut revenir avec l'ancien sel alors que le catalogue a déjà
été réémis sous le nouveau et ses anciens blocs d'index purgés : plus aucun
catalogue lisible pour cet Utilisateur. Blocs de données et parité restent,
mais plus rien ne dit où ils sont.

**Question** : comment garantir qu'une restauration retrouve toujours un
catalogue, et que le Connecteur s'y raccroche ?

**Impact si non résolu** : perte de l'accès aux fichiers de l'Utilisateur
après la destruction du Nœud au mauvais moment.

**Résolution** (validée par l'utilisateur, 2026-12-09) : deux règles.
1. Les anciens blocs d'index ne sont purgés qu'une fois le nouveau
   catalogue publié **et** un snapshot du Nœud portant le nouveau sel
   dispersé (`securite.rotation-attachement#deroule`) : un Nœud restauré
   retrouve toujours un catalogue sous le sel de son snapshot.
2. Preuve refusée sous le nouveau sel : le Connecteur réessaie sous le
   précédent ; acceptée, il relance une rotation avec un sel neuf, sans
   jamais réadopter l'ancien (`securite.rotation-attachement#reprise`).

Une troisième règle, proposée puis validée (lire le sel dans l'entrée User
à la restauration), a été retirée en implémentant : les attachements de
l'entrée User sont chiffrés sous `K_self`, illisibles pour le Nœud ; les
règles 1 et 2 suffisent.

---

## Plusieurs ids — Modules testés mais jamais appelés par les binaires

**Constat** (2026-12-16, resynchronisation de la documentation) : dans le
graphe des appels depuis `s3m-node`, `s3m-connector` et `S3m`, cinq modules
testés ne sont atteints que par des tests :

| Module | Fonctions | Id | Chemin réellement suivi par le binaire |
|---|---|---|---|
| `impl/node/src/dispersion.rs` | `DispersalTransaction` (seuil k+2 par enfant, validation ascendante, journal, purge des orphelins) | `protocols.dispersion-transactionnelle` | `dispersal_engine.rs` |
| `impl/node/src/self_repair.rs` | `scrub`, `apply_repair` | `securite.integrite-autoreparation` | `upkeep.rs` (étape 4, scrubbing) |
| `impl/node/src/restore.rs` | `snapshot_pointer`, `attached_user_keys` | `deploiement.disaster-recovery` | `recovery.rs`, `snapshot_engine.rs` |
| `impl/node/src/incidents.rs` | `node_identity`, `sign_migration_pointer` | `securite.incidents-compromissions` | aucun équivalent trouvé pour la signature du pointeur de migration |
| `impl/connector/src/incidents.rs` | `rotate_user_identity` | `securite.incidents-compromissions` | `daemon::rotate_identity` |

Les invariants de `protocols.dispersion-transactionnelle` cités par la page
(« le parent attend k+2 confirmations de chaque enfant », validation après
confirmation de la racine, purge différée) ne sont testés que sur
`DispersalTransaction` : leur respect par `dispersal_engine.rs` est non
vérifié.

**Question** : pour chaque module, brancher le binaire dessus, déplacer les
tests d'invariants vers le chemin réel, ou supprimer le module ? Le pointeur
de migration signé par l'ancienne clé de récupération
(`securite.incidents-compromissions`) est-il émis quelque part ?

**Impact si non résolu** : contournable ; `impl/status.yml` repasse
`protocols.dispersion-transactionnelle` et `securite.integrite-autoreparation`
en `in_progress` (arbitrage de l'utilisateur, 2026-12-16), et retire les
tests `restore::` et `incidents::` de `deploiement.disaster-recovery`.

**Résolution** (utilisateur, 2026-12-16) : « à implémenter et tester » —
les comportements de ces modules doivent être réellement assurés par les
binaires et testés sur ce chemin (invariants de dispersion dans
`dispersal_engine.rs`, réparation et scrubbing, restauration, émission du
pointeur de migration signé), une tâche de code par id. Statuts inchangés
(`in_progress`) jusque-là.

**Fait** (2026-12-28) pour `securite.incidents-compromissions` : le Nœud
émet le pointeur (`incidents.rs`, publié par `publish.rs`) ;
`connector/src/incidents.rs`, doublon de `daemon::rotate_identity`, est
supprimé. La page demandait encore « index suivant si seule une clé dérivée a
fuité », contre `#rotation-user` : une nouvelle phrase est toujours créée, ce
qui couvre les deux cas. Le même jour,
pour `protocols.dispersion-transactionnelle` (invariants vérifiés sur
`dispersal_engine.rs`), `securite.integrite-autoreparation` (réparation
effective, `connector/src/repairs.rs`) et `deploiement.disaster-recovery`
(`restore.rs` doublait `recovery.rs`, qui restaure un Nœud depuis sa seule
seed, `recovery::*`). `dispersion.rs`, `self_repair.rs` et `restore.rs` sont
supprimés.

## Banc de bout en bout — Campagne du 2026-12-09 verte avec des correctifs non intégrés

**Constat** (2026-12-16) : la campagne `tests/integration` du 2026-12-09
(`resultats/20261209-223543`, 88 cas sur 88 PASS ; le « 84/84 » du
commit `a02c4dc` porte sur les 13 scénarios d'avant `rotation_attachement`) a été menée avec
`tests/integration/correctifs-proposes.patch` (message du commit `a02c4dc` :
« 84/84 verts avec correctifs-proposes.patch »). Ce correctif n'est pas dans
`main` : `git apply --check` l'accepte encore pour `connector/src/audit.rs`,
`drive.rs`, `local_http.rs`, `rescue.rs` et `node/src/recovery.rs` ; les
autres fichiers ont divergé. Exemple : l'arrêt sur SIGTERM (`docker stop`,
cas DOC-01) n'existe pas dans les binaires de `main`, qui n'attendent que
Ctrl+C. La composition exacte de l'image de la campagne n'est pas
enregistrée (non vérifié) ; les résultats sont dans un dossier ignoré par
git.

**Question** : intégrer le correctif (tâche de code distincte), puis rejouer
la campagne sur `main` ?

**Impact si non résolu** : les résultats verts de la campagne ne valent que
pour `main` + correctif ; `impl/CAHIER_DE_TESTS.md` les présente ainsi.

**Résolution** (utilisateur, 2026-12-16) : intégrer le correctif dans `main`
(tâche de code distincte), puis rejouer la campagne sur `main` et consigner
le résultat dans `impl/CAHIER_DE_TESTS.md`.

**Suite** (2026-12-16) : correctif intégré sur la branche
`fix/correctifs-campagne-e2e` (commits `ea3ed2d` Connecteur, `c24d6ac`
Nœud, `0a7124b` banc), fusionnée dans `main` le 2026-12-16 (`1f106a3`). Campagne rejouée sur
`main` + ce correctif : 13 scénarios sur 14 PASS, détail et défauts du banc
corrigés dans `impl/CAHIER_DE_TESTS.md` (section « Campagne rejouée le
2026-12-16 »). Sans le correctif, IND-04 échoue (« modifications envoyées
au Nœud ») : le correctif est nécessaire. Reste ouvert : ABS-03
intermittent, cause non établie.

## deploiement.packaging — Texte système Windows en transit (feature `tray`)

**Constat** (2026-12-16) : `cargo test --features tray` dans
`impl/connector` : 158 réussis, 4 échoués
(`mass_change::a_held_change_is_not_sent_when_the_lock_is_only_lifted_and_can_be_undone`,
`mass_change::a_mass_change_is_held_by_the_other_devices_restored_then_approved`,
`mass_change::the_version_history_stays_readable_while_the_node_is_away`,
`rotation::devices_are_named_merged_and_shown_in_node_messages`). Cause
commune : `assert_no_french` trouve « Nom d'objet déjà existant.
(0xD0000035) », message d'erreur de Windows envoyé tel quel au tableau de
bord, contraire à la règle « aucun texte français en transit ». Sans
feature, les mêmes tests passent. Origine (dossier laissé par une exécution
précédente, ou défaut du produit) : non vérifiée.

**Question** : comment traduire les erreurs système (clé générique avec le
code d'erreur ?), et la collision de nom est-elle un défaut du Connecteur ?

**Impact si non résolu** : contournable ; texte non traduit affiché à
l'Utilisateur, tests `tray` rouges.

**Résolution** (utilisateur, 2026-12-16) : à investiguer (cause de la
collision de nom, puis traduction des erreurs système) avant toute
décision.

**Suite** (2026-12-16) : cause établie. Les tests ouvraient l'espace en
accès « lecteur » sur `Z:` ; avec `tray` (WinFsp), plusieurs tests du même
binaire montaient réellement `Z:` en parallèle, d'où
`STATUS_OBJECT_NAME_COLLISION` (0xD0000035) ; avec `--test-threads=1` ils
passent. Défaut du produit associé : l'erreur de montage était le message
système de Windows, rangé tel quel dans l'état. Correctifs approuvés par
l'utilisateur, branche `fix/montage-lecteur-erreurs` fusionnée dans `main` le 2026-12-16 (`613bf95`) :
`6b7f983` (tests en accès web, rien de monté), `c98549a` et `0113a3b`
(texte du catalogue avec marche à suivre ; code hexadécimal pour un code
inconnu ; jamais le message système). `cargo test --features tray` :
165 réussis, 0 échec.

## protocols.migration-noeud — Changement de Nœud sans aucune donnée récupérable

**Constat** (2026-12-16, scénario `tests/integration/scenarios/migration_lost_old_node.py`,
exécutions `resultats/20261216-223805`, `-225638`, `-231447` ; banc Docker,
un seul hôte) : fichiers écrits et dispersés, puis l'ancien Nœud et les 14
partenaires qui gardaient la parité sont détruits ; « Changer de Nœud » vers
un Nœud existant (`node-host-2`, qui ne gardait qu'un fragment par stripe,
moins que k). Observé :

1. Nouveau Nœud : l'ancien Nœud ne répond pas, la reconstruction depuis le
   catalogue échoue (aucun partenaire), mais l'état passe à `Complete`
   « 0 block(s), 0 from the old node, 0 rebuilt, 0 missing »
   (`node/src/migration.rs`, `Incoming::progress` : les blocs attendus ne
   viennent que de l'ancien Nœud et du catalogue, tous deux muets). La
   reconstruction est relancée à chaque passe (≈ 1 min), sans fin.
2. Connecteur : passe à la bascule (`Switching`), puis reste 15 min sur
   « arborescence illisible sur cet appareil : vérification reportée »
   (`switch_to_new_node` ne peut parcourir la version courante : ses blocs
   ne sont plus nulle part), même cache de l'appareil non vidé. La page
   affiche « Bascule vers … : vérification de chaque fichier ». 2 exécutions
   sur 2.
3. Annulation acceptée, mais la page ne se libère pas (10 min) :
   l'annulation chez l'ancien Nœud et le renouvellement de la clé
   d'attachement attendent un Nœud détruit (`cancel_requested`,
   `rotation_due`) ; « Effacer » répond « migration pas encore terminée »,
   donc aucun nouvel essai n'est possible. L'erreur affichée contient le
   texte réseau brut de libp2p (« Failed to negotiate transport
   protocol(s) … No route to host »).

Lecture du code (non exécutée) : si l'entrée `DispersalManifest` a disparu
de l'annuaire, le Connecteur ne peut pas confier le catalogue et réessaie à
chaque tour ; la migration reste « en transfert ».

**Question** :
- Quand conclure qu'il n'y a rien à reprendre (ancien Nœud injoignable et
  reconstruction impossible : après combien de passes ou de temps) ?
  Le nouveau Nœud doit-il rendre `Failed` plutôt que `Complete` à 0 bloc ?
- Que fait alors le Connecteur : échec annoncé et identité gardée sur
  l'ancien Nœud (détruit), ou bascule sur le nouveau Nœud avec un espace
  vide après confirmation explicite de l'Utilisateur (perte acceptée) ?
- Une annulation peut-elle se conclure sans l'accord d'un ancien Nœud
  durablement injoignable (et la rotation de la clé d'attachement, qui en
  dépend aussi) ?
- Message à l'Utilisateur : textes du catalogue, jamais l'erreur réseau
  brute.

**Impact si non résolu** : un Utilisateur dont le Nœud et tous les
partenaires ont disparu reste bloqué sans fin, sans message clair, et ne
peut ni rejoindre un autre Nœud par cette page ni retenter.

**Résolution** (utilisateur, 2026-12-17) :
1. Ancien Nœud injoignable : reconstruction depuis la parité chez ses
   partenaires. Liste des partenaires lue dans l'annuaire, sinon dans la
   dernière référence au catalogue gardée sur l'appareil par le Connecteur
   (pointeur de racine, partenaires et adresses), pour qu'une entrée perdue
   par l'annuaire n'empêche pas la tentative.
2. Ancien Nœud et reconstruction en échec pendant 30 min : le nouveau Nœud
   rend un échec (jamais `Complete` à 0 bloc), avec sa raison (rien de
   récupérable, ou blocs manquants). Le Connecteur propose « Attendre leur
   retour » (tentatives poursuivies) ou « Repartir avec un espace vide » :
   bascule sur le nouveau Nœud après confirmation forte (saisie d'un mot)
   que les fichiers sont perdus ; les fichiers encore entiers sur l'appareil
   (gardés hors connexion, copies non envoyées) sont repris dans le nouvel
   espace, leur nombre et celui des perdus annoncés avant confirmation.
   Même choix en cas de perte partielle, avec la liste des fichiers perdus.
3. Annulation, libération de l'ancienne copie et renouvellement de la clé
   d'attachement : effet immédiat sur l'appareil ; l'avis à l'ancien Nœud
   est réessayé en tâche de fond sans jamais bloquer la page ni un nouvel
   essai. Abandonnés si l'ancien Nœud est déclaré perdu (confirmation du
   point 2) ; sinon au plus tard à l'expiration de l'avis de départ
   (`NOTICE_KEEP_S`, 6 mois).
4. Textes du catalogue des langues seulement ; l'erreur réseau brute va au
   journal.

Travail : spec `protocols.migration-noeud` (cadrage `new-feature`), puis
implémentation Nœud et Connecteur en tâches séparées ; preuve de bout en
bout : `tests/integration/scenarios/migration_lost_old_node.py`.

**Suite** (2026-12-17) : fait. Spec `1940ad5` ; protocol `69f17e7`,
`0308f8f` ; node `80aa927` (échec avec raison) et `499ba35` (compte gardé
si l'Utilisateur revient après une annulation, avant l'effacement par le
démon : sans cela, un nouvel essai vers le même Nœud pouvait voir son
compte effacé) ; connector `0756272`. Trois niveaux de preuve :
tests unitaires (`impl/status.yml`, `protocols.migration-noeud`) ;
bout en bout `migration_lost_old_node` 5/5 (`resultats/20261217-164129`,
preuve locale : choix proposé après 1917 s, `/b.txt` relu sur l'appareil
repris, `/a.bin` annoncé perdu et absent, « Fermer » accepté tout de suite
après l'annulation) et non-régression `voluntary_node_migration` 4/4
(`20261217-171735`) ; aucun essai sur réseau réel. Non vérifié de bout en
bout : la validation de la nouvelle racine chez le nouveau Nœud après la
bascule vide (lecture faite par le Connecteur, pouvant venir de sa copie
locale ; validation couverte par le test unitaire
`drive::only_files_whole_on_the_device_are_salvaged_and_form_the_new_root`) ;
dossier synchronisé (fichiers hydratés du disque non comptés comme entiers).

---

## protocols.echange-blocs — Purge des partenaires silencieux jamais atteinte si le Nœud redémarre chaque jour

**Constat** (2026-12-22, lecture du code, pas reproduit) : la boucle du Nœud
(`impl/node/src/daemon.rs`) lance `purge_silent_partners` tous les 2 880
tours, comptés depuis le démarrage. Un tour dure au moins 30 s : il faut plus
de 24 h de marche sans arrêt. Un Nœud arrêté chaque jour (poste personnel) ne
libère donc jamais les fragments des partenaires silencieux depuis plus de
6 mois. La page impose de les garder « au moins » 6 mois : aucune règle n'est
violée, aucune donnée n'est perdue.

**Question** : garder la date de la dernière purge dans l'état du Nœud
(proposition : due 24 h après la précédente, même après un redémarrage), ou
purger à chaque démarrage ?

**Impact si non résolu** : contournable ; de l'espace reste occupé sur les
Nœuds souvent redémarrés. L'écran Planification
(`deploiement.packaging#planification`) montrera ce traitement comme jamais
passé.

**Résolution** (validée par l'utilisateur, 2026-12-22) : date du dernier passage
gardée dans l'état du Nœud, passage dû 24 h après, même après un redémarrage.
Page `protocols.echange-blocs` complétée (« Conservation des fragments d'un
Nœud silencieux ») ; code du Nœud : `NodeService::purge_silent_if_due`.

---

## protocols.stockage-physique — Contrôle quotidien de la base jamais atteint si le Nœud redémarre chaque jour

**Constat** (2026-12-22, lecture du code) : le délai de 24 h avant le contrôle
de la base (`quick_check`) repartait à chaque démarrage. Un Nœud arrêté chaque
jour ne contrôlait donc jamais sa base, alors que la page demande un contrôle
« une fois par jour ».

**Question** : garder la date du dernier contrôle dans l'état du Nœud ?

**Impact si non résolu** : une base corrompue n'est découverte qu'à l'usage, sur
les Nœuds souvent redémarrés.

**Résolution** (validée par l'utilisateur, 2026-12-22) : oui ; premier contrôle
24 h après l'installation, puis tous les jours
(`NodeService::store_check_if_due`). Page complétée (« Contrôle quotidien »).

---

## deploiement.configuration-noeud, deploiement.monitoring, securite.mfa — Trois ajouts

**Constat** (2026-12-23, demande de l'utilisateur) : chiffrer et sauvegarder la
configuration du Nœud, accepter des clés de sécurité, suivre l'usage de la
machine avec des seuils d'alerte. À la lecture du code :

- le mot de passe SMTP est en clair dans `node.json`, les secrets TOTP des
  Utilisateurs dans `state.json` ;
- le numéro de série du TOTP du Nœud n'est ni dans le snapshot ni dans
  l'annuaire : un 2FA régénéré n'est pas retrouvé après une restauration, alors
  que `deploiement.appairage-admin` l'annonce ;
- WebAuthn refuse les adresses IP, or l'API locale n'acceptait que
  `127.0.0.1`.

**Question** : un ou deux facteurs exigés ; changer l'adresse des tableaux de
bord ; publier ou non le mot de passe SMTP ; quel processeur surveiller ?

**Impact si non résolu** : bloquant pour les trois ids.

**Résolution** (validée par l'utilisateur, 2026-12-23) : un seul facteur suffit ;
tableaux de bord sous `http://localhost:<port>`, écoute sur `127.0.0.1` et `::1` ;
mot de passe SMTP publié, chiffré, pour être restauré ; seuil sur le processeur
de toute la machine. TOTP du Nœud tiré au hasard, au lieu d'être dérivé de la
phrase, et gardé sur le Nœud seulement : un nouveau QR code est à scanner après
une restauration, et le numéro de série disparaît. Pages créées ou complétées
dans `docs/` ; avancement du code : `impl/status.yml`.

---

## protocols.acces-applicatif — Lecteur FUSE sous Linux

**Constat** (2026-12-25, demande de l'utilisateur) : la page annonçait FUSE
« sans modifier le moteur ». À la lecture du code, quatre comportements de Linux
n'y sont pas prévus : fichier supprimé encore ouvert, droit d'exécution, date
de modification imposée, `\` permis dans un nom.

**Question** : emplacement et accès par défaut ; droits et dates à conserver ;
liens ; noms impossibles sous Windows ; calendrier ?

**Impact si non résolu** : bloquant pour le lecteur sous Linux ; aucun pour
Windows ni pour l'accès web.

**Résolution** (validée par l'utilisateur, 2026-12-25) : section « Lecteur FUSE
(Linux) » de la page. Schéma inchangé, le champ `permissions` existant suffit.
Accès web sous Linux pour la 0.1.0-beta.2, FUSE pour la 0.1.0-beta.3.

---

## deploiement.packaging — Assistant et application de bureau sous Linux

**Constat** (2026-12-25, demande de l'utilisateur) : hors de Windows, le premier
lancement demande d'écrire `connector.json` à la main, et une seule identité est
possible par programme. L'assistant et la gestion des identités sont pourtant
communs à tous les systèmes. À la lecture du code, `dashboard.json` (jeton du
tableau de bord) était lisible par les autres comptes d'un ordinateur Linux.

**Question** : rangement, machine sans écran, plusieurs identités, icône absente
de GNOME, phrase de récupération, démarrage automatique ?

**Impact si non résolu** : premier lancement hors de portée d'un utilisateur
non technique sous Linux.

**Résolution** (validée par l'utilisateur, 2026-12-25) : sections « Premier
lancement en ligne de commande » (0.1.0-beta.4) et « Application de bureau
(Linux) » (0.1.0-beta.5) de la page. Précisions de réalisation : second
lancement, `--session`, un seul assistant à la fois, archivage sans redémarrage
(même page). À cadrer à part : trousseau du système sous
Linux, service `systemd` pour serveur, paquet `.deb`.

---

## deploiement.packaging — Phrase d'une identité archivée remplacée dans le coffre

**Constat** (2026-12-25) : sous Windows et macOS, le nom d'une phrase dans le
coffre du système venait du chemin de son dossier. Archiver une identité libère
son numéro : la suivante prenait le même dossier, donc le même nom, et
remplaçait la phrase de l'identité archivée. Supprimer celle-ci effaçait ensuite
la phrase de la nouvelle. Une phrase illisible était de plus remplacée par une
nouvelle, sans le dire. Défaut présent de l'ajout du coffre (2026-11-26) à la
0.1.0-beta.5 ; Linux n'est pas touché.

**Question** : comment nommer les phrases, que faire de celles déjà rangées, et
que montrer quand une phrase ne se lit pas ?

**Impact si non résolu** : perte de l'accès à une identité si ses 24 mots n'ont
pas été notés.

**Résolution** (validée par l'utilisateur, 2026-12-25) : sections « Coffre local »
et « Phrase à ressaisir » de la page, version 0.1.0-beta.6. Les phrases déjà
rangées ne sont pas déplacées. Une phrase déjà écrasée ne se retrouve qu'avec les
24 mots notés.

---

## deploiement.packaging — Trousseau du bureau sous Linux

**Constat** (2026-12-25) : sous Linux, la phrase du Connecteur reste en clair dans
un fichier du compte. À la lecture du code, un changement d'identité écrivait
aussi la nouvelle phrase en clair, sur tous les systèmes : jusqu'à 72 h en
attente, puis jusqu'à ce que l'utilisateur confirme l'avoir notée.

**Question** : ranger la phrase d'office ou au choix ; que faire quand le
trousseau est verrouillé, absent ou perdu ?

**Impact si non résolu** : la phrase se lit sur un disque ou une sauvegarde volés.

**Résolution** (validée par l'utilisateur, 2026-12-25) : au choix, section
« Trousseau du bureau (Linux) » de la page. Les phrases d'un changement
d'identité suivent le rangement de celle de l'identité. Sous Windows et macOS, la
phrase d'une identité neuve ne passe plus par un fichier en clair (même page,
« Coffre local »).

## securite.incidents-compromissions — Trousseau des anciennes clés supprimable

**Constat** (2026-12-28) : après une rotation, `/.s3m/cles-anciennes.json` était
masqué dans l'Explorateur seulement. Visible dans le lecteur et le dossier
synchronisé, il pouvait être supprimé par erreur ; il n'était par ailleurs
jamais supprimé une fois inutile, et rien n'expliquait son rôle. Un dossier vide
restait à l'ancienne clé même après « Tout rechiffrer ici ».

**Question** : comment le protéger, et quand le supprimer ?

**Impact si non résolu** : anciens fichiers illisibles sur un appareil neuf, ou
anciennes clés gardées sans fin.

**Résolution** (cadrage validé par l'utilisateur) : masqué partout, recréé tant
qu'il sert, compté dans « Mon compte », supprimé seul ensuite.
`docs/05-securite/incidents-compromissions.md#trousseau`.

## protocols.dispersion-transactionnelle — Ancienne version purgée avant la publication de la nouvelle

**Constat** (2026-12-28, en écrivant les essais du moteur réel) : le délai de
grâce d'un stripe remplacé (stripe partiel recréé, fragment déplacé par la
réparation) partait de son remplacement et non de la publication. Si celle-ci
échouait plus d'une heure, les fragments désignés par le catalogue encore
publié étaient effacés ; ce catalogue n'était en outre plus republié. La page
citait aussi `node.MutationLog` comme journal de la dispersion, ce qui n'a
jamais été le cas.

**Question** : de quand part le délai de grâce ?

**Impact si non résolu** : blocs irrécupérables si le Nœud est perdu pendant
une panne de publication.

**Résolution** (orchestrateur, 2026-12-28) : de la publication, conformément à
l'étape 4 ; l'ancien catalogue reste publié d'ici là.
`docs/04-protocols/dispersion-transactionnelle.md`, étapes 4 et 5. Le module
`impl/node/src/dispersion.rs`, jamais appelé, est retiré : ses essais sont
remplacés par `dispersal_order::*`, sur le moteur du Nœud.

## securite.integrite-autoreparation — Réparation par le Connecteur jamais effectuée

**Constat** (2026-12-28) : le Connecteur lisait bien un bloc altéré depuis la
parité, mais ne le signalait ni ne le renvoyait jamais ; le Nœud, qui détenait
déjà ce hash, aurait d'ailleurs ignoré le bloc renvoyé. Un fichier
irrécupérable n'était pas nommé à l'utilisateur. Côté Nœud, tout signalement
comptait comme une altération, même infondé ou répété : trois suffisaient à
déclencher la maintenance. Le seuil de 3 anomalies par volume n'existait que
dans `self_repair.rs`, jamais appelé.

**Question** : que vérifie le Nœud, et quand signaler un volume ?

**Impact si non résolu** : une copie altérée reste chez le Nœud jusqu'au
contrôle quotidien ; un Utilisateur peut mettre le Nœud en maintenance à
volonté.

**Résolution** (orchestrateur, 2026-12-28, en application de l'arbitrage du
2026-12-16) : signalement vérifié par le Nœud, copie altérée remplacée par le
bloc renvoyé, volume signalé dès la première anomalie, fichier perdu nommé.
`docs/05-securite/integrite-autoreparation.md#auto-reparation`,
`docs/04-protocols/integrite-lecture.md`. `self_repair.rs` est retiré.

## securite.incidents-compromissions — Version d'un autre appareil illisible après un changement d'identité

**Constat** (2026-12-28, essai intermittent sous GitHub Actions) : à la
rotation, le Nœud effaçait le descripteur de la racine courante. Si un autre
appareil avait validé une version que l'appareil d'origine n'avait pas encore
relevée, seule l'ancienne clé aurait pu l'ouvrir : l'appareil d'origine
restait en conflit sans pouvoir le résoudre.

**Question** : qui rend cette racine lisible à la nouvelle identité ?

**Impact si non résolu** : synchronisation bloquée jusqu'au retour de l'autre
appareil, définitivement s'il est perdu.

**Résolution** (orchestrateur, 2026-12-28) : le Nœud garde le descripteur ;
l'appareil qui applique la rotation l'ouvre avec l'ancienne clé, encore en sa
possession, et le scelle de nouveau pour la nouvelle identité.
`docs/05-securite/incidents-compromissions.md`, étape 3. Aucun schéma modifié.

## protocols.write-queue — Appareil connecté avant le premier fichier, jamais mis à jour

**Constat** (2026-12-28, réseau de démonstration) : un appareil au repos
n'adopte la racine du Nœud que si la sienne figure dans l'historique. Une
racine vide n'y entre jamais : un second appareil, connecté avant le premier
fichier, restait vide jusqu'à son redémarrage ou sa première écriture.

**Question** : une racine locale vide peut-elle suivre sans cette preuve ?

**Impact si non résolu** : l'utilisateur croit ses fichiers absents.

**Résolution** (orchestrateur, 2026-12-28) : oui, il n'y a rien à perdre.
`docs/04-protocols/write-queue.md#appareil-au-repos`.

## agilite.migration-vehicule — Tag plus récent dans l'annuaire : bandeau ou simple erreur

**Constat** (2026-12-28) : la spec demandait le message « mise à jour
nécessaire » pour une entrée d'annuaire au tag inconnu. Or ce tag n'est
vérifiable par aucune signature que le logiciel sache lire.

**Question** : ce tag doit-il déclencher le bandeau ?

**Impact si non résolu** : n'importe quel nœud de l'annuaire pourrait afficher
une fausse demande de mise à jour.

**Résolution** (orchestrateur, 2026-12-28) : non. Erreur distincte seulement ;
le bandeau vient d'un interlocuteur authentifié par la connexion.
`docs/08-agilite-crypto/migration-vehicule.md#information`.

## network.traversee-nat — Joignabilité IPv6 : protocole propre à S3m

**Constat** (2026-12-28) : la spec veut qu'une adresse IPv6 ne soit publiée
qu'après la connexion réelle d'un autre Nœud. AutoNAT ne le permet pas : la
version 1 (libp2p) remplace l'adresse demandée par celle qu'elle observe,
souvent l'adresse temporaire de la machine ; la version 2 ne refait jamais un
essai manqué.

**Question** : comment vérifier une adresse IPv6 précise, et la revérifier ?

**Impact si non résolu** : des Nœuds publieraient des adresses filtrées par
leur box, essayées en vain par tous leurs pairs.

**Résolution** (orchestrateur, 2026-12-28) : petit protocole entre Nœuds,
`/s3m/<réseau>/joignable/1`, borné contre l'abus (adresse IPv6 publique du
demandeur seulement, port d'au moins 1024, un essai par minute et par
demandeur). Aucun schéma FlatBuffers modifié.
`docs/01-network-dht/traversee-nat.md#verification-ipv6`.

**Limite admise** : une machine sans aucun accès IPv4 ne peut pas ouvrir
elle-même une connexion vers un Nœud public en IPv4 seulement, car celui-ci
ne réserve pas de relais. Le lui imposer chargerait les relais pour tous les
Nœuds IPv4 publics.
