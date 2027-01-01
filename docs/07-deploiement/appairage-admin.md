---
id: deploiement.appairage-admin
kind: narrative
title: "Identité temporaire, Appairage et Administration à distance du Nœud"
section: "§7.3"
status: draft
verified_by: []
---

# Identité temporaire, appairage et administration à distance

Fonctionnalité ajoutée le 2026-11-20. Un Nœud neuf démarre sans identité
définitive et peut être configuré depuis le Connecteur d'un autre ordinateur
du réseau local ; une fois configuré, il reste administrable à distance,
protégé par un code de double authentification (2FA).

## Identité temporaire {: #temporaire }

Au premier lancement (fichier de phrase de récupération absent), le Nœud tire
une paire Ed25519 **aléatoire, jamais écrite sur disque ni publiée**. Avec
elle il ne fait que servir son assistant : aucune entrée DHT
([`network.dht-directory`](../01-network-dht/dht-directory.md)), aucune VDF
([`network.vdf-identity`](../01-network-dht/vdf-identity.md)), aucun
partenariat, aucun Utilisateur, aucune donnée. Il s'annonce sur le réseau
local comme « à configurer »
([`network.bootstrap`](../01-network-dht/bootstrap.md#reseau-local)).

L'assistant propose deux choix :

- **Nouvelle identité** : phrase de récupération de
  [24 mots](../03-crypto/identity-derivation.md#phrase-seule) tirée au hasard,
  [masquée et à vérifier](packaging.md#sauvegarde-phrase), avec le
  QR code 2FA ; elle n'est écrite
  qu'après confirmation de l'opérateur, puis le Nœud démarre normalement
  (VDF, publication).
- **Identité existante** : [saisie des 24 mots](packaging.md#saisie-phrase), puis QR code d'un **nouveau**
  2FA (ajout du 2026-12-23 ; peut être passé si une clé de sécurité est
  enregistrée) ;
  le Nœud démarre et se restaure depuis son snapshot
  ([`deploiement.disaster-recovery`](disaster-recovery.md#snapshot)).

Le passage à l'identité définitive ferme toutes les sessions temporaires ;
l'identité temporaire est oubliée.

**Configuration réseau initiale** (arbitrage du 2026-11-30, révisé le même
jour) : un Nœud créé pour l'assistant démarre avec l'ouverture de port UPnP
**désactivée** (rien n'est à ouvrir sur la box tant qu'il ne publie rien) et
l'annonce mDNS **activée**. À la confirmation de l'identité (nouvelle ou
existante, localement ou à distance), le Nœud enregistre `upnp: true` dans
`node.json` avant de démarrer ; l'annonce mDNS reste activée (réglage
`mdns`, [`network.bootstrap`](../01-network-dht/bootstrap.md#reseau-local)).
Un Nœud créé directement avec une identité (`s3m-node init --identite`,
essais) garde sa configuration.

Un Connecteur sans configuration (assistant de premier lancement,
[`deploiement.packaging`](packaging.md#barre-des-taches)) a lui aussi une
identité temporaire ; pour administrer un Nœud il utilise toujours une paire
libp2p jetable : ses clés d'Utilisateur ne donnent **aucun** droit sur un
Nœud ([`crypto.key-hierarchy`](../03-crypto/key-hierarchy.md)).

## Canal d'administration {: #canal }

libp2p (TCP, Noise, Yamux), protocole `/s3m/admin/1` (`/s3m/<réseau>/admin/1`,
prologue Noise du réseau : [`network.reseaux`](../01-network-dht/reseaux.md#couches)), requête/réponse en
JSON UTF-8 (1 Mio au plus). Le Nœud l'écoute sur `admin_listen`
(par défaut `/ip4/0.0.0.0/tcp/4003`, doublé en IPv6 :
[`network.traversee-nat`](../01-network-dht/traversee-nat.md#ipv6)), avec son identité temporaire puis
définitive. Messages (une clé par message) :

| Requête | Réponse | Mode |
|---|---|---|
| `{"hello":{}}` | `{"hello":{"mode":"setup"\|"node","version":1}}` | tous |
| `{"pake_start":{"msg":hex}}` | `{"pake_reply":{"msg":hex}}` | temporaire |
| `{"pake_confirm":{"mac":hex}}` | `{"session":{"token":hex,"mac":hex}}` | temporaire |
| `{"login":{"totp":"123456"}}` | `{"session":{"token":hex}}` | définitif |
| `{"call":{"token":hex,"op":"status"}}` | `{"result":…}` | tous |
| `{"call":{"token":hex,"op":"action","name":…,"body":{…}}}` | `{"result":…}` | tous |
| `{"call":{"token":hex,"op":"map"}}` | `{"result":…}` (points de la carte du monde) | définitif |

Toute erreur : `{"error":"…"}`. `status`, `action` et `map` sont exactement ceux de
l'[API locale](packaging.md#api-locale). Le
Connecteur présente le résultat dans un dashboard servi sur son propre
`localhost`, protégé par les mêmes règles que l'API locale.

**Sessions** : jeton aléatoire de 32 octets, lié au `PeerId` du client
(une requête d'un autre pair est refusée), expiré après 30 min
d'inactivité.

**Essais limités** (appairage, 2FA, phrase de passe ; révisé le 2026-12-31),
décomptés par **adresse IP** d'origine (par réseau /64 en IPv6) :

- après 5 échecs d'une adresse, ses tentatives sont refusées pendant 1 min,
  durée doublée à chaque nouvel échec jusqu'à 1 h ; un succès, ou 24 h sans
  échec, remet son compteur à zéro ;
- au plus **100 échecs par 24 h** pour l'ensemble des adresses qui ne se sont
  jamais connectées depuis le démarrage du Nœud : au-delà, elles sont toutes
  refusées jusqu'à la fin de ces 24 h. Une adresse déjà connectée n'est
  soumise qu'à son propre compteur ;
- le `PeerId` du client ne compte pas : il est tiré au hasard à chaque
  démarrage du Connecteur et se remplace à volonté ;
- une [clé de sécurité](../05-securite/mfa.md#noeud) et le tableau de bord
  local ne sont pas concernés.

**Limite** : des machines derrière la même adresse (même box, ou Nœud dans un
conteneur dont le réseau masque l'adresse d'origine) partagent leurs essais.

## Appairage (identité temporaire) {: #appairage }

Le Nœud temporaire affiche un **code d'appairage** de 8 caractères de
l'alphabet base32 (RFC 4648, présentation `XXXX-XXXX`, 40 bits), tiré à
chaque lancement, dans sa console, ses journaux et son dashboard local.
L'opérateur le saisit dans le Connecteur.

Le code n'est jamais transmis : les deux côtés exécutent un **SPAKE2**
symétrique (groupe Ed25519, mot de passe = code en majuscules sans tiret,
identité `"s3m/pairing/v1"`), qui donne une clé `K` sans permettre de
deviner le code hors ligne. Confirmation, liée aux deux pairs :

- `mac_client = HMAC-SHA256(K, "client" ‖ PeerId_Nœud ‖ PeerId_client)`,
  vérifié par le Nœud ;
- `mac_nœud = HMAC-SHA256(K, "node" ‖ PeerId_Nœud ‖ PeerId_client)`,
  vérifié par le Connecteur avant d'utiliser la session.

Un faux Nœud sans le code ne peut produire `mac_nœud` ; un relais
intermédiaire ne peut ni deviner le code ni réutiliser la confirmation.
Le code cesse d'être valable dès que l'identité définitive est choisie.

## Administration à distance (identité définitive) {: #administration }

Active si `remote_admin` (par défaut `true`). Authentification : une
[clé de sécurité](../05-securite/mfa.md#noeud) (ajout du 2026-12-23) ou un
code **TOTP** (RFC 6238 : HMAC-SHA1, pas de 30 s, 6 chiffres), dont le
secret est **tiré au hasard** (20 octets ; révisé le 2026-12-23) :

- **Indépendant de la phrase** : qui détient les 24 mots n'a pas ce facteur. Le
  secret est gardé dans les [secrets chiffrés](configuration-noeud.md#disque)
  du Nœud et nulle part ailleurs. Il n'est **jamais publié**, même chiffré : la
  clé de la configuration publiée vient de la phrase.
- **Après une restauration** : il est perdu, un nouveau QR code est à scanner.
  Sans TOTP ni clé de sécurité, l'administration à distance est refusée ;
  l'enregistrement se fait dans l'assistant, ou depuis le dashboard local.
- **Nœuds existants** : leur secret était dérivé de `priv_node`
  ([`"admin-totp"`](../03-crypto/symmetric-suite.md), numéro de série). Il est
  copié tel quel dans les secrets chiffrés : l'ancien code reste valable, et un
  bandeau conseille de le régénérer.

Règles communes :

- Le QR code 2FA (URI `otpauth://totp/S3m:<8 premiers hex de node_id>?secret=<base32>&issuer=S3m&algorithm=SHA1&digits=6&period=30`)
  est le seul QR code de l'assistant : la phrase de récupération ne s'affiche
  qu'en mots.
- Fenêtre d'acceptation ±1 pas ; un même pas n'est accepté qu'une fois.
- Téléphone perdu : « régénérer le 2FA » tire un nouveau secret et ferme
  toutes les sessions. L'ancien code cesse aussitôt d'être valable.
  L'affichage du QR code 2FA et sa régénération ne sont possibles que
  depuis le dashboard local, jamais par le canal distant.
- **Redémarrage** (décision du 2026-12-23) : par le canal distant,
  « Redémarrer le Nœud » (`restart_node`) exige un **nouveau** code TOTP,
  même session ouverte ; celui de la connexion a déjà servi. Le code est
  obligatoire : sans lui, l'action est refusée, jamais différée de 72 h
  comme les [actions critiques](packaging.md#2fa-noeud). Les codes faux
  comptent avec ceux de la connexion ([essais limités](#canal)) ; une saisie
  qui ne peut pas être un code ne compte pas. Le dashboard local du Nœud ne
  demande pas de code.
- Le Connecteur joint le `PeerId` **déjà connu** de son Nœud (sa
  configuration) : le Nœud est authentifié par libp2p avant tout envoi du
  code TOTP.

### Adresse à joindre {: #adresse }

Ajout du 2026-12-24. L'opérateur ne compose plus d'adresse libp2p :

- **Saisie** : `IP:port`, une IP seule (port 4003), un port seul (IP connue du
  Nœud) ou une adresse libp2p. Le `PeerId` n'est **jamais** pris dans la
  saisie : c'est celui de la configuration du Connecteur. Une adresse qui en
  désigne un autre est refusée avant tout envoi : une adresse piégée ne peut
  donc pas recevoir le code TOTP ou la phrase de passe.
- **Préremplissage** : la dernière adresse qui a ouvert une session, sinon
  l'IP du Nœud et le port 4003. Elle est gardée sur l'appareil, dans le dossier
  de données du Connecteur (`adresse-administration.json`), avec le `PeerId` :
  un autre Nœud ne la reprend pas. Si l'IP était celle du Nœud, seul le port
  est gardé. Un Nœud joint par un relais n'a pas d'adresse par défaut : l'IP
  connue est celle du relais.
- **Dashboard du Nœud** : « Adresse à saisir dans S3m », à copier.
- **Écarté** : publier cette adresse dans l'annuaire ou par mDNS, ou essayer
  des ports. Un attaquant y trouverait le canal d'administration. Rien n'est
  ajouté au protocole.

## Menaces couvertes

| Menace | Réponse |
|---|---|
| Voisin du réseau local qui revendique un Nœud neuf | code d'appairage requis, essais limités |
| Écoute du code d'appairage | jamais transmis (SPAKE2) |
| Faux Nœud « à configurer » | `mac_nœud` invérifiable sans le code |
| Vol d'un code TOTP en transit | Noise vers le `PeerId` attendu ; pas à usage unique |
| Session distante laissée ouverte, redémarrage du Nœud | nouveau code TOTP exigé |
| Téléphone 2FA perdu | régénération locale (nouveau secret) |
| Phrase de récupération compromise | TOTP et clés de sécurité restent hors d'atteinte : pas d'accès distant au Nœud en marche. L'identité du Nœud, elle, est compromise ([`securite.incidents-compromissions`](../05-securite/incidents-compromissions.md)) |

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*
