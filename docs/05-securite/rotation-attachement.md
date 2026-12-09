---
id: securite.rotation-attachement
kind: narrative
title: "Rotation du Sel d'Attachement"
section: "§3.8"
status: draft
verified_by: []
---

# Rotation du Sel d'Attachement

Ajout du 2026-12-09 (arbitrage utilisateur). Changer le sel d'un
attachement change [`crypto.k-attach`](../03-crypto/k-attach.md) et toutes
les clés qui en dérivent, **sans changer d'identité** : à la différence de
la [rotation d'identité](incidents-compromissions.md#rotation-user), les
fichiers, les partages, les contacts et les appareils de l'identité ne sont
pas touchés.

## Usage {: #usage }

Périmer une clé dérivée de `K_attach` confiée à un tiers, en particulier
`K_dispersal_content` transmise à un Nœud lors d'une migration ensuite
annulée ([`protocols.migration-noeud#annulation`](../04-protocols/migration-noeud.md#annulation)).
Deux déclenchements :

- **automatique** à l'annulation d'une migration après `HandoffDispersal`,
  annoncé dans la fenêtre de confirmation de l'annulation ;
- **manuel** : « Renouveler la clé d'attachement », écran « Identité et
  sécurité » du Connecteur ([`deploiement.packaging`](../07-deploiement/packaging.md#renouveler-attachement)).

Aucun code 2FA n'est exigé : l'opération ne coupe aucun appareil et ne
retire aucune donnée.

## Ce qui change {: #ce-qui-change }

| Dérivé de `K_attach` | Effet |
|---|---|
| Preuve `UserCredential` ([`protocols.echange-blocs`](../04-protocols/echange-blocs.md)) | calculée sous le nouveau sel ; ancien sel accepté pendant la [transition](#transition) |
| `K_dispersal_content`, `K_dispersal_block` ([`crypto.k-dispersal`](../03-crypto/k-dispersal.md)) | catalogue de dispersion entièrement réémis sous la nouvelle clé ; ses anciens blocs d'index sont purgés chez les partenaires ([`protocols.tombstones`](../04-protocols/tombstones.md)) |
| `sig_priv_dispersal`, clé DHT du `DispersalManifest` ([`network.dht-directory`](../01-network-dht/dht-directory.md)) | nouvelle entrée ; l'ancienne, orpheline, expire au plus tard après 6 mois |
| `K_emergency_content`, `sig_priv_emergency` ([`protocols.espace-secours`](../04-protocols/espace-secours.md)) | sans effet : la rotation est **refusée** tant que l'espace de secours contient un dépôt |

Les blocs de données, leur parité et le descripteur de racine
([`crypto.k-self#k-root`](../03-crypto/k-self.md#k-root)) ne dérivent pas
de `K_attach` : ils restent tels quels.

## Déroulé {: #deroule }

1. Le Connecteur vérifie que l'espace de secours ne contient aucun dépôt ;
   sinon, refus expliqué (« reprise des écritures d'urgence d'abord »).
2. Il tire 16 o d'un CSPRNG et envoie `RotateAttachment { new_salt }`,
   sous l'identifiant du sel courant.
3. Le Nœud enregistre le nouveau sel, garde l'ancien
   (`previous_salt`, `salt_rotated_at` de
   [`node.AttachedUser`](../02-schemas/node/AttachedUser.md)), réémet le
   catalogue de dispersion et sa nouvelle entrée DHT, puis adresse un
   message à tous les appareils de l'identité
   ([`protocols.canal-noeud`](../04-protocols/canal-noeud.md#messages)) :
   « Clé d'attachement renouvelée ».
4. Le Connecteur publie l'entrée User avec le nouveau sel
   (`AttachmentRecord.salt`). Tant qu'elle n'est pas publiée, rien n'est
   perdu : l'ancien sel reste accepté, et une rotation interrompue reprend
   à l'étape 4.
5. Le Nœud lance le [déplacement des fragments exposés](#deplacement).
6. Les anciens blocs d'index ne sont purgés chez les partenaires
   ([`protocols.tombstones`](../04-protocols/tombstones.md)) qu'une fois le
   nouveau catalogue publié **et** un
   [snapshot du Nœud](../07-deploiement/disaster-recovery.md#snapshot)
   portant le nouveau sel dispersé : à tout instant, un Nœud restauré
   retrouve un catalogue lisible sous le sel de son snapshot.

Le Nœud injoignable au moment de la rotation ne reçoit rien : le sel
courant reste valable partout, le Connecteur garde la rotation en attente
et ne change son propre sel qu'après l'accusé de réception (`Ack`) du
Nœud.

## Transition {: #transition }

Pendant **30 jours** après `salt_rotated_at`, le Nœud accepte encore une
preuve calculée sous l'ancien sel et y répond `Failure` `SaltRotated`, dont
`new_salt` porte le sel courant : l'appareil (éteint pendant la rotation,
configuration restaurée d'une sauvegarde) se met à jour seul, sans
l'annuaire. Au-delà, l'ancien sel est refusé (`Unauthorized`) et
l'appareil relit le sel dans l'entrée User. Un ancien sel n'est **jamais**
réadopté comme sel courant ; il n'y a pas de retour arrière, une nouvelle
rotation en tient lieu.

Cette tolérance ne profite pas au tiers visé : `K_dispersal_content` ne
permet pas de reconstituer `K_attach`
([`crypto.k-dispersal`](../03-crypto/k-dispersal.md#separation-deliberee-en-deux-etages)),
donc pas de calculer une preuve sous l'ancien sel. Le sel n'est pas
secret : sans `priv_user`, il ne sert à rien.

## Nœud restauré pendant une rotation {: #reprise }

Un Nœud détruit pendant une rotation se restaure
([`deploiement.disaster-recovery`](../07-deploiement/disaster-recovery.md))
avec le sel de son snapshot. Émis avant la rotation, ce snapshot porte
l'ancien sel, dont le catalogue est intact (étape 6 du déroulé) : la
restauration est complète. Le Nœud refuse alors la preuve calculée sous le
nouveau sel : le Connecteur réessaie sous le sel précédent et, accepté,
relance une rotation avec un **sel neuf** — jamais l'ancien comme sel
courant. Le catalogue émis sous le sel perdu, inconnu du Nœud restauré, est
libéré par la réconciliation avec les partenaires
([`node.PartnerAccount#reconciliation`](../02-schemas/node/PartnerAccount.md#reconciliation)).

L'entrée User ne peut pas servir à la restauration : ses attachements sont
chiffrés sous `K_self`, que seul l'Utilisateur détient.

## Déplacement des fragments exposés {: #deplacement }

Seulement après une rotation, pour les fragments de données référencés par
le catalogue exposé. Un fragment déplacé garde son contenu (la parité d'un
bloc est déterministe) : le tiers connaît encore son hash, plus son
emplacement. Le Nœud copie chaque fragment chez un partenaire de
**confiance plus élevée** (`T_P`,
[`node.PartnerAccount#confiance`](../02-schemas/node/PartnerAccount.md#confiance)),
sans manquement et qui a de la place, attend sa confirmation, puis le retire
de l'ancien par avis de suppression
([`protocols.tombstones`](../04-protocols/tombstones.md)) ; **16 fragments
au plus par cycle de 30 s**, en commençant par les partenaires de moindre
confiance. Sans partenaire plus sûr disponible, le fragment reste en place.
Aucune nouvelle parité n'est calculée.

## Limites {: #limites }

- La rotation n'efface pas ce que le tiers a déjà appris : la structure du
  catalogue au moment où il l'a lue (stripes, hashes, partenaires d'alors).
  Elle l'empêche d'en suivre les évolutions.
- Les fragments non déplacés restent là où il les a vus ; ils restent
  chiffrés, et il ne peut plus les demander (autorisation déléguée expirée
  ou révoquée, [`protocols.echange-blocs#delegation`](../04-protocols/echange-blocs.md#delegation)).

