---
id: protocols.partenariat-automatique
kind: narrative
title: "Partenariats et Rattachements Automatiques"
section: "§3.3"
status: draft
verified_by: []
---

# Partenariats et Rattachements Automatiques

Fonctionnalité ajoutée le 2026-11-20. Le Nœud trouve et évalue lui-même ses
partenaires de troc 1:1 ([`node.PartnerAccount`](../02-schemas/node/PartnerAccount.md))
et accepte le rattachement automatique d'Utilisateurs
([`node.AttachedUser`](../02-schemas/node/AttachedUser.md)) selon une
politique réglable. Messages : [`protocols.echange-blocs`](echange-blocs.md).

```
--8<-- "network/Probe.table.md"
```
```
--8<-- "network/ProposePartnership.table.md"
```
```
--8<-- "network/Attach.table.md"
```

## Découverte

Toutes les 10 minutes, le Nœud parcourt la DHT
([`network.dht-directory`](../01-network-dht/dht-directory.md)) vers une clé
aléatoire et retient les pairs serveurs rencontrés. Un pair ne devient
**candidat** que si son entrée Node est valide — preuve VDF comprise
([`network.vdf-identity`](../01-network-dht/vdf-identity.md)) — et s'il
n'est pas en liste noire ([`securite.blacklist-fraude`](../05-securite/blacklist-fraude.md)).
Seuls les Nœuds publiant une adresse joignable sont trouvés (traversée de
NAT hors périmètre).

## Score

Chaque candidat et partenaire reçoit un `Probe` toutes les 5 minutes
(réponse `ProbeReply`). Le score, entre 0 et 1, combine :

| Composante | Mesure | Poids par défaut |
|---|---|---|
| Fiabilité `R` | challenges PoS réussis ([`securite.pos-challenges`](../05-securite/pos-challenges.md)) : `(réussis + 1) / (total + 2)`, 0,5 sans historique | 0,5 |
| Disponibilité `A` | moyenne glissante (α = 1/16) des `Probe` ayant répondu | 0,3 |
| Vitesse `V` | `min(1, 200 ms / latence moyenne)` | 0,2 |

`S = 0,5·R + 0,3·A + 0,2·V`. Poids et seuils sont réglables.

## Établissement d'un partenariat

Tant que le Nœud compte moins de partenaires actifs que la cible (coef×k
+ 4 par défaut, coef×k au moins), il propose un partenariat (`ProposePartnership`) aux
candidats de meilleur score, au-dessus du seuil de placement, qui
acceptent des propositions. La proposition porte l'entrée DHT Node signée
du demandeur, que le destinataire vérifie lui-même (preuve VDF comprise).
Le destinataire accepte automatiquement si sa politique le permet (nombre
maximal de partenaires, demandeur hors liste noire) et répond
`PartnershipAnswer` : 0 = refus, toute autre valeur = quota accordé.

### Négociation du quota {: #negociation }

Depuis le 2026-11-24, `allowance_blocks` et `granted_blocks` portent le
quota égal Q de l'échange sur l'offre
([`node.PartnerAccount`](../02-schemas/node/PartnerAccount.md#quota)) : le
demandeur propose ce qu'il peut promettre, le destinataire accorde le plus
petit des deux (jamais moins que ce qu'il stocke déjà chez le demandeur).
Chaque partenariat est **renégocié** à chaque période de découverte
(10 minutes) : la confiance, l'espace offert et les manquements y sont
repris. Un destinataire accepte un nouveau partenariat s'il n'a pas atteint
son nombre maximal de partenaires et, sauf réglage contraire, si la
**diversité des adresses** est respectée : au plus
`partner_policy.subnet_limit` partenaires (**2 par défaut ; 0 =
désactivé**, pour des essais sur une seule machine) par sous-réseau IPv4
/24 ou IPv6 /48. La même limite s'applique aux candidats que le Nœud
démarche. Un partenaire compte dans **chacun** des sous-réseaux de ses
adresses directes publiées, et dans celui de l'adresse publique d'où il fait sa
demande (ajout du 2027-01-01) ; il est refusé dès que l'un d'eux est plein
(précision du 2026-12-28).

**Partenaires manquants** : si un stripe ne trouve pas coef×k partenaires
distincts qui acceptent l'échange, le Nœud relève sa cible du nombre
manquant et propose de nouveaux partenariats ; la cible revient à sa valeur
réglée quand les stripes sont placés. Les fragments non placés sont
complétés à chaque cycle d'entretien (30 s) dès qu'un partenaire ne portant
encore rien du stripe existe, sans attendre l'analyse quotidienne ; le
rattrapage s'arrête pour le cycle au premier stripe qui ne progresse pas
(partenaires pleins) (ajout du 2026-11-24).

## Placement et retrait

- Seuls les partenaires dont le score atteint le **seuil de placement**
  (0,5 par défaut) reçoivent de nouveaux fragments ; parmi eux, l'ordre reste
  la distance XOR ([`protocols.dispersion-transactionnelle`](dispersion-transactionnelle.md#orchestration)).
- Un partenaire sous le **seuil de retrait** (0,35) pendant 7 jours est
  **en retrait** : ses fragments sont replacés ailleurs comme pour une
  absence ([`protocols.volatilite-reparation`](volatilite-reparation.md)),
  puis le partenariat prend fin une fois les anciens fragments purgés par
  tombstones. La fraude reste traitée immédiatement par la liste noire.

## Rattachement automatique des Utilisateurs

Le Connecteur d'un Utilisateur non rattaché envoie `Attach` à son Nœud :

- identifiant `UserCredential` calculé avec le `K_attach` du sel proposé
  ([`crypto.k-attach`](../03-crypto/k-attach.md)) — preuve de possession
  de `priv_user`, sans nouvelle clé ;
- preuve VDF de `0x02 ‖ sig_pub_user` et signature de `sig_priv_user` sur
  `L("s3m/sig/attach/v1") ‖ pub_user ‖ node_id`. Une identité VDF
  ne sert qu'à un seul rattachement automatique (anti-Sybil).

Politique du Nœud, réglable dans son dashboard
([`deploiement.packaging`](../07-deploiement/packaging.md)) : activation,
quota attribué, nombre maximal d'Utilisateurs rattachés automatiquement,
budget total. Réponse `Attached` (quota attribué) ou `Failure`
(`Unauthorized`, `QuotaExceeded`). Le quota de chaque Utilisateur reste
modifiable à la main. Un `Attach` d'un ancien Utilisateur du Nœud est repris
même si la politique le refuse
([`deploiement.disaster-recovery`](../07-deploiement/disaster-recovery.md#reprise)) ;
le Connecteur le renvoie toutes les 10 minutes tant qu'il est refusé.

### Rattachement manuel {: #manuel }

Révisé le 2026-12-28. L'opérateur saisit l'**identifiant** de l'Utilisateur et
son quota, rien d'autre : l'attachement, trop long pour être recopié, vient du
Connecteur. Le Connecteur refusé envoie un `Attach` sans preuve VDF. Si
l'Utilisateur a été ajouté et n'est encore jamais venu, le Nœud vérifie
l'identifiant `UserCredential`, qui exige `priv_user`, puis retient cet
attachement. Un `Attach` ultérieur ne le remplace plus.

### Sel retrouvé {: #sel-retrouve }

Ajout du 2026-11-25. Un appareil neuf sans entrée User tire un nouveau sel ;
son identifiant est alors refusé par un Nœud qui connaît déjà l'Utilisateur
sous un autre sel. À un `Attach` d'un Utilisateur déjà rattaché dont
l'identifiant, calculé avec le sel proposé, prouve la possession de
`priv_user`, le Nœud répond `Attached` avec le **sel enregistré**
(`Attached.salt`, vide sinon) sans rien modifier. Le sel n'est pas secret ;
seul le titulaire de l'identité peut l'obtenir. Le Connecteur l'écrit dans sa
configuration et redémarre l'identité avec lui.

### Durée d'inactivité {: #inactivite }

Ajout du 2026-11-25. Un Utilisateur dont aucun Connecteur ne s'est adressé
au Nœud (toute requête authentifiée, la surveillance comprise ; les lectures
de partages par d'autres ne comptent pas) depuis sa **durée d'inactivité**
est supprimé définitivement : compte, blocs locaux, descripteur de racine
([`crypto.k-self#k-root`](../03-crypto/k-self.md#k-root)) ; ses fragments
sont libérés chez les partenaires par avis de suppression
([`protocols.suppression-dispersal`](suppression-dispersal.md)) et sa fiche
de dispersion, plus republiée, expire. Revenu ensuite, il est un Utilisateur
nouveau.

- Politique : 180 jours par défaut pour les Utilisateurs rattachés
  automatiquement ; 0 = éternel ; sinon au moins 180 jours, sans maximum.
- Utilisateur rattaché à la main : éternel par défaut. L'opérateur fixe
  aussi une durée propre à un Utilisateur (0 ou au moins 180 jours).
- Le temps d'arrêt du Nœud ne compte pas : il est rendu à chaque
  Utilisateur au redémarrage (dernier enregistrement de l'état, toutes les
  30 s). Un Nœud restauré depuis son snapshot repart du jour de sa
  restauration.
- Le tableau des Utilisateurs affiche la dernière activité et les jours
  restants avant suppression (∞ si éternel), en évidence sous 30 jours.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
