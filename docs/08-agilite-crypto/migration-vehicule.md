---
id: agilite.migration-vehicule
kind: narrative
title: "Changement d'algorithme"
section: "§8.5"
status: draft
verified_by: []
---

# Changement d'algorithme

Révisé le 2026-12-28 (validé par l'utilisateur). Cette page dit comment S3m
passera d'un `key_algorithm` au suivant ([`agilite.tag-hybride`](tag-hybride.md)),
ici de 2 à un futur 3. Le passage au tag 2 n'a rien demandé : S3m n'était pas
en production, et les tags 0 et 1 restent refusés.

**Principe : l'identité reste, seules ses clés changent.** `node_id` et
`user_id` sont des clés Ed25519 ([`agilite.signature-mldsa`](signature-mldsa.md#identites)),
que le changement de la partie post-quantique ne touche pas. Phrase, compte,
quota, partenaires, partages et fichiers sont conservés. Les nouvelles clés
sont dérivées des mêmes graines, avec un libellé propre à l'algorithme.

## Calendrier {: #calendrier }

Le jour J est une constante du logiciel, au moins **15 552 000 s** (6 mois)
après la version qui apprend le nouvel algorithme.

| Période | Émis | Accepté |
|---|---|---|
| avant J | 2 | 2 ; les avis de changement sont déjà lus |
| de J à J + 15 552 000 s | 3 | 3 ; 2 dans les seuls cas de [tolérance](#tolerance) |
| ensuite | 3 | 3 seul |

Il n'y a **aucune négociation** : l'algorithme émis dépend de la date, jamais
de ce que dit l'interlocuteur. Personne ne peut donc obtenir un repli vers
l'ancien. Horloge douteuse
([garde-fou](../07-deploiement/packaging.md#horloge)) : pas de bascule.

Si l'une des deux moitiés d'une clé hybride est cassée, l'autre protège
encore : une version ultérieure peut avancer J.

## Avis de changement de clé {: #avis }

[`network.SignedKeyUpgrade`](../02-schemas/network/SignedKeyUpgrade.md) prouve
que la nouvelle clé succède à l'ancienne. Il est signé par **les deux**. Le
vérificateur l'accepte si :

1. `old_signer` est l'identifiant qu'il avait retenu ;
2. les deux signatures sont valides et désignent `old_signer` et `new_signer` ;
3. `new_algorithm` est supérieur à `old_algorithm`, et connu de lui ;
4. la date est antérieure à J + 15 552 000 s.

Il retient alors `new_signer`, et n'accepte plus l'ancien à partir de J.
Hors transition, la règle 3 fait refuser tout avis.

**Un avis par clé.** Celui de `pub_node_recovery` est signé par l'ancienne clé
de secours : qui n'aurait volé que `priv_node` ne peut pas la remplacer. C'est
la seule exception à l'immuabilité de `pub_node_recovery`. La clé d'annonce est hors du
Nœud : l'opérateur saisit sa phrase d'annonce dans le tableau de bord, ou en
crée une nouvelle ([`protocols.canal-noeud`](../04-protocols/canal-noeud.md#cle-annonce)).

L'avis voyage dans l'entrée Node et dans les échanges directs
(`key_upgrades`). `algorithms` y indique ce que l'émetteur comprend : c'est une
information, jamais un choix d'algorithme.

## Utilisateur {: #utilisateur }

Il met S3m à jour, **rien d'autre** : ni phrase à noter, ni fichier à
rechiffrer.

1. Avant J, S3m prépare en arrière-plan les nouvelles clés et la preuve VDF
   (1 à 2 minutes).
2. À J, il renouvelle son attachement par
   [`RotateAttachment`](../05-securite/rotation-attachement.md#deroule), avec
   l'avis de sa clé et la nouvelle clé du Nœud. Un espace de secours non vide
   retarde cette étape ; l'ancien attachement sert jusque-là.
3. Il republie ses entrées de l'annuaire et ses partages. Pendant la
   transition, une entrée est cherchée sous la nouvelle clé, puis sous
   l'ancienne.

Chaque appareil bascule seul : tous dérivent les mêmes clés de la phrase. La
double authentification n'est pas demandée, puisque l'identité ne change pas.

## Information par le Nœud {: #information }

Par messages `Info` ([`protocols.canal-noeud`](../04-protocols/canal-noeud.md#messages)),
que l'ancien logiciel sait lire jusqu'à J :

- à la mise à jour du Nœud, à tous : date J et marche à suivre ;
- à J - 30, J - 7 et J - 1 jours, aux seuls Utilisateurs dont un appareil
  actif n'annonce pas le nouvel algorithme.

Après J, un logiciel trop ancien reçoit le refus `UpgradeRequired`. Il affiche
« Mise à jour de S3m nécessaire », garde ses modifications en attente et les
envoie une fois à jour. Côté Nœud, le tableau de bord compte les partenaires
qui le refusent ainsi.

Seul un interlocuteur authentifié par la connexion déclenche ce message. Une
entrée d'annuaire au tag inconnu et plus récent est refusée avec sa propre
erreur, « entrée écrite par un logiciel plus récent », sans bandeau : ce tag
n'est couvert par aucune signature vérifiable, et n'importe qui pourrait
sinon faire croire à une mise à jour nécessaire.

## Invitations et codes de contact {: #invitations }

Ajout du 2026-12-29. Un [code de contact](../04-protocols/partage.md#code-de-contact)
et une [invitation](../04-protocols/partage.md#invitation) portent leur
`key_algorithm`, couvert par la signature ou le chiffrement.

- **Avant J** : un logiciel à jour publie ses **deux** clés dans son code et
  dans ses partages, et retient celles de ses contacts.
- **À partir de J** : il invite avec la nouvelle clé. Un contact dont il n'a
  que l'ancienne doit renvoyer son code ; ceux dont il reçoit un partage n'ont
  rien à faire.
- **Jusqu'à J + 15 552 000 s** : une invitation de l'ancien algorithme peut
  encore être ouverte. Un partage déjà ajouté n'en dépend pas.

Changer d'algorithme ne protège pas une invitation déjà copiée : si l'ancien
est cassé, renouveler les partages. L'enveloppe de rotation d'identité
n'emploie pas ML-KEM et n'est pas concernée.

## Partenaires non migrés {: #partenaires }

- **Avant J** : rien ne change entre partenaires. Le tableau de bord du Nœud
  liste ceux qui ne sont pas prêts.
- **À partir de J - 30 jours** : ils ne reçoivent plus de nouveaux fragments.
  Les fragments qu'ils détiennent sont recopiés peu à peu chez des partenaires
  prêts, un trentième par jour au plus. L'ancienne copie n'est libérée qu'après
  confirmation de la nouvelle. Sans assez de partenaires prêts, les fragments
  restent en place et l'opérateur est prévenu.
- **Après J** : un partenaire non migré est traité comme
  [silencieux](../04-protocols/echange-blocs.md#conservation-des-fragments-dun-nud-silencieux).
  Ses fragments sont gardés 6 mois et il peut toujours les **relire**
  (`FetchFragment`, authentifié par la connexion) ; toute autre requête reçoit
  `UpgradeRequired`. Ce n'est ni un manquement ni une fraude.
- **Mis à jour ensuite** : son avis le fait reconnaître, et l'échange reprend
  avec le même compte.

## Tolérance après J {: #tolerance }

Jusqu'à J + 15 552 000 s, l'ancien algorithme n'est accepté que pour :

- **un Connecteur à jour dont le Nœud ne l'est pas** : il continue avec lui,
  car son identifiant est déjà retenu, et avertit l'Utilisateur : « Votre Nœud
  doit être mis à jour avant le … ». Aucun nouveau rattachement à un tel Nœud ;
- la lecture d'entrées d'annuaire et d'autorisations émises avant J ;
- un Nœud ou un Utilisateur qui revient après une longue absence et présente
  son avis.

## Limites {: #limites }

- **Remplacer Ed25519** changerait `node_id` et `user_id`. Ce cas attend des
  identités post-quantiques dans `libp2p` et sera spécifié à part.
- Un Nœud absent plus de 6 mois après J n'est plus reconnu : ses partenaires
  ont déjà pu libérer ses fragments.
- Si les **deux** moitiés de l'ancienne clé sont cassées avant J, un avis peut
  être falsifié. Il reste le changement d'identité
  ([`securite.incidents-compromissions`](../05-securite/incidents-compromissions.md)).

## À livrer avant la production {: #socle }

Un logiciel déjà installé n'apprendra pas ces règles après coup. La première
version de production doit donc déjà : annoncer `algorithms`, lire et vérifier
les avis, comprendre `UpgradeRequired` et un tag plus récent. `algorithms`
absent vaut « 2 seul » : hors transition, ni ce champ ni `key_upgrades` ne sont
émis. La bascule
elle-même (calendrier, nouvelles clés, recopie des fragments) viendra avec le
nouvel algorithme.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
