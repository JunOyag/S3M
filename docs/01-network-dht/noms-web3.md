---
id: network.noms-web3
kind: narrative
title: "Noms web3 (ENS) des Nœuds d'amorçage"
section: "§2.2"
status: draft
verified_by: []
---

# Noms web3 (ENS) des Nœuds d'amorçage

Fonctionnalité ajoutée le 2026-12-23, optionnelle. Un Nœud d'amorçage peut
être désigné par un nom **ENS** (`.eth`), dont l'enregistrement est tenu par
la blockchain Ethereum : aucun bureau d'enregistrement DNS ne peut le
suspendre, et son propriétaire change l'IP par une transaction.

C'est un **dernier recours**, qui complète les adresses `/ip4` et les
[noms de domaine](bootstrap.md#noms) sans les remplacer : les serveurs RPC
qui donnent accès à la blockchain sont eux-mêmes joints par le DNS. Un nom
ENS protège de la perte d'un domaine, pas d'une panne DNS générale.

## Adresse

`/dns4/<nom>.eth/tcp/<port>/p2p/<PeerId>` : le format des
[noms de domaine](bootstrap.md#noms), où le suffixe `.eth` choisit ce
résolveur. Portée, adresses publiques seules, `PeerId` obligatoire et
non-publication : mêmes règles.

Le nom est limité aux lettres minuscules `a`-`z`, chiffres, tirets et points ;
tout autre est refusé. Cela évite d'embarquer la normalisation Unicode d'ENS
(ENSIP-15) et écarte les noms visuellement trompeurs.

## Enregistrement

Le propriétaire du nom renseigne le champ texte (ENSIP-5) **`s3m.ip4`** :
une à quatre adresses IPv4 séparées par des virgules. Une adresse mal formée
est ignorée ; au-delà de quatre, les suivantes le sont aussi.

La blockchain ne fournit **que l'IP**. Port et `PeerId` viennent toujours du
code ou de la configuration.

Le type de jeton du nom (ERC-721, ou ERC-1155 selon la version d'ENS) ne
change rien : S3m lit le champ, jamais la propriété du nom.

## Résolution

1. **Déclenchement** : aucun pair de l'annuaire connecté 30 s après le
   démarrage, `/ip4` et DNS compris ; puis toutes les 5 minutes tant que
   c'est le cas. Jamais si l'annuaire est joint.
2. **Lecture** : `eth_call` en HTTPS vers un serveur RPC Ethereum, sur
   l'*Universal Resolver* d'ENS
   (`0xeEeEEEeE14D718C2B47D9923Deab1335E144EeEe`, mandataire évolutif tenu
   par la DAO d'ENS), fonction `resolve(bytes,bytes)`, pour
   `text(namehash(nom), "s3m.ip4")`.
3. **Serveurs** : essayés dans l'ordre, délai de 10 s chacun. On passe au
   suivant si le serveur échoue, ne donne aucune adresse utilisable, ou si
   aucune des adresses reçues ne mène au `PeerId` attendu.
4. **Lecture hors chaîne refusée** : une réponse `OffchainLookup` (ERC-3668)
   vaut échec. La suivre ferait contacter une URL choisie par un tiers.

Un échec n'empêche jamais le démarrage : une ligne au journal, puis l'essai
suivant.

## Réglages

Communs au Nœud et au Connecteur :

| Réglage | Défaut | Rôle |
|---|---|---|
| `web3_names` | `true` | `false` : aucun nom `.eth` n'est résolu, aucun serveur RPC contacté |
| `web3_rpc` | liste du code | Serveurs RPC (`https://…`) ; remplace la liste du code |

La liste du code compte au moins deux serveurs d'opérateurs différents,
utilisables sans clé ; elle est fixée à l'implémentation.

## Sécurité et vie privée

- **Lecture seule** : S3m n'a ni portefeuille, ni clé Ethereum, et n'émet
  aucune transaction. Le nom se gère hors de S3m.
- Un serveur RPC menteur, ou un nom volé ou expiré, peut empêcher de joindre
  le Nœud d'amorçage, pas lui en substituer un autre : le `PeerId` est vérifié
  à la connexion.
- Le serveur RPC voit l'IP du poste et le nom demandé, d'où le déclenchement
  en dernier recours et le réglage `web3_names`.
- Un nom ENS **expire** s'il n'est pas renouvelé : l'entrée `/ip4` de secours
  ([`network.reseaux`](reseaux.md#amorcage)) reste exigée.

## Invariants à tester {: #invariants }

1. Annuaire joint, ou `web3_names: false` : aucun serveur RPC contacté.
2. `namehash("eth")` =
   `93cdeb708b7545dc668eb9280176169d1c33cfd8ed6f04690a0bcc88a93fc4ae`.
3. Premier serveur RPC en panne ou muet : le suivant est essayé.
4. IP mensongère : le `PeerId` ne correspond pas, connexion refusée, serveur
   suivant essayé.
5. Réponse `OffchainLookup` : échec, aucune URL contactée.
6. Adresses privées ou mal formées écartées, quatre au plus gardées.
7. Nom contenant un autre caractère que ceux admis : refusé.
8. Tous les serveurs en échec : le démarrage aboutit.
