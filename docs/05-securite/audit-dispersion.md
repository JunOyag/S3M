---
id: securite.audit-dispersion
kind: narrative
title: "Audit de la Dispersion par le Connecteur"
section: "§5.5"
status: draft
verified_by: []
---

# Audit de la Dispersion par le Connecteur

Ajout du 2026-12-04. Le Nœud challenge ses partenaires
([`securite.pos-challenges`](pos-challenges.md)), mais rien ne garantit à
l'Utilisateur que **son** Nœud disperse vraiment : un Nœud malhonnête
pourrait ne rien envoyer à personne et publier un catalogue de dispersion
inventé. Le Connecteur vérifie donc lui-même, régulièrement, le catalogue
publié par son Nœud et la possession des fragments par les partenaires qui y
figurent.

L'audit ne prend que des moyens dont le Connecteur dispose déjà :

- le catalogue ([`dispersal.DispersalManifest`](../02-schemas/dispersal/DispersalManifest.md)),
  lu dans la DHT et déchiffré avec `K_attach`, qu'il partage avec son Nœud
  ([`crypto.k-dispersal`](../03-crypto/k-dispersal.md)), comme pour le
  [chemin de secours](../04-protocols/acces-applicatif.md#chemin-de-secours) ;
- ses propres blocs de données, chiffrés, dont il connaît les hashes ;
- son autorisation de secours
  ([`protocols.echange-blocs`](../04-protocols/echange-blocs.md#autorisation-de-secours)),
  qui lui ouvre les partenaires de son Nœud.

## Contrôle du catalogue {: #catalogue }

Périodicité par défaut : **24 h**. Le Connecteur relit l'entrée DHT et
parcourt tout l'arbre d'index. Il vérifie :

1. **Présence et lisibilité** : entrée publiée, déchiffrable, arbre
   entièrement parcouru ; `user_id` et `node_id` du catalogue sont ceux de
   l'Utilisateur et de son Nœud.
2. **Forme des stripes** : `k + coef×k` entrées (coef = 3), indices tous
   présents, fragment de parité confié à un partenaire de la table, jamais
   deux fragments d'un même stripe au même partenaire.
3. **Couverture** : tout bloc atteint à la fois par la version de l'espace
   en vigueur il y a plus que le **délai de dispersion toléré** (24 h par
   défaut, d'après l'historique
   [`protocols.historique-versions`](../04-protocols/historique-versions.md))
   et par la version courante figure dans le catalogue comme bloc de
   données. Les blocs plus récents, normalement en attente de dispersion,
   ne sont pas comptés ; ceux supprimés depuis non plus.

## Contrôle des fragments {: #fragments }

Périodicité par défaut : **6 h**, sur un échantillon de **8 fragments de
parité** tirés au hasard parmi les stripes de données du catalogue. Pour
chacun :

1. Le Connecteur réunit les k blocs de données du stripe (son cache local,
   sinon son Nœud ; hash vérifié, bloc de comblement recalculé) et
   **recalcule le fragment** par Reed-Solomon.
2. **Hash du fragment ≠ hash du catalogue** ⇒ le catalogue est faux :
   preuve que le Nœud publie un catalogue qui ne correspond pas aux
   données.
3. Sinon, le Connecteur envoie au partenaire indiqué un `Challenge`
   (nonce aléatoire de 32 octets) sous son `RescueCredential`
   ([`protocols.echange-blocs`](../04-protocols/echange-blocs.md#qui-envoie-quoi)),
   et compare la réponse à `SHA-256(fragment ‖ nonce)`, calculé localement :

| Réponse du partenaire | Issue |
|---|---|
| juste | possession prouvée |
| `NotFound` | fragment **absent** chez le partenaire indiqué |
| fausse | **fraude** du partenaire |
| `Unauthorized` | le partenaire n'héberge pas ce fragment pour ce Nœud : **absent** |
| pas de réponse (délai 10 s) | partenaire injoignable : non concluant |

Un fragment dont les blocs de données sont illisibles (Nœud injoignable)
n'est pas vérifiable : il ne compte ni pour ni contre.

## Verdict et alertes {: #verdict }

L'écran « Mon Nœud » présente l'audit (dernier contrôle du catalogue,
dernier échantillon, issues), en trois états :

- **fiable** : aucun constat ;
- **à surveiller** : catalogue illisible, blocs anciens absents du
  catalogue, fragments absents ou partenaires injoignables, autorisation de
  secours absente (audit des fragments impossible) — ce peut être une
  difficulté passagère du Nœud (manque de partenaires) ;
- **non fiable** : catalogue faux (hash d'un fragment recalculé différent,
  stripe mal formé, catalogue au nom d'un autre Utilisateur ou d'un autre
  Nœud), réponse fausse d'un partenaire, ou fragments absents pour plus de
  la moitié des fragments dont l'issue est connue. Le Connecteur affiche un
  bandeau et une notification qui conseillent de changer de Nœud
  ([`protocols.migration-noeud`](../04-protocols/migration-noeud.md)).

L'audit **n'informe que l'Utilisateur** : rien n'est envoyé au Nœud, qui
est justement celui qu'on contrôle. Aucune migration automatique.

Les périodicités, la taille de l'échantillon et le délai de dispersion
toléré se règlent dans la même section (bouton « Modifier ») ;
« Lancer l'audit maintenant » refait aussitôt les deux contrôles ; tant
qu'un audit est en cours, demandé ou automatique, le bouton est grisé et
indique la date du lancement et le temps écoulé (ajout du 2026-12-13). Il
est grisé aussi quand le Nœud est hors ligne. Le premier audit a
lieu 10 min après le démarrage ; les contrôles n'ont lieu que Nœud
joignable (ses blocs de données servent au recalcul). Les constats sont
gardés dans `audit-dispersion.json` du dossier de l'identité.

## Limite : partenaires de complaisance {: #limites }

L'audit prouve que les fragments existent chez les pairs **listés** ; il ne
prouve pas que ces pairs sont indépendants du Nœud. Un Nœud qui se fait
passer pour ses propres partenaires (Sybil) répond juste aux challenges.
Le contrôle de la diversité des partenaires est hors périmètre (arbitrage
du 2026-12-04). Le coût d'une identité de Nœud
([`network.vdf-identity`](../01-network-dht/vdf-identity.md)) limite
seulement ce cas.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
