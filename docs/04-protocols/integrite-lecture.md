---
id: protocols.integrite-lecture
kind: narrative
title: "Vérification d'Intégrité & Gestion des Incohérences"
section: "§3.12.1"
status: draft
verified_by: []
---

# Vérification d'Intégrité & Gestion des Incohérences

À chaque bloc reçu du Nœud ([`protocols.acces-applicatif`](acces-applicatif.md)),
le Connecteur recalcule le hash du contenu (ciphertext) reçu et le compare
au `block_hash` attendu (porté par la
[`fs.DirectoryEntry`](../02-schemas/fs/DirectoryEntry.md), ou par
`first_block_hash`/`next_hash` du bloc précédent).

## En cas d'incohérence

1. **Nouvelle tentative** auprès du même Nœud (transitoire possible :
   erreur réseau, lecture disque).
2. Si l'incohérence persiste, reconstruction via le **chemin de secours**
   (k fragments de parité chez les partenaires,
   [`protocols.erasure-coding`](erasure-coding.md)) pour ce bloc précis :
   - Hash **correct** obtenu → la copie locale du Nœud est corrompue. Le
     Connecteur sert la version reconstruite, **signale l'incident au
     Nœud** (réparation, voir
     [`securite.integrite-autoreparation`](../05-securite/integrite-autoreparation.md)),
     et journalise l'événement.
   - Hash **encore incohérent** (ou échec faute de k fragments) → bloc
     **irrécupérable**. L'élément est retenu par l'appareil (pas dans le
     `UserManifest`, révision du 2026-12-28), et une erreur critique est
     affichée à l'utilisateur, nommant le fichier/répertoire affecté. Elle
     n'apparaît qu'une fois confirmée, Nœud joignable et dernière tentative
     par la parité comprise ; elle est revérifiée toutes les 10 minutes et
     disparaît si le bloc est réparé, ou l'élément remplacé ou supprimé.

Cette vérification protège contre un Nœud compromis, buggé, ou victime de
corruption silencieuse — le PoS
([`securite.pos-challenges`](../05-securite/pos-challenges.md)) ne couvre
que les partenaires, jamais la copie locale du Nœud.

## Nœud hors ligne {: #noeud-hors-ligne }

Ajout du 2026-11-23. Le chemin de secours sert aussi quand le Nœud ne
répond pas (erreur réseau, pas refus) : le Connecteur lit son
`DispersalManifest` dans la DHT sous `K_attach`, situe le bloc dans l'arbre
d'index (gardé 5 minutes, relu si le bloc est plus récent) et le
reconstruit depuis k fragments demandés aux partenaires sous son
autorisation de secours
([`protocols.echange-blocs`](echange-blocs.md#autorisation-de-secours)).
Lecture seule ; les écritures restent en file jusqu'au retour du Nœud. Les
blocs pas encore dispersés par le Nœud ne sont pas lisibles ainsi. La vue
d'ensemble du Connecteur affiche alors « Nœud hors ligne, Partenaires en
ligne : x % » (partenaires du catalogue qui répondent), ou « Hors réseau,
stockage local » si aucun ne répond ou si l'annuaire est injoignable.

**Début de panne** (ajout du 2026-12-30). Tant que les partenaires n'ont pas
été sondés depuis la perte du Nœud, leur état est inconnu, pas « absents » :
une lecture est tentée chez eux au lieu d'être refusée (20 secondes au plus
par bloc), et la vue d'ensemble affiche « Nœud hors ligne, recherche des
partenaires… ». Après un échec, les lectures suivantes sont refusées sans
attente pendant une minute, ou jusqu'au premier sondage qui trouve un
partenaire en ligne. Les partenaires sont sondés plusieurs à la fois.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
