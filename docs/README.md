# Documentation détaillée du projet BMC

Ce dossier complète le [`README.md`](../README.md) de la racine. Le README dit **quoi lancer** et **ce qui a été fait** à chaque étape ; ces pages expliquent **pourquoi** et **comment ça marche**, avec des schémas.

## Le projet en une image

```mermaid
flowchart LR
    C["Client<br/>(loadgen, test_kvstore.py)"]
    subgraph Noyau["Noyau Linux"]
        X["XDP bmc_rx<br/>(entrée)"]
        S["Pile réseau<br/>IP / UDP / TCP"]
        T["TC bmc_tx<br/>(sortie)"]
        M[("map cache<br/>32 768 cases")]
    end
    K["kvstore<br/>(espace utilisateur)"]

    C -- "GET UDP" --> X
    X -- "HIT : XDP_TX<br/>réponse immédiate" --> C
    X -- "MISS / SET / autre : XDP_PASS" --> S --> K
    K -- "réponse" --> T --> C
    X <-. "lit / invalide" .-> M
    T -. "remplit" .-> M
```

Un GET dont la clé est en cache ne traverse jamais la pile réseau ni `kvstore` : le noyau répond dès la réception, dans le pilote de la carte réseau.

## Ordre de lecture conseillé

| # | Page | Pour qui / pourquoi |
|---|---|---|
| 1 | [Concepts](01-concepts.md) | Memcached, eBPF, XDP, TC, vérifieur, maps. À lire si vous découvrez eBPF. |
| 2 | [Architecture](02-architecture.md) | Les composants, les fichiers, les maps, ce qui tourne où. |
| 3 | [Chemin d'un paquet](03-chemin-paquet.md) | Le fonctionnement en action : HIT, MISS + remplissage, invalidation. |
| 4 | [Implémentation](04-implementation.md) | Lecture du code fonction par fonction, format des paquets, astuces pour le vérifieur. |
| 5 | [Étapes](05-etapes.md) | Feuille de route des étapes 1 à 7, ce que chacune ajoute. |
| 6 | [Tests](06-tests.md) | Comment on teste un programme eBPF, ce que couvrent les tests. |
| 7 | [Évaluation](07-evaluation.md) | Méthode, résultats en graphiques, interprétation. |
| 8 | [Guide pratique](08-guide-pratique.md) | Commandes, débogage, erreurs fréquentes, FAQ, glossaire. |

> Les schémas utilisent [Mermaid](https://mermaid.js.org/), affiché directement par GitHub, GitLab et VS Code (extension *Markdown Preview Mermaid Support*). Les formats de paquets sont en ASCII.
