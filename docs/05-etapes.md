# 5. Les étapes du projet

[← Implémentation](04-implementation.md) · [Sommaire](README.md) · [Tests →](06-tests.md)

Le projet se construit en sept étapes. Chacune ajoute une brique et reste démontrable seule. Le détail (commandes, résultats) est dans le [README principal](../README.md) ; cette page en donne la logique d'ensemble.

```mermaid
flowchart LR
    E1["1. Mesurer<br/>loadgen, bench.sh"] --> E2["2. SO_REUSEPORT<br/>kvstore -r"] --> E3["3. Filtre XDP<br/>bmc_pass.bpf.c"] --> E4["4. Cache + XDP_TX<br/>bmc_cache.bpf.c"] --> E5["5. Remplissage TC<br/>bmc.bpf.c : bmc_tx"] --> E6["6. Invalidation<br/>bmc.bpf.c : invalidate_on_write"] --> E7["7. Évaluation<br/>eval.sh"]
    style E1 fill:#e3f2fd
    style E2 fill:#e3f2fd
    style E3 fill:#fff3c4
    style E4 fill:#fff3c4
    style E5 fill:#fff3c4
    style E6 fill:#fff3c4
    style E7 fill:#c8e6c9
```

Bleu : espace utilisateur. Jaune : eBPF. Vert : mesures.

---

## Tableau récapitulatif

| Étape | Question à laquelle elle répond | Ce qui est ajouté | Fichiers | Ce qu'on vérifie | README |
|---|---|---|---|---|---|
| **1** | Combien `kvstore` tient-il sans optimisation ? | Générateur de charge Zipf en boucle fermée, banc d'essai | `loadgen.c`, `bench.sh` | débit, latence moyenne, p99 | [§ 3](../README.md#3-étape-1--mesurer-la-référence) |
| **2** | La contention sur la socket UDP est-elle un goulot ? | Une socket UDP par thread (`-r`) | `kvstore.c` (option `-r`) | débit selon le nombre de threads | [§ 4](../README.md#4-étape-2--so_reuseport) |
| **3** | Sait-on reconnaître un GET dans XDP ? | Analyse du paquet, compteurs per-CPU, loader | `bmc_xdp.h`, `bmc_common.h`, `bmc_pass.bpf.c`, `bmc_loader.c` | `get_requete` = nombre de GET envoyés | [§ 5](../README.md#5-étape-3--filtre-xdp-et-compteurs) |
| **4** | Peut-on répondre depuis le noyau ? | Map `cache`, FNV-1a, réécriture du paquet, `XDP_TX` | `bmc_cache.bpf.c`, `bmc_loader --fill` | `hit_cache`, réponse identique à celle de `kvstore` | [§ 6](../README.md#6-étape-4--cache-et-réponse-en-xdp_tx) |
| **5** | Le cache peut-il se remplir seul ? | Programme TC egress qui copie les réponses | `bmc.bpf.c` (`bmc_tx`) | `fill` > 0, cache vide au départ puis hits | [§ 7](../README.md#7-étape-5--mise-à-jour-par-tc-egress) |
| **6** | Le cache reste-t-il cohérent ? | Invalidation sur `set` / `delete` TCP | `bmc.bpf.c` (`invalidate_on_write`) | 3000 opérations aléatoires sans valeur périmée | [§ 8](../README.md#8-étape-6--invalidation-des-set) |
| **7** | Combien gagne-t-on, et quand ? | 3 configurations × 3 charges, médianes | `eval.sh`, `results/` | débit, latence, taux de succès | [§ 9](../README.md#9-étape-7--évaluation) |

---

## Ce que chaque étape change dans le chemin d'un GET

```mermaid
flowchart TB
    subgraph S12["Étapes 1-2"]
        a1["client"] --> a2["pile"] --> a3["kvstore"] --> a4["pile"] --> a5["client"]
    end
    subgraph S3["Étape 3"]
        b1["client"] --> b0["XDP : compte"] --> b2["pile"] --> b3["kvstore"] --> b4["client"]
    end
    subgraph S4["Étape 4"]
        c1["client"] --> c0{"XDP : en cache ?<br/>(rempli par le loader)"}
        c0 -- oui --> c5["client"]
        c0 -- non --> c2["pile → kvstore → client"]
    end
    subgraph S56["Étapes 5-6"]
        d1["client"] --> d0{"XDP : en cache ?"}
        d0 -- oui --> d5["client"]
        d0 -- non --> d2["pile → kvstore"] --> d3["TC : remplit le cache"] --> d6["client"]
        d7["set/delete TCP"] --> d8["XDP : invalide"] --> d9["kvstore"]
    end
```

---

## Les choix faits en cours de route

| Décision | Alternative écartée | Raison |
|---|---|---|
| Stocker la réponse Memcached entière | Stocker la valeur seule | Un HIT n'a rien à formater : une seule copie mémoire |
| Table à correspondance directe | Table associative, LRU | Simple, une seule case à vérifier, comme l'article |
| Un seul objet `bmc.bpf.o` pour XDP et TC | Deux objets + maps épinglées | Maps partagées automatiquement |
| Garder `bmc_cache.bpf.c` à côté de `bmc.bpf.c` | Un seul fichier | Pouvoir présenter et tester l'étape 4 seule |
| Checksum UDP à 0 | Recalculer le checksum UDP | Facultatif en IPv4, évite de sommer toute la charge |
| Traiter `delete` comme `set` | Ignorer `delete` | Sinon `get` après `delete` renvoie l'ancienne valeur |
| Compteurs per-CPU | Compteurs atomiques | Pas de conflit entre CPU |
| `PIN=1` dans `eval.sh` | Laisser l'ordonnanceur placer les processus | Mesures très variables sans épinglage sur 2 vCPU |

[← Implémentation](04-implementation.md) · [Sommaire](README.md) · [Tests →](06-tests.md)
