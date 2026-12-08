# 1. Concepts de base

[← Sommaire](README.md) · [Architecture →](02-architecture.md)

Cette page donne le minimum pour comprendre le reste : le protocole Memcached, eBPF, XDP, TC et l'idée de l'article BMC.

---

## 1.1 Le problème : un serveur clé-valeur limité par la pile réseau

`kvstore` est un petit serveur compatible avec le protocole texte de **Memcached** : on y stocke des valeurs (`set`) et on les relit (`get`).

Pour une requête GET de quelques dizaines d'octets, le travail utile (chercher dans une table de hachage) est minuscule. L'essentiel du temps est passé **ailleurs** :

```mermaid
flowchart LR
    A["Carte réseau"] --> B["Pilote<br/>alloc. sk_buff"] --> C["IP"] --> D["UDP<br/>file de la socket"] --> E["Appel système<br/>recvfrom"] --> F["kvstore<br/>lookup"] --> G["sendto"] --> H["UDP / IP"] --> I["Pilote"] --> J["Carte réseau"]
    style F fill:#c8e6c9
```

Seule la case verte fait le « vrai » travail. Tout le reste est le coût de la pile réseau et des passages noyau ↔ espace utilisateur. **L'idée de BMC** : répondre aux GET fréquents *avant* la pile, dans le noyau, et ne réveiller `kvstore` que quand c'est nécessaire.

Article de référence : *BMC: Accelerating Memcached using Safe In-kernel Caching and Pre-stack Processing*, Ghigoff et al., NSDI 2021.

---

## 1.2 Le protocole Memcached (le sous-ensemble utilisé)

Commandes texte, terminées par `\r\n` :

```text
get <clé>\r\n                                   → VALUE <clé> <flags> <n>\r\n<n octets>\r\nEND\r\n
                                                  ou END\r\n si absente
set <clé> <flags> <exptime> <n> [noreply]\r\n<n octets>\r\n   → STORED\r\n
delete <clé> [noreply]\r\n                      → DELETED\r\n ou NOT_FOUND\r\n
```

**Transport.** `kvstore` écoute en **TCP et UDP sur le port 11211**. Dans le projet, les lectures (`get`) passent en **UDP** et les écritures (`set`, `delete`) en **TCP**, comme dans l'article.

**En-tête UDP Memcached.** Chaque datagramme UDP commence par 8 octets :

```text
 0               1               2               3
 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7
+-------------------------------+-------------------------------+
|     identifiant de requête    |      numéro de séquence       |
+-------------------------------+-------------------------------+
|  nombre total de datagrammes  |      réservé (0)              |
+-------------------------------+-------------------------------+
|  get key_00000003\r\n ...                                     |
```

- **identifiant** : choisi par le client, recopié dans la réponse (c'est ainsi que `loadgen` associe réponse et requête pour mesurer la latence) ;
- **séquence / total** : pour les réponses en plusieurs datagrammes. Le projet n'accepte que `séquence = 0, total = 1`.

---

## 1.3 eBPF en bref

**eBPF** permet de charger dans le noyau Linux de petits programmes écrits en C restreint, compilés en bytecode par `clang -target bpf`, et exécutés à des points d'accroche (*hooks*) : réception d'un paquet, appel système, etc.

```mermaid
flowchart LR
    A["prog.bpf.c"] -- "clang -target bpf" --> B["prog.bpf.o<br/>(ELF : bytecode + maps)"]
    B -- "libbpf<br/>bpf_object__load" --> V{"Vérifieur"}
    V -- "refusé" --> R["Erreur au chargement"]
    V -- "accepté" --> J["Compilation JIT<br/>en code machine"]
    J -- "bpf_xdp_attach<br/>bpf_tc_attach" --> H["Attaché au hook"]
```

### Le vérifieur

Avant d'accepter un programme, le noyau **prouve** qu'il ne peut pas planter le noyau :

- chaque accès mémoire au paquet doit être précédé d'un **test de bornes** (`if (ptr + n > data_end) return ...`) ;
- chaque boucle doit être **bornée** (nombre maximal d'itérations connu à la compilation) ;
- chaque index dans un tableau doit être prouvé dans les limites ;
- pas d'appel de *helper* pendant qu'on tient un `bpf_spin_lock` ;
- taille de pile limitée à 512 octets.

C'est la principale difficulté du projet : beaucoup de lignes du code existent **uniquement pour convaincre le vérifieur** (voir [Implémentation § 4.7](04-implementation.md#47-astuces-pour-le-vérifieur)).

### Les maps

Un programme eBPF ne garde aucun état entre deux exécutions. Il partage des données via des **maps**, des structures clé → valeur vivant dans le noyau, accessibles :
- depuis le programme eBPF (`bpf_map_lookup_elem`) ;
- depuis l'espace utilisateur (`bpf_map_update_elem` sur un descripteur de fichier).

| Type utilisé | Particularité | Usage dans le projet |
|---|---|---|
| `BPF_MAP_TYPE_ARRAY` | tableau à index entier, taille fixe | `cache`, `cfg` |
| `BPF_MAP_TYPE_PERCPU_ARRAY` | une copie par CPU, pas de concurrence | `stats`, `scratch_map` |

### Les helpers

Fonctions du noyau appelables depuis eBPF : `bpf_map_lookup_elem`, `bpf_xdp_adjust_tail`, `bpf_xdp_store_bytes`, `bpf_skb_load_bytes`, `bpf_spin_lock`…

---

## 1.4 XDP : le point d'accroche le plus tôt

**XDP** (*eXpress Data Path*) exécute un programme **dans le pilote de la carte réseau**, sur le paquet brut, **avant** l'allocation du `sk_buff` et toute la pile.

Le programme rend un **verdict** :

| Verdict | Effet |
|---|---|
| `XDP_PASS` | le paquet continue normalement dans la pile |
| `XDP_TX` | le paquet (éventuellement modifié) est **renvoyé** par la même carte |
| `XDP_DROP` | le paquet est jeté |
| `XDP_REDIRECT` | envoyé vers une autre interface / CPU (non utilisé) |

Deux modes :

| Mode | Où s'exécute le programme | Quand l'utiliser |
|---|---|---|
| `native` (driver) | dans le pilote, avant le `sk_buff` | vraie carte qui supporte XDP : le plus rapide |
| `generic` (SKB) | après création du `sk_buff`, dans le cœur de la pile | partout, y compris `lo` : sert au développement |

Le projet est testé sur `lo` en mode **generic**. Le gain est donc plus faible que sur une vraie carte en mode natif.

## 1.5 TC : le point d'accroche en sortie

XDP ne voit que les paquets **entrants**. Pour voir les réponses de `kvstore` qui **sortent**, on utilise **TC** (*traffic control*) en **egress**. Un programme TC reçoit un `struct __sk_buff` et rend `TC_ACT_OK` pour laisser passer le paquet. Il s'attache sur un qdisc spécial `clsact`.

```mermaid
flowchart TB
    subgraph RXS["Réception"]
        direction TB
        NIC1["Carte réseau"] --> XDP["Hook XDP<br/>(bmc_rx)"] --> STK1["Pile IP/UDP/TCP"] --> SOCK1["Socket kvstore"]
    end
    subgraph TXS["Émission"]
        direction TB
        SOCK2["Socket kvstore"] --> STK2["Pile IP/UDP/TCP"] --> TC["Hook TC egress<br/>(bmc_tx)"] --> NIC2["Carte réseau"]
    end
    XDP -- "XDP_TX" --> NIC2
```

---

## 1.6 L'idée de BMC en trois règles

1. **Lecture (GET UDP)** : si la clé est dans le cache du noyau → XDP construit la réponse et la renvoie (`XDP_TX`). Sinon → `XDP_PASS`, `kvstore` répond.
2. **Remplissage** : quand `kvstore` répond à un GET, TC egress copie la réponse dans le cache. Le GET suivant sur la même clé sera servi par XDP.
3. **Cohérence** : quand un `set` ou `delete` arrive en TCP, XDP **invalide** l'entrée du cache avant que `kvstore` n'applique la commande. Le cache ne sert jamais de valeur périmée (aux limites près décrites dans [Implémentation § 4.5](04-implementation.md#45-invalidate_on_write--étape-6)).

Le cache ne contient que les **petites réponses** (≤ 512 octets) : ce sont elles qui coûtent le plus cher, proportionnellement, en traitement réseau.

[← Sommaire](README.md) · [Architecture →](02-architecture.md)
