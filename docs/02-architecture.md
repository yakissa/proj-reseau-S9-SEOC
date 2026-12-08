# 2. Architecture

[← Concepts](01-concepts.md) · [Sommaire](README.md) · [Chemin d'un paquet →](03-chemin-paquet.md)

---

## 2.1 Vue d'ensemble

```mermaid
flowchart TB
    subgraph US["Espace utilisateur"]
        LG["loadgen<br/>GET UDP, loi de Zipf"]
        TK["test_kvstore.py"]
        KV["kvstore<br/>serveur clé-valeur<br/>TCP + UDP :11211"]
        LD["bmc_loader<br/>charge, attache,<br/>affiche les compteurs"]
    end

    subgraph K["Noyau (interface lo ou eth0)"]
        RX["bmc_rx<br/>programme XDP"]
        TX["bmc_tx<br/>programme TC egress"]
        subgraph MAPS["Maps eBPF partagées (même objet bmc.bpf.o)"]
            CA[("cache<br/>ARRAY 2^15")]
            ST[("stats<br/>PERCPU_ARRAY")]
            CF[("cfg<br/>port serveur")]
            SC[("scratch_map<br/>tampon per-CPU")]
        end
    end

    LG -- "GET UDP" --> RX
    TK -- "set/get/delete TCP+UDP" --> RX
    RX -- "XDP_PASS" --> KV
    KV -- "réponses" --> TX
    RX -- "XDP_TX" --> LG

    RX --- CA & ST & CF & SC
    TX --- CA & ST & CF & SC
    LD -. "écrit le port" .-> CF
    LD -. "lit chaque seconde" .-> ST
    LD -. "--fill / --set (étape 4)" .-> CA
    LD == "attache" ==> RX & TX
```

| Composant | Où | Rôle |
|---|---|---|
| `kvstore` | utilisateur | Le serveur « lent » à accélérer. Table de hachage à un verrou, threads UDP, un thread par connexion TCP. |
| `loadgen` | utilisateur | Génère la charge : GET UDP sur des clés tirées selon une loi de Zipf. Mesure débit et latence. |
| `bmc_loader` | utilisateur | Charge l'objet eBPF, l'attache à l'interface, configure le port, affiche les compteurs. |
| `bmc_rx` | noyau, XDP | Répond aux GET en cache (`XDP_TX`) ; invalide sur `set`/`delete` TCP. |
| `bmc_tx` | noyau, TC egress | Copie les réponses de `kvstore` dans le cache. |
| maps | noyau | État partagé entre les deux programmes et le loader. |

---

## 2.2 Les fichiers et leurs dépendances

```mermaid
flowchart LR
    subgraph H["En-têtes partagés"]
        CO["bmc_common.h<br/>types, compteurs,<br/>struct cache_entry, FNV"]
        XH["bmc_xdp.h<br/>maps stats et cfg,<br/>parse_get_request"]
    end
    subgraph B["Programmes eBPF (clang -target bpf)"]
        P3["bmc_pass.bpf.c<br/>étape 3"]
        P4["bmc_cache.bpf.c<br/>étape 4"]
        P6["bmc.bpf.c<br/>étapes 4+5+6 (final)"]
    end
    subgraph U["Programmes utilisateur (gcc)"]
        LO["bmc_loader.c"]
        TE["bmc_test.c"]
        KS["kvstore.c"]
        LGc["loadgen.c"]
    end
    subgraph S["Scripts"]
        RT["run_tests.sh"]
        EV["eval.sh"]
        BE["bench.sh"]
        PY["test_kvstore.py"]
    end

    CO --> XH --> P3 & P4 & P6
    CO --> LO & TE
    P3 & P4 & P6 -. "chargé par" .-> LO & TE
    RT --> PY & TE & LO & KS & LGc
    EV --> KS & LO & LGc
    BE --> KS & LGc
```

**Pourquoi trois programmes XDP ?** Pour pouvoir présenter chaque étape séparément :

```mermaid
flowchart LR
    A["bmc_pass.bpf.c<br/>filtre + compteurs<br/>toujours XDP_PASS"] -- "+ cache<br/>+ réponse XDP_TX" --> B["bmc_cache.bpf.c<br/>cache rempli par le loader"] -- "+ invalidation TCP<br/>+ programme TC" --> C["bmc.bpf.c<br/>cache autonome"]
```

`bmc_cache.bpf.c` et le début de `bmc_rx` dans `bmc.bpf.c` sont le même code ; `bmc.bpf.c` ajoute `invalidate_on_write` et `bmc_tx`.

**Pourquoi XDP et TC dans un seul objet ?** Les maps sont définies par objet. En mettant `bmc_rx` et `bmc_tx` dans le même `.bpf.o`, libbpf crée **une seule** map `cache` utilisée par les deux, sans avoir à l'épingler dans `/sys/fs/bpf`.

---

## 2.3 Les maps

| Map | Type | Entrées | Valeur | Écrite par | Lue par |
|---|---|---|---|---|---|
| `cache` | `ARRAY` | 32 768 | `struct cache_entry` (592 o) | `bmc_tx`, loader (`--fill`), `invalidate_on_write` | `bmc_rx` |
| `stats` | `PERCPU_ARRAY` | 10 | `u64` par CPU | les deux programmes | loader (somme des CPU) |
| `cfg` | `ARRAY` | 1 | `u32` port du serveur | loader | les deux programmes |
| `scratch_map` | `PERCPU_ARRAY` | 1 | tampon de 512 o | `bmc_rx`, `bmc_tx` | idem |

Taille totale du cache : 32 768 × 592 o ≈ **19 Mo**.

### `struct cache_entry` (dans `bmc_common.h`)

```text
 offset  taille  champ
 ------  ------  --------------------------------------------------------------
    0       4    lock     bpf_spin_lock  (protège toute l'entrée)
    4       4    valid    1 = entrée utilisable, 0 = vide ou invalidée
    8       4    hash     FNV-1a 32 bits de la clé
   12       2    klen     longueur de la clé (≤ 64)
   14       2    len      longueur utile de data (≤ 512)
   16      64    key      octets de la clé
   80     512    data     réponse Memcached COMPLÈTE, prête à envoyer :
                          "VALUE <clé> <flags> <n>\r\n<n octets>\r\nEND\r\n"
  ----   ----
  592 octets
```

**Choix importants :**
- On stocke **la réponse entière**, pas la valeur seule : un HIT n'a qu'à la recopier dans le paquet, sans rien formater.
- **Table à correspondance directe** : la case est `hash & 0x7FFF`. Deux clés qui tombent dans la même case s'évincent mutuellement, il n'y a pas de politique de remplacement (comme dans l'article BMC).
- On garde la clé complète pour **vérifier** qu'il s'agit bien de la bonne clé : deux clés différentes peuvent avoir le même hachage, et a fortiori la même case.

### Les compteurs (`stats`)

```mermaid
flowchart TB
    A["rx_total<br/>tout paquet vu par XDP"] --> B["udp<br/>IPv4 / UDP"] --> C["udp_port_serveur<br/>vers le port 11211"] --> D["get_requete<br/>GET mono-clé valide"]
    D --> E["hit_cache<br/>répondu par XDP_TX"]
    D --> F["miss_cache<br/>XDP_PASS vers kvstore"]
    D --> G["tx_fail<br/>impossible de construire la réponse"]
    H["fill<br/>réponse copiée par TC"]
    I["set_vu<br/>set/delete TCP reconnu"] --> J["invalidations<br/>entrée effectivement invalidée"]
```

Un compteur **par CPU** (`PERCPU_ARRAY`) : chaque CPU incrémente sa propre copie, sans opération atomique ni conflit de cache. Le loader additionne les copies à la lecture.

---

## 2.4 `kvstore` et l'étape 2 (SO_REUSEPORT)

```mermaid
flowchart LR
    subgraph V["kvstore (socket partagée)"]
        Q1[("1 socket UDP<br/>1 file de réception")]
        Q1 --> T1["thread 1"] & T2["thread 2"] & T3["thread 3"] & T4["thread 4"]
    end
    subgraph R["kvstore -r (SO_REUSEPORT)"]
        H{"hachage<br/>du 4-uplet"}
        H --> S1[("socket 1")] --> U1["thread 1"]
        H --> S2[("socket 2")] --> U2["thread 2"]
        H --> S3[("socket 3")] --> U3["thread 3"]
        H --> S4[("socket 4")] --> U4["thread 4"]
    end
```

À gauche, les 4 threads se disputent le verrou de la même file de réception. À droite, le noyau répartit les flux entre 4 sockets indépendantes. C'est pourquoi `loadgen` utilise **une socket connectée par thread** (un port source différent par thread) : sinon tous les paquets auraient le même 4-uplet et tomberaient dans la même socket.

[← Concepts](01-concepts.md) · [Sommaire](README.md) · [Chemin d'un paquet →](03-chemin-paquet.md)
