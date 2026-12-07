# 3. Chemin d'un paquet

[← Architecture](02-architecture.md) · [Sommaire](README.md) · [Implémentation →](04-implementation.md)

Trois scénarios décrivent tout le fonctionnement du programme final (`bmc.bpf.o`).

---

## 3.1 GET servi par le cache (HIT)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (loadgen)
    participant X as XDP bmc_rx
    participant M as map cache
    participant K as kvstore

    C->>X: UDP [id=0x1234] "get key_00000003\r\n"
    X->>X: parse_get_request : IPv4, UDP, port 11211, 1 datagramme, "get "
    X->>X: lecture de la clé + FNV-1a → case = hash & 0x7FFF
    X->>M: bpf_spin_lock(case)
    M-->>X: valid, même hash, même clé → copie de la réponse dans scratch
    X->>M: bpf_spin_unlock
    X->>X: bpf_xdp_adjust_tail (nouvelle taille)<br/>inverse MAC / IP / ports, checksum IP<br/>écrit "VALUE ... END\r\n"
    X-->>C: XDP_TX : réponse [id=0x1234]
    Note over K: kvstore ne voit jamais cette requête
```

Compteurs incrémentés : `rx_total`, `udp`, `udp_port_serveur`, `get_requete`, `hit_cache`.

---

## 3.2 GET absent du cache (MISS), puis remplissage par TC

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant X as XDP bmc_rx
    participant M as map cache
    participant K as kvstore
    participant T as TC bmc_tx

    C->>X: GET key_A (UDP)
    X->>M: consultation de la case
    M-->>X: vide, ou autre clé
    X->>K: XDP_PASS (miss_cache++)
    K->>K: lookup dans sa table
    K->>T: réponse "VALUE key_A 0 32\r\n...\r\nEND\r\n"
    T->>T: port source = 11211 ? séquence 0, total 1 ?<br/>un seul VALUE ? taille cohérente ? fin "\r\nEND\r\n" ?
    T->>M: lock → écrit hash, clé, réponse, valid=1 → unlock (fill++)
    T-->>C: TC_ACT_OK : la réponse part normalement
    Note over C,M: Le GET suivant sur key_A est un HIT (scénario 3.1)
```

Le cache démarre vide et se remplit **tout seul** au fil des réponses : c'est l'apport de l'étape 5. À l'étape 4 (`bmc_cache.bpf.o`), il n'y a pas de TC : c'est le loader qui remplit le cache avec `--fill`.

Réponses **ignorées** par TC (jamais mises en cache) :
- `END\r\n` seul (clé absente) ;
- plusieurs `VALUE` (multi-get) ;
- réponse > 512 octets, réponse tronquée ou taille annoncée incohérente ;
- trafic TCP, autre port source, multi-datagrammes.

---

## 3.3 SET ou DELETE : invalidation

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant X as XDP bmc_rx
    participant M as map cache
    participant K as kvstore

    Note over M: key_A est en cache (ancienne valeur)
    C->>X: TCP "set key_A 0 0 5\r\nhello\r\n"
    X->>X: pas un GET UDP → invalidate_on_write
    X->>X: TCP vers 11211, charge utile commence par "set "<br/>FNV-1a de "key_A"
    X->>M: lock → valid && même hash → valid = 0 → unlock
    X->>K: XDP_PASS (paquet intact)
    K->>K: applique le set
    K-->>C: STORED
    C->>X: GET key_A (UDP)
    X->>M: entrée invalide → MISS
    X->>K: XDP_PASS
    K-->>C: nouvelle valeur "hello" (et TC la remet en cache)
```

L'invalidation a lieu **avant** que `kvstore` applique le `set` : aucun GET ultérieur ne peut lire l'ancienne valeur dans le cache. Compteurs : `set_vu`, `invalidations`.

### Limite : la fenêtre de course

Il existe un entrelacement rare qui laisse une valeur périmée :

```mermaid
sequenceDiagram
    participant G as GET (client 1)
    participant S as SET (client 2)
    participant K as kvstore
    participant T as TC bmc_tx
    participant M as cache

    G->>K: GET key_A (miss)
    K->>K: lit l'ANCIENNE valeur
    S->>M: XDP invalide key_A
    S->>K: set key_A = nouvelle
    K->>T: réponse au GET (ANCIENNE valeur)
    T->>M: remplit key_A avec l'ANCIENNE valeur ⚠
```

La réponse au GET, lue avant le `set`, passe par TC **après** l'invalidation. L'entrée reste périmée jusqu'au prochain `set` sur cette clé ou jusqu'à ce qu'une autre clé prenne la case. Le test aléatoire, séquentiel, ne peut pas la provoquer. Piste de correction dans [Guide pratique § Pistes](08-guide-pratique.md#85-pistes-damélioration).

---

## 3.4 Organigramme de `bmc_rx` (XDP)

```mermaid
flowchart TD
    A(["paquet reçu"]) --> B{"IPv4, ihl=5,<br/>non fragmenté ?"}
    B -- non --> Z1["XDP_PASS"]
    B -- oui --> C{"UDP vers<br/>port cfg[0] ?"}
    C -- non --> INV["invalidate_on_write"]
    INV --> Z1
    C -- oui --> D{"en-tête MC<br/>total = 1 et 'get ' ?"}
    D -- non --> INV
    D -- oui --> E{"clé unique, ≤ 64 o,<br/>terminée par \r\n ?"}
    E -- non --> Z1
    E -- oui --> F["FNV-1a → case<br/>get_requete++"]
    F --> G{"sous verrou :<br/>valid, hash, klen,<br/>clé identique ?"}
    G -- non --> MISS["miss_cache++<br/>XDP_PASS"]
    G -- oui --> H["copie réponse → scratch"]
    H --> I{"bpf_xdp_adjust_tail<br/>OK ?"}
    I -- non --> TF["tx_fail++<br/>XDP_PASS"]
    I -- oui --> J["réécrit Eth / IP / UDP / MC"]
    J --> K{"bpf_xdp_store_bytes<br/>OK ?"}
    K -- non --> DR["tx_fail++<br/>XDP_DROP"]
    K -- oui --> L["hit_cache++<br/>XDP_TX"]

    style L fill:#c8e6c9
    style MISS fill:#fff3c4
    style DR fill:#ffcdd2
```

`XDP_DROP` n'arrive que si le paquet a déjà été modifié : il n'est plus une requête valide et ne peut pas être passé à `kvstore`.

## 3.5 Organigramme de `bmc_tx` (TC)

```mermaid
flowchart TD
    A(["paquet sortant"]) --> B{"70 ≤ taille ≤ 562 ?"}
    B -- non --> OK["TC_ACT_OK"]
    B -- oui --> C{"IPv4 ihl=5, UDP,<br/>port source = serveur ?"}
    C -- non --> OK
    C -- oui --> D{"séquence 0,<br/>total 1 ?"}
    D -- non --> OK
    D -- oui --> E["bpf_skb_load_bytes → scratch"]
    E --> F{"commence par 'VALUE ' ?<br/>clé ≤ 64 o puis ' ' ?"}
    F -- non --> OK
    F -- oui --> G{"flags et n lisibles ?<br/>taille = en-tête + n + 7 ?<br/>finit par \r\nEND\r\n ?"}
    G -- non --> OK
    G -- oui --> H["lock → écrit l'entrée, valid=1 → unlock<br/>fill++"]
    H --> OK
    style H fill:#c8e6c9
```

`bmc_tx` rend **toujours** `TC_ACT_OK` : il observe le trafic mais ne le modifie jamais.

[← Architecture](02-architecture.md) · [Sommaire](README.md) · [Implémentation →](04-implementation.md)
