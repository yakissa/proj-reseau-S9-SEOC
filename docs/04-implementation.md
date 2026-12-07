# 4. Implémentation détaillée

[← Chemin d'un paquet](03-chemin-paquet.md) · [Sommaire](README.md) · [Étapes →](05-etapes.md)

Lecture du code, fichier par fichier. Les noms de fonctions renvoient aux sources de la racine du dépôt.

---

## 4.1 Format du paquet manipulé

Tous les offsets utilisés dans le code (en particulier dans `bmc_tx`, qui lit des octets bruts) :

```text
 octet  0                14                34          42            50
        +----------------+-----------------+-----------+-------------+------------------------+
        | Ethernet (14)  | IPv4 sans opt.  | UDP (8)   | Memcached   | commande / réponse     |
        |                | (20)            |           | (8)         | texte                  |
        +----------------+-----------------+-----------+-------------+------------------------+
        |<------------------------ HDRS_LEN = 50 ----------------------->|

 Ethernet : 0-5 MAC dest   6-11 MAC src   12-13 EtherType (0x0800 = IPv4)
 IPv4     : 14 version+ihl (0x45)   16-17 tot_len   22 TTL   23 protocole (17 = UDP)
            24-25 checksum   26-29 IP src   30-33 IP dest
 UDP      : 34-35 port src   36-37 port dest   38-39 longueur   40-41 checksum
 Memcached: 42-43 id   44-45 séquence   46-47 total datagrammes   48-49 réservé
```

`bmc_tx` vérifie par exemple `h[12..13] == 08 00`, `h[14] == 0x45`, `h[23] == 17`, `h[34..35] == port`, `h[44..47] == 00 00 00 01`.

---

## 4.2 `parse_get_request` (`bmc_xdp.h`) — étape 3

Fonction commune à tous les programmes XDP. Elle reconnaît une requête GET UDP vers le serveur et renvoie des pointeurs vers chaque en-tête.

```c
struct ethhdr *eth = data;
if ((void *)(eth + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP)) return 0;
struct iphdr *ip = (void *)(eth + 1);
if ((void *)(ip + 1) > end || ip->ihl != 5 || ip->protocol != IPPROTO_UDP) return 0;
...
```

Le motif est toujours le même : **avancer d'un en-tête, vérifier qu'il tient dans le paquet, puis lire**. Sans le test `> end`, le vérifieur refuse le programme.

| Contrôle | Pourquoi |
|---|---|
| `ihl == 5` | IP sans options : l'en-tête UDP est à un offset fixe |
| pas de `MF` ni d'offset | un fragment n'a pas l'en-tête UDP complet |
| port dest = `cfg[0]` | le port n'est pas codé en dur, le loader l'écrit |
| `mc[4] == 0 && mc[5] == 1` | « total = 1 datagramme » |
| `"get "` | seule commande traitée par XDP en UDP |

`bmc_pass.bpf.c` (étape 3) se contente d'appeler cette fonction, d'incrémenter `get_requete` et de rendre `XDP_PASS`.

---

## 4.3 `bmc_rx` (`bmc.bpf.c`) — étape 4

### a) Extraction de la clé et hachage

```c
for (int i = 0; i <= MAX_KEY_LEN; i++) {          // boucle bornée : 65 tours max
    if ((void *)(key + i + 2) > end) return XDP_PASS;
    u8 c = key[i];
    if (c == '\r') { if (key[i + 1] == '\n') { klen = i; found_eol = 1; } break; }
    if (c == ' ' || c == '\n' || i == MAX_KEY_LEN) break;  // multi-clés ou trop longue
    kbuf[i] = c;
    hash ^= c; hash *= FNV_PRIME;                  // FNV-1a incrémental
}
```

On copie la clé dans `kbuf` (pile) et on calcule le hachage **en un seul passage**. FNV-1a est le même hachage que dans `kvstore.c` et dans l'article.

### b) Consultation sous verrou

```c
u32 idx = hash & (CACHE_ENTRIES - 1);              // 15 bits de poids faible
struct cache_entry *e = bpf_map_lookup_elem(&cache, &idx);
struct scratch *sc   = bpf_map_lookup_elem(&scratch_map, &zero);

bpf_spin_lock(&e->lock);
if (e->valid && e->hash == hash && e->klen == klen && e->len <= MAX_DATA) {
    /* compare la clé octet par octet, puis copie e->data → sc->d par mots de 8 octets */
}
bpf_spin_unlock(&e->lock);
```

Pourquoi un **tampon per-CPU** (`scratch_map`) plutôt qu'écrire directement dans le paquet ? Parce qu'**aucun helper n'est autorisé tant qu'on tient un `bpf_spin_lock`**, et écrire dans le paquet demande `bpf_xdp_store_bytes`. On copie donc sous verrou vers le tampon, puis on écrit dans le paquet après le déverrouillage. Le tampon fait 512 o, trop gros pour la pile eBPF (512 o au total), d'où la map.

Le verrou garantit qu'on ne lit pas une entrée à moitié écrite par `bmc_tx` sur un autre CPU.

### c) Transformation de la requête en réponse

```text
           REQUÊTE (reçue)                               RÉPONSE (renvoyée par XDP_TX)
 +-----------------------------------+        +---------------------------------------------+
 | MAC dst = serveur                 |        | MAC dst = client          (inversées)       |
 | MAC src = client                  |        | MAC src = serveur                           |
 +-----------------------------------+        +---------------------------------------------+
 | IP src = client  IP dst = serveur |        | IP src = serveur  IP dst = client           |
 | tot_len = 20+8+8+len(cmd)         |  ───►  | tot_len = 20+8+8+len(réponse)  TTL 64  DF   |
 | checksum                          |        | checksum RECALCULÉ                          |
 +-----------------------------------+        +---------------------------------------------+
 | port src = C  port dst = 11211    |        | port src = 11211  port dst = C              |
 | len, checksum                     |        | len = 8+8+len(réponse), checksum = 0        |
 +-----------------------------------+        +---------------------------------------------+
 | id=X  seq=0  total=1  rés=0       |        | id=X  seq=0  total=1  rés=0  (même id)      |
 +-----------------------------------+        +---------------------------------------------+
 | get key_00000003\r\n              |        | VALUE key_00000003 0 32\r\n                 |
 |                                   |        | dddddddddddddddddddddddddddddddd\r\n        |
 |                                   |        | END\r\n                                     |
 +-----------------------------------+        +---------------------------------------------+
```

Étapes dans le code :

1. **Mémoriser** MAC, IP, ports et identifiant **avant** toute modification.
2. **`bpf_xdp_adjust_tail(ctx, new_len - old_len)`** : agrandit (ou réduit) le paquet par la fin. Échec → `tx_fail++`, `XDP_PASS` (le serveur répondra, rien n'est perdu).
3. **Recharger `data` / `data_end` et revérifier toutes les bornes** : après `adjust_tail`, le noyau a pu déplacer le paquet, et le vérifieur invalide tous les anciens pointeurs.
4. Réécrire les en-têtes. Checksum IP : somme des 10 mots de 16 bits de l'en-tête, repli des retenues, complément (`ip_checksum`). Checksum UDP : 0, ce qui signifie « absent » en IPv4 et évite de sommer toute la charge utile.
5. **`bpf_xdp_store_bytes(ctx, 50, sc->d, len)`** écrit le corps. Échec → `XDP_DROP` (le paquet est déjà abîmé).
6. `hit_cache++`, **`XDP_TX`**.

---

## 4.4 `bmc_tx` (`bmc.bpf.c`) — étape 5

Programme `SEC("tc")`, attaché en egress. Contexte : `struct __sk_buff`.

**Pourquoi `bpf_skb_load_bytes` ?** En TC, le paquet peut être **non linéaire** (réparti sur plusieurs fragments mémoire). L'accès direct par pointeur n'est pas garanti ; le helper copie les octets quelle que soit la disposition. On lit d'abord les 50 octets d'en-têtes dans `h[]` (pile), puis la charge utile dans `scratch_map`.

**Analyse stricte de la réponse :**

```text
 VALUE␣<clé>␣<flags>␣<n>\r\n<n octets>\r\nEND\r\n
 0     6     6+klen+1   p                p+n  p+n+7 == plen   (sinon : ignorée)
```

- `"VALUE "` puis la clé jusqu'à l'espace, en calculant FNV-1a (identique à `bmc_rx`, sinon le GET ne retrouverait pas la case) ;
- `read_number` lit `flags` puis `n` : au plus 5 chiffres, pour que la boucle soit bornée ;
- **contrôle de cohérence** : `plen == p + n + 7` et `\r\nEND\r\n` exactement à la fin. Cela rejette le multi-get, les réponses tronquées et les tailles mensongères.

**Écriture** sous verrou : `hash`, `klen`, `len`, clé, données (par mots de 8 octets), puis `valid = 1` **en dernier**. `fill++`. Retour `TC_ACT_OK` dans tous les cas.

---

## 4.5 `invalidate_on_write` — étape 6

Appelée par `bmc_rx` quand le paquet **n'est pas** un GET UDP.

```mermaid
flowchart LR
    A["IPv4 / TCP<br/>port dest = serveur"] --> B["charge utile à<br/>tcp + doff*4<br/>(20 ≤ off ≤ 60)"]
    B --> C{"'set ' ou<br/>'delete ' ?"}
    C -- oui --> D["FNV-1a de la clé<br/>jusqu'à ' ' ou \r"]
    D --> E["case = hash & 0x7FFF<br/>lock : valid && hash égal → valid=0"]
    C -- non --> F["rien"]
```

- `doff` est la taille de l'en-tête TCP en mots de 4 octets (options comprises). La borne `≤ 60` sert au vérifieur.
- On compare **seulement le hachage** : une collision FNV invaliderait une entrée de trop, ce qui coûte un miss et n'a aucun effet sur la justesse.
- Le paquet n'est **jamais modifié**, le verdict reste `XDP_PASS` : `kvstore` reçoit et applique la commande.
- `delete` est traité comme `set` (choix hors énoncé) : sinon un GET après `delete` renverrait l'ancienne valeur.

**Limites** : seule la première commande d'un segment TCP est examinée (pas de pipelining), une ligne coupée par la fin du segment est ignorée, et la fenêtre de course décrite au [§ 3.3](03-chemin-paquet.md#limite--la-fenêtre-de-course).

---

## 4.6 `bmc_loader.c`

```mermaid
flowchart TD
    A["getopt : objet, -i, -m, -P,<br/>--fill, --vsize, --set, -d"] --> B["bpf_object__open_file<br/>bpf_object__load (vérifieur)"]
    B --> C["repère le programme XDP<br/>et le programme TC (SCHED_CLS)"]
    C --> D["cfg[0] = port"]
    D --> E{"map cache ?"}
    E -- "oui + --fill / --set" --> F["cache_put : construit la réponse,<br/>bpf_map_update_elem(BPF_F_LOCK)"]
    E --> G
    F --> G{"programme TC ?"}
    G -- oui --> H["bpf_tc_hook_create (qdisc clsact)<br/>bpf_tc_attach EGRESS"]
    G -- non --> I
    H --> I["bpf_xdp_attach (generic / native)"]
    I --> J["boucle : chaque seconde,<br/>lit stats (somme des CPU), affiche"]
    J -- "SIGUSR1" --> K["ligne SNAP immédiate"] --> J
    J -- "SIGINT / SIGTERM / -d" --> L["détache XDP, TC,<br/>supprime clsact s'il l'a créé,<br/>affiche les totaux"]
```

Points à noter :
- **TC est attaché avant XDP**, pour ne rater aucune réponse dès que XDP commence à laisser passer des miss.
- `--fill N` insère les clés de `N-1` à `0` : en cas de collision, la dernière écrite gagne, donc les clés les plus populaires de la loi de Zipf (indices bas) restent en cache.
- `BPF_F_LOCK` : la mise à jour depuis l'espace utilisateur prend le `bpf_spin_lock` de l'entrée.
- `SIGUSR1` sert à `eval.sh` pour prendre des instantanés des compteurs au début et à la fin de la fenêtre de mesure.

---

## 4.7 Astuces pour le vérifieur

| Problème | Solution dans le code |
|---|---|
| Accès au paquet hors bornes possible | `if (ptr + n > data_end) return ...` avant **chaque** lecture |
| Pointeurs invalidés après `bpf_xdp_adjust_tail` | relire `ctx->data` / `ctx->data_end` et refaire tous les tests |
| Boucle non bornée | bornes constantes (`i <= MAX_KEY_LEN`, `i < MAX_DATA / 8`) + `break` |
| Index variable dans un tampon de 512 o | masque `idx & (MAX_DATA - 1)` : le vérifieur sait que le résultat est < 512 |
| Nombre de longueur arbitraire | `read_number` limité à 5 chiffres |
| Helper interdit sous `bpf_spin_lock` | copie vers `scratch_map` sous verrou, helper après |
| Pile limitée à 512 o | tampons de réponse dans une map per-CPU |
| Offset TCP variable | `doff * 4` borné entre 20 et 60 |
| Taille de la copie dans `bpf_skb_load_bytes` | `plen` borné par le test `total ≤ HDRS_LEN + MAX_DATA` |

---

## 4.8 `kvstore.c` : la seule modification (étape 2)

```c
if (type == SOCK_DGRAM && reuseport)
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
...
udp_fds[0] = make_socket(SOCK_DGRAM, port);
for (int i = 1; i < nthreads; i++)
    udp_fds[i] = reuseport ? make_socket(SOCK_DGRAM, port) : udp_fds[0];
```

Avec `-r`, chaque thread UDP reçoit sa propre socket liée au même port ; sans `-r`, tous partagent `udp_fds[0]`. Le reste du serveur est inchangé.

---

## 4.9 `loadgen.c`

```mermaid
flowchart LR
    A["Pré-remplissage TCP<br/>N × 'set ... noreply'<br/>+ 1 get de contrôle"] --> B["Calcul de la CDF Zipf(0,99)"]
    B --> C["T threads, 1 socket UDP<br/>connectée chacun"]
    C --> D["Envoie W requêtes"]
    D --> E["à chaque réponse :<br/>latence = now - t[id]<br/>renvoie 1 requête"]
    E --> E
    E -- "200 ms sans réponse" --> D
    E -- "fin de durée" --> F["débit, latence moy.,<br/>p99, taux de hit<br/>(réponses VALUE)"]
```

- **Loi de Zipf** : la clé `i` a une probabilité proportionnelle à `1 / (i+1)^0,99`. Quelques clés concentrent l'essentiel des requêtes, comme dans un vrai cache. Tirage : nombre uniforme puis recherche dichotomique dans la fonction de répartition (O(log n)).
- **Boucle fermée** : `W` requêtes en vol par thread. On mesure ce que le serveur **soutient**, sans le saturer artificiellement.
- **Latence** : l'identifiant Memcached de 16 bits sert d'index dans un tableau d'horodatages. Histogramme au pas de 10 µs → p99.
- **Valeurs déterministes** (`'a' + i % 26` répété) : `bmc_loader --fill` produit exactement les mêmes.

[← Chemin d'un paquet](03-chemin-paquet.md) · [Sommaire](README.md) · [Étapes →](05-etapes.md)
