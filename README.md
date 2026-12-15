# Projet BMC : kvstore et cache eBPF (étapes 1 à 7)

Reproduction de l'approche de l'article *BMC: Accelerating Memcached using Safe In-kernel Caching and Pre-stack Processing* (NSDI 21) devant le serveur clé-valeur `kvstore` fourni. Un cache eBPF est attaché à la carte réseau : le programme XDP répond aux GET UDP avant la pile réseau, le programme TC egress remplit le cache avec les réponses de `kvstore`, et XDP invalide l'entrée quand un `set` ou un `delete` arrive en TCP.

Testé sur Ubuntu 24.04, noyau 6.x, clang, libbpf 1.3, sur l'interface `lo` en mode XDP `generic`.

> **Documentation détaillée avec schémas** dans [`docs/`](docs/README.md) : [concepts](docs/01-concepts.md) (eBPF, XDP, TC, Memcached), [architecture](docs/02-architecture.md), [chemin d'un paquet](docs/03-chemin-paquet.md), [implémentation](docs/04-implementation.md), [étapes](docs/05-etapes.md), [tests](docs/06-tests.md), [évaluation](docs/07-evaluation.md), [guide pratique](docs/08-guide-pratique.md).

## 1. Fichiers

| Étape | Fichiers | Rôle |
|---|---|---|
| fourni | `kvstore.c`, `test_kvstore.py` | serveur et 10 tests fonctionnels (un seul ajout : l'option `-r`, étape 2) |
| 1 | `loadgen.c`, `bench.sh` | générateur de charge UDP Zipf, banc d'essai selon le nombre de threads |
| 3 | `bmc_pass.bpf.c`, `bmc_xdp.h`, `bmc_common.h` | filtre XDP et compteurs, définitions partagées |
| 3 à 6 | `bmc_loader.c` | charge les objets eBPF, les attache, remplit le cache, affiche les compteurs |
| 4 | `bmc_cache.bpf.c` | cache XDP et réponse en `XDP_TX` |
| 5 et 6 | `bmc.bpf.c` | programme final : étape 4 + invalidation (XDP) + remplissage (TC egress) |
| tests | `bmc_test.c`, `run_tests.sh` | tests unitaires eBPF, tests bout en bout |
| 7 | `eval.sh`, `results/` | évaluation et résultats |

`bmc_cache.bpf.c` est conservé tel qu'à l'étape 4 pour pouvoir présenter chaque étape ; `bmc.bpf.c` en est l'évolution (même code XDP, plus les étapes 5 et 6).

## 2. Compilation et tests

```bash
sudo apt install build-essential clang libbpf-dev libelf-dev zlib1g-dev python3 iproute2
make                     # kvstore, loadgen, bmc_pass.bpf.o, bmc_cache.bpf.o, bmc.bpf.o, bmc_loader, bmc_test
sudo ./run_tests.sh      # tous les tests
```

Sous NixOS : voir [NIXOS.md](NIXOS.md) (`nix develop`, puis `bmc-build`, `bmc-run`, `bmc-tests`).

`run_tests.sh` enchaîne :

1. les tests fonctionnels de `kvstore`, avec socket UDP partagée puis avec `-r` ;
2. `bmc_test` : 287 vérifications des programmes eBPF avec `BPF_PROG_TEST_RUN` (paquets fabriqués, verdict, paquet de sortie, compteurs, contenu de la map), sans interface réseau ;
3. un test bout en bout de l'étape 4 sur `lo` (cache rempli par `--fill`) ;
4. un test bout en bout du programme final : tes tests `test_kvstore.py` pendant que le cache se remplit et s'invalide, 3000 opérations aléatoires `set`/`delete`/`get` comparées à un dictionnaire Python (aucune valeur périmée tolérée), puis une charge Zipf qui doit produire des hits, des remplissages et des invalidations.

Sans root, seuls les tests de `kvstore` tournent.

## 3. Étape 1 : mesurer la référence

**Objectif.** Un générateur de charge et un banc d'essai pour mesurer `kvstore` avant toute optimisation.

**Implémentation de `loadgen.c`.**
- Les clés `key_00000000`… suivent une loi de Zipf de paramètre 0,99. On précalcule la fonction de répartition, puis on tire un nombre uniforme et on le cherche par dichotomie (O(log n) par requête).
- Chaque thread a sa propre socket UDP *connectée* : un port source par thread, ce qui est nécessaire pour que `SO_REUSEPORT` répartisse les flux à l'étape 2.
- Boucle fermée : chaque thread garde `-w` requêtes en vol et en renvoie une à chaque réponse. Le débit mesuré est celui que le serveur peut soutenir, pas celui qu'on lui impose. Si une réponse se perd (200 ms sans rien), la fenêtre est relancée.
- L'identifiant Memcached de 16 bits sert d'indice dans un tableau d'horodatages, d'où la latence de chaque réponse (histogramme au pas de 10 µs, p99 approximé).
- Avant de mesurer, `loadgen` remplit le serveur en TCP avec des `set … noreply`, puis envoie un `get` de contrôle : le serveur ayant traité les commandes dans l'ordre, tout est en place quand ce `get` répond.
- Les valeurs sont déterministes (`'a' + i % 26`, répétées), ce qui permet à `bmc_loader --fill` de remplir le cache avec les mêmes données.

**Lancer.**
```bash
./kvstore -t 4 &
python3 test_kvstore.py 127.0.0.1 11211
./loadgen -t 4 -w 32 -d 10          # -k clés, -v taille de valeur, -z paramètre Zipf, -n sans pré-remplissage
kill %1
./bench.sh 3 2 16                    # débit pour 1, 2, 4, 8 threads, socket partagée contre SO_REUSEPORT
```

**Profilage de la contention.** À lancer pendant que `loadgen` tourne :
```bash
sudo perf top -p $(pgrep kvstore)
sudo perf record -g -p $(pgrep kvstore) -- sleep 5 && sudo perf report
```
On cherche `native_queued_spin_lock_slowpath` et `__lock_sock_fast` sous `udp_recvmsg`. `perf` n'est pas disponible dans l'environnement où j'ai développé : je n'ai donc pas de profil à présenter, seulement les débits ci-dessous.

**Résultat** (`./bench.sh 3 2 16`, 2 vCPU, loadgen et kvstore non épinglés, donc indicatif) :

| Threads kvstore | 1 | 2 | 4 | 8 |
|---|---:|---:|---:|---:|
| socket partagée (req/s) | 237 051 | 328 876 | 234 327 | 184 868 |
| `-r` SO_REUSEPORT (req/s) | 226 457 | 225 354 | 533 253 | 510 010 |

Avec une socket partagée le débit baisse dès que les threads se disputent la file de réception ; avec `-r` il monte. Sur seulement 2 cœurs, les écarts d'une exécution à l'autre sont grands (voir l'étape 7).

## 4. Étape 2 : SO_REUSEPORT

**Objectif.** Équivalent de MemcachedSR : une socket UDP par thread, pour supprimer la contention sur la file de réception unique.

**Implémentation.** Dans `kvstore.c`, `make_socket` active `SO_REUSEPORT` sur les sockets UDP quand `-r` est donné, et `main` crée un tableau `udp_fds[]` : une socket par thread avec `-r`, la même socket partagée sinon. Le noyau choisit la socket d'après un hachage du 4-uplet (adresses et ports). Le reste de `kvstore.c` est inchangé.

**Lancer.**
```bash
./kvstore -t 4 -r &
./loadgen -t 4 -w 32 -d 10
```
Les tests fonctionnels passent dans les deux modes (`run_tests.sh`, sections 1 et 2).

## 5. Étape 3 : filtre XDP et compteurs

**Objectif.** Un premier programme eBPF qui reconnaît les GET UDP destinés au serveur, les compte, et les laisse passer.

**Implémentation** (`bmc_xdp.h`, `bmc_pass.bpf.c`).
- `parse_get_request` enchaîne les vérifications, chacune après un test de bornes contre `data_end` (exigé par le vérifieur) : EtherType IPv4 ; IP sans options (`ihl == 5`) et non fragmenté ; protocole UDP ; port de destination égal au port du serveur ; en-tête Memcached avec « total = 1 datagramme » ; commande commençant par `get `. Au moindre écart : pas de traitement, `XDP_PASS`.
- Le port du serveur n'est pas codé en dur : le loader l'écrit dans la map `cfg` (tableau d'une case).
- Les compteurs sont dans une map `BPF_MAP_TYPE_PERCPU_ARRAY` (`rx_total`, `udp`, `udp_port_serveur`, `get_requete`). Un compteur par CPU évite toute opération atomique ; le loader additionne les CPU à la lecture.
- `bmc_loader` (libbpf) ouvre l'objet, le charge (c'est là que le vérifieur travaille), écrit le port, attache avec `bpf_xdp_attach`, puis affiche les compteurs chaque seconde. Il détache à `Ctrl-C`.

**Lancer.**
```bash
./kvstore -t 4 -r &
sudo ./bmc_loader bmc_pass.bpf.o -i lo -m generic &
./loadgen -t 2 -d 5
sudo kill -INT %2          # affiche les totaux ; get_requete doit valoir le nombre de requêtes envoyées
```
Sur une vraie carte : `-i eth0 -m native`. `-m generic` fonctionne partout mais s'exécute plus tard dans la pile, après l'allocation du `sk_buff`.

**Tests** (`bmc_test`) : un GET UDP est compté et passe sans modification ; `set`, autre port et TCP ne sont pas comptés.

## 6. Étape 4 : cache et réponse en XDP_TX

**Objectif.** Répondre au GET depuis XDP quand la clé est en cache : table à correspondance directe, hachage FNV-1a, réécriture du paquet en réponse, `XDP_TX`.

**Le cache** (`bmc_common.h`). Une map `BPF_MAP_TYPE_ARRAY` de 2^15 entrées. Chaque `struct cache_entry` contient un `bpf_spin_lock`, un bit `valid`, le hachage, la clé (64 octets au plus) et **la réponse Memcached complète** (`VALUE <clé> <flags> <taille>\r\n<données>\r\nEND\r\n`, 512 octets au plus). Stocker la réponse toute faite évite de la reconstruire à chaque hit. Une case par hachage : deux clés qui tombent sur la même case s'évincent (correspondance directe, comme dans BMC).

**Déroulé de `bmc_rx`** (`bmc_cache.bpf.c`, et le début de `bmc_rx` dans `bmc.bpf.c`) :

1. **Filtrage** : `parse_get_request` (étape 3).
2. **Ouverture** : lecture de la clé jusqu'à `\r\n` (un seul mot, 64 octets au plus), en calculant FNV-1a au passage. Plusieurs clés, clé trop longue, ligne incomplète : `XDP_PASS`.
3. **Consultation** : case `hash & (2^15 - 1)`. Sous le verrou de l'entrée, on vérifie `valid`, le hachage, la longueur et les octets de la clé (le hachage seul ne suffit pas : deux clés peuvent avoir le même), puis on copie la réponse dans un tampon par CPU. La copie se fait dans ce tampon et non directement dans le paquet parce qu'**aucun appel de helper n'est permis tant qu'on tient un `bpf_spin_lock`**. Absent : `miss_cache++`, `XDP_PASS`.
4. **Construction** : on mémorise MAC, IP, ports et identifiant de la requête, `bpf_xdp_adjust_tail` ajuste la taille du paquet (Ethernet + IP + UDP + 8 + réponse), et on réécrit tout : MAC inversées ; IP inversées, `tot_len`, TTL 64, DF, **checksum IP recalculé** ; ports UDP inversés, longueur, **checksum UDP à 0** (facultatif en IPv4) ; en-tête Memcached avec le même identifiant, séquence 0, total 1. Après `adjust_tail`, tous les pointeurs sont rechargés et revérifiés, car le noyau a pu déplacer le paquet. Le corps est écrit avec `bpf_xdp_store_bytes`.
5. **Renvoi** : `hit_cache++` et `XDP_TX` : le pilote réémet le paquet par la carte qui l'a reçu. `kvstore` ne voit jamais cette requête.

Si `adjust_tail` échoue (pas de place derrière le paquet), `tx_fail++` et `XDP_PASS` : le serveur répond. Si l'écriture échoue après modification, le paquet est déjà abîmé : `XDP_DROP`.

**Lancer.**
```bash
./kvstore -t 4 -r &
sudo ./bmc_loader bmc_cache.bpf.o -i lo -m generic --fill 10000 --vsize 32 &
./loadgen -t 2 -w 16 -d 5 -k 10000 -v 32
sudo kill -INT %2          # totaux : hit_cache, miss_cache
```
À cette étape le cache est rempli par `bmc_loader --fill N` (ou `--set cle=valeur`). `--fill` écrit les clés dans l'ordre décroissant pour que, en cas de collision, la clé la plus populaire de la loi de Zipf (indice bas) soit écrite en dernier et gagne.

Vérification à la main d'une clé en cache :
```bash
printf '\x00\x01\x00\x00\x00\x01\x00\x00get key_00000003\r\n' | nc -u -w1 127.0.0.1 11211
```

**Tests** : HIT (valeur courte, flags conservés, valeur de 400 octets) avec contrôle octet par octet de la réponse (MAC, IP, checksum IP recalculé, ports, longueurs, en-tête Memcached, corps) ; MISS (absente, même case avec une autre clé, entrée invalidée) ; `XDP_PASS` (plusieurs clés, sans `\r\n`, `set`, clé de 65 octets, autre port, TCP, ARP, multi-datagrammes, paquet tronqué).

## 7. Étape 5 : mise à jour par TC egress

**Objectif.** Remplir le cache sans intervention du loader : le programme TC egress intercepte les réponses de `kvstore` et les copie dans le cache.

**Implémentation** (`bmc_tx` dans `bmc.bpf.c`).
- Les deux programmes sont dans **un seul objet** (`bmc.bpf.o`) : ils partagent ainsi les maps `cache`, `stats` et `cfg` sans épinglage.
- Filtrage rapide : paquet de 70 à 562 octets, IPv4/UDP, **port source** = port du serveur, en-tête Memcached avec séquence 0 et total 1.
- Les octets de la charge utile sont lus avec `bpf_skb_load_bytes` dans le tampon par CPU (un paquet TC peut être non linéaire, donc pas d'accès direct).
- On n'accepte que `VALUE <clé> <flags> <n>\r\n<n octets>\r\nEND\r\n` : un seul bloc `VALUE`. La longueur totale doit valoir exactement `en-tête + n + 7` et se terminer par `\r\nEND\r\n`. Une réponse `END` (clé absente), une réponse multi-clés, une taille annoncée fausse ou une réponse tronquée sont ignorées. `read_number` lit les nombres avec au plus 5 chiffres, pour rester borné aux yeux du vérifieur.
- L'entrée est écrite sous le verrou (clé, longueur, réponse, puis `valid = 1`), `fill++`.
- Le programme rend toujours `TC_ACT_OK` : il n'altère pas le trafic.
- Les index dans le tampon sont masqués (`& (MAX_DATA - 1)`) pour que le vérifieur prouve que chaque accès reste dans la map.

**Le loader** attache le programme TC avec `bpf_tc_hook_create` (qui crée le qdisc `clsact`) et `bpf_tc_attach` sur `BPF_TC_EGRESS`, puis retire le tout à la sortie (`bpf_tc_detach`, suppression du qdisc seulement s'il l'a créé). Pendant que le loader tourne, `tc filter show dev lo egress` affiche le filtre `bmc_tx` (direct-action) et `ip link show lo` affiche `xdpgeneric`.

**Lancer** (le cache part vide, sans `--fill`) :
```bash
./kvstore -t 4 -r &
sudo ./bmc_loader bmc.bpf.o -i lo -m generic &
./loadgen -t 2 -w 16 -d 5 -k 10000
sudo kill -INT %2          # fill, hit_cache, miss_cache
```
Le premier GET d'une clé passe par `kvstore` (miss), sa réponse remplit le cache, les suivants sont servis par XDP.

**Bogue rencontré** : mon premier test de l'en-tête Memcached dans le TC mélangeait les octets « séquence » et « total ». Résultat : `fill = 0`, mais aucune erreur, le cache restait simplement vide. Je l'ai vu avec le compteur `fill`, d'où l'intérêt des compteurs de l'étape 3.

**Tests** : un FILL est rejoué par un GET XDP (flags, écrasement, valeur de 400 octets) ; sont ignorées : réponse `END`, multi-`VALUE`, taille fausse, sans `END`, autre port source, TCP, multi-datagrammes, réponse de plus de 512 octets.

## 8. Étape 6 : invalidation des SET

**Objectif.** Un `set` TCP ne doit jamais laisser une valeur périmée dans le cache.

**Implémentation** (`invalidate_on_write`, appelée par `bmc_rx` quand le paquet n'est pas un GET UDP).
- Paquet IPv4/TCP à destination du port du serveur. La charge utile commence après les options TCP : `doff * 4` octets, entre 20 et 60 (borne exigée par le vérifieur).
- Si elle commence par `set ` ou `delete ` : hachage FNV-1a de la clé jusqu'au premier espace ou `\r`.
- Sous le verrou de l'entrée, si `valid` et si le hachage correspond : `valid = 0`. Le hachage suffit : une collision FNV-1a invaliderait une entrée sans nécessité, ce qui est sans gravité.
- Le paquet n'est **jamais modifié** et le verdict reste `XDP_PASS` : `kvstore` applique la commande normalement. L'invalidation se produit donc avant l'application du `set`.
- Compteurs : `set_vu` (commande reconnue) et `invalidations` (entrée effectivement invalidée).

**Choix hors énoncé** : `delete` est traité comme `set`. Sans cela, `delete` suivi d'un GET UDP renverrait l'ancienne valeur ; le test « get après delete » de `test_kvstore.py` le détecte.

**Lancer** : comme à l'étape 5. Les `set` et `delete` envoyés au serveur (par exemple avec `test_kvstore.py`) invalident les entrées ; les compteurs `set_vu` et `invalidations` s'affichent dans la sortie du loader.

**Tests** : `set`, `delete`, `noreply`, options TCP (en-tête de 32 octets) invalident ; `set` d'une autre clé, autre port TCP, `get` en TCP et segment sans données laissent l'entrée. Le paquet n'est jamais modifié. Le test aléatoire de `run_tests.sh` compare 3000 opérations à un dictionnaire.

**Limites connues.**
- Seule la **première commande du segment TCP** est examinée. Dans un segment qui en contient plusieurs (pipelining), les suivantes ne sont pas vues. Une ligne de commande coupée par la fin du segment n'est pas non plus reconnue.
- **Fenêtre de course** : un GET traité par `kvstore` juste avant un `set` peut voir sa réponse (ancienne valeur) émise *après* l'invalidation du `set`. Depuis le 15 décembre 2026, le `set` ouvre une **quarantaine** de 20 ms (`--quarantine-ms`) pendant laquelle le TC ne remplit plus la case : la fenêtre est fermée en pratique, sans garantie absolue (une réponse retardée de plus de 20 ms serait encore copiée). `test_concurrent.py` teste ce cas.

## 9. Étape 7 : évaluation

**Méthode** (`eval.sh`). Trois configurations : `kvstore` (socket partagée), `kvstore -r` (SO_REUSEPORT), `kvstore -r` + BMC (`bmc.bpf.o` sur `lo`). Trois charges, toutes en GET UDP avec loi de Zipf 0,99 :

- 10 000 clés, valeurs de 32 octets : tout est cacheable ;
- 100 000 clés, valeurs de 32 octets : le cache (32 768 cases) est trop petit ;
- 10 000 clés, valeurs de 1000 octets : la réponse dépasse 512 octets, **jamais en cache** (charge ne visant pas le cache).

Chaque mesure est précédée d'un préchauffage qui remplit `kvstore` puis le cache. Le taux de succès est calculé sur la seule fenêtre de mesure, avec deux instantanés des compteurs demandés au loader par `SIGUSR1` (`hit_cache` / `get_requete`). Médiane de 5 répétitions de 5 s. `PIN=1` (non utilisé pour les résultats ci-dessous) épingle `loadgen` sur le cœur 0 et `kvstore` sur le cœur 1.

```bash
sudo ./eval.sh 5 5                  # durée de mesure, répétitions (préchauffage 3 s par défaut) ; résultats dans results/
```

**Résultats** (2 vCPU, `lo`, XDP generic, run du 15 décembre 2026, après les corrections de `MAJ_2026-12-15.md`) :

| Charge | Configuration | Débit médian (req/s) | min – max | Latence moy. (µs) | p99 (µs) | Succès du cache |
|---|---|---:|---:|---:|---:|---:|
| 10 000 clés, 32 o | kvstore (socket partagée) | 385 418 | 344 116 – 489 966 | 82,8 | 110 | — |
| 10 000 clés, 32 o | kvstore -r | 390 291 | 224 035 – 401 673 | 81,7 | 130 | — |
| 10 000 clés, 32 o | kvstore -r + BMC | **530 878** | 524 395 – 543 885 | **60,1** | **80** | 95,2 % |
| 100 000 clés, 32 o | kvstore (socket partagée) | 362 778 | 331 146 – 383 242 | 87,9 | 130 | — |
| 100 000 clés, 32 o | kvstore -r | 235 740 | 226 311 – 395 695 | 135,4 | 190 | — |
| 100 000 clés, 32 o | kvstore -r + BMC | 489 347 | 475 037 – 516 417 | 65,2 | 100 | 79,7 % |
| 10 000 clés, 1000 o | kvstore (socket partagée) | 358 242 | 349 269 – 363 669 | 89,1 | 120 | — |
| 10 000 clés, 1000 o | kvstore -r | 248 729 | 225 786 – 389 739 | 128,4 | 180 | — |
| 10 000 clés, 1000 o | kvstore -r + BMC | 346 227 | 205 301 – 366 351 | 92,2 | 160 | 0,0 % |

**Lecture.**
- **Charge cacheable** : BMC passe le débit de 390 à 531 k req/s par rapport à `kvstore -r` (+36 %, et +38 % par rapport à `kvstore`), la latence moyenne de 82 à 60 µs et le p99 de 130 à 80 µs, avec 95,2 % de hits. Les 4,8 % de miss viennent des collisions de la table à correspondance directe (10 000 clés dans 32 768 cases) : deux clés qui se partagent une case s'évincent, et la clé évincée repasse par `kvstore`.
- **Beaucoup de clés** : le taux de succès tombe à 79,7 % (plus de clés que de cases) mais BMC garde +35 % de débit sur `kvstore` (489 k contre 363 k req/s).
- **Charge non cacheable** : BMC passe 346 k req/s en médiane contre 358 k pour `kvstore` (environ −3 %) et 249 k pour `kvstore -r`, mais les résultats sont **bimodaux** : 3 répétitions sur 5 à 346 – 366 k req/s, 2 à 205 – 212 k. `kvstore -r` montre le même schéma (3 répétitions lentes sur 5), alors que `kvstore` seul reste stable (349 – 364 k). Cause probable : le placement des processus sur 2 vCPU sans épinglage, non vérifiée. Le surcoût propre à BMC (analyse de chaque GET et un accès à la map pour le XDP, rejet immédiat des réponses de plus de 512 octets pour le TC) est trop faible pour être séparé de ce bruit.
- **`kvstore -r` plus lent que `kvstore`** sur les charges « nombreuses » (236 k contre 363 k) et « grandes » (249 k contre 358 k) : je ne l'explique pas. Son écart min – max est très large (224 à 402 k req/s sur la charge cacheable), ses médianes sont donc peu fiables.
- **p99** : les médianes restent toutes sous 190 µs. Les pics de l'ordre de 4 ms vus lors d'essais antérieurs n'apparaissent plus dans les médianes.

**Précautions de lecture.**
- La machine a **2 vCPU** et le client tourne sur la même : ce n'est pas le banc à deux machines et plusieurs cœurs de l'article. Sans épinglage, les mesures peuvent être bimodales (un même cas avait donné 463 k, 214 k et 207 k req/s lors d'essais antérieurs, selon le placement des processus par l'ordonnanceur) ; `PIN=1` existe pour cela. Ce dernier run n'est pas épinglé et les écarts entre répétitions atteignent 10 à 20 % pour `kvstore` et pour BMC sur les charges cacheables, et bien plus pour `kvstore -r` et pour BMC sur les grandes valeurs (jusqu'à 40 %).
- Le gain de `SO_REUSEPORT` se voit dans le banc de l'étape 1 (non relancé le 15 décembre), avec ses réserves ; il n'apparaît pas dans ce run.
- Sur `lo` en mode generic, le programme XDP s'exécute dans le contexte logiciel du processus qui envoie, c'est-à-dire sur le cœur de `loadgen` : le plafond de 531 k req/s est en partie celui du client. Avec une vraie carte en mode natif, le cœur qui reçoit le paquet est celui qui traite le GET.
- Les chiffres servent à comparer les configurations entre elles sur cette machine, pas à les comparer à ceux de l'article.

## 10. Limites et pistes

- Cache de 2^15 cases, réponses de 512 octets au plus, clés de 64 octets au plus, une seule clé par GET UDP. Au-delà : `XDP_PASS`.
- Table à correspondance directe : l'éviction se fait par collision, sans politique.
- Invalidation : première commande du segment seulement, et fenêtre de course décrite à l'étape 6.
- Mode generic : `bpf_xdp_adjust_tail` peut échouer faute de place derrière le paquet (`tx_fail`). Le mode natif est le cas nominal.
- Pistes : balayer plusieurs commandes par segment TCP avec une boucle bornée, fermer la fenêtre de course (par exemple en marquant la case « en cours de modification »), cache plus grand ou associatif à plusieurs voies, mesure sur deux machines avec une carte supportant XDP natif.

## Limites connues

- **Cache** : clés ≤ 64 o, réponse complète ≤ 512 o (les « grandes valeurs » de 1000 o ne sont jamais
  servies par XDP), 32 768 entrées en correspondance directe (une collision écrase l'entrée précédente).
- **Cohérence** : un `set`/`delete` TCP invalide l'entrée dans XDP, puis ouvre une quarantaine
  (`--quarantine-ms`, 20 ms par défaut) pendant laquelle le TC egress ne remplit plus la case. Cela
  ferme la course « GET lu avant l'application du set, réponse émise après l'invalidation » ; c'est
  une borne temporelle, pas une garantie absolue. `set`/`delete` en UDP sont refusés par `kvstore`.
  XDP ne reconnaît un `set`/`delete` qu'au début d'un segment TCP : un `set` enchaîné après une autre commande (pipelining) ou une clé coupée entre deux segments ne sont pas vus.
- **Mesures** : sur `lo` en mode `generic`, client et serveur sur la même machine ; les écarts entre
  répétitions atteignent 10 à 20 %. Le gain n'est pas comparable à celui de l'article.
- `bench.sh` enregistre sa sortie dans `results/bench.txt`.
