# Présentation orale : BMC sur kvstore (30 min)

Aide-mémoire pour l'évaluation orale. Le professeur parcourt le projet avec le code : chaque étape
indique **quels fichiers ouvrir**, **quelles fonctions montrer**, **quoi dire** et **quoi lancer**.

| Partie | Durée | Contenu |
|---|---|---|
| 0 | 2 min | Le projet en une phrase, le chemin d'un GET |
| 1 et 2 | 4 min | Mesurer, puis `SO_REUSEPORT` |
| 3 | 3 min | Filtre XDP et compteurs |
| 4 | 5 min | Cache et réponse en `XDP_TX` |
| 5 | 3 min | Remplissage par TC egress |
| 6 | 4 min | Invalidation des `set` |
| 7 | 7 min | Évaluation : méthode, deux runs, interprétation |
| fin | 2 min | Limites, questions probables |

---

## 0. Le projet en une phrase

On reproduit **BMC** (NSDI 21) devant `kvstore`, un serveur clé-valeur compatible Memcached. Un cache
eBPF attaché à l'interface réseau répond aux `GET` UDP **avant la pile réseau**, sans que `kvstore`
les voie.

```mermaid
flowchart LR
    C["client"] --> X{"XDP<br/>en cache ?"}
    X -- oui --> C2["réponse directe<br/>(XDP_TX)"]
    X -- non --> P["pile réseau"] --> K["kvstore"] --> T["TC egress<br/>copie la réponse<br/>dans le cache"] --> C3["client"]
    S["set / delete TCP"] --> I["XDP : invalide<br/>l'entrée"] --> K
```

Trois programmes eBPF, un seul objet `bmc.bpf.o` pour qu'ils partagent la même map `cache` :

| Programme | Accroche | Rôle |
|---|---|---|
| `bmc_rx` | XDP, entrée | sert les `GET` UDP en cache ; invalide sur `set`/`delete` TCP |
| `bmc_tx` | TC, sortie | copie dans le cache les réponses de `kvstore` |
| `bmc_loader` | espace utilisateur | charge, attache, affiche les compteurs |

**Plan des sept étapes :** mesurer → `SO_REUSEPORT` → filtre XDP → cache + `XDP_TX` → remplissage TC → invalidation → évaluation.

---

## Étape 1 : mesurer la référence

**Question :** combien tient `kvstore` sans optimisation ?

**Fichiers :** [loadgen.c](loadgen.c), [bench.sh](bench.sh) (`kvstore.c` et `test_kvstore.py` sont fournis).

**Dans le code :**
- [`zipf_draw`](loadgen.c#L51) : popularité des clés en loi de Zipf 0,99. On précalcule la fonction de répartition, puis recherche dichotomique : O(log n) par requête.
- [`worker`](loadgen.c#L99) : une socket UDP **connectée** par thread (un port source par thread, nécessaire pour l'étape 2). **Boucle fermée** : chaque thread garde `-w` requêtes en vol et en renvoie une à chaque réponse. On mesure ce que le serveur peut soutenir.
- L'identifiant Memcached de 16 bits sert d'indice dans un tableau d'horodatages : latence par réponse, histogramme au pas de 10 µs, p99.
- [`prefill_server`](loadgen.c#L66) : remplit `kvstore` en TCP, puis un `get` de contrôle sert de barrière.

**À dire :** les valeurs sont déterministes (`'a' + i % 26`), ce qui permet plus tard à `bmc_loader --fill` de remplir le cache avec les mêmes données.

**À lancer :** `./kvstore -t 4 &` puis `./loadgen -t 4 -w 32 -d 10`.

---

## Étape 2 : `SO_REUSEPORT`

**Question :** la file de réception de la socket UDP unique est-elle un goulot ?

**Fichier :** [kvstore.c](kvstore.c), option `-r` (seule modification du fichier fourni).

**Dans le code :** [`make_socket`](kvstore.c#L494) active `SO_REUSEPORT` quand `-r` est donné ; [`main`](kvstore.c#L548) crée un tableau `udp_fds[]` : une socket par thread avec `-r`, la même socket partagée sinon. Le noyau répartit les flux par hachage du 4-uplet.

**À dire :** c'est l'équivalent de MemcachedSR dans l'article. Avec une socket partagée, le débit baisse quand on ajoute des threads (ils se disputent la même file) ; avec `-r`, il monte (banc de [bench.sh](bench.sh), indicatif car non épinglé : 237 → 185 k req/s contre 226 → 510 k pour 1 → 8 threads).

---

## Étape 3 : filtre XDP et compteurs

**Question :** sait-on reconnaître un `GET` dans XDP ?

**Fichiers :** [bmc_xdp.h](bmc_xdp.h), [bmc_common.h](bmc_common.h), [bmc_pass.bpf.c](bmc_pass.bpf.c), [bmc_loader.c](bmc_loader.c).

**Dans le code :**
- [`parse_get_request`](bmc_xdp.h#L43) : enchaîne EtherType IPv4 → IP sans options ni fragmentation → UDP → port du serveur → en-tête Memcached « 1 datagramme » → commande `get `. **Chaque accès suit un test de bornes contre `data_end`** : le vérifieur du noyau l'exige. Au moindre écart : `XDP_PASS`.
- Le port n'est pas codé en dur : le loader l'écrit dans la map `cfg`.
- Les compteurs sont dans une map `PERCPU_ARRAY` : pas d'atomique, le loader additionne les CPU.
- [`bmc_loader`](bmc_loader.c#L89) (libbpf) : ouvre l'objet, le **charge** (c'est là que le vérifieur travaille), écrit la config, attache avec `bpf_xdp_attach`, affiche les compteurs chaque seconde, détache à `Ctrl-C`.

**À dire :** XDP s'exécute avant l'allocation du `sk_buff` en mode natif. Sur `lo` on utilise le mode **generic**, qui s'exécute plus tard, après l'allocation.

**À lancer :** `sudo ./bmc_loader bmc_pass.bpf.o -i lo -m generic` pendant `loadgen` : `get_requete` doit valoir le nombre de requêtes envoyées.

---

## Étape 4 : cache et réponse en `XDP_TX`

**Question :** peut-on répondre depuis le noyau ?

**Fichiers :** [bmc_cache.bpf.c](bmc_cache.bpf.c) (étape 4 seule, gardée pour la présentation), `bmc_rx` dans [bmc.bpf.c](bmc.bpf.c#L156) (même code, version finale), [bmc_common.h](bmc_common.h) (`struct cache_entry`).

**Le cache :** une map `BPF_MAP_TYPE_ARRAY` de 2^15 cases, **à correspondance directe** : deux clés sur la même case s'évincent (comme dans BMC). Chaque case contient un `bpf_spin_lock`, `valid`, le hachage FNV-1a, la clé (≤ 64 o) et **la réponse Memcached complète** (≤ 512 o). On stocke la réponse toute faite pour qu'un hit n'ait rien à formater : une seule copie.

**Déroulé de `bmc_rx` :**
1. `parse_get_request` (étape 3).
2. Lecture de la clé jusqu'à `\r\n`, hachage FNV-1a au passage. Plusieurs clés ou clé trop longue : `XDP_PASS`.
3. Consultation sous verrou : on vérifie `valid`, le hachage, la longueur **et les octets de la clé** (le hachage seul ne suffit pas). La réponse est copiée dans un **tampon par CPU**, car **aucun appel de helper n'est permis pendant qu'on tient un `bpf_spin_lock`**.
4. Construction : `bpf_xdp_adjust_tail` pour la taille, puis MAC et IP inversées, **checksum IP recalculé**, ports inversés, **checksum UDP à 0** (facultatif en IPv4), en-tête Memcached avec le même identifiant. Après `adjust_tail`, on **recharge et revérifie tous les pointeurs** : le noyau a pu déplacer le paquet.
5. `XDP_TX` : le pilote réémet par la carte d'arrivée. `kvstore` ne voit jamais la requête.

Cas d'échec : `adjust_tail` échoue → `XDP_PASS` (le serveur répond). Écriture échouée après modification → `XDP_DROP`, le paquet est déjà abîmé.

**Rempli ici par le loader** : `bmc_loader --fill N` ([`cache_put`](bmc_loader.c#L43)), dans l'ordre décroissant pour que la clé la plus populaire gagne en cas de collision.

**À lancer :** `sudo ./bmc_loader bmc_cache.bpf.o -i lo -m generic --fill 10000 --vsize 32`, puis `loadgen` : `hit_cache` monte.

---

## Étape 5 : remplissage par TC egress

**Question :** le cache peut-il se remplir seul ?

**Fichier :** [`bmc_tx`](bmc.bpf.c#L330) dans [bmc.bpf.c](bmc.bpf.c).

**Dans le code :**
- Programme **TC sur la sortie** : voit la réponse de `kvstore` après la pile. Il rend toujours `TC_ACT_OK` : il n'altère jamais le trafic.
- Filtrage : paquet de 70 à 562 octets, IPv4/UDP, **port source** = port du serveur, en-tête Memcached séquence 0 et total 1.
- Lecture de la charge utile avec `bpf_skb_load_bytes` (un paquet TC peut être non linéaire : pas d'accès direct).
- On n'accepte que `VALUE <clé> <flags> <n>\r\n<n octets>\r\nEND\r\n`, **un seul bloc `VALUE`**, longueur exacte `en-tête + n + 7`. [`read_number`](bmc.bpf.c#L309) lit au plus 5 chiffres pour rester borné aux yeux du vérifieur. Les index sont masqués (`& (MAX_DATA - 1)`) pour prouver que tout accès reste dans la map.
- Écriture sous verrou, `valid = 1`.

**À dire :** pourquoi un seul objet ? Les maps sont définies par objet : XDP et TC dans le même `.bpf.o` partagent `cache` sans épinglage dans `/sys/fs/bpf`. Le loader crée le qdisc `clsact` avec `bpf_tc_hook_create` et le retire à la sortie.

**Bogue à raconter :** j'avais mélangé les octets « séquence » et « total » de l'en-tête dans le TC. Résultat : `fill = 0`, aucune erreur, le cache restait vide. Le compteur `fill` de l'étape 3 l'a révélé.

**À lancer :** `sudo ./bmc_loader bmc.bpf.o -i lo -m generic` sans `--fill` : cache vide au départ, puis `fill` et `hit_cache` montent.

---

## Étape 6 : invalidation des `set`

**Question :** le cache reste-t-il cohérent ?

**Fichier :** [`invalidate_on_write`](bmc.bpf.c#L105) et [`invalidate_key`](bmc.bpf.c#L54) dans [bmc.bpf.c](bmc.bpf.c), appelées par `bmc_rx` quand le paquet n'est pas un `GET` UDP.

**Dans le code :**
- Paquet IPv4/TCP vers le port du serveur ; la charge utile commence après les options TCP (`doff * 4`, entre 20 et 60 : borne exigée par le vérifieur).
- Si elle commence par `set ` ou `delete ` : hachage de la clé, `valid = 0` sous verrou si le hachage correspond.
- Le paquet n'est **jamais modifié** : verdict `XDP_PASS`, `kvstore` applique la commande. L'invalidation a donc lieu avant le `set`.
- **Choix hors énoncé :** `delete` est traité comme `set`, sinon `delete` suivi de `GET` UDP renverrait l'ancienne valeur.
- Côté serveur : [`udp_thread`](kvstore.c#L425) **refuse** `set` et `delete` en UDP, parce que XDP n'invalide que le TCP.

**La course (à expliquer, c'est la question piège) :** un `GET` lu par `kvstore` juste avant un `set` peut voir sa réponse (ancienne valeur) émise *après* l'invalidation, et le TC la recopierait. Parade : après un `set`, **quarantaine de 20 ms** pendant laquelle le TC ne remplit plus la case (`block_until`, option `--quarantine-ms`).

**Limites assumées :**
- Seule la **première commande du segment TCP** est examinée : pas de pipelining, pas de commande coupée entre deux segments.
- La quarantaine est une **borne de temps**, pas une garantie : une réponse retardée de plus de 20 ms serait encore copiée.

**Test :** 3000 opérations aléatoires `set`/`delete`/`get` comparées à un dictionnaire Python ([run_tests.sh](run_tests.sh)), et [test_concurrent.py](test_concurrent.py) pour la course.

---

## Tests

| Fichier | Ce qu'il vérifie |
|---|---|
| [test_kvstore.py](test_kvstore.py) | 10 tests fonctionnels de `kvstore` (socket partagée et `-r`) |
| [bmc_test.c](bmc_test.c) | programmes eBPF avec `BPF_PROG_TEST_RUN` : paquets fabriqués, verdict, paquet de sortie octet par octet, compteurs, contenu de la map, sans interface réseau |
| [run_tests.sh](run_tests.sh) | enchaîne tout, dont le bout en bout sur `lo` ; `sudo ./run_tests.sh` |
| [test_concurrent.py](test_concurrent.py) | course `set` / réponse `GET` en vol |

Sans root, seuls les tests de `kvstore` tournent.

---

## Étape 7 : évaluation

**Fichiers :** [eval.sh](eval.sh), [results/](results/), [results/report.py](results/report.py), analyse complète dans [docs/07-evaluation.md](docs/07-evaluation.md).

### Méthode

- **3 configurations :** `kvstore` (socket partagée), `kvstore -r` (`SO_REUSEPORT`), `kvstore -r` + BMC.
- **3 charges**, toutes en `GET` UDP, Zipf 0,99 :

| Charge | Pourquoi |
|---|---|
| 10 000 clés, valeurs de 32 o | tout est cacheable |
| 100 000 clés, valeurs de 32 o | le cache (32 768 cases) est trop petit |
| 10 000 clés, valeurs de 1000 o | réponse > 512 o : jamais en cache, mesure le coût de BMC |

- 5 répétitions de 5 s, médiane. Préchauffage avant chaque mesure. Le **taux de succès** est lu sur les compteurs du loader (signal `SIGUSR1`) sur la seule fenêtre de mesure.
- **Machine :** 2 vCPU, client et serveur sur la même machine, interface `lo`, XDP generic.
- **Deux runs**, parce que le placement des processus change tout : sans épinglage (`sudo ./eval.sh 5 5`) et épinglé (`sudo PIN=1 ./eval.sh 5 5`, `loadgen` sur le cœur 0, `kvstore` sur le cœur 1).

### Résultats (débit médian, req/s)

| Charge | Config | Sans épinglage | Épinglé |
|---|---|---:|---:|
| 10 000 clés, 32 o | `kvstore` | 385 418 | 264 612 |
| | `kvstore -r` | 390 291 | 264 942 |
| | **`kvstore -r` + BMC** | **530 878** | **294 788** |
| 100 000 clés, 32 o | `kvstore` | 362 778 | 256 521 |
| | `kvstore -r` | 235 740 | 253 072 |
| | `kvstore -r` + BMC | 489 347 | 276 521 |
| 10 000 clés, 1000 o | `kvstore` | 358 242 | 236 779 |
| | `kvstore -r` | 248 729 | 244 758 |
| | `kvstore -r` + BMC | 346 227 | 225 477 |

Taux de succès du cache : **95,2 %** (10 000 clés), **79,7 %** (100 000 clés), **0 %** (grandes valeurs). Latence sans épinglage sur la charge cacheable : 82 µs → **60 µs**, p99 130 → **80 µs**.

**Gain de BMC (débit médian) :**

| Charge | Sans épinglage vs `kvstore` / vs `-r` | Épinglé vs `kvstore` / vs `-r` |
|---|---:|---:|
| 10 000 clés, 32 o | +37,7 % / +36,0 % | +11,4 % / +11,3 % |
| 100 000 clés, 32 o | +34,9 % / +107,6 % | +7,8 % / +9,3 % |
| 10 000 clés, 1000 o | −3,4 % / +39,2 % | −4,8 % / −7,9 % |

### Interprétation (ce qu'il faut dire)

1. **BMC accélère les charges cacheables dans les deux runs**, mais de **+11 % à +36 %** selon le banc. On ne cite pas un chiffre unique.
2. **Pourquoi l'écart.** En mode generic sur `lo`, XDP s'exécute sur le cœur de l'émetteur, donc celui de `loadgen`. Épinglé, ce cœur sature et BMC ne peut plus soulager `kvstore`. *C'est une hypothèse, non vérifiée.*
3. **Les 4,8 % de miss** avec 10 000 clés viennent des collisions de la table à correspondance directe (10 000 clés dans 32 768 cases).
4. **Avec 100 000 clés** le taux tombe à 79,7 % (plus de clés que de cases), mais ces 80 % de hits suffisent à garder l'avantage.
5. **Grandes valeurs :** BMC ne sert à rien (0 % de hits) et coûte quelques pour cent : analyse de chaque `GET` en XDP et rejet immédiat en TC des réponses > 512 o. Une fois le bruit retiré (run épinglé) : −5 % vs `kvstore`.
6. **Résultats bimodaux sans épinglage** : sur les grandes valeurs, BMC fait 3 répétitions à 346 – 366 k et 2 à 205 – 212 k. Le run épinglé les resserre (218 – 236 k) : **c'est bien le placement des processus**.
7. **`kvstore -r` plus lent que `kvstore`** sans épinglage : **artefact de placement**. Épinglé, les deux sont équivalents.
8. **Pics de p99 à environ 3 ms** dans le run épinglé, sur toutes les répétitions de BMC cacheables et plusieurs de `kvstore -r` seul : **non expliqués** (piste : thread préempté sur un cœur partagé). Ce n'est pas propre à BMC.

### Précautions (à dire avant qu'on nous les fasse remarquer)

- 2 vCPU et client sur la même machine : très loin du banc de l'article (deux machines, nombreux cœurs, carte 40 GbE). Les chiffres servent à **comparer les configurations entre elles sur cette machine**, pas à les comparer à l'article.
- 5 répétitions, un run de chaque : des écarts de quelques pour cent (−5 %) sont à la limite de ce qu'on peut distinguer.
- Le gain de `SO_REUSEPORT` se voit dans le banc de l'étape 1, pas dans les deux runs de l'étape 7.

---

## Limites connues (récapitulatif)

| Limite | Pourquoi / conséquence |
|---|---|
| Cache : clés ≤ 64 o, réponse ≤ 512 o, 32 768 cases, correspondance directe | simple, comme l'article ; une collision écrase l'entrée |
| Invalidation : première commande du segment TCP seulement | pipelining et commande coupée non vus |
| Quarantaine de 20 ms | borne de temps, pas une garantie absolue |
| `set`/`delete` refusés en UDP | XDP n'invalide que le TCP |
| Multiget, expiration non gérés par le cache | hors périmètre |
| Mode generic sur `lo` | pas le cas nominal de XDP (natif) ; `adjust_tail` peut échouer faute de place |

## Questions probables

| Question | Réponse courte |
|---|---|
| Pourquoi stocker la réponse entière ? | un hit ne formate rien : une seule copie mémoire |
| Pourquoi vérifier les octets de la clé et pas seulement le hachage ? | deux clés peuvent avoir le même FNV-1a |
| Pourquoi un tampon par CPU ? | aucun helper n'est permis sous `bpf_spin_lock` |
| Pourquoi recharger les pointeurs après `adjust_tail` ? | le noyau a pu déplacer le paquet, le vérifieur l'exige |
| Pourquoi le checksum UDP à 0 ? | facultatif en IPv4, évite de sommer toute la charge |
| Que se passe-t-il si `set` et `GET` se croisent ? | la quarantaine de 20 ms (étape 6) ; `test_concurrent.py` le teste |
| Pourquoi deux runs d'évaluation ? | sans épinglage, bimodal ; épinglé, le cœur de `loadgen` devient le goulot |
| Pourquoi un seul objet `bmc.bpf.o` ? | maps partagées entre XDP et TC sans épinglage |
| Pourquoi garder `bmc_cache.bpf.c` ? | pouvoir présenter et tester l'étape 4 seule |
| Ce qui n'est pas vérifié ? | la cause du gain réduit en run épinglé, et celle des pics de 3 ms |
