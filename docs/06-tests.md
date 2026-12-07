# 6. Tests

[← Étapes](05-etapes.md) · [Sommaire](README.md) · [Évaluation →](07-evaluation.md)

```bash
make
sudo ./run_tests.sh      # sans sudo : seuls les tests de kvstore tournent
```

---

## 6.1 Trois niveaux de tests

```mermaid
flowchart TB
    subgraph N3["Bout en bout (lo, XDP generic)"]
        E["kvstore + bmc_loader + clients réels<br/>test_kvstore.py, 3000 opérations aléatoires, charge Zipf"]
    end
    subgraph N2["Unitaires eBPF (bmc_test, sans interface)"]
        U["paquets fabriqués → BPF_PROG_TEST_RUN<br/>verdict, paquet de sortie, compteurs, map"]
    end
    subgraph N1["Fonctionnels kvstore"]
        F["test_kvstore.py : 10 tests<br/>socket partagée puis -r"]
    end
    N1 --> N2 --> N3
```

| Niveau | Outil | Root | Ce qu'il prouve |
|---|---|---|---|
| Fonctionnel | `test_kvstore.py` | non | `kvstore` respecte le protocole, avec et sans `-r` |
| Unitaire eBPF | `bmc_test` (287 vérifications) | oui | chaque branche des programmes XDP et TC, octet par octet |
| Bout en bout | `run_tests.sh` sections 4 et 5 | oui | le système complet est correct et cohérent sous charge réelle |

---

## 6.2 Tester un programme eBPF sans réseau : `BPF_PROG_TEST_RUN`

Le noyau permet d'exécuter un programme chargé sur un **paquet fourni en mémoire**, et de récupérer le verdict et le paquet de sortie. Pas besoin d'interface, de client ni de serveur.

```mermaid
sequenceDiagram
    participant T as bmc_test.c
    participant K as Noyau
    participant P as programme eBPF
    participant M as maps

    T->>K: bpf_object__load(bmc.bpf.o)
    T->>M: cfg[0] = 11211, puis cache_put(clé, valeur) si besoin
    T->>T: build_pkt : Ethernet + IP + UDP + MC + "get k\r\n"
    T->>K: bpf_prog_test_run_opts(prog, data_in)
    K->>P: exécute sur le paquet
    P->>M: lit / écrit cache, stats
    K-->>T: retval (verdict) + data_out (paquet modifié)
    T->>T: CHECK verdict, MAC, IP, checksum, ports, corps
    T->>M: lit stats : hit_cache +1 ?
```

Le même mécanisme sert pour le programme TC (`bmc_tx`), avec un paquet de réponse fabriqué par `build_reply`, et pour l'invalidation avec un segment TCP fabriqué par `build_tcp`.

---

## 6.3 Ce que couvre `bmc_test`

| Section | Cas testés |
|---|---|
| **Étape 3** (`bmc_pass.bpf.o`) | GET UDP compté et inchangé ; `set`, autre port, TCP non comptés |
| **Étape 4** (`bmc_cache.bpf.o` **et** `bmc.bpf.o`) | **HIT** : valeur courte, flags conservés, valeur de 400 o ; contrôle de MAC, IP, checksum IP, ports, longueurs, en-tête MC, corps. **MISS** : clé absente, même case avec une autre clé, entrée invalidée. **PASS** : multi-clés, sans `\r\n`, `set`, clé de 65 o, autre port, TCP, ARP, multi-datagrammes, paquet tronqué |
| **Étape 5** (`bmc_tx`) | un FILL est rejoué par un GET XDP (flags, écrasement, 400 o). Ignorés : `END`, multi-`VALUE`, taille fausse, sans `END`, autre port source, TCP, multi-datagrammes, > 512 o |
| **Étape 6** (invalidation) | `set`, `delete`, `noreply`, options TCP (en-tête de 32 o) invalident. Conservent l'entrée : autre clé, autre port, `get` TCP, segment vide. Le paquet n'est jamais modifié |

Les tests de l'étape 4 tournent sur les **deux** objets : le programme final ne doit rien casser de l'étape 4.

---

## 6.4 Déroulé de `run_tests.sh`

```mermaid
flowchart TD
    M["make"] --> A["1. kvstore + test_kvstore.py"] --> B["2. kvstore -r + test_kvstore.py"]
    B --> R{"root ?"}
    R -- non --> FIN["fin"]
    R -- oui --> C["3. bmc_test (287 vérifications)"]
    C --> D["4. Étape 4 sur lo<br/>bmc_cache.bpf.o --fill 5000"]
    D --> D1["test_kvstore.py avec XDP actif"]
    D1 --> D2["clés 0, 7, 4999 : réponse UDP via XDP<br/>== réponse TCP via kvstore"]
    D2 --> D3["loadgen 3 s → hit_cache > 0"]
    D3 --> E["5. Programme final sur lo<br/>bmc.bpf.o, cache vide"]
    E --> E1["test_kvstore.py (get après delete = END)"]
    E1 --> E2["3000 opérations aléatoires set/delete/get<br/>comparées à un dictionnaire Python"]
    E2 --> E3["loadgen 3 s → hit_cache, fill,<br/>invalidations > 0"]
    E3 --> OK["TOUS LES TESTS PASSENT"]
```

### Le test de cohérence aléatoire

C'est le test le plus important de l'étape 6. Sur 20 clés :
- 20 % de `set` (valeur aléatoire), 10 % de `delete`, 70 % de `get` UDP ;
- chaque `get` est comparé à un dictionnaire Python qui joue le rôle de vérité ;
- **une seule valeur périmée fait échouer le test**.

Avec peu de clés et beaucoup de `get`, le cache est sans cesse rempli, servi puis invalidé : chaque chemin est parcouru des centaines de fois.

---

## 6.5 Ajouter un test

Dans `bmc_test.c`, le motif est :

```c
u8 in[2048]; struct result r;
struct pkt_opts o = {0};            // champs : eth_proto, dport, ip_proto, total_dgrams, truncate
int len = build_pkt(in, "get ma_cle\r\n", &o);
run(&e, in, len, &r);
CHECK(r.verdict == XDP_TX, "ma_cle : verdict %u", r.verdict);
```

Helpers disponibles : `build_pkt` (requête UDP), `build_reply` (réponse pour TC), `build_tcp` (segment TCP), `cache_put`, `stat_get`, `expect_pass`, `check_reply`, `tc_fill`, `tc_no_fill`, `tcp_write`.

[← Étapes](05-etapes.md) · [Sommaire](README.md) · [Évaluation →](07-evaluation.md)
