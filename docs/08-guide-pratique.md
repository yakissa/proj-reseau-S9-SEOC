# 8. Guide pratique

[← Évaluation](07-evaluation.md) · [Sommaire](README.md)

---

## 8.1 Démarrage rapide

```bash
sudo apt install build-essential clang libbpf-dev libelf-dev zlib1g-dev python3 iproute2
make
sudo ./run_tests.sh
```

Démo complète du programme final, dans trois terminaux :

```bash
# terminal 1 : serveur
./kvstore -t 4 -r

# terminal 2 : cache eBPF (Ctrl-C pour détacher et voir les totaux)
sudo ./bmc_loader bmc.bpf.o -i lo -m generic

# terminal 3 : charge
./loadgen -t 2 -w 16 -d 5 -k 10000
```

Le terminal 2 affiche chaque seconde les compteurs avec leur variation, par exemple `hit_cache=123456(+45678)`.

## 8.2 Commandes du projet

| Commande | Rôle | Options utiles |
|---|---|---|
| `./kvstore` | serveur | `-p port`, `-t threads UDP`, `-r` SO_REUSEPORT, `-v` verbeux |
| `./loadgen` | charge GET UDP | `-t` threads, `-w` fenêtre, `-d` durée, `-k` clés, `-v` taille, `-z` Zipf, `-n` sans pré-remplissage |
| `sudo ./bmc_loader <obj>` | charge et attache | `-i` interface, `-m generic\|native`, `-P` port, `--fill N`, `--vsize V`, `--set k=v`, `-d` durée |
| `./bench.sh [d] [t] [w]` | étapes 1-2 | durée, threads loadgen, fenêtre |
| `sudo [PIN=1] ./eval.sh [d] [r] [w]` | étape 7 | durée, répétitions, préchauffage ; `LOADS="petites grandes"` |
| `sudo ./bmc_test` | tests unitaires eBPF | — |

**Quel objet pour quelle étape ?**

| Objet | Étape | Le cache se remplit… |
|---|---|---|
| `bmc_pass.bpf.o` | 3 | pas de cache, compteurs seulement |
| `bmc_cache.bpf.o` | 4 | par `bmc_loader --fill N` ou `--set` |
| `bmc.bpf.o` | 5-6 | tout seul, via TC egress |

## 8.3 Inspecter et déboguer

```bash
# Le programme est-il attaché ?
ip link show lo                         # doit afficher "xdpgeneric ... prog/xdp id N"
tc filter show dev lo egress            # doit afficher bmc_tx (direct-action)

# Programmes et maps chargés
sudo bpftool prog show
sudo bpftool map show
sudo bpftool map dump name stats        # compteurs per-CPU bruts
sudo bpftool map lookup name cache key 3 0 0 0     # une case du cache (index 3, little-endian)

# Compteurs instantanés sans attendre la seconde suivante
sudo kill -USR1 $(pgrep bmc_loader)

# Interroger une clé à la main en UDP (en-tête Memcached : id=1, seq=0, total=1, réservé=0)
printf '\x00\x01\x00\x00\x00\x01\x00\x00get key_00000003\r\n' | nc -u -w1 127.0.0.1 11211

# Écrire en TCP (déclenche l'invalidation)
printf 'set key_00000003 0 0 5\r\nhello\r\n' | nc -q1 127.0.0.1 11211

# Voir les paquets (en mode generic sur lo, tcpdump voit aussi les réponses XDP_TX)
sudo tcpdump -i lo -X udp port 11211

# Messages du vérifieur : libbpf les affiche au chargement en cas de refus
```

**Lire les compteurs pour diagnostiquer :**

```mermaid
flowchart TD
    A{"rx_total augmente ?"} -- non --> A1["XDP non attaché, ou mauvaise interface"]
    A -- oui --> B{"udp_port_serveur augmente ?"}
    B -- non --> B1["mauvais port (-P) ou trafic pas en UDP"]
    B -- oui --> C{"get_requete augmente ?"}
    C -- non --> C1["en-tête Memcached absent ou total ≠ 1,<br/>ou plusieurs clés par GET"]
    C -- oui --> D{"hit_cache augmente ?"}
    D -- non --> E{"fill augmente ?"}
    E -- non --> E1["TC non attaché (bmc_cache.bpf.o ?),<br/>ou réponses > 512 o, ou multi-VALUE"]
    E -- oui --> E2["collisions, ou invalidations permanentes<br/>(beaucoup de set)"]
    D -- oui --> OK["tout fonctionne"]
    C -- oui --> T{"tx_fail augmente ?"}
    T -- oui --> T1["bpf_xdp_adjust_tail échoue :<br/>pas de place (mode generic)"]
```

## 8.4 Erreurs fréquentes

| Symptôme | Cause probable | Solution |
|---|---|---|
| `chargement impossible (vérifieur ? droits root ?)` | pas root, ou programme refusé par le vérifieur | `sudo` ; sinon lire le journal du vérifieur |
| `attache XDP ... impossible` en `-m native` | le pilote ne gère pas XDP natif (`lo`, beaucoup de cartes virtuelles) | `-m generic` |
| `attache XDP ... File exists` | un programme XDP est déjà attaché (loader précédent tué brutalement) | `sudo ip link set dev lo xdpgeneric off` |
| Le filtre TC reste après un crash | loader tué par `kill -9` | `sudo tc qdisc del dev lo clsact` |
| `bind: Address already in use` | un `kvstore` tourne déjà | `pkill kvstore` |
| `fill = 0` en permanence | réponses non reconnues par `bmc_tx` | voir l'organigramme ci-dessus ; c'est ainsi qu'a été trouvé le bogue séquence/total de l'étape 5 |
| Mesures très variables | ordonnanceur sur peu de cœurs | `PIN=1`, plus de répétitions |
| `make` échoue sur `asm/types.h` | en-têtes d'architecture absents | `sudo apt install gcc-multilib` ou vérifier `/usr/include/$(uname -m)-linux-gnu` |

## 8.5 Pistes d'amélioration

- **Fermer la fenêtre de course** ([§ 3.3](03-chemin-paquet.md#limite--la-fenêtre-de-course)) : par exemple un numéro de version par case, incrémenté par l'invalidation, et que TC vérifie avant d'écrire.
- **Pipelining TCP** : parcourir plusieurs commandes par segment avec une boucle bornée.
- **Cache associatif** (2 ou 4 voies) pour réduire les évictions par collision.
- **Réponses plus grandes** que 512 octets.
- **Mesure sur deux machines** avec une carte supportant XDP natif.

## 8.6 Glossaire

| Terme | Définition |
|---|---|
| **BMC** | *BPF Memcached Cache*, l'article (NSDI 21) dont le projet reproduit l'approche |
| **eBPF** | machine virtuelle du noyau Linux qui exécute des programmes vérifiés |
| **XDP** | hook eBPF à la réception, dans le pilote réseau |
| **TC** | *traffic control* ; ici le hook eBPF en sortie (egress) |
| **clsact** | qdisc spécial qui porte les programmes TC ingress/egress |
| **Vérifieur** | partie du noyau qui prouve qu'un programme eBPF est sûr avant de l'accepter |
| **Map** | structure de données clé → valeur partagée entre eBPF et l'espace utilisateur |
| **Helper** | fonction du noyau appelable depuis eBPF |
| **Per-CPU** | une copie de la donnée par CPU, sans synchronisation |
| **`sk_buff`** | structure du noyau qui représente un paquet dans la pile réseau |
| **XDP_TX** | verdict qui renvoie le paquet par l'interface de réception |
| **FNV-1a** | fonction de hachage simple : `h ^= octet ; h *= 16777619` |
| **Correspondance directe** | chaque clé n'a qu'une case possible dans le cache |
| **Loi de Zipf** | distribution où la clé de rang *i* a une probabilité ∝ 1/*i*^s : quelques clés très populaires |
| **Boucle fermée** | le client n'envoie une requête que lorsqu'il en a reçu une réponse (fenêtre fixe) |
| **SO_REUSEPORT** | option qui permet à plusieurs sockets d'écouter le même port, le noyau répartit les flux |
| **p99** | 99e centile de latence : 99 % des requêtes sont plus rapides |

[← Évaluation](07-evaluation.md) · [Sommaire](README.md)
