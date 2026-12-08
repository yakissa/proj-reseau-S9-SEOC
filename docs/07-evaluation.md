# 7. Évaluation

[← Tests](06-tests.md) · [Sommaire](README.md) · [Guide pratique →](08-guide-pratique.md)

---

## 7.1 Méthode

```mermaid
flowchart LR
    subgraph CFG["3 configurations"]
        V["vanilla<br/>kvstore"]
        R["sr<br/>kvstore -r"]
        B["bmc<br/>kvstore -r + bmc.bpf.o"]
    end
    subgraph LOAD["3 charges (GET UDP, Zipf 0,99)"]
        L1["petites<br/>10 000 clés, 32 o<br/>tout est cacheable"]
        L2["nombreuses<br/>100 000 clés, 32 o<br/>cache trop petit"]
        L3["grandes<br/>10 000 clés, 1000 o<br/>jamais cacheable"]
    end
    CFG --> X["× 5 répétitions"] 
    LOAD --> X
    X --> P["préchauffage<br/>(remplit kvstore puis le cache)"] --> S1["SIGUSR1 → SNAP 1"] --> MES["mesure 4 s<br/>loadgen -n"] --> S2["SIGUSR1 → SNAP 2"] --> RES["médiane → results/eval.md"]
```

- Le **taux de succès du cache** est calculé sur la seule fenêtre de mesure : `(hit₂ − hit₁) / (get₂ − get₁)` entre les deux instantanés.
- `PIN=1` : `loadgen` sur le cœur 0, `kvstore` sur le cœur 1. Sans épinglage, les mesures étaient bimodales (463 k, 214 k ou 207 k req/s pour un même cas).
- Commande : `sudo PIN=1 ./eval.sh 4 5 2` (durée, répétitions, préchauffage).

---

## 7.2 Résultats

Machine : **2 vCPU**, client et serveur sur la même machine, interface `lo`, XDP **generic**.

### Charge cacheable (10 000 clés, 32 o)

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 10 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 500
    bar [313.5, 262.8, 467.6]
```

```mermaid
xychart-beta
    title "Latence p99 (µs) - 10 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "µs" 0 --> 1100
    bar [1040, 920, 140]
```

### Débit selon la charge

```mermaid
xychart-beta
    title "Débit médian (k req/s) de kvstore -r + BMC selon la charge"
    x-axis ["10k clés, 32 o", "100k clés, 32 o", "10k clés, 1000 o"]
    y-axis "k req/s" 0 --> 500
    bar [467.6, 316.4, 249.4]
```

```mermaid
xychart-beta
    title "Taux de succès du cache BMC (%)"
    x-axis ["10k clés, 32 o", "100k clés, 32 o", "10k clés, 1000 o"]
    y-axis "%" 0 --> 100
    bar [95.2, 79.6, 0]
```

### Tableau complet

| Charge | Configuration | Débit médian (req/s) | min – max | Latence moy. (µs) | p99 (µs) | Succès du cache |
|---|---|---:|---:|---:|---:|---:|
| 10 000 clés, 32 o | kvstore | 313 536 | 296 848 – 376 850 | 101,8 | 1040 | — |
| 10 000 clés, 32 o | kvstore -r | 262 849 | 243 985 – 330 951 | 121,4 | 920 | — |
| 10 000 clés, 32 o | **kvstore -r + BMC** | **467 597** | 445 943 – 491 336 | **68,0** | **140** | 95,2 % |
| 100 000 clés, 32 o | kvstore | 299 765 | 286 572 – 312 790 | 106,5 | 790 | — |
| 100 000 clés, 32 o | kvstore -r | 279 064 | 277 505 – 284 813 | 114,3 | 1170 | — |
| 100 000 clés, 32 o | kvstore -r + BMC | 316 353 | 300 752 – 329 148 | 100,5 | 4060 | 79,6 % |
| 10 000 clés, 1000 o | kvstore | 255 896 | 249 429 – 277 225 | 124,8 | 610 | — |
| 10 000 clés, 1000 o | kvstore -r | 261 307 | 207 137 – 271 221 | 122,1 | 3830 | — |
| 10 000 clés, 1000 o | kvstore -r + BMC | 249 425 | 236 788 – 256 855 | 127,9 | 3920 | 0,0 % |

### Banc de l'étape 1 (non épinglé, indicatif)

```mermaid
xychart-beta
    title "Débit (k req/s) selon le nombre de threads kvstore"
    x-axis ["1", "2", "4", "8"]
    y-axis "k req/s" 0 --> 600
    line [237.1, 328.9, 234.3, 184.9]
    line [226.5, 225.4, 533.3, 510.0]
```

Première courbe : socket partagée. Seconde : `-r` (SO_REUSEPORT). Avec la socket partagée, le débit baisse dès que les threads se disputent la file ; avec `-r`, il monte.

---

## 7.3 Interprétation

| Constat | Explication |
|---|---|
| **+78 % de débit** et p99 divisé par 6,5 sur la charge cacheable | 95 % des GET ne traversent ni la pile ni `kvstore` |
| 4,8 % de miss même avec 10 000 clés pour 32 768 cases | collisions de la table à correspondance directe : deux clés sur la même case s'évincent |
| Gain réduit à **+13 %** avec 100 000 clés | 3 fois plus de clés que de cases : le taux de succès tombe à 79,6 % |
| **≈ −5 %** sur les grandes valeurs, dans la dispersion | coût du programme XDP (analyse + un accès à la map) et du TC (rejet immédiat > 512 o) : le surcoût sans bénéfice reste faible |
| Pics de p99 vers 4 ms | présents aussi sans BMC (`kvstore -r`, grandes valeurs) : probablement des préemptions de l'ordonnanceur sur 2 vCPU, pas attribuables à BMC |
| `kvstore` ≈ `kvstore -r` ici | `kvstore` épinglé sur un seul cœur : pas de contention entre cœurs. Le gain de `-r` se voit au banc de l'étape 1 |

## 7.4 Précautions

- **2 vCPU, client sur la même machine** : très loin du banc de l'article (deux machines, nombreux cœurs, carte 40 GbE).
- **`lo` en mode generic** : XDP s'exécute après l'allocation du `sk_buff`, dans le contexte de l'émetteur, c'est-à-dire sur le cœur de `loadgen`. Le plafond de 468 k req/s est en partie celui du client.
- Les chiffres servent à **comparer les configurations entre elles sur cette machine**, pas à les comparer à l'article.

[← Tests](06-tests.md) · [Sommaire](README.md) · [Guide pratique →](08-guide-pratique.md)
