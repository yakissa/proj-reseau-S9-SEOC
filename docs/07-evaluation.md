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
    X --> P["préchauffage<br/>(remplit kvstore puis le cache)"] --> S1["SIGUSR1 → SNAP 1"] --> MES["mesure 5 s<br/>loadgen -n"] --> S2["SIGUSR1 → SNAP 2"] --> RES["médiane → results/eval.md"]
```

- Le **taux de succès du cache** est calculé sur la seule fenêtre de mesure : `(hit₂ − hit₁) / (get₂ − get₁)` entre les deux instantanés.
- `PIN=1` (non utilisé pour les résultats ci-dessous) : `loadgen` sur le cœur 0, `kvstore` sur le cœur 1. Sans épinglage, des mesures bimodales sont possibles (un même cas avait donné 463 k, 214 k ou 207 k req/s lors d'essais antérieurs).
- Commande utilisée : `sudo ./eval.sh 5 5` (durée de mesure 5 s, 5 répétitions, préchauffage 3 s par défaut). Le CSV est écrit à part et ne remplace `results/eval.csv` qu'en fin de run.
- Dernier run : après les corrections du 15 décembre 2026 (quarantaine anti-course, voir `MAJ_2026-12-15.md`). La mesure ne fait aucun `set`, donc la quarantaine n'influe pas sur ces chiffres.

---

## 7.2 Résultats

Machine : **2 vCPU**, client et serveur sur la même machine, interface `lo`, XDP **generic**.

### Charge cacheable (10 000 clés, 32 o)

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 10 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 600
    bar [385.4, 390.3, 530.9]
```

```mermaid
xychart-beta
    title "Latence p99 (µs) - 10 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "µs" 0 --> 150
    bar [110, 130, 80]
```

### Débit selon la charge

```mermaid
xychart-beta
    title "Débit médian (k req/s) de kvstore -r + BMC selon la charge"
    x-axis ["10k clés, 32 o", "100k clés, 32 o", "10k clés, 1000 o"]
    y-axis "k req/s" 0 --> 600
    bar [530.9, 489.3, 346.2]
```

```mermaid
xychart-beta
    title "Taux de succès du cache BMC (%)"
    x-axis ["10k clés, 32 o", "100k clés, 32 o", "10k clés, 1000 o"]
    y-axis "%" 0 --> 100
    bar [95.2, 79.7, 0]
```

### Tableau complet

| Charge | Configuration | Débit médian (req/s) | min – max | Latence moy. (µs) | p99 (µs) | Succès du cache |
|---|---|---:|---:|---:|---:|---:|
| 10 000 clés, 32 o | kvstore | 385 418 | 344 116 – 489 966 | 82,8 | 110 | — |
| 10 000 clés, 32 o | kvstore -r | 390 291 | 224 035 – 401 673 | 81,7 | 130 | — |
| 10 000 clés, 32 o | **kvstore -r + BMC** | **530 878** | 524 395 – 543 885 | **60,1** | **80** | 95,2 % |
| 100 000 clés, 32 o | kvstore | 362 778 | 331 146 – 383 242 | 87,9 | 130 | — |
| 100 000 clés, 32 o | kvstore -r | 235 740 | 226 311 – 395 695 | 135,4 | 190 | — |
| 100 000 clés, 32 o | kvstore -r + BMC | 489 347 | 475 037 – 516 417 | 65,2 | 100 | 79,7 % |
| 10 000 clés, 1000 o | kvstore | 358 242 | 349 269 – 363 669 | 89,1 | 120 | — |
| 10 000 clés, 1000 o | kvstore -r | 248 729 | 225 786 – 389 739 | 128,4 | 180 | — |
| 10 000 clés, 1000 o | kvstore -r + BMC | 346 227 | 205 301 – 366 351 | 92,2 | 160 | 0,0 % |

### Banc de l'étape 1 (non épinglé, indicatif ; non relancé le 15 décembre)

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
| **+36 %** de débit par rapport à `kvstore -r` (+38 % par rapport à `kvstore`) et p99 de 130 à 80 µs sur la charge cacheable | 95 % des GET ne traversent ni la pile ni `kvstore` |
| 4,8 % de miss même avec 10 000 clés pour 32 768 cases | collisions de la table à correspondance directe : deux clés sur la même case s'évincent |
| Avec 100 000 clés, le taux de succès tombe à 79,7 %, mais BMC garde **+35 %** sur `kvstore` (+108 % sur `kvstore -r`) | 3 fois plus de clés que de cases ; les 80 % de hits suffisent à décharger `kvstore` |
| **≈ −3 %** sur la médiane des grandes valeurs par rapport à `kvstore`, mais les résultats sont **bimodaux** : 3 répétitions sur 5 à 346 – 366 k req/s, 2 à 205 – 212 k | `kvstore -r` montre le même schéma (3 répétitions lentes sur 5), alors que `kvstore` seul reste stable (349 – 364 k). Cause probable : le placement des processus sur 2 vCPU sans épinglage, non vérifiée. Le coût propre à BMC (analyse XDP, accès à la map, rejet TC > 512 o) est trop faible pour être séparé de ce bruit |
| `kvstore -r` plus lent que `kvstore` sur les charges « nombreuses » (236 k contre 363 k) et « grandes » (249 k contre 358 k) | **non expliqué** : l'écart min – max de `-r` est très large (224 k à 402 k), les médianes de cette configuration sont peu fiables. Sans épinglage, le placement des processus sur 2 vCPU est une piste, pas une conclusion |
| p99 médians tous ≤ 190 µs | les pics de 4 ms vus lors des anciens essais n'apparaissent plus dans les médianes |

## 7.4 Précautions

- **2 vCPU, client sur la même machine** : très loin du banc de l'article (deux machines, nombreux cœurs, carte 40 GbE).
- **`lo` en mode generic** : XDP s'exécute après l'allocation du `sk_buff`, dans le contexte de l'émetteur, c'est-à-dire sur le cœur de `loadgen`. Le plafond de 531 k req/s est en partie celui du client.
- Les chiffres servent à **comparer les configurations entre elles sur cette machine**, pas à les comparer à l'article.

[← Tests](06-tests.md) · [Sommaire](README.md) · [Guide pratique →](08-guide-pratique.md)
