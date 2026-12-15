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
    X --> P["préchauffage<br/>(remplit kvstore puis le cache)"] --> S1["SIGUSR1 → SNAP 1"] --> MES["mesure 5 s<br/>loadgen -n"] --> S2["SIGUSR1 → SNAP 2"] --> RES["médiane → results/eval*.md"]
```

- Le **taux de succès du cache** est calculé sur la seule fenêtre de mesure : `(hit₂ − hit₁) / (get₂ − get₁)` entre les deux instantanés.
- **Deux runs complets** ont été faits le 15 décembre 2026, avec le même code (après les corrections de `MAJ_2026-12-15.md` ; la mesure ne fait aucun `set`, donc la quarantaine n'influe pas) :

| Run | Commande | Placement des processus | Fichiers |
|---|---|---|---|
| **sans épinglage** | `sudo ./eval.sh 5 5` | laissé à l'ordonnanceur | `results/eval-sans-pin.csv`, `results/eval-sans-pin.md` |
| **épinglé** | `sudo PIN=1 ./eval.sh 5 5` | `loadgen` sur le cœur 0, `kvstore` sur le cœur 1 (`taskset`) | `results/eval.csv`, `results/eval.md` |

- Machine : **2 vCPU**, client et serveur sur la même machine, interface `lo`, XDP **generic**.
- Pourquoi deux runs : sans épinglage, des mesures bimodales sont possibles (un même cas avait donné 463 k, 214 k ou 207 k req/s lors d'essais antérieurs). L'épinglage les supprime, mais il change aussi le goulot d'étranglement (voir § 7.3). Aucun des deux n'est « le bon » : ils répondent à deux questions différentes.
- `eval.sh` écrit toujours dans `results/eval.csv` : un nouveau run écrase le run épinglé. `results/eval-sans-pin.csv` est une copie à part.
- `results/report.py` (appelé par `eval.sh`) régénère `results/eval.md` depuis le CSV. Pour l'autre run : `python3 results/report.py results/eval-sans-pin.csv`.

---

## 7.2 Résultats

### Run sans épinglage

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 10 000 clés, 32 o - sans épinglage"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 600
    bar [385.4, 390.3, 530.9]
```

```mermaid
xychart-beta
    title "Débit médian (k req/s) de kvstore -r + BMC selon la charge - sans épinglage"
    x-axis ["10k clés, 32 o", "100k clés, 32 o", "10k clés, 1000 o"]
    y-axis "k req/s" 0 --> 600
    bar [530.9, 489.3, 346.2]
```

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

### Run épinglé (`PIN=1`)

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 10 000 clés, 32 o - épinglé"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 600
    bar [264.6, 264.9, 294.8]
```

```mermaid
xychart-beta
    title "Débit médian (k req/s) de kvstore -r + BMC selon la charge - épinglé"
    x-axis ["10k clés, 32 o", "100k clés, 32 o", "10k clés, 1000 o"]
    y-axis "k req/s" 0 --> 600
    bar [294.8, 276.5, 225.5]
```

| Charge | Configuration | Débit médian (req/s) | min – max | Latence moy. (µs) | p99 (µs) | Succès du cache |
|---|---|---:|---:|---:|---:|---:|
| 10 000 clés, 32 o | kvstore | 264 612 | 185 032 – 267 787 | 120,7 | 190 | — |
| 10 000 clés, 32 o | kvstore -r | 264 942 | 228 283 – 278 247 | 120,6 | 3 060 | — |
| 10 000 clés, 32 o | **kvstore -r + BMC** | **294 788** | 287 697 – 298 507 | **108,1** | 3 050 | 95,2 % |
| 100 000 clés, 32 o | kvstore | 256 521 | 254 204 – 263 453 | 124,5 | 190 | — |
| 100 000 clés, 32 o | kvstore -r | 253 072 | 226 720 – 272 103 | 126,2 | 200 | — |
| 100 000 clés, 32 o | kvstore -r + BMC | 276 521 | 261 806 – 279 162 | 115,2 | 3 060 | 79,7 % |
| 10 000 clés, 1000 o | kvstore | 236 779 | 195 945 – 247 733 | 134,9 | 190 | — |
| 10 000 clés, 1000 o | kvstore -r | 244 758 | 240 960 – 257 148 | 130,5 | 190 | — |
| 10 000 clés, 1000 o | kvstore -r + BMC | 225 477 | 218 036 – 236 418 | 141,7 | 250 | 0,0 % |

### Gain de BMC selon le run (débit médian)

| Charge | Sans épinglage : vs `kvstore` | vs `kvstore -r` | Épinglé : vs `kvstore` | vs `kvstore -r` |
|---|---:|---:|---:|---:|
| 10 000 clés, 32 o | +37,7 % | +36,0 % | +11,4 % | +11,3 % |
| 100 000 clés, 32 o | +34,9 % | +107,6 % | +7,8 % | +9,3 % |
| 10 000 clés, 1000 o | −3,4 % | +39,2 % | −4,8 % | −7,9 % |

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
| BMC est **le plus rapide sur les charges cacheables dans les deux runs**, mais l'ampleur dépend du banc : **+36 %** sans épinglage, **+11 %** épinglé (charge 10 000 clés, 32 o, par rapport à `kvstore -r`) | **Hypothèse, non vérifiée** : en mode generic sur `lo`, XDP s'exécute sur le cœur de l'émetteur, donc celui de `loadgen`. Épinglé, tout le travail des hits retombe sur le cœur 0, déjà occupé par `loadgen` : ce cœur devient le goulot et BMC ne peut plus soulager `kvstore`. Sans épinglage, les deux cœurs se partagent le travail |
| Le débit absolu baisse d'environ 30 % une fois épinglé (385 k → 265 k pour `kvstore`) | même hypothèse : deux threads `kvstore` et deux threads `loadgen` se partagent chacun un seul cœur |
| 4,8 % de miss même avec 10 000 clés pour 32 768 cases | collisions de la table à correspondance directe : deux clés sur la même case s'évincent |
| Avec 100 000 clés, le taux de succès tombe à 79,7 %, mais BMC garde l'avantage (+35 % sans épinglage, +8 % épinglé, par rapport à `kvstore`) | 3 fois plus de clés que de cases ; les 80 % de hits suffisent à décharger `kvstore` |
| Grandes valeurs, **sans épinglage** : −3 % en médiane, mais résultats **bimodaux** (BMC : 3 répétitions sur 5 à 346 – 366 k, 2 à 205 – 212 k ; `kvstore -r` : 3 répétitions lentes sur 5 ; `kvstore` stable à 349 – 364 k) | placement des processus sur 2 vCPU. **Confirmé** par le run épinglé |
| Grandes valeurs, **épinglé** : BMC **−5 %** par rapport à `kvstore` et **−8 %** par rapport à `kvstore -r`, écarts resserrés (218 – 236 k) | coût du programme XDP (analyse de chaque GET et un accès à la map) et du TC (rejet immédiat > 512 o). Une fois le bruit retiré, ce coût est visible : quelques pour cent |
| `kvstore -r` plus lent que `kvstore` sans épinglage sur « nombreuses » (236 k contre 363 k) et « grandes » (249 k contre 358 k) | **artefact de placement** : épinglé, `-r` fait 253 k contre 257 k et 245 k contre 237 k, donc les deux configurations sont équivalentes sur cette machine |
| p99 d'environ **3 050 – 3 100 µs** dans le run épinglé, pour toutes les répétitions de BMC sur les charges cacheables et plusieurs de `kvstore -r` (aucun sans épinglage) | **non expliqué**. Piste : un thread préempté sur un cœur partagé (la valeur est de l'ordre de plusieurs ticks de l'ordonnanceur). Ces pics sont du bruit de placement, pas un défaut de BMC : ils apparaissent aussi sur `kvstore -r` seul |

**Lecture d'ensemble.** BMC accélère les charges cacheables, de +11 % à +36 % selon que le cœur du client est saturé ou non, et ne sert à rien sur les valeurs trop grandes (de −3 % à −8 %). Il ne faut donc pas citer un chiffre unique : le run sans épinglage montre ce que BMC peut atteindre quand les deux cœurs travaillent, le run épinglé est reproductible mais plafonné par le cœur de `loadgen`.

## 7.4 Précautions

- **2 vCPU, client sur la même machine** : très loin du banc de l'article (deux machines, nombreux cœurs, carte 40 GbE).
- **`lo` en mode generic** : XDP s'exécute après l'allocation du `sk_buff`, dans le contexte de l'émetteur, c'est-à-dire sur le cœur de `loadgen`. Le plafond de 531 k req/s sans épinglage est en partie celui du client, et c'est ce qui rend le gain de BMC dépendant du placement.
- Les chiffres servent à **comparer les configurations entre elles sur cette machine**, pas à les comparer à l'article.
- Une seule exécution de chaque run, 5 répétitions : les écarts de quelques pour cent (par exemple −5 % sur les grandes valeurs) sont à la limite de ce que ces mesures permettent de distinguer.

[← Tests](06-tests.md) · [Sommaire](README.md) · [Guide pratique →](08-guide-pratique.md)
