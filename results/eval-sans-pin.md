# Résultats d'évaluation (run sans épinglage)

Médianes de 5 répétitions, généré depuis `results/eval-sans-pin.csv` par `results/report.py`.

## Débit médian (k req/s)

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 10 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 600
    bar [385.4, 390.3, 530.9]
```

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 100 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 500
    bar [362.8, 235.7, 489.3]
```

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 10 000 clés, 1000 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 400
    bar [358.2, 248.7, 346.2]
```

## Latence p99 (µs)

```mermaid
xychart-beta
    title "Latence p99 (µs) - 10 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "µs" 0 --> 200
    bar [110.0, 130.0, 80.0]
```

```mermaid
xychart-beta
    title "Latence p99 (µs) - 100 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "µs" 0 --> 200
    bar [130.0, 190.0, 100.0]
```

```mermaid
xychart-beta
    title "Latence p99 (µs) - 10 000 clés, 1000 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "µs" 0 --> 200
    bar [120.0, 180.0, 160.0]
```

## Taux de succès du cache BMC

```mermaid
xychart-beta
    title "Taux de succès du cache BMC (%)"
    x-axis ["10 000 clés, 32 o", "100 000 clés, 32 o", "10 000 clés, 1000 o"]
    y-axis "%" 0 --> 100
    bar [95.2, 79.7, 0.0]
```

## Tableau complet

| Charge | Configuration | Débit médian (req/s) | min – max | Latence moy. (µs) | p99 (µs) | Taux de succès du cache |
|---|---|---:|---:|---:|---:|---:|
| 10 000 clés, valeurs de 32 o | kvstore (socket partagée) | 385 418 | 344 116 – 489 966 | 82.8 | 110 | — |
| 10 000 clés, valeurs de 32 o | kvstore -r (SO_REUSEPORT) | 390 291 | 224 035 – 401 673 | 81.7 | 130 | — |
| 10 000 clés, valeurs de 32 o | kvstore -r + BMC | 530 878 | 524 395 – 543 885 | 60.1 | 80 | 95.2 % |
| 100 000 clés, valeurs de 32 o | kvstore (socket partagée) | 362 778 | 331 146 – 383 242 | 87.9 | 130 | — |
| 100 000 clés, valeurs de 32 o | kvstore -r (SO_REUSEPORT) | 235 740 | 226 311 – 395 695 | 135.4 | 190 | — |
| 100 000 clés, valeurs de 32 o | kvstore -r + BMC | 489 347 | 475 037 – 516 417 | 65.2 | 100 | 79.7 % |
| 10 000 clés, valeurs de 1000 o (non cacheables) | kvstore (socket partagée) | 358 242 | 349 269 – 363 669 | 89.1 | 120 | — |
| 10 000 clés, valeurs de 1000 o (non cacheables) | kvstore -r (SO_REUSEPORT) | 248 729 | 225 786 – 389 739 | 128.4 | 180 | — |
| 10 000 clés, valeurs de 1000 o (non cacheables) | kvstore -r + BMC | 346 227 | 205 301 – 366 351 | 92.2 | 160 | 0.0 % |
