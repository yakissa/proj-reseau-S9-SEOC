# Résultats d'évaluation (run épinglé, PIN=1)

Médianes de 5 répétitions, généré depuis `results/eval.csv` par `results/report.py`.

## Débit médian (k req/s)

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 10 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 300
    bar [264.6, 264.9, 294.8]
```

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 100 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 300
    bar [256.5, 253.1, 276.5]
```

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 10 000 clés, 1000 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 300
    bar [236.8, 244.8, 225.5]
```

## Latence p99 (µs)

```mermaid
xychart-beta
    title "Latence p99 (µs) - 10 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "µs" 0 --> 4000
    bar [190.0, 3060.0, 3050.0]
```

```mermaid
xychart-beta
    title "Latence p99 (µs) - 100 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "µs" 0 --> 4000
    bar [190.0, 200.0, 3060.0]
```

```mermaid
xychart-beta
    title "Latence p99 (µs) - 10 000 clés, 1000 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "µs" 0 --> 300
    bar [190.0, 190.0, 250.0]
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
| 10 000 clés, valeurs de 32 o | kvstore (socket partagée) | 264 612 | 185 032 – 267 787 | 120.7 | 190 | — |
| 10 000 clés, valeurs de 32 o | kvstore -r (SO_REUSEPORT) | 264 942 | 228 283 – 278 247 | 120.6 | 3060 | — |
| 10 000 clés, valeurs de 32 o | kvstore -r + BMC | 294 788 | 287 697 – 298 507 | 108.1 | 3050 | 95.2 % |
| 100 000 clés, valeurs de 32 o | kvstore (socket partagée) | 256 521 | 254 204 – 263 453 | 124.5 | 190 | — |
| 100 000 clés, valeurs de 32 o | kvstore -r (SO_REUSEPORT) | 253 072 | 226 720 – 272 103 | 126.2 | 200 | — |
| 100 000 clés, valeurs de 32 o | kvstore -r + BMC | 276 521 | 261 806 – 279 162 | 115.2 | 3060 | 79.7 % |
| 10 000 clés, valeurs de 1000 o (non cacheables) | kvstore (socket partagée) | 236 779 | 195 945 – 247 733 | 134.9 | 190 | — |
| 10 000 clés, valeurs de 1000 o (non cacheables) | kvstore -r (SO_REUSEPORT) | 244 758 | 240 960 – 257 148 | 130.5 | 190 | — |
| 10 000 clés, valeurs de 1000 o (non cacheables) | kvstore -r + BMC | 225 477 | 218 036 – 236 418 | 141.7 | 250 | 0.0 % |
