# Résultats d'évaluation

Médianes de 3 répétitions, généré depuis `results/eval.csv` par `results/report.py`.

## Débit médian (k req/s)

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 10 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 300
    bar [268.0, 197.9, 255.3]
```

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 100 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 300
    bar [268.3, 195.4, 254.2]
```

```mermaid
xychart-beta
    title "Débit médian (k req/s) - 10 000 clés, 1000 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "k req/s" 0 --> 300
    bar [261.4, 279.7, 257.7]
```

## Latence p99 (µs)

```mermaid
xychart-beta
    title "Latence p99 (µs) - 10 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "µs" 0 --> 200
    bar [140.0, 190.0, 150.0]
```

```mermaid
xychart-beta
    title "Latence p99 (µs) - 100 000 clés, 32 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "µs" 0 --> 300
    bar [130.0, 200.0, 170.0]
```

```mermaid
xychart-beta
    title "Latence p99 (µs) - 10 000 clés, 1000 o"
    x-axis ["kvstore", "kvstore -r", "kvstore -r + BMC"]
    y-axis "µs" 0 --> 200
    bar [130.0, 140.0, 150.0]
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
| 10 000 clés, valeurs de 32 o | kvstore (socket partagée) | 267 966 | 267 504 – 267 974 | 118.1 | 140 | — |
| 10 000 clés, valeurs de 32 o | kvstore -r (SO_REUSEPORT) | 197 908 | 197 788 – 204 352 | 160.3 | 190 | — |
| 10 000 clés, valeurs de 32 o | kvstore -r + BMC | 255 322 | 254 531 – 255 477 | 123.9 | 150 | 95.2 % |
| 100 000 clés, valeurs de 32 o | kvstore (socket partagée) | 268 316 | 265 320 – 269 536 | 118.0 | 130 | — |
| 100 000 clés, valeurs de 32 o | kvstore -r (SO_REUSEPORT) | 195 391 | 194 792 – 284 565 | 162.4 | 200 | — |
| 100 000 clés, valeurs de 32 o | kvstore -r + BMC | 254 181 | 253 873 – 254 561 | 124.4 | 170 | 79.7 % |
| 10 000 clés, valeurs de 1000 o (non cacheables) | kvstore (socket partagée) | 261 449 | 258 842 – 262 403 | 121.0 | 130 | — |
| 10 000 clés, valeurs de 1000 o (non cacheables) | kvstore -r (SO_REUSEPORT) | 279 699 | 179 818 – 281 325 | 113.0 | 140 | — |
| 10 000 clés, valeurs de 1000 o (non cacheables) | kvstore -r + BMC | 257 671 | 161 391 – 258 063 | 122.8 | 150 | 0.0 % |
