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
