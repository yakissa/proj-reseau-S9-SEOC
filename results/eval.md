| Charge | Configuration | Débit médian (req/s) | min – max | Latence moy. (µs) | p99 (µs) | Taux de succès du cache |
|---|---|---:|---:|---:|---:|---:|
| 10 000 clés, valeurs de 32 o | kvstore (socket partagée) | 313 536 | 296 848 – 376 850 | 101.8 | 1040 | — |
| 10 000 clés, valeurs de 32 o | kvstore -r (SO_REUSEPORT) | 262 849 | 243 985 – 330 951 | 121.4 | 920 | — |
| 10 000 clés, valeurs de 32 o | kvstore -r + BMC | 467 597 | 445 943 – 491 336 | 68.0 | 140 | 95.2 % |
| 100 000 clés, valeurs de 32 o | kvstore (socket partagée) | 299 765 | 286 572 – 312 790 | 106.5 | 790 | — |
| 100 000 clés, valeurs de 32 o | kvstore -r (SO_REUSEPORT) | 279 064 | 277 505 – 284 813 | 114.3 | 1170 | — |
| 100 000 clés, valeurs de 32 o | kvstore -r + BMC | 316 353 | 300 752 – 329 148 | 100.5 | 4060 | 79.6 % |
| 10 000 clés, valeurs de 1000 o (non cacheables) | kvstore (socket partagée) | 255 896 | 249 429 – 277 225 | 124.8 | 610 | — |
| 10 000 clés, valeurs de 1000 o (non cacheables) | kvstore -r (SO_REUSEPORT) | 261 307 | 207 137 – 271 221 | 122.1 | 3830 | — |
| 10 000 clés, valeurs de 1000 o (non cacheables) | kvstore -r + BMC | 249 425 | 236 788 – 256 855 | 127.9 | 3920 | 0.0 % |
