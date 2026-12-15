# Utiliser le projet sous NixOS (flake)

Le fichier `Nix-pour-Alice/flake.nix` fournit un shell de développement avec toutes les dépendances (clang pour
l'eBPF, libbpf, libelf, zlib, en-têtes du noyau, python3, iproute2, perf, bpftool) et des commandes
qui compilent, chargent les programmes eBPF et lancent les tests ou les mesures.

> Le flake n'a pas été évalué sur une machine NixOS au moment de son écriture. Si une erreur
> apparaît, voir la section « Dépannage ».

## Prérequis

1. Les flakes doivent être activés, dans `configuration.nix` :
   ```nix
   nix.settings.experimental-features = [ "nix-command" "flakes" ];
   ```
2. Un noyau 5.18 ou plus (`uname -r`) : le programme XDP utilise `bpf_xdp_load_bytes`. Les noyaux
   NixOS actuels conviennent.
3. `sudo` (les programmes eBPF se chargent en root).
4. Un flake ne voit que les fichiers suivis par git. Après avoir récupéré le dépôt, ou si vous
   avez modifié le flake :
   ```bash
   git add Nix-pour-Alice/flake.nix Nix-pour-Alice/flake.lock   # flake.lock est créé au premier "nix develop"
   ```

## Utilisation

```bash
cd proj-reseau-S9-SEOC
nix develop ./Nix-pour-Alice   # entre dans le shell (premier lancement : téléchargement)
bmc-build                  # compile kvstore, loadgen, *.bpf.o, bmc_loader, bmc_test
bmc-tests                  # tous les tests (demande le mot de passe sudo)
bmc-run bmc                # kvstore -r + cache BMC + loadgen, puis compteurs
```

Toutes les commandes se lancent **depuis le shell `nix develop ./Nix-pour-Alice`**, n'importe où dans le dépôt. Le flake est dans ce sous-dossier ; le projet (`Makefile`, sources) reste à la racine, que le flake retrouve avec `git rev-parse --show-toplevel`.

| Commande | Rôle |
|---|---|
| `bmc-build [cible]` | `make` (cible `all` par défaut). Utilisable sans root. |
| `bmc-load [objet.bpf.o] [options]` | Charge l'objet eBPF et l'attache à l'interface (XDP, et TC egress pour `bmc.bpf.o`). Affiche les compteurs chaque seconde. `Ctrl-C` détache. Objet par défaut : `bmc.bpf.o`. Les options sont celles de `bmc_loader` (`--fill N`, `--vsize V`, `--set cle=valeur`, `-d secondes`, `--quarantine-ms N`). |
| `bmc-run [vanilla\|sr\|bmc]` | Lance `kvstore` (socket partagée, `-r`, ou `-r` + BMC), puis `loadgen`, puis affiche les totaux des compteurs pour `bmc`. |
| `bmc-tests` | `run_tests.sh` : tests fonctionnels, `BPF_PROG_TEST_RUN`, bout en bout sur `lo`. |
| `bmc-eval [durée] [répétitions]` | `eval.sh` : mesures complètes, écrit `results/eval.csv` et `results/eval.md`. |
| `bmc-detach` | Retire XDP et le qdisc `clsact` de l'interface, si un loader a été tué sans nettoyer. |

Variables d'environnement (valeurs par défaut entre parenthèses) :

| Variable | Effet |
|---|---|
| `IFACE` (`lo`) | interface sur laquelle on attache |
| `MODE` (`generic`) | mode XDP : `generic` ou `native` |
| `DUR` (5), `KEYS` (10000), `VSIZE` (32) | durée, nombre de clés et taille de valeur de `bmc-run` |
| `PIN=1` | pour `bmc-eval` : `loadgen` sur le cœur 0, `kvstore` sur le cœur 1 |
| `LOADS="petites grandes"` | pour `bmc-eval` : ne lance qu'une partie des charges |

Exemples :

```bash
bmc-load bmc.bpf.o --fill 10000 --vsize 32      # terminal 1 : charge le cache BMC sur lo
./kvstore -t 2 -r                                # terminal 2 (shell nix develop aussi)
./loadgen -t 2 -w 16 -d 5                        # terminal 3
DUR=10 VSIZE=1000 bmc-run bmc                    # valeurs de 1000 o : le cache ne sert à rien
PIN=1 bmc-eval 5 5                               # évaluation avec épinglage des cœurs
```

## Ce que fait le flake

- `MAKEFLAGS=ARCH_INC=…/linuxHeaders/include` : le `Makefile` cherche les en-têtes noyau dans
  `/usr/include/<arch>-linux-gnu`, absent sous NixOS. Cette variable le redirige vers les
  en-têtes fournis par Nix, sans modifier le `Makefile`.
- `hardeningDisable = [ "all" ]` : les options de durcissement ajoutées par Nix au compilateur
  sont refusées par `clang -target bpf`.
- Les commandes `bmc-*` se relancent via `sudo env PATH=…` : sous NixOS, `sudo` réinitialise le
  `PATH`, et `clang`, `make` ou `python3` seraient introuvables pour root. La compilation se
  fait d'abord avec votre utilisateur, pour que les binaires du dépôt ne soient pas à root.

## Dépannage

| Symptôme | Cause et remède |
|---|---|
| `fatal error: 'asm/types.h' file not found` | `MAKEFLAGS` n'est pas défini : vous n'êtes pas dans `nix develop`. |
| `bmc-load` : `attache XDP … impossible : File exists` | Un XDP est déjà sur l'interface : `bmc-detach`. |
| `chargement impossible (vérifieur ? droits root ?)` | Pas root, ou noyau trop ancien. Vérifier `uname -r` (≥ 5.18). |
| `path:… does not contain a flake.nix` ou fichier introuvable | Le fichier n'est pas suivi par git : `git add Nix-pour-Alice/flake.nix`. |
| `error: experimental Nix feature 'flakes' is disabled` | Activer les flakes (voir Prérequis), ou ajouter `--extra-experimental-features 'nix-command flakes'`. |
| Le résultat de `bmc-eval` varie beaucoup | Machine à peu de cœurs : relancer avec `PIN=1`. |
