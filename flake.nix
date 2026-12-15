{
  description = "Projet BMC : kvstore + cache eBPF/XDP (environnement de développement NixOS)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAll (
        pkgs:
        let
          # Les commandes eBPF demandent root. Sous NixOS, `sudo` remet un PATH minimal
          # (secure_path) : on repasse donc PATH et les variables utiles à travers `sudo env`.
          asRoot = ''
            if [ "$EUID" -ne 0 ]; then
              exec sudo env "PATH=$PATH" "MAKEFLAGS=''${MAKEFLAGS:-}" "BMC_ROOT=$BMC_ROOT" \
                "IFACE=''${IFACE:-lo}" "MODE=''${MODE:-generic}" "PIN=''${PIN:-0}" \
                "DUR=''${DUR:-5}" "KEYS=''${KEYS:-10000}" "VSIZE=''${VSIZE:-32}" \
                "LOADS=''${LOADS:-petites nombreuses grandes}" "$0" "$@"
            fi
          '';
          prologue = ''
            : "''${BMC_ROOT:?lancez cette commande depuis nix develop, à la racine du projet}"
            cd "$BMC_ROOT"
          '';

          bmc-build = pkgs.writeShellScriptBin "bmc-build" ''
            ${prologue}
            exec make "$@"
          '';

          # Charge et attache un objet eBPF (XDP + éventuellement TC) ; Ctrl-C détache.
          bmc-load = pkgs.writeShellScriptBin "bmc-load" ''
            ${prologue}
            make -s all
            ${asRoot}
            obj=''${1:-bmc.bpf.o}
            [ $# -gt 0 ] && shift
            exec ./bmc_loader "$obj" -i "$IFACE" -m "$MODE" "$@"
          '';

          # kvstore + (loader BMC) + loadgen, puis affiche les compteurs.
          bmc-run = pkgs.writeShellScriptBin "bmc-run" ''
            ${prologue}
            make -s all
            ${asRoot}
            cfg=''${1:-bmc}
            kpid=""; lpid=""
            cleanup() {
              [ -n "$lpid" ] && kill -INT "$lpid" 2>/dev/null && wait "$lpid" 2>/dev/null
              [ -n "$kpid" ] && kill "$kpid" 2>/dev/null && wait "$kpid" 2>/dev/null
              rm -f "$log"
            }
            log=$(mktemp)
            trap cleanup EXIT
            case "$cfg" in
              vanilla) ./kvstore -t 2 2>/dev/null & kpid=$! ;;
              sr|bmc)  ./kvstore -t 2 -r 2>/dev/null & kpid=$! ;;
              *) echo "usage : bmc-run [vanilla|sr|bmc]" >&2; exit 2 ;;
            esac
            sleep 0.4
            if [ "$cfg" = bmc ]; then
              ./bmc_loader bmc.bpf.o -i "$IFACE" -m "$MODE" >"$log" 2>&1 & lpid=$!
              sleep 1
            fi
            ./loadgen -t 2 -w 16 -d "$DUR" -k "$KEYS" -v "$VSIZE"
            if [ "$cfg" = bmc ]; then
              kill -INT "$lpid"; wait "$lpid" 2>/dev/null; lpid=""
              echo; tail -n 1 "$log"
            fi
          '';

          bmc-tests = pkgs.writeShellScriptBin "bmc-tests" ''
            ${prologue}
            make -s all
            ${asRoot}
            exec bash run_tests.sh
          '';

          bmc-eval = pkgs.writeShellScriptBin "bmc-eval" ''
            ${prologue}
            make -s all
            ${asRoot}
            exec ./eval.sh "$@"
          '';

          # Au cas où un loader aurait été tué sans nettoyer (XDP/clsact restés sur l'interface).
          bmc-detach = pkgs.writeShellScriptBin "bmc-detach" ''
            ${asRoot}
            ip link set dev "$IFACE" xdp off 2>/dev/null || true
            ip link set dev "$IFACE" xdpgeneric off 2>/dev/null || true
            tc qdisc del dev "$IFACE" clsact 2>/dev/null || true
            echo "XDP et clsact retirés de $IFACE"
          '';
        in
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.gnumake
              pkgs.gcc
              pkgs.llvmPackages.clang
              pkgs.libbpf
              pkgs.elfutils
              pkgs.zlib
              pkgs.python3
              pkgs.iproute2
              pkgs.util-linux
              pkgs.procps
              pkgs.gawk
              pkgs.coreutils
              pkgs.bpftools
              pkgs.linuxPackages.perf
              bmc-build
              bmc-load
              bmc-run
              bmc-tests
              bmc-eval
              bmc-detach
            ];

            # Les durcissements de la chaîne Nix (pile, zerocallusedregs...) cassent `clang -target bpf`.
            hardeningDisable = [ "all" ];

            # Le Makefile cherche les en-têtes noyau dans /usr/include/<arch>-linux-gnu, qui
            # n'existe pas sous NixOS : on le remplace par linuxHeaders.
            MAKEFLAGS = "ARCH_INC=${pkgs.linuxHeaders}/include";

            shellHook = ''
              export LC_ALL=C.UTF-8
              export BMC_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || echo "$PWD")"
              [ -f "$BMC_ROOT/Makefile" ] || echo "attention : Makefile introuvable dans $BMC_ROOT (lancez nix develop depuis le dépôt)"
              echo "Commandes : bmc-build | bmc-load [objet.bpf.o] | bmc-run [vanilla|sr|bmc] | bmc-tests | bmc-eval [d] [n] | bmc-detach"
            '';
          };
        }
      );
    };
}
