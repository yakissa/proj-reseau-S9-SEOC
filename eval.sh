#!/usr/bin/env bash
# Étape 7 : évaluation. Compare trois configurations sur trois charges (GET UDP, loi de Zipf 0,99) :
#   vanilla : kvstore, une socket UDP partagée
#   sr      : kvstore -r, SO_REUSEPORT (équivalent MemcachedSR)
#   bmc     : kvstore -r + cache XDP/TC (bmc.bpf.o) sur lo
# Charges :
#   petites  : 10 000 clés, valeurs de 32 o          (tout est cacheable)
#   nombreuses: 100 000 clés, valeurs de 32 o        (le cache de 32 768 cases est trop petit)
#   grandes  : 10 000 clés, valeurs de 1000 o        (réponse > 512 o : jamais en cache)
# Chaque mesure est précédée d'un préchauffage (remplit kvstore, puis le cache pour bmc).
# Le taux de succès du cache est lu sur les compteurs du loader (signal SIGUSR1) sur la seule
# fenêtre de mesure.
#
# usage: sudo ./eval.sh [duree_mesure_s=5] [repetitions=3] [preechauffage_s=3]
#        résultats : results/eval.csv (toutes les mesures) et results/eval.md (médianes + figures)
cd "$(dirname "$0")" || exit 1
DUR=${1:-5}; REP=${2:-3}; WARM=${3:-3}
SRV_THREADS=2; LG_THREADS=2; WIN=16
# PIN=1 : loadgen sur le cœur 0, kvstore sur le cœur 1 (réduit la variance sur une machine à 2 cœurs)
# LOADS="petites grandes" : ne lance qu'une partie des charges
KV_PIN=""; LG_PIN=""
[ "${PIN:-0}" = 1 ] && { KV_PIN="taskset -c 1"; LG_PIN="taskset -c 0"; }
LOADS=${LOADS:-"petites nombreuses grandes"}
# Charger les programmes eBPF demande root : sans cela le loader quitte aussitôt et les mesures BMC seraient faussées.
if [ "$EUID" -ne 0 ]; then
  echo "ERREUR : lancez ce script avec sudo (sudo ./eval.sh 5 5)" >&2
  exit 1
fi
# Un XDP ou un qdisc clsact resté sur lo (loader tué sans nettoyage) fausse toutes les mesures,
# y compris celles de kvstore seul, et empêche le loader de s'attacher.
if ip link show lo 2>/dev/null | grep -q xdp || tc filter show dev lo egress 2>/dev/null | grep -q .; then
  echo "ERREUR : un programme XDP ou TC est déjà attaché à lo. Retirez-le avant de relancer :" >&2
  echo "  ip link set dev lo xdpgeneric off; tc qdisc del dev lo clsact" >&2
  exit 1
fi
mkdir -p results
CSV=results/eval.csv
LOADER_OUT=$(mktemp)    # fichier propre à ce run (pas de /tmp/... fixe : root ne peut pas écrire dans le fichier d'un autre utilisateur)
CSV_NEW=$(mktemp)      # écrit à part : un run interrompu ne détruit plus le CSV précédent
echo "charge,config,req_s,lat_moy_us,p99_us,hit_pct" > $CSV_NEW

kpid=""; lpid=""
cleanup() {
  [ -n "$lpid" ] && kill -INT $lpid 2>/dev/null && wait $lpid 2>/dev/null
  [ -n "$kpid" ] && kill $kpid 2>/dev/null && wait $kpid 2>/dev/null
  kpid=""; lpid=""
}
trap 'cleanup; rm -f "$LOADER_OUT" "$CSV_NEW"' EXIT

snap_val() { # $1 = fichier, $2 = n-ième SNAP, $3 = compteur
  grep '^SNAP' "$1" | sed -n "${2}p" | grep -o "$3=[0-9]*" | cut -d= -f2
}

run_case() { # charge config clés taille
  local load=$1 cfg=$2 keys=$3 vsize=$4 flags="-t $SRV_THREADS"
  [ "$cfg" != vanilla ] && flags="$flags -r"
  $KV_PIN ./kvstore $flags 2>/dev/null & kpid=$!
  sleep 0.4
  if [ "$cfg" = bmc ]; then
    ./bmc_loader bmc.bpf.o -i lo -m generic > $LOADER_OUT 2>&1 & lpid=$!
    sleep 1
    if ! kill -0 $lpid 2>/dev/null; then      # le loader s'est arrêté : on montre pourquoi et on abandonne
      echo "ERREUR : bmc_loader a quitté dès le démarrage. Sa sortie :" >&2
      cat $LOADER_OUT >&2
      lpid=""; exit 1
    fi
  fi
  $LG_PIN ./loadgen -t $LG_THREADS -w $WIN -d $WARM -k $keys -v $vsize > /dev/null      # préchauffage
  if [ "$cfg" = bmc ]; then kill -USR1 $lpid; sleep 0.3; fi
  local res; res=$($LG_PIN ./loadgen -t $LG_THREADS -w $WIN -d $DUR -k $keys -v $vsize -n)
  local hit="-"
  if [ "$cfg" = bmc ]; then
    kill -USR1 $lpid; sleep 0.3
    local g1 g2 h1 h2
    g1=$(snap_val $LOADER_OUT 1 get_requete); g2=$(snap_val $LOADER_OUT 2 get_requete)
    h1=$(snap_val $LOADER_OUT 1 hit_cache);   h2=$(snap_val $LOADER_OUT 2 hit_cache)
    hit=$(awk -v g=$((g2 - g1)) -v h=$((h2 - h1)) 'BEGIN { printf "%.1f", g ? 100 * h / g : 0 }')
  fi
  cleanup
  sleep 0.5
  local rps lat p99
  rps=$(echo "$res" | awk '/debit/ {print $3}')
  lat=$(echo "$res" | awk '/latence/ {print $4}')
  p99=$(echo "$res" | awk '/latence/ {print $7}' | tr -d '~')
  echo "$load,$cfg,$rps,$lat,$p99,$hit" >> $CSV_NEW
  printf "  %-11s %-8s %10s req/s   moy %6s us   p99 %5s us   hit BMC %s\n" "$load" "$cfg" "$rps" "$lat" "$p99" "$hit"
}

for r in $(seq 1 $REP); do
  echo "== répétition $r/$REP"
  for cfg in vanilla sr bmc; do
    for l in $LOADS; do
      case $l in
        petites)    run_case $l $cfg 10000  32 ;;
        nombreuses) run_case $l $cfg 100000 32 ;;
        grandes)    run_case $l $cfg 10000  1000 ;;
      esac
    done
  done
done

chmod 644 "$CSV_NEW"                 # mktemp crée en 600 : le fichier doit rester lisible hors root
mv "$CSV_NEW" "$CSV"
[ -n "$SUDO_UID" ] && chown "$SUDO_UID:$SUDO_GID" "$CSV"
python3 results/report.py "$CSV"
[ -n "$SUDO_UID" ] && chown "$SUDO_UID:$SUDO_GID" results/eval.md
echo
cat results/eval.md
