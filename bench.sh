#!/usr/bin/env bash
# Étapes 1 et 2 : débit de kvstore selon le nombre de threads, socket partagée vs SO_REUSEPORT.
# usage: ./bench.sh [duree_s] [threads_loadgen] [fenetre]
# Pour profiler la contention (étape 1) pendant un run :
#   sudo perf top -p $(pgrep kvstore)     # ou : sudo perf record -g -p $(pgrep kvstore) -- sleep 5
set -e
cd "$(dirname "$0")"
DUR=${1:-5}; LG_THREADS=${2:-4}; WIN=${3:-32}

mkdir -p results
exec > >(tee results/bench.txt)      # la sortie est conservée dans results/bench.txt
printf "%-12s %-8s %12s %10s %10s\n" mode threads req/s lat_us hit%
for mode in shared reuseport; do
  for t in 1 2 4 8; do
    flags="-t $t"; [ "$mode" = reuseport ] && flags="$flags -r"
    ./kvstore $flags 2>/dev/null &
    pid=$!
    sleep 0.3
    out=$(./loadgen -t "$LG_THREADS" -w "$WIN" -d "$DUR")
    rps=$(echo "$out" | awk '/debit/ {print $3}')
    lat=$(echo "$out" | awk '/latence/ {print $4}')
    hit=$(echo "$out" | awk '/hit/ {print $5}')
    printf "%-12s %-8s %12s %10s %10s\n" "$mode" "$t" "$rps" "$lat" "$hit"
    kill $pid; wait $pid 2>/dev/null || true
  done
done
