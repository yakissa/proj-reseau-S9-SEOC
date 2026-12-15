#!/usr/bin/env bash
# Lance tous les tests :
#   1. tests fonctionnels de kvstore (partagé puis SO_REUSEPORT)         [sans root]
#   2. tests unitaires des programmes XDP via BPF_PROG_TEST_RUN          [root]
#   3. test de bout en bout : kvstore + cache XDP sur lo (mode generic)  [root]
# usage: sudo ./run_tests.sh
cd "$(dirname "$0")"
PORT=11211
fail=0
TMP=$(mktemp -d)
cleanup() { kill $pid $kpid $lpid 2>/dev/null; rm -rf "$TMP"; }
trap cleanup EXIT
step() { printf "\n\033[1m### %s\033[0m\n" "$*"; }

make -s all || { echo "compilation échouée"; exit 1; }

step "1. kvstore : tests fonctionnels (socket UDP partagée)"
./kvstore -t 4 2>/dev/null & pid=$!; sleep 0.4
python3 test_kvstore.py 127.0.0.1 $PORT || fail=1
kill $pid 2>/dev/null; wait $pid 2>/dev/null

step "2. kvstore : tests fonctionnels (SO_REUSEPORT, une socket par thread)"
./kvstore -t 4 -r 2>/dev/null & pid=$!; sleep 0.4
python3 test_kvstore.py 127.0.0.1 $PORT || fail=1
kill $pid 2>/dev/null; wait $pid 2>/dev/null

if [ "$EUID" -ne 0 ]; then
  echo; echo "Pas root : tests eBPF ignorés. Relancez avec : sudo ./run_tests.sh"
  exit $fail
fi

step "3. Programmes XDP (étapes 3 et 4) : BPF_PROG_TEST_RUN"
./bmc_test || fail=1

step "4. Bout en bout sur lo : kvstore + cache XDP (mode generic)"
./kvstore -t 4 -r 2> $TMP/kvstore.err & kpid=$!; sleep 0.4
./bmc_loader bmc_cache.bpf.o -i lo -m generic --fill 5000 --vsize 32 > $TMP/bmc_loader.out 2>&1 & lpid=$!
sleep 1

echo "-- test_kvstore.py avec le cache XDP actif (les clés des tests ne sont pas en cache : XDP_PASS)"
python3 test_kvstore.py 127.0.0.1 $PORT || fail=1

echo "-- une clé en cache est servie par XDP, octet pour octet comme le serveur"
python3 - <<'EOF' || fail=1
import socket, struct, sys
def udp_get(key):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    s.sendto(struct.pack("!HHHH", 99, 0, 1, 0) + b"get " + key + b"\r\n", ("127.0.0.1", 11211))
    d, _ = s.recvfrom(2048); return d
def tcp_get(key):
    s = socket.create_connection(("127.0.0.1", 11211)); s.sendall(b"get " + key + b"\r\n")
    d = b""
    while not d.endswith(b"END\r\n"): d += s.recv(4096)
    return d
for i in (0, 7, 4999):
    k = b"key_%08d" % i
    v = bytes([97 + i % 26]) * 32               # même valeur que bmc_loader --fill
    s = socket.create_connection(("127.0.0.1", 11211))
    s.sendall(b"set " + k + b" 0 0 32\r\n" + v + b"\r\n"); s.recv(100); s.close()
    u, t = udp_get(k), tcp_get(k)
    ok = u[:8] == struct.pack("!HHHH", 99, 0, 1, 0) and u[8:] == t
    print(f"   {k.decode()} : UDP (via XDP) == TCP (via kvstore) : {'ok' if ok else 'ECHEC'}")
    if not ok: sys.exit(1)
EOF

echo "-- charge Zipf pendant 3 s (le loadgen pré-remplit kvstore avec les mêmes clés)"
./loadgen -t 2 -w 16 -d 3 -k 5000 | tee $TMP/loadgen.out
sleep 1.2
kill -INT $lpid; wait $lpid 2>/dev/null
kill -TERM $kpid; wait $kpid 2>/dev/null
tail -1 $TMP/bmc_loader.out

hits=$(grep -o 'hit_cache=[0-9]*' $TMP/bmc_loader.out | tail -1 | cut -d= -f2)
if [ "${hits:-0}" -gt 0 ]; then echo "OK : $hits réponses servies directement par XDP"; else echo "ECHEC : aucun hit XDP"; fail=1; fi
grep -q 'taux de hit : 100.0' $TMP/loadgen.out || { echo "ECHEC : le client a reçu des réponses sans VALUE"; fail=1; }

step "5. Bout en bout sur lo : bmc.bpf.o (XDP + TC egress), cache vide au départ"
./kvstore -t 4 -r 2>/dev/null & kpid=$!; sleep 0.4
./bmc_loader bmc.bpf.o -i lo -m generic > $TMP/bmc_full.out 2>&1 & lpid=$!
sleep 1

echo "-- test_kvstore.py : le cache se remplit et s'invalide pendant les tests (get après delete = END)"
python3 test_kvstore.py 127.0.0.1 $PORT || fail=1

echo "-- 3000 opérations aléatoires set / delete / get UDP, comparées à un dictionnaire (aucune valeur périmée)"
python3 - <<'EOF' || fail=1
import random, socket, struct, sys
random.seed(7)
def tcp(cmd):
    with socket.create_connection(("127.0.0.1", 11211), timeout=2) as s:
        s.sendall(cmd); return s.recv(4096)
us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); us.settimeout(2)
def uget(k):
    us.sendto(struct.pack("!HHHH", 1, 0, 1, 0) + b"get " + k + b"\r\n", ("127.0.0.1", 11211))
    return us.recvfrom(2048)[0][8:]
keys = [b"rk%02d" % i for i in range(20)]
model = {}
for n in range(3000):
    k = random.choice(keys); op = random.random()
    if op < 0.2:
        v = bytes(random.choices(b"abcdefgh", k=random.randint(1, 60)))
        assert tcp(b"set %s 0 0 %d\r\n%s\r\n" % (k, len(v), v)) == b"STORED\r\n"; model[k] = v
    elif op < 0.3:
        tcp(b"delete %s\r\n" % k); model.pop(k, None)
    else:
        exp = b"VALUE %s 0 %d\r\n%s\r\nEND\r\n" % (k, len(model[k]), model[k]) if k in model else b"END\r\n"
        got = uget(k)
        if got != exp:
            print(f"VALEUR PÉRIMÉE à l'opération {n} : clé {k!r}\n  attendu {exp!r}\n  obtenu  {got!r}"); sys.exit(1)
print("   3000 opérations cohérentes")
EOF

echo "-- concurrence : set + get UDP en parallèle sur les mêmes clés (aucune valeur périmée)"
python3 test_concurrent.py 127.0.0.1 $PORT 3000 || fail=1

echo "-- invalidation réelle : set, attente de la fin de la quarantaine, remplissage, set, get = nouvelle valeur"
python3 - <<'PYEOF' || fail=1
import socket, struct, sys, time
def tcp(cmd):
    with socket.create_connection(("127.0.0.1", 11211), timeout=2) as s:
        s.sendall(cmd); return s.recv(4096)
us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); us.settimeout(2)
def uget(k):
    us.sendto(struct.pack("!HHHH", 1, 0, 1, 0) + b"get " + k + b"\r\n", ("127.0.0.1", 11211))
    return us.recvfrom(2048)[0][8:]
for n in range(10):
    k = b"inv%d" % n
    for v in (b"ancienne", b"nouvelle"):
        assert tcp(b"set %s 0 0 %d\r\n%s\r\n" % (k, len(v), v)) == b"STORED\r\n"
        time.sleep(0.05)                      # > quarantaine (20 ms) : le TC peut remplir
        uget(k); uget(k)                      # 1er get : miss + remplissage ; 2e : servi par XDP
        exp = b"VALUE %s 0 %d\r\n%s\r\nEND\r\n" % (k, len(v), v)
        if uget(k) != exp:
            print("VALEUR PÉRIMÉE après set de", k, v); sys.exit(1)
print("   10 clés : set -> remplissage -> set -> get renvoie bien la nouvelle valeur")
PYEOF

echo "-- charge Zipf : le cache se remplit via TC, les GET sont servis par XDP"
./loadgen -t 2 -w 16 -d 3 -k 5000 | tee $TMP/loadgen5.out
sleep 1.2
kill -INT $lpid; wait $lpid 2>/dev/null
kill -TERM $kpid; wait $kpid 2>/dev/null
tail -1 $TMP/bmc_full.out
for c in hit_cache fill invalidations; do
  v=$(tail -1 $TMP/bmc_full.out | grep -o "$c=[0-9]*" | cut -d= -f2)
  if [ "${v:-0}" -gt 0 ]; then echo "OK : $c = $v"; else echo "ECHEC : $c = 0"; fail=1; fi
done
grep -q 'taux de hit : 100.0' $TMP/loadgen5.out || { echo "ECHEC : le client a reçu des réponses sans VALUE"; fail=1; }

echo
[ $fail -eq 0 ] && echo "TOUS LES TESTS PASSENT" || echo "DES TESTS ONT ÉCHOUÉ"
exit $fail
