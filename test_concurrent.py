#!/usr/bin/env python3
"""Test de concurrence : détecte une valeur périmée remise dans le cache XDP.

Un écrivain fait set (TCP) puis, dès STORED reçu, un GET UDP : il doit lire sa valeur.
Pendant ce temps, des lecteurs martèlent la même clé en UDP, ce qui provoque des
remplissages du cache par le TC egress au pire moment (course set / réponse GET en vol).
usage : test_concurrent.py [hôte] [port] [itérations]
"""
import socket, struct, sys, threading

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 11211
N = int(sys.argv[3]) if len(sys.argv) > 3 else 3000
KEYS = [b"cc%d" % i for i in range(4)]
stop = threading.Event()
errors = []


def uget(s, k):
    s.sendto(struct.pack("!HHHH", 7, 0, 1, 0) + b"get " + k + b"\r\n", (HOST, PORT))
    return s.recvfrom(2048)[0][8:]


def reader():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    try:
        while not stop.is_set():
            for k in KEYS:
                uget(s, k)
    except OSError:
        pass


def writer():
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); us.settimeout(2)
    tc = socket.create_connection((HOST, PORT), timeout=2)
    for n in range(N):
        k = KEYS[n % len(KEYS)]
        v = b"v%08d" % n
        tc.sendall(b"set %s 0 0 %d\r\n%s\r\n" % (k, len(v), v))
        if tc.recv(64) != b"STORED\r\n":
            errors.append(f"set {n} non acquitté"); break
        got = uget(us, k)
        exp = b"VALUE %s 0 %d\r\n%s\r\nEND\r\n" % (k, len(v), v)
        if got != exp:
            errors.append(f"VALEUR PÉRIMÉE à l'itération {n} : attendu {exp!r}, obtenu {got!r}"); break
    stop.set()


readers = [threading.Thread(target=reader) for _ in range(4)]
for t in readers: t.start()
w = threading.Thread(target=writer); w.start(); w.join()
for t in readers: t.join()
if errors:
    print(errors[0]); sys.exit(1)
print(f"   {N} set/get concurrents cohérents")
