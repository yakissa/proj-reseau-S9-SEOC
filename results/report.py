#!/usr/bin/env python3
"""Génère results/<nom>.md (tableau + figures Mermaid) à partir de results/<nom>.csv.  Usage : report.py [eval.csv]"""
import csv, os, statistics, sys

here = os.path.dirname(os.path.abspath(__file__))
src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "eval.csv")
csv_text = open(src, encoding="utf-8").read()
rows = list(csv.DictReader(csv_text.splitlines()))

LOADS = [("petites", "10 000 clés, 32 o", "10 000 clés, valeurs de 32 o"),
         ("nombreuses", "100 000 clés, 32 o", "100 000 clés, valeurs de 32 o"),
         ("grandes", "10 000 clés, 1000 o", "10 000 clés, valeurs de 1000 o (non cacheables)")]
CFGS = [("vanilla", "kvstore", "kvstore (socket partagée)"),
        ("sr", "kvstore -r", "kvstore -r (SO_REUSEPORT)"),
        ("bmc", "kvstore -r + BMC", "kvstore -r + BMC")]
fmt = lambda x: f"{x:,.0f}".replace(",", " ")

def sel(l, c):
    return [r for r in rows if r["charge"] == l and r["config"] == c]

def med(l, c, f):
    s = sel(l, c)
    return statistics.median(float(r[f]) for r in s) if s else None

# ---------- eval.md ----------
out = ["| Charge | Configuration | Débit médian (req/s) | min – max | Latence moy. (µs) | p99 (µs) | Taux de succès du cache |",
       "|---|---|---:|---:|---:|---:|---:|"]
for l, _, ll in LOADS:
    for c, _, cl in CFGS:
        s = sel(l, c)
        if not s:
            continue
        v = [float(r["req_s"]) for r in s]
        hit = f"{med(l, c, 'hit_pct'):.1f} %" if c == "bmc" else "—"
        out.append(f"| {ll} | {cl} | {fmt(med(l, c, 'req_s'))} | {fmt(min(v))} – {fmt(max(v))} | "
                   f"{med(l, c, 'lat_moy_us'):.1f} | {med(l, c, 'p99_us'):.0f} | {hit} |")
table = "\n".join(out)

def chart(title, ylabel, labels, vals, ymax):
    q = ", ".join(f'"{x}"' for x in labels)
    return (f"```mermaid\nxychart-beta\n    title \"{title}\"\n    x-axis [{q}]\n"
            f"    y-axis \"{ylabel}\" 0 --> {ymax}\n    bar [{', '.join(f'{v:.1f}' for v in vals)}]\n```")

def nice(x):
    step = 10 ** (len(str(int(x))) - 1)
    return int((x // step + 1) * step)

TITRES = {"eval": "run épinglé, PIN=1", "eval-sans-pin": "run sans épinglage"}
nom = os.path.splitext(os.path.basename(src))[0]
md = ["# Résultats d'évaluation (" + TITRES.get(nom, nom) + ")", "",
      f"Médianes de {len(sel('petites', 'vanilla'))} répétitions, généré depuis `results/{os.path.basename(src)}` par `results/report.py`.", "",
      "## Débit médian (k req/s)", ""]
for l, short, _ in LOADS:
    d = [(n, med(l, c, "req_s") / 1000) for c, n, _ in CFGS if sel(l, c)]
    md += [chart(f"Débit médian (k req/s) - {short}", "k req/s", [n for n, _ in d], [v for _, v in d],
                 nice(max(v for _, v in d))), ""]
md += ["## Latence p99 (µs)", ""]
for l, short, _ in LOADS:
    d = [(n, med(l, c, "p99_us")) for c, n, _ in CFGS if sel(l, c)]
    md += [chart(f"Latence p99 (µs) - {short}", "µs", [n for n, _ in d], [v for _, v in d],
                 nice(max(v for _, v in d))), ""]
if any(sel(l, "bmc") for l, _, _ in LOADS):
    d = [(short, med(l, "bmc", "hit_pct")) for l, short, _ in LOADS if sel(l, "bmc")]
    md += ["## Taux de succès du cache BMC", "",
           chart("Taux de succès du cache BMC (%)", "%", [n for n, _ in d], [v for _, v in d], 100), ""]
md += ["## Tableau complet", "", table, ""]
open(os.path.join(here, os.path.splitext(os.path.basename(src))[0] + ".md"), "w", encoding="utf-8").write("\n".join(md))
