# Graph Report - proj-reseau-S9-SEOC  (2026-12-07)

## Corpus Check
- Corpus is ~16,559 words - fits in a single context window. You may not need a graph.

## Summary
- 159 nodes · 328 edges · 8 communities
- Extraction: 95% EXTRACTED · 5% INFERRED · 0% AMBIGUOUS · INFERRED: 15 edges (avg confidence: 0.84)
- Token cost: 55,132 input · 0 output

## Community Hubs (Navigation)
- Chargeur BMC (userspace)
- Programmes XDP/TC BMC
- Tests unitaires BPF
- Cache XDP et invalidation
- Bench et architecture kvstore
- Évaluation et résultats
- Serveur kvstore
- Tests fonctionnels kvstore

## God Nodes (most connected - your core abstractions)
1. `stat_get()` - 10 edges
2. `check_reply()` - 9 edges
3. `stat_inc()` - 9 edges
4. `process_request()` - 9 edges
5. `Etape 3: filtre XDP et compteurs` - 9 edges
6. `test_step4()` - 8 edges
7. `tc_reply()` - 8 edges
8. `test_step5()` - 8 edges
9. `tcp_write()` - 8 edges
10. `parse_get_request()` - 8 edges

## Surprising Connections (you probably didn't know these)
- `Load: 10 000 keys, 1000 B values, non-cacheable (BMC 249 425 req/s, 0% hits)` --conceptually_related_to--> `Etape 5: remplissage du cache par TC egress`  [INFERRED]
  results/eval.md → README.md
- `Evaluation findings: +78% throughput, p99 920->140 us, 95.2% hits` --semantically_similar_to--> `Load: 10 000 keys, 32 B values (BMC 467 597 req/s, 95.2% hits)`  [INFERRED] [semantically similar]
  README.md → results/eval.md
- `Etape 6: invalidation des SET (et delete)` --references--> `invalidate_on_write()`  [EXTRACTED]
  README.md → bmc.bpf.c
- `Etape 4: cache XDP et reponse XDP_TX` --references--> `bmc_rx()`  [EXTRACTED]
  README.md → bmc.bpf.c
- `Configurations: kvstore shared socket / kvstore -r SO_REUSEPORT / kvstore -r + BMC` --references--> `eBPF in-kernel cache (BMC)`  [INFERRED]
  results/eval.md → README.md

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **BMC cache lifecycle: XDP lookup/reply, TC egress fill, XDP invalidation on set/delete** — readme_step4_xdp_cache, readme_step5_tc_fill, readme_step6_invalidation, readme_direct_mapped_cache [EXTRACTED 1.00]
- **Evaluation matrix: 3 configurations x 3 loads** — results_eval_configurations, results_eval_cacheable_load, results_eval_many_keys_load, results_eval_non_cacheable_load, results_eval_metrics [EXTRACTED 1.00]
- **Verifier-driven design constraints across eBPF programs** — readme_bpf_verifier, readme_bpf_spin_lock, readme_step3_xdp_filter, readme_step5_tc_fill, readme_step6_invalidation [INFERRED 0.85]

## Communities (8 total, 0 thin omitted)

### Community 0 - "Chargeur BMC (userspace)"
Cohesion: 0.09
Nodes (13): cache_put(), fnv1a(), main(), print_stats(), read_stats(), main(), make_key(), make_value() (+5 more)

### Community 1 - "Programmes XDP/TC BMC"
Cohesion: 0.11
Nodes (12): bmc_rx(), bmc_tx(), invalidate_on_write(), ip_checksum(), read_number(), xdp_pass_count(), parse_get_request(), stat_inc() (+4 more)

### Community 2 - "Tests unitaires BPF"
Cohesion: 0.25
Nodes (22): build_pkt(), build_reply(), build_tcp(), cache_put(), check_reply(), csum16(), expect_pass(), fnv1a() (+14 more)

### Community 3 - "Cache XDP et invalidation"
Cohesion: 0.17
Nodes (8): bmc_rx(), ip_checksum(), struct cache_entry, FNV-1a hash, Limites et pistes (bounded loop over TCP commands, associative cache, native XDP on two machines), Known limit: invalidation race window and first-command-only, Randomized 3000-op set/delete/get consistency test vs Python dict, Etape 4: cache XDP et reponse XDP_TX

### Community 4 - "Bench et architecture kvstore"
Cohesion: 0.16
Nodes (10): bench.sh script, main(), make_socket(), usage(), README: Projet BMC kvstore et cache eBPF, BMC: Accelerating Memcached using Safe In-kernel Caching and Pre-stack Processing (NSDI 21), kvstore key-value server, UDP receive queue lock contention (+2 more)

### Community 5 - "Évaluation et résultats"
Cohesion: 0.20
Nodes (12): cleanup(), run_case(), eval.sh script, snap_val(), Evaluation findings: +78% throughput, p99 920->140 us, 95.2% hits, Etape 7: evaluation, XDP generic vs native mode, results/eval.md evaluation table (+4 more)

### Community 6 - "Serveur kvstore"
Cohesion: 0.38
Nodes (12): buf_append(), buf_puts(), fnv1a(), kv_delete(), kv_get(), kv_set(), lookup_slot(), parse_u32() (+4 more)

### Community 7 - "Tests fonctionnels kvstore"
Cohesion: 0.25
Nodes (4): run_tests.sh script, step(), tcp(), udp()

## Knowledge Gaps
- **4 isolated node(s):** `cfg map (server port)`, `BPF_PROG_TEST_RUN unit tests (287 checks)`, `Load: 100 000 keys, 32 B values (BMC 316 353 req/s, 79.6% hits)`, `Metrics: median throughput, min-max, mean latency, p99, cache hit rate`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 29 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Direct-mapped cache table (2^15 entries)` connect `Cache XDP et invalidation` to `Programmes XDP/TC BMC`, `Évaluation et résultats`?**
  _High betweenness centrality (0.123) - this node is a cross-community bridge._
- **Are the 5 inferred relationships involving `stat_inc()` (e.g. with `bmc_rx()` and `bmc_tx()`) actually correct?**
  _`stat_inc()` has 5 INFERRED edges - model-reasoned connections that need verification._
- **What connects `cfg map (server port)`, `BPF_PROG_TEST_RUN unit tests (287 checks)`, `Load: 100 000 keys, 32 B values (BMC 316 353 req/s, 79.6% hits)` to the rest of the system?**
  _4 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Chargeur BMC (userspace)` be split into smaller, more focused modules?**
  _Cohesion score 0.0928030303030303 - nodes in this community are weakly interconnected._
- **Why does `Etape 5: remplissage du cache par TC egress` connect `Programmes XDP/TC BMC` to `Chargeur BMC (userspace)`, `Cache XDP et invalidation`, `Évaluation et résultats`?**
  _High betweenness centrality (0.114) - this node is a cross-community bridge._
- **Should `Programmes XDP/TC BMC` be split into smaller, more focused modules?**
  _Cohesion score 0.1053763440860215 - nodes in this community are weakly interconnected._
- **Why does `results/eval.md evaluation table` connect `Évaluation et résultats` to `Bench et architecture kvstore`?**
  _High betweenness centrality (0.082) - this node is a cross-community bridge._