// bmc_loader.c - charge un objet eBPF (bmc_pass.bpf.o, bmc_cache.bpf.o ou bmc.bpf.o), attache
// son programme XDP (ingress) et, s'il y en a un, son programme TC (egress) à une interface,
// pré-remplit éventuellement le cache, et affiche les compteurs chaque seconde.
//
// usage: sudo ./bmc_loader <objet.bpf.o> -i <iface> [-m generic|native] [-P port]
//                          [--fill N] [--vsize V] [--quarantine-ms N] [--set cle=valeur]... [-d secondes]
//
//   --fill N   remplit le cache avec key_00000000 .. key_(N-1) (mêmes clés/valeurs que "loadgen").
//              Inutile avec bmc.bpf.o : le programme TC remplit le cache tout seul.
//   --set k=v  ajoute une entrée (flags 0) ; peut être répété.
//   SIGUSR1    affiche tout de suite une ligne "SNAP" avec les compteurs cumulés.
//   SIGINT     détache les programmes et affiche les totaux.
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <getopt.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "bmc_common.h"

static volatile sig_atomic_t stop, snap;
static void on_sig(int s) { (void)s; stop = 1; }
static void on_usr1(int s) { (void)s; snap = 1; }

static u32 fnv1a(const char *k, size_t n)
{
    u32 h = FNV_OFFSET;
    for (size_t i = 0; i < n; i++) {
        h ^= (u8)k[i];
        h *= FNV_PRIME;
    }
    return h;
}

// Insère "clé -> valeur" dans le cache. Renvoie 0 si OK, -1 si ça ne rentre pas.
static int cache_put(int map_fd, const char *key, u32 flags, const char *val, size_t vlen)
{
    size_t klen = strlen(key);
    struct cache_entry e;
    memset(&e, 0, sizeof(e));
    int n = snprintf(e.data, MAX_DATA, "VALUE %s %u %zu\r\n", key, flags, vlen);
    if (klen == 0 || klen > MAX_KEY_LEN || n < 0 || (size_t)n + vlen + 2 + 5 > MAX_DATA)
        return -1;
    memcpy(e.data + n, val, vlen);
    memcpy(e.data + n + vlen, "\r\nEND\r\n", 7);
    e.len = n + vlen + 7;
    e.klen = klen;
    memcpy(e.key, key, klen);
    e.hash = fnv1a(key, klen);
    e.valid = 1;
    u32 idx = e.hash & (CACHE_ENTRIES - 1);
    // BPF_F_LOCK : la mise à jour se fait sous le bpf_spin_lock de l'entrée.
    return bpf_map_update_elem(map_fd, &idx, &e, BPF_F_LOCK);
}

static void read_stats(int fd, int ncpu, u64 *out)
{
    u64 *vals = calloc(ncpu, sizeof(u64));
    for (u32 i = 0; i < STAT_MAX; i++) {
        out[i] = 0;
        if (bpf_map_lookup_elem(fd, &i, vals) == 0)
            for (int c = 0; c < ncpu; c++)
                out[i] += vals[c];
    }
    free(vals);
}

static void print_stats(const char *tag, const u64 *cur, const u64 *prev)
{
    printf("%s", tag);
    for (int i = 0; i < STAT_MAX; i++) {
        if (prev)
            printf(" %s=%llu(+%llu)", stat_names[i], (unsigned long long)cur[i],
                   (unsigned long long)(cur[i] - prev[i]));
        else
            printf(" %s=%llu", stat_names[i], (unsigned long long)cur[i]);
    }
    printf("\n");
    fflush(stdout);
}

int main(int argc, char **argv)
{
    const char *obj_path = NULL, *ifname = NULL, *mode = "auto";
    int port = SERVER_PORT_DEFAULT, fill = 0, vsize = 32, duration = 0;
    const char *sets[64];
    u32 quarantine = QUARANTINE_MS_DEFAULT;
    int nsets = 0;

    static const struct option longopts[] = {
        {"fill", required_argument, 0, 'F'}, {"vsize", required_argument, 0, 'V'},
        {"set", required_argument, 0, 'S'},  {"quarantine-ms", required_argument, 0, 'Q'},  {0, 0, 0, 0},
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "i:m:P:d:", longopts, NULL)) != -1) {
        switch (opt) {
        case 'i': ifname = optarg; break;
        case 'm': mode = optarg; break;
        case 'P': port = atoi(optarg); break;
        case 'd': duration = atoi(optarg); break;
        case 'F': fill = atoi(optarg); break;
        case 'V': vsize = atoi(optarg); break;
        case 'Q': quarantine = (u32)atoi(optarg); break;
        case 'S': if (nsets < 64) sets[nsets++] = optarg; break;
        default: goto usage;
        }
    }
    if (optind >= argc || !ifname) {
usage:
        fprintf(stderr, "usage: %s <objet.bpf.o> -i <iface> [-m generic|native] [-P port] "
                        "[--fill N] [--vsize V] [--quarantine-ms N] [--set cle=valeur]... [-d secondes]\n", argv[0]);
        return 2;
    }
    obj_path = argv[optind];

    unsigned int flags = 0;
    if (!strcmp(mode, "generic")) flags = XDP_FLAGS_SKB_MODE;
    else if (!strcmp(mode, "native")) flags = XDP_FLAGS_DRV_MODE;

    int ifindex = if_nametoindex(ifname);
    if (!ifindex) {
        fprintf(stderr, "interface inconnue : %s\n", ifname);
        return 1;
    }

    struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
    if (!obj || libbpf_get_error(obj)) {
        fprintf(stderr, "ouverture de %s impossible\n", obj_path);
        return 1;
    }
    if (bpf_object__load(obj)) {
        fprintf(stderr, "chargement impossible (vérifieur ? droits root ?)\n");
        return 1;
    }

    // Un objet contient un programme XDP et, pour bmc.bpf.o, un programme TC.
    struct bpf_program *xdp_prog = NULL, *tc_prog = NULL, *p;
    bpf_object__for_each_program(p, obj) {
        if (bpf_program__type(p) == BPF_PROG_TYPE_XDP) xdp_prog = p;
        else if (bpf_program__type(p) == BPF_PROG_TYPE_SCHED_CLS) tc_prog = p;
    }
    struct bpf_map *stats_map = bpf_object__find_map_by_name(obj, "stats");
    struct bpf_map *cfg_map = bpf_object__find_map_by_name(obj, "cfg");
    struct bpf_map *cache_map = bpf_object__find_map_by_name(obj, "cache");
    if (!xdp_prog || !stats_map || !cfg_map) {
        fprintf(stderr, "objet BPF inattendu\n");
        return 1;
    }

    u32 zero = 0, uport = port;
    bpf_map_update_elem(bpf_map__fd(cfg_map), &zero, &uport, 0);
    u32 qidx = CFG_QUARANTINE_MS;
    bpf_map_update_elem(bpf_map__fd(cfg_map), &qidx, &quarantine, 0);

    if (cache_map) {
        int cfd = bpf_map__fd(cache_map);
        if (fill > 0) {
            char key[64], *val = malloc(vsize + 1);
            int ok = 0, skipped = 0;
            // Ordre décroissant : en cas de collision (table à correspondance directe),
            // la dernière écriture gagne, donc les clés les plus populaires (indices bas
            // dans la loi de Zipf de loadgen) l'emportent.
            for (int i = fill - 1; i >= 0; i--) {
                snprintf(key, sizeof(key), "key_%08d", i);
                memset(val, 'a' + (i % 26), vsize);          // même valeur que loadgen
                if (cache_put(cfd, key, 0, val, vsize) == 0) ok++; else skipped++;
            }
            free(val);
            printf("cache : %d clés insérées (%d refusées : trop grandes)\n", ok, skipped);
        }
        for (int i = 0; i < nsets; i++) {
            char *eq = strchr(sets[i], '=');
            if (!eq) { fprintf(stderr, "--set attend cle=valeur\n"); return 2; }
            char *copy = strdup(sets[i]);
            copy[eq - sets[i]] = 0;
            if (cache_put(cfd, copy, 0, eq + 1, strlen(eq + 1)) != 0)
                fprintf(stderr, "--set %s : entrée refusée\n", sets[i]);
            free(copy);
        }
    }

    // --- Programme TC egress (étape 5) : attaché avant XDP pour ne rater aucune réponse ---
    DECLARE_LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_EGRESS);
    DECLARE_LIBBPF_OPTS(bpf_tc_opts, topts, .handle = 1, .priority = 1);
    int tc_created = 0, tc_attached = 0;
    if (tc_prog) {
        int err = bpf_tc_hook_create(&hook);         // crée le qdisc clsact
        if (!err) tc_created = 1;
        else if (err != -EEXIST) {
            fprintf(stderr, "qdisc clsact sur %s impossible : %s\n", ifname, strerror(-err));
            return 1;
        }
        topts.prog_fd = bpf_program__fd(tc_prog);
        err = bpf_tc_attach(&hook, &topts);
        if (err) {
            fprintf(stderr, "attache TC egress sur %s impossible : %s\n", ifname, strerror(-err));
            if (tc_created) bpf_tc_hook_destroy(&hook);
            return 1;
        }
        tc_attached = 1;
    }

    int err = bpf_xdp_attach(ifindex, bpf_program__fd(xdp_prog), flags, NULL);
    if (err) {
        fprintf(stderr, "attache XDP sur %s (%s) impossible : %s\n", ifname, mode, strerror(-err));
        if (flags == XDP_FLAGS_DRV_MODE)
            fprintf(stderr, "(le pilote ne gère peut-être pas XDP natif : essayez -m generic)\n");
        if (tc_attached) {
            topts.flags = topts.prog_fd = topts.prog_id = 0;
            bpf_tc_detach(&hook, &topts);
            if (tc_created) bpf_tc_hook_destroy(&hook);
        }
        return 1;
    }
    printf("XDP '%s' attaché à %s (mode %s)%s%s, port %d. Ctrl-C pour détacher.\n",
           bpf_program__name(xdp_prog), ifname, mode,
           tc_prog ? " + TC egress " : "", tc_prog ? bpf_program__name(tc_prog) : "", port);
    fflush(stdout);

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGUSR1, on_usr1);

    int ncpu = libbpf_num_possible_cpus();
    int sfd = bpf_map__fd(stats_map);
    u64 cur[STAT_MAX], prev[STAT_MAX] = {0};
    int elapsed = 0;
    while (!stop && (duration == 0 || elapsed < duration)) {
        unsigned left = sleep(1);                    // interrompu par SIGUSR1 : left > 0
        read_stats(sfd, ncpu, cur);
        if (snap) {
            snap = 0;
            print_stats("SNAP", cur, NULL);
            if (left)
                continue;
        }
        elapsed++;
        char tag[16];
        snprintf(tag, sizeof(tag), "[%3ds]", elapsed);
        print_stats(tag, cur, prev);
        memcpy(prev, cur, sizeof(cur));
    }

    bpf_xdp_detach(ifindex, flags, NULL);
    if (tc_attached) {
        topts.flags = topts.prog_fd = topts.prog_id = 0;
        bpf_tc_detach(&hook, &topts);
        if (tc_created) {
            hook.attach_point = BPF_TC_INGRESS | BPF_TC_EGRESS;   // supprime le qdisc clsact
            bpf_tc_hook_destroy(&hook);
        }
    }
    read_stats(sfd, ncpu, cur);
    printf("détaché. totaux :");
    for (int i = 0; i < STAT_MAX; i++)
        printf(" %s=%llu", stat_names[i], (unsigned long long)cur[i]);
    printf("\n");
    bpf_object__close(obj);
    return 0;
}
