// bmc_test.c - tests des programmes XDP des étapes 3 et 4 avec BPF_PROG_TEST_RUN :
// on fabrique des paquets, on exécute le programme dans le noyau (sans interface réseau)
// et on vérifie le verdict, le paquet de sortie et les compteurs.
//
// usage: sudo ./bmc_test
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bmc_common.h"

#define PORT 11211
static const u8 CLIENT_MAC[6] = {0x02, 0xaa, 0xaa, 0xaa, 0xaa, 0x01};
static const u8 SERVER_MAC[6] = {0x02, 0xbb, 0xbb, 0xbb, 0xbb, 0x02};
#define CLIENT_IP 0x0a000002   // 10.0.0.2
#define SERVER_IP 0x0a000001   // 10.0.0.1
#define CLIENT_PORT 40000

static int failures, checks;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { failures++; \
    printf("    ECHEC (%s:%d) ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static u32 fnv1a(const char *k, size_t n)
{
    u32 h = FNV_OFFSET;
    for (size_t i = 0; i < n; i++) { h ^= (u8)k[i]; h *= FNV_PRIME; }
    return h;
}

static u16 csum16(const void *p, size_t n)       // somme de contrôle Internet
{
    const u16 *w = p;
    u32 s = 0;
    for (; n > 1; n -= 2) s += *w++;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (u16)~s;
}

struct pkt_opts {
    u16 eth_proto, dport;
    u8 ip_proto;
    u16 total_dgrams;
    int truncate;                // octets retirés en fin de paquet
};

// Construit une requête UDP Memcached : Ethernet | IP | UDP | en-tête Memcached | payload
static int build_pkt(u8 *buf, const char *payload, const struct pkt_opts *o)
{
    int plen = strlen(payload);
    int len = 14 + 20 + 8 + 8 + plen;
    memset(buf, 0, len);
    memcpy(buf, SERVER_MAC, 6);                 // destination = serveur
    memcpy(buf + 6, CLIENT_MAC, 6);             // source = client
    *(u16 *)(buf + 12) = htons(o->eth_proto ? o->eth_proto : 0x0800);
    u8 *ip = buf + 14;
    ip[0] = 0x45; ip[8] = 64;
    ip[9] = o->ip_proto ? o->ip_proto : 17;
    *(u16 *)(ip + 2) = htons(20 + 8 + 8 + plen);
    *(u32 *)(ip + 12) = htonl(CLIENT_IP);
    *(u32 *)(ip + 16) = htonl(SERVER_IP);
    *(u16 *)(ip + 10) = csum16(ip, 20);
    u8 *udp = ip + 20;
    *(u16 *)udp = htons(CLIENT_PORT);
    *(u16 *)(udp + 2) = htons(o->dport ? o->dport : PORT);
    *(u16 *)(udp + 4) = htons(8 + 8 + plen);
    u8 *mc = udp + 8;
    *(u16 *)mc = htons(0x1234);
    *(u16 *)(mc + 4) = htons(o->total_dgrams ? o->total_dgrams : 1);
    memcpy(mc + 8, payload, plen);
    return len - o->truncate;
}

struct env {
    struct bpf_object *obj;
    int prog_fd, tc_fd, stats_fd, cache_fd, cfg_fd, ncpu;
};

static int load(struct env *e, const char *path, int want_cache)
{
    e->obj = bpf_object__open_file(path, NULL);
    if (!e->obj || libbpf_get_error(e->obj) || bpf_object__load(e->obj)) {
        fprintf(stderr, "impossible de charger %s (root ? make bpf fait ?)\n", path);
        return -1;
    }
    struct bpf_program *xdp = bpf_object__find_program_by_name(e->obj, "bmc_rx");
    if (!xdp)
        xdp = bpf_object__next_program(e->obj, NULL);       // bmc_pass.bpf.o : xdp_pass_count
    e->prog_fd = bpf_program__fd(xdp);
    struct bpf_program *tc = bpf_object__find_program_by_name(e->obj, "bmc_tx");
    e->tc_fd = tc ? bpf_program__fd(tc) : -1;
    e->stats_fd = bpf_map__fd(bpf_object__find_map_by_name(e->obj, "stats"));
    int cfg_fd = bpf_map__fd(bpf_object__find_map_by_name(e->obj, "cfg"));
    e->cfg_fd = cfg_fd;
    e->cache_fd = want_cache ? bpf_map__fd(bpf_object__find_map_by_name(e->obj, "cache")) : -1;
    e->ncpu = libbpf_num_possible_cpus();
    u32 zero = 0, port = PORT;
    bpf_map_update_elem(cfg_fd, &zero, &port, 0);
    return 0;
}

static u64 stat_get(struct env *e, u32 idx)
{
    u64 *v = calloc(e->ncpu, sizeof(u64)), sum = 0;
    if (bpf_map_lookup_elem(e->stats_fd, &idx, v) == 0)
        for (int c = 0; c < e->ncpu; c++) sum += v[c];
    free(v);
    return sum;
}

static void cache_put(struct env *e, const char *key, const char *stored_key, u32 flags, const char *val)
{
    struct cache_entry c;
    memset(&c, 0, sizeof(c));
    int n = snprintf(c.data, MAX_DATA, "VALUE %s %u %zu\r\n", key, flags, strlen(val));
    memcpy(c.data + n, val, strlen(val));
    memcpy(c.data + n + strlen(val), "\r\nEND\r\n", 7);
    c.len = n + strlen(val) + 7;
    c.klen = strlen(stored_key);
    memcpy(c.key, stored_key, c.klen);
    c.hash = fnv1a(key, strlen(key));                        // la case dépend de la clé demandée
    c.valid = 1;
    u32 idx = c.hash & (CACHE_ENTRIES - 1);
    if (bpf_map_update_elem(e->cache_fd, &idx, &c, BPF_F_LOCK))
        perror("cache update");
}

struct result {
    u32 verdict;
    u8 out[2048];
    u32 out_len;
};

static int run_fd(int fd, const u8 *in, int len, struct result *r)
{
    LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = in, .data_size_in = len,
                .data_out = r->out, .data_size_out = sizeof(r->out), .repeat = 1);
    int err = bpf_prog_test_run_opts(fd, &opts);
    if (err) { perror("test_run"); return err; }
    r->verdict = opts.retval;
    r->out_len = opts.data_size_out;
    return 0;
}

static int run(struct env *e, const u8 *in, int len, struct result *r)
{
    return run_fd(e->prog_fd, in, len, r);
}

static void expect_pass(struct env *e, const char *name, const char *payload, struct pkt_opts o)
{
    u8 in[2048];
    struct result r;
    int len = build_pkt(in, payload, &o);
    run(e, in, len, &r);
    CHECK(r.verdict == XDP_PASS, "%s : verdict %u (attendu XDP_PASS)", name, r.verdict);
    CHECK(r.out_len == (u32)len && memcmp(r.out, in, len) == 0, "%s : paquet modifié alors que XDP_PASS", name);
    printf("  %-44s %s\n", name, r.verdict == XDP_PASS ? "ok" : "ECHEC");
}

/* ---------------- Étape 3 ---------------- */
static void test_step3(void)
{
    printf("== Étape 3 : filtre XDP (bmc_pass.bpf.o)\n");
    struct env e;
    if (load(&e, "bmc_pass.bpf.o", 0)) { failures++; return; }
    u8 in[2048];
    struct result r;
    struct pkt_opts o = {0};

    u64 g0 = stat_get(&e, STAT_GET_REQ), p0 = stat_get(&e, STAT_UDP_PORT), t0 = stat_get(&e, STAT_RX_TOTAL);
    int len = build_pkt(in, "get foo\r\n", &o);
    run(&e, in, len, &r);
    CHECK(r.verdict == XDP_PASS, "get UDP : verdict %u", r.verdict);
    CHECK(stat_get(&e, STAT_GET_REQ) == g0 + 1, "get_requete non incrémenté");
    CHECK(stat_get(&e, STAT_UDP_PORT) == p0 + 1, "udp_port non incrémenté");
    CHECK(stat_get(&e, STAT_RX_TOTAL) == t0 + 1, "rx_total non incrémenté");
    CHECK(r.out_len == (u32)len && !memcmp(r.out, in, len), "paquet modifié");
    printf("  %-44s ok\n", "GET UDP reconnu, compté, XDP_PASS");

    g0 = stat_get(&e, STAT_GET_REQ);
    len = build_pkt(in, "set foo 0 0 3\r\nbar\r\n", &o);
    run(&e, in, len, &r);
    CHECK(r.verdict == XDP_PASS && stat_get(&e, STAT_GET_REQ) == g0, "set : ne doit pas être compté");
    struct pkt_opts o2 = { .dport = 80 };
    len = build_pkt(in, "get foo\r\n", &o2);
    run(&e, in, len, &r);
    CHECK(r.verdict == XDP_PASS && stat_get(&e, STAT_GET_REQ) == g0, "autre port : ne doit pas être compté");
    struct pkt_opts o3 = { .ip_proto = 6 };
    len = build_pkt(in, "get foo\r\n", &o3);
    run(&e, in, len, &r);
    CHECK(r.verdict == XDP_PASS && stat_get(&e, STAT_GET_REQ) == g0, "TCP : ne doit pas être compté");
    printf("  %-44s ok\n", "set / autre port / TCP non comptés, XDP_PASS");
    bpf_object__close(e.obj);
}

/* ---------------- Étape 4 ---------------- */
static void check_reply(struct env *e, const char *name, const char *key, u32 flags, const char *val)
{
    u8 in[2048];
    struct result r;
    struct pkt_opts o = {0};
    char req[128], body[MAX_DATA + 64];
    snprintf(req, sizeof(req), "get %s\r\n", key);
    int body_len = snprintf(body, sizeof(body), "VALUE %s %u %zu\r\n%s\r\nEND\r\n", key, flags, strlen(val), val);
    int len = build_pkt(in, req, &o);
    u64 hit0 = stat_get(e, STAT_HIT);
    run(e, in, len, &r);

    CHECK(r.verdict == XDP_TX, "%s : verdict %u (attendu XDP_TX=%d)", name, r.verdict, XDP_TX);
    int exp_len = 14 + 20 + 8 + 8 + body_len;
    CHECK((int)r.out_len == exp_len, "%s : taille %u (attendu %d)", name, r.out_len, exp_len);
    if (r.verdict == XDP_TX && (int)r.out_len == exp_len) {
        u8 *ip = r.out + 14, *udp = ip + 20, *mc = udp + 8;
        CHECK(!memcmp(r.out, CLIENT_MAC, 6) && !memcmp(r.out + 6, SERVER_MAC, 6), "%s : MAC non inversées", name);
        CHECK(ntohs(*(u16 *)(r.out + 12)) == 0x0800, "%s : ethertype", name);
        CHECK(ip[0] == 0x45 && ip[9] == 17, "%s : en-tête IP", name);
        CHECK(ntohl(*(u32 *)(ip + 12)) == SERVER_IP && ntohl(*(u32 *)(ip + 16)) == CLIENT_IP, "%s : IP non inversées", name);
        CHECK(ntohs(*(u16 *)(ip + 2)) == 20 + 8 + 8 + body_len, "%s : IP tot_len", name);
        CHECK(csum16(ip, 20) == 0, "%s : checksum IP invalide", name);
        CHECK(ntohs(*(u16 *)udp) == PORT && ntohs(*(u16 *)(udp + 2)) == CLIENT_PORT, "%s : ports UDP", name);
        CHECK(ntohs(*(u16 *)(udp + 4)) == 8 + 8 + body_len, "%s : UDP len", name);
        CHECK(*(u16 *)(udp + 6) == 0, "%s : checksum UDP doit valoir 0", name);
        CHECK(ntohs(*(u16 *)mc) == 0x1234 && ntohs(*(u16 *)(mc + 2)) == 0 &&
              ntohs(*(u16 *)(mc + 4)) == 1 && ntohs(*(u16 *)(mc + 6)) == 0, "%s : en-tête Memcached", name);
        CHECK(!memcmp(mc + 8, body, body_len), "%s : corps de la réponse différent", name);
    }
    CHECK(stat_get(e, STAT_HIT) == hit0 + 1, "%s : hit_cache non incrémenté", name);
    printf("  %-44s %s\n", name, r.verdict == XDP_TX ? "ok" : "ECHEC");
}

static void test_step4(const char *obj)
{
    printf("== Étape 4 : cache XDP + XDP_TX (%s)\n", obj);
    struct env e;
    if (load(&e, obj, 1)) { failures++; return; }

    // Contrôle croisé du hachage avec kvstore.c : FNV-1a("foo") = 0xa9f37ed7
    CHECK(fnv1a("foo", 3) == 0xa9f37ed7u, "FNV-1a(foo) = %08x", fnv1a("foo", 3));

    char big[401];
    memset(big, 'Z', 400); big[400] = 0;
    cache_put(&e, "foo", "foo", 0, "bar");
    cache_put(&e, "flagged", "flagged", 4242, "v");
    cache_put(&e, "big", "big", 0, big);
    cache_put(&e, "fox_collision", "other_key", 0, "x");     // hachage identique, clé différente

    struct pkt_opts o = {0};
    check_reply(&e, "HIT : valeur courte (le paquet grandit)", "foo", 0, "bar");
    check_reply(&e, "HIT : flags conservés", "flagged", 4242, "v");
    check_reply(&e, "HIT : valeur de 400 octets", "big", 0, big);

    u64 miss0 = stat_get(&e, STAT_MISS);
    expect_pass(&e, "MISS : clé absente", "get absent\r\n", o);
    CHECK(stat_get(&e, STAT_MISS) == miss0 + 1, "miss_cache non incrémenté");
    miss0 = stat_get(&e, STAT_MISS);
    expect_pass(&e, "MISS : même case, clé différente", "get fox_collision\r\n", o);
    CHECK(stat_get(&e, STAT_MISS) == miss0 + 1, "collision : miss_cache non incrémenté");

    expect_pass(&e, "PASS : get à plusieurs clés", "get foo bar\r\n", o);
    expect_pass(&e, "PASS : requête sans \\r\\n final", "get foo", o);
    expect_pass(&e, "PASS : commande set", "set foo 0 0 3\r\nbar\r\n", o);
    expect_pass(&e, "PASS : clé de 65 octets (> MAX_KEY_LEN)",
                "get 01234567890123456789012345678901234567890123456789012345678901234\r\n", o);
    struct pkt_opts o_port = { .dport = 80 };
    expect_pass(&e, "PASS : autre port UDP", "get foo\r\n", o_port);
    struct pkt_opts o_tcp = { .ip_proto = 6 };
    expect_pass(&e, "PASS : protocole TCP", "get foo\r\n", o_tcp);
    struct pkt_opts o_arp = { .eth_proto = 0x0806 };
    expect_pass(&e, "PASS : ethertype ARP", "get foo\r\n", o_arp);
    struct pkt_opts o_multi = { .total_dgrams = 2 };
    expect_pass(&e, "PASS : requête multi-datagrammes", "get foo\r\n", o_multi);
    struct pkt_opts o_trunc = { .truncate = 4 };
    expect_pass(&e, "PASS : paquet tronqué", "get foo\r\n", o_trunc);

    // Le programme ne doit jamais renvoyer de réponse pour une entrée invalidée.
    struct cache_entry inv;
    memset(&inv, 0, sizeof(inv));
    u32 idx = fnv1a("foo", 3) & (CACHE_ENTRIES - 1);
    bpf_map_update_elem(e.cache_fd, &idx, &inv, BPF_F_LOCK);
    expect_pass(&e, "MISS : entrée invalidée (valid=0)", "get foo\r\n", o);

    CHECK(stat_get(&e, STAT_TX_FAIL) == 0, "tx_fail = %llu", (unsigned long long)stat_get(&e, STAT_TX_FAIL));
    bpf_object__close(e.obj);
}

/* ---------------- Étapes 5 et 6 ---------------- */

// Réponse de kvstore à un GET : serveur -> client, UDP depuis le port du serveur.
static int build_reply(u8 *buf, const char *body, int body_len, u16 sport, u8 ip_proto, u16 total_dgrams)
{
    int len = 14 + 20 + 8 + 8 + body_len;
    memset(buf, 0, len);
    memcpy(buf, CLIENT_MAC, 6);
    memcpy(buf + 6, SERVER_MAC, 6);
    *(u16 *)(buf + 12) = htons(0x0800);
    u8 *ip = buf + 14;
    ip[0] = 0x45; ip[8] = 64;
    ip[9] = ip_proto ? ip_proto : 17;
    *(u16 *)(ip + 2) = htons(20 + 8 + 8 + body_len);
    *(u32 *)(ip + 12) = htonl(SERVER_IP);
    *(u32 *)(ip + 16) = htonl(CLIENT_IP);
    *(u16 *)(ip + 10) = csum16(ip, 20);
    u8 *udp = ip + 20;
    *(u16 *)udp = htons(sport ? sport : PORT);
    *(u16 *)(udp + 2) = htons(CLIENT_PORT);
    *(u16 *)(udp + 4) = htons(8 + 8 + body_len);
    u8 *mc = udp + 8;
    *(u16 *)mc = htons(0x1234);
    *(u16 *)(mc + 4) = htons(total_dgrams ? total_dgrams : 1);
    memcpy(mc + 8, body, body_len);
    return len;
}

// Segment TCP client -> serveur. doff = longueur de l'en-tête TCP en mots de 4 octets (5 = sans options).
static int build_tcp(u8 *buf, const char *payload, int doff, u16 dport)
{
    int plen = strlen(payload), tcplen = doff * 4;
    int len = 14 + 20 + tcplen + plen;
    memset(buf, 0, len);
    memcpy(buf, SERVER_MAC, 6);
    memcpy(buf + 6, CLIENT_MAC, 6);
    *(u16 *)(buf + 12) = htons(0x0800);
    u8 *ip = buf + 14;
    ip[0] = 0x45; ip[8] = 64; ip[9] = 6;
    *(u16 *)(ip + 2) = htons(20 + tcplen + plen);
    *(u32 *)(ip + 12) = htonl(CLIENT_IP);
    *(u32 *)(ip + 16) = htonl(SERVER_IP);
    *(u16 *)(ip + 10) = csum16(ip, 20);
    u8 *tcp = ip + 20;
    *(u16 *)tcp = htons(CLIENT_PORT);
    *(u16 *)(tcp + 2) = htons(dport);
    tcp[12] = doff << 4;
    tcp[13] = 0x18;                              // PSH | ACK
    memset(tcp + 20, 1, tcplen - 20);            // options : NOP
    memcpy(tcp + tcplen, payload, plen);
    return len;
}

static void tc_reply(struct env *e, const char *body, u16 sport, u8 proto, u16 dgrams)
{
    u8 in[2048];
    struct result r;
    int len = build_reply(in, body, strlen(body), sport, proto, dgrams);
    run_fd(e->tc_fd, in, len, &r);
    CHECK(r.verdict == 0, "TC : verdict %u (attendu TC_ACT_OK)", r.verdict);
}

static void tc_fill(struct env *e, const char *key, u32 flags, const char *val)
{
    char body[1024];
    snprintf(body, sizeof(body), "VALUE %s %u %zu\r\n%s\r\nEND\r\n", key, flags, strlen(val), val);
    tc_reply(e, body, 0, 0, 0);
}

// Réponse que le TC ne doit PAS mettre en cache : compteur fill inchangé et GET suivant = miss.
static void tc_no_fill(struct env *e, const char *name, const char *key, const char *body,
                       u16 sport, u8 proto, u16 dgrams)
{
    u64 f0 = stat_get(e, STAT_FILL);
    tc_reply(e, body, sport, proto, dgrams);
    CHECK(stat_get(e, STAT_FILL) == f0, "%s : fill incrémenté à tort", name);
    char req[128];
    snprintf(req, sizeof(req), "get %s\r\n", key);
    struct pkt_opts o = {0};
    expect_pass(e, name, req, o);
}

static void test_step5(void)
{
    printf("== Étape 5 : TC egress, remplissage du cache (bmc.bpf.o)\n");
    struct env e;
    if (load(&e, "bmc.bpf.o", 1) || e.tc_fd < 0) { failures++; return; }

    u64 f0 = stat_get(&e, STAT_FILL);
    tc_fill(&e, "tcfoo", 9, "hello");
    CHECK(stat_get(&e, STAT_FILL) == f0 + 1, "fill non incrémenté");
    check_reply(&e, "FILL puis HIT : réponse de kvstore rejouée", "tcfoo", 9, "hello");
    tc_fill(&e, "tcfoo", 0, "world!!");
    check_reply(&e, "FILL : nouvelle valeur écrase l'ancienne", "tcfoo", 0, "world!!");
    char big[401];
    memset(big, 'Y', 400); big[400] = 0;
    tc_fill(&e, "tcbig", 3, big);
    check_reply(&e, "FILL : valeur de 400 octets", "tcbig", 3, big);

    char body[1024], v500[501];
    memset(v500, 'Z', 500); v500[500] = 0;
    u64 f1 = stat_get(&e, STAT_FILL);
    tc_reply(&e, "END\r\n", 0, 0, 0);
    CHECK(stat_get(&e, STAT_FILL) == f1, "réponse « END » (miss) mise en cache");
    printf("  %-44s ok\n", "IGNORE : réponse « END » (clé absente)");

    tc_no_fill(&e, "IGNORE : réponse à plusieurs VALUE", "tca",
               "VALUE tca 0 1\r\na\r\nVALUE tcb 0 1\r\nb\r\nEND\r\n", 0, 0, 0);
    tc_no_fill(&e, "IGNORE : taille annoncée fausse", "tcbad",
               "VALUE tcbad 0 5\r\nabcd\r\nEND\r\n", 0, 0, 0);
    tc_no_fill(&e, "IGNORE : sans END final", "tcnoend",
               "VALUE tcnoend 0 2\r\nab\r\n", 0, 0, 0);
    snprintf(body, sizeof(body), "VALUE tcport 0 2\r\nab\r\nEND\r\n");
    tc_no_fill(&e, "IGNORE : source = autre port que le serveur", "tcport", body, 80, 0, 0);
    snprintf(body, sizeof(body), "VALUE tctcp 0 2\r\nab\r\nEND\r\n");
    tc_no_fill(&e, "IGNORE : protocole TCP", "tctcp", body, 0, 6, 0);
    snprintf(body, sizeof(body), "VALUE tcmulti 0 2\r\nab\r\nEND\r\n");
    tc_no_fill(&e, "IGNORE : réponse multi-datagrammes", "tcmulti", body, 0, 0, 2);
    snprintf(body, sizeof(body), "VALUE tchuge 0 500\r\n%s\r\nEND\r\n", v500);
    tc_no_fill(&e, "IGNORE : réponse > 512 octets", "tchuge", body, 0, 0, 0);

    bpf_object__close(e.obj);
}

static void tcp_write(struct env *e, const char *name, const char *key, const char *payload,
                      int doff, u16 dport, int expect_inval)
{
    u8 in[2048];
    struct result r;
    int len = build_tcp(in, payload, doff, dport);
    u64 inv0 = stat_get(e, STAT_INVAL);
    run(e, in, len, &r);
    CHECK(r.verdict == XDP_PASS, "%s : verdict %u (kvstore doit recevoir la commande)", name, r.verdict);
    CHECK(r.out_len == (u32)len && !memcmp(r.out, in, len), "%s : paquet modifié", name);
    CHECK(stat_get(e, STAT_INVAL) == inv0 + (expect_inval ? 1 : 0), "%s : compteur d'invalidations", name);

    struct pkt_opts o = {0};
    char req[128];
    snprintf(req, sizeof(req), "get %s\r\n", key);
    if (expect_inval) {
        expect_pass(e, name, req, o);                      // entrée invalidée : miss
    } else {
        u8 g[2048];
        int gl = build_pkt(g, req, &o);
        run(e, g, gl, &r);
        CHECK(r.verdict == XDP_TX, "%s : l'entrée aurait dû rester en cache (verdict %u)", name, r.verdict);
        printf("  %-44s %s\n", name, r.verdict == XDP_TX ? "ok" : "ECHEC");
    }
}

static void test_step6(void)
{
    printf("== Étape 6 : invalidation des set / delete TCP (bmc.bpf.o)\n");
    struct env e;
    if (load(&e, "bmc.bpf.o", 1) || e.tc_fd < 0) { failures++; return; }

    tc_fill(&e, "invk", 0, "old");
    check_reply(&e, "avant invalidation : HIT", "invk", 0, "old");

    u64 s0 = stat_get(&e, STAT_SET_SEEN);
    tcp_write(&e, "set invalide l'entrée", "invk", "set invk 0 0 3\r\nnew\r\n", 5, PORT, 1);
    CHECK(stat_get(&e, STAT_SET_SEEN) == s0 + 1, "set_vu non incrémenté");

    tc_fill(&e, "invk", 0, "old");
    tcp_write(&e, "delete invalide l'entrée", "invk", "delete invk\r\n", 5, PORT, 1);
    tc_fill(&e, "invk", 0, "old");
    tcp_write(&e, "delete ... noreply", "invk", "delete invk noreply\r\n", 5, PORT, 1);
    tc_fill(&e, "invk", 0, "old");
    tcp_write(&e, "set ... noreply", "invk", "set invk 0 0 3 noreply\r\nnew\r\n", 5, PORT, 1);
    tc_fill(&e, "invk", 0, "old");
    tcp_write(&e, "set avec options TCP (en-tête de 32 o)", "invk", "set invk 0 0 3\r\nnew\r\n", 8, PORT, 1);

    tc_fill(&e, "invk", 0, "old");
    tcp_write(&e, "set d'une autre clé : entrée conservée", "invk", "set autre 0 0 1\r\nx\r\n", 5, PORT, 0);
    tcp_write(&e, "autre port TCP : entrée conservée", "invk", "set invk 0 0 3\r\nnew\r\n", 5, 80, 0);
    tcp_write(&e, "get en TCP : entrée conservée", "invk", "get invk\r\n", 5, PORT, 0);
    tcp_write(&e, "segment sans charge utile : conservée", "invk", "", 5, PORT, 0);

    // --- clé de 64 octets (MAX_KEY_LEN) : servie par le XDP comme les autres ---
    char k64[MAX_KEY_LEN + 1];
    memset(k64, 'k', MAX_KEY_LEN); k64[MAX_KEY_LEN] = 0;
    tc_fill(&e, k64, 1, "v64");
    check_reply(&e, "clé de 64 octets : FILL puis HIT", k64, 1, "v64");

    // --- quarantaine : après un set, le TC ne doit pas remplir la case ---
    u32 qidx = CFG_QUARANTINE_MS, qms = 60000;
    bpf_map_update_elem(e.cfg_fd, &qidx, &qms, 0);
    tc_fill(&e, "quark", 0, "old");
    tcp_write(&e, "quarantaine : set invalide", "quark", "set quark 0 0 3\r\nnew\r\n", 5, PORT, 1);
    u64 f0 = stat_get(&e, STAT_FILL);
    tc_fill(&e, "quark", 0, "old");                      // réponse GET tardive, périmée
    CHECK(stat_get(&e, STAT_FILL) == f0, "quarantaine : fill accepté pendant la quarantaine");
    {
        struct pkt_opts o = {0};
        expect_pass(&e, "quarantaine : valeur périmée absente du cache", "get quark\r\n", o);
    }
    qms = 0;                                             // quarantaine finie : le remplissage reprend
    bpf_map_update_elem(e.cfg_fd, &qidx, &qms, 0);
    {   // block_until est encore dans le futur : on le remet à 0 via une mise à jour de l'entrée
        struct cache_entry z; memset(&z, 0, sizeof z);
        u32 idx = fnv1a("quark", 5) & (CACHE_ENTRIES - 1);
        bpf_map_update_elem(e.cache_fd, &idx, &z, BPF_F_LOCK);
    }
    tc_fill(&e, "quark", 0, "fresh");
    check_reply(&e, "quarantaine levée : FILL puis HIT", "quark", 0, "fresh");

    CHECK(stat_get(&e, STAT_TX_FAIL) == 0, "tx_fail non nul");
    bpf_object__close(e.obj);
}

int main(void)
{
    libbpf_set_print(NULL);
    test_step3();
    test_step4("bmc_cache.bpf.o");
    test_step4("bmc.bpf.o");                         // le programme final ne doit rien casser
    test_step5();
    test_step6();
    printf("\n%d vérifications, %d échec(s)\n", checks, failures);
    return failures ? 1 : 0;
}
