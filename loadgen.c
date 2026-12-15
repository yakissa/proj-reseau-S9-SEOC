// loadgen.c - générateur de charge UDP pour kvstore / Memcached.
// Requêtes GET en UDP, popularité des clés selon une loi de Zipf (paramètre 0,99 par défaut).
// Chaque thread utilise sa propre socket (port source différent) et garde
// "window" requêtes en vol (boucle fermée).
//
// usage: ./loadgen [-h hote] [-p port] [-t threads] [-w fenetre] [-d secondes]
//                  [-k nb_cles] [-v taille_valeur] [-z zipf] [-n (ne pas pré-remplir)]
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HIST_BUCKETS 10000     // pas de 10 us -> 100 ms

static const char *host = "127.0.0.1";
static int port = 11211, nthreads = 2, window = 16, duration = 5, nkeys = 10000, vsize = 32;
static double zipf_s = 0.99;
static int prefill = 1;
static double *cdf;
static volatile int stop;

struct stats {
    uint64_t sent, recv, hits, timeouts;
    uint64_t hist[HIST_BUCKETS + 1];
    double lat_sum_us;
} __attribute__((aligned(64)));

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

static uint64_t xorshift(uint64_t *s)
{
    uint64_t x = *s;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return *s = x;
}

static int zipf_draw(uint64_t *rng)
{
    double u = (xorshift(rng) >> 11) * (1.0 / 9007199254740992.0);
    int lo = 0, hi = nkeys - 1;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        if (cdf[mid] < u) lo = mid + 1; else hi = mid;
    }
    return lo;
}

// Clé et valeur déterministes : "bmc/fill" dans le loader eBPF utilise les mêmes.
static int make_key(char *buf, int i) { return sprintf(buf, "key_%08d", i); }
static void make_value(char *buf, int i, int n) { memset(buf, 'a' + (i % 26), n); }

static void prefill_server(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, host, &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
        perror("connect tcp (prefill)");
        exit(1);
    }
    char *msg = malloc(vsize + 512), key[64], *val = malloc(vsize);
    for (int i = 0; i < nkeys; i++) {
        int kl = make_key(key, i);
        make_value(val, i, vsize);
        int n = sprintf(msg, "set %s 0 0 %d noreply\r\n", key, vsize);
        memcpy(msg + n, val, vsize);
        memcpy(msg + n + vsize, "\r\n", 2);
        (void)kl;
        size_t tot = n + vsize + 2, off = 0;
        while (off < tot) {
            ssize_t w = send(fd, msg + off, tot - off, 0);
            if (w < 0) { perror("send"); exit(1); }
            off += w;
        }
    }
    // Barrière : un get synchrone garantit que tous les set ont été traités.
    send(fd, "get key_00000000\r\n", 18, 0);
    char tmp[4096];
    ssize_t r = recv(fd, tmp, sizeof(tmp), 0);
    (void)r;
    close(fd);
    free(msg); free(val);
}

static void *worker(void *arg)
{
    struct stats *st = arg;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, host, &a.sin_addr);
    connect(fd, (struct sockaddr *)&a, sizeof(a));
    struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint64_t rng = 0x9E3779B97F4A7C15ull ^ (uint64_t)(uintptr_t)st ^ now_ns();
    static __thread uint64_t sent_at[65536];
    static __thread uint8_t pending[65536];   // requêtes de la fenêtre courante sans réponse
    uint16_t next_id = 0;

    #define SEND_ONE() do {                                                     \
        char pkt[64]; char key[32];                                             \
        int kl = make_key(key, zipf_draw(&rng));                                \
        uint16_t id = next_id++;                                                \
        pkt[0] = id >> 8; pkt[1] = id; pkt[2] = pkt[3] = 0; pkt[4] = 0;         \
        pkt[5] = 1; pkt[6] = pkt[7] = 0;                                        \
        memcpy(pkt + 8, "get ", 4); memcpy(pkt + 12, key, kl);                  \
        memcpy(pkt + 12 + kl, "\r\n", 2);                                       \
        sent_at[id] = now_ns();                                                 \
        pending[id] = 1;                                                        \
        if (send(fd, pkt, 14 + kl, 0) >= 0) st->sent++;                         \
    } while (0)

    for (int i = 0; i < window; i++)
        SEND_ONE();

    char rbuf[2048];
    while (!stop) {
        ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);
        if (n < 8) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {   // perte : on relance la fenêtre
                st->timeouts++;
                memset(pending, 0, sizeof(pending));    // réponses tardives ignorées ensuite
                for (int i = 0; i < window; i++)
                    SEND_ONE();
            }
            continue;
        }
        uint16_t id = ((uint8_t)rbuf[0] << 8) | (uint8_t)rbuf[1];
        if (!pending[id])                      // réponse tardive ou en double : ni comptée ni remplacée
            continue;
        pending[id] = 0;
        double us = (now_ns() - sent_at[id]) / 1000.0;
        st->recv++;
        st->lat_sum_us += us;
        int b = (int)(us / 10);
        st->hist[b > HIST_BUCKETS ? HIST_BUCKETS : b]++;
        if (n >= 13 && memcmp(rbuf + 8, "VALUE", 5) == 0)
            st->hits++;
        SEND_ONE();
    }
    close(fd);
    return NULL;
}

int main(int argc, char **argv)
{
    int opt;
    while ((opt = getopt(argc, argv, "h:p:t:w:d:k:v:z:n")) != -1) {
        switch (opt) {
        case 'h': host = optarg; break;
        case 'p': port = atoi(optarg); break;
        case 't': nthreads = atoi(optarg); break;
        case 'w': window = atoi(optarg); break;
        case 'd': duration = atoi(optarg); break;
        case 'k': nkeys = atoi(optarg); break;
        case 'v': vsize = atoi(optarg); break;
        case 'z': zipf_s = atof(optarg); break;
        case 'n': prefill = 0; break;
        default:
            fprintf(stderr, "usage: %s [-h hote] [-p port] [-t threads] [-w fenetre] [-d s] "
                            "[-k cles] [-v taille] [-z zipf] [-n]\n", argv[0]);
            return 2;
        }
    }

    if (nthreads < 1 || window < 1 || window > 60000 || nkeys < 1) {
        fprintf(stderr, "paramètres invalides (threads>=1, 1<=fenêtre<=60000, clés>=1)\n");
        return 2;
    }
    cdf = malloc(nkeys * sizeof(double));
    double sum = 0;
    for (int i = 0; i < nkeys; i++)
        sum += 1.0 / pow(i + 1, zipf_s);
    double acc = 0;
    for (int i = 0; i < nkeys; i++) {
        acc += 1.0 / pow(i + 1, zipf_s) / sum;
        cdf[i] = acc;
    }

    if (prefill)
        prefill_server();

    struct stats *st = aligned_alloc(64, sizeof(struct stats) * nthreads);
    memset(st, 0, sizeof(struct stats) * nthreads);
    pthread_t *th = calloc(nthreads, sizeof(*th));
    for (int i = 0; i < nthreads; i++)
        pthread_create(&th[i], NULL, worker, &st[i]);

    uint64_t t0 = now_ns();
    sleep(duration);
    stop = 1;
    for (int i = 0; i < nthreads; i++)
        pthread_join(th[i], NULL);
    double secs = (now_ns() - t0) / 1e9;

    uint64_t recv = 0, hits = 0, sent = 0, tmo = 0, hist[HIST_BUCKETS + 1] = {0};
    double lat = 0;
    for (int i = 0; i < nthreads; i++) {
        recv += st[i].recv; hits += st[i].hits; sent += st[i].sent; tmo += st[i].timeouts;
        lat += st[i].lat_sum_us;
        for (int b = 0; b <= HIST_BUCKETS; b++)
            hist[b] += st[i].hist[b];
    }
    double p99 = 0;
    uint64_t cum = 0;
    for (int b = 0; b <= HIST_BUCKETS; b++) {
        cum += hist[b];
        if (cum >= recv * 0.99) { p99 = b * 10.0; break; }
    }
    printf("threads=%d fenetre=%d cles=%d zipf=%.2f valeur=%dB\n", nthreads, window, nkeys, zipf_s, vsize);
    printf("debit       : %.0f req/s\n", recv / secs);
    printf("reponses    : %llu / %llu envoyees (timeouts: %llu)\n",
           (unsigned long long)recv, (unsigned long long)sent, (unsigned long long)tmo);
    printf("taux de hit : %.1f %%\n", recv ? 100.0 * hits / recv : 0.0);
    printf("latence     : moy %.1f us, p99 ~%.0f us\n", recv ? lat / recv : 0.0, p99);
    return 0;
}
