// bmc.bpf.c - programme BMC complet (étapes 4, 5 et 6), un seul objet pour que les deux
// programmes partagent les maps "cache", "stats" et "cfg".
//
//   bmc_rx (XDP, ingress)  : GET UDP en cache -> réponse construite et renvoyée (XDP_TX)  [étape 4]
//                            set / delete TCP  -> invalidation de l'entrée, puis XDP_PASS   [étape 6]
//   bmc_tx (TC, egress)    : réponse UDP de kvstore à un GET -> copiée dans le cache        [étape 5]
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include "bmc_xdp.h"

#define HDRS_LEN (sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + 8)

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CACHE_ENTRIES);
    __type(key, u32);
    __type(value, struct cache_entry);
} cache SEC(".maps");

// Tampon per-CPU : on ne peut appeler aucun helper pendant qu'on tient un bpf_spin_lock,
// donc la réponse est lue/écrite ici, hors verrou, puis copiée sous verrou.
struct scratch {
    char d[MAX_DATA] __attribute__((aligned(8)));
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct scratch);
} scratch_map SEC(".maps");

static __always_inline u16 ip_checksum(struct iphdr *ip)
{
    u16 *p = (u16 *)ip;
    u32 sum = 0;
    ip->check = 0;
#pragma unroll
    for (int i = 0; i < 10; i++)
        sum += p[i];
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    return (u16)~sum;
}

/* ------------------------------------------------------------------ */
/* Étape 6 : invalidation sur set / delete (TCP)                       */
/* ------------------------------------------------------------------ */

// Invalide l'entrée de la clé qui commence à d[k] (jusqu'au premier espace ou \r, d[] contient
// n octets utiles) et ouvre une quarantaine : pendant CFG_QUARANTINE_MS, le TC egress ne remplit
// plus cette case. Cela couvre la course « GET UDP lu avant que kvstore applique le set, réponse
// émise après l'invalidation » : sans quarantaine, cette ancienne valeur serait remise dans le cache.
static __noinline void invalidate_key(const char *d, u32 k, u32 n)
{
    u32 hash = FNV_OFFSET, klen = 0;
    int found = 0;
    for (int i = 0; i <= MAX_KEY_LEN; i++) {
        u32 pos = k + i;
        if (pos >= n)
            return;                          // ligne coupée par la fin du segment : on ne sait pas
        u8 c = d[pos & (MAX_DATA - 1)];
        if (c == ' ' || c == '\r') {
            klen = i;
            found = 1;
            break;
        }
        hash ^= c;
        hash *= FNV_PRIME;
    }
    if (!found || klen == 0)
        return;
    stat_inc(STAT_SET_SEEN);

    u32 idx = hash & (CACHE_ENTRIES - 1);
    struct cache_entry *e = bpf_map_lookup_elem(&cache, &idx);
    if (!e)
        return;
    u32 qkey = CFG_QUARANTINE_MS;
    u32 *qms = bpf_map_lookup_elem(&cfg, &qkey);
    u64 until = 0;
    if (qms && *qms)
        until = bpf_ktime_get_ns() + (u64)*qms * 1000000ull;
    int done = 0;
    bpf_spin_lock(&e->lock);
    if (e->valid && e->hash == hash) {       // même hachage : même clé (ou collision FNV, sans gravité)
        e->valid = 0;
        done = 1;
    }
    if (until > e->block_until)
        e->block_until = until;              // même sans entrée valide : une réponse GET peut être en vol
    bpf_spin_unlock(&e->lock);
    if (done)
        stat_inc(STAT_INVAL);
}

// Si le paquet est un segment TCP vers le serveur, cherche dans le début de la charge utile
// une commande "set <clé> " ou "delete <clé>" au début de la charge utile et invalide l'entrée.
// Le paquet n'est jamais modifié : l'appelant renvoie XDP_PASS, kvstore traite la commande.
// Le début de la charge utile est copié dans le tampon per-CPU : le vérifieur n'a ainsi à suivre
// aucun pointeur de paquet à décalage variable.
// Limites : un set enchaîné après une autre commande dans le même segment (pipelining), ou une
// clé coupée entre deux segments TCP, n'est pas vu.
#define SCAN_BYTES 128           // octets de charge utile copiés
static __always_inline void invalidate_on_write(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP))
        return;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > end || ip->ihl != 5 || ip->protocol != IPPROTO_TCP)
        return;
    struct tcphdr *tcp = (void *)(ip + 1);
    if ((void *)(tcp + 1) > end)
        return;

    u32 zero = CFG_PORT;
    u32 *port = bpf_map_lookup_elem(&cfg, &zero);
    if (!port || tcp->dest != bpf_htons((u16)*port))
        return;

    // La charge utile commence après les options TCP (doff est en mots de 4 octets).
    u32 doff = tcp->doff * 4;
    if (doff < sizeof(*tcp) || doff > 60)
        return;
    u32 poff = sizeof(*eth) + sizeof(*ip) + doff;
    u32 total = (u32)((long)end - (long)data);
    if (total <= poff)
        return;
    u32 n = total - poff;
    if (n > SCAN_BYTES)
        n = SCAN_BYTES;
    if (n < 8)
        return;

    struct scratch *sc = bpf_map_lookup_elem(&scratch_map, &zero);
    if (!sc || bpf_xdp_load_bytes(ctx, poff, sc->d, n))
        return;
    const char *d = sc->d;

    // Seule une commande au tout début du segment est reconnue (pas de recherche plus loin :
    // une boucle de recherche fait exploser le temps de vérification du noyau).
    if (d[0] == 's' && d[1] == 'e' && d[2] == 't' && d[3] == ' ')
        invalidate_key(d, 4, n);
    else if (d[0] == 'd' && d[1] == 'e' && d[2] == 'l' && d[3] == 'e' &&
             d[4] == 't' && d[5] == 'e' && d[6] == ' ')
        invalidate_key(d, 7, n);
}

/* ------------------------------------------------------------------ */
/* Étape 4 : XDP, GET UDP servis depuis le cache                       */
/* ------------------------------------------------------------------ */

SEC("xdp")
int bmc_rx(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    u8 *mc, *key;

    if (!parse_get_request(data, end, &eth, &ip, &udp, &mc, &key)) {
        invalidate_on_write(ctx);      // TCP vers le serveur ? set / delete ?
        return XDP_PASS;
    }

    // --- Extraction de la clé : lecture jusqu'à "\r\n", un seul mot, hachage FNV-1a ---
    char kbuf[MAX_KEY_LEN] = {};
    u32 hash = FNV_OFFSET, klen = 0;
    int found_eol = 0;
    for (int i = 0; i <= MAX_KEY_LEN; i++) {
        if ((void *)(key + i + 2) > end)
            return XDP_PASS;
        u8 c = key[i];
        if (c == '\r') {
            if (key[i + 1] == '\n') {
                klen = i;
                found_eol = 1;
            }
            break;
        }
        if (c == ' ' || c == '\n' || i == MAX_KEY_LEN)   // plusieurs clés / format inattendu / trop longue
            break;
        kbuf[i] = c;
        hash ^= c;
        hash *= FNV_PRIME;
    }
    if (!found_eol || klen == 0)
        return XDP_PASS;
    stat_inc(STAT_GET_REQ);

    // --- Consultation du cache ---
    u32 idx = hash & (CACHE_ENTRIES - 1);
    struct cache_entry *e = bpf_map_lookup_elem(&cache, &idx);
    u32 zero = 0;
    struct scratch *sc = bpf_map_lookup_elem(&scratch_map, &zero);
    if (!e || !sc)
        return XDP_PASS;

    u32 len = 0;
    int match = 0;
    bpf_spin_lock(&e->lock);
    if (e->valid && e->hash == hash && e->klen == klen && e->len <= MAX_DATA) {
        match = 1;
        for (int i = 0; i < MAX_KEY_LEN; i++) {
            if (i >= klen)
                break;
            if (e->key[i] != kbuf[i]) {
                match = 0;
                break;
            }
        }
        if (match) {
            len = e->len;
            for (int i = 0; i < MAX_DATA / 8; i++) {
                if (i * 8 >= len)
                    break;
                ((u64 *)sc->d)[i] = ((u64 *)e->data)[i];
            }
        }
    }
    bpf_spin_unlock(&e->lock);

    if (!match || len == 0 || len > MAX_DATA) {
        stat_inc(STAT_MISS);
        return XDP_PASS;
    }

    // --- Mémorisation des champs de la requête avant réécriture ---
    u8 client_mac[ETH_ALEN], server_mac[ETH_ALEN];
    __builtin_memcpy(client_mac, eth->h_source, ETH_ALEN);
    __builtin_memcpy(server_mac, eth->h_dest, ETH_ALEN);
    u32 client_ip = ip->saddr, server_ip = ip->daddr;
    u16 client_port = udp->source, server_port = udp->dest;
    u8 id0 = mc[0], id1 = mc[1];

    // --- Nouvelle taille du paquet : Ethernet + IP + UDP + en-tête Memcached + réponse ---
    int old_len = (int)((long)end - (long)data);
    int new_len = (int)HDRS_LEN + (int)len;
    if (bpf_xdp_adjust_tail(ctx, new_len - old_len)) {   // pas de place : le serveur répondra
        stat_inc(STAT_TX_FAIL);
        return XDP_PASS;
    }

    data = (void *)(long)ctx->data;
    end = (void *)(long)ctx->data_end;
    eth = data;
    if ((void *)(eth + 1) > end)
        return XDP_DROP;
    ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > end)
        return XDP_DROP;
    udp = (void *)(ip + 1);
    if ((void *)(udp + 1) > end)
        return XDP_DROP;
    mc = (u8 *)(udp + 1);
    if ((void *)(mc + 8) > end)
        return XDP_DROP;

    // Ethernet : on inverse source et destination
    __builtin_memcpy(eth->h_dest, client_mac, ETH_ALEN);
    __builtin_memcpy(eth->h_source, server_mac, ETH_ALEN);

    // IP : adresses inversées, longueur, TTL, checksum recalculé
    ip->ihl = 5;
    ip->version = 4;
    ip->tos = 0;
    ip->tot_len = bpf_htons(20 + 8 + 8 + len);
    ip->id = 0;
    ip->frag_off = bpf_htons(0x4000);       // DF
    ip->ttl = 64;
    ip->protocol = IPPROTO_UDP;
    ip->saddr = server_ip;
    ip->daddr = client_ip;
    ip->check = ip_checksum(ip);

    // UDP : ports inversés, checksum à 0 (facultatif en IPv4)
    udp->source = server_port;
    udp->dest = client_port;
    udp->len = bpf_htons(8 + 8 + len);
    udp->check = 0;

    // En-tête Memcached : même identifiant, séquence 0, 1 datagramme, réservé 0
    mc[0] = id0; mc[1] = id1;
    mc[2] = 0;   mc[3] = 0;
    mc[4] = 0;   mc[5] = 1;
    mc[6] = 0;   mc[7] = 0;

    // Corps : "VALUE <clé> <flags> <taille>\r\n<données>\r\nEND\r\n"
    if (bpf_xdp_store_bytes(ctx, HDRS_LEN, sc->d, len)) {
        stat_inc(STAT_TX_FAIL);
        return XDP_DROP;                    // paquet déjà modifié : on ne peut plus le laisser passer
    }

    stat_inc(STAT_HIT);
    return XDP_TX;
}

/* ------------------------------------------------------------------ */
/* Étape 5 : TC egress, remplissage du cache par les réponses de kvstore */
/* ------------------------------------------------------------------ */

// Lit une suite de chiffres dans d[p..] (au plus 5), s'arrête sur 'stop'. Renvoie la valeur,
// ou -1 si la suite est vide, trop longue ou contient autre chose que des chiffres.
static __always_inline int read_number(const char *d, u32 *pos, u32 plen, char stop)
{
    int v = 0, n = 0;
    u32 p = *pos;
    for (int j = 0; j <= 5; j++) {
        if (p >= plen)
            return -1;
        u8 c = d[p & (MAX_DATA - 1)];
        if (c == stop) {
            *pos = p + 1;
            return n ? v : -1;
        }
        if (c < '0' || c > '9')
            return -1;
        v = v * 10 + (c - '0');
        n++;
        p++;
    }
    return -1;
}

SEC("tc")
int bmc_tx(struct __sk_buff *skb)
{
    // Seules nous intéressent les réponses UDP de kvstore : source = port du serveur.
    u32 total = skb->len;
    if (total < HDRS_LEN + 20 || total > HDRS_LEN + MAX_DATA)
        return TC_ACT_OK;
    u32 plen = total - HDRS_LEN;

    u8 h[HDRS_LEN];
    if (bpf_skb_load_bytes(skb, 0, h, HDRS_LEN))
        return TC_ACT_OK;
    if (h[12] != 0x08 || h[13] != 0x00 || h[14] != 0x45 || h[23] != IPPROTO_UDP)
        return TC_ACT_OK;
    u32 zero = 0;
    u32 *port = bpf_map_lookup_elem(&cfg, &zero);
    if (!port || (((u16)h[34] << 8) | h[35]) != (u16)*port)
        return TC_ACT_OK;
    // En-tête Memcached (octets 42..49) : id, séquence = 0, total = 1 datagramme, réservé
    if (h[44] != 0 || h[45] != 0 || h[46] != 0 || h[47] != 1)
        return TC_ACT_OK;

    struct scratch *sc = bpf_map_lookup_elem(&scratch_map, &zero);
    if (!sc)
        return TC_ACT_OK;
    if (bpf_skb_load_bytes(skb, HDRS_LEN, sc->d, plen))
        return TC_ACT_OK;
    const char *d = sc->d;

    // On ne garde que "VALUE <clé> <flags> <n>\r\n<n octets>\r\nEND\r\n" : un seul VALUE.
    if (d[0] != 'V' || d[1] != 'A' || d[2] != 'L' || d[3] != 'U' || d[4] != 'E' || d[5] != ' ')
        return TC_ACT_OK;

    u32 hash = FNV_OFFSET, klen = 0;
    int found = 0;
    for (int i = 0; i <= MAX_KEY_LEN; i++) {
        if (6 + i >= plen)
            return TC_ACT_OK;
        u8 c = d[(6 + i) & (MAX_DATA - 1)];
        if (c == ' ') {
            klen = i;
            found = 1;
            break;
        }
        if (c == '\r' || c == '\n')
            return TC_ACT_OK;
        hash ^= c;
        hash *= FNV_PRIME;
    }
    if (!found || klen == 0)
        return TC_ACT_OK;

    u32 p = 6 + klen + 1;
    if (read_number(d, &p, plen, ' ') < 0)            // flags
        return TC_ACT_OK;
    int bytes = read_number(d, &p, plen, '\r');       // taille de la donnée
    if (bytes < 0 || p >= plen || d[p & (MAX_DATA - 1)] != '\n')
        return TC_ACT_OK;
    p++;                                              // p = début de la donnée
    if (plen != p + (u32)bytes + 7)                   // donnée + "\r\nEND\r\n", rien d'autre
        return TC_ACT_OK;
    u32 t = p + bytes;
    if (d[t & (MAX_DATA - 1)] != '\r' || d[(t + 1) & (MAX_DATA - 1)] != '\n' ||
        d[(t + 2) & (MAX_DATA - 1)] != 'E' || d[(t + 3) & (MAX_DATA - 1)] != 'N' ||
        d[(t + 4) & (MAX_DATA - 1)] != 'D' || d[(t + 5) & (MAX_DATA - 1)] != '\r' ||
        d[(t + 6) & (MAX_DATA - 1)] != '\n')
        return TC_ACT_OK;

    u32 idx = hash & (CACHE_ENTRIES - 1);
    struct cache_entry *e = bpf_map_lookup_elem(&cache, &idx);
    if (!e)
        return TC_ACT_OK;

    u64 now = bpf_ktime_get_ns();
    int blocked = 0;
    bpf_spin_lock(&e->lock);
    if (now < e->block_until) {
        blocked = 1;                         // set/delete récent : cette réponse est peut-être périmée
    } else {
    e->hash = hash;
    e->klen = klen;
    e->len = plen;
    for (int i = 0; i < MAX_KEY_LEN; i++) {
        if (i >= klen)
            break;
        e->key[i] = d[(6 + i) & (MAX_DATA - 1)];
    }
    for (int i = 0; i < MAX_DATA / 8; i++) {
        if (i * 8 >= plen)
            break;
        ((u64 *)e->data)[i] = ((u64 *)sc->d)[i];
    }
    e->valid = 1;
    }
    bpf_spin_unlock(&e->lock);

    if (blocked)
        return TC_ACT_OK;
    stat_inc(STAT_FILL);
    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
