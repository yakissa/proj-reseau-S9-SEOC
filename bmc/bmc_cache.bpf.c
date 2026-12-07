// bmc_cache.bpf.c - Étape 4 : cache BMC au niveau XDP.
//
// Pour un GET UDP "get <clé>\r\n" mono-clé :
//   1. hachage FNV-1a de la clé (même fonction que kvstore) -> case de la table à correspondance directe ;
//   2. si la case contient la clé (hachage ET octets de la clé identiques) : on copie la réponse
//      Memcached complète, on réécrit le paquet en réponse (Ethernet, IP, UDP, en-tête Memcached)
//      et on le renvoie par la même carte avec XDP_TX ;
//   3. sinon XDP_PASS : la requête continue vers kvstore comme avant.
#include "bmc_xdp.h"

#define HDRS_LEN (sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + 8)

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CACHE_ENTRIES);
    __type(key, u32);
    __type(value, struct cache_entry);
} cache SEC(".maps");

// Tampon per-CPU : la réponse est copiée hors de l'entrée sous verrou, puis écrite dans le paquet
// (les appels de helpers sont interdits pendant qu'on tient un bpf_spin_lock).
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

SEC("xdp")
int bmc_rx(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    u8 *mc, *key;

    if (!parse_get_request(data, end, &eth, &ip, &udp, &mc, &key))
        return XDP_PASS;

    // --- Extraction de la clé : lecture jusqu'à "\r\n", un seul mot, hachage FNV-1a ---
    char kbuf[MAX_KEY_LEN] = {};
    u32 hash = FNV_OFFSET, klen = 0;
    int found_eol = 0;
#pragma unroll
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
        for (int i = 0; i < MAX_KEY_LEN; i++) {   // boucle bornée (acceptée par le vérifieur)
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

char LICENSE[] SEC("license") = "GPL";
