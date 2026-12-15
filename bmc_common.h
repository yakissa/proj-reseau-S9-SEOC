// bmc_common.h - définitions partagées entre les programmes eBPF et le code utilisateur.
#ifndef BMC_COMMON_H
#define BMC_COMMON_H

#ifdef __BPF__
typedef __u8  u8;
typedef __u16 u16;
typedef __u32 u32;
typedef __u64 u64;
#else
#include <stdint.h>
typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#endif

#define SERVER_PORT_DEFAULT 11211

// Indices de la map "cfg" (tableau de u32)
#define CFG_PORT          0          // port du serveur (ordre hôte)
#define CFG_QUARANTINE_MS 1          // durée pendant laquelle un set/delete interdit le remplissage TC
#define QUARANTINE_MS_DEFAULT 20

// Compteurs (map "stats", tableau per-CPU)
enum stat_idx {
    STAT_RX_TOTAL,      // paquets vus par le hook XDP
    STAT_UDP,           // IPv4/UDP
    STAT_UDP_PORT,      // IPv4/UDP à destination du port du serveur
    STAT_GET_REQ,       // ... dont une requête "get <clé>\r\n" mono-datagramme
    STAT_HIT,           // (étape 4) réponse servie depuis le noyau (XDP_TX)
    STAT_MISS,          // (étape 4) clé absente du cache -> XDP_PASS
    STAT_TX_FAIL,       // (étape 4) impossible de construire la réponse -> XDP_PASS
    STAT_FILL,          // (étape 5) entrée de cache écrite par le programme TC egress
    STAT_SET_SEEN,      // (étape 6) commande set/delete TCP reconnue par XDP
    STAT_INVAL,         // (étape 6) ... dont une entrée valide a été invalidée
    STAT_MAX
};

static const char *const stat_names[STAT_MAX] = {
    "rx_total", "udp", "udp_port_serveur", "get_requete", "hit_cache", "miss_cache", "tx_fail",
    "fill", "set_vu", "invalidations",
};

// Cache : table à correspondance directe, une entrée par case.
#define CACHE_BITS    15
#define CACHE_ENTRIES (1u << CACHE_BITS)
#define MAX_KEY_LEN   64            // clés plus longues : jamais mises en cache
#define MAX_DATA      512           // réponse complète "VALUE ...\r\n<données>\r\nEND\r\n"

struct cache_entry {
#ifdef __BPF__
    struct bpf_spin_lock lock;
#else
    u32 lock;                        // même taille que struct bpf_spin_lock
#endif
    u32 valid;
    u32 hash;                        // FNV-1a 32 bits de la clé
    u16 klen;
    u16 len;                         // taille utile de data
    u64 block_until;                 // ktime (ns) : pas de remplissage TC avant cet instant
    char key[MAX_KEY_LEN];
    char data[MAX_DATA] __attribute__((aligned(8)));   // réponse Memcached complète
};

// FNV-1a incrémental (identique à kvstore.c et à BMC)
#define FNV_OFFSET 2166136261u
#define FNV_PRIME  16777619u

#endif
