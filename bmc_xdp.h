// bmc_xdp.h - maps et helpers communs aux programmes XDP (étapes 3 et 4).
#ifndef BMC_XDP_H
#define BMC_XDP_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "bmc_common.h"

#define IP_MF      0x2000
#define IP_OFFMASK 0x1fff

// Compteurs per-CPU : pas besoin d'opération atomique.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, u32);
    __type(value, u64);
} stats SEC(".maps");

// Configuration écrite par le loader : cfg[0] = port du serveur (ordre hôte).
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} cfg SEC(".maps");

static __always_inline void stat_inc(u32 idx)
{
    u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v)
        (*v)++;
}

// Reconnaît une requête Memcached UDP : IPv4 sans options ni fragmentation, UDP vers le port
// du serveur, en-tête Memcached de 8 octets avec "1 datagramme", puis "get ".
// En cas de succès, renvoie 1 et remplit les pointeurs ; *key pointe sur le premier octet de la clé.
static __always_inline int parse_get_request(void *data, void *end, struct ethhdr **eth_o,
                                             struct iphdr **ip_o, struct udphdr **udp_o,
                                             u8 **mc_o, u8 **key_o)
{
    stat_inc(STAT_RX_TOTAL);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP))
        return 0;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > end || ip->ihl != 5 || ip->protocol != IPPROTO_UDP)
        return 0;
    if (ip->frag_off & bpf_htons(IP_MF | IP_OFFMASK))
        return 0;
    stat_inc(STAT_UDP);

    struct udphdr *udp = (void *)(ip + 1);
    if ((void *)(udp + 1) > end)
        return 0;
    u32 zero = 0;
    u32 *port = bpf_map_lookup_elem(&cfg, &zero);
    if (!port || udp->dest != bpf_htons((u16)*port))
        return 0;
    stat_inc(STAT_UDP_PORT);

    u8 *mc = (u8 *)(udp + 1);                // en-tête Memcached (8 octets)
    u8 *cmd = mc + 8;
    if (cmd + 4 > (u8 *)end)
        return 0;
    if (mc[4] != 0 || mc[5] != 1)            // une requête = un seul datagramme
        return 0;
    if (cmd[0] != 'g' || cmd[1] != 'e' || cmd[2] != 't' || cmd[3] != ' ')
        return 0;

    *eth_o = eth; *ip_o = ip; *udp_o = udp; *mc_o = mc; *key_o = cmd + 4;
    return 1;
}

#endif
