// bmc_pass.bpf.c - Étape 3 : filtre XDP qui reconnaît les GET UDP destinés au serveur,
// les compte dans une map, et les laisse passer (XDP_PASS).
#include "bmc_xdp.h"

SEC("xdp")
int xdp_pass_count(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth;
    struct iphdr *ip;
    struct udphdr *udp;
    u8 *mc, *key;

    if (parse_get_request(data, end, &eth, &ip, &udp, &mc, &key))
        stat_inc(STAT_GET_REQ);
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
