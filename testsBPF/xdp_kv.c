#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define KV_PORT    11211
#define MC_HDR_LEN 8          /* en-tête Memcached UDP */

#define CACHE_SIZE 1024
#define MAX_KEY 250
#define MAX_VALUE 1000

char LICENSE[] SEC("license") = "Dual BSD/GPL";

enum { STAT_UDP_KV = 0, STAT_GET = 1 };

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static __always_inline void inc(__u32 key)
{
    __u64 *c = bpf_map_lookup_elem(&stats, &key);
    if (c)
        (*c)++;
}

struct cache_entry {
    __u32 valid;
    __u32 key_len;
    __u32 value_len;
    char key[MAX_KEY];
    char value[MAX_VALUE];
};

struct {                                    //Map clé-valeur
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CACHE_SIZE);
    __type(key, __u32);
    __type(value, struct cache_entry);
} cache SEC(".maps");

SEC("xdp")
int xdp_kv_filter(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;
    if (ip->protocol != IPPROTO_UDP)
        return XDP_PASS;

    struct udphdr *udp = (void *)ip + ip->ihl * 4;
    if ((void *)(udp + 1) > data_end)
        return XDP_PASS;
    if (udp->dest != bpf_htons(KV_PORT))
        return XDP_PASS;

    inc(STAT_UDP_KV);

    /* payload : 8 octets d'en-tête Memcached, puis la commande */
    char *cmd = (char *)(udp + 1) + MC_HDR_LEN;
    if ((void *)(cmd + 4) > data_end)
        return XDP_PASS;

    if (cmd[0] == 'g' && cmd[1] == 'e' && cmd[2] == 't' && cmd[3] == ' ')
        inc(STAT_GET);

    return XDP_PASS;             /* le serveur répond normalement */
}

//Conversion d'un nombre en tableau de caractères
static __always_inline __u32 uint_to_str(__u32 n, char out[11])
{
    __u32 digits = 1;
    __u32 tmp = n;

    for (int i = 0; i < 9; i++) {   //Décompte du nombre de chiffres
        if (tmp < 10)
            break;
        tmp /= 10;
        digits++;
    }
    tmp = n;

    for (int i = 0; i < 10; i++) {  //Transformation du nombre en tableau de caractères
        if (i >= digits)
            break;
        out[digits - 1 - i] = '0' + (tmp % 10);
        tmp /= 10;
    }

    out[digits] = '\0';
    return digits;
}

//Construction du payload réponse | FLAG considérés comme nul pour l'instant
static __always_inline int build_response(             
    struct xdp_md *ctx,
    const char *key,
    __u32 key_len,
    const char *value,
    __u32 value_len
){              

    if (key_len > MAX_KEY || value_len > MAX_VALUE)
        return XDP_PASS;

    __u32 udp_len = sizeof(struct udphdr) + MC_HDR_LEN + payload_len;
    __u32 ip_len = ip->ihl * 4 + udp_len;
    if (ip_len > 65535 || udp_len > 65535)
        return XDP_DROP;

    //Récupération des pointeurs
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end || ip->ihl < 5) 
        return XDP_PASS;

    if ((char *)ip + ip->ihl * 4 > (char *)data_end)
        return XDP_PASS;
    struct udphdr *udp = (void *)ip + ip->ihl * 4;
    if ((void *)(udp + 1) > data_end)
        return XDP_PASS;

    char str_len[11];
    __u32 size_value_len = uint_to_str(value_len, str_len);

    if (bpf_ntohs(udp->len) < sizeof(struct udphdr) + MC_HDR_LEN)
        return XDP_PASS;
    //payload_len = VALUE + key + flag + size_value_len + \r\n + value + \r\nEND\r\n
    __u32 payload_len = 6 + key_len + 3 + size_value_len + 2 + value_len + 7;
    __u32 old_payload_len = bpf_ntohs(udp->len) - sizeof(struct udphdr) - 8;
    if (old_payload_len > 65319)
        return XDP_PASS;
    int delta = (int)payload_len - (int)old_payload_len;

    if (bpf_xdp_adjust_tail(ctx, delta)<0) {        //redimmensionnement du paquet
        return XDP_PASS
    }

    //Recalcul des pointeurs
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;

    eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;

    ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) 
        return XDP_DROP;

    udp = (void *)ip + ip->ihl * 4;
    if ((void *)(udp + 1) > data_end)
        return XDP_DROP;
    
    //Ecriture du payload
    char *curseur = (char *)(udp+1) + MC_HDR_LEN;
    const char prefix1[] = "VALUE ";
    for (int i=0; i<6; i++){
        if (curseur + 1 > (char *)data_end)
            return XDP_DROP;
        *curseur = prefix1[i];
        curseur++;
    }

    for (int i=0; i<key_len; i++){
        if (curseur + 1 > (char *)data_end)
            return XDP_DROP;
        *curseur = key[i];
        curseur++;
    }

    if (curseur + 3 > (char *)data_end)
        return XDP_DROP;
    *curseur++ = ' ';
    *curseur++ = '0';
    *curseur++ = ' ';

    for (int i=0; i<size_value_len; i++){
        if (curseur + 1 > (char *)data_end)
            return XDP_DROP;
        *curseur = str_len[i];
        curseur++;
    }

    const char prefix2[] = "\r\n";
    for (int i=0; i<2; i++){
        if (curseur + 1 > (char *)data_end)
            return XDP_DROP;
        *curseur = prefix2[i];
        curseur++;
    }

    for (int i=0; i<value_len; i++){
        if (curseur + 1 > (char *)data_end)
            return XDP_DROP;
        *curseur = value[i];
        curseur++;
    }

    const char prefix3[] = "\r\nEND\r\n";
    for (int i=0; i<7; i++){
            if (curseur + 1 > (char *)data_end)
                return XDP_DROP;
            *curseur = prefix3[i];
            curseur++;
    }

    if (curseur !=  (char *)data_end){
        return XDP_DROP;
    }

    //Actualisation des longueurs de paquets dans les en-têtes IP et UDP
    ip->tot_len = bpf_htons((__u16)ip_len);
    udp->len = bpf_htons((__u16)udp_len);

    //Calcul des checksum IPV4
    __u32 ip_check = 0;
    __u8 *ip_cursor = (void *)ip;

    if ((void *)(ip + 1) > data_end || ip->ihl < 5){
        return XDP_DROP;
    }

    if (ip_cursor + ip->ihl * 4 > (void *)data_end){
        return XDP_DROP;
    }

    ip->check = 0;
    for (int i=0; i<ip->ihl * 2; i++){

        if (ip_cursor + 2 > (void *)data_end){
            return XDP_DROP;
        }

        __u16 mot1 = ip_cursor[0];
        __u16 mot2 = ip_cursor[1];
        ip_check += (mot1 << 8) | mot2;
        ip_cursor += 2;
    }

    while (ip_check >> 16){
        ip_check = (ip_check & 0xFFFF) + (ip_check >> 16);
    }
    ip->check = bpf_htons((__u16)~ip_check);

    udp->check = 0;

    return XDP_TX;
}