/*
 * PQCanary Linux Kernel TC eBPF TLS 1.3 Post-Quantum Handshake Sensor
 *
 * Parses live Ethernet (including 802.1Q/802.1AD VLAN) -> IPv4 / IPv6 -> TCP ->
 * TLS Record (0x16 Handshake, version 0x03xx) -> ClientHello (0x01) / ServerHello (0x02)
 * packets directly in the Linux kernel TC datapath using bpf_skb_load_bytes().
 *
 * Verifier-Proof Branchless Flat Two-Stage Architecture (Linux 5.8+ .. 6.x):
 *   - Zero nested loops and ZERO internal state-splitting branches inside loops:
 *     mask-based branchless arithmetic (eq_mask / ge_mask) eliminates exponential
 *     BPF verifier path explosion (-E2BIG) while preserving exact RFC 8446 parsing.
 *   - Stage 1 walks up to 20 TLS extensions linearly to capture supported_groups
 *     (0x000A) and key_share (0x0033, including 2-byte HelloRetryRequest) offsets.
 *   - Stage 2A inspects key_share (up to 4 ClientHello shares or ServerHello/HRR),
 *     skipping Chrome/BoringSSL GREASE (0x?A?A) branchlessly.
 *   - Stage 2B inspects supported_groups (up to 16 entries) if key_share did not
 *     already confirm a PQC group.
 *   - Handles linear and non-linear/paged/GSO/GRO sk_buff packets and MSS-fragmented
 *     1,216+ byte ML-KEM key shares on TCP segment 1.
 *
 * Detects IANA Post-Quantum & Hybrid NamedGroup / KeyShare wire IDs:
 *   0x11EC = X25519MLKEM768   (IETF draft-ietf-tls-ecdhe-mlkem / FIPS 203)
 *   0x11EB = SecP256r1MLKEM768
 *   0x11ED = SecP384r1MLKEM1024
 *   0x11EE = curveSM2MLKEM768
 *   0x6399 = X25519Kyber768Draft00
 *   0x639A = SecP256r1Kyber768Draft00
 *   0x023A = Kyber768Draft
 *   0x0200 = MLKEM512, 0x0201 = MLKEM768, 0x0202 = MLKEM1024
 *
 * Build (requires clang + Linux 5.8+ UAPI headers; use `make -C agents/ebpf-tls` on multiarch Debian/Ubuntu):
 *   clang -O2 -g -target bpf -Wall -Wextra -Werror -idirafter /usr/include/$(uname -m)-linux-gnu -c pqcanary_ebpf_tls.c -o pqcanary_ebpf_tls.o
 * Attach (both egress & ingress to observe ClientHello + ServerHello/HRR on one host):
 *   tc qdisc add dev eth0 clsact
 *   tc filter add dev eth0 egress bpf da obj pqcanary_ebpf_tls.o sec classifier
 *   tc filter add dev eth0 ingress bpf da obj pqcanary_ebpf_tls.o sec classifier
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>

#ifndef SEC
#define SEC(NAME) __attribute__((section(NAME), used))
#endif

#define PQCANARY_INLINE static inline __attribute__((always_inline))

#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif
#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif

/* Minimal BPF helper declarations (zero external libbpf header dependency) */
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static long (*bpf_skb_load_bytes)(const void *skb, __u32 offset, void *to, __u32 len) = (void *)26;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;

#define __uint(name, val) int (*name)[val]

struct pqcanary_tls_event {
    __u64 ktime_ns;
    __u8  ip_version;       /* 4 or 6 */
    __u8  handshake_type;   /* 1 = ClientHello, 2 = ServerHello, 3 = HelloRetryRequest */
    __u8  pqc_hybrid_seen;  /* 1 if IANA PQC/Hybrid NamedGroup observed */
    __u8  reserved;         /* bit 0: 1 if RFC 8446 §4.1.3 HelloRetryRequest */
    __u16 src_port;
    __u16 dst_port;
    __u16 detected_group;   /* First PQC group ID (or first non-GREASE classical group ID) */
    __u16 pad;
    __u8  src_addr[16];     /* IPv4 in bytes [0..4], IPv6 in [0..16] */
    __u8  dst_addr[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); /* 1 MiB lock-free kernel ringbuf */
} pqcanary_tls_events SEC(".maps");

PQCANARY_INLINE __u16 read_be16(const __u8 *p) {
    return ((__u16)p[0] << 8) | (__u16)p[1];
}

PQCANARY_INLINE __u32 read_be32(const __u8 *p) {
    return ((__u32)p[0] << 24) | ((__u32)p[1] << 16) | ((__u32)p[2] << 8) | (__u32)p[3];
}

/* Branchless equality mask: 0xFFFFFFFF if a == b, 0x00000000 otherwise.
 * Dual compiler barriers prevent LLVM from recognizing (d | -d) >> 31 as (d != 0)
 * and re-materializing conditional jumps that explode BPF verifier state. */
PQCANARY_INLINE __u32 eq_mask(__u32 a, __u32 b) {
    __u32 d = a ^ b;
    __u32 neg = 0U - d;
    asm volatile("" : "+r"(d), "+r"(neg));
    __u32 or_v = d | neg;
    asm volatile("" : "+r"(or_v));
    __u32 nz = or_v >> 31;
    asm volatile("" : "+r"(nz));
    return nz - 1U;
}

/* Branchless >= mask for values < 2^31: 0xFFFFFFFF if a >= b, 0 otherwise. */
PQCANARY_INLINE __u32 ge_mask(__u32 a, __u32 b) {
    __u32 diff = a - b;
    asm volatile("" : "+r"(diff));
    __u32 sign = diff >> 31;
    asm volatile("" : "+r"(sign));
    return sign - 1U;
}

PQCANARY_INLINE __u32 grease_group_mask(__u32 g) {
    return eq_mask(g & 0x0F0FU, 0x0A0AU) & eq_mask(g >> 8, g & 0xFFU);
}

PQCANARY_INLINE __u32 pqc_group_mask(__u32 g) {
    return eq_mask(g, 0x11ECU) | /* X25519MLKEM768 */
           eq_mask(g, 0x11EBU) | /* SecP256r1MLKEM768 */
           eq_mask(g, 0x11EDU) | /* SecP384r1MLKEM1024 */
           eq_mask(g, 0x11EEU) | /* curveSM2MLKEM768 */
           eq_mask(g, 0x6399U) | /* X25519Kyber768Draft00 */
           eq_mask(g, 0x639AU) | /* SecP256r1Kyber768Draft00 */
           eq_mask(g, 0x023AU) | /* Kyber768Draft */
           eq_mask(g, 0x0200U) | /* MLKEM512 */
           eq_mask(g, 0x0201U) | /* MLKEM768 */
           eq_mask(g, 0x0202U);  /* MLKEM1024 */
}

/* Branchless RFC 8446 §4.1.3 HelloRetryRequest sentinel random matcher (zero .rodata relocations). */
PQCANARY_INLINE __u32 hrr_random_mask(const __u8 *r) {
    __u32 diff = (read_be32(r + 0)  ^ 0xCF21AD74U) |
                 (read_be32(r + 4)  ^ 0xE59A6111U) |
                 (read_be32(r + 8)  ^ 0xBE1D8C02U) |
                 (read_be32(r + 12) ^ 0x1E65B891U) |
                 (read_be32(r + 16) ^ 0xC2A21116U) |
                 (read_be32(r + 20) ^ 0x7ABB8C5EU) |
                 (read_be32(r + 24) ^ 0x079E09E2U) |
                 (read_be32(r + 28) ^ 0xC8A8339CU);
    return eq_mask(diff, 0U);
}

PQCANARY_INLINE void record_group_branchless(__u32 grp, __u32 *observed_group, __u32 *pqc_seen) {
    __u32 not_grease = ~grease_group_mask(grp);
    __u32 is_pqc = pqc_group_mask(grp) & not_grease;
    __u32 take_first = not_grease & eq_mask(*observed_group, 0U);
    __u32 take_pqc = is_pqc & eq_mask(*pqc_seen, 0U);
    __u32 take_grp = take_first | take_pqc;
    asm volatile("" : "+r"(take_grp));
    *observed_group = (*observed_group & ~take_grp) | (grp & take_grp);
    *pqc_seen |= (is_pqc & 1U);
}

SEC("classifier")
int pqcanary_tc_tls_inspect(struct __sk_buff *skb) {
    __u8 eth_buf[14];
    if (bpf_skb_load_bytes(skb, 0, eth_buf, sizeof(eth_buf)) < 0) {
        return TC_ACT_OK;
    }

    __u16 eth_proto = read_be16(eth_buf + 12);
    __u32 l3_off = 14;

    /* Unwrap up to 2 stacked 802.1Q / 802.1AD VLAN tags */
    if (eth_proto == ETH_P_8021Q || eth_proto == ETH_P_8021AD) {
        __u8 vlan_buf[4];
        if (bpf_skb_load_bytes(skb, l3_off, vlan_buf, sizeof(vlan_buf)) < 0) {
            return TC_ACT_OK;
        }
        eth_proto = read_be16(vlan_buf + 2);
        l3_off += 4;
        if (eth_proto == ETH_P_8021Q || eth_proto == ETH_P_8021AD) {
            if (bpf_skb_load_bytes(skb, l3_off, vlan_buf, sizeof(vlan_buf)) < 0) {
                return TC_ACT_OK;
            }
            eth_proto = read_be16(vlan_buf + 2);
            l3_off += 4;
        }
    }

    __u8 ip_version = 0;
    __u8 src_addr[16] = {0};
    __u8 dst_addr[16] = {0};
    __u32 l4_off = 0;

    if (eth_proto == ETH_P_IP) {
        __u8 ip_buf[20];
        if (bpf_skb_load_bytes(skb, l3_off, ip_buf, sizeof(ip_buf)) < 0) {
            return TC_ACT_OK;
        }
        if ((ip_buf[0] >> 4) != 4 || ip_buf[9] != IPPROTO_TCP) {
            return TC_ACT_OK;
        }
        /* Ignore non-initial IPv4 fragments (no TCP header at l4_off) */
        if ((read_be16(ip_buf + 6) & 0x1FFFU) != 0U) {
            return TC_ACT_OK;
        }
        __u32 ip_hdr_len = (__u32)(ip_buf[0] & 0x0F) * 4;
        if (ip_hdr_len < 20 || ip_hdr_len > 60) {
            return TC_ACT_OK;
        }
        ip_version = 4;
        __builtin_memcpy(src_addr, ip_buf + 12, 4);
        __builtin_memcpy(dst_addr, ip_buf + 16, 4);
        l4_off = l3_off + ip_hdr_len;
    } else if (eth_proto == ETH_P_IPV6) {
        __u8 ip6_buf[40];
        if (bpf_skb_load_bytes(skb, l3_off, ip6_buf, sizeof(ip6_buf)) < 0) {
            return TC_ACT_OK;
        }
        if ((ip6_buf[0] >> 4) != 6) {
            return TC_ACT_OK;
        }
        __u8 next_hdr = ip6_buf[6];
        l4_off = l3_off + 40;
        /* Walk up to 2 IPv6 extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, DestOpts=60) */
        if (next_hdr != IPPROTO_TCP) {
            #pragma clang loop unroll(full)
            for (int eh = 0; eh < 2; eh++) {
                if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) {
                    __u8 ext6[2];
                    if (bpf_skb_load_bytes(skb, l4_off, ext6, 2) < 0) {
                        return TC_ACT_OK;
                    }
                    next_hdr = ext6[0];
                    l4_off += ((__u32)ext6[1] + 1U) * 8U;
                } else if (next_hdr == 44) {
                    __u8 frag6[4];
                    if (bpf_skb_load_bytes(skb, l4_off, frag6, 4) < 0) {
                        return TC_ACT_OK;
                    }
                    if ((read_be16(frag6 + 2) & 0xFFF8U) != 0U) {
                        return TC_ACT_OK;
                    }
                    next_hdr = frag6[0];
                    l4_off += 8U;
                }
            }
            if (next_hdr != IPPROTO_TCP) {
                return TC_ACT_OK;
            }
        }
        ip_version = 6;
        __builtin_memcpy(src_addr, ip6_buf + 8, 16);
        __builtin_memcpy(dst_addr, ip6_buf + 24, 16);
    } else {
        return TC_ACT_OK;
    }

    __u8 tcp_buf[20];
    if (bpf_skb_load_bytes(skb, l4_off, tcp_buf, sizeof(tcp_buf)) < 0) {
        return TC_ACT_OK;
    }
    __u32 tcp_hdr_len = (__u32)(tcp_buf[12] >> 4) * 4;
    if (tcp_hdr_len < 20 || tcp_hdr_len > 60) {
        return TC_ACT_OK;
    }
    __u16 src_port = read_be16(tcp_buf + 0);
    __u16 dst_port = read_be16(tcp_buf + 2);

    __u32 tls_off = l4_off + tcp_hdr_len;

    /* TLS Record Header (5) + Handshake Header (4) + Legacy Version (2) + Random (32) + SessionID Len (1) = 44 bytes */
    __u8 tls_hdr[44];
    if (bpf_skb_load_bytes(skb, tls_off, tls_hdr, sizeof(tls_hdr)) < 0) {
        return TC_ACT_OK;
    }
    if (tls_hdr[0] != 0x16 || tls_hdr[1] != 0x03) {
        return TC_ACT_OK;
    }
    __u8 hs_type = tls_hdr[5];
    if (hs_type != 0x01 && hs_type != 0x02) {
        return TC_ACT_OK;
    }

    __u32 rec_len = (__u32)read_be16(tls_hdr + 3);
    if (rec_len > 8192) {
        rec_len = 8192;
    }
    __u32 hs_len = ((__u32)tls_hdr[6] << 16) | ((__u32)tls_hdr[7] << 8) | (__u32)tls_hdr[8];
    if (hs_len > 8192) {
        hs_len = 8192;
    }
    __u32 rec_end = tls_off + 5U + rec_len;
    __u32 hs_end = tls_off + 9U + hs_len;
    if (hs_end > rec_end) {
        hs_end = rec_end;
    }

    __u8 sess_len = tls_hdr[43];
    if (sess_len > 32) {
        return TC_ACT_OK;
    }
    __u32 cur = tls_off + 44 + (__u32)sess_len;

    if (hs_type == 0x01) {
        __u8 len2[2];
        if (bpf_skb_load_bytes(skb, cur, len2, 2) < 0) {
            return TC_ACT_OK;
        }
        __u32 cs_len = (__u32)read_be16(len2);
        if (cs_len > 1024) {
            return TC_ACT_OK;
        }
        cur += 2 + cs_len;

        __u8 comp_len = 0;
        if (bpf_skb_load_bytes(skb, cur, &comp_len, 1) < 0) {
            return TC_ACT_OK;
        }
        if (comp_len > 32) {
            return TC_ACT_OK;
        }
        cur += 1 + (__u32)comp_len;
    } else {
        cur += 3;
    }

    if (cur > hs_end) {
        return TC_ACT_OK;
    }

    /* Stage 1 (Branchless Flat Loop): Locate supported_groups (0x000A) and key_share (0x0033).
     * Bounded strictly by TLS record/handshake length so coalesced Certificate/CCS records are
     * never misread as extensions, while extensionless TLS 1.2 ServerHello still emits telemetry. */
    __u32 sg_off = 0, sg_len = 0;
    __u32 ks_off = 0, ks_len = 0;

    if (cur + 2 <= hs_end) {
        __u8 ext_tot_buf[2];
        if (bpf_skb_load_bytes(skb, cur, ext_tot_buf, 2) == 0) {
            __u32 ext_total_len = (__u32)read_be16(ext_tot_buf);
            if (ext_total_len > 8192) {
                ext_total_len = 8192;
            }
            cur += 2;
            __u32 ext_end = cur + ext_total_len;
            if (ext_end > hs_end) {
                ext_end = hs_end;
            }

            #pragma clang loop unroll(disable)
            for (int ext_idx = 0; ext_idx < 20; ext_idx++) {
                if (cur + 4 > ext_end) {
                    break;
                }
                __u8 ext_hdr[4];
                if (bpf_skb_load_bytes(skb, cur, ext_hdr, 4) < 0) {
                    break;
                }
                __u32 ext_type = (__u32)read_be16(ext_hdr);
                __u32 ext_len = (__u32)read_be16(ext_hdr + 2);
                __u32 data_off = cur + 4;

                if (ext_len > 8192) {
                    break;
                }
                __u32 next_ext = data_off + ext_len;
                if (next_ext > ext_end) {
                    break;
                }

                __u32 m_sg = eq_mask(ext_type, 0x000AU) & eq_mask(sg_len, 0U) & ge_mask(ext_len, 4U);
                __u32 m_ks = eq_mask(ext_type, 0x0033U) & eq_mask(ks_len, 0U) & ge_mask(ext_len, 2U);
                asm volatile("" : "+r"(m_sg), "+r"(m_ks));
                sg_off = (sg_off & ~m_sg) | (data_off & m_sg);
                sg_len = (sg_len & ~m_sg) | (ext_len & m_sg);
                ks_off = (ks_off & ~m_ks) | (data_off & m_ks);
                ks_len = (ks_len & ~m_ks) | (ext_len & m_ks);

                cur = next_ext;
            }
        }
    }

    __u32 pqc_seen = 0;
    __u32 observed_group = 0;

    /* Stage 2A (Branchless Flat Loop): Inspect key_share (0x0033), handling HRR & GREASE */
    if (ks_len >= 2) {
        if (hs_type == 0x02) {
            __u8 sh_grp[2];
            if (bpf_skb_load_bytes(skb, ks_off, sh_grp, 2) == 0) {
                record_group_branchless((__u32)read_be16(sh_grp), &observed_group, &pqc_seen);
            }
        } else if (ks_len >= 6) {
            __u8 shares_len_buf[2];
            if (bpf_skb_load_bytes(skb, ks_off, shares_len_buf, 2) == 0) {
                __u32 shares_len = (__u32)read_be16(shares_len_buf);
                __u32 ks_end = ks_off + ks_len;
                __u32 ko = ks_off + 2;
                __u32 ke = ko + shares_len;
                if (ke > ks_end) {
                    ke = ks_end;
                }
                #pragma clang loop unroll(disable)
                for (int k = 0; k < 4; k++) {
                    if (ko + 4 > ke) {
                        break;
                    }
                    __u8 ks_hdr[4];
                    if (bpf_skb_load_bytes(skb, ko, ks_hdr, 4) < 0) {
                        break;
                    }
                    __u32 grp = (__u32)read_be16(ks_hdr);
                    __u32 key_len = (__u32)read_be16(ks_hdr + 2);
                    record_group_branchless(grp, &observed_group, &pqc_seen);
                    if (key_len > 4096) {
                        break;
                    }
                    ko += 4 + key_len;
                }
            }
        }
    }

    /* Stage 2B (Branchless Flat Loop): Inspect supported_groups (0x000A) if PQC not yet confirmed */
    if (pqc_seen == 0 && sg_len >= 4) {
        __u8 list_len_buf[2];
        if (bpf_skb_load_bytes(skb, sg_off, list_len_buf, 2) == 0) {
            __u32 list_len = (__u32)read_be16(list_len_buf);
            __u32 sg_end = sg_off + sg_len;
            __u32 go = sg_off + 2;
            __u32 ge = go + list_len;
            if (ge > sg_end) {
                ge = sg_end;
            }
            #pragma clang loop unroll(disable)
            for (int g = 0; g < 16; g++) {
                if (go + 2 > ge) {
                    break;
                }
                __u8 gbuf[2];
                if (bpf_skb_load_bytes(skb, go, gbuf, 2) < 0) {
                    break;
                }
                record_group_branchless((__u32)read_be16(gbuf), &observed_group, &pqc_seen);
                go += 2;
            }
        }
    }

    __u32 is_hrr = eq_mask((__u32)hs_type, 2U) & hrr_random_mask(tls_hdr + 11);

    struct pqcanary_tls_event *ev = bpf_ringbuf_reserve(&pqcanary_tls_events, sizeof(*ev), 0);
    if (ev) {
        ev->ktime_ns = bpf_ktime_get_ns();
        ev->ip_version = ip_version;
        ev->handshake_type = (__u8)(hs_type + (is_hrr & 1U)); /* 1=CH, 2=SH, 3=HRR */
        ev->pqc_hybrid_seen = (__u8)(pqc_seen & 1U);
        ev->reserved = (__u8)(is_hrr & 1U);
        ev->src_port = src_port;
        ev->dst_port = dst_port;
        ev->detected_group = (__u16)(observed_group & 0xFFFFU);
        ev->pad = 0;
        __builtin_memcpy(ev->src_addr, src_addr, 16);
        __builtin_memcpy(ev->dst_addr, dst_addr, 16);
        bpf_ringbuf_submit(ev, 0);
    }

    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
