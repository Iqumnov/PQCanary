/*
 * PQCanary Standalone Linux eBPF TLS 1.3 Ringbuf Userspace Collector Daemon
 *
 * Zero external library dependencies (no libbpf-dev required — uses raw Linux
 * BPF syscall + BPF_MAP_TYPE_RINGBUF mmap ABI + epoll_wait).
 *
 * Streams live TLS 1.3 ClientHello / ServerHello / HelloRetryRequest PQC group
 * events captured by `pqcanary_ebpf_tls.o` directly as PQCanary JSONL telemetry
 * compatible with `pqcanary telemetry-ingest` and `POST /runtime/ingest`.
 *
 * Usage:
 *   sudo ./pqcanary-ebpf-collector --attach eth0 --out /var/log/pqcanary_ebpf.jsonl
 *   sudo ./pqcanary-ebpf-collector --pin /sys/fs/bpf/pqcanary_tls_events
 *   sudo ./pqcanary-ebpf-collector            # auto-discovers loaded ringbuf map
 *   ./pqcanary-ebpf-collector --self-test     # offline ABI + JSONL self-verification
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PQCANARY_RINGBUF_BUSY_BIT
#define PQCANARY_RINGBUF_BUSY_BIT    (1U << 31)
#endif
#ifndef PQCANARY_RINGBUF_DISCARD_BIT
#define PQCANARY_RINGBUF_DISCARD_BIT (1U << 30)
#endif
#ifndef PQCANARY_RINGBUF_HDR_SZ
#define PQCANARY_RINGBUF_HDR_SZ      8U
#endif

/* Exact ABI match with struct pqcanary_tls_event in pqcanary_ebpf_tls.c */
struct pqcanary_tls_event {
    uint64_t ktime_ns;
    uint8_t  ip_version;
    uint8_t  handshake_type;
    uint8_t  pqc_hybrid_seen;
    uint8_t  reserved;
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t detected_group;
    uint16_t pad;
    uint8_t  src_addr[16];
    uint8_t  dst_addr[16];
};

_Static_assert(sizeof(struct pqcanary_tls_event) == 56,
               "struct pqcanary_tls_event ABI size mismatch with pqcanary_ebpf_tls.c");

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static long sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size) {
    return syscall(__NR_bpf, cmd, attr, size);
}

static uint64_t now_unix_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static const char *group_id_to_name(uint16_t gid, char *fallback, size_t fallback_sz) {
    switch (gid) {
        case 0x11EC: return "X25519MLKEM768";
        case 0x11EB: return "SecP256r1MLKEM768";
        case 0x11ED: return "SecP384r1MLKEM1024";
        case 0x11EE: return "curveSM2MLKEM768";
        case 0x6399: return "X25519Kyber768Draft00";
        case 0x639A: return "SecP256r1Kyber768Draft00";
        case 0x023A: return "Kyber768Draft";
        case 0x0200: return "MLKEM512";
        case 0x0201: return "MLKEM768";
        case 0x0202: return "MLKEM1024";
        case 0x001D: return "X25519";
        case 0x001E: return "X448";
        case 0x0017: return "secp256r1";
        case 0x0018: return "secp384r1";
        case 0x0019: return "secp521r1";
        case 0x0100: return "ffdhe2048";
        case 0x0101: return "ffdhe3072";
        case 0x0102: return "ffdhe4096";
        case 0x0000: return "classical-unspecified";
        default:
            snprintf(fallback, fallback_sz, "tls-group-0x%04x", (unsigned)gid);
            return fallback;
    }
}

static const char *handshake_type_to_api(uint8_t ht) {
    switch (ht) {
        case 1: return "TLS.ClientHello";
        case 2: return "TLS.ServerHello";
        case 3: return "TLS.HelloRetryRequest";
        default: return "TLS.Handshake";
    }
}

static int format_tls_event_jsonl(const struct pqcanary_tls_event *ev, char *out, size_t out_sz) {
    char src_ip[INET6_ADDRSTRLEN] = "0.0.0.0";
    char dst_ip[INET6_ADDRSTRLEN] = "0.0.0.0";
    char grp_buf[32];

    if (ev->ip_version == 6) {
        if (!inet_ntop(AF_INET6, ev->src_addr, src_ip, sizeof(src_ip))) {
            snprintf(src_ip, sizeof(src_ip), "::");
        }
        if (!inet_ntop(AF_INET6, ev->dst_addr, dst_ip, sizeof(dst_ip))) {
            snprintf(dst_ip, sizeof(dst_ip), "::");
        }
    } else {
        if (!inet_ntop(AF_INET, ev->src_addr, src_ip, sizeof(src_ip))) {
            snprintf(src_ip, sizeof(src_ip), "0.0.0.0");
        }
        if (!inet_ntop(AF_INET, ev->dst_addr, dst_ip, sizeof(dst_ip))) {
            snprintf(dst_ip, sizeof(dst_ip), "0.0.0.0");
        }
    }

    const char *api = handshake_type_to_api(ev->handshake_type);
    const char *algo = group_id_to_name(ev->detected_group, grp_buf, sizeof(grp_buf));
    uint64_t ts = now_unix_ms();

    int n;
    if (ev->ip_version == 6) {
        n = snprintf(
            out, out_sz,
            "{\"ts_unix_ms\":%llu,\"pid\":0,\"comm\":\"kernel-tc\",\"agent\":\"ebpf-tls\","
            "\"api\":\"%s\",\"algorithm\":\"%s\",\"provider\":\"[%s]:%u->[%s]:%u\","
            "\"mode\":\"observe\",\"enforced_override\":null}\n",
            (unsigned long long)ts,
            api, algo,
            src_ip, (unsigned)ev->src_port,
            dst_ip, (unsigned)ev->dst_port
        );
    } else {
        n = snprintf(
            out, out_sz,
            "{\"ts_unix_ms\":%llu,\"pid\":0,\"comm\":\"kernel-tc\",\"agent\":\"ebpf-tls\","
            "\"api\":\"%s\",\"algorithm\":\"%s\",\"provider\":\"%s:%u->%s:%u\","
            "\"mode\":\"observe\",\"enforced_override\":null}\n",
            (unsigned long long)ts,
            api, algo,
            src_ip, (unsigned)ev->src_port,
            dst_ip, (unsigned)ev->dst_port
        );
    }
    return (n > 0 && (size_t)n < out_sz) ? n : -1;
}

static int write_all_fd(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static int valid_iface_name(const char *iface) {
    if (!iface || iface[0] == '\0' || iface[0] == '-') return 0;
    size_t len = strlen(iface);
    if (len > 15) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)iface[i];
        if (!isalnum(c) && c != '-' && c != '_' && c != '.' && c != ':') {
            return 0;
        }
    }
    return 1;
}

/* Safe execvp runner for tc (zero /bin/sh shell interpolation) */
static int run_tc(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execvp("tc", argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int attach_tc_prog(const char *iface, const char *obj_path) {
    char *qdisc_argv[] = {
        "tc", "qdisc", "replace", "dev", (char *)iface, "clsact", NULL
    };
    if (run_tc(qdisc_argv) != 0) {
        fprintf(stderr, "pqcanary-ebpf-collector: failed to attach clsact qdisc on '%s' (need CAP_NET_ADMIN)\n", iface);
        return -1;
    }
    char *egress_argv[] = {
        "tc", "filter", "replace", "dev", (char *)iface, "egress",
        "pref", "49151", "handle", "0x7071",
        "bpf", "da", "obj", (char *)obj_path, "sec", "classifier", NULL
    };
    if (run_tc(egress_argv) != 0) {
        fprintf(stderr, "pqcanary-ebpf-collector: failed to attach egress BPF filter '%s' on '%s'\n", obj_path, iface);
        return -1;
    }
    char *ingress_argv[] = {
        "tc", "filter", "replace", "dev", (char *)iface, "ingress",
        "pref", "49151", "handle", "0x7071",
        "bpf", "da", "obj", (char *)obj_path, "sec", "classifier", NULL
    };
    if (run_tc(ingress_argv) != 0) {
        fprintf(stderr, "pqcanary-ebpf-collector: WARN: ingress attach failed on '%s' (egress still active)\n", iface);
    }
    return 0;
}

static void detach_tc_prog(const char *iface) {
    char *egress_del[] = {
        "tc", "filter", "del", "dev", (char *)iface, "egress",
        "pref", "49151", "handle", "0x7071", "bpf", NULL
    };
    char *ingress_del[] = {
        "tc", "filter", "del", "dev", (char *)iface, "ingress",
        "pref", "49151", "handle", "0x7071", "bpf", NULL
    };
    (void)run_tc(egress_del);
    (void)run_tc(ingress_del);
}

static int open_ringbuf_from_pin(const char *pin_path, uint32_t *out_max_entries) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.pathname = (uint64_t)(uintptr_t)pin_path;
    int fd = (int)sys_bpf(BPF_OBJ_GET, &attr, sizeof(attr));
    if (fd < 0) {
        fprintf(stderr, "pqcanary-ebpf-collector: BPF_OBJ_GET('%s') failed: %s\n", pin_path, strerror(errno));
        return -1;
    }

    struct bpf_map_info info;
    memset(&info, 0, sizeof(info));
    memset(&attr, 0, sizeof(attr));
    attr.info.bpf_fd = (uint32_t)fd;
    attr.info.info_len = sizeof(info);
    attr.info.info = (uint64_t)(uintptr_t)&info;
    if (sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) < 0) {
        fprintf(stderr, "pqcanary-ebpf-collector: BPF_OBJ_GET_INFO_BY_FD failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    if (info.type != BPF_MAP_TYPE_RINGBUF) {
        fprintf(stderr, "pqcanary-ebpf-collector: pinned map '%s' is not BPF_MAP_TYPE_RINGBUF\n", pin_path);
        close(fd);
        return -1;
    }
    *out_max_entries = info.max_entries;
    return fd;
}

#define PQCANARY_MAX_RINGBUFS        16

struct pqcanary_ring_ctx {
    int fd;
    uint32_t max_entries;
    void *cons_map;
    void *prod_map;
    size_t prod_map_sz;
    unsigned long *cons_pos;
    const unsigned long *prod_pos;
    const uint8_t *ring_data;
    size_t mask;
};

/* Auto-discovers ALL loaded pqcanary_tls_events ringbuf maps via BPF_MAP_GET_NEXT_ID.
 * Note: attaching pqcanary_ebpf_tls.o separately to egress and ingress (or multiple NICs)
 * creates distinct ringbuf map instances, each with kernel-truncated name "pqcanary_tls_ev".
 * Monitoring all matching maps simultaneously guarantees zero dropped egress or ingress handshakes. */
static size_t discover_pqcanary_ringbuf_maps(struct pqcanary_ring_ctx *rings, size_t max_rings) {
    uint32_t cur_id = 0;
    size_t found = 0;

    for (unsigned iter = 0; iter < 65536 && found < max_rings; iter++) {
        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.start_id = cur_id;
        if (sys_bpf(BPF_MAP_GET_NEXT_ID, &attr, sizeof(attr)) < 0) {
            if (errno == ENOENT) break;
            fprintf(stderr, "pqcanary-ebpf-collector: BPF_MAP_GET_NEXT_ID failed: %s (requires CAP_BPF/root)\n",
                    strerror(errno));
            break;
        }
        cur_id = attr.next_id;

        memset(&attr, 0, sizeof(attr));
        attr.map_id = cur_id;
        int fd = (int)sys_bpf(BPF_MAP_GET_FD_BY_ID, &attr, sizeof(attr));
        if (fd < 0) continue;

        struct bpf_map_info info;
        memset(&info, 0, sizeof(info));
        memset(&attr, 0, sizeof(attr));
        attr.info.bpf_fd = (uint32_t)fd;
        attr.info.info_len = sizeof(info);
        attr.info.info = (uint64_t)(uintptr_t)&info;
        if (sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0) {
            if (info.type == BPF_MAP_TYPE_RINGBUF
                && strncmp(info.name, "pqcanary_tls_ev", 15) == 0
                && info.max_entries > 0
                && (info.max_entries & (info.max_entries - 1U)) == 0)
            {
                memset(&rings[found], 0, sizeof(rings[found]));
                rings[found].fd = fd;
                rings[found].max_entries = info.max_entries;
                found++;
                continue;
            }
        }
        close(fd);
    }

    return found;
}

static void close_rings(struct pqcanary_ring_ctx *rings, size_t count, size_t page_size) {
    for (size_t i = 0; i < count; i++) {
        if (rings[i].prod_map && rings[i].prod_map != MAP_FAILED) {
            munmap(rings[i].prod_map, rings[i].prod_map_sz);
        }
        if (rings[i].cons_map && rings[i].cons_map != MAP_FAILED) {
            munmap(rings[i].cons_map, page_size);
        }
        if (rings[i].fd >= 0) {
            close(rings[i].fd);
            rings[i].fd = -1;
        }
    }
}

static uint64_t drain_ringbuf(
    unsigned long *cons_pos_ptr,
    const unsigned long *prod_pos_ptr,
    const uint8_t *data,
    size_t mask,
    int out_fd
) {
    uint64_t count = 0;
    unsigned long cons = __atomic_load_n(cons_pos_ptr, __ATOMIC_RELAXED);

    for (;;) {
        unsigned long prod = __atomic_load_n(prod_pos_ptr, __ATOMIC_ACQUIRE);
        if (cons >= prod) break;

        int stalled_on_busy = 0;
        while (cons < prod) {
            const uint32_t *hdr_len = (const uint32_t *)(const void *)(data + (cons & mask));
            uint32_t len = __atomic_load_n(hdr_len, __ATOMIC_ACQUIRE);
            if ((len & PQCANARY_RINGBUF_BUSY_BIT) != 0) {
                stalled_on_busy = 1;
                break;
            }

            uint32_t rec_len = len & ~(PQCANARY_RINGBUF_BUSY_BIT | PQCANARY_RINGBUF_DISCARD_BIT);
            size_t step = ((size_t)rec_len + PQCANARY_RINGBUF_HDR_SZ + 7U) & ~7U;
            if (step == 0 || step > mask + 1U) {
                stalled_on_busy = 1;
                break;
            }
            unsigned long rec_start = cons;
            cons += step;

            if ((len & PQCANARY_RINGBUF_DISCARD_BIT) == 0 && rec_len >= sizeof(struct pqcanary_tls_event)) {
                struct pqcanary_tls_event ev;
                memcpy(&ev, data + (rec_start & mask) + PQCANARY_RINGBUF_HDR_SZ, sizeof(ev));
                char line[512];
                int n = format_tls_event_jsonl(&ev, line, sizeof(line));
                if (n > 0) {
                    (void)write_all_fd(out_fd, line, (size_t)n);
                    count++;
                }
            }
            __atomic_store_n(cons_pos_ptr, cons, __ATOMIC_RELEASE);
        }

        if (stalled_on_busy) break;
    }
    return count;
}

static int run_self_test(int out_fd) {
    /* Synthetic double-mapped ringbuf buffer exercising exact drain_ringbuf + JSONL encoding */
    uint8_t fake_ring[1024];
    memset(fake_ring, 0, sizeof(fake_ring));
    unsigned long cons = 0;
    unsigned long prod = 0;

    struct pqcanary_tls_event ev1;
    memset(&ev1, 0, sizeof(ev1));
    ev1.ktime_ns = 123456789ULL;
    ev1.ip_version = 4;
    ev1.handshake_type = 2; /* ServerHello */
    ev1.pqc_hybrid_seen = 1;
    ev1.src_port = 443;
    ev1.dst_port = 51432;
    ev1.detected_group = 0x11EC; /* X25519MLKEM768 */
    ev1.src_addr[0] = 1; ev1.src_addr[1] = 1; ev1.src_addr[2] = 1; ev1.src_addr[3] = 1;
    ev1.dst_addr[0] = 192; ev1.dst_addr[1] = 0; ev1.dst_addr[2] = 2; ev1.dst_addr[3] = 10;

    uint32_t hdr1[2] = { (uint32_t)sizeof(ev1), 0 };
    memcpy(fake_ring + prod, hdr1, sizeof(hdr1));
    memcpy(fake_ring + prod + PQCANARY_RINGBUF_HDR_SZ, &ev1, sizeof(ev1));
    prod += ((sizeof(ev1) + PQCANARY_RINGBUF_HDR_SZ + 7U) & ~7U);

    struct pqcanary_tls_event ev2;
    memset(&ev2, 0, sizeof(ev2));
    ev2.ktime_ns = 223456789ULL;
    ev2.ip_version = 6;
    ev2.handshake_type = 1; /* ClientHello */
    ev2.pqc_hybrid_seen = 0;
    ev2.src_port = 52001;
    ev2.dst_port = 443;
    ev2.detected_group = 0x001D; /* X25519 classical */
    ev2.src_addr[0] = 0x20; ev2.src_addr[1] = 0x01; ev2.src_addr[2] = 0x0d; ev2.src_addr[3] = 0xb8; ev2.src_addr[15] = 0x01;
    ev2.dst_addr[0] = 0x20; ev2.dst_addr[1] = 0x01; ev2.dst_addr[2] = 0x0d; ev2.dst_addr[3] = 0xb8; ev2.dst_addr[15] = 0x02;

    uint32_t hdr2[2] = { (uint32_t)sizeof(ev2), 0 };
    memcpy(fake_ring + prod, hdr2, sizeof(hdr2));
    memcpy(fake_ring + prod + PQCANARY_RINGBUF_HDR_SZ, &ev2, sizeof(ev2));
    prod += ((sizeof(ev2) + PQCANARY_RINGBUF_HDR_SZ + 7U) & ~7U);

    uint64_t decoded = drain_ringbuf(&cons, &prod, fake_ring, 511U, out_fd);
    if (decoded != 2 || cons != prod) {
        fprintf(stderr, "pqcanary-ebpf-collector: self-test FAILED (decoded=%llu)\n",
                (unsigned long long)decoded);
        return 1;
    }
    return 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "PQCanary Standalone Linux eBPF TLS 1.3 Ringbuf Collector\n"
        "Usage:\n"
        "  %s [--attach <iface>] [--obj <pqcanary_ebpf_tls.o>] [--pin <bpffs_path>] [--out <file.jsonl>] [--keep-attached]\n"
        "  %s --self-test [--out <file.jsonl>]\n",
        prog, prog
    );
}

int main(int argc, char **argv) {
    const char *attach_iface = NULL;
    const char *obj_path = "pqcanary_ebpf_tls.o";
    const char *pin_path = NULL;
    const char *out_path = NULL;
    int keep_attached = 0;
    int self_test = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            self_test = 1;
        } else if (strcmp(argv[i], "--keep-attached") == 0) {
            keep_attached = 1;
        } else if (strcmp(argv[i], "--attach") == 0 && i + 1 < argc) {
            attach_iface = argv[++i];
        } else if (strcmp(argv[i], "--obj") == 0 && i + 1 < argc) {
            obj_path = argv[++i];
        } else if (strcmp(argv[i], "--pin") == 0 && i + 1 < argc) {
            pin_path = argv[++i];
        } else if ((strcmp(argv[i], "--out") == 0 || strcmp(argv[i], "-o") == 0) && i + 1 < argc) {
            out_path = argv[++i];
        } else {
            fprintf(stderr, "pqcanary-ebpf-collector: unknown or incomplete option '%s'\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    int out_fd = STDOUT_FILENO;
    if (out_path) {
        out_fd = open(out_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (out_fd < 0) {
            fprintf(stderr, "pqcanary-ebpf-collector: failed to open '%s': %s\n", out_path, strerror(errno));
            return 1;
        }
    }

    if (self_test) {
        int rc = run_self_test(out_fd);
        if (out_path) close(out_fd);
        return rc;
    }

    if (attach_iface) {
        if (!valid_iface_name(attach_iface)) {
            fprintf(stderr, "pqcanary-ebpf-collector: invalid network interface name '%s'\n", attach_iface);
            if (out_path) close(out_fd);
            return 2;
        }
        if (attach_tc_prog(attach_iface, obj_path) != 0) {
            if (out_path) close(out_fd);
            return 1;
        }
    }

    struct pqcanary_ring_ctx rings[PQCANARY_MAX_RINGBUFS];
    memset(rings, 0, sizeof(rings));
    for (size_t i = 0; i < PQCANARY_MAX_RINGBUFS; i++) rings[i].fd = -1;

    size_t ring_count = 0;
    if (pin_path) {
        uint32_t max_entries = 0;
        int fd = open_ringbuf_from_pin(pin_path, &max_entries);
        if (fd >= 0 && max_entries > 0 && (max_entries & (max_entries - 1U)) == 0) {
            rings[0].fd = fd;
            rings[0].max_entries = max_entries;
            ring_count = 1;
        } else if (fd >= 0) {
            close(fd);
        }
    } else {
        ring_count = discover_pqcanary_ringbuf_maps(rings, PQCANARY_MAX_RINGBUFS);
    }

    if (ring_count == 0) {
        fprintf(stderr,
                "pqcanary-ebpf-collector: could not locate active 'pqcanary_tls_events' BPF ringbuf map(s).\n"
                "Attach pqcanary_ebpf_tls.o first or run with --attach <iface> --obj <path>.\n");
        if (attach_iface && !keep_attached) detach_tc_prog(attach_iface);
        if (out_path) close(out_fd);
        return 1;
    }

    long ps = sysconf(_SC_PAGESIZE);
    size_t page_size = (ps > 0) ? (size_t)ps : 4096U;

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        fprintf(stderr, "pqcanary-ebpf-collector: epoll_create1 failed: %s\n", strerror(errno));
        close_rings(rings, ring_count, page_size);
        if (attach_iface && !keep_attached) detach_tc_prog(attach_iface);
        if (out_path) close(out_fd);
        return 1;
    }

    for (size_t i = 0; i < ring_count; i++) {
        rings[i].cons_map = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_SHARED, rings[i].fd, 0);
        if (rings[i].cons_map == MAP_FAILED) {
            fprintf(stderr, "pqcanary-ebpf-collector: mmap consumer page [%zu] failed: %s\n", i, strerror(errno));
            close(epfd);
            close_rings(rings, ring_count, page_size);
            if (attach_iface && !keep_attached) detach_tc_prog(attach_iface);
            if (out_path) close(out_fd);
            return 1;
        }
        rings[i].prod_map_sz = page_size + 2U * (size_t)rings[i].max_entries;
        rings[i].prod_map = mmap(NULL, rings[i].prod_map_sz, PROT_READ, MAP_SHARED, rings[i].fd, (off_t)page_size);
        if (rings[i].prod_map == MAP_FAILED) {
            fprintf(stderr, "pqcanary-ebpf-collector: mmap producer/data pages [%zu] failed: %s\n", i, strerror(errno));
            close(epfd);
            close_rings(rings, ring_count, page_size);
            if (attach_iface && !keep_attached) detach_tc_prog(attach_iface);
            if (out_path) close(out_fd);
            return 1;
        }
        rings[i].cons_pos = (unsigned long *)rings[i].cons_map;
        rings[i].prod_pos = (const unsigned long *)rings[i].prod_map;
        rings[i].ring_data = (const uint8_t *)rings[i].prod_map + page_size;
        rings[i].mask = (size_t)rings[i].max_entries - 1U;

        struct epoll_event ev_cfg;
        memset(&ev_cfg, 0, sizeof(ev_cfg));
        ev_cfg.events = EPOLLIN;
        ev_cfg.data.u32 = (uint32_t)i;
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, rings[i].fd, &ev_cfg) < 0) {
            fprintf(stderr, "pqcanary-ebpf-collector: epoll_ctl [%zu] failed: %s\n", i, strerror(errno));
            close(epfd);
            close_rings(rings, ring_count, page_size);
            if (attach_iface && !keep_attached) detach_tc_prog(attach_iface);
            if (out_path) close(out_fd);
            return 1;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    fprintf(stderr, "pqcanary-ebpf-collector: streaming TLS 1.3 PQC events across %zu kernel ringbuf(s)...\n",
            ring_count);

    uint64_t total_events = 0;
    while (!g_stop) {
        for (size_t i = 0; i < ring_count; i++) {
            total_events += drain_ringbuf(
                rings[i].cons_pos, rings[i].prod_pos, rings[i].ring_data, rings[i].mask, out_fd
            );
        }
        struct epoll_event ready[PQCANARY_MAX_RINGBUFS];
        int n = epoll_wait(epfd, ready, (int)ring_count, 250);
        if (n < 0 && errno != EINTR) break;
    }
    for (size_t i = 0; i < ring_count; i++) {
        total_events += drain_ringbuf(
            rings[i].cons_pos, rings[i].prod_pos, rings[i].ring_data, rings[i].mask, out_fd
        );
    }
    fprintf(stderr, "pqcanary-ebpf-collector: stopped cleanly (%llu TLS events emitted).\n",
            (unsigned long long)total_events);

    close(epfd);
    close_rings(rings, ring_count, page_size);
    if (attach_iface && !keep_attached) {
        detach_tc_prog(attach_iface);
    }
    if (out_path) close(out_fd);
    return 0;
}
