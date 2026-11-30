#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <asm/ptrace.h>
#endif

#ifndef TRAP_BRKPT
#define TRAP_BRKPT 1
#endif

#ifndef PTRACE_O_TRACESYSGOOD
#define PTRACE_O_TRACESYSGOOD 0x00000001
#endif

#ifndef PTRACE_EVENT_CLONE
#define PTRACE_EVENT_CLONE 3
#endif

#ifndef PTRACE_EVENT_EXEC
#define PTRACE_EVENT_EXEC 4
#endif

#ifndef PTRACE_EVENT_EXIT
#define PTRACE_EVENT_EXIT 6
#endif

#define MAX_TASKS 8192
#define MAX_INODES 4096
#define MAX_CAPTURE_BYTES (16 * 1024 * 1024)
#define MAX_OPENAT_LOG 16384
#define MAX_PROC_SAMPLES 8192

/* ---------------- Monotonic clock helper ---------------- */
static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ---------------- Compact SHA-256 ---------------- */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} sha256_ctx;

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define ROTR(a,b) (((a) >> (b)) | ((a) << (32-(b))))

static void sha256_transform(sha256_ctx *ctx, const uint8_t data[]) {
    uint32_t m[64], a, b, c, d, e, f, g, h, t1, t2;
    for (int i = 0, j = 0; i < 16; ++i, j += 4)
        m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j+1] << 16) | ((uint32_t)data[j+2] << 8) | ((uint32_t)data[j+3]);
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ROTR(m[i-15], 7) ^ ROTR(m[i-15], 18) ^ (m[i-15] >> 3);
        uint32_t s1 = ROTR(m[i-2], 17) ^ ROTR(m[i-2], 19) ^ (m[i-2] >> 10);
        m[i] = m[i-16] + s0 + m[i-7] + s1;
    }
    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        t1 = h + S1 + ch + K256[i] + m[i];
        uint32_t S0 = ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

static void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final_hex(const sha256_ctx *orig_ctx, char hex_out[65]) {
    sha256_ctx ctx = *orig_ctx;
    uint32_t i = (uint32_t)ctx.datalen;
    if (ctx.datalen < 56) {
        ctx.data[i++] = 0x80;
        while (i < 56) ctx.data[i++] = 0x00;
    } else {
        ctx.data[i++] = 0x80;
        while (i < 64) ctx.data[i++] = 0x00;
        sha256_transform(&ctx, ctx.data);
        memset(ctx.data, 0, 56);
    }
    ctx.bitlen += ctx.datalen * 8;
    for (int k = 0; k < 8; ++k) {
        ctx.data[63 - k] = (uint8_t)((ctx.bitlen >> (k * 8)) & 0xff);
    }
    sha256_transform(&ctx, ctx.data);
    for (int k = 0; k < 8; ++k) {
        snprintf(hex_out + k * 8, 9, "%08x", ctx.state[k]);
    }
    hex_out[64] = '\0';
}

/* ---------------- Proc helpers ---------------- */
static bool read_proc_stat_bracketed(
    pid_t pid,
    char *state_out,
    uint64_t *starttime_out,
    char *comm_out,
    size_t comm_cap,
    uint64_t *t_before_out,
    uint64_t *t_after_out
) {
    char path[128];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    uint64_t tb = monotonic_ns();
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        uint64_t ta = monotonic_ns();
        if (t_before_out) *t_before_out = tb;
        if (t_after_out) *t_after_out = ta;
        return false;
    }
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    uint64_t ta = monotonic_ns();
    if (t_before_out) *t_before_out = tb;
    if (t_after_out) *t_after_out = ta;
    if (n <= 0) return false;
    buf[n] = '\0';

    char *lp = strchr(buf, '(');
    char *rp = strrchr(buf, ')');
    if (!lp || !rp || rp <= lp) return false;

    if (comm_out && comm_cap > 0) {
        size_t clen = (size_t)(rp - lp - 1);
        if (clen >= comm_cap) clen = comm_cap - 1;
        memcpy(comm_out, lp + 1, clen);
        comm_out[clen] = '\0';
    }

    char *p = rp + 1;
    while (*p == ' ') p++;
    if (!*p) return false;
    if (state_out) *state_out = *p;

    /* Field 3 is state. Advance 19 fields to field 22 (starttime). */
    for (int f = 3; f < 22; ++f) {
        while (*p && *p != ' ') p++;
        while (*p == ' ') p++;
        if (!*p) return false;
    }
    if (starttime_out) {
        *starttime_out = strtoull(p, NULL, 10);
    }
    return true;
}

static bool read_proc_fd_socket_inode(pid_t pid, int fd_num, uint64_t *inode_out) {
    if (fd_num < 0) return false;
    char path[128], linkbuf[256];
    snprintf(path, sizeof(path), "/proc/%d/fd/%d", pid, fd_num);
    ssize_t n = readlink(path, linkbuf, sizeof(linkbuf) - 1);
    if (n <= 0) return false;
    linkbuf[n] = '\0';
    if (strncmp(linkbuf, "socket:[", 8) == 0) {
        *inode_out = strtoull(linkbuf + 8, NULL, 10);
        return *inode_out > 0;
    }
    return false;
}

static bool read_proc_fd_path(pid_t pid, int fd_num, char *out, size_t cap) {
    char path[128];
    if (fd_num == AT_FDCWD) {
        snprintf(path, sizeof(path), "/proc/%d/cwd", pid);
    } else if (fd_num >= 0) {
        snprintf(path, sizeof(path), "/proc/%d/fd/%d", pid, fd_num);
    } else {
        return false;
    }
    ssize_t n = readlink(path, out, cap - 1);
    if (n <= 0) return false;
    out[n] = '\0';
    return true;
}

static void read_proc_exe_and_cmdline(pid_t pid, char *exe_out, size_t exe_cap, char *cmd_out, size_t cmd_cap) {
    char path[128];
    exe_out[0] = '\0';
    cmd_out[0] = '\0';
    snprintf(path, sizeof(path), "/proc/%d/exe", pid);
    ssize_t n = readlink(path, exe_out, exe_cap - 1);
    if (n > 0) exe_out[n] = '\0';

    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t cn = read(fd, cmd_out, cmd_cap - 1);
        close(fd);
        if (cn > 0) {
            for (ssize_t i = 0; i < cn; ++i) {
                if (cmd_out[i] == '\0') cmd_out[i] = ' ';
            }
            while (cn > 0 && cmd_out[cn - 1] == ' ') cn--;
            cmd_out[cn] = '\0';
        }
    }
}

static void format_ipv4(uint32_t addr_le, char *out, size_t cap) {
    struct in_addr a;
    a.s_addr = addr_le;
    inet_ntop(AF_INET, &a, out, (socklen_t)cap);
}

static void format_ipv6_proc(const char *hex32, char *out, size_t cap) {
    uint8_t b[16];
    memset(b, 0, sizeof(b));
    if (strlen(hex32) >= 32) {
        for (int g = 0; g < 4; ++g) {
            uint32_t w = 0;
            sscanf(hex32 + g * 8, "%8x", &w);
            memcpy(b + g * 4, &w, 4);
        }
    }
    inet_ntop(AF_INET6, b, out, (socklen_t)cap);
}

static bool lookup_socket_5tuple(
    pid_t pid,
    uint64_t target_inode,
    char *proto_out,
    char *lip_out, int *lport_out,
    char *rip_out, int *rport_out
) {
    const char *files[4][2] = {
        {"tcp", "tcp"}, {"tcp6", "tcp6"}, {"udp", "udp"}, {"udp6", "udp6"}
    };
    for (int f = 0; f < 4; ++f) {
        char ppath[128];
        snprintf(ppath, sizeof(ppath), "/proc/%d/net/%s", pid, files[f][0]);
        FILE *fp = fopen(ppath, "r");
        if (!fp) continue;
        char line[1024];
        bool header = true;
        while (fgets(line, sizeof(line), fp)) {
            if (header) { header = false; continue; }
            char laddr[64], raddr[64];
            unsigned int lp = 0, rp = 0;
            uint64_t ino = 0;
            /* Format: sl local_address:port rem_address:port st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode */
            int scanned = sscanf(line, " %*d: %63[^:]:%x %63[^:]:%x %*s %*s %*s %*s %*u %*u %llu",
                                 laddr, &lp, raddr, &rp, (unsigned long long *)&ino);
            if (scanned == 5 && ino == target_inode) {
                snprintf(proto_out, 16, "%s", files[f][1]);
                *lport_out = (int)lp;
                *rport_out = (int)rp;
                if (strlen(laddr) == 8) {
                    uint32_t lw = (uint32_t)strtoul(laddr, NULL, 16);
                    uint32_t rw = (uint32_t)strtoul(raddr, NULL, 16);
                    format_ipv4(lw, lip_out, 64);
                    format_ipv4(rw, rip_out, 64);
                } else {
                    format_ipv6_proc(laddr, lip_out, 64);
                    format_ipv6_proc(raddr, rip_out, 64);
                }
                fclose(fp);
                return true;
            }
        }
        fclose(fp);
    }
    return false;
}

/* ---------------- JSON escaping helper ---------------- */
static void write_json_str(FILE *fp, const char *s) {
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
            unsigned char c = *p;
            if (c == '"') fputs("\\\"", fp);
            else if (c == '\\') fputs("\\\\", fp);
            else if (c == '\b') fputs("\\b", fp);
            else if (c == '\f') fputs("\\f", fp);
            else if (c == '\n') fputs("\\n", fp);
            else if (c == '\r') fputs("\\r", fp);
            else if (c == '\t') fputs("\\t", fp);
            else if (c < 0x20) fprintf(fp, "\\u%04x", c);
            else fputc(c, fp);
        }
    }
    fputc('"', fp);
}

/* ---------------- Remote memory read ---------------- */
static bool read_remote_mem(pid_t pid, uint64_t addr, void *buf, size_t len) {
    struct iovec local = { .iov_base = buf, .iov_len = len };
    struct iovec remote = { .iov_base = (void *)(uintptr_t)addr, .iov_len = len };
    ssize_t got = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    return got == (ssize_t)len;
}

static bool read_remote_cstr(pid_t pid, uint64_t addr, char *buf, size_t cap) {
    if (addr == 0 || cap == 0) return false;
    size_t off = 0;
    while (off < cap - 1) {
        size_t chunk = 128;
        if (off + chunk > cap - 1) chunk = (cap - 1) - off;
        struct iovec local = { .iov_base = buf + off, .iov_len = chunk };
        struct iovec remote = { .iov_base = (void *)(uintptr_t)(addr + off), .iov_len = chunk };
        ssize_t got = process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (got <= 0) {
            /* Try byte by byte fallback near page boundary */
            bool any = false;
            for (size_t k = 0; k < chunk; ++k) {
                char c = 0;
                if (!read_remote_mem(pid, addr + off + k, &c, 1)) break;
                buf[off + k] = c;
                any = true;
                if (c == '\0') return true;
            }
            buf[off] = '\0';
            return any;
        }
        for (ssize_t k = 0; k < got; ++k) {
            if (buf[off + k] == '\0') return true;
        }
        off += (size_t)got;
    }
    buf[cap - 1] = '\0';
    return true;
}

/* ---------------- Data structures ---------------- */
typedef struct {
    bool active;
    bool stopped;
    bool in_syscall;
    pid_t tid;
    pid_t tgid;
    pid_t parent_tid;
    uint64_t starttime_ticks;
    uint32_t files_group_id;
    uint64_t last_stop_after_ns;
    uint64_t last_resume_before_ns;

    /* Current syscall entry state */
    long sysno;
    uint64_t args[6];
    uint64_t call_entry_before_ns;
    uint64_t call_entry_after_ns;
    uint64_t entry_inode;
    bool entry_fd_checked;
    bool entry_peers_all_stopped;
    bool fd_mutated_during_call;
    uint64_t pending_clone_flags;

    /* Breakpoint state (for Go test binary ELF tracing) */
    bool bp_enabled;
    bool bp_installed;
    bool bp_hit;
    bool bp_orig_restored;
    bool bp_resumed_cleanly;
    bool cont_after_bp;
    uint64_t bp_post_hit_syscalls;
    uint64_t bp_expected_addr;
    uint64_t bp_observed_pc;
    uint32_t bp_orig_insn;
    int bp_si_code;
    int bp_case_idx;
    bool is_exec_leader;

    char comm[64];
    char exe[512];
    char cmdline[1024];
    uint64_t live_lower_ns;
    uint64_t dead_upper_ns;
    bool has_live;
    bool has_dead;
    int exit_code;
} task_t;

typedef struct {
    uint64_t inode;
    sha256_ctx stream_sha;
    uint64_t total_bytes;
    bool truncated;
    char proto[16];
    char lip[64];
    int lport;
    char rip[64];
    int rport;
    bool tuple_resolved;
    bool multi_tuple;
} inode_stream_t;

static task_t g_tasks[MAX_TASKS];
static uint32_t g_next_files_group = 1;
static inode_stream_t g_inodes[MAX_INODES];
static int g_inode_count = 0;

static uint64_t g_io_uring_calls = 0;
static uint64_t g_ptrace_dropped_events = 0;
static uint64_t g_ptrace_errors = 0;
static uint64_t g_unexpected_sigtrap_count = 0;
static bool g_ptrace_attached_before_target = false;
static bool g_ptrace_alive_after_window = true;

static FILE *g_events_fp = NULL;
static FILE *g_openat_fp = NULL;
static FILE *g_samples_fp = NULL;
static bool g_events_first = true;
static bool g_openat_first = true;
static bool g_samples_first = true;

#define MAX_BP_ENTRIES 2048
typedef struct {
    char case_id[256];
    char cmdline_needle[384];
    uint64_t elf_vaddr;
    bool is_et_dyn;
    bool exec_matched;
    bool hit;
    bool orig_restored;
    bool resumed_cleanly;
    int si_code;
    uint64_t expected_addr;
    uint64_t observed_pc;
    pid_t exec_tid;
    unsigned long long exec_starttime_ticks;
    pid_t hit_tid;
    unsigned long long hit_starttime_ticks;
    int kernel_exit_code;
    bool has_exit_code;
} bp_entry_t;

static bool g_events_only = false;

static inline int task_resume_req(const task_t *t) {
    return (g_events_only || t->cont_after_bp) ? PTRACE_CONT : PTRACE_SYSCALL;
}

static bp_entry_t g_bp_table[MAX_BP_ENTRIES];
static int g_bp_table_count = 0;

static bool load_bp_table(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return false;
    char line[1024];
    while (fgets(line, sizeof(line), fp) && g_bp_table_count < MAX_BP_ENTRIES) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
        if (len == 0 || line[0] == '#') continue;
        char *c1 = strchr(line, '\t');
        if (!c1) continue;
        *c1 = '\0';
        char *c2 = strchr(c1 + 1, '\t');
        if (!c2) continue;
        *c2 = '\0';
        char *c3 = strchr(c2 + 1, '\t');
        if (!c3) continue;
        *c3 = '\0';
        bp_entry_t *e = &g_bp_table[g_bp_table_count++];
        memset(e, 0, sizeof(*e));
        snprintf(e->case_id, sizeof(e->case_id), "%s", line);
        snprintf(e->cmdline_needle, sizeof(e->cmdline_needle), "%s", c1 + 1);
        e->elf_vaddr = strtoull(c2 + 1, NULL, 0);
        e->is_et_dyn = (atoi(c3 + 1) != 0);
        e->kernel_exit_code = -1;
    }
    fclose(fp);
    return true;
}

static const char *g_target_bp_comm_substr = NULL;
static uint64_t g_bp_elf_vaddr = 0;
static bool g_has_bp_spec = false;
static bool g_bp_is_et_dyn = false;
static const char *g_build_out_seal_dir = NULL;
static const char *g_readback_src = NULL;
static const char *g_readback_dst = NULL;
static char g_registered_case_tids[8192][64];
static int g_registered_case_tid_count = 0;
static int g_task_high_water = 0;

static inode_stream_t *get_inode_stream(uint64_t ino) {
    for (int i = 0; i < g_inode_count; ++i) {
        if (g_inodes[i].inode == ino) return &g_inodes[i];
    }
    if (g_inode_count >= MAX_INODES) return NULL;
    inode_stream_t *s = &g_inodes[g_inode_count++];
    memset(s, 0, sizeof(*s));
    s->inode = ino;
    sha256_init(&s->stream_sha);
    return s;
}

static task_t *find_task(pid_t tid) {
    for (int i = g_task_high_water - 1; i >= 0; --i) {
        if (g_tasks[i].active && g_tasks[i].tid == tid) return &g_tasks[i];
    }
    return NULL;
}

static task_t *alloc_task(pid_t tid, pid_t parent_tid, uint32_t files_group_id) {
    task_t *existing = find_task(tid);
    if (existing) return existing;
    int slot = -1;
    if (g_task_high_water < MAX_TASKS) {
        slot = g_task_high_water++;
    } else {
        for (int i = 0; i < MAX_TASKS; ++i) {
            if (!g_tasks[i].active || g_tasks[i].has_dead) {
                slot = i;
                break;
            }
        }
    }
    if (slot < 0) return NULL;
    memset(&g_tasks[slot], 0, sizeof(task_t));
    g_tasks[slot].active = true;
    g_tasks[slot].tid = tid;
    g_tasks[slot].parent_tid = parent_tid;
    g_tasks[slot].files_group_id = files_group_id ? files_group_id : g_next_files_group++;
    g_tasks[slot].exit_code = -1;
    g_tasks[slot].bp_case_idx = -1;
    return &g_tasks[slot];
}

static bool are_all_group_peers_stopped(task_t *actor, uint64_t call_entry_before_ns) {
    for (int i = 0; i < g_task_high_water; ++i) {
        task_t *p = &g_tasks[i];
        if (!p->active || p->tid == actor->tid || p->has_dead) continue;
        if (p->files_group_id == actor->files_group_id) {
            if (!p->stopped || p->last_stop_after_ns >= call_entry_before_ns) {
                return false;
            }
        }
    }
    return true;
}

static void mark_group_fd_mutated(uint32_t files_group_id) {
    for (int i = 0; i < g_task_high_water; ++i) {
        if (g_tasks[i].active && !g_tasks[i].has_dead && g_tasks[i].files_group_id == files_group_id && g_tasks[i].in_syscall) {
            g_tasks[i].fd_mutated_during_call = true;
        }
    }
}

static void record_registered_tid(pid_t tid, uint64_t starttime_ticks) {
    if (g_registered_case_tid_count >= 8192) return;
    snprintf(g_registered_case_tids[g_registered_case_tid_count++], 64, "%d:%llu", tid, (unsigned long long)starttime_ticks);
}

static bool is_tid_registered(pid_t tid, uint64_t starttime_ticks) {
    char key[64];
    snprintf(key, sizeof(key), "%d:%llu", tid, (unsigned long long)starttime_ticks);
    for (int i = 0; i < g_registered_case_tid_count; ++i) {
        if (strcmp(g_registered_case_tids[i], key) == 0) return true;
    }
    return false;
}

static bool lookup_elf_load_bias(pid_t pid, const char *exe_path, bool is_et_dyn, uint64_t *load_bias_out) {
    *load_bias_out = 0;
    if (!is_et_dyn) return true;
    char clean_exe[512];
    snprintf(clean_exe, sizeof(clean_exe), "%s", exe_path ? exe_path : "");
    size_t elen = strlen(clean_exe);
    const char *del_sfx = " (deleted)";
    size_t dlen = strlen(del_sfx);
    if (elen > dlen && strcmp(clean_exe + elen - dlen, del_sfx) == 0) {
        clean_exe[elen - dlen] = '\0';
    }
    char mpath[128];
    snprintf(mpath, sizeof(mpath), "/proc/%d/maps", pid);
    FILE *fp = fopen(mpath, "r");
    if (!fp) return false;
    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
        uint64_t start = 0, end = 0, offset = 0;
        char perms[16], dev[16], pathname[512];
        pathname[0] = '\0';
        int sc = sscanf(line, "%llx-%llx %15s %llx %15s %*u %511[^\n]",
                        (unsigned long long *)&start, (unsigned long long *)&end,
                        perms, (unsigned long long *)&offset, dev, pathname);
        if (sc >= 5 && clean_exe[0] && strstr(line, clean_exe)) {
            *load_bias_out = start - offset;
            fclose(fp);
            return true;
        }
    }
    fclose(fp);
    return false;
}

static bool copy_and_seal_file(const char *src, const char *dst, mode_t mode_val) {
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) return false;
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out < 0) { close(in); return false; }
    char buf[32768];
    ssize_t n;
    bool ok = true;
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        ssize_t woff = 0;
        while (woff < n) {
            ssize_t w = write(out, buf + woff, (size_t)(n - woff));
            if (w <= 0) { ok = false; break; }
            woff += w;
        }
        if (!ok) break;
    }
    if (n < 0) ok = false;
    close(in);
    if (fchmod(out, mode_val) != 0) ok = false;
    close(out);
    return ok;
}

static void stream_remote_buffer(
    pid_t pid, uint64_t buf_addr, uint64_t ret_len,
    uint64_t ino, bool *capture_complete, bool *truncated, char hex_out[65]
) {
    sha256_ctx call_sha;
    sha256_init(&call_sha);
    inode_stream_t *ist = ino ? get_inode_stream(ino) : NULL;
    uint64_t to_read = ret_len;
    if (to_read > MAX_CAPTURE_BYTES) {
        to_read = MAX_CAPTURE_BYTES;
        *truncated = true;
        *capture_complete = false;
    }
    uint8_t chunk[65536];
    uint64_t done = 0;
    while (done < to_read) {
        size_t want = sizeof(chunk);
        if (to_read - done < want) want = (size_t)(to_read - done);
        if (!read_remote_mem(pid, buf_addr + done, chunk, want)) {
            *truncated = true;
            *capture_complete = false;
            break;
        }
        sha256_update(&call_sha, chunk, want);
        if (ist) {
            sha256_update(&ist->stream_sha, chunk, want);
            ist->total_bytes += want;
        }
        done += want;
    }
    if (done != ret_len) {
        *truncated = true;
        *capture_complete = false;
        if (ist) ist->truncated = true;
    }
    sha256_final_hex(&call_sha, hex_out);
}

static bool parse_remote_sockaddr(
    pid_t pid, uint64_t addr, uint64_t len,
    char *rip_out, size_t rip_cap, int *rport_out
) {
    if (!addr || len < 4) return false;
    uint8_t sbuf[128];
    size_t rlen = len < sizeof(sbuf) ? (size_t)len : sizeof(sbuf);
    if (!read_remote_mem(pid, addr, sbuf, rlen)) return false;
    sa_family_t fam = 0;
    memcpy(&fam, sbuf, sizeof(fam));
    if (fam == AF_INET && rlen >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in sa4;
        memcpy(&sa4, sbuf, sizeof(sa4));
        inet_ntop(AF_INET, &sa4.sin_addr, rip_out, (socklen_t)rip_cap);
        *rport_out = ntohs(sa4.sin_port);
        return true;
    }
    if (fam == AF_INET6 && rlen >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sa6;
        memcpy(&sa6, sbuf, sizeof(sa6));
        inet_ntop(AF_INET6, &sa6.sin6_addr, rip_out, (socklen_t)rip_cap);
        *rport_out = ntohs(sa6.sin6_port);
        return true;
    }
    return false;
}

static void stream_remote_iovecs(
    pid_t pid, uint64_t iov_addr, uint64_t iov_cnt, uint64_t max_bytes,
    uint64_t ino, sha256_ctx *call_sha, bool *capture_complete, bool *truncated
) {
    inode_stream_t *ist = ino ? get_inode_stream(ino) : NULL;
    uint64_t rem = max_bytes;
    if (rem > MAX_CAPTURE_BYTES) {
        rem = MAX_CAPTURE_BYTES;
        *truncated = true;
        *capture_complete = false;
    }
    for (uint64_t idx = 0; idx < iov_cnt && rem > 0; ++idx) {
        struct iovec iv;
        if (!read_remote_mem(pid, iov_addr + idx * sizeof(iv), &iv, sizeof(iv))) {
            *truncated = true;
            *capture_complete = false;
            if (ist) ist->truncated = true;
            break;
        }
        uint64_t take = iv.iov_len < rem ? iv.iov_len : rem;
        if (take == 0) continue;
        uint8_t *tmp = malloc((size_t)take);
        if (!tmp || !read_remote_mem(pid, (uint64_t)(uintptr_t)iv.iov_base, tmp, (size_t)take)) {
            free(tmp);
            *truncated = true;
            *capture_complete = false;
            if (ist) ist->truncated = true;
            break;
        }
        sha256_update(call_sha, tmp, (size_t)take);
        if (ist) {
            sha256_update(&ist->stream_sha, tmp, (size_t)take);
            ist->total_bytes += take;
        }
        free(tmp);
        rem -= take;
    }
}

static void emit_syscall_event(
    task_t *t, const char *name, long ret,
    uint64_t entry_before, uint64_t entry_after,
    uint64_t exit_before, uint64_t exit_after,
    uint64_t exit_inode, bool fd_stable, bool payload_supported,
    bool capture_complete, bool truncated, const char *call_sha,
    const char *proto, const char *lip, int lport, const char *rip, int rport
) {
    if (!g_events_fp) return;
    if (!g_events_first) fputs(",\n", g_events_fp);
    g_events_first = false;
    fprintf(g_events_fp,
            "{\"actor_tid\":%d,\"actor_tgid\":%d,\"actor_starttime_ticks\":%llu,"
            "\"files_group_id\":%u,\"syscall\":",
            t->tid, t->tgid, (unsigned long long)t->starttime_ticks, t->files_group_id);
    write_json_str(g_events_fp, name);
    fprintf(g_events_fp, ",\"ret\":%ld,\"call_entry_before_ns\":%llu,\"call_entry_after_ns\":%llu,"
            "\"call_exit_before_ns\":%llu,\"call_exit_after_ns\":%llu,"
            "\"entry_inode\":%llu,\"exit_inode\":%llu,\"fd_binding_stable\":%s,"
            "\"payload_capture_supported\":%s,\"capture_complete\":%s,\"payload_truncated\":%s,"
            "\"payload_sha256_full\":",
            ret,
            (unsigned long long)entry_before, (unsigned long long)entry_after,
            (unsigned long long)exit_before, (unsigned long long)exit_after,
            (unsigned long long)t->entry_inode, (unsigned long long)exit_inode,
            fd_stable ? "true" : "false",
            payload_supported ? "true" : "false",
            capture_complete ? "true" : "false",
            truncated ? "true" : "false");
    write_json_str(g_events_fp, call_sha);
    fprintf(g_events_fp, ",\"proto\":");
    write_json_str(g_events_fp, proto);
    fprintf(g_events_fp, ",\"local_ip\":");
    write_json_str(g_events_fp, lip);
    fprintf(g_events_fp, ",\"local_port\":%d,\"remote_ip\":", lport);
    write_json_str(g_events_fp, rip);
    fprintf(g_events_fp, ",\"remote_port\":%d}", rport);
}

static void emit_openat_event(task_t *t, int dirfd, const char *raw_path, uint64_t flags, long ret) {
    if (!g_openat_fp) return;
    char dir_path[512];
    dir_path[0] = '\0';
    if (raw_path[0] != '/') {
        read_proc_fd_path(t->tid, dirfd, dir_path, sizeof(dir_path));
    }
    if (!g_openat_first) fputs(",\n", g_openat_fp);
    g_openat_first = false;
    fprintf(g_openat_fp, "{\"tid\":%d,\"tgid\":%d,\"comm\":", t->tid, t->tgid);
    write_json_str(g_openat_fp, t->comm);
    fprintf(g_openat_fp, ",\"dir\":");
    write_json_str(g_openat_fp, dir_path);
    fprintf(g_openat_fp, ",\"path\":");
    write_json_str(g_openat_fp, raw_path);
    fprintf(g_openat_fp, ",\"flags\":%llu,\"ret\":%ld}", (unsigned long long)flags, ret);
}

static void sample_single_task_proc(task_t *t) {
    if (!t || !t->active || t->has_dead) return;
    char st = '?';
    uint64_t s_ticks = 0, tb = 0, ta = 0;
    char cbuf[64];
    bool ok = read_proc_stat_bracketed(t->tid, &st, &s_ticks, cbuf, sizeof(cbuf), &tb, &ta);
    if (!ok || (t->starttime_ticks && s_ticks != t->starttime_ticks) || st == 'Z' || st == 'X') {
        if (!t->has_dead || ta < t->dead_upper_ns) {
            t->has_dead = true;
            t->dead_upper_ns = ta;
        }
        if (!g_samples_first) fputs(",\n", g_samples_fp);
        g_samples_first = false;
        fprintf(g_samples_fp, "{\"pid\":%d,\"starttime_ticks\":%llu,\"state\":\"%c\",\"t_before_ns\":%llu,\"t_after_ns\":%llu}",
                t->tid, (unsigned long long)t->starttime_ticks, ok ? st : 'X',
                (unsigned long long)tb, (unsigned long long)ta);
    } else {
        if (!t->has_live || tb > t->live_lower_ns) {
            t->has_live = true;
            t->live_lower_ns = tb;
        }
        if (!g_samples_first) fputs(",\n", g_samples_fp);
        g_samples_first = false;
        fprintf(g_samples_fp, "{\"pid\":%d,\"starttime_ticks\":%llu,\"state\":\"%c\",\"t_before_ns\":%llu,\"t_after_ns\":%llu}",
                t->tid, (unsigned long long)s_ticks, st,
                (unsigned long long)tb, (unsigned long long)ta);
    }
}

static void sample_all_live_tasks_proc(void) {
    for (int i = 0; i < g_task_high_water; ++i) {
        sample_single_task_proc(&g_tasks[i]);
    }
}

static const char *aarch64_sys_name(long sysno) {
    switch (sysno) {
        case 56: return "openat";
        case 23: return "dup";
        case 24: return "dup3";
        case 57: return "close";
        case 64: return "write";
        case 66: return "writev";
        case 70: return "pwritev";
        case 71: return "sendfile";
        case 76: return "splice";
        case 97: return "unshare";
        case 203: return "connect";
        case 206: return "sendto";
        case 211: return "sendmsg";
        case 220: return "clone";
        case 269: return "sendmmsg";
        case 287: return "pwritev2";
        case 425: return "io_uring_setup";
        case 426: return "io_uring_enter";
        case 435: return "clone3";
        default: return NULL;
    }
}

int main(int argc, char **argv) {
    const char *out_dir = NULL;
    const char *ready_file = NULL;
    pid_t pid1 = 1;
    int post_exit_window_ms = 5000;
    const char *stop_file = "/tmp/redcrag_observer.stop";

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--output-dir") == 0 && i + 1 < argc) out_dir = argv[++i];
        else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) ready_file = argv[++i];
        else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) pid1 = atoi(argv[++i]);
        else if (strcmp(argv[i], "--post-exit-window-ms") == 0 && i + 1 < argc) post_exit_window_ms = atoi(argv[++i]);
        else if (strcmp(argv[i], "--stop-file") == 0 && i + 1 < argc) stop_file = argv[++i];
        else if (strcmp(argv[i], "--bp-comm") == 0 && i + 1 < argc) g_target_bp_comm_substr = argv[++i];
        else if (strcmp(argv[i], "--bp-vaddr") == 0 && i + 1 < argc) { g_bp_elf_vaddr = strtoull(argv[++i], NULL, 0); g_has_bp_spec = true; }
        else if (strcmp(argv[i], "--bp-et-dyn") == 0) g_bp_is_et_dyn = true;
        else if (strcmp(argv[i], "--events-only") == 0) g_events_only = true;
        else if (strcmp(argv[i], "--bp-table") == 0 && i + 1 < argc) {
            if (!load_bp_table(argv[++i])) {
                fprintf(stderr, "Failed to load --bp-table\n");
                return 2;
            }
        }
        else if (strcmp(argv[i], "--seal-compile-dir") == 0 && i + 1 < argc) g_build_out_seal_dir = argv[++i];
        else if (strcmp(argv[i], "--readback-src") == 0 && i + 1 < argc) g_readback_src = argv[++i];
        else if (strcmp(argv[i], "--readback-dst") == 0 && i + 1 < argc) g_readback_dst = argv[++i];
    }

    if (!out_dir) {
        fprintf(stderr, "Missing --output-dir\n");
        return 2;
    }

    struct stat st_out;
    if (stat(out_dir, &st_out) != 0) {
        fprintf(stderr, "stat(%s) failed: %s\n", out_dir, strerror(errno));
        return 2;
    }
    if ((st_out.st_mode & 0777) != 0700 || st_out.st_uid == 10001) {
        fprintf(stderr, "Observer volume isolation check failed: mode=%o uid=%u\n",
                st_out.st_mode & 0777, st_out.st_uid);
        return 3;
    }

    char p_events[512], p_openat[512], p_samples[512], p_summary[512];
    snprintf(p_events, sizeof(p_events), "%s/ptrace_syscalls.json", out_dir);
    snprintf(p_openat, sizeof(p_openat), "%s/openat_log.json", out_dir);
    snprintf(p_samples, sizeof(p_samples), "%s/proc_samples.json", out_dir);
    snprintf(p_summary, sizeof(p_summary), "%s/observer_summary.json", out_dir);

    g_events_fp = fopen(p_events, "w");
    g_openat_fp = fopen(p_openat, "w");
    g_samples_fp = fopen(p_samples, "w");
    if (!g_events_fp || !g_openat_fp || !g_samples_fp) return 4;
    fputs("[\n", g_events_fp);
    fputs("[\n", g_openat_fp);
    fputs("[\n", g_samples_fp);

    /* Attach to target PID 1 BEFORE target spawns main_pid */
    unsigned long seize_opts = PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
                               PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC |
                               PTRACE_O_TRACEEXIT |
                               (g_events_only ? 0UL : (unsigned long)PTRACE_O_TRACESYSGOOD);
    long attach_rc = ptrace(PTRACE_SEIZE, pid1, 0, (void *)seize_opts);
    if (attach_rc != 0) {
        fprintf(stderr, "PTRACE_SEIZE(%d) failed: %s\n", pid1, strerror(errno));
        return 5;
    }
    if (ptrace(PTRACE_INTERRUPT, pid1, 0, 0) != 0) {
        fprintf(stderr, "PTRACE_INTERRUPT(%d) failed: %s\n", pid1, strerror(errno));
        return 5;
    }

    int init_st = 0;
    if (waitpid(pid1, &init_st, __WALL) != pid1) {
        fprintf(stderr, "initial waitpid(%d) failed: %s\n", pid1, strerror(errno));
        return 5;
    }

    task_t *root = alloc_task(pid1, 0, g_next_files_group++);
    root->tgid = pid1;
    char st_ch = '?';
    read_proc_stat_bracketed(pid1, &st_ch, &root->starttime_ticks, root->comm, sizeof(root->comm),
                             &root->live_lower_ns, NULL);
    read_proc_exe_and_cmdline(pid1, root->exe, sizeof(root->exe), root->cmdline, sizeof(root->cmdline));
    g_ptrace_attached_before_target = true;

    ptrace(task_resume_req(root), pid1, 0, 0);

    /* Signal host supervisor that ptrace is live and guarding PID 1 */
    if (ready_file) {
        int rf = open(ready_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (rf >= 0) {
            char msg[128];
            int n = snprintf(msg, sizeof(msg), "READY pid1=%d observer_uid=%u\n", pid1, getuid());
            if (write(rf, msg, (size_t)n) < 0) {}
            close(rf);
        }
    }

    uint64_t last_sample_ns = monotonic_ns();
    uint64_t stop_seen_ns = 0;
    bool clean_stop_window = false;

    while (1) {
        if (access(stop_file, F_OK) == 0 && stop_seen_ns == 0) {
            stop_seen_ns = monotonic_ns();
        }
        int status = 0;
        pid_t w = waitpid(-1, &status, __WALL | WNOHANG);
        uint64_t now = monotonic_ns();

        if (w == 0) {
            if (now - last_sample_ns >= 25000000ULL) { /* 25 ms bracketed sampling */
                sample_all_live_tasks_proc();
                last_sample_ns = monotonic_ns();
            }
            if (stop_seen_ns > 0 && (now - stop_seen_ns) >= (uint64_t)post_exit_window_ms * 1000000ULL) {
                clean_stop_window = true;
                break;
            }
            usleep(500);
            continue;
        }
        if (w < 0) {
            if (errno == ECHILD) {
                g_ptrace_alive_after_window = false;
                break;
            }
            if (errno == EINTR || errno == ESRCH) continue;
            g_ptrace_errors++;
            g_ptrace_alive_after_window = false;
            break;
        }

        task_t *t = find_task(w);
        if (!t) {
            /* Child reported before parent clone notification */
            t = alloc_task(w, 0, g_next_files_group++);
            t->tgid = w;
            read_proc_stat_bracketed(w, &st_ch, &t->starttime_ticks, t->comm, sizeof(t->comm), &t->live_lower_ns, NULL);
        }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            uint64_t u_before = monotonic_ns();
            t->exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : (128 + WTERMSIG(status));
            t->has_dead = true;
            uint64_t u_after = monotonic_ns();
            if (!t->dead_upper_ns || u_after < t->dead_upper_ns) t->dead_upper_ns = u_after;
            if (t->bp_hit && t->bp_orig_restored) t->bp_resumed_cleanly = true;
            if (t->bp_case_idx >= 0 && t->bp_case_idx < g_bp_table_count && t->is_exec_leader) {
                g_bp_table[t->bp_case_idx].kernel_exit_code = t->exit_code;
                g_bp_table[t->bp_case_idx].has_exit_code = true;
                if (g_bp_table[t->bp_case_idx].hit && g_bp_table[t->bp_case_idx].orig_restored) {
                    g_bp_table[t->bp_case_idx].resumed_cleanly = true;
                }
            }
            if (t->parent_tid > 1) {
                task_t *par = find_task(t->parent_tid);
                if (par && par->active && !par->has_dead) {
                    sample_single_task_proc(par);
                }
            }
            (void)u_before;
            continue;
        }

        if (!WIFSTOPPED(status)) continue;
        int sig = WSTOPSIG(status);
        int ev = (status >> 16) & 0xffff;
        t->stopped = true;
        t->last_stop_after_ns = monotonic_ns();

        if (ev != 0) {
            if (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK || ev == PTRACE_EVENT_CLONE) {
                unsigned long new_pid = 0;
                ptrace(PTRACE_GETEVENTMSG, w, 0, &new_pid);
                uint32_t cg = (ev == PTRACE_EVENT_CLONE && (t->pending_clone_flags & 0x00000400ULL /* CLONE_FILES */ || t->pending_clone_flags & 0x00010000ULL /* CLONE_THREAD */))
                              ? t->files_group_id
                              : g_next_files_group++;
                task_t *ch = alloc_task((pid_t)new_pid, w, cg);
                if (ch) {
                    ch->parent_tid = w;
                    ch->files_group_id = cg;
                    ch->tgid = (ev == PTRACE_EVENT_CLONE && (t->pending_clone_flags & 0x00010000ULL)) ? t->tgid : (pid_t)new_pid;
                    read_proc_stat_bracketed(ch->tid, &st_ch, &ch->starttime_ticks, ch->comm, sizeof(ch->comm), &ch->live_lower_ns, NULL);
                    if (t->bp_enabled && ev == PTRACE_EVENT_CLONE) {
                        ch->bp_enabled = true;
                        ch->cont_after_bp = t->cont_after_bp;
                        ch->bp_case_idx = t->bp_case_idx;
                        ch->bp_expected_addr = t->bp_expected_addr;
                        ch->bp_orig_insn = t->bp_orig_insn;
                        record_registered_tid(ch->tid, ch->starttime_ticks);
                    }
                }
            } else if (ev == PTRACE_EVENT_EXEC) {
                read_proc_stat_bracketed(w, &st_ch, &t->starttime_ticks, t->comm, sizeof(t->comm), &t->live_lower_ns, NULL);
                read_proc_exe_and_cmdline(w, t->exe, sizeof(t->exe), t->cmdline, sizeof(t->cmdline));
                t->is_exec_leader = true;
                uint64_t matched_vaddr = 0;
                bool matched_et_dyn = false;
                bool should_patch = false;
                int matched_idx = -1;

                for (int bi = 0; bi < g_bp_table_count; ++bi) {
                    if (strstr(t->cmdline, g_bp_table[bi].cmdline_needle) != NULL) {
                        matched_idx = bi;
                        matched_vaddr = g_bp_table[bi].elf_vaddr;
                        matched_et_dyn = g_bp_table[bi].is_et_dyn;
                        g_bp_table[bi].exec_matched = true;
                        should_patch = true;
                        break;
                    }
                }
                if (!should_patch && g_has_bp_spec && g_target_bp_comm_substr && strstr(t->cmdline, g_target_bp_comm_substr)) {
                    matched_vaddr = g_bp_elf_vaddr;
                    matched_et_dyn = g_bp_is_et_dyn;
                    should_patch = true;
                }

                if (should_patch) {
                    uint64_t bias = 0;
                    if (lookup_elf_load_bias(w, t->exe, matched_et_dyn, &bias)) {
                        t->bp_enabled = true;
                        t->bp_case_idx = matched_idx;
                        t->bp_expected_addr = bias + matched_vaddr;
                        if (matched_idx >= 0) {
                            g_bp_table[matched_idx].expected_addr = t->bp_expected_addr;
                            g_bp_table[matched_idx].exec_tid = w;
                            g_bp_table[matched_idx].exec_starttime_ticks = (unsigned long long)t->starttime_ticks;
                        }
                        record_registered_tid(w, t->starttime_ticks);
#if defined(__aarch64__)
                        errno = 0;
                        unsigned long aligned = t->bp_expected_addr & ~7ULL;
                        uint64_t word = (uint64_t)ptrace(PTRACE_PEEKTEXT, w, (void *)(uintptr_t)aligned, 0);
                        if (errno == 0) {
                            int hi = (t->bp_expected_addr & 4ULL) ? 32 : 0;
                            t->bp_orig_insn = (uint32_t)((word >> hi) & 0xffffffffU);
                            uint64_t patched = (word & ~(0xffffffffULL << hi)) | ((uint64_t)0xd4200000ULL << hi);
                            if (ptrace(PTRACE_POKETEXT, w, (void *)(uintptr_t)aligned, (void *)(uintptr_t)patched) == 0) {
                                t->bp_installed = true;
                            }
                        }
#endif
                    }
                }
            } else if (ev == PTRACE_EVENT_EXIT) {
                unsigned long ex_status = 0;
                ptrace(PTRACE_GETEVENTMSG, w, 0, &ex_status);
                t->exit_code = WIFEXITED((int)ex_status) ? WEXITSTATUS((int)ex_status) : (int)ex_status;
                t->has_dead = true;
                uint64_t ua = monotonic_ns();
                if (!t->dead_upper_ns || ua < t->dead_upper_ns) t->dead_upper_ns = ua;
                if (t->bp_hit && t->bp_orig_restored) t->bp_resumed_cleanly = true;
                if (t->bp_case_idx >= 0 && t->bp_case_idx < g_bp_table_count && t->is_exec_leader) {
                    g_bp_table[t->bp_case_idx].kernel_exit_code = t->exit_code;
                    g_bp_table[t->bp_case_idx].has_exit_code = true;
                    if (g_bp_table[t->bp_case_idx].hit && g_bp_table[t->bp_case_idx].orig_restored) {
                        g_bp_table[t->bp_case_idx].resumed_cleanly = true;
                    }
                }

                /* Read back any target file via /proc/pid1/root/... BEFORE process completely disappears */
                if (g_readback_src && g_readback_dst) {
                    char psrc[600];
                    snprintf(psrc, sizeof(psrc), "/proc/%d/root%s", pid1, g_readback_src);
                    copy_and_seal_file(psrc, g_readback_dst, 0600);
                }
                /* If compiler finished writing compiled .test binaries in build-out, seal as 0555 */
                if (g_build_out_seal_dir && (strcmp(t->comm, "go") == 0)) {
                    char pdir[512];
                    snprintf(pdir, sizeof(pdir), "/proc/%d/root%s", pid1, g_build_out_seal_dir);
                    DIR *dp = opendir(pdir);
                    if (dp) {
                        char dst_dir[512];
                        snprintf(dst_dir, sizeof(dst_dir), "%s/compiled-tests", out_dir);
                        mkdir(dst_dir, 0755);
                        struct dirent *de;
                        while ((de = readdir(dp)) != NULL) {
                            if (strstr(de->d_name, ".test")) {
                                char fsrc[1024], fdst[1024];
                                snprintf(fsrc, sizeof(fsrc), "%s/%s", pdir, de->d_name);
                                snprintf(fdst, sizeof(fdst), "%s/%s", dst_dir, de->d_name);
                                copy_and_seal_file(fsrc, fdst, 0555);
                            }
                        }
                        closedir(dp);
                    }
                }
            }
            t->last_resume_before_ns = monotonic_ns();
            t->stopped = false;
            ptrace(task_resume_req(t), w, 0, 0);
            continue;
        }

        if (sig == (SIGTRAP | 0x80)) {
#if defined(__aarch64__)
            struct user_pt_regs regs;
            struct iovec iov = { .iov_base = &regs, .iov_len = sizeof(regs) };
            if (ptrace(PTRACE_GETREGSET, w, (void *)(long)1 /* NT_PRSTATUS */, &iov) != 0) {
                if (errno != ESRCH) g_ptrace_errors++;
                t->last_resume_before_ns = monotonic_ns();
                t->stopped = false;
                ptrace(task_resume_req(t), w, 0, 0);
                continue;
            }
            if (!t->in_syscall) {
                /* Syscall ENTRY */
                t->in_syscall = true;
                t->sysno = (long)regs.regs[8];
                for (int a = 0; a < 6; ++a) t->args[a] = regs.regs[a];
                t->call_entry_before_ns = monotonic_ns();
                t->entry_inode = 0;
                t->entry_fd_checked = false;
                t->fd_mutated_during_call = false;
                t->entry_peers_all_stopped = are_all_group_peers_stopped(t, t->call_entry_before_ns);

                if (t->sysno == 425 || t->sysno == 426) g_io_uring_calls++;
                if (t->sysno == 220) t->pending_clone_flags = t->args[0];
                else if (t->sysno == 435) {
                    uint64_t ca_flags = 0;
                    if (read_remote_mem(w, t->args[0], &ca_flags, sizeof(ca_flags))) {
                        t->pending_clone_flags = ca_flags;
                    } else {
                        t->pending_clone_flags = 0;
                    }
                }
                if (t->sysno == 203 || t->sysno == 206 || t->sysno == 211 || t->sysno == 269 ||
                    t->sysno == 64 || t->sysno == 66 || t->sysno == 70 || t->sysno == 287 ||
                    t->sysno == 71 || t->sysno == 76) {
                    int fd_arg = (t->sysno == 71 || t->sysno == 76) ? (int)t->args[0] : (int)t->args[0];
                    if (t->sysno == 76) fd_arg = (int)t->args[2]; /* splice fd_out */
                    t->entry_fd_checked = read_proc_fd_socket_inode(w, fd_arg, &t->entry_inode);
                }
                if (t->sysno == 23 || t->sysno == 24 || t->sysno == 57) {
                    mark_group_fd_mutated(t->files_group_id);
                }
                t->call_entry_after_ns = monotonic_ns();
            } else {
                /* Syscall EXIT */
                t->in_syscall = false;
                if (t->bp_hit && t->bp_orig_restored) {
                    t->bp_post_hit_syscalls++;
                    t->bp_resumed_cleanly = true;
                    if (t->bp_case_idx >= 0 && t->bp_case_idx < g_bp_table_count) {
                        g_bp_table[t->bp_case_idx].resumed_cleanly = true;
                    }
                }
                uint64_t exit_before = monotonic_ns();
                long ret = (long)regs.regs[0];
                const char *sname = aarch64_sys_name(t->sysno);

                if (t->sysno == 97 && ret == 0 && (t->args[0] & 0x00000400ULL)) {
                    t->files_group_id = g_next_files_group++;
                } else if (t->sysno == 56) { /* openat */
                    char pbuf[512];
                    if (read_remote_cstr(w, t->args[1], pbuf, sizeof(pbuf))) {
                        emit_openat_event(t, (int)t->args[0], pbuf, t->args[2], ret);
                    }
                } else if (sname && (t->sysno == 203 || t->sysno == 206 || t->sysno == 211 || t->sysno == 269 ||
                                     t->sysno == 64 || t->sysno == 66 || t->sysno == 70 || t->sysno == 287 ||
                                     t->sysno == 71 || t->sysno == 76)) {
                    int fd_arg = (t->sysno == 76) ? (int)t->args[2] : (int)t->args[0];
                    uint64_t ex_ino = 0;
                    bool has_ex_ino = read_proc_fd_socket_inode(w, fd_arg, &ex_ino);
                    if (t->entry_inode > 0 || has_ex_ino) {
                        uint64_t use_ino = has_ex_ino ? ex_ino : t->entry_inode;
                        bool stable = (t->entry_inode > 0 && has_ex_ino && t->entry_inode == ex_ino &&
                                       g_io_uring_calls == 0 && !t->fd_mutated_during_call &&
                                       t->entry_peers_all_stopped && are_all_group_peers_stopped(t, t->call_entry_before_ns));
                        char call_sha[65] = "none";
                        bool payload_supported = true, cap_ok = true, trunc = false;
                        char fallback_rip[64] = "";
                        int fallback_rport = 0;
                        bool has_fallback_addr = false;

                        if (t->sysno == 203) { /* connect */
                            has_fallback_addr = parse_remote_sockaddr(w, t->args[1], t->args[2], fallback_rip, sizeof(fallback_rip), &fallback_rport);
                        } else if (t->sysno == 206) { /* sendto */
                            has_fallback_addr = parse_remote_sockaddr(w, t->args[4], t->args[5], fallback_rip, sizeof(fallback_rip), &fallback_rport);
                            if (ret > 0) {
                                stream_remote_buffer(w, t->args[1], (uint64_t)ret, use_ino, &cap_ok, &trunc, call_sha);
                            }
                        } else if (t->sysno == 64 && ret > 0) { /* write */
                            stream_remote_buffer(w, t->args[1], (uint64_t)ret, use_ino, &cap_ok, &trunc, call_sha);
                        } else if (t->sysno == 71 || t->sysno == 76) {
                            payload_supported = false;
                            cap_ok = false;
                        } else if ((t->sysno == 66 || t->sysno == 70 || t->sysno == 287) && ret > 0) {
                            sha256_ctx csha;
                            sha256_init(&csha);
                            stream_remote_iovecs(w, t->args[1], t->args[2], (uint64_t)ret, use_ino, &csha, &cap_ok, &trunc);
                            sha256_final_hex(&csha, call_sha);
                        } else if (t->sysno == 211) { /* sendmsg */
                            struct msghdr mh;
                            if (read_remote_mem(w, t->args[1], &mh, sizeof(mh))) {
                                if (mh.msg_name && mh.msg_namelen >= 4) {
                                    has_fallback_addr = parse_remote_sockaddr(w, (uint64_t)(uintptr_t)mh.msg_name, mh.msg_namelen, fallback_rip, sizeof(fallback_rip), &fallback_rport);
                                }
                                if (ret > 0 && mh.msg_iov && mh.msg_iovlen > 0) {
                                    sha256_ctx csha;
                                    sha256_init(&csha);
                                    stream_remote_iovecs(w, (uint64_t)(uintptr_t)mh.msg_iov, (uint64_t)mh.msg_iovlen, (uint64_t)ret, use_ino, &csha, &cap_ok, &trunc);
                                    sha256_final_hex(&csha, call_sha);
                                }
                            } else if (ret > 0) {
                                cap_ok = false; trunc = true;
                            }
                        } else if (t->sysno == 269 && ret > 0) { /* sendmmsg */
                            sha256_ctx csha;
                            sha256_init(&csha);
                            uint64_t nmsg = (uint64_t)ret;
                            if (nmsg > 64) { nmsg = 64; trunc = true; cap_ok = false; }
                            for (uint64_t m = 0; m < nmsg; ++m) {
                                struct mmsghdr mmh;
                                if (!read_remote_mem(w, t->args[1] + m * sizeof(mmh), &mmh, sizeof(mmh))) {
                                    trunc = true; cap_ok = false; break;
                                }
                                if (!has_fallback_addr && mmh.msg_hdr.msg_name && mmh.msg_hdr.msg_namelen >= 4) {
                                    has_fallback_addr = parse_remote_sockaddr(w, (uint64_t)(uintptr_t)mmh.msg_hdr.msg_name, mmh.msg_hdr.msg_namelen, fallback_rip, sizeof(fallback_rip), &fallback_rport);
                                }
                                if (mmh.msg_len > 0 && mmh.msg_hdr.msg_iov && mmh.msg_hdr.msg_iovlen > 0) {
                                    stream_remote_iovecs(w, (uint64_t)(uintptr_t)mmh.msg_hdr.msg_iov, (uint64_t)mmh.msg_hdr.msg_iovlen, (uint64_t)mmh.msg_len, use_ino, &csha, &cap_ok, &trunc);
                                }
                            }
                            sha256_final_hex(&csha, call_sha);
                        }
                        char proto[16] = "unknown", lip[64] = "", rip[64] = "";
                        int lport = 0, rport = 0;
                        bool found_proc_tuple = lookup_socket_5tuple(w, use_ino, proto, lip, &lport, rip, &rport);
                        if ((!found_proc_tuple || rip[0] == '\0' || strcmp(rip, "0.0.0.0") == 0) && has_fallback_addr) {
                            snprintf(rip, sizeof(rip), "%s", fallback_rip);
                            rport = fallback_rport;
                            if (strcmp(proto, "unknown") == 0) snprintf(proto, sizeof(proto), "%s", (t->sysno == 206 || t->sysno == 211) ? "udp_or_tcp" : "tcp");
                        }
                        inode_stream_t *ist = get_inode_stream(use_ino);
                        if (ist && (found_proc_tuple || has_fallback_addr)) {
                            if (ist->tuple_resolved && (strcmp(ist->rip, rip) != 0 || ist->rport != rport)) {
                                ist->multi_tuple = true;
                            }
                            snprintf(ist->proto, sizeof(ist->proto), "%s", proto);
                            snprintf(ist->lip, sizeof(ist->lip), "%s", lip);
                            snprintf(ist->rip, sizeof(ist->rip), "%s", rip);
                            ist->lport = lport; ist->rport = rport;
                            ist->tuple_resolved = true;
                        }
                        uint64_t exit_after = monotonic_ns();
                        emit_syscall_event(t, sname, ret, t->call_entry_before_ns, t->call_entry_after_ns,
                                           exit_before, exit_after, ex_ino, stable, payload_supported,
                                           cap_ok, trunc, call_sha, proto, lip, lport, rip, rport);
                    }
                }
            }
#endif
            t->last_resume_before_ns = monotonic_ns();
            t->stopped = false;
            ptrace(task_resume_req(t), w, 0, 0);
            continue;
        }

        /* Non-syscall stopped signal */
        if (sig == SIGTRAP) {
            siginfo_t si;
            memset(&si, 0, sizeof(si));
            int gsi_rc = ptrace(PTRACE_GETSIGINFO, w, 0, &si);
            read_proc_stat_bracketed(w, &st_ch, &t->starttime_ticks, NULL, 0, NULL, NULL);
#if defined(__aarch64__)
            struct user_pt_regs regs;
            struct iovec iov = { .iov_base = &regs, .iov_len = sizeof(regs) };
            int gregs_rc = ptrace(PTRACE_GETREGSET, w, (void *)(long)1, &iov);
            bool valid_bp = (gsi_rc == 0 && gregs_rc == 0 &&
                             si.si_signo == SIGTRAP && si.si_code == TRAP_BRKPT &&
                             t->bp_enabled && is_tid_registered(w, t->starttime_ticks) &&
                             regs.pc == t->bp_expected_addr);
            if (valid_bp) {
                t->bp_hit = true;
                t->bp_si_code = si.si_code;
                t->bp_observed_pc = regs.pc;
                unsigned long aligned = t->bp_expected_addr & ~7ULL;
                errno = 0;
                uint64_t word = (uint64_t)ptrace(PTRACE_PEEKTEXT, w, (void *)(uintptr_t)aligned, 0);
                if (errno == 0) {
                    int hi = (t->bp_expected_addr & 4ULL) ? 32 : 0;
                    uint64_t restored = (word & ~(0xffffffffULL << hi)) | ((uint64_t)t->bp_orig_insn << hi);
                    if (ptrace(PTRACE_POKETEXT, w, (void *)(uintptr_t)aligned, (void *)(uintptr_t)restored) == 0) {
                        uint64_t chk = (uint64_t)ptrace(PTRACE_PEEKTEXT, w, (void *)(uintptr_t)aligned, 0);
                        uint32_t read_back = (uint32_t)((chk >> hi) & 0xffffffffU);
                        if (read_back == t->bp_orig_insn) t->bp_orig_restored = true;
                    }
                }
                if (t->bp_case_idx >= 0 && t->bp_case_idx < g_bp_table_count) {
                    bp_entry_t *be = &g_bp_table[t->bp_case_idx];
                    be->hit = true;
                    be->si_code = si.si_code;
                    be->observed_pc = regs.pc;
                    be->hit_tid = w;
                    be->hit_starttime_ticks = (unsigned long long)t->starttime_ticks;
                    if (t->bp_orig_restored) be->orig_restored = true;
                }
                if (t->bp_orig_restored) {
                    t->cont_after_bp = true;
                    for (int ti = 0; ti < g_task_high_water; ++ti) {
                        if (g_tasks[ti].active && !g_tasks[ti].has_dead && g_tasks[ti].tgid == t->tgid) {
                            g_tasks[ti].cont_after_bp = true;
                        }
                    }
                }
                t->last_resume_before_ns = monotonic_ns();
                t->stopped = false;
                ptrace((g_events_only || t->bp_orig_restored) ? PTRACE_CONT : PTRACE_SYSCALL, w, 0, 0); /* Suppress SIGTRAP & resume cleanly */
                continue;
            }
#endif
            g_unexpected_sigtrap_count++;
            t->last_resume_before_ns = monotonic_ns();
            t->stopped = false;
            ptrace(task_resume_req(t), w, 0, (void *)(long)SIGTRAP);
            continue;
        }

        if (sig == SIGSTOP && t->last_stop_after_ns) {
            t->last_resume_before_ns = monotonic_ns();
            t->stopped = false;
            ptrace(task_resume_req(t), w, 0, 0);
            continue;
        }
        t->last_resume_before_ns = monotonic_ns();
        t->stopped = false;
        ptrace(task_resume_req(t), w, 0, (void *)(long)sig);
    }

    if (!clean_stop_window || g_ptrace_errors > 0) {
        g_ptrace_alive_after_window = false;
    }

    /* Final readback & .test seal sweep while PID 1 root namespace is still alive */
    if (g_readback_src && g_readback_dst) {
        char psrc[600];
        snprintf(psrc, sizeof(psrc), "/proc/%d/root%s", pid1, g_readback_src);
        copy_and_seal_file(psrc, g_readback_dst, 0600);
    }
    if (g_build_out_seal_dir) {
        char pdir[512];
        snprintf(pdir, sizeof(pdir), "/proc/%d/root%s", pid1, g_build_out_seal_dir);
        DIR *dp = opendir(pdir);
        if (dp) {
            char dst_dir[512];
            snprintf(dst_dir, sizeof(dst_dir), "%s/compiled-tests", out_dir);
            mkdir(dst_dir, 0755);
            struct dirent *de;
            while ((de = readdir(dp)) != NULL) {
                if (strstr(de->d_name, ".test")) {
                    char fsrc[1024], fdst[1024];
                    snprintf(fsrc, sizeof(fsrc), "%s/%s", pdir, de->d_name);
                    snprintf(fdst, sizeof(fdst), "%s/%s", dst_dir, de->d_name);
                    copy_and_seal_file(fsrc, fdst, 0555);
                }
            }
            chmod(dst_dir, 0555);
            closedir(dp);
        }
    }

    /* Cleanly interrupt and detach all still-active traced tasks */
    for (int i = 0; i < g_task_high_water; ++i) {
        task_t *t = &g_tasks[i];
        if (!t->active || t->has_dead) continue;
        if (!t->stopped) {
            ptrace(PTRACE_INTERRUPT, t->tid, 0, 0);
            int dst = 0;
            waitpid(t->tid, &dst, __WALL | WNOHANG);
        }
        ptrace(PTRACE_DETACH, t->tid, 0, 0);
    }

    fputs("\n]\n", g_events_fp); fclose(g_events_fp);
    fputs("\n]\n", g_openat_fp); fclose(g_openat_fp);
    fputs("\n]\n", g_samples_fp); fclose(g_samples_fp);

    FILE *sfp = fopen(p_summary, "w");
    if (sfp) {
        fprintf(sfp, "{\n");
        fprintf(sfp, "  \"ptrace_attached_before_target\": %s,\n", g_ptrace_attached_before_target ? "true" : "false");
        fprintf(sfp, "  \"ptrace_alive_after_post_exit_window\": %s,\n", g_ptrace_alive_after_window ? "true" : "false");
        fprintf(sfp, "  \"ptrace_dropped_events\": %llu,\n", (unsigned long long)g_ptrace_dropped_events);
        fprintf(sfp, "  \"ptrace_errors\": %llu,\n", (unsigned long long)g_ptrace_errors);
        fprintf(sfp, "  \"io_uring_calls\": %llu,\n", (unsigned long long)g_io_uring_calls);
        fprintf(sfp, "  \"unexpected_sigtrap_count\": %llu,\n", (unsigned long long)g_unexpected_sigtrap_count);
        fprintf(sfp, "  \"registered_case_tids\": [");
        for (int i = 0; i < g_registered_case_tid_count; ++i) {
            if (i) fputs(",", sfp);
            write_json_str(sfp, g_registered_case_tids[i]);
        }
        fprintf(sfp, "],\n");
        fprintf(sfp, "  \"bp_case_results\": {\n");
        for (int i = 0; i < g_bp_table_count; ++i) {
            bp_entry_t *be = &g_bp_table[i];
            fprintf(sfp, "    ");
            write_json_str(sfp, be->case_id);
            fprintf(sfp, ": {\"exec_matched\":%s,\"hit\":%s,\"orig_restored\":%s,\"resumed_cleanly\":%s,"
                    "\"si_code\":%d,\"expected_addr\":%llu,\"observed_pc\":%llu,"
                    "\"exec_tid\":%d,\"exec_starttime_ticks\":%llu,"
                    "\"hit_tid\":%d,\"hit_starttime_ticks\":%llu,\"kernel_exit_code\":%d}%s\n",
                    be->exec_matched ? "true" : "false",
                    be->hit ? "true" : "false",
                    be->orig_restored ? "true" : "false",
                    be->resumed_cleanly ? "true" : "false",
                    be->si_code,
                    (unsigned long long)be->expected_addr,
                    (unsigned long long)be->observed_pc,
                    be->exec_tid,
                    be->exec_starttime_ticks,
                    be->hit_tid,
                    be->hit_starttime_ticks,
                    be->kernel_exit_code,
                    (i + 1 < g_bp_table_count) ? "," : "");
        }
        fprintf(sfp, "  },\n");
        fprintf(sfp, "  \"inode_streams\": [\n");
        for (int i = 0; i < g_inode_count; ++i) {
            char full_hex[65];
            sha256_final_hex(&g_inodes[i].stream_sha, full_hex);
            fprintf(sfp, "    {\"inode\":%llu,\"bytes_total\":%llu,\"stream_sha256_full\":",
                    (unsigned long long)g_inodes[i].inode, (unsigned long long)g_inodes[i].total_bytes);
            write_json_str(sfp, full_hex);
            fprintf(sfp, ",\"truncated\":%s,\"multi_tuple\":%s,\"proto\":",
                    g_inodes[i].truncated ? "true" : "false",
                    g_inodes[i].multi_tuple ? "true" : "false");
            write_json_str(sfp, g_inodes[i].proto);
            fprintf(sfp, ",\"local_ip\":"); write_json_str(sfp, g_inodes[i].lip);
            fprintf(sfp, ",\"local_port\":%d,\"remote_ip\":", g_inodes[i].lport);
            write_json_str(sfp, g_inodes[i].rip);
            fprintf(sfp, ",\"remote_port\":%d}%s\n", g_inodes[i].rport, (i + 1 < g_inode_count) ? "," : "");
        }
        fprintf(sfp, "  ],\n");
        fprintf(sfp, "  \"tasks\": [\n");
        bool first_t = true;
        for (int i = 0; i < MAX_TASKS; ++i) {
            task_t *t = &g_tasks[i];
            if (!t->active) continue;
            if (!first_t) fputs(",\n", sfp);
            first_t = false;
            fprintf(sfp, "    {\"tid\":%d,\"tgid\":%d,\"parent_tid\":%d,\"starttime_ticks\":%llu,\"files_group_id\":%u,"
                    "\"has_live\":%s,\"live_lower_ns\":%llu,\"has_dead\":%s,\"dead_upper_ns\":%llu,\"exit_code\":%d,"
                    "\"bp_enabled\":%s,\"bp_hit\":%s,\"bp_orig_restored\":%s,\"bp_resumed_cleanly\":%s,"
                    "\"bp_si_code\":%d,\"bp_expected_addr\":%llu,\"bp_observed_pc\":%llu,\"comm\":",
                    t->tid, t->tgid, t->parent_tid, (unsigned long long)t->starttime_ticks, t->files_group_id,
                    t->has_live ? "true" : "false", (unsigned long long)t->live_lower_ns,
                    t->has_dead ? "true" : "false", (unsigned long long)t->dead_upper_ns, t->exit_code,
                    t->bp_enabled ? "true" : "false", t->bp_hit ? "true" : "false",
                    t->bp_orig_restored ? "true" : "false", t->bp_resumed_cleanly ? "true" : "false",
                    t->bp_si_code, (unsigned long long)t->bp_expected_addr, (unsigned long long)t->bp_observed_pc);
            write_json_str(sfp, t->comm);
            fprintf(sfp, ",\"exe\":"); write_json_str(sfp, t->exe);
            fprintf(sfp, ",\"cmdline\":"); write_json_str(sfp, t->cmdline);
            fputs("}", sfp);
        }
        fprintf(sfp, "\n  ]\n}\n");
        fclose(sfp);
    }

    return 0;
}
