#define _POSIX_C_SOURCE 199309L
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>          
#include <unistd.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <time.h>
#include <errno.h>
#include "kguard.skel.h"
// Single source of truth for sensitive-path keywords: config/sensitive_paths.yaml, compiled here via script/gen_sensitive_keywords_header.py (run by the build).
#include "sensitive_keywords_generated.h"

#define TYPE_EXEC         1
#define TYPE_FORK         2
#define TYPE_EXIT         3
#define TYPE_OPEN         4
#define TYPE_TCP_CONNECT  5
#define TYPE_TCP_CLOSE    6

#define TYPE_TCP_ACCEPT    7
#define TYPE_DUP_REDIRECT  8
#define TYPE_CREDS_CHANGE  9
#define TYPE_PTRACE        10
#define TYPE_MPROTECT_RWX  11
#define TYPE_MEMFD_CREATE  12
#define TYPE_UNLINK        13
#define TYPE_RENAME        14
#define TYPE_CHMOD         15
#define TYPE_MODULE_LOAD   16
#define TYPE_MODULE_UNLOAD 17
#define TYPE_RAW_SOCKET    18
#define TYPE_FILE_DENY     19

#define PID_HASH_SIZE 1024

// Per-process degree/feature tracking Keyed by (pid, start_time_ns) together, NOT pid alone. PIDs can be reused by the kernel, and start_time_ns is a unique identifier 

struct pid_degree_t {
    unsigned int pid;
    unsigned long long start_time_ns;
    int in_degree;
    int out_degree;
    float max_len;
    float max_entropy;
    int contains_sensitive;
    struct pid_degree_t *next;
};

static struct pid_degree_t *pid_table[PID_HASH_SIZE] = {NULL};

static void reset_entry(struct pid_degree_t *e, unsigned int pid, unsigned long long start_time_ns) {
    e->pid = pid;
    e->start_time_ns = start_time_ns;
    e->in_degree = 0;
    e->out_degree = 0;
    e->max_len = 0.0f;
    e->max_entropy = 0.0f;
    e->contains_sensitive = 0;
}

// Find the entry for (pid, start_time_ns). If `pid` exists in the table but belongs to a DIFFERENT start_time_ns, the PID has been reused by a new process — the stale entry is reset in place rather than aliased onto.
static struct pid_degree_t* get_or_create_pid_entry(unsigned int pid, unsigned long long start_time_ns) {
    unsigned int slot = pid % PID_HASH_SIZE;
    struct pid_degree_t *curr = pid_table[slot];

    while (curr) {
        if (curr->pid == pid) {
            long long diff = (long long)start_time_ns - (long long)curr->start_time_ns;
            if (curr->start_time_ns != start_time_ns && (diff > 2000000000LL || diff < 0)) { // if the start_time_ns is different and the difference is more than 2 seconds or negative, we assume the PID has been reused by a new process
                reset_entry(curr, pid, start_time_ns);
            }
            else {
                curr->start_time_ns = start_time_ns; //promote to true start time
            }
            return curr;
        }
        curr = curr->next;
    }

    struct pid_degree_t *new_entry = calloc(1, sizeof(struct pid_degree_t));
    if (!new_entry) return NULL;

    reset_entry(new_entry, pid, start_time_ns);
    new_entry->next = pid_table[slot];
    pid_table[slot] = new_entry;
    return new_entry;
}

// Shannon entropy over the raw bytes of a string: used to flag packed/encrypted/randomized looking paths and arguments
static double shannon_entropy(const char *s) {
    int counts[256] = {0};
    int n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        counts[*p]++;
        n++;
    }
    if (n == 0) return 0.0;
    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0) continue;
        double p = (double)counts[i] / n;
        entropy -= p * log2(p);
    }
    return entropy;
}

static int is_sensitive_str(const char *s) {
    for (size_t i = 0; i < sizeof(SENSITIVE_KEYWORDS) / sizeof(SENSITIVE_KEYWORDS[0]); i++) {
        if (strstr(s, SENSITIVE_KEYWORDS[i])) return 1;
    }
    return 0;
}

// Is dest_ip inside a private/RFC1918 range (10/8, 172.16/12, 192.168/16, 127/8 loopback)?
static int is_private_ip(unsigned int addr_be) {
    unsigned int h = ntohl(addr_be); // convert to host order
    unsigned char b0 = (h >> 24) & 0xFF;
    unsigned char b1 = (h >> 16) & 0xFF;
    if (b0 == 10) return 1;                        // 10.0.0.0/8
    if (b0 == 172 && b1 >= 16 && b1 <= 31) return 1; // 172.16.0.0/12
    if (b0 == 192 && b1 == 168) return 1;            // 192.168.0.0/16
    if (b0 == 127) return 1;                         // 127.0.0.0/8 loopback
    return 0;
}

// Is dest_port a common well-known port (HTTP, HTTPS, SSH, DNS, FTP, SMTP, NTP, IMAP, POP3, etc.)? 
// Used to flag connections that are more likely to be benign.
static int is_common_port(unsigned short port) {
    switch (port) {
        case 80: case 443: case 22: case 53: case 21:
        case 25: case 123: case 993: case 995: case 587:
            return 1;
        default:
            return 0;
    }
}

static void update_node_features(struct pid_degree_t *n, const char *target_str) { 
    if (!n || !target_str) return;

    float len = (float)strlen(target_str);
    if (len > n->max_len) n->max_len = len;

    float ent = (float)shannon_entropy(target_str);
    if (ent > n->max_entropy) n->max_entropy = ent;

    if (!n->contains_sensitive && is_sensitive_str(target_str)) {
        n->contains_sensitive = 1;
    }
}

struct event_t {
    unsigned int pid;
    unsigned int ppid;
    unsigned int uid;
    unsigned int gid;
    unsigned long long timestamp_ns;
    unsigned long long start_time_ns;
    unsigned int event_type;
    long long retval;
    char comm[16];
    char filename[256];
    unsigned int dest_ip;
    unsigned short dest_port;

    unsigned int src_ip;
    unsigned short src_port;
    unsigned char protocol;
    unsigned long long bytes_sent;
    unsigned long long bytes_recv;
    unsigned long long duration_ns;

    unsigned long long arg1;
    unsigned long long arg2;
    char extra_str[128];
};

FILE *jsonl_file = NULL;

// Section 3.6.2/3.6.3: intent_map fd is resolved once in main() and read-only here; src/user/intent_shim.py is the only writer via bpftool map update.
static int g_intent_map_fd = -1;

// Mirrors struct intent_val_t in src/kernel/kguard.bpf.c.
struct intent_val_t {
    char task[128];
};

void generate_session_id(char *buf) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        sprintf(buf, "fallback-id-%d", getpid());
        return;
    }

    unsigned char random_data[16];
    // Check the return value of read()
    ssize_t bytes_read = read(fd, random_data, 16);
    close(fd);

    if (bytes_read != 16) {
        // If we didn't get 16 bytes, fallback to something safe
        sprintf(buf, "error-id-%d", getpid());
        return;
    }

    for (int i = 0; i < 16; i++) {
        sprintf(buf + (i * 2), "%02x", random_data[i]);
    }
    buf[32] = '\0';
}

static void read_cmdline(pid_t pid, char *buf, size_t size)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        buf[0] = '\0';
        return;
    }

    size_t n = fread(buf, 1, size - 1, fp);
    fclose(fp);

    buf[n] = '\0';

    /* /proc/<pid>/cmdline separates args with '\0' */
    for (size_t i = 0; i < n; i++) {
        if (buf[i] == '\0')
            buf[i] = ' ';
    }
}

// This function is used to escape special characters in strings before writing them to JSONL files. 
// It handles quotes, backslashes, newlines, and tabs, while dropping other control characters to ensure valid JSON output.
static const char *json_escape(const char *in) {
    static char bufs[6][300];
    static int slot = 0;
    char *out = bufs[slot];
    slot = (slot + 1) % 6;

    size_t j = 0;
    for (size_t i = 0; in[i] != '\0' && j < sizeof(bufs[0]) - 2; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c == '\n') {
            out[j++] = '\\'; out[j++] = 'n';
        } else if (c == '\t') {
            out[j++] = '\\'; out[j++] = 't';
        } else if (c < 0x20) {
            continue; // drop other control chars rather than emit invalid JSON
        } else {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
    return out;
}

static int handle_event(void *ctx, void *data, size_t sz) {
    struct event_t *e = data;
    char ip_str[INET_ADDRSTRLEN] = "";      // dest IP, human-readable, left intentionally empty for non-network events
    char src_ip_str[INET_ADDRSTRLEN] = "";  // source IP, only meaningful for TYPE_TCP_CLOSE, left intentionally empty for non-network events

    if (e->event_type == TYPE_TCP_CONNECT || e->event_type == TYPE_TCP_CLOSE ||
        e->event_type == TYPE_TCP_ACCEPT  || e->event_type == TYPE_DUP_REDIRECT) {
        struct in_addr addr = { .s_addr = e->dest_ip };
        inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str));
    }
    if (e->event_type == TYPE_TCP_CLOSE || e->event_type == TYPE_TCP_ACCEPT ||
        e->event_type == TYPE_DUP_REDIRECT) {
        struct in_addr src_addr = { .s_addr = e->src_ip };
        inet_ntop(AF_INET, &src_addr, src_ip_str, sizeof(src_ip_str));
    }

    struct pid_degree_t *proc_stats = get_or_create_pid_entry(e->pid, e->start_time_ns);

    struct intent_val_t intent_val;
    int has_intent = 0;
    if (e->event_type == TYPE_OPEN && g_intent_map_fd >= 0) {
        if (bpf_map_lookup_elem(g_intent_map_fd, &e->pid, &intent_val) == 0) {
            intent_val.task[sizeof(intent_val.task) - 1] = '\0'; // defensive NUL-terminate
            has_intent = 1;
        }
    }

    switch (e->event_type) {
        case TYPE_EXEC:
            if (proc_stats) {
                proc_stats->out_degree++;
                update_node_features(proc_stats, e->filename);
                if (e->extra_str[0] != '\0') { 
                    update_node_features(proc_stats, e->extra_str);
                }
                if (e->extra_str[64] != '\0') {
                    update_node_features(proc_stats, e->extra_str + 64);
                }
            }
            break;
        case TYPE_OPEN:
            if (proc_stats) {
                proc_stats->out_degree++;
                update_node_features(proc_stats, e->filename);
            }
            break;
        case TYPE_FORK: {
            unsigned int child_pid = (unsigned int)e->retval;
            // The kernel (tp_btf/sched_process_fork) now reports the child's TRUE start_time_ns in arg1,
            // so the child's entry is keyed identically to every later event from that child.
            // arg1 == 0 only if an older BPF object is in use; fall back to the parent's start time.
            unsigned long long child_start = e->arg1 ? e->arg1 : e->start_time_ns;

            if (proc_stats) {
                proc_stats->out_degree++;
            }
            struct pid_degree_t *child_stats = get_or_create_pid_entry(child_pid, child_start);
            if (child_stats) child_stats->in_degree++;
            break;
        }
        case TYPE_EXIT:
            break;
        case TYPE_TCP_CLOSE:
            // intentionally no degree update as TYPE_TCP_CONNECT already
            // counted this edge when the connection opened. TCP_CLOSE just caries the metadata
            break;
        case TYPE_TCP_CONNECT:
            if (proc_stats) {
                char target_buf[INET_ADDRSTRLEN + 8];
                snprintf(target_buf, sizeof(target_buf), "%s:%u", ip_str, e->dest_port);
                proc_stats->out_degree++;
                update_node_features(proc_stats, target_buf);
            }
            break;
        case TYPE_TCP_ACCEPT:
            // inbound connection counts as an in_degree edge (someone
            // connected TO this process), mirroring how TYPE_TCP_CONNECT
            // counts an out_degree edge for outbound connections.
            if (proc_stats) {
                char target_buf[INET_ADDRSTRLEN + 8];
                snprintf(target_buf, sizeof(target_buf), "%s:%u", ip_str, e->dest_port);
                proc_stats->in_degree++;
                update_node_features(proc_stats, target_buf);
            }
            break;
        case TYPE_DUP_REDIRECT:
        case TYPE_CREDS_CHANGE:
        case TYPE_PTRACE:
        case TYPE_MPROTECT_RWX:
        case TYPE_MEMFD_CREATE:
        case TYPE_UNLINK:
        case TYPE_RENAME:
        case TYPE_CHMOD:
        case TYPE_MODULE_LOAD:
        case TYPE_MODULE_UNLOAD:
        case TYPE_RAW_SOCKET:
        case TYPE_FILE_DENY:
            // these events are security signals, not process/
            // file/network graph edges hence there is intentionally no degree update.
            // They still get their own jsonl records though.
            break;
        default:
            break;
    }

    int out_degree = proc_stats ? proc_stats->out_degree : 0;
    int in_degree = proc_stats ? proc_stats->in_degree : 0;
    int connections = out_degree + in_degree;
    float max_len = proc_stats ? proc_stats->max_len : 0.0f;
    float max_entropy = proc_stats ? proc_stats->max_entropy : 0.0f;
    int contains_sensitive = proc_stats ? proc_stats->contains_sensitive : 0;

    // Get wall time as a float (seconds since epoch)
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    double wall_time = ts.tv_sec + (ts.tv_nsec / 1e9);
    printf("{\"timestamp_ns\": %llu, \"start_time_ns\": %llu, \"type_id\": %u, \"out_degree\": %d, \"in_degree\": %d, ",
           e->timestamp_ns, e->start_time_ns, e->event_type, out_degree, in_degree);

    switch (e->event_type) {
        case TYPE_EXEC:
            printf("\"event\": \"EXEC\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", \"target\": \"%s\"}\n",
                   e->pid, e->ppid, e->uid, e->gid, e->comm, e->filename);
            break;
        case TYPE_OPEN: {
            // arg1 = open flags. O_RDWR sets both; write alone couldn't tell it apart from a write-only open.
            int accmode = (int)(e->arg1 & O_ACCMODE);
            const char *can_read = accmode != O_WRONLY ? "true" : "false";
            const char *can_write = accmode != O_RDONLY ? "true" : "false";
            if (has_intent) {
                printf("\"event\": \"OPEN\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", \"target\": \"%s\", \"assigned_fd\": %lld, \"read\": %s, \"write\": %s, \"intent\": \"%s\"}\n",
                       e->pid, e->ppid, e->uid, e->gid, e->comm, e->filename, e->retval, can_read, can_write, json_escape(intent_val.task));
            } else {
                printf("\"event\": \"OPEN\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", \"target\": \"%s\", \"assigned_fd\": %lld, \"read\": %s, \"write\": %s, \"intent\": null}\n",
                       e->pid, e->ppid, e->uid, e->gid, e->comm, e->filename, e->retval, can_read, can_write);
            }
            break;
        }
        case TYPE_FORK:
            printf("\"event\": \"FORK\", \"pid\": %u, \"ppid\": %u, \"comm\": \"%s\", \"child_pid\": %lld, \"child_start_time_ns\": %llu}\n",
                   e->pid, e->ppid, e->comm, e->retval, e->arg1);
            break;
        case TYPE_EXIT:
            printf("\"event\": \"EXIT\", \"pid\": %u, \"comm\": \"%s\", \"exit_code\": %lld}\n",
                   e->pid, e->comm, e->retval);
            break;
        case TYPE_TCP_CONNECT:
            printf("\"event\": \"NET_CONNECT\", \"pid\": %u, \"comm\": \"%s\", \"dest_ip\": \"%s\", \"dest_port\": %u}\n",
                   e->pid, e->comm, ip_str, e->dest_port);
            break;
        case TYPE_TCP_CLOSE:
            printf("\"event\": \"NET_CLOSE\", \"pid\": %u, \"comm\": \"%s\", \"src\": \"%s:%u\", "
                   "\"dest_ip\": \"%s\", \"dest_port\": %u, "
                   "\"bytes_sent\": %llu, \"bytes_recv\": %llu, \"duration_ns\": %llu, \"duration_ms\": %.3f}\n",
                   e->pid, e->comm, src_ip_str, e->src_port, ip_str, e->dest_port,
                   e->bytes_sent, e->bytes_recv, e->duration_ns, e->duration_ns / 1e6);
            break;
        case TYPE_DUP_REDIRECT:
            printf("\"event\": \"FD_REDIRECT\", \"pid\": %u, \"ppid\": %u, \"comm\": \"%s\", "
           	   "\"redirected_fd\": %lld, \"socket_fd\": %llu, \"src_ip\": \"%s\", \"src_port\": %u, "
                   "\"dest_ip\": \"%s\", \"dest_port\": %u}\n",
                   e->pid, e->ppid, e->comm, e->retval, e->arg1, src_ip_str, e->src_port, ip_str, e->dest_port);
            break;
        case TYPE_TCP_ACCEPT:
            printf("\"event\": \"NET_ACCEPT\", \"pid\": %u, \"ppid\": %u, \"comm\": \"%s\", "
                   "\"src_ip\": \"%s\", \"src_port\": %u, \"remote_ip\": \"%s\", \"remote_port\": %u}\n",
                   e->pid, e->ppid, e->comm, src_ip_str, e->src_port, ip_str, e->dest_port);
            break;
        case TYPE_CREDS_CHANGE:
            printf("\"event\": \"CREDS_CHANGE\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", "
                   "\"old_uid\": %llu, \"new_uid\": %llu, \"target\": \"%s\"}\n",
                   e->pid, e->ppid, e->uid, e->gid, e->comm, e->arg2, e->arg1, e->filename);
            break;
        case TYPE_PTRACE:
            printf("\"event\": \"PTRACE\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", "
                   "\"request\": %llu, \"target_pid\": %lld, \"target\": \"%s\"}\n",
                   e->pid, e->ppid, e->uid, e->gid, e->comm, e->arg1, e->retval, e->filename);
            break;
        case TYPE_MPROTECT_RWX:
            printf("\"event\": \"MPROTECT_RWX\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", "
                   "\"addr\": %llu, \"prot\": %llu, \"target\": \"%s\"}\n",
                   e->pid, e->ppid, e->uid, e->gid, e->comm, e->arg1, e->arg2, e->filename);
            break;
        case TYPE_MEMFD_CREATE:
            printf("\"event\": \"MEMFD_CREATE\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", "
                   "\"name\": \"%s\", \"flags\": %llu}\n",
                   e->pid, e->ppid, e->uid, e->gid, e->comm, e->filename, e->arg1);
            break;
        case TYPE_UNLINK:
            printf("\"event\": \"UNLINK\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", "
                   "\"target\": \"%s\", \"flags\": %llu}\n",
                   e->pid, e->ppid, e->uid, e->gid, e->comm, e->filename, e->arg1);
            break;
        case TYPE_RENAME:
            printf("\"event\": \"RENAME\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", "
                   "\"old_path\": \"%s\", \"new_path\": \"%s\", \"flags\": %llu}\n",
                   e->pid, e->ppid, e->uid, e->gid, e->comm, e->filename, e->extra_str, e->arg1);
            break;
        case TYPE_CHMOD:
            printf("\"event\": \"CHMOD\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", "
                   "\"target\": \"%s\", \"mode\": %llu}\n",
                   e->pid, e->ppid, e->uid, e->gid, e->comm, e->filename, e->arg1);
            break;
        case TYPE_MODULE_LOAD:
            printf("\"event\": \"MODULE_LOAD\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", "
                   "\"module\": \"%s\", \"arg1\": %llu}\n",
                   e->pid, e->ppid, e->uid, e->gid, e->comm, e->filename, e->arg1);
            break;
        case TYPE_MODULE_UNLOAD:
            printf("\"event\": \"MODULE_UNLOAD\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", "
                   "\"module_name\": \"%s\", \"flags\": %llu}\n",
                   e->pid, e->ppid, e->uid, e->gid, e->comm, e->filename, e->arg1);
            break;
        case TYPE_RAW_SOCKET:
            printf("\"event\": \"RAW_SOCKET\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", "
                   "\"target\": \"%s\", \"family\": %llu, \"protocol\": %llu}\n",
                   e->pid, e->ppid, e->uid, e->gid, e->comm, e->filename, e->arg1, e->arg2);
            break;
        case TYPE_FILE_DENY: {
            // arg1 = action (see KG_ACT_* in kguard.bpf.c), arg2 = mask of unjustified deny patterns
            static const char *const acts[] = { "audit", "denied", "denied_kill", "killed" };
            const char *act = e->arg1 < 4 ? acts[e->arg1] : "unknown";
            printf("\"event\": \"FILE_DENY\", \"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", "
                   "\"target\": \"%s\", \"action\": \"%s\", \"pattern_mask\": %llu}\n",
                   e->pid, e->ppid, e->uid, e->gid, e->comm, json_escape(e->filename), act, e->arg2);
            break;
        }
        default:
            printf("\"event\": \"UNKNOWN\"}\n");
            break;
    }
    fflush(stdout);
    
    const char *event_str = "UNKNOWN";
    switch (e->event_type) {
        case TYPE_EXEC:        event_str = "EXEC";        break;
        case TYPE_FORK:        event_str = "FORK";        break;
        case TYPE_EXIT:        event_str = "EXIT";        break;
        case TYPE_OPEN:        event_str = "OPEN";        break;
        case TYPE_TCP_CONNECT: event_str = "NET_CONNECT"; break;
        case TYPE_TCP_CLOSE:   event_str = "NET_CLOSE";   break;
        case TYPE_TCP_ACCEPT:  event_str = "NET_ACCEPT";  break;
        case TYPE_DUP_REDIRECT: event_str = "FD_REDIRECT"; break;
        case TYPE_CREDS_CHANGE: event_str = "CREDS_CHANGE"; break;
        case TYPE_PTRACE:       event_str = "PTRACE";       break;
        case TYPE_MPROTECT_RWX: event_str = "MPROTECT_RWX"; break;
        case TYPE_MEMFD_CREATE: event_str = "MEMFD_CREATE"; break;
        case TYPE_UNLINK:       event_str = "UNLINK";       break;
        case TYPE_RENAME:       event_str = "RENAME";       break;
        case TYPE_CHMOD:        event_str = "CHMOD";        break;
        case TYPE_MODULE_LOAD:  event_str = "MODULE_LOAD";  break;
        case TYPE_MODULE_UNLOAD: event_str = "MODULE_UNLOAD"; break;
        case TYPE_RAW_SOCKET:   event_str = "RAW_SOCKET";   break;
        case TYPE_FILE_DENY:    event_str = "FILE_DENY";    break;
    }

    // This is just logging to stdout for human inspection, not the ML model. The ML model gets its own JSONL records below.
    // printf("[%s] {\"timestamp_ns\": %llu, \"pid\": %u, \"comm\": \"%s\" \n", event_str, e->timestamp_ns, e->pid, e->comm);
    // fflush(stdout);

    const char *status = "RUNNING"; // Default baseline
    switch (e->event_type) {
        case TYPE_EXEC:        status = "EXECUTED"; break;
        case TYPE_FORK:        status = "FORKED";   break;
        case TYPE_EXIT:        status = "EXITED";   break;
        case TYPE_TCP_CONNECT: status = "NETWORK";  break;
        case TYPE_TCP_CLOSE:   status = "NET_CLOSED"; break;
        case TYPE_TCP_ACCEPT:  status = "NET_INBOUND"; break;
        case TYPE_DUP_REDIRECT:
        case TYPE_CREDS_CHANGE:
        case TYPE_PTRACE:
        case TYPE_MPROTECT_RWX:
        case TYPE_MEMFD_CREATE:
        case TYPE_UNLINK:
        case TYPE_RENAME:
        case TYPE_CHMOD:
        case TYPE_MODULE_LOAD:
        case TYPE_MODULE_UNLOAD:
        case TYPE_RAW_SOCKET:
        case TYPE_FILE_DENY:
            status = "SECURITY_EVENT";
            break;
    }


    unsigned long long total_bytes = e->bytes_sent + e->bytes_recv;
    double duration_ms = e->duration_ns / 1e6;
    double duration_s  = e->duration_ns / 1e9;

    // Ratio of bytes sent to bytes received. 
   double send_recv_ratio = (e->bytes_recv > 0)
        ? (double)e->bytes_sent / (double)e->bytes_recv
        : (e->bytes_sent > 0 ? 999.0 : 0.0);
    int dest_is_private = is_private_ip(e->dest_ip);
    int dest_is_common_port = is_common_port(e->dest_port);

    const char *label = "BENIGN"; // Default assumption

    if (contains_sensitive && max_entropy > 5.0) { //assumption of higher risk criterion
        label = "SUSPECT_OBFUSCATION";
    }
    else if (strcmp(e->comm, "nc") == 0 || strcmp(e->comm, "ncat") == 0) {//common netcat binaries
        label = "RISK_REVERSE_SHELL";
    }
    else if (e->event_type == TYPE_TCP_CLOSE) {
        int shell_like_comm =
            strcmp(e->comm, "sh") == 0   || strcmp(e->comm, "bash") == 0 ||
            strcmp(e->comm, "dash") == 0 || strcmp(e->comm, "zsh") == 0 ||
            strcmp(e->comm, "socat") == 0;

        if (shell_like_comm && !dest_is_common_port) {
            // A shell binary itself holding a live socket to a non-standard
            // port is the single strongest reverse-shell signal there is
            label = "RISK_REVERSE_SHELL";
        }
        else if (!dest_is_common_port && !dest_is_private && duration_s > 30.0 && total_bytes > 0) {
            // Long-lived connection out to a public IP on an unusual port:
            // classic C2 beacon / lingering shell shape, even if the comm
            // name looks innocuous (attackers rarely leave it named "nc").
            label = "SUSPECT_C2_BEACON";
        }
    }
    else if (e->event_type == TYPE_DUP_REDIRECT) {
        // the kernel side only ever emits this event when it already
        // confirmed a live socket got dup'd onto fd 0/1/2
        label = "CRITICAL_REVERSE_SHELL_FD_REDIRECT";
    }
    else if (e->event_type == TYPE_CREDS_CHANGE) {
        // arg1 = new uid, arg2 = old uid (see handle_commit_creds in kguard.bpf.c)
        if (e->arg1 == 0 && e->arg2 != 0) {
            label = "RISK_PRIV_ESCALATION_TO_ROOT";
        } else {
            label = "INFO_UID_CHANGE";
        }
    }
    else if (e->event_type == TYPE_PTRACE) {
        // Not every ptrace() call is malicious (debuggers use it constantly),
        // so this is flagged as SUSPECT rather than RISK/CRITICAL — treat it
        // as a feature for the model rather than a verdict on its own.
        label = "SUSPECT_PTRACE";
    }
    else if (e->event_type == TYPE_MPROTECT_RWX) {
        // Kernel side already filtered for the W+X combination specifically.
        label = "SUSPECT_RWX_MPROTECT";
    }
    else if (e->event_type == TYPE_MEMFD_CREATE) {
        label = "SUSPECT_FILELESS_EXEC_PREP";
    }
    else if (e->event_type == TYPE_UNLINK) {
        // A plain delete is mostly noise but a delete of something that looked
        // sensitive (matched by the same keyword scan used for OPEN/EXEC
        // targets) is a much stronger anti-forensics signal.
        label = contains_sensitive ? "SUSPECT_ANTI_FORENSICS" : "INFO_FILE_DELETE";
    }
    else if (e->event_type == TYPE_RENAME) {
        label = "INFO_FILE_RENAME";
    }
    else if (e->event_type == TYPE_CHMOD) {
        // setuid (04000) / setgid (02000) bits being added is the actual
        // backdoor pattern whereas a plain permission tweak isn't.
        unsigned long long mode = e->arg1;
        label = (mode & 06000) ? "RISK_SETUID_BIT_SET" : "INFO_CHMOD";
    }
    else if (e->event_type == TYPE_MODULE_LOAD) {
        // Loading kernel code is high-severity basically unconditionally hence
        // no further heuristic filtering applied here on purpose.
        label = "RISK_KERNEL_MODULE_LOAD";
    }
    else if (e->event_type == TYPE_MODULE_UNLOAD) {
        label = "RISK_KERNEL_MODULE_UNLOAD";
    }
    else if (e->event_type == TYPE_RAW_SOCKET) {
        label = "SUSPECT_RAW_SOCKET";
    }
    // print in the CSV structure
    // session_id, ts_ns, wall_time, node_id, pid, uid, gid, comm, event, out_degree, in_degree, connections, max_len, max_entropy, contains_sensitive, status, label
    // printf("%s,%llu,%.6f,proc_%u_%llu,%u,%u,%u,\"%s\",\"%s\",%d,%d,%d,%.2f,%.2f,%d,\"%s\",\"%s\"\n",
    //        session_id,
    //        e->timestamp_ns,
    //        wall_time,
    //        e->pid, e->start_time_ns,
    //        e->pid, e->uid, e->gid,
    //        e->comm,
    //        event_str,
    //        out_degree,
    //        in_degree,
    //        connections,
    //        max_len,
    //        max_entropy,
    //        contains_sensitive,
    //        status,
    //        label);

    // Write the JSONL record to the file if it's open
    if (jsonl_file) {
        // extra_str holds two fixed 64-byte argv slots ONLY for TYPE_EXEC
        // (see handle_execve in kguard.bpf.c) — split them out explicitly
        // here rather than only exposing the combined raw buffer, which
        // would silently truncate at the first NUL and lose argv[2].
        char argv1[65] = {0};
        char argv2[65] = {0};
        if (e->event_type == TYPE_EXEC) {
            memcpy(argv1, e->extra_str, 64);
            argv1[64] = '\0';
            memcpy(argv2, e->extra_str + 64, 64);
            argv2[64] = '\0';
        }

        fprintf(jsonl_file,
            "{\"timestamp_ns\": %llu, \"wall_time\": %.6f, \"node_id\": \"proc_%u_%llu\", "
            "\"event\": \"%s\", \"event_type_id\": %u, "
            "\"pid\": %u, \"ppid\": %u, \"uid\": %u, \"gid\": %u, \"comm\": \"%s\", "
            "\"retval\": %lld, \"filename\": \"%s\", \"extra_str\": \"%s\", "
            "\"argv1\": \"%s\", \"argv2\": \"%s\", \"arg1\": %llu, \"arg2\": %llu, "
            "\"protocol\": %u, \"src_ip\": \"%s\", \"src_port\": %u, \"dest_ip\": \"%s\", \"dest_port\": %u, "
            "\"dest_is_private\": %d, \"dest_is_common_port\": %d, "
            "\"bytes_sent\": %llu, \"bytes_recv\": %llu, \"total_bytes\": %llu, \"send_recv_ratio\": %.4f, "
            "\"duration_ns\": %llu, \"duration_ms\": %.3f, "
            "\"out_degree\": %d, \"in_degree\": %d, \"connections\": %d, "
            "\"max_len\": %.2f, \"max_entropy\": %.2f, \"contains_sensitive\": %d, "
            "\"status\": \"%s\", \"label\": \"%s\"}\n",
            e->timestamp_ns, wall_time, e->pid, e->start_time_ns,
            event_str, e->event_type,
            e->pid, e->ppid, e->uid, e->gid, json_escape(e->comm),
            e->retval, json_escape(e->filename), json_escape(e->extra_str),
            json_escape(argv1), json_escape(argv2), e->arg1, e->arg2,
            e->protocol, src_ip_str, e->src_port, ip_str, e->dest_port,
            dest_is_private, dest_is_common_port,
            e->bytes_sent, e->bytes_recv, total_bytes, send_recv_ratio,
            e->duration_ns, duration_ms,
            out_degree, in_degree, connections,
            max_len, max_entropy, contains_sensitive,
            status, label
        );
        fflush(jsonl_file);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Level 2 (kernel-side) enforcement setup. See --help / README "Enforcement".
// ---------------------------------------------------------------------------
enum kmode { KM_OFF, KM_AUDIT, KM_DENY, KM_DENY_KILL, KM_AUTO };

// Mirrors KG_MODE_* / struct kg_cfg_t / struct kg_pat_t in kguard.bpf.c.
#define KG_MODE_AUDIT     0
#define KG_MODE_DENY      1
#define KG_MODE_DENY_KILL 2
#define KG_PAT_LEN        48
struct kg_cfg_t { unsigned int mode; unsigned int use_tp_fallback; };
struct kg_pat_t { char s[KG_PAT_LEN]; unsigned int len; unsigned int kind; unsigned int idx; };

static int parse_kmode(const char *v, enum kmode *out) {
    if (!strcmp(v, "off"))            *out = KM_OFF;
    else if (!strcmp(v, "audit"))     *out = KM_AUDIT;
    else if (!strcmp(v, "deny"))      *out = KM_DENY;
    else if (!strcmp(v, "deny-kill")) *out = KM_DENY_KILL;
    else if (!strcmp(v, "auto"))      *out = KM_AUTO;
    else return -1;
    return 0;
}

static void usage(const char *argv0) {
    fprintf(stderr,
        "Usage: %s [--kernel-enforce off|audit|deny|deny-kill|auto]\n"
        "  off        (default) monitoring only; no kernel-side enforcement\n"
        "  audit      log FILE_DENY events for would-be denials, never block\n"
        "  deny       return -EPERM from open() for unjustified sensitive opens (needs BPF LSM)\n"
        "  deny-kill  deny, and SIGKILL the process (needs BPF LSM)\n"
        "  auto       deny if BPF LSM is active, otherwise the weaker tracepoint SIGKILL fallback\n"
        "Also settable via KGUARD_KERNEL_ENFORCE. Applies only to PIDs registered through IntentShim.\n"
        "Switch at runtime: bpftool map update name kguard_cfg key 0 0 0 0 value <0|1|2> 0 0 0 <fallback 0|1> 0 0 0\n",
        argv0);
}

// A BPF LSM program loads fine even when "bpf" is missing from the boot-time lsm= list, but it is then never invoked, which would look like enforcement while enforcing nothing. So check explicitly.
static int bpf_lsm_active(void) {
    char buf[512] = {0};
    FILE *f = fopen("/sys/kernel/security/lsm", "r");
    if (!f) return 0;
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    for (char *tok = strtok(buf, ", \n"); tok; tok = strtok(NULL, ", \n"))
        if (!strcmp(tok, "bpf")) return 1;
    return 0;
}

static int load_kernel_tables(struct kguard_bpf *skel, const struct kg_cfg_t *cfg) {
    int cfg_fd = bpf_map__fd(skel->maps.kguard_cfg);
    int pat_fd = bpf_map__fd(skel->maps.kg_pats);
    unsigned int zero = 0;
    if (bpf_map_update_elem(cfg_fd, &zero, cfg, BPF_ANY)) return -errno;

    for (unsigned int i = 0; i < KGUARD_KERNEL_PATTERN_COUNT; i++) {
        struct kg_pat_t p;
        memset(&p, 0, sizeof(p));
        size_t len = strlen(KGUARD_KERNEL_PATTERNS[i].s);
        if (len == 0 || len >= KG_PAT_LEN) {
            fprintf(stderr, "kernel pattern %u too long/empty, refusing to start\n", i);
            return -EINVAL;
        }
        memcpy(p.s, KGUARD_KERNEL_PATTERNS[i].s, len);
        p.len = (unsigned int)len;
        p.kind = KGUARD_KERNEL_PATTERNS[i].kind;
        p.idx = KGUARD_KERNEL_PATTERNS[i].idx;
        if (bpf_map_update_elem(pat_fd, &i, &p, BPF_ANY)) return -errno;
    }
    return 0;
}

int main(int argc, char **argv) {
    struct kguard_bpf *skel;
    struct ring_buffer *rb = NULL;
    int err;

    enum kmode kmode = KM_OFF;
    const char *env_mode = getenv("KGUARD_KERNEL_ENFORCE");
    if (env_mode && parse_kmode(env_mode, &kmode)) {
        fprintf(stderr, "Unknown KGUARD_KERNEL_ENFORCE=%s\n", env_mode);
        usage(argv[0]);
        return 2;
    }
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--kernel-enforce") && i + 1 < argc) {
            if (parse_kmode(argv[++i], &kmode)) { usage(argv[0]); return 2; }
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    // Resolve the effective level BEFORE loading, so a request for hard enforcement never degrades silently.
    int lsm_ok = bpf_lsm_active();
    int load_lsm = 0, use_fallback = 0;
    struct kg_cfg_t kcfg = { .mode = KG_MODE_AUDIT, .use_tp_fallback = 0 };
    const char *level_desc = "off (monitoring only)";
    switch (kmode) {
    case KM_OFF:
        break;
    case KM_AUDIT:
        kcfg.mode = KG_MODE_AUDIT;
        load_lsm = lsm_ok; use_fallback = !lsm_ok;
        level_desc = lsm_ok ? "audit via BPF LSM (log only)" : "audit via tracepoint fallback (log only)";
        break;
    case KM_DENY:
    case KM_DENY_KILL:
        if (!lsm_ok) {
            fprintf(stderr, "[K-Guard] --kernel-enforce %s needs BPF LSM, but \"bpf\" is not in "
                            "/sys/kernel/security/lsm. Boot with CONFIG_BPF_LSM=y and lsm=...,bpf, "
                            "or use --kernel-enforce auto for the weaker fallback.\n",
                    kmode == KM_DENY ? "deny" : "deny-kill");
            return 1;
        }
        kcfg.mode = kmode == KM_DENY ? KG_MODE_DENY : KG_MODE_DENY_KILL;
        load_lsm = 1;
        level_desc = kmode == KM_DENY ? "deny via BPF LSM (-EPERM)" : "deny-kill via BPF LSM (-EPERM + SIGKILL)";
        break;
    case KM_AUTO:
        if (lsm_ok) {
            kcfg.mode = KG_MODE_DENY; load_lsm = 1;
            level_desc = "auto: deny via BPF LSM (-EPERM)";
        } else {
            kcfg.mode = KG_MODE_DENY_KILL; use_fallback = 1;
            level_desc = "auto: BPF LSM unavailable, using tracepoint SIGKILL fallback "
                         "(WEAKER: open already happened, raw path string only)";
        }
        break;
    }
    kcfg.use_tp_fallback = use_fallback;

    time_t raw_time = time(NULL);
    struct tm *time_info = localtime(&raw_time);

    // Ensure ./logs exists so a fresh checkout doesn't fail on the first run just
    // because the (gitignored) logs/ directory hasn't been created yet.
    if (mkdir("./logs", 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "Failed to create ./logs directory: %s\n", strerror(errno));
        return 1;
    }

    char filepath[256];
    snprintf(filepath, sizeof(filepath), "./logs/session_%04d_%02d_%02d_%02d_%02d_%02d.jsonl",
             time_info->tm_year + 1900,
             time_info->tm_mon + 1,
             time_info->tm_mday,
             time_info->tm_hour,
             time_info->tm_min,
             time_info->tm_sec);

    jsonl_file = fopen(filepath, "w");
    if (!jsonl_file) {
        fprintf(stderr, "Failed to create ML log file: %s\n", filepath);
        return 1;
    }

    struct rlimit rlim = { .rlim_cur = RLIM_INFINITY, .rlim_max = RLIM_INFINITY };
    setrlimit(RLIMIT_MEMLOCK, &rlim);

    skel = kguard_bpf__open();
    if (!skel) {
        fprintf(stderr, "Failed to open K-Guard kernel skeleton\n");
        fclose(jsonl_file);
        return 1;
    }
    // The LSM program is only loaded/attached when it will actually be invoked.
    bpf_program__set_autoload(skel->progs.kguard_file_open, load_lsm);

    err = kguard_bpf__load(skel);
    if (err) {
        fprintf(stderr, "Failed to load K-Guard kernel skeleton%s\n",
                load_lsm ? " (is BPF LSM / bpf_d_path supported by this kernel?)" : "");
        kguard_bpf__destroy(skel);
        fclose(jsonl_file);
        return 1;
    }

    // Tables first, hooks second: the hook must never run against an empty pattern table.
    err = load_kernel_tables(skel, &kcfg);
    if (err) {
        fprintf(stderr, "Failed to populate kernel enforcement tables: %s\n", strerror(-err));
        kguard_bpf__destroy(skel);
        fclose(jsonl_file);
        return 1;
    }

    err = kguard_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to mount tracepoints\n");
        kguard_bpf__destroy(skel);
        fclose(jsonl_file);
        return 1;
    }
    fprintf(stderr, "[K-Guard] kernel enforcement: %s\n", level_desc);

    g_intent_map_fd = bpf_map__fd(skel->maps.intent_map);
    if (g_intent_map_fd < 0) {
        fprintf(stderr, "Warning: could not resolve intent_map fd — Intent-Aware "
                         "pipeline will be inactive (all OPEN events will report "
                         "\"intent\": null)\n");
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to open shared ring buffer\n");
        kguard_bpf__destroy(skel);
        fclose(jsonl_file);
        return 1;
    }

    while (1) {
        err = ring_buffer__poll(rb, 100);
        if (err < 0 && err != -EINTR) {
            break;
        }
    }

    ring_buffer__free(rb);
    kguard_bpf__destroy(skel);
    fclose(jsonl_file);
    return 0;
}