#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define STACK_SIZE (1024U * 1024U)
#define BRIDGE_NAME "mdbr0"
#define BRIDGE_CIDR "10.88.0.1/16"
#define CGROUP_BASE "/sys/fs/cgroup/mini-docker"

enum network_mode { NET_NONE = 0, NET_BRIDGE = 1 };

struct config {
    char rootfs[PATH_MAX];
    char name[64];
    char hostname[64];
    char **command;
    enum network_mode network;
    unsigned long long memory_bytes;
    double cpus;
    long pids_max;
    uid_t host_uid;
    gid_t host_gid;
    int gate_fd;
    char container_ip[32];
    char host_veth[16];
    char ip_path[PATH_MAX];
};

static volatile sig_atomic_t g_child = -1;

static void usage(const char *p)
{
    fprintf(stderr,
        "Usage:\n"
        "  sudo %s run --rootfs DIR --name NAME [options] -- COMMAND [ARGS...]\n\n"
        "Options:\n"
        "  --hostname NAME       Container hostname (default: NAME)\n"
        "  --network none|bridge Network namespace mode (default: none)\n"
        "  --memory SIZE         cgroup v2 memory limit, e.g. 256M, 1G\n"
        "  --cpus NUMBER         CPU quota, e.g. 0.5, 1, 2\n"
        "  --pids NUMBER         Maximum number of processes\n"
        "  --help                Show this help\n\n"
        "Example:\n"
        "  sudo %s run --rootfs ./rootfs --name demo --network bridge \\\n\n"
        "      --memory 512M --cpus 1 --pids 128 -- /bin/bash\n", p, p);
}

static int write_text(const char *path, const char *value)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t len = strlen(value);
    ssize_t n = write(fd, value, len);
    int saved = errno;
    close(fd);
    if (n != (ssize_t)len) {
        errno = (n < 0) ? saved : EIO;
        return -1;
    }
    return 0;
}

static int read_text(const char *path, char *buf, size_t size)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, size - 1);
    int saved = errno;
    close(fd);
    if (n < 0) { errno = saved; return -1; }
    buf[n] = '\0';
    return 0;
}

static int run_cmd(char *const argv[])
{
    pid_t p = fork();
    if (p < 0) return -1;
    if (p == 0) {
        execvp(argv[0], argv);
        perror(argv[0]);
        _exit(127);
    }
    int st;
    while (waitpid(p, &st, 0) < 0) {
        if (errno == EINTR) continue;
        return -1;
    }
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    return 128 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0);
}

static int find_ip(char *out, size_t n)
{
    const char *paths[] = {"/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", NULL};
    for (int i = 0; paths[i]; ++i) {
        if (access(paths[i], X_OK) == 0) {
            if (snprintf(out, n, "%s", paths[i]) >= (int)n) return -1;
            return 0;
        }
    }
    errno = ENOENT;
    return -1;
}

static int run_ip(const struct config *c, char *const args[])
{
    char *argv[16];
    size_t i = 0;
    argv[i++] = (char *)c->ip_path;
    while (args[i - 1] && i < 15) {
        argv[i] = args[i - 1];
        ++i;
    }
    argv[i] = NULL;
    int rc = run_cmd(argv);
    if (rc != 0) {
        fprintf(stderr, "mini-docker: ip command failed (exit %d)\n", rc);
        return -1;
    }
    return 0;
}

static int ensure_bridge(const struct config *c)
{
    char *show[] = {(char *)c->ip_path, "link", "show", BRIDGE_NAME, NULL};
    int exists = run_cmd(show) == 0;
    if (!exists) {
        char *add[] = {(char *)c->ip_path, "link", "add", "name", BRIDGE_NAME, "type", "bridge", NULL};
        if (run_cmd(add) != 0) return -1;
    }
    char *addr[] = {(char *)c->ip_path, "addr", "replace", BRIDGE_CIDR, "dev", BRIDGE_NAME, NULL};
    if (run_cmd(addr) != 0) return -1;
    char *up[] = {(char *)c->ip_path, "link", "set", BRIDGE_NAME, "up", NULL};
    if (run_cmd(up) != 0) return -1;
    return 0;
}

static int setup_host_veth(struct config *c, pid_t child)
{
    if (ensure_bridge(c) < 0) return -1;
    snprintf(c->host_veth, sizeof(c->host_veth), "mdv%08x", (unsigned)child);
    unsigned a = ((unsigned)child >> 8) % 253U + 1U;
    unsigned b = (unsigned)child % 253U + 2U;
    snprintf(c->container_ip, sizeof(c->container_ip), "10.88.%u.%u", a, b);

    char *add[] = {(char *)c->ip_path, "link", "add", c->host_veth,
                   "type", "veth", "peer", "name", "eth0", NULL};
    if (run_cmd(add) != 0) return -1;
    char *master[] = {(char *)c->ip_path, "link", "set", c->host_veth,
                      "master", BRIDGE_NAME, NULL};
    if (run_cmd(master) != 0) return -1;
    char *up[] = {(char *)c->ip_path, "link", "set", c->host_veth, "up", NULL};
    if (run_cmd(up) != 0) return -1;
    char pidbuf[32];
    snprintf(pidbuf, sizeof(pidbuf), "%ld", (long)child);
    char *move[] = {(char *)c->ip_path, "link", "set", "eth0", "netns", pidbuf, NULL};
    if (run_cmd(move) != 0) return -1;
    return 0;
}

static void cleanup_veth(const struct config *c)
{
    if (c->host_veth[0]) {
        char *del[] = {(char *)c->ip_path, "link", "del", (char *)c->host_veth, NULL};
        (void)run_cmd(del);
    }
}

static int write_uid_gid_maps(pid_t pid, uid_t uid, gid_t gid)
{
    char path[PATH_MAX], line[128];
    snprintf(path, sizeof(path), "/proc/%ld/setgroups", (long)pid);
    if (access(path, F_OK) == 0 && write_text(path, "deny") < 0 && errno != EINVAL) {
        perror("write setgroups"); return -1;
    }
    snprintf(path, sizeof(path), "/proc/%ld/uid_map", (long)pid);
    snprintf(line, sizeof(line), "0 %u 1\n", (unsigned)uid);
    if (write_text(path, line) < 0) { perror("write uid_map"); return -1; }
    snprintf(path, sizeof(path), "/proc/%ld/gid_map", (long)pid);
    snprintf(line, sizeof(line), "0 %u 1\n", (unsigned)gid);
    if (write_text(path, line) < 0) { perror("write gid_map"); return -1; }
    return 0;
}

static int parse_size(const char *s, unsigned long long *out)
{
    char *end;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno || end == s) return -1;
    unsigned long long mul = 1;
    if (*end) {
        if (end[1] != '\0') return -1;
        switch (*end) {
            case 'K': case 'k': mul = 1024ULL; break;
            case 'M': case 'm': mul = 1024ULL * 1024ULL; break;
            case 'G': case 'g': mul = 1024ULL * 1024ULL * 1024ULL; break;
            default: return -1;
        }
    }
    if (v > ULLONG_MAX / mul) return -1;
    *out = v * mul;
    return 0;
}

static int enable_controller(const char *dir, const char *controller)
{
    char path[PATH_MAX], avail[512], enabled[512], entry[64];
    snprintf(path, sizeof(path), "%s/cgroup.controllers", dir);
    if (read_text(path, avail, sizeof(avail)) < 0) return -1;
    if (!strstr(avail, controller)) {
        fprintf(stderr, "mini-docker: cgroup controller '%s' unavailable in %s\n", controller, dir);
        errno = ENOENT; return -1;
    }
    snprintf(path, sizeof(path), "%s/cgroup.subtree_control", dir);
    if (read_text(path, enabled, sizeof(enabled)) < 0) return -1;
    if (strstr(enabled, controller)) return 0;
    snprintf(entry, sizeof(entry), "+%s", controller);
    if (write_text(path, entry) < 0) return -1;
    return 0;
}

static int setup_cgroup(const struct config *c, pid_t child, char *leaf, size_t leafsz)
{
    if (!c->memory_bytes && c->cpus <= 0.0 && c->pids_max <= 0) return 0;
    if (access("/sys/fs/cgroup/cgroup.controllers", R_OK) != 0) {
        fprintf(stderr, "mini-docker: cgroup v2 is not mounted at /sys/fs/cgroup\n");
        return -1;
    }
    if (mkdir(CGROUP_BASE, 0755) < 0 && errno != EEXIST) { perror("mkdir cgroup base"); return -1; }
    if (enable_controller("/sys/fs/cgroup", "memory") < 0 && c->memory_bytes) { perror("enable memory controller"); return -1; }
    if (enable_controller("/sys/fs/cgroup", "cpu") < 0 && c->cpus > 0.0) { perror("enable cpu controller"); return -1; }
    if (enable_controller("/sys/fs/cgroup", "pids") < 0 && c->pids_max > 0) { perror("enable pids controller"); return -1; }
    if (enable_controller(CGROUP_BASE, "memory") < 0 && c->memory_bytes) { perror("enable child memory controller"); return -1; }
    if (enable_controller(CGROUP_BASE, "cpu") < 0 && c->cpus > 0.0) { perror("enable child cpu controller"); return -1; }
    if (enable_controller(CGROUP_BASE, "pids") < 0 && c->pids_max > 0) { perror("enable child pids controller"); return -1; }
    snprintf(leaf, leafsz, "%s/%s-%ld", CGROUP_BASE, c->name, (long)child);
    if (mkdir(leaf, 0755) < 0) { perror("mkdir container cgroup"); return -1; }
    char path[PATH_MAX], value[128];
    if (c->memory_bytes) {
        snprintf(path, sizeof(path), "%s/memory.max", leaf);
        snprintf(value, sizeof(value), "%llu", c->memory_bytes);
        if (write_text(path, value) < 0) { perror("write memory.max"); return -1; }
    }
    if (c->cpus > 0.0) {
        unsigned long long quota = (unsigned long long)(c->cpus * 100000.0);
        if (!quota) quota = 1;
        snprintf(path, sizeof(path), "%s/cpu.max", leaf);
        snprintf(value, sizeof(value), "%llu 100000", quota);
        if (write_text(path, value) < 0) { perror("write cpu.max"); return -1; }
    }
    if (c->pids_max > 0) {
        snprintf(path, sizeof(path), "%s/pids.max", leaf);
        snprintf(value, sizeof(value), "%ld", c->pids_max);
        if (write_text(path, value) < 0) { perror("write pids.max"); return -1; }
    }
    snprintf(path, sizeof(path), "%s/cgroup.procs", leaf);
    snprintf(value, sizeof(value), "%ld", (long)child);
    if (write_text(path, value) < 0) { perror("attach container to cgroup"); return -1; }
    return 0;
}

static void cleanup_cgroup(const char *leaf)
{
    if (leaf && *leaf) (void)rmdir(leaf);
}

static int join_path(char *out, size_t outsz, const char *a, const char *b)
{
    int n = snprintf(out, outsz, "%s/%s", a, b);
    if (n < 0 || (size_t)n >= outsz) { errno = ENAMETOOLONG; return -1; }
    return 0;
}

static int mount_device(const char *root, const char *dev)
{
    char devdir[PATH_MAX], target[PATH_MAX];
    if (join_path(devdir, sizeof(devdir), root, "dev") < 0 ||
        join_path(target, sizeof(target), devdir, dev) < 0) return -1;
    int fd = open(target, O_CREAT | O_RDONLY | O_CLOEXEC, 0666);
    if (fd >= 0) close(fd);
    char source[PATH_MAX];
    snprintf(source, sizeof(source), "/dev/%s", dev);
    return mount(source, target, NULL, MS_BIND, NULL);
}

static int setup_rootfs(const struct config *c)
{
    char devdir[PATH_MAX], tmpdir[PATH_MAX], procdir[PATH_MAX];
    if (join_path(devdir, sizeof(devdir), c->rootfs, "dev") < 0 ||
        join_path(tmpdir, sizeof(tmpdir), c->rootfs, "tmp") < 0 ||
        join_path(procdir, sizeof(procdir), c->rootfs, "proc") < 0) {
        perror("rootfs path too long"); return -1;
    }
    if (mkdir(devdir, 0755) < 0 && errno != EEXIST) { perror("mkdir rootfs/dev"); return -1; }
    if (mkdir(tmpdir, 01777) < 0 && errno != EEXIST) { perror("mkdir rootfs/tmp"); return -1; }
    if (mkdir(procdir, 0555) < 0 && errno != EEXIST) { perror("mkdir rootfs/proc"); return -1; }

    if (mount(c->rootfs, c->rootfs, NULL, MS_BIND | MS_REC, NULL) < 0) {
        perror("bind mount rootfs"); return -1;
    }
    if (mount("tmpfs", devdir, "tmpfs", MS_NOSUID, "mode=755,size=16m") < 0) {
        perror("mount tmpfs /dev"); return -1;
    }
    const char *devices[] = {"null", "zero", "random", "urandom", "tty", NULL};
    for (int i = 0; devices[i]; ++i) {
        if (mount_device(c->rootfs, devices[i]) < 0) {
            fprintf(stderr, "mini-docker: warning: cannot bind /dev/%s: %s\n", devices[i], strerror(errno));
        }
    }
    if (chdir(c->rootfs) < 0) { perror("chdir rootfs"); return -1; }
    if (mkdir(".oldroot", 0700) < 0 && errno != EEXIST) { perror("mkdir .oldroot"); return -1; }
    if (syscall(SYS_pivot_root, ".", ".oldroot") < 0) { perror("pivot_root"); return -1; }
    if (chdir("/") < 0) { perror("chdir /"); return -1; }
    if (umount2("/.oldroot", MNT_DETACH) < 0) { perror("detach old root"); return -1; }
    if (rmdir("/.oldroot") < 0) { perror("remove old root mountpoint"); return -1; }
    if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL) < 0) {
        perror("mount /proc"); return -1;
    }
    if (mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777,size=64m") < 0) {
        perror("mount /tmp"); return -1;
    }
    return 0;
}

static int drop_capabilities(void)
{
    for (int cap = 0; cap <= CAP_LAST_CAP; ++cap)
        (void)prctl(PR_CAPBSET_DROP, cap, 0, 0, 0);
    struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct data[2];
    memset(data, 0, sizeof(data));
    if (syscall(SYS_capset, &hdr, data) < 0) { perror("capset"); return -1; }
    return 0;
}

#define DENY_SYSCALL(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))

static int install_seccomp(void)
{
#if defined(__x86_64__)
    const uint32_t arch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    const uint32_t arch = AUDIT_ARCH_AARCH64;
#else
    fprintf(stderr, "mini-docker: seccomp architecture not supported by this build\n");
    errno = ENOTSUP; return -1;
#endif
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, arch, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#ifdef __NR_mount
        DENY_SYSCALL(__NR_mount),
#endif
#ifdef __NR_umount2
        DENY_SYSCALL(__NR_umount2),
#endif
#ifdef __NR_pivot_root
        DENY_SYSCALL(__NR_pivot_root),
#endif
#ifdef __NR_ptrace
        DENY_SYSCALL(__NR_ptrace),
#endif
#ifdef __NR_bpf
        DENY_SYSCALL(__NR_bpf),
#endif
#ifdef __NR_setns
        DENY_SYSCALL(__NR_setns),
#endif
#ifdef __NR_unshare
        DENY_SYSCALL(__NR_unshare),
#endif
#ifdef __NR_reboot
        DENY_SYSCALL(__NR_reboot),
#endif
#ifdef __NR_kexec_load
        DENY_SYSCALL(__NR_kexec_load),
#endif
#ifdef __NR_init_module
        DENY_SYSCALL(__NR_init_module),
#endif
#ifdef __NR_finit_module
        DENY_SYSCALL(__NR_finit_module),
#endif
#ifdef __NR_delete_module
        DENY_SYSCALL(__NR_delete_module),
#endif
#ifdef __NR_keyctl
        DENY_SYSCALL(__NR_keyctl),
#endif
#ifdef __NR_perf_event_open
        DENY_SYSCALL(__NR_perf_event_open),
#endif
#ifdef __NR_open_by_handle_at
        DENY_SYSCALL(__NR_open_by_handle_at),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog prog = { .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])), .filter = filter };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) { perror("PR_SET_NO_NEW_PRIVS"); return -1; }
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0) { perror("install seccomp"); return -1; }
    return 0;
}

static int child_network_setup(const struct config *c)
{
    char *lo[] = {"link", "set", "lo", "up", NULL};
    if (run_ip(c, lo) < 0) return -1;
    if (c->network == NET_BRIDGE) {
        char *up[] = {"link", "set", "eth0", "up", NULL};
        if (run_ip(c, up) < 0) return -1;
        char cidr[64]; snprintf(cidr, sizeof(cidr), "%s/16", c->container_ip);
        char *addr[] = {"addr", "add", cidr, "dev", "eth0", NULL};
        if (run_ip(c, addr) < 0) return -1;
        char *route[] = {"route", "add", "default", "via", "10.88.0.1", NULL};
        if (run_ip(c, route) < 0) return -1;
    }
    return 0;
}

static int container_main(void *opaque)
{
    struct config *c = opaque;
    char token;
    ssize_t n;
    do { n = read(c->gate_fd, &token, 1); } while (n < 0 && errno == EINTR);
    close(c->gate_fd);
    if (n != 1) { fprintf(stderr, "mini-docker: parent setup failed\n"); return 1; }

    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) { perror("make mounts private"); return 1; }
    if (sethostname(c->hostname, strlen(c->hostname)) < 0) { perror("sethostname"); return 1; }
    if (child_network_setup(c) < 0) return 1;
    if (setup_rootfs(c) < 0) return 1;
    if (drop_capabilities() < 0) return 1;
    if (install_seccomp() < 0) return 1;

    printf("mini-docker: entered '%s' (namespace PID %ld)\n", c->name, (long)getpid());
    fflush(stdout);
    execvp(c->command[0], c->command);
    perror("execvp command");
    return errno == ENOENT ? 127 : 126;
}

static void forward_signal(int sig)
{
    pid_t p = (pid_t)g_child;
    if (p > 0) (void)kill(p, SIGKILL);
    (void)sig;
}

static int valid_name(const char *s)
{
    if (!*s || strlen(s) > 40) return 0;
    for (; *s; ++s)
        if (!( (*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
               (*s >= '0' && *s <= '9') || *s == '-' || *s == '_')) return 0;
    return 1;
}

int main(int argc, char **argv)
{
    struct config c;
    memset(&c, 0, sizeof(c));
    c.network = NET_NONE;
    c.gate_fd = -1;
    int i = 2;
    if (argc < 3 || strcmp(argv[1], "run") != 0) { usage(argv[0]); return 2; }

    const char *root = NULL, *name = NULL, *hostname = NULL;
    while (i < argc && strcmp(argv[i], "--") != 0) {
        if (!strcmp(argv[i], "--help")) { usage(argv[0]); return 0; }
        if (i + 1 >= argc) { usage(argv[0]); return 2; }
        const char *opt = argv[i++], *val = argv[i++];
        if (!strcmp(opt, "--rootfs")) root = val;
        else if (!strcmp(opt, "--name")) name = val;
        else if (!strcmp(opt, "--hostname")) hostname = val;
        else if (!strcmp(opt, "--network")) {
            if (!strcmp(val, "none")) c.network = NET_NONE;
            else if (!strcmp(val, "bridge")) c.network = NET_BRIDGE;
            else { fprintf(stderr, "invalid network mode: %s\n", val); return 2; }
        } else if (!strcmp(opt, "--memory")) {
            if (parse_size(val, &c.memory_bytes) < 0 || c.memory_bytes == 0) { fprintf(stderr, "invalid memory limit\n"); return 2; }
        } else if (!strcmp(opt, "--cpus")) {
            char *end; errno = 0; c.cpus = strtod(val, &end);
            if (errno || *end || c.cpus <= 0.0 || c.cpus > 1024.0) { fprintf(stderr, "invalid CPU limit\n"); return 2; }
        } else if (!strcmp(opt, "--pids")) {
            char *end; errno = 0; c.pids_max = strtol(val, &end, 10);
            if (errno || *end || c.pids_max <= 0) { fprintf(stderr, "invalid PID limit\n"); return 2; }
        } else { fprintf(stderr, "unknown option: %s\n", opt); usage(argv[0]); return 2; }
    }
    if (i >= argc || strcmp(argv[i], "--") != 0 || i + 1 >= argc || !root || !name) {
        usage(argv[0]); return 2;
    }
    c.command = &argv[i + 1];
    if (!valid_name(name)) { fprintf(stderr, "invalid container name\n"); return 2; }
    snprintf(c.name, sizeof(c.name), "%s", name);
    snprintf(c.hostname, sizeof(c.hostname), "%s", hostname ? hostname : name);
    if (strlen(c.hostname) > 63) { fprintf(stderr, "hostname too long\n"); return 2; }
    if (!realpath(root, c.rootfs)) { perror("realpath rootfs"); return 1; }
    struct stat st;
    if (stat(c.rootfs, &st) < 0 || !S_ISDIR(st.st_mode)) { fprintf(stderr, "rootfs must be a directory\n"); return 1; }
    if (geteuid() != 0) { fprintf(stderr, "run this educational runtime with sudo\n"); return 1; }
    if (find_ip(c.ip_path, sizeof(c.ip_path)) < 0) {
        fprintf(stderr, "iproute2 is required: sudo apt install iproute2\n"); return 1;
    }
    c.host_uid = 65534; c.host_gid = 65534;
    const char *su = getenv("SUDO_UID"), *sg = getenv("SUDO_GID");
    if (su && sg) { c.host_uid = (uid_t)strtoul(su, NULL, 10); c.host_gid = (gid_t)strtoul(sg, NULL, 10); }

    int gate[2];
    if (pipe2(gate, O_CLOEXEC) < 0) { perror("pipe2"); return 1; }
    char *stack = malloc(STACK_SIZE);
    if (!stack) { perror("malloc stack"); return 1; }
    c.gate_fd = gate[0];
    int flags = CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWNET | SIGCHLD;
    pid_t child = clone(container_main, stack + STACK_SIZE, flags, &c);
    if (child < 0) { perror("clone (user namespaces may be disabled)"); close(gate[0]); close(gate[1]); free(stack); return 1; }
    close(gate[0]);
    g_child = child;
    struct sigaction sa; memset(&sa, 0, sizeof(sa)); sa.sa_handler = forward_signal; sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL); sigaction(SIGTERM, &sa, NULL);

    char cgroup_leaf[PATH_MAX] = {0};
    int setup_ok = write_uid_gid_maps(child, c.host_uid, c.host_gid) == 0;
    if (setup_ok && c.network == NET_BRIDGE) setup_ok = setup_host_veth(&c, child) == 0;
    if (setup_ok) setup_ok = setup_cgroup(&c, child, cgroup_leaf, sizeof(cgroup_leaf)) == 0;
    if (!setup_ok) {
        fprintf(stderr, "mini-docker: host-side setup failed; aborting container\n");
        (void)kill(child, SIGKILL);
        close(gate[1]);
        (void)waitpid(child, NULL, 0);
        cleanup_veth(&c); cleanup_cgroup(cgroup_leaf); free(stack); return 1;
    }
    if (write(gate[1], "1", 1) != 1) { perror("release container"); (void)kill(child, SIGKILL); }
    close(gate[1]);
    printf("mini-docker: container '%s' started (host PID %ld, network %s)\n",
           c.name, (long)child, c.network == NET_BRIDGE ? "bridge" : "none");
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno == EINTR) continue;
        perror("waitpid"); cleanup_veth(&c); cleanup_cgroup(cgroup_leaf); free(stack); return 1;
    }
    cleanup_veth(&c);
    cleanup_cgroup(cgroup_leaf);
    free(stack);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}
