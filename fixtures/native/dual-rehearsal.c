/*
 * 双路采集演练工况：真实执行 dlopen/dlclose 换装，输出与具体时钟无关的
 * 语义事件名册（ROSTER）。两个模拟采集器的单调时钟与同步观测由 Node 侧
 * 确定性脚本另行施加，从而可在不同同步误差下重复运行并得到可复核判断。
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static long tid;
static unsigned probe_count;

typedef int (*provider)(void (*)(void *), const unsigned char *, size_t);

static void observe(void *received) {
    /* NEAR: 紧贴换装边界的探针；FAR: 远离换装间隔的探针。 */
    printf("ROSTER\tPROBE\t%s\t%ld\t%" PRIxPTR "\n",
           probe_count % 2 == 0 ? "NEAR" : "FAR", tid, (uintptr_t)received);
    probe_count++;
}

static void register_code(void *entry, const char *alias, const char *map_id) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) {
        exit(3);
    }
    char *line = NULL;
    size_t capacity = 0;
    while (getline(&line, &capacity, maps) > 0) {
        uintptr_t first, end, offset;
        char permissions[5];
        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %4s %" SCNxPTR,
                   &first, &end, permissions, &offset) != 4) {
            continue;
        }
        if (permissions[2] == 'x' && (uintptr_t)entry >= first && (uintptr_t)entry < end) {
            printf("ROSTER\tMAP\t%s\t%" PRIxPTR "\t%" PRIxPTR "\t%" SCNxPTR "\t%s\n",
                   map_id, first, end, offset, alias);
            break;
        }
    }
    free(line);
    fclose(maps);
}

static void exercise(const char *path, const char *alias, const char *phase, const char *map_id) {
    static const unsigned char message[] = "dual collector fixture";
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "%s\n", dlerror());
        exit(5);
    }
    void *entry = dlsym(handle, "provider_digest");
    if (!entry) {
        exit(6);
    }
    register_code(entry, alias, map_id);
    printf("ROSTER\tENTER\t%s\t%ld\t%s\n", phase, tid, map_id);
    provider call = (provider)entry;
    if (call(observe, message, sizeof(message) - 1) < 0) {
        exit(7);
    }
    printf("ROSTER\tLEAVE\t%s\t%ld\t%s\n", phase, tid, map_id);
    if (dlclose(handle) != 0) {
        exit(8);
    }
    printf("ROSTER\tUNMAP\t%s\n", map_id);
}

int main(int argc, char **argv) {
    if (argc != 2 || strcmp(argv[1], "dual")) {
        fprintf(stderr, "usage: %s dual\n", argv[0]);
        return 1;
    }
    tid = syscall(SYS_gettid);
    printf("ROSTER\t1\n");
    printf("ROSTER\tOPEN\tworker\n");
    exercise("./legacy.so", "legacy", "negotiate", "handshake");
    exercise("./candidate.so", "candidate", "seal", "message");
    exercise("./legacy.so", "legacy", "audit", "verify");
    printf("ROSTER\tEXIT\n");
    printf("ROSTER\tEND\t%u\n", probe_count);
    return fflush(stdout) == 0 ? 0 : 9;
}
