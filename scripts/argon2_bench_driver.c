/*
 * Times the upstream Argon2 reference (P-H-C/phc-winner-argon2) so
 * benchmark_crypto.sh can compare it against WardenCrypto's Swift Argon2id.
 * The loop runs in-process (no per-op fork), measuring only the KDF; the
 * bare median nanoseconds-per-op is printed to stdout and detail to stderr,
 * matching the Swift `bench` output contract.
 *
 *   argon2_bench <password-hex> <salt-hex> <t> <memoryKiB> <p> <outlen> <reps>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "argon2.h"

static long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000000000L + ts.tv_nsec;
}

static int cmp_long(const void *a, const void *b) {
    long x = *(const long *)a, y = *(const long *)b;
    return (x > y) - (x < y);
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static unsigned char *from_hex(const char *hex, size_t *out_len) {
    size_t hexlen = strlen(hex);
    if (hexlen % 2 != 0) { fprintf(stderr, "odd-length hex\n"); exit(64); }
    size_t len = hexlen / 2;
    unsigned char *buf = malloc(len ? len : 1);
    for (size_t i = 0; i < len; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) { fprintf(stderr, "invalid hex\n"); exit(64); }
        buf[i] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = len;
    return buf;
}

int main(int argc, char **argv) {
    if (argc != 8) {
        fprintf(stderr, "usage: %s <password-hex> <salt-hex> <t> <memoryKiB> <p> <outlen> <reps>\n", argv[0]);
        return 64;
    }
    size_t pwlen, saltlen;
    unsigned char *pwd = from_hex(argv[1], &pwlen);
    unsigned char *salt = from_hex(argv[2], &saltlen);
    uint32_t t = (uint32_t)strtoul(argv[3], NULL, 10);
    uint32_t m = (uint32_t)strtoul(argv[4], NULL, 10);
    uint32_t p = (uint32_t)strtoul(argv[5], NULL, 10);
    size_t outlen = (size_t)strtoul(argv[6], NULL, 10);
    int reps = (int)strtol(argv[7], NULL, 10);
    if (reps < 1) reps = 1;

    unsigned char *out = malloc(outlen);
    int warmup = reps / 5 > 0 ? reps / 5 : 1;
    for (int i = 0; i < warmup; i++) {
        argon2id_hash_raw(t, m, p, pwd, pwlen, salt, saltlen, out, outlen);
    }
    long *samples = malloc((size_t)reps * sizeof(long));
    for (int i = 0; i < reps; i++) {
        long s = now_ns();
        argon2id_hash_raw(t, m, p, pwd, pwlen, salt, saltlen, out, outlen);
        samples[i] = now_ns() - s;
    }
    qsort(samples, (size_t)reps, sizeof(long), cmp_long);
    long median = samples[reps / 2], mn = samples[0], mx = samples[reps - 1];
    fprintf(stderr, "[argon2id-c] median=%ldns min=%ldns max=%ldns reps=%d\n", median, mn, mx, reps);
    printf("%ld\n", median);
    free(pwd); free(salt); free(out); free(samples);
    return 0;
}
