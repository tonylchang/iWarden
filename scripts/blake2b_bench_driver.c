/*
 * Times the upstream BLAKE2b reference (BLAKE2/BLAKE2 ref) so
 * benchmark_crypto.sh can compare it against WardenCrypto's Swift BLAKE2b.
 * In-process loop, median nanoseconds-per-op to stdout, detail to stderr —
 * matching the Swift `bench` output contract.
 *
 *   blake2b_bench <input-hex> <outlen> <reps>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "blake2.h"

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

int main(int argc, char **argv) {
    if (argc != 4 && argc != 5) {
        fprintf(stderr, "usage: %s <input-hex> <outlen> <reps> [batch]\n", argv[0]);
        return 64;
    }
    const char *hex = argv[1];
    size_t hexlen = strlen(hex);
    if (hexlen % 2 != 0) { fprintf(stderr, "odd-length hex\n"); return 64; }
    size_t len = hexlen / 2;
    unsigned char *input = malloc(len ? len : 1);
    for (size_t i = 0; i < len; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) { fprintf(stderr, "invalid hex\n"); return 64; }
        input[i] = (unsigned char)((hi << 4) | lo);
    }
    long outlen = strtol(argv[2], NULL, 10);
    int reps = (int)strtol(argv[3], NULL, 10);
    int batch = argc == 5 ? (int)strtol(argv[4], NULL, 10) : 1;
    if (outlen < 1 || outlen > 64) { fprintf(stderr, "outlen must be 1..64\n"); return 64; }
    if (reps < 1) reps = 1;
    if (batch < 1) batch = 1;

    unsigned char out[64];
    for (int i = 0; i < (reps / 5 + 1) * batch; i++) blake2b(out, (size_t)outlen, input, len, NULL, 0);
    long *samples = malloc((size_t)reps * sizeof(long));
    for (int i = 0; i < reps; i++) {
        long s = now_ns();
        for (int b = 0; b < batch; b++) blake2b(out, (size_t)outlen, input, len, NULL, 0);
        samples[i] = (now_ns() - s) / batch;
    }
    qsort(samples, (size_t)reps, sizeof(long), cmp_long);
    long median = samples[reps / 2], mn = samples[0], mx = samples[reps - 1];
    fprintf(stderr, "[blake2b-c] median=%ldns min=%ldns max=%ldns reps=%d batch=%d\n", median, mn, mx, reps, batch);
    printf("%ld\n", median);
    free(input); free(samples);
    return 0;
}
