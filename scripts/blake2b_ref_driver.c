/*
 * Tiny driver around the upstream BLAKE2 reference implementation
 * (BLAKE2/BLAKE2 ref/blake2b-ref.c), used by check_crypto_references.sh to
 * cross-check WardenCrypto's Swift BLAKE2b. Computes an unkeyed BLAKE2b
 * digest over hex input:
 *
 *     b2driver <input-hex> <output-byte-count>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "blake2.h"

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <input-hex> <output-byte-count>\n", argv[0]);
        return 64;
    }
    const char *hex = argv[1];
    size_t hexlen = strlen(hex);
    if (hexlen % 2 != 0) {
        fprintf(stderr, "odd-length hex input\n");
        return 64;
    }
    size_t len = hexlen / 2;
    unsigned char *input = malloc(len ? len : 1);
    if (!input) return 1;
    for (size_t i = 0; i < len; i++) {
        int hi = hexval(hex[2 * i]);
        int lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            fprintf(stderr, "invalid hex input\n");
            return 64;
        }
        input[i] = (unsigned char)((hi << 4) | lo);
    }
    long outlen = strtol(argv[2], NULL, 10);
    if (outlen < 1 || outlen > 64) {
        fprintf(stderr, "output length must be 1...64\n");
        return 64;
    }
    unsigned char out[64];
    if (blake2b(out, (size_t)outlen, input, len, NULL, 0) != 0) {
        fprintf(stderr, "blake2b failed\n");
        return 1;
    }
    for (long i = 0; i < outlen; i++) printf("%02x", out[i]);
    printf("\n");
    free(input);
    return 0;
}
