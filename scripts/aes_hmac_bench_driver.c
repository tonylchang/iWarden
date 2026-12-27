/*
 * Times an OpenSSL implementation of iWarden's bulk-decrypt path
 * (HMAC-SHA256 verify + AES-256-CBC decrypt of a type-2 EncString) so
 * benchmark_crypto.sh can compare it against WardenCrypto's
 * CommonCrypto/CryptoKit decrypt.
 *
 * OpenSSL is the "external dependency" baseline; on arm64 it uses the same
 * ARMv8 crypto extensions CommonCrypto does, so this is a genuine
 * same-hardware, different-framework comparison. Each iteration verifies
 * the MAC then decrypts, matching the Swift path. In-process loop, median
 * ns/op to stdout, detail to stderr.
 *
 *   aes_hmac_bench <enckey-hex-32> <mackey-hex-32> <iv-hex-16> <ct-hex> <mac-hex-32> <reps>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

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

/* One verify-then-decrypt, matching SymmetricCryptoKey.decrypt. Returns
 * plaintext length, or -1 on MAC/decrypt failure. */
static int decrypt_once(const unsigned char *enckey, const unsigned char *mackey,
                        const unsigned char *iv, const unsigned char *ct, size_t ctlen,
                        const unsigned char *mac, unsigned char *out) {
    /* HMAC-SHA256 over iv||ciphertext. */
    unsigned char authenticated[16 + 4096];
    size_t authlen = 16 + ctlen;
    memcpy(authenticated, iv, 16);
    memcpy(authenticated + 16, ct, ctlen);
    unsigned char computed[32];
    unsigned int computed_len = 0;
    HMAC(EVP_sha256(), mackey, 32, authenticated, authlen, computed, &computed_len);
    if (computed_len != 32 || CRYPTO_memcmp(computed, mac, 32) != 0) return -1;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outlen = 0, total = 0;
    EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, enckey, iv);
    EVP_DecryptUpdate(ctx, out, &outlen, ct, (int)ctlen);
    total = outlen;
    EVP_DecryptFinal_ex(ctx, out + total, &outlen);
    total += outlen;
    EVP_CIPHER_CTX_free(ctx);
    return total;
}

int main(int argc, char **argv) {
    if (argc != 7 && argc != 8) {
        fprintf(stderr, "usage: %s <enckey-hex> <mackey-hex> <iv-hex> <ct-hex> <mac-hex> <reps> [batch]\n", argv[0]);
        return 64;
    }
    size_t enclen, maclen_k, ivlen, ctlen, maclen;
    unsigned char *enckey = from_hex(argv[1], &enclen);
    unsigned char *mackey = from_hex(argv[2], &maclen_k);
    unsigned char *iv = from_hex(argv[3], &ivlen);
    unsigned char *ct = from_hex(argv[4], &ctlen);
    unsigned char *mac = from_hex(argv[5], &maclen);
    int reps = (int)strtol(argv[6], NULL, 10);
    int batch = argc == 8 ? (int)strtol(argv[7], NULL, 10) : 1;
    if (reps < 1) reps = 1;
    if (batch < 1) batch = 1;
    if (enclen != 32 || maclen_k != 32 || ivlen != 16 || maclen != 32 || ctlen > 4096) {
        fprintf(stderr, "bad input sizes\n");
        return 64;
    }

    unsigned char out[4096 + 16];
    for (int i = 0; i < (reps / 5 + 1) * batch; i++) decrypt_once(enckey, mackey, iv, ct, ctlen, mac, out);
    long *samples = malloc((size_t)reps * sizeof(long));
    for (int i = 0; i < reps; i++) {
        long s = now_ns();
        for (int b = 0; b < batch; b++) {
            if (decrypt_once(enckey, mackey, iv, ct, ctlen, mac, out) < 0) {
                fprintf(stderr, "decrypt/verify failed\n");
                return 1;
            }
        }
        samples[i] = (now_ns() - s) / batch;
    }
    qsort(samples, (size_t)reps, sizeof(long), cmp_long);
    long median = samples[reps / 2], mn = samples[0], mx = samples[reps - 1];
    fprintf(stderr, "[decrypt-openssl] median=%ldns min=%ldns max=%ldns reps=%d batch=%d\n", median, mn, mx, reps, batch);
    printf("%ld\n", median);
    return 0;
}
