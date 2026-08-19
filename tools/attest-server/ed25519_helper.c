/* Host-side Ed25519 (SHA-3 variant) verify helper for the Keystone
 * remote-attestation Flask server.  Links against the verifier's own
 * ed25519/sha3 sources so the bit-exact behaviour matches what runs
 * inside the enclave on the device.
 *
 * Build:
 *   gcc -O2 -I../../sdk/include ed25519_helper.c \
 *       ../../sdk/src/common/sha3.c \
 *       ../../sdk/src/verifier/ed25519/fe.c \
 *       ../../sdk/src/verifier/ed25519/ge.c \
 *       ../../sdk/src/verifier/ed25519/sc.c \
 *       ../../sdk/src/verifier/ed25519/verify.c \
 *       -o ed25519_helper
 *
 * Usage:
 *   ed25519_helper verify <pubkey-hex> <sig-hex> <message-hex>
 *     prints "OK" (exit 0) on valid, "FAIL" (exit 1) on invalid.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ed25519/ed25519.h"

static int hex_nyb(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_to_bytes(const char *h, unsigned char *out, size_t outlen) {
    size_t hlen = strlen(h);
    if (hlen != outlen * 2) return -1;
    for (size_t i = 0; i < outlen; i++) {
        int hi = hex_nyb(h[2 * i]);
        int lo = hex_nyb(h[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return 0;
}

/* malloc'd buffer; caller frees. */
static unsigned char *hex_to_bytes_var(const char *h, size_t *out_len) {
    size_t hlen = strlen(h);
    if (hlen % 2) return NULL;
    size_t blen = hlen / 2;
    unsigned char *buf = malloc(blen ? blen : 1);
    if (!buf) return NULL;
    for (size_t i = 0; i < blen; i++) {
        int hi = hex_nyb(h[2 * i]);
        int lo = hex_nyb(h[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(buf); return NULL; }
        buf[i] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = blen;
    return buf;
}

int main(int argc, char **argv) {
    if (argc != 5 || strcmp(argv[1], "verify") != 0) {
        fprintf(stderr, "usage: %s verify <pubkey-hex> <sig-hex> <message-hex>\n", argv[0]);
        return 2;
    }

    unsigned char pubkey[32];
    unsigned char sig[64];
    if (hex_to_bytes(argv[2], pubkey, sizeof(pubkey)) != 0) {
        fprintf(stderr, "bad pubkey hex (need 64 hex chars / 32 bytes)\n");
        return 2;
    }
    if (hex_to_bytes(argv[3], sig, sizeof(sig)) != 0) {
        fprintf(stderr, "bad signature hex (need 128 hex chars / 64 bytes)\n");
        return 2;
    }
    size_t msg_len = 0;
    unsigned char *msg = hex_to_bytes_var(argv[4], &msg_len);
    if (!msg) {
        fprintf(stderr, "bad message hex\n");
        return 2;
    }

    int ok = ed25519_verify(sig, msg, msg_len, pubkey);
    free(msg);
    if (ok) { printf("OK\n");   return 0; }
    else    { printf("FAIL\n"); return 1; }
}
