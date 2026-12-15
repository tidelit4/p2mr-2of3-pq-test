/* pqtool: thin CLI over liboqs (ML-DSA-44) and faest-ref (FAEST v3) for the P2MR 2-of-3 test.
 *   pqtool <alg> keygen                    -> "<pk_hex> <sk_hex>"
 *   pqtool <alg> sign <sk_hex> <msg_hex>   -> "<sig_hex>"
 *   pqtool <alg> verify <pk_hex> <msg_hex> <sig_hex> -> "OK" (exit 0) | "FAIL" (exit 1)
 *   pqtool <alg> bench <n>                 -> median keygen/sign/verify microseconds, one thread
 *   pqtool sha256 bench <n>                -> ns per single-block SHA-256 (55-byte input, OpenSSL one-shot call)
 *   pqtool sha256 bulk <MiB>               -> ns per 64-byte compression, streaming (no per-call overhead)
 * alg: ml_dsa_44 | faest_128f | faest_128s | faest_em_128f | faest_em_128s
 * ML-DSA-44 is FIPS 204 pure ML-DSA with empty context (liboqs OQS_SIG_sign). Messages are the 32-byte sighash.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <oqs/oqs.h>
#include <openssl/sha.h>
#include "faest_128f.h"
#include "faest_128s.h"
#include "faest_em_128f.h"
#include "faest_em_128s.h"

typedef struct {
  const char *name; size_t pk, sk, sig;
  int (*keygen)(uint8_t *, uint8_t *);
  int (*sign)(const uint8_t *, const uint8_t *, size_t, uint8_t *, size_t *);
  int (*verify)(const uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t);
} alg_t;

static OQS_SIG *mldsa;
static int ml_keygen(uint8_t *pk, uint8_t *sk) { return OQS_SIG_keypair(mldsa, pk, sk) == OQS_SUCCESS ? 0 : -1; }
static int ml_sign(const uint8_t *sk, const uint8_t *m, size_t ml, uint8_t *s, size_t *sl) {
  return OQS_SIG_sign(mldsa, s, sl, m, ml, sk) == OQS_SUCCESS ? 0 : -1; }
static int ml_verify(const uint8_t *pk, const uint8_t *m, size_t ml, const uint8_t *s, size_t sl) {
  return OQS_SIG_verify(mldsa, m, ml, s, sl, pk) == OQS_SUCCESS ? 0 : -1; }

static alg_t ALGS[6];
static int nalgs = 0;
static void init_algs(void) {
  mldsa = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);
  if (!mldsa) { fprintf(stderr, "liboqs: ML-DSA-44 not enabled\n"); exit(2); }
  ALGS[nalgs++] = (alg_t){"ml_dsa_44", mldsa->length_public_key, mldsa->length_secret_key, mldsa->length_signature, ml_keygen, ml_sign, ml_verify};
  ALGS[nalgs++] = (alg_t){"faest_128f", FAEST_128F_PUBLIC_KEY_SIZE, FAEST_128F_PRIVATE_KEY_SIZE, FAEST_128F_SIGNATURE_SIZE, faest_128f_keygen, faest_128f_sign, faest_128f_verify};
  ALGS[nalgs++] = (alg_t){"faest_128s", FAEST_128S_PUBLIC_KEY_SIZE, FAEST_128S_PRIVATE_KEY_SIZE, FAEST_128S_SIGNATURE_SIZE, faest_128s_keygen, faest_128s_sign, faest_128s_verify};
  ALGS[nalgs++] = (alg_t){"faest_em_128f", FAEST_EM_128F_PUBLIC_KEY_SIZE, FAEST_EM_128F_PRIVATE_KEY_SIZE, FAEST_EM_128F_SIGNATURE_SIZE, faest_em_128f_keygen, faest_em_128f_sign, faest_em_128f_verify};
  ALGS[nalgs++] = (alg_t){"faest_em_128s", FAEST_EM_128S_PUBLIC_KEY_SIZE, FAEST_EM_128S_PRIVATE_KEY_SIZE, FAEST_EM_128S_SIGNATURE_SIZE, faest_em_128s_keygen, faest_em_128s_sign, faest_em_128s_verify};
}

static uint8_t *unhex(const char *h, size_t *n) {
  size_t l = strlen(h); *n = l / 2; uint8_t *b = malloc(*n + 1);
  for (size_t i = 0; i < *n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); b[i] = (uint8_t)v; }
  return b;
}
static void hex(const uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); }
static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }

int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "usage: pqtool <alg> <cmd> ...\n"); return 2; }
  if (!strcmp(argv[1], "sha256") && !strcmp(argv[2], "bench")) {
    int n = argc > 3 ? atoi(argv[3]) : 2000000; uint8_t m[55] = {1}, d[32];
    double t0 = now_us();
    for (int i = 0; i < n; i++) { m[0] = (uint8_t)i; SHA256(m, 55, d); m[1] ^= d[0]; }
    double t1 = now_us();
    printf("sha256_one_block_ns %.2f (n=%d, OpenSSL %s)\n", (t1 - t0) * 1000.0 / n, n, OPENSSL_VERSION_TEXT);
    return 0;
  }
  if (!strcmp(argv[1], "sha256") && !strcmp(argv[2], "bulk")) {
    /* streaming throughput: ns per 64-byte compression with no per-call overhead (lower bound for SHRINCS) */
    size_t mb = argc > 3 ? (size_t)atoi(argv[3]) : 64, len = mb << 20; uint8_t *buf = malloc(len), d[32];
    memset(buf, 0xa5, len);
    double best = 1e30;
    for (int r = 0; r < 5; r++) { double t0 = now_us(); SHA256(buf, len, d); double t1 = now_us(); if (t1 - t0 < best) best = t1 - t0; buf[r] ^= d[0]; }
    printf("sha256_bulk_block_ns %.2f (%zu MiB, best of 5, OpenSSL %s)\n", best * 1000.0 / (len / 64), mb, OPENSSL_VERSION_TEXT);
    return 0;
  }
  init_algs();
  alg_t *A = NULL;
  for (int i = 0; i < nalgs; i++) if (!strcmp(ALGS[i].name, argv[1])) A = &ALGS[i];
  if (!A) { fprintf(stderr, "unknown alg %s\n", argv[1]); return 2; }
  uint8_t *pk = malloc(A->pk), *sk = malloc(A->sk), *sig = malloc(A->sig + 64);
  size_t n1, n2, n3, sl = A->sig;
  if (!strcmp(argv[2], "keygen")) {
    if (A->keygen(pk, sk)) return 3;
    hex(pk, A->pk); printf(" "); hex(sk, A->sk); printf("\n"); return 0;
  }
  if (!strcmp(argv[2], "sign") && argc == 5) {
    uint8_t *k = unhex(argv[3], &n1), *m = unhex(argv[4], &n2);
    if (n1 != A->sk) return 4;
    if (A->sign(k, m, n2, sig, &sl)) return 3;
    hex(sig, sl); printf("\n"); return 0;
  }
  if (!strcmp(argv[2], "verify") && argc == 6) {
    uint8_t *k = unhex(argv[3], &n1), *m = unhex(argv[4], &n2), *s = unhex(argv[5], &n3);
    if (n1 != A->pk) { printf("FAIL\n"); return 1; }
    int r = A->verify(k, m, n2, s, n3);
    printf(r == 0 ? "OK\n" : "FAIL\n"); return r == 0 ? 0 : 1;
  }
  if (!strcmp(argv[2], "bench")) {
    int n = argc > 3 ? atoi(argv[3]) : 51;
    double *tk = malloc(n * sizeof(double)), *ts = malloc(n * sizeof(double)), *tv = malloc(n * sizeof(double));
    uint8_t m[32]; memset(m, 0x5a, 32);
    for (int i = 0; i < n; i++) {
      m[0] = (uint8_t)i;
      double a = now_us(); if (A->keygen(pk, sk)) return 3; double b = now_us();
      sl = A->sig; if (A->sign(sk, m, 32, sig, &sl)) return 3; double c = now_us();
      int r = A->verify(pk, m, 32, sig, sl); double d = now_us();
      if (r) { fprintf(stderr, "verify failed\n"); return 1; }
      sig[sl / 2] ^= 1; if (A->verify(pk, m, 32, sig, sl) == 0) { fprintf(stderr, "tamper accepted\n"); return 1; }
      tk[i] = b - a; ts[i] = c - b; tv[i] = d - c;
    }
    qsort(tk, n, sizeof(double), cmpd); qsort(ts, n, sizeof(double), cmpd); qsort(tv, n, sizeof(double), cmpd);
    printf("%s pk %zu sig %zu keygen_us %.1f sign_us %.1f verify_us %.1f verify_min_us %.1f verify_max_us %.1f n %d tamper_rejected 1\n",
           A->name, A->pk, sl, tk[n / 2], ts[n / 2], tv[n / 2], tv[0], tv[n - 1], n);
    return 0;
  }
  fprintf(stderr, "bad command\n"); return 2;
}
