/*
 ============================================================================
 shared.h -- PSI (cenario 3) sobre ZKBoo, circuito SHA-256
 Base: ZKBoo (Sobuno), arquivo shared.h original.
 Mudancas em relacao ao original:
   * tamanhos (ySize, View.x, aleatoriedade) calculados a partir de
     PSI_NA, PSI_NB e PSI_WBYTES (compile-time, via -D);
   * as portas *_verify recebem View por ponteiro (o original copiava
     a View inteira a cada porta);
   * H, H3 e getAllRandomness generalizados; H3 inclui o enunciado publico;
   * callbacks de threads do OpenSSL so em OpenSSL < 1.1;
   * removida a verify() do SHA-256 (agora esta em psi_verifier.c).
 ============================================================================
 */
#ifndef SHARED_H_
#define SHARED_H_

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/sha.h>
#include <openssl/conf.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <omp.h>

/* ------------------------------------------------------------------ */
/* Parametros do experimento (sobrescreva com -DPSI_NA=4 etc.)         */
/* ------------------------------------------------------------------ */
#ifndef PSI_NA
#define PSI_NA 2            /* elementos do conjunto de Alice (provador)    */
#endif
#ifndef PSI_NB
#define PSI_NB PSI_NA       /* elementos do conjunto de Bob (verificador)   */
#endif
#ifndef PSI_WBYTES
#define PSI_WBYTES 1        /* bytes por elemento: 1, 2 ou 4 (8, 16, 32 bits) */
#endif
#ifndef NUM_ROUNDS
#define NUM_ROUNDS 137      /* (2/3)^137 <= 2^-80 */
#endif

_Static_assert(PSI_NB >= 1 && PSI_NB <= 8, "PSI_NB deve estar em 1..8 (yp tem 8 palavras)");
_Static_assert(PSI_NA >= 1, "PSI_NA >= 1");
_Static_assert(PSI_WBYTES >= 1 && PSI_WBYTES <= 4, "PSI_WBYTES deve estar em 1..4");

/* Portas AND/ADD do circuito (cada uma consome 4 bytes de aleatoriedade e
   uma palavra de 32 bits na view):
     SHA-256 (1 bloco): 48*3 ADD (agenda) + 64*9 (ADD/CH/MAJ) + 8 ADD finais = 728
     comparacao digest==h_j: 7 AND (8 palavras) + 5 AND (dobra de 32 bits) = 12
     OR sobre os i de Alice para cada j de Bob: (NA-1) AND                   */
#define DW 8                 /* palavras do digest SHA-256 */
#define SHA256_GATES 728
#define CMP_GATES  12
#define NGATES (PSI_NA * SHA256_GATES + PSI_NA * PSI_NB * CMP_GATES + PSI_NB * (PSI_NA - 1))

#define ySize     (NGATES + PSI_NB)                 /* portas + palavras de saida */
#define XBYTES    (PSI_NA * PSI_WBYTES)
#define XSZ       (((XBYTES) + 3) / 4 * 4)          /* alinhado a 4 bytes         */
#define RAND_BYTES (((4 * NGATES) + 15) / 16 * 16)

typedef struct {
    unsigned char x[XSZ];       /* share dos bytes dos elementos de Alice */
    uint32_t y[ySize];          /* saidas das portas + saida do circuito  */
} View;

typedef struct {
    uint32_t yp[3][8];          /* shares da saida (usa as primeiras PSI_NB) */
    unsigned char h[3][32];     /* compromissos H(k, view, r)               */
} a;

typedef struct {
    unsigned char ke[16];
    unsigned char ke1[16];
    View ve;
    View ve1;
    unsigned char re[4];
    unsigned char re1[4];
} z;

typedef struct {                /* cabecalho do arquivo de prova */
    uint32_t magic, na, nb, wbytes, rounds, ysz;
} ProofHeader;
#define PROOF_MAGIC 0x5A4B5053u /* "ZKPS" */

static const uint32_t hA[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

static const uint32_t k[64] = { 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
        0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6,
        0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3,
        0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138,
        0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e,
        0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814,
        0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };

#define RIGHTROTATE(x,n) (((x) >> (n)) | ((x) << (32-(n))))
#define GETBIT(x, i) (((x) >> (i)) & 0x01)
#define SETBIT(x, i, b)   x= (b)&1 ? (x)|(1 << (i)) : (x)&(~(1 << (i)))

/* ------------------------------------------------------------------ */
/* Aleatoriedade (AES-128-CTR, IV zero, chave aleatoria por parte/round) */
/* ------------------------------------------------------------------ */
static void getAllRandomness(const unsigned char key[16], unsigned char *randomness, int nbytes) {
    int len;
    unsigned char *zeros = calloc(nbytes, 1);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (zeros == NULL || ctx == NULL) { fprintf(stderr, "alloc\n"); exit(EXIT_FAILURE); }
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, key, NULL) ||
        1 != EVP_EncryptUpdate(ctx, randomness, &len, zeros, nbytes)) {
        fprintf(stderr, "Erro no AES-CTR\n");
        exit(EXIT_FAILURE);
    }
    EVP_CIPHER_CTX_free(ctx);
    free(zeros);
}

static uint32_t getRandom32(const unsigned char *randomness, int randCount) {
    uint32_t ret;
    memcpy(&ret, &randomness[randCount], 4);
    return ret;
}

#if OPENSSL_VERSION_NUMBER < 0x10100000L
omp_lock_t *locks;
static void openmp_locking_callback(int mode, int type, const char *file, int line) {
    if (mode & CRYPTO_LOCK) omp_set_lock(&locks[type]); else omp_unset_lock(&locks[type]);
}
static unsigned long openmp_thread_id(void) { return (unsigned long)omp_get_thread_num(); }
static void openmp_thread_setup(void) {
    locks = OPENSSL_malloc(CRYPTO_num_locks() * sizeof(omp_lock_t));
    for (int i = 0; i < CRYPTO_num_locks(); i++) omp_init_lock(&locks[i]);
    CRYPTO_set_id_callback(openmp_thread_id);
    CRYPTO_set_locking_callback(openmp_locking_callback);
}
static void openmp_thread_cleanup(void) {
    CRYPTO_set_id_callback(NULL);
    CRYPTO_set_locking_callback(NULL);
    for (int i = 0; i < CRYPTO_num_locks(); i++) omp_destroy_lock(&locks[i]);
    OPENSSL_free(locks);
}
static void init_EVP(void) { ERR_load_crypto_strings(); OpenSSL_add_all_algorithms(); OPENSSL_config(NULL); }
static void cleanup_EVP(void) { EVP_cleanup(); ERR_free_strings(); }
#else
static void openmp_thread_setup(void) {}
static void openmp_thread_cleanup(void) {}
static void init_EVP(void) {}
static void cleanup_EVP(void) {}
#endif

/* ------------------------------------------------------------------ */
/* Compromisso e desafio (Fiat-Shamir)                                  */
/* ------------------------------------------------------------------ */
static void H(const unsigned char k[16], const View *v, const unsigned char r[4],
              unsigned char hash[SHA256_DIGEST_LENGTH]) {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, k, 16);
    SHA256_Update(&ctx, v->x, sizeof(v->x));
    SHA256_Update(&ctx, v->y, sizeof(v->y));
    SHA256_Update(&ctx, r, 4);
    SHA256_Final(hash, &ctx);
}

/* Desafio = Hash(saida publica, hashes de Bob, todos os compromissos).
   O original so incluia a saida; aqui o enunciado inteiro entra no hash. */
static void H3(const uint32_t out[PSI_NB], const uint32_t hB[PSI_NB][DW], const a *as, int s, int *es) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, out, 4 * PSI_NB);
    SHA256_Update(&ctx, hB, 4 * DW * PSI_NB);
    SHA256_Update(&ctx, as, sizeof(a) * s);
    SHA256_Final(hash, &ctx);

    int i = 0, bitTracker = 0;
    while (i < s) {
        if (bitTracker >= SHA256_DIGEST_LENGTH * 8) {
            SHA256_Init(&ctx);
            SHA256_Update(&ctx, hash, sizeof(hash));
            SHA256_Final(hash, &ctx);
            bitTracker = 0;
        }
        int b1 = GETBIT(hash[bitTracker / 8], bitTracker % 8);
        int b2 = GETBIT(hash[(bitTracker + 1) / 8], (bitTracker + 1) % 8);
        if (b1 == 0) { es[i++] = b2 ? 1 : 0; }
        else if (b2 == 0) { es[i++] = 2; }
        bitTracker += 2;
    }
}

/* ------------------------------------------------------------------ */
/* Entrada: elementos, bloco SHA-1 com padding, hashes de Bob           */
/* ------------------------------------------------------------------ */
static void elem_bytes(uint32_t v, unsigned char out[PSI_WBYTES]) {
    for (int t = 0; t < PSI_WBYTES; t++)
        out[t] = (v >> (8 * (PSI_WBYTES - 1 - t))) & 0xFF;      /* big-endian */
}

/* Bytes do bloco SHA-256 alem da mensagem: 0x80, zeros, comprimento em bits.
   Sao CONSTANTES publicas: entram iguais em todas as shares (XOR de 3 copias
   = constante), tanto no provador quanto no verificador. */
static unsigned char pad_byte(int idx) {
    if (idx == PSI_WBYTES) return 0x80;
    if (idx == 63) return (unsigned char)(8 * PSI_WBYTES);
    return 0;
}

/* xs aponta para os PSI_WBYTES bytes de UMA share de UM elemento */
static void block_words(const unsigned char *xs, uint32_t w[16]) {
    for (int j = 0; j < 16; j++) {
        uint32_t v = 0;
        for (int t = 0; t < 4; t++) {
            int idx = 4 * j + t;
            v = (v << 8) | (idx < PSI_WBYTES ? xs[idx] : pad_byte(idx));
        }
        w[j] = v;
    }
}

static int read_set(const char *path, uint32_t *vals, int n) {
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "nao abriu %s\n", path); return 1; }
    uint64_t maxv = (PSI_WBYTES == 4) ? 0xFFFFFFFFull : ((1ull << (8 * PSI_WBYTES)) - 1);
    for (int i = 0; i < n; i++) {
        unsigned long long v;
        if (fscanf(f, "%llu", &v) != 1) { fprintf(stderr, "%s: esperados %d elementos\n", path, n); fclose(f); return 1; }
        if (v > maxv) { fprintf(stderr, "%s: elemento %llu excede %d bits\n", path, v, 8 * PSI_WBYTES); fclose(f); return 1; }
        vals[i] = (uint32_t)v;
    }
    fclose(f);
    return 0;
}

/* h_j = SHA-256(bytes do elemento), como palavras big-endian (estado interno do SHA-256) */
static void hash_set(const uint32_t *vals, uint32_t hB[PSI_NB][DW]) {
    for (int j = 0; j < PSI_NB; j++) {
        unsigned char m[PSI_WBYTES], d[32];
        elem_bytes(vals[j], m);
        SHA256(m, PSI_WBYTES, d);
        for (int q = 0; q < DW; q++)
            hB[j][q] = ((uint32_t)d[4*q] << 24) | ((uint32_t)d[4*q+1] << 16) |
                       ((uint32_t)d[4*q+2] << 8) | d[4*q+3];
    }
}

/* ------------------------------------------------------------------ */
/* Portas de verificacao (2 views abertas). Logica identica a original.  */
/* ------------------------------------------------------------------ */
static void mpc_RIGHTROTATE2(const uint32_t x[2], int i, uint32_t z[2]) {
    z[0] = RIGHTROTATE(x[0], i);
    z[1] = RIGHTROTATE(x[1], i);
}
static void mpc_RIGHTSHIFT2(const uint32_t x[2], int i, uint32_t z[2]) {
    z[0] = x[0] >> i;
    z[1] = x[1] >> i;
}

static void mpc_XOR2(const uint32_t x[2], const uint32_t y[2], uint32_t z[2]) {
    z[0] = x[0] ^ y[0];
    z[1] = x[1] ^ y[1];
}

static int mpc_AND_verify(const uint32_t x[2], const uint32_t y[2], uint32_t z[2],
                          const View *ve, const View *ve1,
                          unsigned char *randomness[2], int *randCount, int *countY) {
    uint32_t r[2] = { getRandom32(randomness[0], *randCount), getRandom32(randomness[1], *randCount) };
    *randCount += 4;
    uint32_t t = (x[0] & y[1]) ^ (x[1] & y[0]) ^ (x[0] & y[0]) ^ r[0] ^ r[1];
    if (ve->y[*countY] != t) return 1;
    z[0] = t;
    z[1] = ve1->y[*countY];
    (*countY)++;
    return 0;
}

static int mpc_ADD_verify(const uint32_t x[2], const uint32_t y[2], uint32_t z[2],
                          const View *ve, const View *ve1,
                          unsigned char *randomness[2], int *randCount, int *countY) {
    uint32_t r[2] = { getRandom32(randomness[0], *randCount), getRandom32(randomness[1], *randCount) };
    *randCount += 4;
    uint8_t aa[2], bb[2], t;
    uint32_t c0 = ve->y[*countY], c1 = ve1->y[*countY];

    for (int i = 0; i < 31; i++) {
        aa[0] = GETBIT(x[0] ^ c0, i);
        aa[1] = GETBIT(x[1] ^ c1, i);
        bb[0] = GETBIT(y[0] ^ c0, i);
        bb[1] = GETBIT(y[1] ^ c1, i);
        t = (aa[0] & bb[1]) ^ (aa[1] & bb[0]) ^ GETBIT(r[1], i);
        if (GETBIT(c0, i + 1) != (t ^ (aa[0] & bb[0]) ^ GETBIT(c0, i) ^ GETBIT(r[0], i)))
            return 1;
    }
    z[0] = x[0] ^ y[0] ^ c0;
    z[1] = x[1] ^ y[1] ^ c1;
    (*countY)++;
    return 0;
}

static int mpc_MAJ_verify(const uint32_t a_[2], const uint32_t b_[2], const uint32_t c_[2], uint32_t z[2],
                          const View *ve, const View *ve1,
                          unsigned char *randomness[2], int *randCount, int *countY) {
    uint32_t t0[2], t1[2];
    mpc_XOR2(a_, b_, t0);
    mpc_XOR2(a_, c_, t1);
    if (mpc_AND_verify(t0, t1, z, ve, ve1, randomness, randCount, countY)) return 1;
    mpc_XOR2(z, a_, z);
    return 0;
}

static int mpc_CH_verify(const uint32_t e[2], const uint32_t f[2], const uint32_t g[2], uint32_t z[2],
                         const View *ve, const View *ve1,
                         unsigned char *randomness[2], int *randCount, int *countY) {
    uint32_t t0[2];
    mpc_XOR2(f, g, t0);
    if (mpc_AND_verify(e, t0, t0, ve, ve1, randomness, randCount, countY)) return 1;
    mpc_XOR2(t0, g, z);
    return 0;
}

#endif /* SHARED_H_ */
