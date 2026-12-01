/* Passo 2 (Alice, provadora): ZKBoo para o enunciado
     "conheco x_1..x_NA tais que, para cada h_j publicado por Bob,
      out_j = OR_i [ SHA-256(x_i) == h_j ]"
   Saida publica: vetor out (quais elementos de Bob estao na intersecao).
   Uso: ./psi set_a.txt bob_hashes.bin proof.bin                          */
#include "shared.h"

/* ---------------- contexto das 3 partes virtuais ---------------- */
typedef struct {
    unsigned char *rnd[3];
    int rc;      /* bytes de aleatoriedade consumidos */
    int cy;      /* portas ja registradas nas views   */
    View *v;     /* v[0..2]                            */
} PCtx;

static void p_and(PCtx *c, const uint32_t x[3], const uint32_t y[3], uint32_t z_[3]) {
    uint32_t r[3] = { getRandom32(c->rnd[0], c->rc), getRandom32(c->rnd[1], c->rc),
                      getRandom32(c->rnd[2], c->rc) };
    c->rc += 4;
    uint32_t t0 = (x[0] & y[1]) ^ (x[1] & y[0]) ^ (x[0] & y[0]) ^ r[0] ^ r[1];
    uint32_t t1 = (x[1] & y[2]) ^ (x[2] & y[1]) ^ (x[1] & y[1]) ^ r[1] ^ r[2];
    uint32_t t2 = (x[2] & y[0]) ^ (x[0] & y[2]) ^ (x[2] & y[2]) ^ r[2] ^ r[0];
    z_[0] = t0; z_[1] = t1; z_[2] = t2;          /* seguro mesmo com z_ == x ou y */
    c->v[0].y[c->cy] = t0;
    c->v[1].y[c->cy] = t1;
    c->v[2].y[c->cy] = t2;
    c->cy++;
}

static void p_add(PCtx *c, const uint32_t x[3], const uint32_t y[3], uint32_t z_[3]) {
    uint32_t cc[3] = { 0, 0, 0 };
    uint32_t r[3] = { getRandom32(c->rnd[0], c->rc), getRandom32(c->rnd[1], c->rc),
                      getRandom32(c->rnd[2], c->rc) };
    c->rc += 4;
    uint8_t aa[3], bb[3], t;
    for (int i = 0; i < 31; i++) {
        for (int p = 0; p < 3; p++) {
            aa[p] = GETBIT(x[p] ^ cc[p], i);
            bb[p] = GETBIT(y[p] ^ cc[p], i);
        }
        t = (aa[0] & bb[1]) ^ (aa[1] & bb[0]) ^ GETBIT(r[1], i);
        SETBIT(cc[0], i + 1, t ^ (aa[0] & bb[0]) ^ GETBIT(cc[0], i) ^ GETBIT(r[0], i));
        t = (aa[1] & bb[2]) ^ (aa[2] & bb[1]) ^ GETBIT(r[2], i);
        SETBIT(cc[1], i + 1, t ^ (aa[1] & bb[1]) ^ GETBIT(cc[1], i) ^ GETBIT(r[1], i));
        t = (aa[2] & bb[0]) ^ (aa[0] & bb[2]) ^ GETBIT(r[0], i);
        SETBIT(cc[2], i + 1, t ^ (aa[2] & bb[2]) ^ GETBIT(cc[2], i) ^ GETBIT(r[2], i));
    }
    for (int p = 0; p < 3; p++) {
        z_[p] = x[p] ^ y[p] ^ cc[p];
        c->v[p].y[c->cy] = cc[p];
    }
    c->cy++;
}

/* SHA-256 de um bloco ja com padding (w0[j][p] = share p da palavra j).
   Mesma ordem de portas do MPC_SHA256.c original (ADDK == ADD com k em todas as shares). */

static void p_sha256(PCtx *c, uint32_t w0[16][3], uint32_t h[DW][3]) {
    uint32_t w[64][3], s0[3], s1[3], t0[3], t1[3];
    for (int j = 0; j < 16; j++) for (int p = 0; p < 3; p++) w[j][p] = w0[j][p];
    for (int j = 16; j < 64; j++) {
        for (int p = 0; p < 3; p++) {
            s0[p] = RIGHTROTATE(w[j-15][p], 7) ^ RIGHTROTATE(w[j-15][p], 18) ^ (w[j-15][p] >> 3);
            s1[p] = RIGHTROTATE(w[j-2][p], 17) ^ RIGHTROTATE(w[j-2][p], 19) ^ (w[j-2][p] >> 10);
        }
        p_add(c, w[j-16], s0, t1);
        p_add(c, w[j-7], t1, t1);
        p_add(c, t1, s1, w[j]);
    }

    uint32_t v[8][3];                                /* a b c d e f g h */
    for (int q = 0; q < 8; q++) for (int p = 0; p < 3; p++) v[q][p] = hA[q];
    uint32_t temp1[3], temp2[3], maj[3], kk[3], tt0[3], tt1[3];
    for (int i = 0; i < 64; i++) {
        for (int p = 0; p < 3; p++)
            s1[p] = RIGHTROTATE(v[4][p], 6) ^ RIGHTROTATE(v[4][p], 11) ^ RIGHTROTATE(v[4][p], 25);
        p_add(c, v[7], s1, t0);                       /* h + S1 */
        for (int p = 0; p < 3; p++) tt0[p] = v[5][p] ^ v[6][p];          /* CH(e,f,g) = g ^ (e & (f^g)) */
        p_and(c, v[4], tt0, tt0);
        for (int p = 0; p < 3; p++) t1[p] = tt0[p] ^ v[6][p];
        p_add(c, t0, t1, t1);
        for (int p = 0; p < 3; p++) kk[p] = k[i];
        p_add(c, t1, kk, t1);
        p_add(c, t1, w[i], temp1);
        for (int p = 0; p < 3; p++)
            s0[p] = RIGHTROTATE(v[0][p], 2) ^ RIGHTROTATE(v[0][p], 13) ^ RIGHTROTATE(v[0][p], 22);
        for (int p = 0; p < 3; p++) { tt0[p] = v[0][p] ^ v[1][p]; tt1[p] = v[0][p] ^ v[2][p]; }
        p_and(c, tt0, tt1, maj);                      /* MAJ = ((a^b)&(a^c)) ^ a */
        for (int p = 0; p < 3; p++) maj[p] ^= v[0][p];
        p_add(c, s0, maj, temp2);
        memcpy(v[7], v[6], sizeof(uint32_t) * 3);
        memcpy(v[6], v[5], sizeof(uint32_t) * 3);
        memcpy(v[5], v[4], sizeof(uint32_t) * 3);
        p_add(c, v[3], temp1, v[4]);
        memcpy(v[3], v[2], sizeof(uint32_t) * 3);
        memcpy(v[2], v[1], sizeof(uint32_t) * 3);
        memcpy(v[1], v[0], sizeof(uint32_t) * 3);
        p_add(c, temp1, temp2, v[0]);
    }
    for (int q = 0; q < 8; q++) {
        for (int p = 0; p < 3; p++) h[q][p] = hA[q];
        p_add(c, h[q], v[q], h[q]);
    }
}

/* Circuito completo. sh[p] = share p dos bytes dos elementos de Alice.
   Constantes publicas (h_j, ~0, padding) entram em TODAS as shares. */
static void p_psi(PCtx *c, unsigned char sh[3][XSZ], const uint32_t hB[PSI_NB][DW],
                  uint32_t out[3][PSI_NB]) {
    uint32_t d[PSI_NA][DW][3];
    for (int i = 0; i < PSI_NA; i++) {
        uint32_t w0[16][3];
        for (int p = 0; p < 3; p++) {
            uint32_t wp[16];
            block_words(sh[p] + i * PSI_WBYTES, wp);
            for (int j = 0; j < 16; j++) w0[j][p] = wp[j];
        }
        p_sha256(c, w0, d[i]);
    }

    uint32_t e[PSI_NA][PSI_NB][3];
    for (int i = 0; i < PSI_NA; i++)
        for (int j = 0; j < PSI_NB; j++) {
            uint32_t nd[DW][3], t[3], sh2[3];
            for (int q = 0; q < DW; q++)
                for (int p = 0; p < 3; p++) nd[q][p] = d[i][q][p] ^ ~hB[j][q];   /* ~(d ^ h) */
            for (int p = 0; p < 3; p++) t[p] = nd[0][p];
            for (int q = 1; q < DW; q++) p_and(c, t, nd[q], t);                   /* AND das 8 palavras */
            for (int s = 16; s >= 1; s >>= 1) {                                    /* AND dos 32 bits    */
                for (int p = 0; p < 3; p++) sh2[p] = t[p] >> s;
                p_and(c, t, sh2, t);
            }
            for (int p = 0; p < 3; p++) e[i][j][p] = t[p];                         /* bit 0 = [d_i == h_j] */
        }

    for (int j = 0; j < PSI_NB; j++) {
        uint32_t m[3], tmp[3];
        for (int p = 0; p < 3; p++) m[p] = e[0][j][p];
        for (int i = 1; i < PSI_NA; i++) {                                         /* OR(m,e) = m^e^(m&e) */
            p_and(c, m, e[i][j], tmp);
            for (int p = 0; p < 3; p++) m[p] ^= e[i][j][p] ^ tmp[p];
        }
        for (int p = 0; p < 3; p++) out[p][j] = m[p] & 1;                          /* mascara local */
    }
}

int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "uso: %s set_a.txt bob_hashes.bin proof.bin\n", argv[0]); return 1; }

    uint32_t A[PSI_NA], hB[PSI_NB][DW];
    if (read_set(argv[1], A, PSI_NA)) return 1;
    FILE *fh = fopen(argv[2], "rb");
    if (!fh || fread(hB, sizeof(hB), 1, fh) != 1) { fprintf(stderr, "erro lendo %s\n", argv[2]); return 1; }
    fclose(fh);

    unsigned char input[XSZ];
    memset(input, 0, sizeof(input));
    for (int i = 0; i < PSI_NA; i++) elem_bytes(A[i], input + i * PSI_WBYTES);

    init_EVP();
    openmp_thread_setup();

    View (*views)[3]  = malloc(sizeof(View) * 3 * NUM_ROUNDS);
    a *proofA         = calloc(NUM_ROUNDS, sizeof(a));
    z *proofs         = calloc(NUM_ROUNDS, sizeof(z));
    unsigned char (*keys)[3][16] = malloc(NUM_ROUNDS * sizeof(*keys));
    unsigned char (*rs)[3][4]    = malloc(NUM_ROUNDS * sizeof(*rs));
    if (!views || !proofA || !proofs || !keys || !rs) { fprintf(stderr, "sem memoria\n"); return 1; }

    int fail = 0;
    double t0 = omp_get_wtime();

    #pragma omp parallel for
    for (int round = 0; round < NUM_ROUNDS; round++) {
        unsigned char sh[3][XSZ];
        View *vw = views[round];
        memset(vw, 0, sizeof(View) * 3);
        memset(sh, 0, sizeof(sh));

        if (RAND_bytes((unsigned char *)keys[round], sizeof(keys[round])) != 1 ||
            RAND_bytes((unsigned char *)rs[round], sizeof(rs[round])) != 1 ||
            RAND_bytes(sh[0], XBYTES) != 1 || RAND_bytes(sh[1], XBYTES) != 1) {
            fail = 1; continue;
        }
        for (int j = 0; j < XBYTES; j++) sh[2][j] = input[j] ^ sh[0][j] ^ sh[1][j];
        for (int p = 0; p < 3; p++) memcpy(vw[p].x, sh[p], XSZ);   /* a view contem a share de entrada */

        unsigned char *rnd[3];
        for (int p = 0; p < 3; p++) {
            rnd[p] = malloc(RAND_BYTES);
            getAllRandomness(keys[round][p], rnd[p], RAND_BYTES);
        }
        PCtx c = { { rnd[0], rnd[1], rnd[2] }, 0, 0, vw };
        uint32_t out[3][PSI_NB];
        p_psi(&c, sh, (const uint32_t (*)[DW])hB, out);
        if (c.cy != NGATES || c.rc != 4 * NGATES) { fail = 1; }

        for (int p = 0; p < 3; p++)
            for (int j = 0; j < PSI_NB; j++) {
                vw[p].y[NGATES + j] = out[p][j];
                proofA[round].yp[p][j] = out[p][j];
            }
        for (int p = 0; p < 3; p++) {
            H(keys[round][p], &vw[p], rs[round][p], proofA[round].h[p]);
            free(rnd[p]);
        }
    }
    if (fail) { fprintf(stderr, "falha na geracao\n"); return 1; }

    uint32_t res[PSI_NB];
    for (int j = 0; j < PSI_NB; j++)
        res[j] = proofA[0].yp[0][j] ^ proofA[0].yp[1][j] ^ proofA[0].yp[2][j];

    int es[NUM_ROUNDS];
    H3(res, (const uint32_t (*)[DW])hB, proofA, NUM_ROUNDS, es);

    for (int round = 0; round < NUM_ROUNDS; round++) {
        int e = es[round];
        memcpy(proofs[round].ke,  keys[round][e], 16);
        memcpy(proofs[round].ke1, keys[round][(e + 1) % 3], 16);
        proofs[round].ve  = views[round][e];
        proofs[round].ve1 = views[round][(e + 1) % 3];
        memcpy(proofs[round].re,  rs[round][e], 4);
        memcpy(proofs[round].re1, rs[round][(e + 1) % 3], 4);
    }
    double t1 = omp_get_wtime();

    ProofHeader hd = { PROOF_MAGIC, PSI_NA, PSI_NB, PSI_WBYTES, NUM_ROUNDS, ySize };
    FILE *f = fopen(argv[3], "wb");
    if (!f) { perror("fopen"); return 1; }
    fwrite(&hd, sizeof(hd), 1, f);
    fwrite(proofA, sizeof(a), NUM_ROUNDS, f);
    fwrite(proofs, sizeof(z), NUM_ROUNDS, f);
    long bytes = ftell(f);
    fclose(f);

    int count = 0;
    printf("Interseccao (posicoes de Bob): ");
    for (int j = 0; j < PSI_NB; j++) { printf("%u", res[j]); count += res[j]; }
    printf("  (|A ∩ B| = %d)\n", count);
    printf("RESULT prover n=%d w=%d rounds=%d gates=%d prover_ms=%.1f proof_bytes=%ld\n",
           PSI_NA, 8 * PSI_WBYTES, NUM_ROUNDS, NGATES, (t1 - t0) * 1000.0, bytes);

    free(views); free(proofA); free(proofs); free(keys); free(rs);
    openmp_thread_cleanup();
    cleanup_EVP();
    return 0;
}
