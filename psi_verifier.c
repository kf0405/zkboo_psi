/* Passo 3 (Bob, verificador): confere a prova e le a intersecao.
   Bob recalcula h_j a partir do PROPRIO conjunto (nao confia em arquivo de hashes).
   Uso: ./psi_verifier set_b.txt proof.bin                                      */
#include "shared.h"

/* SHA-256 sobre 2 shares (partes e e e+1). Espelha p_sha256 do provador porta a porta
   (e o verify() do ZKBoo original). */
static int v_sha256(const z *pr, uint32_t w0[16][2], uint32_t h[DW][2],
                    unsigned char *rnd[2], int *rc, int *cy) {
    const View *ve = &pr->ve, *ve1 = &pr->ve1;
    uint32_t w[64][2], s0[2], s1[2], t0[2], t1[2];
    for (int j = 0; j < 16; j++) { w[j][0] = w0[j][0]; w[j][1] = w0[j][1]; }
    for (int j = 16; j < 64; j++) {
        mpc_RIGHTROTATE2(w[j-15], 7, t0);  mpc_RIGHTROTATE2(w[j-15], 18, t1);
        mpc_XOR2(t0, t1, t0);  mpc_RIGHTSHIFT2(w[j-15], 3, t1);  mpc_XOR2(t0, t1, s0);
        mpc_RIGHTROTATE2(w[j-2], 17, t0);  mpc_RIGHTROTATE2(w[j-2], 19, t1);
        mpc_XOR2(t0, t1, t0);  mpc_RIGHTSHIFT2(w[j-2], 10, t1);  mpc_XOR2(t0, t1, s1);
        if (mpc_ADD_verify(w[j-16], s0, t1, ve, ve1, rnd, rc, cy)) return 1;
        if (mpc_ADD_verify(w[j-7], t1, t1, ve, ve1, rnd, rc, cy)) return 1;
        if (mpc_ADD_verify(t1, s1, w[j], ve, ve1, rnd, rc, cy)) return 1;
    }

    uint32_t v[8][2];
    for (int q = 0; q < 8; q++) { v[q][0] = hA[q]; v[q][1] = hA[q]; }
    uint32_t temp1[2], temp2[2], maj[2], kk[2];
    for (int i = 0; i < 64; i++) {
        mpc_RIGHTROTATE2(v[4], 6, t0);  mpc_RIGHTROTATE2(v[4], 11, t1);
        mpc_XOR2(t0, t1, t0);  mpc_RIGHTROTATE2(v[4], 25, t1);  mpc_XOR2(t0, t1, s1);
        if (mpc_ADD_verify(v[7], s1, t0, ve, ve1, rnd, rc, cy)) return 1;
        if (mpc_CH_verify(v[4], v[5], v[6], t1, ve, ve1, rnd, rc, cy)) return 1;
        if (mpc_ADD_verify(t0, t1, t1, ve, ve1, rnd, rc, cy)) return 1;
        kk[0] = k[i]; kk[1] = k[i];
        if (mpc_ADD_verify(t1, kk, t1, ve, ve1, rnd, rc, cy)) return 1;
        if (mpc_ADD_verify(t1, w[i], temp1, ve, ve1, rnd, rc, cy)) return 1;
        mpc_RIGHTROTATE2(v[0], 2, t0);  mpc_RIGHTROTATE2(v[0], 13, t1);
        mpc_XOR2(t0, t1, t0);  mpc_RIGHTROTATE2(v[0], 22, t1);  mpc_XOR2(t0, t1, s0);
        if (mpc_MAJ_verify(v[0], v[1], v[2], maj, ve, ve1, rnd, rc, cy)) return 1;
        if (mpc_ADD_verify(s0, maj, temp2, ve, ve1, rnd, rc, cy)) return 1;
        memcpy(v[7], v[6], sizeof(uint32_t) * 2);
        memcpy(v[6], v[5], sizeof(uint32_t) * 2);
        memcpy(v[5], v[4], sizeof(uint32_t) * 2);
        if (mpc_ADD_verify(v[3], temp1, v[4], ve, ve1, rnd, rc, cy)) return 1;
        memcpy(v[3], v[2], sizeof(uint32_t) * 2);
        memcpy(v[2], v[1], sizeof(uint32_t) * 2);
        memcpy(v[1], v[0], sizeof(uint32_t) * 2);
        if (mpc_ADD_verify(temp1, temp2, v[0], ve, ve1, rnd, rc, cy)) return 1;
    }
    for (int q = 0; q < 8; q++) {
        h[q][0] = hA[q]; h[q][1] = hA[q];
        if (mpc_ADD_verify(h[q], v[q], h[q], ve, ve1, rnd, rc, cy)) return 1;
    }
    return 0;
}

/* Recomputa o circuito PSI nas 2 views abertas e compara a saida. */
static int v_psi(const z *pr, const uint32_t hB[PSI_NB][DW]) {
    const View *ve = &pr->ve, *ve1 = &pr->ve1;
    unsigned char *rnd[2] = { malloc(RAND_BYTES), malloc(RAND_BYTES) };
    int rc = 0, cy = 0, bad = 1;
    if (!rnd[0] || !rnd[1]) goto done;
    getAllRandomness(pr->ke,  rnd[0], RAND_BYTES);
    getAllRandomness(pr->ke1, rnd[1], RAND_BYTES);

    uint32_t d[PSI_NA][DW][2];
    for (int i = 0; i < PSI_NA; i++) {
        uint32_t w0[16][2], wp[16];
        block_words(ve->x + i * PSI_WBYTES, wp);  for (int j = 0; j < 16; j++) w0[j][0] = wp[j];
        block_words(ve1->x + i * PSI_WBYTES, wp); for (int j = 0; j < 16; j++) w0[j][1] = wp[j];
        if (v_sha256(pr, w0, d[i], rnd, &rc, &cy)) goto done;
    }

    uint32_t e[PSI_NA][PSI_NB][2];
    for (int i = 0; i < PSI_NA; i++)
        for (int j = 0; j < PSI_NB; j++) {
            uint32_t nd[DW][2], t[2], sh2[2];
            for (int q = 0; q < DW; q++)
                for (int p = 0; p < 2; p++) nd[q][p] = d[i][q][p] ^ ~hB[j][q];
            t[0] = nd[0][0]; t[1] = nd[0][1];
            for (int q = 1; q < DW; q++)
                if (mpc_AND_verify(t, nd[q], t, ve, ve1, rnd, &rc, &cy)) goto done;
            for (int s = 16; s >= 1; s >>= 1) {
                sh2[0] = t[0] >> s; sh2[1] = t[1] >> s;
                if (mpc_AND_verify(t, sh2, t, ve, ve1, rnd, &rc, &cy)) goto done;
            }
            e[i][j][0] = t[0]; e[i][j][1] = t[1];
        }

    for (int j = 0; j < PSI_NB; j++) {
        uint32_t m[2] = { e[0][j][0], e[0][j][1] }, tmp[2];
        for (int i = 1; i < PSI_NA; i++) {
            if (mpc_AND_verify(m, e[i][j], tmp, ve, ve1, rnd, &rc, &cy)) goto done;
            m[0] ^= e[i][j][0] ^ tmp[0];
            m[1] ^= e[i][j][1] ^ tmp[1];
        }
        /* a saida recomputada tem de ser a que esta gravada na view */
        if ((m[0] & 1) != ve->y[NGATES + j] || (m[1] & 1) != ve1->y[NGATES + j]) goto done;
    }
    if (cy != NGATES || rc != 4 * NGATES) goto done;
    bad = 0;
done:
    free(rnd[0]); free(rnd[1]);
    return bad;
}

static int verify_round(const a *pa, int e, const z *pr, const uint32_t hB[PSI_NB][DW]) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    int e1 = (e + 1) % 3;

    H(pr->ke, &pr->ve, pr->re, hash);
    if (memcmp(pa->h[e], hash, 32)) return 1;
    H(pr->ke1, &pr->ve1, pr->re1, hash);
    if (memcmp(pa->h[e1], hash, 32)) return 1;

    for (int j = 0; j < PSI_NB; j++) {          /* saida declarada == saida gravada na view */
        if (pa->yp[e][j]  != pr->ve.y[NGATES + j])  return 1;
        if (pa->yp[e1][j] != pr->ve1.y[NGATES + j]) return 1;
    }
    return v_psi(pr, hB);
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "uso: %s set_b.txt proof.bin\n", argv[0]); return 1; }

    uint32_t B[PSI_NB], hB[PSI_NB][DW];
    if (read_set(argv[1], B, PSI_NB)) return 1;
    hash_set(B, hB);

    FILE *f = fopen(argv[2], "rb");
    if (!f) { fprintf(stderr, "nao abriu %s\n", argv[2]); return 1; }
    ProofHeader hd;
    if (fread(&hd, sizeof(hd), 1, f) != 1 || hd.magic != PROOF_MAGIC || hd.na != PSI_NA ||
        hd.nb != PSI_NB || hd.wbytes != PSI_WBYTES || hd.rounds != NUM_ROUNDS || hd.ysz != ySize) {
        fprintf(stderr, "prova gerada com parametros diferentes dos deste binario\n");
        return 1;
    }
    a *proofA = malloc(sizeof(a) * NUM_ROUNDS);
    z *proofs = malloc(sizeof(z) * NUM_ROUNDS);
    if (!proofA || !proofs ||
        fread(proofA, sizeof(a), NUM_ROUNDS, f) != NUM_ROUNDS ||
        fread(proofs, sizeof(z), NUM_ROUNDS, f) != NUM_ROUNDS) {
        fprintf(stderr, "arquivo de prova truncado\n");
        return 1;
    }
    fclose(f);

    init_EVP();
    openmp_thread_setup();
    double t0 = omp_get_wtime();

    /* 1) saida publica: a do round 0; TODOS os rounds devem reconstruir a mesma, em {0,1} */
    uint32_t res[PSI_NB];
    for (int j = 0; j < PSI_NB; j++) {
        res[j] = proofA[0].yp[0][j] ^ proofA[0].yp[1][j] ^ proofA[0].yp[2][j];
        if (res[j] > 1) { printf("RESULT: Invalid (saida fora de {0,1})\n"); return 1; }
    }
    for (int r = 0; r < NUM_ROUNDS; r++)
        for (int j = 0; j < PSI_NB; j++)
            if ((proofA[r].yp[0][j] ^ proofA[r].yp[1][j] ^ proofA[r].yp[2][j]) != res[j]) {
                printf("RESULT: Invalid (saida inconsistente no round %d)\n", r + 1);
                return 1;
            }

    /* 2) desafios Fiat-Shamir recomputados com o enunciado (hashes de Bob) */
    int es[NUM_ROUNDS];
    H3(res, (const uint32_t (*)[DW])hB, proofA, NUM_ROUNDS, es);

    /* 3) cada round */
    int bad = 0;
    #pragma omp parallel for
    for (int r = 0; r < NUM_ROUNDS; r++)
        if (verify_round(&proofA[r], es[r], &proofs[r], (const uint32_t (*)[DW])hB)) {
            #pragma omp atomic
            bad++;
        }
    double t1 = omp_get_wtime();

    if (bad) {
        printf("RESULT: Invalid (%d rounds falharam)\n", bad);
        printf("RESULT verifier n=%d w=%d valid=0 verifier_ms=%.1f\n", PSI_NA, 8 * PSI_WBYTES, (t1 - t0) * 1000.0);
        return 1;
    }

    printf("RESULT: Valid (%d rounds)\nInterseccao (elementos de Bob):", NUM_ROUNDS);
    int count = 0;
    for (int j = 0; j < PSI_NB; j++) if (res[j]) { printf(" %u", B[j]); count++; }
    if (!count) printf(" (vazia)");
    printf("\n");
    printf("RESULT verifier n=%d w=%d valid=1 verifier_ms=%.1f\n", PSI_NA, 8 * PSI_WBYTES, (t1 - t0) * 1000.0);

    free(proofA); free(proofs);
    openmp_thread_cleanup();
    cleanup_EVP();
    return 0;
}
