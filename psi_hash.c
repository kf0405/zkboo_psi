
/* Passo 1 (Bob): publica H(y_j) para cada elemento do seu conjunto.
   Uso: ./psi_hash set_b.txt bob_hashes.bin                              */
#include "shared.h"

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "uso: %s set_b.txt bob_hashes.bin\n", argv[0]); return 1; }
    uint32_t B[PSI_NB], hB[PSI_NB][DW];
    if (read_set(argv[1], B, PSI_NB)) return 1;
    hash_set(B, hB);
    FILE *f = fopen(argv[2], "wb");
    if (!f) { perror("fopen"); return 1; }
    fwrite(hB, sizeof(hB), 1, f);
    fclose(f);
    printf("%d hashes SHA-256 escritos em %s\n", PSI_NB, argv[2]);
    return 0;
}
