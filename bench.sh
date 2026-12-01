#!/usr/bin/env bash
# Uso:
#   R=30 ./bench_media.sh                       # usa todos os núcleos
#   OMP_NUM_THREADS=1 R=30 ./bench_media.sh     # threads e rodadas
# Saídas: results_media_t<threads>.csv  e  ambiente.txt (descrição da máquina)
#
# Tempos: prover_ms = geração da prova (sem gravar o arquivo);
#         verifier_ms = verificação (sem ler o arquivo).
set -e
R="${R:-30}"
OPENSSL_INC="${OPENSSL_INC:-}"; OPENSSL_LIB="${OPENSSL_LIB:--lcrypto}"
THREADS="${OMP_NUM_THREADS:-$(nproc)}"
export OMP_NUM_THREADS="$THREADS"
OUT="results_media_t${THREADS}.csv"

{
  echo "data: $(date -Is)"
  echo "cpu: $(lscpu 2>/dev/null | sed -n 's/^Model name:[[:space:]]*//p')"
  echo "nucleos (nproc): $(nproc)"
  echo "OMP_NUM_THREADS: $THREADS"
  echo "so: $(uname -srm)"
  echo "gcc: $(gcc --version | head -1)"
  echo "openssl: $(openssl version 2>/dev/null)"
  echo "repeticoes por configuracao: $R"
} > ambiente.txt

stats() {  # média e desvio-padrão amostral dos valores recebidos
  printf "%s\n" "$@" | awk '{s+=$1; ss+=$1*$1; n++}
    END{m=s/n; v=(n>1)?(ss-n*m*m)/(n-1):0; if(v<0)v=0; printf "%.2f,%.2f", m, sqrt(v)}'
}

echo "n,w_bits,gates,threads,reps,prover_ms_mean,prover_ms_sd,verifier_ms_mean,verifier_ms_sd,proof_bytes,intersecao_ok_em_todas" > "$OUT"

for n in 1 2 4 8; do
  for w in 1 2 4; do
    bits=$((8*w)); suf="n${n}_w${bits}"
    make -s N=$n W=$w OPENSSL_INC="$OPENSSL_INC" OPENSSL_LIB="$OPENSSL_LIB" >/dev/null 2>&1

    k=$(( (n+1)/2 )); max=$(( (1<<bits) - 1 ))
    mapfile -t V < <(shuf -i 0-$max -n $((2*n-k)))
    printf "%s\n" "${V[@]:0:$n}" > A.txt
    printf "%s\n" "${V[@]:$((n-k)):$n}" > B.txt
    exp=$(comm -12 <(sort -u A.txt) <(sort -u B.txt) | sort -n | tr '\n' ' ')
    ./psi_hash_$suf B.txt hb.bin >/dev/null

    # aquecimento (descartado)
    ./psi_$suf A.txt hb.bin proof.bin >/dev/null
    ./psi_verifier_$suf B.txt proof.bin >/dev/null

    pm=(); vm=(); ok=sim; bytes=0; gates=0
    for ((r=0; r<R; r++)); do
      P=$(./psi_$suf A.txt hb.bin proof.bin | grep "RESULT prover")
      Vr=$(./psi_verifier_$suf B.txt proof.bin)
      pm+=( "$(sed 's/.*prover_ms=\([0-9.]*\).*/\1/' <<<"$P")" )
      vm+=( "$(grep 'RESULT verifier' <<<"$Vr" | sed 's/.*verifier_ms=\([0-9.]*\).*/\1/')" )
      bytes=$(sed 's/.*proof_bytes=\([0-9]*\).*/\1/' <<<"$P")
      gates=$(sed 's/.*gates=\([0-9]*\).*/\1/' <<<"$P")
      got=$(grep '^Interseccao' <<<"$Vr" | sed 's/.*:[[:space:]]*//' | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -n | tr '\n' ' ')
      if ! grep -q "valid=1" <<<"$Vr" || [ "$got" != "$exp" ]; then ok=NAO; fi
    done

    echo "$n,$bits,$gates,$THREADS,$R,$(stats "${pm[@]}"),$(stats "${vm[@]}"),$bytes,$ok" | tee -a "$OUT"
  done
done
echo "Escrito: $OUT  e  ambiente.txt"