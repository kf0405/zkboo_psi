#!/usr/bin/env bash
# Testes funcionais e de rejeição (configuração n=2, w=8 bits; usa também n=4 no teste T7).
OPENSSL_INC="${OPENSSL_INC:-}"; OPENSSL_LIB="${OPENSSL_LIB:--lcrypto}"
FLIPS="${FLIPS:-100}"
fail=0
mk() { make -s N=$1 W=$2 OPENSSL_INC="$OPENSSL_INC" OPENSSL_LIB="$OPENSSL_LIB" >/dev/null 2>&1 || { echo "ERRO de compilação (n=$1 w=$2)"; exit 2; }; }
ok()   { echo "PASS  $1"; }
bad()  { echo "FAIL  $1"; fail=1; }
expect_valid()   { if "$@" >/dev/null 2>&1; then return 0; else return 1; fi; }

mk 2 1; mk 4 1
P=./psi_n2_w8; V=./psi_verifier_n2_w8; Hh=./psi_hash_n2_w8

printf "2\n5\n" > A.txt      # A = {2,5}
printf "3\n5\n" > B.txt      # B = {3,5}  -> interseção = {5}
printf "7\n9\n" > Ad.txt     # A disjunto de B
printf "3\n6\n" > Bx.txt     # outro conjunto de Bob
$Hh B.txt hb.bin >/dev/null

# T1: prova honesta é aceita e a interseção é {5}
$P A.txt hb.bin proof.bin >/dev/null
out=$($V B.txt proof.bin 2>&1); rc=$?
if [ $rc -eq 0 ] && grep -q "Interseccao (elementos de Bob): 5$" <<<"$out"; then ok "T1 prova honesta aceita; interseção = {5}"; else bad "T1 prova honesta"; fi

# T2: conjuntos disjuntos -> aceita e interseção vazia
$P Ad.txt hb.bin p2.bin >/dev/null
out=$($V B.txt p2.bin 2>&1); rc=$?
if [ $rc -eq 0 ] && grep -q "vazia" <<<"$out"; then ok "T2 conjuntos disjuntos: aceita, interseção vazia"; else bad "T2 disjuntos"; fi

# T3: Bob verifica com conjunto diferente do que publicou -> rejeita
if expect_valid $V Bx.txt proof.bin; then bad "T3 enunciado divergente foi ACEITO"; else ok "T3 enunciado divergente rejeitado"; fi

# T4: adulterações aleatórias de 1 bit na prova -> todas rejeitadas
rej=$(python3 - "$FLIPS" "$V" <<'EOF'
import random, subprocess, sys
flips=int(sys.argv[1]); v=sys.argv[2]
data=open('proof.bin','rb').read(); random.seed(2026); rej=0
for _ in range(flips):
    b=bytearray(data); b[random.randrange(24,len(b))]^=1<<random.randrange(8)
    open('tamper.bin','wb').write(b)
    rc=subprocess.run([v,'B.txt','tamper.bin'],capture_output=True).returncode
    rej+= (rc!=0)
print(rej)
EOF
)
if [ "$rej" -eq "$FLIPS" ]; then ok "T4 $rej/$FLIPS adulterações de 1 bit rejeitadas"; else bad "T4 apenas $rej/$FLIPS adulterações rejeitadas"; fi

# T5: provador desonesto declara um elemento de Bob na interseção sem possuí-lo
if ! grep -q 'out\[p\]\[j\] = m\[p\] & 1;' psi.c; then bad "T5 não foi possível aplicar o patch de trapaça em psi.c"; else
  sed 's/out\[p\]\[j\] = m\[p\] & 1;/out[p][j] = (m[p] \& 1) ^ ((j==0 \&\& p==0) ? 1 : 0);/' psi.c > cheat.c
  gcc -O2 -fopenmp -w $OPENSSL_INC -I. -DPSI_NA=2 -DPSI_WBYTES=1 cheat.c -o cheat $OPENSSL_LIB \
     && ./cheat Ad.txt hb.bin pc.bin >/dev/null
  if expect_valid $V B.txt pc.bin; then bad "T5 provador desonesto foi ACEITO"; else ok "T5 provador desonesto rejeitado"; fi
fi

# T6: arquivo de prova truncado -> rejeitado
head -c 100000 proof.bin > trunc.bin
if expect_valid $V B.txt trunc.bin; then bad "T6 prova truncada foi ACEITA"; else ok "T6 prova truncada rejeitada"; fi

# T7: prova gerada com parâmetros diferentes (n=4) verificada por binário n=2 -> rejeitada
printf "1\n2\n3\n4\n" > A4.txt; printf "3\n4\n5\n6\n" > B4.txt
./psi_hash_n4_w8 B4.txt hb4.bin >/dev/null; ./psi_n4_w8 A4.txt hb4.bin p4.bin >/dev/null
if expect_valid $V B.txt p4.bin; then bad "T7 prova com parâmetros diferentes foi ACEITA"; else ok "T7 parâmetros diferentes rejeitados"; fi

rm -f tamper.bin cheat.c cheat pc.bin trunc.bin
[ $fail -eq 0 ] && echo "TODOS OS TESTES PASSARAM" || echo "HOUVE FALHAS"
exit $fail