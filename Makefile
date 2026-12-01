# make N=4 W=2   -> binarios psi_n4_w16, psi_verifier_n4_w16, psi_hash_n4_w16  (W em bytes)
CC      ?= gcc
N       ?= 2
W       ?= 1
BITS    := $(shell echo $$(($(W)*8)))
OPENSSL_INC ?=
OPENSSL_LIB ?= -lcrypto
CFLAGS  := -O2 -fopenmp -Wall -Wno-deprecated-declarations $(OPENSSL_INC) -DPSI_NA=$(N) -DPSI_WBYTES=$(W)
SUF     := n$(N)_w$(BITS)

all: psi_$(SUF) psi_verifier_$(SUF) psi_hash_$(SUF)
psi_$(SUF): psi.c shared.h
	$(CC) $(CFLAGS) psi.c -o $@ $(OPENSSL_LIB)
psi_verifier_$(SUF): psi_verifier.c shared.h
	$(CC) $(CFLAGS) psi_verifier.c -o $@ $(OPENSSL_LIB)
psi_hash_$(SUF): psi_hash.c shared.h
	$(CC) $(CFLAGS) psi_hash.c -o $@ $(OPENSSL_LIB)
clean:
	rm -f psi_n* psi_verifier_n* psi_hash_n* *.bin