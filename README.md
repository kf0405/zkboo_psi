Based on https://github.com/Sobuno/ZKBoo/.

## Requirements

- `gcc` (with OpenMP support) and `make`
- OpenSSL development headers (`libssl-dev`)
- Python 3 (for bit-flipping tests in `reject.sh`)

## Quick Start

```bash
chmod +x bench.sh reject.sh

# Run benchmarks across all 12 configurations (default: all threads, R=30)
./bench.sh

# Run with custom thread/repetition counts or custom OpenSSL paths
OMP_NUM_THREADS=1 R=30 ./bench.sh
OPENSSL_INC="-I/path/to/include" OPENSSL_LIB="-L/path/to/lib -lcrypto" ./bench.sh

# Run functional and rejection tests (T1–T7; default: FLIPS=100)
./reject.sh
FLIPS=100 ./reject.sh