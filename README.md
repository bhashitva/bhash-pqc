# Post-quantum cryptography in Bhash

This reference implementation covers three NIST parameter sets. The algorithms,
including the hash primitives, run as Bhash source compiled by Bhash 0.33.0.
The native build uses the Bhash runtime and system C library.

| Standard | Bhash implementation | Operations |
| --- | --- | --- |
| FIPS 203 | [ML-KEM-768](src/mlkem.bhash) | Key generation, encapsulation, decapsulation, and key encoding checks |
| FIPS 204 | [ML-DSA-65](src/mldsa.bhash) | Key generation, pure-mode signing and verification |
| FIPS 205 | [SLH-DSA-SHA2-128s](src/slhdsa.bhash) | Key generation, pure-mode signing and verification |

The [binary and Keccak routines](src/bytes.bhash) implement packing, SHA3,
SHAKE128, and SHAKE256. The [SHA-256 routines](src/sha256.bhash) implement
SHA-256 compression and HMAC for SLH-DSA. The [Bhash entry point](src/main.bhash)
decodes test requests and calls the algorithm functions directly.

## Build and verify

Use Linux x86-64 with JDK 17+, LLVM 18 (`clang-18`, `opt-18`), the system
C development tools, Python 3.10+, Git, and curl.

```sh
bash fetch.sh
bash build.sh
python3 verify.py --jobs 4
```

`fetch.sh` checks the compiler JAR checksum and downloads the pinned NIST
ACVP sample vectors. `build.sh` compiles `bhash.project` to `build/pqc`.
The Python verifier converts public vectors into binary requests, calls
the Bhash executable, and compares its output with NIST's expected results.
Native SLH-DSA signing is the slowest part of the suite and can take over a
minute per vector. The `--jobs` option runs independent cases concurrently.

| Parameter set | Key gen | Encap | Decap | Key checks | Sign | Verify |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-768 | 25 | 25 | 10 | 20 | | |
| ML-DSA-65 | 25 | | | | 30 | 15 |
| SLH-DSA-SHA2-128s | 10 | | | | 14 | 14 |

Signature tests exercise the external pure-mode interface with deterministic
and supplied-randomness signing, signature contexts, and negative verification
cases. Prehash and internal signature interfaces are outside the test API's
scope. The binary request starts with an algorithm byte and an operation byte,
followed by four length-prefixed fields. Each length is an eight-byte
big-endian integer. [The verifier](verify.py) defines the field order.

This is a reference implementation for public test material. Its interface
accepts explicit seeds and signing randomness, and its request and response
files can contain private keys and shared secrets. Deployment would require an
approved entropy source, an external review of secret handling and timing
behavior, and any applicable module validation.

## Compare performance with OpenSSL

The benchmark builds a separate Bhash runner using the same algorithm functions
and a C baseline using the OpenSSL 3.5 default provider. Point it at a local
OpenSSL 3.5 build with `libcrypto.a`. These commands use OpenSSL 3.5.9 and run
from the repository root.

```sh
git clone --depth 1 --branch openssl-3.5.9 https://github.com/openssl/openssl.git .deps/openssl
mkdir -p build/openssl
(cd build/openssl && ../../.deps/openssl/Configure linux-x86_64 no-shared no-tests no-docs &&
    make -j4 build_libs)
OPENSSL_SOURCE=.deps/openssl OPENSSL_BUILD=build/openssl bash bench/build.sh
python3 benchmark.py
```

The runner pins both implementations to the same logical CPU and checks each
batch against the expected NIST result before reporting its timing. The
Markdown report and raw samples are written to `build/benchmark.md` and
`build/benchmark.json`.

## Compare Java, .NET, and Python

The [five-implementation benchmark report](docs/benchmark.md) records the measured results.

On the benchmark host, install JDK 17+, .NET SDK 10, and Python 3.12 with
pip. After building the Bhash and OpenSSL runners above, run the extended
comparison.

```sh
bash bench/build-cross.sh
python3 benchmark_cross.py --cpu 4
```

The extended runner uses Bouncy Castle Java 1.87, Bouncy Castle.Cryptography
2.7.0 for .NET, and the pinned py-acvp-pqc reference implementation with
PyCryptodome 3.23.0 for Python. It places all five implementations in the
same run, checks each measured batch against the matching NIST result, and
writes the timings to `build/crossbench/results.json`. To refresh the table
in an existing comparison report, pass it with `--report` and supply its
historical benchmark JSON with `--prior`.

[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) ·
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) ·
[FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) ·
[Pinned NIST ACVP vectors](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files)
