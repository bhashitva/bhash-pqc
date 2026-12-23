# Five-implementation PQC benchmark

The pure-Bhash build passed all **188 NIST ACVP vectors**. The performance
comparison checked **130 measured batches** across 26 public NIST cases.

Both runs used the same Intel Core i7-7820HQ Linux x86-64 host under WSL2,
pinned to logical CPU 4. The prior column uses the measurements published
with [the baseline commit](https://github.com/bhashitva/bhash-pqc/commit/447abf76f7086201566a280a82556f6cb328a72c).
The cases, batch sizes, and comparison binaries matched across runs.
See the [paired Bhash comparison](#alternating-builds-across-all-nine-operations)
for a direct measurement of the change between builds.

See the [latest paired Bhash results](#slh-dsa-sha-256-follow-up)
for the subsequent SHA-256 change.

## Full benchmark

| Parameter set | Operation | Prior Bhash, ms | Current Bhash, ms | OpenSSL, ms | Java, ms | .NET, ms | Python, ms | Prior Bhash / OpenSSL | Current Bhash / OpenSSL | Bhash / Java | Bhash / .NET | Bhash / Python |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-768 | key generation | 0.45 | 0.55 | 0.0836 | 0.1681 | 0.5473 | 17.6624 | 6.24× | 6.58× | 3.27× | 1× | 0.0311× |
| ML-KEM-768 | encapsulation | 0.55 | 0.7 | 0.0764 | 0.2002 | 0.6153 | 20.2382 | 6.49× | 9.16× | 3.5× | 1.14× | 0.0346× |
| ML-KEM-768 | decapsulation | 0.8 | 0.7 | 0.1866 | 0.2291 | 0.7219 | 20.139 | 4.04× | 3.75× | 3.06× | 0.97× | 0.0348× |
| ML-DSA-65 | key generation | 1.4 | 1.5 | 0.2778 | 0.2924 | 1.1592 | 48.7474 | 5.04× | 5.40× | 5.13× | 1.29× | 0.0308× |
| ML-DSA-65 | signing | 3.15 | 2.8 | 1.2746 | 0.986 | 0.8652 | 116.5068 | 2.54× | 2.20× | 2.84× | 3.24× | 0.024× |
| ML-DSA-65 | verification | 1.35 | 3.1 | 0.4402 | 0.3495 | 0.5397 | 62.6123 | 4.53× | 7.04× | 8.87× | 5.74× | 0.0495× |
| SLH-DSA-SHA2-128s | key generation | 268 | 274 | 366.775 | 207.9205 | 718.7511 | 3,249.1712 | 1.77× | 0.75× | 1.32× | 0.381× | 0.0843× |
| SLH-DSA-SHA2-128s | signing | 2,408 | 2,938 | 1,253.8192 | 1,385.7061 | 1,712.5192 | 24,634.665 | 1.89× | 2.34× | 2.12× | 1.72× | 0.119× |
| SLH-DSA-SHA2-128s | verification | 2.4 | 2.5 | 1.2824 | 1.3071 | 1.7772 | 26.4094 | 1.83× | 1.95× | 1.91× | 1.41× | 0.0947× |

Current figures are per-operation medians from one five-implementation run
pinned to Linux logical CPU 4. All implementations used the same public
NIST test cases, deterministic pure-mode signing, and valid verification and
decapsulation inputs. Every measured batch matched the expected NIST output.

- Bhash is the native Bhash 0.33.0 build.
- OpenSSL uses the 3.5.9 default provider.
- Java uses the lightweight Bouncy Castle 1.87 implementation.
- .NET uses the managed Bouncy Castle.Cryptography 2.7.0 implementation.
- Python uses the py-acvp-pqc reference implementation on CPython 3.12.3,
  with PyCryptodome 3.23.0 hash primitives.

Timings exclude process startup, file I/O, and Java/.NET warmups. They include
raw-key parsing or export where used by each adapter. The OpenSSL, Java and
.NET libraries apply their own key-import validation. The Python adapter
includes the ML-KEM modulus and decapsulation-key hash checks.

Each ratio divides the Bhash median by the comparison median from the same run.
The Java, .NET, and Python ratios use the current five-implementation run.

Reproduce the current run with the [benchmark setup](../README.md#compare-java-net-and-python)
and `python3 benchmark_cross.py --cpu 4`.

## ML-DSA-65 signing

The full-run Bhash median fell from 3.150 ms to 2.800 ms. The Bhash / Java
ratio fell from 3.41× to 2.84×, and Bhash / .NET fell from 3.36× to 3.24×.
Comparator medians also varied between runs.

GDB sampled the baseline signer on the first timed NIST signing case.
The polynomial transform appeared in 31 of 70 sampled stacks.
Checked coefficient reads or writes called by that transform were the top
frame in 14 samples. The Bhash forward and inverse transforms now
process two radix-2 stages together and keep four intermediate coefficients
in local variables. This halves coefficient array reads and writes within the
butterfly stages. The Montgomery arithmetic, root order within each
butterfly, and final normalization are preserved. The corresponding
transform appeared in 26 of 70 stacks after the change on the same case.

## Alternating before and after on logical CPU 4

For each signing case, four pairs of batches alternated which Bhash binary
ran first. Each batch contained 80 signatures and checked its result against
the NIST vector. The table shows the median for each binary and case.

| NIST group and case | Prior Bhash, ms | Current Bhash, ms | Lower latency |
| --- | ---: | ---: | ---: |
| tgId=3 tcId=31 | 3.269 | 2.769 | 15.3% |
| tgId=3 tcId=32 | 2.556 | 2.181 | 14.7% |
| tgId=3 tcId=33 | 8.713 | 7.269 | 16.6% |

The median of the three case medians fell from 3.269 ms to
2.769 ms in this paired test.

The full-run ML-DSA-65 verification median rose from 1.350 ms to 3.100 ms.
A separate alternating run with the same three verification cases and 80
operations per batch measured medians of 1.375 → 1.244 ms, 1.625 → 1.400 ms,
and 1.344 → 1.313 ms. The high full-run median did not recur in that check.

## Alternating builds across all nine operations

Seven of nine Bhash medians increased between the two five-implementation
runs. Unchanged comparators also showed large timing shifts. OpenSSL's
SLH-DSA key-generation median, for example, rose from 151.590 ms to 366.775 ms
with the same executable.

The follow-up alternated the original and optimized Bhash binaries on Linux
logical CPU 4 using the same 26 public NIST cases. All 280 batches matched
the expected output. ML-KEM and ML-DSA used six pairs per case with 360
operations per batch, or 120 for signing. SLH-DSA used four pairs per case
with five key generations, two signatures, or 120 verifications per batch.
For each case, the change is the median of the current-to-prior latency
ratios within each pair. The table takes the median across cases. Positive
values mean higher latency.

| Parameter set | Operation | Change between full runs | Change with alternating builds |
| --- | --- | ---: | ---: |
| ML-KEM-768 | key generation | +22.2% | -0.8% |
| ML-KEM-768 | encapsulation | +27.3% | -5.1% |
| ML-KEM-768 | decapsulation | -12.5% | +0.5% |
| ML-DSA-65 | key generation | +7.1% | -2.0% |
| ML-DSA-65 | signing | -11.1% | -15.5% |
| ML-DSA-65 | verification | +129.6% | -0.8% |
| SLH-DSA-SHA2-128s | key generation | +2.2% | +8.0% |
| SLH-DSA-SHA2-128s | signing | +22.0% | +3.1% |
| SLH-DSA-SHA2-128s | verification | +4.2% | -0.4% |

SLH-DSA key generation and signing remained slower in a second paired run
with six pairs per case and balanced build order. The median wall-clock
increases were **5.4% for key generation** and **3.8% for signing**. The
corresponding median increases in process user CPU time were 4.7% and 3.9%.
Individual cases varied, including one faster case in each operation. The
cause of the remaining SLH-DSA differences is unresolved.

## SLH-DSA SHA-256 follow-up

This build passed all 188 NIST ACVP cases. The paired rerun used the same
Linux x86-64 host, logical CPU 4, and 26 public benchmark cases. All 358
measured batches matched their expected output. This section compares
Bhash builds. The five-implementation table above records the earlier run.

In the build immediately before this change, SHA-256 compression appeared
in 58 of 64 sampled key-generation stacks and 60 of 64 signing stacks.
Checked array reads inside compression were the top frame in 15 and 12 of
those samples, respectively. Comparing the older compression routines showed
the same emitted instructions after accounting for relocation. The function's
address moved, and the original slowdown's cause remains unresolved.

The new pure-Bhash compressor packs two public SHA-256 round constants per
integer. It loads each pair once and extracts its upper and lower 32-bit
words for successive rounds. This cuts checked accesses to the round
constants from 64 to 32 per compressed block.

The comparison uses the preceding benchmark's batch sizes. For ML-DSA
signing and SLH-DSA key generation and signing, each case ran all six orders
of the three binaries. The other operations alternated the prior and current
builds. Within each case, the median latency ratio is calculated across
matched rounds. The table reports the median of those ratios across cases,
alongside the current build's median per-operation latency. Positive values mean
higher latency. The prior build is `6868e80`, and `447abf7` is the build
before the ML-DSA transform optimization.

| Parameter set | Operation | Current Bhash, ms | Change vs. prior build | Change vs. pre-ML-DSA optimization |
| --- | --- | ---: | ---: | ---: |
| ML-KEM-768 | key generation | 0.606 | +3.2% | — |
| ML-KEM-768 | encapsulation | 0.647 | +4.6% | — |
| ML-KEM-768 | decapsulation | 0.851 | +1.0% | — |
| ML-DSA-65 | key generation | 1.660 | +10.1% | — |
| ML-DSA-65 | signing | 3.083 | -0.5% | -13.3% |
| ML-DSA-65 | verification | 1.860 | +3.2% | — |
| SLH-DSA-SHA2-128s | key generation | 236.000 | -11.8% | -7.6% |
| SLH-DSA-SHA2-128s | signing | 1,828.500 | -9.7% | -4.7% |
| SLH-DSA-SHA2-128s | verification | 2.383 | +2.6% | — |

ML-DSA key generation measured 10.1% slower in the full paired rerun and
2.8% slower in a separate alternating check across the same three cases.
The signing gain held against the build before the ML-DSA optimization.
