# Five-implementation PQC benchmark

Median latency in milliseconds on an Intel Core i7-7820HQ, Linux x86-64
under WSL2, pinned to logical CPU 4. The implementations used the same
public NIST cases and each measured batch matched the expected result.

| Parameter set | Operation | Bhash | OpenSSL | Java | .NET | Python |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-768 | key generation | 0.45 | 0.0721 | 0.1866 | 0.5862 | 13.7272 |
| ML-KEM-768 | encapsulation | 0.55 | 0.0848 | 0.1674 | 0.5487 | 23.8143 |
| ML-KEM-768 | decapsulation | 0.8 | 0.1982 | 0.2431 | 0.7952 | 19.6799 |
| ML-DSA-65 | key generation | 1.4 | 0.2775 | 0.2719 | 1.1272 | 41.5225 |
| ML-DSA-65 | signing | 3.15 | 1.2403 | 0.9246 | 0.9372 | 137.9266 |
| ML-DSA-65 | verification | 1.35 | 0.298 | 0.2877 | 1.1939 | 43.6381 |
| SLH-DSA-SHA2-128s | key generation | 268 | 151.5898 | 178.7333 | 497.5321 | 3,378.1059 |
| SLH-DSA-SHA2-128s | signing | 2,408 | 1,274.0912 | 1,631.6595 | 2,338.4135 | 27,550.0608 |
| SLH-DSA-SHA2-128s | verification | 2.4 | 1.311 | 1.2562 | 1.3652 | 23.455 |

Bhash 0.33.0, OpenSSL 3.5.9, Java Bouncy Castle 1.87, managed
Bouncy Castle.Cryptography 2.7.0 on .NET, and the py-acvp-pqc
Python reference with PyCryptodome hashing. Startup, file I/O,
and Java/.NET warmup are outside the timed interval.

The native Bhash build passed all 188 NIST ACVP samples. All 130
measured batches in this comparison matched their public NIST inputs.
