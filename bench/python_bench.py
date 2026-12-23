"""Adapter for the pinned py-acvp-pqc reference code and public test inputs."""
from pathlib import Path
from contextlib import chdir
import struct
import sys
from time import perf_counter_ns


def main():
    dependencies = Path(__file__).resolve().parents[1] / ".deps/crossbench"
    sys.path.insert(0, str(dependencies / "py-acvp-pqc"))
    sys.path.insert(0, str(dependencies / "python"))
    # Upstream imports test modules that open their copy of the vectors by
    # relative path. Do that setup outside the measured interval.
    with chdir(dependencies / "py-acvp-pqc"):
        from fips203 import ML_KEM
        from fips204 import ML_DSA
        from fips205 import SLH_DSA

    source = Path(sys.argv[1]).read_bytes()
    repeats, algorithm, op = struct.unpack_from(">qBB", source)
    fields = []
    offset = 10
    for _ in range(4):
        length, = struct.unpack_from(">q", source, offset)
        offset += 8
        fields.append(source[offset:offset + length])
        offset += length
    key, message, context, signature = fields
    implementation = (ML_KEM, ML_DSA, lambda: SLH_DSA("SLH-DSA-SHA2-128s"))[algorithm]

    def run():
        pqc = implementation()
        if algorithm == 0:
            if op == 0:
                public, private = pqc.keygen_internal(key[:32], key[32:])
                return public + private
            if op == 1:
                for index in range(0, 1152, 384):
                    encoded = key[index:index + 384]
                    if pqc.byte_encode(12, pqc.byte_decode(12, encoded)) != encoded:
                        raise ValueError("Non-canonical ML-KEM encapsulation key")
                secret, cipher = pqc.encaps_internal(key, message)
                return cipher + secret
            if pqc.h(key[1152:2336]) != key[2336:2368]:
                raise ValueError("Invalid ML-KEM decapsulation key hash")
            return pqc.decaps_internal(key, message)
        if algorithm == 1:
            if op == 0:
                public, private = pqc.keygen_internal(key)
                return public + private
            if op == 3:
                return pqc.sign(key, message, context)
            return bytes([pqc.verify(key, message, signature, context)])
        if op == 0:
            public, private = pqc.slh_keygen_internal(key[:16], key[16:32], key[32:])
            return public + private
        if op == 3:
            return pqc.slh_sign(message, context, key)
        return bytes([pqc.slh_verify(message, signature, context, key)])

    start = perf_counter_ns()
    for _ in range(repeats):
        result = run()
    elapsed = perf_counter_ns() - start
    Path(sys.argv[2]).write_bytes(struct.pack(">q", elapsed) + result)


if __name__ == "__main__":
    main()
