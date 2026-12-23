"""Drive the Bhash executable with pinned, public NIST ACVP examples."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from functools import partial
import json
from pathlib import Path
import struct
import subprocess
import tempfile

ALGORITHMS = ("ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128s")
ACVP_REVISION = "3adf0837732eab0f801b387692b2db2166687208"
KEYGEN, ENCAP, DECAP, SIGN, VERIFY, PUBLIC_CHECK, PRIVATE_CHECK = range(7)
SUITES = (
    ("ML-KEM-keyGen-FIPS203", 0, "keygen"),
    ("ML-KEM-encapDecap-FIPS203", 0, "kem"),
    ("ML-DSA-keyGen-FIPS204", 1, "keygen"),
    ("ML-DSA-sigGen-FIPS204", 1, "sign"),
    ("ML-DSA-sigVer-FIPS204", 1, "verify"),
    ("SLH-DSA-keyGen-FIPS205", 2, "keygen"),
    ("SLH-DSA-sigGen-FIPS205", 2, "sign"),
    ("SLH-DSA-sigVer-FIPS205", 2, "verify"),
)
EXPECTED_COUNTS = {
    0: {KEYGEN: 25, ENCAP: 25, DECAP: 10, PUBLIC_CHECK: 10, PRIVATE_CHECK: 10},
    1: {KEYGEN: 25, SIGN: 30, VERIFY: 15},
    2: {KEYGEN: 10, SIGN: 14, VERIFY: 14},
}
LABELS = ("key generation", "encapsulation", "decapsulation", "signing",
          "verification", "encapsulation key check", "decapsulation key check")


def concatenate(case, *fields):
    return b"".join(bytes.fromhex(case[field]) for field in fields)


def vector(algorithm, kind, group, case, expected):
    if kind == "keygen":
        seeds = (("d", "z"), ("seed",), ("skSeed", "skPrf", "pkSeed"))
        encoded = ("ek", "dk") if algorithm == 0 else ("pk", "sk")
        return KEYGEN, [concatenate(case, *seeds[algorithm])], concatenate(expected, *encoded)
    if kind == "kem":
        match group["function"]:
            case "encapsulation":
                return ENCAP, [concatenate(case, f) for f in ("ek", "m")], concatenate(expected, "c", "k")
            case "decapsulation":
                return DECAP, [concatenate(case, f) for f in ("dk", "c")], concatenate(expected, "k")
            case "encapsulationKeyCheck":
                return PUBLIC_CHECK, [concatenate(case, "ek")], bytes([expected["testPassed"]])
            case "decapsulationKeyCheck":
                return PRIVATE_CHECK, [concatenate(case, "dk")], bytes([expected["testPassed"]])
        raise ValueError(f"Unknown KEM operation {group['function']}")
    fields = [concatenate(case, name) for name in
              ("sk" if kind == "sign" else "pk", "message", "context")]
    if kind == "verify":
        return VERIFY, fields + [concatenate(case, "signature")], bytes([expected["testPassed"]])
    if not group["deterministic"]:
        fields.append(concatenate(case, "rnd" if algorithm == 1 else "additionalRandomness"))
    return SIGN, fields, concatenate(expected, "signature")


def cases(root):
    for directory, algorithm, kind in SUITES:
        suite = root / directory
        prompt = json.loads((suite / "prompt.json").read_bytes())
        expected = json.loads((suite / "expectedResults.json").read_bytes())
        answers = {(g["tgId"], t["tcId"]): t
                   for g in expected["testGroups"] for t in g["tests"]}
        for group in prompt["testGroups"]:
            if group["parameterSet"] != ALGORITHMS[algorithm]:
                continue
            if kind in {"sign", "verify"} and (
                group["signatureInterface"] != "external" or group.get("preHash") != "pure"
            ):
                continue
            for case in group["tests"]:
                key = group["tgId"], case["tcId"]
                label = f"{directory} tgId={key[0]} tcId={key[1]}"
                yield label, algorithm, *vector(algorithm, kind, group, case, answers[key])


def check_case(executable, case):
    label, algorithm, operation, fields, expected = case
    with tempfile.TemporaryDirectory(prefix="bhash-acvp-") as temp:
        request, response = Path(temp) / "request", Path(temp) / "response"
        request.write_bytes(bytes([algorithm, operation]) + b"".join(
            struct.pack(">q", len(field)) + field
            for field in fields + [b""] * (4 - len(fields))
        ))
        try:
            result = subprocess.run([executable, request, response], capture_output=True,
                                    text=True, timeout=180)
        except subprocess.TimeoutExpired:
            return algorithm, operation, f"{label}: timed out"
        if result.returncode != 0:
            return algorithm, operation, f"{label}: exit {result.returncode} {result.stderr.strip()}"
        if not response.exists() or response.read_bytes() != expected:
            return algorithm, operation, f"{label}: output mismatch"
    return algorithm, operation, None


def verify(executable, root, jobs):
    observed = {index: Counter() for index in range(len(ALGORITHMS))}
    failures = []
    check = partial(check_case, executable)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for algorithm, operation, failure in pool.map(check, cases(root)):
            if failure:
                failures.append(failure)
            else:
                observed[algorithm][operation] += 1
    for index, algorithm in enumerate(ALGORITHMS):
        for operation, count in EXPECTED_COUNTS[index].items():
            print(f"{algorithm} {LABELS[operation]}: {observed[index][operation]}/{count}")
    for failure in failures:
        print(failure)
    passed = sum(sum(counts.values()) for counts in observed.values())
    total = sum(sum(counts.values()) for counts in EXPECTED_COUNTS.values())
    print(f"Total: {passed}/{total}")
    return not failures and observed == EXPECTED_COUNTS


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, default=Path("build/pqc"))
    parser.add_argument("--acvp", type=Path, default=Path(".deps/acvp"))
    parser.add_argument("--jobs", type=int, default=1, help="simultaneous vector cases")
    args = parser.parse_args()
    if not args.executable.is_file():
        parser.error(f"missing {args.executable}; run bash build.sh first")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    revision = subprocess.check_output(
        ["git", "-C", args.acvp, "rev-parse", "HEAD"], text=True
    ).strip()
    if revision != ACVP_REVISION:
        parser.error(f"expected NIST ACVP-Server revision {ACVP_REVISION}, got {revision}")
    return 0 if verify(args.executable.resolve(), args.acvp / "gen-val/json-files", args.jobs) else 1


if __name__ == "__main__":
    raise SystemExit(main())
