"""Benchmark the native Bhash and OpenSSL runners with matching public inputs."""
import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import platform
from statistics import median
import struct
import subprocess
import tempfile

from verify import ACVP_REVISION, ALGORITHMS, DECAP, KEYGEN, LABELS, SIGN, VERIFY, cases


def select_vectors(root):
    projection = json.loads(
        (root / "ML-KEM-encapDecap-FIPS203" / "internalProjection.json").read_bytes()
    )
    valid_decaps = {
        f"ML-KEM-encapDecap-FIPS203 tgId={group['tgId']} tcId={test['tcId']}"
        for group in projection["testGroups"] for test in group["tests"]
        if test.get("reason") == "valid decapsulation"
    }
    groups = defaultdict(list)
    for label, algorithm, operation, fields, expected in cases(root):
        if operation > VERIFY or (operation == VERIFY and expected != b"\x01"):
            continue
        if operation == DECAP and label not in valid_decaps:
            continue
        if operation == SIGN and len(fields) != 3:
            continue
        group = groups[algorithm, operation]
        if len(group) < 3:
            group.append((label, fields, expected))
    if len(groups) != 9 or any(len(rows) != (2 if key == (2, VERIFY) else 3)
                              for key, rows in groups.items()):
        raise ValueError("Unexpected NIST benchmark vector coverage")
    return groups


def batch_size(implementation, algorithm, operation):
    if implementation == "Bhash":
        if algorithm == 2:
            return 5 if operation == VERIFY else 1
        return 20
    if algorithm == 2:
        return {KEYGEN: 12, SIGN: 4, VERIFY: 256}[operation]
    return 2000


def measure(executable, temporary, algorithm, operation, fields, expected, repeats, *, arguments=()):
    request, response = temporary / "input", temporary / "output"
    request.write_bytes(struct.pack(">qBB", repeats, algorithm, operation) + b"".join(
        struct.pack(">q", len(field)) + field for field in fields + [b""] * (4 - len(fields))
    ))
    response.unlink(missing_ok=True)
    subprocess.run([executable, *arguments, request, response], check=True, timeout=300)
    result = response.read_bytes()
    if result[8:] != expected:
        raise ValueError(f"{executable.name} produced a different result from NIST")
    elapsed = struct.unpack(">q", result[:8])[0]
    if elapsed <= 0:
        raise ValueError(f"{executable.name} returned a nonpositive duration")
    return elapsed / repeats


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(root, executables, cpu):
    os.sched_setaffinity(0, {cpu})
    results = []
    with tempfile.TemporaryDirectory(prefix="bhash-benchmark-") as temporary:
        for (algorithm, operation), vectors in select_vectors(root).items():
            print(f"Timing {ALGORITHMS[algorithm]} {LABELS[operation]}", flush=True)
            group = {"algorithm": ALGORITHMS[algorithm], "operation": LABELS[operation], "samples": []}
            for index, (label, fields, expected) in enumerate(vectors):
                order = list(executables)
                if index % 2:
                    order.reverse()
                sample = {"vector": label, "payload_bytes": [len(field) for field in fields]}
                for name in order:
                    repeats = batch_size(name, algorithm, operation)
                    try:
                        elapsed = measure(executables[name], Path(temporary), algorithm, operation,
                                          fields, expected, repeats)
                    except (subprocess.SubprocessError, ValueError) as error:
                        raise RuntimeError(f"{name} {ALGORITHMS[algorithm]} {label}") from error
                    sample[name] = {"iterations": repeats, "ns_per_operation": elapsed}
                group["samples"].append(sample)
                print(f"  Checked {label}", flush=True)
            for name in executables:
                group[f"{name}_median_ns"] = median(
                    sample[name]["ns_per_operation"] for sample in group["samples"]
                )
            results.append(group)
    return results


def write_report(report, output):
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    rows = [
        "# Pure Bhash and OpenSSL PQC benchmark", "",
        f'{report["cpu_model"]} · Linux {report["kernel"]} · logical CPU {report["logical_cpu"]}',
        "", f'Native Bhash 0.33.0 and {report["openssl_version"]} default provider.', "",
        "| Parameter set | Operation | Pure Bhash, ms | OpenSSL, ms | Bhash / OpenSSL |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    for row in report["results"]:
        bhash = row["Bhash_median_ns"]
        openssl = row["OpenSSL_median_ns"]
        rows.append(f'| {row["algorithm"]} | {row["operation"]} | {bhash/1e6:.4g} | '
                    f'{openssl/1e6:.4g} | {bhash/openssl:,.0f}× |')
    rows += [
        "", "Each row is the median per-call latency across matched public NIST vectors.",
        "The timer covers the operation on raw buffers, including key decoding or export",
        "where applicable. It excludes process startup, file I/O, and result comparison.",
        "The runners check each batch's final result against the NIST expected bytes.",
        "The signature cases use deterministic pure-mode signing and valid verification.",
        "Decapsulation uses valid ciphertexts. OpenSSL's raw private-key import includes",
        "its default key checks. Bhash uses millisecond wall-clock batches and OpenSSL",
        "uses a monotonic nanosecond clock. See the adjacent JSON for all samples and counts.",
    ]
    output.with_suffix(".md").write_text("\n".join(rows) + "\n", encoding="utf-8")
    print("\n".join(rows))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bhash", type=Path, default=Path("build/bhash-bench"))
    parser.add_argument("--openssl", type=Path, default=Path("build/openssl-bench"))
    parser.add_argument("--acvp", type=Path, default=Path(".deps/acvp"))
    parser.add_argument("--output", type=Path, default=Path("build/benchmark.json"))
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("Run the benchmark on Linux x86-64")
    allowed = os.sched_getaffinity(0)
    parser.add_argument("--cpu", type=int, default=min(allowed))
    args = parser.parse_args()
    if args.cpu not in allowed:
        parser.error("Selected CPU is outside the current affinity mask")
    revision = subprocess.check_output(
        ["git", "-C", args.acvp, "rev-parse", "HEAD"], text=True
    ).strip()
    if revision != ACVP_REVISION:
        parser.error(f"Expected NIST ACVP-Server revision {ACVP_REVISION}")
    executables = {"Bhash": args.bhash.resolve(strict=True), "OpenSSL": args.openssl.resolve(strict=True)}
    openssl = subprocess.check_output([executables["OpenSSL"], "--version"], text=True).strip()
    cpu_model = next(line.split(":", 1)[1].strip() for line in
                     Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name"))
    report = {"cpu_model": cpu_model, "kernel": platform.release(), "logical_cpu": args.cpu,
              "openssl_version": openssl, "bhash_version": "0.33.0", "acvp_revision": revision,
              "binary_sha256": {name: sha256(path) for name, path in executables.items()},
              "results": run(args.acvp / "gen-val/json-files", executables, args.cpu)}
    write_report(report, args.output)


if __name__ == "__main__":
    main()
