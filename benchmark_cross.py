"""Compare Bhash, OpenSSL, Java, .NET, and Python on matching public inputs."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
from statistics import median
import subprocess
import sys
import tempfile

from benchmark import batch_size, measure, select_vectors, sha256
from verify import ACVP_REVISION, ALGORITHMS, KEYGEN, LABELS, SIGN, VERIFY

PYTHON_REFERENCE = "1c859956c0217b04fa5ae76e338e5570aba622c5"
NAMES = ("Bhash", "OpenSSL", "Java", ".NET", "Python")


def iterations(name, algorithm, operation):
    if name in {"Bhash", "OpenSSL"}:
        return batch_size(name, algorithm, operation)
    if name == "Python":
        if algorithm == 2:
            return 5 if operation == VERIFY else 1
        return 10
    if algorithm == 2:
        return {KEYGEN: 3, SIGN: 2, VERIFY: 256}[operation]
    return 1500


def run(runners, groups, smoke):
    with tempfile.TemporaryDirectory(prefix="bhash-crossbench-") as temporary:
        for (algorithm, operation), vectors in groups.items():
            print(f"Timing {ALGORITHMS[algorithm]} {LABELS[operation]}", flush=True)
            samples = []
            for index, (label, fields, expected) in enumerate(vectors[:1] if smoke else vectors):
                sample = {"vector": label, "payload_bytes": [len(field) for field in fields]}
                order = list(runners)
                order = order[index:] + order[:index]
                for name in order:
                    executable, *arguments = runners[name]
                    repeats = 1 if smoke else iterations(name, algorithm, operation)
                    try:
                        elapsed = measure(executable, Path(temporary), algorithm, operation,
                                          fields, expected, repeats, arguments=arguments)
                    except (subprocess.SubprocessError, ValueError) as error:
                        raise RuntimeError(f"{name} {ALGORITHMS[algorithm]} {label}") from error
                    sample[name] = {"iterations": repeats, "ns_per_operation": elapsed}
                    print(f"  {name} matched {label}", flush=True)
                samples.append(sample)
            yield {
                "algorithm": ALGORITHMS[algorithm], "operation": LABELS[operation],
                "samples": samples, **{f"{name}_median_ns": median(
                    sample[name]["ns_per_operation"] for sample in samples
                ) for name in runners},
            }


def update_report(path, actual, prior, results_path):
    current = {(r["algorithm"], r["operation"]): r for r in actual["results"]}
    old = {(r["algorithm"], r["operation"]): r for r in prior["results"]}
    if current.keys() != old.keys() or len(current) != 9:
        raise ValueError("Unexpected benchmark coverage")
    anchor = "## Full benchmark\n\n"
    prefix, previous = path.read_text(encoding="utf-8").split(anchor, 1)
    _, paired = previous.split("## Alternating before and after", 1)
    paired = paired.replace("[Current raw timings](after.json)",
                            "[Previous Bhash/OpenSSL-only timings](after.json)")
    relative_results = os.path.relpath(results_path, start=path.parent)
    rows = [
        "| Parameter set | Operation | Prior Bhash, ms | Current Bhash, ms | OpenSSL, ms | Java, ms | .NET, ms | Python, ms | Prior Bhash / OpenSSL | Current Bhash / OpenSSL | Bhash / Java | Bhash / .NET | Bhash / Python |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for key, row in current.items():
        previous = old[key]
        ratio_old = previous["Bhash_median_ns"] / previous["OpenSSL_median_ns"]
        ratio_new = row["Bhash_median_ns"] / row["OpenSSL_median_ns"]
        raw_timings = [previous["Bhash_median_ns"]] + [row[f"{name}_median_ns"] for name in NAMES]
        timings = [f"{ns / 1e6:,.4f}".rstrip("0").rstrip(".") for ns in raw_timings]
        ratios = [row["Bhash_median_ns"] / row[f"{name}_median_ns"] for name in NAMES[2:]]
        cells = [*key, *timings, f"{ratio_old:.2f}×", f"{ratio_new:.2f}×",
                 *(f"{ratio:.3g}×" for ratio in ratios)]
        rows.append("| " + " | ".join(cells) + " |")
    notes = [
        "", "Current figures are per-operation medians from one five-implementation run",
        f"pinned to Linux logical CPU {actual['logical_cpu']}. All implementations used the same public",
        "NIST test cases, deterministic pure-mode signing, and valid verification and",
        "decapsulation inputs. Every measured batch matched the expected NIST output.", "",
        "- Bhash is the native Bhash 0.33.0 build.",
        "- OpenSSL uses the 3.5.9 default provider.",
        "- Java uses the lightweight Bouncy Castle 1.87 implementation.",
        "- .NET uses the managed Bouncy Castle.Cryptography 2.7.0 implementation.",
        "- Python uses the py-acvp-pqc reference implementation on CPython 3.12.3,",
        "  with PyCryptodome 3.23.0 hash primitives.", "",
        "Timings exclude process startup, file I/O, and Java/.NET warmups. They include",
        "raw-key parsing or export where used by each adapter. The OpenSSL, Java and",
        ".NET libraries apply their own key-import validation. The Python adapter",
        "includes the ML-KEM modulus and decapsulation-key hash checks.", "",
        "Each ratio divides the Bhash median by the comparison median from the same run.",
        "The Java, .NET, and Python ratios use the current five-implementation run.", "",
        f"[Five-implementation raw results]({relative_results})", "",
    ]
    path.write_text(prefix + anchor + "\n".join(rows + notes) +
                    "\n## Alternating before and after" + paired, encoding="utf-8")


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpu", type=int, default=4)
    parser.add_argument("--output", type=Path, default=Path("build/crossbench/results.json"))
    parser.add_argument("--report", type=Path)
    parser.add_argument("--prior", type=Path, default=Path("build/profile-round3/before.json"))
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("Run on the Linux x86-64 benchmark host")
    if args.smoke and args.report:
        parser.error("The comparison table requires a full benchmark")
    if args.cpu not in os.sched_getaffinity(0):
        parser.error("Selected CPU is outside the current affinity mask")
    os.sched_setaffinity(0, {args.cpu})

    deps, build = Path(".deps/crossbench").resolve(), Path("build").resolve()
    acvp = Path(".deps/acvp")
    ref = subprocess.check_output(["git", "-C", deps / "py-acvp-pqc", "rev-parse", "HEAD"],
                                  text=True).strip()
    rev = subprocess.check_output(["git", "-C", acvp, "rev-parse", "HEAD"], text=True).strip()
    if ref != PYTHON_REFERENCE or rev != ACVP_REVISION:
        parser.error("The benchmark requires the pinned Python and NIST revisions")
    java = Path(shutil.which("java")).resolve()
    dotnet = Path(shutil.which("dotnet")).resolve()
    java_jar = deps / "bcprov-1.87.jar"
    java_classes = build / "crossbench/java"
    assembly = build / "crossbench/dotnet/DotnetBench.dll"
    python = Path(sys.executable).resolve()
    runners = {
        "Bhash": (build / "bhash-bench",),
        "OpenSSL": (build / "openssl-bench",),
        "Java": (java, "-Xms128m", "-Xmx384m", "-cp", f"{java_classes}:{java_jar}", "JavaBench"),
        ".NET": (dotnet, assembly),
        "Python": (python, Path("bench/python_bench.py").resolve()),
    }
    if args.smoke:
        runners = {name: runners[name] for name in NAMES[2:]}
    samples = list(run(runners, select_vectors(acvp / "gen-val/json-files"), args.smoke))
    cpu_model = next(line.split(":", 1)[1].strip() for line in
                     Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name"))
    result = {
        "cpu_model": cpu_model, "kernel": platform.release(), "logical_cpu": args.cpu,
        "acvp_revision": rev, "python_reference": ref, "versions": {
            "Bhash": "0.33.0",
            "OpenSSL": subprocess.check_output([build / "openssl-bench", "--version"], text=True).strip(),
            "Java": subprocess.check_output([java, "-version"], stderr=subprocess.STDOUT, text=True).splitlines()[0],
            "Java library": "Bouncy Castle 1.87",
            ".NET": subprocess.check_output([dotnet, "--list-runtimes"], text=True).strip(),
            ".NET library": "Bouncy Castle.Cryptography 2.7.0",
            "Python": platform.python_version(), "Python hash library": "PyCryptodome 3.23.0",
        },
        "binary_sha256": {str(path.name): sha256(path) for path in (
            build / "bhash-bench", build / "openssl-bench", java_jar,
            java_classes / "JavaBench.class", assembly, assembly.parent / "BouncyCastle.Cryptography.dll",
        )},
        "results": samples,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.report:
        update_report(args.report, result, json.loads(args.prior.read_bytes()), args.output)
    print(f"Results written to {args.output}")


if __name__ == "__main__":
    cli()
