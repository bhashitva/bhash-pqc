#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [[ $(uname -sm) != "Linux x86_64" ]]; then
    echo "This build targets Linux x86_64." >&2
    exit 1
fi

compiler="${BHASH_JAR:-.deps/bhash-compiler-0.33.0.jar}"
mkdir -p build
BHASH_NATIVE_TOOLCHAIN=system java -jar "$compiler" compile bhash.project --target native -o build/pqc
