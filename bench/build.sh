#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if (( $# > 1 )) || [[ ${1:-} != "" && $1 != "--bhash-only" ]]; then
    echo "Usage: bash bench/build.sh [--bhash-only]" >&2
    exit 1
fi

if [[ $(uname -sm) != "Linux x86_64" ]]; then
    echo "This benchmark targets Linux x86_64." >&2
    exit 1
fi

mkdir -p build/benchmark-project/src
for file in src/*.bhash; do
    if [[ $file != src/main.bhash ]]; then
        cp "$file" build/benchmark-project/src/
    fi
done
cp bench/main.bhash build/benchmark-project/src/
cp bhash.project build/benchmark-project/
BHASH_NATIVE_TOOLCHAIN=system java -jar "${BHASH_JAR:-.deps/bhash-compiler-0.33.0.jar}" \
    compile build/benchmark-project --target native -o build/bhash-bench

if [[ ${1:-} == "--bhash-only" ]]; then
    exit 0
fi

source=${OPENSSL_SOURCE:?Set OPENSSL_SOURCE to a local OpenSSL 3.5 source checkout}
build=${OPENSSL_BUILD:?Set OPENSSL_BUILD to the configured OpenSSL 3.5 build directory}
cc -std=c17 -O3 -Wall -Wextra -Werror -I"$build/include" -I"$source/include" \
    bench/openssl.c "$build/libcrypto.a" -ldl -pthread -o build/openssl-bench
