#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p .deps

compiler=bhash-compiler-0.33.0.jar
checksum=b4e7a77b197131dfe12bd309d5315e535ba196d05f21a6dd383d4d55ceda5790
if [[ ! -f ".deps/$compiler" ]]; then
    curl -fLS "https://github.com/bhashitva/bhash/releases/download/bhash-0.33.0/$compiler" \
        -o ".deps/$compiler.download"
    printf '%s  %s\n' "$checksum" ".deps/$compiler.download" | sha256sum -c -
    mv ".deps/$compiler.download" ".deps/$compiler"
fi
printf '%s  %s\n' "$checksum" ".deps/$compiler" | sha256sum -c -

fetch_revision() {
    local directory=$1 url=$2 revision=$3
    shift 3
    if [[ ! -d "$directory/.git" ]]; then
        git init -q "$directory"
    fi
    local fetch_options=()
    if (( $# )); then
        git -C "$directory" sparse-checkout set "$@"
        fetch_options+=(--filter=blob:none)
    fi
    if [[ $(git -C "$directory" rev-parse --verify HEAD 2>/dev/null || true) != "$revision" ]]; then
        git -C "$directory" remote set-url origin "$url" 2>/dev/null ||
            git -C "$directory" remote add origin "$url"
        git -C "$directory" fetch --depth 1 "${fetch_options[@]}" origin "$revision"
        git -C "$directory" checkout --detach FETCH_HEAD
    fi
}

fetch_revision .deps/acvp https://github.com/usnistgov/ACVP-Server.git \
    3adf0837732eab0f801b387692b2db2166687208 \
    gen-val/json-files/ML-KEM-{keyGen,encapDecap}-FIPS203 \
    gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204 \
    gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205
