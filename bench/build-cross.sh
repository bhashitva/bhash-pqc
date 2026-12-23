#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

deps=.deps/crossbench
out=build/crossbench
mkdir -p "$deps/dotnet" "$out/java" "$out/dotnet"

get_package() {
    local url=$1 path=$2 checksum=$3
    if [[ ! -f "$path" ]]; then
        curl -fLsS "$url" -o "$path.download"
        printf '%s  %s\n' "$checksum" "$path.download" | sha256sum -c -
        mv "$path.download" "$path"
    fi
    printf '%s  %s\n' "$checksum" "$path" | sha256sum -c -
}

get_package https://repo.maven.apache.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar \
    "$deps/bcprov-1.87.jar" 12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa
get_package https://api.nuget.org/v3-flatcontainer/bouncycastle.cryptography/2.7.0/bouncycastle.cryptography.2.7.0.nupkg \
    "$deps/bc-2.7.0.nupkg" f091ffccab4d03993e660bace277659a79dee0972f54d7f1f4bd46d680966241
unzip -jo "$deps/bc-2.7.0.nupkg" lib/net6.0/BouncyCastle.Cryptography.dll -d "$deps/dotnet"

reference="$deps/py-acvp-pqc"
revision=1c859956c0217b04fa5ae76e338e5570aba622c5
if [[ ! -d "$reference/.git" ]]; then
    git init -q "$reference"
    git -C "$reference" fetch --depth 1 https://github.com/mjosaarinen/py-acvp-pqc.git "$revision"
    git -C "$reference" checkout --detach FETCH_HEAD
fi
if [[ $(git -C "$reference" rev-parse HEAD) != "$revision" ]]; then
    echo "Python reference checkout must be at $revision" >&2
    exit 1
fi
if ! PYTHONPATH="$deps/python" python3 -c 'from Crypto import __version__; assert __version__ == "3.23.0"'; then
    python3 -m pip install --disable-pip-version-check --upgrade --target "$deps/python" pycryptodome==3.23.0
fi

javac -cp "$deps/bcprov-1.87.jar" -d "$out/java" bench/JavaBench.java
dotnet build bench/DotnetBench.csproj -c Release -o "$out/dotnet" \
    -p:BaseIntermediateOutputPath="../$out/dotnet-obj/"
