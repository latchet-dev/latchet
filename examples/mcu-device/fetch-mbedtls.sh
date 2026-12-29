#!/bin/sh
# Download the pinned mbedTLS release, check its SHA-256 and unpack it.
# Usage: ./fetch-mbedtls.sh DIR   (the sources end up in DIR/mbedtls-VERSION)
set -eu
version=3.6.8
sha256=bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b
dir=${1:?usage: fetch-mbedtls.sh DIR}
archive=mbedtls-$version.tar.bz2
mkdir -p "$dir"
cd "$dir"
if [ ! -f "$archive" ]; then
    curl -fsSL -o "$archive.part" \
        "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$version/$archive"
    mv "$archive.part" "$archive"
fi
echo "$sha256  $archive" | sha256sum -c -
rm -rf "mbedtls-$version"
tar xjf "$archive"
