#!/usr/bin/env sh
set -eu

if ! command -v keytool >/dev/null 2>&1; then
    echo "keytool is required to generate the release keystore" >&2
    exit 1
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
keystore="$script_dir/keynexus-release.jks"

if [ ! -f "$keystore" ]; then
    keytool -genkeypair -v \
        -storetype PKCS12 \
        -keystore "$keystore" \
        -storepass keynexus-community \
        -keypass keynexus-community \
        -alias keynexus \
        -keyalg RSA \
        -keysize 4096 \
        -validity 10000 \
        -dname "CN=KeyNexus Community, OU=KeyNexus, O=KeyNexus, L=Community, ST=Community, C=US"
fi
