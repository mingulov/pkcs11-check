#!/usr/bin/env bash
# Get the NSS softoken libraries of Fedora 44 (Linux, x86-64 or aarch64) and check their checksums.
# NSS and NSPR are MPL-2.0 licensed. No root needed; load them with LD_LIBRARY_PATH.
# Usage: fetch.sh OUTPUT_DIR (a new or empty folder). Needs curl, rpm2cpio and cpio.
# Set ARCH to get the packages of another CPU type than this one.
set -euo pipefail

NSS_VERSION=3.135.0
NSS_RELEASE=1.fc44
NSPR_VERSION=4.41.0
NSPR_RELEASE=2.fc44
arch="${ARCH:-$(uname -m)}"
case "$arch" in
    x86_64)
        pins="nss-softokn-$NSS_VERSION-$NSS_RELEASE a63b31cd36f55e31a2138e74d69a9196d65ff86dd631964856c70e41ba6948bf
nss-softokn-freebl-$NSS_VERSION-$NSS_RELEASE a38ca57c2285616b896507a726260ff601a0f4c90e2a6edbdedf202924f1c40f
nss-util-$NSS_VERSION-$NSS_RELEASE 21b036023aa4846bad0530bb1d91f3430af56edf70dea366c402aa661502b6da
nspr-$NSPR_VERSION-$NSPR_RELEASE a2a0731afca0c81e5f3194151e3d82eaff177c3ba434627c6477e0739f0fe30f" ;;
    aarch64)
        pins="nss-softokn-$NSS_VERSION-$NSS_RELEASE 7130e5358c93568737110a883b34562615195050cd8b36d96d77a05ceaa21c9e
nss-softokn-freebl-$NSS_VERSION-$NSS_RELEASE 588038a023ce5105693eeb10c8e3b956186f3c895c4d5a7de657ac22177bdfdb
nss-util-$NSS_VERSION-$NSS_RELEASE 1921271a7286d4753ab17a6df3e1b6898d5dcaaa036ed68a37ae72330e9242fe
nspr-$NSPR_VERSION-$NSPR_RELEASE 5ef40722a69ed86ffdcc6cbc777b22811212076d3a3b1e3fdce52a5db759e046" ;;
    *)
        echo "no NSS packages pinned for $arch" >&2
        exit 1 ;;
esac

out="$(mkdir -p "$1" && cd "$1" && pwd)"
# Fedora's build system keeps every build, so the pinned files stay.
base="https://kojipkgs.fedoraproject.org/packages/nss/$NSS_VERSION/$NSS_RELEASE/$arch"

while read -r name sha256; do
    package="$out/$name.$arch.rpm"
    curl -sSfL --retry 5 --retry-delay 15 -o "$package" "$base/$name.$arch.rpm"
    echo "$sha256  $package" | sha256sum --check --strict
    rpm2cpio "$package" | (cd "$out" && cpio -idm --quiet)
    rm "$package"
done <<<"$pins"
test -f "$out/usr/lib64/libsoftokn3.so"
