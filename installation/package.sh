#!/usr/bin/env bash
# Packages one built target into dist/:
#   installer-ocserv-tiny-<system>-<arch>.<ext>  and  ocserv-tiny-linux-<arch>-<libc>.zip
#
# Usage: installation/package.sh <rust-target> [binary]
# Needs nfpm and python3.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
target=${1:?usage: installation/package.sh <rust-target> [binary]}
binary=${2:-target/$target/release/ocserv-tiny}

case $target in
    x86_64-*) arch=x86_64 NFPM_GOARCH=amd64 ;;
    aarch64-*) arch=aarch64 NFPM_GOARCH=arm64 ;;
    armv7-*) arch=armv7 NFPM_GOARCH=arm7 ;;
    *) echo "unsupported target: $target" >&2 && exit 1 ;;
esac
case $target in
    *-musl*) libc=musl ;;
    *-gnu*) libc=gnu ;;
    *) echo "unsupported target: $target" >&2 && exit 1 ;;
esac

VERSION=$(sed -n '/^\[package\]/,/^$/s/^version = "\(.*\)"/\1/p' Cargo.toml)
export VERSION

mkdir -p dist/stage
install -m 0755 "$binary" dist/stage/ocserv-tiny
install -m 0644 LICENSE dist/stage/LICENSE

# package <config> <format> <system> <nfpm arch> <file arch> <extension>
package() {
    NFPM_ARCH=$4 nfpm package --config "installation/$1/nfpm.yaml" --packager "$2" \
        --target "dist/installer-ocserv-tiny-$3-$5.$6"
}

if [[ $libc == gnu ]]; then
    package systemd deb debian "$NFPM_GOARCH" "$arch" deb
    package systemd archlinux archlinux "$NFPM_GOARCH" "$arch" pkg.tar.zst
    # No Red Hat family distribution supports 32-bit ARM any more.
    if [[ $arch != armv7 ]]; then
        package systemd rpm redhat "$NFPM_GOARCH" "$arch" rpm
    fi
else
    package openrc apk alpine "$NFPM_GOARCH" "$arch" apk

    # OpenWrt names architectures after CPU cores and rejects other names.
    case $arch in
        x86_64) openwrt=(x86_64) ;;
        aarch64) openwrt=(aarch64_{generic,cortex-a53,cortex-a72,cortex-a76}) ;;
        # Only the cores with a hardware FPU can run this build.
        armv7) openwrt=(arm_cortex-{a5_vfpv4,a7_neon-vfpv4,a7_vfpv4,a8_vfpv3,a9_neon,a9_vfpv3-d16,a15_neon-vfpv4}) ;;
    esac
    for name in "${openwrt[@]}"; do
        package openwrt apk openwrt "$name" "$name" apk
    done
fi

zip=dist/ocserv-tiny-linux-$arch-$libc.zip
rm -f "$zip"
python3 -m zipfile -c "$zip" dist/stage/ocserv-tiny dist/stage/LICENSE
rm -r dist/stage
