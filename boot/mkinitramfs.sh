#!/bin/bash
# Build the KOS pre-boot initramfs.
#
#   boot/mkinitramfs.sh OUTPUT.cpio.gz
#
# Needs on the build machine: a static busybox, cryptsetup, blkid and cpio.
# Dynamically linked tools are copied together with the libraries ldd reports.
set -euo pipefail

out=${1:?usage: mkinitramfs.sh OUTPUT.cpio.gz}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work"/{bin,sbin,dev,proc,sys,newroot,run,lib,lib64,usr/lib}

busybox=$(command -v busybox) || { echo "need busybox (static)" >&2; exit 1; }
cp "$busybox" "$work/bin/busybox"
have=$("$busybox" --list)
for applet in sh mount umount mkdir sleep cat clear switch_root poweroff echo od; do
    grep -qx "$applet" <<< "$have" || { echo "this busybox has no $applet" >&2; exit 1; }
    ln -sf busybox "$work/bin/$applet"
done

copy_with_libs() {
    local bin=$1
    install -D -m 0755 "$bin" "$work/sbin/$(basename "$bin")"
    ldd "$bin" 2>/dev/null | grep -o '/[^ ]*' | while read -r lib; do
        install -D -m 0755 "$lib" "$work$lib"   # 0644 would stop the program: the kernel only starts an executable ld.so
    done
}
copy_with_libs "$(command -v cryptsetup)"
# The real blkid, not busybox's: init finds the encrypted disk with "blkid -U", which busybox's does not
# have (and Debian's static busybox has no blkid at all), so the disk was never found.
blkid=$(command -v blkid) || { echo "need blkid (util-linux)" >&2; exit 1; }
copy_with_libs "$blkid"
# glibc loads libgcc_s when a thread ends, and the password hash (Argon2) runs in threads. ldd does not
# list it. Without it cryptsetup crashes on the right password. musl has no such file and needs none.
libc=$(ldd "$(command -v cryptsetup)" | grep -o '/[^ ]*/libc\.so\.6' || true)
if [ -n "$libc" ]; then
    gcc_s=$(dirname "$libc")/libgcc_s.so.1
    [ -e "$gcc_s" ] || { echo "need $gcc_s" >&2; exit 1; }
    install -D -m 0755 "$gcc_s" "$work$gcc_s"
fi

install -m 0755 "$here/initramfs/init" "$work/init"
install -m 0644 "$here/initramfs/firmware.sh" "$work/firmware.sh"
install -m 0644 "$here/firmware.allow" "$work/firmware.allow"   # the owner's allow list rides in the signed image
mknod -m 600 "$work/dev/console" c 5 1 2>/dev/null || true

(cd "$work" && find . -print0 | sort -z | cpio --null -o -H newc --reproducible 2>/dev/null) \
    | gzip -9n > "$out"
echo "wrote $out"
