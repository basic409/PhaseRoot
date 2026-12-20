#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Device-free kernel payload acceptance: boot the patched kernel Image in QEMU `-machine virt`.
# A static /init (tools/pr_smoke_init.rs) drives the whole chain: handshake -> ioctl -> su elevate/revert -> revoke.
#
# Usage:
#   tools/qemu-smoke.sh <patched-boot.img | Image> <secrets.bin> [--keep]
#
# Environment:
#   QEMU_BIN             path to qemu-system-aarch64 (defaults to PATH)
#   QEMU_LD_LIBRARY_PATH library dir from unpacked .deb files (when apt is unavailable)
#   PATCH_ENGINE         defaults to target/release/patch-engine
#
# Note: no root and no aarch64 cross gcc are needed; /init is built with the rustc musl target.
# With a boot.img the embedded kernel is extracted by patch-engine; without one the script exits early (as in CI).

set -euo pipefail

if [ "$#" -lt 2 ]; then
    sed -n "2,16p" "$0" >&2
    exit 2
fi

INPUT="$1"
SECRETS="$2"
KEEP=0
[ "${3:-}" = "--keep" ] && KEEP=1

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
QEMU_BIN="${QEMU_BIN:-qemu-system-aarch64}"
PATCH_ENGINE="${PATCH_ENGINE:-$ROOT/target/release/patch-engine}"

command -v "$QEMU_BIN" >/dev/null 2>&1 || [ -x "$QEMU_BIN" ] || { echo "missing qemu-system-aarch64 (set QEMU_BIN)" >&2; exit 1; }
command -v rustc >/dev/null || { echo "missing rustc" >&2; exit 1; }
command -v python3 >/dev/null || { echo "missing python3" >&2; exit 1; }

WORK="$(mktemp -d)"
cleanup() { [ "$KEEP" = 1 ] && echo "kept: $WORK" || rm -rf "$WORK"; }
trap cleanup EXIT

# 1. Get the raw kernel Image.
KERNEL="$INPUT"
case "$INPUT" in
    *.img)
        [ -x "$PATCH_ENGINE" ] || { echo "missing $PATCH_ENGINE" >&2; exit 1; }
        "$PATCH_ENGINE" extract "$INPUT" --payload kernel --out "$WORK/Image" >/dev/null
        KERNEL="$WORK/Image"
        ;;
esac

# 2. Build a static /init (Rust, musl target; no cross gcc).
rustc --edition 2021 --target aarch64-unknown-linux-musl -O \
      -C linker=rust-lld -C link-self-contained=yes \
      "$ROOT/tools/pr_smoke_init.rs" -o "$WORK/init"

# 3. Pack the initramfs (/init + /etc/pr-secrets.bin + dev/console; prctl goes into /bin when built,
#    so a custom /init can re-run the entry-repair end-to-end check).
PRCTL_BIN="$ROOT/target/aarch64-unknown-linux-musl/release/prctl"
if [ -x "$PRCTL_BIN" ]; then
    python3 "$ROOT/tools/mk_initramfs.py" --init "$WORK/init" --secrets "$SECRETS" --out "$WORK/initramfs.cpio.gz" --prctl "$PRCTL_BIN" >/dev/null
else
    python3 "$ROOT/tools/mk_initramfs.py" --init "$WORK/init" --secrets "$SECRETS" --out "$WORK/initramfs.cpio.gz" >/dev/null
fi

# 4. Boot and assert.
LOG="$WORK/qemu.log"
[ -n "${QEMU_LD_LIBRARY_PATH:-}" ] && export LD_LIBRARY_PATH="$QEMU_LD_LIBRARY_PATH"
set +e
timeout 60 "$QEMU_BIN" -machine virt,gic-version=3 -cpu max,pauth-impdef=on -smp 2 -m 1024 \
    -nographic -no-reboot -net none \
    -kernel "$KERNEL" -initrd "$WORK/initramfs.cpio.gz" \
    -append "console=ttyAMA0 earlycon=pl011,0x09000000 panic=-1 rdinit=/init loglevel=7" >"$LOG" 2>&1
RC=$?
set -e

grep -Eq "Kernel panic|Internal error|BUG:|CFI failure|Unhandled.*fault" "$LOG" && { cat "$LOG"; echo "FAIL: kernel fault in QEMU" >&2; exit 1; }
if ! grep -q "PR_SMOKE_PASS" "$LOG"; then
    tail -40 "$LOG" >&2
    echo "FAIL: PR_SMOKE_PASS not found (qemu rc=$RC)" >&2
    exit 1
fi
grep -E "^(SELF_TEST_OK|MISS_OK|NEG_SINGLE_USE_OK|HANDSHAKE_FD_OK|IOCTL_GRANT_OK|AC17_FORK_OK|LEAK_LOOP_20_OK|SU_ELEVATE_REVERT_100_OK|REVOKE_OK|PR_SMOKE_PASS)" "$LOG"
echo "QEMU_SMOKE_OK"