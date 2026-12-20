#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Development bundle build (explicitly uses --features dev-entry and Debug APK).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/pr_target}"

echo "[1/5] Building kernel-stub, patch-engine, pr-cli (dev-entry), pr-daemon..."
cargo build --release --locked --offline -p kernel-stub --target aarch64-unknown-none-softfloat
cargo build --release --locked --offline -p patch-engine
cargo build --release --locked --offline -p patch-engine --target aarch64-unknown-linux-musl
cargo build --release --locked --offline -p pr-cli --bins --features dev-entry --target aarch64-unknown-linux-musl
cargo build --release --locked --offline -p pr-daemon --target aarch64-unknown-linux-musl

echo "[2/5] Syncing native binaries into out/inst4 and Android jniLibs..."
mkdir -p out/inst4 out/f6-stub android/app/src/main/jniLibs/arm64-v8a android/app/src/main/assets/patch
cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/prctl" out/inst4/prctl
cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/pr-su" out/inst4/pr-su
cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/pr-sve" out/inst4/pr-sve
cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/pr-daemon" out/inst4/pr-daemon
cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/prctl" android/app/src/main/jniLibs/arm64-v8a/libprctl.so
cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/pr-su" android/app/src/main/jniLibs/arm64-v8a/libpr_su.so
cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/pr-sve" android/app/src/main/jniLibs/arm64-v8a/libpr_sve.so
cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/pr-daemon" android/app/src/main/jniLibs/arm64-v8a/libpr_daemon.so
cp "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/patch-engine" android/app/src/main/jniLibs/arm64-v8a/libpatch_engine.so

echo "[3/5] Generating config-v101.bin and reproducible dev boot-v101.img..."
cargo build --release --locked --offline -p pr-cli --bin prctl
"$CARGO_TARGET_DIR/release/prctl" key config --in out/inst4/pass.txt --out out/inst4/config-v101.bin
"$CARGO_TARGET_DIR/release/patch-engine" patch img/boot.img \
  --out out/f6-stub/boot-v101.img \
  --secrets out/inst4/config-v101.bin \
  --lib "$CARGO_TARGET_DIR/aarch64-unknown-none-softfloat/release/libkernel_stub.a" \
  --link-script crates/kernel-stub/link.ld \
  --force-overwrite --require-manager-kdf \
  --manifest-out out/f6-stub/boot-v101.manifest.json

SHA_A=$(sha256sum out/f6-stub/boot-v101.img | awk '{print $1}')
cp out/f6-stub/phaseroot-work/stub.bin android/app/src/main/assets/patch/stub.bin
cp out/f6-stub/phaseroot-work/stub.elf android/app/src/main/assets/patch/stub.elf

echo "[4/5] Building Debug APK and verifying embedded payload SHA-256..."
(cd android && ./gradlew :app:assembleDebug)
APK="android/app/build/outputs/apk/debug/app-debug.apk"
STUB_SRC_SHA=$(sha256sum out/f6-stub/phaseroot-work/stub.bin | awk '{print $1}')
STUB_APK_SHA=$(unzip -p "$APK" assets/patch/stub.bin | sha256sum | awk '{print $1}')
[ "$STUB_SRC_SHA" = "$STUB_APK_SHA" ] || { echo "ERROR: APK stub.bin SHA mismatch" >&2; exit 1; }
PRCTL_SRC_SHA=$(sha256sum out/inst4/prctl | awk '{print $1}')
PRCTL_APK_SHA=$(unzip -p "$APK" lib/arm64-v8a/libprctl.so | sha256sum | awk '{print $1}')
[ "$PRCTL_SRC_SHA" = "$PRCTL_APK_SHA" ] || { echo "ERROR: APK libprctl.so SHA mismatch" >&2; exit 1; }

echo "[5/5] Writing dev-provenance.json..."
cat > out/f6-stub/dev-provenance.json <<EOF
{
  "schema_version": 1,
  "kind": "dev-debug",
  "dev_entry_enabled": true,
  "input_boot_sha256": "$(sha256sum img/boot.img | awk '{print $1}')",
  "output_boot_sha256": "$SHA_A",
  "stub_bin_sha256": "$STUB_SRC_SHA",
  "prctl_sha256": "$PRCTL_SRC_SHA",
  "pr_su_sha256": "$(sha256sum out/inst4/pr-su | awk '{print $1}')",
  "pr_sve_sha256": "$(sha256sum out/inst4/pr-sve | awk '{print $1}')",
  "pr_daemon_sha256": "$(sha256sum out/inst4/pr-daemon | awk '{print $1}')",
  "apk_sha256": "$(sha256sum "$APK" | awk '{print $1}')"
}
EOF
echo "DEV_BUNDLE_OK boot=$SHA_A stub=$STUB_SRC_SHA"
