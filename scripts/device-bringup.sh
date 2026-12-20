#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Device bring-up / recovery runbook.
#
# This script freezes "how to bring the device back after a bad flash" into executable steps, in the
# same order as docs/USAGE.md section 12:
#
#   1. find the device (adb or fastboot);
#   2. flash the recovery image if needed (one-shot entry-mode repair in the kernel), then the normal image;
#   3. deploy CLI and daemon (write .n1 first then mv; overwriting in the hidden tree is refused);
#   4. run doctor / sve status / sve verify, optionally the detection-surface self-check.
#
# Usage:
#   scripts/device-bringup.sh --recover-image out/f6-stub/boot-recover3.img \
#                             --image out/f6-stub/boot-v76.img
#   scripts/device-bringup.sh --check-only            # acceptance only, device untouched
#   scripts/device-bringup.sh --dry-run               # print the commands only
#
# Environment:
#   SERIAL  target device serial (defaults to the first entry of adb devices)
#   STATE   device-side state directory (defaults to /data/adb/phaseroot)
#   TARGET  Rust cross-build output dir (defaults to target/aarch64-unknown-linux-musl/release)

set -euo pipefail

SERIAL="${SERIAL:-}"
STATE="${STATE:-/data/adb/phaseroot}"
TARGET="${TARGET:-target/aarch64-unknown-linux-musl/release}"
RECOVER_IMAGE=""
IMAGE=""
DRY_RUN=0
CHECK_ONLY=0

die() { echo "error: $*" >&2; exit 1; }
say() { echo "== $*"; }
run() {
  if [ "$DRY_RUN" = 1 ]; then
    echo "  [dry-run] $*"
  else
    echo "  $*"
    "$@"
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --recover-image) RECOVER_IMAGE="${2:-}"; shift 2 ;;
    --image)         IMAGE="${2:-}"; shift 2 ;;
    --state)         STATE="${2:-}"; shift 2 ;;
    --target)        TARGET="${2:-}"; shift 2 ;;
    --check-only)    CHECK_ONLY=1; shift ;;
    --dry-run)       DRY_RUN=1; shift ;;
    -h|--help)       sed -n '2,30p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

ADB=(adb)
[ -n "$SERIAL" ] && ADB=(adb -s "$SERIAL")
FASTBOOT=(fastboot)
[ -n "$SERIAL" ] && FASTBOOT=(fastboot -s "$SERIAL")

wait_adb() {
  for _ in $(seq 1 60); do
    if "${ADB[@]}" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' | grep -q '^1$'; then
      return 0
    fi
    sleep 2
  done
  return 1
}

wait_fastboot() {
  for _ in $(seq 1 30); do
    if "${FASTBOOT[@]}" devices 2>/dev/null | grep -q .; then
      return 0
    fi
    sleep 2
  done
  return 1
}

slot_suffix() {
  "${ADB[@]}" shell getprop ro.boot.slot_suffix 2>/dev/null | tr -d '\r' || true
}

flash_image() {
  local img="$1"
  [ -f "$img" ] || die "image does not exist: $img"
  local slot
  slot=$("${ADB[@]}" shell getprop ro.boot.slot_suffix 2>/dev/null | tr -d '\r' || true)
  [ -n "$slot" ] || slot="_a"
  say "flashing ${img} -> boot${slot}"
  run "${ADB[@]}" reboot bootloader
  wait_fastboot || die "the device did not enter fastboot"
  run "${FASTBOOT[@]}" flash "boot${slot}" "$img"
  run "${FASTBOOT[@]}" reboot
  wait_adb || die "the device did not return to Android"
}

su_uid() {
  "${ADB[@]}" shell su -c 'id -u' 2>/dev/null | tr -d '\r' || true
}

deploy_binaries() {
  local prctl="$TARGET/prctl" daemon="$TARGET/pr-daemon"
  [ -f "$prctl" ] || die "missing $prctl (run cargo build --release -p pr-cli --bins --features dev-entry --target aarch64-unknown-linux-musl）"
  [ -f "$daemon" ] || die "missing $daemon (run cargo build --release -p pr-daemon --target aarch64-unknown-linux-musl）"
  say "deploying the CLI and daemon"
  run "${ADB[@]}" push "$prctl" /data/local/tmp/prctl-new
  run "${ADB[@]}" push "$daemon" /data/local/tmp/pr-daemon-new
  local S="$STATE/secrets.bin"
  local P="$STATE/bin/prctl"
  # Overwriting an existing file inside the hidden tree is refused: write a new name, then mv it into place.
  run "${ADB[@]}" shell su -c "$P exec --secrets $S -- cp /data/local/tmp/prctl-new $STATE/bin/prctl.n1"
  run "${ADB[@]}" shell su -c "$P exec --secrets $S -- cp /data/local/tmp/pr-daemon-new $STATE/bin/pr-daemon.n1"
  run "${ADB[@]}" shell su -c "$P exec --secrets $S -- mv $STATE/bin/prctl.n1 $STATE/bin/prctl"
  run "${ADB[@]}" shell su -c "$P exec --secrets $S -- mv $STATE/bin/pr-daemon.n1 $STATE/bin/pr-daemon"
  run "${ADB[@]}" shell su -c "$P daemon stop --secrets $S"
  run "${ADB[@]}" shell su -c "$P daemon start --salt $STATE/keys/salt.bin --sealed $STATE/pass.sealed --secrets $S"
}

check() {
  say "doctor"
  "${ADB[@]}" shell su -c "$STATE/bin/prctl doctor" || true
  say "sve status"
  "${ADB[@]}" shell su -c "$STATE/bin/prctl sve status" || true
  say "sve verify"
  "${ADB[@]}" shell su -c "$STATE/bin/prctl sve verify --state $STATE --declare-unprobed 2000" || true
  if [ -f scripts/detect-surface.sh ]; then
    say "detection-surface self-check (results go to /tmp/detect-findings.json)"
    SERIAL="$SERIAL" sh scripts/detect-surface.sh --json > /tmp/detect-findings.json || true
    python3 - <<'PY' 2>/dev/null || true
import json
d = json.load(open('/tmp/detect-findings.json'))
from collections import Counter
c = Counter(x.get('verdict') for x in d)
print('  probe results:', dict(c))
for x in d:
    if x.get('verdict') == 'LEAK':
        print('  LEAK', x.get('id'), '-', (x.get('note') or '')[:60])
PY
  fi
}

if [ "$CHECK_ONLY" = 1 ]; then
  wait_adb || die "the device is offline"
  check
  exit 0
fi

say "device discovery"
if "${ADB[@]}" devices | grep -qE '[[:space:]]device$'; then
  echo "  adb online"
  if [ -z "$(su_uid)" ]; then
    echo "  su unusable: a recovery image is required"
    [ -n "$RECOVER_IMAGE" ] || die "su is unusable and no --recover-image was given"
    flash_image "$RECOVER_IMAGE"
    [ -n "$(su_uid)" ] || die "su is still unusable after the recovery image"
  fi
elif "${FASTBOOT[@]}" devices | grep -q .; then
  echo "  fastboot online"
  [ -n "$RECOVER_IMAGE" ] || die "the device is in fastboot and no --recover-image was given"
  flash_image "$RECOVER_IMAGE"
  [ -n "$(su_uid)" ] || die "su is still unusable after the recovery image"
else
  die "in neither adb nor fastboot: hold the power button for 10 s to force a reboot and replug the cable"
fi

deploy_binaries

if [ -n "$IMAGE" ]; then
  flash_image "$IMAGE"
fi

check
say "done"
