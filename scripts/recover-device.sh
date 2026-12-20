#!/usr/bin/env bash
# Recovers a device left in an init boot loop by a bad init.rc redirect.
#
# The redirect lives only in the kernel payload, so flashing an image without it restores boot; the
# staged files are then removed so a later re-flash cannot pick them up again.
#
# Usage: scripts/recover-device.sh <image-without-redirect>
# The device must already be in fastboot (power + volume down).
set -u
IMG=${1:?usage: recover-device.sh <image>}
SDK=${ANDROID_SDK:-/mnt/c/AndroidSDK/platform-tools}
SLOT=${SLOT:-boot_b}

say() { printf '%s\n' "$*"; }

[ -f "$IMG" ] || { say "image does not exist: $IMG"; exit 1; }

say "== waiting for fastboot =="
for _ in $(seq 1 60); do
  if "$SDK/fastboot.exe" devices 2>/dev/null | grep -q fastboot; then break; fi
  sleep 2
done
"$SDK/fastboot.exe" devices 2>/dev/null | grep -q fastboot || { say "no fastboot device"; exit 1; }

say "== flashing $IMG -> $SLOT =="
"$SDK/fastboot.exe" flash "$SLOT" "$IMG" || exit 1
"$SDK/fastboot.exe" reboot || exit 1

say "== waiting for Android =="
for _ in $(seq 1 60); do
  b=$("$SDK/adb.exe" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')
  [ "$b" = "1" ] && break
  sleep 5
done
[ "${b:-}" = "1" ] || { say "device did not reach boot_completed"; exit 1; }

say "== removing the staged redirect files =="
"$SDK/adb.exe" shell "su -c 'rm -f /metadata/vendor-helper/vold.rc /data/adb/phaseroot/phaseroot.rc; ls -l /metadata/vendor-helper/vold.rc /data/adb/phaseroot/phaseroot.rc 2>&1 | tail -2'"

say "== verifying root and the daemon =="
"$SDK/adb.exe" shell "su -c 'id -u'"
say "recovered"