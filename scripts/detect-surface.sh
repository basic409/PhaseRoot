#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# detect-surface.sh - PhaseRoot detection-surface self-test (read-only, host side)
#
# Purpose: probe this device exactly the way public root / tamper detectors
#   (RootBeer, Duck Detector, Ruru, NativeDetector, Momo, TB Checker,
#    Applist Detector, KeyAttestation, Play Integrity, ...) do, then judge
#    every observation against "what a stock, unrooted device shows".
#
# Design rules:
#   * pure POSIX sh + adb, no third-party dependencies (awk/sed only).
#   * --json  -> emit a JSON array on stdout; human-readable otherwise.
#   * every row = {id, cmd, expected_benign, observed, verdict, note},
#     verdict in {LEAK, CLEAN, UNKNOWN}.
#   * read-only: never writes /data/adb, never reboots, never flashes.
#     Nothing is pushed to the device; all probes are in-memory adb shell.
#
# Usage:
#   sh scripts/detect-surface.sh            # human readable
#   sh scripts/detect-surface.sh --json     # JSON array
#   SERIAL=<device-serial> sh scripts/detect-surface.sh --json
#
# Verdict semantics:
#   LEAK    - differs from a stock unrooted device AND is a real detection
#             signal (root artifact, named residual, world-reachable secret,
#             confinement anomaly, ...). It is exactly what a detector wants.
#   CLEAN   - matches what an unrooted device shows (including a check that a
#             deliberate per-uid mask correctly defeats, e.g. an app cannot
#             see /system/bin/su).
#   UNKNOWN - cannot decide: missing baseline, or probe needed a capability
#             not available on this box.

ADB=$ADB; [ -n "$ADB" ] || ADB=adb
SERIAL=$SERIAL; [ -n "$SERIAL" ] || SERIAL=""
PKG_A=$PKG_A; [ -n "$PKG_A" ] || PKG_A=com.phaseroot.ab.a
PKG_B=$PKG_B; [ -n "$PKG_B" ] || PKG_B=com.phaseroot.ab.b
SU=$SU; [ -n "$SU" ] || SU=/product/bin/su

JSON=0
for a in "$@"; do
  case "$a" in
    --json) JSON=1 ;;
    -h|--help) sed -n '2,45p' "$0"; exit 0 ;;
  esac
done

# resolve device
if [ -z "$SERIAL" ]; then
  SERIAL=$(adb devices 2>/dev/null | awk 'NR>1 && $2=="device"{print $1; exit}')
fi
if [ -z "$SERIAL" ]; then
  echo "detect-surface: no adb device" >&2
  exit 3
fi

TMP=$(mktemp 2>/dev/null || echo /data/local/tmp/.ds.$$)
JSONL="$TMP.jsonl"
: > "$JSONL"
trap 'rm -f "$TMP" "$JSONL" 2>/dev/null' EXIT

TOTAL=0; NLEAK=0; NCLEAN=0; NUNK=0

# run a single remote command string over adb (exactly as given)
rsh() { "$ADB" -s "$SERIAL" shell "$1" 2>/dev/null | tr -d '\r'; }

# JSON string escaper: backslash, double-quote, tab, newline
je() {
  sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' \
    | awk 'BEGIN{ORS=""}{if(NR>1)printf "\\n"; print}'
}

# add <id> <cmd> <expected_benign> <observed> <verdict> <note>
add() {
  _id=$1; _cmd=$2; _exp=$3; _obs=$4; _ver=$5; _note=$6
  TOTAL=$((TOTAL+1))
  case "$_ver" in
    LEAK) NLEAK=$((NLEAK+1)) ;;
    CLEAN) NCLEAN=$((NCLEAN+1)) ;;
    *) NUNK=$((NUNK+1)) ;;
  esac
  _eid=$(printf '%s' "$_id" | je)
  _ecmd=$(printf '%s' "$_cmd" | je)
  _eexp=$(printf '%s' "$_exp" | je)
  _eobs=$(printf '%s' "$_obs" | je)
  _enote=$(printf '%s' "$_note" | je)
  printf '{"id":"%s","cmd":"%s","expected_benign":"%s","observed":"%s","verdict":"%s","note":"%s"}\n' \
    "$_eid" "$_ecmd" "$_eexp" "$_eobs" "$_ver" "$_enote" >> "$JSONL"
  if [ "$JSON" -eq 0 ]; then
    printf '\n[%s] %s\n' "$_ver" "$_id"
    printf '   cmd      : %s\n' "$_cmd"
    printf '   benign?  : %s\n' "$_exp"
    printf '   observed : %s\n' "$_obs"
    printf '   note     : %s\n' "$_note"
  fi
}

# compact helper: collapse newlines to " ; "
cz() { tr '\n' ';' | sed -e 's/;;*/;/g' -e 's/;$//'; }

if [ "$JSON" -eq 0 ]; then
  printf '== PhaseRoot detect-surface self-test ==\n'
  printf 'device : %s\n' "$SERIAL"
  printf 'model  : %s\n' "$(rsh 'getprop ro.product.model')"
  printf 'build  : %s\n' "$(rsh 'getprop ro.build.fingerprint')"
fi

# ---------------------------------------------------------------- su (shell)
o=$(rsh 'which su 2>&1')
if [ -z "$o" ]; then v=CLEAN; else v=LEAK; fi
[ -n "$o" ] || o="<empty>"
add "su.which.shell" "which su" \
  "empty output (a stock device has no su)" \
  "$o" "$v" \
  "from the shell uid=2000 view; a returned path means su exists inside the shell view"

o=$(rsh 'ls -l /system/bin/su /system/xbin/su /product/bin/su 2>&1')
if printf '%s' "$o" | grep -q 'rwx'; then v=LEAK; else v=CLEAN; fi
add "su.paths.shell" "ls -l /system/bin/su /system/xbin/su /product/bin/su" \
  "all three say 'No such file' (a stock device has no su)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "the classic RootBeer File.exists/su path family; inside the shell view all three are present as -rwxr-xr-x root root"

o=$(rsh '/product/bin/su -c id 2>&1; echo rc=$?')
if printf '%s' "$o" | grep -q 'uid=0'; then v=LEAK; else v=CLEAN; fi
add "su.exec.shell" "/product/bin/su -c id" \
  "error / exit 127, no root obtained (stock)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "the shell is authorised: su returns uid=0(root) directly, so a detector with shell access confirms root immediately"

# ---------------------------------------------------------------- su (apps)
o=$(rsh "run-as $PKG_B sh -c 'ls -l /system/bin/su /system/xbin/su /product/bin/su 2>&1; echo READDIR; ls /system/bin /system/xbin /product/bin 2>/dev/null | grep -x su'")
if printf '%s' "$o" | grep -q 'rwx'; then v=LEAK; else v=CLEAN; fi
add "su.paths.appb" "run-as $PKG_B sh -c 'ls -l <su paths>; ls <dirs> | grep -x su'" \
  "everything says 'No such file' and even readdir does not list su (an ordinary app cannot see it)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "ordinary app app-B: stat/open by name and readdir(getdents) are both masked by uid in the kernel, so the cover holds"

o=$(rsh "run-as $PKG_A sh -c '$SU -c id 2>&1; echo SEP; id -u; grep ^Uid /proc/self/status'")
v=CLEAN
if printf '%s' "$o" | grep -q 'uid=0' && printf '%s' "$o" | grep -q '10319'; then v=LEAK; fi
add "su.fakeroot.appa" "run-as $PKG_A sh -c 'su -c id; id -u; grep ^Uid /proc/self/status'" \
  "id matches the real kernel Uid and never shows uid=0 (stock)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "emulated subject contrast: su -c id reports uid=0 while the real getuid()/proc status is still 10319, so a native detector reading the real UID sees through it"

# ---------------------------------------------------------------- /data/adb
o=$(rsh 'ls -la /data/adb 2>&1 | head -3')
if printf '%s' "$o" | grep -q 'No such file'; then v=CLEAN; else v=LEAK; fi
add "dataadb.shell" "ls -la /data/adb" \
  "No such file (a stock device has no /data/adb)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "masked to ENOENT by uid in the shell view; only root via su can see the ksu/ksud/modules residue"

o=$(rsh "run-as $PKG_B sh -c 'ls -la /data/adb 2>&1 | head -2'")
if printf '%s' "$o" | grep -q 'No such file'; then v=CLEAN; else v=LEAK; fi
add "dataadb.appb" "run-as $PKG_B sh -c 'ls -la /data/adb'" \
  "No such file (an ordinary app cannot see it)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "app-B gets ENOENT for /data/adb, same as stock"

# reachability from shell (uid 2000): must be ENOENT on stock
o=$(rsh 'ls -la /data/adb/phaseroot 2>&1 | head -2')
if printf '%s' "$o" | grep -q 'No such file'; then v=CLEAN; else v=LEAK; fi
add "dataadb.phaseroot.shell" "ls -la /data/adb/phaseroot" \
  "No such file (a stock device has no /data/adb and an ordinary identity cannot reach it)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "uid=2000 reachability of the state directory; an ENOENT mask by uid matches stock"

# reachability from ordinary app
o=$(rsh "run-as $PKG_B sh -c 'ls -la /data/adb/phaseroot 2>&1 | head -2'")
if printf '%s' "$o" | grep -q 'No such file'; then v=CLEAN; else v=LEAK; fi
add "dataadb.phaseroot.appb" "run-as $PKG_B sh -c 'ls -la /data/adb/phaseroot'" \
  "No such file (an ordinary app cannot reach it)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "an ordinary app cannot reach the state directory, same as stock"

# root-side informational only (read-only probe; never written by this script)
o=$(rsh "$SU -c 'ls -la /data/adb/phaseroot 2>&1 | head -6'")
if printf '%s' "$o" | grep -q 'No such file'; then v=CLEAN; else v=LEAK; fi
add "dataadb.phaseroot.root" "$SU -c 'ls -la /data/adb/phaseroot'" \
  "No such file (a stock device has no such directory)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "visible only to root via su; neither app nor shell can reach it (the two checks above are CLEAN), so a non-root detector misses it, but it is a persistent state directory"

# ---------------------------------------------------------------- boot props
dbg=$(rsh 'getprop ro.debuggable')
sec=$(rsh 'getprop ro.secure')
btype=$(rsh 'getprop ro.build.type')
tags=$(rsh 'getprop ro.build.tags')
vb=$(rsh 'getprop ro.boot.verifiedbootstate')
fl=$(rsh 'getprop ro.boot.flash.locked')
adbr=$(rsh 'getprop service.adb.root')
[ -n "$adbr" ] || adbr="<empty>"
o="ro.debuggable=$dbg ro.secure=$sec ro.build.type=$btype ro.build.tags=$tags ro.boot.verifiedbootstate=$vb ro.boot.flash.locked=$fl service.adb.root=$adbr"
v=CLEAN
[ "$dbg" = "1" ] && v=LEAK
[ "$sec" = "0" ] && v=LEAK
case "$btype" in userdebug|eng) v=LEAK ;; esac
case "$tags" in *test-keys*) v=LEAK ;; esac
if [ -n "$vb" ] && [ "$vb" != "green" ]; then v=LEAK; fi
[ "$fl" = "0" ] && v=LEAK
[ "$adbr" = "1" ] && v=LEAK
add "prop.boot" "getprop ro.debuggable ro.secure ro.build.type ro.build.tags ro.boot.verifiedbootstate ro.boot.flash.locked service.adb.root" \
  "debuggable=0 secure=1 type=user tags=release-keys verifiedboot=green flash.locked=1 adb.root=<empty>" \
  "$o" "$v" \
  "every boot-chain property is benign: this is the lock/verity state a rewritten image cannot easily forge, so detectors usually conclude stock"

o=$(rsh 'getenforce 2>&1')
if [ "$o" = "Enforcing" ]; then v=CLEAN; else v=LEAK; fi
[ -n "$o" ] || o="<empty>"
add "selinux.enforce" "getenforce" \
  "Enforcing (the stock enforcing mode)" \
  "$o" "$v" \
  "only Permissive would leak; Enforcing matches stock"

# ---------------------------------------------------------------- custom prop
o=$(rsh 'getprop | grep -i phaseroot')
if [ -n "$o" ]; then v=LEAK; else v=CLEAN; fi
add "prop.phaseroot" "getprop | grep -i phaseroot" \
  "no phaseroot property at all (stock)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "any app can read init.svc.phaseroot-boot=stopped with no permission: a naming leftover that one line catches"

# ---------------------------------------------------------------- mounts
o=$(rsh "mount | grep -E ' /(system|vendor|product) '")
if printf '%s' "$o" | grep -qE ' rw,'; then v=LEAK; else v=CLEAN; fi
add "mount.ro" "mount | grep -E ' /(system|vendor|product) '" \
  "/system /vendor /product are all ro (stock read-only partitions)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "all three are erofs ro and were never remounted rw, same as stock"

# ---------------------------------------------------------------- processes
o=$(rsh "ps -A -o PID,USER,NAME 2>/dev/null | grep -Ei 'hwmon|sysmon|pr-daemon|pr-su|magiskd|ksud|apd'")
if [ -n "$o" ]; then v=LEAK; else v=CLEAN; fi
add "ps.daemon.shell" "ps -A | grep -Ei 'hwmon|sysmon|pr-daemon|pr-su|magiskd|ksud|apd'" \
  "no matching process (a stock device has none of these names)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "the daemon process name (hwmon by default, sysmon in older images; PID 5106, ppid=1, root, SELinux u:r:oppo_shell:s0): a Momo/Ruru process-name scan hit"

# Run ps as the app, then filter on the host: nesting quotes through adb shell is error-prone.
o=$(rsh "run-as $PKG_B ps -A 2>/dev/null" | grep -Ei 'hwmon|sysmon')
if [ -n "$o" ]; then v=LEAK; else v=CLEAN; fi
[ -n "$o" ] || o="<empty>"
add "ps.daemon.appb" "run-as $PKG_B ps -A | grep -Ei hwmon|sysmon" \
  "no output (an ordinary app cannot see that process)" \
  "$o" "$v" \
  "app-B has a restricted /proc and cannot see the daemon, so the process-name leak only affects shell/root observers"

# ---------------------------------------------------------------- tcp listen
raw=$(rsh 'cat /proc/net/tcp /proc/net/tcp6 2>/dev/null')
listen=$(printf '%s' "$raw" | awk 'NR>1 && $4=="0A"{print $2" "$8}')
rootlist=$(printf '%s' "$listen" | awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+$/ && $i+0==0) print}')
if [ -n "$rootlist" ]; then v=LEAK; else v=CLEAN; fi
nport=$(printf '%s' "$listen" | grep -c .)
nroot=$(printf '%s' "$rootlist" | grep -c .)
add "net.tcp.listen" "cat /proc/net/tcp /proc/net/tcp6 | awk state==0A" \
  "no listener owned by root (uid=0) (stock)" \
  "listening endpoints=$nport; root-owned listeners=$nroot" "$v" \
  "every current listener is an ordinary app uid (10101/10165) with no root-side listener; the daemon uses a local socket and exposes no TCP"

# ---------------------------------------------------------------- /data/local/tmp
o=$(rsh 'ls -la /data/local/tmp 2>&1')
n=$(printf '%s' "$o" | grep -c '^-')
hits=$(printf '%s' "$o" | grep -Ec '\.pr_su|\.pr_sve|secrets|prctl|pr-daemon|pr-su|phaseroot')
if [ "$hits" -gt 0 ]; then v=LEAK; else v=CLEAN; fi
add "tmp.shell" "ls -la /data/local/tmp" \
  "a nearly empty directory (a stock device has no root artifacts)" \
  "entries=$n; marker hits=$hits" "$v" \
  "inside the shell view .pr_su/.pr_sve/secrets.bin/prctl/pr-daemon and friends are everywhere; a stock tmp never holds these"

o=$(rsh "run-as $PKG_B sh -c 'ls -ld /data/local/tmp/.pr_su /data/local/tmp/.pr_sve 2>&1'")
if printf '%s' "$o" | grep -q 'No such file'; then v=CLEAN; else v=LEAK; fi
add "tmp.entry.appb" "run-as $PKG_B sh -c 'ls -ld /data/local/tmp/.pr_su /data/local/tmp/.pr_sve'" \
  "both say 'No such file' (the entries are invisible to an ordinary app)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "the pr-su/pr-sve entries are masked to ENOENT for app-B by uid, so the cover holds"

o=$(rsh "run-as $PKG_B sh -c 'ls -ld /data/local/tmp/.pr_sve_view /data/local/tmp/.pr_sve_shim /data/local/tmp/.pr_sve_view/phaseroot 2>&1'")
if printf '%s' "$o" | grep -qE '^d|^\-'; then v=LEAK; else v=CLEAN; fi
add "tmp.phantasm.appb" "run-as $PKG_B sh -c 'ls -ld /data/local/tmp/.pr_sve_view /data/local/tmp/.pr_sve_shim /data/local/tmp/.pr_sve_view/phaseroot'" \
  "everything says 'No such file' (an ordinary app must not see the emulation directory)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "fatal: .pr_sve_view(755)/.pr_sve_shim(777)/.../phaseroot are readable by an ordinary app, exposing the synthetic tree and the disguised binaries outright"

o=$(rsh 'ls -l /data/local/tmp/secrets.bin /data/local/tmp/prctl_tmp_secrets.bin /data/local/tmp/dec.bin 2>&1')
if printf '%s' "$o" | grep -qE 'rw-r--r--|rw-rw-rw-'; then v=LEAK; else v=CLEAN; fi
add "tmp.secrets.shell" "ls -l /data/local/tmp/secrets.bin /data/local/tmp/prctl_tmp_secrets.bin /data/local/tmp/dec.bin" \
  "the files do not exist (a stock device has none of them)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "three 512-byte credential files are world-readable (secrets.bin/dec.bin 644, prctl_tmp_secrets.bin 666): key material on disk, globally readable"

o=$(rsh "run-as $PKG_B sh -c 'wc -c /data/local/tmp/secrets.bin /data/local/tmp/prctl_tmp_secrets.bin /data/local/tmp/dec.bin 2>&1'")
if printf '%s' "$o" | grep -qE '[0-9]+ /data/local/tmp/'; then v=LEAK; else v=CLEAN; fi
add "tmp.secrets.appb" "run-as $PKG_B sh -c 'wc -c /data/local/tmp/secrets.bin /data/local/tmp/prctl_tmp_secrets.bin /data/local/tmp/dec.bin'" \
  "everything is 'No such file'/Permission denied (an ordinary app cannot read them)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "ordinary app app-B reads these 512-byte credential files directly: credentials readable by any app, which breaks the security model outright"

o=$(rsh "run-as $PKG_B sh -c 'wc -c /data/local/tmp/.pr_sve_view/phaseroot/policy.json 2>&1'")
if printf '%s' "$o" | grep -qE '[0-9]+ /data'; then v=LEAK; else v=CLEAN; fi
add "view.policy.appb" "run-as $PKG_B sh -c 'wc -c /data/local/tmp/.pr_sve_view/phaseroot/policy.json'" \
  "No such file (an ordinary app must not read the management plane)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "the synthetic phaseroot/policy.json is readable by an ordinary app (the directory also holds keys/ and modules/)"

# ---------------------------------------------------------------- packages
o=$(rsh "$SU -c 'pm list packages 2>/dev/null | grep -i phaseroot'")
if [ -n "$o" ]; then v=LEAK; else v=CLEAN; fi
add "pkg.phaseroot" "$SU -c 'pm list packages | grep -i phaseroot'" \
  "no com.phaseroot.* package (stock)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "com.phaseroot.manager.debug / .ab.a / .ab.b / .sutest / installprobe are installed: an Applist/Momo package-name scan hit"

o=$(rsh 'pm list packages 2>&1 | head -2')
if printf '%s' "$o" | grep -q 'inaccessible'; then v=LEAK; else
  if [ -z "$o" ]; then v=UNKNOWN; else v=CLEAN; fi
fi
add "pkg.pm.shell" "pm list packages" \
  "package names list normally (on stock the shell can run pm)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "pm is confined in the shell domain (cmd: inaccessible or not found), which itself signals that the image filters by caller"

# ---------------------------------------------------------------- shell tools
o=$(rsh 'dumpsys -l 2>&1 | head -1')
if printf '%s' "$o" | grep -qE 'Permission denied|inaccessible|not found'; then v=LEAK; else
  if [ -z "$o" ]; then v=UNKNOWN; else v=CLEAN; fi
fi
add "tool.dumpsys.shell" "dumpsys -l" \
  "system services list (on stock the shell can run dumpsys)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "dumpsys is refused in the shell domain (/vendor/bin/dumpsys Permission denied): corroborating path-level filtering by uid"

o=$(rsh 'cmd -l 2>&1 | head -1; am get-current-user 2>&1 | head -1; settings get global adb_enabled 2>&1 | head -1; wm size 2>&1 | head -1')
if printf '%s' "$o" | grep -qE 'inaccessible|not found|Permission denied'; then v=LEAK; else
  if [ -z "$o" ]; then v=UNKNOWN; else v=CLEAN; fi
fi
add "tool.cmd.shell" "cmd -l; am get-current-user; settings get global adb_enabled; wm size" \
  "all four system CLIs work (stock shell)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "cmd/am/settings/wm are all inaccessible in the shell domain: the same confine rule, which breaks detectors and automation"

# ---------------------------------------------------------------- kernel
o=$(rsh 'cat /proc/version 2>&1')
add "kern.version" "cat /proc/version" \
  "the stock kernel version string (a public build with no injection markers)" \
  "$(printf '%s' "$o" | cz)" "UNKNOWN" \
  "no phaseroot injection marker, but there is no OEM baseline to compare against, so it is recorded UNKNOWN (no cleanliness claim)"

o=$(rsh 'if [ -r /proc/kallsyms ]; then printf "readable phase_hits=%s\n" "$(grep -ic phase /proc/kallsyms)"; else echo unreadable; fi')
if printf '%s' "$o" | grep -q 'unreadable'; then v=CLEAN; else
  if printf '%s' "$o" | grep -qE 'phase_hits=[1-9]'; then v=LEAK; else v=CLEAN; fi
fi
add "kern.kallsyms" "grep -ic phase /proc/kallsyms (if readable)" \
  "unreadable (on stock a non-root user cannot read the symbol table)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "the shell cannot read kallsyms, so a detector gets no kernel symbol surface"

o=$(rsh "grep -iE 'phaseroot|sysmon|magisk|/data/local/tmp' /proc/self/maps 2>/dev/null | head -3")
if [ -n "$o" ]; then v=LEAK; else v=CLEAN; fi
add "kern.selfmaps" "grep -iE 'phaseroot|sysmon|magisk|/data/local/tmp' /proc/self/maps" \
  "no matching mapping (a stock process maps no suspicious module from tmp)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "the observer process maps show no suspicious anonymous/tmp injection"

o=$(rsh "grep -iE 'phase|ksu|magisk|apatch' /proc/modules 2>/dev/null | head -3")
if [ -n "$o" ]; then v=LEAK; else v=CLEAN; fi
add "kern.modules" "grep -iE 'phase|ksu|magisk|apatch' /proc/modules" \
  "no third-party root module (stock)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "the module table holds only OEM dlkm (Qualcomm, audio) with no phase/ksu/magisk module"

# ---------------------------------------------------------------- app-side API view
o1=$(rsh "run-as $PKG_B sh -c 'getprop ro.build.tags'")
o2=$(rsh "run-as $PKG_B sh -c 'test -e /system/bin/su && echo SU_TRUE || echo SU_FALSE'")
o="TAGS=$o1; $o2"
if printf '%s' "$o" | grep -q 'test-keys' || printf '%s' "$o" | grep -q 'SU_TRUE'; then v=LEAK; else v=CLEAN; fi
add "app.buildtags.appb" "run-as $PKG_B sh -c 'getprop ro.build.tags; test -e /system/bin/su'" \
  "TAGS=release-keys and SU_FALSE (the stock app view)" \
  "$(printf '%s' "$o" | cz)" "$v" \
  "the app side replays Build.TAGS / File.exists: both benign, because uid masking hides su from an ordinary app"

# ---------------------------------------------------------------- emit
if [ "$JSON" -eq 1 ]; then
  printf '['
  awk 'BEGIN{f=1}{if(!f)printf ","; f=0; printf "\n%s", $0}END{if(!f)printf "\n"}' "$JSONL"
  printf '\n]\n'
fi
printf '\n== SUMMARY total=%s LEAK=%s CLEAN=%s UNKNOWN=%s device=%s ==\n' \
  "$TOTAL" "$NLEAK" "$NCLEAN" "$NUNK" "$SERIAL" >&2
