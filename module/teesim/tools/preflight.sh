#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# 装配树的静态检查：清单字段、入口、被 PhaseRoot 禁止的根文件、引擎件、执行位。
# 宿主上（PC）和设备上都能跑；不依赖 prctl。
set -u

tree=${1:-}
if [ -z "$tree" ] || [ ! -d "$tree" ]; then
  echo "usage: preflight.sh <assembled-module-dir>" >&2
  exit 2
fi

fails=0
ok() { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fails=$((fails + 1)); }

prop=$tree/module.prop
if [ -f "$prop" ]; then
  ok "module.prop present"
else
  bad "module.prop missing"
  echo "PREFLIGHT FAIL ($fails)"
  exit 1
fi

field() { sed -n "s/^$1=//p" "$prop" | head -n 1; }

[ "$(field id)" = teesim ] && ok "id=teesim" || bad "id must be teesim (directory name must match)"
[ -n "$(field name)" ] && ok "name present" || bad "name missing"
[ -n "$(field version)" ] && ok "version present" || bad "version missing"
case $(field versionCode) in
'' | *[!0-9]*) bad "versionCode must be a decimal u32" ;;
*) ok "versionCode=$(field versionCode)" ;;
esac
[ "$(field mode)" = daemon ] && ok "mode=daemon" || bad "mode must be daemon"
[ "$(field stage)" = service ] && ok "stage=service" || bad "stage must be service"
[ "$(field autostart)" = true ] && ok "autostart=true" || bad "autostart must be true"
[ "$(field type)" = l0 ] && ok "type=l0" || bad "type must be l0"
[ "$(field trusted_avc)" = true ] && ok "trusted_avc=true" || bad "trusted_avc must be true"

entry=$(field entry)
if [ -n "$entry" ] && [ -f "$tree/$entry" ]; then
  ok "entry=$entry exists"
else
  bad "entry '$entry' missing"
fi
[ -x "$tree/$entry" ] && ok "entry is executable" || bad "entry lacks the execute bit"

provides=$(field provides)
case $provides in
*tee-attest*) ok "provides tee-attest" ;;
*) bad "provides must include tee-attest" ;;
esac
case $provides in
*binder-proxy*) ok "provides binder-proxy" ;;
*) bad "provides must include binder-proxy" ;;
esac

caps=$(field caps)
case $caps in
0x* | [0-9]*) ok "caps=$caps" ;;
*) bad "caps must be decimal or 0x-prefixed" ;;
esac
# CAP_SYS_PTRACE (19) is what the injector needs; the shell parses both 0x and decimal forms.
if [ -n "$caps" ] && [ "$((caps & 0x80000))" -ne 0 ] 2>/dev/null; then
  ok "caps include CAP_SYS_PTRACE"
else
  bad "caps must include CAP_SYS_PTRACE (0x80000) for the injector"
fi
if [ -n "$caps" ] && [ "$((caps & 0x200000000))" -eq 0 ] 2>/dev/null; then
  ok "caps omit CAP_MAC_ADMIN (avc_allow handles keystore)"
else
  bad "caps still include CAP_MAC_ADMIN"
fi

avc_allow=$(field avc_allow)
case $avc_allow in
*u:r:keystore:s0-\>u:object_r:adb_data_file:s0*) ok "avc_allow includes keystore->adb_data_file" ;;
*) bad "avc_allow must include u:r:keystore:s0->u:object_r:adb_data_file:s0" ;;
esac

# PhaseRoot 会因根目录的 sepolicy.rule 推断 requires=selinux-domain，并因此要求
# secontext + selftest 通过；本模块没有 secontext，所以这个文件绝不能出现在根目录。
[ -e "$tree/sepolicy.rule" ] && bad "sepolicy.rule at module root blocks startup" || ok "no root sepolicy.rule"
[ -e "$tree/customize.sh" ] && bad "customize.sh at module root implies requires=native-inject" || ok "no customize.sh"
[ -d "$tree/data" ] && bad "data/ is reserved for the runtime" || ok "no data/ in the source tree"

for f in daemon classes.dex arm64-v8a/inject arm64-v8a/libteesim_keymint.so \
  arm64-v8a/libteesim_keystore.so config.default.json; do
  if [ -e "$tree/$f" ]; then ok "$f"; else bad "$f missing"; fi
done

[ -d "$tree/arm64-v8a" ] && ok "arm64-v8a present" || bad "arm64-v8a missing (the shipped ABI)"
if [ -d "$tree/x86_64" ]; then
  echo "INFO  x86_64 also present: debug build (KEEP_X86_64=1), not the release layout"
fi

for f in supervise.sh stage.sh service.sh late-load.sh bin/resetprop bin/setprop; do
  if [ -e "$tree/$f" ]; then
    [ -x "$tree/$f" ] && ok "$f executable" || bad "$f lacks the execute bit"
  else
    bad "$f missing"
  fi
done

links=$(find "$tree" -type l 2>/dev/null | head -n 5)
if [ -n "$links" ]; then
  bad "module tree contains symlinks (installer rejects them): $links"
else
  ok "no symlinks"
fi

if [ "$fails" -eq 0 ]; then
  echo "PREFLIGHT PASS"
  exit 0
fi
echo "PREFLIGHT FAIL ($fails)"
exit 1
