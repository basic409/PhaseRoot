#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# 在设备上安装装配好的模块树：
#   sh tools/install.sh [<tree>] [--dir <modules>] [--arm --secrets <PATH>]
#
# 默认树：$TEESIM_BUILD/module/teesim（即 tools/assemble.sh 的输出）。
# 注意：必须用 `prctl mod install`（**不要**加 --l0-only）——l0-only 会拒绝
# trusted_avc=true，而本模块的 SELinux 策略正是靠它。
set -eu

here=$(cd "${0%/*}" 2>/dev/null && pwd) || exit 1
root=$(cd "$here/.." && pwd)
tree=${TEESIM_BUILD:-$root/build}/module/teesim
dir=${PHASEROOT_MODULES_DIR:-/data/adb/phaseroot/modules}
secrets=${PHASEROOT_SECRETS:-}
arm=

while [ $# -gt 0 ]; do
  case $1 in
  --dir)
    dir=$2
    shift 2
    ;;
  --secrets)
    secrets=$2
    shift 2
    ;;
  --arm)
    arm=1
    shift
    ;;
  -*)
    echo "unknown option: $1" >&2
    exit 2
    ;;
  *)
    tree=$1
    shift
    ;;
  esac
done

[ -d "$tree" ] || {
  echo "module tree not found: $tree (run tools/fetch.sh && tools/assemble.sh)" >&2
  exit 1
}

# `adb push` 不保留执行位（实测：脚本与二进制落地成 0666），装出来的模块会"入口不可执行"。
# 安装器在这里把模式归一化——幂等，重复跑无害。
normalize_modes() {
  find "$tree" -type d -exec chmod 0755 {} + 2>/dev/null || true
  chmod 0755 "$tree/supervise.sh" "$tree/stage.sh" "$tree/service.sh" \
    "$tree/late-load.sh" "$tree/daemon" 2>/dev/null || true
  chmod 0755 "$tree/bin/resetprop" "$tree/bin/setprop" 2>/dev/null || true
  for abi in arm64-v8a x86_64; do
    [ -d "$tree/$abi" ] || continue
    chmod 0755 "$tree/$abi/inject" "$tree/$abi/teesim-uds" 2>/dev/null || true
    chmod 0644 "$tree/$abi"/*.so 2>/dev/null || true
  done
  chmod 0644 "$tree/module.prop" "$tree/config.default.json" "$tree/README.md" 2>/dev/null || true
  chmod 0644 "$tree/classes.dex" "$tree/bin/README.md" 2>/dev/null || true
  [ -d "$tree/policy" ] && chmod 0644 "$tree/policy"/* 2>/dev/null || true
}
normalize_modes

sh "$here/preflight.sh" "$tree" || exit 1

prctl=${PRCTL:-}
if [ -z "$prctl" ]; then
  for c in "${PHASEROOT_STATE_DIR:-/data/adb/phaseroot}/bin/prctl" /data/local/tmp/prctl; do
    [ -x "$c" ] && prctl=$c && break
  done
fi
[ -n "$prctl" ] || prctl=$(command -v prctl 2>/dev/null) || true
[ -n "$prctl" ] || {
  echo "prctl not found; set PRCTL=<path>" >&2
  exit 1
}

"$prctl" mod install "$tree" --dir "$dir" || exit 1
"$prctl" mod status teesim --dir "$dir" || true

if [ -n "$arm" ]; then
  [ -n "$secrets" ] || {
    echo "--arm needs --secrets <PATH>" >&2
    exit 1
  }
  sh "$dir/teesim/stage.sh" arm --secrets "$secrets"
fi
