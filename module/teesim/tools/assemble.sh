#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# 把上游模块包（tools/fetch.sh 的结果）与**本目录的 PhaseRoot 适配层**装配成一个可安装模块树：
#   $TEESIM_BUILD/module/teesim/
#
# 装配规则：
#   * 保留引擎：daemon、classes.dex、arm64-v8a/*、webroot/*；
#   * 丢掉根管理器外壳：customize.sh、sepolicy.rule、stage.sh、service.sh、supervise.sh、
#     late-load.sh、hotinstall.sh、uninstall.sh、update.json、changelog.md、module.prop；
#   * 覆盖本移植的：module.prop、supervise.sh、stage.sh、service.sh、late-load.sh、
#     config.default.json、README.md、bin/、policy/；
#   * 默认只留 arm64-v8a（KEEP_X86_64=1 可保留模拟器 ABI）；
#   * 末尾跑 tools/preflight.sh 做静态检查。
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
build=${TEESIM_BUILD:-$root/build}
src=$build/base
out=$build/module/teesim

[ -d "$src" ] || { echo "run tools/fetch.sh first ($src missing)" >&2; exit 1; }

rm -rf "$build/module"
mkdir -p "$out"
cp -a "$src/." "$out/"

rm -f "$out/customize.sh" "$out/sepolicy.rule" "$out/stage.sh" "$out/service.sh" \
  "$out/supervise.sh" "$out/late-load.sh" "$out/hotinstall.sh" "$out/uninstall.sh" \
  "$out/update.json" "$out/changelog.md" "$out/module.prop" "$out/config.default.json"

# 发布物只带 arm64-v8a：keystore 守护在受支持设备上都是 64 位 arm64，另一套库是死重量。
# 模拟器调试才用 KEEP_X86_64=1 保留第二套。
if [ "${KEEP_X86_64:-0}" != "1" ]; then
  rm -rf "$out/x86_64"
fi

for f in module.prop supervise.sh stage.sh service.sh late-load.sh config.default.json README.md; do
  cp -a "$root/$f" "$out/$f"
done
cp -a "$root/bin" "$out/bin"
cp -a "$root/policy" "$out/policy"

chmod 0755 "$out"/supervise.sh "$out"/stage.sh "$out"/service.sh "$out"/late-load.sh "$out"/daemon
chmod 0755 "$out"/bin/resetprop "$out"/bin/setprop
chmod 0644 "$out/module.prop" "$out/config.default.json" "$out/README.md"
for abi in arm64-v8a x86_64; do
  [ -d "$out/$abi" ] || continue
  chmod 0755 "$out/$abi/inject" "$out/$abi/teesim-uds" 2>/dev/null || true
  chmod 0644 "$out/$abi"/*.so 2>/dev/null || true
done

echo "==> assembled $out"
"$here/preflight.sh" "$out"
