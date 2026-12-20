#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# 取回**固定版本**的上游 TEESimulator 模块包（引擎：classes.dex + arm64-v8a/* + webroot）。
# 本移植不 vendor 上游源码：上游是 GPL-3.0-or-later，PhaseRoot 主体是 GPL-2.0-only，
# 只在构建期取二进制、在装配期替换"模块外壳"，两边许可证互不污染。
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
build=${TEESIM_BUILD:-$root/build}
cache=$build/cache
base=$build/base

url=${TEESIM_ZIP_URL:-https://github.com/JingMatrix/TEESimulator/releases/download/canary-77/TEESimulator-v4.0-77-83f75fc-Release.zip}
want=${TEESIM_ZIP_SHA256:-797eb316c6a7e1495e96756b3a8f979d1b1e06fcaf3c911c1ef144a0f7fc578f}
zip=$cache/${url##*/}

mkdir -p "$cache"

if [ ! -f "$zip" ]; then
  echo "==> downloading $url"
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 -o "$zip.part" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -O "$zip.part" "$url"
  else
    echo "curl or wget is required" >&2
    exit 1
  fi
  mv "$zip.part" "$zip"
else
  echo "==> using cached $zip"
fi

got=$(sha256sum "$zip" | cut -d' ' -f1)
if [ "$got" != "$want" ]; then
  echo "sha256 mismatch for $zip" >&2
  echo "  want $want" >&2
  echo "  got  $got" >&2
  rm -f "$zip"
  exit 1
fi
echo "==> sha256 ok ($got)"

rm -rf "$base"
mkdir -p "$base"
unzip -q "$zip" -d "$base"
echo "==> upstream module extracted to $base"
