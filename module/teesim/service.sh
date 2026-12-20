#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# boot-stage service 的垫片：清单 autostart=false，或 stage 与宿主拉起条件不一致时，宿主会跑这个
# 文件而不是 entry。真正的动作都在 stage.sh。
case $0 in */*) d=${0%/*} ;; *) d=. ;; esac
exec sh "$d/stage.sh" service "$@"
