#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# 手工武装一个已经在运行的系统（不重启）。等价于上游的 late-load.sh，动作在 stage.sh。
case $0 in */*) d=${0%/*} ;; *) d=. ;; esac
exec sh "$d/stage.sh" arm "$@"
