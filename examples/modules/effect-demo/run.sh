#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
module_dir=${MODDIR:-}
if [ -z "$module_dir" ]; then
    case $0 in
        */*) module_dir=${0%/*} ;;
        *) module_dir=. ;;
    esac
fi
set -C
printf '%s\n' 'PhaseRoot module effect demo' > "$module_dir/demo-result.txt"
