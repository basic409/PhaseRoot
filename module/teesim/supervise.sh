#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# TEESimulator 在 PhaseRoot 上的守护入口（清单 entry=supervise.sh，mode=daemon）。
#
# PhaseRoot 的 mod run / boot-stage service 会 exec 本脚本，并把 pid 记进 <module>/run/pid；
# 因此本脚本自己不再 setsid、不再抢锁：它只做三件事——
#   1. 备好数据目录与首次配置（Magisk 的 customize.sh 在 PhaseRoot 上没有对应阶段）；
#   2. 把模块自带的 bin/ 放到 PATH 最前，让 resetprop/setprop 适配垫片生效；
#   3. 循环拉起上游 daemon（app_process + classes.dex），宿主 stop 时连带子进程一起退出。
#
# 退出码语义：0 = 正常停止；非 0 = 起不来（宿主会把它记成 failed 并保留 stderr.log）。

MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd) || exit 1
DATA=${TEESIM_DATA:-/data/adb/teesim}
STATE=${PHASEROOT_MODULE_DATA:-$MODDIR/data}
PIDFILE=$STATE/supervisor.pid
ABI=${TEESIM_ABI:-arm64-v8a}

PATH="$MODDIR/bin:$PATH"
export PATH

say() { echo "teesim: $*"; }
warn() { echo "teesim: $*" >&2; }

# --- 前置检查 -----------------------------------------------------------------------------

missing=
for f in daemon classes.dex "$ABI/inject" "$ABI/libteesim_keymint.so"; do
  [ -e "$MODDIR/$f" ] || missing="$missing $f"
done
if [ -n "$missing" ]; then
  warn "缺少引擎文件:$missing"
  warn "先跑 module/teesim/tools/fetch.sh + assemble.sh，再把结果 prctl mod install 进来"
  exit 1
fi

# --- 数据目录准备 ---------------------------------------------------------------------------
# keystore 侧的跨域文件访问由宿主 avc_allow=u:r:keystore:s0->u:object_r:adb_data_file:s0
# 在内核 avc_denied 钩子无状态放行，上游 Injector 可直接从模块目录传 fd 注入。
rm -rf /data/misc/keystore/.teesim 2>/dev/null || true

mkdir -p "$STATE" 2>/dev/null
chmod 0700 "$STATE" 2>/dev/null
mkdir -p "$DATA" 2>/dev/null
chmod 0700 "$DATA" 2>/dev/null
chmod 0600 "$DATA/admin.token" 2>/dev/null

if [ ! -f "$DATA/config.json" ]; then
  if cp "$MODDIR/config.default.json" "$DATA/config.json" 2>/dev/null; then
    chmod 0600 "$DATA/config.json" 2>/dev/null
    say "seeded $DATA/config.json"
  else
    warn "无法写入 $DATA/config.json"
  fi
fi

# WebUI 的 KeyAdmin 页通过一个固定路径的客户端连守护的 admin socket：上游把 $ABI/teesim-uds
# 拷到 $DATA/teesim-uds（0700）。写临时名再 rename，避免覆盖正在执行的二进制（ETXTBSY）。
for f in "$MODDIR"/*/teesim-uds; do
  [ -f "$f" ] || continue
  if cp "$f" "$DATA/teesim-uds.new" 2>/dev/null && chmod 0700 "$DATA/teesim-uds.new" 2>/dev/null; then
    mv -f "$DATA/teesim-uds.new" "$DATA/teesim-uds" 2>/dev/null || rm -f "$DATA/teesim-uds.new"
  else
    rm -f "$DATA/teesim-uds.new"
    warn "无法放置 WebUI 的 socket 客户端；KeyAdmin 页会沿用已有的那个"
  fi
  break
done

# --- 单实例 -------------------------------------------------------------------------------

running_supervisor() {
  [ -f "$PIDFILE" ] || return 1
  pid=$(cat "$PIDFILE" 2>/dev/null)
  case $pid in '' | *[!0-9]*) return 1 ;; esac
  [ -d /proc/"$pid" ] || return 1
  tr '\0' ' ' </proc/"$pid"/cmdline 2>/dev/null | grep -q supervise.sh || return 1
  echo "$pid"
}

if existing=$(running_supervisor); then
  # PhaseRoot 自己按 run/pid 记账，正常不会走到这里；走到这里说明有人手工跑过 supervise.sh。
  # 用非 0 退出，让 mod run / boot-stage 的报错带上这句原因，而不是"exited immediately"。
  warn "another supervisor is already running (pid $existing); not starting a second one"
  exit 1
fi

echo $$ >"$PIDFILE"

# --- 主循环 -------------------------------------------------------------------------------

child=
stopping=
on_signal() { stopping=1; [ -n "$child" ] && kill -TERM "$child" 2>/dev/null; }
trap on_signal TERM INT HUP
# 宿主 stop 会先 TERM 再在 1 秒后 KILL；读端消失（管道、HUP）不该把循环打断。
trap ':' PIPE

while :; do
  "$MODDIR/daemon" "$MODDIR" &
  child=$!
  wait "$child"
  rc=$?

  if [ -n "$stopping" ]; then
    # 宿主 stop 只给 1 秒（20 × 50ms）就 SIGKILL 监督进程；留给子进程的时间必须更短，
    # 否则 app_process 会被留成孤儿。
    i=0
    while [ "$i" -lt 6 ] && kill -0 "$child" 2>/dev/null; do
      sleep 0.1 2>/dev/null || sleep 1
      i=$((i + 1))
    done
    kill -KILL "$child" 2>/dev/null
    child=
    break
  fi

  child=
  # 别的进程接管了记录（宿主重启过、或另一次 run）就不再复活。
  [ "$(cat "$PIDFILE" 2>/dev/null)" = "$$" ] || break
  warn "daemon exited rc=$rc; respawning in 2s"
  sleep 2
done

[ "$(cat "$PIDFILE" 2>/dev/null)" = "$$" ] && rm -f "$PIDFILE"
exit 0
