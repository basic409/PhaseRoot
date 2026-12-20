#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# TEESimulator on PhaseRoot —— 操作面：arm / stop / status / selftest。
#
# 与上游（Magisk / KernelSU / APatch）的差别，以及为什么这样接：
#
#   * 生命周期归宿主。上游 stage.sh 自己 setsid 一个 respawn 循环、用符号链接锁串行化多个
#     阶段；PhaseRoot 已经保证 boot-stage 同一 boot_id 下每阶段至多一次，并且用
#     <module>/run/pid + starttime 记账，mod stop 也按这条记录发信号。所以这里不再抢锁、
#     不再自建 pid 记录，只用 prctl mod run|stop|status。
#   * 执行域归宿主。清单里的 trusted_avc=true 让模块进程保留自己的 SELinux 域，同时内核
#     avc_denied 钩子对该 cred 放行——这就是 sepolicy.rule 在 PhaseRoot 上的替代品，
#     所以本模块目录根部没有 sepolicy.rule（放在 policy/ 里当文档，见 policy/README.md）。
#   * 数据目录沿用 /data/adb/teesim。上游 daemon 把路径编译进 classes.dex，改路径要改上游；
#     而它本来就是 root-only 0700 目录，PhaseRoot 不要求模块状态必须放在模块目录里。
#     本脚本自己的记账放 PHASEROOT_MODULE_DATA（宿主下发的模块私有目录）。
#
# 用法：
#   sh stage.sh service             boot-stage service 的入口（autostart=false 时由宿主调用）
#   sh stage.sh arm [--secrets P]   立即武装（等价于上游 late-load.sh）
#   sh stage.sh stop                撤防：停守护、还属性、必要时重启 keystore
#   sh stage.sh status [--json]     只读状态
#   sh stage.sh selftest            装机自检（缺件、配置、keystore 可见性、能力表）
#
# --secrets 也可以走环境变量 PHASEROOT_SECRETS；mod run/stop 需要它。

MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd) || exit 1
DATA=${TEESIM_DATA:-/data/adb/teesim}
STATE=${PHASEROOT_MODULE_DATA:-$MODDIR/data}
MODULES_DIR=${PHASEROOT_MODULES_DIR:-/data/adb/phaseroot/modules}
STATE_ROOT=${PHASEROOT_STATE_DIR:-/data/adb/phaseroot}
ABI=${TEESIM_ABI:-arm64-v8a}
SECRETS=${PHASEROOT_SECRETS:-}
PRCTL=
JSON=
PURGE=

say() { echo "teesim: $*"; }
warn() { echo "teesim: $*" >&2; }

# --- 参数 ---------------------------------------------------------------------------------

usage() {
  cat <<'EOF'
用法: sh stage.sh <动词> [--secrets PATH] [--json]

  service            boot-stage service 的入口；只做数据目录与状态报告
  arm                立即武装（等价上游 late-load.sh）
  stop               撤防：停守护、还系统属性、必要时重启 keystore
  uninstall [--purge] 撤防后直接 prctl mod remove（--purge 连 /data/adb/teesim 一起删）
  status [--json]    只读状态
  selftest           装机自检
  restart-keystore   只重启 keystore（丢掉已注入的拦截器）

--secrets 也可用环境变量 PHASEROOT_SECRETS；未给时自动采用 $STATE_ROOT/secrets
（PhaseRoot 的默认凭据位置）。mod run / mod remove 需要它。
EOF
}

VERB=
while [ $# -gt 0 ]; do
  case $1 in
  --secrets)
    [ $# -ge 2 ] || { warn "--secrets 需要路径"; exit 2; }
    SECRETS=$2
    shift 2
    ;;
  --json)
    JSON=1
    shift
    ;;
  --purge)
    PURGE=1
    shift
    ;;
  --stop)
    VERB=stop
    shift
    ;;
  --help | -h)
    usage
    exit 0
    ;;
  -*)
    warn "未知选项: $1"
    exit 2
    ;;
  *)
    VERB=$1
    shift
    ;;
  esac
done

[ -n "$VERB" ] || VERB=status

# PhaseRoot 的默认凭据位置就是 $STATE_ROOT/secrets（prctl 自己也用它做 fallback，见
# main.rs 的 optional_secrets）。模块脚本没有别的渠道拿到它，所以在这里补一次自动发现：
# 装了常规部署的设备上，`stage.sh arm` / `uninstall` 不需要再手写 --secrets。
if [ -z "$SECRETS" ] && [ -f "$STATE_ROOT/secrets" ]; then
  SECRETS=$STATE_ROOT/secrets
fi

# --- 宿主接口 -----------------------------------------------------------------------------

find_prctl() {
  [ -n "$PRCTL" ] && return 0
  for c in "$STATE_ROOT/bin/prctl" /data/local/tmp/prctl; do
    if [ -x "$c" ]; then
      PRCTL=$c
      return 0
    fi
  done
  if command -v prctl >/dev/null 2>&1; then
    PRCTL=$(command -v prctl)
    return 0
  fi
  return 1
}

# $@ = mod 之后的子命令与参数
prctl_mod() {
  find_prctl || { warn "找不到 prctl；请设置 PATH 或 PHASEROOT_STATE_DIR"; return 127; }
  if [ -n "$SECRETS" ]; then
    "$PRCTL" mod "$@" --dir "$MODULES_DIR" --state "$STATE_ROOT" --secrets "$SECRETS"
  else
    "$PRCTL" mod "$@" --dir "$MODULES_DIR" --state "$STATE_ROOT"
  fi
}

# --- 现场 ---------------------------------------------------------------------------------

keystore_pid() {
  for name in keystore2 keystore; do
    p=$(pidof "$name" 2>/dev/null)
    if [ -n "$p" ]; then
      set -- $p
      echo "$1"
      return 0
    fi
  done
  return 1
}

# 输出 $1 的 maps 里属于拦截器的那一行；读不到 maps 时返回 2（"说不清"，不是"没有"）。
interceptor_line() {
  maps=/proc/$1/maps
  cat "$maps" >/dev/null 2>&1 || return 2
  line=$(grep -E 'libteesim_|/data/local/tmp/lib[0-9A-Za-z]{8}\.so \(deleted\)$' "$maps" 2>/dev/null | head -n 1)
  [ -n "$line" ] || return 1
  echo "$line"
}

has_interceptor() {
  interceptor_line "$1" >/dev/null 2>&1
}

own_lib_inode() {
  lib=libteesim_keymint.so
  sdk=$(getprop ro.build.version.sdk 2>/dev/null)
  case $sdk in '' | *[!0-9]*) ;; *) [ "$sdk" -lt 31 ] && lib=libteesim_keystore.so ;; esac
  [ -f "$MODDIR/$ABI/$lib" ] || return 1
  stat -c %i "$MODDIR/$ABI/$lib" 2>/dev/null
}

supervisor_pid() {
  [ -f "$STATE/supervisor.pid" ] || return 1
  pid=$(cat "$STATE/supervisor.pid" 2>/dev/null)
  case $pid in '' | *[!0-9]*) return 1 ;; esac
  [ -d /proc/"$pid" ] || return 1
  tr '\0' ' ' </proc/"$pid"/cmdline 2>/dev/null | grep -q supervise.sh || return 1
  echo "$pid"
}

daemon_pid() {
  p=$(pidof teesim 2>/dev/null)
  [ -n "$p" ] || return 1
  set -- $p
  echo "$1"
}

# --- 数据目录 -----------------------------------------------------------------------------

seed_data() {
  rm -rf /data/misc/keystore/.teesim 2>/dev/null || true
  mkdir -p "$DATA" 2>/dev/null
  chmod 0700 "$DATA" 2>/dev/null
  chmod 0600 "$DATA/admin.token" 2>/dev/null
  if [ ! -f "$DATA/config.json" ]; then
    if cp "$MODDIR/config.default.json" "$DATA/config.json" 2>/dev/null; then
      chmod 0600 "$DATA/config.json" 2>/dev/null
      say "seeded $DATA/config.json"
    else
      warn "无法写入 $DATA/config.json（$DATA 不可达？）"
      return 1
    fi
  fi
  if [ ! -f "$DATA/keybox.xml" ] && [ -f /data/adb/tricky_store/keybox.xml ]; then
    if cp /data/adb/tricky_store/keybox.xml "$DATA/keybox.xml" 2>/dev/null; then
      chmod 0600 "$DATA/keybox.xml" 2>/dev/null
      say "adopted the keybox from TrickyStore"
    fi
  fi
  # WebUI 的 KeyAdmin 页要一个固定路径的 socket 客户端；写临时名再 rename，避免 ETXTBSY。
  for f in "$MODDIR"/*/teesim-uds; do
    [ -f "$f" ] || continue
    if cp "$f" "$DATA/teesim-uds.new" 2>/dev/null && chmod 0700 "$DATA/teesim-uds.new" 2>/dev/null; then
      mv -f "$DATA/teesim-uds.new" "$DATA/teesim-uds" 2>/dev/null || rm -f "$DATA/teesim-uds.new"
    else
      rm -f "$DATA/teesim-uds.new"
    fi
    break
  done
  return 0
}

warn_tricky_store() {
  if [ -d /data/adb/modules/tricky_store ] && [ ! -f /data/adb/modules/tricky_store/disable ]; then
    warn "TrickyStore 还开着，它挂在同一条 keystore 路径上；两者会互相覆盖"
    warn "先禁用 TrickyStore 并重启，再 arm 本模块"
  fi
}

restart_keystore() {
  for name in keystore2 keystore; do
    p=$(pidof "$name" 2>/dev/null)
    [ -n "$p" ] || continue
    set -- $p
    before=$1
    # 宿主自 2026-12-14 起提供 `prctl service restart <name>`：先试 setprop，被 init 拒绝时
    # 自己按 /proc 匹配 PID 发 TERM/KILL 并等新进程。它比本脚本的兜底更完整（会验证真的换了
    # 进程），所以优先用它；不可用时再走下面的 setprop + 等待 + KILL。
    if find_prctl && "$PRCTL" service restart "$name" >/dev/null 2>&1; then
      after=$(pidof "$name" 2>/dev/null)
      set -- $after
      if [ -n "${1:-}" ] && [ "$1" != "$before" ]; then
        say "restarted $name (pid $before -> $1)"
        return 0
      fi
    fi
    setprop ctl.restart "$name" 2>/dev/null
    i=0
    while [ "$i" -lt 30 ] && [ "$(pidof "$name" 2>/dev/null | cut -d' ' -f1)" = "$before" ]; do
      sleep 0.1 2>/dev/null || sleep 1
      i=$((i + 1))
    done
    if [ "$(pidof "$name" 2>/dev/null | cut -d' ' -f1)" = "$before" ]; then
      # 属性服务拒绝（例如 init 的属性检查不走 avc_denied 钩子）时，直接结束进程让 init 重拉。
      kill -KILL "$before" 2>/dev/null && say "killed $name (pid $before); init restarts it"
    else
      say "restarted $name"
    fi
    return 0
  done
  return 1
}

restore_props() {
  [ -f "$DATA/props.json" ] || return 0
  if "$MODDIR/daemon" "$MODDIR" restore-props </dev/null >/dev/null 2>&1; then
    say "system properties are back to this device's own"
  else
    warn "部分系统属性没还回去；重启会全部恢复"
  fi
}

# --- 动词 ---------------------------------------------------------------------------------

do_service() {
  seed_data || return 1
  if pid=$(daemon_pid); then
    say "daemon already running (pid $pid); nothing to do"
    return 0
  fi
  say "not running; PhaseRoot starts it at the service stage when autostart=true"
  say "to arm a running system: sh $MODDIR/stage.sh arm --secrets <SECRETS>"
  return 0
}

do_arm() {
  seed_data || return 1
  warn_tricky_store

  ks=$(keystore_pid)
  if [ -n "$ks" ]; then
    if has_interceptor "$ks"; then
      ino=$(interceptor_line "$ks" 2>/dev/null | cut -d' ' -f5)
      mine=$(own_lib_inode)
      if [ -n "$mine" ] && [ "$ino" = "$mine" ]; then
        say "keystore (pid $ks) already carries this build's interceptor"
      else
        say "keystore (pid $ks) carries another build's interceptor; the daemon restarts the"
        say "service to replace it (a transient keystore error is expected)"
      fi
    else
      say "keystore (pid $ks) carries no interceptor yet"
    fi
  else
    say "no keystore daemon is running; the daemon takes the next one that starts"
  fi

  if ! find_prctl; then
    warn "找不到 prctl，无法启动守护；把 $STATE_ROOT/bin/prctl 放回 PATH 后重试"
    return 1
  fi
  if [ -z "$SECRETS" ]; then
    say "缺少 --secrets，无法在这里启动（PhaseRoot 的模块进程需要会话凭据）："
    say "  $PRCTL mod run teesim --dir $MODULES_DIR --secrets <SECRETS>"
    return 0
  fi

  if prctl_mod run teesim; then
    say "daemon started"
  else
    warn "mod run 失败；看 $MODULES_DIR/teesim/run/stderr.log"
    return 1
  fi
  report_arm
}

# 25 秒：daemon 起、harvest、（必要时）重启 keystore 换掉旧拦截器、再注入，实测一轮要 12s 以上。
report_arm() {
  i=0
  while [ "$i" -lt 25 ]; do
    ks=$(keystore_pid)
    if [ -n "$ks" ] && has_interceptor "$ks"; then
      say "interceptor loaded into the keystore daemon (pid $ks)"
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  ks=$(keystore_pid)
  if [ -z "$ks" ]; then
    say "no keystore daemon yet; the daemon takes the next one that starts"
    return 0
  fi
  if has_interceptor "$ks"; then
    say "interceptor loaded into the keystore daemon (pid $ks)"
    return 0
  fi
  warn "25 秒内没看到拦截器进 keystore；看 $DATA/log 与 logcat -s TEESimulator"
  return 1
}

do_stop() {
  if find_prctl; then
    if out=$(prctl_mod stop teesim 2>&1); then
      case $out in
      *'"stopped":true'*) say "daemon stopped (host record)" ;;
      *) say "host has no daemon record (a directly started supervisor is not tracked)" ;;
      esac
    else
      # 宿主在"进程已退出但 /proc 读不到 starttime"时会报 not confirmed exited；
      # 这种情况下守护其实已经没了，交给下面的兜底再确认一次，不必吓人。
      case $out in
      *'not confirmed exited'*) : ;;
      *) warn "mod stop failed: $out" ;;
      esac
    fi
  elif pid=$(supervisor_pid); then
    kill -TERM "$pid" 2>/dev/null && say "supervisor stopped (pid $pid)"
  else
    say "no daemon was running"
  fi

  # 直接拉起的守护（stage.sh arm 的 fallback）宿主并不记账，prctl mod stop 看不到它；
  # 这里自己把 supervisor 与 daemon 都收掉，否则 keystore 重启后它立刻又注入回去。
  for _ in 1 2 3; do
    daemon_pid >/dev/null 2>&1 || break
    sup=$(supervisor_pid) && kill -TERM "$sup" 2>/dev/null
    sleep 1
  done
  if p=$(daemon_pid); then
    kill -TERM "$p" 2>/dev/null
    sleep 1
    p=$(daemon_pid) && kill -KILL "$p" 2>/dev/null
  fi
  daemon_pid >/dev/null 2>&1 && warn "守护仍在运行（pid $(daemon_pid)），注入可能马上回来" ||
    say "daemon stopped"

  restore_props

  ks=$(keystore_pid)
  if [ -n "$ks" ]; then
    if has_interceptor "$ks"; then
      say "keystore still carries the interceptor; only a restart drops it"
      restart_keystore
    else
      say "keystore carries no interceptor; nothing to drop"
    fi
  else
    say "no keystore daemon is running"
  fi
  return 0
}

# 一条命令撤干净并卸载。PhaseRoot 在 trusted_avc=true 时拒绝跑 uninstall.sh（钩子进程同样
# 拿 trusted_avc + 能力集，宿主侧要先做安全评审），所以这里自己把顺序做完：
# 撤防 → mod stop → mod remove →（可选）删数据目录。
# 注意：mod remove 会整树删掉模块目录，包括正在执行的这个脚本——inode 还开着，脚本能跑完，
# 但之后所有路径都必须用绝对路径。
do_uninstall() {
  do_stop

  if ! find_prctl; then
    warn "找不到 prctl；手工收尾：prctl mod stop teesim && prctl mod remove teesim"
    return 1
  fi

  prctl_mod stop teesim >/dev/null 2>&1
  if out=$(prctl_mod remove teesim 2>&1); then
    say "module removed ($out)"
  else
    warn "mod remove 失败：$out"
    warn "先确认没有在跑：prctl mod status teesim；再重试"
    return 1
  fi

  if [ -n "$PURGE" ]; then
    if rm -rf "$DATA" 2>/dev/null; then
      say "purged $DATA (config.json 与 keybox.xml 已删除)"
    else
      warn "无法删除 $DATA；请手工处理"
    fi
  else
    say "kept $DATA (config.json / keybox.xml / harvested.json)"
  fi
  return 0
}

do_status() {
  ks=$(keystore_pid)
  ks_state=absent
  ino=
  if [ -n "$ks" ]; then
    interceptor_line "$ks" >/dev/null 2>&1
    case $? in
    0)
      ks_state=intercepted
      ino=$(interceptor_line "$ks" 2>/dev/null | cut -d' ' -f5)
      ;;
    2) ks_state=unknown ;;
    *) ks_state=clean ;;
    esac
  fi
  sup=$(supervisor_pid) || sup=
  dmn=$(daemon_pid) || dmn=
  cfg=missing
  [ -s "$DATA/config.json" ] && cfg=ok
  keybox=missing
  [ -s "$DATA/keybox.xml" ] && keybox=ok
  mine=$(own_lib_inode) || mine=

  if [ -n "$JSON" ]; then
    printf '{"module":"teesim","supervisor":%s,"daemon":%s,"keystore":%s,"keystore_state":"%s","interceptor_inode":%s,"own_inode":%s,"config":"%s","keybox":"%s","data":"%s"}\n' \
      "${sup:-null}" "${dmn:-null}" "${ks:-null}" "$ks_state" "${ino:-null}" "${mine:-null}" "$cfg" "$keybox" "$DATA"
    return 0
  fi

  echo "module        teesim (PhaseRoot l0 daemon)"
  echo "supervisor    ${sup:-not running}"
  echo "daemon        ${dmn:-not running}"
  echo "keystore      ${ks:-not running} ($ks_state)"
  echo "interceptor   inode ${ino:-none} / build inode ${mine:-unknown}"
  echo "config        $cfg ($DATA/config.json)"
  echo "keybox        $keybox ($DATA/keybox.xml)"
  echo "data dir      $DATA"
  return 0
}

do_selftest() {
  fails=0
  ok() { echo "PASS  $*"; }
  bad() { echo "FAIL  $*"; fails=$((fails + 1)); }

  # 自检兼作首次装机检查：数据目录与 config.json 由这里补齐（幂等），
  # 否则"装完还没 arm 过"会被误报成配置缺失。
  seed_data >/dev/null 2>&1 || true

  [ -f "$MODDIR/module.prop" ] && ok "module.prop present" || bad "module.prop missing"
  grep -q '^id=teesim$' "$MODDIR/module.prop" 2>/dev/null && ok "manifest id=teesim" || bad "manifest id is not teesim"

  for f in daemon classes.dex supervise.sh stage.sh config.default.json \
    "$ABI/inject" "$ABI/libteesim_keymint.so" "$ABI/libteesim_keystore.so"; do
    if [ -e "$MODDIR/$f" ]; then ok "$f"; else bad "$f missing"; fi
  done

  if [ -e "$MODDIR/sepolicy.rule" ]; then
    bad "sepolicy.rule at module root blocks startup on PhaseRoot (move it under policy/)"
  else
    ok "no root sepolicy.rule (trusted_avc covers the module domain)"
  fi

  if [ -d "$DATA" ] && [ "$(stat -c %a "$DATA" 2>/dev/null)" = 700 ]; then
    ok "$DATA mode 0700"
  else
    bad "$DATA missing or not 0700"
  fi
  [ -s "$DATA/config.json" ] && ok "config.json present" || bad "config.json missing"
  [ -s "$DATA/keybox.xml" ] && ok "keybox.xml present" || warn "keybox.xml missing: the interceptor stays inert until one is placed"

  if find_prctl; then
    ok "prctl at $PRCTL"
    if "$PRCTL" mod capabilities --dir "$MODULES_DIR" 2>/dev/null | grep -q '"tee-attest"'; then
      ok "tee-attest capability resolvable"
    else
      bad "tee-attest not in the capability table"
    fi
  else
    bad "prctl not found"
  fi

  ks=$(keystore_pid)
  if [ -n "$ks" ]; then
    ok "keystore pid $ks"
    interceptor_line "$ks" >/dev/null 2>&1
    case $? in
    0) ok "keystore maps readable (interceptor present)" ;;
    2) bad "keystore maps unreadable here; injection cannot be confirmed" ;;
    *) ok "keystore maps readable (no interceptor)" ;;
    esac
  else
    warn "no keystore daemon running"
  fi

  if [ "$fails" -eq 0 ]; then
    echo "SELFTEST PASS"
    return 0
  fi
  echo "SELFTEST FAIL ($fails)"
  return 1
}

case $VERB in
service) do_service ;;
arm | late-load) do_arm ;;
stop | disarm) do_stop ;;
uninstall) do_uninstall ;;
status) do_status ;;
selftest) do_selftest ;;
restart-keystore) restart_keystore ;;
*)
  warn "未知动词: $VERB"
  warn "可用: service | arm | stop | uninstall | status | selftest | restart-keystore"
  exit 2
  ;;
esac
