# TEESimulator on PhaseRoot（teesim 模块）

把 [TEESimulator](https://github.com/JingMatrix/TEESimulator)（Magisk / KernelSU / APatch 模块）
移植到 PhaseRoot 的用户态模块运行时：**引擎不动，外壳重写**。

* 引擎：上游 `classes.dex`（Kotlin 控制守护）、`arm64-v8a/{inject,libteesim_keymint.so,
  libteesim_keystore.so,libteesim_logcat.so,teesim-uds}`、`webroot/` —— 构建期从固定版本
  的发布包取，不在本仓库里 vendor。
* 外壳：`module.prop`、`supervise.sh`（daemon 入口）、`stage.sh`（arm / stop / status /
  selftest）、`bin/` 两个垫片、`config.default.json` —— 全部按
  [`docs/MODULE_INTERFACE.md`](../../docs/MODULE_INTERFACE.md) 的 v2 接口重写。

**真机状态（2026-12-14，OnePlus OPD2413 / Android 15）**：`prctl mod run teesim` 直接拉起（`DAEMON_STARTED`）、`keystore2` 直接从模块目录映射 `libteesim_keymint.so`（无 `.teesim` 副本、无 `CAP_MAC_ADMIN`、零 AVC 拒绝）、配置下发与 KeyAttestation 证明链均已验证闭环；`boot.sh` 已修正为 `--dir "$D/modules" --state "$D"`。
细节与证据见仓库内 `module/teesim/NEEDS-AND-QUESTIONS.md` §2.1/§2.2 与 §5。

接口复核、剩余待定项、真机验收清单见仓库内 `module/teesim/NEEDS-AND-QUESTIONS.md`
（该文档不随模块安装，只留在仓库里）。

固定版本：TEESimulator v4.0 canary-77（commit `83f75fc`），发布包 sha256
`797eb316c6a7e1495e96756b3a8f979d1b1e06fcaf3c911c1ef144a0f7fc578f`。

## 目录

```
module/teesim/
├── module.prop             PhaseRoot 清单（v2：mode/stage/entry/caps/trusted_avc/provides）
├── supervise.sh            清单 entry：守护入口 + 单实例 + 数据目录/首配
├── stage.sh                操作面：service | arm | stop | status | selftest | restart-keystore
├── service.sh              boot-stage service 垫片（autostart=false 时才会被宿主调用）
├── late-load.sh            手工武装垫片
├── config.default.json     首次运行写入 /data/adb/teesim/config.json
├── bin/resetprop           上游 resetprop 调用 → prctl prop set
├── bin/setprop             平台 setprop 转发；ctl.restart 被拒时 KILL 让 init 重拉
├── policy/                 上游 sepolicy.rule 的逐条去向（不参与启动判定）
├── tools/fetch.sh          取固定版本上游包并校验 sha256
├── tools/assemble.sh       上游包 + 本适配层 → build/module/teesim
├── tools/preflight.sh      装配树静态检查（清单/入口/根文件/引擎件/执行位/符号链接）
├── tools/install.sh        设备侧 prctl mod install（可选 --arm）
└── build/                  构建产物（.gitignore）
```

## 构建

```sh
module/teesim/tools/fetch.sh      # 下载并校验固定版本上游模块包
module/teesim/tools/assemble.sh   # 装配到 module/teesim/build/module/teesim
```

`assemble.sh` 会做四件事：保留引擎件；删掉上游的根管理器外壳（`customize.sh`、
`sepolicy.rule`、`stage.sh`、`service.sh`、`supervise.sh`、`late-load.sh`、
`hotinstall.sh`、`uninstall.sh`、`update.json`）；覆盖本移植的清单与脚本；
默认只留 `arm64-v8a`（`KEEP_X86_64=1` 保留模拟器 ABI）。

## 安装

```sh
# 装配树 + 工具分开推：装配树会被整树拷进 <modules>/teesim，工具只用来跑安装
adb push module/teesim/build/module/teesim /data/local/tmp/teesim
adb push module/teesim/tools              /data/local/tmp/teesim-tools
adb shell su -c 'sh /data/local/tmp/teesim-tools/install.sh /data/local/tmp/teesim --arm --secrets <SECRETS>'
```

`install.sh` 先归一化文件模式（**`adb push` 不保留执行位**，实测脚本/二进制会落成 0666），
再跑 `preflight.sh` 做静态检查，然后 `prctl mod install`；`--arm` 会接着执行 `stage.sh arm`。
装配树里不含 `tools/`，所以工具要单独推。

或者手工三步（等价）：

```sh
prctl mod install /data/local/tmp/teesim --dir /data/adb/phaseroot/modules
prctl mod status  teesim --dir /data/adb/phaseroot/modules
prctl mod run     teesim --dir /data/adb/phaseroot/modules --secrets <SECRETS>
```

**不要加 `--l0-only`**：那条路径会拒绝 `trusted_avc=true`，而本模块的 SELinux 策略
正是靠它（见 `policy/README.md`）。

装了之后不需要重启：`arm` 会在运行中的系统上拉起守护、注入当前 keystore。重启也等价
——清单是 `mode=daemon` / `stage=service` / `autostart=true`，宿主在 `service` 阶段
直接 exec `supervise.sh`。

## 首次配置

```sh
# 1) keybox（私钥材料，模块不附带）
adb push keybox.xml /data/adb/teesim/keybox.xml && adb shell su -c 'chmod 600 /data/adb/teesim/keybox.xml'

# 2) 目标应用列表
adb shell su -c 'cat /data/adb/teesim/config.json'   # 首次运行已从 config.default.json 生成
```

没有 keybox 时拦截器是惰性的（no-op），不会破坏系统。改完 `config.json` 不需要重启：
上游 daemon 用 `FileObserver` 盯这个目录，改动会触发重新解析与推送。

## 日常操作

```sh
M=/data/adb/phaseroot/modules/teesim

sh $M/stage.sh status            # 守护/keystore/拦截器 inode/配置是否就位
sh $M/stage.sh status --json     # 同上，机器可读
sh $M/stage.sh selftest          # 装机自检（缺件、根文件、配置、keystore 可见性、能力表）
sh $M/stage.sh arm              # 没给 --secrets 时自动用 $STATE_ROOT/secrets（PhaseRoot 默认凭据位）
sh $M/stage.sh stop              # 停守护 + 还系统属性 + 必要时重启 keystore
sh $M/stage.sh restart-keystore  # 只丢掉已注入的拦截器
sh $M/stage.sh uninstall         # 一条命令撤防 + 卸载（--purge 连数据目录一起删）
prctl mod logs teesim            # 宿主侧 stdout/stderr
```

## 上游机制 → PhaseRoot 机制

| 上游（Magisk / KernelSU / APatch） | PhaseRoot 上的做法 |
| --- | --- |
| `customize.sh` 安装期播种配置、禁用 TrickyStore、按 ABI 裁剪 | 播种挪到 `supervise.sh` / `stage.sh seed_data`；ABI 裁剪在 `assemble.sh`；TrickyStore 只告警不代改别人的模块 |
| `stage.sh` 自建 respawn 循环 + `setsid` + 符号链接锁 | 宿主 `mod run` / `boot-stage` 记账（`run/pid` + `starttime`）并保证同 boot 同阶段至多一次；`supervise.sh` 只负责拉起与随宿主 stop 一起退出 |
| `sepolicy.rule` 由管理器并入运行策略 | 清单 `trusted_avc=true`：内核 `avc_denied` 钩子对模块 cred 放行，域不变；根目录**不放** `sepolicy.rule`（会被推断成 `requires=selinux-domain` 并卡住启动） |
| `ksud late-load` / `hotinstall.sh` / `uninstall.sh` | `stage.sh arm` / `stage.sh stop` / `stage.sh uninstall`（撤防+卸载一条命令）；PhaseRoot 在 `trusted_avc=true` 时拒绝 `uninstall.sh`，所以不提供那个文件 |
| `resetprop -n` / `resetprop --delete`（Magisk 专有） | `bin/resetprop` → `prctl prop set` / `prctl prop unset` |
| `setprop ctl.restart keystore2` | 先原样转发；被 init 拒绝时 `bin/setprop` 走 `prctl service restart`（宿主发信号并等新进程），最后才 KILL 兜底 |
| WebUI 通过 `window.ksu.exec` 拿 root | 已适配：Manager 把 `webroot/` 挂到 `https://mui.kernelsu.org/` 虚拟源并注入 `window.ksu`（`exec/toast/fullScreen/moduleInfo`），`webroot/js/bridge/ksu.js` 原样可用 |
| 模块进程的执行域 | 继承**调用者**的域（清单不写 `secontext`）。`boot.sh` 与 PhaseRoot 的 su 通道都是 `u:r:shell:s0`，框架服务可达；从应用进程里直接 exec `prctl` 会继承应用域，`package`/`keystore` 的服务检查会拒 |

## keystore 侧跨域放行（`avc_allow`）

上游靠 `sepolicy.rule` 里 `allow keystore adb_data_file file *` 让 keystore 能接收并映射模块目录里的 `.so`。PhaseRoot 宿主现已内置 `avc_allow` 能力（不修改内核 `policydb`）：

- 清单声明 `avc_allow=u:r:keystore:s0->u:object_r:adb_data_file:s0`，由 `prctl mod run` / `boot-stage` / `enable` / `disable` / `sync-avc` 同步至 `/data/adb/phaseroot/avc.allow` 并通过 `StubIoctl::ReloadAvcRules`（`0x4B0D`）热重载到内核 `avc_denied` 钩子。
- `keystore2` 可直接从 `$MODDIR/arm64-v8a/libteesim_keymint.so` 接收 fd 并 `mmap(PROT_EXEC)`，不再需要 `/data/misc/keystore/.teesim` 副本或 `CAP_MAC_ADMIN`。

## 能力位（`caps=0x2800E6`）

PhaseRoot 的 `RegisterModProc` 把清单里的掩码**直接写进** permitted/effective/
inheritable/ambient/bset，所以这里列的是"引擎实际要用的"，不是默认值：

| 位 | 值 | 用途 |
| --- | --- | --- |
| `CAP_DAC_OVERRIDE` | `0x2` | 读写 `/data/misc/keystore`（keystore:keystore 0700）与 `/data/adb/teesim` |
| `CAP_DAC_READ_SEARCH` | `0x4` | 目录穿越（`/proc/<pid>/maps`、keystore 数据目录） |
| `CAP_KILL` | `0x20` | 重启 keystore、停子进程 |
| `CAP_SETGID` / `CAP_SETUID` | `0x40` / `0x80` | `runAsOwner` 用 `seteuid` 以 key owner 身份访问 keystore2 |
| `CAP_SYS_PTRACE` | `0x80000` | `inject` 的 `PTRACE_ATTACH` |
| `CAP_SYS_ADMIN` | `0x200000` | `app_process`/binder 与 `prctl prop` 子进程；真机若确认不需要可去掉 |

## 已知差距

1. **keystore 侧策略**：`inject` 主路径用 `SCM_RIGHTS` 传 fd，不需要 keystore 有
   `/data/adb` 的读权限；但 10/11 的 staging 兜底（`/data/local/tmp` dlopen）在 PhaseRoot 上
   可能被拒。详见 `policy/README.md`。12+ 无影响。
2. **自更新**：上游 WebUI 的更新器走 `ksud module install` / `modules_update`，PhaseRoot
   没有这条路径；升级请重新 `fetch.sh` + `assemble.sh` + `prctl mod install`。
3. **模块内部日志**：daemon 自己写 `/data/adb/teesim/log`，`prctl mod logs teesim` 只看
   `run/stdout.log`；看 daemon 内部日志用 WebUI 的 Logs 页或 `logcat -s TEESimulator`。
4. **卸载钩子**：PhaseRoot 在 `trusted_avc=true` 时拒绝跑 `uninstall.sh`，所以本模块不带
   它；卸载顺序固定为 `stage.sh stop` → `prctl mod stop` → `prctl mod remove`。

> 已解决的旧差距（2026-12-14 接口补齐）：WebUI 桥、`resetprop --delete` →
> `prctl prop unset`、`ctl.restart` → `prctl service restart`。逐条确认见
> [NEEDS-AND-QUESTIONS.md](NEEDS-AND-QUESTIONS.md)。

## 卸载 / 回滚

```sh
M=/data/adb/phaseroot/modules/teesim
sh $M/stage.sh uninstall            # 撤防（停守护/还属性/丢掉 keystore 拦截器）→ mod stop → mod remove
sh $M/stage.sh uninstall --purge    # 同上，并把 /data/adb/teesim 一起删（配置与 keybox 一并清空）
```

分步做等价（怕脚本删到一半被打断时用）：

```sh
sh $M/stage.sh stop
prctl mod stop   teesim --dir /data/adb/phaseroot/modules
prctl mod remove teesim --dir /data/adb/phaseroot/modules
```

> PhaseRoot 在 `trusted_avc=true` 时拒绝执行 `uninstall.sh`（钩子进程同样拿 trusted_avc +
> 能力集，宿主侧还没做那次安全评审），所以本模块不带那个文件，用 `stage.sh uninstall` 走同样
> 的顺序。

回滚到上一个构建：把旧装配树重新 `prctl mod install`（模块目录会被整树替换），再
`stage.sh stop` + `arm` 让新 keystore 进程加载新库。keystore 进程里已映射的旧拦截器
只能靠重启服务或重启设备清掉。

## 许可

本目录（清单、脚本、工具、文档）为 PhaseRoot 移植层，GPL-2.0-only。
构建期取回的上游引擎（`classes.dex`、`arm64-v8a/*`、`webroot/`）来自 TEESimulator，
GPL-3.0-or-later，版权归 JingMatrix 及贡献者；两者是**分别分发、运行时组合**的关系，
不在同一份源码树里混编。
