# 使用手册

> 一句话定位：这是 `prctl` / `pr-su` / `pr-sve` / `pr-daemon` 的设备侧操作手册，覆盖凭据、守护、策略、主体表、视图仿真层、模块、启动阶段与排障。

命令里的 `<SECRETS>` 指 `PatchConfig` 文件（512 B，由 `prctl keygen` 或镜像构建生成），`<STATE>` 指状态目录（默认 `/data/adb/phaseroot`）。示例中的 uid、包名、路径都要换成设备上的真实值。

## 1. 凭据的三种给法

| 给法 | 参数 | 适用 |
| --- | --- | --- |
| 文件 | `--secrets <SECRETS>` | 脚本、调试、root 会话 |
| 标准输入 | `--key64-stdin`（32 字节 hex） | Manager 调用，密钥不进 argv |
| 外层提权 | `prctl exec --secrets <SECRETS> -- <cmd>` | 需要 root 才能读文件时 |

两个坑：

1. `prctl exec --secrets S -- prctl mod run ...` **还不够**——内层 `prctl` 自己要开会话，必须再带一次 `--secrets`：

   ```sh
   prctl exec --secrets <SECRETS> -- prctl mod run <id> --dir <STATE>/modules --secrets <SECRETS>
   ```

2. `daemon start` 只把 `--secrets` 转发给守护用于 ADMIN 鉴权。少了它，守护的 ADMIN 写入保持禁用（fail closed），`prctl policy` 会退化成直写文件。

## 2. 命令总表

| 子命令 | 形态 |
| --- | --- |
| `key` | `init` \| `pub` \| `fingerprint` \| `seal` \| `open` \| `sign` \| `verify` |
| `keygen` | `--out <path>` |
| `auth` | `classify` \| `request` |
| `daemon` | `start` \| `stop` \| `status` \| `seal` |
| `policy` | `list` \| `allow` \| `deny` \| `revoke` \| `check` \| `flush` |
| `sve` | `install` \| `status` \| `verify` \| `tables` \| `feed` \| `clean` \| `reconcile` |
| `tree` | `deny` \| `allow` `--uid N` |
| `privacy` | `apply` \| `revert` \| `status` `--uid N` \| `reconcile` |
| `mod` | `list` \| `install` \| `remove` \| `run` \| `stop` \| `status` \| `logs` \| `enable` \| `disable` \| `boot-stage` \| `selftest` \| `inspect` \| `foreign-list` \| `runtime-version` \| `sync-avc` \| `capabilities` \| `registry` \| `stage-webroot` |
| `boot` | `install-hooks` \| `status` |
| `exec` / `su` | `--secrets P -- <cmd...>` |
| `verify` | `--secrets P [--mod-proc] [--expect <hex>]` |
| `bridge` | `serve --secrets P [--host H] [--port P] [--token-hex HEX]` |
| `prop` | `set <name> <value>` \| `unset <name>` \| `apply [--file <path>]` \| `harden [--persist]` \| `status` \| `disable` |
| `service` | `restart <name>`（先 `setprop ctl.restart`，被 init 拒绝时按 `/proc` 匹配 PID 发信号等重拉） |
| `entry` | `install --secrets P [--entry PATH]` |
| `migrate` | `scan` \| `clean --yes` \| `keep` `[--root DIR]` |
| `doctor` | 无参数 |

## 3. 密钥与口令

```sh
# 设备盐（32 字节，0600）
prctl key init --salt-out <STATE>/keys/salt.bin

# 口令走 stdin，不进 argv；输出公钥与指纹
printf '你的口令\n' | prctl key pub --salt <STATE>/keys/salt.bin

# 从公钥算指纹（用于和守护侧比对）
prctl key fingerprint --pub <PUB_HEX>

# 公钥封装 / 解封（AAD 可选）
prctl key seal --pub <PUB_HEX> --in plain.bin --out sealed.bin --aad ctx
printf '你的口令\n' | prctl key open --in sealed.bin --out plain.out --salt <STATE>/keys/salt.bin --aad ctx

# 签名 / 验签
printf '你的口令\n' | prctl key sign --in msg.bin --out sig.bin --salt <STATE>/keys/salt.bin
prctl key verify --pub <PUB_HEX> --in msg.bin --sig sig.bin

# 直接生成 512 B 凭据文件（0600），内容已派生好 entry_id/fast_fail_key/verify_key
prctl keygen --out <SECRETS>
```

派生参数固定为 Argon2id（19 MiB / t=3 / p=1）+ 32 字节盐。盐长度不是 32 字节会报 `设备盐长度不符`。

## 4. 守护

```sh
# 前台给口令：先写临时文件，守护读完立即删除
printf '你的口令\n' > <STATE>/pass.tmp && chmod 600 <STATE>/pass.tmp
prctl daemon start --salt <STATE>/keys/salt.bin --pass-file <STATE>/pass.tmp \
                   --secrets <SECRETS> --socket <STATE>/run/core.sock

# 或者先把口令封装成密文，启动时解封后经 stdin 交给守护
prctl daemon seal --pass-file <STATE>/pass.tmp --out <STATE>/pass.sealed --secrets <SECRETS>
prctl daemon start --salt <STATE>/keys/salt.bin --sealed <STATE>/pass.sealed \
                   --secrets <SECRETS> --socket <STATE>/run/core.sock

prctl daemon status --socket <STATE>/run/core.sock
prctl daemon stop   --socket <STATE>/run/core.sock
```

资源归属（每个 socket 一套，互不干扰）：

| 资源 | 位置 |
| --- | --- |
| 单实例锁 | `<socket>.lock`（flock，崩溃自动释放） |
| pid 记录 | `<socket>.pid`（缺失即视为未运行，不做 comm 扫描兜底） |
| 公钥落点 | 默认 socket 用 `<STATE>/keys/pub.hex`，其它 socket 用 `<socket>.pub` |
| 启动日志 | `<socket>.log` |

`status` 里 `present:true` 但 `pid:null` 表示 socket 文件残留、进程已死。守护会自己 `setsid` 并移出启动者的 cgroup，所以启动它的 su 会话结束不会带走它。

## 5. 策略

```sh
prctl policy list   --secrets <SECRETS>
prctl policy allow  --uid 10315 --pkg com.example.app --secrets <SECRETS>
prctl policy deny   --uid 10315 --pkg com.example.app --secrets <SECRETS>   # 保留规则、allowed=false
prctl policy revoke --uid 10315 --pkg com.example.app --secrets <SECRETS>   # 同上（撤销）
prctl policy check  --uid 10315 --pkg com.example.app                       # rc=0 允许，rc=1 拒绝
prctl policy flush  --secrets <SECRETS>                                     # 先撤运行期，再清持久层
```

要点：

- `allow` 之前会用包管理器校验 uid 与签名证书集；查询失败、uid 不匹配、无签名（且未显式 `--system`）一律拒绝写入。
- `--system` 只接受内置平台主体登记表（`com.android.shell`/`com.android.settings`/`com.android.bluetooth`）；夹具需 `PHASEROOT_ALLOW_TEST_SUBJECTS=1`。
- `--user` 不能省略成 0 来"兜底"：工作资料应用与应用主体 uid 不同，写错就是把授权给了别的用户。
- `policy` 会真的下发内核（`0x4B08`）。`uid 0` 永远不允许。
- 守护 socket 可达时优先走 ADMIN 通道（`ADMIN <txn> <SET|DEL> ... mac=<hex>`），回执形如 `OK <uid> gen=<n> txn=<id>`；不可达才回退直写 `policy.json`。
- `flush` 先逐 uid 下发撤销并收集回执，全部成功后才清空策略文件；部分失败时保留批次意图并保持文件不变。

## 6. 主体表与视图仿真层

三张主体表：`allow.uids`（su 允许）、`view.uids`（视图仿真）、`tree.deny`（管理树拒绝）。每张表都由「磁盘半 + 内核半」两阶段提交写入，输出统一为：

```json
{"uid":10319,"view":true,"gen":52,"disk":"committed","runtime":"confirmed"}
```

`disk` ∈ `committed`/`conservative`；`runtime` ∈ `confirmed`/`unverified`。出现 `Unconfirmed` 时记录留在 `<STATE>/subject.txn`，确认前只允许朝保守方向（不在 allow/view 表里、在 tree deny 表里）移动。

```sh
# 管理树可见性（与 su 授权解耦：shell 能 su 不代表每个进程都该看到模块列表）
prctl tree deny  --uid 2000 --secrets <SECRETS> --state <STATE>
prctl tree allow --uid 2000 --secrets <SECRETS> --state <STATE>

# 视图主体
prctl sve feed  --uid 10319 --secrets <SECRETS> --state <STATE>
prctl sve clean --uid 10319 --secrets <SECRETS> --state <STATE>

# 对账：不带方向时按记录的意图重放；带 --on/--off 由操作者指定落点
prctl sve reconcile --uid 10319 --secrets <SECRETS> --state <STATE>
prctl sve reconcile --uid 10319 --off --secrets <SECRETS> --state <STATE>

# 只读查看三张表、代次、未闭合记录与最后一条回执
prctl sve tables --state <STATE>
```

`sve tables` 每行一个 JSON：

```json
{"table":"allow","gen":52,"subjects":[2000,10315],"unresolved":[],"last_receipt":{"gen":52,"uid":10315,"on":true,"disk":"committed","runtime":"confirmed","at":1765000000}}
```

## 7. 仿真入口：install / status / verify

```sh
# 1) 发布视图 + 安装仿真入口（顺序由实现保证：先视图，后入口与 shim）
prctl sve install --bin /data/local/tmp/new-pr-sve \
                  --entry-path /data/local/tmp/.pr_sve \
                  --root-tree /data/local/tmp/.pr_sve_view \
                  --view-src <STATE>/view.d \
                  --state <STATE>

# 2) 设备侧只读概览
prctl sve status --state <STATE>

# 3) 端到端自检（从受限侧发探针，不是只看文件）
prctl sve verify --state <STATE> --declare-unprobed 2000
```

`sve install` 的可选参数：`--shim-dir DIR`（默认 `/data/local/tmp/.pr_sve_shim`）、`--no-shim`、`--root-tree`、`--view-src`（默认 `<STATE>/view.d`）、`--state`。

视图内容由声明决定：`<STATE>/view.d/fixtures.list` 每行 `相对路径 TAB sha256 TAB 字节数`。有清单但不可读/不合法 → 拒绝发布；**没有清单 → 只发布内置合成骨架**（不复制操作者目录）。未声明的对象、符号链接、超限文件都会让整次发布失败。

两道硬护栏：**视图源不能位于状态目录内**（否则等于把 `secrets` 之类公开给视图主体），**清单不能声明凭据类文件**（`secrets`、`pass.*`、`*.key`、`*.pem`、`*.jks`）——两者都是硬错误，不是可选项。

`sve verify` 的判定是四态，不是两态：

| 判定 | 含义 |
| --- | --- |
| `PASS` | 观测到且正确 |
| `FAIL` | 观测到且错误 |
| `SKIP` | 不适用，且写清原因（`--declare-unprobed` 或 `policy.json` 里没有该 uid 的包名） |
| `ERROR` | 检查跑不起来（工具缺失、探针被拒、输入不可读）——**不是通过** |

汇总行形如：

```json
{"checks":5,"passed":3,"failed":0,"skipped":1,"error":1,"required_failed":1,
 "release_ready":false,"positive_measured":true,"negative_measured":false,"unprobed":[2000]}
```

`release_ready` 要求：必测项全部 PASS、**且**有一个真实应用（uid ≥ 10000、会话内实测 uid 与名单一致）走通正例、**且**有一个真实应用的拒绝是在预先核对过的对象上测出来的。`--declare-unprobed` 只能把某个主体降级为 SKIP，不能替代正例或负例。

**只能声明"探不到的"主体**：`policy.json` 里有包名的 uid（应用可以用 `run-as` 进入）被声明为 unprobed 会直接判 **FAIL（required）**——否则这个开关就成了"跳过不想测的应用"的后门。合法用法基本只有平台主体（如 shell 2000，没有包名）。

## 8. 模块

```sh
prctl mod runtime-version
prctl mod list   --dir <STATE>/modules
prctl mod inspect <dir>                        # 只读解析 module.prop
prctl mod install <dir> --dir <STATE>/modules --l0-only --secrets <SECRETS>
prctl mod enable  <id> --dir <STATE>/modules
prctl mod disable <id> --dir <STATE>/modules
prctl mod run    <id> --dir <STATE>/modules --json --secrets <SECRETS>
prctl mod stop   <id> --dir <STATE>/modules
prctl mod status <id> --dir <STATE>/modules
prctl mod logs   <id> --dir <STATE>/modules
prctl mod selftest <id> --dir <STATE>/modules
prctl mod foreign-list                         # 只列出 /data/adb/modules，不安装不运行
```

模块目录是 `<STATE>/modules/<id>/`，元数据 `module.prop`（≤64 KiB、UTF-8）。入口优先用清单里的 `entry=`，否则依次找 `service.sh`/`post-fs-data.sh`/`run.sh`。清单里声明 `requires=zygisk-loader` 这类未支持依赖时，模块可以安装但 `unavailable=true`、`run` 直接拒绝。

## 9. 启动阶段

```sh
# 生成 /data/adb/phaseroot/boot.sh（0700）与派生表；没有凭据文件时脚本直接 exit 0
# 脚本先对真实入口(/data/local/tmp/.pr_su)与仿真入口(.pr_sve)各跑一次 entry repair 自愈执行位，
# 再启动守护（daemon start 后用 daemon status 校验，最多重试 3 次），最后依次跑三个阶段
prctl boot install-hooks --secrets <SECRETS>
prctl boot status

# 单个阶段（boot.sh 会依次跑这三个）
prctl mod boot-stage post-fs-data --dir <STATE>/modules --secrets <SECRETS>
prctl mod boot-stage service      --dir <STATE>/modules --secrets <SECRETS>
prctl mod boot-stage boot-completed --dir <STATE>/modules --secrets <SECRETS>
```

输出（Manager 依赖这些键，少一个就会被读成 0）：

```json
{"stage":"service",
 "policy":{"read":"ok","total":3,"applied":2,"rejected":0,"failed":0,
           "revoked":0,"revoke_failed":0,"aborted":false,"ledger":"ok",
           "shadow_saved":true,"input":"known_good"},
 "modules":{"total":2,"ok":2,"failed":0},"modules_read":"ok","props":"ok",
 "status":"ok"}
```

`status` ∈ `ok`/`empty`/`recovering`/`failed`；`input` ∈ `known_good`/`known_empty`/`unknown`。`recovering` 表示本次只兑现撤销、允许重放等下次核验（命令返回非 0）。三份账本（pending/journal/shadow）任一不可读、派生表发布失败、闸门写入失败、属性校正失败、会话还原失败，都会让 `status` 落到 `failed`。

顺序上的硬要求：进入阶段时先把 `replay.block` 置起（`boot_updating`），再做无表头表迁移与"未闭合 view/tree 记录按保守侧重写"，然后才发布 `allow.uids`；发布成功才清除闸门。原因是下发本身可能触发内核懒重放，而懒重放读的正是这些文件——先发布后下发，才不会让上一轮的表在本次开机里再复活一次。

`boot-completed` 阶段还做**身份复核**：包管理器此时已就绪，对每条 `allowed` 的应用规则重新校验 uid、签名证书集与 token；重装、换签名、共享 uid、无记录签名一律撤销本次运行期授权并写入 `pending-runtime`（下次开机也不再授予）。日志形如 `boot-stage: 身份复核撤销 N 项、撤销失败 M 项`。这一步是"应用重装后不继承旧授权"的唯一自动关口。

## 10. 其它命令

```sh
prctl exec --secrets <SECRETS> -- id            # 开会话、提权、执行、还原
prctl su   --secrets <SECRETS> -- id            # 同上，默认 /system/bin/sh
prctl verify --secrets <SECRETS> --mod-proc     # 协议/能力/SELinux 适配自检
prctl doctor                                    # 只读：入口、公钥、守护、策略四段（含 version）
prctl version                                   # 打印 {"name":"prctl","version":"…","arch":"…","os":"…"}
prctl prop set ro.debuggable 0                  # 只改 prop_info，不动 trie/area
prctl prop unset remote_provisioning.tee.rkp_only  # 置空内联值，读回空串（resetprop --delete 等价）
prctl prop apply --file <STATE>/boot-props.conf # 批量 name=value
prctl service restart keystore2                 # 被 init 拒绝时降级为信号 + 等新 PID
prctl entry install --secrets <SECRETS> --entry <PATH>/pr-su
prctl entry repair --entry /data/local/tmp/.pr_su   # 入口没有执行位时改回 0755（无需 secrets；boot.sh 每次开机先跑它）
prctl bridge serve --secrets <SECRETS> --host 127.0.0.1 --port 47821 --token-hex <HEX>
prctl auth classify --uid 10315 --pkg com.example.app   # 离线：ordinary/allow/deny
prctl auth request --socket <STATE>/run/core.sock --pub <PUB_HEX> -- <argv...>
```

`doctor` 输出的 `version` 字段是当前二进制的 crate 版本（判断设备上装的是哪一版 CLI 用）。`{"ok":true,...}` 的含义是：入口在**且可执行**（没有任何 x 位的文件连 root 都不能执行）、入口内嵌公钥与守护公钥指纹一致、守护在跑、策略可解析。它不证明授权正确。

## 10.1 行为约定（本轮收紧）

| 约定 | 说明 |
| --- | --- |
| 退出码 | `prctl exec`/`su` 透传子进程退出码（信号终止映射为 `128+sig`），不再一律压成 1 |
| `--caps` | 给了就必须解析成功且不超上限；解析失败直接报错，不会静默变成全能力 |
| `--secrets` | 给了就必须能加载；凭据文件坏/缺失时**不会**降级为无权限路径执行（没给才是无权限路径） |
| 主体表坏行 | 空行与 `#` 注释之外的每一行都必须是十进制 UID，否则报 `文件:行` 并拒绝该次操作（`tree.deny` 丢一行等于放行） |
| 私有文件 | 密钥、盐、sealed 口令、daemon.conf 一律以 0600 创建（不再先 0644 再 chmod） |
| `daemon stop` | 没观察到进程退出就报错并保留 pid 记录，不再打印 `stopped` |
| `boot status` | 策略/模块读失败显示为 `corrupt`/`unreadable`，不折叠成 0 条 |
| `sve verify/status` | 接受 `--entry-path`/`--root-tree`/`--state`，与 `sve install` 用同一套路径解析 |

## 10.2 隐私隔离（框架通道）

内核载荷已经隔离了文件与进程维度（见 [SVE.md](SVE.md)）：`tree deny` 里的应用 uid 看不到 `/data/adb`，也看不到别人的 `/proc`。

**框架通道**（截屏、无障碍节点树、剪贴板）不在 VFS 上，由本子命令在 root 通道关闭：

```sh
prctl privacy status --uid 10319 --state /data/adb/phaseroot   # 只读：当前 ops 与设置项
prctl privacy apply  --uid 10319 --state /data/adb/phaseroot   # 关闭并逐项读回验证
prctl privacy revert --uid 10319 --state /data/adb/phaseroot   # 按快照精确还原
prctl privacy reconcile --state /data/adb/phaseroot           # 开机重放：逐个主体对账并修复漂移
```

- 关闭的 op：`PROJECT_MEDIA`（MediaProjection 截屏/录屏）、`READ_CLIPBOARD`（剪贴板）。
- 清理的设置项：`enabled_accessibility_services`、`enabled_notification_listeners` 中属于该 uid 的包。
- **先快照再改**：快照写到 `<state>/privacy/<uid>.state`；`apply` 幂等（已有快照不覆盖），`revert` 按快照逐项还原并在成功后删除快照。
- **每步读回**：`appops get` 的两种输出形态（`Default mode: X` 与 `OP: X`）都识别；任何一项读回不符即计入 `unconfirmed`，不当作成功。
- 真机实测（2026-12-11，uid 10319）：`apply` → `PROJECT_MEDIA=deny`、`READ_CLIPBOARD=deny`、两项设置已清空，`unconfirmed=0`；`revert` → 精确回到 `ignore` / `allow`，快照文件已删除。

## 10.3 首次连接：从 KernelSU / Magisk / APatch 迁移

用户大多是从别的 root 管理器转过来的。它们的私有树（`ksu`/`ksud`/`ap`/`magisk`/`magisk.db`）和共享目录（`modules`、`post-fs-data.d`、`service.d`）都落在 `/data/adb` 下，**和我们的布局不一致**。两套同时存在会让模块被两个管理器各跑一遍，也让「到底谁授了权」查不清。

```sh
prctl migrate scan                 # 只读：列出上一个管理器留下的东西
prctl migrate clean --yes          # 删除 scan 报出来的那些路径
prctl migrate keep                 # 看过但决定保留：记下答过，不再重复问
```

- `scan` 输出一行 JSON：`{"root":…,"self_present":…,"asked_before":…,"detections":[{name,path,owner,kind,bytes,entries,shared}]}`。
- `clean` **缺少 `--yes` 直接报错退出**：删文件这件事必须是人回答过的。同上输出 `removed`/`refused`/`failed` 三个数组，没删成的逐条给原因。
- **安全边界**（`migrate::removable`，纯函数、有单测）：只动 `--root` 之内的条目、**永不动我们自己的 `phaseroot/`**、**不跟随符号链接**。
- `shared:true` 的目录（`modules` 等）是多个管理器共用的：删掉会连上一个管理器装的模块一起消失，所以 UI 会单独提示数量。
- 答过的标记：`<root>/phaseroot/migrate.state`，记录 `cleaned` 或 `kept`；管理器的弹窗只在标记不存在时出现。


> **先看清这条再点清理**：如果被清理的就是**当前正在给你 root 的那个管理器**（比如机器跑着 KernelSU 时清 `ksu`/`ksud`），清理会连当前的 root 通道一起删掉，**清完当场就没有 root 了**——`su` 会直接 `inaccessible or not found`。正确顺序是：先 `migrate scan` 看清楚 → 存档（例如 `tar -cf /data/local/tmp/ksu-backup.tar ksu ksud modules modules_update service.d`）→ `migrate clean --yes` → 立刻刷回原厂 boot 或刷我们的镜像，再重启。实测（2026-12-12）：清理 KernelSU 后 `su` 立刻失效，刷回 `boot-base.img` 后系统正常启动、`su` 不存在、shell 域回到 `u:r:shell:s0`。
**Manager 侧**：首次连接成功（`status` 成功）后自动 `migrate scan`；有残留且 `asked_before=false` 时弹窗列出每一项（名称、所属管理器、条目数、体积），给「清理并继续」和「保留，先不处理」两个出口；只有 `onClean` 才会调用 `migrate clean --yes`。实现在 `MigrationDialog.kt` + `HomeViewModel.checkMigrationOnce()`。
## 11. 故障排查

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| `su` 返回 127 / `inaccessible or not found` | 该 uid 不在允许表；或守护没跑 | `prctl policy check --uid U --pkg P`；`prctl daemon status` |
| `doctor` 报 `pubkey_mismatch` | 入口与守护用的口令/盐不一致 | 用同一口令重启守护，或重装入口 |
| `doctor` 报 `policy_corrupt` | `policy.json` 解析失败 | 修文件或 `prctl policy flush` 后重建 |
| `doctor` 报 `entry_not_executable` | 入口没有任何执行位（如被误 chmod 成 0600），`su` 对**所有人**（含 root）都会失败 | `chmod 0755 /data/local/tmp/.pr_su`，或重跑 `prctl sve install` |
| `policy` 报 `Permission denied` | 没提权 | 加 `--secrets`（会自动开会话） |
| `mod run` 报缺凭据 | 少了内层 `--secrets` | 见 §1 |
| 守护起不来 | 已有实例占着 socket | `daemon stop` 后重启；看 `<socket>.log` |
| `sve verify` 出现 ERROR | 探针跑不起来（run-as 被拒、包不可调试、标签不可读） | 换可探针主体；**只有没有包名的平台主体**才能用 `--declare-unprobed` 声明，有包名的会被判 FAIL。ERROR 不能当通过 |
| `sve verify` 报 "有包名…不得用 --declare-unprobed 跳过" | 想把一个可 run-as 的应用声明为不测 | 这是防作弊护栏：该主体必须实测，不能跳过 |
| `sve install` 报"视图源位于状态目录内" / "受保护文件不得公开" | `--view-src` 指到了 `/data/adb/phaseroot`，或 `fixtures.list` 声明了 `secrets`/`*.key` 之类 | 把视图源换到独立目录、从清单里删掉凭据类文件 |
| `bridge serve` 报 `loopback IP required` | `--host` 给了非回环地址 | 只能监听 `127.0.0.1` 或 `::1` |
| `boot` 阶段守护没起来 | 三次重试都失败 | 看 `/data/adb/phaseroot/boot-ran.log` 与 `<socket>.log`；常见是 `pass.sealed`/`salt.bin` 缺失 |
| `sve verify` 出现 `release_ready:false` | 缺少真实应用正例或实测负例 | 加一个可探针的应用主体，并在 `tree.deny` 里放一个可测主体 |
| `sve install` 报"未声明对象" | `view.d` 里有 `fixtures.list` 没列的文件 | 要么声明，要么移出该目录 |
| `policy` 写入报 `Unconfirmed` | 内核半未确认 | `prctl sve tables` 看 `unresolved`，按保守方向 reconcile 后重试 |
| `boot-stage` 返回 `recovering` | 有未闭合提交，本次只撤销 | 清理账本后重跑；不要把它当成功 |

## 11.9 QEMU 载荷验收（无设备）

没有真机时，可以用 QEMU `-machine virt` 直接启动**打过补丁的内核 Image**，用静态 `/init`（[tools/pr_smoke_init.rs](../tools/pr_smoke_init.rs)）跑完整链路：握手 → miss/拒绝 → nonce 单次使用 → 会话授予 → ioctl 分派（含未知命令 `-ENOTTY`）→ fork/exec 后的 cred → 泄漏循环 → **su 提升并还原（2000→0→2000）** → 撤销。

```sh
tools/qemu-smoke.sh out/f6-stub/boot-vNN.img out/f6-stub/secrets.bin
# 通过时最后几行包含：
#   SU_ELEVATE_REVERT_100_OK (2000->0->2000)
#   PR_SMOKE_PASS (entry_id=N sys=M sid=1)
#   QEMU_SMOKE_OK
```

要点：

- 输入可以是 `boot.img`（自动用 `patch-engine extract --payload kernel` 提内核）或裸 `Image`；`secrets.bin` 必须是当初打过该镜像的那一份。
- `/init` 用 `rustc --target aarch64-unknown-linux-musl` 构建，**不需要 aarch64 交叉 gcc**。
- 本机无法 `apt install` 时，可以非 root 先把 `qemu-system-arm` 及其依赖 `.deb` 解包，用 `QEMU_BIN` + `QEMU_LD_LIBRARY_PATH` 指过去：
  ```sh
  mkdir -p /tmp/qemu && cd /tmp/qemu && apt-get download qemu-system-arm libpmem1 libfdt1 libnuma1 \
    librdmacm1t64 libibverbs1 libslirp0 libaio1t64 liburing2 libndctl6 libdaxctl1 libnl-route-3-200 libnl-3-200
  for d in *.deb; do dpkg -x "$d" qemu; done
  export QEMU_BIN=/tmp/qemu/qemu/usr/bin/qemu-system-aarch64
  export QEMU_LD_LIBRARY_PATH=$(find /tmp/qemu/qemu -name '*.so*' -printf '%h\n' | sort -u | tr '\n' ':')
  ```
- 它是**设备验收的替代品而不是等价物**：QEMU 里没有真机的 SELinux 域、AVB、TEE、OEM 属性面，也不验证 `/data/adb` 权限位。它证明的是「内核载荷的协议与提权/还原/撤销逻辑正确」。

**可选：`entry repair` 端到端验证**（证明 root 用户态能经真实内核钩子修复入口权限）

1. 构建 prctl：`cargo build --release -p pr-cli --bins --features dev-entry --target aarch64-unknown-linux-musl`（`tools/qemu-smoke.sh` 会自动把它放进 initramfs 的 `/bin/prctl`）；
2. 写一个只做「把 `/data/local/tmp/.pr_su` 设 0600 → 调 `/bin/prctl entry repair --entry /data/local/tmp/.pr_su` → stat 打印 mode」的 `/init`；
3. 用 `tools/mk_initramfs.py --init <该 init> --secrets <S> --out <cpio> --prctl target/aarch64-unknown-linux-musl/release/prctl` 打包；
4. QEMU 启动（参数同 `tools/qemu-smoke.sh`），日志应出现 `REPAIR_E2E=755 ran=true`。

## 11.10 入口权限被改错时怎么救

**现象**：`su` 对所有身份（含 shell）都失败；`prctl doctor` 报 `entry_not_executable`；`ls -l /data/local/tmp/.pr_su` 没有 `x` 位（如被误 chmod 成 0600）。

**为什么会砖**：Linux 拒绝执行没有任何执行位的文件，连 root 都不行；而内核载荷**无法从内部修复它**（内核上下文 `filp_open` 该路径会返回 `-ENOENT`，被 su 钩子按名拦截）。所以一旦入口丢了执行位，设备上就不存在任何 root 通道。

**处理**：

1. **装了含 `entry repair` 的新版**（当前源码起）：直接重启即可——`boot.sh` 每次开机先以 root 对 `.pr_su`/`.pr_sve` 各跑一次 `entry repair`，把执行位补回来（QEMU 真实内核实测 600→755）。
2. **装的是旧版**（或已经 rootless、连 boot.sh 都起不来）：设备上没有可用 root 通道——只能 `fastboot flash` 刷回一个**可启动镜像**把设备恢复成可用手机，再按初始安装流程重新部署 PhaseRoot，或出厂状态重来。
3. **绝对不要**刷 `boot-recover2/3`：它们的 inode 修复会在开机早期递归 panic（见审查材料 §7.0）；`boot-recover4` 只修好了 panic、不恢复 su。

**预防**：任何对入口的 chmod 都必须保留执行位；`prctl doctor` 的 `entry_not_executable` 是前置告警；新部署的 `boot.sh` 已内置自愈。

## 12. 构建、刷写与回滚

```sh
# 宿主门禁
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 交叉构建：内核载荷（no_std / 无 FP-SIMD）
cargo build --release --locked --target aarch64-unknown-none-softfloat -p kernel-stub

# 交叉构建：设备侧 CLI 三件套（prctl / pr-su / pr-sve）
cargo build --release -p pr-cli --bins --features dev-entry --target aarch64-unknown-linux-musl
```

Manager（Windows 侧 Gradle，Linux 侧没有 SDK 的 aapt2）：

```bat
set "JAVA_HOME=C:\Program Files\Microsoft\jdk-17.0.21.21-hotspot"
cd /d <REPO>\android
gradlew.bat :app:assembleDebug --offline
```

Release 必须提供真实密钥（缺失时 Gradle 直接失败，不会退回 debug 证书）：

```bat
:: 密钥不入库：android/keystore/release.jks 已在 .gitignore 里
keytool -genkeypair -keystore android\keystore\release.jks -storetype PKCS12 ^
  -alias phaseroot -keyalg RSA -keysize 4096 -validity 3650
set "PHASEROOT_RELEASE_STORE_PASSWORD=<STORE_PASS>"
set "PHASEROOT_RELEASE_KEY_ALIAS=phaseroot"
set "PHASEROOT_RELEASE_KEY_PASSWORD=<KEY_PASS>"
gradlew.bat :app:assembleRelease --offline
:: 验签
"%ANDROID_SDK%\build-tools\35.0.0\apksigner.bat" verify --print-certs app\build\outputs\apk\release\app-release.apk
```

构建镜像（宿主侧）：

```sh
./target/release/patch-engine patch boot.img \
  --out out/f6-stub/boot-vNN.img \
  --secrets <SECRETS>
```

刷写与回滚（A/B 设备，按实际槽位替换 `_b`；`<PREV_BOOT_IMG>` 是上一版可启动镜像）：

```sh
adb reboot bootloader
fastboot flash boot_b out/f6-stub/boot-vNN.img && fastboot reboot

# 回滚
fastboot flash boot_b <PREV_BOOT_IMG> && fastboot reboot
```

刷写前记录：输入镜像摘要、产物摘要、构建命令、注入点、凭据指纹、槽位。刷写后记录：启动完成、守护状态、入口可用性、一条真实授权/撤销、回滚是否验证过。

这套顺序已经固化成脚本 [scripts/device-bringup.sh](../scripts/device-bringup.sh)：`--recover-image`（su 不可用时先刷恢复镜像）、`--image`（随后刷目标镜像）、`--check-only`（只跑 doctor/status/verify/检测面）、`--dry-run`。它按「找设备 → 必要时恢复 → 部署 CLI/守护 → 刷目标镜像 → 验收」执行，参数化 `SERIAL`/`STATE`/`TARGET`。

启动阶段会打印一行内核对账，用它判断「磁盘策略」与「内核表」是否一致：

```
boot-stage: 内核对账 corrected=0 revoked=0 unsupported=0
```

`corrected` 是内核缺、按策略补下发的主体数，`revoked` 是影子里有、策略里已经没有而被撤掉的主体数，`unsupported` 是内核不支持成员查询（旧载荷）时无法对账的主体数——**非零的 unsupported 不能当成对齐**。

## 12.1 Manager 的原生引擎与 stub 资产（同源约束）

Manager 在设备上打补丁依赖两样**必须同源**的东西：

- `android/app/src/main/jniLibs/arm64-v8a/libpatch_engine.so` —— 打进 APK 的原生引擎（`BootPatchEngine` 从 `nativeLibraryDir` 加载）；
- `android/app/src/main/assets/patch/stub.bin` + `stub.elf` —— 引擎注入的预链接载荷（`emit-stub` 产出）。

**每次内核载荷（`kernel-stub`）变更，这两样都要一起重出**，否则机上打补丁会用到旧载荷：

```sh
cargo build --release --locked --target aarch64-unknown-none-softfloat -p kernel-stub
./target/release/patch-engine emit-stub \
  --lib target/aarch64-unknown-none-softfloat/release/libkernel_stub.a \
  --link-script crates/kernel-stub/link.ld \
  --out android/app/src/main/assets/patch
```

**已知缺口**：`libpatch_engine.so` 是预编译二进制，**仓库内没有把它编出 cdylib 的构建配方**（`patch-engine` 只产 bin；编出 android .so 需要 NDK + JNI 打包层）。因此当前无法在仓库内保证「`.so` 与 stub 资产同源」——这是一条需要补的构建链。

## 13. 设备侧脚本

| 脚本 | 用途 |
| --- | --- |
| [scripts/build-dev-bundle.sh](../scripts/build-dev-bundle.sh) | 开发构建脚本：编出内核载荷与用户态二进制并同步至 Android 资产/库目录 |
| [scripts/build-release-bundle.sh](../scripts/build-release-bundle.sh) | 发布构建脚本：无 `dev-entry`、校验载荷与 APK 内嵌 SHA-256 并生成来源清单 |
| [scripts/device-bringup.sh](../scripts/device-bringup.sh) | 设备首次部署与启动编排 |
| [scripts/recover-device.sh](../scripts/recover-device.sh) | 设备故障恢复与回滚 |
| [scripts/detect-surface.sh](../scripts/detect-surface.sh) | 只读检测面自测（复现公开检测器探针面） |
| [scripts/boot_image_report.py](../scripts/boot_image_report.py) | boot/init_boot 镜像解析与补丁报告 |
| [scripts/check-doc-links.py](../scripts/check-doc-links.py) | 文档相对链接与章节引用静态检查 |
