# 安全模型

> 一句话定位：PhaseRoot 把「谁可以让这台设备以 root 执行」收敛成一条由密钥、内核表和账本共同约束的判定链；本文说明这条链信谁、不信谁，以及当前还没闭合的地方。

本文与代码同步维护，事实以源码为准。未实现或未验收的条目在 §6 明确列出，不作能力承诺。

## 1. 资产

| 资产 | 位置 | 泄露/被篡改的后果 |
| --- | --- | --- |
| 设备 root 执行能力 | 内核 su 通道（`/product/bin/su` 重定向 + `PHASE_SU`） | 任意应用获得整机控制 |
| 授权判定输入 | `policy.json`、派生表 `allow.uids`/`view.uids`/`tree.deny` | 未授权主体被写进允许表 |
| 提交记录 | `pending-runtime`、`policy-journal`、`subject.txn`、`subject.receipts`、`replay.block` | 撤销被"回滚"成授权，或未确认状态被当成已确认 |
| 密钥材料 | 口令、P-256 私钥、`PatchConfig` 的 `fast_fail_key`/`verify_key`、ADMIN MAC key | 伪造会话、伪造授权、直接下发内核命令 |
| 主体视图内容 | `/data/local/tmp/.pr_sve_view`（视图仿真层合成树） | 真实管理面内容泄露给普通应用 |

## 2. 对手与假设

- **未授权应用/uid**：想拿到 root、想读 `/data/adb` 下的管理面、想通过探测确认设备已被接管。
- **同 uid 的其它进程或线程**：想复用别人的会话（`SCM_RIGHTS` 传 fd、`fork` 继承、`execve` 后继续、PID 复用）。
- **拿到入口二进制的人**：不应因此获得 root——入口不含签名私钥，且判定在内核允许表（`PHASE_SU` 对未授权 uid 返回 `-EPERM`）。
- **拿到 boot 镜像的人**：**可以**提取 `PatchConfig`（`fast_fail_key`/`verify_key`）。boot 镜像因此是本项目的信任根；能改写镜像的人不在防护范围内。
- **本机 root 的其它程序**：可以改 `/data/adb` 下的任何文件，不在防护范围内。状态文件只做 root-only 权限与结构校验，不做进程隔离。

## 3. 信任边界

| 边界 | 在边界内的是谁 | 凭什么被信任 |
| --- | --- | --- |
| EL1 内核载荷 | 注入到内核代码洞的 `kernel-stub` | 只接受 `fast_fail_key` 匹配的调用；配置块由 boot 镜像提供 |
| 入口 `pr-su` | 用户态 su 兼容入口 | 只发一次 `PHASE_SU`，判定在内核允许表；内嵌公钥仅用于指纹与安装绑定，不持有签名私钥 |
| 判定守护 `pr-daemon` | root 用户态常驻进程 | 持有私钥；socket 目录 0700、socket 0600；ADMIN 另要求 peer uid = 0 且 MAC 正确 |
| CLI `prctl` | root 用户态 | 直接读写 `/data/adb/phaseroot`；所有下发都要求 `--secrets` |
| Manager | 应用 uid | 通过 CLI（ADMIN 通道）或内核握手下发；密钥由用户输入派生，不内置 |
| 仿真入口 `pr-sve` | **调用者自己的 uid** | 无密钥、无内核通道、不能读管理树；只按探测形态回答 |

关键结论：**入口、视图仿真层、Manager 都不持有签名私钥**。拿到这些构件不足以授权——授权只发生在「内核允许表」与「守护私钥签名」两处，而后者服务于变更通道与授权请求，不在 su 的判定路径上。

一次 su 请求：

```
调用方 -> 入口 pr-su -> 内核载荷：uid 在允许表内？
                          ├─ 否：-EPERM，入口输出与"无 root"逐字一致（127），无任何状态变化
                          └─ 是：PHASE_SU 提升 -> 看门狗确认接管 -> 执行 -> 还原 cred
守护不在该路径上：它只提供 ADMIN 变更通道与签名应答（prctl auth request / Manager）
```

## 4. 密钥处理

详细派生链路、域分离标签与通道鉴权约束见 [docs/KEY_ARCHITECTURE.md](docs/KEY_ARCHITECTURE.md)。

| 材料 | 派生/存放 | 说明 |
| --- | --- | --- |
| 口令 → 私钥 | Argon2id（19 MiB / t=3 / p=1）+ 32 字节设备盐 → P-256 | 盐必须正好 32 字节；同一口令+盐派生同一密钥 |
| 公钥 | 内嵌进入口二进制；守护启动时打印并写 `keys/pub.hex` | `prctl doctor` 比对两侧指纹 |
| `PatchConfig`（512 B） | `patch-engine` 离线写入 boot 镜像 | 含 `entry_id`、`flags`、`fast_fail_key`、`verify_key`、`priv_dir_hash` 与 CRC 密封 |
| 握手密钥 `verify_key` | 只存在 `PatchConfig` | 派生 nonce 与 response 的 HMAC key |
| 快失败常量 `fast_fail_key` | 只存在 `PatchConfig` | 跳板用它判定"这次调用是不是给我们的" |
| ADMIN MAC key | 由 `fast_fail_key` 经 HKDF 派生（`PhaseRoot:AdminAuth:v1` / `admin_mac_key`） | 守护只在 `--secrets` 可信时启用 ADMIN |
| 口令封装 | `prctl daemon seal`：`verify_key` → KEK → AES-256-GCM | 磁盘上只有密文；`daemon start --sealed` 解封后经 stdin 交给守护 |

补充约束：

- 守护**不提供**"把口令持久化成 0600 文件供无人值守启动"的模式——那是明文凭据落盘，生命周期（清理、升级、回滚、备份副本）无法闭合。
- `AdminSecrets` 在析构时清零；`KeyMaterial` 不实现 `Clone`，`Debug` 输出被替换为 `[REDACTED]`。
- `sha2`/`hmac` 当前版本没有 `zeroize` feature，摘要中间状态无法在依赖层清零；这条写在根 [Cargo.toml](Cargo.toml) 的注释里，不假装已解决。
- Manager 的 `PassphraseVault` 用 Android Keystore 包裹口令，与守护的启动留档不是同一存储；清掉其中一个不等于所有副本都已清除。
- 内核载荷默认**不打印**诊断与判定日志：`diag-klog`/`audit-klog` 是显式构建特性，release 载荷保持静默（能读内核日志的检测方正是要防的读者之一）。

## 5. 典型攻击与当前处置

| 攻击 | 处置 | 残余风险 |
| --- | --- | --- |
| 未授权 uid 直接执行 `su` | 内核按允许表拒绝；未授权查找被重定向到无特权的仿真入口 | 视图仿真层可被识破（见 §6.4） |
| 传 fd / fork / execve 复用会话 | 会话每次 ioctl 重新校验 `(start_time, uid)`；握手槽单次使用 + 短 TTL | `tgid` 未纳入绑定，同一线程才能用句柄 |
| 猜测或伪造握手响应 | nonce/response 都是 HMAC(`verify_key`)，域分离；32 字节响应直接走寄存器 | 依赖 `verify_key` 不泄露（= boot 镜像不被提取） |
| 伪造 ADMIN 请求 | socket 0600 + peer uid 0 + MAC(txn,op,ts,args) + ±300 s 时钟窗 + 512 条持久化回执与 `#min_ts` 防重放；daemon.conf / --pass-file / admin-receipts.log 经 `O_NOFOLLOW`+`fstat` 验权且连接限制 32 并发 + 5 s IO 超时 | 能读 `PatchConfig` 的本机 root 可伪造 |
| 让已撤销的授权"复活" | 派生表带 `#pr-table` 表头；未确认主体按保守侧发布；`replay.block` 阻止重放 | 闸门语义未做设备级 A/B（§6.3） |
| 通过仿真入口兑换特权 | 仿真入口以调用者凭据运行，不接触内核通道与密钥 | 深探测会得到真实拒绝，属刻意设计 |
| 读管理树 | `tree.deny` 表 + 内核路径规则；视图主体看到合成树 | 视图内容由声明清单决定，声明本身要人审 |

## 5.1 检测面：对手会怎么查，我们现在是什么状态

按公开检测器（RootBeer / Duck Detector / Ruru / NativeDetector / Momo / KeyAttestation 等）的探针类整理，共 14 类 66 条，逐条清单见 [scripts/detect-catalog.json](scripts/detect-catalog.json)，真机自测脚本见 [scripts/detect-surface.sh](scripts/detect-surface.sh)。

| 探针类 | 典型做法 | 当前状态 | 残余风险 |
| --- | --- | --- | --- |
| su 二进制/路径 | `which su`、stat 三个路径、readdir | 应用侧：按 uid 重定向 + 遮蔽，`stat`/`open` 一律 ENOENT；**已授权 shell** 可见三路径 | `readdir` 不过滤（getdents 无钩子），点文件能被 `ls -la` 撞见——但 `/data/local/tmp` 是 `0771 shell:shell`，**只有 shell/root 能列目录**，普通应用只有 `x`（可 traverse、不可枚举），而 shell 本就是设计上的受信主体，所以这一条的实际暴露面限于「已可执行 su 的身份」 |
| root 管理应用包名 | `pm list packages` 枚举 | `com.phaseroot.manager` 可枚举（未改名） | 一行 grep 命中；改名属产品决策 |
| Magisk/KSU/APatch 痕迹 | 查 `/data/adb/magisk`、`ksu`、模块目录 | 真实树没有；**仿真视图树里有**（刻意诱饵） | 诱饵同时是命名信号；已把顶层 `phaseroot/` 改为 `mgr/` |
| 系统属性 | `getprop init.svc.*`、`ro.debuggable`、`ro.boot.*` | 服务名已改 `vendor-helper`（待重刷生效）；启动态属性为 stock 值 | `/proc/cmdline` 的 orange 与 props 的 green 矛盾（root 可见） |
| SELinux | `getenforce`、`ls -Z` | Enforcing；入口文件必须带 `system_file` 才能被 app 域执行 | 标签落点本身异常（必要代价） |
| 路径变体 | `/data/local/tmp/./.pr_su`、`/system/bin//su` | 汇编预过滤放行多层 `/`、`.` 前缀及含 `..` 路径，内核归一化支持多层 `/proc/<pid>/root` 折叠与超长路径 `..` 无损回退；`vold.rc` 重定向严格限定仅对 `init (tgid=1, uid=0)` 生效，未认证 `/data/local/tmp/.pr_bootstrap` 引导口已移除 | 无（QEMU 旧/新镜像均拒绝） |
| 挂载与分区 | `mount` 里 rw、overlay | /system /vendor /product 均 erofs ro，无 overlay | 无 |
| 进程与端口 | `ps -A`、`ss -ltnp`、`/proc/net/unix` | 守护名 `hwmon`（待重刷）；无监听端口；socket 在 root-only 目录 | `/proc/net/unix` 里 socket 路径对任何进程可读 |
| 文件系统可写性 | 试写 /system、/vendor | 只读 | 无 |
| native 库与符号 | `/proc/self/maps`、`dlopen` 探测 | 不注入任何库 | 无 |
| 包管理器/应用列表异常 | 隐藏应用、包可见性差异 | 不隐藏应用 | 无 |
| 系统调用与内核痕迹 | dump `boot_b`、diff `.text`、`dmesg` | 跳板改写 syscall prologue + 代码洞填载荷；release 载荷不打印日志 | **有 root 的检测方必然可见**，不可消除 |
| Play Integrity / KeyAttestation | TEE 证明 | 未验证 | bootloader 真实状态骗不过 TEE；**不承诺通过** |
| 进程状态（`/proc`） | 枚举 `/proc`、读别的进程 `cmdline`/`status`/`maps` | **不受信主体已隔离**：`tree.deny` 里的应用 uid（>=10000）既列不出 `/proc`，也打不开 `/proc/<别人的 pid>`，`/proc/self` 与 `/proc/thread-self` 照常可用；shell/root 不受影响 | 只覆盖 `/proc` 维度；`/proc/net/*` 等全局节点未纳入 |
| 无障碍与窗口 | `getWindows()` 读别的应用窗口 | **框架通道已由 `prctl privacy` 关闭**（root 通道）：`appops PROJECT_MEDIA/READ_CLIPBOARD deny`、从无障碍与通知监听列表移除该包，逐项读回验证 | 内核层 binder 过滤仍未实现；`privacy` 依赖 root 通道与包名，且只覆盖这四类通道，SurfaceFlinger 合成层未介入 |
| 时间与性能侧信道 | open/stat 微基准、perf | 每个 `/data` open 已加稳态快路径（4 次字段读替代 512 B 快照） | 仍比 stock 多一次判定 |

一句话：**按 uid 的遮蔽在应用侧是有效的**（自测 32 条里应用侧全部 CLEAN），真正的暴露面集中在「全局可见命名空间里的残留」与「有 root 的检测方」。本项目不承诺对后者隐身。

## 6. 已知风险与未闭合项

以下条目当前**不构成安全承诺**，后续进展将随版本同步更新：

1. **单写入者未完全收敛**：`prctl` 与 `pr-daemon` 都能写策略与派生表。两者现在共用同一发布函数、同一账本过滤、同一 `subject.gen`，并在 `<state>/policy.lock` 里完成「读快照—写文档—发布派生表」；但仍不是同一个进程，锁也不覆盖「鉴权与身份核验」那段判定。
2. **对账只在启动时做**：`boot-stage` 会读 `runtime-shadow` 与内核成员表（`0x4B0C`）做一次对账，运行期没有周期性对账；旧载荷不支持查询时只能记 `unsupported`。
3. **重放闸门的设备级 A/B 未做**：闸门与表头判定目前由宿主测试覆盖，没有在真机上做"故意让 boot-stage 不建表"的对照实验。
4. **视图仿真层不是隔离**：本机内核不支持非特权 user namespace，深层探测（按 ACL 直读仅 root 可读的对象）会得到真实拒绝；它只负责"别让主体因为看不到 root 而罢工"。
5. **窗口/无障碍隔离、MediaProjection 数据、原厂基线**：未实现，也未验收。文件与进程维度已隔离（`/proc` 等，见 [docs/SVE.md](docs/SVE.md)），但窗口/无障碍/截屏/剪贴板/通知都在 binder 或 SurfaceFlinger 层，现有 VFS 钩子够不到；下一阶段需要在 binder 拦截、system_server hook、LSM 之间选型。
6. **发布构件**：release APK 需要外部 `keystore/release.jks`，缺失时 Gradle 直接失败（不接受 debug 签名的 release）。签名路径已用本地测试密钥实测通过（`apksigner verify` 显示自签证书），正式发布必须换成自有密钥。
7. **守护只有启动期重试，没有运行期监督**：`boot.sh` 启动守护后会用 `daemon status` 校验，最多重试 3 次（每次间隔 3 秒），覆盖「密钥/口令文件稍晚就绪」这类瞬时失败。但守护**运行期**若因内部 bug（`panic=abort` 直接终止）、OOM 或被 kill 而退出，**ADMIN 变更通道（授权/撤销/模块操作）在本次开机内不可用**，直到重启。su 本身不受影响（走内核允许表，守护不在判定路径上）。运行期自愈需要另起常驻 init 服务，属设备侧改动，未做。
8. **探测面**：守护进程名（默认 `hwmon`）、init 服务名（`vendor-helper`）、落点路径、SELinux 标签与内核代码洞都可被有 root 的检测方观察；本项目不承诺"不可检测"。
9. **入口权限被改错后内核无法自愈**：`/data/local/tmp/.pr_su` 必须保持可执行（0755）。内核载荷想从内部修复它需要 `filp_open` 打开该路径，但这条路径正是被 su 钩子按名拦截的对象（实测 `filp_open` 返回 `-ENOENT`，而同一上下文打开 `/init` 成功），当前内核插槽又没有 lookup API，因此**无法在内核里把它的 mode 改回来**。但**root 用户态可以**：`prctl entry repair` 经 fd chmod（QEMU 真实内核上实测 600→755），`boot.sh` 每次开机以 root 先跑它。运维纪律仍保留：任何对入口的 chmod 都必须同时保留执行位；`prctl doctor` 的 `entry_not_executable` 作为前置告警。
10. **版本状态**：实验性项目。宿主机分析成功、APK 构建通过、设备兼容分别记录，互不替代。

## 7. 报告渠道

通过仓库的 GitHub 私有漏洞报告入口提交。报告请包含：受影响的源码提交或构件版本、影响范围、最小复现条件、已验证的平台与镜像摘要。若仓库尚未启用私有报告，在公开 issue 中只请求私下联系方式，不要附带复现细节、密钥或镜像。
