# PhaseRoot 模块接口规范（v2）

本文定义 PhaseRoot 用户态模块运行时（`HOST_ABI_VERSION=2`、`MODULE_RUNTIME_VERSION=5`）的清单格式、能力协商、权限模型、WebUI 桥与服务发现接口，使第三方 **TEESimulator 类 Binder HAL 代理**与 **Zygisk 类注入加载器**可以直接移植到 PhaseRoot 上运行，而无需将具体业务写死在宿主机或内核中。

相关文档：[系统架构](ARCHITECTURE.md) · [密钥与鉴权架构](KEY_ARCHITECTURE.md) · [Subject View Emulation (SVE)](SVE.md) · [使用手册](USAGE.md)

---

## 1. 目录布局

- 模块根目录：`/data/adb/phaseroot/modules/<id>/`
- 必需清单：`/data/adb/phaseroot/modules/<id>/module.prop`（UTF-8，≤ 64 KiB）
- 可选文件：
  - `disable`：存在时模块不参与自启与运行
  - `remove`：延迟删除标记（下一次 `post-fs-data` 阶段清理）
  - `post-fs-data.sh` / `service.sh` / `boot-completed.sh`：分阶段脚本入口
  - `webroot/index.html`：模块 WebUI 前端入口（由管理器内置 WebView 加载）
  - `zygisk/*.so`：Zygisk 类模块原生库（由 `prctl mod registry` 自动索引）
  - `data/`：模块私有数据目录（`0700`，属主 `root`）

安装时会对模块目录执行严格复制校验：目录与文件不可被组或其它用户写入，拒绝符号链接与特殊文件。`/data/adb/modules/` 仅用于 `prctl mod foreign-list` 盘点，PhaseRoot 不直接执行外来目录脚本。

---

## 2. `module.prop` 清单字段

| 字段 | 类型 / 取值 | 说明 |
| --- | --- | --- |
| `id` | `[A-Za-z][A-Za-z0-9_.-]*`（≤ 64） | 必须与目录名一致 |
| `name` / `version` / `versionCode` / `author` / `description` | 字符串 / u32 | 模块展示元数据 |
| `type` | `l0`（默认）/ `l1` | `l1` 表示需要原生注入能力（`native-inject`） |
| `mode` | `oneshot`（默认）/ `daemon` | `daemon` 会以 `setsid` + cgroup 逃逸方式常驻 |
| `autostart` | `true`（默认）/ `false` | 是否随启动阶段自动拉起 |
| `stage` | `post-fs-data` / `service`（daemon 默认）/ `boot-completed` | daemon 拉起阶段（Zygisk 类通常用 `post-fs-data`） |
| `entry` | 相对路径（默认自动探测） | daemon 或 `mod run` 的入口可执行文件或 `.sh`；未指定时依次查找 `service.sh` / `post-fs-data.sh` / `run.sh` |
| `caps` | 十进制或 `0x...` 掩码 | 经 `RegisterModProc` 下发的能力位掩码 |
| `secontext` | SELinux 上下文，如 `u:r:vendor_hal_keymint_qti:s0` | 运行前写入 `/proc/self/attr/current`（需先通过 `mod selftest`）。未声明时模块保留调用者域；要访问框架服务（package/activity/keystore）的模块必须走这条 |
| `trusted_avc` | `true` / `false` | 设置 `MOD_PROC_TRUSTED_AVC`（无状态放行 `avc_denied`，不修改内核 `policydb`） |
| `avc_allow` | 逗号分隔 `src->dst` 上下文对 | 声明跨域无状态 AVC 放行规则（如 `u:r:keystore:s0->u:object_r:adb_data_file:s0`），写入 `<state>/avc.allow` 并经 `0x4B0D` 热重载，不修改内核 `policydb` |
| `uid` / `gid` | 十进制 `u32` | 可选：在 `RegisterModProc` + `secontext` 切换后通过 `setresgid`/`setresuid` 降权 |
| `provides` | 逗号分隔能力名 | 声明本模块向生态提供的能力（如 `zygisk-loader,native-inject,zygote-stage`） |
| `requires` | 逗号分隔能力名 | 声明依赖的能力；存在已启用的提供者模块时自动解锁 |
| `restart` | `never`（默认；`on-failure` 暂未实现，声明时 fail-closed 拒绝） | daemon 监督策略元数据 |
| `inject.stage` / `inject.entry` / `inject.abi` / `inject.scope` / `inject.loader` / `inject.target` | `type=l1` 专用 | 原生注入声明（由外部 Zygisk / LSPosed 加载器读取） |
| `updateJson` | 可选，`http(s)://` URL（≤ 512 字符） | 模块作者可按需填写上游更新清单地址；不填则不参与自动更新检测。JSON 格式：`{ "version": "1.0.1", "versionCode": 101, "zipUrl": "...", "changelog": "..." }`（`changelog` 可为文本或 URL） |
| `observable_surfaces` | 逗号分隔枚举：`module-private` / `tee-attestation` / `binder-service` | 声明模块有意触及的外部可观察面；默认仅自身私有目录与自身进程。系统工具、KGSL capability、包可见性、全局属性、公共 PATH/socket/路径等 `PASS_THROUGH` 表面禁止声明，解析时直接拒绝 |

---

## 3. 能力表与提供者解析（`prctl mod capabilities`）

宿主机内置提供（`provider: "host"`）：

- `selinux-domain`、`trusted-avc`、`avc-allow`、`uid-gid-drop`、`daemon-cgroup-escape`、`boot-stages`、`prop-patch`、`module-registry`

接口已就绪、可由第三方模块通过 `provides=` 提供（`provider: "module:<id>"`）：

- **Zygisk / LSPosed 类**：`native-inject`、`zygote-stage`、`zygisk-loader`、`system-mount`、`lsposed-hook`、`hook-scope`
- **TEESimulator 类**：`tee-attest`、`binder-proxy`

查询命令：

```sh
prctl mod capabilities [--dir /data/adb/phaseroot/modules]
```

在 `boot-stage` 期间，PhaseRoot 会先按拓扑顺序启动声明了 `provides=` 的提供者模块，再启动依赖它们的 `requires=` 消费模块，并通过 `<state>/run/boot-stages/<boot_id>/<stage>/<id>.done` 保证同一 `boot_id` 下每个阶段至多执行一次。

### 3.1 宿主机辅助接口与 WebUI 桥

1. **属性原地校正与删除（`prctl prop`）**：
   - `prctl prop set <name> <value>` / `prctl prop unset <name>`：仅原地修改 `prop_info` 内联值（保持序列位 `0` 且通过 `futimens` 保留属性区 mtime）；
   - `prctl prop harden [--persist] [--state <dir>]` / `status` / `disable`：一键收敛 `ro.boot.flash.locked=1`、`ro.boot.verifiedbootstate=green`、`ro.boot.vbmeta.device_state=locked`、`ro.boot.veritymode=enforcing`。
2. **服务重启（`prctl service`）**：
   - `prctl service restart <name>`：优先尝试 `setprop ctl.restart <name>`，被 init 拒绝时按 `/proc` 匹配进程 PID 发送 `SIGTERM`/`SIGKILL` 并等待 init 重拉。
3. **模块 WebUI（`window.ksu` 兼容桥）**：
   - 当模块目录包含 `webroot/index.html` 时，`prctl mod list` 返回 `has_webroot: true`；
   - 管理器通过 `prctl mod stage-webroot` 将 WebUI 复制到应用私有缓存目录：仅复制普通文件与真实目录（拒绝符号链接与特殊文件），统一归置为 Manager UID 私有 `0700`/`0600` 权限，不使用全局可读的 `cp -a` + `chmod -R a+rX`；
   - 加载时经 `https://mui.kernelsu.org/` 虚拟本地源注入 `window.ksu`（`exec(cmd, opts, cb)` / `exec(cmd, cb)` / `toast` / `fullScreen` / `moduleInfo`）。

---

## 4. 统一注册表快照（`prctl mod registry`）

外部加载器（Zygisk / LSPosed / TEESimulator）可通过单条命令获取全部已启用模块、能力解析状态、Zygisk `.so` 路径及 PhaseRoot 策略表：

```sh
prctl mod registry [--dir /data/adb/phaseroot/modules] [--state /data/adb/phaseroot]
```

输出 JSON（`schema_version: 2`）包含：

- `abi`: `2`，`runtime_version`: `5`
- `state_dir` / `modules_dir`：实际状态与模块目录
- `capabilities`：各能力当前 `status` 与 `provider`
- `policy`：`allow_uids`、`tree_denied_uids`、`view_uids`
- `modules`：已启用模块的 `dir`、`stage`、`uid`、`gid`、`provides`、`zygisk_libs`，以及节点自身的 `id`、`type`、`mode`、`secontext`、`trusted_avc`、`avc_allow`、`requires`、`inject`、`running`、`pid`

示例结构：

```json
{
  "schema_version": 2,
  "abi": 2,
  "runtime_version": 5,
  "state_dir": "/data/adb/phaseroot",
  "modules_dir": "/data/adb/phaseroot/modules",
  "capabilities": {
    "zygisk-loader": { "status": "provided", "provider": "module:zygisk_loader" },
    "tee-attest": { "status": "provided", "provider": "module:teesim_proxy" }
  },
  "policy": {
    "allow_uids": [2000],
    "tree_denied_uids": [10319],
    "view_uids": [10319]
  },
  "modules": [
    {
      "id": "teesim_proxy",
      "dir": "/data/adb/phaseroot/modules/teesim_proxy",
      "stage": "service",
      "uid": 1000,
      "gid": 1000,
      "provides": ["tee-attest", "binder-proxy"],
      "zygisk_libs": []
    }
  ]
}
```

---

## 5. 运行时环境变量

模块进程启动时会注入以下环境变量，并清除 `LD_PRELOAD`、`LD_LIBRARY_PATH` 等加载器与解释器钩子：

- `MODDIR`、`PHASEROOT=true`、`PHASEROOT_ABI=2`、`PHASEROOT_RUNTIME_VER=5`
- `PHASEROOT_MODULE_ID`、`PHASEROOT_MODULES_DIR`、`PHASEROOT_STATE_DIR`、`PHASEROOT_MODULE_DATA`
- `PHASEROOT_CAPABILITIES`（逗号分隔 `name=status`）

---

## 6. 移植蓝图

### 6.1 TEESimulator 类模块（Binder HAL 代理）

```properties
id=teesim_proxy
name=TEESimulator Proxy
version=1.0.0
versionCode=1
author=ThirdParty
description=KeyMint Binder proxy module
type=l0
mode=daemon
autostart=true
stage=service
entry=bin/teesim
secontext=u:r:vendor_hal_keymint_qti:s0
trusted_avc=true
uid=1000
gid=1000
provides=tee-attest,binder-proxy
```

说明：设置 `uid=1000`、`gid=1000` 与 `secontext=u:r:vendor_hal_keymint_qti:s0` 可使代理进程与原厂 KeyMint HAL 保持相同 UID/SID，避免 `servicemanager` 因 UID/SID 不匹配拒绝或抹除 `IKeyMintDevice/default`。

### 6.2 Zygisk 类加载器模块

```properties
id=zygisk_loader
name=Zygisk Loader
version=1.0.0
versionCode=1
author=ThirdParty
description=Userspace Zygote injector
type=l0
mode=daemon
autostart=true
stage=post-fs-data
entry=bin/zygiskd
trusted_avc=true
provides=zygisk-loader,native-inject,zygote-stage
```

说明：`zygiskd` 在 `post-fs-data` 阶段以 root + cgroup 逃逸常驻，启动后调用 `prctl mod registry` 读取 `modules[].zygisk_libs` 与 `policy.tree_denied_uids` / `policy.allow_uids`，即可完成 Zygote 注入与按包/UID 隔离。
