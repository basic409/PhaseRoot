# SELinux：上游 sepolicy.rule 在 PhaseRoot 上的去向

上游模块在根目录放一个 `sepolicy.rule`，由 Magisk / KernelSU / APatch 在开机、
hot install 和 `ksud late-load` 时并入运行中的策略。PhaseRoot 不做这件事：
模块清单里 `trusted_avc=true` 会在内核 `avc_denied` 钩子上对该 cred 放行，
域本身不变（清单不写 `secontext`，模块保留调用者的域）。

**重要**：`sepolicy.rule` 若出现在模块**根目录**，PhaseRoot 会据此推断
`requires=selinux-domain`，从而要求先 `prctl mod selftest` 并通过、且清单必须声明
`secontext` —— 否则模块直接 `unavailable`，连启动都不允许。所以本模块把它放在
`policy/` 下当文档，根目录没有这个文件。

## 逐条对照

| 上游规则 | 谁在用 | PhaseRoot 上的替代 |
| --- | --- | --- |
| `allow keystore self unix_stream_socket …`、`allow keystore keystore_data_file sock_file …` | 拦截器在 keystore 域里绑定控制 socket | 不需要：socket 由 keystore 自己创建并 bind 在它自己的 0700 数据目录里，域内自允许 |
| `allow {ksu,su,magisk} keystore unix_stream_socket connectto` + 目录遍历 | 守护进程连控制 socket | 内核 avc 检查由 `trusted_avc` 放行 |
| `allow {su,magisk} adb_data_file sock_file …`、`allow {su,magisk} self unix_stream_socket …` | 守护进程的 admin socket（`/data/adb/teesim/admin.sock`）与 WebUI 客户端 | 同域自允许 + `trusted_avc` |
| `allow {su,magisk} logd unix_stream_socket connectto`、`logdr_socket` | daemon 进程内读 logd | `trusted_avc` |
| `allow {ksu,su,magisk} keystore file { read open getattr }` | 读 `/proc/<keystore>/maps` 判断是否已带拦截器 | `trusted_avc` |
| `allow crash_dump keystore process *` | `inject` 用 PTRACE_ATTACH 进 keystore | `inject` 由模块进程 fork/exec，继承模块 cred（含 trusted_avc），ptrace 检查被放行 |
| `allow keystore adb_data_file file *` | keystore 从 `/data/adb` 接收 fd 并 dlopen 拦截器 | 清单 `avc_allow=u:r:keystore:s0->u:object_r:adb_data_file:s0`：内核 `avc_denied` 钩子无状态放行该跨域对，不改内核 `policydb` |
| `allow keystore shell_data_file …`（staging 兜底） | fd 传递失败时从 `/data/local/tmp` dlopen | **未覆盖**：兜底路径在 PhaseRoot 上可能被拒；keystore2 本来也不接受该路径，10/11 的 keystore 才有此兜底 |

## 仍然需要宿主补的

1. `setprop ctl.restart keystore2` 走 init 用户态权限检查，不在 `avc_denied` 钩子覆盖范围内。
   `bin/setprop` 垫片优先走 `prctl service restart`，最后才 KILL 进程让 init 重拉。
