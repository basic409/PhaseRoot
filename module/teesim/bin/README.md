# bin/ —— PhaseRoot 适配垫片

这里只放**本移植自己写的**小工具；引擎二进制（`inject`、`libteesim_*.so`、
`teesim-uds`、`classes.dex`）由 `tools/fetch.sh` 从上游发布包取到模块根目录，
不放在这里。

| 文件 | 作用 |
| --- | --- |
| `resetprop` | 把上游 daemon 对 Magisk `resetprop` 的调用映射到 PhaseRoot：`set` → `prctl prop set`，`--delete` → `prctl prop unset`（置空内联值，读回空串） |
| `setprop` | 转发给平台 `setprop`；`ctl.restart` 被 init 拒绝时先试 `prctl service restart <name>`（宿主会发信号并等新 PID），仍不行才 KILL 该进程让 init 重拉 |

`supervise.sh` 会把 `$MODDIR/bin` 放在 PATH 最前，所以上游 daemon 的
`ProcessBuilder("resetprop", …)` / `("setprop", …)` 会命中这里。
