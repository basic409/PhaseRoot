// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.model

enum class ModuleRunEvidence(val label: String) {
    FAILED("执行失败"),
    EXITED("已退出，功能效果待核验"),
    START_REPORTED("启动请求成功，运行状态待核验"),
    PROCESS_REPORTED("已报告运行进程，功能效果待核验"),
    PROCESS_NOT_REPORTED("未观察到运行进程"),
    SIMULATED("演示结果"),
}

internal fun moduleRunEvidence(exitCode: Int, daemon: Boolean, simulated: Boolean): ModuleRunEvidence = when {
    simulated -> ModuleRunEvidence.SIMULATED
    exitCode != 0 -> ModuleRunEvidence.FAILED
    daemon -> ModuleRunEvidence.START_REPORTED
    else -> ModuleRunEvidence.EXITED
}

internal fun reconcileModuleEvidence(previous: ModuleRunEvidence?, daemon: Boolean, running: Boolean): ModuleRunEvidence? {
    if (!daemon || previous == ModuleRunEvidence.SIMULATED || previous == ModuleRunEvidence.FAILED) {
        return previous
    }
    return when {
        running -> ModuleRunEvidence.PROCESS_REPORTED
        previous == ModuleRunEvidence.START_REPORTED || previous == ModuleRunEvidence.PROCESS_REPORTED ->
            ModuleRunEvidence.PROCESS_NOT_REPORTED
        else -> previous
    }
}
