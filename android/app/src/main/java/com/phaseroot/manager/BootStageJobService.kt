// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.util.Log
import com.phaseroot.manager.data.model.BridgeResult
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.launch

/**
 * One of the boot-stage trigger chains: persistent JobScheduler tasks.
 *
 * Why it is needed: `BOOT_COMPLETED` is an app-level broadcast that OEM ROMs skip entirely for
 * third-party apps not on the auto-start allowlist (observed on device as `SKIPPED ... reason: oplus startup`).
 *
 * Job shapes:
 * - [JOB_BOOT]: one-shot, unconstrained and persisted. Android controls dispatch time.
 * - [JOB_KEEP]: periodic fallback job that also periodically re-arms [JOB_BOOT] and [JOB_CHARGE].
 * - [JOB_CHARGE]: one-shot persisted job requiring charging; stays pending when unplugged so it survives reboots.
 * - [JOB_DELAYED]: one-shot job delayed by 20 s for the `boot-completed` stage — broadcast receivers
 *   have strict execution limits and cannot block-wait.
 *
 * Stopping the job cancels the service's child coroutines. The current completion callback
 * lives in `finally`, which also runs on cancellation.
 */
class BootStageJobService : JobService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onStartJob(params: JobParameters?): Boolean {
        val app = applicationContext as? PhaseRootApp ?: return false
        scope.launch {
            try {
                when (params?.jobId) {
                    JOB_KEEP -> {
                        scheduleBootJob(this@BootStageJobService)
                        scheduleChargeJob(this@BootStageJobService)
                    }
                    JOB_DELAYED -> BootStageRunner.runStage(app, this@BootStageJobService, "boot-completed")
                    else -> BootStageRunner.runPending(app, this@BootStageJobService)
                }
            } catch (e: Throwable) {
                Log.w(TAG, "boot job failed: " + e.message)
            } finally {
                jobFinished(params, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        // Job stopped by system: cancel coroutines immediately and clear the "running" marker so retries can execute.
        scope.coroutineContext.cancelChildren()
        BootStageGuard.abortRunning(this)
        return true
    }

    companion object {
        private const val TAG = "PhaseRootBoot"
        const val JOB_BOOT = 0x5052
        const val JOB_KEEP = 0x5053
        const val JOB_CHARGE = 0x5054
        const val JOB_DELAYED = 0x5055
        private const val KEEP_INTERVAL_MS = 15 * 60 * 1000L
        private const val DELAYED_STAGE_MS = 20_000L

        private fun component(context: Context) =
            ComponentName(context, BootStageJobService::class.java)

        private fun schedule(context: Context, id: Int, configure: JobInfo.Builder.() -> Unit) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            val builder = JobInfo.Builder(id, component(context)).setPersisted(true)
            builder.configure()
            runCatching { scheduler.schedule(builder.build()) }
                .onFailure { Log.w(TAG, "schedule job $id failed: " + it.message) }
        }

        fun scheduleBootJob(context: Context) = schedule(context, JOB_BOOT) {}

        fun scheduleKeepJob(context: Context) =
            schedule(context, JOB_KEEP) { setPeriodic(KEEP_INTERVAL_MS) }

        fun scheduleChargeJob(context: Context) =
            schedule(context, JOB_CHARGE) { setRequiresCharging(true) }

        /** Schedule delayed execution of the `boot-completed` stage. */
        fun scheduleDelayedJob(context: Context) =
            schedule(context, JOB_DELAYED) { setMinimumLatency(DELAYED_STAGE_MS) }

        fun arm(context: Context) {
            scheduleBootJob(context)
            scheduleKeepJob(context)
            scheduleChargeJob(context)
        }

        /** Cancels all scheduled boot jobs and removes per-stage guard markers. */
        fun cancelAll(context: Context) {
            runCatching {
                context.getSystemService(JobScheduler::class.java)?.let { s ->
                    s.cancel(JOB_BOOT)
                    s.cancel(JOB_KEEP)
                    s.cancel(JOB_CHARGE)
                    s.cancel(JOB_DELAYED)
                }
            }
            for (kind in BootStageGuard.Kind.values()) {
                runCatching { BootStageGuard.abort(context, kind) }
            }
        }
    }
}

/** Boot-stage executor: tracks completion per stage; any incomplete sub-step counts as failure. */
internal object BootStageRunner {
    private const val TAG = "PhaseRootBoot"

    /** A true result can also mean an existing stage result was reused or a run was skipped. */
    suspend fun runStage(app: PhaseRootApp, context: Context, stage: String): Boolean {
        val kind = BootStageGuard.Kind.forStage(stage)
        if (BootStageGuard.done(context, kind)) {
            // Stage already done: perform only **real reconciliation** (replay + revoke stale entries) without re-running modules.
            // Never substitute a read-only status query for reconciliation — it neither revokes stale entries nor reports ledger state.
            app.container.repository.startDaemonFromVault()
            if (!BootStageGuard.done(context, BootStageGuard.Kind.POLICY)) {
                when (val s = app.container.repository.reconcilePolicies()) {
                    is BridgeResult.Success -> {
                        val d = s.data
                        if (d.complete) {
                            BootStageGuard.markDone(context, BootStageGuard.Kind.POLICY)
                            Log.i(TAG, "policy reconcile complete (applied=" + d.applied + ")")
                        } else {
                            Log.w(
                                TAG,
                                "policy reconcile incomplete: aborted=" + d.aborted +
                                    " ledger=" + d.ledgerState + " ledgerSaved=" + d.ledgerSaved +
                                    " rejected=" + d.rejected + " failed=" + d.failed +
                                    " revokeFailed=" + d.revokeFailed,
                            )
                        }
                    }
                    is BridgeResult.Error ->
                        Log.w(TAG, "policy reconcile failed: " + s.code + " " + s.message)
                }
            } else {
                Log.i(TAG, "stage $stage already done for this boot_id, skip")
            }
            // 跳过不是「本次执行成功」：调用方要能区分。
            return false
        }
        if (!BootStageGuard.tryBegin(context, kind)) {
            Log.i(TAG, "stage $stage is running for this boot_id, skip")
            return false
        }
        var ok = false
        try {
            // Try to recover daemon availability. A failure is logged and the stage still runs.
            // The stage receipt below therefore carries no daemon readiness guarantee.
            if (!app.container.repository.startDaemonFromVault()) {
                Log.w(TAG, "daemon autostart failed (vault unavailable or elevation denied)")
            }
            when (val r = app.container.repository.runBootStage(stage)) {
                is BridgeResult.Success -> {
                    val d = r.data
                    // Module results are tracked independently; policy completion is decided uniformly via explicit
                    // reconciliation (including entry confirmation) so first-run and retry share identical criteria.
                    // Stage complete = structured verdict + exit code 0 + verifiable module input + policy input not unknown/recovering.
                    ok = d.fullyOk
                    when (val s = app.container.repository.reconcilePolicies()) {
                        is BridgeResult.Success -> {
                            if (s.data.complete) {
                                BootStageGuard.markDone(context, BootStageGuard.Kind.POLICY)
                            } else {
                                BootStageGuard.abort(context, BootStageGuard.Kind.POLICY)
                                Log.w(
                                    TAG,
                                    "policy not complete: aborted=" + s.data.aborted +
                                        " ledger=" + s.data.ledgerState +
                                        " ledgerSaved=" + s.data.ledgerSaved +
                                        " entryPrepared=" + s.data.entryPrepared +
                                        " rejected=" + s.data.rejected +
                                        " failed=" + s.data.failed +
                                        " revokeFailed=" + s.data.revokeFailed,
                                )
                            }
                        }
                        is BridgeResult.Error -> {
                            BootStageGuard.abort(context, BootStageGuard.Kind.POLICY)
                            Log.w(TAG, "policy reconcile failed: " + s.code + " " + s.message)
                        }
                    }
                    Log.i(
                        TAG,
                        "stage " + stage + " status=" + d.status +
                            " policy(applied=" + d.policyApplied + " rejected=" + d.policyRejected +
                            " failed=" + d.policyFailed + ")" +
                            " modules(ok=" + d.modulesOk + " failed=" + d.modulesFailed + ")",
                    )
                }
                is BridgeResult.Error -> {
                    Log.w(TAG, "stage " + stage + " failed: " + r.code + " " + r.message)
                    ok = false
                }
            }
        } catch (e: Throwable) {
            ok = false
            throw e
        } finally {
            if (ok) BootStageGuard.markDone(context, kind) else BootStageGuard.abort(context, kind)
        }
        return ok
    }

    /** Execute stages eligible to run immediately; defer `boot-completed` to the delayed job. */
    suspend fun runPending(app: PhaseRootApp, context: Context) {
        runStage(app, context, "service")
        BootStageJobService.scheduleDelayedJob(context)
    }
}

/**
 * Mutual exclusion and completion tracking for boot stages, recorded separately per stage.
 *
 * Three-state design prevents "claim-as-permanent-completion":
 * - `running`: in progress; older than [STALE_MS] is treated as a dead executor (process frozen/killed), allowing retry.
 * - `done`: this stage **completely succeeded** for the current boot; subsequent triggers are skipped.
 * - No file: not started.
 *
 * Earlier versions wrote `boot_id` before executing; if the process was killed mid-run, the marker
 * remained and caused all subsequent triggers during that boot to be skipped as "already run".
 */
object BootStageGuard {

    enum class Kind(val suffix: String) {
        POLICY("policy"),
        SERVICE("service"),
        BOOT_COMPLETED("boot_completed");

        companion object {
            fun forStage(stage: String): Kind = when (stage) {
                "boot-completed" -> BOOT_COMPLETED
                else -> SERVICE
            }
        }
    }

    private const val STALE_MS = 5 * 60 * 1000L

    private fun bootId(): String = runCatching {
        File("/proc/sys/kernel/random/boot_id").readText().trim()
    }.getOrDefault("")

    private fun marker(context: Context, kind: Kind): File =
        File(context.filesDir, "boot_stage." + kind.suffix + ".state")

    private data class State(val bootId: String, val phase: String, val at: Long)

    private fun read(context: Context, kind: Kind): State? = runCatching {
        val f = marker(context, kind)
        if (!f.isFile) return null
        val parts = f.readText().trim().split(' ')
        if (parts.size < 3) return null
        State(parts[0], parts[1], parts[2].toLong())
    }.getOrNull()

    private fun write(context: Context, kind: Kind, bootId: String, phase: String) {
        runCatching {
            marker(context, kind).writeText(bootId + " " + phase + " " + System.currentTimeMillis())
        }
    }

    /** Whether this stage has completely succeeded during the current boot. */
    @Synchronized
    fun done(context: Context, kind: Kind): Boolean {
        val id = bootId()
        if (id.isEmpty()) return false
        val s = read(context, kind) ?: return false
        return s.bootId == id && s.phase == "done"
    }

    /** Attempt to begin execution; returns false if already done or actively running (not stale) for this boot. */
    @Synchronized
    fun tryBegin(context: Context, kind: Kind): Boolean {
        val id = bootId()
        if (id.isEmpty()) return true // Do not block when boot_id is unreadable: prefer duplicate over missed run.
        val s = read(context, kind)
        if (s != null && s.bootId == id) {
            if (s.phase == "done") return false
            if (s.phase == "running" && System.currentTimeMillis() - s.at < STALE_MS) return false
        }
        write(context, kind, id, "running")
        return true
    }

    /** Completed cleanly: do not repeat during this boot. */
    @Synchronized
    fun markDone(context: Context, kind: Kind) {
        val id = bootId()
        if (id.isEmpty()) return
        write(context, kind, id, "done")
    }

    /** Failed or interrupted: remove marker so the next trigger can retry. */
    @Synchronized
    fun abort(context: Context, kind: Kind) {
        runCatching { marker(context, kind).delete() }
    }

    /** Called when the system stops the job: clear all "running" markers. */
    @Synchronized
    fun abortRunning(context: Context) {
        val id = bootId()
        for (kind in Kind.values()) {
            val s = read(context, kind) ?: continue
            if (s.bootId == id && s.phase == "running") {
                runCatching { marker(context, kind).delete() }
            }
        }
    }
}