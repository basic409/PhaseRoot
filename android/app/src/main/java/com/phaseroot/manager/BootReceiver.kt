// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Handles the Android boot-completed broadcast for PhaseRoot.
 *
 * `BOOT_COMPLETED` is a post-unlock signal, not an early boot hook.
 * OEM background policy can suppress delivery. [BootStageJobService] is a
 * second trigger, but job scheduling does not guarantee execution at boot.
 * `goAsync()` does not remove the broadcast deadline. Run only the `service`
 * stage here and schedule `boot-completed` separately instead of waiting.
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val app = context.applicationContext as? PhaseRootApp ?: return
        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                BootStageRunner.runStage(app, context, "service")
                BootStageJobService.scheduleDelayedJob(context)
            } catch (e: Throwable) {
                Log.w(TAG, "boot stage failed: " + e.message)
            } finally {
                pending.finish()
            }
        }
    }

    private companion object {
        const val TAG = "PhaseRootBoot"
    }
}
