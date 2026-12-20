// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.util.Log
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.repo.PackageChangeEvent
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Revokes persisted and kernel runtime grants immediately when an authorized package is
 * uninstalled or replaced, closing the same-boot UID reuse window and keeping the UI list live.
 */
class PackageChangeReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        val replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)
        val isRemoved = action == Intent.ACTION_PACKAGE_FULLY_REMOVED ||
            (action == Intent.ACTION_PACKAGE_REMOVED && !replacing)
        val isAdded = action == Intent.ACTION_PACKAGE_ADDED && !replacing
        val isReplaced = action == Intent.ACTION_PACKAGE_REPLACED
        if (!isRemoved && !isAdded && !isReplaced) return

        val uid = intent.getIntExtra(Intent.EXTRA_UID, -1)
        val pkg = intent.data?.schemeSpecificPart ?: return
        if (uid < 10_000) return

        val app = context.applicationContext as? PhaseRootApp ?: return
        val container = app.container
        val repo = container.repository
        container.appIconCache.evict(pkg)

        if (isRemoved) {
            repo.notifyPackageChanged(
                PackageChangeEvent(
                    action = action,
                    packageName = pkg,
                    uid = uid,
                    isRemoved = true,
                    settled = false,
                ),
            )
            val dedupKey = "$uid:$pkg:remove"
            val now = System.currentTimeMillis()
            val prev = recentRevocations.put(dedupKey, now)
            if (prev != null && now - prev < 1500L) {
                return
            }
        }

        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                if (isAdded) {
                    repo.notifyPackageChanged(
                        PackageChangeEvent(
                            action = action,
                            packageName = pkg,
                            uid = uid,
                            isRemoved = false,
                            settled = true,
                        ),
                    )
                    return@launch
                }

                val rules = (repo.getPolicyList() as? BridgeResult.Success)?.data.orEmpty()
                val matches = rules.filter { it.uid == uid || it.packageName == pkg }
                if (matches.isNotEmpty()) {
                    if (isRemoved) {
                        for (rule in matches) {
                            repo.removePolicy(rule.uid, rule.packageName)
                        }
                    }
                    repo.reconcilePolicies()
                }

                repo.notifyPackageChanged(
                    PackageChangeEvent(
                        action = action,
                        packageName = pkg,
                        uid = uid,
                        isRemoved = isRemoved,
                        settled = true,
                    ),
                )
            } catch (e: Throwable) {
                Log.w(TAG, "package change revoke failed: ${e.message}")
            } finally {
                pending.finish()
            }
        }
    }

    companion object {
        private const val TAG = "PhaseRootPkgChange"
        private val recentRevocations = ConcurrentHashMap<String, Long>()

        fun register(context: Context) {
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_PACKAGE_ADDED)
                addAction(Intent.ACTION_PACKAGE_FULLY_REMOVED)
                addAction(Intent.ACTION_PACKAGE_REMOVED)
                addAction(Intent.ACTION_PACKAGE_REPLACED)
                addDataScheme("package")
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.registerReceiver(PackageChangeReceiver(), filter, Context.RECEIVER_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                context.registerReceiver(PackageChangeReceiver(), filter)
            }
        }
    }
}
