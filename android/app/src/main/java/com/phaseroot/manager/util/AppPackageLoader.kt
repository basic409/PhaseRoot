// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import androidx.compose.runtime.Immutable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Immutable
data class InstalledAppInfo(
    val uid: Int,
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
)

class AppPackageLoader(
    private val context: Context,
) {
    @Volatile
    private var cachedApps: List<InstalledAppInfo>? = null

    val currentUserId: Int
        get() = Process.myUid() / 100_000

    fun invalidateCache() {
        cachedApps = null
    }

    suspend fun loadInstalledApps(forceRefresh: Boolean = false): List<InstalledAppInfo> {
        if (!forceRefresh) {
            cachedApps?.let { return it }
        }
        return withContext(Dispatchers.IO) {
            if (!forceRefresh) {
                cachedApps?.let { return@withContext it }
            }
            val pm = context.packageManager
            val apps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledApplications(0)
            }
            val loaded = apps.map { appInfo ->
                val label = runCatching { pm.getApplicationLabel(appInfo).toString() }
                    .getOrDefault(appInfo.packageName)
                val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                InstalledAppInfo(
                    uid = appInfo.uid,
                    packageName = appInfo.packageName,
                    label = label,
                    isSystemApp = isSystem,
                )
            }.sortedWith(
                compareBy<InstalledAppInfo> { it.isSystemApp }
                    .thenBy { it.label.lowercase() },
            )
            cachedApps = loaded
            loaded
        }
    }
}
