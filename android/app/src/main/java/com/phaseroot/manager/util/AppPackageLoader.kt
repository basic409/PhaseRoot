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
    private val rootFallback: (suspend (Int) -> List<InstalledAppInfo>)? = null,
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
            val pmApps: List<ApplicationInfo> = runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstalledApplications(0)
                }
            }.getOrElse { emptyList() }

            val pmLoaded: List<InstalledAppInfo> = pmApps.map { appInfo -> toInfo(pm, appInfo) }
            val pmNonManager = pmLoaded.count { !isManagerPackageName(it.packageName) }
            val pmNonManagerUser = pmLoaded.count { !isManagerPackageName(it.packageName) && !it.isSystemApp }

            var loaded: List<InstalledAppInfo> = pmLoaded
            val needsRootFallback = pmLoaded.isEmpty() || pmNonManager <= 3 || pmNonManagerUser == 0
            if (needsRootFallback && rootFallback != null) {
                val rootList = runCatching { rootFallback.invoke(currentUserId) }.getOrNull().orEmpty()
                if (rootList.isNotEmpty()) {
                    val merged = LinkedHashMap<String, InstalledAppInfo>(rootList.size + pmLoaded.size)
                    for (app in pmLoaded) {
                        merged["${app.uid}:${app.packageName}"] = app
                    }
                    for (app in rootList) {
                        val key = "${app.uid}:${app.packageName}"
                        if (key in merged) continue
                        val enriched = runCatching {
                            @Suppress("DEPRECATION")
                            val ai = pm.getApplicationInfo(app.packageName, 0)
                            toInfo(pm, ai)
                        }.getOrNull()
                        merged[key] = enriched ?: app
                    }
                    loaded = merged.values.toList()
                }
            }

            val sorted = loaded.sortedWith(
                compareBy<InstalledAppInfo> { it.isSystemApp }
                    .thenBy { it.label.lowercase() },
            )
            if (sorted.count { !isManagerPackageName(it.packageName) } > 3) {
                cachedApps = sorted
            }
            sorted
        }
    }

    private fun toInfo(pm: PackageManager, appInfo: ApplicationInfo): InstalledAppInfo {
        val label = runCatching { pm.getApplicationLabel(appInfo).toString() }
            .getOrDefault(appInfo.packageName)
        val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        return InstalledAppInfo(
            uid = appInfo.uid,
            packageName = appInfo.packageName,
            label = label,
            isSystemApp = isSystem,
        )
    }

    private fun isManagerPackageName(pkg: String): Boolean =
        pkg == "com.phaseroot.manager" || pkg.startsWith("com.phaseroot.manager.")
}
