// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager

import android.app.Application
import android.content.Context
import kotlinx.coroutines.launch
import java.io.File
import com.phaseroot.manager.data.bridge.DirectKernelBridgeClient
import com.phaseroot.manager.data.bridge.TokenStore
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.repo.PhaseRootRepository
import com.phaseroot.manager.util.AppIconCache
import com.phaseroot.manager.util.AppPackageLoader
import com.phaseroot.manager.util.AppUpdateManager
import com.phaseroot.manager.util.BootPatchEngine

class AppContainer(application: Application) {
    val appContext: Context = application.applicationContext
    val tokenStore: TokenStore = TokenStore(application)
    val directClient: DirectKernelBridgeClient = DirectKernelBridgeClient(
        tokenStore = tokenStore,
        // Unified with CLI / prctl on the same module root: `/data/adb/phaseroot`.
        //
        // Do **not** probe with `File("/data/adb/phaseroot").isDirectory` here: SELinux denies
        // app domains from searching `adb_data_file`, so the probe always returns false inside
        // the app process and would silently fall back to `filesDir`, causing boot stages to
        // find zero modules (observed `modules=0`).
        //
        // No probe is needed anyway: `prctl` lists the directory only after privilege escalation
        // (trusted cred mark), so it can access `/data/adb`; on uninitialized devices prctl
        // simply returns an empty list without error.
        storageDir = File("/data/adb/phaseroot"),
        suBinaryPath = File(application.applicationInfo.nativeLibraryDir, "libpr_su.so").absolutePath,
        prctlBinaryPath = File(application.applicationInfo.nativeLibraryDir, "libprctl.so").absolutePath,
        // Identity verification uses PackageManager: confirm package still exists, UID unchanged, and signature unchanged before replaying grants.
        appContext = application.applicationContext,
    )
    val repository: PhaseRootRepository = PhaseRootRepository(
        tokenStore = tokenStore,
        directClient = directClient,
    )
    val packageLoader: AppPackageLoader = AppPackageLoader(
        application,
        rootFallback = { userId ->
            when (val res = repository.listInstalledAppsElevated(userId)) {
                is BridgeResult.Success -> res.data
                is BridgeResult.Error -> emptyList()
            }
        },
    )
    val appIconCache: AppIconCache = AppIconCache(application)
    val bootPatchEngine: BootPatchEngine = BootPatchEngine(application)
    val appUpdateManager: AppUpdateManager = AppUpdateManager(application)
}

class PhaseRootApp : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
        // A killed process can leave plaintext passphrase temp files behind; clear them on start.
        runCatching {
            listOf("pass.tmp", "pass.config.tmp", "pass.seal.tmp").forEach { name ->
                File(noBackupFilesDir, name).takeIf { it.exists() }?.delete()
            }
        }
        // In addition to `BOOT_COMPLETED`, arm a persistent JobScheduler task for the boot trigger chain:
        // OEM ROMs (ColorOS on this device) skip broadcasts for apps not on the auto-start allowlist;
        // without this fallback, the kernel UID allowlist won't replay after reboot and root grants silently expire.
        BootStageJobService.arm(this)
        PackageChangeReceiver.register(this)
        // Ensure authorization daemon is running and perform **one** explicit reconciliation on app process start:
        // replay persisted rules back into runtime and revoke stale entries. List refreshes and status queries stay
        // read-only and do not mutate runtime state implicitly.
        kotlinx.coroutines.CoroutineScope(
            kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.IO,
        ).let { scope ->
            scope.launch {
                runCatching {
                    if (!container.repository.startDaemonFromVault()) {
                        val raw = container.repository.getRawPrivateKey().trim()
                        if (raw.isNotEmpty()) {
                            container.repository.startDaemon(raw)
                        }
                    }
                }
                runCatching { container.repository.reconcilePolicies() }
                runCatching {
                    val st = (container.repository.getBootPropStatus() as? BridgeResult.Success)?.data
                    if (st != null && st.persisted && !st.hardened) {
                        container.repository.propApplyPersisted()
                    }
                }
            }
        }
    }
}
