// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class BootDirectFlasherTest {

    private fun tempDir(prefix: String): File =
        Files.createTempDirectory(prefix).toFile().apply { deleteOnExit() }

    private fun writeFakeImage(file: File, bytes: Int = 8192) {
        file.parentFile?.mkdirs()
        val buf = ByteArray(bytes) { 0x41 }
        file.writeBytes(buf)
    }

    private class FakeExecutor : DirectCommandExecutor {
        val suResults = mutableMapOf<String, Boolean>()
        val prctlCalls = mutableListOf<List<String>>()
        var slotInfoHandler: () -> Triple<Int, String, String> = { Triple(0, "", "") }
        var prctlHandler: (List<String>) -> Triple<Int, String, String> = { Triple(0, """{"ok":true}""", "") }
        var ksuInspectHandler: (File) -> Pair<Boolean, String>? = { false to "" }
        var foreignInspectHandler: ((File) -> ForeignRamdiskInspect?)? = null
        var ksuRestoreHandler: (File, File) -> Boolean = { _, out ->
            out.parentFile?.mkdirs()
            out.writeBytes(ByteArray(8192) { 0x53 })
            true
        }
        var patchHandler: (File, File) -> Triple<Boolean, String?, String?> = { _, out ->
            out.parentFile?.mkdirs()
            out.writeBytes(ByteArray(8192) { 0x50 })
            Triple(true, "patched ok", null)
        }
        var unpatchHandler: (File, File) -> Triple<Boolean, String?, String?> = { _, out ->
            out.parentFile?.mkdirs()
            out.writeBytes(ByteArray(8192) { 0x55 })
            Triple(true, "unpatched ok", null)
        }

        override fun runSuProbe(path: String, timeoutSeconds: Long): Boolean =
            suResults[path] ?: false

        override fun runPrctl(
            channel: DirectRootChannel,
            prctl: File,
            vararg bootArgs: String,
            stdinText: String?,
            timeoutSeconds: Long,
        ): Triple<Int, String, String> {
            val args = bootArgs.toList()
            prctlCalls += args
            if (args.firstOrNull() == "slot-info") return slotInfoHandler()
            return prctlHandler(args)
        }

        override fun inspectKsuBoot(file: File): Pair<Boolean, String>? = ksuInspectHandler(file)

        override fun inspectForeignRamdisk(file: File): ForeignRamdiskInspect? =
            foreignInspectHandler?.invoke(file) ?: super.inspectForeignRamdisk(file)

        override fun restoreKsuBoot(inputFile: File, outFile: File): Boolean =
            ksuRestoreHandler(inputFile, outFile)

        override fun unpatchBoot(inputFile: File, outFile: File): Triple<Boolean, String?, String?> =
            unpatchHandler(inputFile, outFile)

        override fun patchBoot(
            inputFile: File,
            outFile: File,
            entryId: Int,
            secretsName: String?,
            secretsRaw: ByteArray,
            autoRepatch: Boolean,
            saveUnpatchedFile: File?,
        ): Triple<Boolean, String?, String?> = patchHandler(inputFile, outFile)
    }

    private fun makeFlasher(exec: FakeExecutor, cacheRoot: File): BootDirectFlasher {
        val fakePrctl = File(cacheRoot, "libprctl.so").apply { parentFile?.mkdirs(); writeText("bin") }
        return BootDirectFlasher(
            cacheRoot = cacheRoot,
            prctlProvider = { fakePrctl },
            uidProvider = { 10001 },
            executor = exec,
            bundledStubFpOverride = "01234567",
        )
    }

    private val channel = DirectRootChannel.ExternalSu("/system/bin/su", "KernelSU")

    @Test
    fun external_su_probe_rejects_nonzero_exit_even_with_uid0_output() {
        val exec = FakeExecutor().apply {
            suResults["/system/bin/su"] = false
            suResults["/data/adb/ksu/bin/su"] = true
        }
        val flasher = makeFlasher(exec, tempDir("pr-su-probe"))
        val detected = flasher.detectExternalSu()
        assertEquals(DirectRootChannel.ExternalSu("/data/adb/ksu/bin/su", "Root su").suPath, detected?.suPath)
    }

    @Test
    fun slot_info_unknown_boot_inspect_blocks_flashing() {
        val cache = tempDir("pr-unknown-boot")
        val exec = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    1,
                    """{"slot":"_b","slot_suffix":"_b","device":"/dev/block/boot_b","partition_bytes":104857600,"patched":null,"patched_state":"unknown","inspect_error":"unsupported boot header version 2","entry_id":null,"kdf_profile":null,"stub_fp":"","sha256":"","has_stock_backup":false,"backup_path":"","backup_sha256":"","has_init_boot":false,"init_boot_device":"","init_boot_bytes":0}""",
                    "active boot inspection failed: unsupported boot header version 2",
                )
            }
        }
        val flasher = makeFlasher(exec, cache)
        val info = flasher.querySlotInfoCore(channel, "01234567", checkInitBoot = true).getOrThrow()
        assertEquals(BootInspectState.UNKNOWN, info.bootInspectState)
        assertTrue(info.isFlashBlockedByCheck)
        assertEquals(KernelUpdateState.UNKNOWN, info.updateState)

        // Running direct flash must block before any flash call.
        val events = runBlocking {
            flasher.runDirectPatchAndFlashCore(
                channel = channel,
                sourceBootFile = null,
                bundledStubFp = "01234567",
                entryId = 10,
                secretsName = "k",
                secretsRaw = ByteArray(16) { 1 },
            ).toList()
        }
        assertTrue(events.any { it.error?.contains("已阻止刷写") == true })
        assertFalse(exec.prctlCalls.any { it.firstOrNull() == "flash" })
    }

    @Test
    fun init_boot_check_failure_never_maps_to_clean_and_blocks_flashing() {
        // Case A: dump fails -> CHECK_FAILED (not CLEAN)
        val cacheA = tempDir("pr-init-dump-fail")
        val execA = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_b","slot_suffix":"_b","device":"/dev/block/boot_b","partition_bytes":104857600,"patched":false,"patched_state":"unpatched","inspect_error":"","entry_id":null,"kdf_profile":null,"stub_fp":"","sha256":"","has_stock_backup":false,"backup_path":"","backup_sha256":"","has_init_boot":true,"init_boot_device":"/dev/block/by-name/init_boot_b","init_boot_bytes":8388608}""",
                    "",
                )
            }
            prctlHandler = { args ->
                if (args.firstOrNull() == "dump") Triple(1, "", "permission denied") else Triple(0, "{}", "")
            }
        }
        val flasherA = makeFlasher(execA, cacheA)
        val infoA = flasherA.querySlotInfoCore(channel, "5b4fed1d", checkInitBoot = true).getOrThrow()
        assertEquals(InitBootCheckState.CHECK_FAILED, infoA.initBootCheckState)
        assertFalse(infoA.initBootKsuPatched)
        assertTrue(infoA.isFlashBlockedByCheck)

        val eventsA = runBlocking {
            flasherA.flashExistingArtifactCore(
                channel = channel,
                artifact = PatchArtifact(File(cacheA, "p.img").apply { writeBytes(ByteArray(8192)) }, "a".repeat(64), 8192),
                bundledStubFp = "01234567",
            ).toList()
        }
        assertTrue(eventsA.any { it.error?.contains("已阻止刷写") == true })
        assertFalse(execA.prctlCalls.any { it.firstOrNull() == "flash" })

        // Case B: dump succeeds, parser returns null (corrupt/timeout) -> CHECK_FAILED
        val cacheB = tempDir("pr-init-parse-null")
        val execB = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_b","slot_suffix":"_b","device":"/dev/block/boot_b","partition_bytes":104857600,"patched":false,"patched_state":"unpatched","inspect_error":"","entry_id":null,"kdf_profile":null,"stub_fp":"","sha256":"","has_stock_backup":false,"backup_path":"","backup_sha256":"","has_init_boot":true,"init_boot_device":"/dev/block/by-name/init_boot_b","init_boot_bytes":8388608}""",
                    "",
                )
            }
            prctlHandler = { args ->
                if (args.firstOrNull() == "dump") {
                    val outIdx = args.indexOf("--out")
                    if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                    Triple(0, """{"bytes":8192}""", "")
                } else {
                    Triple(0, "{}", "")
                }
            }
            ksuInspectHandler = { null }
        }
        val flasherB = makeFlasher(execB, cacheB)
        val infoB = flasherB.querySlotInfoCore(channel, "5b4fed1d", checkInitBoot = true).getOrThrow()
        assertEquals(InitBootCheckState.CHECK_FAILED, infoB.initBootCheckState)
        assertTrue(infoB.isFlashBlockedByCheck)
    }

    @Test
    fun dual_partition_init_boot_failure_triggers_verified_boot_rollback() {
        val cache = tempDir("pr-rollback-ok")
        val exec = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_b","slot_suffix":"_b","device":"/dev/block/boot_b","partition_bytes":104857600,"patched":true,"patched_state":"patched","inspect_error":"","entry_id":10,"kdf_profile":1,"stub_fp":"old12345","sha256":"","has_stock_backup":true,"backup_path":"/data/stock.img","backup_sha256":"${"b".repeat(64)}","has_init_boot":true,"init_boot_device":"/dev/block/by-name/init_boot_b","init_boot_bytes":8388608}""",
                    "",
                )
            }
            prctlHandler = { args ->
                when (args.firstOrNull()) {
                    "dump" -> {
                        val outIdx = args.indexOf("--out")
                        if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                        Triple(0, """{"bytes":8192}""", "")
                    }
                    "flash" -> {
                        val partIdx = args.indexOf("--partition")
                        val part = if (partIdx >= 0) args[partIdx + 1] else ""
                        if (part == "init_boot") {
                            Triple(1, "", "init_boot write failed")
                        } else {
                            Triple(0, """{"flashed":true,"partition":"boot","sha256":"abc123"}""", "")
                        }
                    }
                    "restore" -> Triple(0, """{"restored":true,"partition":"boot","sha256":"${"b".repeat(64)}"}""", "")
                    else -> Triple(0, "{}", "")
                }
            }
            ksuInspectHandler = { true to "c".repeat(40) }
            ksuRestoreHandler = { _, out ->
                out.parentFile?.mkdirs()
                writeFakeImage(out, 8192)
                true
            }
        }
        val flasher = makeFlasher(exec, cache)
        val events = runBlocking {
            flasher.runDirectPatchAndFlashCore(
                channel = channel,
                sourceBootFile = null,
                bundledStubFp = "01234567",
                entryId = 10,
                secretsName = "k",
                secretsRaw = ByteArray(16) { 1 },
            ).toList()
        }
        val failure = events.last()
        assertTrue(failure.rollbackAttempted)
        assertTrue(failure.rollbackSucceeded)
        assertFalse(failure.needsManualRecovery)
        assertTrue(failure.rollbackSummary?.contains("已自动回滚") == true)
        assertTrue(exec.prctlCalls.any { it.firstOrNull() == "restore" && it.contains("boot") })
    }

    @Test
    fun dual_partition_rollback_failure_surfaces_manual_recovery_state() {
        val cache = tempDir("pr-rollback-fail")
        val exec = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_b","slot_suffix":"_b","device":"/dev/block/boot_b","partition_bytes":104857600,"patched":true,"patched_state":"patched","inspect_error":"","entry_id":10,"kdf_profile":1,"stub_fp":"old12345","sha256":"","has_stock_backup":true,"backup_path":"/data/stock.img","backup_sha256":"${"b".repeat(64)}","has_init_boot":true,"init_boot_device":"/dev/block/by-name/init_boot_b","init_boot_bytes":8388608}""",
                    "",
                )
            }
            prctlHandler = { args ->
                when (args.firstOrNull()) {
                    "dump" -> {
                        val outIdx = args.indexOf("--out")
                        if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                        Triple(0, """{"bytes":8192}""", "")
                    }
                    "flash" -> {
                        val partIdx = args.indexOf("--partition")
                        val part = if (partIdx >= 0) args[partIdx + 1] else ""
                        if (part == "init_boot") Triple(1, "", "init_boot write failed")
                        else Triple(0, """{"flashed":true,"partition":"boot","sha256":"abc123"}""", "")
                    }
                    "restore" -> Triple(1, "", "rollback write failed")
                    else -> Triple(0, "{}", "")
                }
            }
            ksuInspectHandler = { true to "c".repeat(40) }
            ksuRestoreHandler = { _, out ->
                out.parentFile?.mkdirs()
                writeFakeImage(out, 8192)
                true
            }
        }
        val flasher = makeFlasher(exec, cache)
        val events = runBlocking {
            flasher.runDirectPatchAndFlashCore(
                channel = channel,
                sourceBootFile = null,
                bundledStubFp = "01234567",
                entryId = 10,
                secretsName = "k",
                secretsRaw = ByteArray(16) { 1 },
            ).toList()
        }
        val failure = events.last()
        assertTrue(failure.rollbackAttempted)
        assertFalse(failure.rollbackSucceeded)
        assertTrue(failure.needsManualRecovery)
        assertTrue(failure.recoveryCommands.isNotEmpty())
        assertTrue(failure.recoveryCommands.any { it.contains("fastboot flash boot") })
    }

    @Test
    fun payload_version_mismatch_triggers_update_available_even_when_stub_fp_matches() {
        val exec = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_b","slot_suffix":"_b","device":"/dev/block/boot_b","partition_bytes":104857600,"patched":true,"patched_state":"patched","inspect_error":"","entry_id":10,"kdf_profile":1,"stub_fp":"01234567","payload_version":3,"sha256":"","has_stock_backup":true,"backup_path":"/data/stock.img","backup_sha256":"${"b".repeat(64)}","has_init_boot":false,"init_boot_device":"","init_boot_bytes":0}""",
                    "",
                )
            }
        }
        val flasher = makeFlasher(exec, tempDir("pr-ver-diff"))
        val info = flasher.querySlotInfoCore(channel, "01234567", checkInitBoot = false).getOrThrow()
        assertEquals(3, info.installedPayloadVersion)
        assertEquals(KernelUpdateState.UPDATE_AVAILABLE, info.updateState)

        // When both version code and stub fingerprint match, state is UP_TO_DATE.
        val matching = info.copy(
            installedPayloadVersion = info.appVersionCode,
            installedStubFp = info.bundledStubFp,
        )
        assertEquals(KernelUpdateState.UP_TO_DATE, matching.updateState)
    }

    @Test
    fun complete_uninstall_uses_stock_backup_and_cleans_local_state() {
        val cache = tempDir("pr-uninst-backup")
        var localCleaned = false
        val stockSha = "a".repeat(64)
        val exec = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_a","slot_suffix":"_a","device":"/dev/block/boot_a","partition_bytes":104857600,"patched":true,"patched_state":"patched","inspect_error":"","entry_id":10,"kdf_profile":1,"stub_fp":"01234567","sha256":"","has_stock_backup":true,"backup_path":"/data/adb/phaseroot/boot_backups/stock_boot_a.img","backup_sha256":"$stockSha","has_init_boot":false,"init_boot_device":"","init_boot_bytes":0}""",
                    "",
                )
            }
            prctlHandler = { args ->
                when (args.firstOrNull()) {
                    "uninstall" -> Triple(
                        0,
                        """{"uninstalled":true,"partition":"boot","slot":"_a","device":"/dev/block/boot_a","bytes":8192,"sha256":"$stockSha","verified":true,"modules_stopped":1,"daemon_stopped":true,"privacy_reverted":2,"privacy_failed":0,"removed_artifacts":3,"state_removed":true,"foreign_removed":1,"keystore":{"checked":2,"repaired_owner":0,"repaired_mode":0,"repaired_label":0},"keystore_error":null}""",
                        "",
                    )
                    else -> Triple(0, "{}", "")
                }
            }
        }
        val flasher = makeFlasher(exec, cache)
        val events = runBlocking {
            flasher.runCompleteUninstallCore(
                channel = channel,
                bundledStubFp = "01234567",
                customStockFile = null,
                cleanForeign = true,
                onCleanLocalState = { localCleaned = true },
            ).toList()
        }
        val done = events.last()
        assertTrue(done.completed)
        assertEquals(stockSha, done.verifiedSha256)
        assertEquals("boot", done.restoredPartition)
        assertTrue(localCleaned)
        val uninstallCall = exec.prctlCalls.first { it.firstOrNull() == "uninstall" }
        assertTrue(uninstallCall.contains("--clean-foreign"))
        assertFalse(uninstallCall.contains("--stock-image"))
        assertFalse(exec.prctlCalls.any { it.firstOrNull() == "dump" })
    }

    @Test
    fun complete_uninstall_falls_back_to_unpatch_when_no_backup_exists() {
        val cache = tempDir("pr-uninst-unpatch")
        var unpatchCalled = false
        var localCleaned = false
        val exec = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_a","slot_suffix":"_a","device":"/dev/block/boot_a","partition_bytes":104857600,"patched":true,"patched_state":"patched","inspect_error":"","entry_id":10,"kdf_profile":1,"stub_fp":"01234567","sha256":"","has_stock_backup":false,"backup_path":"","backup_sha256":"","has_init_boot":false,"init_boot_device":"","init_boot_bytes":0}""",
                    "",
                )
            }
            prctlHandler = { args ->
                when (args.firstOrNull()) {
                    "dump" -> {
                        val outIdx = args.indexOf("--out")
                        if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                        Triple(0, """{"bytes":8192}""", "")
                    }
                    "uninstall" -> Triple(
                        0,
                        """{"uninstalled":true,"partition":"boot","slot":"_a","device":"/dev/block/boot_a","bytes":8192,"sha256":"${"b".repeat(64)}","verified":true,"modules_stopped":0,"daemon_stopped":false,"privacy_reverted":0,"privacy_failed":0,"removed_artifacts":2,"state_removed":true,"foreign_removed":0,"keystore":{"checked":1,"repaired_owner":0,"repaired_mode":0,"repaired_label":0},"keystore_error":null}""",
                        "",
                    )
                    else -> Triple(0, "{}", "")
                }
            }
            unpatchHandler = { input, out ->
                unpatchCalled = input.isFile
                out.parentFile?.mkdirs()
                out.writeBytes(ByteArray(8192) { 0x55 })
                Triple(true, "unpatched ok", null)
            }
        }
        val flasher = makeFlasher(exec, cache)
        val events = runBlocking {
            flasher.runCompleteUninstallCore(
                channel = channel,
                bundledStubFp = "01234567",
                customStockFile = null,
                cleanForeign = false,
                onCleanLocalState = { localCleaned = true },
            ).toList()
        }
        assertTrue(events.last().completed)
        assertTrue(unpatchCalled)
        assertTrue(localCleaned)
        val uninstallCall = exec.prctlCalls.first { it.firstOrNull() == "uninstall" }
        assertTrue(uninstallCall.contains("--stock-image"))
        assertTrue(uninstallCall.contains("--expect-sha256"))
        assertFalse(uninstallCall.contains("--clean-foreign"))
    }

    @Test
    fun complete_uninstall_failure_preserves_local_state() {
        val cache = tempDir("pr-uninst-fail")
        var localCleaned = false
        val exec = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_a","slot_suffix":"_a","device":"/dev/block/boot_a","partition_bytes":104857600,"patched":true,"patched_state":"patched","inspect_error":"","entry_id":10,"kdf_profile":1,"stub_fp":"01234567","sha256":"","has_stock_backup":true,"backup_path":"/data/stock.img","backup_sha256":"${"a".repeat(64)}","has_init_boot":false,"init_boot_device":"","init_boot_bytes":0}""",
                    "",
                )
            }
            prctlHandler = { args ->
                when (args.firstOrNull()) {
                    "uninstall" -> Triple(1, "", "boot flash failed")
                    else -> Triple(0, "{}", "")
                }
            }
        }
        val flasher = makeFlasher(exec, cache)
        val events = runBlocking {
            flasher.runCompleteUninstallCore(
                channel = channel,
                bundledStubFp = "01234567",
                customStockFile = null,
                cleanForeign = true,
                onCleanLocalState = { localCleaned = true },
            ).toList()
        }
        val last = events.last()
        assertFalse(last.completed)
        assertTrue(last.error?.contains("boot flash failed") == true)
        assertFalse(localCleaned)
    }

    @Test
    fun non_init_boot_device_strips_ksu_from_boot_ramdisk_before_patching() {
        val cache = tempDir("pr-boot-ksu-strip")
        var ksuRestoreCalled = false
        var patchedInputName = ""
        val exec = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_a","slot_suffix":"_a","device":"/dev/block/boot_a","partition_bytes":67108864,"patched":false,"patched_state":"unpatched","inspect_error":"","entry_id":null,"kdf_profile":null,"stub_fp":"","sha256":"","has_stock_backup":false,"backup_path":"","backup_sha256":"","has_init_boot":false,"init_boot_device":"","init_boot_bytes":0}""",
                    "",
                )
            }
            prctlHandler = { args ->
                when (args.firstOrNull()) {
                    "dump" -> {
                        val outIdx = args.indexOf("--out")
                        if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                        Triple(0, """{"bytes":8192}""", "")
                    }
                    "flash" -> Triple(0, """{"flashed":true,"partition":"boot","sha256":"abc123"}""", "")
                    else -> Triple(0, "{}", "")
                }
            }
            ksuInspectHandler = { true to "" }
            ksuRestoreHandler = { _, out ->
                ksuRestoreCalled = true
                out.parentFile?.mkdirs()
                writeFakeImage(out, 8192)
                true
            }
            patchHandler = { input, out ->
                patchedInputName = input.name
                out.parentFile?.mkdirs()
                writeFakeImage(out, 8192)
                Triple(true, "patched ok", null)
            }
        }
        val flasher = makeFlasher(exec, cache)
        val events = runBlocking {
            flasher.runDirectPatchAndFlashCore(
                channel = channel,
                sourceBootFile = null,
                bundledStubFp = "01234567",
                entryId = 10,
                secretsName = "k",
                secretsRaw = ByteArray(16) { 1 },
            ).toList()
        }
        assertTrue(events.last().completed)
        assertTrue(ksuRestoreCalled)
        assertEquals("ksu_cleaned_boot_a.img", patchedInputName)
        assertTrue(events.any { it.logLine.contains("已先剥离 boot_a ramdisk 中的 KernelSU") })
    }

    @Test
    fun magisk_init_boot_uses_magisk_backup_when_available_and_flashes_both() {
        val cache = tempDir("pr-magisk-init-bk")
        val sha1 = "a".repeat(40)
        var restoreCalled = false
        val exec = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_a","slot_suffix":"_a","device":"/dev/block/boot_a","partition_bytes":67108864,"patched":false,"patched_state":"unpatched","inspect_error":"","entry_id":null,"kdf_profile":null,"stub_fp":"","sha256":"","has_stock_backup":false,"backup_path":"","backup_sha256":"","has_init_boot":true,"init_boot_device":"/dev/block/by-name/init_boot_a","init_boot_bytes":8388608}""",
                    "",
                )
            }
            foreignInspectHandler = { file ->
                if (file.name.contains("init_boot")) ForeignRamdiskInspect(true, "magisk", sha1)
                else ForeignRamdiskInspect(false, "none", "")
            }
            prctlHandler = { args ->
                when (args.firstOrNull()) {
                    "dump" -> {
                        val outIdx = args.indexOf("--out")
                        if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                        Triple(0, """{"bytes":8192}""", "")
                    }
                    "find-magisk-backup" -> {
                        val outIdx = args.indexOf("--out")
                        if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                        Triple(0, """{"found":true,"bytes":8192,"sha256":"${"d".repeat(64)}"}""", "")
                    }
                    "flash" -> Triple(0, """{"flashed":true,"sha256":"abc123"}""", "")
                    else -> Triple(0, "{}", "")
                }
            }
            ksuRestoreHandler = { _, out ->
                restoreCalled = true
                writeFakeImage(out, 8192)
                true
            }
        }
        val flasher = makeFlasher(exec, cache)
        val info = flasher.querySlotInfoCore(channel, "01234567", checkInitBoot = true).getOrThrow()
        assertEquals(InitBootCheckState.MAGISK_PATCHED, info.initBootCheckState)
        assertEquals("magisk", info.initBootForeignManager)
        assertTrue(info.initBootKsuPatched)
        assertFalse(info.isFlashBlockedByCheck)

        val events = runBlocking {
            flasher.runDirectPatchAndFlashCore(
                channel = channel,
                sourceBootFile = null,
                bundledStubFp = "01234567",
                entryId = 10,
                secretsName = "k",
                secretsRaw = ByteArray(16) { 1 },
            ).toList()
        }
        assertTrue(events.last().completed)
        assertFalse(restoreCalled)
        assertTrue(exec.prctlCalls.any { it.firstOrNull() == "find-magisk-backup" && it.contains("init_boot") })
        assertTrue(events.last().initBootRestored)
        assertTrue(events.last().initBootRestoreMethod?.contains("Magisk 原厂备份") == true)
    }

    @Test
    fun magisk_boot_patched_restores_from_backup_or_strips_before_patching() {
        // Case 1: backup available on non-init_boot device.
        val cacheA = tempDir("pr-magisk-boot-bk")
        val sha1 = "b".repeat(40)
        var patchedInputA = ""
        val execA = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_a","slot_suffix":"_a","device":"/dev/block/boot_a","partition_bytes":67108864,"patched":false,"patched_state":"unpatched","inspect_error":"","entry_id":null,"kdf_profile":null,"stub_fp":"","sha256":"","has_stock_backup":false,"backup_path":"","backup_sha256":"","has_init_boot":false,"init_boot_device":"","init_boot_bytes":0}""",
                    "",
                )
            }
            foreignInspectHandler = { ForeignRamdiskInspect(true, "magisk", sha1) }
            prctlHandler = { args ->
                when (args.firstOrNull()) {
                    "dump" -> {
                        val outIdx = args.indexOf("--out")
                        if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                        Triple(0, """{"bytes":8192}""", "")
                    }
                    "find-magisk-backup" -> {
                        val outIdx = args.indexOf("--out")
                        if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                        Triple(0, """{"found":true,"bytes":8192,"sha256":"${"e".repeat(64)}"}""", "")
                    }
                    "flash" -> Triple(0, """{"flashed":true,"sha256":"abc123"}""", "")
                    else -> Triple(0, "{}", "")
                }
            }
            patchHandler = { input, out ->
                patchedInputA = input.name
                writeFakeImage(out, 8192)
                Triple(true, "patched ok", null)
            }
        }
        val flasherA = makeFlasher(execA, cacheA)
        val eventsA = runBlocking {
            flasherA.runDirectPatchAndFlashCore(
                channel = channel,
                sourceBootFile = null,
                bundledStubFp = "01234567",
                entryId = 10,
                secretsName = "k",
                secretsRaw = ByteArray(16) { 1 },
            ).toList()
        }
        assertTrue(eventsA.last().completed)
        assertEquals("ksu_cleaned_boot_a.img", patchedInputA)
        assertTrue(execA.prctlCalls.any { it.firstOrNull() == "find-magisk-backup" && it.contains("boot") })
        assertTrue(eventsA.any { it.logLine.contains("已从 Magisk 原厂备份还原 boot_a") })

        // Case 2: Android 13+ device with init_boot=clean but boot.img itself Magisk-patched, no backup -> strip.
        val cacheB = tempDir("pr-magisk-boot-strip")
        var strippedB = false
        val execB = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_a","slot_suffix":"_a","device":"/dev/block/boot_a","partition_bytes":67108864,"patched":false,"patched_state":"unpatched","inspect_error":"","entry_id":null,"kdf_profile":null,"stub_fp":"","sha256":"","has_stock_backup":false,"backup_path":"","backup_sha256":"","has_init_boot":true,"init_boot_device":"/dev/block/by-name/init_boot_a","init_boot_bytes":8388608}""",
                    "",
                )
            }
            foreignInspectHandler = { file ->
                if (file.name.contains("init_boot")) ForeignRamdiskInspect(false, "none", "")
                else ForeignRamdiskInspect(true, "magisk", sha1)
            }
            prctlHandler = { args ->
                when (args.firstOrNull()) {
                    "dump" -> {
                        val outIdx = args.indexOf("--out")
                        if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                        Triple(0, """{"bytes":8192}""", "")
                    }
                    "find-magisk-backup" -> Triple(0, """{"found":false}""", "")
                    "flash" -> Triple(0, """{"flashed":true,"sha256":"abc123"}""", "")
                    else -> Triple(0, "{}", "")
                }
            }
            ksuRestoreHandler = { _, out ->
                strippedB = true
                writeFakeImage(out, 8192)
                true
            }
        }
        val flasherB = makeFlasher(execB, cacheB)
        val eventsB = runBlocking {
            flasherB.runDirectPatchAndFlashCore(
                channel = channel,
                sourceBootFile = null,
                bundledStubFp = "01234567",
                entryId = 10,
                secretsName = "k",
                secretsRaw = ByteArray(16) { 1 },
            ).toList()
        }
        assertTrue(eventsB.last().completed)
        assertTrue(strippedB)
        assertTrue(eventsB.any { it.logLine.contains("已先剥离 boot_a 中的 Magisk 修改") })
    }

    @Test
    fun apatch_boot_uses_backup_or_unpatches_and_ksu_gki_prompts_stock_boot() {
        // Case 1: APatch backup hit
        val cacheA = tempDir("pr-apatch-bk")
        val execA = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_a","slot_suffix":"_a","device":"/dev/block/boot_a","partition_bytes":67108864,"patched":false,"patched_state":"unpatched","inspect_error":"","entry_id":null,"kdf_profile":null,"stub_fp":"","foreign_kernel":"apatch","sha256":"","has_stock_backup":false,"backup_path":"","backup_sha256":"","has_init_boot":false,"init_boot_device":"","init_boot_bytes":0}""",
                    "",
                )
            }
            foreignInspectHandler = { ForeignRamdiskInspect(false, "none", "", foreignKernel = "apatch") }
            prctlHandler = { args ->
                when (args.firstOrNull()) {
                    "dump" -> {
                        val outIdx = args.indexOf("--out")
                        if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                        Triple(0, """{"bytes":8192}""", "")
                    }
                    "find-apatch-backup" -> {
                        val outIdx = args.indexOf("--out")
                        if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                        Triple(0, """{"found":true,"bytes":8192,"sha256":"${"f".repeat(64)}"}""", "")
                    }
                    "flash" -> Triple(0, """{"flashed":true,"sha256":"abc123"}""", "")
                    else -> Triple(0, "{}", "")
                }
            }
        }
        val eventsA = runBlocking {
            makeFlasher(execA, cacheA).runDirectPatchAndFlashCore(
                channel = channel, sourceBootFile = null, bundledStubFp = "01234567",
                entryId = 10, secretsName = "k", secretsRaw = ByteArray(16) { 1 },
            ).toList()
        }
        assertTrue(eventsA.last().completed)
        assertTrue(execA.prctlCalls.any { it.firstOrNull() == "find-apatch-backup" })
        assertTrue(eventsA.any { it.logLine.contains("已从 APatch 原厂备份还原 boot_a") })

        // Case 2: APatch no backup -> pure-Rust restoreKsuBoot fallback
        val cacheB = tempDir("pr-apatch-strip")
        var strippedB = false
        val execB = FakeExecutor().apply {
            slotInfoHandler = execA.slotInfoHandler
            foreignInspectHandler = { ForeignRamdiskInspect(false, "none", "", foreignKernel = "apatch") }
            prctlHandler = { args ->
                when (args.firstOrNull()) {
                    "dump" -> {
                        val outIdx = args.indexOf("--out")
                        if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                        Triple(0, """{"bytes":8192}""", "")
                    }
                    "find-apatch-backup" -> Triple(0, """{"found":false}""", "")
                    "flash" -> Triple(0, """{"flashed":true,"sha256":"abc123"}""", "")
                    else -> Triple(0, "{}", "")
                }
            }
            ksuRestoreHandler = { _, out ->
                strippedB = true
                writeFakeImage(out, 8192)
                true
            }
        }
        val eventsB = runBlocking {
            makeFlasher(execB, cacheB).runDirectPatchAndFlashCore(
                channel = channel, sourceBootFile = null, bundledStubFp = "01234567",
                entryId = 10, secretsName = "k", secretsRaw = ByteArray(16) { 1 },
            ).toList()
        }
        assertTrue(eventsB.last().completed)
        assertTrue(strippedB)
        assertTrue(eventsB.any { it.logLine.contains("已先剥离 boot_a 中的 APatch (KernelPatch) 补丁") })

        // Case 3: KSU GKI built-in kernel blocks patching cleanly and prompts for stock boot.img
        val cacheC = tempDir("pr-ksu-gki")
        val execC = FakeExecutor().apply {
            slotInfoHandler = {
                Triple(
                    0,
                    """{"slot":"_a","slot_suffix":"_a","device":"/dev/block/boot_a","partition_bytes":67108864,"patched":false,"patched_state":"unpatched","inspect_error":"","entry_id":null,"kdf_profile":null,"stub_fp":"","foreign_kernel":"","sha256":"","has_stock_backup":false,"backup_path":"","backup_sha256":"","has_init_boot":false,"init_boot_device":"","init_boot_bytes":0}""",
                    "",
                )
            }
            foreignInspectHandler = {
                ForeignRamdiskInspect(false, "none", "", foreignKernel = "kernelsu-gki", ksuGkiSymbol = "ksu_handle_execveat")
            }
            prctlHandler = { args ->
                if (args.firstOrNull() == "dump") {
                    val outIdx = args.indexOf("--out")
                    if (outIdx >= 0) writeFakeImage(File(args[outIdx + 1]), 8192)
                    Triple(0, """{"bytes":8192}""", "")
                } else Triple(0, "{}", "")
            }
        }
        val eventsC = runBlocking {
            makeFlasher(execC, cacheC).runDirectPatchAndFlashCore(
                channel = channel, sourceBootFile = null, bundledStubFp = "01234567",
                entryId = 10, secretsName = "k", secretsRaw = ByteArray(16) { 1 },
            ).toList()
        }
        assertFalse(eventsC.last().completed)
        assertTrue(eventsC.last().error?.contains("选择本地原厂 boot.img") == true)
        assertFalse(execC.prctlCalls.any { it.firstOrNull() == "flash" })
    }
}
