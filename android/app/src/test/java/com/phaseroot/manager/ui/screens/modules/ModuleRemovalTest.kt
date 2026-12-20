// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.modules

import com.phaseroot.manager.data.model.L0Module
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ModuleRemovalTest {
    private val demo = L0Module(
        id = "example", name = "Example", version = "1", author = "", description = "",
        caps = 2L, capsHex = "0x2", entry = "run.sh", enabled = false,
    )

    @Test
    fun stoppedDisabledModuleCanBeRemoved() {
        val item = ModuleItemUi(demo)
        assertEquals(item, ModulesUiState(items = listOf(item), pendingRemoval = demo).removalTarget())
    }

    @Test
    fun runningAndBusyModulesCannotBeRemoved() {
        for (item in listOf(
            ModuleItemUi(demo.copy(running = true)),
            ModuleItemUi(demo, isRunning = true),
            ModuleItemUi(demo, isRemoving = true),
        )) {
            assertNull(ModulesUiState(items = listOf(item), pendingRemoval = demo).removalTarget())
        }
    }

    @Test
    fun missingOrReplacedModuleInvalidatesConfirmation() {
        val state = ModulesUiState(pendingRemoval = demo)
        assertNull(state.removalTarget())
        assertNull(state.copy(items = listOf(ModuleItemUi(demo.copy(version = "2")))).removalTarget())
        assertNull(state.copy(items = listOf(ModuleItemUi(demo.copy(id = "other")))).removalTarget())
    }
}
