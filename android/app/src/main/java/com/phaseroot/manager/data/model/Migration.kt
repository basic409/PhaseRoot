// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.model

import org.json.JSONObject

/**
 * One leftover tree from a previous root manager.
 *
 * Users move here from KernelSU, APatch or Magisk. Those managers keep private trees and also claim
 * the shared module directories, so two managers on one device means double execution and modules
 * that half work. The first connection reports them and asks before anything is removed.
 */
data class MigrationEntry(
    val name: String,
    val path: String,
    val owner: String,
    val kind: String,
    val bytes: Long,
    val entries: Int,
    val shared: Boolean,
) {
    val displayOwner: String
        get() = when (owner) {
            "kernelsu" -> "KernelSU"
            "apatch" -> "APatch"
            "magisk" -> "Magisk"
            "zygisk" -> "Zygisk"
            "foreign" -> "第三方框架"
            "shared" -> "共享模块目录"
            else -> owner
        }
}

data class MigrationReport(
    val root: String,
    val selfPresent: Boolean,
    val askedBefore: Boolean,
    val detections: List<MigrationEntry>,
) {
    companion object {
        fun parse(json: JSONObject): MigrationReport {
            val array = json.optJSONArray("detections")
            val list = buildList {
                for (i in 0 until (array?.length() ?: 0)) {
                    val obj = array?.optJSONObject(i) ?: continue
                    add(
                        MigrationEntry(
                            name = obj.optString("name"),
                            path = obj.optString("path"),
                            owner = obj.optString("owner"),
                            kind = obj.optString("kind"),
                            bytes = obj.optLong("bytes", 0L),
                            entries = obj.optInt("entries", 0),
                            shared = obj.optBoolean("shared", false),
                        ),
                    )
                }
            }
            return MigrationReport(
                root = json.optString("root"),
                selfPresent = json.optBoolean("self_present", false),
                askedBefore = json.optBoolean("asked_before", false),
                detections = list,
            )
        }
    }
}

data class MigrationCleanResult(
    val removed: List<String>,
    val refused: List<String>,
    val failed: List<String>,
    val state: String = if (failed.isEmpty() && refused.isEmpty()) "cleaned" else "partial",
) {
    val isComplete: Boolean
        get() = state == "cleaned" && failed.isEmpty() && refused.isEmpty()

    companion object {
        fun parse(json: JSONObject): MigrationCleanResult {
            fun strings(key: String): List<String> {
                val array = json.optJSONArray(key) ?: return emptyList()
                return buildList {
                    for (i in 0 until array.length()) {
                        when (val item = array.opt(i)) {
                            is JSONObject -> add(item.optString("path") + " (" + item.optString("reason") + ")")
                            is String -> add(item)
                        }
                    }
                }
            }
            val removed = strings("removed")
            val refused = strings("refused")
            val failed = strings("failed")
            val rawState = json.optString("state", "").ifBlank {
                if (failed.isEmpty() && refused.isEmpty()) "cleaned" else "partial"
            }
            return MigrationCleanResult(
                removed = removed,
                refused = refused,
                failed = failed,
                state = rawState,
            )
        }
    }
}
