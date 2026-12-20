// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

data class BootImageMetadata(
    val displayName: String,
    val sizeBytes: Long,
    val headerVersion: Int?,
    val kernelSizeBytes: Long,
    val ramdiskSizeBytes: Long,
    val signatureSizeBytes: Long,
    val sha256: String,
    val issue: String?,
) {
    val isValidAndroidBoot: Boolean get() = issue == null
    val sizeLabel: String get() = "%.1f MiB".format(sizeBytes / (1024.0 * 1024.0))
    val kernelSizeLabel: String get() = "%.1f MiB".format(kernelSizeBytes / (1024.0 * 1024.0))
}

// Keep this parser independent of Android so the same code can be tested on the host.
internal fun inspectBootImageStream(
    input: InputStream,
    displayName: String,
    checkCancellation: () -> Unit = {},
): BootImageMetadata {
    val header = ByteArray(1584)
    val buffer = ByteArray(64 * 1024)
    val digest = MessageDigest.getInstance("SHA-256")
    var headerRead = 0
    var totalBytes = 0L
    while (true) {
        checkCancellation()
        val count = input.read(buffer)
        if (count < 0) break
        if (headerRead < header.size) {
            val copy = minOf(count, header.size - headerRead)
            buffer.copyInto(header, headerRead, 0, copy)
            headerRead += copy
        }
        digest.update(buffer, 0, count)
        totalBytes += count
    }

    val sha256 = digest.digest().joinToString("") { "%02x".format(it) }
    var version: Int? = null
    var kernelBytes = 0L
    var ramdiskBytes = 0L
    var signatureBytes = 0L

    val issue = when {
        headerRead < 8 || !header.copyOf(8).contentEquals("ANDROID!".toByteArray(Charsets.US_ASCII)) ->
            "未识别 Android Boot 镜像"
        headerRead < 44 -> "镜像头部不完整"
        else -> {
            val fields = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
            val detectedVersion = fields.getInt(40)
            version = detectedVersion
            val headerSize = when (detectedVersion) {
                3 -> 1580
                4 -> 1584
                else -> null
            }
            when {
                headerSize == null -> "当前预检支持 Boot Image v3 和 v4"
                fields.getInt(20) != headerSize -> "镜像头部长度与版本不符"
                headerRead < headerSize -> "镜像头部不完整"
                else -> {
                    kernelBytes = fields.getInt(8).toUInt().toLong()
                    ramdiskBytes = fields.getInt(12).toUInt().toLong()
                    if (detectedVersion == 4) {
                        signatureBytes = fields.getInt(1580).toUInt().toLong()
                    }
                    // The header cannot declare more data than the entire file can hold.
                    if (headerSize + kernelBytes + ramdiskBytes + signatureBytes > totalBytes) {
                        "镜像文件小于头部声明的最小长度"
                    } else {
                        null
                    }
                }
            }
        }
    }
    return BootImageMetadata(
        displayName, totalBytes, version, kernelBytes, ramdiskBytes, signatureBytes, sha256, issue,
    )
}
