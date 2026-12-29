// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import android.content.Intent
import android.net.Uri
import android.os.Build

internal fun isSupportedModuleZipScheme(scheme: String?): Boolean =
    scheme.equals("content", ignoreCase = true) || scheme.equals("file", ignoreCase = true)

internal fun extractIncomingModuleZipUri(intent: Intent?): Uri? {
    if (intent == null) return null
    if ((intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0) return null

    val uri: Uri? = when (intent.action) {
        Intent.ACTION_VIEW -> {
            intent.data ?: intent.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.uri
        }
        Intent.ACTION_SEND -> {
            val streamed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
            }
            streamed ?: intent.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.uri
        }
        else -> null
    }
    return uri?.takeIf { isSupportedModuleZipScheme(it.scheme) }
}
