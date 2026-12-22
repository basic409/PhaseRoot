// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.AdaptiveIconDrawable
import android.graphics.drawable.Drawable
import android.util.LruCache
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.roundToInt
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Bounded, package-keyed, request-deduplicated application icon cache.
 * Renders icons lazily on a bounded background dispatcher instead of eagerly decoding 400+ Drawables.
 */
class AppIconCache(
    private val context: Context,
) {
    private val cache = LruCache<String, ImageBitmap>(260)
    private val inFlight = ConcurrentHashMap<String, Deferred<ImageBitmap?>>()

    @OptIn(ExperimentalCoroutinesApi::class)
    private val iconDispatcher = Dispatchers.IO.limitedParallelism(6)

    fun getCached(packageName: String): ImageBitmap? = cache.get(packageName)

    fun evict(packageName: String) {
        cache.remove(packageName)
    }

    suspend fun load(packageName: String, sizePx: Int = 112): ImageBitmap? {
        cache.get(packageName)?.let { return it }

        val existing = inFlight[packageName]
        if (existing != null) {
            return existing.await()
        }

        val created = CompletableDeferred<ImageBitmap?>()
        val raced = inFlight.putIfAbsent(packageName, created)
        if (raced != null) {
            return raced.await()
        }

        return try {
            val bitmap = withContext(iconDispatcher) {
                cache.get(packageName) ?: runCatching {
                    val drawable = context.packageManager.getApplicationIcon(packageName)
                    renderDrawableToBitmap(drawable, sizePx)?.asImageBitmap()?.also { img ->
                        // Warm GPU texture upload off the main thread so first scroll frame never stalls.
                        img.prepareToDraw()
                    }
                }.getOrNull()
            }
            if (bitmap != null) {
                cache.put(packageName, bitmap)
            }
            created.complete(bitmap)
            bitmap
        } catch (t: Throwable) {
            created.complete(null)
            null
        } finally {
            inFlight.remove(packageName, created)
        }
    }

    fun prewarm(scope: CoroutineScope, packageNames: List<String>, sizePx: Int = 112) {
        val uncached = packageNames.asSequence()
            .filter { it.isNotBlank() && cache.get(it) == null }
            .distinct()
            .take(28)
            .toList()
        if (uncached.isEmpty()) return
        scope.launch(iconDispatcher) {
            for (pkg in uncached) {
                launch { load(pkg, sizePx) }
            }
        }
    }

    companion object {
        /**
         * Safely clones and renders a PackageManager Drawable into a square ARGB_8888 bitmap.
         * - Clones via constantState.newDrawable().mutate() so shared PackageManager drawable state
         *   is never mutated across concurrent icon loads.
         * - Draws AdaptiveIconDrawable background/foreground layers with 25% bleed so transparent
         *   cutout corners are filled instead of showing the surface behind the icon.
         * - Preserves aspect ratio for non-square legacy icons instead of stretching them.
         */
        fun renderDrawableToBitmap(drawable: Drawable, sizePx: Int): Bitmap? = runCatching {
            val safeSize = sizePx.coerceIn(48, 192)
            val copy = (drawable.constantState?.newDrawable()?.mutate() ?: drawable.mutate())
            val bmp = Bitmap.createBitmap(safeSize, safeSize, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            if (copy is AdaptiveIconDrawable) {
                val inset = (safeSize * 0.25f).roundToInt()
                val bounds = android.graphics.Rect(-inset, -inset, safeSize + inset, safeSize + inset)
                copy.background?.let { bg ->
                    bg.setBounds(bounds)
                    bg.draw(canvas)
                }
                copy.foreground?.let { fg ->
                    fg.setBounds(bounds)
                    fg.draw(canvas)
                }
            } else {
                val iw = copy.intrinsicWidth
                val ih = copy.intrinsicHeight
                if (iw > 0 && ih > 0 && iw != ih) {
                    val scale = safeSize.toFloat() / maxOf(iw, ih).toFloat()
                    val dw = (iw * scale).roundToInt().coerceAtLeast(1)
                    val dh = (ih * scale).roundToInt().coerceAtLeast(1)
                    val left = (safeSize - dw) / 2
                    val top = (safeSize - dh) / 2
                    copy.setBounds(left, top, left + dw, top + dh)
                } else {
                    copy.setBounds(0, 0, safeSize, safeSize)
                }
                copy.draw(canvas)
            }
            bmp
        }.getOrNull()
    }
}
