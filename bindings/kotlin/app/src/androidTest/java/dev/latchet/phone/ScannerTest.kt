package dev.latchet.phone

import android.content.Intent
import android.graphics.Bitmap
import android.os.Handler
import android.os.Looper
import android.view.PixelCopy
import android.view.SurfaceView
import android.view.View
import android.view.ViewGroup
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.*
import org.junit.Test

class ScannerTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    private fun preview(view: View): SurfaceView? = when (view) {
        is SurfaceView -> view
        is ViewGroup -> (0 until view.childCount).firstNotNullOfOrNull { preview(view.getChildAt(it)) }
        else -> null
    }

    @Test fun cameraShowsFramesAfterReturningFromHome() {
        val context = instrumentation.targetContext
        val launch = Intent(context, Main::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val activity = instrumentation.startActivitySync(launch)
        val root = activity.window.decorView
        fun awaitUi(condition: () -> Boolean) = runBlocking {
            withTimeout(15000) {
                var ready = false
                while (!ready) {
                    instrumentation.runOnMainSync { ready = condition() }
                    if (!ready) delay(100)
                }
            }
        }
        fun awaitFrame() {
            val bitmap = Bitmap.createBitmap(16, 16, Bitmap.Config.ARGB_8888)
            awaitUi {
                val surface = preview(root)
                surface != null && surface.holder.surface.isValid
            }
            runBlocking {
                withTimeout(15000) {
                    do {
                        val result = CompletableDeferred<Int>()
                        instrumentation.runOnMainSync {
                            PixelCopy.request(checkNotNull(preview(root)), bitmap,
                                { result.complete(it) }, Handler(Looper.getMainLooper()))
                        }
                        delay(150)
                    } while (result.await() != PixelCopy.SUCCESS)
                }
            }
        }
        try {
            awaitUi {
                val buttons = ArrayList<View>()
                root.findViewsWithText(buttons, context.getString(R.string.scan), View.FIND_VIEWS_WITH_TEXT)
                buttons.firstOrNull()?.performClick() == true
            }
            awaitFrame()
            instrumentation.runOnMainSync { activity.moveTaskToBack(true) }
            awaitUi { preview(root)?.holder?.surface?.isValid == false }
            context.startActivity(launch)
            awaitFrame()
        } finally {
            instrumentation.runOnMainSync { activity.finish() }
        }
    }
}
