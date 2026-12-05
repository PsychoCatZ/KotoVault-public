package rf.kotification.kotovault

import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import java.util.UUID

class SecretClipboard(private val activity: Activity) {
    private val clipboard = activity.getSystemService(ClipboardManager::class.java)
    private val handler = Handler(Looper.getMainLooper())
    private val clearTask = Runnable { clearOwned() }
    private var marker: String? = null
    private var pendingClear = false

    fun copy(text: String, timeoutMs: Int) {
        require(text.isNotEmpty() && timeoutMs in 1..30000)
        val nextMarker = UUID.randomUUID().toString()
        val clip = ClipData.newPlainText("KotoVault", text)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            putString(OWNER, nextMarker)
        }
        clipboard.setPrimaryClip(clip)
        marker = nextMarker
        pendingClear = false
        handler.removeCallbacks(clearTask)
        handler.postDelayed(clearTask, timeoutMs.toLong())
    }

    fun clearOwned() {
        val current = marker ?: return
        handler.removeCallbacks(clearTask)
        pendingClear = true
        // Android can restrict clipboard reads while the window has no focus.
        if (!activity.hasWindowFocus()) return
        val description = clipboard.primaryClipDescription
        if (description?.extras?.getString(OWNER) == current) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                clipboard.clearPrimaryClip()
            } else {
                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
        marker = null
        pendingClear = false
    }

    fun onFocus() {
        if (pendingClear) clearOwned()
    }

    fun isOwnedSensitive(): Boolean {
        val current = marker ?: return false
        val flags = clipboard.primaryClipDescription?.extras
        return flags?.getString(OWNER) == current &&
            flags.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE)
    }

    private companion object {
        const val OWNER = "rf.kotification.kotovault.CLIP_OWNER"
    }
}
