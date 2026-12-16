package rf.kotification.kotovault

import android.os.Bundle
import android.os.Build
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    private var lifecycleChannel: MethodChannel? = null
    private var clipboardChannel: MethodChannel? = null
    private var biometricChannel: MethodChannel? = null
    private var biometrics: RehearsalBiometrics? = null
    private val secretClipboard by lazy { SecretClipboard(this) }
    private var leftForeground = false

    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        lifecycleChannel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "kotovault/lifecycle")
        if ((packageName == "rf.kotification.kotovault.rehearsal" ||
                packageName == "rf.kotification.kotovault") &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
        ) {
            biometricChannel = MethodChannel(
                flutterEngine.dartExecutor.binaryMessenger, "kotovault/rehearsal_biometrics",
            ).also { channel ->
                channel.setMethodCallHandler { call, result ->
                    try {
                        val controller = biometrics ?: RehearsalBiometrics(this).also {
                            biometrics = it
                        }
                        controller.handle(call, result)
                    } catch (_: Exception) {
                        result.error("biometric_unavailable", null, null)
                    }
                }
            }
        }
        clipboardChannel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "kotovault/secret_clipboard")
        clipboardChannel?.setMethodCallHandler { call, result ->
            try {
                when (call.method) {
                    "copy" -> {
                        secretClipboard.copy(
                            requireNotNull(call.argument<String>("text")),
                            requireNotNull(call.argument<Int>("timeoutMs")),
                        )
                        result.success(null)
                    }
                    "clear" -> {
                        secretClipboard.clearOwned()
                        result.success(null)
                    }
                    "isOwnedSensitive" -> result.success(secretClipboard.isOwnedSensitive())
                    else -> result.notImplemented()
                }
            } catch (_: IllegalArgumentException) {
                result.error("invalid_clipboard_request", null, null)
            } catch (_: SecurityException) {
                result.error("clipboard_unavailable", null, null)
            }
        }
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        lifecycleChannel = null
        clipboardChannel?.setMethodCallHandler(null)
        clipboardChannel = null
        biometrics?.cancel()
        biometrics = null
        biometricChannel?.setMethodCallHandler(null)
        biometricChannel = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    private fun notifyBackgrounded() {
        biometrics?.cancel()
        if (leftForeground) return
        leftForeground = true
        lifecycleChannel?.invokeMethod("backgrounded", null)
    }

    override fun onUserLeaveHint() {
        secretClipboard.clearOwned()
        notifyBackgrounded()
        super.onUserLeaveHint()
    }

    override fun onStop() {
        secretClipboard.clearOwned()
        notifyBackgrounded()
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        if (leftForeground) {
            leftForeground = false
            lifecycleChannel?.invokeMethod("backgrounded", null)
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) secretClipboard.onFocus()
    }
}
