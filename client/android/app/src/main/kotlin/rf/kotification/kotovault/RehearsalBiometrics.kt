package rf.kotification.kotovault

import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.content.Context
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class RehearsalBiometrics(private val host: MainActivity) {
    private val alias = "kotovault.rehearsal.biometric"
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val preferences = host.getSharedPreferences("rehearsal_biometrics", Context.MODE_PRIVATE)
    private var pending: CancellationSignal? = null
    private val strong = BiometricManager.Authenticators.BIOMETRIC_STRONG

    fun handle(call: MethodCall, result: MethodChannel.Result) {
        val enrollment = call.method == "enroll"
        when (call.method) {
            "status" -> {
                val available = host.getSystemService(BiometricManager::class.java)
                    .canAuthenticate(strong) == BiometricManager.BIOMETRIC_SUCCESS
                result.success(mapOf(
                    "available" to available,
                    "ready" to (available && preferences.contains("payload") &&
                        preferences.contains("iv") && store.containsAlias(alias)),
                ))
                return
            }
            "clear" -> {
                cancel()
                store.deleteEntry(alias)
                check(preferences.edit().clear().commit())
                result.success(null)
                return
            }
            "enroll", "open" -> Unit
            else -> {
                result.notImplemented()
                return
            }
        }
        if (pending != null) {
            result.error("biometric_busy", null, null)
            return
        }
        val input = if (enrollment) call.arguments as? ByteArray else read("payload")
        if (input == null) {
            result.error("biometric_unavailable", null, null)
            return
        }
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            if (enrollment) {
                check(preferences.edit().clear().commit())
                store.deleteEntry(alias)
                val key = KeyGenerator.getInstance("AES", "AndroidKeyStore").apply {
                    init(
                        KeyGenParameterSpec.Builder(
                            alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                        )
                            .setKeySize(256)
                            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                            .setUserAuthenticationRequired(true)
                            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                            .setInvalidatedByBiometricEnrollment(true)
                            .build(),
                    )
                }.generateKey()
                cipher.init(Cipher.ENCRYPT_MODE, key)
            } else {
                val key = store.getKey(alias, null) as? SecretKey
                    ?: throw GeneralSecurityException()
                val iv = read("iv") ?: throw GeneralSecurityException()
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
            val signal = CancellationSignal()
            val executor = host.mainExecutor
            var completed = false
            fun cancelResult() {
                if (completed) return
                completed = true
                if (pending === signal) pending = null
                if (enrollment) input.fill(0)
                result.error("biometric_cancelled", null, null)
            }
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(auth: BiometricPrompt.AuthenticationResult) {
                    if (completed) return
                    if (pending !== signal) {
                        cancelResult()
                        return
                    }
                    completed = true
                    pending = null
                    try {
                        val authenticated = auth.cryptoObject?.cipher
                            ?: throw GeneralSecurityException()
                        val output = authenticated.doFinal(input)
                        if (enrollment) {
                            if (!preferences.edit()
                                    .putString("payload", Base64.encodeToString(output, Base64.NO_WRAP))
                                    .putString("iv", Base64.encodeToString(authenticated.iv, Base64.NO_WRAP))
                                    .commit()
                            ) throw GeneralSecurityException()
                            result.success(null)
                        } else {
                            try {
                                result.success(output)
                            } finally {
                                output.fill(0)
                            }
                        }
                    } catch (_: GeneralSecurityException) {
                        result.error("biometric_unavailable", null, null)
                    } finally {
                        if (enrollment) input.fill(0)
                    }
                }

                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    cancelResult()
                }
            }
            pending = signal
            BiometricPrompt.Builder(host)
                .setTitle("KotoVault Rehearsal")
                .setSubtitle(if (enrollment) "Включить разблокировку" else "Разблокировать хранилище")
                .setAllowedAuthenticators(strong)
                .setNegativeButton("Отмена", executor) { _, _ ->
                    cancelResult()
                    signal.cancel()
                }
                .build()
                .authenticate(BiometricPrompt.CryptoObject(cipher), signal, executor, callback)
        } catch (_: GeneralSecurityException) {
            pending = null
            if (enrollment) input.fill(0)
            result.error("biometric_unavailable", null, null)
        } catch (_: IllegalArgumentException) {
            pending = null
            if (enrollment) input.fill(0)
            result.error("biometric_unavailable", null, null)
        }
    }

    private fun read(name: String): ByteArray? =
        preferences.getString(name, null)?.let { Base64.decode(it, Base64.NO_WRAP) }

    fun cancel() {
        val signal = pending
        pending = null
        signal?.cancel()
    }
}
