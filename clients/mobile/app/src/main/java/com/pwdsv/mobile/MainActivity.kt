package com.pwdsv.mobile

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.graphics.Color
import android.net.Uri
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.MediaStore
import android.provider.Settings
import android.util.Base64
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.webkit.WebViewAssetLoader
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var rootContainer: FrameLayout
    private var fileUploadCallback: ValueCallback<Array<Uri>>? = null
    private val ioPool = Executors.newCachedThreadPool()
    private val mainHandler = Handler(Looper.getMainLooper())

    private val filePickerLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val cb = fileUploadCallback
        fileUploadCallback = null
        if (cb == null) return@registerForActivityResult
        val uris = WebChromeClient.FileChooserParams.parseResult(result.resultCode, result.data)
        cb.onReceiveValue(uris)
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if ((applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
            WebView.setWebContentsDebuggingEnabled(true)
        }

        @Suppress("DEPRECATION")
        window.statusBarColor = Color.parseColor("#F4F2EC")
        @Suppress("DEPRECATION")
        window.navigationBarColor = Color.parseColor("#EAE6DC")
        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = true
            isAppearanceLightNavigationBars = true
        }

        val assetLoader = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()

        webView = WebView(this).apply {
            setBackgroundColor(Color.parseColor("#F4F2EC"))
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = true
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            addJavascriptInterface(NativeBridge(), "PwdsvAndroid")

            webViewClient = object : WebViewClient() {
                override fun shouldInterceptRequest(
                    view: WebView,
                    request: WebResourceRequest,
                ): WebResourceResponse? {
                    return assetLoader.shouldInterceptRequest(request.url)
                }
            }

            webChromeClient = object : WebChromeClient() {
                override fun onConsoleMessage(consoleMessage: android.webkit.ConsoleMessage?): Boolean {
                    consoleMessage?.let {
                        android.util.Log.i(
                            "PWDSV_JS",
                            "[${it.messageLevel()}] ${it.message()} (${it.sourceId()}:${it.lineNumber()})",
                        )
                    }
                    return super.onConsoleMessage(consoleMessage)
                }

                override fun onShowFileChooser(
                    webView: WebView?,
                    filePathCallback: ValueCallback<Array<Uri>>?,
                    fileChooserParams: FileChooserParams?,
                ): Boolean {
                    fileUploadCallback?.onReceiveValue(null)
                    fileUploadCallback = filePathCallback

                    val intent = if (fileChooserParams?.isCaptureEnabled == true) {
                        Intent(MediaStore.ACTION_IMAGE_CAPTURE)
                    } else {
                        fileChooserParams?.createIntent() ?: Intent(Intent.ACTION_GET_CONTENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = "*/*"
                        }
                    }
                    return runCatching {
                        filePickerLauncher.launch(intent)
                        true
                    }.getOrElse {
                        fileUploadCallback = null
                        false
                    }
                }
            }
        }

        // 使用外层 FrameLayout 承载系统栏/挖孔屏/软键盘内边距（WebView 自身内部渲染层会忽略直接设在 WebView 上的 padding）
        rootContainer = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#F4F2EC"))
            addView(webView, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        }
        setContentView(rootContainer)

        ViewCompat.setOnApplyWindowInsetsListener(rootContainer) { v, windowInsets ->
            val insets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime(),
            )
            v.setPadding(insets.left, insets.top, insets.right, insets.bottom)
            WindowInsetsCompat.CONSUMED
        }

        // 使用安全 HTTPS 虚拟域名加载本地资产，确保 ES Module 与 WebCrypto crypto.subtle 100% 可用
        webView.loadUrl("https://appassets.androidplatform.net/assets/www/index.html")
    }

    override fun onResume() {
        super.onResume()
        webView.evaluateJavascript("window.__onPwdsvResume && window.__onPwdsvResume();", null)
    }

    private fun evalCallback(callbackId: String, resultJson: String) {
        mainHandler.post {
            val idQuoted = JSONObject.quote(callbackId)
            val escaped = JSONObject.quote(resultJson)
            webView.evaluateJavascript("window.__pwdsvNativeCallback($idQuoted, JSON.parse($escaped));", null)
        }
    }

    inner class NativeBridge {

        @JavascriptInterface
        fun setSystemTheme(theme: String) {
            val isLight = theme.equals("light", ignoreCase = true)
            val statusColor = Color.parseColor(if (isLight) "#F4F2EC" else "#111512")
            val navColor = Color.parseColor(if (isLight) "#EAE6DC" else "#151A16")
            mainHandler.post {
                @Suppress("DEPRECATION")
                window.statusBarColor = statusColor
                @Suppress("DEPRECATION")
                window.navigationBarColor = navColor
                WindowCompat.getInsetsController(window, window.decorView).apply {
                    isAppearanceLightStatusBars = isLight
                    isAppearanceLightNavigationBars = isLight
                }
                if (::rootContainer.isInitialized) {
                    rootContainer.setBackgroundColor(statusColor)
                }
                if (::webView.isInitialized) {
                    webView.setBackgroundColor(statusColor)
                }
            }
        }

        @JavascriptInterface
        fun httpRequestAsync(callbackId: String, reqJson: String) {
            ioPool.execute {
                val reply = runCatching {
                    val req = JSONObject(reqJson)
                    val targetUrl = URL(req.getString("url"))
                    val method = req.optString("method", "GET").uppercase()
                    val insecureTls = req.optBoolean("insecureTls", false)
                    val conn = (targetUrl.openConnection() as HttpURLConnection).apply {
                        requestMethod = method
                        connectTimeout = 20_000
                        readTimeout = 120_000
                        if (this is HttpsURLConnection && insecureTls) {
                            applySelfSignedTls(this)
                        }
                    }

                    val headers = req.optJSONObject("headers")
                    var hasUa = false
                    if (headers != null) {
                        val keys = headers.keys()
                        while (keys.hasNext()) {
                            val k = keys.next()
                            if (k.equals("User-Agent", ignoreCase = true)) hasUa = true
                            conn.setRequestProperty(k, headers.optString(k))
                        }
                    }
                    if (!hasUa) {
                        conn.setRequestProperty("User-Agent", "KeyNexus/2.0")
                    }

                    if (!req.isNull("body")) {
                        val bodyBytes = req.getString("body").toByteArray(Charsets.UTF_8)
                        conn.doOutput = true
                        conn.outputStream.use { it.write(bodyBytes) }
                    }

                    val status = conn.responseCode
                    val stream = if (status in 200..299) conn.inputStream else conn.errorStream
                    val bodyText = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
                    JSONObject().put("ok", true).put("status", status).put("body", bodyText)
                }.getOrElse { err ->
                    JSONObject().put("ok", false).put("error", err.message ?: err.toString())
                }
                evalCallback(callbackId, reply.toString())
            }
        }

        @JavascriptInterface
        fun saveSecureItem(key: String, value: String) {
            KeystoreSecureStore.put(this@MainActivity, key, value)
        }

        @JavascriptInterface
        fun loadSecureItem(key: String): String? {
            return KeystoreSecureStore.get(this@MainActivity, key)
        }

        @JavascriptInterface
        fun removeSecureItem(key: String) {
            KeystoreSecureStore.remove(this@MainActivity, key)
        }

        @JavascriptInterface
        fun syncAutofillCache(unlocked: Boolean, itemsJson: String) {
            AutofillVaultMemory.updateEntries(unlocked, itemsJson)
        }

        @JavascriptInterface
        fun drainPendingAutofillSaves(): String {
            return AutofillVaultMemory.drainPendingSavesJson()
        }

        @JavascriptInterface
        fun listInstalledApps(): String {
            val pm = packageManager
            val apps = pm.getInstalledApplications(0)
                .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 && it.packageName != packageName }
                .map { info ->
                    val label = pm.getApplicationLabel(info)?.toString()?.trim().orEmpty()
                    Pair(label.ifEmpty { info.packageName }, info.packageName)
                }
                .sortedBy { it.first.lowercase() }

            val arr = JSONArray()
            for ((label, pkg) in apps) {
                arr.put(JSONObject().put("name", label).put("packageName", pkg))
            }
            return arr.toString()
        }

        @JavascriptInterface
        fun copySecret(text: String, clearSeconds: Int) {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = ClipData.newPlainText("pwdsv-secret", text)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                clip.description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
            cm.setPrimaryClip(clip)
            if (clearSeconds > 0) {
                mainHandler.postDelayed({
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        cm.clearPrimaryClip()
                    } else {
                        cm.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }, clearSeconds * 1000L)
            }
        }

        @JavascriptInterface
        fun openAutofillSettings() {
            val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                data = Uri.parse("package:$packageName")
            }
            runCatching { startActivity(intent) }
        }

        @JavascriptInterface
        fun canUseBiometric(): Boolean {
            val bm = BiometricManager.from(this@MainActivity)
            return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK) == BiometricManager.BIOMETRIC_SUCCESS
        }

        @JavascriptInterface
        fun promptBiometric(callbackId: String) {
            mainHandler.post {
                val executor = ContextCompat.getMainExecutor(this@MainActivity)
                val prompt = BiometricPrompt(
                    this@MainActivity,
                    executor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            evalCallback(callbackId, JSONObject().put("ok", true).toString())
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            evalCallback(callbackId, JSONObject().put("ok", false).put("error", errString.toString()).toString())
                        }
                    },
                )
                val info = BiometricPrompt.PromptInfo.Builder()
                    .setTitle("解锁 KeyNexus")
                    .setSubtitle("验证指纹或面容以快速开启密码中枢")
                    .setNegativeButtonText("改用 PIN 或主密码")
                    .build()
                prompt.authenticate(info)
            }
        }

        private val bioKeyAlias = "pwdsv_bio_key_v1"
        private val bioPrefsName = "pwdsv_bio_prefs"
        private val bioSecretKey = "bio_secret_v1"

        private fun bioPrefs() = getSharedPreferences(bioPrefsName, Context.MODE_PRIVATE)

        private fun getOrCreateBioKey(): SecretKey {
            loadBioKey()?.let { return it }
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            val builder = KeyGenParameterSpec.Builder(
                bioKeyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            }
            generator.init(builder.build())
            return generator.generateKey()
        }

        private fun loadBioKey(): SecretKey? {
            return runCatching {
                val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                (ks.getEntry(bioKeyAlias, null) as? KeyStore.SecretKeyEntry)?.secretKey
            }.getOrNull()
        }

        private fun clearBioStorage() {
            runCatching {
                bioPrefs().edit().remove(bioSecretKey).apply()
                val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                if (ks.containsAlias(bioKeyAlias)) ks.deleteEntry(bioKeyAlias)
            }
        }

        @JavascriptInterface
        fun canUseStrongBiometric(): Boolean {
            val bm = BiometricManager.from(this@MainActivity)
            return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
        }

        @JavascriptInterface
        fun hasBioSecret(): Boolean {
            return !bioPrefs().getString(bioSecretKey, null).isNullOrEmpty()
        }

        @JavascriptInterface
        fun clearBioSecret() {
            clearBioStorage()
        }

        @JavascriptInterface
        fun bioSealAsync(callbackId: String, plaintext: String) {
            mainHandler.post {
                runCatching {
                    clearBioStorage()
                    val key = getOrCreateBioKey()
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.ENCRYPT_MODE, key)
                    val executor = ContextCompat.getMainExecutor(this@MainActivity)
                    val prompt = BiometricPrompt(
                        this@MainActivity,
                        executor,
                        object : BiometricPrompt.AuthenticationCallback() {
                            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                                try {
                                    val c = result.cryptoObject?.cipher ?: throw IllegalStateException("no cipher")
                                    val ct = c.doFinal(plaintext.toByteArray(Charsets.UTF_8))
                                    val stored = "${Base64.encodeToString(c.iv, Base64.NO_WRAP)}:${Base64.encodeToString(ct, Base64.NO_WRAP)}"
                                    bioPrefs().edit().putString(bioSecretKey, stored).apply()
                                    evalCallback(callbackId, JSONObject().put("ok", true).toString())
                                } catch (e: Exception) {
                                    evalCallback(callbackId, JSONObject().put("ok", false).put("error", e.message ?: e.toString()).toString())
                                }
                            }

                            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                                evalCallback(callbackId, JSONObject().put("ok", false).put("error", errString.toString()).toString())
                            }
                        },
                    )
                    val info = BiometricPrompt.PromptInfo.Builder()
                        .setTitle("解锁 KeyNexus")
                        .setSubtitle("验证指纹以绑定快捷解锁")
                        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                        .setNegativeButtonText("暂不启用")
                        .build()
                    prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
                }.onFailure { err ->
                    evalCallback(callbackId, JSONObject().put("ok", false).put("error", err.message ?: err.toString()).toString())
                }
            }
        }

        @JavascriptInterface
        fun bioOpenAsync(callbackId: String) {
            mainHandler.post {
                val stored = bioPrefs().getString(bioSecretKey, null)
                if (stored.isNullOrEmpty()) {
                    evalCallback(callbackId, JSONObject().put("ok", false).put("error", "尚未绑定指纹").toString())
                    return@post
                }
                val parts = stored.split(":")
                if (parts.size != 2) {
                    clearBioStorage()
                    evalCallback(callbackId, JSONObject().put("ok", false).put("error", "尚未绑定指纹").toString())
                    return@post
                }
                val iv = Base64.decode(parts[0], Base64.NO_WRAP)
                val ct = Base64.decode(parts[1], Base64.NO_WRAP)

                val cipher: Cipher
                try {
                    val key = loadBioKey()
                    if (key == null) {
                        clearBioStorage()
                        evalCallback(callbackId, JSONObject().put("ok", false).put("invalidated", true).toString())
                        return@post
                    }
                    cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                } catch (e: KeyPermanentlyInvalidatedException) {
                    clearBioStorage()
                    evalCallback(callbackId, JSONObject().put("ok", false).put("invalidated", true).toString())
                    return@post
                } catch (e: Exception) {
                    evalCallback(callbackId, JSONObject().put("ok", false).put("error", e.message ?: e.toString()).toString())
                    return@post
                }

                val executor = ContextCompat.getMainExecutor(this@MainActivity)
                val prompt = BiometricPrompt(
                    this@MainActivity,
                    executor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            try {
                                val c = result.cryptoObject?.cipher ?: throw IllegalStateException("no cipher")
                                val plain = c.doFinal(ct)
                                evalCallback(callbackId, JSONObject().put("ok", true).put("plaintext", String(plain, Charsets.UTF_8)).toString())
                            } catch (e: Exception) {
                                evalCallback(callbackId, JSONObject().put("ok", false).put("error", e.message ?: e.toString()).toString())
                            }
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            evalCallback(callbackId, JSONObject().put("ok", false).put("error", errString.toString()).toString())
                        }
                    },
                )
                val info = BiometricPrompt.PromptInfo.Builder()
                    .setTitle("解锁 KeyNexus")
                    .setSubtitle("验证指纹快速开启密码中枢")
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setNegativeButtonText("改用 PIN 或主密码")
                    .build()
                prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            }
        }

        @JavascriptInterface
        fun getAppVersionJson(): String {
            return runCatching {
                val pInfo = packageManager.getPackageInfo(packageName, 0)
                val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    pInfo.longVersionCode
                } else {
                    @Suppress("DEPRECATION")
                    pInfo.versionCode.toLong()
                }
                JSONObject()
                    .put("versionName", pInfo.versionName ?: "2.3.0")
                    .put("versionCode", code)
                    .toString()
            }.getOrElse {
                """{"versionName":"2.3.0","versionCode":215}"""
            }
        }

        @JavascriptInterface
        fun downloadAndInstallUpdateAsync(callbackId: String, reqJson: String) {
            ioPool.execute {
                runCatching {
                    val req = JSONObject(reqJson)
                    val targetUrl = URL(req.getString("url"))
                    val expectedSha = req.optString("sha256", "").trim().lowercase()
                    val insecureTls = req.optBoolean("insecureTls", false)

                    val conn = (targetUrl.openConnection() as HttpURLConnection).apply {
                        requestMethod = "GET"
                        instanceFollowRedirects = true
                        connectTimeout = 20_000
                        readTimeout = 180_000
                        if (this is HttpsURLConnection && insecureTls) {
                            applySelfSignedTls(this)
                        }
                    }

                    val status = conn.responseCode
                    if (status !in 200..299) {
                        throw IllegalStateException("下载安装包失败 (HTTP $status)")
                    }

                    val updateDir = File(cacheDir, "updates").apply { mkdirs() }
                    val apkFile = File(updateDir, "keynexus-update.apk")
                    val total = conn.contentLengthLong
                    val digest = MessageDigest.getInstance("SHA-256")
                    val buf = ByteArray(16 * 1024)
                    var downloaded = 0L
                    var lastPct = -1

                    conn.inputStream.use { input ->
                        FileOutputStream(apkFile).use { output ->
                            while (true) {
                                val read = input.read(buf)
                                if (read <= 0) break
                                output.write(buf, 0, read)
                                digest.update(buf, 0, read)
                                downloaded += read
                                if (total > 0) {
                                    val pct = ((downloaded * 100) / total).toInt().coerceIn(0, 100)
                                    if (pct != lastPct && (pct % 4 == 0 || pct == 100)) {
                                        lastPct = pct
                                        mainHandler.post {
                                            webView.evaluateJavascript(
                                                "window.__pwdsvUpdateProgress && window.__pwdsvUpdateProgress($pct);",
                                                null,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
                    if (expectedSha.isNotEmpty() && actualSha != expectedSha) {
                        apkFile.delete()
                        throw IllegalStateException("安装包 SHA-256 校验失败，已中止安装")
                    }

                    mainHandler.post {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                            !packageManager.canRequestPackageInstalls()
                        ) {
                            val permIntent = Intent(
                                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                Uri.parse("package:$packageName"),
                            )
                            runCatching { startActivity(permIntent) }
                            evalCallback(
                                callbackId,
                                JSONObject()
                                    .put("ok", true)
                                    .put("needsPermission", true)
                                    .put("message", "请在系统设置允许「KeyNexus」安装应用，返回后再次点击即可安装")
                                    .toString(),
                            )
                            return@post
                        }

                        val apkUri = FileProvider.getUriForFile(
                            this@MainActivity,
                            "$packageName.fileprovider",
                            apkFile,
                        )
                        val installIntent = Intent(Intent.ACTION_VIEW).apply {
                            setDataAndType(apkUri, "application/vnd.android.package-archive")
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                        }
                        startActivity(installIntent)
                        evalCallback(
                            callbackId,
                            JSONObject().put("ok", true).put("launchedInstaller", true).toString(),
                        )
                    }
                }.onFailure { err ->
                    evalCallback(
                        callbackId,
                        JSONObject()
                            .put("ok", false)
                            .put("error", err.message ?: err.toString())
                            .toString(),
                    )
                }
            }
        }
    }

    @SuppressLint("TrustAllX509TrustManager", "BadHostnameVerifier")
    private fun applySelfSignedTls(conn: HttpsURLConnection) {
        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, trustAll, SecureRandom())
        conn.sslSocketFactory = ctx.socketFactory
        conn.hostnameVerifier = HostnameVerifier { _, _ -> true }
    }
}
