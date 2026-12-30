package com.example.flutter_application_2

import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.nfc.NfcAdapter
import android.os.Bundle
import android.provider.Telephony
import android.telecom.TelecomManager
import android.Manifest
import android.content.ContentValues
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.wifi.WifiManager
import android.media.MediaScannerConnection
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.provider.Settings
import android.provider.MediaStore
import android.view.WindowManager
import android.webkit.MimeTypeMap
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.math.max

class MainActivity : FlutterActivity() {
    private val channelName = "cybersecurity_toolkit/device_inspection"
    private val mediaChannelName = "cybersecurity_toolkit/media_store"
    private val screenSecurityChannelName = "cybersecurity_toolkit/screen_security"
    private val sharedIntakeChannelName = "cybersecurity_toolkit/shared_intake"
    private var sharedIntakeChannel: MethodChannel? = null
    private var pendingSharedText: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        captureSharedIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        captureSharedIntent(intent)
        val text = pendingSharedText
        if (!text.isNullOrBlank()) {
            sharedIntakeChannel?.invokeMethod("onSharedText", text)
        }
    }

    private fun captureSharedIntent(intent: Intent?) {
        if (intent == null) return
        if (intent.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            val text = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim()
            if (!text.isNullOrEmpty()) {
                pendingSharedText = text
            }
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            channelName
        ).setMethodCallHandler { call, result ->
            when (call.method) {
                "getInstalledApps" -> {
                    val includeSystem = call.argument<Boolean>("includeSystem") ?: true
                    runInBackground(result) {
                        getInstalledApps(includeSystem)
                    }
                }

                "getAppIcon" -> {
                    val packageName = call.argument<String>("packageName")
                    if (packageName.isNullOrBlank()) {
                        result.success(null)
                    } else {
                        runInBackground(result) {
                            getAppIcon(packageName)
                        }
                    }
                }

                "getDevicePrivacyStatus" -> runInBackground(result) {
                    getDevicePrivacyStatus()
                }

                "getAppDetails" -> {
                    val packageName = call.argument<String>("packageName")
                    if (packageName.isNullOrBlank()) {
                        result.error(
                            "INVALID_PACKAGE",
                            "A package name is required.",
                            null
                        )
                    } else {
                        runInBackground(result) {
                            getAppDetails(packageName)
                        }
                    }
                }

                "openAppSettings" -> openAppSettings(call, result)
                "openPrivacyDashboard" -> openPrivacyDashboard(result)
                "uninstallApp" -> uninstallApp(call, result)
                "openWifiSettings" -> openWifiSettings(result)
                "openNetworkSettings" -> openNetworkSettings(result)
                "openVpnSettings" -> openVpnSettings(result)
                "openSecuritySettings" -> openActionSettings(
                    listOf(Settings.ACTION_SECURITY_SETTINGS, Settings.ACTION_SETTINGS),
                    result
                )
                "openDeveloperSettings" -> openActionSettings(
                    listOf(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS, Settings.ACTION_SETTINGS),
                    result
                )
                "openNfcSettings" -> openActionSettings(
                    listOf(Settings.ACTION_NFC_SETTINGS, Settings.ACTION_WIRELESS_SETTINGS, Settings.ACTION_SETTINGS),
                    result
                )
                "openPlayProtectSettings" -> openPlayProtectSettings(result)
                "getNetworkSecurityDetails" -> runInBackground(result) {
                    getNetworkSecurityDetails()
                }
                "getDeviceSecurityCheckup" -> runInBackground(result) {
                    getDeviceSecurityCheckup()
                }
                else -> result.notImplemented()
            }
        }

        MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            mediaChannelName
        ).setMethodCallHandler { call, result ->
            when (call.method) {
                "publishVerifiedFile" -> publishVerifiedFileCall(call, result)
                "openPublishedFile" -> openPublishedFile(call, result)
                "copyPublishedFileForScan" -> copyPublishedFileForScan(call, result)
                else -> result.notImplemented()
            }
        }

        MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            screenSecurityChannelName
        ).setMethodCallHandler { call, result ->
            when (call.method) {
                "setSecureScreen" -> {
                    val enabled = call.argument<Boolean>("enabled") ?: false
                    runOnUiThread {
                        if (enabled) {
                            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        } else {
                            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        }
                        result.success(null)
                    }
                }
                else -> result.notImplemented()
            }
        }

        sharedIntakeChannel = MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            sharedIntakeChannelName
        ).apply {
            setMethodCallHandler { call, result ->
                when (call.method) {
                    "consumeSharedText" -> {
                        val value = pendingSharedText
                        pendingSharedText = null
                        result.success(value)
                    }
                    else -> result.notImplemented()
                }
            }
        }
    }


    private class MediaPublishException(
        val errorCode: String,
        message: String
    ) : Exception(message)

    private data class PublicDestination(
        val collection: Uri,
        val relativePath: String,
        val category: String
    )

    private fun publishVerifiedFileCall(
        call: MethodCall,
        result: MethodChannel.Result
    ) {
        val sourcePath = call.argument<String>("sourcePath")
        val fileName = call.argument<String>("fileName")
        if (sourcePath.isNullOrBlank() || fileName.isNullOrBlank()) {
            result.error(
                "INVALID_FILE",
                "A verified source path and file name are required.",
                null
            )
            return
        }

        Thread {
            try {
                val value = publishVerifiedFile(sourcePath, fileName)
                runOnUiThread { result.success(value) }
            } catch (error: MediaPublishException) {
                runOnUiThread {
                    result.error(error.errorCode, error.message, null)
                }
            } catch (error: Throwable) {
                runOnUiThread {
                    result.error(
                        "MEDIASTORE_PUBLISH_FAILED",
                        error.message ?: "Android could not publish the verified file.",
                        null
                    )
                }
            }
        }.start()
    }

    private fun publishVerifiedFile(
        sourcePath: String,
        requestedName: String
    ): Map<String, Any?> {
        val source = File(sourcePath)
        if (!source.isFile) {
            throw MediaPublishException(
                "SOURCE_NOT_FOUND",
                "The verified source file no longer exists."
            )
        }

        val safeName = safePublicFileName(requestedName)
        val mimeType = resolveMimeType(safeName)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            return publishWithMediaStore(source, safeName, mimeType)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M &&
            checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) !=
                PackageManager.PERMISSION_GRANTED
        ) {
            throw MediaPublishException(
                "STORAGE_PERMISSION_REQUIRED",
                "Storage permission is required on Android 9 and older."
            )
        }
        return publishLegacy(source, safeName, mimeType)
    }

    private fun publishWithMediaStore(
        source: File,
        fileName: String,
        mimeType: String
    ): Map<String, Any?> {
        val destination = publicDestination(mimeType)
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, fileName)
            put(MediaStore.MediaColumns.MIME_TYPE, mimeType)
            put(MediaStore.MediaColumns.RELATIVE_PATH, destination.relativePath)
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        val uri = contentResolver.insert(destination.collection, values)
            ?: throw MediaPublishException(
                "MEDIASTORE_INSERT_FAILED",
                "Android could not create the public destination."
            )

        try {
            source.inputStream().use { input ->
                contentResolver.openOutputStream(uri, "w")?.use { output ->
                    input.copyTo(output, 1024 * 1024)
                    output.flush()
                } ?: throw MediaPublishException(
                    "MEDIASTORE_STREAM_FAILED",
                    "Android could not open the public destination."
                )
            }
            values.clear()
            values.put(MediaStore.MediaColumns.IS_PENDING, 0)
            contentResolver.update(uri, values, null, null)
        } catch (error: Throwable) {
            contentResolver.delete(uri, null, null)
            throw error
        }

        return mapOf(
            "uri" to uri.toString(),
            "mimeType" to mimeType,
            "location" to "${destination.relativePath}/$fileName",
            "category" to destination.category
        )
    }

    @Suppress("DEPRECATION")
    private fun publishLegacy(
        source: File,
        fileName: String,
        mimeType: String
    ): Map<String, Any?> {
        val category = categoryForMime(mimeType)
        val publicDirectory = when (category) {
            "image" -> Environment.DIRECTORY_PICTURES
            "video" -> Environment.DIRECTORY_MOVIES
            "audio" -> Environment.DIRECTORY_MUSIC
            else -> Environment.DIRECTORY_DOWNLOADS
        }
        val folder = File(
            Environment.getExternalStoragePublicDirectory(publicDirectory),
            "Cybersecurity Toolkit"
        )
        if (!folder.exists() && !folder.mkdirs()) {
            throw MediaPublishException(
                "PUBLIC_FOLDER_FAILED",
                "Android could not create the public Cybersecurity Toolkit folder."
            )
        }
        val destination = uniqueFile(folder, fileName)
        source.inputStream().use { input ->
            destination.outputStream().use { output ->
                input.copyTo(output, 1024 * 1024)
                output.flush()
            }
        }

        var scannedUri: Uri? = null
        val scanComplete = CountDownLatch(1)
        MediaScannerConnection.scanFile(
            this,
            arrayOf(destination.absolutePath),
            arrayOf(mimeType)
        ) { _, uri ->
            scannedUri = uri
            scanComplete.countDown()
        }
        scanComplete.await(10, TimeUnit.SECONDS)
        val uri = scannedUri ?: Uri.fromFile(destination)
        return mapOf(
            "uri" to uri.toString(),
            "mimeType" to mimeType,
            "location" to "$publicDirectory/Cybersecurity Toolkit/${destination.name}",
            "category" to category
        )
    }

    private fun openPublishedFile(
        call: MethodCall,
        result: MethodChannel.Result
    ) {
        val uriText = call.argument<String>("uri")
        val mimeType = call.argument<String>("mimeType") ?: "*/*"
        if (uriText.isNullOrBlank()) {
            result.error("INVALID_URI", "A saved-file URI is required.", null)
            return
        }
        try {
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(Uri.parse(uriText), mimeType)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            if (intent.resolveActivity(packageManager) == null) {
                result.error(
                    "NO_VIEWER",
                    "No installed app can open this file type.",
                    null
                )
                return
            }
            startActivity(intent)
            result.success(null)
        } catch (error: Throwable) {
            result.error(
                "OPEN_FILE_FAILED",
                error.message ?: "Android could not open the saved file.",
                null
            )
        }
    }

    private fun copyPublishedFileForScan(
        call: MethodCall,
        result: MethodChannel.Result
    ) {
        val uriText = call.argument<String>("uri")
        val fileName = call.argument<String>("fileName")
        if (uriText.isNullOrBlank() || fileName.isNullOrBlank()) {
            result.error(
                "INVALID_URI",
                "A saved-file URI and file name are required.",
                null
            )
            return
        }
        Thread {
            try {
                val uri = Uri.parse(uriText)
                val folder = File(cacheDir, "cybersecurity_toolkit_received_scan")
                if (!folder.exists()) folder.mkdirs()
                val destination = uniqueFile(folder, safePublicFileName(fileName))
                contentResolver.openInputStream(uri)?.use { input ->
                    destination.outputStream().use { output ->
                        input.copyTo(output, 1024 * 1024)
                        output.flush()
                    }
                } ?: throw MediaPublishException(
                    "CONTENT_READ_FAILED",
                    "Android could not read the saved public file."
                )
                runOnUiThread { result.success(destination.absolutePath) }
            } catch (error: Throwable) {
                runOnUiThread {
                    result.error(
                        "SCAN_COPY_FAILED",
                        error.message ?: "Android could not prepare the file for scanning.",
                        null
                    )
                }
            }
        }.start()
    }

    private fun publicDestination(mimeType: String): PublicDestination {
        val volume = MediaStore.VOLUME_EXTERNAL_PRIMARY
        return when (categoryForMime(mimeType)) {
            "image" -> PublicDestination(
                MediaStore.Images.Media.getContentUri(volume),
                "${Environment.DIRECTORY_PICTURES}/Cybersecurity Toolkit",
                "image"
            )
            "video" -> PublicDestination(
                MediaStore.Video.Media.getContentUri(volume),
                "${Environment.DIRECTORY_MOVIES}/Cybersecurity Toolkit",
                "video"
            )
            "audio" -> PublicDestination(
                MediaStore.Audio.Media.getContentUri(volume),
                "${Environment.DIRECTORY_MUSIC}/Cybersecurity Toolkit",
                "audio"
            )
            else -> PublicDestination(
                MediaStore.Downloads.getContentUri(volume),
                "${Environment.DIRECTORY_DOWNLOADS}/Cybersecurity Toolkit",
                "download"
            )
        }
    }

    private fun categoryForMime(mimeType: String): String = when {
        mimeType.startsWith("image/") -> "image"
        mimeType.startsWith("video/") -> "video"
        mimeType.startsWith("audio/") -> "audio"
        else -> "download"
    }

    private fun resolveMimeType(fileName: String): String {
        val extension = fileName.substringAfterLast('.', "").lowercase()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(extension)
            ?: when (extension) {
                "jpg", "jpeg" -> "image/jpeg"
                "png" -> "image/png"
                "gif" -> "image/gif"
                "webp" -> "image/webp"
                "heic", "heif" -> "image/heif"
                "mp4", "m4v" -> "video/mp4"
                "mkv" -> "video/x-matroska"
                "mp3" -> "audio/mpeg"
                "wav" -> "audio/wav"
                "pdf" -> "application/pdf"
                "apk" -> "application/vnd.android.package-archive"
                "zip" -> "application/zip"
                else -> "application/octet-stream"
            }
    }

    private fun safePublicFileName(value: String): String {
        val clean = value
            .substringAfterLast('/')
            .substringAfterLast('\\')
            .replace(Regex("[\\\\/:*?\"<>|\\u0000-\\u001F]"), "_")
            .trim()
            .take(180)
        return clean.ifBlank { "received_${System.currentTimeMillis()}" }
    }

    private fun uniqueFile(directory: File, fileName: String): File {
        var candidate = File(directory, fileName)
        if (!candidate.exists()) return candidate
        val dot = fileName.lastIndexOf('.')
        val hasExtension = dot > 0 && fileName.length - dot <= 20
        val stem = if (hasExtension) fileName.substring(0, dot) else fileName
        val extension = if (hasExtension) fileName.substring(dot) else ""
        for (counter in 1..9999) {
            candidate = File(directory, "$stem ($counter)$extension")
            if (!candidate.exists()) return candidate
        }
        return File(directory, "${System.currentTimeMillis()}_$fileName")
    }

    private fun runInBackground(
        result: MethodChannel.Result,
        task: () -> Any?
    ) {
        Thread {
            try {
                val value = task()
                runOnUiThread { result.success(value) }
            } catch (error: PackageManager.NameNotFoundException) {
                runOnUiThread {
                    result.error(
                        "APP_NOT_FOUND",
                        "The selected app is no longer installed.",
                        null
                    )
                }
            } catch (error: SecurityException) {
                runOnUiThread {
                    result.error(
                        "PACKAGE_VISIBILITY_DENIED",
                        "Android did not allow access to the full app list. Confirm that QUERY_ALL_PACKAGES is present in AndroidManifest.xml.",
                        null
                    )
                }
            } catch (error: Throwable) {
                runOnUiThread {
                    result.error(
                        "DEVICE_INSPECTION_FAILED",
                        error.message ?: "Android could not inspect installed apps.",
                        null
                    )
                }
            }
        }.start()
    }

    private fun getInstalledApps(includeSystem: Boolean = true): List<Map<String, Any?>> {
        val packageManager = packageManager
        val listFlags = PackageManager.GET_PERMISSIONS.toLong() or
            PackageManager.GET_SERVICES.toLong()
        val packages = try {
            installedPackages(listFlags)
        } catch (_: Throwable) {
            // Fallback for devices with many apps where GET_SERVICES hits
            // Binder TransactionTooLargeException.
            try {
                installedPackages(PackageManager.GET_PERMISSIONS.toLong())
            } catch (_: Throwable) {
                installedPackages(0L)
            }
        }
        val filtered = if (includeSystem) {
            packages
        } else {
            packages.filter { pkg ->
                val flags = pkg.applicationInfo?.flags ?: 0
                flags and ApplicationInfo.FLAG_SYSTEM == 0 &&
                    flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP == 0
            }
        }
        return filtered
            .map { packageInfo ->
                val base = appMap(packageManager, packageInfo).toMutableMap()
                val appInfo = packageInfo.applicationInfo
                if (appInfo != null) {
                    try {
                        base["grantedPermissions"] = extractGrantedPermissionNames(packageInfo)
                        base["activePrivileges"] = extractActivePrivilegeKeys(packageInfo, appInfo)
                    } catch (_: Throwable) {
                        base["grantedPermissions"] = emptyList<String>()
                        base["activePrivileges"] = emptyList<String>()
                    }
                } else {
                    base["grantedPermissions"] = emptyList<String>()
                    base["activePrivileges"] = emptyList<String>()
                }
                base
            }
            .sortedWith(
                compareBy<Map<String, Any?>>(
                    { (it["appName"] as? String)?.lowercase() ?: "" },
                    { (it["packageName"] as? String)?.lowercase() ?: "" }
                )
            )
    }

    private fun extractGrantedPermissionNames(packageInfo: PackageInfo): List<String> {
        val requested = packageInfo.requestedPermissions ?: return emptyList()
        val flags = packageInfo.requestedPermissionsFlags ?: IntArray(0)
        val granted = ArrayList<String>()
        for (i in requested.indices) {
            val permissionName = requested[i]
            val grantedByFlag = i < flags.size &&
                (flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
            if (grantedByFlag) {
                granted.add(permissionName)
            }
        }
        return granted
    }

    private fun extractActivePrivilegeKeys(
        packageInfo: PackageInfo,
        applicationInfo: ApplicationInfo
    ): List<String> {
        val packageName = packageInfo.packageName
        val requested = packageInfo.requestedPermissions?.toSet() ?: emptySet()
        val services = packageInfo.services?.toList() ?: emptyList()
        val active = mutableListOf<String>()

        if ("android.permission.SYSTEM_ALERT_WINDOW" in requested &&
            isSpecialAppOpAllowed(
                "android:system_alert_window",
                "android.permission.SYSTEM_ALERT_WINDOW",
                applicationInfo.uid,
                packageName
            )
        ) {
            active.add("display_over_other_apps")
        }
        if ("android.permission.PACKAGE_USAGE_STATS" in requested &&
            isSpecialAppOpAllowed(
                "android:get_usage_stats",
                "android.permission.PACKAGE_USAGE_STATS",
                applicationInfo.uid,
                packageName
            )
        ) {
            active.add("usage_access")
        }
        if ("android.permission.REQUEST_INSTALL_PACKAGES" in requested &&
            isSpecialAppOpAllowed(
                "android:request_install_packages",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                applicationInfo.uid,
                packageName
            )
        ) {
            active.add("install_unknown_apps")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            "android.permission.MANAGE_EXTERNAL_STORAGE" in requested &&
            isSpecialAppOpAllowed(
                "android:manage_external_storage",
                "android.permission.MANAGE_EXTERNAL_STORAGE",
                applicationInfo.uid,
                packageName
            )
        ) {
            active.add("all_files_access")
        }
        if ("android.permission.WRITE_SETTINGS" in requested &&
            isSpecialAppOpAllowed(
                "android:write_settings",
                "android.permission.WRITE_SETTINGS",
                applicationInfo.uid,
                packageName
            )
        ) {
            active.add("write_settings")
        }
        if (services.any { it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" } &&
            isServiceEnabled(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES, packageName)
        ) {
            active.add("accessibility_service")
        }
        if (services.any { it.permission == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" } &&
            isServiceEnabled("enabled_notification_listeners", packageName)
        ) {
            active.add("notification_listener")
        }
        val deviceAdminActive = try {
            val manager = getSystemService(Context.DEVICE_POLICY_SERVICE)
                as DevicePolicyManager
            manager.activeAdmins?.any { it.packageName == packageName } == true
        } catch (_: Throwable) {
            false
        }
        if (deviceAdminActive) {
            active.add("device_admin")
        }
        val batteryUnrestricted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                val powerManager = getSystemService(Context.POWER_SERVICE) as PowerManager
                powerManager.isIgnoringBatteryOptimizations(packageName)
            } catch (_: Throwable) {
                false
            }
        } else {
            false
        }
        if (batteryUnrestricted) {
            active.add("battery_unrestricted")
        }
        return active
    }

    private fun getAppIcon(packageName: String): ByteArray? {
        return try {
            val info = packageInfo(packageName, 0L).applicationInfo ?: return null
            drawableToPng(info.loadIcon(packageManager), maxSize = 96)
        } catch (_: Throwable) {
            null
        }
    }

    private fun getDevicePrivacyStatus(): Map<String, Any?> {
        var advancedProtectionSupported = false
        var advancedProtectionEnabled: Boolean? = null
        if (Build.VERSION.SDK_INT >= 36) {
            try {
                val service = getSystemService("advanced_protection")
                if (service != null) {
                    val method = service.javaClass.getMethod("isAdvancedProtectionEnabled")
                    val value = method.invoke(service)
                    if (value is Boolean) {
                        advancedProtectionSupported = true
                        advancedProtectionEnabled = value
                    }
                }
            } catch (_: Throwable) {
                // Device/OEM may omit the Advanced Protection service or permission.
            }
        }
        return mapOf(
            "sdkInt" to Build.VERSION.SDK_INT,
            "release" to (Build.VERSION.RELEASE ?: ""),
            "advancedProtectionSupported" to advancedProtectionSupported,
            "advancedProtectionEnabled" to advancedProtectionEnabled
        )
    }

    private fun getAppDetails(packageName: String): Map<String, Any?> {
        val packageManager = packageManager
        val detailFlags = PackageManager.GET_PERMISSIONS.toLong() or
            PackageManager.GET_SERVICES.toLong()
        val packageInfo = packageInfo(packageName, detailFlags)
        val applicationInfo = packageInfo.applicationInfo
            ?: throw PackageManager.NameNotFoundException(packageName)

        val requestedPermissions = packageInfo.requestedPermissions ?: emptyArray()
        val requestedFlags = packageInfo.requestedPermissionsFlags ?: IntArray(0)

        val permissionItems = requestedPermissions.mapIndexed { index, permissionName ->
            val grantedByFlag = index < requestedFlags.size &&
                requestedFlags[index] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
            val grantedByManager = packageManager.checkPermission(
                permissionName,
                packageName
            ) == PackageManager.PERMISSION_GRANTED

            var label = permissionName.substringAfterLast('.')
            var description = ""
            var protection = "unknown"

            try {
                val permissionInfo = permissionInfo(permissionName)
                label = permissionInfo.loadLabel(packageManager)?.toString()
                    ?.takeIf { it.isNotBlank() }
                    ?: label
                description = permissionInfo.loadDescription(packageManager)
                    ?.toString()
                    .orEmpty()

                val baseProtection = permissionInfo.protectionLevel and
                    PermissionInfo.PROTECTION_MASK_BASE
                protection = when (baseProtection) {
                    PermissionInfo.PROTECTION_NORMAL -> "normal"
                    PermissionInfo.PROTECTION_DANGEROUS -> "runtime"
                    PermissionInfo.PROTECTION_SIGNATURE -> "signature"
                    else -> "other"
                }
            } catch (_: PackageManager.NameNotFoundException) {
                // Manufacturer-specific or app-defined permissions can lack a
                // public PermissionInfo entry. The raw name is still returned.
            }

            mapOf(
                "name" to permissionName,
                "label" to label,
                "description" to description,
                "granted" to (grantedByFlag || grantedByManager),
                "protection" to protection
            )
        }.sortedBy { (it["label"] as? String)?.lowercase() ?: "" }

        return mapOf(
            "app" to appMap(packageManager, packageInfo),
            "permissions" to permissionItems,
            "privileges" to specialAccessItems(packageInfo, applicationInfo),
            "icon" to drawableToPng(applicationInfo.loadIcon(packageManager))
        )
    }

    private fun specialAccessItems(
        packageInfo: PackageInfo,
        applicationInfo: ApplicationInfo
    ): List<Map<String, Any?>> {
        val packageName = packageInfo.packageName
        val requested = packageInfo.requestedPermissions?.toSet() ?: emptySet()
        val services = packageInfo.services?.toList() ?: emptyList()
        val items = mutableListOf<Map<String, Any?>>()

        fun add(
            key: String,
            label: String,
            description: String,
            active: Boolean,
            activeText: String = "Allowed",
            inactiveText: String = "Not allowed"
        ) {
            items += mapOf(
                "key" to key,
                "label" to label,
                "description" to description,
                "active" to active,
                "status" to if (active) activeText else inactiveText
            )
        }

        if ("android.permission.SYSTEM_ALERT_WINDOW" in requested) {
            add(
                key = "display_over_other_apps",
                label = "Display over other apps",
                description = "Can place windows or fake screens on top of other apps when enabled.",
                active = isSpecialAppOpAllowed(
                    "android:system_alert_window",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    applicationInfo.uid,
                    packageName
                )
            )
        }

        if ("android.permission.PACKAGE_USAGE_STATS" in requested) {
            add(
                key = "usage_access",
                label = "Usage access",
                description = "Can see which apps you open and how often you use them.",
                active = isSpecialAppOpAllowed(
                    "android:get_usage_stats",
                    "android.permission.PACKAGE_USAGE_STATS",
                    applicationInfo.uid,
                    packageName
                )
            )
        }

        if ("android.permission.REQUEST_INSTALL_PACKAGES" in requested) {
            add(
                key = "install_unknown_apps",
                label = "Install unknown apps",
                description = "Can ask Android to install apps from outside the Play Store.",
                active = isSpecialAppOpAllowed(
                    "android:request_install_packages",
                    "android.permission.REQUEST_INSTALL_PACKAGES",
                    applicationInfo.uid,
                    packageName
                )
            )
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            "android.permission.MANAGE_EXTERNAL_STORAGE" in requested
        ) {
            add(
                key = "all_files_access",
                label = "All files access",
                description = "Can read and change most shared files on your phone.",
                active = isSpecialAppOpAllowed(
                    "android:manage_external_storage",
                    "android.permission.MANAGE_EXTERNAL_STORAGE",
                    applicationInfo.uid,
                    packageName
                )
            )
        }

        if ("android.permission.WRITE_SETTINGS" in requested) {
            add(
                key = "write_settings",
                label = "Modify system settings",
                description = "Can change device settings such as brightness, ringtone, or timeout.",
                active = isSpecialAppOpAllowed(
                    "android:write_settings",
                    "android.permission.WRITE_SETTINGS",
                    applicationInfo.uid,
                    packageName
                )
            )
        }

        val hasAccessibilityService = services.any {
            it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
        }
        if (hasAccessibilityService) {
            add(
                key = "accessibility_service",
                label = "Accessibility service",
                description = "Can provide an accessibility service. When enabled, that service may observe screen content and perform actions for the user.",
                active = isServiceEnabled(
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
                    packageName
                ),
                activeText = "Enabled",
                inactiveText = "Not enabled"
            )
        }

        val hasNotificationListener = services.any {
            it.permission == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
        }
        if (hasNotificationListener) {
            add(
                key = "notification_listener",
                label = "Notification access",
                description = "Can read or manage notifications when notification access is enabled.",
                active = isServiceEnabled(
                    "enabled_notification_listeners",
                    packageName
                ),
                activeText = "Enabled",
                inactiveText = "Not enabled"
            )
        }

        val hasVpnService = services.any {
            it.permission == "android.permission.BIND_VPN_SERVICE"
        }
        if (hasVpnService) {
            add(
                key = "vpn_service",
                label = "VPN service",
                description = "Can create a VPN connection after you approve it. Android hides which app currently owns an active VPN.",
                active = false,
                activeText = "Available",
                inactiveText = "Declared"
            )
        }

        val deviceAdminActive = try {
            val manager = getSystemService(Context.DEVICE_POLICY_SERVICE)
                as DevicePolicyManager
            manager.activeAdmins?.any { it.packageName == packageName } == true
        } catch (_: Throwable) {
            false
        }
        if (deviceAdminActive) {
            add(
                key = "device_admin",
                label = "Device administrator",
                description = "Has active device-administrator privileges managed by Android.",
                active = true,
                activeText = "Active"
            )
        }

        val batteryUnrestricted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                val powerManager = getSystemService(Context.POWER_SERVICE) as PowerManager
                powerManager.isIgnoringBatteryOptimizations(packageName)
            } catch (_: Throwable) {
                false
            }
        } else {
            false
        }
        if (batteryUnrestricted) {
            add(
                key = "battery_unrestricted",
                label = "Unrestricted battery use",
                description = "Android allows this app to keep working without normal battery-optimization limits.",
                active = true,
                activeText = "Unrestricted"
            )
        }

        addHeldRoles(packageName, items)

        return items.sortedWith(
            compareByDescending<Map<String, Any?>> { it["active"] == true }
                .thenBy { (it["label"] as? String)?.lowercase() ?: "" }
        )
    }

    private fun addHeldRoles(
        packageName: String,
        items: MutableList<Map<String, Any?>>
    ) {
        fun addRole(
            key: String,
            label: String,
            description: String,
            holderPackage: String?
        ) {
            if (holderPackage == packageName) {
                items += mapOf(
                    "key" to key,
                    "label" to label,
                    "description" to description,
                    "active" to true,
                    "status" to "Selected"
                )
            }
        }

        try {
            val browserIntent = Intent(
                Intent.ACTION_VIEW,
                Uri.parse("https://example.com")
            ).addCategory(Intent.CATEGORY_BROWSABLE)
            val browserPackage = packageManager.resolveActivity(
                browserIntent,
                PackageManager.MATCH_DEFAULT_ONLY
            )?.activityInfo?.packageName
            addRole(
                key = "role_browser",
                label = "Default browser",
                description = "Opens web links by default.",
                holderPackage = browserPackage
            )
        } catch (_: Throwable) {
            // A managed device may hide its default browser.
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                val telecomManager = getSystemService(Context.TELECOM_SERVICE)
                    as TelecomManager
                addRole(
                    key = "role_dialer",
                    label = "Default phone app",
                    description = "Handles phone calls by default.",
                    holderPackage = telecomManager.defaultDialerPackage
                )
            } catch (_: Throwable) {
                // Some tablets and managed devices do not expose a dialer.
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.KITKAT) {
            try {
                addRole(
                    key = "role_sms",
                    label = "Default SMS app",
                    description = "Handles text messages by default.",
                    holderPackage = Telephony.Sms.getDefaultSmsPackage(this)
                )
            } catch (_: Throwable) {
                // Some devices do not support SMS.
            }
        }

        try {
            val homeIntent = Intent(Intent.ACTION_MAIN).apply {
                addCategory(Intent.CATEGORY_HOME)
            }
            val homePackage = packageManager.resolveActivity(
                homeIntent,
                PackageManager.MATCH_DEFAULT_ONLY
            )?.activityInfo?.packageName
            addRole(
                key = "role_home",
                label = "Home app",
                description = "Acts as the device home screen or launcher.",
                holderPackage = homePackage
            )
        } catch (_: Throwable) {
            // A managed device may hide its home application.
        }

        try {
            val assistantComponent = Settings.Secure.getString(
                contentResolver,
                "assistant"
            )
            val assistantPackage = ComponentName
                .unflattenFromString(assistantComponent.orEmpty())
                ?.packageName
            addRole(
                key = "role_assistant",
                label = "Assistant app",
                description = "Acts as the device assistant when selected by the user.",
                holderPackage = assistantPackage
            )
        } catch (_: Throwable) {
            // Some Android versions do not expose the selected assistant.
        }
    }

    private fun isSpecialAppOpAllowed(
        operation: String,
        permission: String,
        uid: Int,
        packageName: String
    ): Boolean {
        return try {
            val appOps = getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                appOps.unsafeCheckOpNoThrow(operation, uid, packageName)
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(operation, uid, packageName)
            }
            when (mode) {
                AppOpsManager.MODE_ALLOWED -> true
                AppOpsManager.MODE_DEFAULT ->
                    packageManager.checkPermission(permission, packageName) ==
                        PackageManager.PERMISSION_GRANTED
                else -> false
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun isServiceEnabled(settingName: String, packageName: String): Boolean {
        return try {
            val flattened = Settings.Secure.getString(contentResolver, settingName)
                .orEmpty()
            flattened.split(':').any { value ->
                ComponentName.unflattenFromString(value)?.packageName == packageName
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun appMap(
        packageManager: PackageManager,
        packageInfo: PackageInfo
    ): Map<String, Any?> {
        val appInfo = packageInfo.applicationInfo
        val packageName = packageInfo.packageName
        val appName = appInfo?.loadLabel(packageManager)?.toString()
            ?.takeIf { it.isNotBlank() }
            ?: packageName
        val flags = appInfo?.flags ?: 0
        val isSystem = flags and ApplicationInfo.FLAG_SYSTEM != 0 ||
            flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0
        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            packageInfo.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            packageInfo.versionCode.toLong()
        }
        val installer = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                packageManager.getInstallSourceInfo(packageName)
                    .installingPackageName
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstallerPackageName(packageName)
            }
        } catch (_: Exception) {
            null
        }

        return mapOf(
            "packageName" to packageName,
            "appName" to appName,
            "versionName" to (packageInfo.versionName ?: "Unknown"),
            "versionCode" to versionCode,
            "isSystem" to isSystem,
            "enabled" to (appInfo?.enabled ?: true),
            "launchable" to (packageManager.getLaunchIntentForPackage(packageName) != null),
            "targetSdk" to (appInfo?.targetSdkVersion ?: 0),
            "firstInstallTime" to packageInfo.firstInstallTime,
            "lastUpdateTime" to packageInfo.lastUpdateTime,
            "installer" to friendlyInstallerName(installer),
            "installerPackage" to (installer ?: "")
        )
    }

    private fun friendlyInstallerName(installerPackage: String?): String {
        if (installerPackage.isNullOrBlank()) return "Unknown source"
        return try {
            val installerInfo = packageInfo(installerPackage, 0L).applicationInfo
            installerInfo?.loadLabel(packageManager)?.toString()
                ?.takeIf { it.isNotBlank() }
                ?: installerPackage
        } catch (_: Throwable) {
            installerPackage
        }
    }

    private fun installedPackages(flags: Long): List<PackageInfo> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.getInstalledPackages(
                PackageManager.PackageInfoFlags.of(flags)
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstalledPackages(flags.toInt())
        }
    }

    private fun packageInfo(packageName: String, flags: Long): PackageInfo {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.getPackageInfo(
                packageName,
                PackageManager.PackageInfoFlags.of(flags)
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, flags.toInt())
        }
    }

    @Suppress("DEPRECATION")
    private fun permissionInfo(permissionName: String): PermissionInfo {
        return packageManager.getPermissionInfo(permissionName, 0)
    }

    private fun openAppSettings(
        call: MethodCall,
        result: MethodChannel.Result
    ) {
        val packageName = call.argument<String>("packageName")
        if (packageName.isNullOrBlank()) {
            result.error("INVALID_PACKAGE", "A package name is required.", null)
            return
        }
        try {
            startActivity(
                Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:$packageName")
                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
            result.success(null)
        } catch (error: Throwable) {
            result.error(
                "SETTINGS_FAILED",
                error.message ?: "Could not open Android app settings.",
                null
            )
        }
    }

    private fun openPrivacyDashboard(result: MethodChannel.Result) {
        val candidates = listOf(
            Intent(Settings.ACTION_PRIVACY_SETTINGS),
            Intent(Settings.ACTION_SECURITY_SETTINGS)
        )
        for (intent in candidates) {
            try {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (intent.resolveActivity(packageManager) != null) {
                    startActivity(intent)
                    result.success(null)
                    return
                }
            } catch (_: Throwable) {
                continue
            }
        }
        result.error(
            "PRIVACY_SETTINGS_UNAVAILABLE",
            "Could not open Android Privacy Dashboard on this device.",
            null
        )
    }

    private fun uninstallApp(
        call: MethodCall,
        result: MethodChannel.Result
    ) {
        val packageName = call.argument<String>("packageName")
        if (packageName.isNullOrBlank()) {
            result.error("INVALID_PACKAGE", "A package name is required.", null)
            return
        }
        try {
            startActivity(
                Intent(
                    Intent.ACTION_DELETE,
                    Uri.parse("package:$packageName")
                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
            result.success(null)
        } catch (error: Throwable) {
            result.error(
                "UNINSTALL_FAILED",
                error.message ?: "Could not open the uninstall prompt.",
                null
            )
        }
    }

    @Suppress("DEPRECATION")
    private fun getNetworkSecurityDetails(): Map<String, Any?> {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val wifiManager = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager

        var vpnActive = false
        var wifiConnected = false
        var captivePortal = false
        var validated = false
        var metered = false
        var privateDnsActive = false
        var privateDnsServerName = ""
        val dnsServers = mutableListOf<String>()
        var httpProxyHost = ""
        var httpProxyPort = -1
        var httpProxyPac = ""
        var routeGateway = ""
        var localLinkIp = ""
        var wifiStandardInt = 0
        var linkSpeedMbps = -1
        var freqMhz = 0

        try {
            val allNetworks = cm.allNetworks
            for (network in allNetworks) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    vpnActive = true
                }
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                    wifiConnected = true
                    captivePortal = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
                    validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)

                    val lp = cm.getLinkProperties(network)
                    if (lp != null) {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            privateDnsActive = lp.isPrivateDnsActive
                            privateDnsServerName = lp.privateDnsServerName.orEmpty()
                        }
                        for (dns in lp.dnsServers) {
                            dns.hostAddress?.takeIf { it.isNotBlank() }?.let { dnsServers.add(it) }
                        }
                        val proxy = lp.httpProxy
                        if (proxy != null) {
                            httpProxyHost = proxy.host.orEmpty()
                            httpProxyPort = proxy.port
                            val pac = proxy.pacFileUrl
                            if (pac != null && pac != Uri.EMPTY) {
                                httpProxyPac = pac.toString()
                            }
                        }
                        for (route in lp.routes) {
                            val gw = route.gateway
                            if (gw is java.net.Inet4Address && !gw.isAnyLocalAddress && gw.hostAddress != null) {
                                routeGateway = gw.hostAddress.orEmpty()
                                break
                            }
                        }
                        for (addr in lp.linkAddresses) {
                            val inet = addr.address
                            if (inet is java.net.Inet4Address && !inet.isLoopbackAddress) {
                                localLinkIp = inet.hostAddress.orEmpty()
                                break
                            }
                        }
                    }
                }
            }
        } catch (_: Throwable) {
            // Leave safe defaults if ConnectivityManager denies inspection.
        }

        try {
            val info = wifiManager?.connectionInfo
            if (info != null) {
                linkSpeedMbps = info.linkSpeed
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                    freqMhz = info.frequency
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    wifiStandardInt = info.wifiStandard
                }
            }
        } catch (_: Throwable) {
            // Location/Wi-Fi restrictions may hide WifiInfo fields.
        }

        return mapOf(
            "vpnActive" to vpnActive,
            "wifiConnected" to wifiConnected,
            "captivePortal" to captivePortal,
            "validated" to validated,
            "metered" to metered,
            "privateDnsActive" to privateDnsActive,
            "privateDnsServerName" to privateDnsServerName,
            "dnsServers" to dnsServers.distinct(),
            "httpProxyHost" to httpProxyHost,
            "httpProxyPort" to httpProxyPort,
            "httpProxyPac" to httpProxyPac,
            "routeGateway" to routeGateway,
            "localLinkIp" to localLinkIp,
            "wifiStandardInt" to wifiStandardInt,
            "linkSpeedMbps" to linkSpeedMbps,
            "frequencyMhz" to freqMhz,
            "sdkInt" to Build.VERSION.SDK_INT
        )
    }

    private fun openNetworkSettings(result: MethodChannel.Result) {
        val candidates = listOf(
            Intent(Settings.ACTION_WIRELESS_SETTINGS),
            Intent(Settings.ACTION_WIFI_SETTINGS),
            Intent(Settings.ACTION_SETTINGS)
        )
        for (intent in candidates) {
            try {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (intent.resolveActivity(packageManager) != null) {
                    startActivity(intent)
                    result.success(null)
                    return
                }
            } catch (_: Throwable) {
                continue
            }
        }
        result.error("NETWORK_SETTINGS_FAILED", "Could not open Android network settings.", null)
    }

    private fun openVpnSettings(result: MethodChannel.Result) {
        val candidates = listOf(
            Intent(Settings.ACTION_VPN_SETTINGS),
            Intent(Settings.ACTION_WIRELESS_SETTINGS),
            Intent(Settings.ACTION_SETTINGS)
        )
        for (intent in candidates) {
            try {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (intent.resolveActivity(packageManager) != null) {
                    startActivity(intent)
                    result.success(null)
                    return
                }
            } catch (_: Throwable) {
                continue
            }
        }
        result.error("VPN_SETTINGS_FAILED", "Could not open Android VPN settings.", null)
    }

    private fun getDeviceSecurityCheckup(): Map<String, Any?> {
        val securityPatch = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Build.VERSION.SECURITY_PATCH.orEmpty()
        } else {
            ""
        }
        val screenLockEnabled = try {
            val km = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
            km.isDeviceSecure
        } catch (_: Throwable) {
            false
        }
        val developerOptionsEnabled = try {
            Settings.Global.getInt(
                contentResolver,
                Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
                0
            ) == 1
        } catch (_: Throwable) {
            false
        }
        val usbDebuggingEnabled = try {
            Settings.Global.getInt(
                contentResolver,
                Settings.Global.ADB_ENABLED,
                0
            ) == 1
        } catch (_: Throwable) {
            false
        }
        var nfcSupported = false
        var nfcEnabled = false
        try {
            val nfc = NfcAdapter.getDefaultAdapter(this)
            if (nfc != null) {
                nfcSupported = true
                nfcEnabled = nfc.isEnabled
            }
        } catch (_: Throwable) {
            // NFC unavailable or denied.
        }
        val testKeysBuild = Build.TAGS?.contains("test-keys") == true
        val suPaths = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/app/Superuser.apk",
            "/data/local/xbin/su",
            "/data/local/bin/su"
        )
        val suBinaryPresent = suPaths.any { path ->
            try {
                File(path).exists()
            } catch (_: Throwable) {
                false
            }
        }

        val privacyStatus = getDevicePrivacyStatus()
        val netSecurity = getNetworkSecurityDetails()

        return mapOf(
            "securityPatch" to securityPatch,
            "sdkInt" to Build.VERSION.SDK_INT,
            "release" to (Build.VERSION.RELEASE ?: ""),
            "manufacturer" to (Build.MANUFACTURER ?: ""),
            "model" to (Build.MODEL ?: ""),
            "screenLockEnabled" to screenLockEnabled,
            "developerOptionsEnabled" to developerOptionsEnabled,
            "usbDebuggingEnabled" to usbDebuggingEnabled,
            "nfcSupported" to nfcSupported,
            "nfcEnabled" to nfcEnabled,
            "testKeysBuild" to testKeysBuild,
            "suBinaryPresent" to suBinaryPresent,
            "advancedProtectionSupported" to (privacyStatus["advancedProtectionSupported"] == true),
            "advancedProtectionEnabled" to privacyStatus["advancedProtectionEnabled"],
            "vpnActive" to (netSecurity["vpnActive"] == true),
            "privateDnsActive" to (netSecurity["privateDnsActive"] == true),
            "privateDnsServerName" to (netSecurity["privateDnsServerName"] ?: "")
        )
    }

    private fun openActionSettings(actions: List<String>, result: MethodChannel.Result) {
        for (action in actions) {
            try {
                val intent = Intent(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (intent.resolveActivity(packageManager) != null) {
                    startActivity(intent)
                    result.success(null)
                    return
                }
            } catch (_: Throwable) {
                continue
            }
        }
        result.error("SETTINGS_UNAVAILABLE", "Could not open the requested Android settings screen.", null)
    }

    private fun openPlayProtectSettings(result: MethodChannel.Result) {
        try {
            val intent = Intent().apply {
                component = ComponentName(
                    "com.google.android.gms",
                    "com.google.android.gms.security.verifyapps.VerifyAppsActivity"
                )
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (intent.resolveActivity(packageManager) != null) {
                startActivity(intent)
                result.success(null)
                return
            }
        } catch (_: Throwable) {
            // Fall through to Security Settings.
        }
        openActionSettings(listOf(Settings.ACTION_SECURITY_SETTINGS, Settings.ACTION_SETTINGS), result)
    }

    private fun openWifiSettings(result: MethodChannel.Result) {
        try {
            startActivity(
                Intent(Settings.ACTION_WIFI_SETTINGS)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
            result.success(null)
        } catch (error: Throwable) {
            result.error(
                "WIFI_SETTINGS_FAILED",
                error.message ?: "Could not open Android Wi-Fi settings.",
                null
            )
        }
    }

    private fun drawableToPng(drawable: Drawable, maxSize: Int = 128): ByteArray? {
        return try {
            val rawBitmap = if (drawable is BitmapDrawable && drawable.bitmap != null) {
                drawable.bitmap
            } else {
                val width = max(drawable.intrinsicWidth.coerceAtMost(maxSize), 96)
                val height = max(drawable.intrinsicHeight.coerceAtMost(maxSize), 96)
                Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888).also {
                    val canvas = Canvas(it)
                    drawable.setBounds(0, 0, canvas.width, canvas.height)
                    drawable.draw(canvas)
                }
            }
            val bitmap = if (rawBitmap.width > maxSize || rawBitmap.height > maxSize) {
                Bitmap.createScaledBitmap(rawBitmap, maxSize, maxSize, true)
            } else {
                rawBitmap
            }

            ByteArrayOutputStream().use { output ->
                bitmap.compress(Bitmap.CompressFormat.PNG, 90, output)
                output.toByteArray()
            }
        } catch (_: Throwable) {
            null
        }
    }
}
