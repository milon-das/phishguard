part of cybersecurity_toolkit;

/// Hybrid EMBER2024 Layer 2 malware analysis service:
///
/// 1. **On-Device Native C11 (default for APK, PDF, ELF, and general files)**:
///    Runs in ~5–30 ms via `libember_engine.so` (`dart:ffi` + background isolate).
///    100% private (file never leaves the phone), works offline once the ~3.7 MB
///    model is downloaded & SHA-256 verified from Hugging Face CDN.
///
/// 2. **Render Cloud Backend (Windows PE files `.exe`/`.dll`/`.NET`, or fallback)**:
///    Calls `POST /check-file` where full `pefile` + `signify` PE header analysis runs.
class EmberFileService {
  static const int maxFileSizeBytes = 32 * 1024 * 1024; // 32 MB

  static Future<Map<String, dynamic>> scanFile({
    required File file,
    String? fileName,
    void Function(String message)? onProgress,
  }) async {
    final exists = await file.exists();
    if (!exists) {
      throw const FileSystemException('Selected file no longer exists.');
    }

    final size = await file.length();
    if (size == 0) {
      throw const FormatException('Selected file is empty.');
    }
    if (size > maxFileSizeBytes) {
      throw const FormatException(
        'File exceeds the 32 MB limit for EMBER2024 analysis.',
      );
    }

    final uploadName = (fileName != null && fileName.trim().isNotEmpty)
        ? fileName.trim()
        : file.path.split(Platform.pathSeparator).last;

    // 1. Try on-device native C11 engine first (non-PE files stay 100% private!)
    if (EmberNativeEngine.isSupportedPlatform) {
      try {
        final localResult = await EmberNativeEngine.scanFileOnDevice(
          file: file,
          fileName: uploadName,
          onProgress: onProgress,
        );
        if (localResult != null) {
          return localResult;
        }
      } catch (e) {
        debugPrint('[EMBER2024] On-device scan unavailable, falling back to cloud: $e');
        onProgress?.call('Switching to cloud EMBER2024 analysis...');
      }
    }

    // 2. Cloud fallback (Windows PE executables or if offline model unavailable)
    final rawBackendUrl = await BackendSettings.getBaseUrl();
    final backendUrl = rawBackendUrl.endsWith('/')
        ? rawBackendUrl.substring(0, rawBackendUrl.length - 1)
        : rawBackendUrl;

    onProgress?.call('Running cloud EMBER2024 analysis...');
    debugPrint('[EMBER2024 CLOUD] backend=$backendUrl/check-file file=$uploadName size=$size');

    final response = await BackendClient.multipartPostWithRetry(
      url: '$backendUrl/check-file',
      fieldName: 'file',
      file: file,
      fileName: uploadName,
      onRetry: (attempt, message) {
        debugPrint('[EMBER2024 CLOUD] $message');
        onProgress?.call(message);
      },
    );

    if (response.statusCode != 200) {
      String detail = 'HTTP ${response.statusCode}';
      try {
        final decoded = json.decode(response.body);
        if (decoded is Map && decoded['detail'] != null) {
          detail = decoded['detail'].toString();
        }
      } catch (_) {}
      throw Exception('EMBER2024 backend error: $detail');
    }

    final decoded = json.decode(response.body);
    if (decoded is! Map) {
      throw const FormatException('EMBER2024 backend returned invalid JSON.');
    }

    final result = decoded.map((key, value) => MapEntry(key.toString(), value));
    result['execution_mode'] = 'cloud_render';
    return result;
  }
}
