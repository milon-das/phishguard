part of cybersecurity_toolkit;

/// Client for the EMBER2024 Layer 2 static malware detection backend.
///
/// Calls `POST /check-file` on the Render-hosted FastAPI service, which runs
/// EMBER Feature Version 3 extraction and routes the sample to the matching
/// pretrained LightGBM model (Win32, Win64, Dot_Net, PE, APK, ELF, PDF, or all).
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

    final rawBackendUrl = await BackendSettings.getBaseUrl();
    final backendUrl = rawBackendUrl.endsWith('/')
        ? rawBackendUrl.substring(0, rawBackendUrl.length - 1)
        : rawBackendUrl;

    final uploadName = (fileName != null && fileName.trim().isNotEmpty)
        ? fileName.trim()
        : file.path.split(Platform.pathSeparator).last;

    onProgress?.call('Running EMBER2024 static analysis...');
    debugPrint('[EMBER2024] backend=$backendUrl/check-file file=$uploadName size=$size');

    final response = await BackendClient.multipartPostWithRetry(
      url: '$backendUrl/check-file',
      fieldName: 'file',
      file: file,
      fileName: uploadName,
      onRetry: (attempt, message) {
        debugPrint('[EMBER2024] $message');
        onProgress?.call(message);
      },
    );

    debugPrint('[EMBER2024] status=${response.statusCode}');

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

    return decoded.map(
      (key, value) => MapEntry(key.toString(), value),
    );
  }
}
