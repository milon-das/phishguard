part of cybersecurity_toolkit;

/// Metadata for a verified official EMBER2024 LightGBM model hosted on
/// Hugging Face (joyce8/EMBER2024-benchmark-models).
class EmberModelSpec {
  final String key;
  final String label;
  final String filename;
  final int sizeBytes;
  final String sha256;

  const EmberModelSpec({
    required this.key,
    required this.label,
    required this.filename,
    required this.sizeBytes,
    required this.sha256,
  });

  String get downloadUrl =>
      'https://huggingface.co/joyce8/EMBER2024-benchmark-models/resolve/main/$filename';
}

/// Manages downloading, SHA-256 verification, and local storage of the 4
/// offline non-PE EMBER2024 models (~14.9 MB total) directly from Hugging Face
/// CDN (no Render bandwidth or cold-start cost).
class EmberModelManager {
  const EmberModelManager._();

  static const List<EmberModelSpec> offlineSpecs = [
    EmberModelSpec(
      key: 'APK',
      label: 'Android Apps (.apk)',
      filename: 'EMBER2024_APK.model',
      sizeBytes: 3679987,
      sha256:
          'a13274463201e7d3ddec74b098350051266fcf0812aff302617397f1765cbc90',
    ),
    EmberModelSpec(
      key: 'PDF',
      label: 'PDF Documents (.pdf)',
      filename: 'EMBER2024_PDF.model',
      sizeBytes: 3749426,
      sha256:
          'a7e30eb883f8918cf28aaa98b6124cf2eb25a98ea3d58f3053a4fb49e24c3161',
    ),
    EmberModelSpec(
      key: 'ELF',
      label: 'Linux Binaries (.elf)',
      filename: 'EMBER2024_ELF.model',
      sizeBytes: 3764582,
      sha256:
          '8e4072938955ac6020f80bca6cff7c12e97865102d578b3099e2011048eb9c43',
    ),
    EmberModelSpec(
      key: 'all',
      label: 'General Files (fallback)',
      filename: 'EMBER2024_all.model',
      sizeBytes: 3759761,
      sha256:
          'af4ec038685797c586142d177965fe451cac96f424f631aeb66f8d116c161d07',
    ),
  ];

  static EmberModelSpec specForKey(String key) {
    return offlineSpecs.firstWhere(
      (s) => s.key == key,
      orElse: () => offlineSpecs.last,
    );
  }

  static Future<Directory> _modelDir() async {
    final support = await getApplicationSupportDirectory();
    final dir = Directory('${support.path}${Platform.pathSeparator}ember_models');
    if (!await dir.exists()) {
      await dir.create(recursive: true);
    }
    return dir;
  }

  static Future<File> _modelFile(EmberModelSpec spec) async {
    final dir = await _modelDir();
    return File('${dir.path}${Platform.pathSeparator}${spec.filename}');
  }

  static Future<bool> isModelReady(String key) async {
    final spec = specForKey(key);
    final file = await _modelFile(spec);
    if (!await file.exists()) return false;
    final len = await file.length();
    return len == spec.sizeBytes;
  }

  static Future<String?> getVerifiedPath(String key) async {
    final spec = specForKey(key);
    final file = await _modelFile(spec);
    if (!await file.exists()) return null;
    if (await file.length() != spec.sizeBytes) return null;
    return file.path;
  }

  static Future<Map<String, bool>> getStatusMap() async {
    final map = <String, bool>{};
    for (final spec in offlineSpecs) {
      map[spec.key] = await isModelReady(spec.key);
    }
    return map;
  }

  static Future<int> getTotalInstalledBytes() async {
    int total = 0;
    for (final spec in offlineSpecs) {
      final file = await _modelFile(spec);
      if (await file.exists()) {
        total += await file.length();
      }
    }
    return total;
  }

  /// Download one official model from Hugging Face CDN, verify its exact
  /// SHA-256 digest, and move it atomically into app-private storage.
  static Future<File> ensureModel(
    String key, {
    void Function(String status, double? progress)? onProgress,
  }) async {
    final spec = specForKey(key);
    final dest = await _modelFile(spec);
    if (await dest.exists() && await dest.length() == spec.sizeBytes) {
      return dest;
    }

    onProgress?.call('Downloading ${spec.label} AI model...', 0.0);
    final tmp = File('${dest.path}.part');
    if (await tmp.exists()) {
      await tmp.delete();
    }

    final client = HttpClient();
    client.connectionTimeout = const Duration(seconds: 20);
    try {
      final req = await client.getUrl(Uri.parse(spec.downloadUrl));
      req.followRedirects = true;
      final resp = await req.close();
      if (resp.statusCode != 200) {
        throw HttpException(
          'Model download failed (HTTP ${resp.statusCode})',
          uri: Uri.parse(spec.downloadUrl),
        );
      }

      final sink = tmp.openWrite();
      int received = 0;
      final expected = resp.contentLength > 0 ? resp.contentLength : spec.sizeBytes;
      try {
        await for (final chunk in resp) {
          sink.add(chunk);
          received += chunk.length;
          if (expected > 0) {
            onProgress?.call(
              'Downloading ${spec.label} (${(received / 1e6).toStringAsFixed(1)}/${(expected / 1e6).toStringAsFixed(1)} MB)...',
              (received / expected).clamp(0.0, 1.0),
            );
          }
        }
        await sink.flush();
      } finally {
        await sink.close();
      }

      onProgress?.call('Verifying ${spec.key} model integrity (SHA-256)...', 1.0);
      final digest = await _airHashFile(tmp);
      if (digest.toLowerCase() != spec.sha256.toLowerCase()) {
        await tmp.delete();
        throw StateError(
          'Integrity check failed for ${spec.filename}. Expected ${spec.sha256}, got $digest.',
        );
      }

      if (await dest.exists()) {
        await dest.delete();
      }
      await tmp.rename(dest.path);
      return dest;
    } catch (e) {
      if (await tmp.exists()) {
        await tmp.delete();
      }
      rethrow;
    } finally {
      client.close(force: true);
    }
  }

  static Future<void> downloadAll({
    void Function(String status, double progress)? onProgress,
  }) async {
    for (int i = 0; i < offlineSpecs.length; i++) {
      final spec = offlineSpecs[i];
      await ensureModel(
        spec.key,
        onProgress: (msg, p) {
          final overall = (i + (p ?? 0.0)) / offlineSpecs.length;
          onProgress?.call(msg, overall.clamp(0.0, 1.0));
        },
      );
    }
    onProgress?.call('All offline AI models ready!', 1.0);
  }

  static Future<void> deleteAll() async {
    final dir = await _modelDir();
    if (await dir.exists()) {
      await dir.delete(recursive: true);
    }
  }
}
