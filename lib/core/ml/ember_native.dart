part of cybersecurity_toolkit;

/// Native C struct mirror for `EmberResult` in `native/ember_engine.h`.
final class _NativeEmberResult extends Struct {
  @Int32()
  external int ok;

  @Int32()
  external int errorCode;

  @Double()
  external double maliciousProb;

  @Double()
  external double entropy;

  @Uint64()
  external int fileSize;

  @Int32()
  external int numStrings;

  @Int32()
  external int parseTimeMs;

  @Array(77)
  external Array<Uint8> stringHits;
}

typedef _EmberLoadNative = Pointer<Void> Function(Pointer<Utf8>);
typedef _EmberLoadDart = Pointer<Void> Function(Pointer<Utf8>);
typedef _EmberFreeNative = Void Function(Pointer<Void>);
typedef _EmberFreeDart = void Function(Pointer<Void>);
typedef _EmberScanFileNative = _NativeEmberResult Function(
    Pointer<Void>, Pointer<Utf8>);
typedef _EmberScanFileDart = _NativeEmberResult Function(
    Pointer<Void>, Pointer<Utf8>);

/// Human-friendly names for the notable subset of EMBER v3 string regex indices.
const Map<int, String> _emberNotableRegexLabels = {
  1: 'embedded files inside PDF',
  2: 'compressed PDF streams',
  3: 'hidden links (/URI)',
  9: 'embedded web script (<script>)',
  10: 'PowerShell Invoke-Command',
  11: 'PowerShell Invoke-Expression',
  12: 'process launcher (Start-Process)',
  13: 'encoded data (base64)',
  15: 'cryptocurrency wallet pattern',
  18: 'clipboard access',
  23: 'encryption/crypto routines',
  31: 'download capability',
  45: 'unencrypted web links (http://)',
  49: 'hardcoded IP address',
  51: 'JavaScript code',
  52: 'keyboard input references',
  58: 'password handling strings',
  60: 'PowerShell scripts',
  63: 'Windows registry keys',
  68: 'command shell access',
  75: 'wallet references',
};

/// Result object returned from the background C11 isolate.
Map<String, dynamic> _runNativeEmberInIsolate(Map<String, String> args) {
  final modelPath = args['modelPath']!;
  final filePath = args['filePath']!;
  final fileType = args['fileType']!;
  final modelFilename = args['modelFilename']!;
  final fileName = args['fileName']!;
  final sha256Hex = args['sha256']!;

  final lib = DynamicLibrary.open('libember_engine.so');
  final loadFn = lib.lookupFunction<_EmberLoadNative, _EmberLoadDart>(
      'ember_model_load');
  final freeFn = lib.lookupFunction<_EmberFreeNative, _EmberFreeDart>(
      'ember_model_free');
  final scanFileFn = lib.lookupFunction<_EmberScanFileNative, _EmberScanFileDart>(
      'ember_scan_file');

  final modelPathPtr = modelPath.toNativeUtf8();
  final filePathPtr = filePath.toNativeUtf8();
  Pointer<Void> modelHandle = nullptr;
  try {
    final tLoadStart = DateTime.now().millisecondsSinceEpoch;
    modelHandle = loadFn(modelPathPtr);
    if (modelHandle == nullptr) {
      throw StateError('Failed to load native EMBER2024 model: $modelFilename');
    }
    final res = scanFileFn(modelHandle, filePathPtr);
    final totalMs = DateTime.now().millisecondsSinceEpoch - tLoadStart;
    if (res.ok != 1) {
      throw StateError('Native EMBER2024 scan failed (code=${res.errorCode})');
    }

    final malProb = res.maliciousProb.clamp(0.0, 1.0);
    final benProb = 1.0 - malProb;
    final bool isSupportedFormat =
        fileType == 'APK' || fileType == 'PDF' || fileType == 'ELF';
    final String verdict;
    final String details;
    if (!isSupportedFormat) {
      verdict = 'Unsupported';
      details =
          'This file type is not one of EMBER2024\'s trained formats (APK, PDF, Windows PE, ELF). '
          'The raw heuristic score (${(malProb * 100).toStringAsFixed(1)}%) is experimental and may produce false positives on harmless data/media/text files.';
    } else if (malProb >= 0.70) {
      verdict = 'Malicious';
      details =
          'Do not open or install this file. Our offline AI check found strong patterns commonly seen in harmful files (${(malProb * 100).toStringAsFixed(1)}% risk).';
    } else if (malProb >= 0.40) {
      verdict = 'Suspicious';
      details =
          'Be careful before opening this file. Our offline AI check noticed unusual patterns (${(malProb * 100).toStringAsFixed(1)}% risk). Only open it if you trust the sender.';
    } else {
      verdict = 'Safe';
      details =
          'Looks safe based on our offline AI check (${(malProb * 100).toStringAsFixed(1)}% risk). Your file never left your phone.';
    }

    final signals = <Map<String, dynamic>>[
      if (!isSupportedFormat)
        {
          'name': 'Unsupported Format (Experimental)',
          'severity': 'info',
          'detail':
              'Trained for APKs, PDFs, Windows programs (.exe/.dll), and Linux binaries (.elf). Raw heuristic score: ${(malProb * 100).toStringAsFixed(1)}% (not a confirmed verdict).',
        }
      else
        {
          'name': 'Offline AI Check',
          'severity': verdict == 'Malicious'
              ? 'critical'
              : (verdict == 'Suspicious' ? 'high' : 'info'),
          'detail':
              'Scanned privately on your phone with $fileType model in ${res.parseTimeMs} ms (${(malProb * 100).toStringAsFixed(1)}% risk).',
        },
    ];

    if (res.entropy >= 7.2) {
      signals.add({
        'name': 'Hidden or Packed Content',
        'severity': res.entropy >= 7.6 ? 'high' : 'medium',
        'detail':
            'Randomness score is ${res.entropy.toStringAsFixed(2)}/8.00 — high values can mean compressed, encrypted, or hidden code.',
      });
    }

    final matched = <String>[];
    for (final entry in _emberNotableRegexLabels.entries) {
      final count = res.stringHits[entry.key];
      if (count > 0) {
        matched.add('${entry.value} ($count)');
      }
      if (matched.length >= 5) break;
    }
    if (matched.isNotEmpty) {
      signals.add({
        'name': 'What We Noticed Inside',
        'severity': 'medium',
        'detail': 'Found: ${matched.join(', ')}.',
      });
    }

    return <String, dynamic>{
      'filename': fileName,
      'sha256': sha256Hex,
      'file_size': res.fileSize,
      'file_type': fileType,
      'model_used': modelFilename,
      'model_key': fileType == 'Unknown' ? 'all' : fileType,
      'feature_version': 3,
      'feature_dim': 2568,
      'active_feature_dim': 696,
      'is_pe': false,
      'entropy': double.parse(res.entropy.toStringAsFixed(4)),
      'parse_warnings_count': 0,
      'verdict': verdict,
      'is_supported_format': isSupportedFormat,
      'confidence': double.parse(
          (malProb >= 0.40 ? malProb : benProb).toStringAsFixed(6)),
      'malicious_probability': double.parse(malProb.toStringAsFixed(6)),
      'benign_probability': double.parse(benProb.toStringAsFixed(6)),
      'prediction': malProb >= 0.40 ? 'Malicious' : 'Benign',
      'method_used': 'EMBER2024 On-Device (C11)',
      'execution_mode': 'on_device_native',
      'inference_ms': res.parseTimeMs,
      'total_native_ms': totalMs,
      'details': details,
      'signals': signals,
    };
  } finally {
    if (modelHandle != nullptr) {
      freeFn(modelHandle);
    }
    calloc.free(modelPathPtr);
    calloc.free(filePathPtr);
  }
}

Future<Map<String, dynamic>> _spawnNativeEmber(Map<String, String> payload) {
  return Isolate.run(() => _runNativeEmberInIsolate(payload));
}

/// High-level Dart wrapper for the native C11 EMBER2024 engine.
class EmberNativeEngine {
  const EmberNativeEngine._();

  static bool get isSupportedPlatform => Platform.isAndroid;

  static const Set<String> _dangerousExtensions = {
    'exe',
    'dll',
    'sys',
    'apk',
    'xapk',
    'apks',
    'elf',
    'so',
    'bat',
    'cmd',
    'ps1',
    'vbs',
    'vbe',
    'js',
    'jse',
    'wsf',
    'scr',
    'msi',
    'msp',
    'jar',
    'com',
    'pif',
    'hta',
    'sh',
    'reg',
    'cpl',
    'lnk',
  };

  static const Set<String> _benignDecoyExtensions = {
    'pdf',
    'doc',
    'docx',
    'xls',
    'xlsx',
    'ppt',
    'pptx',
    'txt',
    'rtf',
    'csv',
    'jpg',
    'jpeg',
    'png',
    'gif',
    'webp',
    'bmp',
    'heic',
    'mp3',
    'wav',
    'm4a',
    'mp4',
    'mkv',
    'avi',
    'mov',
    'zip',
    'rar',
    '7z',
  };

  static const Map<String, Set<String>> _expectedExtensionsForType = {
    'PE': {'exe', 'dll', 'sys', 'scr', 'cpl', 'ocx', 'efi', 'com'},
    'Win32': {'exe', 'dll', 'sys', 'scr', 'cpl', 'ocx', 'com'},
    'Win64': {'exe', 'dll', 'sys', 'scr', 'cpl', 'ocx', 'efi'},
    'Dot_Net': {'exe', 'dll'},
    'APK': {'apk', 'xapk', 'apks', 'apkm', 'aab', 'zip'},
    'ELF': {'elf', 'so', 'bin', 'o', 'out', 'run', 'sh', ''},
    'PDF': {'pdf'},
  };

  /// Detect classic file-name deception tricks:
  /// 1. Double extensions (e.g., `invoice.pdf.exe`, `photo.jpg.apk`)
  /// 2. Right-to-Left Override Unicode spoofing (`\u202E`)
  /// 3. Magic-byte vs extension mismatch (e.g., real APK/EXE/ELF renamed to `.jpg`/`.pdf`)
  static Map<String, dynamic> inspectFileDeception({
    required String fileName,
    required String realFileType,
  }) {
    final clean = fileName.trim();
    final warnings = <Map<String, String>>[];

    // 1. RTLO / bidirectional Unicode spoof
    final bool rtloDetected = RegExp(r'[\u202A-\u202E\u2066-\u2069]')
        .hasMatch(clean);
    if (rtloDetected) {
      warnings.add({
        'name': 'Hidden Text-Direction Trick (RTLO)',
        'severity': 'critical',
        'detail':
            'This filename contains hidden Unicode characters used to reverse text and disguise dangerous file extensions.',
      });
    }

    // 2. Trailing dot / whitespace bypass check (Windows/parser discrepancy trick)
    final bool hasTrailingDotOrSpace =
        RegExp(r'[\s\.]+$').hasMatch(fileName);
    final normalized = clean.replaceAll(RegExp(r'[\s\.]+$'), '');
    if (hasTrailingDotOrSpace && normalized.contains('.')) {
      warnings.add({
        'name': 'Trailing Dot or Space Trick',
        'severity': 'high',
        'detail':
            'This filename ends with extra dots or spaces, a classic trick used to hide the real file extension from scanners.',
      });
    }

    // 3. Double extension check (run on normalized name!)
    final stripped = normalized.startsWith('.')
        ? normalized.substring(1)
        : normalized;
    final parts = stripped.toLowerCase().split('.');
    final String finalExt = parts.length >= 2 ? parts.last.trim() : '';
    final String prevExt =
        parts.length >= 3 ? parts[parts.length - 2].trim() : '';

    final bool doubleExtension = parts.length >= 3 &&
        _dangerousExtensions.contains(finalExt) &&
        _benignDecoyExtensions.contains(prevExt);
    if (doubleExtension) {
      warnings.add({
        'name': 'Disguised Double Extension (.$prevExt.$finalExt)',
        'severity': 'critical',
        'detail':
            'This file pretends to be a .$prevExt file, but its real extension is .$finalExt (an executable/script/app).',
      });
    }

    // 4. Magic-byte vs extension mismatch
    final expected = _expectedExtensionsForType[realFileType];
    final bool extensionSpoofed = expected != null &&
        finalExt.isNotEmpty &&
        !expected.contains(finalExt) &&
        _benignDecoyExtensions.contains(finalExt);
    if (extensionSpoofed) {
      warnings.add({
        'name': 'Spoofed File Type (.$finalExt is actually $realFileType)',
        'severity': 'critical',
        'detail':
            'The filename claims this is a .$finalExt file, but its real internal content header is $realFileType. Do not trust the filename.',
      });
    }

    return {
      'double_extension_detected': doubleExtension,
      'extension_spoofed': extensionSpoofed,
      'rtlo_detected': rtloDetected,
      'trailing_dot_or_space': hasTrailingDotOrSpace,
      'deception_detected': doubleExtension ||
          extensionSpoofed ||
          rtloDetected ||
          (hasTrailingDotOrSpace && _dangerousExtensions.contains(finalExt)),
      'real_file_type': realFileType,
      'filename_extension': finalExt,
      'deception_warnings': warnings,
    };
  }

  /// Detect whether a file is PE (Windows), ELF, PDF, APK, or Unknown by
  /// reading only the first few bytes (and checking ZIP entries for APKs).
  static Future<String> detectFileType(File file, String fileName) async {
    final raf = await file.open();
    List<int> head;
    try {
      head = await raf.read(64);
    } finally {
      await raf.close();
    }

    if (head.length >= 4 &&
        head[0] == 0x7F &&
        head[1] == 0x45 &&
        head[2] == 0x4C &&
        head[3] == 0x46) {
      return 'ELF';
    }
    if (head.length >= 4 &&
        head[0] == 0x25 &&
        head[1] == 0x50 &&
        head[2] == 0x44 &&
        head[3] == 0x46) {
      return 'PDF';
    }
    if (head.length >= 2 && head[0] == 0x4D && head[1] == 0x5A) {
      return 'PE'; // Windows executable — route to Render backend (pefile + signify)
    }

    final lower = fileName.trim().replaceAll(RegExp(r'[\s\.]+$'), '').toLowerCase();
    if (lower.endsWith('.apk') ||
        lower.endsWith('.xapk') ||
        lower.endsWith('.apks')) {
      return 'APK';
    }
    if (head.length >= 4 &&
        head[0] == 0x50 &&
        head[1] == 0x4B &&
        head[2] == 0x03 &&
        head[3] == 0x04) {
      // Quick scan of ZIP central directory / entries for APK markers
      if (await _looksLikeApkZip(file)) return 'APK';
    }
    if (lower.endsWith('.pdf')) return 'PDF';
    if (lower.endsWith('.elf') || lower.endsWith('.so')) return 'ELF';
    if (lower.endsWith('.exe') ||
        lower.endsWith('.dll') ||
        lower.endsWith('.sys')) {
      return 'PE';
    }
    return 'Unknown';
  }

  static Future<bool> _looksLikeApkZip(File file) async {
    try {
      final len = await file.length();
      final raf = await file.open();
      try {
        // 1. Check first 64 KB (ZIP local file headers)
        final headLen = len < 65536 ? len : 65536;
        final head = await raf.read(headLen);
        final headText = latin1.decode(head, allowInvalid: true);
        if (headText.contains('AndroidManifest.xml') ||
            headText.contains('classes.dex')) {
          return true;
        }
        // 2. Check tail 256 KB (ZIP central directory for large APKs)
        if (len > headLen) {
          final tailLen = len < 262144 ? len : 262144;
          await raf.setPosition(len - tailLen);
          final tail = await raf.read(tailLen);
          final tailText = latin1.decode(tail, allowInvalid: true);
          return tailText.contains('AndroidManifest.xml') ||
              tailText.contains('classes.dex');
        }
        return false;
      } finally {
        await raf.close();
      }
    } catch (_) {
      return false;
    }
  }

  /// Run native C11 EMBER2024 analysis in a background isolate.
  /// Returns `null` if file is Windows PE (handled by Render backend).
  static Future<Map<String, dynamic>?> scanFileOnDevice({
    required File file,
    required String fileName,
    void Function(String message)? onProgress,
  }) async {
    if (!isSupportedPlatform) return null;

    final fileType = await detectFileType(file, fileName);
    if (fileType == 'PE') {
      debugPrint('[EMBER NATIVE] Windows PE detected — routing to Render backend');
      return null;
    }

    final modelKey = (fileType == 'APK' || fileType == 'PDF' || fileType == 'ELF')
        ? fileType
        : 'all';
    final spec = EmberModelManager.specForKey(modelKey);

    // Ensure matching official model is downloaded & SHA-256 verified
    final modelFile = await EmberModelManager.ensureModel(
      modelKey,
      onProgress: (msg, _) => onProgress?.call(msg),
    );

    onProgress?.call('Scanning privately on your phone...');
    final sha256Hex = await _airHashFile(file);

    final payload = <String, String>{
      'modelPath': modelFile.path,
      'filePath': file.path,
      'fileType': fileType,
      'modelFilename': spec.filename,
      'fileName': fileName,
      'sha256': sha256Hex,
    };
    final result = await _spawnNativeEmber(payload);

    debugPrint(
      '[EMBER NATIVE] file=$fileName type=$fileType verdict=${result['verdict']} '
      'prob=${result['malicious_probability']} time=${result['inference_ms']}ms',
    );
    return result;
  }
}
