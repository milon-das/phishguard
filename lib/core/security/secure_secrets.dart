part of cybersecurity_toolkit;

class SecureSecrets {
  static const FlutterSecureStorage _storage = FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
  );
  static const String _virusTotalKey = 'virustotal_api_key';

  static Future<String?> getVirusTotalApiKey() async {
    final secureValue =
        (await _storage.read(key: _virusTotalKey))?.trim();

    if (secureValue != null && secureValue.isNotEmpty) {
      debugPrint(
        '[VT KEY] Read from secure storage: '
        'present=true length=${secureValue.length}',
      );
      return secureValue;
    }

    // One-time migration from older versions that used SharedPreferences.
    final prefs = await SharedPreferences.getInstance();
    final legacyValue = prefs.getString(_virusTotalKey)?.trim();

    if (legacyValue != null && legacyValue.isNotEmpty) {
      await _storage.write(key: _virusTotalKey, value: legacyValue);
      await prefs.remove(_virusTotalKey);

      debugPrint(
        '[VT KEY] Migrated from SharedPreferences: '
        'present=true length=${legacyValue.length}',
      );
      return legacyValue;
    }

    debugPrint('[VT KEY] No saved VirusTotal API key found');
    return null;
  }

  static Future<void> saveVirusTotalApiKey(String value) async {
    final normalizedValue = value.trim();
    if (normalizedValue.isEmpty) {
      throw const FormatException('VirusTotal API key cannot be empty.');
    }

    await _storage.write(
      key: _virusTotalKey,
      value: normalizedValue,
    );

    // Remove any old unencrypted copy from previous app versions.
    final prefs = await SharedPreferences.getInstance();
    await prefs.remove(_virusTotalKey);

    // Read it back immediately so the Settings page cannot report success
    // when the secure-storage write did not actually persist.
    final savedValue =
        (await _storage.read(key: _virusTotalKey))?.trim();
    if (savedValue != normalizedValue) {
      throw StateError('Saved VirusTotal API key could not be verified.');
    }

    debugPrint(
      '[VT KEY] Saved and verified: '
      'present=true length=${savedValue?.length ?? 0}',
    );
  }

  static Future<void> deleteVirusTotalApiKey() async {
    await _storage.delete(key: _virusTotalKey);

    final prefs = await SharedPreferences.getInstance();
    await prefs.remove(_virusTotalKey);

    final remainingValue =
        (await _storage.read(key: _virusTotalKey))?.trim();
    if (remainingValue != null && remainingValue.isNotEmpty) {
      throw StateError('VirusTotal API key could not be deleted.');
    }

    debugPrint('[VT KEY] Deleted successfully');
  }

  // ---- Optional Threat-Intelligence URL Provider Keys ----
  static const String _safeBrowsingKey = 'google_safe_browsing_api_key';
  static const String _urlhausKey = 'urlhaus_auth_key';
  static const String _urlscanKey = 'urlscan_api_key';

  static Future<String?> _readOptional(String key) async {
    final val = (await _storage.read(key: key))?.trim();
    return (val != null && val.isNotEmpty) ? val : null;
  }

  static Future<void> _writeOptional(String key, String value) async {
    final trimmed = value.trim();
    if (trimmed.isEmpty) {
      await _storage.delete(key: key);
      return;
    }
    await _storage.write(key: key, value: trimmed);
  }

  static Future<String?> getSafeBrowsingApiKey() =>
      _readOptional(_safeBrowsingKey);
  static Future<void> saveSafeBrowsingApiKey(String value) =>
      _writeOptional(_safeBrowsingKey, value);
  static Future<void> deleteSafeBrowsingApiKey() =>
      _storage.delete(key: _safeBrowsingKey);

  static Future<String?> getUrlhausAuthKey() => _readOptional(_urlhausKey);
  static Future<void> saveUrlhausAuthKey(String value) =>
      _writeOptional(_urlhausKey, value);
  static Future<void> deleteUrlhausAuthKey() =>
      _storage.delete(key: _urlhausKey);

  static Future<String?> getUrlscanApiKey() => _readOptional(_urlscanKey);
  static Future<void> saveUrlscanApiKey(String value) =>
      _writeOptional(_urlscanKey, value);
  static Future<void> deleteUrlscanApiKey() =>
      _storage.delete(key: _urlscanKey);
}

// History Item Model
