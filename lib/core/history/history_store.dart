part of cybersecurity_toolkit;

class HistoryItem {
  final String id;
  final String
  type; // File, Hash, URL, QR, Data Breach, WiFi Security, or File Share
  final String
  name; // file name, hash, URL, identifier, or masked password label
  final String verdict; // Scan verdict, breach status, or Wi-Fi strength
  final String detectionStats; // e.g., "5/75 vendors flagged"
  final DateTime timestamp;
  final DateTime cacheUntil; // Cache valid until (timestamp + 8 hours)
  final DateTime expiresAt; // Auto-delete after 7 days
  final Map<String, dynamic>? fullData; // Complete VT response for detail view

  HistoryItem({
    required this.id,
    required this.type,
    required this.name,
    required this.verdict,
    required this.detectionStats,
    required this.timestamp,
    DateTime? cacheUntil,
    DateTime? expiresAt,
    this.fullData,
  }) : cacheUntil = cacheUntil ?? timestamp.add(const Duration(hours: 8)),
       expiresAt = expiresAt ?? timestamp.add(const Duration(days: 7));

  // Check if cache is still valid
  bool get isCacheValid => DateTime.now().isBefore(cacheUntil);

  // Check if item should be deleted
  bool get isExpired => DateTime.now().isAfter(expiresAt);

  // Get remaining days until deletion
  int get daysUntilDeletion {
    final remaining = expiresAt.difference(DateTime.now()).inDays;
    return remaining > 0 ? remaining : 0;
  }

  // Convert to JSON for storage
  Map<String, dynamic> toJson() => {
    'id': id,
    'type': type,
    'name': name,
    'verdict': verdict,
    'detectionStats': detectionStats,
    'timestamp': timestamp.toIso8601String(),
    'cacheUntil': cacheUntil.toIso8601String(),
    'expiresAt': expiresAt.toIso8601String(),
    'fullData': fullData,
  };

  // Create from JSON
  factory HistoryItem.fromJson(Map<String, dynamic> json) => HistoryItem(
    id: json['id'] as String,
    type: json['type'] as String,
    name: json['name'] as String,
    verdict: json['verdict'] as String,
    detectionStats: json['detectionStats'] as String,
    timestamp: DateTime.parse(json['timestamp'] as String),
    cacheUntil: json['cacheUntil'] != null
        ? DateTime.parse(json['cacheUntil'] as String)
        : DateTime.parse(
            json['timestamp'] as String,
          ).add(const Duration(hours: 8)),
    expiresAt: json['expiresAt'] != null
        ? DateTime.parse(json['expiresAt'] as String)
        : DateTime.parse(
            json['timestamp'] as String,
          ).add(const Duration(days: 7)),
    fullData: json['fullData'] as Map<String, dynamic>?,
  );
}

// History Manager Class
class HistoryManager {
  static const String _historyKey = 'scan_history';

  // Save a history item
  static Future<void> saveHistoryItem(HistoryItem item) async {
    final prefs = await SharedPreferences.getInstance();
    List<String> historyJson = prefs.getStringList(_historyKey) ?? [];

    // Clean expired items (7+ days old) before saving
    historyJson = historyJson.where((jsonStr) {
      try {
        final Map<String, dynamic> map = json.decode(jsonStr);
        final histItem = HistoryItem.fromJson(map);
        return !histItem.isExpired;
      } catch (e) {
        return false; // Remove corrupted items
      }
    }).toList();

    // Add new item to the beginning
    historyJson.insert(0, json.encode(item.toJson()));

    // Keep only last 100 items
    if (historyJson.length > 100) {
      historyJson.removeRange(100, historyJson.length);
    }

    await prefs.setStringList(_historyKey, historyJson);
  }

  // Find cached scan result for a URL (if within 8 hours)
  // Prioritizes VirusTotal results over ML Model results
  static Future<HistoryItem?> getCachedResult(String url, String type) async {
    final prefs = await SharedPreferences.getInstance();
    final List<String> historyJson = prefs.getStringList(_historyKey) ?? [];

    // Normalize URL for comparison
    final normalizedUrl = url.trim().toLowerCase();

    HistoryItem? mlResult;

    // First pass: Look for VT results, track any ML results found
    for (final jsonStr in historyJson) {
      try {
        final Map<String, dynamic> map = json.decode(jsonStr);
        final item = HistoryItem.fromJson(map);

        // Check if same URL/type and cache is still valid
        if (item.type == type &&
            item.name.trim().toLowerCase() == normalizedUrl &&
            item.isCacheValid) {
          // Check if this is a VT result
          final methodUsed = item.fullData?['method_used'] as String?;

          if (methodUsed == 'VirusTotal') {
            return item; // Return VT result immediately
          } else if (methodUsed?.startsWith('ML Model') == true &&
              mlResult == null) {
            // Store first ML result found but keep searching for VT
            mlResult = item;
          }
        }
      } catch (e) {
        continue;
      }
    }

    // If no VT result found but ML result exists, use that
    if (mlResult != null) {}

    return mlResult;
  }

  // Find cached file/hash scan result (if within 8 hours)
  // Uses SHA256 hash as identifier since same hash = same file
  static Future<HistoryItem?> getCachedFileResult(
    String identifier,
    String type,
  ) async {
    final prefs = await SharedPreferences.getInstance();
    final List<String> historyJson = prefs.getStringList(_historyKey) ?? [];

    // Normalize identifier (hash or filename) for comparison
    final normalizedId = identifier.trim().toLowerCase();

    for (final jsonStr in historyJson) {
      try {
        final Map<String, dynamic> map = json.decode(jsonStr);
        final item = HistoryItem.fromJson(map);

        // Check if same file/hash and cache is still valid
        if (item.type == type &&
            item.name.trim().toLowerCase() == normalizedId &&
            item.isCacheValid) {
          return item;
        }
      } catch (e) {
        continue;
      }
    }

    return null;
  }

  // Find a cached Data Breach lookup (email/phone/username/website only).
  // Uses a SHA-256 breach_cache_key so raw personal identifiers never need to
  // be saved in plaintext SharedPreferences. Also supports legacy unmasked items.
  // Password searches are intentionally never cached.
  static Future<HistoryItem?> getCachedDataBreachResult(
    String identifier,
    String type, {
    String? cacheKey,
  }) async {
    final prefs = await SharedPreferences.getInstance();
    final List<String> historyJson = prefs.getStringList(_historyKey) ?? [];
    final normalizedIdentifier =
        (type == 'Breach Email' || type == 'Breach Website')
            ? identifier.trim().toLowerCase()
            : identifier.trim();

    for (final jsonStr in historyJson) {
      try {
        final Map<String, dynamic> map = json.decode(jsonStr);
        final item = HistoryItem.fromJson(map);

        if (item.type != type ||
            !item.isCacheValid ||
            item.fullData?['feature'] != 'data_breach') {
          continue;
        }

        final storedCacheKey = item.fullData?['breach_cache_key']?.toString();
        if (cacheKey != null &&
            cacheKey.isNotEmpty &&
            storedCacheKey != null &&
            storedCacheKey == cacheKey) {
          return item;
        }

        final storedIdentifier =
            (type == 'Breach Email' || type == 'Breach Website')
                ? item.name.trim().toLowerCase()
                : item.name.trim();

        if (storedIdentifier == normalizedIdentifier) {
          return item;
        }
      } catch (_) {
        continue;
      }
    }

    return null;
  }

  // Load all history items (auto-clean expired items)
  static Future<List<HistoryItem>> loadHistory() async {
    final prefs = await SharedPreferences.getInstance();
    List<String> historyJson = prefs.getStringList(_historyKey) ?? [];

    // Filter out expired items (7+ days)
    final validItems = <HistoryItem>[];
    final validJsonList = <String>[];

    for (final jsonStr in historyJson) {
      try {
        final Map<String, dynamic> map = json.decode(jsonStr);
        final item = HistoryItem.fromJson(map);

        if (!item.isExpired) {
          validItems.add(item);
          validJsonList.add(jsonStr);
        } else {}
      } catch (e) {
        // Skip corrupted items
        continue;
      }
    }

    // Save cleaned list back to storage
    if (validJsonList.length != historyJson.length) {
      await prefs.setStringList(_historyKey, validJsonList);
    }

    return validItems;
  }

  // Delete specific history items by IDs
  static Future<void> deleteHistoryItems(List<String> ids) async {
    final prefs = await SharedPreferences.getInstance();
    final List<String> historyJson = prefs.getStringList(_historyKey) ?? [];

    final updatedHistory = historyJson.where((jsonStr) {
      final Map<String, dynamic> map = json.decode(jsonStr);
      return !ids.contains(map['id']);
    }).toList();

    await prefs.setStringList(_historyKey, updatedHistory);
  }

  // Delete all history
  static Future<void> deleteAllHistory() async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.remove(_historyKey);
  }
}

// URL Expansion Utility - Follows redirects to get final URL
