part of cybersecurity_toolkit;

bool _virusTotalHasUsableAnalysis(Map<String, dynamic>? data) {
  if (data == null) return false;
  try {
    final dynamic rawData = data['data'];
    if (rawData is! Map) return false;
    final dynamic rawAttributes = rawData['attributes'];
    if (rawAttributes is! Map) return false;
    final dynamic rawStats = rawAttributes['last_analysis_stats'];
    if (rawStats is! Map) return false;

    int count = 0;
    for (final key in const <String>[
      'malicious',
      'suspicious',
      'undetected',
      'harmless',
    ]) {
      final value = rawStats[key];
      if (value is num) count += value.toInt();
    }
    return count > 0;
  } catch (_) {
    return false;
  }
}

