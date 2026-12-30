part of cybersecurity_toolkit;

class DataBreachService {
  static DateTime? _lastLeakCheckRequestAt;

  static Future<void> _respectLeakCheckRateLimit() async {
    final last = _lastLeakCheckRequestAt;
    if (last != null) {
      final elapsed = DateTime.now().difference(last);
      const minimumGap = Duration(milliseconds: 1100);
      if (elapsed < minimumGap) {
        await Future.delayed(minimumGap - elapsed);
      }
    }
    _lastLeakCheckRequestAt = DateTime.now();
  }

  /// Queries LeakCheck Public API (email, phone, or username) and optionally
  /// cross-checks emails against XposedOrNot (free tier) and Hudson Rock
  /// Cavalier OSINT (infostealer check).
  static Future<Map<String, dynamic>> lookupIdentifier({
    required String rawInput,
    required BreachCheckType type,
    bool enableCrossCheck = true,
  }) async {
    final String apiQuery;
    final String normalizedForCache;
    switch (type) {
      case BreachCheckType.email:
        apiQuery = DataBreachHelpers.normalizeEmail(rawInput);
        normalizedForCache = apiQuery;
        break;
      case BreachCheckType.phone:
        apiQuery = DataBreachHelpers.normalizePhoneForQuery(rawInput);
        normalizedForCache = apiQuery;
        break;
      case BreachCheckType.username:
        apiQuery = rawInput.trim();
        normalizedForCache = apiQuery.toLowerCase();
        break;
      case BreachCheckType.password:
      case BreachCheckType.domain:
        throw const FormatException('Unsupported identifier lookup type.');
    }

    await _respectLeakCheckRateLimit();
    final uri = Uri.https('leakcheck.io', '/api/public', {'check': apiQuery});
    final response = await http.get(
      uri,
      headers: const {
        'Accept': 'application/json',
        'User-Agent': DataBreachHelpers.userAgent,
      },
    ).timeout(const Duration(seconds: 30));

    Map<String, dynamic>? data;
    if (response.body.trim().isNotEmpty) {
      try {
        final decoded = json.decode(response.body);
        if (decoded is Map) {
          data = Map<String, dynamic>.from(decoded);
        }
      } on FormatException {
        // Handled cleanly below.
      }
    }

    if (response.statusCode == 429) {
      final retrySeconds =
          DataBreachHelpers.parseRetryAfterSeconds(response.headers['retry-after']);
      throw FormatException(
        retrySeconds != null
            ? 'LeakCheck rate limit reached. Please wait $retrySeconds seconds and try again.'
            : 'LeakCheck rate limit reached. Please wait a moment and try again.',
      );
    }

    final noMatch = data != null && DataBreachHelpers.isLeakCheckNoMatch(data);
    if (!noMatch && (response.statusCode < 200 || response.statusCode >= 300)) {
      final apiMessage =
          data == null ? '' : DataBreachHelpers.leakCheckResponseMessage(data);
      throw FormatException(
        apiMessage.isNotEmpty
            ? 'LeakCheck: $apiMessage'
            : 'LeakCheck returned error ${response.statusCode}.',
      );
    }
    if (data == null) {
      throw const FormatException('LeakCheck returned an unexpected response.');
    }
    if (data['success'] == false && !noMatch) {
      final apiMessage = DataBreachHelpers.leakCheckResponseMessage(data);
      throw FormatException(
        apiMessage.isNotEmpty
            ? 'LeakCheck: $apiMessage'
            : 'LeakCheck could not process the query.',
      );
    }

    final foundRaw = data['found'];
    final leakCheckFound = noMatch
        ? 0
        : foundRaw is num
            ? foundRaw.toInt()
            : int.tryParse(foundRaw?.toString() ?? '') ?? 0;

    final fields = (data['fields'] is List)
        ? List<String>.from((data['fields'] as List).map((v) => v.toString()))
        : <String>[];
    final leakCheckSources = (data['sources'] is List)
        ? (data['sources'] as List)
            .whereType<Map>()
            .map((source) => <String, dynamic>{
                  'name': DataBreachHelpers.formatBreachName(source['name']),
                  'date': DataBreachHelpers.formatBreachDate(source['date']),
                })
            .toList()
        : <Map<String, dynamic>>[];

    final providerStatus = <Map<String, String>>[
      {
        'name': 'LeakCheck',
        'status': leakCheckFound > 0
            ? '${DataBreachHelpers.formatCount(leakCheckFound)} record${leakCheckFound == 1 ? '' : 's'}'
            : 'No match',
        'state': 'ok',
      },
    ];
    final providersUsed = <String>['LeakCheck'];
    var xposedBreaches = <String>[];
    Map<String, dynamic>? hudsonRockInfo;

    if (enableCrossCheck && type == BreachCheckType.email) {
      final futures = await Future.wait<dynamic>([
        _checkXposedOrNotEmail(apiQuery),
        _checkHudsonRockEmail(apiQuery),
      ]);

      final xon = futures[0] as Map<String, dynamic>;
      if (xon['ok'] == true) {
        xposedBreaches = List<String>.from(xon['breaches'] as List);
        providersUsed.add('XposedOrNot');
        providerStatus.add({
          'name': 'XposedOrNot',
          'status': xposedBreaches.isNotEmpty
              ? '${xposedBreaches.length} source${xposedBreaches.length == 1 ? '' : 's'}'
              : 'No match',
          'state': 'ok',
        });
      } else {
        providerStatus.add({
          'name': 'XposedOrNot',
          'status': xon['reason']?.toString() ?? 'Skipped',
          'state': 'warn',
        });
      }

      final hr = futures[1] as Map<String, dynamic>;
      if (hr['ok'] == true) {
        providersUsed.add('Hudson Rock');
        final stealerCount = hr['stealers_count'] as int? ?? 0;
        if (stealerCount > 0) {
          hudsonRockInfo = hr;
        }
        providerStatus.add({
          'name': 'Hudson Rock',
          'status': stealerCount > 0
              ? '$stealerCount infostealer log${stealerCount == 1 ? '' : 's'}'
              : 'No stealer log',
          'state': stealerCount > 0 ? 'alert' : 'ok',
        });
      } else if (hr['skipped'] != true) {
        providerStatus.add({
          'name': 'Hudson Rock',
          'status': hr['reason']?.toString() ?? 'Unavailable',
          'state': 'warn',
        });
      }
    }

    final mergedSources = DataBreachHelpers.mergeBreachSources(
      leakCheckSources: leakCheckSources,
      xposedBreaches: xposedBreaches,
    );

    final stealerInSources =
        mergedSources.any((s) => s['is_stealer'] == true);
    final stealerInHudson = hudsonRockInfo != null &&
        ((hudsonRockInfo['stealers_count'] as int? ?? 0) > 0);
    final stealerDetected = stealerInSources || stealerInHudson;

    final effectiveFound = leakCheckFound > 0
        ? leakCheckFound
        : (mergedSources.isNotEmpty || stealerDetected ? mergedSources.length : 0);

    final cacheKey = DataBreachHelpers.cacheKeyFor(normalizedForCache, type);
    final masked = DataBreachHelpers.maskIdentifier(rawInput, type);

    return <String, dynamic>{
      'feature': 'data_breach',
      'breach_cache_key': cacheKey,
      'provider': providersUsed.join(', '),
      'provider_status': providerStatus,
      'query_type': DataBreachHelpers.typeTitle(type),
      'query_display': masked,
      'found': effectiveFound,
      'leakcheck_found': leakCheckFound,
      'fields': fields,
      'sources': mergedSources,
      'stealer_detected': stealerDetected,
      'hudson_rock': hudsonRockInfo,
      'privacy_note': type == BreachCheckType.phone
          ? 'The phone number was sent to LeakCheck (no k-anonymity exists for phone lookups). History stores only a masked label and hash.'
          : 'The identifier was sent to the listed provider(s) for lookup. History stores only a masked label and SHA-256 cache key.',
    };
  }

  static Future<Map<String, dynamic>> _checkXposedOrNotEmail(String email) async {
    try {
      final encoded = Uri.encodeComponent(email);
      final response = await http.get(
        Uri.parse('https://api.xposedornot.com/v1/check-email/$encoded'),
        headers: const {
          'Accept': 'application/json',
          'User-Agent': DataBreachHelpers.userAgent,
        },
      ).timeout(const Duration(seconds: 12));

      if (response.statusCode == 404) {
        return {'ok': true, 'breaches': <String>[]};
      }
      if (response.statusCode == 429) {
        return {'ok': false, 'reason': 'Rate-limited'};
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        return {'ok': false, 'reason': 'HTTP ${response.statusCode}'};
      }

      final decoded = json.decode(response.body);
      if (decoded is! Map) {
        return {'ok': false, 'reason': 'Bad format'};
      }
      if (decoded['Error'] != null) {
        final err = decoded['Error'].toString().toLowerCase();
        if (err.contains('not found')) {
          return {'ok': true, 'breaches': <String>[]};
        }
        return {'ok': false, 'reason': 'Unavailable'};
      }

      final rawBreaches = decoded['breaches'];
      final names = <String>[];
      if (rawBreaches is List) {
        for (final item in rawBreaches) {
          if (item is List) {
            names.addAll(item.map((e) => e.toString()));
          } else if (item != null) {
            names.add(item.toString());
          }
        }
      }
      return {'ok': true, 'breaches': names};
    } catch (_) {
      return {'ok': false, 'reason': 'Timed out'};
    }
  }

  static Future<Map<String, dynamic>> _checkHudsonRockEmail(String email) async {
    if (DataBreachHelpers.isReservedEmailDomain(email)) {
      return {'ok': false, 'skipped': true, 'reason': 'Reserved domain'};
    }
    try {
      final uri = Uri.https(
        'cavalier.hudsonrock.com',
        '/api/json/v2/osint-tools/search-by-email',
        {'email': email},
      );
      final response = await http.get(
        uri,
        headers: const {
          'Accept': 'application/json',
          'User-Agent': DataBreachHelpers.userAgent,
        },
      ).timeout(const Duration(seconds: 12));

      if (response.statusCode == 429) {
        return {'ok': false, 'reason': 'Rate-limited'};
      }
      if (response.statusCode == 400) {
        return {'ok': false, 'skipped': true, 'reason': 'Unsupported domain'};
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        return {'ok': false, 'reason': 'HTTP ${response.statusCode}'};
      }

      final decoded = json.decode(response.body);
      if (decoded is! Map) {
        return {'ok': false, 'reason': 'Bad format'};
      }
      final stealers = decoded['stealers'] is List
          ? (decoded['stealers'] as List).whereType<Map>().toList()
          : <Map>[];

      final summaries = <Map<String, dynamic>>[];
      for (final s in stealers.take(5)) {
        final rawUrls = s['top_logins'] is List
            ? List<String>.from((s['top_logins'] as List).map((e) => e.toString()))
            : <String>[];
        summaries.add({
          'date_compromised': s['date_compromised']?.toString() ?? 'Unknown date',
          'operating_system': s['operating_system']?.toString() ?? 'Unknown OS',
          'computer_name': s['computer_name']?.toString() ?? '',
          'malware_path': s['malware_path']?.toString() ?? '',
          'top_logins': rawUrls.take(5).toList(),
        });
      }

      return {
        'ok': true,
        'stealers_count': stealers.length,
        'message': decoded['message']?.toString() ?? '',
        'incidents': summaries,
      };
    } catch (_) {
      return {'ok': false, 'reason': 'Timed out'};
    }
  }

  /// Checks a public website domain against HIBP's free keyless breach catalog
  /// and Hudson Rock's live infostealer domain summary.
  static Future<Map<String, dynamic>> lookupDomain(String rawDomain) async {
    final domain = DataBreachHelpers.normalizeDomain(rawDomain);
    final futures = await Future.wait<Map<String, dynamic>>([
      _fetchHibpDomainBreaches(domain),
      _fetchHudsonRockDomain(domain),
    ]);

    final hibp = futures[0];
    final hr = futures[1];
    if (hibp['ok'] != true && hr['ok'] != true) {
      throw FormatException(
        hibp['reason']?.toString() ??
            'Could not reach breach catalog services. Please try again.',
      );
    }

    final domainBreaches = hibp['ok'] == true
        ? List<Map<String, dynamic>>.from(hibp['breaches'] as List)
        : <Map<String, dynamic>>[];
    final providerStatus = <Map<String, String>>[];
    final providersUsed = <String>[];

    if (hibp['ok'] == true) {
      providersUsed.add('Have I Been Pwned');
      providerStatus.add({
        'name': 'HIBP Catalog',
        'status': domainBreaches.isNotEmpty
            ? '${domainBreaches.length} verified breach${domainBreaches.length == 1 ? '' : 'es'}'
            : 'No public breach',
        'state': domainBreaches.isNotEmpty ? 'alert' : 'ok',
      });
    } else {
      providerStatus.add({
        'name': 'HIBP Catalog',
        'status': hibp['reason']?.toString() ?? 'Unavailable',
        'state': 'warn',
      });
    }

    Map<String, dynamic>? hudsonInfo;
    if (hr['ok'] == true) {
      providersUsed.add('Hudson Rock');
      hudsonInfo = hr;
      final totalUsers = hr['users'] as int? ?? 0;
      providerStatus.add({
        'name': 'Hudson Rock',
        'status': totalUsers > 0
            ? '${DataBreachHelpers.formatCount(totalUsers)} stealer logs'
            : 'No stealer logs',
        'state': totalUsers > 0 ? 'warn' : 'ok',
      });
    } else {
      providerStatus.add({
        'name': 'Hudson Rock',
        'status': hr['reason']?.toString() ?? 'Unavailable',
        'state': 'warn',
      });
    }

    final hasStealerBreach =
        domainBreaches.any((b) => b['is_stealer'] == true);
    final allFields = <String>[];
    final sources = <Map<String, dynamic>>[];
    for (final b in domainBreaches) {
      sources.add({
        'name': b['title'] ?? b['name'] ?? domain,
        'date': b['breach_date'] ?? 'Unknown date',
        'origin': 'HIBP',
        'is_stealer': b['is_stealer'] == true,
      });
      if (b['data_classes'] is List) {
        allFields.addAll((b['data_classes'] as List).map((e) => e.toString()));
      }
    }

    final cacheKey = DataBreachHelpers.cacheKeyFor(domain, BreachCheckType.domain);
    return <String, dynamic>{
      'feature': 'data_breach',
      'breach_cache_key': cacheKey,
      'provider': providersUsed.join(', '),
      'provider_status': providerStatus,
      'query_type': 'Website',
      'query_display': domain,
      'found': domainBreaches.length,
      'fields': allFields,
      'sources': DataBreachHelpers.sortBreachSources(sources),
      'domain_breaches': domainBreaches,
      'stealer_detected': hasStealerBreach,
      'hudson_rock': hudsonInfo,
      'privacy_note':
          'Only the public website domain was queried. No personal account information was sent.',
    };
  }

  static Future<Map<String, dynamic>> _fetchHibpDomainBreaches(String domain) async {
    try {
      final uri = Uri.https(
        'haveibeenpwned.com',
        '/api/v3/breaches',
        {'domain': domain},
      );
      final response = await http.get(
        uri,
        headers: const {
          'Accept': 'application/json',
          'User-Agent': DataBreachHelpers.userAgent,
        },
      ).timeout(const Duration(seconds: 15));

      if (response.statusCode == 404) {
        return {'ok': true, 'breaches': <Map<String, dynamic>>[]};
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        return {'ok': false, 'reason': 'HTTP ${response.statusCode}'};
      }

      final decoded = json.decode(response.body);
      if (decoded is! List) {
        return {'ok': false, 'reason': 'Unexpected response'};
      }

      final breaches = <Map<String, dynamic>>[];
      for (final item in decoded.whereType<Map>()) {
        final rawDesc = item['Description']?.toString() ?? '';
        breaches.add({
          'name': item['Name']?.toString() ?? domain,
          'title': item['Title']?.toString() ?? item['Name']?.toString() ?? domain,
          'domain': item['Domain']?.toString() ?? domain,
          'breach_date': DataBreachHelpers.formatBreachDate(item['BreachDate']),
          'pwn_count': item['PwnCount'] is num ? (item['PwnCount'] as num).toInt() : 0,
          'description': DataBreachHelpers.stripHtmlTags(rawDesc),
          'data_classes': item['DataClasses'] is List
              ? List<String>.from((item['DataClasses'] as List).map((e) => e.toString()))
              : <String>[],
          'is_verified': item['IsVerified'] == true,
          'is_stealer': item['IsStealerLog'] == true,
        });
      }
      return {'ok': true, 'breaches': breaches};
    } catch (_) {
      return {'ok': false, 'reason': 'Timed out'};
    }
  }

  static Future<Map<String, dynamic>> _fetchHudsonRockDomain(String domain) async {
    try {
      final uri = Uri.https(
        'cavalier.hudsonrock.com',
        '/api/json/v2/osint-tools/search-by-domain',
        {'domain': domain},
      );
      final response = await http.get(
        uri,
        headers: const {
          'Accept': 'application/json',
          'User-Agent': DataBreachHelpers.userAgent,
        },
      ).timeout(const Duration(seconds: 15));

      if (response.statusCode == 429) {
        return {'ok': false, 'reason': 'Rate-limited'};
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        return {'ok': false, 'reason': 'HTTP ${response.statusCode}'};
      }

      final decoded = json.decode(response.body);
      if (decoded is! Map) {
        return {'ok': false, 'reason': 'Unexpected response'};
      }

      final stealerFamilies = <Map<String, dynamic>>[];
      if (decoded['stealerFamilies'] is Map) {
        final entries = (decoded['stealerFamilies'] as Map)
            .entries
            .where((e) => e.key.toString().toLowerCase() != 'total' && e.value is num)
            .toList()
          ..sort((a, b) => (b.value as num).compareTo(a.value as num));
        for (final entry in entries.take(5)) {
          stealerFamilies.add({
            'name': entry.key.toString(),
            'count': (entry.value as num).toInt(),
          });
        }
      }

      return {
        'ok': true,
        'total': decoded['total'] is num ? (decoded['total'] as num).toInt() : 0,
        'employees': decoded['employees'] is num ? (decoded['employees'] as num).toInt() : 0,
        'users': decoded['users'] is num ? (decoded['users'] as num).toInt() : 0,
        'last_user_compromised':
            DataBreachHelpers.formatBreachDate(decoded['last_user_compromised']),
        'last_employee_compromised':
            DataBreachHelpers.formatBreachDate(decoded['last_employee_compromised']),
        'stealer_families': stealerFamilies,
      };
    } catch (_) {
      return {'ok': false, 'reason': 'Timed out'};
    }
  }

  /// HIBP k-anonymity password check + local on-device strength check.
  static Future<Map<String, dynamic>> checkPasswordHibp(String password) async {
    final fullHash =
        sha1.convert(utf8.encode(password)).toString().toUpperCase();
    final prefix = fullHash.substring(0, 5);
    final suffix = fullHash.substring(5);

    final response = await http.get(
      Uri.parse('https://api.pwnedpasswords.com/range/$prefix'),
      headers: const {
        'Add-Padding': 'true',
        'User-Agent': DataBreachHelpers.userAgent,
      },
    ).timeout(const Duration(seconds: 30));

    if (response.statusCode != 200) {
      throw FormatException(
        'Have I Been Pwned returned error ${response.statusCode}.',
      );
    }

    int occurrenceCount = 0;
    for (final line in const LineSplitter().convert(response.body)) {
      final separator = line.indexOf(':');
      if (separator <= 0) continue;
      final returnedSuffix = line.substring(0, separator).trim().toUpperCase();
      if (returnedSuffix == suffix) {
        occurrenceCount =
            int.tryParse(line.substring(separator + 1).trim()) ?? 0;
        break;
      }
    }

    final strength = DataBreachHelpers.evaluateLocalPasswordStrength(password);
    return <String, dynamic>{
      'feature': 'data_breach',
      'provider': 'Have I Been Pwned',
      'provider_status': const [
        {'name': 'HIBP Passwords', 'status': 'k-anonymity checked', 'state': 'ok'},
      ],
      'query_type': 'Password',
      'query_display': 'Password (not stored)',
      'found': occurrenceCount > 0 ? 1 : 0,
      'occurrence_count': occurrenceCount,
      'exposure_tier': DataBreachHelpers.passwordExposureTier(occurrenceCount),
      'password_strength': strength,
      'fields': const <String>['password'],
      'sources': const <Map<String, dynamic>>[],
      'stealer_detected': false,
      'k_anonymity': true,
      'privacy_note':
          'The password stayed on this device. Only the first five characters of its SHA-1 hash were sent.',
    };
  }
}
