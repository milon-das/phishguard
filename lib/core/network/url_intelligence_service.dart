part of cybersecurity_toolkit;

/// Multi-source, low-noise URL threat intelligence engine.
///
/// Architecture (privacy-first, deterministic evidence aggregation):
///
/// - **Tier 0 (Instant, Local, Zero Keys)**:
///   SSRF/private-host guard, sensitive token-link warning, and real
///   structural red flags (raw IP host, `@` credential trick, punycode `xn--`,
///   HTTP without TLS, direct executable/APK download path).
///
/// - **Tier 1 (Parallel Quick Reputation & Infrastructure)**:
///   1. **VirusTotal** (90+ vendors, user's own API key)
///   2. **Google Safe Browsing v4** (phishing/social engineering/malware, optional key)
///   3. **URLhaus by abuse.ch** (malware distribution URLs, optional Auth-Key)
///   4. **RDAP Domain Age** (ICANN's free replacement for WHOIS — NO API key needed)
///
/// - **Tier 2 (Explicit Opt-In Deep Browser Scan)**:
///   **urlscan.io** (unlisted visibility by default, optional key, NEVER auto-sent
///   for sensitive/token-bearing links).
class UrlIntelligenceService {
  const UrlIntelligenceService._();

  static const Set<String> _sensitiveQueryKeys = {
    'token',
    'access_token',
    'refresh_token',
    'id_token',
    'code',
    'auth',
    'apikey',
    'api_key',
    'key',
    'sig',
    'signature',
    'x-amz-signature',
    'password',
    'passwd',
    'pwd',
    'secret',
    'session',
    'sessionid',
    'reset',
    'invite',
    'otp',
    'magic',
  };

  static const List<String> _directDownloadExts = [
    '.apk',
    '.xapk',
    '.exe',
    '.msi',
    '.bat',
    '.cmd',
    '.scr',
    '.ps1',
    '.vbs',
    '.jar',
  ];

  // ---------------------------------------------------------------------------
  // Tier 0: Privacy / SSRF Guard & Real Structural Checks (weak context only)
  // ---------------------------------------------------------------------------

  static Map<String, dynamic> inspectLocally(String rawUrl) {
    final uri = Uri.tryParse(rawUrl.trim());
    final warnings = <Map<String, String>>[];
    bool isPrivateOrLocal = false;
    bool isSensitive = false;
    bool hasAtTrick = false;
    bool isRawIp = false;
    bool isDirectDownload = false;
    bool isPunycode = false;
    bool isHttpOnly = false;
    String host = '';

    if (uri == null || !uri.hasScheme || uri.host.isEmpty) {
      return {
        'valid': false,
        'host': '',
        'registrable_domain': '',
        'is_private': false,
        'is_sensitive': false,
        'warnings': [
          {
            'name': 'Invalid URL',
            'severity': 'high',
            'detail': 'This address could not be parsed as a valid web link.',
          }
        ],
        'has_at_trick': false,
        'is_raw_ip': false,
        'is_direct_download': false,
      };
    }

    host = uri.host.toLowerCase();
    final scheme = uri.scheme.toLowerCase();

    if (scheme == 'http') {
      isHttpOnly = true;
      warnings.add({
        'name': 'Unencrypted Connection (HTTP)',
        'severity': 'low',
        'detail':
            'This link uses HTTP instead of HTTPS. Anyone on the same network could read or alter traffic.',
      });
    }

    // Raw IP / private host guard (SSRF protection)
    if (host == 'localhost' ||
        host.endsWith('.local') ||
        host == '::1' ||
        host == '[::1]') {
      isPrivateOrLocal = true;
    } else if (_isIpv4(host)) {
      isRawIp = true;
      isPrivateOrLocal = _isPrivateIpv4(host);
      if (!isPrivateOrLocal) {
        warnings.add({
          'name': 'IP Address Instead of Domain',
          'severity': 'medium',
          'detail':
              'Legitimate websites rarely ask users to visit a bare IP address ($host).',
        });
      }
    }

    if (isPrivateOrLocal) {
      warnings.add({
        'name': 'Private / Local Network Address',
        'severity': 'info',
        'detail':
            'This points to a local device or private network, so it was NOT sent to external scanners.',
      });
    }

    // Credential spoofing `@` trick: https://bank.com@evil.example/
    if (uri.userInfo.isNotEmpty || rawUrl.contains('@') && uri.authority.contains('@')) {
      hasAtTrick = true;
      warnings.add({
        'name': 'Hidden Redirect (@ Symbol)',
        'severity': 'high',
        'detail':
            'The link contains "@" which can hide the real destination ($host) behind a fake brand name.',
      });
    }

    // Punycode / IDN lookalike domain check
    if (host.split('.').any((label) => label.startsWith('xn--'))) {
      isPunycode = true;
      warnings.add({
        'name': 'Lookalike Characters (Punycode)',
        'severity': 'medium',
        'detail':
            'This domain uses internationalized encoding (xn--), sometimes used to mimic trusted brands.',
      });
    }

    // Direct executable/APK download path
    final lowerPath = uri.path.toLowerCase();
    for (final ext in _directDownloadExts) {
      if (lowerPath.endsWith(ext)) {
        isDirectDownload = true;
        warnings.add({
          'name': 'Direct App / File Download ($ext)',
          'severity': 'medium',
          'detail':
              'Opening this link may download a program file directly. Scan downloaded files before opening.',
        });
        break;
      }
    }

    // Privacy check: query keys or path words that indicate private tokens/links
    for (final key in uri.queryParameters.keys) {
      if (_sensitiveQueryKeys.contains(key.toLowerCase())) {
        isSensitive = true;
        break;
      }
    }
    if (!isSensitive &&
        (lowerPath.contains('password-reset') ||
            lowerPath.contains('reset-password') ||
            lowerPath.contains('/invite/') ||
            lowerPath.contains('/verify-email'))) {
      isSensitive = true;
    }
    if (isSensitive) {
      warnings.add({
        'name': 'Possible Private / Token Link',
        'severity': 'info',
        'detail':
            'This URL looks like a login, reset, or invite link. Avoid submitting it to public browser scanners.',
      });
    }

    return {
      'valid': true,
      'host': host,
      'registrable_domain': _registrableDomain(host),
      'is_private': isPrivateOrLocal,
      'is_sensitive': isSensitive,
      'has_at_trick': hasAtTrick,
      'is_raw_ip': isRawIp,
      'is_punycode': isPunycode,
      'is_http_only': isHttpOnly,
      'is_direct_download': isDirectDownload,
      'warnings': warnings,
    };
  }

  static bool _isIpv4(String host) {
    final parts = host.split('.');
    if (parts.length != 4) return false;
    for (final p in parts) {
      final n = int.tryParse(p);
      if (n == null || n < 0 || n > 255) return false;
    }
    return true;
  }

  static bool _isPrivateIpv4(String host) {
    final parts = host.split('.').map(int.parse).toList();
    if (parts[0] == 10 || parts[0] == 127 || parts[0] == 0) return true;
    if (parts[0] == 192 && parts[1] == 168) return true;
    if (parts[0] == 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] == 169 && parts[1] == 254) return true;
    return false;
  }

  static String _registrableDomain(String host) {
    if (host.isEmpty || _isIpv4(host) || host.contains(':')) return host;
    final labels = host.split('.').where((l) => l.isNotEmpty).toList();
    if (labels.length <= 2) return host;
    const secondLevel = {'co', 'com', 'org', 'net', 'gov', 'edu', 'ac'};
    if (labels.length >= 3 &&
        labels.last.length == 2 &&
        secondLevel.contains(labels[labels.length - 2])) {
      return labels.sublist(labels.length - 3).join('.');
    }
    return labels.sublist(labels.length - 2).join('.');
  }

  // ---------------------------------------------------------------------------
  // Tier 1 Providers: GSB, URLhaus, RDAP (free, no key!)
  // ---------------------------------------------------------------------------

  static Future<Map<String, dynamic>> _checkGoogleSafeBrowsing(
    String url,
    String? apiKey,
  ) async {
    final key = apiKey?.trim() ?? '';
    if (key.isEmpty) {
      return {
        'provider': 'Google Safe Browsing',
        'status': 'not_configured',
        'verdict': 'skipped',
        'detail': 'Optional — add a free key in Settings.',
      };
    }

    try {
      final resp = await http
          .post(
            Uri.parse(
              'https://safebrowsing.googleapis.com/v4/threatMatches:find?key=$key',
            ),
            headers: {'Content-Type': 'application/json'},
            body: json.encode({
              'client': {
                'clientId': 'cybersecurity-toolkit-android',
                'clientVersion': '2.1.0',
              },
              'threatInfo': {
                'threatTypes': [
                  'MALWARE',
                  'SOCIAL_ENGINEERING',
                  'UNWANTED_SOFTWARE',
                  'POTENTIALLY_HARMFUL_APPLICATION',
                ],
                'platformTypes': ['ANY_PLATFORM'],
                'threatEntryTypes': ['URL'],
                'threatEntries': [
                  {'url': url}
                ],
              },
            }),
          )
          .timeout(const Duration(seconds: 12));

      if (resp.statusCode != 200) {
        return {
          'provider': 'Google Safe Browsing',
          'status': 'error',
          'verdict': 'unknown',
          'detail': 'HTTP ${resp.statusCode} — check API key or quota.',
        };
      }

      final decoded = json.decode(resp.body);
      final matches = decoded is Map ? (decoded['matches'] as List?) : null;
      if (matches != null && matches.isNotEmpty) {
        final types = matches
            .whereType<Map>()
            .map((m) => m['threatType']?.toString() ?? 'THREAT')
            .toSet()
            .join(', ');
        return {
          'provider': 'Google Safe Browsing',
          'status': 'ok',
          'verdict': 'malicious',
          'detail': 'Flagged for: $types',
          'threat_types': types,
        };
      }
      return {
        'provider': 'Google Safe Browsing',
        'status': 'ok',
        'verdict': 'clean',
        'detail': 'No match in Google Safe Browsing lists.',
      };
    } catch (e) {
      return {
        'provider': 'Google Safe Browsing',
        'status': 'error',
        'verdict': 'unknown',
        'detail': 'Temporarily unavailable.',
      };
    }
  }

  static Future<Map<String, dynamic>> _checkUrlhaus(
    String url,
    String? authKey,
  ) async {
    final key = authKey?.trim() ?? '';
    if (key.isEmpty) {
      return {
        'provider': 'URLhaus (abuse.ch)',
        'status': 'not_configured',
        'verdict': 'skipped',
        'detail': 'Optional — add a free Auth-Key in Settings.',
      };
    }

    try {
      final resp = await http
          .post(
            Uri.parse('https://urlhaus-api.abuse.ch/v1/url/'),
            headers: {
              'Auth-Key': key,
              'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: {'url': url},
          )
          .timeout(const Duration(seconds: 12));

      if (resp.statusCode != 200) {
        return {
          'provider': 'URLhaus (abuse.ch)',
          'status': 'error',
          'verdict': 'unknown',
          'detail': 'HTTP ${resp.statusCode} — check Auth-Key.',
        };
      }

      final decoded = json.decode(resp.body);
      if (decoded is! Map) {
        return {
          'provider': 'URLhaus (abuse.ch)',
          'status': 'error',
          'verdict': 'unknown',
          'detail': 'Unreadable response.',
        };
      }

      final queryStatus = decoded['query_status']?.toString() ?? '';
      if (queryStatus == 'ok') {
        final threat = decoded['threat']?.toString() ?? 'malware_download';
        final urlStatus = decoded['url_status']?.toString() ?? 'listed';
        final tags = (decoded['tags'] as List?)?.join(', ') ?? '';
        return {
          'provider': 'URLhaus (abuse.ch)',
          'status': 'ok',
          'verdict': 'malicious',
          'detail':
              'Listed as $threat ($urlStatus)${tags.isNotEmpty ? ' • $tags' : ''}',
        };
      }
      return {
        'provider': 'URLhaus (abuse.ch)',
        'status': 'ok',
        'verdict': 'clean',
        'detail': 'Not listed in URLhaus malware URL database.',
      };
    } catch (_) {
      return {
        'provider': 'URLhaus (abuse.ch)',
        'status': 'error',
        'verdict': 'unknown',
        'detail': 'Temporarily unavailable.',
      };
    }
  }

  /// Free ICANN RDAP lookup (zero API key required) to check domain age.
  /// Newly registered domains (< 30 days) are weak contextual caution evidence.
  static Future<Map<String, dynamic>> _checkRdapDomainAge(
    String registrableDomain,
  ) async {
    if (registrableDomain.isEmpty ||
        _isIpv4(registrableDomain) ||
        registrableDomain.contains(':')) {
      return {
        'provider': 'Domain Age (RDAP)',
        'status': 'skipped',
        'verdict': 'info',
        'detail': 'Not applicable for IP addresses.',
      };
    }

    try {
      final resp = await http
          .get(
            Uri.parse('https://rdap.org/domain/$registrableDomain'),
            headers: {'Accept': 'application/rdap+json, application/json'},
          )
          .timeout(const Duration(seconds: 8));

      if (resp.statusCode != 200) {
        return {
          'provider': 'Domain Age (RDAP)',
          'status': 'unavailable',
          'verdict': 'info',
          'detail': 'Registration date unavailable (HTTP ${resp.statusCode}).',
        };
      }

      final decoded = json.decode(resp.body);
      if (decoded is! Map) {
        return {
          'provider': 'Domain Age (RDAP)',
          'status': 'unavailable',
          'verdict': 'info',
          'detail': 'Could not read domain registration record.',
        };
      }

      DateTime? registeredAt;
      final events = decoded['events'];
      if (events is List) {
        for (final ev in events) {
          if (ev is Map &&
              ev['eventAction']?.toString().toLowerCase() == 'registration') {
            registeredAt = DateTime.tryParse(ev['eventDate']?.toString() ?? '');
            break;
          }
        }
      }

      if (registeredAt == null) {
        return {
          'provider': 'Domain Age (RDAP)',
          'status': 'ok',
          'verdict': 'info',
          'detail': 'Domain found, registration date not published.',
        };
      }

      final ageDays = DateTime.now().toUtc().difference(registeredAt.toUtc()).inDays;
      String ageLabel;
      if (ageDays < 1) {
        ageLabel = 'today';
      } else if (ageDays < 30) {
        ageLabel = '$ageDays days old';
      } else if (ageDays < 365) {
        ageLabel = '${(ageDays / 30).floor()} months old';
      } else {
        final years = (ageDays / 365).floor();
        ageLabel = '$years ${years == 1 ? 'year' : 'years'} old';
      }

      return {
        'provider': 'Domain Age (RDAP)',
        'status': 'ok',
        'verdict': ageDays < 30 ? 'caution' : 'info',
        'age_days': ageDays,
        'registered_at': registeredAt.toIso8601String(),
        'detail': ageDays < 30
            ? 'Newly registered domain ($ageLabel) — verify the sender carefully.'
            : 'Registered $ageLabel (${registeredAt.year}).',
      };
    } catch (_) {
      return {
        'provider': 'Domain Age (RDAP)',
        'status': 'unavailable',
        'verdict': 'info',
        'detail': 'RDAP lookup timed out.',
      };
    }
  }

  // ---------------------------------------------------------------------------
  // Tier 2: Explicit Opt-In Deep Browser Scan via urlscan.io (unlisted!)
  // ---------------------------------------------------------------------------

  static Future<Map<String, dynamic>> runDeepUrlScan({
    required String url,
    required String apiKey,
    void Function(String message)? onProgress,
  }) async {
    final key = apiKey.trim();
    if (key.isEmpty) {
      throw const FormatException(
        'Add a free urlscan.io API key in Settings to run deep browser scans.',
      );
    }

    onProgress?.call('Submitting to urlscan.io (unlisted scan)...');
    final submitResp = await http
        .post(
          Uri.parse('https://urlscan.io/api/v1/scan/'),
          headers: {
            'API-Key': key,
            'Content-Type': 'application/json',
          },
          body: json.encode({
            'url': url,
            'visibility': 'unlisted',
          }),
        )
        .timeout(const Duration(seconds: 20));

    if (submitResp.statusCode != 200) {
      String msg = 'HTTP ${submitResp.statusCode}';
      try {
        final d = json.decode(submitResp.body);
        if (d is Map && d['message'] != null) msg = d['message'].toString();
      } catch (_) {}
      throw Exception('urlscan.io rejected scan: $msg');
    }

    final submitJson = json.decode(submitResp.body);
    final uuid = (submitJson is Map ? submitJson['uuid'] : null)?.toString();
    final resultPage =
        (submitJson is Map ? submitJson['result'] : null)?.toString();
    if (uuid == null || uuid.isEmpty) {
      throw const FormatException('urlscan.io did not return a scan ID.');
    }

    // urlscan recommends waiting ~15–30s before polling results.
    for (int attempt = 1; attempt <= 10; attempt++) {
      onProgress?.call(
        attempt == 1
            ? 'Remote browser opening site...'
            : 'Waiting for browser report... (${attempt * 5}s)',
      );
      await Future.delayed(Duration(seconds: attempt == 1 ? 12 : 5));

      final pollResp = await http
          .get(Uri.parse('https://urlscan.io/api/v1/result/$uuid/'))
          .timeout(const Duration(seconds: 20));

      if (pollResp.statusCode == 404) continue; // still running
      if (pollResp.statusCode != 200) continue;

      final data = json.decode(pollResp.body);
      if (data is! Map) continue;

      final verdicts = data['verdicts'] is Map ? data['verdicts'] as Map : const {};
      final overall =
          verdicts['overall'] is Map ? verdicts['overall'] as Map : const {};
      final page = data['page'] is Map ? data['page'] as Map : const {};
      final lists = data['lists'] is Map ? data['lists'] as Map : const {};
      final task = data['task'] is Map ? data['task'] as Map : const {};

      final bool isMalicious = overall['malicious'] == true;
      final int score = (overall['score'] as num?)?.toInt() ?? 0;
      final brands = (overall['brands'] as List?)?.map((e) => e.toString()).toList() ?? [];
      final domains = (lists['domains'] as List?) ?? const [];

      return {
        'provider': 'urlscan.io',
        'status': 'ok',
        'verdict': isMalicious ? 'malicious' : (score >= 40 ? 'suspicious' : 'clean'),
        'score': score,
        'malicious': isMalicious,
        'brands': brands,
        'final_url': page['url']?.toString() ?? url,
        'final_domain': page['domain']?.toString() ?? '',
        'ip': page['ip']?.toString() ?? '',
        'country': page['country']?.toString() ?? '',
        'asn_name': page['asnname']?.toString() ?? '',
        'tls_issuer': page['tlsIssuer']?.toString() ?? '',
        'external_domains_count': domains.length,
        'screenshot_url': task['screenshotURL']?.toString() ?? '',
        'report_url': resultPage ?? task['reportURL']?.toString() ?? '',
        'detail': isMalicious
            ? 'Remote browser flagged this page as malicious (score $score).'
            : (score >= 40
                ? 'Remote browser found suspicious behavior (score $score).'
                : 'Remote browser loaded the page with no malicious verdict (score $score).'),
      };
    }

    return {
      'provider': 'urlscan.io',
      'status': 'pending',
      'verdict': 'unknown',
      'report_url': resultPage ?? 'https://urlscan.io/result/$uuid/',
      'detail':
          'Browser scan is still running. Open the report link in a minute to view it.',
    };
  }

  // ---------------------------------------------------------------------------
  // Parallel Quick Scan + Deterministic Verdict Aggregator
  // ---------------------------------------------------------------------------

  static Future<Map<String, dynamic>> analyze({
    required String url,
    required String? virusTotalApiKey,
    String? safeBrowsingApiKey,
    String? urlhausAuthKey,
    void Function(String message)? onProgress,
  }) async {
    onProgress?.call('Inspecting link structure & privacy...');
    final local = inspectLocally(url);

    // SSRF / Privacy protection: never send private/local addresses to third-party APIs
    if (local['is_private'] == true) {
      return {
        'url': url,
        'verdict': 'Unverified',
        'confidence': 0.0,
        'vt_result': null,
        'vt_status': 'private_address',
        'vt_message': 'Local/private address was not sent to external scanners.',
        'method_used': 'Local Privacy Guard',
        'local_checks': local,
        'sources': const [],
        'recommended_actions': const [
          'Only open local network links if you recognize the device.',
          'External threat databases cannot inspect private addresses.',
        ],
        'details':
            'This link points to a local or private network address, so it was kept on your device and not sent to VirusTotal or other online scanners.',
      };
    }

    onProgress?.call('Checking threat intelligence sources...');

    // Fire Tier 1 reputation + free RDAP checks in parallel (fast: ~1–3s)
    final vtFuture = (virusTotalApiKey != null && virusTotalApiKey.trim().isNotEmpty)
        ? VirusTotalUrlClient.checkUrl(
            url: url,
            apiKey: virusTotalApiKey.trim(),
            onProgress: onProgress,
          )
        : Future.value(
            const VirusTotalUrlOutcome(
              status: VirusTotalUrlStatus.missingApiKey,
              message: 'Optional — add a VirusTotal API key in Settings.',
            ),
          );

    final gsbFuture = _checkGoogleSafeBrowsing(url, safeBrowsingApiKey);
    final uhFuture = _checkUrlhaus(url, urlhausAuthKey);
    final rdapFuture = _checkRdapDomainAge(
      local['registrable_domain']?.toString() ?? '',
    );

    final results = await Future.wait<dynamic>([
      vtFuture,
      gsbFuture,
      uhFuture,
      rdapFuture,
    ]);

    final vtOutcome = results[0] as VirusTotalUrlOutcome;
    final gsb = results[1] as Map<String, dynamic>;
    final uh = results[2] as Map<String, dynamic>;
    final rdap = results[3] as Map<String, dynamic>;

    // Build normalized Detection Sources list (low-noise, distinct roles)
    final sources = <Map<String, dynamic>>[];

    // 1. VirusTotal
    int vtMal = 0;
    int vtSusp = 0;
    int vtTotal = 0;
    bool vtClean = false;
    if (vtOutcome.isSuccess) {
      final vr = vtOutcome.result!;
      vtMal = (vr['malicious'] as int?) ?? 0;
      vtSusp = (vr['suspicious'] as int?) ?? 0;
      vtTotal = (vr['total'] as int?) ?? 0;
      final flagged = vtMal + vtSusp;
      vtClean = vtTotal > 0 && flagged == 0;
      sources.add({
        'provider': 'VirusTotal',
        'status': 'ok',
        'verdict': flagged >= 2
            ? 'malicious'
            : (flagged == 1 ? 'suspicious' : 'clean'),
        'detail': flagged > 0
            ? '$flagged/$vtTotal security vendors flagged this URL.'
            : '0/$vtTotal security vendors flagged this URL.',
      });
    } else {
      sources.add({
        'provider': 'VirusTotal',
        'status': vtOutcome.status == VirusTotalUrlStatus.missingApiKey
            ? 'not_configured'
            : 'error',
        'verdict': vtOutcome.status == VirusTotalUrlStatus.missingApiKey
            ? 'skipped'
            : 'unknown',
        'detail': vtOutcome.message,
      });
    }

    // 2. Google Safe Browsing, 3. URLhaus, 4. RDAP
    sources.add(gsb);
    sources.add(uh);
    sources.add(rdap);

    // Deterministic Evidence Aggregation (strong vs weak signals!)
    final bool gsbMalicious = gsb['verdict'] == 'malicious';
    final bool uhMalicious = uh['verdict'] == 'malicious';
    final bool vtStrong = vtOutcome.isSuccess && (vtMal + vtSusp) >= 2;
    final bool vtWeak = vtOutcome.isSuccess && (vtMal + vtSusp) == 1;
    final bool hasCleanReputation =
        vtClean || gsb['verdict'] == 'clean' || uh['verdict'] == 'clean';

    final bool hasAtTrick = local['has_at_trick'] == true;
    final bool isRawIp = local['is_raw_ip'] == true;
    final bool isDirectDownload = local['is_direct_download'] == true;
    final int? ageDays = rdap['age_days'] as int?;
    final bool isVeryNewDomain = ageDays != null && ageDays < 14;

    String verdict;
    String details;
    List<String> actions;
    final activeEngines = sources
        .where((s) => s['status'] == 'ok' && s['verdict'] != 'info' && s['verdict'] != 'caution')
        .map((s) => s['provider'].toString())
        .toList();

    if (gsbMalicious || uhMalicious || vtStrong) {
      verdict = 'Malicious';
      final hitters = <String>[];
      if (gsbMalicious) hitters.add('Google Safe Browsing');
      if (uhMalicious) hitters.add('URLhaus');
      if (vtStrong) hitters.add('VirusTotal (${vtMal + vtSusp}/$vtTotal)');
      details = 'Flagged as dangerous by: ${hitters.join(', ')}.';
      actions = const [
        'Do not open this website.',
        'Do not enter passwords, OTP codes, or banking details.',
        'Do not download any file from this link.',
      ];
    } else if (vtWeak || hasAtTrick || (isRawIp && isDirectDownload) || (isVeryNewDomain && isDirectDownload)) {
      verdict = 'Suspicious';
      final reasons = <String>[];
      if (vtWeak) reasons.add('1 VirusTotal vendor flagged it');
      if (hasAtTrick) reasons.add('hidden "@" redirect trick');
      if (isRawIp && isDirectDownload) reasons.add('direct download from raw IP address');
      if (isVeryNewDomain && isDirectDownload) reasons.add('brand-new domain ($ageDays days old) serving a direct download');
      details = 'Suspicious signs found: ${reasons.join('; ')}.';
      actions = const [
        'Verify with the sender using a separate channel before opening.',
        'Do not enter sensitive information unless you are sure it is official.',
        'Use Deep Browser Scan (urlscan.io) if you want to inspect the page safely.',
      ];
    } else if (hasCleanReputation) {
      verdict = 'Safe';
      details =
          'No threats found by ${activeEngines.join(', ')}. '
          'Remember: a clean lookup is helpful, not a 100% guarantee.';
      actions = const [
        'Double-check the domain spelling before signing in anywhere.',
        'Stay cautious if the page unexpectedly asks for passwords or payments.',
      ];
    } else {
      verdict = 'Unverified';
      details =
          'No threat reputation service returned a result. Configure VirusTotal (and optionally Google Safe Browsing or URLhaus) in Settings for verified URL checks.';
      actions = const [
        'Do not trust this link just because no warning appeared.',
        'Add a free VirusTotal API key in Settings to enable reputation checks.',
      ];
    }

    return {
      'url': url,
      'verdict': verdict,
      'confidence': hasCleanReputation || gsbMalicious || uhMalicious || vtStrong
          ? 1.0
          : 0.0,
      'vt_result': vtOutcome.isSuccess ? vtOutcome.result : null,
      'vt_status': vtOutcome.code,
      'vt_message': vtOutcome.message,
      'method_used': activeEngines.isNotEmpty
          ? activeEngines.join(' + ')
          : 'Local Checks Only',
      'gsb_used': gsb['status'] == 'ok',
      'local_checks': local,
      'sources': sources,
      'recommended_actions': actions,
      'details': details,
    };
  }
}
