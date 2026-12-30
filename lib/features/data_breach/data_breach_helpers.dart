part of cybersecurity_toolkit;

enum BreachCheckType { email, password, phone, username, domain }

enum BreachRiskLevel { critical, medium, low }

class DataBreachHelpers {
  static const String userAgent = 'CybersecurityToolkit-Mobile/2.1';

  static String historyTypeFor(BreachCheckType type) {
    switch (type) {
      case BreachCheckType.email:
        return 'Breach Email';
      case BreachCheckType.password:
        return 'Breach Password';
      case BreachCheckType.phone:
        return 'Breach Phone';
      case BreachCheckType.username:
        return 'Breach Username';
      case BreachCheckType.domain:
        return 'Breach Website';
    }
  }

  static String typeTitle(BreachCheckType type) {
    switch (type) {
      case BreachCheckType.email:
        return 'Email';
      case BreachCheckType.password:
        return 'Password';
      case BreachCheckType.phone:
        return 'Phone';
      case BreachCheckType.username:
        return 'Username';
      case BreachCheckType.domain:
        return 'Website';
    }
  }

  static String normalizeEmail(String value) => value.trim().toLowerCase();

  /// Returns digits-only E.164 representation suitable for LeakCheck lookup.
  static String normalizePhoneForQuery(String value) {
    var cleaned = value.trim().replaceAll(RegExp(r'[\s\-\(\)\.]'), '');
    if (cleaned.startsWith('00')) {
      cleaned = cleaned.substring(2);
    }
    if (cleaned.startsWith('+')) {
      cleaned = cleaned.substring(1);
    }
    return cleaned.replaceAll(RegExp(r'\D'), '');
  }

  static String normalizeDomain(String value) {
    var cleaned = value.trim().toLowerCase();
    if (cleaned.startsWith('https://')) {
      cleaned = cleaned.substring('https://'.length);
    } else if (cleaned.startsWith('http://')) {
      cleaned = cleaned.substring('http://'.length);
    }
    final slash = cleaned.indexOf('/');
    if (slash >= 0) cleaned = cleaned.substring(0, slash);
    final query = cleaned.indexOf('?');
    if (query >= 0) cleaned = cleaned.substring(0, query);
    final hash = cleaned.indexOf('#');
    if (hash >= 0) cleaned = cleaned.substring(0, hash);
    final colon = cleaned.indexOf(':');
    if (colon >= 0) cleaned = cleaned.substring(0, colon);
    if (cleaned.startsWith('www.')) {
      cleaned = cleaned.substring(4);
    }
    while (cleaned.endsWith('.')) {
      cleaned = cleaned.substring(0, cleaned.length - 1);
    }
    return cleaned;
  }

  static String? validateInput(String rawValue, BreachCheckType type) {
    final value = type == BreachCheckType.password ? rawValue : rawValue.trim();
    if (value.isEmpty) {
      return 'Please enter a ${typeTitle(type).toLowerCase()}.';
    }

    switch (type) {
      case BreachCheckType.email:
        final normalized = normalizeEmail(value);
        final emailPattern = RegExp(r'^[^@\s]+@[^@\s]+\.[^@\s]+$');
        if (!emailPattern.hasMatch(normalized) || normalized.length > 254) {
          return 'Please enter a valid email address.';
        }
        break;
      case BreachCheckType.phone:
        final rawClean = value.replaceAll(RegExp(r'[\s\-\(\)\.]'), '');
        if (!RegExp(r'^\+?\d+$').hasMatch(rawClean)) {
          return 'Phone number can only contain digits, spaces, +, dashes, or parentheses.';
        }
        final digits = normalizePhoneForQuery(value);
        if (digits.length < 7 || digits.length > 15) {
          return 'Enter a valid phone number (7–15 digits, include country code).';
        }
        break;
      case BreachCheckType.username:
        if (value.contains(RegExp(r'\s'))) {
          return 'Username cannot contain spaces.';
        }
        if (value.length < 3) {
          return 'Username must contain at least 3 characters.';
        }
        if (value.length > 100) {
          return 'Username is too long.';
        }
        break;
      case BreachCheckType.domain:
        final domain = normalizeDomain(value);
        final domainPattern = RegExp(
          r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$',
        );
        if (!domainPattern.hasMatch(domain) || domain.length > 253) {
          return 'Enter a valid website domain (e.g., adobe.com).';
        }
        break;
      case BreachCheckType.password:
        if (value.length > 1024) {
          return 'Password is too long to check.';
        }
        break;
    }
    return null;
  }

  /// Masks sensitive personal identifiers before saving to local History or
  /// generating shareable summary text.
  static String maskIdentifier(String value, BreachCheckType type) {
    switch (type) {
      case BreachCheckType.password:
        return 'Password (not stored)';
      case BreachCheckType.domain:
        return normalizeDomain(value);
      case BreachCheckType.email:
        final normalized = normalizeEmail(value);
        final at = normalized.indexOf('@');
        if (at <= 0) return '***';
        final local = normalized.substring(0, at);
        final domain = normalized.substring(at);
        if (local.length <= 2) {
          return '${local[0]}***$domain';
        }
        return '${local[0]}***${local[local.length - 1]}$domain';
      case BreachCheckType.phone:
        final digits = normalizePhoneForQuery(value);
        if (digits.length <= 4) return '****';
        return '***${digits.substring(digits.length - 4)}';
      case BreachCheckType.username:
        final trimmed = value.trim();
        if (trimmed.length <= 2) return '***';
        return '${trimmed[0]}***${trimmed[trimmed.length - 1]}';
    }
  }

  /// Privacy-preserving cache key stored in History so we never need to store
  /// raw emails, phone numbers, or usernames in plaintext SharedPreferences.
  static String cacheKeyFor(String normalizedQuery, BreachCheckType type) {
    final material = '${historyTypeFor(type)}:${normalizedQuery.trim().toLowerCase()}';
    return sha256.convert(utf8.encode(material)).toString();
  }

  static bool isReservedEmailDomain(String email) {
    final normalized = normalizeEmail(email);
    final at = normalized.lastIndexOf('@');
    if (at < 0) return true;
    final domain = normalized.substring(at + 1);
    return domain == 'example.com' ||
        domain == 'example.org' ||
        domain == 'example.net' ||
        domain.endsWith('.example') ||
        domain.endsWith('.invalid') ||
        domain.endsWith('.test') ||
        domain == 'localhost';
  }

  static String formatBreachName(dynamic raw) {
    final value = raw?.toString().trim() ?? '';
    if (value.isEmpty || value.toLowerCase() == 'null') {
      return 'Unknown source';
    }
    return value;
  }

  static String formatBreachDate(dynamic raw) {
    final value = raw?.toString().trim() ?? '';
    final lower = value.toLowerCase();
    if (value.isEmpty ||
        lower == 'null' ||
        lower == 'n/a' ||
        lower == 'none' ||
        lower == 'unknown' ||
        lower == 'unknown date') {
      return 'Unknown date';
    }
    final isoMatch = RegExp(r'^(\d{4}-\d{2}-\d{2})T').firstMatch(value);
    if (isoMatch != null) {
      return isoMatch.group(1)!;
    }
    return value;
  }

  static String formatCount(int count) {
    final negative = count < 0;
    final digits = count.abs().toString();
    final buffer = StringBuffer();
    for (var i = 0; i < digits.length; i++) {
      if (i > 0 && (digits.length - i) % 3 == 0) {
        buffer.write(',');
      }
      buffer.write(digits[i]);
    }
    return negative ? '-${buffer.toString()}' : buffer.toString();
  }

  static int? _dateSortKey(String dateStr) {
    if (dateStr == 'Unknown date') return null;
    final match = RegExp(r'^(\d{4})(?:-(\d{1,2}))?(?:-(\d{1,2}))?').firstMatch(dateStr);
    if (match == null) return null;
    final year = int.tryParse(match.group(1) ?? '') ?? 0;
    final month = int.tryParse(match.group(2) ?? '0') ?? 0;
    final day = int.tryParse(match.group(3) ?? '0') ?? 0;
    return year * 10000 + month * 100 + day;
  }

  static List<Map<String, dynamic>> sortBreachSources(
    List<Map<String, dynamic>> sources,
  ) {
    final normalized = sources.map((source) {
      final copy = Map<String, dynamic>.from(source);
      copy['name'] = formatBreachName(source['name']);
      copy['date'] = formatBreachDate(source['date']);
      return copy;
    }).toList();

    normalized.sort((a, b) {
      final aDate = _dateSortKey(a['date'].toString());
      final bDate = _dateSortKey(b['date'].toString());
      if (aDate != null && bDate != null) {
        final cmp = bDate.compareTo(aDate);
        if (cmp != 0) return cmp;
      } else if (aDate != null) {
        return -1;
      } else if (bDate != null) {
        return 1;
      }
      final aStealer = isStealerLogSource(a['name'].toString());
      final bStealer = isStealerLogSource(b['name'].toString());
      if (aStealer != bStealer) return aStealer ? -1 : 1;
      return a['name']
          .toString()
          .toLowerCase()
          .compareTo(b['name'].toString().toLowerCase());
    });
    return normalized;
  }

  static bool isStealerLogSource(String name) {
    final lower = name.toLowerCase();
    const keywords = <String>[
      'stealer log',
      'stealerlogs',
      'stealer',
      'infostealer',
      'alienstealer',
      'redline',
      'raccoon',
      'vidar',
      'lumma',
      'azorult',
      'stealc',
      'marsstealer',
      'mysticstealer',
    ];
    return keywords.any(lower.contains);
  }

  static String _canonicalSourceKey(String name) {
    var s = name.trim().toLowerCase();
    s = s.replaceAll(RegExp(r'\.(com|net|org|io|co|biz|info|ru|me|gg|ai|app)\b'), '');
    s = s.replaceAll(RegExp(r'[^a-z0-9]+'), '');
    return s;
  }

  /// Merges LeakCheck sources with optional XposedOrNot breach names without
  /// creating obvious duplicates like "Adobe.com" and "Adobe".
  static List<Map<String, dynamic>> mergeBreachSources({
    required List<Map<String, dynamic>> leakCheckSources,
    required List<String> xposedBreaches,
  }) {
    final merged = <Map<String, dynamic>>[];
    final indexByKey = <String, int>{};

    for (final src in leakCheckSources) {
      final name = formatBreachName(src['name']);
      final date = formatBreachDate(src['date']);
      final key = _canonicalSourceKey(name);
      final entry = <String, dynamic>{
        'name': name,
        'date': date,
        'origin': 'LeakCheck',
        'is_stealer': isStealerLogSource(name),
      };
      if (key.isNotEmpty && indexByKey.containsKey(key)) {
        final existing = merged[indexByKey[key]!];
        if (existing['date'] == 'Unknown date' && date != 'Unknown date') {
          existing['date'] = date;
        }
        continue;
      }
      if (key.isNotEmpty) {
        indexByKey[key] = merged.length;
      }
      merged.add(entry);
    }

    for (final rawName in xposedBreaches) {
      final name = formatBreachName(rawName);
      if (name == 'Unknown source') continue;
      final key = _canonicalSourceKey(name);
      if (key.isNotEmpty && indexByKey.containsKey(key)) {
        merged[indexByKey[key]!]['origin'] = 'Both';
        continue;
      }
      // If XposedOrNot includes a year suffix like "Doordash-2026", check
      // whether it matches a base source only if exact year isn't missing.
      final entry = <String, dynamic>{
        'name': name,
        'date': 'Unknown date',
        'origin': 'XposedOrNot',
        'is_stealer': isStealerLogSource(name),
      };
      final yearMatch = RegExp(r'(19|20)\d{2}').firstMatch(name);
      if (yearMatch != null) {
        entry['date'] = yearMatch.group(0)!;
      }
      if (key.isNotEmpty) {
        indexByKey[key] = merged.length;
      }
      merged.add(entry);
    }

    return sortBreachSources(merged);
  }

  static String _normalizeFieldLabel(String raw) {
    final f = raw.trim().toLowerCase().replaceAll(RegExp(r'[\s\-]+'), '_');
    if (f.isEmpty) return '';
    if (f == 'pwd' ||
        f == 'pass' ||
        f == 'password' ||
        f == 'passwords' ||
        f == 'password_hash' ||
        f == 'hashed_password' ||
        f == 'salt') {
      return 'password';
    }
    if (f == 'password_hint' || f == 'password_hints') return 'password hint';
    if (f == 'ssn' ||
        f == 'social_security' ||
        f == 'national_id' ||
        f == 'nid' ||
        f == 'gov_id') {
      return 'national ID / SSN';
    }
    if (f == 'cc' ||
        f == 'credit_card' ||
        f == 'credit_cards' ||
        f == 'card' ||
        f == 'card_number' ||
        f == 'cvv' ||
        f == 'iban' ||
        f == 'bank_account') {
      return 'payment / card';
    }
    if (f == 'phone' ||
        f == 'phones' ||
        f == 'phone_number' ||
        f == 'phone_numbers' ||
        f == 'mobile' ||
        f == 'tel' ||
        f == 'telephone') {
      return 'phone number';
    }
    if (f == 'dob' ||
        f == 'date_of_birth' ||
        f == 'birth' ||
        f == 'birthday' ||
        f == 'birthdate') {
      return 'date of birth';
    }
    if (f == 'email' || f == 'email_address' || f == 'email_addresses') {
      return 'email';
    }
    if (f == 'ip' ||
        f == 'ip_address' ||
        f == 'ip_addresses' ||
        RegExp(r'^ip\d+$').hasMatch(f)) {
      return 'IP address';
    }
    if (f == 'address' ||
        f == 'physical_address' ||
        f == 'street' ||
        f == 'home_address') {
      return 'home address';
    }
    if (f == 'zip' || f == 'zipcode' || f == 'postal_code' || f == 'postcode') {
      return 'postal code';
    }
    if (f == 'first_name' ||
        f == 'last_name' ||
        f == 'full_name' ||
        f == 'name' ||
        f == 'names') {
      return 'name';
    }
    if (f == 'username' || f == 'usernames' || f == 'login') {
      return 'username';
    }
    if (f == 'token' || f == 'auth_token' || f == 'session' || f == 'cookies') {
      return 'session / token';
    }
    return f.replaceAll('_', ' ');
  }

  static BreachRiskLevel fieldRiskLevel(String normalizedLabel) {
    switch (normalizedLabel) {
      case 'password':
      case 'national ID / SSN':
      case 'payment / card':
      case 'session / token':
      case 'phone number':
      case 'date of birth':
        return BreachRiskLevel.critical;
      case 'email':
      case 'IP address':
      case 'home address':
      case 'postal code':
      case 'password hint':
      case 'name':
      case 'security question':
      case 'security answers':
        return BreachRiskLevel.medium;
      default:
        return BreachRiskLevel.low;
    }
  }

  /// Normalizes, deduplicates, and groups exposed data categories by risk level.
  static Map<BreachRiskLevel, List<String>> groupExposedFields(
    List<String> rawFields,
  ) {
    final seen = <String>{};
    final grouped = <BreachRiskLevel, List<String>>{
      BreachRiskLevel.critical: <String>[],
      BreachRiskLevel.medium: <String>[],
      BreachRiskLevel.low: <String>[],
    };

    for (final raw in rawFields) {
      final label = _normalizeFieldLabel(raw);
      if (label.isEmpty || !seen.add(label)) continue;
      grouped[fieldRiskLevel(label)]!.add(label);
    }

    for (final list in grouped.values) {
      list.sort((a, b) => a.toLowerCase().compareTo(b.toLowerCase()));
    }
    return grouped;
  }

  static List<String> buildActionChecklist({
    required String queryType,
    required bool breached,
    required bool stealerDetected,
    required List<String> rawFields,
  }) {
    if (!breached) {
      if (queryType == 'Password') {
        return const [
          'Not being in breach lists does not guarantee a password is strong.',
          'Make sure this password is unique to a single account and at least 12 characters long.',
          'Use a password manager and enable app-based 2FA or passkeys where supported.',
        ];
      }
      if (queryType == 'Phone') {
        return const [
          'No match was returned, but avoid sharing your main phone number on untrusted sites.',
          'Switch banking and email accounts from SMS codes to an authenticator app or passkey.',
          'Stay alert for unexpected OTP prompts or scam SMS messages.',
        ];
      }
      if (queryType == 'Website') {
        return const [
          'No verified public breach was returned for this domain.',
          'Still use a unique password and enable 2FA on any account you create there.',
        ];
      }
      return const [
        'Good sign — no matching records were returned from the sources checked.',
        'Still avoid reusing passwords across websites and keep 2FA enabled on important accounts.',
      ];
    }

    final grouped = groupExposedFields(rawFields);
    final critical = grouped[BreachRiskLevel.critical]!;
    final steps = <String>[];

    if (stealerDetected) {
      steps.add(
        'URGENT: Infostealer activity was found. Scan your PC/phone for malware before changing passwords.',
      );
      steps.add(
        'Sign out of all active browser and app sessions everywhere, then change passwords from a clean device.',
      );
    }

    if (queryType == 'Password') {
      steps.add('Stop using this password immediately wherever you have reused it.');
      steps.add('Switch to a unique 12+ character password or passphrase stored in a password manager.');
      steps.add('Turn on app-based 2FA or passkeys for email, banking, and social accounts.');
      return steps;
    }

    if (queryType == 'Website') {
      steps.add('If you have an account on this website, change its password right away.');
      steps.add('Change any other site where you reused the same email and password.');
      steps.add('Enable two-factor authentication (2FA) or a passkey on your account.');
      return steps;
    }

    if (critical.contains('password') || queryType == 'Email' || queryType == 'Username') {
      steps.add('Change the password on the affected account(s) and anywhere you reused the same password.');
      steps.add('Enable app-based two-factor authentication (2FA) or passkeys — avoid SMS if possible.');
    }
    if (queryType == 'Phone' || critical.contains('phone number')) {
      steps.add('Ask your mobile carrier to add a SIM-lock / port-out PIN to prevent SIM swapping.');
      steps.add('Watch out for fake bank/delivery SMS messages (smishing) and unsolicited OTP calls.');
    }
    if (critical.contains('national ID / SSN') || critical.contains('date of birth')) {
      steps.add('Monitor for identity theft and phishing emails referencing personal details.');
      steps.add('Where available in your country, place a credit freeze or fraud alert.');
    }
    if (critical.contains('payment / card')) {
      steps.add('Check recent bank/card statements for unknown charges and replace affected cards.');
    }
    if (queryType == 'Username') {
      steps.add('Confirm whether those breaches actually belong to your accounts — common usernames match many people.');
    }

    if (steps.isEmpty) {
      steps.add('Change passwords on affected accounts and keep two-factor authentication enabled.');
    }
    return steps;
  }

  /// Zero-network on-device password strength check.
  static Map<String, dynamic> evaluateLocalPasswordStrength(String password) {
    if (password.isEmpty) {
      return {
        'score': 0,
        'label': 'Empty',
        'entropy_bits': 0.0,
        'tips': <String>['Enter a password to evaluate.'],
      };
    }

    final hasLower = RegExp(r'[a-z]').hasMatch(password);
    final hasUpper = RegExp(r'[A-Z]').hasMatch(password);
    final hasDigit = RegExp(r'\d').hasMatch(password);
    final hasSymbol = RegExp(r'[^a-zA-Z0-9]').hasMatch(password);

    var pool = 0;
    if (hasLower) pool += 26;
    if (hasUpper) pool += 26;
    if (hasDigit) pool += 10;
    if (hasSymbol) pool += 32;
    final entropy = pool > 0
        ? password.length * (math.log(pool) / math.ln2)
        : 0.0;

    final lower = password.toLowerCase();
    final hasSequence = lower.contains('1234') ||
        lower.contains('abcd') ||
        lower.contains('qwerty') ||
        lower.contains('password') ||
        lower.contains('admin');
    final hasRepeat = RegExp(r'(.)\1{2,}').hasMatch(password);

    final tips = <String>[];
    if (password.length < 12) {
      tips.add('Use at least 12 characters (passphrases work great).');
    }
    final variety = [hasLower, hasUpper, hasDigit, hasSymbol].where((x) => x).length;
    if (variety < 3 && password.length < 16) {
      tips.add('Mix uppercase, lowercase, numbers, or symbols.');
    }
    if (hasSequence) {
      tips.add('Avoid common words or keyboard sequences like "1234" or "qwerty".');
    }
    if (hasRepeat) {
      tips.add('Avoid repeating the same character 3+ times in a row.');
    }

    int score;
    if (password.length < 6 || entropy < 28 || (hasSequence && password.length < 12)) {
      score = 0;
    } else if (password.length < 8 || entropy < 40) {
      score = 1;
    } else if (password.length < 12 || entropy < 58 || hasSequence || hasRepeat) {
      score = 2;
    } else if (entropy < 78) {
      score = 3;
    } else {
      score = 4;
    }

    const labels = <String>['Very Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
    return {
      'score': score,
      'label': labels[score],
      'entropy_bits': double.parse(entropy.toStringAsFixed(1)),
      'tips': tips,
    };
  }

  static String passwordExposureTier(int count) {
    if (count <= 0) return 'Not seen in breach corpus';
    if (count < 10) return 'Low exposure count (still change it)';
    if (count < 1000) return 'Moderate exposure count';
    if (count < 100000) return 'High exposure — heavily targeted';
    return 'Extremely common — cracked instantly';
  }

  static int? parseRetryAfterSeconds(String? header) {
    if (header == null || header.trim().isEmpty) return null;
    final parsed = int.tryParse(header.trim());
    if (parsed == null || parsed <= 0) return null;
    return parsed > 300 ? 300 : parsed;
  }

  static String leakCheckResponseMessage(Map<String, dynamic> data) {
    for (final key in const ['error', 'message', 'detail', 'reason']) {
      final value = data[key];
      if (value != null && value.toString().trim().isNotEmpty) {
        return value.toString().trim();
      }
    }
    return '';
  }

  static bool isLeakCheckNoMatch(Map<String, dynamic> data) {
    final foundRaw = data['found'];
    final parsedFound = foundRaw is num
        ? foundRaw.toInt()
        : int.tryParse(foundRaw?.toString().trim() ?? '');

    if (parsedFound == 0) return true;

    final message = leakCheckResponseMessage(data)
        .toLowerCase()
        .replaceAll(RegExp(r'\s+'), ' ')
        .trim();

    if (message.isEmpty) return false;

    const noMatchMessages = <String>{
      'not found',
      'no entry found',
      'no entries found',
      'no record found',
      'no records found',
      'no result found',
      'no results found',
      'nothing found',
      '0 results',
      'zero results',
    };

    if (noMatchMessages.contains(message)) return true;

    return message.startsWith('not found') ||
        message.contains('no entries found') ||
        message.contains('no records found') ||
        message.contains('no results found') ||
        message.contains('nothing found');
  }

  static String stripHtmlTags(String html) {
    var text = html.replaceAll(RegExp(r'<[^>]*>'), '');
    text = text
        .replaceAll('&amp;', '&')
        .replaceAll('&lt;', '<')
        .replaceAll('&gt;', '>')
        .replaceAll('&quot;', '"')
        .replaceAll('&#39;', "'")
        .replaceAll('&nbsp;', ' ')
        .replaceAll(RegExp(r'\s+'), ' ')
        .trim();
    return text;
  }

  static String buildBreachSummaryText(Map<String, dynamic> result) {
    final queryType = result['query_type']?.toString() ?? 'Data';
    final queryDisplay = result['query_display']?.toString() ?? '';
    final found = result['found'] is int
        ? result['found'] as int
        : int.tryParse(result['found']?.toString() ?? '') ?? 0;
    final occurrenceCount = result['occurrence_count'] is int
        ? result['occurrence_count'] as int
        : int.tryParse(result['occurrence_count']?.toString() ?? '') ?? 0;
    final stealerDetected = result['stealer_detected'] == true;
    final provider = result['provider']?.toString() ?? 'Cybersecurity Toolkit';
    final sources = result['sources'] is List
        ? (result['sources'] as List).whereType<Map>().toList()
        : <Map>[];
    final fields = result['fields'] is List
        ? List<String>.from((result['fields'] as List).map((e) => e.toString()))
        : <String>[];

    final buffer = StringBuffer();
    buffer.writeln('Cybersecurity Toolkit — Data Breach Summary');
    buffer.writeln('Type: $queryType');
    if (queryDisplay.isNotEmpty) buffer.writeln('Target: $queryDisplay');
    if (queryType == 'Password') {
      buffer.writeln(
        found > 0
            ? 'Status: BREACHED (seen ${formatCount(occurrenceCount)} times)'
            : 'Status: Not found in HIBP breach data',
      );
      final strength = result['password_strength'];
      if (strength is Map && strength['label'] != null) {
        buffer.writeln('Local strength: ${strength['label']}');
      }
    } else if (queryType == 'Website') {
      final breachCount = result['domain_breaches'] is List
          ? (result['domain_breaches'] as List).length
          : 0;
      buffer.writeln(
        breachCount > 0
            ? 'Status: $breachCount verified public breach${breachCount == 1 ? '' : 'es'}'
            : 'Status: No verified public breaches returned',
      );
      final hr = result['hudson_rock'];
      if (hr is Map && (hr['total_stealers'] is int) && (hr['total_stealers'] as int) > 0) {
        buffer.writeln(
          'Infostealer logs: ${formatCount(hr['users'] as int? ?? 0)} users, ${formatCount(hr['employees'] as int? ?? 0)} employees',
        );
      }
    } else {
      buffer.writeln(
        found > 0
            ? 'Status: BREACHED (${formatCount(found)} record${found == 1 ? '' : 's'}, ${sources.length} listed source${sources.length == 1 ? '' : 's'})'
            : 'Status: Not found in breach data',
      );
      if (stealerDetected) {
        buffer.writeln('Alert: INFOSTEALER LOG ACTIVITY DETECTED');
      }
      if (fields.isNotEmpty) {
        final grouped = groupExposedFields(fields);
        final critical = grouped[BreachRiskLevel.critical]!;
        if (critical.isNotEmpty) {
          buffer.writeln('Critical exposed fields: ${critical.join(', ')}');
        }
      }
      if (sources.isNotEmpty) {
        final topNames = sources
            .take(5)
            .map((s) => '${formatBreachName(s['name'])} (${formatBreachDate(s['date'])})')
            .join(', ');
        buffer.writeln('Top sources: $topNames');
      }
    }
    buffer.writeln('Sources checked: $provider');
    return buffer.toString().trim();
  }
}
