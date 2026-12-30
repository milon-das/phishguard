part of cybersecurity_toolkit;

enum QrPayloadType {
  url,
  wifi,
  upiPayment,
  cryptoPayment,
  phoneCall,
  sms,
  email,
  dangerousScheme,
  vcard,
  plainText,
}

class ParsedQrPayload {
  final QrPayloadType type;
  final String title;
  final String riskLevel; // safe, caution, danger
  final String raw;
  final String summary;
  final List<String> warnings;
  final Map<String, String> details;
  final bool allowDirectOpen;

  const ParsedQrPayload({
    required this.type,
    required this.title,
    required this.riskLevel,
    required this.raw,
    required this.summary,
    this.warnings = const <String>[],
    this.details = const <String, String>{},
    this.allowDirectOpen = false,
  });
}

class QrPayloadHelpers {
  static String _unescapeWifi(String value) {
    final buf = StringBuffer();
    for (var i = 0; i < value.length; i++) {
      if (value[i] == '\\' && i + 1 < value.length) {
        buf.write(value[i + 1]);
        i++;
      } else {
        buf.write(value[i]);
      }
    }
    return buf.toString();
  }

  /// Splits official `WIFI:T:...;S:...;P:...;H:...;;` fields while respecting
  /// backslash-escaped semicolons/colons/backslashes.
  static Map<String, String> parseWifiQr(String raw) {
    final result = <String, String>{};
    var body = raw.trim();
    if (body.toUpperCase().startsWith('WIFI:')) {
      body = body.substring(5);
    }
    final tokens = <String>[];
    final current = StringBuffer();
    for (var i = 0; i < body.length; i++) {
      final ch = body[i];
      if (ch == '\\' && i + 1 < body.length) {
        current.write(ch);
        current.write(body[i + 1]);
        i++;
      } else if (ch == ';') {
        if (current.isNotEmpty) {
          tokens.add(current.toString());
          current.clear();
        }
      } else {
        current.write(ch);
      }
    }
    if (current.isNotEmpty) tokens.add(current.toString());

    for (final tok in tokens) {
      final colon = tok.indexOf(':');
      if (colon <= 0) continue;
      final k = tok.substring(0, colon).toUpperCase().trim();
      final v = _unescapeWifi(tok.substring(colon + 1));
      result[k] = v;
    }
    return result;
  }

  static ParsedQrPayload inspect(String rawInput) {
    final raw = rawInput.trim();
    final lower = raw.toLowerCase();

    // 1. Blocked / dangerous execution schemes
    if (lower.startsWith('javascript:') ||
        lower.startsWith('vbscript:') ||
        lower.startsWith('data:') ||
        lower.startsWith('intent:') ||
        lower.startsWith('content:') ||
        lower.startsWith('smb://') ||
        lower.startsWith('file:')) {
      return ParsedQrPayload(
        type: QrPayloadType.dangerousScheme,
        title: 'Blocked Dangerous QR Scheme',
        riskLevel: 'danger',
        raw: raw,
        summary:
            'This QR code tries to execute a script, local file, or Android app intent instead of a normal link.',
        warnings: [
          'Do NOT open this QR payload — legitimate posters, menus, and shops never use ${raw.split(':').first}: schemes.',
        ],
        allowDirectOpen: false,
      );
    }

    // 2. Web URL
    if (lower.startsWith('http://') || lower.startsWith('https://')) {
      final uri = Uri.tryParse(raw);
      final warnings = <String>[];
      var risk = 'caution';
      if (lower.startsWith('http://')) {
        warnings.add('Uses unencrypted HTTP instead of HTTPS.');
      }
      if (uri != null) {
        final host = uri.host.toLowerCase();
        final path = uri.path.toLowerCase();
        if (uri.userInfo.isNotEmpty) {
          risk = 'danger';
          warnings.add('Contains "@" address trick often used to disguise phishing links.');
        }
        if (host.contains('xn--')) {
          risk = 'danger';
          warnings.add('Uses Punycode (lookalike international characters).');
        }
        if (path.endsWith('.apk') || path.endsWith('.exe')) {
          risk = 'danger';
          warnings.add('Direct app/installer download (.apk/.exe) — high malware risk from a public QR code.');
        }
        const shorteners = <String>{
          'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at', 'ow.ly'
        };
        if (shorteners.contains(host)) {
          warnings.add('Shortened URL hides the true destination — scan it before opening.');
        }
      }
      return ParsedQrPayload(
        type: QrPayloadType.url,
        title: 'Website Link',
        riskLevel: risk,
        raw: raw,
        summary: uri?.host.isNotEmpty == true
            ? 'Destination domain: ${uri!.host}'
            : 'External web link',
        warnings: warnings,
        allowDirectOpen: true,
      );
    }

    // 3. Wi-Fi configuration QR
    if (raw.toUpperCase().startsWith('WIFI:')) {
      final fields = parseWifiQr(raw);
      final ssid = fields['S'] ?? 'Unknown network';
      final encType = (fields['T'] ?? 'nopass').toUpperCase();
      final password = fields['P'] ?? '';
      final warnings = <String>[];
      var risk = 'safe';
      if (encType == 'NOPASS' || encType == 'OPEN' || encType.isEmpty) {
        risk = 'danger';
        warnings.add('This QR joins an OPEN (unencrypted) Wi-Fi network — nearby users could snoop or run Evil Twin traps.');
      } else if (encType == 'WEP') {
        risk = 'danger';
        warnings.add('Uses obsolete WEP encryption that can be cracked in seconds.');
      }
      return ParsedQrPayload(
        type: QrPayloadType.wifi,
        title: 'Wi-Fi Network Setup',
        riskLevel: risk,
        raw: raw,
        summary: 'Network "$ssid" ($encType)',
        details: {
          'Network': ssid,
          'Security': encType.isEmpty ? 'Open / None' : encType,
          if (password.isNotEmpty) 'Password': password,
        },
        warnings: warnings,
        allowDirectOpen: false,
      );
    }

    // 4. UPI payment QR
    if (lower.startsWith('upi://')) {
      final uri = Uri.tryParse(raw);
      final pa = uri?.queryParameters['pa'] ?? 'Unknown payee';
      final pn = uri?.queryParameters['pn'] ?? '';
      final am = uri?.queryParameters['am'] ?? '';
      final cu = uri?.queryParameters['cu'] ?? 'INR';
      final warnings = <String>[
        'Verify the payee name/UPI ID and amount inside your payment app before entering your PIN.',
      ];
      if (am.isNotEmpty) {
        warnings.add('This QR pre-fills a payment amount of $am $cu! Double-check you intended to pay this.');
      }
      return ParsedQrPayload(
        type: QrPayloadType.upiPayment,
        title: 'UPI Payment Request',
        riskLevel: am.isNotEmpty ? 'caution' : 'safe',
        raw: raw,
        summary: pn.isNotEmpty ? '$pn ($pa)' : pa,
        details: {
          'Payee ID': pa,
          if (pn.isNotEmpty) 'Payee name': pn,
          if (am.isNotEmpty) 'Amount': '$am $cu',
        },
        warnings: warnings,
        allowDirectOpen: false,
      );
    }

    // 5. Crypto payment QR (BIP-21 / EIP-681)
    if (lower.startsWith('bitcoin:') || lower.startsWith('ethereum:')) {
      final scheme = lower.startsWith('bitcoin:') ? 'Bitcoin' : 'Ethereum';
      final withoutScheme = raw.substring(raw.indexOf(':') + 1);
      final address = withoutScheme.split('?').first;
      final uri = Uri.tryParse(raw);
      final amount = uri?.queryParameters['amount'] ?? uri?.queryParameters['value'] ?? '';
      return ParsedQrPayload(
        type: QrPayloadType.cryptoPayment,
        title: '$scheme Payment Address',
        riskLevel: 'caution',
        raw: raw,
        summary: address,
        details: {
          'Network': scheme,
          'Address': address,
          if (amount.isNotEmpty) 'Amount': amount,
        },
        warnings: const [
          'Crypto transfers are irreversible. Carefully verify the first and last 6 characters of the address.',
        ],
        allowDirectOpen: false,
      );
    }

    // 6. Phone / SMS / Email
    if (lower.startsWith('tel:')) {
      final number = raw.substring(4).trim();
      final decodedNumber = Uri.decodeComponent(number);
      final isUssd = decodedNumber.startsWith('*') ||
          decodedNumber.startsWith('#') ||
          decodedNumber.contains('#');
      if (isUssd) {
        return ParsedQrPayload(
          type: QrPayloadType.dangerousScheme,
          title: 'Blocked USSD / Call-Forward Code',
          riskLevel: 'danger',
          raw: raw,
          summary: 'Carrier command code: $decodedNumber',
          warnings: const [
            'This QR tries to dial a hidden carrier/USSD code (often used to forward calls/OTPs or trigger hidden phone actions). Do NOT dial it.',
          ],
          allowDirectOpen: false,
        );
      }
      return ParsedQrPayload(
        type: QrPayloadType.phoneCall,
        title: 'Phone Call Request',
        riskLevel: 'caution',
        raw: raw,
        summary: 'Would dial $number',
        warnings: const ['Check the phone number carefully before calling (watch for premium-rate or spoofed numbers).'],
        allowDirectOpen: true,
      );
    }
    if (lower.startsWith('smsto:') || lower.startsWith('sms:')) {
      return ParsedQrPayload(
        type: QrPayloadType.sms,
        title: 'SMS Message Shortcut',
        riskLevel: 'caution',
        raw: raw,
        summary: 'Would prepare an SMS message.',
        warnings: const ['Review the recipient and message text before pressing send.'],
        allowDirectOpen: true,
      );
    }
    if (lower.startsWith('mailto:')) {
      return ParsedQrPayload(
        type: QrPayloadType.email,
        title: 'Email Address',
        riskLevel: 'safe',
        raw: raw,
        summary: raw.substring(7).split('?').first,
        allowDirectOpen: true,
      );
    }
    if (raw.toUpperCase().startsWith('BEGIN:VCARD')) {
      return ParsedQrPayload(
        type: QrPayloadType.vcard,
        title: 'Contact Card (vCard)',
        riskLevel: 'safe',
        raw: raw,
        summary: 'Contains contact details.',
        allowDirectOpen: false,
      );
    }

    // Plain text (check for ClickFix command inside QR!)
    final scamCheck = ScamAnalyzerHelpers.analyze(raw);
    if (scamCheck.signals.isNotEmpty) {
      return ParsedQrPayload(
        type: QrPayloadType.plainText,
        title: 'Suspicious Text in QR',
        riskLevel: scamCheck.level == ScamVerdictLevel.highRisk ? 'danger' : 'caution',
        raw: raw,
        summary: 'Contains suspicious scam or ClickFix patterns.',
        warnings: scamCheck.signals.map((s) => s.title).toList(),
        allowDirectOpen: false,
      );
    }

    return ParsedQrPayload(
      type: QrPayloadType.plainText,
      title: 'Plain Text',
      riskLevel: 'safe',
      raw: raw,
      summary: 'No link or action detected.',
      allowDirectOpen: false,
    );
  }
}
