part of cybersecurity_toolkit;

enum ScamVerdictLevel { likelySafe, caution, highRisk }

class ScamSignal {
  final String category;
  final String severity; // high, medium
  final String title;
  final String explanation;

  const ScamSignal({
    required this.category,
    required this.severity,
    required this.title,
    required this.explanation,
  });
}

class ScamAnalysisReport {
  final ScamVerdictLevel level;
  final String verdictLabel;
  final int riskScore; // 0..100
  final List<ScamSignal> signals;
  final List<String> extractedUrls;
  final List<String> advice;

  const ScamAnalysisReport({
    required this.level,
    required this.verdictLabel,
    required this.riskScore,
    required this.signals,
    required this.extractedUrls,
    required this.advice,
  });
}

class ScamAnalyzerHelpers {
  static const Set<String> _shortenerDomains = <String>{
    'bit.ly',
    'tinyurl.com',
    't.co',
    'is.gd',
    'cutt.ly',
    'rb.gy',
    'shorturl.at',
    'ow.ly',
    'goo.gl',
    'tiny.cc',
    'rebrand.ly',
    'lnkd.in',
  };

  static const Set<String> _riskyTlds = <String>{
    '.top',
    '.xyz',
    '.click',
    '.zip',
    '.tk',
    '.ml',
    '.ga',
    '.cf',
    '.gq',
    '.work',
    '.rest',
    '.buzz',
    '.loan',
    '.support',
    '.mov',
  };

  static const Map<String, List<String>> _brandDomains = <String, List<String>>{
    'dhl': ['dhl.com'],
    'fedex': ['fedex.com'],
    'usps': ['usps.com'],
    'ups': ['ups.com'],
    'amazon': ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amzn.to'],
    'paypal': ['paypal.com'],
    'apple': ['apple.com', 'icloud.com'],
    'icloud': ['icloud.com', 'apple.com'],
    'microsoft': ['microsoft.com', 'live.com', 'outlook.com', 'office.com'],
    'google': ['google.com', 'gmail.com', 'accounts.google.com'],
    'netflix': ['netflix.com'],
    'whatsapp': ['whatsapp.com', 'wa.me'],
    'telegram': ['telegram.org', 't.me'],
    'bkash': ['bkash.com'],
    'nagad': ['nagad.com.bd'],
    'binance': ['binance.com'],
    'coinbase': ['coinbase.com'],
    'irs': ['irs.gov'],
  };

  /// Extracts URLs from raw SMS/chat messages, including defanged links like
  /// `hxxps://example[.]top/login`.
  static List<String> extractUrls(String rawText) {
    var text = rawText
        .replaceAll(RegExp(r'\bhxxps://', caseSensitive: false), 'https://')
        .replaceAll(RegExp(r'\bhxxp://', caseSensitive: false), 'http://')
        .replaceAll('[.]', '.')
        .replaceAll('(.)', '.');

    final matches = RegExp(
      r'''(?:https?://[^\s<>'")\]]+|(?<!@)\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|gov|edu|co|bd|in|uk|ly|me|top|xyz|click|zip|tk|ml|ga|cf|gq|work|shop|info|biz|ai|app)(?:/[^\s<>'")\]]*)?)''',
      caseSensitive: false,
    ).allMatches(text);

    final urls = <String>[];
    final seen = <String>{};
    for (final m in matches) {
      var candidate = m.group(0) ?? '';
      while (candidate.isNotEmpty &&
          RegExp(r'[.,;:!?)\]]').hasMatch(candidate[candidate.length - 1])) {
        candidate = candidate.substring(0, candidate.length - 1);
      }
      if (candidate.isEmpty) continue;
      if (!candidate.toLowerCase().startsWith('http://') &&
          !candidate.toLowerCase().startsWith('https://')) {
        candidate = 'https://$candidate';
      }
      final uri = Uri.tryParse(candidate);
      if (uri == null || uri.host.isEmpty || !uri.host.contains('.')) continue;
      if (seen.add(candidate.toLowerCase())) {
        urls.add(candidate);
      }
    }
    return urls;
  }

  static ScamAnalysisReport analyze(String rawText) {
    final text = rawText.trim();
    final lower = text.toLowerCase();
    final signals = <ScamSignal>[];
    var score = 0;

    final urls = extractUrls(text);

    // 1. ClickFix / Copy-Paste Execution (MITRE T1204.004)
    final hasClickFixCommand = RegExp(
      r'(powershell|invoke-webrequest|\biwr\b|\biex\b|mshta|bitsadmin|certutil|rundll32|regsvr32|curl\s+[^\n]+\|\s*(sh|bash)|wget\s+[^\n]+\|\s*(sh|bash)|cmd\s*/c|-encodedcommand|\s-enc\s)',
    ).hasMatch(lower);
    final hasClickFixPrompt = RegExp(
      r'(win\s*\+\s*r|windows key\s*\+\s*r|press\s+ctrl\s*\+\s*v|paste\s+(and|then)\s+(press|hit)\s+enter|copy\s+(and|&)\s+paste.*(terminal|command|run|fix)|verify you are human.*paste|human verification.*command)',
    ).hasMatch(lower);
    if (hasClickFixCommand || hasClickFixPrompt) {
      score += 55;
      signals.add(const ScamSignal(
        category: 'clickfix',
        severity: 'high',
        title: 'ClickFix / fake-fix command lure',
        explanation:
            'Tries to trick you into copying and running a command (PowerShell, CMD, Terminal, or Win+R). Real websites never ask you to paste commands to verify you are human.',
      ));
    }

    // 2. Android malware / Accessibility / remote-control lure
    if (RegExp(
      r'(install\s+(the\s+)?apk|download\s+.*\.apk|enable\s+accessibility|turn\s+on\s+accessibility|allow\s+restricted\s+settings|unknown\s+sources|anydesk|teamviewer|rustdesk|screen\s*share\s+app)',
    ).hasMatch(lower)) {
      score += 50;
      signals.add(const ScamSignal(
        category: 'malware_lure',
        severity: 'high',
        title: 'Asks to install an app or grant remote control',
        explanation:
            'Banking scams often ask victims to install an APK, enable Accessibility, or install AnyDesk/TeamViewer to take over their phone.',
      ));
    }

    // 3. OTP / PIN / financial credential harvesting
    final asksOtpOrPin = RegExp(
      r'((share|send|give|verify|confirm|submit|validate|enter)\s+(me\s+)?(the\s+|your\s+)?(otp|code|pin|cvv|password)|read\s+out\s+the\s+code|enter\s+your\s+(card|cvv|pin|ssn|nid))',
    ).hasMatch(lower);
    if (asksOtpOrPin) {
      score += 50;
      signals.add(const ScamSignal(
        category: 'otp_theft',
        severity: 'high',
        title: 'Asks for an OTP, PIN, or secret code',
        explanation:
            'Real banks, delivery services, and support teams never ask you to share a one-time code, PIN, or password.',
      ));
    }

    // 4. Financial pressure / gift cards / crypto / wire
    if (RegExp(
      r'(gift\s*card|itunes\s+card|google\s+play\s+card|send\s+(crypto|bitcoin|usdt|btc)|wire\s+transfer|pay\s+a?\s*customs\s+fee|redelivery\s+fee|pay\s+immediately|bail\s+money)',
    ).hasMatch(lower)) {
      score += 30;
      signals.add(const ScamSignal(
        category: 'payment_lure',
        severity: 'high',
        title: 'Unusual payment or urgent fee request',
        explanation:
            'Demands for gift cards, crypto, wire transfers, or unexpected delivery/customs fees are hallmark scam signs.',
      ));
    }

    // 5. Urgency / fear / threat
    if (RegExp(
      r'((bank\s+)?account\s+(is\s+|was\s+|has\s+been\s+)?(suspended|locked|blocked|closed|frozen|compromised)|within\s+\d+\s*(hour|hr|minute|min)|final\s+(notice|warning)|\burgent\s*[:!]|urgent\s+action|verify\s+(immediately|now|your\s+account)|legal\s+action|arrest\s+warrant|tax\s+refund)',
    ).hasMatch(lower)) {
      score += 22;
      signals.add(const ScamSignal(
        category: 'urgency',
        severity: 'medium',
        title: 'High-urgency or fear language',
        explanation:
            'Scammers create panic ("suspended", "final warning", "24 hours") so you tap links before thinking.',
      ));
    }

    // 6. Inspect extracted URLs for shorteners, risky TLDs, brand mismatch, APKs
    var hasShortener = false;
    var hasRiskyTld = false;
    var hasDirectApk = false;
    String? mismatchedBrand;
    String? mismatchedHost;

    for (final rawUrl in urls) {
      final uri = Uri.tryParse(rawUrl);
      if (uri == null) continue;
      final host = uri.host.toLowerCase();
      final path = uri.path.toLowerCase();

      if (_shortenerDomains.contains(host)) hasShortener = true;
      if (_riskyTlds.any(host.endsWith)) hasRiskyTld = true;
      if (path.endsWith('.apk') || path.endsWith('.exe') || path.endsWith('.msi')) {
        hasDirectApk = true;
      }

      if (mismatchedBrand == null) {
        for (final entry in _brandDomains.entries) {
          final brand = entry.key;
          final brandMentioned = RegExp('\\b$brand\\b').hasMatch(lower);
          if (!brandMentioned) continue;
          final officialMatch = entry.value.any(
            (d) => host == d || host.endsWith('.$d'),
          );
          if (!officialMatch && !_shortenerDomains.contains(host)) {
            mismatchedBrand = brand.toUpperCase();
            mismatchedHost = host;
            break;
          }
        }
      }
    }

    if (hasDirectApk) {
      score += 40;
      signals.add(const ScamSignal(
        category: 'direct_download',
        severity: 'high',
        title: 'Direct app/installer download link',
        explanation:
            'Links directly to an .apk, .exe, or .msi file outside an official app store.',
      ));
    }
    if (mismatchedBrand != null && mismatchedHost != null) {
      score += 35;
      signals.add(ScamSignal(
        category: 'brand_mismatch',
        severity: 'high',
        title: 'Mentions $mismatchedBrand, links to $mismatchedHost',
        explanation:
            'The message names a well-known brand, but the link points to an unrelated website domain — a classic phishing indicator.',
      ));
    }
    if (hasShortener) {
      score += 18;
      signals.add(const ScamSignal(
        category: 'shortener',
        severity: 'medium',
        title: 'Hidden shortened link',
        explanation:
            'URL shorteners hide the real destination. Scan it before opening.',
      ));
    }
    if (hasRiskyTld && urls.isNotEmpty) {
      score += 18;
      signals.add(const ScamSignal(
        category: 'risky_tld',
        severity: 'medium',
        title: 'Link uses a high-abuse domain ending',
        explanation:
            'Domain endings like .top, .xyz, .click, or .zip are heavily used in disposable phishing messages.',
      ));
    }

    // 7. Extra combination boost: urgency + link
    if (urls.isNotEmpty && signals.any((s) => s.category == 'urgency')) {
      score += 10;
    }

    score = score.clamp(0, 100);

    final ScamVerdictLevel level;
    final String label;
    if (score >= 45) {
      level = ScamVerdictLevel.highRisk;
      label = 'HIGH SCAM RISK';
    } else if (score >= 18) {
      level = ScamVerdictLevel.caution;
      label = 'BE CAREFUL — SUSPICIOUS SIGNS';
    } else {
      level = ScamVerdictLevel.likelySafe;
      label = 'No obvious scam patterns found';
    }

    final advice = <String>[];
    if (level == ScamVerdictLevel.highRisk) {
      advice.add('Do NOT click the link, copy any command, or reply to this sender.');
      advice.add('If it claims to be your bank or a courier, open their official app directly instead.');
      if (asksOtpOrPin) {
        advice.add('Never share OTP codes or PINs — if you already did, call your bank immediately.');
      }
      if (hasClickFixCommand || hasClickFixPrompt) {
        advice.add('If you already pasted a command on a PC/Mac, disconnect from the internet and scan for malware.');
      }
    } else if (level == ScamVerdictLevel.caution) {
      advice.add('Verify the sender using an official phone number or app before taking action.');
      if (urls.isNotEmpty) {
        advice.add('Tap "Scan URL" below to scan the extracted URL against threat databases.');
      }
    } else {
      advice.add('No common phishing or ClickFix patterns were detected offline.');
      advice.add('Still be cautious with unexpected money requests or unfamiliar senders.');
    }

    return ScamAnalysisReport(
      level: level,
      verdictLabel: label,
      riskScore: score,
      signals: signals,
      extractedUrls: urls,
      advice: advice,
    );
  }
}
