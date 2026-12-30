part of cybersecurity_toolkit;

enum CheckupItemStatus { pass, info, warn, critical }

class CheckupItem {
  final String id;
  final String title;
  final String summary;
  final String actionLabel;
  final CheckupItemStatus status;
  final String? actionType; // security, developer, nfc, play_protect, network, vpn, apps

  const CheckupItem({
    required this.id,
    required this.title,
    required this.summary,
    required this.status,
    this.actionLabel = '',
    this.actionType,
  });
}

class DeviceCheckupReport {
  final int score;
  final String overallLabel;
  final int attentionCount;
  final List<CheckupItem> items;
  final String deviceLabel;
  final String osLabel;
  final String securityPatch;

  const DeviceCheckupReport({
    required this.score,
    required this.overallLabel,
    required this.attentionCount,
    required this.items,
    required this.deviceLabel,
    required this.osLabel,
    required this.securityPatch,
  });
}

class ClipboardRiskResult {
  final bool empty;
  final bool suspicious;
  final String category; // empty, safe_text, url, clickfix, crypto, long_secret
  final String detail;
  final String preview;

  const ClipboardRiskResult({
    required this.empty,
    required this.suspicious,
    required this.category,
    required this.detail,
    required this.preview,
  });
}

class DeviceCheckupHelpers {
  static int? securityPatchAgeDays(String patchStr, {DateTime? now}) {
    final trimmed = patchStr.trim();
    final match = RegExp(r'^(\d{4})-(\d{2})-(\d{2})$').firstMatch(trimmed);
    if (match == null) return null;
    final y = int.tryParse(match.group(1)!);
    final m = int.tryParse(match.group(2)!);
    final d = int.tryParse(match.group(3)!);
    if (y == null || m == null || d == null) return null;
    try {
      final date = DateTime(y, m, d);
      final ref = now ?? DateTime.now();
      return ref.difference(date).inDays;
    } catch (_) {
      return null;
    }
  }

  static DeviceCheckupReport evaluate({
    required Map<String, dynamic> nativeCheckup,
    int? highControlAppsCount,
    int? sideloadedAppsCount,
    DateTime? now,
  }) {
    final items = <CheckupItem>[];
    var score = 100;

    final manufacturer = '${nativeCheckup['manufacturer'] ?? ''}'.trim();
    final model = '${nativeCheckup['model'] ?? ''}'.trim();
    final deviceLabel =
        [manufacturer, model].where((s) => s.isNotEmpty).join(' ');
    final release = '${nativeCheckup['release'] ?? ''}'.trim();
    final sdkInt = nativeCheckup['sdkInt'] is num
        ? (nativeCheckup['sdkInt'] as num).toInt()
        : 0;
    final osLabel = release.isNotEmpty
        ? 'Android $release${sdkInt > 0 ? ' (API $sdkInt)' : ''}'
        : (sdkInt > 0 ? 'Android API $sdkInt' : 'Android');
    final patch = '${nativeCheckup['securityPatch'] ?? ''}'.trim();

    // 1. Screen lock
    final screenLock = nativeCheckup['screenLockEnabled'] == true;
    if (!screenLock) {
      score -= 25;
      items.add(const CheckupItem(
        id: 'screen_lock',
        title: 'Screen lock is OFF',
        summary:
            'Anyone picking up your phone can open your banking, email, and photos. Set a PIN, pattern, or fingerprint now.',
        status: CheckupItemStatus.critical,
        actionLabel: 'Set Lock',
        actionType: 'security',
      ));
    } else {
      items.add(const CheckupItem(
        id: 'screen_lock',
        title: 'Screen lock is ON',
        summary: 'Your phone requires a PIN, password, pattern, or biometric to unlock.',
        status: CheckupItemStatus.pass,
      ));
    }

    // 2. Security patch age
    final ageDays = securityPatchAgeDays(patch, now: now);
    if (ageDays == null) {
      items.add(const CheckupItem(
        id: 'security_patch',
        title: 'Security patch date unavailable',
        summary: 'Check System Update in Settings to make sure Android stays patched.',
        status: CheckupItemStatus.info,
        actionLabel: 'Check',
        actionType: 'security',
      ));
    } else if (ageDays > 180) {
      score -= 18;
      items.add(CheckupItem(
        id: 'security_patch',
        title: 'Security update is outdated ($patch)',
        summary:
            'Over 6 months old (~$ageDays days). Older patches leave phones open to known attacks.',
        status: CheckupItemStatus.warn,
        actionLabel: 'Updates',
        actionType: 'security',
      ));
    } else if (ageDays > 90) {
      score -= 8;
      items.add(CheckupItem(
        id: 'security_patch',
        title: 'Security patch is $ageDays days old ($patch)',
        summary: 'Check if a newer monthly update is waiting.',
        status: CheckupItemStatus.info,
        actionLabel: 'Updates',
        actionType: 'security',
      ));
    } else {
      items.add(CheckupItem(
        id: 'security_patch',
        title: 'Security patch is recent ($patch)',
        summary: 'Updated within the last 3 months.',
        status: CheckupItemStatus.pass,
      ));
    }

    // 3. USB debugging / Developer options
    final adbOn = nativeCheckup['usbDebuggingEnabled'] == true;
    final devOn = nativeCheckup['developerOptionsEnabled'] == true;
    if (adbOn) {
      score -= 15;
      items.add(const CheckupItem(
        id: 'usb_debugging',
        title: 'USB Debugging (ADB) is ON',
        summary:
            'Allows a plugged-in computer to access deep device controls. Turn this off unless you are actively developing apps.',
        status: CheckupItemStatus.warn,
        actionLabel: 'Turn Off',
        actionType: 'developer',
      ));
    } else if (devOn) {
      score -= 4;
      items.add(const CheckupItem(
        id: 'developer_options',
        title: 'Developer options are ON',
        summary: 'USB debugging is off, but keeping Developer options off lowers accidental risk.',
        status: CheckupItemStatus.info,
        actionLabel: 'Review',
        actionType: 'developer',
      ));
    } else {
      items.add(const CheckupItem(
        id: 'usb_debugging',
        title: 'Developer options & USB debugging OFF',
        summary: 'Good — reduces risk from untrusted USB chargers and cables.',
        status: CheckupItemStatus.pass,
      ));
    }

    // 4. NFC status (GhostTap / NFC relay awareness)
    final nfcSupported = nativeCheckup['nfcSupported'] == true;
    final nfcOn = nativeCheckup['nfcEnabled'] == true;
    if (nfcSupported && nfcOn) {
      score -= 4;
      items.add(const CheckupItem(
        id: 'nfc',
        title: 'NFC is currently ON',
        summary:
            'Convenient for tap-to-pay, but turn it off when not paying to reduce NFC relay ("GhostTap") exposure on infected devices.',
        status: CheckupItemStatus.info,
        actionLabel: 'NFC',
        actionType: 'nfc',
      ));
    } else if (nfcSupported) {
      items.add(const CheckupItem(
        id: 'nfc',
        title: 'NFC is OFF',
        summary: 'Only turn NFC on briefly when making contactless payments.',
        status: CheckupItemStatus.pass,
      ));
    }

    // 5. High-control / sideloaded apps rollup
    if (highControlAppsCount != null) {
      if (highControlAppsCount > 0) {
        score -= (highControlAppsCount * 6).clamp(0, 18);
        items.add(CheckupItem(
          id: 'high_control_apps',
          title: '$highControlAppsCount app${highControlAppsCount == 1 ? '' : 's'} with high-control access',
          summary:
              'Non-system apps hold Accessibility, Notification, Admin, Overlay, All Files, or Install APK rights.',
          status: CheckupItemStatus.warn,
          actionLabel: 'Inspect',
          actionType: 'apps',
        ));
      } else {
        items.add(const CheckupItem(
          id: 'high_control_apps',
          title: 'No risky high-control user apps',
          summary: 'Zero non-system apps hold active Accessibility, Admin, Overlay, or Notification access.',
          status: CheckupItemStatus.pass,
        ));
      }
    }

    if (sideloadedAppsCount != null && sideloadedAppsCount > 0) {
      score -= (sideloadedAppsCount * 2).clamp(0, 8);
      items.add(CheckupItem(
        id: 'sideloaded_apps',
        title: '$sideloadedAppsCount app${sideloadedAppsCount == 1 ? '' : 's'} installed outside Play Store',
        summary: 'Sideloaded or unknown-source apps bypass Google Play review. Keep only ones you trust.',
        status: CheckupItemStatus.info,
        actionLabel: 'Review',
        actionType: 'apps',
      ));
    }

    // 6. Encrypted DNS / VPN
    final vpnActive = nativeCheckup['vpnActive'] == true;
    final privateDns = nativeCheckup['privateDnsActive'] == true;
    if (vpnActive) {
      items.add(const CheckupItem(
        id: 'vpn_dns',
        title: 'VPN protection is ON',
        summary: 'Your network traffic and DNS lookups are encrypted inside a VPN tunnel.',
        status: CheckupItemStatus.pass,
      ));
    } else if (privateDns) {
      final server = '${nativeCheckup['privateDnsServerName'] ?? ''}'.trim();
      items.add(CheckupItem(
        id: 'vpn_dns',
        title: 'Private DNS (DoT) is ON',
        summary: server.isNotEmpty
            ? 'Encrypted via $server.'
            : 'DNS lookups are encrypted against casual Wi-Fi snooping.',
        status: CheckupItemStatus.pass,
      ));
    } else {
      score -= 6;
      items.add(const CheckupItem(
        id: 'vpn_dns',
        title: 'Private DNS & VPN are OFF',
        summary: 'Your ISP or café Wi-Fi can see which website domains you look up. Turning on Private DNS is free.',
        status: CheckupItemStatus.info,
        actionLabel: 'Settings',
        actionType: 'network',
      ));
    }

    // 7. Basic integrity signals (honest non-Play-Integrity check)
    final testKeys = nativeCheckup['testKeysBuild'] == true;
    final suPresent = nativeCheckup['suBinaryPresent'] == true;
    if (suPresent || testKeys) {
      score -= 12;
      items.add(CheckupItem(
        id: 'integrity',
        title: 'Basic device integrity signal triggered',
        summary: suPresent
            ? 'A root (`su`) binary was found in a common system path. Rooted devices bypass Android app sandboxing.'
            : 'This device reports a `test-keys` build (common on emulators or custom ROMs).',
        status: CheckupItemStatus.warn,
      ));
    } else {
      items.add(const CheckupItem(
        id: 'integrity',
        title: 'No common root / test-keys signals',
        summary: 'Basic local check only — not a replacement for Google Play Integrity.',
        status: CheckupItemStatus.pass,
      ));
    }

    // 8. Android 16+ Advanced Protection Mode
    if (nativeCheckup['advancedProtectionSupported'] == true) {
      final aapmOn = nativeCheckup['advancedProtectionEnabled'] == true;
      items.add(CheckupItem(
        id: 'aapm',
        title: aapmOn
            ? 'Advanced Protection Mode is ON'
            : 'Advanced Protection Mode is OFF',
        summary: aapmOn
            ? 'Android 16+ lockdown protections (including sideload blocking) are active.'
            : 'Optional Android 16+ toggle for high-risk users to block sideloading and weak networks.',
        status: aapmOn ? CheckupItemStatus.pass : CheckupItemStatus.info,
        actionLabel: 'Settings',
        actionType: 'security',
      ));
    }

    // Sort: critical -> warn -> info -> pass
    int statusOrder(CheckupItemStatus s) {
      switch (s) {
        case CheckupItemStatus.critical:
          return 0;
        case CheckupItemStatus.warn:
          return 1;
        case CheckupItemStatus.info:
          return 2;
        case CheckupItemStatus.pass:
          return 3;
      }
    }

    items.sort((a, b) => statusOrder(a.status).compareTo(statusOrder(b.status)));

    final clamped = score.clamp(0, 100);
    final attention = items
        .where((i) =>
            i.status == CheckupItemStatus.critical ||
            i.status == CheckupItemStatus.warn)
        .length;
    final label = clamped >= 85
        ? 'Healthy'
        : clamped >= 65
            ? 'Good — minor tweaks'
            : clamped >= 40
                ? 'Needs attention'
                : 'At risk';

    return DeviceCheckupReport(
      score: clamped,
      overallLabel: label,
      attentionCount: attention,
      items: items,
      deviceLabel: deviceLabel.isEmpty ? 'Android device' : deviceLabel,
      osLabel: osLabel,
      securityPatch: patch.isEmpty ? 'Unknown' : patch,
    );
  }

  /// Evaluates current clipboard text on demand (never runs in the background).
  static ClipboardRiskResult inspectClipboardText(String? raw) {
    final text = raw?.trim() ?? '';
    if (text.isEmpty) {
      return const ClipboardRiskResult(
        empty: true,
        suspicious: false,
        category: 'empty',
        detail: 'Your clipboard is currently empty.',
        preview: '',
      );
    }

    final preview = text.length > 80 ? '${text.substring(0, 80)}…' : text;
    final lower = text.toLowerCase();

    final isClickFix = RegExp(
      r'(powershell|invoke-webrequest|\biex\b|mshta|bitsadmin|certutil|curl\s+.+\|\s*(sh|bash)|wget\s+.+\|\s*(sh|bash)|cmd\s+/c)',
    ).hasMatch(lower);
    if (isClickFix) {
      return ClipboardRiskResult(
        empty: false,
        suspicious: true,
        category: 'clickfix',
        detail:
            'Clipboard contains a command-line script! This matches common ClickFix attacks — do NOT paste it into a terminal or Run box.',
        preview: preview,
      );
    }

    final isCrypto = RegExp(
      r'^(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40}|T[A-Za-z1-9]{33})$',
    ).hasMatch(text);
    if (isCrypto) {
      return ClipboardRiskResult(
        empty: false,
        suspicious: false,
        category: 'crypto',
        detail:
            'Clipboard holds a cryptocurrency wallet address. Always double-check the first and last 6 characters before sending funds.',
        preview: preview,
      );
    }

    if (lower.startsWith('http://') || lower.startsWith('https://')) {
      return ClipboardRiskResult(
        empty: false,
        suspicious: false,
        category: 'url',
        detail:
            'Clipboard holds a link. Scan it in URL Check before opening if you did not copy it yourself.',
        preview: preview,
      );
    }

    if (!text.contains(' ') && text.length >= 16) {
      return ClipboardRiskResult(
        empty: false,
        suspicious: false,
        category: 'long_secret',
        detail:
            'Clipboard holds a long token or possible password/API key. Clear it after pasting so other apps cannot read it.',
        preview: '${text.substring(0, 4)}••••••${text.substring(text.length - 4)}',
      );
    }

    return ClipboardRiskResult(
      empty: false,
      suspicious: false,
      category: 'safe_text',
      detail: 'Normal text in clipboard. Clear it if it contains private info.',
      preview: preview,
    );
  }
}
