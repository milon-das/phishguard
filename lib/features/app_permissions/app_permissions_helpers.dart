part of cybersecurity_toolkit;

enum PermissionRiskTier { critical, sensitive, info, background }

enum InstallerCategory { system, playStore, oemStore, sideloaded, unknownSource }

enum AppWarningSeverity { high, medium }

class PermissionMeta {
  final String canonicalKey;
  final String friendlyTitle;
  final String friendlyDescription;
  final String? exampleContext;
  final PermissionRiskTier tier;
  final String iconKey;

  const PermissionMeta({
    required this.canonicalKey,
    required this.friendlyTitle,
    required this.friendlyDescription,
    required this.tier,
    required this.iconKey,
    this.exampleContext,
  });
}

class AppRiskWarning {
  final AppWarningSeverity severity;
  final String title;
  final String explanation;

  const AppRiskWarning({
    required this.severity,
    required this.title,
    required this.explanation,
  });
}

class AppPermissionsSummary {
  final InstallerCategory installerCategory;
  final bool isSideloaded;
  final Set<String> grantedKeys;
  final Set<String> activeHighControlKeys;
  final List<AppRiskWarning> warnings;
  final List<String> highlightBadges;

  const AppPermissionsSummary({
    required this.installerCategory,
    required this.isSideloaded,
    required this.grantedKeys,
    required this.activeHighControlKeys,
    required this.warnings,
    required this.highlightBadges,
  });

  bool get hasHighControl => activeHighControlKeys.isNotEmpty;
  bool get hasHighWarning =>
      warnings.any((w) => w.severity == AppWarningSeverity.high);
  bool get needsReview =>
      warnings.isNotEmpty ||
      hasHighControl ||
      (isSideloaded &&
          grantedKeys.any(AppPermissionsHelpers.sensitiveOrCriticalFilterKeys.contains));

  int get sortPriority {
    if (hasHighWarning) return 0;
    if (hasHighControl) return 1;
    if (needsReview) return 2;
    if (isSideloaded) return 3;
    return 4;
  }
}

class AppPermissionsHelpers {
  static const Set<String> _oemStorePackages = <String>{
    'com.sec.android.app.samsungapps',
    'com.huawei.appmarket',
    'com.xiaomi.mipicks',
    'com.xiaomi.discover',
    'com.oppo.market',
    'com.heytap.market',
    'com.vivo.appstore',
    'com.oneplus.market',
    'com.amazon.venezuela',
  };

  static const Set<String> highControlPrivilegeKeys = <String>{
    'accessibility_service',
    'notification_listener',
    'device_admin',
    'display_over_other_apps',
    'all_files_access',
    'install_unknown_apps',
  };

  static const Set<String> sensitiveOrCriticalFilterKeys = <String>{
    'camera',
    'microphone',
    'sms',
    'call_log',
    'phone_calls',
    'location_background',
    'location_precise',
    'contacts',
    'photos_full',
    'all_files',
    'install_apps',
    'overlay',
  };

  static const List<(String key, String label)> quickFilterOptions = <(String, String)>[
    ('accessibility_service', 'Accessibility'),
    ('notification_listener', 'Notifications'),
    ('overlay', 'Over Apps'),
    ('sms', 'SMS / OTP'),
    ('microphone', 'Microphone'),
    ('camera', 'Camera'),
    ('location_background', 'Always Location'),
    ('location_precise', 'Location'),
    ('contacts', 'Contacts'),
    ('call_log', 'Call Log'),
    ('all_files', 'All Files'),
    ('install_apps', 'Install Apps'),
  ];

  static InstallerCategory classifyInstaller({
    required String installerPackage,
    required bool isSystem,
  }) {
    if (isSystem) return InstallerCategory.system;
    final pkg = installerPackage.trim().toLowerCase();
    if (pkg == 'com.android.vending') return InstallerCategory.playStore;
    if (_oemStorePackages.contains(pkg)) return InstallerCategory.oemStore;
    if (pkg.isEmpty) return InstallerCategory.unknownSource;
    return InstallerCategory.sideloaded;
  }

  static String installerCategoryLabel(
    InstallerCategory category,
    String fallbackInstaller,
  ) {
    switch (category) {
      case InstallerCategory.system:
        return 'Pre-installed system app';
      case InstallerCategory.playStore:
        return 'Google Play Store';
      case InstallerCategory.oemStore:
        return fallbackInstaller.isNotEmpty ? fallbackInstaller : 'Device app store';
      case InstallerCategory.sideloaded:
        return fallbackInstaller.isNotEmpty
            ? 'Sideloaded ($fallbackInstaller)'
            : 'Sideloaded (outside Play Store)';
      case InstallerCategory.unknownSource:
        return 'Unknown source (outside Play Store)';
    }
  }

  static String privilegeFriendlyTitle(String key, String fallback) {
    switch (key) {
      case 'accessibility_service':
        return 'Screen control (Accessibility)';
      case 'notification_listener':
        return 'Read all notifications (incl. OTP)';
      case 'device_admin':
        return 'Device administrator';
      case 'display_over_other_apps':
        return 'Display over other apps';
      case 'all_files_access':
        return 'All files access';
      case 'install_unknown_apps':
        return 'Install other apps';
      case 'usage_access':
        return 'App usage tracking';
      case 'write_settings':
        return 'Modify system settings';
      case 'battery_unrestricted':
        return 'Unrestricted background battery';
      default:
        return fallback;
    }
  }

  static PermissionRiskTier privilegeTier(String key) {
    switch (key) {
      case 'accessibility_service':
      case 'notification_listener':
      case 'device_admin':
      case 'display_over_other_apps':
      case 'all_files_access':
      case 'install_unknown_apps':
        return PermissionRiskTier.critical;
      case 'usage_access':
      case 'write_settings':
        return PermissionRiskTier.sensitive;
      default:
        return PermissionRiskTier.info;
    }
  }

  /// Maps an Android permission string to a clear, plain-English category and
  /// impact tier.
  static PermissionMeta classifyPermission({
    required String name,
    String label = '',
    String description = '',
    String protection = 'unknown',
    bool hasPartialPhotosOnly = false,
  }) {
    final upper = name.toUpperCase();
    final suffix = upper.contains('.') ? upper.substring(upper.lastIndexOf('.') + 1) : upper;

    if (suffix == 'READ_SMS' ||
        suffix == 'RECEIVE_SMS' ||
        suffix == 'SEND_SMS' ||
        suffix == 'RECEIVE_MMS' ||
        suffix == 'RECEIVE_WAP_PUSH') {
      return const PermissionMeta(
        canonicalKey: 'sms',
        friendlyTitle: 'Text messages (SMS)',
        friendlyDescription:
            'Can read, receive, or send SMS messages — including bank and login OTP codes.',
        exampleContext: 'Expected for your Messages app, risky for most other apps.',
        tier: PermissionRiskTier.critical,
        iconKey: 'sms',
      );
    }
    if (suffix == 'READ_CALL_LOG' ||
        suffix == 'WRITE_CALL_LOG' ||
        suffix == 'PROCESS_OUTGOING_CALLS') {
      return const PermissionMeta(
        canonicalKey: 'call_log',
        friendlyTitle: 'Call history',
        friendlyDescription: 'Can read or modify your incoming and outgoing call log.',
        exampleContext: 'Expected for Phone apps, unusual for games or utilities.',
        tier: PermissionRiskTier.critical,
        iconKey: 'call',
      );
    }
    if (suffix == 'ACCESS_BACKGROUND_LOCATION') {
      return const PermissionMeta(
        canonicalKey: 'location_background',
        friendlyTitle: 'Location (all the time)',
        friendlyDescription:
            'Can track your exact location in the background even when the app is closed.',
        exampleContext: 'Only truly needed by navigation, family safety, or fitness trackers.',
        tier: PermissionRiskTier.critical,
        iconKey: 'location_always',
      );
    }
    if (suffix == 'MANAGE_EXTERNAL_STORAGE') {
      return const PermissionMeta(
        canonicalKey: 'all_files',
        friendlyTitle: 'All files access',
        friendlyDescription:
            'Can read, change, or delete nearly any file stored on your phone.',
        exampleContext: 'Normal for file managers or backup apps, rare for others.',
        tier: PermissionRiskTier.critical,
        iconKey: 'files',
      );
    }
    if (suffix == 'SYSTEM_ALERT_WINDOW') {
      return const PermissionMeta(
        canonicalKey: 'overlay',
        friendlyTitle: 'Display over other apps',
        friendlyDescription:
            'Can draw windows or fake login screens directly on top of other apps.',
        exampleContext: 'Used by chat bubbles/screen tools, also abused in banking scams.',
        tier: PermissionRiskTier.critical,
        iconKey: 'overlay',
      );
    }
    if (suffix == 'REQUEST_INSTALL_PACKAGES' || suffix == 'INSTALL_PACKAGES') {
      return const PermissionMeta(
        canonicalKey: 'install_apps',
        friendlyTitle: 'Install other apps',
        friendlyDescription:
            'Can request installing APKs from outside the Google Play Store.',
        exampleContext: 'Expected for browsers or app stores, unusual for ordinary apps.',
        tier: PermissionRiskTier.critical,
        iconKey: 'install',
      );
    }
    if (suffix == 'BIND_ACCESSIBILITY_SERVICE') {
      return const PermissionMeta(
        canonicalKey: 'accessibility_service',
        friendlyTitle: 'Screen control (Accessibility)',
        friendlyDescription:
            'Can read everything on your screen and tap buttons on your behalf when turned on.',
        exampleContext: 'Intended for assistive tools — #1 feature abused by banking malware.',
        tier: PermissionRiskTier.critical,
        iconKey: 'accessibility',
      );
    }
    if (suffix == 'BIND_NOTIFICATION_LISTENER_SERVICE') {
      return const PermissionMeta(
        canonicalKey: 'notification_listener',
        friendlyTitle: 'Read all notifications',
        friendlyDescription:
            'Can silently read incoming notifications, including 2FA/OTP codes and chats.',
        exampleContext: 'Normal for smartwatches or notification managers.',
        tier: PermissionRiskTier.critical,
        iconKey: 'notifications_alert',
      );
    }
    if (suffix == 'CALL_PHONE' || suffix == 'ANSWER_PHONE_CALLS') {
      return const PermissionMeta(
        canonicalKey: 'phone_calls',
        friendlyTitle: 'Make or answer calls',
        friendlyDescription: 'Can place or answer phone calls without going through the dialer.',
        tier: PermissionRiskTier.critical,
        iconKey: 'call',
      );
    }
    if (suffix == 'CAMERA') {
      return const PermissionMeta(
        canonicalKey: 'camera',
        friendlyTitle: 'Camera',
        friendlyDescription: 'Can take photos and record videos.',
        exampleContext: 'Normal for camera, QR, or video-call apps; unusual for calculators.',
        tier: PermissionRiskTier.sensitive,
        iconKey: 'camera',
      );
    }
    if (suffix == 'RECORD_AUDIO') {
      return const PermissionMeta(
        canonicalKey: 'microphone',
        friendlyTitle: 'Microphone',
        friendlyDescription: 'Can listen and record audio from your phone microphone.',
        exampleContext: 'Normal for calls, voice notes, or recorders; unusual for others.',
        tier: PermissionRiskTier.sensitive,
        iconKey: 'mic',
      );
    }
    if (suffix == 'ACCESS_FINE_LOCATION') {
      return const PermissionMeta(
        canonicalKey: 'location_precise',
        friendlyTitle: 'Precise location',
        friendlyDescription: 'Can see your exact GPS location while using the app.',
        exampleContext: 'Expected for maps, rides, or delivery apps.',
        tier: PermissionRiskTier.sensitive,
        iconKey: 'location',
      );
    }
    if (suffix == 'ACCESS_COARSE_LOCATION') {
      return const PermissionMeta(
        canonicalKey: 'location_approx',
        friendlyTitle: 'Approximate location',
        friendlyDescription: 'Can estimate your general area (city/neighborhood).',
        tier: PermissionRiskTier.sensitive,
        iconKey: 'location',
      );
    }
    if (suffix == 'READ_CONTACTS' || suffix == 'WRITE_CONTACTS') {
      return const PermissionMeta(
        canonicalKey: 'contacts',
        friendlyTitle: 'Contacts',
        friendlyDescription: 'Can read or edit phone numbers and names in your address book.',
        tier: PermissionRiskTier.sensitive,
        iconKey: 'contacts',
      );
    }
    if (suffix == 'READ_CALENDAR' || suffix == 'WRITE_CALENDAR') {
      return const PermissionMeta(
        canonicalKey: 'calendar',
        friendlyTitle: 'Calendar',
        friendlyDescription: 'Can read or change events saved in your calendar.',
        tier: PermissionRiskTier.sensitive,
        iconKey: 'calendar',
      );
    }
    if (suffix == 'READ_MEDIA_IMAGES' ||
        suffix == 'READ_MEDIA_VIDEO' ||
        suffix == 'READ_EXTERNAL_STORAGE' ||
        suffix == 'WRITE_EXTERNAL_STORAGE') {
      if (hasPartialPhotosOnly &&
          (suffix == 'READ_MEDIA_IMAGES' || suffix == 'READ_MEDIA_VIDEO')) {
        return const PermissionMeta(
          canonicalKey: 'photos_selected',
          friendlyTitle: 'Selected photos only',
          friendlyDescription:
              'Can only view the specific photos or videos you chose to share.',
          tier: PermissionRiskTier.info,
          iconKey: 'photos',
        );
      }
      return const PermissionMeta(
        canonicalKey: 'photos_full',
        friendlyTitle: 'Photos & media files',
        friendlyDescription: 'Can read photos, videos, or shared storage files.',
        tier: PermissionRiskTier.sensitive,
        iconKey: 'photos',
      );
    }
    if (suffix == 'READ_MEDIA_VISUAL_USER_SELECTED') {
      return const PermissionMeta(
        canonicalKey: 'photos_selected',
        friendlyTitle: 'Selected photos only',
        friendlyDescription:
            'Android 14+ limited access — only photos/videos you explicitly picked.',
        tier: PermissionRiskTier.info,
        iconKey: 'photos',
      );
    }
    if (suffix == 'READ_MEDIA_AUDIO') {
      return const PermissionMeta(
        canonicalKey: 'audio_files',
        friendlyTitle: 'Music & audio files',
        friendlyDescription: 'Can read music, recordings, and audio files on the device.',
        tier: PermissionRiskTier.sensitive,
        iconKey: 'audio',
      );
    }
    if (suffix == 'BODY_SENSORS' || suffix == 'BODY_SENSORS_BACKGROUND') {
      return const PermissionMeta(
        canonicalKey: 'body_sensors',
        friendlyTitle: 'Health / body sensors',
        friendlyDescription: 'Can read heart-rate or other health sensor readings.',
        tier: PermissionRiskTier.sensitive,
        iconKey: 'health',
      );
    }
    if (suffix == 'ACTIVITY_RECOGNITION') {
      return const PermissionMeta(
        canonicalKey: 'activity',
        friendlyTitle: 'Physical activity',
        friendlyDescription: 'Can tell whether you are walking, cycling, or driving.',
        tier: PermissionRiskTier.info,
        iconKey: 'activity',
      );
    }
    if (suffix == 'QUERY_ALL_PACKAGES') {
      return const PermissionMeta(
        canonicalKey: 'query_all_packages',
        friendlyTitle: 'See all installed apps',
        friendlyDescription:
            'Can view the full list of apps on your phone (including banking or security apps).',
        exampleContext: 'Expected for launchers, file managers, or security tools.',
        tier: PermissionRiskTier.info,
        iconKey: 'apps',
      );
    }
    if (suffix == 'POST_NOTIFICATIONS') {
      return const PermissionMeta(
        canonicalKey: 'notifications',
        friendlyTitle: 'Show notifications',
        friendlyDescription: 'Can send alerts and notifications to your screen.',
        tier: PermissionRiskTier.info,
        iconKey: 'bell',
      );
    }
    if (suffix == 'READ_PHONE_STATE' || suffix == 'READ_PHONE_NUMBERS') {
      return const PermissionMeta(
        canonicalKey: 'phone_state',
        friendlyTitle: 'Phone & network info',
        friendlyDescription: 'Can read SIM/carrier status or phone number.',
        tier: PermissionRiskTier.info,
        iconKey: 'phone_info',
      );
    }
    if (suffix == 'BLUETOOTH_SCAN' ||
        suffix == 'BLUETOOTH_CONNECT' ||
        suffix == 'NEARBY_WIFI_DEVICES') {
      return const PermissionMeta(
        canonicalKey: 'nearby_devices',
        friendlyTitle: 'Nearby devices',
        friendlyDescription: 'Can discover or connect to nearby Bluetooth or Wi-Fi devices.',
        tier: PermissionRiskTier.info,
        iconKey: 'bluetooth',
      );
    }
    if (suffix == 'USE_FULL_SCREEN_INTENT') {
      return const PermissionMeta(
        canonicalKey: 'full_screen_intent',
        friendlyTitle: 'Full-screen popups',
        friendlyDescription: 'Can display full-screen alerts (like alarms or incoming calls).',
        tier: PermissionRiskTier.info,
        iconKey: 'overlay',
      );
    }
    if (suffix == 'WRITE_SETTINGS') {
      return const PermissionMeta(
        canonicalKey: 'write_settings',
        friendlyTitle: 'Modify system settings',
        friendlyDescription: 'Can change brightness, ringtone, or other system settings.',
        tier: PermissionRiskTier.sensitive,
        iconKey: 'settings',
      );
    }
    if (suffix == 'PACKAGE_USAGE_STATS') {
      return const PermissionMeta(
        canonicalKey: 'usage_access',
        friendlyTitle: 'App usage tracking',
        friendlyDescription: 'Can see which apps you open and how long you use them.',
        tier: PermissionRiskTier.sensitive,
        iconKey: 'usage',
      );
    }
    if (suffix == 'GET_ACCOUNTS') {
      return const PermissionMeta(
        canonicalKey: 'accounts',
        friendlyTitle: 'Find accounts on device',
        friendlyDescription: 'Can see account names registered on this phone.',
        tier: PermissionRiskTier.info,
        iconKey: 'contacts',
      );
    }
    if (suffix == 'USE_BIOMETRIC' || suffix == 'USE_FINGERPRINT') {
      return const PermissionMeta(
        canonicalKey: 'biometric',
        friendlyTitle: 'Fingerprint / face unlock',
        friendlyDescription: 'Uses Android biometrics to confirm your identity.',
        tier: PermissionRiskTier.info,
        iconKey: 'biometric',
      );
    }

    // Everyday plumbing / internal / dynamic receiver permissions go to Background.
    final isPlumbing = upper.contains('DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION') ||
        upper.contains('C2DM') ||
        upper.contains('AD_ID') ||
        upper.contains('BILLING') ||
        upper.contains('BIND_GET_INSTALL_REFERRER_SERVICE') ||
        upper.contains('WAKE_LOCK') ||
        upper.contains('VIBRATE') ||
        upper.contains('INTERNET') ||
        upper.contains('ACCESS_NETWORK_STATE') ||
        upper.contains('ACCESS_WIFI_STATE') ||
        upper.contains('RECEIVE_BOOT_COMPLETED') ||
        upper.contains('FOREGROUND_SERVICE') ||
        upper.contains('SCHEDULE_EXACT_ALARM') ||
        upper.contains('CHANGE_WIFI_STATE') ||
        upper.contains('CHANGE_NETWORK_STATE') ||
        upper.contains('FLASHLIGHT') ||
        upper.contains('MODIFY_AUDIO_SETTINGS') ||
        upper.contains('SET_WALLPAPER') ||
        upper.contains('REORDER_TASKS') ||
        protection == 'normal' ||
        protection == 'signature';

    if (isPlumbing) {
      return PermissionMeta(
        canonicalKey: suffix.toLowerCase(),
        friendlyTitle: _readableFallbackTitle(suffix, label),
        friendlyDescription: description.trim().isNotEmpty
            ? description.trim()
            : 'Standard background permission used by normal Android apps.',
        tier: PermissionRiskTier.background,
        iconKey: 'plumbing',
      );
    }

    if (protection == 'runtime') {
      return PermissionMeta(
        canonicalKey: suffix.toLowerCase(),
        friendlyTitle: _readableFallbackTitle(suffix, label),
        friendlyDescription: description.trim().isNotEmpty
            ? description.trim()
            : 'Runtime permission reported by Android.',
        tier: PermissionRiskTier.sensitive,
        iconKey: 'shield',
      );
    }

    return PermissionMeta(
      canonicalKey: suffix.toLowerCase(),
      friendlyTitle: _readableFallbackTitle(suffix, label),
      friendlyDescription: description.trim().isNotEmpty
          ? description.trim()
          : 'App or device-specific permission.',
      tier: PermissionRiskTier.background,
      iconKey: 'plumbing',
    );
  }

  static String _readableFallbackTitle(String suffix, String providedLabel) {
    final trimmed = providedLabel.trim();
    if (trimmed.isNotEmpty && !trimmed.contains('.') && trimmed == trimmed) {
      // If Android gave a clean human label (not ALL_CAPS_CONST), use it.
      if (trimmed != trimmed.toUpperCase()) return trimmed;
    }
    final words = suffix
        .toLowerCase()
        .split('_')
        .where((w) => w.isNotEmpty)
        .map((w) => '${w[0].toUpperCase()}${w.substring(1)}')
        .toList();
    return words.isEmpty ? 'Permission' : words.join(' ');
  }

  /// Detects risky combinations of permissions and privileges using honest
  /// impact descriptions (never accusing an app of being malware outright).
  static List<AppRiskWarning> evaluateComboWarnings({
    required bool isSystem,
    required InstallerCategory installerCategory,
    required int targetSdk,
    required Set<String> grantedKeys,
    required Set<String> activePrivileges,
  }) {
    if (isSystem) return const <AppRiskWarning>[];
    final warnings = <AppRiskWarning>[];
    final isOutsideStore = installerCategory == InstallerCategory.sideloaded ||
        installerCategory == InstallerCategory.unknownSource;

    final hasAccessibility = activePrivileges.contains('accessibility_service');
    final hasNotification = activePrivileges.contains('notification_listener');
    final hasOverlay = activePrivileges.contains('display_over_other_apps');
    final hasDeviceAdmin = activePrivileges.contains('device_admin');
    final hasInstallApps =
        activePrivileges.contains('install_unknown_apps') ||
        grantedKeys.contains('install_apps');
    final hasSms = grantedKeys.contains('sms');
    final hasQueryAll = grantedKeys.contains('query_all_packages');

    if (hasAccessibility && hasOverlay) {
      warnings.add(const AppRiskWarning(
        severity: AppWarningSeverity.high,
        title: 'Screen control + overlay enabled',
        explanation:
            'This app can read/tap your screen AND draw over other apps. This combination is heavily abused by banking scams to show fake login screens.',
      ));
    }
    if (hasAccessibility && (hasNotification || hasSms)) {
      warnings.add(const AppRiskWarning(
        severity: AppWarningSeverity.high,
        title: 'Screen control + OTP/message access',
        explanation:
            'This app can control your screen AND read notifications or text messages (including 2FA/OTP codes).',
      ));
    }
    if (isOutsideStore &&
        (hasAccessibility || hasNotification || hasDeviceAdmin || hasOverlay || hasSms)) {
      warnings.add(const AppRiskWarning(
        severity: AppWarningSeverity.high,
        title: 'Installed outside Google Play with high-control access',
        explanation:
            'Sideloaded apps bypass Play Store review. Only keep Accessibility, Notification, SMS, Overlay, or Device Admin enabled if you completely trust the developer.',
      ));
    }
    if (hasSms && hasQueryAll) {
      warnings.add(const AppRiskWarning(
        severity: AppWarningSeverity.high,
        title: 'Can list all apps + read SMS/OTP',
        explanation:
            'This app can see which banking or social apps you use AND read text messages containing verification codes.',
      ));
    }
    if (hasInstallApps && hasQueryAll) {
      warnings.add(const AppRiskWarning(
        severity: AppWarningSeverity.medium,
        title: 'Can list all apps + install new apps',
        explanation:
            'This app can inventory installed apps and request installing APKs from outside Google Play.',
      ));
    }
    if (hasDeviceAdmin) {
      warnings.add(const AppRiskWarning(
        severity: AppWarningSeverity.medium,
        title: 'Active Device Administrator',
        explanation:
            'Device Admin makes an app harder to uninstall until you turn it off inside Android Security settings.',
      ));
    }
    if (targetSdk > 0 && targetSdk < 33) {
      warnings.add(AppRiskWarning(
        severity: AppWarningSeverity.medium,
        title: 'Targets an older Android version (API $targetSdk)',
        explanation:
            'Older target apps bypass some newer Android privacy protections introduced in Android 13–16.',
      ));
    }

    return warnings;
  }

  static AppPermissionsSummary summarizeApp(InstalledAppInfo app) {
    final installerCategory = classifyInstaller(
      installerPackage: app.installerPackage,
      isSystem: app.isSystem,
    );
    final isSideloaded = installerCategory == InstallerCategory.sideloaded ||
        installerCategory == InstallerCategory.unknownSource;

    final grantedSet = app.grantedPermissions.map((e) => e.toUpperCase()).toSet();
    final hasPartialOnly =
        grantedSet.contains('ANDROID.PERMISSION.READ_MEDIA_VISUAL_USER_SELECTED') &&
            !grantedSet.contains('ANDROID.PERMISSION.READ_MEDIA_IMAGES') &&
            !grantedSet.contains('ANDROID.PERMISSION.READ_MEDIA_VIDEO');

    final grantedKeys = <String>{};
    for (final permName in app.grantedPermissions) {
      final meta = classifyPermission(
        name: permName,
        hasPartialPhotosOnly: hasPartialOnly,
      );
      if (meta.tier == PermissionRiskTier.critical ||
          meta.tier == PermissionRiskTier.sensitive ||
          meta.canonicalKey == 'query_all_packages') {
        grantedKeys.add(meta.canonicalKey);
      }
    }

    final activeHighControl = app.activePrivileges
        .where(highControlPrivilegeKeys.contains)
        .toSet();
    if (activeHighControl.contains('display_over_other_apps')) {
      grantedKeys.add('overlay');
    }
    if (activeHighControl.contains('all_files_access')) {
      grantedKeys.add('all_files');
    }
    if (activeHighControl.contains('install_unknown_apps')) {
      grantedKeys.add('install_apps');
    }
    grantedKeys.addAll(activeHighControl);

    final warnings = evaluateComboWarnings(
      isSystem: app.isSystem,
      installerCategory: installerCategory,
      targetSdk: app.targetSdk,
      grantedKeys: grantedKeys,
      activePrivileges: app.activePrivileges.toSet(),
    );

    final badges = <String>[];
    if (activeHighControl.contains('accessibility_service')) badges.add('Accessibility');
    if (activeHighControl.contains('notification_listener')) badges.add('Notifications');
    if (activeHighControl.contains('device_admin')) badges.add('Admin');
    if (activeHighControl.contains('display_over_other_apps')) badges.add('Over Apps');
    if (grantedKeys.contains('sms')) badges.add('SMS');
    if (grantedKeys.contains('location_background')) badges.add('Always Loc');
    if (grantedKeys.contains('microphone')) badges.add('Mic');
    if (grantedKeys.contains('camera')) badges.add('Camera');
    if (grantedKeys.contains('call_log')) badges.add('Call Log');
    if (grantedKeys.contains('contacts')) badges.add('Contacts');
    if (activeHighControl.contains('all_files_access')) badges.add('All Files');
    if (activeHighControl.contains('install_unknown_apps')) badges.add('Install APKs');

    return AppPermissionsSummary(
      installerCategory: installerCategory,
      isSideloaded: isSideloaded,
      grantedKeys: grantedKeys,
      activeHighControlKeys: activeHighControl,
      warnings: warnings,
      highlightBadges: badges,
    );
  }
}
