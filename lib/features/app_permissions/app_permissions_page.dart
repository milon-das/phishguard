part of cybersecurity_toolkit;

class InstalledAppInfo {
  final String packageName;
  final String appName;
  final String versionName;
  final int versionCode;
  final bool isSystem;
  final bool enabled;
  final bool launchable;
  final int targetSdk;
  final int firstInstallTime;
  final int lastUpdateTime;
  final String installer;
  final String installerPackage;
  final List<String> grantedPermissions;
  final List<String> activePrivileges;

  const InstalledAppInfo({
    required this.packageName,
    required this.appName,
    required this.versionName,
    required this.versionCode,
    required this.isSystem,
    required this.enabled,
    required this.launchable,
    required this.targetSdk,
    required this.firstInstallTime,
    required this.lastUpdateTime,
    required this.installer,
    this.installerPackage = '',
    this.grantedPermissions = const <String>[],
    this.activePrivileges = const <String>[],
  });

  factory InstalledAppInfo.fromMap(Map<dynamic, dynamic> map) {
    int asInt(dynamic value) => value is int ? value : int.tryParse('$value') ?? 0;
    List<String> asStringList(dynamic value) {
      if (value is List) {
        return value.map((e) => '$e').where((e) => e.isNotEmpty).toList();
      }
      return const <String>[];
    }

    return InstalledAppInfo(
      packageName: '${map['packageName'] ?? ''}',
      appName: '${map['appName'] ?? map['packageName'] ?? 'Unknown app'}',
      versionName: '${map['versionName'] ?? 'Unknown'}',
      versionCode: asInt(map['versionCode']),
      isSystem: map['isSystem'] == true,
      enabled: map['enabled'] != false,
      launchable: map['launchable'] == true,
      targetSdk: asInt(map['targetSdk']),
      firstInstallTime: asInt(map['firstInstallTime']),
      lastUpdateTime: asInt(map['lastUpdateTime']),
      installer: '${map['installer'] ?? 'Unknown source'}',
      installerPackage: '${map['installerPackage'] ?? ''}',
      grantedPermissions: asStringList(map['grantedPermissions']),
      activePrivileges: asStringList(map['activePrivileges']),
    );
  }
}

class AppPermissionInfo {
  final String name;
  final String label;
  final String description;
  final bool granted;
  final String protection;

  const AppPermissionInfo({
    required this.name,
    required this.label,
    required this.description,
    required this.granted,
    required this.protection,
  });

  factory AppPermissionInfo.fromMap(Map<dynamic, dynamic> map) {
    return AppPermissionInfo(
      name: '${map['name'] ?? ''}',
      label: '${map['label'] ?? map['name'] ?? 'Permission'}',
      description: '${map['description'] ?? ''}',
      granted: map['granted'] == true,
      protection: '${map['protection'] ?? 'unknown'}',
    );
  }
}

class AppPrivilegeInfo {
  final String key;
  final String label;
  final String description;
  final bool active;
  final String status;

  const AppPrivilegeInfo({
    required this.key,
    required this.label,
    required this.description,
    required this.active,
    required this.status,
  });

  factory AppPrivilegeInfo.fromMap(Map<dynamic, dynamic> map) {
    return AppPrivilegeInfo(
      key: '${map['key'] ?? ''}',
      label: '${map['label'] ?? 'Special access'}',
      description: '${map['description'] ?? ''}',
      active: map['active'] == true,
      status: '${map['status'] ?? (map['active'] == true ? 'Allowed' : 'Not allowed')}',
    );
  }
}

class InspectedAppDetails {
  final InstalledAppInfo app;
  final List<AppPermissionInfo> permissions;
  final List<AppPrivilegeInfo> privileges;
  final Uint8List? icon;

  const InspectedAppDetails({
    required this.app,
    required this.permissions,
    required this.privileges,
    this.icon,
  });

  factory InspectedAppDetails.fromMap(Map<dynamic, dynamic> map) {
    final rawIcon = map['icon'];
    Uint8List? icon;
    if (rawIcon is Uint8List) {
      icon = rawIcon;
    } else if (rawIcon is List) {
      icon = Uint8List.fromList(rawIcon.cast<int>());
    }
    return InspectedAppDetails(
      app: InstalledAppInfo.fromMap(
        Map<dynamic, dynamic>.from(map['app'] as Map),
      ),
      permissions: ((map['permissions'] as List?) ?? const [])
          .whereType<Map>()
          .map((item) => AppPermissionInfo.fromMap(item))
          .toList(),
      privileges: ((map['privileges'] as List?) ?? const [])
          .whereType<Map>()
          .map((item) => AppPrivilegeInfo.fromMap(item))
          .toList(),
      icon: icon,
    );
  }
}

class DeviceInspectionService {
  static const MethodChannel _channel =
      MethodChannel('cybersecurity_toolkit/device_inspection');
  static final Map<String, Uint8List?> _iconCache = <String, Uint8List?>{};

  static List<InstalledAppInfo>? _cachedAllApps;
  static DateTime? _cachedAllAppsAt;
  static List<InstalledAppInfo>? _cachedUserApps;
  static DateTime? _cachedUserAppsAt;
  static const Duration _appsCacheTtl = Duration(minutes: 3);

  static void invalidateAppsCache() {
    _cachedAllApps = null;
    _cachedAllAppsAt = null;
    _cachedUserApps = null;
    _cachedUserAppsAt = null;
  }

  static Future<List<InstalledAppInfo>> getInstalledApps({
    bool includeSystem = true,
    bool forceRefresh = false,
  }) async {
    final now = DateTime.now();
    if (!forceRefresh) {
      if (includeSystem &&
          _cachedAllApps != null &&
          _cachedAllAppsAt != null &&
          now.difference(_cachedAllAppsAt!) < _appsCacheTtl) {
        return _cachedAllApps!;
      }
      if (!includeSystem) {
        if (_cachedUserApps != null &&
            _cachedUserAppsAt != null &&
            now.difference(_cachedUserAppsAt!) < _appsCacheTtl) {
          return _cachedUserApps!;
        }
        if (_cachedAllApps != null &&
            _cachedAllAppsAt != null &&
            now.difference(_cachedAllAppsAt!) < _appsCacheTtl) {
          return _cachedAllApps!.where((a) => !a.isSystem).toList(growable: false);
        }
      }
    }

    final result = await _channel.invokeListMethod<dynamic>(
      'getInstalledApps',
      {'includeSystem': includeSystem},
    );
    final parsed = (result ?? const [])
        .whereType<Map>()
        .map((item) => InstalledAppInfo.fromMap(item))
        .toList(growable: false);

    if (includeSystem) {
      _cachedAllApps = parsed;
      _cachedAllAppsAt = now;
      _cachedUserApps = parsed.where((a) => !a.isSystem).toList(growable: false);
      _cachedUserAppsAt = now;
    } else {
      _cachedUserApps = parsed;
      _cachedUserAppsAt = now;
    }
    return parsed;
  }

  static Future<Uint8List?> getAppIcon(String packageName) async {
    if (_iconCache.containsKey(packageName)) return _iconCache[packageName];
    try {
      final raw = await _channel.invokeMethod<dynamic>(
        'getAppIcon',
        {'packageName': packageName},
      );
      Uint8List? bytes;
      if (raw is Uint8List) {
        bytes = raw;
      } else if (raw is List) {
        bytes = Uint8List.fromList(raw.cast<int>());
      }
      _iconCache[packageName] = bytes;
      return bytes;
    } catch (_) {
      return null;
    }
  }

  static Future<Map<String, dynamic>?> getDevicePrivacyStatus() async {
    try {
      final raw = await _channel.invokeMapMethod<dynamic, dynamic>(
        'getDevicePrivacyStatus',
      );
      if (raw == null) return null;
      return raw.map((k, v) => MapEntry('$k', v));
    } catch (_) {
      return null;
    }
  }

  static Future<InspectedAppDetails> getAppDetails(String packageName) async {
    final result = await _channel.invokeMapMethod<dynamic, dynamic>(
      'getAppDetails',
      {'packageName': packageName},
    );
    if (result == null) {
      throw PlatformException(
        code: 'EMPTY_RESULT',
        message: 'Android returned no information for this app.',
      );
    }
    return InspectedAppDetails.fromMap(result);
  }

  static Future<void> openAppSettings(String packageName) {
    invalidateAppsCache();
    return _channel.invokeMethod<void>(
      'openAppSettings',
      {'packageName': packageName},
    );
  }

  static Future<void> openPrivacyDashboard() {
    return _channel.invokeMethod<void>('openPrivacyDashboard');
  }

  static Future<void> uninstallApp(String packageName) {
    invalidateAppsCache();
    return _channel.invokeMethod<void>(
      'uninstallApp',
      {'packageName': packageName},
    );
  }

  static Future<void> openWifiSettings() {
    return _channel.invokeMethod<void>('openWifiSettings');
  }

  static Future<void> openNetworkSettings() {
    return _channel.invokeMethod<void>('openNetworkSettings');
  }

  static Future<void> openVpnSettings() {
    return _channel.invokeMethod<void>('openVpnSettings');
  }

  static Future<Map<String, dynamic>> getNetworkSecurityDetails() async {
    try {
      final raw = await _channel.invokeMapMethod<dynamic, dynamic>(
        'getNetworkSecurityDetails',
      );
      if (raw == null) return const <String, dynamic>{};
      return raw.map((k, v) => MapEntry('$k', v));
    } catch (_) {
      return const <String, dynamic>{};
    }
  }

  static Future<Map<String, dynamic>> getDeviceSecurityCheckup() async {
    try {
      final raw = await _channel.invokeMapMethod<dynamic, dynamic>(
        'getDeviceSecurityCheckup',
      );
      if (raw == null) return const <String, dynamic>{};
      return raw.map((k, v) => MapEntry('$k', v));
    } catch (_) {
      return const <String, dynamic>{};
    }
  }

  static Future<void> openSecuritySettings() =>
      _channel.invokeMethod<void>('openSecuritySettings');

  static Future<void> openDeveloperSettings() =>
      _channel.invokeMethod<void>('openDeveloperSettings');

  static Future<void> openNfcSettings() =>
      _channel.invokeMethod<void>('openNfcSettings');

  static Future<void> openPlayProtectSettings() =>
      _channel.invokeMethod<void>('openPlayProtectSettings');
}

enum AppListFilter { needsReview, installed, sideloaded, all, system }

IconData _permissionIconData(String iconKey) {
  switch (iconKey) {
    case 'sms':
      return Icons.sms_outlined;
    case 'call':
      return Icons.call_outlined;
    case 'location_always':
      return Icons.share_location_rounded;
    case 'location':
      return Icons.location_on_outlined;
    case 'files':
      return Icons.folder_open_rounded;
    case 'overlay':
      return Icons.layers_outlined;
    case 'install':
      return Icons.install_mobile_rounded;
    case 'accessibility':
      return Icons.accessibility_new_rounded;
    case 'notifications_alert':
      return Icons.notifications_active_outlined;
    case 'camera':
      return Icons.camera_alt_outlined;
    case 'mic':
      return Icons.mic_none_rounded;
    case 'contacts':
      return Icons.contacts_outlined;
    case 'calendar':
      return Icons.calendar_today_outlined;
    case 'photos':
      return Icons.photo_library_outlined;
    case 'audio':
      return Icons.library_music_outlined;
    case 'health':
      return Icons.monitor_heart_outlined;
    case 'activity':
      return Icons.directions_walk_rounded;
    case 'apps':
      return Icons.apps_rounded;
    case 'bell':
      return Icons.notifications_none_rounded;
    case 'phone_info':
      return Icons.sim_card_outlined;
    case 'bluetooth':
      return Icons.bluetooth_rounded;
    case 'settings':
      return Icons.tune_rounded;
    case 'usage':
      return Icons.bar_chart_rounded;
    case 'biometric':
      return Icons.fingerprint_rounded;
    case 'shield':
      return Icons.shield_outlined;
    default:
      return Icons.settings_outlined;
  }
}

class _LazyAppIcon extends StatefulWidget {
  final String packageName;
  final bool isSystem;
  final double size;

  const _LazyAppIcon({
    required this.packageName,
    required this.isSystem,
    this.size = 44,
  });

  @override
  State<_LazyAppIcon> createState() => _LazyAppIconState();
}

class _LazyAppIconState extends State<_LazyAppIcon> {
  Uint8List? _bytes;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didUpdateWidget(covariant _LazyAppIcon oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.packageName != widget.packageName) {
      _bytes = null;
      _load();
    }
  }

  Future<void> _load() async {
    final cached = DeviceInspectionService._iconCache[widget.packageName];
    if (cached != null) {
      if (mounted) setState(() => _bytes = cached);
      return;
    }
    final data = await DeviceInspectionService.getAppIcon(widget.packageName);
    if (mounted && data != null) {
      setState(() => _bytes = data);
    }
  }

  @override
  Widget build(BuildContext context) {
    final bytes = _bytes;
    if (bytes != null) {
      return ClipRRect(
        borderRadius: BorderRadius.circular(12),
        child: Image.memory(
          bytes,
          width: widget.size,
          height: widget.size,
          cacheWidth: (widget.size * 3).round(),
          cacheHeight: (widget.size * 3).round(),
          fit: BoxFit.cover,
          gaplessPlayback: true,
        ),
      );
    }
    return Container(
      width: widget.size,
      height: widget.size,
      decoration: BoxDecoration(
        color: (widget.isSystem ? CyberPalette.cyan : CyberPalette.accent)
            .withOpacity(0.11),
        borderRadius: BorderRadius.circular(12),
      ),
      child: Icon(
        widget.isSystem
            ? Icons.settings_applications_rounded
            : Icons.apps_rounded,
        color: widget.isSystem ? CyberPalette.cyan : CyberPalette.accent,
        size: widget.size * 0.55,
      ),
    );
  }
}

class AppPermissionsPage extends StatefulWidget {
  const AppPermissionsPage({super.key});

  @override
  State<AppPermissionsPage> createState() => _AppPermissionsPageState();
}

class _AppPermissionsPageState extends State<AppPermissionsPage> {
  final TextEditingController _searchController = TextEditingController();
  List<InstalledAppInfo> _apps = const [];
  Map<String, AppPermissionsSummary> _summaries = const {};
  Map<String, dynamic>? _privacyStatus;
  bool _loading = true;
  String? _error;
  AppListFilter _filter = AppListFilter.installed;
  String? _activePermissionKey;

  @override
  void initState() {
    super.initState();
    _searchController.addListener(_refreshView);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _prepareAppInspection();
    });
  }

  @override
  void dispose() {
    _searchController
      ..removeListener(_refreshView)
      ..dispose();
    super.dispose();
  }

  void _refreshView() {
    if (mounted) setState(() {});
  }

  Future<void> _prepareAppInspection() async {
    final prefs = await SharedPreferences.getInstance();
    final accepted =
        prefs.getBool('app_permissions_disclosure_accepted') ?? false;
    if (!mounted) return;
    if (!accepted) {
      final continueReview = await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (context) => AlertDialog(
          backgroundColor: CyberPalette.surface,
          title: const Text(
            'Before you continue',
            style: TextStyle(color: CyberPalette.textPrimary),
          ),
          content: const Text(
            'To show App Permissions, Cybersecurity Toolkit needs to read the list of apps installed on this phone and the permission information Android provides for them. Everything stays on your phone — nothing is uploaded or saved in scan history.',
            style: TextStyle(
              color: CyberPalette.textSecondary,
              height: 1.45,
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Not now'),
            ),
            ElevatedButton(
              onPressed: () => Navigator.pop(context, true),
              child: const Text('Continue'),
            ),
          ],
        ),
      );
      if (continueReview != true) {
        if (mounted) Navigator.pop(context);
        return;
      }
      await prefs.setBool('app_permissions_disclosure_accepted', true);
    }
    await _loadApps();
  }

  Future<void> _loadApps({bool forceRefresh = false}) async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      if (!Platform.isAndroid) {
        throw PlatformException(
          code: 'ANDROID_ONLY',
          message: 'App Permissions currently works on Android only.',
        );
      }
      final results = await Future.wait<dynamic>([
        DeviceInspectionService.getInstalledApps(
          includeSystem: true,
          forceRefresh: forceRefresh,
        ),
        DeviceInspectionService.getDevicePrivacyStatus(),
      ]);
      final apps = results[0] as List<InstalledAppInfo>;
      final status = results[1] as Map<String, dynamic>?;
      final summaries = <String, AppPermissionsSummary>{
        for (final app in apps)
          app.packageName: AppPermissionsHelpers.summarizeApp(app),
      };

      final hasAnyReview = apps.any(
        (app) => !app.isSystem && (summaries[app.packageName]?.needsReview ?? false),
      );

      if (!mounted) return;
      setState(() {
        _apps = apps;
        _summaries = summaries;
        _privacyStatus = status;
        if (_filter == AppListFilter.installed && hasAnyReview && _activePermissionKey == null) {
          _filter = AppListFilter.needsReview;
        }
        _loading = false;
      });
    } on PlatformException catch (error) {
      if (!mounted) return;
      setState(() {
        _error = error.message ?? 'Android could not read the app list.';
        _loading = false;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _error = 'Could not load installed apps: $error';
        _loading = false;
      });
    }
  }

  Future<void> _openPrivacyDashboard() async {
    try {
      await DeviceInspectionService.openPrivacyDashboard();
    } on PlatformException catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(e.message ?? 'Could not open Privacy Dashboard.'),
          backgroundColor: Colors.orange,
        ),
      );
    }
  }

  List<InstalledAppInfo> get _userApps =>
      _apps.where((app) => !app.isSystem).toList();

  Map<String, int> _quickFilterCounts() {
    final counts = <String, int>{};
    for (final (key, _) in AppPermissionsHelpers.quickFilterOptions) {
      var n = 0;
      for (final app in _userApps) {
        if (_summaries[app.packageName]?.grantedKeys.contains(key) == true) {
          n++;
        }
      }
      if (n > 0) counts[key] = n;
    }
    return counts;
  }

  List<InstalledAppInfo> get _visibleApps {
    final query = _searchController.text.trim().toLowerCase();
    final permissionKey = _activePermissionKey;

    final filtered = _apps.where((app) {
      final summary = _summaries[app.packageName];
      if (permissionKey != null) {
        if (app.isSystem) return false;
        if (summary?.grantedKeys.contains(permissionKey) != true) return false;
      } else {
        switch (_filter) {
          case AppListFilter.needsReview:
            if (app.isSystem || summary?.needsReview != true) return false;
            break;
          case AppListFilter.installed:
            if (app.isSystem) return false;
            break;
          case AppListFilter.sideloaded:
            if (app.isSystem || summary?.isSideloaded != true) return false;
            break;
          case AppListFilter.system:
            if (!app.isSystem) return false;
            break;
          case AppListFilter.all:
            break;
        }
      }
      if (query.isEmpty) return true;
      return app.appName.toLowerCase().contains(query) ||
          app.packageName.toLowerCase().contains(query);
    }).toList();

    filtered.sort((a, b) {
      final sa = _summaries[a.packageName]?.sortPriority ?? 4;
      final sb = _summaries[b.packageName]?.sortPriority ?? 4;
      if (sa != sb) return sa.compareTo(sb);
      return a.appName.toLowerCase().compareTo(b.appName.toLowerCase());
    });
    return filtered;
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(
        title: const Text('App Permissions'),
        actions: [
          IconButton(
            tooltip: 'Open Android Privacy Dashboard',
            onPressed: _openPrivacyDashboard,
            icon: const Icon(Icons.timeline_rounded),
          ),
          IconButton(
            tooltip: 'Refresh app list',
            onPressed: _loading ? null : () => _loadApps(forceRefresh: true),
            icon: const Icon(Icons.refresh_rounded),
          ),
        ],
      ),
      body: SafeArea(
        child: _loading
            ? const Center(child: CircularProgressIndicator())
            : _error != null
                ? _buildError()
                : _buildOverviewAndList(),
      ),
    );
  }

  Widget _buildError() {
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Icon(
              Icons.mobile_off_rounded,
              color: CyberPalette.danger,
              size: 54,
            ),
            const SizedBox(height: 14),
            Text(
              _error!,
              textAlign: TextAlign.center,
              style: const TextStyle(
                color: CyberPalette.textSecondary,
                height: 1.45,
              ),
            ),
            const SizedBox(height: 18),
            ElevatedButton.icon(
              onPressed: () => _loadApps(forceRefresh: true),
              icon: const Icon(Icons.refresh_rounded),
              label: const Text('Try again'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildOverviewAndList() {
    final userApps = _userApps;
    final reviewCount = userApps
        .where((a) => _summaries[a.packageName]?.needsReview == true)
        .length;
    final highControlCount = userApps
        .where((a) => _summaries[a.packageName]?.hasHighControl == true)
        .length;
    final sideloadedCount = userApps
        .where((a) => _summaries[a.packageName]?.isSideloaded == true)
        .length;
    final systemCount = _apps.length - userApps.length;
    final quickCounts = _quickFilterCounts();
    final visibleApps = _visibleApps;

    final aapmSupported = _privacyStatus?['advancedProtectionSupported'] == true;
    final aapmEnabled = _privacyStatus?['advancedProtectionEnabled'] == true;

    return RefreshIndicator(
      onRefresh: () => _loadApps(forceRefresh: true),
      color: CyberPalette.accent,
      child: CustomScrollView(
        physics: const AlwaysScrollableScrollPhysics(),
        slivers: [
          SliverPadding(
            padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
            sliver: SliverToBoxAdapter(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Expanded(
                        child: _summaryStatCard(
                          icon: Icons.warning_amber_rounded,
                          title: 'High-control',
                          count: highControlCount,
                          subtitle: 'Screen / OTP / Admin',
                          accentColor: highControlCount > 0
                              ? CyberPalette.danger
                              : CyberPalette.success,
                          onTap: () => setState(() {
                            _activePermissionKey = null;
                            _filter = AppListFilter.needsReview;
                          }),
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: _summaryStatCard(
                          icon: Icons.install_mobile_rounded,
                          title: 'Outside Play',
                          count: sideloadedCount,
                          subtitle: 'Sideloaded / unknown',
                          accentColor: sideloadedCount > 0
                              ? CyberPalette.amber
                              : CyberPalette.success,
                          onTap: () => setState(() {
                            _activePermissionKey = null;
                            _filter = AppListFilter.sideloaded;
                          }),
                        ),
                      ),
                    ],
                  ),
                  if (aapmSupported) ...[
                    const SizedBox(height: 10),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
                      decoration: BoxDecoration(
                        color: (aapmEnabled ? CyberPalette.success : CyberPalette.amber)
                            .withOpacity(0.10),
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(
                          color: (aapmEnabled ? CyberPalette.success : CyberPalette.amber)
                              .withOpacity(0.45),
                        ),
                      ),
                      child: Row(
                        children: [
                          Icon(
                            aapmEnabled ? Icons.verified_user_rounded : Icons.security_rounded,
                            color: aapmEnabled ? CyberPalette.success : CyberPalette.amber,
                            size: 18,
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              aapmEnabled
                                  ? 'Android Advanced Protection Mode is ON'
                                  : 'Android Advanced Protection Mode is OFF',
                              style: TextStyle(
                                color: aapmEnabled ? CyberPalette.success : CyberPalette.amber,
                                fontSize: 12,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                  const SizedBox(height: 10),
                  InkWell(
                    onTap: _openPrivacyDashboard,
                    borderRadius: BorderRadius.circular(12),
                    child: Container(
                      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
                      decoration: BoxDecoration(
                        color: CyberPalette.surfaceRaised,
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: CyberPalette.outline.withOpacity(0.7)),
                      ),
                      child: const Row(
                        children: [
                          Icon(Icons.timeline_rounded, color: CyberPalette.accent, size: 20),
                          SizedBox(width: 10),
                          Expanded(
                            child: Text(
                              'Check when Camera, Mic & Location were actually used (Android Privacy Dashboard)',
                              style: TextStyle(
                                color: CyberPalette.textSecondary,
                                fontSize: 12,
                                height: 1.3,
                              ),
                            ),
                          ),
                          Icon(Icons.open_in_new_rounded,
                              color: CyberPalette.accentSoft, size: 16),
                        ],
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
          if (quickCounts.isNotEmpty)
            SliverPadding(
              padding: const EdgeInsets.fromLTRB(16, 8, 16, 2),
              sliver: SliverToBoxAdapter(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        const Text(
                          'Who has access to...',
                          style: TextStyle(
                            color: CyberPalette.textPrimary,
                            fontSize: 13,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        if (_activePermissionKey != null) ...[
                          const Spacer(),
                          TextButton(
                            onPressed: () =>
                                setState(() => _activePermissionKey = null),
                            style: TextButton.styleFrom(
                              minimumSize: const Size(0, 32),
                              padding: const EdgeInsets.symmetric(horizontal: 8),
                            ),
                            child: const Text('Clear', style: TextStyle(fontSize: 12)),
                          ),
                        ],
                      ],
                    ),
                    const SizedBox(height: 6),
                    SingleChildScrollView(
                      scrollDirection: Axis.horizontal,
                      child: Row(
                        children: AppPermissionsHelpers.quickFilterOptions
                            .where((entry) => quickCounts.containsKey(entry.$1))
                            .map((entry) {
                          final selected = _activePermissionKey == entry.$1;
                          final isCritical = entry.$1 == 'accessibility_service' ||
                              entry.$1 == 'notification_listener' ||
                              entry.$1 == 'overlay' ||
                              entry.$1 == 'sms' ||
                              entry.$1 == 'call_log' ||
                              entry.$1 == 'location_background';
                          final tint = isCritical
                              ? CyberPalette.danger
                              : CyberPalette.amber;
                          return Padding(
                            padding: const EdgeInsets.only(right: 8),
                            child: ChoiceChip(
                              selected: selected,
                              onSelected: (_) => setState(() {
                                _activePermissionKey =
                                    selected ? null : entry.$1;
                              }),
                              label: Text('${entry.$2} (${quickCounts[entry.$1]})'),
                              selectedColor: tint.withOpacity(0.22),
                              backgroundColor: CyberPalette.surface,
                              side: BorderSide(
                                color: selected ? tint : CyberPalette.outline,
                              ),
                              labelStyle: TextStyle(
                                color: selected ? tint : CyberPalette.textPrimary,
                                fontSize: 11.5,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                          );
                        }).toList(),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          SliverPadding(
            padding: const EdgeInsets.fromLTRB(16, 10, 16, 6),
            sliver: SliverToBoxAdapter(
              child: TextField(
                controller: _searchController,
                textInputAction: TextInputAction.search,
                decoration: InputDecoration(
                  hintText: 'Search apps',
                  isDense: true,
                  prefixIcon: const Icon(Icons.search_rounded),
                  suffixIcon: _searchController.text.isEmpty
                      ? null
                      : IconButton(
                          tooltip: 'Clear search',
                          onPressed: _searchController.clear,
                          icon: const Icon(Icons.close_rounded),
                        ),
                ),
              ),
            ),
          ),
          if (_activePermissionKey == null)
            SliverPadding(
              padding: const EdgeInsets.fromLTRB(16, 2, 16, 8),
              sliver: SliverToBoxAdapter(
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    children: [
                      _filterChip(
                        AppListFilter.needsReview,
                        'Needs review ($reviewCount)',
                      ),
                      const SizedBox(width: 8),
                      _filterChip(
                        AppListFilter.installed,
                        'Installed (${userApps.length})',
                      ),
                      const SizedBox(width: 8),
                      _filterChip(
                        AppListFilter.sideloaded,
                        'Sideloaded ($sideloadedCount)',
                      ),
                      const SizedBox(width: 8),
                      _filterChip(
                        AppListFilter.all,
                        'All (${_apps.length})',
                      ),
                      const SizedBox(width: 8),
                      _filterChip(
                        AppListFilter.system,
                        'System ($systemCount)',
                      ),
                    ],
                  ),
                ),
              ),
            ),
          if (visibleApps.isEmpty)
            const SliverFillRemaining(
              hasScrollBody: false,
              child: Padding(
                padding: EdgeInsets.all(24),
                child: Center(
                  child: Text(
                    'No apps match this filter — that’s a good sign if you checked Needs review!',
                    textAlign: TextAlign.center,
                    style: TextStyle(color: CyberPalette.textSecondary),
                  ),
                ),
              ),
            )
          else
            SliverPadding(
              padding: const EdgeInsets.fromLTRB(14, 0, 14, 24),
              sliver: SliverList(
                delegate: SliverChildBuilderDelegate(
                  (context, index) => _buildAppRow(visibleApps[index]),
                  childCount: visibleApps.length,
                ),
              ),
            ),
        ],
      ),
    );
  }

  Widget _summaryStatCard({
    required IconData icon,
    required String title,
    required int count,
    required String subtitle,
    required Color accentColor,
    required VoidCallback onTap,
  }) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(14),
      child: Container(
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: CyberPalette.surface,
          borderRadius: BorderRadius.circular(14),
          border: Border.all(
            color: count > 0
                ? accentColor.withOpacity(0.55)
                : CyberPalette.outline,
          ),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(icon, color: accentColor, size: 20),
                const Spacer(),
                Text(
                  '$count',
                  style: TextStyle(
                    color: accentColor,
                    fontSize: 22,
                    fontWeight: FontWeight.w800,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              title,
              style: const TextStyle(
                color: CyberPalette.textPrimary,
                fontSize: 13,
                fontWeight: FontWeight.w700,
              ),
            ),
            Text(
              subtitle,
              style: const TextStyle(
                color: CyberPalette.textSecondary,
                fontSize: 10.5,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildAppRow(InstalledAppInfo app) {
    final summary = _summaries[app.packageName] ??
        AppPermissionsHelpers.summarizeApp(app);
    final Color borderColor;
    if (summary.hasHighWarning) {
      borderColor = CyberPalette.danger.withOpacity(0.7);
    } else if (summary.hasHighControl || summary.needsReview) {
      borderColor = CyberPalette.amber.withOpacity(0.55);
    } else {
      borderColor = CyberPalette.outline.withOpacity(0.55);
    }

    final badges = summary.highlightBadges.take(3).toList();
    final extraBadges = summary.highlightBadges.length - badges.length;

    return Card(
      color: CyberPalette.surface,
      elevation: 0,
      margin: const EdgeInsets.symmetric(vertical: 4),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: borderColor),
      ),
      child: InkWell(
        borderRadius: BorderRadius.circular(14),
        onTap: () => Navigator.push(
          context,
          MaterialPageRoute(
            builder: (_) => AppPermissionDetailsPage(app: app),
          ),
        ),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              _LazyAppIcon(
                packageName: app.packageName,
                isSystem: app.isSystem,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            app.appName,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              color: CyberPalette.textPrimary,
                              fontWeight: FontWeight.w700,
                              fontSize: 13.5,
                            ),
                          ),
                        ),
                        if (summary.hasHighWarning)
                          const Icon(
                            Icons.warning_amber_rounded,
                            color: CyberPalette.danger,
                            size: 16,
                          ),
                      ],
                    ),
                    const SizedBox(height: 2),
                    Text(
                      AppPermissionsHelpers.installerCategoryLabel(
                        summary.installerCategory,
                        app.installer,
                      ),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        color: summary.isSideloaded
                            ? CyberPalette.amber
                            : CyberPalette.textSecondary,
                        fontSize: 11,
                        fontWeight: summary.isSideloaded
                            ? FontWeight.w600
                            : FontWeight.w400,
                      ),
                    ),
                    if (badges.isNotEmpty) ...[
                      const SizedBox(height: 6),
                      Wrap(
                        spacing: 5,
                        runSpacing: 4,
                        children: [
                          ...badges.map((b) {
                            final isCritical = b == 'Accessibility' ||
                                b == 'Notifications' ||
                                b == 'Admin' ||
                                b == 'Over Apps' ||
                                b == 'SMS' ||
                                b == 'Call Log' ||
                                b == 'Always Loc';
                            final chipColor = isCritical
                                ? CyberPalette.danger
                                : CyberPalette.accentSoft;
                            return Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 7,
                                vertical: 2,
                              ),
                              decoration: BoxDecoration(
                                color: chipColor.withOpacity(0.12),
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(
                                  color: chipColor.withOpacity(0.4),
                                ),
                              ),
                              child: Text(
                                b,
                                style: TextStyle(
                                  color: chipColor,
                                  fontSize: 10,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            );
                          }),
                          if (extraBadges > 0)
                            Text(
                              '+$extraBadges',
                              style: const TextStyle(
                                color: CyberPalette.textSecondary,
                                fontSize: 10,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                        ],
                      ),
                    ],
                  ],
                ),
              ),
              const SizedBox(width: 4),
              const Icon(
                Icons.chevron_right_rounded,
                color: CyberPalette.textSecondary,
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _filterChip(AppListFilter value, String label) {
    final selected = _filter == value;
    return FilterChip(
      selected: selected,
      onSelected: (_) => setState(() => _filter = value),
      label: Text(label),
      checkmarkColor: CyberPalette.accentSoft,
      selectedColor: CyberPalette.accent.withOpacity(0.18),
      backgroundColor: CyberPalette.surface,
      side: BorderSide(
        color: selected ? CyberPalette.accent : CyberPalette.outline,
      ),
      labelStyle: TextStyle(
        color: selected ? CyberPalette.accentSoft : CyberPalette.textSecondary,
        fontSize: 12,
        fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
      ),
    );
  }
}

enum PermissionViewFilter { allowed, notAllowed, all }

class AppPermissionDetailsPage extends StatefulWidget {
  final InstalledAppInfo app;

  const AppPermissionDetailsPage({super.key, required this.app});

  @override
  State<AppPermissionDetailsPage> createState() =>
      _AppPermissionDetailsPageState();
}

class _AppPermissionDetailsPageState extends State<AppPermissionDetailsPage> {
  InspectedAppDetails? _details;
  bool _loading = true;
  String? _error;
  PermissionViewFilter _filter = PermissionViewFilter.allowed;
  bool _showBackground = false;
  bool _showTechnicalNames = false;

  @override
  void initState() {
    super.initState();
    _loadDetails();
  }

  Future<void> _loadDetails() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final details = await DeviceInspectionService.getAppDetails(
        widget.app.packageName,
      );
      if (!mounted) return;
      setState(() {
        _details = details;
        _loading = false;
      });
    } on PlatformException catch (error) {
      if (!mounted) return;
      setState(() {
        _error = error.message ?? 'Could not read this app.';
        _loading = false;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _error = 'Could not read this app: $error';
        _loading = false;
      });
    }
  }

  Future<void> _openPrivacyDashboard() async {
    try {
      await DeviceInspectionService.openPrivacyDashboard();
    } on PlatformException catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(e.message ?? 'Could not open Privacy Dashboard.'),
          backgroundColor: Colors.orange,
        ),
      );
    }
  }

  Future<void> _uninstall() async {
    try {
      await DeviceInspectionService.uninstallApp(widget.app.packageName);
    } on PlatformException catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(e.message ?? 'Could not open uninstall prompt.'),
          backgroundColor: Colors.orange,
        ),
      );
    }
  }

  String _formatDate(int milliseconds) {
    if (milliseconds <= 0) return 'Unknown';
    return DateFormat('d MMM yyyy').format(
      DateTime.fromMillisecondsSinceEpoch(milliseconds),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(
        title: Text(widget.app.appName),
        actions: [
          IconButton(
            tooltip: 'Open Android app settings',
            onPressed: () =>
                DeviceInspectionService.openAppSettings(widget.app.packageName),
            icon: const Icon(Icons.settings_outlined),
          ),
        ],
      ),
      body: SafeArea(
        child: _loading
            ? const Center(child: CircularProgressIndicator())
            : _error != null
                ? _buildError()
                : _buildDetails(),
      ),
    );
  }

  Widget _buildError() {
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Icon(
              Icons.error_outline_rounded,
              color: CyberPalette.danger,
              size: 52,
            ),
            const SizedBox(height: 14),
            Text(
              _error!,
              textAlign: TextAlign.center,
              style: const TextStyle(color: CyberPalette.textSecondary),
            ),
            const SizedBox(height: 18),
            ElevatedButton.icon(
              onPressed: _loadDetails,
              icon: const Icon(Icons.refresh_rounded),
              label: const Text('Try again'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildDetails() {
    final details = _details!;
    final app = details.app;
    final installerCategory = AppPermissionsHelpers.classifyInstaller(
      installerPackage: app.installerPackage,
      isSystem: app.isSystem,
    );

    final grantedSet = details.permissions
        .where((p) => p.granted)
        .map((p) => p.name.toUpperCase())
        .toSet();
    final hasPartialOnly =
        grantedSet.contains('ANDROID.PERMISSION.READ_MEDIA_VISUAL_USER_SELECTED') &&
            !grantedSet.contains('ANDROID.PERMISSION.READ_MEDIA_IMAGES') &&
            !grantedSet.contains('ANDROID.PERMISSION.READ_MEDIA_VIDEO');

    final classified = details.permissions.map((p) {
      final meta = AppPermissionsHelpers.classifyPermission(
        name: p.name,
        label: p.label,
        description: p.description,
        protection: p.protection,
        hasPartialPhotosOnly: hasPartialOnly,
      );
      return (p, meta);
    }).toList();

    final grantedKeys = classified
        .where((e) => e.$1.granted)
        .map((e) => e.$2.canonicalKey)
        .toSet();
    final activePrivilegeKeys = details.privileges
        .where((p) => p.active)
        .map((p) => p.key)
        .toSet();

    final warnings = AppPermissionsHelpers.evaluateComboWarnings(
      isSystem: app.isSystem,
      installerCategory: installerCategory,
      targetSdk: app.targetSdk,
      grantedKeys: grantedKeys,
      activePrivileges: activePrivilegeKeys,
    );

    final allowedCount = details.permissions.where((p) => p.granted).length;
    final notAllowedCount = details.permissions.length - allowedCount;

    final filtered = classified.where((entry) {
      if (_filter == PermissionViewFilter.allowed) return entry.$1.granted;
      if (_filter == PermissionViewFilter.notAllowed) return !entry.$1.granted;
      return true;
    }).toList();

    List<(AppPermissionInfo, PermissionMeta)> byTier(PermissionRiskTier tier) {
      return filtered.where((e) => e.$2.tier == tier).toList()
        ..sort((a, b) => a.$2.friendlyTitle
            .toLowerCase()
            .compareTo(b.$2.friendlyTitle.toLowerCase()));
    }

    final criticalList = byTier(PermissionRiskTier.critical);
    final sensitiveList = byTier(PermissionRiskTier.sensitive);
    final infoList = byTier(PermissionRiskTier.info);
    final backgroundList = byTier(PermissionRiskTier.background);

    final activePrivileges = details.privileges.where((p) => p.active).toList();
    final inactivePrivileges =
        details.privileges.where((p) => !p.active).toList();

    return RefreshIndicator(
      onRefresh: _loadDetails,
      color: CyberPalette.accent,
      child: ListView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: const EdgeInsets.all(16),
        children: [
          _buildAppHeader(details, installerCategory),
          const SizedBox(height: 12),
          _buildActionRow(app),
          if (warnings.isNotEmpty) ...[
            const SizedBox(height: 16),
            ...warnings.map(_buildWarningBanner),
          ],
          if (activePrivileges.isNotEmpty || inactivePrivileges.isNotEmpty) ...[
            const SizedBox(height: 18),
            const _DetailsSectionTitle(
              title: 'Special access & default roles',
              subtitle: 'Powers Android manages outside normal app permissions',
            ),
            const SizedBox(height: 8),
            ...activePrivileges.map(_privilegeCard),
            ...inactivePrivileges.map(_privilegeCard),
          ],
          const SizedBox(height: 20),
          Row(
            children: [
              const Expanded(
                child: _DetailsSectionTitle(
                  title: 'Permissions by risk',
                  subtitle: 'Grouped by what the app can actually access',
                ),
              ),
              TextButton(
                onPressed: () =>
                    setState(() => _showTechnicalNames = !_showTechnicalNames),
                child: Text(
                  _showTechnicalNames ? 'Simple view' : 'Tech names',
                  style: const TextStyle(fontSize: 11.5),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Row(
              children: [
                _permissionFilterChip(
                  PermissionViewFilter.allowed,
                  'Allowed ($allowedCount)',
                ),
                const SizedBox(width: 8),
                _permissionFilterChip(
                  PermissionViewFilter.notAllowed,
                  'Not allowed ($notAllowedCount)',
                ),
                const SizedBox(width: 8),
                _permissionFilterChip(
                  PermissionViewFilter.all,
                  'All (${details.permissions.length})',
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          if (filtered.isEmpty)
            _simpleInfoCard(
              icon: Icons.check_circle_outline_rounded,
              text: 'No permissions match this filter.',
            )
          else ...[
            if (criticalList.isNotEmpty) ...[
              _tierHeader('Critical — High-impact access', CyberPalette.danger),
              const SizedBox(height: 6),
              ...criticalList.map((e) => _permissionCard(e.$1, e.$2)),
              const SizedBox(height: 12),
            ],
            if (sensitiveList.isNotEmpty) ...[
              _tierHeader('Sensitive — Personal data & sensors', CyberPalette.amber),
              const SizedBox(height: 6),
              ...sensitiveList.map((e) => _permissionCard(e.$1, e.$2)),
              const SizedBox(height: 12),
            ],
            if (infoList.isNotEmpty) ...[
              _tierHeader('Worth knowing', CyberPalette.cyan),
              const SizedBox(height: 6),
              ...infoList.map((e) => _permissionCard(e.$1, e.$2)),
              const SizedBox(height: 12),
            ],
            if (backgroundList.isNotEmpty) ...[
              InkWell(
                onTap: () =>
                    setState(() => _showBackground = !_showBackground),
                borderRadius: BorderRadius.circular(12),
                child: Container(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
                  decoration: BoxDecoration(
                    color: CyberPalette.surface,
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(
                      color: CyberPalette.outline.withOpacity(0.55),
                    ),
                  ),
                  child: Row(
                    children: [
                      const Icon(
                        Icons.settings_outlined,
                        color: CyberPalette.textSecondary,
                        size: 18,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          'Standard background permissions (${backgroundList.length})',
                          style: const TextStyle(
                            color: CyberPalette.textSecondary,
                            fontSize: 12.5,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                      Icon(
                        _showBackground
                            ? Icons.expand_less_rounded
                            : Icons.expand_more_rounded,
                        color: CyberPalette.textSecondary,
                      ),
                    ],
                  ),
                ),
              ),
              if (_showBackground) ...[
                const SizedBox(height: 8),
                ...backgroundList.map((e) => _permissionCard(e.$1, e.$2)),
              ],
            ],
          ],
          const SizedBox(height: 18),
          Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: CyberPalette.surface,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: CyberPalette.outline.withOpacity(0.55)),
            ),
            child: const Text(
              'Context matters: Camera is expected for WhatsApp or a QR scanner, but unusual for a calculator or flashlight. This view explains what an app can access — it does not call an app malware on its own.',
              style: TextStyle(
                color: CyberPalette.textSecondary,
                fontSize: 12,
                height: 1.45,
              ),
            ),
          ),
          const SizedBox(height: 20),
        ],
      ),
    );
  }

  Widget _buildAppHeader(
    InspectedAppDetails details,
    InstallerCategory installerCategory,
  ) {
    final app = details.app;
    final isOutsideStore = installerCategory == InstallerCategory.sideloaded ||
        installerCategory == InstallerCategory.unknownSource;
    final sourceColor = app.isSystem
        ? CyberPalette.cyan
        : isOutsideStore
            ? CyberPalette.amber
            : CyberPalette.success;

    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: CyberPalette.surfaceRaised,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.7)),
      ),
      child: Column(
        children: [
          Row(
            children: [
              ClipRRect(
                borderRadius: BorderRadius.circular(14),
                child: details.icon == null
                    ? Container(
                        width: 56,
                        height: 56,
                        color: CyberPalette.surface,
                        child: const Icon(
                          Icons.apps_rounded,
                          color: CyberPalette.accent,
                        ),
                      )
                    : Image.memory(
                        details.icon!,
                        width: 56,
                        height: 56,
                        fit: BoxFit.cover,
                        gaplessPlayback: true,
                      ),
              ),
              const SizedBox(width: 13),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      app.appName,
                      style: const TextStyle(
                        color: CyberPalette.textPrimary,
                        fontSize: 17,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    const SizedBox(height: 3),
                    Text(
                      app.packageName,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        color: CyberPalette.textSecondary,
                        fontSize: 11,
                      ),
                    ),
                    const SizedBox(height: 5),
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 3,
                      ),
                      decoration: BoxDecoration(
                        color: sourceColor.withOpacity(0.14),
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(color: sourceColor.withOpacity(0.45)),
                      ),
                      child: Text(
                        AppPermissionsHelpers.installerCategoryLabel(
                          installerCategory,
                          app.installer,
                        ),
                        style: TextStyle(
                          color: sourceColor,
                          fontSize: 10.5,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          const Divider(height: 1),
          const SizedBox(height: 12),
          _appInfoRow('Version', app.versionName),
          _appInfoRow('Installed', _formatDate(app.firstInstallTime)),
          _appInfoRow('Last updated', _formatDate(app.lastUpdateTime)),
          _appInfoRow(
            'Android target',
            app.targetSdk > 0
                ? 'API ${app.targetSdk}${!app.isSystem && app.targetSdk < 33 ? ' (older target)' : ''}'
                : 'Unknown',
          ),
        ],
      ),
    );
  }

  Widget _buildActionRow(InstalledAppInfo app) {
    return Row(
      children: [
        Expanded(
          child: OutlinedButton.icon(
            onPressed: () => DeviceInspectionService.openAppSettings(app.packageName),
            icon: const Icon(Icons.settings_outlined, size: 17),
            label: const Text('App settings', style: TextStyle(fontSize: 12)),
          ),
        ),
        const SizedBox(width: 8),
        Expanded(
          child: OutlinedButton.icon(
            onPressed: _openPrivacyDashboard,
            icon: const Icon(Icons.timeline_rounded, size: 17),
            label: const Text('Usage log', style: TextStyle(fontSize: 12)),
          ),
        ),
        if (!app.isSystem) ...[
          const SizedBox(width: 8),
          IconButton.outlined(
            tooltip: 'Uninstall app',
            onPressed: _uninstall,
            icon: const Icon(Icons.delete_outline_rounded, color: CyberPalette.danger),
          ),
        ],
      ],
    );
  }

  Widget _buildWarningBanner(AppRiskWarning warning) {
    final color = warning.severity == AppWarningSeverity.high
        ? CyberPalette.danger
        : CyberPalette.amber;
    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.all(13),
      decoration: BoxDecoration(
        color: color.withOpacity(0.12),
        borderRadius: BorderRadius.circular(13),
        border: Border.all(color: color.withOpacity(0.75)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.warning_amber_rounded, color: color, size: 22),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  warning.title,
                  style: TextStyle(
                    color: color,
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  warning.explanation,
                  style: const TextStyle(
                    color: CyberPalette.textPrimary,
                    fontSize: 12,
                    height: 1.38,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _appInfoRow(String label, String value) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 102,
            child: Text(
              label,
              style: const TextStyle(
                color: CyberPalette.textSecondary,
                fontSize: 11.5,
              ),
            ),
          ),
          Expanded(
            child: SelectableText(
              value,
              style: const TextStyle(
                color: CyberPalette.textPrimary,
                fontSize: 11.5,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _tierHeader(String title, Color color) {
    return Row(
      children: [
        Container(
          width: 8,
          height: 8,
          decoration: BoxDecoration(color: color, shape: BoxShape.circle),
        ),
        const SizedBox(width: 7),
        Text(
          title,
          style: TextStyle(
            color: color,
            fontSize: 12.5,
            fontWeight: FontWeight.w700,
          ),
        ),
      ],
    );
  }

  Widget _privilegeCard(AppPrivilegeInfo privilege) {
    final tier = AppPermissionsHelpers.privilegeTier(privilege.key);
    final isRole = privilege.key.startsWith('role_');
    final activeColor = tier == PermissionRiskTier.critical
        ? CyberPalette.danger
        : isRole || tier == PermissionRiskTier.info
            ? CyberPalette.cyan
            : CyberPalette.amber;
    final color = privilege.active ? activeColor : CyberPalette.textSecondary;
    final title =
        AppPermissionsHelpers.privilegeFriendlyTitle(privilege.key, privilege.label);

    return Container(
      margin: const EdgeInsets.only(bottom: 7),
      padding: const EdgeInsets.all(13),
      decoration: BoxDecoration(
        color: privilege.active
            ? activeColor.withOpacity(0.08)
            : CyberPalette.surface,
        borderRadius: BorderRadius.circular(13),
        border: Border.all(
          color: privilege.active
              ? activeColor.withOpacity(0.55)
              : CyberPalette.outline.withOpacity(0.5),
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            privilege.active
                ? (isRole ? Icons.verified_outlined : Icons.gpp_maybe_rounded)
                : Icons.remove_circle_outline_rounded,
            color: color,
            size: 21,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        title,
                        style: const TextStyle(
                          color: CyberPalette.textPrimary,
                          fontSize: 13,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Text(
                      privilege.status,
                      style: TextStyle(
                        color: color,
                        fontSize: 10.5,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  privilege.description,
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 11.5,
                    height: 1.38,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _permissionCard(AppPermissionInfo permission, PermissionMeta meta) {
    final Color color;
    if (!permission.granted) {
      color = CyberPalette.textSecondary;
    } else {
      switch (meta.tier) {
        case PermissionRiskTier.critical:
          color = CyberPalette.danger;
          break;
        case PermissionRiskTier.sensitive:
          color = CyberPalette.amber;
          break;
        case PermissionRiskTier.info:
          color = CyberPalette.cyan;
          break;
        case PermissionRiskTier.background:
          color = CyberPalette.textSecondary;
          break;
      }
    }

    return Container(
      margin: const EdgeInsets.only(bottom: 7),
      padding: const EdgeInsets.all(13),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(13),
        border: Border.all(
          color: permission.granted && meta.tier != PermissionRiskTier.background
              ? color.withOpacity(0.45)
              : CyberPalette.outline.withOpacity(0.45),
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: 34,
            height: 34,
            decoration: BoxDecoration(
              color: color.withOpacity(0.12),
              borderRadius: BorderRadius.circular(10),
            ),
            child: Icon(_permissionIconData(meta.iconKey), color: color, size: 19),
          ),
          const SizedBox(width: 11),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(
                      child: Text(
                        meta.friendlyTitle,
                        style: const TextStyle(
                          color: CyberPalette.textPrimary,
                          fontSize: 13,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Text(
                      permission.granted ? 'Allowed' : 'Denied',
                      style: TextStyle(
                        color: permission.granted
                            ? color
                            : CyberPalette.textSecondary,
                        fontSize: 10.5,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  meta.friendlyDescription,
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 11.5,
                    height: 1.38,
                  ),
                ),
                if (meta.exampleContext != null && permission.granted) ...[
                  const SizedBox(height: 4),
                  Text(
                    meta.exampleContext!,
                    style: TextStyle(
                      color: color.withOpacity(0.85),
                      fontSize: 11,
                      fontStyle: FontStyle.italic,
                    ),
                  ),
                ],
                if (_showTechnicalNames) ...[
                  const SizedBox(height: 5),
                  SelectableText(
                    permission.name,
                    style: TextStyle(
                      color: CyberPalette.textSecondary.withOpacity(0.7),
                      fontSize: 9.5,
                      fontFamily: 'monospace',
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _permissionFilterChip(PermissionViewFilter value, String label) {
    final selected = _filter == value;
    return FilterChip(
      selected: selected,
      onSelected: (_) => setState(() => _filter = value),
      label: Text(label),
      checkmarkColor: CyberPalette.accentSoft,
      selectedColor: CyberPalette.accent.withOpacity(0.18),
      backgroundColor: CyberPalette.surface,
      side: BorderSide(
        color: selected ? CyberPalette.accent : CyberPalette.outline,
      ),
      labelStyle: TextStyle(
        color: selected ? CyberPalette.accentSoft : CyberPalette.textSecondary,
        fontSize: 12,
        fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
      ),
    );
  }

  Widget _simpleInfoCard({required IconData icon, required String text}) {
    return Container(
      padding: const EdgeInsets.all(15),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.55)),
      ),
      child: Row(
        children: [
          Icon(icon, color: CyberPalette.textSecondary),
          const SizedBox(width: 11),
          Expanded(
            child: Text(
              text,
              style: const TextStyle(
                color: CyberPalette.textSecondary,
                fontSize: 12,
                height: 1.4,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _DetailsSectionTitle extends StatelessWidget {
  final String title;
  final String subtitle;

  const _DetailsSectionTitle({required this.title, required this.subtitle});

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          title,
          style: const TextStyle(
            color: CyberPalette.textPrimary,
            fontSize: 15.5,
            fontWeight: FontWeight.w800,
          ),
        ),
        const SizedBox(height: 2),
        Text(
          subtitle,
          style: const TextStyle(
            color: CyberPalette.textSecondary,
            fontSize: 11.5,
          ),
        ),
      ],
    );
  }
}
