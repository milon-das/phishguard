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
  });

  factory InstalledAppInfo.fromMap(Map<dynamic, dynamic> map) {
    int asInt(dynamic value) => value is int ? value : int.tryParse('$value') ?? 0;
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

  static Future<List<InstalledAppInfo>> getInstalledApps() async {
    final result =
        await _channel.invokeListMethod<dynamic>('getInstalledApps');
    return (result ?? const [])
        .whereType<Map>()
        .map((item) => InstalledAppInfo.fromMap(item))
        .toList();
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
    return _channel.invokeMethod<void>(
      'openAppSettings',
      {'packageName': packageName},
    );
  }

  static Future<void> openWifiSettings() {
    return _channel.invokeMethod<void>('openWifiSettings');
  }
}

enum AppListFilter { all, installed, system }

class AppPermissionsPage extends StatefulWidget {
  const AppPermissionsPage({super.key});

  @override
  State<AppPermissionsPage> createState() => _AppPermissionsPageState();
}

class _AppPermissionsPageState extends State<AppPermissionsPage> {
  final TextEditingController _searchController = TextEditingController();
  List<InstalledAppInfo> _apps = const [];
  bool _loading = true;
  String? _error;
  AppListFilter _filter = AppListFilter.all;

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
            'To show App Permissions, Cybersecurity Toolkit needs to read the list of apps installed on this phone and the permission information Android provides for them. This information is used only for this feature, stays on the phone, is not uploaded and is not saved in scan history.',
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

  Future<void> _loadApps() async {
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
      final apps = await DeviceInspectionService.getInstalledApps();
      if (!mounted) return;
      setState(() {
        _apps = apps;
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

  List<InstalledAppInfo> get _visibleApps {
    final query = _searchController.text.trim().toLowerCase();
    return _apps.where((app) {
      if (_filter == AppListFilter.installed && app.isSystem) return false;
      if (_filter == AppListFilter.system && !app.isSystem) return false;
      if (query.isEmpty) return true;
      return app.appName.toLowerCase().contains(query) ||
          app.packageName.toLowerCase().contains(query);
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(
        title: const Text('App Permissions'),
        actions: [
          IconButton(
            tooltip: 'Refresh app list',
            onPressed: _loading ? null : _loadApps,
            icon: const Icon(Icons.refresh_rounded),
          ),
        ],
      ),
      body: SafeArea(
        child: _loading
            ? const Center(child: CircularProgressIndicator())
            : _error != null
                ? _buildError()
                : _buildAppList(),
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
              onPressed: _loadApps,
              icon: const Icon(Icons.refresh_rounded),
              label: const Text('Try again'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildAppList() {
    final visibleApps = _visibleApps;
    final installedCount = _apps.where((app) => !app.isSystem).length;
    final systemCount = _apps.where((app) => app.isSystem).length;
    return RefreshIndicator(
      onRefresh: _loadApps,
      color: CyberPalette.accent,
      child: CustomScrollView(
        physics: const AlwaysScrollableScrollPhysics(),
        slivers: [
          SliverPadding(
            padding: const EdgeInsets.fromLTRB(18, 18, 18, 10),
            sliver: SliverToBoxAdapter(
              child: Container(
                padding: const EdgeInsets.all(17),
                decoration: BoxDecoration(
                  color: CyberPalette.surfaceRaised,
                  borderRadius: BorderRadius.circular(18),
                  border: Border.all(
                    color: CyberPalette.accent.withOpacity(0.25),
                  ),
                ),
                child: const Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(
                      Icons.privacy_tip_outlined,
                      color: CyberPalette.accentSoft,
                    ),
                    SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        'This page reads the app list and permission information provided by Android. The information stays on your phone. Cybersecurity Toolkit does not give apps a danger score and does not save this review in history.',
                        style: TextStyle(
                          color: CyberPalette.textSecondary,
                          fontSize: 12.5,
                          height: 1.45,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
          SliverPadding(
            padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 8),
            sliver: SliverToBoxAdapter(
              child: TextField(
                controller: _searchController,
                textInputAction: TextInputAction.search,
                decoration: InputDecoration(
                  hintText: 'Search apps',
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
          SliverPadding(
            padding: const EdgeInsets.fromLTRB(18, 4, 18, 10),
            sliver: SliverToBoxAdapter(
              child: SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Row(
                  children: [
                    _filterChip(
                      AppListFilter.all,
                      'All (${_apps.length})',
                    ),
                    const SizedBox(width: 8),
                    _filterChip(
                      AppListFilter.installed,
                      'Installed ($installedCount)',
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
              child: Center(
                child: Text(
                  'No apps match this search.',
                  style: TextStyle(color: CyberPalette.textSecondary),
                ),
              ),
            )
          else
            SliverPadding(
              padding: const EdgeInsets.fromLTRB(12, 0, 12, 24),
              sliver: SliverList(
                delegate: SliverChildBuilderDelegate(
                  (context, index) {
                    final app = visibleApps[index];
                    return Card(
                      color: CyberPalette.surface,
                      elevation: 0,
                      margin: const EdgeInsets.symmetric(vertical: 4),
                      shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(15),
                      side: BorderSide(
                        color: CyberPalette.outline.withOpacity(0.55),
                      ),
                    ),
                      child: ListTile(
                      minVerticalPadding: 12,
                      onTap: () => Navigator.push(
                        context,
                        MaterialPageRoute(
                          builder: (_) => AppPermissionDetailsPage(
                            app: app,
                          ),
                        ),
                      ),
                      leading: Container(
                        width: 44,
                        height: 44,
                        decoration: BoxDecoration(
                          color: (app.isSystem
                                  ? CyberPalette.cyan
                                  : CyberPalette.accent)
                              .withOpacity(0.11),
                          borderRadius: BorderRadius.circular(14),
                        ),
                        child: Icon(
                          app.isSystem
                              ? Icons.settings_applications_rounded
                              : Icons.apps_rounded,
                          color: app.isSystem
                              ? CyberPalette.cyan
                              : CyberPalette.accent,
                        ),
                      ),
                      title: Text(
                        app.appName,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          color: CyberPalette.textPrimary,
                          fontWeight: FontWeight.w700,
                          fontSize: 13.5,
                        ),
                      ),
                      subtitle: Padding(
                        padding: const EdgeInsets.only(top: 4),
                        child: Text(
                          app.isSystem ? 'System app' : 'Installed app',
                          style: const TextStyle(
                            color: CyberPalette.textSecondary,
                            fontSize: 11.5,
                          ),
                        ),
                      ),
                      trailing: const Icon(
                        Icons.chevron_right_rounded,
                        color: CyberPalette.textSecondary,
                      ),
                      ),
                    );
                  },
                  childCount: visibleApps.length,
                ),
              ),
            ),
        ],
      ),
    );
  }

  Widget _filterChip(AppListFilter value, String label) {
    final selected = _filter == value;
    return FilterChip(
      selected: selected,
      onSelected: (_) => setState(() => _filter = value),
      label: Text(label),
      selectedColor: CyberPalette.accent.withOpacity(0.18),
      backgroundColor: CyberPalette.surface,
      side: BorderSide(
        color: selected ? CyberPalette.accent : CyberPalette.outline,
      ),
      labelStyle: TextStyle(
        color: selected
            ? CyberPalette.accentSoft
            : CyberPalette.textSecondary,
        fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
      ),
    );
  }
}

enum PermissionViewFilter { all, allowed, notAllowed }

class AppPermissionDetailsPage extends StatefulWidget {
  final InstalledAppInfo app;

  const AppPermissionDetailsPage({super.key, required this.app});

  @override
  State<AppPermissionDetailsPage> createState() =>
      _AppPermissionDetailsPageState();
}

class _AppPermissionDetailsPageState
    extends State<AppPermissionDetailsPage> {
  InspectedAppDetails? _details;
  bool _loading = true;
  String? _error;
  PermissionViewFilter _filter = PermissionViewFilter.all;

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

  List<AppPermissionInfo> get _visiblePermissions {
    final permissions = _details?.permissions ?? const [];
    return permissions.where((permission) {
      if (_filter == PermissionViewFilter.allowed) return permission.granted;
      if (_filter == PermissionViewFilter.notAllowed) {
        return !permission.granted;
      }
      return true;
    }).toList();
  }

  String _friendlyPermissionText(AppPermissionInfo permission) {
    final name = permission.name.toUpperCase();
    const descriptions = <String, String>{
      'CAMERA': 'Use the camera to take photos or video.',
      'RECORD_AUDIO': 'Use the microphone to record sound.',
      'ACCESS_FINE_LOCATION': 'Use precise location while the permission is allowed.',
      'ACCESS_COARSE_LOCATION': 'Use approximate location.',
      'ACCESS_BACKGROUND_LOCATION': 'Use location while the app is not on screen.',
      'READ_CONTACTS': 'Read names and contact details saved on the phone.',
      'WRITE_CONTACTS': 'Add or change contacts saved on the phone.',
      'READ_CALENDAR': 'Read calendar events.',
      'WRITE_CALENDAR': 'Add or change calendar events.',
      'READ_PHONE_STATE': 'Read phone and mobile network status information.',
      'CALL_PHONE': 'Start phone calls directly.',
      'READ_CALL_LOG': 'Read the call history.',
      'WRITE_CALL_LOG': 'Add or change call history entries.',
      'SEND_SMS': 'Send text messages.',
      'READ_SMS': 'Read text messages.',
      'RECEIVE_SMS': 'Receive and process incoming text messages.',
      'POST_NOTIFICATIONS': 'Show notifications.',
      'READ_MEDIA_IMAGES': 'Read photos selected or allowed by Android.',
      'READ_MEDIA_VIDEO': 'Read videos selected or allowed by Android.',
      'READ_MEDIA_AUDIO': 'Read music and other audio files.',
      'READ_EXTERNAL_STORAGE': 'Read shared files on older Android versions.',
      'WRITE_EXTERNAL_STORAGE': 'Change shared files on older Android versions.',
      'BLUETOOTH_SCAN': 'Find nearby Bluetooth devices.',
      'BLUETOOTH_CONNECT': 'Connect to paired Bluetooth devices.',
      'NEARBY_WIFI_DEVICES': 'Find or connect with nearby Wi-Fi devices.',
      'BODY_SENSORS': 'Read data from body sensors.',
      'ACTIVITY_RECOGNITION': 'Recognize activities such as walking or driving.',
      'USE_BIOMETRIC': 'Ask Android to verify you with fingerprint or face unlock.',
      'INTERNET': 'Connect to the internet.',
      'VIBRATE': 'Make the phone vibrate.',
      'WAKE_LOCK': 'Keep parts of the phone awake while work is running.',
      'FOREGROUND_SERVICE': 'Run visible work with an ongoing notification.',
      'REQUEST_INSTALL_PACKAGES': 'Ask Android to install apps from outside the Play Store.',
      'SYSTEM_ALERT_WINDOW': 'Show content over other apps when special access is enabled.',
    };
    for (final entry in descriptions.entries) {
      if (name.endsWith(entry.key)) return entry.value;
    }
    if (permission.description.trim().isNotEmpty) {
      return permission.description.trim();
    }
    return 'Android reports that this app requested this permission.';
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
            onPressed: () => DeviceInspectionService.openAppSettings(
              widget.app.packageName,
            ),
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
    final allowedCount = details.permissions.where((item) => item.granted).length;
    final notAllowedCount = details.permissions.length - allowedCount;
    final permissions = _visiblePermissions;
    return RefreshIndicator(
      onRefresh: _loadDetails,
      color: CyberPalette.accent,
      child: ListView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: const EdgeInsets.all(18),
        children: [
          _buildAppHeader(details),
          const SizedBox(height: 20),
          const _DetailsSectionTitle(
            title: 'Special access and privileges',
            subtitle: 'Extra access Android manages outside normal permissions',
          ),
          const SizedBox(height: 10),
          if (details.privileges.isEmpty)
            _simpleInfoCard(
              icon: Icons.check_circle_outline_rounded,
              text: 'No special access was reported for this app.',
            )
          else
            ...details.privileges.map(_privilegeCard),
          const SizedBox(height: 22),
          const _DetailsSectionTitle(
            title: 'Requested permissions',
            subtitle: 'Allowed means Android currently gives the app this permission',
          ),
          const SizedBox(height: 10),
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Row(
              children: [
                _permissionFilterChip(
                  PermissionViewFilter.all,
                  'All (${details.permissions.length})',
                ),
                const SizedBox(width: 8),
                _permissionFilterChip(
                  PermissionViewFilter.allowed,
                  'Allowed ($allowedCount)',
                ),
                const SizedBox(width: 8),
                _permissionFilterChip(
                  PermissionViewFilter.notAllowed,
                  'Not allowed ($notAllowedCount)',
                ),
              ],
            ),
          ),
          const SizedBox(height: 10),
          if (permissions.isEmpty)
            _simpleInfoCard(
              icon: Icons.info_outline_rounded,
              text: details.permissions.isEmpty
                  ? 'This app did not declare any permissions that Android returned.'
                  : 'No permissions match this filter.',
            )
          else
            ...permissions.map(_permissionCard),
          const SizedBox(height: 16),
          Container(
            padding: const EdgeInsets.all(15),
            decoration: BoxDecoration(
              color: CyberPalette.surface,
              borderRadius: BorderRadius.circular(15),
              border: Border.all(color: CyberPalette.outline.withOpacity(0.55)),
            ),
            child: const Text(
              'This is an information view, not a trust score. A permission can be normal for one app and unnecessary for another. Use the Android app settings button if you want to change an allowed permission. Some manufacturer-specific access may not be visible to third-party apps.',
              style: TextStyle(
                color: CyberPalette.textSecondary,
                fontSize: 12,
                height: 1.45,
              ),
            ),
          ),
          const SizedBox(height: 18),
        ],
      ),
    );
  }

  Widget _buildAppHeader(InspectedAppDetails details) {
    final app = details.app;
    return Container(
      padding: const EdgeInsets.all(17),
      decoration: BoxDecoration(
        color: CyberPalette.surfaceRaised,
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.7)),
      ),
      child: Column(
        children: [
          Row(
            children: [
              ClipRRect(
                borderRadius: BorderRadius.circular(15),
                child: details.icon == null
                    ? Container(
                        width: 58,
                        height: 58,
                        color: CyberPalette.surface,
                        child: const Icon(
                          Icons.apps_rounded,
                          color: CyberPalette.accent,
                        ),
                      )
                    : Image.memory(
                        details.icon!,
                        width: 58,
                        height: 58,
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
                        fontSize: 18,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      app.packageName,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        color: CyberPalette.textSecondary,
                        fontSize: 11,
                      ),
                    ),
                  ],
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 6),
                decoration: BoxDecoration(
                  color: (app.isSystem ? CyberPalette.cyan : CyberPalette.accent)
                      .withOpacity(0.1),
                  borderRadius: BorderRadius.circular(999),
                ),
                child: Text(
                  app.isSystem ? 'System' : 'Installed',
                  style: TextStyle(
                    color: app.isSystem
                        ? CyberPalette.cyan
                        : CyberPalette.accentSoft,
                    fontSize: 10,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          const Divider(height: 1),
          const SizedBox(height: 14),
          _appInfoRow('Version', app.versionName),
          _appInfoRow('Installed', _formatDate(app.firstInstallTime)),
          _appInfoRow('Last updated', _formatDate(app.lastUpdateTime)),
          _appInfoRow('Install source', app.installer),
          _appInfoRow('Android target', app.targetSdk > 0 ? 'API ${app.targetSdk}' : 'Unknown'),
        ],
      ),
    );
  }

  Widget _appInfoRow(String label, String value) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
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

  Widget _privilegeCard(AppPrivilegeInfo privilege) {
    final color = privilege.active ? CyberPalette.amber : CyberPalette.textSecondary;
    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(15),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.55)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            privilege.active
                ? Icons.verified_user_outlined
                : Icons.remove_circle_outline_rounded,
            color: color,
            size: 22,
          ),
          const SizedBox(width: 11),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        privilege.label,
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
                        fontSize: 10,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 5),
                Text(
                  privilege.description,
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 11.5,
                    height: 1.4,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _permissionCard(AppPermissionInfo permission) {
    final color = permission.granted
        ? CyberPalette.success
        : CyberPalette.textSecondary;
    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(15),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.55)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            permission.granted
                ? Icons.check_circle_outline_rounded
                : Icons.cancel_outlined,
            color: color,
            size: 22,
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
                        permission.label,
                        style: const TextStyle(
                          color: CyberPalette.textPrimary,
                          fontSize: 13,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Text(
                      permission.granted ? 'Allowed' : 'Not allowed',
                      style: TextStyle(
                        color: color,
                        fontSize: 10,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 5),
                Text(
                  _friendlyPermissionText(permission),
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 11.5,
                    height: 1.4,
                  ),
                ),
                const SizedBox(height: 5),
                Text(
                  permission.name,
                  style: TextStyle(
                    color: CyberPalette.textSecondary.withOpacity(0.62),
                    fontSize: 9.5,
                  ),
                ),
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
      selectedColor: CyberPalette.accent.withOpacity(0.18),
      backgroundColor: CyberPalette.surface,
      side: BorderSide(
        color: selected ? CyberPalette.accent : CyberPalette.outline,
      ),
      labelStyle: TextStyle(
        color: selected
            ? CyberPalette.accentSoft
            : CyberPalette.textSecondary,
        fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
      ),
    );
  }

  Widget _simpleInfoCard({required IconData icon, required String text}) {
    return Container(
      padding: const EdgeInsets.all(15),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(15),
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
            fontSize: 17,
            fontWeight: FontWeight.w800,
          ),
        ),
        const SizedBox(height: 3),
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

