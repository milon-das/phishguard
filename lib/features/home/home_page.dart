part of cybersecurity_toolkit;

class CybersecurityToolkitHomePage extends StatefulWidget {
  const CybersecurityToolkitHomePage({super.key});

  @override
  State<CybersecurityToolkitHomePage> createState() => _CybersecurityToolkitHomePageState();
}

class _CybersecurityToolkitHomePageState extends State<CybersecurityToolkitHomePage> {
  List<HistoryItem> _history = const [];
  bool _loadingDashboard = true;
  bool _hasVirusTotalApiKey = false;
  DeviceCheckupReport? _checkupSnapshot;

  @override
  void initState() {
    super.initState();
    _loadDashboard();
  }

  Future<void> _loadDashboard({bool forceRefreshApps = false}) async {
    final historyFuture = HistoryManager.loadHistory().catchError((_) => <HistoryItem>[]);
    final apiKeyFuture = SecureSecrets.getVirusTotalApiKey().catchError((_) => null);
    final nativeFuture = Platform.isAndroid
        ? DeviceInspectionService.getDeviceSecurityCheckup().catchError((_) => const <String, dynamic>{})
        : Future.value(const <String, dynamic>{});

    final results = await Future.wait<dynamic>([
      historyFuture,
      apiKeyFuture,
      nativeFuture,
    ]);

    final history = results[0] as List<HistoryItem>;
    final apiKey = results[1] as String?;
    final native = results[2] as Map<String, dynamic>;
    DeviceCheckupReport? checkup;

    if (Platform.isAndroid && native.isNotEmpty) {
      int? highControlCount;
      int? sideloadedCount;
      try {
        final userApps = await DeviceInspectionService.getInstalledApps(
          includeSystem: false,
          forceRefresh: forceRefreshApps,
        );
        var hc = 0;
        var side = 0;
        for (final app in userApps) {
          if (app.isSystem) continue;
          final summary = AppPermissionsHelpers.summarizeApp(app);
          if (summary.hasHighControl) hc++;
          if (summary.isSideloaded) side++;
        }
        highControlCount = hc;
        sideloadedCount = side;
      } catch (_) {
        // Keep checkup score based on native posture if app list is blocked.
      }
      checkup = DeviceCheckupHelpers.evaluate(
        nativeCheckup: native,
        highControlAppsCount: highControlCount,
        sideloadedAppsCount: sideloadedCount,
      );
    }

    if (!mounted) return;
    setState(() {
      _history = history;
      _hasVirusTotalApiKey = apiKey != null && apiKey.trim().isNotEmpty;
      _checkupSnapshot = checkup;
      _loadingDashboard = false;
    });
  }

  Future<void> _openPage(Widget page) async {
    await Navigator.push(
      context,
      MaterialPageRoute(builder: (_) => page),
    );
    await _loadDashboard();
  }

  bool _needsAttention(HistoryItem item) {
    final verdict = item.verdict.toLowerCase();
    const warningWords = <String>[
      'critical',
      'danger',
      'high risk',
      'malicious',
      'phishing',
      'suspicious',
      'breached',
      'infected',
      'unsafe',
      'weak',
      'threat',
    ];
    return warningWords.any(verdict.contains);
  }

  int get _attentionCount =>
      _history.take(10).where(_needsAttention).length;

  Color _verdictColor(String verdict) {
    final value = verdict.toLowerCase();
    if (value.contains('safe') ||
        value.contains('clean') ||
        value.contains('strong')) {
      return CyberPalette.success;
    }
    if (value.contains('unknown') ||
        value.contains('not found') ||
        value.contains('not analyzed') ||
        value.contains('not analysed')) {
      return CyberPalette.amber;
    }
    if (value.contains('critical') ||
        value.contains('malicious') ||
        value.contains('phishing') ||
        value.contains('breached') ||
        value.contains('infected') ||
        value.contains('unsafe')) {
      return CyberPalette.danger;
    }
    if (value.contains('weak') ||
        value.contains('suspicious') ||
        value.contains('moderate')) {
      return CyberPalette.amber;
    }
    return CyberPalette.cyan;
  }

  IconData _historyIcon(String type) {
    final value = type.toLowerCase();
    if (value.contains('share')) return Icons.swap_horiz_rounded;
    if (value.contains('wifi')) return Icons.wifi_lock_rounded;
    if (value.contains('breach')) return Icons.manage_search_rounded;
    if (value.contains('file') || value.contains('hash')) {
      return Icons.file_present_rounded;
    }
    if (value.contains('qr')) return Icons.qr_code_scanner_rounded;
    return Icons.link_rounded;
  }

  String _timeAgo(DateTime time) {
    final difference = DateTime.now().difference(time);
    if (difference.inMinutes < 1) return 'Just now';
    if (difference.inHours < 1) return '${difference.inMinutes} min ago';
    if (difference.inDays < 1) return '${difference.inHours} hr ago';
    if (difference.inDays < 7) return '${difference.inDays} days ago';
    return DateFormat('d MMM').format(time);
  }

  @override
  Widget build(BuildContext context) {
    final width = MediaQuery.of(context).size.width;
    final horizontalPadding = width >= 700 ? 40.0 : 18.0;
    final recent = _history.take(3).toList();

    return Scaffold(
      appBar: AppBar(
        toolbarHeight: 68,
        titleSpacing: horizontalPadding,
        title: const Row(
          children: [
            _HomeBrandMark(),
            SizedBox(width: 10),
            Flexible(
              child: Text(
                'Cybersecurity Toolkit',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 16.5,
                  fontWeight: FontWeight.w800,
                  letterSpacing: -0.2,
                ),
              ),
            ),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Scan history',
            onPressed: () => _openPage(const ScanHistoryPage()),
            icon: const Icon(Icons.history_rounded),
          ),
          IconButton(
            tooltip: 'Settings and API keys',
            onPressed: () => _openPage(const SettingsPage()),
            icon: const Icon(Icons.settings_outlined),
          ),
          const SizedBox(width: 6),
        ],
      ),
      body: Container(
        decoration: const BoxDecoration(
          gradient: LinearGradient(
            begin: Alignment.topCenter,
            end: Alignment.bottomCenter,
            colors: [CyberPalette.backgroundAlt, CyberPalette.background],
          ),
        ),
        child: SafeArea(
          top: false,
          child: RefreshIndicator(
            color: CyberPalette.accent,
            onRefresh: () => _loadDashboard(forceRefreshApps: true),
            child: ListView(
              physics: const AlwaysScrollableScrollPhysics(),
              padding: EdgeInsets.fromLTRB(
                horizontalPadding,
                14,
                horizontalPadding,
                28,
              ),
              children: [
                _buildPhoneCheckupHero(),
                const SizedBox(height: 20),
                const _HomeSectionTitle(
                  title: 'Check something',
                  subtitle: 'Scan links, files, messages, or QR codes before opening',
                ),
                const SizedBox(height: 10),
                _buildHubGrid([
                  _HubTileData(
                    icon: Icons.travel_explore_rounded,
                    title: 'URL Check',
                    subtitle: 'Check links',
                    color: CyberPalette.accent,
                    onTap: () => _openPage(const CheckURLPage()),
                  ),
                  _HubTileData(
                    icon: Icons.file_present_rounded,
                    title: 'File Scan',
                    subtitle: 'APKs & PDFs',
                    color: CyberPalette.purple,
                    onTap: () => _openPage(const ScanAttachmentPage()),
                  ),
                  _HubTileData(
                    icon: Icons.mark_chat_read_outlined,
                    title: 'Scam Message',
                    subtitle: 'SMS & ClickFix',
                    color: CyberPalette.amber,
                    onTap: () => _openPage(const ScamAnalyzerPage()),
                  ),
                  _HubTileData(
                    icon: Icons.qr_code_scanner_rounded,
                    title: 'QR Shield',
                    subtitle: 'Scan QR safely',
                    color: CyberPalette.cyan,
                    onTap: () => _openPage(const ScanQRPage()),
                  ),
                ]),
                const SizedBox(height: 20),
                const _HomeSectionTitle(
                  title: 'Protect your device',
                  subtitle: 'Privacy, breaches, apps, Wi-Fi, and account setup',
                ),
                const SizedBox(height: 10),
                _buildHubGrid([
                  _HubTileData(
                    icon: Icons.manage_search_rounded,
                    title: 'Data Breach',
                    subtitle: 'Email, phone, pwd',
                    color: CyberPalette.danger,
                    onTap: () => _openPage(const DataBreachPage()),
                  ),
                  _HubTileData(
                    icon: Icons.admin_panel_settings_outlined,
                    title: 'App Permissions',
                    subtitle: 'Who sees what',
                    color: CyberPalette.success,
                    onTap: () => _openPage(const AppPermissionsPage()),
                  ),
                  _HubTileData(
                    icon: Icons.wifi_lock_rounded,
                    title: 'Wi-Fi Security',
                    subtitle: 'Network shield',
                    color: CyberPalette.amber,
                    onTap: () => _openPage(const WiFiSecurityPage()),
                  ),
                  _HubTileData(
                    icon: Icons.fact_check_outlined,
                    title: 'Account Checklist',
                    subtitle: '2FA & passkeys',
                    color: CyberPalette.cyan,
                    onTap: () => _openPage(const AccountChecklistPage()),
                  ),
                ]),
                const SizedBox(height: 20),
                const _HomeSectionTitle(
                  title: 'Quick help & share',
                  subtitle: 'Urgent recovery steps and private device-to-device sharing',
                ),
                const SizedBox(height: 10),
                _buildHubGrid([
                  _HubTileData(
                    icon: Icons.support_agent_rounded,
                    title: 'I Was Scammed',
                    subtitle: 'Step-by-step help',
                    color: CyberPalette.danger,
                    onTap: () => _openPage(const EmergencyPlaybookPage()),
                  ),
                  _HubTileData(
                    icon: Icons.swap_horiz_rounded,
                    title: 'File Share',
                    subtitle: 'Private E2EE P2P',
                    color: CyberPalette.success,
                    onTap: () => _openPage(const OfflineFileSharePage()),
                  ),
                ]),
                const SizedBox(height: 22),
                _buildRecentActivity(recent),
                const SizedBox(height: 16),
                const _HomePrivacyNote(),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildPhoneCheckupHero() {
    final c = _checkupSnapshot;
    final hasWarn = (c?.attentionCount ?? 0) > 0 || _attentionCount > 0;
    final color = c == null
        ? CyberPalette.accent
        : c.score >= 85
            ? CyberPalette.success
            : c.score >= 65
                ? CyberPalette.cyan
                : c.score >= 40
                    ? CyberPalette.amber
                    : CyberPalette.danger;

    final String title;
    final String subtitle;
    if (_loadingDashboard && c == null) {
      title = 'Checking your phone...';
      subtitle = _hasVirusTotalApiKey
          ? 'VirusTotal connected · scanning device posture.'
          : 'Scanning device security settings locally.';
    } else if (c != null) {
      title = 'Phone Checkup: ${c.score}/100';
      subtitle = c.attentionCount > 0
          ? '${c.attentionCount} item${c.attentionCount == 1 ? '' : 's'} need review · tap for fixes'
          : '${c.overallLabel} · tap to inspect NFC, DNS, apps & clipboard';
    } else if (hasWarn) {
      title = '$_attentionCount recent result${_attentionCount == 1 ? '' : 's'} need review';
      subtitle = 'Tap to run Phone Checkup and inspect device safety.';
    } else {
      title = 'Run Phone Checkup';
      subtitle = 'Check updates, screen lock, USB debugging, NFC & privacy.';
    }

    return InkWell(
      onTap: () => _openPage(const DeviceCheckupPage()),
      borderRadius: BorderRadius.circular(18),
      child: Container(
        padding: const EdgeInsets.all(18),
        decoration: BoxDecoration(
          gradient: LinearGradient(
            begin: Alignment.topLeft,
            end: Alignment.bottomRight,
            colors: [
              color.withOpacity(0.18),
              CyberPalette.surfaceRaised,
            ],
          ),
          borderRadius: BorderRadius.circular(18),
          border: Border.all(color: color.withOpacity(0.55), width: 1.3),
        ),
        child: Row(
          children: [
            Container(
              width: 52,
              height: 52,
              decoration: BoxDecoration(
                color: color.withOpacity(0.16),
                borderRadius: BorderRadius.circular(15),
              ),
              child: Icon(Icons.health_and_safety_outlined, color: color, size: 30),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    title,
                    style: const TextStyle(
                      color: CyberPalette.textPrimary,
                      fontSize: 16.5,
                      fontWeight: FontWeight.w800,
                    ),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    subtitle,
                    style: const TextStyle(
                      color: CyberPalette.textSecondary,
                      fontSize: 12,
                      height: 1.32,
                    ),
                  ),
                ],
              ),
            ),
            Icon(Icons.chevron_right_rounded, color: color),
          ],
        ),
      ),
    );
  }

  Widget _buildHubGrid(List<_HubTileData> tiles) {
    final rows = <Widget>[];
    for (var i = 0; i < tiles.length; i += 2) {
      rows.add(
        Row(
          children: [
            Expanded(child: _buildHubTile(tiles[i])),
            const SizedBox(width: 10),
            Expanded(
              child: i + 1 < tiles.length
                  ? _buildHubTile(tiles[i + 1])
                  : const SizedBox.shrink(),
            ),
          ],
        ),
      );
      if (i + 2 < tiles.length) rows.add(const SizedBox(height: 10));
    }
    return Column(children: rows);
  }

  Widget _buildHubTile(_HubTileData tile) {
    return InkWell(
      onTap: tile.onTap,
      borderRadius: BorderRadius.circular(15),
      child: Container(
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: CyberPalette.surface,
          borderRadius: BorderRadius.circular(15),
          border: Border.all(color: CyberPalette.outline.withOpacity(0.6)),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Container(
              width: 38,
              height: 38,
              decoration: BoxDecoration(
                color: tile.color.withOpacity(0.14),
                borderRadius: BorderRadius.circular(11),
              ),
              child: Icon(tile.icon, color: tile.color, size: 21),
            ),
            const SizedBox(height: 10),
            Text(
              tile.title,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                color: CyberPalette.textPrimary,
                fontSize: 13.5,
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 2),
            Text(
              tile.subtitle,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                color: CyberPalette.textSecondary,
                fontSize: 11.5,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildSecurityOverview() {
    String title;
    String message;
    IconData icon;
    Color color;

    if (_loadingDashboard) {
      title = 'Loading your security overview';
      message = 'Checking the activity saved on this device.';
      icon = Icons.shield_outlined;
      color = CyberPalette.cyan;
    } else if (_attentionCount > 0) {
      title = '$_attentionCount recent result${_attentionCount == 1 ? '' : 's'} need review';
      message =
          'Open History to read the warning details and decide what to do next.';
      icon = Icons.warning_amber_rounded;
      color = CyberPalette.amber;
    } else if (_history.isEmpty) {
      title = 'Ready for on-demand checks';
      message =
          'Cybersecurity Toolkit does not monitor silently. Choose a tool below whenever something looks suspicious.';
      icon = Icons.verified_user_outlined;
      color = CyberPalette.accent;
    } else {
      title = 'Recent saved checks look clear';
      message =
          'No warning verdict was found in your latest saved activity. Keep checking unfamiliar content before trusting it.';
      icon = Icons.verified_rounded;
      color = CyberPalette.success;
    }

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(24),
        gradient: const LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [Color(0xFF153B4A), Color(0xFF11233A)],
        ),
        border: Border.all(color: color.withOpacity(0.34)),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withOpacity(0.24),
            blurRadius: 26,
            offset: const Offset(0, 12),
          ),
        ],
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: 66,
            height: 66,
            decoration: BoxDecoration(
              color: color.withOpacity(0.12),
              shape: BoxShape.circle,
              border: Border.all(color: color.withOpacity(0.42)),
            ),
            child: _loadingDashboard
                ? Padding(
                    padding: const EdgeInsets.all(20),
                    child: CircularProgressIndicator(
                      strokeWidth: 2.3,
                      color: color,
                    ),
                  )
                : Icon(icon, color: color, size: 33),
          ),
          const SizedBox(width: 16),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'SECURITY OVERVIEW',
                  style: TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 10.5,
                    fontWeight: FontWeight.w800,
                    letterSpacing: 1.1,
                  ),
                ),
                const SizedBox(height: 7),
                Text(
                  title,
                  style: const TextStyle(
                    color: CyberPalette.textPrimary,
                    fontSize: 20,
                    fontWeight: FontWeight.w800,
                    height: 1.18,
                  ),
                ),
                const SizedBox(height: 8),
                Text(
                  message,
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 12.5,
                    height: 1.45,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildMetrics() {
    final last = _history.isEmpty ? null : _history.first;
    return LayoutBuilder(
      builder: (context, constraints) {
        final available = constraints.maxWidth;
        final columns = available >= 680 ? 3 : (available >= 420 ? 3 : 2);
        const spacing = 10.0;
        final cardWidth =
            (available - (spacing * (columns - 1))) / columns;

        return Wrap(
          spacing: spacing,
          runSpacing: spacing,
          children: [
            _DashboardMetricCard(
              width: cardWidth,
              icon: Icons.fact_check_outlined,
              color: CyberPalette.cyan,
              value: _loadingDashboard ? '—' : '${_history.length}',
              label: 'Saved checks',
            ),
            _DashboardMetricCard(
              width: cardWidth,
              icon: Icons.schedule_rounded,
              color: CyberPalette.purple,
              value: last == null ? 'None yet' : _timeAgo(last.timestamp),
              label: 'Last activity',
            ),
            _DashboardMetricCard(
              width: cardWidth,
              icon: Icons.key_rounded,
              color: _hasVirusTotalApiKey
                  ? CyberPalette.success
                  : CyberPalette.amber,
              value: _hasVirusTotalApiKey ? 'Connected' : 'Not added',
              label: 'VirusTotal API',
            ),
          ],
        );
      },
    );
  }

  Widget _buildRecommendedAction() {
    String title;
    String message;
    String? buttonLabel;
    IconData icon;
    Color color;
    VoidCallback? action;

    if (_attentionCount > 0) {
      title = 'Review the latest warning';
      message =
          'A saved result may need your attention. Read the full details before opening, sharing or signing in.';
      buttonLabel = 'Open History';
      icon = Icons.notification_important_outlined;
      color = CyberPalette.amber;
      action = () => _openPage(const ScanHistoryPage());
    } else if (!_hasVirusTotalApiKey) {
      title = 'Connect VirusTotal for broader checks';
      message =
          'Add your VirusTotal API key in Settings. It is stored securely on this phone and is used for supported link and file checks.';
      buttonLabel = 'Open Settings';
      icon = Icons.vpn_key_outlined;
      color = CyberPalette.purple;
      action = () => _openPage(const SettingsPage());
    } else if (_history.isEmpty) {
      title = 'Check before you trust';
      message =
          'Received a strange link, QR code, file or message? Choose the matching tool from the bottom bar first.';
      buttonLabel = null;
      icon = Icons.travel_explore_rounded;
      color = CyberPalette.accent;
      action = null;
    } else {
      title = 'Use the matching tool when something feels wrong';
      message =
          'Cybersecurity Toolkit is designed for quick checks. The tools stay in the bottom bar so they are always easy to find.';
      buttonLabel = null;
      icon = Icons.touch_app_outlined;
      color = CyberPalette.accent;
      action = null;
    }

    return Container(
      padding: const EdgeInsets.all(17),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: color.withOpacity(0.38)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: 46,
            height: 46,
            decoration: BoxDecoration(
              color: color.withOpacity(0.12),
              borderRadius: BorderRadius.circular(14),
            ),
            child: Icon(icon, color: color, size: 24),
          ),
          const SizedBox(width: 13),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'RECOMMENDED NEXT STEP',
                  style: TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 10,
                    fontWeight: FontWeight.w800,
                    letterSpacing: 0.9,
                  ),
                ),
                const SizedBox(height: 6),
                Text(
                  title,
                  style: const TextStyle(
                    color: CyberPalette.textPrimary,
                    fontSize: 15,
                    fontWeight: FontWeight.w800,
                  ),
                ),
                const SizedBox(height: 5),
                Text(
                  message,
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 12,
                    height: 1.42,
                  ),
                ),
                if (buttonLabel != null && action != null) ...[
                  const SizedBox(height: 10),
                  TextButton.icon(
                    onPressed: action,
                    icon: const Icon(Icons.arrow_forward_rounded, size: 17),
                    label: Text(buttonLabel),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildRecentActivity(List<HistoryItem> recent) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            const Expanded(
              child: _HomeSectionTitle(
                title: 'Recent activity',
                subtitle: 'Your latest saved checks on this device',
              ),
            ),
            TextButton(
              onPressed: () => _openPage(const ScanHistoryPage()),
              child: const Text('View all'),
            ),
          ],
        ),
        const SizedBox(height: 10),
        if (_loadingDashboard)
          const _HomeLoadingCard()
        else if (recent.isEmpty)
          const _EmptyHomeHistory()
        else
          Container(
            decoration: BoxDecoration(
              color: CyberPalette.surface,
              borderRadius: BorderRadius.circular(18),
              border: Border.all(
                color: CyberPalette.outline.withOpacity(0.62),
              ),
            ),
            child: Column(
              children: [
                for (int index = 0; index < recent.length; index++) ...[
                  _RecentHistoryRow(
                    item: recent[index],
                    icon: _historyIcon(recent[index].type),
                    color: _verdictColor(recent[index].verdict),
                    timeLabel: _timeAgo(recent[index].timestamp),
                    onTap: () async {
                      await Navigator.push(
                        context,
                        MaterialPageRoute(
                          builder: (_) =>
                              HistoryDetailPage(item: recent[index]),
                        ),
                      );
                      await _loadDashboard();
                    },
                  ),
                  if (index != recent.length - 1)
                    const Divider(height: 1, indent: 66),
                ],
              ],
            ),
          ),
      ],
    );
  }
}

class _HomeBrandMark extends StatelessWidget {
  const _HomeBrandMark();

  @override
  Widget build(BuildContext context) {
    return ClipRRect(
      borderRadius: BorderRadius.circular(12),
      child: Image.asset(
        'assets/icons/cybersecurity_toolkit_icon.png',
        width: 40,
        height: 40,
        cacheWidth: 120,
        cacheHeight: 120,
        fit: BoxFit.cover,
        filterQuality: FilterQuality.medium,
      ),
    );
  }
}

class _ToolDockItem {
  final IconData icon;
  final String label;
  final Color color;
  final VoidCallback onTap;

  const _ToolDockItem({
    required this.icon,
    required this.label,
    required this.color,
    required this.onTap,
  });
}

class _SecurityToolDock extends StatelessWidget {
  final List<_ToolDockItem> items;

  const _SecurityToolDock({required this.items});

  @override
  Widget build(BuildContext context) {
    return SafeArea(
      top: false,
      child: Container(
        height: 88,
        decoration: BoxDecoration(
          color: CyberPalette.surface,
          border: Border(
            top: BorderSide(color: CyberPalette.outline.withOpacity(0.75)),
          ),
          boxShadow: [
            BoxShadow(
              color: Colors.black.withOpacity(0.35),
              blurRadius: 18,
              offset: const Offset(0, -5),
            ),
          ],
        ),
        child: ListView.separated(
          scrollDirection: Axis.horizontal,
          padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 5),
          itemCount: items.length,
          separatorBuilder: (_, __) => const SizedBox(width: 2),
          itemBuilder: (context, index) =>
              _ToolDockButton(item: items[index]),
        ),
      ),
    );
  }
}

class _ToolDockButton extends StatelessWidget {
  final _ToolDockItem item;

  const _ToolDockButton({required this.item});

  @override
  Widget build(BuildContext context) {
    return Semantics(
      button: true,
      label: item.label,
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(14),
        child: InkWell(
          onTap: item.onTap,
          borderRadius: BorderRadius.circular(14),
          child: SizedBox(
            width: 88,
            height: 76,
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                Container(
                  width: 38,
                  height: 38,
                  decoration: BoxDecoration(
                    color: item.color.withOpacity(0.11),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Icon(item.icon, color: item.color, size: 21),
                ),
                const SizedBox(height: 5),
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 3),
                  child: Text(
                    item.label,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    textAlign: TextAlign.center,
                    style: const TextStyle(
                      color: CyberPalette.textSecondary,
                      fontSize: 9.5,
                      fontWeight: FontWeight.w600,
                      height: 1.1,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _DashboardMetricCard extends StatelessWidget {
  final double width;
  final IconData icon;
  final Color color;
  final String value;
  final String label;

  const _DashboardMetricCard({
    required this.width,
    required this.icon,
    required this.color,
    required this.value,
    required this.label,
  });

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      width: width,
      child: Container(
        constraints: const BoxConstraints(minHeight: 106),
        padding: const EdgeInsets.all(13),
        decoration: BoxDecoration(
          color: CyberPalette.surface,
          borderRadius: BorderRadius.circular(16),
          border: Border.all(color: CyberPalette.outline.withOpacity(0.6)),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(icon, color: color, size: 21),
            const SizedBox(height: 16),
            Text(
              value,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                color: CyberPalette.textPrimary,
                fontSize: 14,
                fontWeight: FontWeight.w800,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              label,
              maxLines: 2,
              style: const TextStyle(
                color: CyberPalette.textSecondary,
                fontSize: 10.5,
                height: 1.15,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _HomeSectionTitle extends StatelessWidget {
  final String title;
  final String subtitle;

  const _HomeSectionTitle({
    required this.title,
    required this.subtitle,
  });

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          title,
          style: const TextStyle(
            color: CyberPalette.textPrimary,
            fontSize: 18,
            fontWeight: FontWeight.w800,
          ),
        ),
        const SizedBox(height: 3),
        Text(
          subtitle,
          style: const TextStyle(
            color: CyberPalette.textSecondary,
            fontSize: 12.5,
          ),
        ),
      ],
    );
  }
}

class _SafetyReminderCard extends StatelessWidget {
  const _SafetyReminderCard();

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.62)),
      ),
      child: const Column(
        children: [
          _SafetyReminderRow(
            icon: Icons.link_off_rounded,
            title: 'Pause before opening unfamiliar links',
            message: 'Check the sender and the web address first.',
          ),
          Divider(height: 1, indent: 48),
          _SafetyReminderRow(
            icon: Icons.password_rounded,
            title: 'Never reuse an important password',
            message: 'Use a different password for email, banking and social accounts.',
          ),
          Divider(height: 1, indent: 48),
          _SafetyReminderRow(
            icon: Icons.system_update_alt_rounded,
            title: 'Keep Android and your apps updated',
            message: 'Updates often fix known security problems.',
          ),
        ],
      ),
    );
  }
}

class _SafetyReminderRow extends StatelessWidget {
  final IconData icon;
  final String title;
  final String message;

  const _SafetyReminderRow({
    required this.icon,
    required this.title,
    required this.message,
  });

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 13),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: 36,
            height: 36,
            decoration: BoxDecoration(
              color: CyberPalette.accent.withOpacity(0.1),
              borderRadius: BorderRadius.circular(11),
            ),
            child: Icon(icon, color: CyberPalette.accentSoft, size: 19),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: const TextStyle(
                    color: CyberPalette.textPrimary,
                    fontSize: 12.5,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  message,
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 11.5,
                    height: 1.35,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _HomeLoadingCard extends StatelessWidget {
  const _HomeLoadingCard();

  @override
  Widget build(BuildContext context) {
    return Container(
      height: 112,
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.62)),
      ),
      child: const Center(child: CircularProgressIndicator()),
    );
  }
}

class _EmptyHomeHistory extends StatelessWidget {
  const _EmptyHomeHistory();

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.62)),
      ),
      child: const Row(
        children: [
          Icon(Icons.inbox_outlined, color: CyberPalette.textSecondary),
          SizedBox(width: 12),
          Expanded(
            child: Text(
              'No saved checks yet. The results of supported tools will appear here.',
              style: TextStyle(
                color: CyberPalette.textSecondary,
                fontSize: 12.5,
                height: 1.4,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _HomePrivacyNote extends StatelessWidget {
  const _HomePrivacyNote();

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(15),
      decoration: BoxDecoration(
        color: CyberPalette.surface.withOpacity(0.72),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.45)),
      ),
      child: const Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            Icons.privacy_tip_outlined,
            color: CyberPalette.accentSoft,
            size: 21,
          ),
          SizedBox(width: 11),
          Expanded(
            child: Text(
              'Cybersecurity Toolkit runs checks only when you choose a tool. App permission details stay on your device and are not added to scan history.',
              style: TextStyle(
                color: CyberPalette.textSecondary,
                fontSize: 12,
                height: 1.45,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _RecentHistoryRow extends StatelessWidget {
  final HistoryItem item;
  final IconData icon;
  final Color color;
  final String timeLabel;
  final VoidCallback onTap;

  const _RecentHistoryRow({
    required this.item,
    required this.icon,
    required this.color,
    required this.timeLabel,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return ListTile(
      onTap: onTap,
      minLeadingWidth: 38,
      contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 4),
      leading: Container(
        width: 40,
        height: 40,
        decoration: BoxDecoration(
          color: color.withOpacity(0.11),
          borderRadius: BorderRadius.circular(13),
        ),
        child: Icon(icon, color: color, size: 21),
      ),
      title: Text(
        item.name,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: const TextStyle(
          color: CyberPalette.textPrimary,
          fontSize: 13,
          fontWeight: FontWeight.w700,
        ),
      ),
      subtitle: Padding(
        padding: const EdgeInsets.only(top: 4),
        child: Text(
          '${item.type} • $timeLabel',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: const TextStyle(
            color: CyberPalette.textSecondary,
            fontSize: 11,
          ),
        ),
      ),
      trailing: Container(
        constraints: const BoxConstraints(maxWidth: 90),
        padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 6),
        decoration: BoxDecoration(
          color: color.withOpacity(0.1),
          borderRadius: BorderRadius.circular(999),
        ),
        child: Text(
          item.verdict,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            color: color,
            fontSize: 10,
            fontWeight: FontWeight.w700,
          ),
        ),
      ),
    );
  }
}


class _HubTileData {
  final IconData icon;
  final String title;
  final String subtitle;
  final Color color;
  final VoidCallback onTap;

  const _HubTileData({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.color,
    required this.onTap,
  });
}
