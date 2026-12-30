part of cybersecurity_toolkit;

class DeviceCheckupPage extends StatefulWidget {
  const DeviceCheckupPage({super.key});

  @override
  State<DeviceCheckupPage> createState() => _DeviceCheckupPageState();
}

class _DeviceCheckupPageState extends State<DeviceCheckupPage> {
  DeviceCheckupReport? _report;
  ClipboardRiskResult? _clipboardResult;
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    _runCheckup();
  }

  Future<void> _runCheckup({bool forceRefresh = false}) async {
    setState(() => _loading = true);
    Map<String, dynamic> native = const {};
    int? highControlCount;
    int? sideloadedCount;

    if (Platform.isAndroid) {
      native = await DeviceInspectionService.getDeviceSecurityCheckup();
      try {
        final userApps = await DeviceInspectionService.getInstalledApps(
          includeSystem: false,
          forceRefresh: forceRefresh,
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
        // Checkup still works cleanly without app list rollup.
      }
    }

    final report = DeviceCheckupHelpers.evaluate(
      nativeCheckup: native,
      highControlAppsCount: highControlCount,
      sideloadedAppsCount: sideloadedCount,
    );

    if (!mounted) return;
    setState(() {
      _report = report;
      _loading = false;
    });
  }

  Future<void> _checkClipboard() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    if (!mounted) return;
    setState(() {
      _clipboardResult = DeviceCheckupHelpers.inspectClipboardText(data?.text);
    });
  }

  Future<void> _clearClipboard() async {
    await Clipboard.setData(const ClipboardData(text: ''));
    if (!mounted) return;
    setState(() {
      _clipboardResult = const ClipboardRiskResult(
        empty: true,
        suspicious: false,
        category: 'empty',
        detail: 'Clipboard cleared.',
        preview: '',
      );
    });
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(
        content: Text('Clipboard cleared.'),
        backgroundColor: CyberPalette.success,
      ),
    );
  }

  Future<void> _handleAction(String? actionType) async {
    if (actionType == null) return;
    try {
      switch (actionType) {
        case 'security':
          await DeviceInspectionService.openSecuritySettings();
          break;
        case 'developer':
          await DeviceInspectionService.openDeveloperSettings();
          break;
        case 'nfc':
          await DeviceInspectionService.openNfcSettings();
          break;
        case 'play_protect':
          await DeviceInspectionService.openPlayProtectSettings();
          break;
        case 'network':
          await DeviceInspectionService.openNetworkSettings();
          break;
        case 'vpn':
          await DeviceInspectionService.openVpnSettings();
          break;
        case 'apps':
          if (!mounted) return;
          await Navigator.push(
            context,
            MaterialPageRoute(builder: (_) => const AppPermissionsPage()),
          );
          await _runCheckup();
          break;
      }
    } catch (_) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Could not open that settings screen on this device.'),
          backgroundColor: Colors.orange,
        ),
      );
    }
  }

  Color _statusColor(CheckupItemStatus status) {
    switch (status) {
      case CheckupItemStatus.critical:
        return CyberPalette.danger;
      case CheckupItemStatus.warn:
        return CyberPalette.amber;
      case CheckupItemStatus.info:
        return CyberPalette.cyan;
      case CheckupItemStatus.pass:
        return CyberPalette.success;
    }
  }

  IconData _statusIcon(CheckupItemStatus status) {
    switch (status) {
      case CheckupItemStatus.critical:
        return Icons.gpp_bad_rounded;
      case CheckupItemStatus.warn:
        return Icons.warning_amber_rounded;
      case CheckupItemStatus.info:
        return Icons.info_outline_rounded;
      case CheckupItemStatus.pass:
        return Icons.check_circle_outline_rounded;
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(
        title: const Text('Phone Checkup'),
        actions: [
          IconButton(
            tooltip: 'Re-run checkup',
            onPressed: _loading ? null : () => _runCheckup(forceRefresh: true),
            icon: const Icon(Icons.refresh_rounded),
          ),
        ],
      ),
      body: SafeArea(
        child: _loading || _report == null
            ? const Center(child: CircularProgressIndicator())
            : _buildContent(_report!),
      ),
    );
  }

  Widget _buildContent(DeviceCheckupReport report) {
    final color = report.score >= 85
        ? CyberPalette.success
        : report.score >= 65
            ? CyberPalette.cyan
            : report.score >= 40
                ? CyberPalette.amber
                : CyberPalette.danger;

    return RefreshIndicator(
      onRefresh: () => _runCheckup(forceRefresh: true),
      color: CyberPalette.accent,
      child: ListView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: const EdgeInsets.all(18),
        children: [
          Container(
            padding: const EdgeInsets.all(20),
            decoration: BoxDecoration(
              color: color.withOpacity(0.11),
              borderRadius: BorderRadius.circular(18),
              border: Border.all(color: color, width: 1.4),
            ),
            child: Column(
              children: [
                Text(
                  '${report.score}/100',
                  style: TextStyle(
                    color: color,
                    fontSize: 38,
                    fontWeight: FontWeight.w800,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  report.overallLabel,
                  style: const TextStyle(
                    color: CyberPalette.textPrimary,
                    fontSize: 17,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                const SizedBox(height: 6),
                Text(
                  '${report.deviceLabel}  ·  ${report.osLabel}',
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 12,
                  ),
                  textAlign: TextAlign.center,
                ),
              ],
            ),
          ),
          const SizedBox(height: 18),
          const Text(
            'Security Checks',
            style: TextStyle(
              color: CyberPalette.textPrimary,
              fontSize: 16,
              fontWeight: FontWeight.w800,
            ),
          ),
          const SizedBox(height: 10),
          ...report.items.map((item) {
            final c = _statusColor(item.status);
            return Container(
              margin: const EdgeInsets.only(bottom: 9),
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: CyberPalette.surface,
                borderRadius: BorderRadius.circular(14),
                border: Border.all(
                  color: item.status == CheckupItemStatus.pass
                      ? CyberPalette.outline.withOpacity(0.5)
                      : c.withOpacity(0.55),
                ),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(_statusIcon(item.status), color: c, size: 22),
                  const SizedBox(width: 11),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          item.title,
                          style: const TextStyle(
                            color: CyberPalette.textPrimary,
                            fontSize: 13.5,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        const SizedBox(height: 3),
                        Text(
                          item.summary,
                          style: const TextStyle(
                            color: CyberPalette.textSecondary,
                            fontSize: 12,
                            height: 1.38,
                          ),
                        ),
                        if (item.actionType != null &&
                            item.actionLabel.isNotEmpty) ...[
                          const SizedBox(height: 8),
                          OutlinedButton(
                            onPressed: () => _handleAction(item.actionType),
                            style: OutlinedButton.styleFrom(
                              minimumSize: const Size(0, 36),
                              padding: const EdgeInsets.symmetric(
                                horizontal: 14,
                                vertical: 4,
                              ),
                              side: BorderSide(color: c.withOpacity(0.7)),
                              foregroundColor: c,
                            ),
                            child: Text(
                              item.actionLabel,
                              style: const TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                ],
              ),
            );
          }),
          const SizedBox(height: 14),
          _buildClipboardCard(),
          const SizedBox(height: 16),
          _buildPlayProtectAndTheftCard(),
          const SizedBox(height: 16),
          const Text(
            'All checks run locally on your device. Zero device settings are uploaded.',
            style: TextStyle(color: CyberPalette.textSecondary, fontSize: 11),
            textAlign: TextAlign.center,
          ),
          const SizedBox(height: 20),
        ],
      ),
    );
  }

  Widget _buildClipboardCard() {
    final res = _clipboardResult;
    final color = res == null
        ? CyberPalette.accent
        : res.suspicious
            ? CyberPalette.danger
            : CyberPalette.success;

    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(
          color: res != null && res.suspicious
              ? CyberPalette.danger
              : CyberPalette.outline.withOpacity(0.6),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Row(
            children: [
              Icon(Icons.content_paste_search_rounded, color: CyberPalette.accent),
              SizedBox(width: 8),
              Text(
                'Clipboard Hygiene',
                style: TextStyle(
                  color: CyberPalette.textPrimary,
                  fontSize: 14.5,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          const Text(
            'Android blocks background clipboard spying. Check on demand for hidden ClickFix scripts or clear copied passwords/OTPs.',
            style: TextStyle(
              color: CyberPalette.textSecondary,
              fontSize: 12,
              height: 1.38,
            ),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: OutlinedButton.icon(
                  onPressed: _checkClipboard,
                  icon: const Icon(Icons.search_rounded, size: 17),
                  label: const Text('Inspect', style: TextStyle(fontSize: 12.5)),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: OutlinedButton.icon(
                  onPressed: _clearClipboard,
                  icon: const Icon(Icons.cleaning_services_outlined, size: 17),
                  label: const Text('Clear now', style: TextStyle(fontSize: 12.5)),
                ),
              ),
            ],
          ),
          if (res != null) ...[
            const SizedBox(height: 10),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(11),
              decoration: BoxDecoration(
                color: color.withOpacity(0.10),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: color.withOpacity(0.5)),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    res.detail,
                    style: TextStyle(color: color, fontSize: 12, fontWeight: FontWeight.w600),
                  ),
                  if (res.preview.isNotEmpty) ...[
                    const SizedBox(height: 4),
                    Text(
                      res.preview,
                      style: const TextStyle(
                        color: CyberPalette.textSecondary,
                        fontSize: 11,
                        fontFamily: 'monospace',
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildPlayProtectAndTheftCard() {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: CyberPalette.surfaceRaised,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.7)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'Manual Android Protections to Verify',
            style: TextStyle(
              color: CyberPalette.textPrimary,
              fontSize: 14,
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 6),
          const Text(
            'Android hides these toggles from third-party apps. Open Settings once to confirm they are ON:',
            style: TextStyle(color: CyberPalette.textSecondary, fontSize: 12),
          ),
          const SizedBox(height: 8),
          const Text(
            '• Google Play Protect (scans installed apps)\n'
            '• Theft Detection Lock & Offline Device Lock\n'
            '• Remote Lock & Identity Check (Android 15/16)',
            style: TextStyle(
              color: CyberPalette.textPrimary,
              fontSize: 12,
              height: 1.5,
            ),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: OutlinedButton(
                  onPressed: () => _handleAction('play_protect'),
                  child: const Text('Play Protect', style: TextStyle(fontSize: 12)),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: OutlinedButton(
                  onPressed: () => _handleAction('security'),
                  child: const Text('Theft & Security', style: TextStyle(fontSize: 12)),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
