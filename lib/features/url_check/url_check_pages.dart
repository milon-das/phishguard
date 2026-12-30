part of cybersecurity_toolkit;

class CheckURLPage extends StatefulWidget {
  final String? initialUrl;

  const CheckURLPage({super.key, this.initialUrl});

  @override
  State<CheckURLPage> createState() => _CheckURLPageState();
}

class _CheckURLPageState extends State<CheckURLPage> {
  final TextEditingController _urlController = TextEditingController();
  bool _isChecking = false;
  String _checkStatusMsg = 'Checking URL...';

  @override
  void initState() {
    super.initState();
    // If an initial URL is provided, paste it into the text field
    if (widget.initialUrl != null && widget.initialUrl!.isNotEmpty) {
      _urlController.text = widget.initialUrl!;

      // Show a dialog to inform the user
      WidgetsBinding.instance.addPostFrameCallback((_) {
        _showURLReceivedDialog();
      });
    }
  }

  void _showURLReceivedDialog() {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        backgroundColor: CyberPalette.surface,
        title: const Row(
          children: [
            Icon(Icons.link, color: CyberPalette.accent),
            SizedBox(width: 8),
            Text('URL Received', style: TextStyle(color: Colors.white)),
          ],
        ),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'A URL has been pasted into the scanner. Review it and click "Scan URL" to check for threats.',
              style: TextStyle(color: Colors.white70),
            ),
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: CyberPalette.background,
                borderRadius: BorderRadius.circular(14),
              ),
              child: Text(
                widget.initialUrl!,
                style: const TextStyle(
                  color: CyberPalette.accent,
                  fontSize: 12,
                ),
                maxLines: 3,
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child:
                const Text('OK', style: TextStyle(color: CyberPalette.accent)),
          ),
        ],
      ),
    );
  }

  @override
  void dispose() {
    _urlController.dispose();
    super.dispose();
  }

  Future<void> _checkUrl() async {
    final url = _urlController.text.trim();

    if (url.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Please enter a URL'),
          backgroundColor: Colors.orange,
        ),
      );
      return;
    }

    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('URL must start with http:// or https://'),
          backgroundColor: Colors.red,
        ),
      );
      return;
    }

    if (url.length > 2048) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('URL is too long (max 2048 characters)'),
          backgroundColor: Colors.red,
        ),
      );
      return;
    }

    setState(() {
      _isChecking = true;
      _checkStatusMsg = 'Checking VirusTotal...';
    });

    try {
      final vtApiKey = (await SecureSecrets.getVirusTotalApiKey())?.trim();
      final gsbApiKey = (await SecureSecrets.getSafeBrowsingApiKey())?.trim();
      final urlhausKey = (await SecureSecrets.getUrlhausAuthKey())?.trim();
      final expectedSig = UrlIntelligenceService.buildProviderSignature(
        virusTotalApiKey: vtApiKey,
        safeBrowsingApiKey: gsbApiKey,
        urlhausAuthKey: urlhausKey,
      );

      final cachedResult = await HistoryManager.getCachedResult(url, 'URL');
      final cachedSig =
          cachedResult?.fullData?['providers_signature']?.toString();

      if (cachedResult != null && cachedSig == expectedSig) {
        if (mounted) {
          setState(() => _isChecking = false);

          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              content: Row(
                children: [
                  const Icon(Icons.history, color: Colors.white),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      'Showing cached result (scanned ${_getTimeAgo(cachedResult.timestamp)})',
                    ),
                  ),
                ],
              ),
              backgroundColor: Colors.blue,
              duration: const Duration(seconds: 3),
            ),
          );

          Navigator.push(
            context,
            MaterialPageRoute(
              builder: (context) => URLResultsPage(
                url: url,
                result: cachedResult.fullData ?? {},
              ),
            ),
          );
        }
        return;
      }

      final result = await UrlAnalysisService.analyze(
        url: url,
        virusTotalApiKey: vtApiKey,
        safeBrowsingApiKey: gsbApiKey,
        urlhausAuthKey: urlhausKey,
        onProgress: (message) {
          debugPrint('[URL CHECK] $message');
          if (mounted) {
            setState(() => _checkStatusMsg = message);
          }
        },
      );

      final methodUsed = result['method_used']?.toString() ?? '';
      final cacheDuration = methodUsed.contains('VirusTotal') ||
              methodUsed.contains('Google Safe Browsing') ||
              methodUsed.contains('URLhaus')
          ? const Duration(hours: 4)
          : const Duration(minutes: 15);

      final historyItem = HistoryItem(
        id: DateTime.now().millisecondsSinceEpoch.toString(),
        type: 'URL',
        name: url,
        verdict: result['verdict']?.toString() ?? 'Unknown',
        detectionStats:
            result['details']?.toString() ?? 'No details available',
        timestamp: DateTime.now(),
        cacheUntil: DateTime.now().add(cacheDuration),
        fullData: result,
      );

      await HistoryManager.saveHistoryItem(historyItem);

      if (!mounted) return;
      setState(() => _isChecking = false);

      Navigator.push(
        context,
        MaterialPageRoute(
          builder: (context) => URLResultsPage(
            url: url,
            result: result,
          ),
        ),
      );
    } on SocketException {
      if (!mounted) return;
      setState(() => _isChecking = false);
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('No internet connection. Please check your network.'),
          backgroundColor: Colors.red,
          duration: Duration(seconds: 5),
        ),
      );
    } on TimeoutException {
      if (!mounted) return;
      setState(() => _isChecking = false);
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
            'The analysis timed out. Please wait a moment and try again.',
          ),
          backgroundColor: Colors.red,
          duration: Duration(seconds: 6),
        ),
      );
    } catch (error) {
      debugPrint('[URL CHECK] Error: $error');
      if (!mounted) return;
      setState(() => _isChecking = false);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Error: $error'),
          backgroundColor: Colors.red,
          duration: const Duration(seconds: 6),
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(
        backgroundColor: CyberPalette.surface,
        title: const Text('Check URL', style: TextStyle(color: Colors.white)),
        leading: IconButton(
          icon: const Icon(Icons.arrow_back, color: Colors.white),
          onPressed: () => Navigator.pop(context),
        ),
      ),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24.0),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              // Info Card
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(20),
                decoration: BoxDecoration(
                  color: CyberPalette.surfaceRaised,
                  borderRadius: BorderRadius.circular(14),
                  border: Border.all(
                    color: CyberPalette.outline,
                    width: 2,
                  ),
                ),
                child: const Column(
                  children: [
                    Icon(
                      Icons.security,
                      color: Colors.white,
                      size: 48,
                    ),
                    SizedBox(height: 12),
                    Text(
                      'Multi-Source URL Protection',
                      style: TextStyle(
                        color: Colors.white,
                        fontSize: 18,
                        fontWeight: FontWeight.w600,
                      ),
                      textAlign: TextAlign.center,
                    ),
                    SizedBox(height: 8),
                    Text(
                      'Checks VirusTotal, free ICANN RDAP domain age, local privacy guards, and optional Google Safe Browsing / URLhaus / urlscan.io.',
                      style: TextStyle(
                        color: Colors.white,
                        fontSize: 13.5,
                        height: 1.4,
                      ),
                      textAlign: TextAlign.center,
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 32),

              // URL Input
              const Text(
                'Enter URL to Check',
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 16,
                  fontWeight: FontWeight.w500,
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _urlController,
                style: const TextStyle(color: Colors.white),
                keyboardType: TextInputType.url,
                autocorrect: false,
                enableSuggestions: false,
                smartDashesType: SmartDashesType.disabled,
                smartQuotesType: SmartQuotesType.disabled,
                decoration: InputDecoration(
                  hintText: 'https://example.com',
                  hintStyle: TextStyle(color: Colors.white.withOpacity(0.5)),
                  filled: true,
                  fillColor: CyberPalette.surface,
                  border: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(14),
                    borderSide: BorderSide.none,
                  ),
                  prefixIcon: const Icon(Icons.link, color: Colors.white70),
                  suffixIcon: _urlController.text.isNotEmpty
                      ? IconButton(
                          icon: const Icon(Icons.clear, color: Colors.white70),
                          onPressed: () {
                            _urlController.clear();
                            setState(() {});
                          },
                        )
                      : null,
                ),
                onChanged: (value) {
                  setState(() {});
                },
                enabled: !_isChecking,
              ),
              const SizedBox(height: 24),

              // Check Button
              // Do not use a fixed 54 px height here. Progress messages can be
              // longer than the available width on smaller phones, which used
              // to cause the yellow/black RenderFlex overflow indicator.
              SizedBox(
                width: double.infinity,
                child: ElevatedButton(
                  onPressed: _isChecking ? null : _checkUrl,
                  style: ElevatedButton.styleFrom(
                    backgroundColor: CyberPalette.accent,
                    disabledBackgroundColor: CyberPalette.surfaceAlt,
                    minimumSize: const Size.fromHeight(58),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 16,
                      vertical: 14,
                    ),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(14),
                    ),
                  ),
                  child: _isChecking
                      ? Row(
                          children: [
                            const SizedBox(
                              width: 20,
                              height: 20,
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                valueColor:
                                    AlwaysStoppedAnimation<Color>(Colors.white),
                              ),
                            ),
                            const SizedBox(width: 12),
                            Expanded(
                              child: AnimatedSwitcher(
                                duration: const Duration(milliseconds: 180),
                                child: Text(
                                  _checkStatusMsg,
                                  key: ValueKey(_checkStatusMsg),
                                  maxLines: 2,
                                  softWrap: true,
                                  overflow: TextOverflow.ellipsis,
                                  textAlign: TextAlign.center,
                                  style: const TextStyle(
                                    fontSize: 14,
                                    height: 1.25,
                                    color: Colors.white,
                                    fontWeight: FontWeight.w500,
                                  ),
                                ),
                              ),
                            ),
                          ],
                        )
                      : const Text(
                          'Check URL',
                          style: TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w600,
                            color: Colors.white,
                          ),
                        ),
                ),
              ),
              const SizedBox(height: 24),

              // Info Section
              Container(
                padding: const EdgeInsets.all(16),
                decoration: BoxDecoration(
                  color: CyberPalette.surface,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Icon(Icons.info_outline, color: Colors.blue[300]),
                        const SizedBox(width: 8),
                        const Text(
                          'How it works',
                          style: TextStyle(
                            color: Colors.white,
                            fontSize: 16,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 12),
                    _buildInfoRow('1️⃣',
                        'Instant local privacy & spoofing checks (no data sent for private IPs)'),
                    const SizedBox(height: 8),
                    _buildInfoRow('2️⃣',
                        'Parallel threat intelligence (VirusTotal + free RDAP domain age + optional Safe Browsing & URLhaus)'),
                    const SizedBox(height: 8),
                    _buildInfoRow('3️⃣',
                        'Optional unlisted deep browser scan via urlscan.io when you ask for it'),
                  ],
                ),
              ),

              const SizedBox(height: 16),

              // Backend Status
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: CyberPalette.surface,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: const Row(
                  children: [
                    Icon(Icons.circle, size: 8, color: Colors.green),
                    SizedBox(width: 8),
                    Text(
                      'Multi-Source Threat Intelligence Active',
                      style: TextStyle(
                        color: Colors.white70,
                        fontSize: 12,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildInfoRow(String emoji, String text) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(emoji, style: const TextStyle(fontSize: 16)),
        const SizedBox(width: 8),
        Expanded(
          child: Text(
            text,
            style: TextStyle(
              color: Colors.white.withOpacity(0.8),
              fontSize: 14,
            ),
          ),
        ),
      ],
    );
  }

  void _showBackendSettings() {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        backgroundColor: CyberPalette.surface,
        title: const Row(
          children: [
            Icon(Icons.cloud_done, color: Colors.green),
            SizedBox(width: 8),
            Text('Backend Status', style: TextStyle(color: Colors.white)),
          ],
        ),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'EMBER2024 Layer 2 backend is hosted on Render.com:',
              style: TextStyle(color: Colors.white70, fontSize: 14),
            ),
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: Colors.green.withOpacity(0.1),
                border: Border.all(color: Colors.green.withOpacity(0.4)),
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Text(
                'https://phishguard-ml-backend.onrender.com',
                style: TextStyle(
                  color: Colors.green,
                  fontSize: 13,
                  fontWeight: FontWeight.w500,
                ),
              ),
            ),
            const SizedBox(height: 10),
            Text(
              'No configuration needed — always available.',
              style: TextStyle(color: Colors.blue[200], fontSize: 12),
            ),
          ],
        ),
        actions: [
          ElevatedButton(
            onPressed: () => Navigator.pop(context),
            style:
                ElevatedButton.styleFrom(backgroundColor: CyberPalette.accent),
            child: const Text('OK'),
          ),
        ],
      ),
    );
  }

  String _getTimeAgo(DateTime dateTime) {
    final now = DateTime.now();
    final difference = now.difference(dateTime);

    if (difference.inMinutes < 1) {
      return 'just now';
    } else if (difference.inMinutes < 60) {
      return '${difference.inMinutes}m ago';
    } else if (difference.inHours < 24) {
      return '${difference.inHours}h ago';
    } else if (difference.inDays < 7) {
      return '${difference.inDays}d ago';
    } else {
      return '${(difference.inDays / 7).floor()}w ago';
    }
  }
}

// URL Results Page
class URLResultsPage extends StatefulWidget {
  final String url;
  final Map<String, dynamic> result;

  const URLResultsPage({
    super.key,
    required this.url,
    required this.result,
  });

  @override
  State<URLResultsPage> createState() => _URLResultsPageState();
}

class _URLResultsPageState extends State<URLResultsPage> {
  bool _showFlaggedVendors = false;
  bool _showTechnicalDetails = false;
  bool _showScreenshotPreview = false;
  bool _runningDeepScan = false;
  String _deepScanStatus = 'Starting deep browser scan...';
  Map<String, dynamic>? _urlscanResult;

  @override
  void initState() {
    super.initState();
    final vt = widget.result['vt_result'] as Map<String, dynamic>?;
    final flagged = (vt?['flagged_vendors'] as List?) ?? const [];
    if (flagged.isNotEmpty) {
      _showTechnicalDetails = true;
      _showFlaggedVendors = true;
    }
  }

  Future<void> _runDeepScan() async {
    final apiKey = await SecureSecrets.getUrlscanApiKey();
    if (apiKey == null || apiKey.isEmpty) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
            'Add a free urlscan.io API key in Settings to run a deep browser scan.',
          ),
          backgroundColor: Colors.orange,
        ),
      );
      return;
    }

    final local = widget.result['local_checks'] as Map<String, dynamic>?;
    final isSensitive = local?['is_sensitive'] == true;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: CyberPalette.surface,
        title: Text(
          isSensitive ? 'Possible Private Link!' : 'Deep Browser Scan?',
          style: TextStyle(
            color: isSensitive ? Colors.orangeAccent : Colors.white,
          ),
        ),
        content: Text(
          isSensitive
              ? 'This URL looks like it contains a private token, reset, or invite code. '
                  'Sending it to an external browser scanner may expose that link.\n\n'
                  'Are you sure you want to submit an unlisted scan to urlscan.io?'
              : 'urlscan.io will open this website in an isolated remote browser (unlisted visibility) '
                  'and inspect redirects, network requests, and phishing indicators. Takes ~15–30 seconds.',
          style: const TextStyle(color: Colors.white70, fontSize: 13.5, height: 1.4),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('Cancel'),
          ),
          ElevatedButton(
            onPressed: () => Navigator.pop(ctx, true),
            style: ElevatedButton.styleFrom(
              backgroundColor: isSensitive ? Colors.orange : CyberPalette.accent,
            ),
            child: const Text('Run Scan'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;

    setState(() {
      _runningDeepScan = true;
      _deepScanStatus = 'Submitting to urlscan.io...';
    });
    try {
      final res = await UrlIntelligenceService.runDeepUrlScan(
        url: widget.url,
        apiKey: apiKey,
        onProgress: (msg) {
          if (mounted) setState(() => _deepScanStatus = msg);
        },
      );
      if (!mounted) return;
      setState(() {
        _urlscanResult = res;
        _runningDeepScan = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _runningDeepScan = false);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Deep scan failed: $e'),
          backgroundColor: Colors.red,
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final baseVerdict = widget.result['verdict']?.toString() ?? 'Unverified';
    final urlscanVerdict = _urlscanResult?['verdict']?.toString();
    final verdict = urlscanVerdict == 'malicious'
        ? 'Malicious'
        : (urlscanVerdict == 'suspicious' && baseVerdict == 'Safe'
            ? 'Suspicious'
            : baseVerdict);
    final rawHeadline = widget.result['verdict_headline']?.toString() ?? '';
    final String headline = urlscanVerdict == 'malicious'
        ? 'Danger — Do Not Open'
        : (rawHeadline.isNotEmpty
            ? rawHeadline
            : (verdict == 'Safe'
                ? 'No Known Threats Found'
                : (verdict == 'Suspicious'
                    ? 'Be Careful — Suspicious'
                    : (verdict == 'Malicious'
                        ? 'Danger — Do Not Open'
                        : 'Could Not Fully Check'))));
    final methodUsed = widget.result['method_used']?.toString() ?? 'Unknown';
    final details =
        widget.result['details']?.toString() ?? 'No details available';
    final vtResult = widget.result['vt_result'] as Map<String, dynamic>?;
    final sources = (widget.result['sources'] as List?) ?? const [];
    final actions = (widget.result['recommended_actions'] as List?) ?? const [];
    final localChecks = widget.result['local_checks'] as Map<String, dynamic>?;
    final localWarnings = (localChecks?['warnings'] as List?) ?? const [];
    final gsbUsed = widget.result['gsb_used'] == true;
    final scannedAtRaw = widget.result['scanned_at']?.toString();
    final scannedAt = scannedAtRaw != null
        ? DateTime.tryParse(scannedAtRaw)?.toLocal()
        : null;
    final scannedLabel = scannedAt != null
        ? DateFormat('MMM d, h:mm a').format(scannedAt)
        : null;

    // Build quick at-a-glance summary pills
    final summaryPills = <Widget>[];
    if (vtResult != null) {
      final mal = (vtResult['malicious'] as int?) ?? 0;
      final susp = (vtResult['suspicious'] as int?) ?? 0;
      final total = (vtResult['total'] as int?) ?? 0;
      final flagged = mal + susp;
      summaryPills.add(
        _buildSummaryPill(
          icon: flagged > 0 ? Icons.gpp_bad_rounded : Icons.verified_user_rounded,
          label: '$flagged/$total Vendors Flagged',
          color: flagged >= 2
              ? Colors.redAccent
              : (flagged == 1 ? Colors.orangeAccent : Colors.greenAccent),
        ),
      );
    }
    final rdapMatches = sources
        .whereType<Map>()
        .where((s) => s['provider'] == 'Domain Age (RDAP)')
        .toList();
    final rdapEntry = rdapMatches.isNotEmpty ? rdapMatches.first : null;
    final ageDays = rdapEntry?['age_days'] as int?;
    if (ageDays != null) {
      final ageShort = ageDays < 30
          ? '$ageDays days old'
          : (ageDays < 365
              ? '${(ageDays / 30).floor()} mo old'
              : '${(ageDays / 365).floor()} yr old');
      summaryPills.add(
        _buildSummaryPill(
          icon: Icons.calendar_today_rounded,
          label: 'Domain: $ageShort',
          color: ageDays < 30 ? Colors.orangeAccent : Colors.lightBlueAccent,
        ),
      );
    }
    final isHttpOnly = localChecks?['is_http_only'] == true;
    final isPrivate = localChecks?['is_private'] == true;
    if (isPrivate) {
      summaryPills.add(
        _buildSummaryPill(
          icon: Icons.lock_person_rounded,
          label: 'Kept Local',
          color: Colors.lightBlueAccent,
        ),
      );
    } else {
      summaryPills.add(
        _buildSummaryPill(
          icon: isHttpOnly ? Icons.lock_open_rounded : Icons.lock_rounded,
          label: isHttpOnly ? 'HTTP (Unencrypted)' : 'HTTPS',
          color: isHttpOnly ? Colors.orangeAccent : Colors.white70,
        ),
      );
    }
    final checkedScanners = sources
        .whereType<Map>()
        .where((s) =>
            s['status'] == 'ok' &&
            s['verdict'] != 'info' &&
            s['verdict'] != 'caution')
        .toList();
    if (checkedScanners.isNotEmpty) {
      final alerts = checkedScanners
          .where((s) => s['verdict'] == 'malicious' || s['verdict'] == 'suspicious')
          .length;
      summaryPills.add(
        _buildSummaryPill(
          icon: Icons.layers_rounded,
          label: alerts > 0
              ? '$alerts/${checkedScanners.length} Alert${alerts == 1 ? '' : 's'}'
              : '${checkedScanners.length}/${checkedScanners.length} Clean',
          color: alerts > 0 ? Colors.redAccent : Colors.greenAccent,
        ),
      );
    }

    Color verdictColor;
    IconData verdictIcon;

    switch (verdict) {
      case 'Safe':
        verdictColor = Colors.green;
        verdictIcon = Icons.check_circle_rounded;
        break;
      case 'Suspicious':
        verdictColor = Colors.orange;
        verdictIcon = Icons.warning_amber_rounded;
        break;
      case 'Malicious':
        verdictColor = Colors.red;
        verdictIcon = Icons.dangerous_rounded;
        break;
      default:
        verdictColor = Colors.blueGrey;
        verdictIcon = Icons.shield_outlined;
    }

    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(
        backgroundColor: CyberPalette.surface,
        title: const Text('URL Check Results',
            style: TextStyle(color: Colors.white)),
        leading: IconButton(
          icon: const Icon(Icons.arrow_back, color: Colors.white),
          onPressed: () => Navigator.pop(context),
        ),
      ),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(20.0),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              // Hero Verdict Card
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(22),
                decoration: BoxDecoration(
                  color: verdictColor.withOpacity(0.16),
                  borderRadius: BorderRadius.circular(16),
                  border: Border.all(color: verdictColor, width: 1.8),
                ),
                child: Column(
                  children: [
                    Icon(verdictIcon, color: verdictColor, size: 58),
                    const SizedBox(height: 12),
                    Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 4,
                      ),
                      decoration: BoxDecoration(
                        color: verdictColor.withOpacity(0.22),
                        borderRadius: BorderRadius.circular(20),
                      ),
                      child: Text(
                        verdict.toUpperCase(),
                        style: TextStyle(
                          color: verdictColor,
                          fontSize: 12,
                          fontWeight: FontWeight.bold,
                          letterSpacing: 0.8,
                        ),
                      ),
                    ),
                    const SizedBox(height: 8),
                    Text(
                      headline,
                      textAlign: TextAlign.center,
                      style: const TextStyle(
                        color: Colors.white,
                        fontSize: 22,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                    const SizedBox(height: 8),
                    Text(
                      details,
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        color: Colors.white.withOpacity(0.82),
                        fontSize: 13.5,
                        height: 1.4,
                      ),
                    ),
                    const SizedBox(height: 10),
                    Text(
                      scannedLabel != null
                          ? 'Checked by $methodUsed • $scannedLabel'
                          : 'Checked by $methodUsed',
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        color: Colors.white.withOpacity(0.55),
                        fontSize: 12,
                      ),
                    ),
                  ],
                ),
              ),

              if (summaryPills.isNotEmpty) ...[
                const SizedBox(height: 14),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: summaryPills,
                ),
              ],
              const SizedBox(height: 18),

              if (actions.isNotEmpty) ...[
                _buildSection(
                  'Recommended Action',
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: CyberPalette.surface,
                      borderRadius: BorderRadius.circular(14),
                      border: Border.all(color: verdictColor.withOpacity(0.45)),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: actions.map((a) {
                        return Padding(
                          padding: const EdgeInsets.only(bottom: 8),
                          child: Row(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Icon(Icons.chevron_right,
                                  size: 18, color: verdictColor),
                              const SizedBox(width: 6),
                              Expanded(
                                child: Text(
                                  a.toString(),
                                  style: const TextStyle(
                                    color: Colors.white,
                                    fontSize: 13.5,
                                    height: 1.35,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        );
                      }).toList(),
                    ),
                  ),
                ),
              ],

              const SizedBox(height: 20),

              // URL Display
              _buildSection(
                'Checked URL',
                Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: CyberPalette.surface,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Row(
                    children: [
                      const Icon(Icons.link, color: Colors.white70, size: 20),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          widget.url,
                          style: const TextStyle(
                            color: Colors.white,
                            fontSize: 13.5,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),

              // Detection Sources Matrix
              if (sources.isNotEmpty) ...[
                const SizedBox(height: 22),
                _buildSection(
                  'Detection Sources',
                  Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: CyberPalette.surface,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: Column(
                      children: sources.asMap().entries.map((mapEntry) {
                        final idx = mapEntry.key;
                        final entry = mapEntry.value;
                        if (entry is! Map) return const SizedBox.shrink();
                        final prov = entry['provider']?.toString() ?? 'Source';
                        final v = entry['verdict']?.toString() ?? 'unknown';
                        final det = entry['detail']?.toString() ?? '';
                        Color c = Colors.white54;
                        String badge = 'INFO';
                        IconData srcIcon = Icons.info_outline_rounded;
                        if (v == 'malicious') {
                          c = Colors.redAccent;
                          badge = 'FLAGGED';
                          srcIcon = Icons.dangerous_rounded;
                        } else if (v == 'suspicious') {
                          c = Colors.orangeAccent;
                          badge = 'SUSPICIOUS';
                          srcIcon = Icons.warning_amber_rounded;
                        } else if (v == 'clean') {
                          c = Colors.greenAccent;
                          badge = 'CLEAN';
                          srcIcon = Icons.check_circle_rounded;
                        } else if (v == 'caution') {
                          c = Colors.orangeAccent;
                          badge = 'NEW DOMAIN';
                          srcIcon = Icons.schedule_rounded;
                        } else if (v == 'skipped') {
                          c = Colors.white38;
                          badge = 'OPTIONAL';
                          srcIcon = Icons.remove_circle_outline_rounded;
                        } else if (v == 'unknown') {
                          c = Colors.amberAccent;
                          badge = 'UNAVAILABLE';
                          srcIcon = Icons.help_outline_rounded;
                        }
                        return Column(
                          children: [
                            if (idx > 0)
                              const Divider(color: Colors.white10, height: 18),
                            Row(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Padding(
                                  padding: const EdgeInsets.only(top: 2),
                                  child: Icon(srcIcon, size: 19, color: c),
                                ),
                                const SizedBox(width: 10),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        prov,
                                        style: const TextStyle(
                                          color: Colors.white,
                                          fontSize: 14,
                                          fontWeight: FontWeight.w600,
                                        ),
                                      ),
                                      const SizedBox(height: 2),
                                      Text(
                                        det,
                                        style: const TextStyle(
                                          color: Colors.white70,
                                          fontSize: 12.5,
                                          height: 1.35,
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                                const SizedBox(width: 8),
                                Container(
                                  padding: const EdgeInsets.symmetric(
                                      horizontal: 8, vertical: 3),
                                  decoration: BoxDecoration(
                                    color: c.withOpacity(0.15),
                                    borderRadius: BorderRadius.circular(8),
                                  ),
                                  child: Text(
                                    badge,
                                    style: TextStyle(
                                      color: c,
                                      fontSize: 10.5,
                                      fontWeight: FontWeight.bold,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ],
                        );
                      }).toList(),
                    ),
                  ),
                ),
              ],

              // Local Privacy & Link Structure Checks
              if (localWarnings.isNotEmpty) ...[
                const SizedBox(height: 22),
                _buildSection(
                  'Privacy & Link Checks',
                  Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: CyberPalette.surface,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: Column(
                      children: localWarnings.map((w) {
                        if (w is! Map) return const SizedBox.shrink();
                        final sev = w['severity']?.toString() ?? 'info';
                        final Color c = sev == 'high'
                            ? Colors.redAccent
                            : (sev == 'medium'
                                ? Colors.orangeAccent
                                : Colors.lightBlueAccent);
                        return Padding(
                          padding: const EdgeInsets.only(bottom: 10),
                          child: Row(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Icon(Icons.info_outline, size: 18, color: c),
                              const SizedBox(width: 8),
                              Expanded(
                                child: RichText(
                                  text: TextSpan(
                                    style: const TextStyle(
                                        fontSize: 12.5, height: 1.35),
                                    children: [
                                      TextSpan(
                                        text: '${w['name']}: ',
                                        style: TextStyle(
                                          color: c,
                                          fontWeight: FontWeight.w600,
                                        ),
                                      ),
                                      TextSpan(
                                        text: w['detail']?.toString() ?? '',
                                        style: const TextStyle(
                                            color: Colors.white70),
                                      ),
                                    ],
                                  ),
                                ),
                              ),
                            ],
                          ),
                        );
                      }).toList(),
                    ),
                  ),
                ),
              ],

              // Deep Browser Scan Result (urlscan.io)
              if (_urlscanResult != null) ...[
                const SizedBox(height: 22),
                _buildUrlscanResultCard(_urlscanResult!),
              ],

              // Opt-in Deep Browser Scan Button
              if (_urlscanResult == null &&
                  localChecks?['is_private'] != true) ...[
                const SizedBox(height: 20),
                SizedBox(
                  width: double.infinity,
                  child: OutlinedButton.icon(
                    onPressed: _runningDeepScan ? null : _runDeepScan,
                    icon: _runningDeepScan
                        ? const SizedBox(
                            width: 18,
                            height: 18,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: CyberPalette.accent,
                            ),
                          )
                        : const Icon(
                            Icons.travel_explore_rounded,
                            color: CyberPalette.accent,
                          ),
                    label: Text(
                      _runningDeepScan
                          ? _deepScanStatus
                          : 'Deep Browser Scan (urlscan.io)',
                      style: const TextStyle(color: Colors.white),
                    ),
                    style: OutlinedButton.styleFrom(
                      side: const BorderSide(color: CyberPalette.accent),
                      padding: const EdgeInsets.symmetric(vertical: 13),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(14),
                      ),
                    ),
                  ),
                ),
              ],

              // Collapsible Technical Details (VirusTotal vendor breakdown)
              if (vtResult != null) ...[
                const SizedBox(height: 20),
                GestureDetector(
                  onTap: () => setState(
                    () => _showTechnicalDetails = !_showTechnicalDetails,
                  ),
                  child: Container(
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: CyberPalette.surface,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: Row(
                      children: [
                        const Icon(
                          Icons.analytics_outlined,
                          color: Colors.white70,
                          size: 20,
                        ),
                        const SizedBox(width: 8),
                        const Expanded(
                          child: Text(
                            'Technical Details (VirusTotal)',
                            style: TextStyle(
                              color: Colors.white,
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ),
                        Icon(
                          _showTechnicalDetails
                              ? Icons.keyboard_arrow_up
                              : Icons.keyboard_arrow_down,
                          color: Colors.white70,
                        ),
                      ],
                    ),
                  ),
                ),
                if (_showTechnicalDetails) ...[
                  const SizedBox(height: 8),
                  Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: CyberPalette.surface,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: Column(
                      children: [
                        _buildStatRow(
                            'Malicious',
                            vtResult['malicious']?.toString() ?? '0',
                            Colors.red),
                        _buildStatRow(
                            'Suspicious',
                            vtResult['suspicious']?.toString() ?? '0',
                            Colors.orange),
                        _buildStatRow(
                            'Harmless',
                            vtResult['harmless']?.toString() ?? '0',
                            Colors.green),
                        _buildStatRow(
                            'Undetected',
                            vtResult['undetected']?.toString() ?? '0',
                            Colors.grey),
                        const Divider(color: Colors.white24, height: 24),
                        _buildStatRow(
                            'Detection Rate',
                            vtResult['detection_rate']?.toString() ?? 'N/A',
                            Colors.blue),
                      ],
                    ),
                  ),
                  if (vtResult['flagged_vendors'] != null &&
                      (vtResult['flagged_vendors'] as List).isNotEmpty) ...[
                    const SizedBox(height: 12),
                    GestureDetector(
                      onTap: () => setState(
                        () => _showFlaggedVendors = !_showFlaggedVendors,
                      ),
                      child: Container(
                        padding: const EdgeInsets.all(14),
                        decoration: BoxDecoration(
                          color: CyberPalette.surface,
                          borderRadius: BorderRadius.circular(14),
                          border: Border.all(
                            color: Colors.orange.withOpacity(0.3),
                            width: 1,
                          ),
                        ),
                        child: Row(
                          mainAxisAlignment: MainAxisAlignment.spaceBetween,
                          children: [
                            Row(
                              children: [
                                const Icon(
                                  Icons.warning_amber_rounded,
                                  color: Colors.orange,
                                  size: 20,
                                ),
                                const SizedBox(width: 8),
                                Text(
                                  'Flagged Vendors (${(vtResult['flagged_vendors'] as List).length})',
                                  style: const TextStyle(
                                    color: Colors.white,
                                    fontSize: 15,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                              ],
                            ),
                            Icon(
                              _showFlaggedVendors
                                  ? Icons.keyboard_arrow_up
                                  : Icons.keyboard_arrow_down,
                              color: Colors.white70,
                            ),
                          ],
                        ),
                      ),
                    ),
                    if (_showFlaggedVendors)
                      Container(
                        margin: const EdgeInsets.only(top: 8),
                        padding: const EdgeInsets.all(16),
                        decoration: BoxDecoration(
                          color: CyberPalette.surface,
                          borderRadius: BorderRadius.circular(14),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            const Text(
                              'These security vendors flagged this URL:',
                              style: TextStyle(
                                color: Colors.white70,
                                fontSize: 13,
                              ),
                            ),
                            const SizedBox(height: 12),
                            ...(vtResult['flagged_vendors'] as List)
                                .map((vendor) {
                              final vendorName = vendor['vendor'] ?? 'Unknown';
                              final category =
                                  vendor['category'] ?? 'malicious';
                              final categoryColor = category == 'malicious'
                                  ? Colors.red
                                  : Colors.orange;

                              return Padding(
                                padding:
                                    const EdgeInsets.symmetric(vertical: 6),
                                child: Row(
                                  children: [
                                    Icon(
                                      category == 'malicious'
                                          ? Icons.dangerous
                                          : Icons.warning,
                                      color: categoryColor,
                                      size: 16,
                                    ),
                                    const SizedBox(width: 8),
                                    Expanded(
                                      child: Text(
                                        vendorName,
                                        style: const TextStyle(
                                          color: Colors.white,
                                          fontSize: 14,
                                        ),
                                      ),
                                    ),
                                    Container(
                                      padding: const EdgeInsets.symmetric(
                                        horizontal: 8,
                                        vertical: 2,
                                      ),
                                      decoration: BoxDecoration(
                                        color: categoryColor.withOpacity(0.2),
                                        borderRadius: BorderRadius.circular(4),
                                        border: Border.all(
                                          color: categoryColor.withOpacity(0.5),
                                          width: 1,
                                        ),
                                      ),
                                      child: Text(
                                        category,
                                        style: TextStyle(
                                          color: categoryColor,
                                          fontSize: 11,
                                          fontWeight: FontWeight.bold,
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              );
                            }),
                          ],
                        ),
                      ),
                  ],
                ],
              ],

              if (gsbUsed) ...[
                const SizedBox(height: 16),
                const Text(
                  'Advisory from Google Safe Browsing: threat checks are provided as a best-effort warning and are not guaranteed to catch all malicious sites.',
                  style: TextStyle(color: Colors.white38, fontSize: 11),
                ),
              ],

              const SizedBox(height: 28),

              // Action Button
              SizedBox(
                width: double.infinity,
                height: 50,
                child: ElevatedButton(
                  onPressed: () {
                    Navigator.pop(context);
                  },
                  style: ElevatedButton.styleFrom(
                    backgroundColor: CyberPalette.accent,
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(14),
                    ),
                  ),
                  child: const Text(
                    'Check Another URL',
                    style: TextStyle(
                      fontSize: 16,
                      fontWeight: FontWeight.w600,
                      color: Colors.white,
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildSummaryPill({
    required IconData icon,
    required String label,
    required Color color,
  }) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withOpacity(0.35)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 14, color: color),
          const SizedBox(width: 5),
          Text(
            label,
            style: TextStyle(
              color: color,
              fontSize: 12,
              fontWeight: FontWeight.w600,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildUrlscanResultCard(Map<String, dynamic> data) {
    final v = data['verdict']?.toString() ?? 'unknown';
    final Color accent = v == 'malicious'
        ? Colors.redAccent
        : (v == 'suspicious'
            ? Colors.orangeAccent
            : (v == 'clean' ? Colors.greenAccent : Colors.lightBlueAccent));
    final String badge = v == 'malicious'
        ? 'FLAGGED'
        : (v == 'suspicious'
            ? 'SUSPICIOUS'
            : (v == 'clean' ? 'CLEAN' : 'PENDING'));
    final brands = (data['brands'] as List?) ?? const [];
    final redirected = data['redirected'] == true;
    final finalDomain = data['final_domain']?.toString() ?? '';
    final pageTitle = data['page_title']?.toString() ?? '';
    final asnName = data['asn_name']?.toString() ?? '';
    final country = data['country']?.toString() ?? '';
    final tlsIssuer = data['tls_issuer']?.toString() ?? '';
    final extDomains = data['external_domains_count'] ?? 0;
    final screenshotUrl = data['screenshot_url']?.toString() ?? '';
    final reportUrl = data['report_url']?.toString() ?? '';

    return _buildSection(
      'Deep Browser Scan (urlscan.io)',
      Container(
        padding: const EdgeInsets.all(16),
        decoration: BoxDecoration(
          color: CyberPalette.surface,
          borderRadius: BorderRadius.circular(14),
          border: Border.all(color: accent.withOpacity(0.5)),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.travel_explore_rounded, color: accent, size: 20),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    data['detail']?.toString() ?? '',
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 13.5,
                      fontWeight: FontWeight.w500,
                      height: 1.35,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Container(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(
                    color: accent.withOpacity(0.16),
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Text(
                    badge,
                    style: TextStyle(
                      color: accent,
                      fontSize: 10.5,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ),
              ],
            ),
            if (brands.isNotEmpty) ...[
              const SizedBox(height: 10),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: Colors.red.withOpacity(0.14),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: Colors.redAccent.withOpacity(0.4)),
                ),
                child: Row(
                  children: [
                    const Icon(Icons.warning_amber_rounded,
                        color: Colors.redAccent, size: 18),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        'Possible brand lookalike: ${brands.join(', ')}',
                        style: const TextStyle(
                          color: Colors.redAccent,
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
            if (finalDomain.isNotEmpty ||
                pageTitle.isNotEmpty ||
                asnName.isNotEmpty ||
                tlsIssuer.isNotEmpty ||
                (extDomains is int && extDomains > 0)) ...[
              const Divider(color: Colors.white12, height: 20),
              if (pageTitle.isNotEmpty)
                _buildInfoPair('Page title', pageTitle),
              if (finalDomain.isNotEmpty)
                _buildInfoPair(
                  'Destination',
                  redirected
                      ? '$finalDomain (redirected!)'
                      : '$finalDomain (same site)',
                  valueColor: redirected ? Colors.orangeAccent : Colors.white,
                ),
              if (asnName.isNotEmpty)
                _buildInfoPair(
                  'Hosted by',
                  country.isNotEmpty ? '$asnName ($country)' : asnName,
                ),
              if (tlsIssuer.isNotEmpty)
                _buildInfoPair('Certificate', tlsIssuer),
              if (extDomains is int && extDomains > 0)
                _buildInfoPair(
                  'Other sites contacted',
                  '$extDomains external domain${extDomains == 1 ? '' : 's'}',
                ),
            ],
            if (screenshotUrl.isNotEmpty) ...[
              const SizedBox(height: 10),
              TextButton.icon(
                onPressed: () => setState(
                  () => _showScreenshotPreview = !_showScreenshotPreview,
                ),
                icon: Icon(
                  _showScreenshotPreview
                      ? Icons.visibility_off_rounded
                      : Icons.image_outlined,
                  size: 18,
                  color: Colors.lightBlueAccent,
                ),
                label: Text(
                  _showScreenshotPreview
                      ? 'Hide Website Preview'
                      : 'Show Website Preview',
                  style: const TextStyle(color: Colors.lightBlueAccent),
                ),
              ),
              if (_showScreenshotPreview)
                ClipRRect(
                  borderRadius: BorderRadius.circular(10),
                  child: Image.network(
                    screenshotUrl,
                    fit: BoxFit.cover,
                    errorBuilder: (_, __, ___) => const Padding(
                      padding: EdgeInsets.all(8.0),
                      child: Text(
                        'Preview image not ready yet — open the full report below.',
                        style: TextStyle(color: Colors.white54, fontSize: 12),
                      ),
                    ),
                  ),
                ),
            ],
            if (reportUrl.isNotEmpty) ...[
              const SizedBox(height: 8),
              SizedBox(
                width: double.infinity,
                child: OutlinedButton.icon(
                  onPressed: () async {
                    final uri = Uri.tryParse(reportUrl);
                    if (uri != null) {
                      await launchUrl(
                        uri,
                        mode: LaunchMode.externalApplication,
                      );
                    }
                  },
                  icon: const Icon(Icons.open_in_new_rounded,
                      size: 17, color: Colors.white),
                  label: const Text(
                    'Open Full Report',
                    style: TextStyle(color: Colors.white),
                  ),
                  style: OutlinedButton.styleFrom(
                    side: const BorderSide(color: Colors.white24),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(12),
                    ),
                  ),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildInfoPair(String label, String value, {Color? valueColor}) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 118,
            child: Text(
              label,
              style: const TextStyle(color: Colors.white54, fontSize: 12),
            ),
          ),
          Expanded(
            child: Text(
              value,
              style: TextStyle(
                color: valueColor ?? Colors.white,
                fontSize: 12.5,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildSection(String title, Widget content) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          title,
          style: const TextStyle(
            color: Colors.white,
            fontSize: 18,
            fontWeight: FontWeight.w600,
          ),
        ),
        const SizedBox(height: 12),
        content,
      ],
    );
  }

  Widget _buildStatRow(String label, String value, Color color) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8.0),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Text(
            label,
            style: TextStyle(
              color: Colors.white.withOpacity(0.7),
              fontSize: 14,
            ),
          ),
          Text(
            value,
            style: TextStyle(
              color: color,
              fontSize: 14,
              fontWeight: FontWeight.w600,
            ),
          ),
        ],
      ),
    );
  }
}
