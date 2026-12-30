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
      final cachedResult = await HistoryManager.getCachedResult(url, 'URL');

      if (cachedResult != null) {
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

      final vtApiKey = (await SecureSecrets.getVirusTotalApiKey())?.trim();
      final gsbApiKey = (await SecureSecrets.getSafeBrowsingApiKey())?.trim();
      final urlhausKey = (await SecureSecrets.getUrlhausAuthKey())?.trim();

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
  bool _runningDeepScan = false;
  String _deepScanStatus = 'Starting deep browser scan...';
  Map<String, dynamic>? _urlscanResult;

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
    final methodUsed = widget.result['method_used']?.toString() ?? 'Unknown';
    final details =
        widget.result['details']?.toString() ?? 'No details available';
    final vtResult = widget.result['vt_result'] as Map<String, dynamic>?;
    final sources = (widget.result['sources'] as List?) ?? const [];
    final actions = (widget.result['recommended_actions'] as List?) ?? const [];
    final localChecks = widget.result['local_checks'] as Map<String, dynamic>?;
    final localWarnings = (localChecks?['warnings'] as List?) ?? const [];
    final gsbUsed = widget.result['gsb_used'] == true;

    Color verdictColor;
    IconData verdictIcon;

    switch (verdict) {
      case 'Safe':
        verdictColor = Colors.green;
        verdictIcon = Icons.check_circle;
        break;
      case 'Suspicious':
        verdictColor = Colors.orange;
        verdictIcon = Icons.warning;
        break;
      case 'Malicious':
        verdictColor = Colors.red;
        verdictIcon = Icons.dangerous;
        break;
      default:
        verdictColor = Colors.grey;
        verdictIcon = Icons.help;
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
          padding: const EdgeInsets.all(24.0),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              // Verdict Card
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(24),
                decoration: BoxDecoration(
                  color: verdictColor.withOpacity(0.2),
                  borderRadius: BorderRadius.circular(14),
                  border: Border.all(color: verdictColor, width: 2),
                ),
                child: Column(
                  children: [
                    Icon(verdictIcon, color: verdictColor, size: 64),
                    const SizedBox(height: 16),
                    Text(
                      verdict.toUpperCase(),
                      style: TextStyle(
                        color: verdictColor,
                        fontSize: 28,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                    const SizedBox(height: 8),
                    Text(
                      'Sources: $methodUsed',
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        color: Colors.white.withOpacity(0.7),
                        fontSize: 13.5,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 16),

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
                          padding: const EdgeInsets.only(bottom: 6),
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

              const SizedBox(height: 24),

              // URL Display
              _buildSection(
                'Checked URL',
                Container(
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: CyberPalette.surface,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Row(
                    children: [
                      const Icon(Icons.link, color: Colors.white70),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Text(
                          widget.url,
                          style: const TextStyle(
                            color: Colors.white,
                            fontSize: 14,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),

              const SizedBox(height: 24),

              // VirusTotal Results (previously "Analysis Details")
              if (vtResult != null) ...[
                _buildSection(
                  'VirusTotal Results',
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
                ),

                // Flagged Vendors Section (expandable, only if vendors flagged it)
                if (vtResult['flagged_vendors'] != null &&
                    (vtResult['flagged_vendors'] as List).isNotEmpty) ...[
                  const SizedBox(height: 16),
                  GestureDetector(
                    onTap: () {
                      setState(() {
                        _showFlaggedVendors = !_showFlaggedVendors;
                      });
                    },
                    child: Container(
                      padding: const EdgeInsets.all(16),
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
                                  fontSize: 16,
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

                  // Expanded vendor list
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
                            final category = vendor['category'] ?? 'malicious';
                            final categoryColor = category == 'malicious'
                                ? Colors.red
                                : Colors.orange;

                            return Padding(
                              padding: const EdgeInsets.symmetric(vertical: 6),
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
                          }).toList(),
                        ],
                      ),
                    ),
                ],
                const SizedBox(height: 24),
              ],

              // Analysis Details (previously "VirusTotal Results")
              _buildSection(
                'Analysis Details',
                Container(
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: CyberPalette.surface,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Text(
                    details,
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 14,
                      height: 1.5,
                    ),
                  ),
                ),
              ),

              // Detection Sources Matrix
              if (sources.isNotEmpty) ...[
                const SizedBox(height: 24),
                _buildSection(
                  'Detection Sources',
                  Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: CyberPalette.surface,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: Column(
                      children: sources.map((entry) {
                        if (entry is! Map) return const SizedBox.shrink();
                        final prov = entry['provider']?.toString() ?? 'Source';
                        final v = entry['verdict']?.toString() ?? 'unknown';
                        final det = entry['detail']?.toString() ?? '';
                        Color c = Colors.white54;
                        String badge = 'INFO';
                        if (v == 'malicious') {
                          c = Colors.redAccent;
                          badge = 'FLAGGED';
                        } else if (v == 'suspicious') {
                          c = Colors.orangeAccent;
                          badge = 'SUSPICIOUS';
                        } else if (v == 'clean') {
                          c = Colors.greenAccent;
                          badge = 'CLEAN';
                        } else if (v == 'caution') {
                          c = Colors.orangeAccent;
                          badge = 'NEW DOMAIN';
                        } else if (v == 'skipped') {
                          c = Colors.white38;
                          badge = 'OPTIONAL';
                        }
                        return Padding(
                          padding: const EdgeInsets.only(bottom: 12),
                          child: Row(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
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
                                        color: Colors.white60,
                                        fontSize: 12.5,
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
                        );
                      }).toList(),
                    ),
                  ),
                ),
              ],

              // Local Privacy & Link Structure Checks
              if (localWarnings.isNotEmpty) ...[
                const SizedBox(height: 24),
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
                const SizedBox(height: 24),
                _buildSection(
                  'Deep Browser Scan (urlscan.io)',
                  Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: CyberPalette.surface,
                      borderRadius: BorderRadius.circular(14),
                      border: Border.all(
                        color: (_urlscanResult!['verdict'] == 'malicious'
                                ? Colors.redAccent
                                : Colors.lightBlueAccent)
                            .withOpacity(0.5),
                      ),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          _urlscanResult!['detail']?.toString() ?? '',
                          style: const TextStyle(
                            color: Colors.white,
                            fontSize: 13.5,
                            height: 1.4,
                          ),
                        ),
                        if ((_urlscanResult!['final_domain'] ?? '')
                            .toString()
                            .isNotEmpty) ...[
                          const SizedBox(height: 8),
                          Text(
                            'Final domain: ${_urlscanResult!['final_domain']}',
                            style: const TextStyle(
                                color: Colors.white70, fontSize: 12.5),
                          ),
                        ],
                        if ((_urlscanResult!['asn_name'] ?? '')
                            .toString()
                            .isNotEmpty)
                          Text(
                            'Hosting: ${_urlscanResult!['asn_name']} (${_urlscanResult!['country'] ?? '?'})',
                            style: const TextStyle(
                                color: Colors.white70, fontSize: 12.5),
                          ),
                        if ((_urlscanResult!['external_domains_count'] ?? 0) > 0)
                          Text(
                            'External domains contacted: ${_urlscanResult!['external_domains_count']}',
                            style: const TextStyle(
                                color: Colors.white70, fontSize: 12.5),
                          ),
                      ],
                    ),
                  ),
                ),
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

              if (gsbUsed) ...[
                const SizedBox(height: 16),
                const Text(
                  'Google Safe Browsing advisory: threat checks are provided as a best-effort warning and are not guaranteed to catch all malicious sites.',
                  style: TextStyle(color: Colors.white38, fontSize: 11),
                ),
              ],

              const SizedBox(height: 32),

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
