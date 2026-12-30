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

      final vtApiKey =
          (await SecureSecrets.getVirusTotalApiKey())?.trim();

      debugPrint('[URL CHECK] directVirusTotal=true');
      debugPrint('[URL CHECK] url=$url');
      debugPrint(
        '[URL CHECK] keyPresent=${vtApiKey?.isNotEmpty == true}',
      );
      debugPrint('[URL CHECK] keyLength=${vtApiKey?.length ?? 0}');

      final result = await UrlAnalysisService.analyze(
        url: url,
        virusTotalApiKey: vtApiKey,
        onProgress: (message) {
          debugPrint('[URL CHECK] $message');
          if (mounted) {
            setState(() => _checkStatusMsg = message);
          }
        },
      );

      final methodUsed = result['method_used']?.toString();
      final cacheDuration = methodUsed == 'VirusTotal'
          ? const Duration(hours: 8)
          : const Duration(minutes: 30);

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
                      'VirusTotal URL Protection',
                      style: TextStyle(
                        color: Colors.white,
                        fontSize: 18,
                        fontWeight: FontWeight.w600,
                      ),
                      textAlign: TextAlign.center,
                    ),
                    SizedBox(height: 8),
                    Text(
                      'VirusTotal is queried directly from this device using your API key.\nFor files & APKs, EMBER2024 provides Layer 2 static analysis.',
                      style: TextStyle(
                        color: Colors.white,
                        fontSize: 14,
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
                        'VirusTotal checks URL against 80+ security vendors'),
                    const SizedBox(height: 8),
                    _buildInfoRow('2️⃣',
                        'Your VirusTotal API key stays securely on this device'),
                    const SizedBox(height: 8),
                    _buildInfoRow('3️⃣',
                        'Use Scan Attachment for EMBER2024 Layer 2 file malware analysis'),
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
                      'VirusTotal Direct Mode (EMBER2024 active for files)',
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

  @override
  Widget build(BuildContext context) {
    final verdict = widget.result['verdict'] ?? 'Unknown';
    final confidence = (widget.result['confidence'] ?? 0.0) as double;
    final methodUsed =
        widget.result['method_used']?.toString() ?? 'Unknown';
    final details =
        widget.result['details']?.toString() ?? 'No details available';
    final vtStatus = widget.result['vt_status']?.toString();
    final vtMessage = widget.result['vt_message']?.toString();
    final vtResult = widget.result['vt_result'] as Map<String, dynamic>?;
    final mlResult = widget.result['ml_result'] as Map<String, dynamic>?;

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
                    // Only show confidence for ML Model results
                    if (methodUsed.startsWith('ML Model'))
                      Padding(
                        padding: const EdgeInsets.only(bottom: 4),
                        child: Text(
                          'Confidence: ${(confidence * 100).toStringAsFixed(1)}%',
                          style: const TextStyle(
                            color: Colors.white,
                            fontSize: 16,
                          ),
                        ),
                      ),
                    Text(
                      'Method: $methodUsed',
                      style: TextStyle(
                        color: Colors.white.withOpacity(0.7),
                        fontSize: 14,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 16),

              if (methodUsed.startsWith('ML Model') &&
                  vtStatus != null &&
                  vtStatus != 'success') ...[
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(16),
                  decoration: BoxDecoration(
                    color: Colors.orange.withOpacity(0.12),
                    borderRadius: BorderRadius.circular(14),
                    border: Border.all(
                      color: Colors.orange.withOpacity(0.55),
                    ),
                  ),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Icon(
                        Icons.info_outline,
                        color: Colors.orange,
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Text(
                          vtMessage ??
                              'VirusTotal was unavailable, so the ML fallback was used.',
                          style: const TextStyle(
                            color: Colors.white,
                            fontSize: 13,
                            height: 1.4,
                          ),
                        ),
                      ),
                    ],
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

              // ML Model Results
              if (mlResult != null) ...[
                const SizedBox(height: 24),
                _buildSection(
                  'ML Model Results',
                  Container(
                    padding: const EdgeInsets.all(16),
                    decoration: BoxDecoration(
                      color: CyberPalette.surface,
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: Column(
                      children: [
                        _buildStatRow(
                          'Prediction',
                          mlResult['prediction']?.toString() ?? 'Unknown',
                          mlResult['prediction'] == 'Malicious'
                              ? Colors.red
                              : Colors.green,
                        ),
                        _buildStatRow(
                          'Malicious Probability',
                          '${((mlResult['malicious_probability'] ?? 0.0) * 100).toStringAsFixed(2)}%',
                          Colors.red,
                        ),
                        _buildStatRow(
                          'Benign Probability',
                          '${((mlResult['benign_probability'] ?? 0.0) * 100).toStringAsFixed(2)}%',
                          Colors.green,
                        ),
                        _buildStatRow(
                          'Model Confidence',
                          '${((mlResult['confidence'] ?? 0.0) * 100).toStringAsFixed(2)}%',
                          Colors.blue,
                        ),
                      ],
                    ),
                  ),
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
