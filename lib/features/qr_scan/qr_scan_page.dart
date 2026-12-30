part of cybersecurity_toolkit;

class ScanQRPage extends StatefulWidget {
  const ScanQRPage({super.key});

  @override
  State<ScanQRPage> createState() => _ScanQRPageState();
}

class _ScanQRPageState extends State<ScanQRPage> {
  final MobileScannerController _controller = MobileScannerController();
  String? _scannedText;
  ParsedQrPayload? _parsed;
  bool _scannedIsUrl = false;
  bool _revealWifiPassword = false;
  bool _isChecking = false;
  String _checkStatusMsg = 'Analyzing URL...';
  Map<String, dynamic>? _checkResult;
  bool _usedCache = false;


  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _showPayload(String rawValue) {
    final value = rawValue.trim();
    if (value.isEmpty) return;
    _controller.stop();
    final parsed = QrPayloadHelpers.inspect(value);
    setState(() {
      _scannedText = value;
      _parsed = parsed;
      _scannedIsUrl = parsed.type == QrPayloadType.url;
      _revealWifiPassword = false;
      _checkResult = null;
      _isChecking = false;
      _usedCache = false;
    });
  }

  void _handleDetection(BarcodeCapture capture) {
    if (_scannedText != null) return;
    final barcodes = capture.barcodes;
    if (barcodes.isEmpty) return;
    final value = barcodes.first.rawValue?.trim();
    if (value == null || value.isEmpty) return;
    _showPayload(value);
  }

  Future<void> _scanFromGallery() async {
    try {
      final picked = await FilePicker.platform.pickFiles(type: FileType.image);
      final path = picked?.files.single.path;
      if (path == null || path.isEmpty) return;
      final capture = await _controller.analyzeImage(path);
      final value = capture?.barcodes.firstOrNull?.rawValue?.trim();
      if (!mounted) return;
      if (value == null || value.isEmpty) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('No QR code found in that image.'),
            backgroundColor: Colors.orange,
          ),
        );
        return;
      }
      _showPayload(value);
    } catch (_) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Could not scan QR from that image.'),
          backgroundColor: Colors.red,
        ),
      );
    }
  }

  Future<void> _checkManualQrText() async {
    final controller = TextEditingController();
    final submitted = await showDialog<String>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        backgroundColor: CyberPalette.surface,
        title: const Text(
          'Inspect QR Text',
          style: TextStyle(color: CyberPalette.textPrimary),
        ),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Paste raw QR text (link, WIFI:, upi://, tel:, or text) to inspect safely without opening it.',
              style: TextStyle(color: CyberPalette.textSecondary, fontSize: 12),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: controller,
              maxLines: 3,
              autofocus: true,
              style: const TextStyle(color: CyberPalette.textPrimary, fontSize: 13),
              decoration: const InputDecoration(
                hintText: 'Paste QR content here...',
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () async {
              final data = await Clipboard.getData(Clipboard.kTextPlain);
              if (data?.text != null && data!.text!.trim().isNotEmpty) {
                controller.text = data.text!.trim();
              }
            },
            child: const Text('Paste'),
          ),
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: const Text('Cancel'),
          ),
          ElevatedButton(
            onPressed: () => Navigator.pop(dialogContext, controller.text),
            child: const Text('Inspect'),
          ),
        ],
      ),
    );
    controller.dispose();
    if (submitted != null && submitted.trim().isNotEmpty && mounted) {
      _showPayload(submitted);
    }
  }

  Color _verdictColor(String verdict) {
    switch (verdict) {
      case 'Safe':
        return Colors.green;
      case 'Malicious':
        return Colors.red;
      case 'Suspicious':
        return Colors.orange;
      default:
        return Colors.grey;
    }
  }

  IconData _verdictIcon(String verdict) {
    switch (verdict) {
      case 'Safe':
        return Icons.check_circle;
      case 'Malicious':
        return Icons.dangerous;
      case 'Suspicious':
        return Icons.warning;
      default:
        return Icons.help_outline;
    }
  }

  Future<void> _runCheck() async {
    final url = _scannedText!;

    if (url.length > 2048) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('URL is too long (max 2048 characters)'),
            backgroundColor: Colors.red,
          ),
        );
      }
      return;
    }

    setState(() {
      _isChecking = true;
      _checkResult = null;
      _usedCache = false;
      _checkStatusMsg = 'Checking VirusTotal...';
    });

    try {
      final cached = await HistoryManager.getCachedResult(url, 'QR');
      if (cached != null && mounted) {
        setState(() {
          _checkResult = cached.fullData ?? {};
          _isChecking = false;
          _usedCache = true;
        });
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
          debugPrint('[QR CHECK] $message');
          if (mounted) {
            setState(() => _checkStatusMsg = message);
          }
        },
      );

      final methodUsed = result['method_used']?.toString();
      final cacheDuration = methodUsed == 'VirusTotal'
          ? const Duration(hours: 8)
          : const Duration(minutes: 30);

      await HistoryManager.saveHistoryItem(
        HistoryItem(
          id: DateTime.now().millisecondsSinceEpoch.toString(),
          type: 'QR',
          name: url,
          verdict: result['verdict']?.toString() ?? 'Unknown',
          detectionStats:
              result['details']?.toString() ?? 'No details available',
          timestamp: DateTime.now(),
          cacheUntil: DateTime.now().add(cacheDuration),
          fullData: result,
        ),
      );

      if (!mounted) return;
      setState(() {
        _checkResult = result;
        _isChecking = false;
      });
    } on SocketException {
      if (!mounted) return;
      setState(() => _isChecking = false);
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('No internet connection. Please check your network.'),
          backgroundColor: Colors.red,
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
          duration: Duration(seconds: 5),
        ),
      );
    } catch (error) {
      debugPrint('[QR CHECK] Error: $error');
      if (!mounted) return;
      setState(() => _isChecking = false);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Error: $error'),
          backgroundColor: Colors.red,
          duration: const Duration(seconds: 5),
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
        title:
            const Text('Scan QR Code', style: TextStyle(color: Colors.white)),
        leading: IconButton(
          icon: const Icon(Icons.arrow_back, color: Colors.white),
          onPressed: () => Navigator.pop(context),
        ),
      ),
      body: _scannedText != null ? _buildResultPage() : _buildScanner(),
    );
  }

  Widget _buildScanner() {
    return Stack(
      children: [
        MobileScanner(
          controller: _controller,
          onDetect: _handleDetection,
        ),
        Positioned.fill(
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Container(
                width: 240,
                height: 240,
                decoration: BoxDecoration(
                  border: Border.all(color: Colors.white70, width: 3),
                  borderRadius: BorderRadius.circular(16),
                ),
              ),
              const SizedBox(height: 24),
              const Text(
                'Point at a QR code to scan',
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 16,
                  shadows: [Shadow(color: Colors.black, blurRadius: 4)],
                ),
              ),
            ],
          ),
        ),
        Positioned(
          left: 20,
          right: 20,
          bottom: 28,
          child: SafeArea(
            top: false,
            child: Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: CyberPalette.background.withOpacity(0.84),
                borderRadius: BorderRadius.circular(16),
                border: Border.all(color: CyberPalette.outline),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: OutlinedButton.icon(
                      onPressed: _scanFromGallery,
                      icon: const Icon(Icons.image_outlined, size: 18),
                      label: const Text('From Image', style: TextStyle(fontSize: 12.5)),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: OutlinedButton.icon(
                      onPressed: _checkManualQrText,
                      icon: const Icon(Icons.content_paste_search_rounded, size: 18),
                      label: const Text('Paste Text', style: TextStyle(fontSize: 12.5)),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildResultPage() {
    final verdict = _checkResult?['verdict'] as String?;
    final methodUsed = _checkResult?['method_used'] as String?;
    final details = _checkResult?['details'] as String? ?? '';

    final parsed = _parsed ?? QrPayloadHelpers.inspect(_scannedText!);
    final riskColor = parsed.riskLevel == 'danger'
        ? CyberPalette.danger
        : parsed.riskLevel == 'caution'
            ? CyberPalette.amber
            : CyberPalette.success;

    return SafeArea(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(20.0),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Header row
            Row(
              children: [
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: riskColor.withOpacity(0.14),
                    borderRadius: BorderRadius.circular(14),
                    border: Border.all(color: riskColor.withOpacity(0.5)),
                  ),
                  child: Icon(
                    parsed.type == QrPayloadType.dangerousScheme
                        ? Icons.block_rounded
                        : parsed.type == QrPayloadType.wifi
                            ? Icons.wifi_rounded
                            : parsed.type == QrPayloadType.upiPayment ||
                                    parsed.type == QrPayloadType.cryptoPayment
                                ? Icons.payments_outlined
                                : _scannedIsUrl
                                    ? Icons.link_rounded
                                    : Icons.qr_code_scanner_rounded,
                    color: riskColor,
                    size: 28,
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        parsed.title,
                        style: TextStyle(
                          color: parsed.riskLevel == 'danger'
                              ? CyberPalette.danger
                              : Colors.white,
                          fontSize: 18,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                      Text(
                        parsed.summary,
                        style: TextStyle(
                          color: Colors.white.withOpacity(0.72),
                          fontSize: 12,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),

            if (parsed.warnings.isNotEmpty) ...[
              const SizedBox(height: 16),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: riskColor.withOpacity(0.11),
                  borderRadius: BorderRadius.circular(14),
                  border: Border.all(color: riskColor),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: parsed.warnings
                      .map(
                        (w) => Padding(
                          padding: const EdgeInsets.only(bottom: 4),
                          child: Text(
                            '• $w',
                            style: const TextStyle(
                              color: CyberPalette.textPrimary,
                              fontSize: 12.5,
                              height: 1.38,
                            ),
                          ),
                        ),
                      )
                      .toList(),
                ),
              ),
            ],

            if (parsed.details.isNotEmpty) ...[
              const SizedBox(height: 16),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: CyberPalette.surface,
                  borderRadius: BorderRadius.circular(14),
                  border: Border.all(color: CyberPalette.outline),
                ),
                child: Column(
                  children: parsed.details.entries.map((entry) {
                    final isPassword = entry.key == 'Password';
                    final shown = isPassword && !_revealWifiPassword
                        ? '••••••••••••'
                        : entry.value;
                    return Padding(
                      padding: const EdgeInsets.symmetric(vertical: 4),
                      child: Row(
                        children: [
                          SizedBox(
                            width: 92,
                            child: Text(
                              entry.key,
                              style: const TextStyle(
                                color: CyberPalette.textSecondary,
                                fontSize: 12,
                              ),
                            ),
                          ),
                          Expanded(
                            child: SelectableText(
                              shown,
                              style: const TextStyle(
                                color: CyberPalette.textPrimary,
                                fontSize: 13,
                                fontFamily: 'monospace',
                              ),
                            ),
                          ),
                          if (isPassword)
                            IconButton(
                              tooltip: _revealWifiPassword ? 'Hide' : 'Show',
                              icon: Icon(
                                _revealWifiPassword
                                    ? Icons.visibility_off_outlined
                                    : Icons.visibility_outlined,
                                size: 18,
                              ),
                              onPressed: () => setState(
                                () => _revealWifiPassword = !_revealWifiPassword,
                              ),
                            ),
                        ],
                      ),
                    );
                  }).toList(),
                ),
              ),
            ],

            const SizedBox(height: 16),

            // Raw content box with inline copy icon (masked for Wi-Fi QR unless revealed)
            if (parsed.type != QrPayloadType.wifi || _revealWifiPassword)
              Container(
                width: double.infinity,
                padding: const EdgeInsets.fromLTRB(14, 12, 6, 12),
                decoration: BoxDecoration(
                  color: CyberPalette.surface,
                  borderRadius: BorderRadius.circular(14),
                  border: Border.all(color: CyberPalette.outline),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(
                      child: SelectableText(
                        _scannedText!,
                        style: const TextStyle(
                          color: Colors.white,
                          fontSize: 13,
                        ),
                      ),
                    ),
                    GestureDetector(
                      onTap: () {
                        Clipboard.setData(ClipboardData(text: _scannedText!));
                        ScaffoldMessenger.of(context).showSnackBar(
                          const SnackBar(
                            content: Text('Copied to clipboard'),
                            duration: Duration(seconds: 2),
                          ),
                        );
                      },
                      child: Container(
                        padding: const EdgeInsets.all(6),
                        margin: const EdgeInsets.only(left: 8),
                        decoration: BoxDecoration(
                          color: CyberPalette.accent.withOpacity(0.15),
                          borderRadius: BorderRadius.circular(6),
                        ),
                        child: const Icon(
                          Icons.copy,
                          color: Colors.white54,
                          size: 18,
                        ),
                      ),
                    ),
                  ],
                ),
              ),

            const SizedBox(height: 20),

            // ── URL check area ──
            if (_scannedIsUrl) ...[
              if (_checkResult == null && !_isChecking)
                SizedBox(
                  width: double.infinity,
                  child: ElevatedButton.icon(
                    onPressed: _runCheck,
                    icon: const Icon(Icons.security, size: 20),
                    label: const Text(
                      'Check for Threats',
                      style:
                          TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                    ),
                    style: ElevatedButton.styleFrom(
                      backgroundColor: const Color(0xFF3d6b9e),
                      foregroundColor: Colors.white,
                      padding: const EdgeInsets.symmetric(vertical: 16),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(14),
                      ),
                    ),
                  ),
                ),
              if (_isChecking) ...[
                const SizedBox(height: 8),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(24),
                  decoration: BoxDecoration(
                    color: CyberPalette.surface,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Column(
                    children: [
                      const CircularProgressIndicator(
                        color: CyberPalette.accent,
                        strokeWidth: 3,
                      ),
                      const SizedBox(height: 16),
                      Text(
                        _checkStatusMsg,
                        style: const TextStyle(
                          color: Colors.white70,
                          fontSize: 14,
                        ),
                        textAlign: TextAlign.center,
                      ),
                      const SizedBox(height: 4),
                      const Text(
                        'Checking VirusTotal, Safe Browsing, URLhaus & urlscan.io',
                        style: TextStyle(color: Colors.white38, fontSize: 12),
                        textAlign: TextAlign.center,
                      ),
                    ],
                  ),
                ),
              ],
              if (_checkResult != null && verdict != null) ...[
                // Cached badge
                if (_usedCache)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: Row(
                      children: [
                        const Icon(Icons.history, color: Colors.blue, size: 14),
                        const SizedBox(width: 4),
                        Text(
                          'Showing cached result',
                          style: TextStyle(
                              color: Colors.blue.shade300, fontSize: 12),
                        ),
                      ],
                    ),
                  ),

                // Verdict card
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(20),
                  decoration: BoxDecoration(
                    color: _verdictColor(verdict).withOpacity(0.12),
                    borderRadius: BorderRadius.circular(16),
                    border: Border.all(
                      color: _verdictColor(verdict).withOpacity(0.5),
                      width: 1.5,
                    ),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Icon(
                            _verdictIcon(verdict),
                            color: _verdictColor(verdict),
                            size: 32,
                          ),
                          const SizedBox(width: 12),
                          Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                verdict,
                                style: TextStyle(
                                  color: _verdictColor(verdict),
                                  fontSize: 22,
                                  fontWeight: FontWeight.bold,
                                ),
                              ),
                            ],
                          ),
                        ],
                      ),
                      if (methodUsed != null) ...[
                        const SizedBox(height: 14),
                        Container(
                          padding: const EdgeInsets.symmetric(
                              horizontal: 10, vertical: 4),
                          decoration: BoxDecoration(
                            color: Colors.white.withOpacity(0.08),
                            borderRadius: BorderRadius.circular(6),
                          ),
                          child: Text(
                            'Analysis: $methodUsed',
                            style: const TextStyle(
                              color: Colors.white70,
                              fontSize: 12,
                            ),
                          ),
                        ),
                      ],
                      if (details.isNotEmpty) ...[
                        const SizedBox(height: 12),
                        Text(
                          details,
                          style: const TextStyle(
                            color: Colors.white,
                            fontSize: 14,
                          ),
                        ),
                      ],
                    ],
                  ),
                ),

                const SizedBox(height: 12),

                // View Full Report
                SizedBox(
                  width: double.infinity,
                  child: OutlinedButton.icon(
                    onPressed: () {
                      Navigator.push(
                        context,
                        MaterialPageRoute(
                          builder: (_) => URLResultsPage(
                            url: _scannedText!,
                            result: _checkResult!,
                          ),
                        ),
                      );
                    },
                    icon: const Icon(Icons.open_in_new, size: 16),
                    label: const Text('View Full Report'),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: Colors.white70,
                      side: const BorderSide(color: Colors.white24),
                      padding: const EdgeInsets.symmetric(vertical: 12),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(14),
                      ),
                    ),
                  ),
                ),

                const SizedBox(height: 8),

                // Re-check button
                SizedBox(
                  width: double.infinity,
                  child: TextButton.icon(
                    onPressed: _runCheck,
                    icon: const Icon(Icons.refresh, size: 16),
                    label: const Text('Re-check'),
                    style: TextButton.styleFrom(
                      foregroundColor: Colors.white38,
                    ),
                  ),
                ),
              ],
            ],

            const SizedBox(height: 16),

            // Scan Again
            SizedBox(
              width: double.infinity,
              child: OutlinedButton.icon(
                onPressed: () {
                  setState(() {
                    _scannedText = null;
                    _parsed = null;
                    _scannedIsUrl = false;
                    _revealWifiPassword = false;
                    _checkResult = null;
                    _isChecking = false;
                    _usedCache = false;
                  });
                  _controller.start();
                },
                icon: const Icon(Icons.qr_code_scanner, size: 18),
                label: const Text('Scan Again'),
                style: OutlinedButton.styleFrom(
                  foregroundColor: Colors.white54,
                  side: const BorderSide(color: Colors.white24),
                  padding: const EdgeInsets.symmetric(vertical: 12),
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(14),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

// Check URL Page
