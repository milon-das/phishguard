part of cybersecurity_toolkit;

class ScanQRPage extends StatefulWidget {
  const ScanQRPage({super.key});

  @override
  State<ScanQRPage> createState() => _ScanQRPageState();
}

class _ScanQRPageState extends State<ScanQRPage> {
  final MobileScannerController _controller = MobileScannerController();
  String? _scannedText;
  bool _scannedIsUrl = false;
  bool _isChecking = false;
  String _checkStatusMsg = 'Analyzing URL...';
  Map<String, dynamic>? _checkResult;
  bool _usedCache = false;


  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _handleDetection(BarcodeCapture capture) {
    if (_scannedText != null) return;
    final barcodes = capture.barcodes;
    if (barcodes.isEmpty) return;
    final value = barcodes.first.rawValue?.trim();
    if (value == null || value.isEmpty) return;

    _controller.stop();
    final isUrl = value.startsWith('http://') || value.startsWith('https://');
    setState(() {
      _scannedText = value;
      _scannedIsUrl = isUrl;
    });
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

      final vtApiKey =
          (await SecureSecrets.getVirusTotalApiKey())?.trim();

      debugPrint('[QR CHECK] directVirusTotal=true');
      debugPrint('[QR CHECK] extractedUrl=$url');
      debugPrint(
        '[QR CHECK] keyPresent=${vtApiKey?.isNotEmpty == true}',
      );
      debugPrint('[QR CHECK] keyLength=${vtApiKey?.length ?? 0}');

      final result = await UrlAnalysisService.analyze(
        url: url,
        virusTotalApiKey: vtApiKey,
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
      ],
    );
  }

  Widget _buildResultPage() {
    final verdict = _checkResult?['verdict'] as String?;
    final confidence = (_checkResult?['confidence'] ?? 0.0) as double;
    final methodUsed = _checkResult?['method_used'] as String?;
    final details = _checkResult?['details'] as String? ?? '';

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
                    color: CyberPalette.surface,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Icon(
                    _scannedIsUrl ? Icons.link : Icons.qr_code_scanner,
                    color: Colors.white,
                    size: 28,
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        _scannedIsUrl ? 'URL Detected' : 'QR Code Content',
                        style: const TextStyle(
                          color: Colors.white,
                          fontSize: 18,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                      Text(
                        _scannedIsUrl
                            ? 'Tap Check for Threats to analyse'
                            : 'Plain text content',
                        style: TextStyle(
                          color: Colors.white.withOpacity(0.6),
                          fontSize: 12,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),

            const SizedBox(height: 20),

            // Content box with inline copy icon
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
                        'VirusTotal is checked first; ML runs only as fallback',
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
                              if (confidence > 0 &&
                                  methodUsed?.startsWith('ML Model') == true)
                                Text(
                                  '${(confidence * 100).toStringAsFixed(1)}% confidence',
                                  style: const TextStyle(
                                    color: Colors.white60,
                                    fontSize: 13,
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
                    _scannedIsUrl = false;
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
