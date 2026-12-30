part of cybersecurity_toolkit;

class ScanAttachmentPage extends StatefulWidget {
  final File? sharedFile;
  final Function(bool isSafe)? onScanComplete;

  const ScanAttachmentPage({super.key, this.sharedFile, this.onScanComplete});

  @override
  State<ScanAttachmentPage> createState() => _ScanAttachmentPageState();
}

class _ScanAttachmentPageState extends State<ScanAttachmentPage>
    with SingleTickerProviderStateMixin {
  bool _isScanning = false;
  String _scanStatus = 'Scanning...';
  late TabController _tabController;
  final TextEditingController _hashController = TextEditingController();

  @override
  void initState() {
    super.initState();
    _tabController = TabController(length: 2, vsync: this);

    // Auto-scan shared file if provided
    if (widget.sharedFile != null) {
      Future.delayed(const Duration(milliseconds: 300), () {
        _scanSharedFile(widget.sharedFile!);
      });
    }
  }

  Future<void> _scanSharedFile(File file) async {
    setState(() {
      _isScanning = true;
    });

    try {
      if (!await file.exists()) {
        throw Exception('File not found');
      }

      String fileName = file.path.split('/').last;

      // Calculate SHA-256 as a stream so large files are not loaded into RAM.
      final sha256Hash = await _airHashFile(file);

      // Layer 1: VirusTotal hash lookup; Layer 2: EMBER2024 static ML
      await _scanWithVirusTotal(sha256Hash, fileName, file: file);
    } catch (e) {
      setState(() {
        _isScanning = false;
      });
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Error: ${e.toString()}'),
            backgroundColor: Colors.red,
            duration: const Duration(seconds: 4),
          ),
        );
      }
    }
  }

  @override
  void dispose() {
    _tabController.dispose();
    _hashController.dispose();
    super.dispose();
  }

  Future<void> _pickAndScanFile() async {
    try {
      FilePickerResult? result = await FilePicker.platform.pickFiles(
        type: FileType.any,
        allowMultiple: false,
      );

      if (result != null && result.files.isNotEmpty) {
        final pickedFile = result.files.first;

        if (pickedFile.path == null) {
          throw Exception('Could not access file path');
        }

        setState(() {
          _isScanning = true;
        });

        File file = File(pickedFile.path!);
        String fileName = pickedFile.name;

        // Calculate SHA-256 as a stream so large files are not loaded into RAM.
        final sha256Hash = await _airHashFile(file);

        // Layer 1: VirusTotal hash lookup; Layer 2: EMBER2024 static ML
        await _scanWithVirusTotal(sha256Hash, fileName, file: file);
      }
    } catch (e) {
      setState(() {
        _isScanning = false;
      });
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Error: ${e.toString()}'),
            backgroundColor: Colors.red,
            duration: const Duration(seconds: 4),
          ),
        );
      }
    }
  }

  Future<void> _scanHash() async {
    final hash = _hashController.text.trim();

    if (hash.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Please enter a file hash'),
          backgroundColor: Colors.orange,
        ),
      );
      return;
    }

    // Validate hash format (MD5=32, SHA1=40, SHA256=64 characters of hex)
    if (!RegExp(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$')
        .hasMatch(hash)) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
              'Invalid hash format. Please enter a valid MD5, SHA1, or SHA256 hash.'),
          backgroundColor: Colors.red,
          duration: Duration(seconds: 4),
        ),
      );
      return;
    }

    setState(() {
      _isScanning = true;
    });

    try {
      // Check if we have a cached result for this hash (within 8 hours)
      final cachedResult =
          await HistoryManager.getCachedFileResult(hash, 'Hash');

      if (cachedResult != null) {
        setState(() {
          _isScanning = false;
        });

        // Show cached result notification
        if (mounted) {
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

          // Navigate to cached results page
          Navigator.pushReplacement(
            context,
            MaterialPageRoute(
              builder: (context) => ScanResultsPage(
                fileName: 'Hash: ${hash.substring(0, 16)}...',
                sha256: hash,
                vtData: cachedResult.fullData ?? {},
                isNotFound:
                    !_virusTotalHasUsableAnalysis(cachedResult.fullData),
              ),
            ),
          );
        }
        return; // Don't make API call
      }
      // Get API key from shared preferences
      final apiKey = await SecureSecrets.getVirusTotalApiKey();

      if (apiKey == null || apiKey.isEmpty) {
        setState(() {
          _isScanning = false;
        });

        if (mounted) {
          showDialog(
            context: context,
            builder: (context) => AlertDialog(
              backgroundColor: CyberPalette.surface,
              title: const Text(
                'API Key Required',
                style: TextStyle(color: Colors.white),
              ),
              content: const Text(
                'Please add your VirusTotal API key in Settings to scan hashes.',
                style: TextStyle(color: Colors.white70),
              ),
              actions: [
                TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: const Text('Cancel'),
                ),
                ElevatedButton(
                  onPressed: () {
                    Navigator.pop(context);
                    Navigator.push(
                      context,
                      MaterialPageRoute(
                        builder: (context) => const SettingsPage(),
                      ),
                    );
                  },
                  style: ElevatedButton.styleFrom(
                    backgroundColor: CyberPalette.accent,
                  ),
                  child: const Text('Go to Settings'),
                ),
              ],
            ),
          );
        }
        return;
      }

      // Make real API call to VirusTotal
      final response = await http.get(
        Uri.parse('https://www.virustotal.com/api/v3/files/$hash'),
        headers: {
          'x-apikey': apiKey,
        },
      ).timeout(const Duration(seconds: 30));

      setState(() {
        _isScanning = false;
      });

      if (response.statusCode == 200) {
        // Success - hash found in VT database
        final dynamic decodedData = json.decode(response.body);
        final Map<String, dynamic> data =
            Map<String, dynamic>.from(decodedData as Map);

        // Extract stats for history
        int malicious = 0;
        int suspicious = 0;
        int totalEngines = 0;
        bool hasUsableAnalysis = false;
        String verdict = 'Unknown';

        try {
          final attributes =
              data['data']?['attributes'] as Map<String, dynamic>?;
          if (attributes != null) {
            final stats =
                attributes['last_analysis_stats'] as Map<String, dynamic>?;
            if (stats != null) {
              malicious = (stats['malicious'] as int?) ?? 0;
              suspicious = (stats['suspicious'] as int?) ?? 0;
              final int undetected = (stats['undetected'] as int?) ?? 0;
              final int harmless = (stats['harmless'] as int?) ?? 0;
              final int usableEngines =
                  malicious + suspicious + undetected + harmless;
              totalEngines = stats.values
                  .whereType<num>()
                  .fold<int>(0, (sum, value) => sum + value.toInt());
              hasUsableAnalysis = usableEngines > 0;

              if (malicious > 0 || suspicious > 0) {
                verdict = 'Malicious';
              } else if (hasUsableAnalysis) {
                verdict = 'Safe';
              } else {
                verdict = 'Unknown';
              }
            }
          }
        } catch (e) {}

        // Save to history
        final historyItem = HistoryItem(
          id: DateTime.now().millisecondsSinceEpoch.toString(),
          type: 'Hash',
          name: hash,
          verdict: verdict,
          detectionStats: hasUsableAnalysis
              ? '$malicious/$totalEngines vendors flagged'
              : 'VirusTotal has not analyzed this hash before',
          timestamp: DateTime.now(),
          fullData: data,
        );
        await HistoryManager.saveHistoryItem(historyItem);

        if (mounted) {
          Navigator.pushReplacement(
            context,
            MaterialPageRoute(
              builder: (context) => ScanResultsPage(
                fileName: 'Hash: ${hash.substring(0, 16)}...',
                sha256: hash,
                vtData: data,
                isNotFound: !hasUsableAnalysis,
              ),
            ),
          );
        }
      } else if (response.statusCode == 404) {
        // Hash not found in VT database
        final notFoundData = {
          'data': {
            'attributes': {
              'last_analysis_stats': {
                'malicious': 0,
                'suspicious': 0,
                'undetected': 0,
                'harmless': 0,
              },
              'last_analysis_results': {},
              'cybersecurity_toolkit_status': 'not_analyzed',
            }
          }
        };

        // Save to history
        final historyItem = HistoryItem(
          id: DateTime.now().millisecondsSinceEpoch.toString(),
          type: 'Hash',
          name: hash,
          verdict: 'Unknown',
          detectionStats: 'VirusTotal has never analyzed this hash',
          timestamp: DateTime.now(),
          fullData: notFoundData,
        );
        await HistoryManager.saveHistoryItem(historyItem);

        if (mounted) {
          Navigator.pushReplacement(
            context,
            MaterialPageRoute(
              builder: (context) => ScanResultsPage(
                fileName: 'Hash: ${hash.substring(0, 16)}...',
                sha256: hash,
                vtData: notFoundData,
                isNotFound: true,
              ),
            ),
          );
        }
      } else if (response.statusCode == 401) {
        // Invalid API key
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(
              content: Text(
                  'Invalid API key. Please check your VirusTotal API key in Settings.'),
              backgroundColor: Colors.red,
              duration: Duration(seconds: 5),
            ),
          );
        }
      } else {
        // Other error
        throw Exception('VirusTotal API error: ${response.statusCode}');
      }
    } on SocketException {
      setState(() {
        _isScanning = false;
      });
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('No internet connection. Please check your network.'),
            backgroundColor: Colors.red,
            duration: Duration(seconds: 5),
          ),
        );
      }
    } on TimeoutException {
      setState(() {
        _isScanning = false;
      });
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text(
                'Request timed out. VirusTotal may be slow, please try again.'),
            backgroundColor: Colors.orange,
            duration: Duration(seconds: 5),
          ),
        );
      }
    } catch (e) {
      setState(() {
        _isScanning = false;
      });

      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Error scanning hash: ${e.toString()}'),
            backgroundColor: Colors.red,
            duration: const Duration(seconds: 5),
          ),
        );
      }
    }
  }

  Future<Map<String, dynamic>?> _runEmberLayer2(
    File? file,
    String fileName,
  ) async {
    if (file == null) return null;
    try {
      if (mounted) {
        setState(() {
          _isScanning = true;
          _scanStatus = 'Layer 2: EMBER2024 analyzing...';
        });
      }
      final emberResult = await EmberFileService.scanFile(
        file: file,
        fileName: fileName,
        onProgress: (message) {
          if (mounted) setState(() => _scanStatus = message);
        },
      );
      return emberResult;
    } catch (e) {
      debugPrint('[EMBER2024] Layer 2 scan failed: $e');
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('EMBER2024 Layer 2 unavailable: $e'),
            backgroundColor: Colors.orange,
            duration: const Duration(seconds: 5),
          ),
        );
      }
      return null;
    }
  }

  Future<void> _scanWithVirusTotal(
    String sha256Hash,
    String fileName, {
    File? file,
  }) async {
    try {
      if (mounted) {
        setState(() => _scanStatus = 'Layer 1: Checking VirusTotal...');
      }
      // Check if we have a cached result for this hash (within 8 hours)
      final cachedResult =
          await HistoryManager.getCachedFileResult(sha256Hash, 'File');

      if (cachedResult != null) {
        setState(() {
          _isScanning = false;
        });

        // Show cached result notification
        if (mounted) {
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

          final cachedEmber =
              cachedResult.fullData?['ember_result'] as Map<String, dynamic>?;

          // Call completion callback if provided
          if (widget.onScanComplete != null) {
            final vtOk = cachedResult.verdict.toLowerCase() == 'safe' &&
                _virusTotalHasUsableAnalysis(cachedResult.fullData);
            final emberSafe =
                cachedEmber?['verdict']?.toString().toLowerCase() == 'safe';
            widget.onScanComplete!(vtOk || emberSafe);
          }

          // Navigate to cached results page
          Navigator.pushReplacement(
            context,
            MaterialPageRoute(
              builder: (context) => ScanResultsPage(
                fileName: fileName,
                sha256: sha256Hash,
                vtData: cachedResult.fullData ?? {},
                emberData: cachedEmber,
                sourceFile: file,
                isNotFound:
                    !_virusTotalHasUsableAnalysis(cachedResult.fullData),
              ),
            ),
          );
        }
        return; // Don't make API call
      }
      // Get API key from secure storage
      final apiKey = await SecureSecrets.getVirusTotalApiKey();

      if (apiKey == null || apiKey.isEmpty) {
        // No VirusTotal API key — fall back to EMBER2024 Layer 2 if we have the file
        if (file != null) {
          final emberResult = await _runEmberLayer2(file, fileName);
          if (mounted) setState(() => _isScanning = false);

          if (emberResult != null) {
            final emberVerdict = emberResult['verdict']?.toString() ?? 'Unknown';
            final prob = (emberResult['malicious_probability'] as num?)?.toDouble() ?? 0.0;
            final payload = <String, dynamic>{
              'display_name': fileName,
              'ember_result': emberResult,
            };
            await HistoryManager.saveHistoryItem(
              HistoryItem(
                id: DateTime.now().millisecondsSinceEpoch.toString(),
                type: 'File',
                name: sha256Hash,
                verdict: emberVerdict,
                detectionStats:
                    'EMBER2024 (${emberResult['file_type']}): ${(prob * 100).toStringAsFixed(1)}% risk',
                timestamp: DateTime.now(),
                fullData: payload,
              ),
            );
            if (widget.onScanComplete != null) {
              widget.onScanComplete!(emberVerdict.toLowerCase() == 'safe');
            }
            if (mounted) {
              Navigator.pushReplacement(
                context,
                MaterialPageRoute(
                  builder: (context) => ScanResultsPage(
                    fileName: fileName,
                    sha256: sha256Hash,
                    vtData: payload,
                    emberData: emberResult,
                    sourceFile: file,
                    isNotFound: true,
                  ),
                ),
              );
            }
            return;
          }
        }

        if (mounted) {
          setState(() {
            _isScanning = false;
          });
          showDialog(
            context: context,
            builder: (context) => AlertDialog(
              backgroundColor: CyberPalette.surface,
              title: const Text(
                'API Key Required',
                style: TextStyle(color: Colors.white),
              ),
              content: const Text(
                'Add your VirusTotal API key in Settings for Layer 1 reputation lookup, or ensure internet access for EMBER2024 Layer 2 analysis.',
                style: TextStyle(color: Colors.white70),
              ),
              actions: [
                TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: const Text('Cancel'),
                ),
                ElevatedButton(
                  onPressed: () {
                    Navigator.pop(context);
                    Navigator.push(
                      context,
                      MaterialPageRoute(
                        builder: (context) => const SettingsPage(),
                      ),
                    );
                  },
                  style: ElevatedButton.styleFrom(
                    backgroundColor: CyberPalette.accent,
                  ),
                  child: const Text('Go to Settings'),
                ),
              ],
            ),
          );
        }
        return;
      }

      // Layer 1: VirusTotal hash lookup
      final response = await http.get(
        Uri.parse('https://www.virustotal.com/api/v3/files/$sha256Hash'),
        headers: {
          'x-apikey': apiKey,
        },
      ).timeout(const Duration(seconds: 30));

      if (response.statusCode == 200) {
        // Success - file found in VT database
        final dynamic decodedData = json.decode(response.body);
        final Map<String, dynamic> data =
            Map<String, dynamic>.from(decodedData as Map);

        // Extract stats for history
        int malicious = 0;
        int suspicious = 0;
        int totalEngines = 0;
        bool hasUsableAnalysis = false;
        String verdict = 'Unknown';

        try {
          final attributes =
              data['data']?['attributes'] as Map<String, dynamic>?;
          if (attributes != null) {
            final stats =
                attributes['last_analysis_stats'] as Map<String, dynamic>?;
            if (stats != null) {
              malicious = (stats['malicious'] as int?) ?? 0;
              suspicious = (stats['suspicious'] as int?) ?? 0;
              final int undetected = (stats['undetected'] as int?) ?? 0;
              final int harmless = (stats['harmless'] as int?) ?? 0;
              final int usableEngines =
                  malicious + suspicious + undetected + harmless;
              totalEngines = stats.values
                  .whereType<num>()
                  .fold<int>(0, (sum, value) => sum + value.toInt());
              hasUsableAnalysis = usableEngines > 0;

              if (malicious > 0 || suspicious > 0) {
                verdict = 'Malicious';
              } else if (hasUsableAnalysis) {
                verdict = 'Safe';
              } else {
                verdict = 'Unknown';
              }
            }
          }
        } catch (e) {}

        // If VT returned no usable analysis, run EMBER2024 Layer 2
        Map<String, dynamic>? emberResult;
        if (!hasUsableAnalysis && file != null) {
          emberResult = await _runEmberLayer2(file, fileName);
          if (emberResult != null) {
            verdict = emberResult['verdict']?.toString() ?? verdict;
          }
        }

        if (mounted) setState(() => _isScanning = false);

        final fullPayload = <String, dynamic>{
          ...data,
          'display_name': fileName,
          if (emberResult != null) 'ember_result': emberResult,
        };

        // Save to history
        final historyItem = HistoryItem(
          id: DateTime.now().millisecondsSinceEpoch.toString(),
          type: 'File',
          name: sha256Hash,
          verdict: verdict,
          detectionStats: hasUsableAnalysis
              ? '$malicious/$totalEngines vendors flagged'
              : (emberResult != null
                  ? 'EMBER2024 (${emberResult['file_type']}): ${((emberResult['malicious_probability'] as num? ?? 0) * 100).toStringAsFixed(1)}% risk'
                  : 'VirusTotal has not analyzed this file before'),
          timestamp: DateTime.now(),
          fullData: fullPayload,
        );
        await HistoryManager.saveHistoryItem(historyItem);

        // Call completion callback if provided
        if (widget.onScanComplete != null) {
          final isSafe = hasUsableAnalysis
              ? (malicious == 0 && suspicious == 0)
              : (emberResult?['verdict']?.toString().toLowerCase() == 'safe');
          widget.onScanComplete!(isSafe);
        }

        if (mounted) {
          Navigator.pushReplacement(
            context,
            MaterialPageRoute(
              builder: (context) => ScanResultsPage(
                fileName: fileName,
                sha256: sha256Hash,
                vtData: fullPayload,
                emberData: emberResult,
                sourceFile: file,
                isNotFound: !hasUsableAnalysis,
              ),
            ),
          );
        }
      } else if (response.statusCode == 404) {
        // File not found in VT database -> invoke Layer 2 (EMBER2024)
        final emberResult = await _runEmberLayer2(file, fileName);
        if (mounted) setState(() => _isScanning = false);

        final notFoundData = <String, dynamic>{
          'data': {
            'attributes': {
              'last_analysis_stats': {
                'malicious': 0,
                'suspicious': 0,
                'undetected': 0,
                'harmless': 0,
              },
              'last_analysis_results': {},
              'cybersecurity_toolkit_status': 'not_analyzed',
            }
          },
          'display_name': fileName,
          if (emberResult != null) 'ember_result': emberResult,
        };

        final verdict = emberResult != null
            ? (emberResult['verdict']?.toString() ?? 'Unknown')
            : 'Unknown';
        final statsText = emberResult != null
            ? 'EMBER2024 (${emberResult['file_type']}): ${((emberResult['malicious_probability'] as num? ?? 0) * 100).toStringAsFixed(1)}% risk'
            : 'VirusTotal has never analyzed this file';

        // Save to history
        final historyItem = HistoryItem(
          id: DateTime.now().millisecondsSinceEpoch.toString(),
          type: 'File',
          name: sha256Hash,
          verdict: verdict,
          detectionStats: statsText,
          timestamp: DateTime.now(),
          fullData: notFoundData,
        );
        await HistoryManager.saveHistoryItem(historyItem);

        if (widget.onScanComplete != null && emberResult != null) {
          widget.onScanComplete!(verdict.toLowerCase() == 'safe');
        }

        if (mounted) {
          Navigator.pushReplacement(
            context,
            MaterialPageRoute(
              builder: (context) => ScanResultsPage(
                fileName: fileName,
                sha256: sha256Hash,
                vtData: notFoundData,
                emberData: emberResult,
                sourceFile: file,
                isNotFound: true,
              ),
            ),
          );
        }
      } else if (response.statusCode == 401) {
        if (mounted) setState(() => _isScanning = false);
        // Invalid API key
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(
              content: Text(
                  'Invalid API key. Please check your VirusTotal API key in Settings.'),
              backgroundColor: Colors.red,
              duration: Duration(seconds: 5),
            ),
          );
        }
      } else {
        if (mounted) setState(() => _isScanning = false);
        // Other error
        throw Exception(
            'VirusTotal API error: ${response.statusCode} - ${response.body}');
      }
    } on SocketException {
      setState(() {
        _isScanning = false;
      });
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('No internet connection. Please check your network.'),
            backgroundColor: Colors.red,
            duration: Duration(seconds: 5),
          ),
        );
      }
    } on TimeoutException {
      setState(() {
        _isScanning = false;
      });
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text(
                'Request timed out. VirusTotal may be slow, please try again.'),
            backgroundColor: Colors.orange,
            duration: Duration(seconds: 5),
          ),
        );
      }
    } catch (e) {
      setState(() {
        _isScanning = false;
      });

      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Error scanning file: ${e.toString()}'),
            backgroundColor: Colors.red,
            duration: const Duration(seconds: 5),
          ),
        );
      }
    }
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

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: CyberPalette.background,
      body: SafeArea(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Header
            Padding(
              padding: const EdgeInsets.all(24.0),
              child: Row(
                children: [
                  IconButton(
                    icon: const Icon(
                      Icons.arrow_back,
                      color: Colors.white,
                      size: 28,
                    ),
                    onPressed: () {
                      Navigator.pop(context);
                    },
                    padding: EdgeInsets.zero,
                    constraints: const BoxConstraints(),
                  ),
                  const SizedBox(width: 16),
                  const Expanded(
                    child: Text(
                      'Scan Attachment',
                      style: TextStyle(
                        color: Colors.white,
                        fontSize: 24,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            // Tabs
            Container(
              margin: const EdgeInsets.symmetric(horizontal: 24),
              decoration: BoxDecoration(
                color: CyberPalette.surface,
                borderRadius: BorderRadius.circular(14),
              ),
              child: TabBar(
                controller: _tabController,
                indicator: BoxDecoration(
                  color: CyberPalette.accent,
                  borderRadius: BorderRadius.circular(14),
                ),
                labelColor: Colors.white,
                unselectedLabelColor: Colors.white70,
                indicatorSize: TabBarIndicatorSize.tab,
                dividerColor: Colors.transparent,
                tabs: const [
                  Tab(
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        Icon(Icons.folder_open, size: 18),
                        SizedBox(width: 8),
                        Text('Upload File'),
                      ],
                    ),
                  ),
                  Tab(
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        Icon(Icons.tag, size: 18),
                        SizedBox(width: 8),
                        Text('Enter Hash'),
                      ],
                    ),
                  ),
                ],
              ),
            ),
            // Tab Content
            Expanded(
              child: TabBarView(
                controller: _tabController,
                children: [
                  // File Upload Tab
                  _buildFileUploadTab(),
                  // Hash Input Tab
                  _buildHashInputTab(),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildFileUploadTab() {
    return Padding(
      padding: const EdgeInsets.all(24.0),
      child: Center(
        child: SingleChildScrollView(
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              // File Icon
              Container(
                padding: const EdgeInsets.all(20),
                decoration: BoxDecoration(
                  color: Colors.white.withOpacity(0.05),
                  shape: BoxShape.circle,
                ),
                child: const Icon(
                  Icons.insert_drive_file,
                  color: Colors.white,
                  size: 60,
                ),
              ),
              const SizedBox(height: 32),
              const Text(
                'Select file to scan',
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 22,
                  fontWeight: FontWeight.w600,
                ),
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 12),
              const Text(
                'Layer 1: VirusTotal SHA-256 lookup\nLayer 2: EMBER2024 static ML (APK, PDF, ELF, PE)',
                style: TextStyle(
                  color: Colors.white70,
                  fontSize: 13.5,
                  height: 1.4,
                ),
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 40),
              // Choose File Button
              SizedBox(
                width: double.infinity,
                child: ElevatedButton.icon(
                  onPressed: _isScanning ? null : _pickAndScanFile,
                  icon: _isScanning
                      ? const SizedBox(
                          width: 18,
                          height: 18,
                          child: CircularProgressIndicator(
                            strokeWidth: 2,
                            color: Colors.white,
                          ),
                        )
                      : const Icon(
                          Icons.folder_open,
                          color: Colors.white,
                          size: 20,
                        ),
                  label: Text(
                    _isScanning ? _scanStatus : 'Choose File',
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 16,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: CyberPalette.surfaceRaised,
                    padding: const EdgeInsets.symmetric(vertical: 16),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(16),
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

  Widget _buildHashInputTab() {
    return Padding(
      padding: const EdgeInsets.all(24.0),
      child: Center(
        child: SingleChildScrollView(
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              // Hash Icon
              Container(
                padding: const EdgeInsets.all(20),
                decoration: BoxDecoration(
                  color: Colors.white.withOpacity(0.05),
                  shape: BoxShape.circle,
                ),
                child: const Icon(
                  Icons.fingerprint,
                  color: Colors.white,
                  size: 60,
                ),
              ),
              const SizedBox(height: 32),
              const Text(
                'Enter file hash',
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 22,
                  fontWeight: FontWeight.w600,
                ),
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 12),
              const Text(
                'Supports MD5, SHA1, and SHA256 hashes',
                style: TextStyle(
                  color: Colors.white70,
                  fontSize: 14,
                ),
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 40),
              // Hash Input Field
              Container(
                padding:
                    const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
                decoration: BoxDecoration(
                  color: CyberPalette.surface,
                  borderRadius: BorderRadius.circular(16),
                  border: Border.all(
                    color: Colors.white24,
                    width: 1,
                  ),
                ),
                child: TextField(
                  controller: _hashController,
                  style: const TextStyle(
                    color: Colors.white,
                    fontSize: 14,
                    fontFamily: 'monospace',
                  ),
                  decoration: const InputDecoration(
                    hintText: 'e.g., a1b2c3d4e5f6...',
                    hintStyle: TextStyle(
                      color: Colors.white38,
                      fontFamily: 'monospace',
                    ),
                    border: InputBorder.none,
                    icon: Icon(
                      Icons.tag,
                      color: Colors.white54,
                    ),
                  ),
                  maxLines: 3,
                  minLines: 1,
                  enabled: !_isScanning,
                ),
              ),
              const SizedBox(height: 24),
              // Info box
              Container(
                padding: const EdgeInsets.all(16),
                decoration: BoxDecoration(
                  color: Colors.blue.withOpacity(0.1),
                  border: Border.all(
                    color: Colors.blue.withOpacity(0.3),
                    width: 1,
                  ),
                  borderRadius: BorderRadius.circular(14),
                ),
                child: Row(
                  children: [
                    Icon(
                      Icons.info_outline,
                      color: Colors.blue[300],
                      size: 20,
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        'Paste the MD5, SHA1, or SHA256 hash of the file you want to check',
                        style: TextStyle(
                          color: Colors.blue[200],
                          fontSize: 12,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 24),
              // Scan Button
              SizedBox(
                width: double.infinity,
                child: ElevatedButton.icon(
                  onPressed: _isScanning ? null : _scanHash,
                  icon: _isScanning
                      ? const SizedBox(
                          width: 18,
                          height: 18,
                          child: CircularProgressIndicator(
                            strokeWidth: 2,
                            color: Colors.white,
                          ),
                        )
                      : const Icon(
                          Icons.search,
                          color: Colors.white,
                          size: 20,
                        ),
                  label: Text(
                    _isScanning ? 'Scanning...' : 'Scan Hash',
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 16,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: CyberPalette.surfaceRaised,
                    padding: const EdgeInsets.symmetric(vertical: 16),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(16),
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
}

class ScanResultsPage extends StatefulWidget {
  final String fileName;
  final String sha256;
  final Map<String, dynamic>? vtData;
  final Map<String, dynamic>? emberData;
  final File? sourceFile;
  final bool isNotFound;

  const ScanResultsPage({
    super.key,
    required this.fileName,
    required this.sha256,
    this.vtData,
    this.emberData,
    this.sourceFile,
    this.isNotFound = false,
  });

  @override
  State<ScanResultsPage> createState() => _ScanResultsPageState();
}

class _ScanResultsPageState extends State<ScanResultsPage> {
  Map<String, dynamic>? _emberData;
  bool _runningLayer2 = false;
  String _layer2Status = 'Running EMBER2024...';

  @override
  void initState() {
    super.initState();
    _emberData = widget.emberData ??
        (widget.vtData?['ember_result'] is Map
            ? Map<String, dynamic>.from(widget.vtData!['ember_result'] as Map)
            : null);
  }

  Future<void> _runManualLayer2() async {
    final file = widget.sourceFile;
    if (file == null || _runningLayer2) return;
    setState(() {
      _runningLayer2 = true;
      _layer2Status = 'Uploading to EMBER2024 backend...';
    });
    try {
      final result = await EmberFileService.scanFile(
        file: file,
        fileName: widget.fileName,
        onProgress: (msg) {
          if (mounted) setState(() => _layer2Status = msg);
        },
      );
      if (!mounted) return;
      setState(() {
        _emberData = result;
        _runningLayer2 = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _runningLayer2 = false);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('EMBER2024 Layer 2 error: $e'),
          backgroundColor: Colors.red,
          duration: const Duration(seconds: 5),
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final fileName = widget.fileName;
    final sha256 = widget.sha256;
    final vtData = widget.vtData;
    final isNotFound = widget.isNotFound;
    final emberData = _emberData;

    int malicious = 0;
    int suspicious = 0;
    int undetected = 0;
    int harmless = 0;
    Map<String, dynamic> scanResults = {};

    if (vtData != null &&
        vtData['data'] != null &&
        vtData['data']['attributes'] != null) {
      try {
        final data = vtData['data'] as Map<String, dynamic>?;
        final attributes = data?['attributes'] as Map<String, dynamic>?;

        if (attributes != null) {
          final stats =
              attributes['last_analysis_stats'] as Map<String, dynamic>?;
          if (stats != null) {
            malicious = (stats['malicious'] as int?) ?? 0;
            suspicious = (stats['suspicious'] as int?) ?? 0;
            undetected = (stats['undetected'] as int?) ?? 0;
            harmless = (stats['harmless'] as int?) ?? 0;
          }

          final results = attributes['last_analysis_results'];
          if (results != null) {
            scanResults = Map<String, dynamic>.from(results as Map);
          }
        }
      } catch (e) {
        // Handle parsing errors gracefully
      }
    }

    final int totalEngines = malicious + suspicious + undetected + harmless;
    final bool isUnknown = isNotFound || totalEngines == 0;
    final bool isSafe = !isUnknown && malicious == 0 && suspicious == 0;
    final String? emberVerdict = emberData?['verdict']?.toString();

    String headerTitle;
    String headerSubtitle;
    Color headerColor;
    IconData headerIcon;

    if (isUnknown && emberVerdict != null) {
      if (emberVerdict == 'Malicious') {
        headerTitle = 'Threats Detected';
        headerSubtitle = 'Flagged by EMBER2024 Layer 2 static analysis';
        headerColor = Colors.red;
        headerIcon = Icons.dangerous;
      } else if (emberVerdict == 'Suspicious') {
        headerTitle = 'Suspicious File';
        headerSubtitle = 'Elevated static risk per EMBER2024 Layer 2';
        headerColor = Colors.orange;
        headerIcon = Icons.warning_amber_rounded;
      } else {
        headerTitle = 'Low Static Risk';
        headerSubtitle = 'EMBER2024 Layer 2 (Unverified by VirusTotal)';
        headerColor = Colors.blueGrey;
        headerIcon = Icons.verified_user_outlined;
      }
    } else if (isUnknown) {
      headerTitle = 'Not Analyzed Before';
      headerSubtitle = 'VirusTotal has no previous usable analysis';
      headerColor = Colors.orange;
      headerIcon = Icons.help_outline_rounded;
    } else if (isSafe) {
      headerTitle = 'No Threats Flagged';
      headerSubtitle = 'No participating vendor flagged this item';
      headerColor = Colors.green;
      headerIcon = Icons.check_circle;
    } else {
      headerTitle = 'Threats Detected';
      headerSubtitle = 'Do not open or run this file';
      headerColor = Colors.red;
      headerIcon = Icons.dangerous;
    }

    return Scaffold(
      backgroundColor: CyberPalette.background,
      body: SafeArea(
        child: Column(
          children: [
            // Header
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(20),
              decoration: BoxDecoration(
                color: headerColor,
              ),
              child: Row(
                children: [
                  IconButton(
                    icon: const Icon(
                      Icons.arrow_back,
                      color: Colors.white,
                      size: 28,
                    ),
                    onPressed: () {
                      Navigator.pop(context);
                    },
                    padding: EdgeInsets.zero,
                    constraints: const BoxConstraints(),
                  ),
                  const SizedBox(width: 16),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          headerTitle,
                          style: const TextStyle(
                            color: Colors.white,
                            fontSize: 24,
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          headerSubtitle,
                          style: const TextStyle(
                            color: Colors.white,
                            fontSize: 14,
                          ),
                        ),
                      ],
                    ),
                  ),
                  Icon(
                    headerIcon,
                    color: Colors.white,
                    size: 40,
                  ),
                ],
              ),
            ),
            // Content
            Expanded(
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(24),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    // File Info Card
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(20),
                      decoration: BoxDecoration(
                        color: CyberPalette.surface,
                        borderRadius: BorderRadius.circular(16),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text(
                            'File Information',
                            style: TextStyle(
                              color: Colors.white,
                              fontSize: 18,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                          const SizedBox(height: 16),
                          Row(
                            children: [
                              const Icon(
                                Icons.insert_drive_file,
                                color: Colors.white70,
                                size: 20,
                              ),
                              const SizedBox(width: 12),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    const Text(
                                      'File Name',
                                      style: TextStyle(
                                        color: Colors.white54,
                                        fontSize: 12,
                                      ),
                                    ),
                                    const SizedBox(height: 4),
                                    Text(
                                      fileName,
                                      style: const TextStyle(
                                        color: Colors.white,
                                        fontSize: 14,
                                        fontWeight: FontWeight.w500,
                                      ),
                                      overflow: TextOverflow.ellipsis,
                                    ),
                                  ],
                                ),
                              ),
                            ],
                          ),
                          const Divider(
                            color: Colors.white24,
                            height: 32,
                          ),
                          Row(
                            children: [
                              const Icon(
                                Icons.fingerprint,
                                color: Colors.white70,
                                size: 20,
                              ),
                              const SizedBox(width: 12),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    const Text(
                                      'SHA-256',
                                      style: TextStyle(
                                        color: Colors.white54,
                                        fontSize: 12,
                                      ),
                                    ),
                                    const SizedBox(height: 4),
                                    Text(
                                      sha256,
                                      style: const TextStyle(
                                        color: Colors.white,
                                        fontSize: 12,
                                        fontFamily: 'monospace',
                                      ),
                                      overflow: TextOverflow.ellipsis,
                                    ),
                                  ],
                                ),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 24),
                    // Scan Results Card
                    if (!isUnknown) ...[
                      Container(
                        width: double.infinity,
                        padding: const EdgeInsets.all(20),
                        decoration: BoxDecoration(
                          color: CyberPalette.surface,
                          borderRadius: BorderRadius.circular(16),
                        ),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            const Text(
                              'Security Scan Results',
                              style: TextStyle(
                                color: Colors.white,
                                fontSize: 18,
                                fontWeight: FontWeight.bold,
                              ),
                            ),
                            const SizedBox(height: 16),
                            Row(
                              children: [
                                const Icon(
                                  Icons.shield,
                                  color: Colors.white70,
                                  size: 20,
                                ),
                                const SizedBox(width: 12),
                                Text(
                                  'Scanned by $totalEngines security vendors',
                                  style: const TextStyle(
                                    color: Colors.white70,
                                    fontSize: 14,
                                  ),
                                ),
                              ],
                            ),
                            const SizedBox(height: 20),
                            _buildStatRow(
                              'Malicious',
                              malicious,
                              Colors.red,
                            ),
                            const SizedBox(height: 12),
                            _buildStatRow(
                              'Suspicious',
                              suspicious,
                              Colors.orange,
                            ),
                            const SizedBox(height: 12),
                            _buildStatRow(
                              'Clean',
                              undetected + harmless,
                              Colors.green,
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(height: 24),
                    ],
                    // Layer 2: EMBER2024 Static Analysis Card
                    if (emberData != null) ...[
                      _buildEmberCard(emberData),
                      const SizedBox(height: 24),
                    ] else if (widget.sourceFile != null) ...[
                      SizedBox(
                        width: double.infinity,
                        child: OutlinedButton.icon(
                          onPressed: _runningLayer2 ? null : _runManualLayer2,
                          icon: _runningLayer2
                              ? const SizedBox(
                                  width: 18,
                                  height: 18,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                    color: CyberPalette.accent,
                                  ),
                                )
                              : const Icon(
                                  Icons.psychology_rounded,
                                  color: CyberPalette.accent,
                                ),
                          label: Text(
                            _runningLayer2
                                ? _layer2Status
                                : 'Run EMBER2024 Layer 2 Analysis',
                            style: const TextStyle(color: Colors.white),
                          ),
                          style: OutlinedButton.styleFrom(
                            side: const BorderSide(color: CyberPalette.accent),
                            padding: const EdgeInsets.symmetric(vertical: 14),
                            shape: RoundedRectangleBorder(
                              borderRadius: BorderRadius.circular(14),
                            ),
                          ),
                        ),
                      ),
                      const SizedBox(height: 24),
                    ],
                    // Recommendation Card
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(20),
                      decoration: BoxDecoration(
                        color: isUnknown
                            ? Colors.orange.withOpacity(0.1)
                            : (isSafe
                                ? Colors.green.withOpacity(0.1)
                                : Colors.red.withOpacity(0.1)),
                        border: Border.all(
                          color: isUnknown
                              ? Colors.orange
                              : (isSafe ? Colors.green : Colors.red),
                          width: 2,
                        ),
                        borderRadius: BorderRadius.circular(16),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Icon(
                                isUnknown
                                    ? Icons.info_outline
                                    : (isSafe
                                        ? Icons.check_circle_outline
                                        : Icons.warning_amber_rounded),
                                color: isUnknown
                                    ? Colors.orange
                                    : (isSafe ? Colors.green : Colors.red),
                                size: 28,
                              ),
                              const SizedBox(width: 12),
                              Text(
                                'Recommendation',
                                style: TextStyle(
                                  color: isUnknown
                                      ? Colors.orange
                                      : (isSafe ? Colors.green : Colors.red),
                                  fontSize: 18,
                                  fontWeight: FontWeight.bold,
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 12),
                          Text(
                            isUnknown && emberData != null
                                ? (emberData['details']?.toString() ??
                                    'EMBER2024 Layer 2 static analysis completed. VirusTotal had no prior record for this file.')
                                : (isUnknown
                                    ? 'VirusTotal has never analyzed this file or hash before, or it has no usable previous result. This is an unknown result, not a safe result. Only use the file when you trust its source, or submit it for a fresh analysis.'
                                    : (isSafe
                                        ? 'No participating security vendor flagged this analyzed item at the time of this lookup. This is a useful signal, but it is not a guarantee that the file is completely safe.'
                                        : 'Warning! This file has been flagged as malicious or suspicious. Do not open or execute it unless you are handling it inside an isolated analysis environment.')),
                            style: TextStyle(
                              color: isUnknown
                                  ? Colors.orange
                                  : (isSafe ? Colors.green : Colors.red),
                              fontSize: 14,
                              height: 1.5,
                            ),
                          ),
                        ],
                      ),
                    ),
                    if (malicious > 0 || suspicious > 0) ...[
                      const SizedBox(height: 24),
                      const Text(
                        'Flagged by Vendors',
                        style: TextStyle(
                          color: Colors.white,
                          fontSize: 18,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                      const SizedBox(height: 12),
                      ...scanResults.entries.where((entry) {
                        try {
                          final value = entry.value as Map<String, dynamic>?;
                          final category = value?['category'] as String?;
                          return category == 'malicious' ||
                              category == 'suspicious';
                        } catch (e) {
                          return false;
                        }
                      }).map((entry) {
                        final value = entry.value as Map<String, dynamic>;
                        final category =
                            value['category'] as String? ?? 'unknown';
                        final result = value['result'] as String? ?? 'Detected';

                        return Container(
                          margin: const EdgeInsets.only(bottom: 8),
                          padding: const EdgeInsets.all(16),
                          decoration: BoxDecoration(
                            color: CyberPalette.surface,
                            borderRadius: BorderRadius.circular(14),
                          ),
                          child: Row(
                            children: [
                              Icon(
                                Icons.error_outline,
                                color: category == 'malicious'
                                    ? Colors.red
                                    : Colors.orange,
                                size: 20,
                              ),
                              const SizedBox(width: 12),
                              Expanded(
                                child: Text(
                                  entry.key,
                                  style: const TextStyle(
                                    color: Colors.white,
                                    fontSize: 14,
                                  ),
                                ),
                              ),
                              Text(
                                result,
                                style: TextStyle(
                                  color: category == 'malicious'
                                      ? Colors.red
                                      : Colors.orange,
                                  fontSize: 12,
                                  fontWeight: FontWeight.w500,
                                ),
                              ),
                            ],
                          ),
                        );
                      }).toList(),
                    ],
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildEmberCard(Map<String, dynamic> ember) {
    final verdict = ember['verdict']?.toString() ?? 'Unknown';
    final fileType = ember['file_type']?.toString() ?? 'Unknown';
    final modelUsed = ember['model_used']?.toString() ?? 'EMBER2024_all.model';
    final malProb = (ember['malicious_probability'] as num?)?.toDouble() ?? 0.0;
    final benProb = (ember['benign_probability'] as num?)?.toDouble() ?? (1.0 - malProb);
    final entropy = (ember['entropy'] as num?)?.toDouble() ?? 0.0;
    final warnings = (ember['parse_warnings_count'] as num?)?.toInt() ?? 0;
    final featureDim = (ember['feature_dim'] as num?)?.toInt() ?? 2568;
    final rawSignals = ember['signals'] as List? ?? const [];

    final Color accent = verdict == 'Malicious'
        ? Colors.red
        : (verdict == 'Suspicious' ? Colors.orange : Colors.tealAccent);

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: accent.withOpacity(0.55), width: 1.5),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(Icons.psychology_rounded, color: accent, size: 22),
              const SizedBox(width: 10),
              const Expanded(
                child: Text(
                  'EMBER2024 Analysis (Layer 2)',
                  style: TextStyle(
                    color: Colors.white,
                    fontSize: 17,
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                decoration: BoxDecoration(
                  color: accent.withOpacity(0.18),
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Text(
                  verdict.toUpperCase(),
                  style: TextStyle(
                    color: accent,
                    fontSize: 11,
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            '$fileType • $modelUsed • EMBER v3 ($featureDim dims)',
            style: const TextStyle(color: Colors.white60, fontSize: 12),
          ),
          const SizedBox(height: 16),
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              const Text(
                'Malicious Probability',
                style: TextStyle(color: Colors.white70, fontSize: 13),
              ),
              Text(
                '${(malProb * 100).toStringAsFixed(2)}%',
                style: TextStyle(
                  color: accent,
                  fontSize: 14,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          ClipRRect(
            borderRadius: BorderRadius.circular(6),
            child: LinearProgressIndicator(
              value: malProb.clamp(0.0, 1.0),
              minHeight: 8,
              backgroundColor: Colors.white12,
              valueColor: AlwaysStoppedAnimation<Color>(accent),
            ),
          ),
          const SizedBox(height: 12),
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(
                'Benign: ${(benProb * 100).toStringAsFixed(1)}%',
                style: const TextStyle(color: Colors.white60, fontSize: 12),
              ),
              Text(
                'Entropy: ${entropy.toStringAsFixed(2)}/8.00'
                '${warnings > 0 ? ' • Warnings: $warnings' : ''}',
                style: const TextStyle(color: Colors.white60, fontSize: 12),
              ),
            ],
          ),
          if (rawSignals.isNotEmpty) ...[
            const Divider(color: Colors.white12, height: 24),
            ...rawSignals.take(5).map((entry) {
              if (entry is! Map) return const SizedBox.shrink();
              final name = entry['name']?.toString() ?? 'Signal';
              final detail = entry['detail']?.toString() ?? '';
              final sev = entry['severity']?.toString() ?? 'info';
              final Color sColor = sev == 'critical' || sev == 'high'
                  ? Colors.redAccent
                  : (sev == 'medium' ? Colors.orange : Colors.white70);
              return Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(Icons.chevron_right, size: 18, color: sColor),
                    const SizedBox(width: 4),
                    Expanded(
                      child: RichText(
                        text: TextSpan(
                          style: const TextStyle(fontSize: 12.5, height: 1.35),
                          children: [
                            TextSpan(
                              text: '$name: ',
                              style: TextStyle(
                                color: sColor,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            TextSpan(
                              text: detail,
                              style: const TextStyle(color: Colors.white70),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ],
                ),
              );
            }),
          ],
        ],
      ),
    );
  }

  Widget _buildStatRow(String label, int count, Color color) {
    return Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Row(
          children: [
            Container(
              width: 12,
              height: 12,
              decoration: BoxDecoration(
                color: color,
                shape: BoxShape.circle,
              ),
            ),
            const SizedBox(width: 12),
            Text(
              label,
              style: const TextStyle(
                color: Colors.white,
                fontSize: 14,
              ),
            ),
          ],
        ),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
          decoration: BoxDecoration(
            color: color.withOpacity(0.2),
            borderRadius: BorderRadius.circular(16),
          ),
          child: Text(
            count.toString(),
            style: TextStyle(
              color: color,
              fontSize: 14,
              fontWeight: FontWeight.bold,
            ),
          ),
        ),
      ],
    );
  }
}

// -----------------------------------------------------------------------------
// Offline local File Share feature
// -----------------------------------------------------------------------------
