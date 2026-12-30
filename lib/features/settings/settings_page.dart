part of cybersecurity_toolkit;

class SettingsPage extends StatefulWidget {
  const SettingsPage({super.key});

  @override
  State<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<SettingsPage> {
  final TextEditingController _apiKeyController = TextEditingController();
  final TextEditingController _backendUrlController = TextEditingController();
  final TextEditingController _gsbKeyController = TextEditingController();
  final TextEditingController _urlhausKeyController = TextEditingController();
  final TextEditingController _urlscanKeyController = TextEditingController();
  bool _gsbConfigured = false;
  bool _urlhausConfigured = false;
  bool _urlscanConfigured = false;
  bool _isApiKeyConfigured = false;
  bool _isBackendUrlConfigured = false;
  bool _isPasswordVisible = false;
  Map<String, bool> _offlineModelStatus = const {};
  int _offlineModelBytes = 0;
  bool _downloadingModels = false;
  double _downloadProgress = 0.0;
  String _downloadStatus = '';

  @override
  void initState() {
    super.initState();
    _loadApiKey();
    _loadBackendUrl();
    _loadOfflineModelStatus();
    _loadOptionalUrlKeys();
  }

  Future<void> _loadOptionalUrlKeys() async {
    final gsb = await SecureSecrets.getSafeBrowsingApiKey();
    final uh = await SecureSecrets.getUrlhausAuthKey();
    final us = await SecureSecrets.getUrlscanApiKey();
    if (!mounted) return;
    setState(() {
      _gsbKeyController.text = gsb ?? '';
      _gsbConfigured = gsb != null && gsb.isNotEmpty;
      _urlhausKeyController.text = uh ?? '';
      _urlhausConfigured = uh != null && uh.isNotEmpty;
      _urlscanKeyController.text = us ?? '';
      _urlscanConfigured = us != null && us.isNotEmpty;
    });
  }

  Future<void> _saveOptionalUrlKeys() async {
    try {
      await SecureSecrets.saveSafeBrowsingApiKey(_gsbKeyController.text);
      await SecureSecrets.saveUrlhausAuthKey(_urlhausKeyController.text);
      await SecureSecrets.saveUrlscanApiKey(_urlscanKeyController.text);
      await _loadOptionalUrlKeys();

      final active = <String>[];
      if (_gsbConfigured) active.add('Google Safe Browsing');
      if (_urlhausConfigured) active.add('URLhaus');
      if (_urlscanConfigured) active.add('urlscan.io');

      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            active.isEmpty
                ? 'Optional URL scanner keys cleared.'
                : 'Saved securely: ${active.join(', ')}',
          ),
          backgroundColor: active.isEmpty ? Colors.orange : Colors.green,
        ),
      );
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Could not save optional keys: $e'),
          backgroundColor: Colors.red,
        ),
      );
    }
  }

  Future<void> _loadOfflineModelStatus() async {
    final status = await EmberModelManager.getStatusMap();
    final bytes = await EmberModelManager.getTotalInstalledBytes();
    if (!mounted) return;
    setState(() {
      _offlineModelStatus = status;
      _offlineModelBytes = bytes;
    });
  }

  Future<void> _downloadOfflineModels() async {
    if (_downloadingModels) return;
    setState(() {
      _downloadingModels = true;
      _downloadProgress = 0.0;
      _downloadStatus = 'Starting download...';
    });
    try {
      await EmberModelManager.downloadAll(
        onProgress: (msg, progress) {
          if (!mounted) return;
          setState(() {
            _downloadStatus = msg;
            _downloadProgress = progress;
          });
        },
      );
      await _loadOfflineModelStatus();
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Offline AI models downloaded & verified (SHA-256)!'),
          backgroundColor: Colors.green,
        ),
      );
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Model download failed: $e'),
          backgroundColor: Colors.red,
        ),
      );
    } finally {
      if (mounted) {
        setState(() {
          _downloadingModels = false;
        });
      }
    }
  }

  Future<void> _removeOfflineModels() async {
    await EmberModelManager.deleteAll();
    await _loadOfflineModelStatus();
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(
        content: Text('Offline AI models removed.'),
        backgroundColor: Colors.orange,
      ),
    );
  }

  Future<void> _loadApiKey() async {
    try {
      final apiKey = await SecureSecrets.getVirusTotalApiKey();

      if (apiKey != null && apiKey.isNotEmpty) {
        setState(() {
          _apiKeyController.text = apiKey;
          _isApiKeyConfigured = true;
        });
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Error loading API key: ${e.toString()}'),
            backgroundColor: Colors.orange,
          ),
        );
      }
    }
  }

  Future<void> _loadBackendUrl() async {
    final resolved = await BackendSettings.getBaseUrl();
    if (!mounted) return;
    setState(() {
      _backendUrlController.text = resolved;
      _isBackendUrlConfigured = true;
    });
  }

  @override
  void dispose() {
    _apiKeyController.dispose();
    _backendUrlController.dispose();
    _gsbKeyController.dispose();
    _urlhausKeyController.dispose();
    _urlscanKeyController.dispose();
    super.dispose();
  }

  Future<void> _saveApiKey() async {
    final enteredKey = _apiKeyController.text.trim();

    if (enteredKey.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Please enter an API key'),
          backgroundColor: Colors.orange,
        ),
      );
      return;
    }

    try {
      debugPrint(
        '[SETTINGS] Saving VirusTotal API key: '
        'length=${enteredKey.length}',
      );

      await SecureSecrets.saveVirusTotalApiKey(enteredKey);

      // Read back from the exact storage location used by URL, QR and file
      // analysis. This proves the key can be retrieved after saving.
      final savedKey =
          (await SecureSecrets.getVirusTotalApiKey())?.trim();

      if (savedKey == null || savedKey != enteredKey) {
        throw StateError('Saved API key could not be read back correctly.');
      }

      debugPrint(
        '[SETTINGS] API key read-back verified: '
        'present=true length=${savedKey.length}',
      );

      if (!mounted) return;
      setState(() {
        _apiKeyController.text = savedKey;
        _isApiKeyConfigured = true;
      });

      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('API Key saved and verified successfully'),
          backgroundColor: Colors.green,
        ),
      );
    } catch (e) {
      debugPrint('[SETTINGS] Error saving API key: $e');
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Error saving API key: ${e.toString()}'),
          backgroundColor: Colors.red,
        ),
      );
    }
  }

  Future<void> _deleteApiKey() async {
    try {
      await SecureSecrets.deleteVirusTotalApiKey();

      final deletedKey =
          (await SecureSecrets.getVirusTotalApiKey())?.trim();
      if (deletedKey != null && deletedKey.isNotEmpty) {
        throw StateError('API key still exists after deletion.');
      }

      debugPrint('[SETTINGS] API key deletion verified');

      if (!mounted) return;
      setState(() {
        _apiKeyController.clear();
        _isApiKeyConfigured = false;
      });

      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('API Key deleted and verified'),
          backgroundColor: Colors.red,
        ),
      );
    } catch (e) {
      debugPrint('[SETTINGS] Error deleting API key: $e');
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Error deleting API key: ${e.toString()}'),
          backgroundColor: Colors.red,
        ),
      );
    }
  }

  Future<void> _saveBackendUrl() async {
    final value = _backendUrlController.text.trim();
    final uri = Uri.tryParse(value);
    if (uri == null || uri.scheme != 'https' || uri.host.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Enter a valid HTTPS backend address.'),
          backgroundColor: Colors.orange,
        ),
      );
      return;
    }

    try {
      await BackendSettings.saveBaseUrl(value);

      if (!mounted) return;
      setState(() {
        _backendUrlController.text = value;
        _isBackendUrlConfigured = true;
      });
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Backend address saved.'),
          backgroundColor: Colors.green,
        ),
      );
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Could not save backend address: ${e.toString()}'),
            backgroundColor: Colors.red,
          ),
        );
      }
    }
  }

  Future<void> _resetBackendUrl() async {
    try {
      await BackendSettings.reset();

      setState(() {
        _backendUrlController.text = BackendSettings.defaultUrl;
        _isBackendUrlConfigured = true;
      });

      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('Backend address reset to the default server.'),
            backgroundColor: Colors.blue,
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Error resetting backend URL: ${e.toString()}'),
            backgroundColor: Colors.red,
          ),
        );
      }
    }
  }

  Widget _buildOptionalKeyField({
    required TextEditingController controller,
    required String label,
    required bool configured,
  }) {
    final borderColor =
        configured ? Colors.green.withOpacity(0.55) : Colors.white12;
    return TextField(
      controller: controller,
      obscureText: true,
      style: const TextStyle(color: Colors.white, fontSize: 13),
      decoration: InputDecoration(
        labelText: configured ? '$label (Configured)' : label,
        labelStyle: TextStyle(
          color: configured ? Colors.greenAccent : Colors.white54,
          fontSize: 12,
        ),
        filled: true,
        fillColor: CyberPalette.background,
        prefixIcon: Icon(
          configured ? Icons.check_circle : Icons.vpn_key_outlined,
          size: 18,
          color: configured ? Colors.greenAccent : Colors.white38,
        ),
        suffixIcon: controller.text.isNotEmpty
            ? IconButton(
                tooltip: 'Clear',
                icon: const Icon(Icons.close, size: 18, color: Colors.white54),
                onPressed: () {
                  controller.clear();
                  setState(() {});
                },
              )
            : null,
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 12,
          vertical: 14,
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: BorderSide(color: borderColor),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: CyberPalette.accent),
        ),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: BorderSide(color: borderColor),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: CyberPalette.background,
      body: SafeArea(
        child: Column(
          children: [
            // Header
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(20),
              decoration: const BoxDecoration(
                color: CyberPalette.surfaceRaised,
                border: Border(
                  bottom: BorderSide(
                    color: CyberPalette.accent,
                    width: 3,
                  ),
                ),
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
                  const Text(
                    'Settings',
                    style: TextStyle(
                      color: Colors.white,
                      fontSize: 24,
                      fontWeight: FontWeight.w600,
                    ),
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
                    // VirusTotal Integration Section
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(20),
                      decoration: BoxDecoration(
                        color: CyberPalette.surface,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Container(
                                padding: const EdgeInsets.all(8),
                                decoration: BoxDecoration(
                                  color: Colors.white.withOpacity(0.1),
                                  borderRadius: BorderRadius.circular(6),
                                ),
                                child: const Icon(
                                  Icons.shield,
                                  color: Colors.white,
                                  size: 24,
                                ),
                              ),
                              const SizedBox(width: 12),
                              const Text(
                                'VirusTotal Integration',
                                style: TextStyle(
                                  color: Colors.white,
                                  fontSize: 18,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 12),
                          const Text(
                            'Add your VirusTotal API key to check URLs and files against 70+ security vendors',
                            style: TextStyle(
                              color: Colors.white70,
                              fontSize: 13,
                            ),
                          ),
                          const SizedBox(height: 20),
                          // API Key Input
                          Container(
                            decoration: BoxDecoration(
                              color: CyberPalette.background,
                              borderRadius: BorderRadius.circular(14),
                            ),
                            padding: const EdgeInsets.symmetric(horizontal: 12),
                            child: Row(
                              children: [
                                const Icon(
                                  Icons.vpn_key,
                                  color: Colors.white54,
                                  size: 20,
                                ),
                                const SizedBox(width: 8),
                                Expanded(
                                  child: TextField(
                                    controller: _apiKeyController,
                                    obscureText: !_isPasswordVisible,
                                    style: const TextStyle(color: Colors.white),
                                    decoration: const InputDecoration(
                                      hintText: 'Enter API Key',
                                      hintStyle:
                                          TextStyle(color: Colors.white38),
                                      border: InputBorder.none,
                                    ),
                                  ),
                                ),
                                IconButton(
                                  icon: Icon(
                                    _isPasswordVisible
                                        ? Icons.visibility
                                        : Icons.visibility_off,
                                    color: Colors.white54,
                                    size: 20,
                                  ),
                                  onPressed: () {
                                    setState(() {
                                      _isPasswordVisible = !_isPasswordVisible;
                                    });
                                  },
                                ),
                              ],
                            ),
                          ),
                          const SizedBox(height: 16),
                          // API Key Configured Status
                          if (_isApiKeyConfigured)
                            Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 16,
                                vertical: 12,
                              ),
                              decoration: BoxDecoration(
                                color: Colors.green.withOpacity(0.1),
                                border: Border.all(
                                  color: Colors.green,
                                  width: 1,
                                ),
                                borderRadius: BorderRadius.circular(14),
                              ),
                              child: Row(
                                children: [
                                  Container(
                                    padding: const EdgeInsets.all(4),
                                    decoration: const BoxDecoration(
                                      color: Colors.green,
                                      shape: BoxShape.circle,
                                    ),
                                    child: const Icon(
                                      Icons.check,
                                      color: Colors.white,
                                      size: 16,
                                    ),
                                  ),
                                  const SizedBox(width: 12),
                                  const Text(
                                    'API key configured',
                                    style: TextStyle(
                                      color: Colors.green,
                                      fontSize: 14,
                                      fontWeight: FontWeight.w500,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          const SizedBox(height: 16),
                          // Save and Delete Buttons
                          Row(
                            children: [
                              Expanded(
                                child: ElevatedButton.icon(
                                  onPressed: _saveApiKey,
                                  icon: const Icon(
                                    Icons.save,
                                    color: Colors.white,
                                    size: 18,
                                  ),
                                  label: const Text(
                                    'Save Key',
                                    style: TextStyle(
                                      color: Colors.white,
                                      fontSize: 14,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  ),
                                  style: ElevatedButton.styleFrom(
                                    backgroundColor: CyberPalette.outline,
                                    padding: const EdgeInsets.symmetric(
                                      vertical: 12,
                                    ),
                                    shape: RoundedRectangleBorder(
                                      borderRadius: BorderRadius.circular(14),
                                    ),
                                  ),
                                ),
                              ),
                              const SizedBox(width: 12),
                              ElevatedButton.icon(
                                onPressed: _deleteApiKey,
                                icon: const Icon(
                                  Icons.delete,
                                  color: Colors.white,
                                  size: 18,
                                ),
                                label: const Text(
                                  'Delete',
                                  style: TextStyle(
                                    color: Colors.white,
                                    fontSize: 14,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                style: ElevatedButton.styleFrom(
                                  backgroundColor: Colors.red,
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 20,
                                    vertical: 12,
                                  ),
                                  shape: RoundedRectangleBorder(
                                    borderRadius: BorderRadius.circular(14),
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 24),

                    // Offline AI Protection (EMBER2024 On-Device)
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(20),
                      decoration: BoxDecoration(
                        color: CyberPalette.surface,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Container(
                                padding: const EdgeInsets.all(8),
                                decoration: BoxDecoration(
                                  color: CyberPalette.accent.withOpacity(0.15),
                                  borderRadius: BorderRadius.circular(6),
                                ),
                                child: const Icon(
                                  Icons.offline_bolt_rounded,
                                  color: CyberPalette.accent,
                                  size: 24,
                                ),
                              ),
                              const SizedBox(width: 12),
                              const Expanded(
                                child: Text(
                                  'Offline AI Models',
                                  style: TextStyle(
                                    color: Colors.white,
                                    fontSize: 18,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 10),
                          const Text(
                            'Scan APKs, PDFs, and files privately on your phone in milliseconds — no upload needed. Downloaded once from Hugging Face and verified with SHA-256 (~15 MB total).',
                            style: TextStyle(
                              color: Colors.white70,
                              fontSize: 13,
                              height: 1.4,
                            ),
                          ),
                          const SizedBox(height: 14),
                          ...EmberModelManager.offlineSpecs.map((spec) {
                            final ready = _offlineModelStatus[spec.key] ?? false;
                            return Padding(
                              padding: const EdgeInsets.only(bottom: 6),
                              child: Row(
                                children: [
                                  Icon(
                                    ready
                                        ? Icons.check_circle_rounded
                                        : Icons.radio_button_unchecked,
                                    color: ready ? Colors.greenAccent : Colors.white38,
                                    size: 18,
                                  ),
                                  const SizedBox(width: 8),
                                  Expanded(
                                    child: Text(
                                      spec.label,
                                      style: const TextStyle(
                                        color: Colors.white,
                                        fontSize: 13,
                                      ),
                                    ),
                                  ),
                                  Text(
                                    '${(spec.sizeBytes / 1e6).toStringAsFixed(1)} MB',
                                    style: const TextStyle(
                                      color: Colors.white54,
                                      fontSize: 12,
                                    ),
                                  ),
                                ],
                              ),
                            );
                          }),
                          if (_downloadingModels) ...[
                            const SizedBox(height: 10),
                            LinearProgressIndicator(
                              value: _downloadProgress,
                              backgroundColor: Colors.white12,
                              color: CyberPalette.accent,
                            ),
                            const SizedBox(height: 6),
                            Text(
                              _downloadStatus,
                              style: const TextStyle(
                                color: Colors.white70,
                                fontSize: 12,
                              ),
                            ),
                          ],
                          const SizedBox(height: 14),
                          Row(
                            children: [
                              Expanded(
                                child: ElevatedButton.icon(
                                  onPressed: _downloadingModels
                                      ? null
                                      : _downloadOfflineModels,
                                  icon: const Icon(
                                    Icons.download_rounded,
                                    color: Colors.white,
                                    size: 18,
                                  ),
                                  label: Text(
                                    _offlineModelStatus.values.length ==
                                                EmberModelManager
                                                    .offlineSpecs.length &&
                                            _offlineModelStatus.values
                                                .every((v) => v)
                                        ? 'Models Ready (${(_offlineModelBytes / 1e6).toStringAsFixed(1)} MB)'
                                        : 'Download Offline Models',
                                    style: const TextStyle(
                                      color: Colors.white,
                                      fontSize: 13.5,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  ),
                                  style: ElevatedButton.styleFrom(
                                    backgroundColor: CyberPalette.accent,
                                    padding: const EdgeInsets.symmetric(
                                      vertical: 12,
                                    ),
                                    shape: RoundedRectangleBorder(
                                      borderRadius: BorderRadius.circular(14),
                                    ),
                                  ),
                                ),
                              ),
                              if (_offlineModelBytes > 0 && !_downloadingModels) ...[
                                const SizedBox(width: 10),
                                IconButton(
                                  tooltip: 'Remove offline models',
                                  onPressed: _removeOfflineModels,
                                  icon: const Icon(
                                    Icons.delete_outline,
                                    color: Colors.redAccent,
                                  ),
                                ),
                              ],
                            ],
                          ),
                        ],
                      ),
                    ),

                    const SizedBox(height: 24),

                    // Optional URL Threat Intelligence Keys
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(20),
                      decoration: BoxDecoration(
                        color: CyberPalette.surface,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Container(
                                padding: const EdgeInsets.all(8),
                                decoration: BoxDecoration(
                                  color: Colors.blueAccent.withOpacity(0.15),
                                  borderRadius: BorderRadius.circular(6),
                                ),
                                child: const Icon(
                                  Icons.travel_explore_rounded,
                                  color: Colors.lightBlueAccent,
                                  size: 24,
                                ),
                              ),
                              const SizedBox(width: 12),
                              const Expanded(
                                child: Text(
                                  'Extra URL Scanners (Optional)',
                                  style: TextStyle(
                                    color: Colors.white,
                                    fontSize: 17,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 10),
                          const Text(
                            'RDAP domain-age checks work free with no key. Add optional free keys below for extra phishing, malware-URL, and unlisted browser scans.',
                            style: TextStyle(
                              color: Colors.white70,
                              fontSize: 12.5,
                              height: 1.4,
                            ),
                          ),
                          const SizedBox(height: 14),
                          _buildOptionalKeyField(
                            controller: _gsbKeyController,
                            label: 'Google Safe Browsing API Key',
                            configured: _gsbConfigured,
                          ),
                          const SizedBox(height: 10),
                          _buildOptionalKeyField(
                            controller: _urlhausKeyController,
                            label: 'URLhaus (abuse.ch) Auth-Key',
                            configured: _urlhausConfigured,
                          ),
                          const SizedBox(height: 10),
                          _buildOptionalKeyField(
                            controller: _urlscanKeyController,
                            label: 'urlscan.io API Key (Deep Scan)',
                            configured: _urlscanConfigured,
                          ),
                          const SizedBox(height: 14),
                          SizedBox(
                            width: double.infinity,
                            child: ElevatedButton.icon(
                              onPressed: _saveOptionalUrlKeys,
                              icon: const Icon(Icons.save, color: Colors.white, size: 18),
                              label: const Text(
                                'Save Optional Keys',
                                style: TextStyle(
                                  color: Colors.white,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                              style: ElevatedButton.styleFrom(
                                backgroundColor: CyberPalette.outline,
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

                    const SizedBox(height: 24),

                    // About Cybersecurity Toolkit Section
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(20),
                      decoration: BoxDecoration(
                        color: CyberPalette.surface,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: Row(
                        children: [
                          Container(
                            padding: const EdgeInsets.all(8),
                            decoration: BoxDecoration(
                              color: Colors.white.withOpacity(0.1),
                              borderRadius: BorderRadius.circular(6),
                            ),
                            child: const Icon(
                              Icons.info_outline,
                              color: Colors.white,
                              size: 24,
                            ),
                          ),
                          const SizedBox(width: 12),
                          Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              const Text(
                                'About Cybersecurity Toolkit',
                                style: TextStyle(
                                  color: Colors.white,
                                  fontSize: 16,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                              const SizedBox(height: 4),
                              Text(
                                'Version 1.0.0',
                                style: TextStyle(
                                  color: Colors.white.withOpacity(0.7),
                                  fontSize: 13,
                                ),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

// QR Scan Page
