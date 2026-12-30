part of cybersecurity_toolkit;

class DataBreachPage extends StatefulWidget {
  const DataBreachPage({super.key});

  @override
  State<DataBreachPage> createState() => _DataBreachPageState();
}

class _DataBreachPageState extends State<DataBreachPage> {
  static const MethodChannel _screenSecurityChannel =
      MethodChannel('cybersecurity_toolkit/screen_security');
  static const int _initialSourcesLimit = 8;

  final TextEditingController _queryController = TextEditingController();
  final TextEditingController _sourceSearchController = TextEditingController();

  BreachCheckType? _selectedType;
  bool _isChecking = false;
  bool _isPasswordVisible = false;
  bool _usedCache = false;
  bool _saveToHistory = true;
  bool _showAllSources = false;
  String _sourceQuery = '';
  Map<String, dynamic>? _result;
  bool _secureScreenEnabled = false;

  @override
  void initState() {
    super.initState();
    _queryController.addListener(_onQueryChanged);
    _sourceSearchController.addListener(() {
      if (!mounted) return;
      setState(() => _sourceQuery = _sourceSearchController.text.trim().toLowerCase());
    });
  }

  void _onQueryChanged() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _setSecureScreen(false);
    _queryController.removeListener(_onQueryChanged);
    _queryController.clear();
    _queryController.dispose();
    _sourceSearchController.dispose();
    super.dispose();
  }

  Future<void> _setSecureScreen(bool enabled) async {
    if (_secureScreenEnabled == enabled) return;
    _secureScreenEnabled = enabled;
    if (!Platform.isAndroid) return;
    try {
      await _screenSecurityChannel.invokeMethod<void>(
        'setSecureScreen',
        {'enabled': enabled},
      );
    } catch (_) {
      // Ignore gracefully on unsupported platforms or test harnesses.
    }
  }

  IconData _typeIcon(BreachCheckType type) {
    switch (type) {
      case BreachCheckType.email:
        return Icons.email_outlined;
      case BreachCheckType.password:
        return Icons.password_rounded;
      case BreachCheckType.phone:
        return Icons.phone_android_rounded;
      case BreachCheckType.username:
        return Icons.person_search_outlined;
      case BreachCheckType.domain:
        return Icons.language_rounded;
    }
  }

  String _inputHint(BreachCheckType type) {
    switch (type) {
      case BreachCheckType.email:
        return 'name@example.com';
      case BreachCheckType.password:
        return 'Enter password privately';
      case BreachCheckType.phone:
        return '+1 555 123 4567 (with country code)';
      case BreachCheckType.username:
        return 'Enter username';
      case BreachCheckType.domain:
        return 'adobe.com';
    }
  }

  TextInputType _keyboardType(BreachCheckType type) {
    switch (type) {
      case BreachCheckType.email:
        return TextInputType.emailAddress;
      case BreachCheckType.phone:
        return TextInputType.phone;
      case BreachCheckType.domain:
        return TextInputType.url;
      default:
        return TextInputType.text;
    }
  }

  String _privacyText(BreachCheckType type) {
    switch (type) {
      case BreachCheckType.password:
        return 'Your password stays on this device. Only the first 5 characters of its SHA-1 hash are sent (HIBP k-anonymity), and screenshots are blocked here.';
      case BreachCheckType.email:
        return 'Checked via LeakCheck with optional free cross-check against XposedOrNot and Hudson Rock (infostealers). History stores only a masked email.';
      case BreachCheckType.phone:
        return 'Privacy note: Free APIs cannot do k-anonymity for phone numbers, so the normalized number is sent to LeakCheck. History stores only the last 4 digits.';
      case BreachCheckType.username:
        return 'Note: LeakCheck matches any account using this username — common names may belong to other people. History stores only a masked label.';
      case BreachCheckType.domain:
        return 'Only the public website domain is queried against the free HIBP breach catalog and Hudson Rock. No personal data is sent.';
    }
  }

  String _footerAttribution(BreachCheckType? type) {
    switch (type) {
      case null:
        return 'Choose a check type above to see data sources';
      case BreachCheckType.password:
        return 'Password data: Have I Been Pwned (k-anonymity)';
      case BreachCheckType.email:
        return 'Powered by LeakCheck · Cross-check: XposedOrNot, Hudson Rock';
      case BreachCheckType.phone:
      case BreachCheckType.username:
        return 'Powered by LeakCheck';
      case BreachCheckType.domain:
        return 'Data: Have I Been Pwned Catalog · Hudson Rock';
    }
  }

  void _selectType(BreachCheckType type) {
    FocusScope.of(context).unfocus();
    _queryController.clear();
    _sourceSearchController.clear();
    _setSecureScreen(type == BreachCheckType.password);
    setState(() {
      _selectedType = type;
      _result = null;
      _usedCache = false;
      _showAllSources = false;
      _sourceQuery = '';
      _isPasswordVisible = false;
    });
  }

  Future<void> _pasteFromClipboard() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final text = data?.text?.trim() ?? '';
    if (text.isEmpty) {
      _showMessage('Clipboard is empty.', Colors.orange);
      return;
    }
    _queryController.text = text;
    _queryController.selection = TextSelection.collapsed(offset: text.length);
  }

  Future<void> _checkData({bool bypassCache = false}) async {
    final type = _selectedType;
    if (type == null) {
      _showMessage('Choose what you want to check first.', Colors.orange);
      return;
    }

    final rawQuery = _queryController.text;
    final query = type == BreachCheckType.password ? rawQuery : rawQuery.trim();
    final validationError = DataBreachHelpers.validateInput(query, type);
    if (validationError != null) {
      _showMessage(validationError, Colors.orange);
      return;
    }

    FocusScope.of(context).unfocus();
    ScaffoldMessenger.of(context).hideCurrentSnackBar();
    _sourceSearchController.clear();
    setState(() {
      _isChecking = true;
      _result = null;
      _usedCache = false;
      _showAllSources = false;
      _sourceQuery = '';
    });

    try {
      if (type == BreachCheckType.password) {
        final result = await DataBreachService.checkPasswordHibp(query);
        final occ = result['occurrence_count'] as int? ?? 0;
        final isBreached = occ > 0;
        if (_saveToHistory) {
          await HistoryManager.saveHistoryItem(
            HistoryItem(
              id: DateTime.now().microsecondsSinceEpoch.toString(),
              type: DataBreachHelpers.historyTypeFor(type),
              name: 'Password (not stored)',
              verdict: isBreached ? 'Breached' : 'Not Breached',
              detectionStats: isBreached
                  ? 'Seen ${DataBreachHelpers.formatCount(occ)} time${occ == 1 ? '' : 's'} in breach data'
                  : 'Not found in HIBP corpus (${result['password_strength']?['label'] ?? 'Checked'})',
              timestamp: DateTime.now(),
              cacheUntil: DateTime.now(),
              fullData: result,
            ),
          );
        }
        if (!mounted) return;
        setState(() => _result = result);
      } else if (type == BreachCheckType.domain) {
        final domain = DataBreachHelpers.normalizeDomain(query);
        final historyType = DataBreachHelpers.historyTypeFor(type);
        final cacheKey = DataBreachHelpers.cacheKeyFor(domain, type);
        if (!bypassCache) {
          final cached = await HistoryManager.getCachedDataBreachResult(
            domain,
            historyType,
            cacheKey: cacheKey,
          );
          if (cached != null) {
            if (!mounted) return;
            setState(() {
              _result = Map<String, dynamic>.from(cached.fullData ?? {});
              _usedCache = true;
            });
            return;
          }
        }
        final result = await DataBreachService.lookupDomain(domain);
        final breachCount = result['found'] as int? ?? 0;
        final hr = result['hudson_rock'];
        final hrUsers = hr is Map ? (hr['users'] as int? ?? 0) : 0;
        final isBreached = breachCount > 0;
        if (_saveToHistory) {
          final parts = <String>[];
          parts.add(
            breachCount > 0
                ? '$breachCount verified breach${breachCount == 1 ? '' : 'es'}'
                : 'No verified public breach',
          );
          if (hrUsers > 0) {
            parts.add('${DataBreachHelpers.formatCount(hrUsers)} stealer logs');
          }
          await HistoryManager.saveHistoryItem(
            HistoryItem(
              id: DateTime.now().microsecondsSinceEpoch.toString(),
              type: historyType,
              name: domain,
              verdict: isBreached ? 'Breached' : 'Not Breached',
              detectionStats: parts.join(' · '),
              timestamp: DateTime.now(),
              cacheUntil: DateTime.now().add(const Duration(hours: 8)),
              fullData: result,
            ),
          );
        }
        if (!mounted) return;
        setState(() => _result = result);
      } else {
        final historyType = DataBreachHelpers.historyTypeFor(type);
        final normalized = type == BreachCheckType.email
            ? DataBreachHelpers.normalizeEmail(query)
            : type == BreachCheckType.phone
                ? DataBreachHelpers.normalizePhoneForQuery(query)
                : query.trim().toLowerCase();
        final cacheKey = DataBreachHelpers.cacheKeyFor(normalized, type);
        if (!bypassCache) {
          final cached = await HistoryManager.getCachedDataBreachResult(
            normalized,
            historyType,
            cacheKey: cacheKey,
          );
          if (cached != null) {
            if (!mounted) return;
            setState(() {
              _result = Map<String, dynamic>.from(cached.fullData ?? {});
              _usedCache = true;
            });
            return;
          }
        }
        final result = await DataBreachService.lookupIdentifier(
          rawInput: query,
          type: type,
        );
        final found = result['found'] as int? ?? 0;
        final stealerDetected = result['stealer_detected'] == true;
        final isBreached = found > 0 || stealerDetected;
        if (_saveToHistory) {
          await HistoryManager.saveHistoryItem(
            HistoryItem(
              id: DateTime.now().microsecondsSinceEpoch.toString(),
              type: historyType,
              name: DataBreachHelpers.maskIdentifier(query, type),
              verdict: isBreached ? 'Breached' : 'Not Breached',
              detectionStats: stealerDetected
                  ? 'Stealer log detected · ${DataBreachHelpers.formatCount(found)} record${found == 1 ? '' : 's'}'
                  : (isBreached
                      ? '${DataBreachHelpers.formatCount(found)} breach record${found == 1 ? '' : 's'} found'
                      : 'No matching breach records found'),
              timestamp: DateTime.now(),
              cacheUntil: DateTime.now().add(const Duration(hours: 8)),
              fullData: result,
            ),
          );
        }
        if (!mounted) return;
        setState(() => _result = result);
      }
    } on SocketException {
      _showMessage(
        'No internet connection. Please check your network.',
        Colors.red,
      );
    } on TimeoutException {
      _showMessage(
        'The breach service timed out. Please try again.',
        Colors.orange,
      );
    } on FormatException catch (e) {
      _showMessage(e.message, Colors.red);
    } catch (e) {
      _showMessage('Could not complete the breach check: $e', Colors.red);
    } finally {
      if (type == BreachCheckType.password) {
        // Always clear password field even if the request fails or times out.
        _queryController.clear();
      }
      if (mounted) {
        setState(() => _isChecking = false);
      }
    }
  }

  void _copySummary(Map<String, dynamic> result) {
    final summary = DataBreachHelpers.buildBreachSummaryText(result);
    Clipboard.setData(ClipboardData(text: summary));
    _showMessage('Masked breach summary copied to clipboard.', CyberPalette.success);
  }

  void _showMessage(String message, Color color) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(message),
        backgroundColor: color,
        duration: const Duration(seconds: 4),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final selectedType = _selectedType;
    final result = _result;

    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(
        backgroundColor: CyberPalette.surface,
        title: const Text('Data Breach'),
        leading: IconButton(
          icon: const Icon(Icons.arrow_back),
          onPressed: () => Navigator.pop(context),
        ),
      ),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              _buildHeaderCard(),
              const SizedBox(height: 22),
              const Text(
                'What do you want to check?',
                style: TextStyle(
                  color: CyberPalette.textPrimary,
                  fontSize: 16,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 12),
              _buildTypeSelector(selectedType),
              if (selectedType != null) ...[
                const SizedBox(height: 24),
                _buildInputSection(selectedType),
                const SizedBox(height: 12),
                _buildPrivacyBanner(selectedType),
                const SizedBox(height: 8),
                _buildHistoryToggle(selectedType),
                const SizedBox(height: 14),
                SizedBox(
                  width: double.infinity,
                  height: 52,
                  child: ElevatedButton.icon(
                    onPressed: _isChecking ? null : () => _checkData(),
                    icon: _isChecking
                        ? const SizedBox(
                            width: 18,
                            height: 18,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: Color(0xFF002A22),
                            ),
                          )
                        : const Icon(Icons.search_rounded),
                    label: Text(
                      _isChecking
                          ? 'Checking...'
                          : selectedType == BreachCheckType.domain
                              ? 'Check Website'
                              : 'Check for Breaches',
                    ),
                  ),
                ),
              ],
              if (result != null) ...[
                const SizedBox(height: 24),
                if (_usedCache) _buildCacheBanner(),
                _buildResultCard(result),
              ],
              const SizedBox(height: 22),
              Center(
                child: Text(
                  _footerAttribution(selectedType),
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 11,
                  ),
                  textAlign: TextAlign.center,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildHeaderCard() {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: CyberPalette.surfaceRaised,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: CyberPalette.outline, width: 1.5),
      ),
      child: const Row(
        children: [
          Icon(Icons.manage_search_rounded, color: CyberPalette.accent, size: 42),
          SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Check if your data was exposed',
                  style: TextStyle(
                    color: CyberPalette.textPrimary,
                    fontSize: 17,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                SizedBox(height: 4),
                Text(
                  'Check emails, passwords, phone numbers, usernames, or websites for known breaches and infostealer logs.',
                  style: TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 13,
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

  Widget _buildTypeSelector(BreachCheckType? selectedType) {
    final topRow = [
      BreachCheckType.email,
      BreachCheckType.password,
      BreachCheckType.phone,
    ];
    final bottomRow = [
      BreachCheckType.username,
      BreachCheckType.domain,
    ];
    return Column(
      children: [
        Row(
          children: topRow
              .map(
                (type) => Expanded(
                  child: Padding(
                    padding: EdgeInsets.only(
                      right: type == topRow.last ? 0 : 10,
                    ),
                    child: _buildTypeTile(type, selectedType == type),
                  ),
                ),
              )
              .toList(),
        ),
        const SizedBox(height: 10),
        Row(
          children: bottomRow
              .map(
                (type) => Expanded(
                  child: Padding(
                    padding: EdgeInsets.only(
                      right: type == bottomRow.last ? 0 : 10,
                    ),
                    child: _buildTypeTile(type, selectedType == type),
                  ),
                ),
              )
              .toList(),
        ),
      ],
    );
  }

  Widget _buildTypeTile(BreachCheckType type, bool selected) {
    return InkWell(
      onTap: _isChecking ? null : () => _selectType(type),
      borderRadius: BorderRadius.circular(14),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 14),
        decoration: BoxDecoration(
          color: selected ? CyberPalette.accent : CyberPalette.surface,
          borderRadius: BorderRadius.circular(14),
          border: Border.all(
            color: selected ? CyberPalette.accentSoft : CyberPalette.outline,
          ),
        ),
        child: Column(
          children: [
            Icon(
              _typeIcon(type),
              color: selected ? const Color(0xFF002A22) : CyberPalette.textPrimary,
              size: 24,
            ),
            const SizedBox(height: 6),
            FittedBox(
              fit: BoxFit.scaleDown,
              child: Text(
                DataBreachHelpers.typeTitle(type),
                style: TextStyle(
                  color: selected ? const Color(0xFF002A22) : CyberPalette.textPrimary,
                  fontSize: 13,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildInputSection(BreachCheckType selectedType) {
    final isPassword = selectedType == BreachCheckType.password;
    final hasText = _queryController.text.isNotEmpty;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Text(
              'Enter ${DataBreachHelpers.typeTitle(selectedType)}',
              style: const TextStyle(
                color: CyberPalette.textPrimary,
                fontSize: 15,
                fontWeight: FontWeight.w600,
              ),
            ),
            if (isPassword) ...[
              const Spacer(),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: CyberPalette.success.withOpacity(0.14),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: CyberPalette.success.withOpacity(0.5)),
                ),
                child: const Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(Icons.shield_outlined, size: 12, color: CyberPalette.success),
                    SizedBox(width: 4),
                    Text(
                      'Screen protected',
                      style: TextStyle(
                        color: CyberPalette.success,
                        fontSize: 10,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ],
        ),
        const SizedBox(height: 10),
        TextField(
          controller: _queryController,
          enabled: !_isChecking,
          obscureText: isPassword && !_isPasswordVisible,
          keyboardType: _keyboardType(selectedType),
          textInputAction: TextInputAction.search,
          autocorrect: false,
          enableSuggestions: !isPassword,
          enableIMEPersonalizedLearning: false,
          smartDashesType: SmartDashesType.disabled,
          smartQuotesType: SmartQuotesType.disabled,
          style: const TextStyle(color: CyberPalette.textPrimary),
          decoration: InputDecoration(
            hintText: _inputHint(selectedType),
            prefixIcon: Icon(_typeIcon(selectedType)),
            suffixIcon: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (hasText && !_isChecking)
                  IconButton(
                    tooltip: 'Clear',
                    icon: const Icon(Icons.close_rounded, size: 20),
                    onPressed: () => _queryController.clear(),
                  ),
                if (isPassword)
                  IconButton(
                    tooltip: _isPasswordVisible ? 'Hide password' : 'Show password',
                    icon: Icon(
                      _isPasswordVisible
                          ? Icons.visibility_rounded
                          : Icons.visibility_off_rounded,
                    ),
                    onPressed: () => setState(() {
                      _isPasswordVisible = !_isPasswordVisible;
                    }),
                  )
                else if (!hasText && !_isChecking)
                  IconButton(
                    tooltip: 'Paste',
                    icon: const Icon(Icons.content_paste_rounded, size: 20),
                    onPressed: _pasteFromClipboard,
                  ),
              ],
            ),
          ),
          onSubmitted: (_) {
            if (!_isChecking) _checkData();
          },
        ),
        if (isPassword && hasText) ...[
          const SizedBox(height: 10),
          _buildLivePasswordStrengthBar(_queryController.text),
        ],
      ],
    );
  }

  Widget _buildLivePasswordStrengthBar(String password) {
    final strength = DataBreachHelpers.evaluateLocalPasswordStrength(password);
    final score = strength['score'] as int? ?? 0;
    final label = strength['label']?.toString() ?? '';
    final Color color;
    if (score <= 1) {
      color = CyberPalette.danger;
    } else if (score == 2) {
      color = CyberPalette.amber;
    } else {
      color = CyberPalette.success;
    }
    return Row(
      children: [
        Expanded(
          child: ClipRRect(
            borderRadius: BorderRadius.circular(6),
            child: LinearProgressIndicator(
              value: (score + 1) / 5.0,
              minHeight: 6,
              color: color,
              backgroundColor: CyberPalette.surfaceAlt,
            ),
          ),
        ),
        const SizedBox(width: 10),
        Text(
          'Local strength: $label',
          style: TextStyle(color: color, fontSize: 11, fontWeight: FontWeight.w600),
        ),
      ],
    );
  }

  Widget _buildPrivacyBanner(BreachCheckType type) {
    final isPhone = type == BreachCheckType.phone;
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: isPhone
            ? CyberPalette.amber.withOpacity(0.10)
            : CyberPalette.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: isPhone
              ? CyberPalette.amber.withOpacity(0.45)
              : CyberPalette.outline.withOpacity(0.5),
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            isPhone ? Icons.warning_amber_rounded : Icons.privacy_tip_outlined,
            color: isPhone ? CyberPalette.amber : CyberPalette.accent,
            size: 18,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              _privacyText(type),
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

  Widget _buildHistoryToggle(BreachCheckType type) {
    final label = type == BreachCheckType.password
        ? 'Save masked result to history (password is never saved)'
        : type == BreachCheckType.domain
            ? 'Save website check to history'
            : 'Save masked result to history (no raw email/phone saved)';
    return InkWell(
      onTap: _isChecking
          ? null
          : () => setState(() => _saveToHistory = !_saveToHistory),
      borderRadius: BorderRadius.circular(10),
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 4),
        child: Row(
          children: [
            Checkbox(
              value: _saveToHistory,
              activeColor: CyberPalette.accent,
              checkColor: const Color(0xFF002A22),
              visualDensity: VisualDensity.compact,
              onChanged: _isChecking
                  ? null
                  : (v) => setState(() => _saveToHistory = v ?? true),
            ),
            Expanded(
              child: Text(
                label,
                style: const TextStyle(
                  color: CyberPalette.textSecondary,
                  fontSize: 12,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildCacheBanner() {
    return Container(
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: CyberPalette.surfaceAlt,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: CyberPalette.outline),
      ),
      child: Row(
        children: [
          const Icon(Icons.history_rounded, color: CyberPalette.accent, size: 18),
          const SizedBox(width: 8),
          const Expanded(
            child: Text(
              'Showing a recent cached result (up to 8h)',
              style: TextStyle(color: CyberPalette.accentSoft, fontSize: 12),
            ),
          ),
          TextButton.icon(
            onPressed: _isChecking ? null : () => _checkData(bypassCache: true),
            icon: const Icon(Icons.refresh_rounded, size: 16),
            label: const Text('Re-check', style: TextStyle(fontSize: 12)),
          ),
        ],
      ),
    );
  }

  Widget _buildResultCard(Map<String, dynamic> result) {
    final queryType = result['query_type']?.toString() ?? 'Data';
    final found = result['found'] is int
        ? result['found'] as int
        : int.tryParse(result['found']?.toString() ?? '') ?? 0;
    final stealerDetected = result['stealer_detected'] == true;
    final breached = found > 0 || stealerDetected;
    final color = stealerDetected || breached
        ? CyberPalette.danger
        : CyberPalette.success;
    final occurrenceCount = result['occurrence_count'] is int
        ? result['occurrence_count'] as int
        : int.tryParse(result['occurrence_count']?.toString() ?? '') ?? 0;
    final fields = result['fields'] is List
        ? List<String>.from((result['fields'] as List).map((e) => e.toString()))
        : <String>[];
    final sources = result['sources'] is List
        ? (result['sources'] as List)
            .whereType<Map>()
            .map((e) => Map<String, dynamic>.from(e))
            .toList()
        : <Map<String, dynamic>>[];
    final providerStatus = result['provider_status'] is List
        ? (result['provider_status'] as List)
            .whereType<Map>()
            .map((e) => Map<String, String>.from(
                  e.map((k, v) => MapEntry(k.toString(), v.toString())),
                ))
            .toList()
        : <Map<String, String>>[];
    final domainBreaches = result['domain_breaches'] is List
        ? (result['domain_breaches'] as List)
            .whereType<Map>()
            .map((e) => Map<String, dynamic>.from(e))
            .toList()
        : <Map<String, dynamic>>[];
    final hudsonRock = result['hudson_rock'] is Map
        ? Map<String, dynamic>.from(result['hudson_rock'] as Map)
        : null;
    final passwordStrength = result['password_strength'] is Map
        ? Map<String, dynamic>.from(result['password_strength'] as Map)
        : null;
    final exposureTier = result['exposure_tier']?.toString();

    final String headline;
    final String subtitle;
    if (queryType == 'Website') {
      headline = breached ? 'PUBLIC BREACHES FOUND' : 'NO PUBLIC BREACH FOUND';
      subtitle = breached
          ? '$found verified public breach${found == 1 ? '' : 'es'} for ${result['query_display']}'
          : 'No verified public breach listed for ${result['query_display']}';
    } else if (stealerDetected) {
      headline = 'STEALER LOG DETECTED';
      subtitle =
          '${DataBreachHelpers.formatCount(found)} record${found == 1 ? '' : 's'} across ${sources.length} listed source${sources.length == 1 ? '' : 's'}';
    } else if (breached) {
      headline = 'BREACHED';
      subtitle = queryType == 'Password'
          ? 'Seen ${DataBreachHelpers.formatCount(occurrenceCount)} time${occurrenceCount == 1 ? '' : 's'} in known breach data'
          : (found > sources.length && sources.isNotEmpty
              ? '${DataBreachHelpers.formatCount(found)} matching records across ${sources.length} listed sources'
              : '${DataBreachHelpers.formatCount(found)} matching breach record${found == 1 ? '' : 's'} found');
    } else {
      headline = 'NOT FOUND IN BREACH DATA';
      subtitle = queryType == 'Password'
          ? 'No matching password hash was found in HIBP'
          : 'No matching records returned by the checked sources';
    }

    final checklist = DataBreachHelpers.buildActionChecklist(
      queryType: queryType,
      breached: breached,
      stealerDetected: stealerDetected,
      rawFields: fields,
    );

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: color.withOpacity(0.10),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: color, width: 1.5),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                breached ? Icons.warning_amber_rounded : Icons.check_circle_rounded,
                color: color,
                size: 36,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      headline,
                      style: TextStyle(
                        color: color,
                        fontSize: 17,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    const SizedBox(height: 3),
                    Text(
                      subtitle,
                      style: const TextStyle(
                        color: CyberPalette.textPrimary,
                        fontSize: 13,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          if (providerStatus.isNotEmpty) ...[
            const SizedBox(height: 14),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: providerStatus.map((p) {
                final state = p['state'] ?? 'ok';
                final chipColor = state == 'alert'
                    ? CyberPalette.danger
                    : state == 'warn'
                        ? CyberPalette.amber
                        : CyberPalette.accent;
                return Container(
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                  decoration: BoxDecoration(
                    color: CyberPalette.surface,
                    borderRadius: BorderRadius.circular(20),
                    border: Border.all(color: chipColor.withOpacity(0.55)),
                  ),
                  child: Text(
                    '${p['name']}: ${p['status']}',
                    style: TextStyle(color: chipColor, fontSize: 11, fontWeight: FontWeight.w600),
                  ),
                );
              }).toList(),
            ),
          ],
          if (stealerDetected) ...[
            const SizedBox(height: 14),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: CyberPalette.danger.withOpacity(0.18),
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: CyberPalette.danger),
              ),
              child: const Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(Icons.bug_report_rounded, color: CyberPalette.danger, size: 22),
                  SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'High Urgency: Infostealer Malware Logs',
                          style: TextStyle(
                            color: CyberPalette.danger,
                            fontSize: 13,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        SizedBox(height: 4),
                        Text(
                          'Unlike an old website leak, stealer logs usually come from malware stealing live cookies and saved passwords directly from a device.',
                          style: TextStyle(
                            color: CyberPalette.textPrimary,
                            fontSize: 12,
                            height: 1.35,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ],
          if (queryType == 'Password' && passwordStrength != null) ...[
            const SizedBox(height: 14),
            _buildPasswordInsightCard(
              strength: passwordStrength,
              exposureTier: exposureTier,
              breached: breached,
            ),
          ],
          if (fields.isNotEmpty && queryType != 'Password') ...[
            const SizedBox(height: 16),
            _buildGroupedFieldsSection(fields),
          ],
          if (queryType == 'Website' && hudsonRock != null) ...[
            const SizedBox(height: 16),
            _buildHudsonRockDomainCard(hudsonRock),
          ],
          if (queryType == 'Website' && domainBreaches.isNotEmpty) ...[
            const SizedBox(height: 16),
            _buildDomainBreachesList(domainBreaches),
          ],
          if (queryType != 'Website' && hudsonRock != null && (hudsonRock['stealers_count'] as int? ?? 0) > 0) ...[
            const SizedBox(height: 16),
            _buildHudsonRockEmailCard(hudsonRock),
          ],
          if (queryType != 'Website' && sources.isNotEmpty) ...[
            const SizedBox(height: 16),
            _buildSourcesSection(sources),
          ],
          const SizedBox(height: 16),
          _buildChecklistSection(checklist),
          const SizedBox(height: 14),
          Row(
            children: [
              Expanded(
                child: Text(
                  'Sources: ${result['provider'] ?? 'Unknown'}',
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 11,
                  ),
                ),
              ),
              OutlinedButton.icon(
                onPressed: () => _copySummary(result),
                icon: const Icon(Icons.copy_rounded, size: 16),
                label: const Text('Copy summary', style: TextStyle(fontSize: 12)),
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(0, 38),
                  padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildPasswordInsightCard({
    required Map<String, dynamic> strength,
    required String? exposureTier,
    required bool breached,
  }) {
    final label = strength['label']?.toString() ?? 'Unknown';
    final entropy = strength['entropy_bits']?.toString() ?? '0';
    final tips = strength['tips'] is List
        ? List<String>.from((strength['tips'] as List).map((e) => e.toString()))
        : <String>[];
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(12),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            'On-device strength: $label (~$entropy bits)',
            style: const TextStyle(
              color: CyberPalette.textPrimary,
              fontSize: 13,
              fontWeight: FontWeight.w700,
            ),
          ),
          if (breached && exposureTier != null) ...[
            const SizedBox(height: 4),
            Text(
              exposureTier,
              style: const TextStyle(color: CyberPalette.danger, fontSize: 12),
            ),
          ],
          if (tips.isNotEmpty) ...[
            const SizedBox(height: 8),
            ...tips.map(
              (t) => Padding(
                padding: const EdgeInsets.only(bottom: 3),
                child: Text(
                  '• $t',
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 12,
                  ),
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildGroupedFieldsSection(List<String> rawFields) {
    final grouped = DataBreachHelpers.groupExposedFields(rawFields);
    final sections = [
      (BreachRiskLevel.critical, 'Critical', CyberPalette.danger),
      (BreachRiskLevel.medium, 'Medium', CyberPalette.amber),
      (BreachRiskLevel.low, 'Other', CyberPalette.textSecondary),
    ].where((entry) => grouped[entry.$1]!.isNotEmpty).toList();

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(
          'Exposed data categories',
          style: TextStyle(
            color: CyberPalette.textPrimary,
            fontSize: 14,
            fontWeight: FontWeight.w700,
          ),
        ),
        const SizedBox(height: 8),
        ...sections.map((section) {
          final items = grouped[section.$1]!;
          return Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  section.$2,
                  style: TextStyle(
                    color: section.$3,
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                const SizedBox(height: 4),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: items
                      .map(
                        (field) => Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 10,
                            vertical: 5,
                          ),
                          decoration: BoxDecoration(
                            color: section.$3.withOpacity(0.12),
                            borderRadius: BorderRadius.circular(14),
                            border: Border.all(color: section.$3.withOpacity(0.45)),
                          ),
                          child: Text(
                            field,
                            style: TextStyle(color: section.$3, fontSize: 11, fontWeight: FontWeight.w600),
                          ),
                        ),
                      )
                      .toList(),
                ),
              ],
            ),
          );
        }),
      ],
    );
  }

  Widget _buildHudsonRockDomainCard(Map<String, dynamic> hr) {
    final users = hr['users'] as int? ?? 0;
    final employees = hr['employees'] as int? ?? 0;
    final lastUser = hr['last_user_compromised']?.toString() ?? 'Unknown date';
    final families = hr['stealer_families'] is List
        ? (hr['stealer_families'] as List).whereType<Map>().toList()
        : <Map>[];
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: CyberPalette.outline),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'Infostealer Exposure (Hudson Rock)',
            style: TextStyle(
              color: CyberPalette.textPrimary,
              fontSize: 14,
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 8),
          Text(
            'Infected users: ${DataBreachHelpers.formatCount(users)}  ·  Employees: ${DataBreachHelpers.formatCount(employees)}',
            style: const TextStyle(color: CyberPalette.textSecondary, fontSize: 12),
          ),
          const SizedBox(height: 4),
          Text(
            'Latest user compromise: $lastUser',
            style: const TextStyle(color: CyberPalette.textSecondary, fontSize: 12),
          ),
          if (families.isNotEmpty) ...[
            const SizedBox(height: 8),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: families
                  .map(
                    (f) => Container(
                      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                      decoration: BoxDecoration(
                        color: CyberPalette.surfaceAlt,
                        borderRadius: BorderRadius.circular(10),
                      ),
                      child: Text(
                        '${f['name']}: ${DataBreachHelpers.formatCount(f['count'] as int? ?? 0)}',
                        style: const TextStyle(color: CyberPalette.textPrimary, fontSize: 11),
                      ),
                    ),
                  )
                  .toList(),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildHudsonRockEmailCard(Map<String, dynamic> hr) {
    final incidents = hr['incidents'] is List
        ? (hr['incidents'] as List).whereType<Map>().toList()
        : <Map>[];
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: CyberPalette.danger.withOpacity(0.55)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'Hudson Rock Infostealer Findings',
            style: TextStyle(
              color: CyberPalette.danger,
              fontSize: 13,
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 6),
          ...incidents.map((inc) {
            final date = DataBreachHelpers.formatBreachDate(inc['date_compromised']);
            final os = inc['operating_system']?.toString() ?? 'Unknown OS';
            return Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: Text(
                '• $date — $os',
                style: const TextStyle(color: CyberPalette.textPrimary, fontSize: 12),
              ),
            );
          }),
        ],
      ),
    );
  }

  Widget _buildDomainBreachesList(List<Map<String, dynamic>> breaches) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          'Verified public breaches (${breaches.length})',
          style: const TextStyle(
            color: CyberPalette.textPrimary,
            fontSize: 14,
            fontWeight: FontWeight.w700,
          ),
        ),
        const SizedBox(height: 8),
        ...breaches.map((b) {
          final title = b['title']?.toString() ?? 'Breach';
          final date = DataBreachHelpers.formatBreachDate(b['breach_date']);
          final count = b['pwn_count'] as int? ?? 0;
          final desc = b['description']?.toString() ?? '';
          final isStealer = b['is_stealer'] == true;
          return Container(
            margin: const EdgeInsets.only(bottom: 10),
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: CyberPalette.surface,
              borderRadius: BorderRadius.circular(12),
              border: Border.all(
                color: isStealer ? CyberPalette.danger : CyberPalette.outline,
              ),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        title,
                        style: const TextStyle(
                          color: CyberPalette.textPrimary,
                          fontSize: 14,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    Text(
                      date,
                      style: const TextStyle(
                        color: CyberPalette.textSecondary,
                        fontSize: 11,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  '${DataBreachHelpers.formatCount(count)} exposed accounts${isStealer ? ' · Stealer Log' : ''}',
                  style: TextStyle(
                    color: isStealer ? CyberPalette.danger : CyberPalette.accentSoft,
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                if (desc.isNotEmpty) ...[
                  const SizedBox(height: 6),
                  Text(
                    desc,
                    style: const TextStyle(
                      color: CyberPalette.textSecondary,
                      fontSize: 12,
                      height: 1.38,
                    ),
                  ),
                ],
              ],
            ),
          );
        }),
      ],
    );
  }

  Widget _buildSourcesSection(List<Map<String, dynamic>> sources) {
    final sorted = DataBreachHelpers.sortBreachSources(sources);
    final filtered = _sourceQuery.isEmpty
        ? sorted
        : sorted
            .where(
              (s) =>
                  s['name'].toString().toLowerCase().contains(_sourceQuery) ||
                  s['date'].toString().toLowerCase().contains(_sourceQuery),
            )
            .toList();
    final showAll = _showAllSources || _sourceQuery.isNotEmpty;
    final visible = showAll
        ? filtered
        : filtered.take(_initialSourcesLimit).toList();
    final remaining = filtered.length - visible.length;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          'Breach sources (${sources.length})',
          style: const TextStyle(
            color: CyberPalette.textPrimary,
            fontSize: 14,
            fontWeight: FontWeight.w700,
          ),
        ),
        if (sources.length > _initialSourcesLimit) ...[
          const SizedBox(height: 8),
          TextField(
            controller: _sourceSearchController,
            style: const TextStyle(color: CyberPalette.textPrimary, fontSize: 13),
            decoration: InputDecoration(
              hintText: 'Filter sources by name or year...',
              isDense: true,
              prefixIcon: const Icon(Icons.filter_list_rounded, size: 18),
              suffixIcon: _sourceQuery.isNotEmpty
                  ? IconButton(
                      icon: const Icon(Icons.close_rounded, size: 18),
                      onPressed: () => _sourceSearchController.clear(),
                    )
                  : null,
            ),
          ),
        ],
        const SizedBox(height: 8),
        if (visible.isEmpty)
          const Text(
            'No sources match your filter.',
            style: TextStyle(color: CyberPalette.textSecondary, fontSize: 12),
          )
        else
          ...visible.map((source) {
            final name = DataBreachHelpers.formatBreachName(source['name']);
            final date = DataBreachHelpers.formatBreachDate(source['date']);
            final origin = source['origin']?.toString();
            final isStealer = source['is_stealer'] == true ||
                DataBreachHelpers.isStealerLogSource(name);
            return Container(
              margin: const EdgeInsets.only(bottom: 7),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              decoration: BoxDecoration(
                color: CyberPalette.surface,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(
                  color: isStealer
                      ? CyberPalette.danger.withOpacity(0.75)
                      : Colors.transparent,
                ),
              ),
              child: Row(
                children: [
                  Icon(
                    isStealer ? Icons.bug_report_rounded : Icons.storage_rounded,
                    color: isStealer
                        ? CyberPalette.danger
                        : CyberPalette.textSecondary,
                    size: 18,
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          name,
                          style: TextStyle(
                            color: isStealer
                                ? CyberPalette.danger
                                : CyberPalette.textPrimary,
                            fontSize: 13,
                            fontWeight: isStealer ? FontWeight.w700 : FontWeight.w500,
                          ),
                        ),
                        if (origin != null && origin.isNotEmpty)
                          Text(
                            isStealer ? 'Infostealer log · $origin' : origin,
                            style: const TextStyle(
                              color: CyberPalette.textSecondary,
                              fontSize: 10,
                            ),
                          ),
                      ],
                    ),
                  ),
                  Text(
                    date,
                    style: const TextStyle(
                      color: CyberPalette.textSecondary,
                      fontSize: 11,
                    ),
                  ),
                ],
              ),
            );
          }),
        if (filtered.length > _initialSourcesLimit && _sourceQuery.isEmpty)
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton.icon(
              onPressed: () => setState(() => _showAllSources = !_showAllSources),
              icon: Icon(
                _showAllSources
                    ? Icons.expand_less_rounded
                    : Icons.expand_more_rounded,
                size: 18,
              ),
              label: Text(
                _showAllSources
                    ? 'Show fewer'
                    : 'Show all ${filtered.length} sources ($remaining more)',
                style: const TextStyle(fontSize: 12),
              ),
            ),
          ),
      ],
    );
  }

  Widget _buildChecklistSection(List<String> steps) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(12),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'What you should do now',
            style: TextStyle(
              color: CyberPalette.textPrimary,
              fontSize: 13,
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 8),
          ...steps.map(
            (step) => Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    '• ',
                    style: TextStyle(
                      color: CyberPalette.accent,
                      fontSize: 13,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  Expanded(
                    child: Text(
                      step,
                      style: const TextStyle(
                        color: CyberPalette.textSecondary,
                        fontSize: 12,
                        height: 1.4,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}
