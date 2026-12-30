part of cybersecurity_toolkit;

enum BreachCheckType { email, password, username }

class DataBreachPage extends StatefulWidget {
  const DataBreachPage({super.key});

  @override
  State<DataBreachPage> createState() => _DataBreachPageState();
}

class _DataBreachPageState extends State<DataBreachPage> {
  final TextEditingController _queryController = TextEditingController();
  BreachCheckType? _selectedType;
  bool _isChecking = false;
  bool _isPasswordVisible = false;
  bool _usedCache = false;
  Map<String, dynamic>? _result;
  static DateTime? _lastLeakCheckRequestAt;

  @override
  void dispose() {
    _queryController.clear();
    _queryController.dispose();
    super.dispose();
  }

  String _typeTitle(BreachCheckType type) {
    switch (type) {
      case BreachCheckType.email:
        return 'Email';
      case BreachCheckType.password:
        return 'Password';
      case BreachCheckType.username:
        return 'Username';
    }
  }

  IconData _typeIcon(BreachCheckType type) {
    switch (type) {
      case BreachCheckType.email:
        return Icons.email_outlined;
      case BreachCheckType.password:
        return Icons.password;
      case BreachCheckType.username:
        return Icons.person_search_outlined;
    }
  }

  String _inputHint(BreachCheckType type) {
    switch (type) {
      case BreachCheckType.email:
        return 'name@example.com';
      case BreachCheckType.password:
        return 'Enter password privately';
      case BreachCheckType.username:
        return 'Enter username';
    }
  }

  TextInputType _keyboardType(BreachCheckType type) {
    return type == BreachCheckType.email
        ? TextInputType.emailAddress
        : TextInputType.text;
  }

  void _selectType(BreachCheckType type) {
    FocusScope.of(context).unfocus();
    _queryController.clear();
    setState(() {
      _selectedType = type;
      _result = null;
      _usedCache = false;
      _isPasswordVisible = false;
    });
  }

  String? _validateInput(String value, BreachCheckType type) {
    if (value.isEmpty) {
      return 'Please enter a ${_typeTitle(type).toLowerCase()}.';
    }

    switch (type) {
      case BreachCheckType.email:
        final emailPattern = RegExp(r'^[^@\s]+@[^@\s]+\.[^@\s]+$');
        if (!emailPattern.hasMatch(value) || value.length > 254) {
          return 'Please enter a valid email address.';
        }
        break;
      case BreachCheckType.username:
        if (value.length < 3) {
          return 'Username must contain at least 3 characters.';
        }
        if (value.length > 100) {
          return 'Username is too long.';
        }
        break;
      case BreachCheckType.password:
        if (value.length > 1024) {
          return 'Password is too long to check.';
        }
        break;
    }
    return null;
  }

  Future<void> _checkData() async {
    final type = _selectedType;
    if (type == null) {
      _showMessage('Choose Email, Password or Username first.', Colors.orange);
      return;
    }

    final rawQuery = _queryController.text;
    final query = type == BreachCheckType.password ? rawQuery : rawQuery.trim();
    final validationError = _validateInput(query, type);
    if (validationError != null) {
      _showMessage(validationError, Colors.orange);
      return;
    }

    FocusScope.of(context).unfocus();
    // Remove any previous API error before starting a new lookup.
    ScaffoldMessenger.of(context).hideCurrentSnackBar();
    setState(() {
      _isChecking = true;
      _result = null;
      _usedCache = false;
    });

    try {
      if (type == BreachCheckType.password) {
        await _checkPassword(query);
      } else {
        await _checkLeakCheck(query, type);
      }
    } on SocketException {
      _showMessage(
          'No internet connection. Please check your network.', Colors.red);
    } on TimeoutException {
      _showMessage(
          'The breach service timed out. Please try again.', Colors.orange);
    } on FormatException catch (e) {
      _showMessage(e.message, Colors.red);
    } catch (e) {
      _showMessage(
          'Could not complete the breach check: ${e.toString()}', Colors.red);
    } finally {
      if (mounted) {
        setState(() => _isChecking = false);
      }
    }
  }

  Future<void> _respectLeakCheckRateLimit() async {
    final last = _lastLeakCheckRequestAt;
    if (last != null) {
      final elapsed = DateTime.now().difference(last);
      const minimumGap = Duration(milliseconds: 1100);
      if (elapsed < minimumGap) {
        await Future.delayed(minimumGap - elapsed);
      }
    }
    _lastLeakCheckRequestAt = DateTime.now();
  }

  String _leakCheckResponseMessage(Map<String, dynamic> data) {
    // LeakCheck has used both "error" and "message" in public API replies.
    // Read all common fields so the app remains compatible with either format.
    for (final key in const ['error', 'message', 'detail', 'reason']) {
      final value = data[key];
      if (value != null && value.toString().trim().isNotEmpty) {
        return value.toString().trim();
      }
    }
    return '';
  }

  bool _isLeakCheckNoMatch(Map<String, dynamic> data) {
    // LeakCheck's public API may represent a clean lookup in either form:
    //   {"success": true, "found": 0, ...}
    // or the older form:
    //   {"success": false, "error": "Not found"}
    // Both mean that no matching breach record was returned, not that the
    // request itself failed.
    final foundRaw = data['found'];
    final parsedFound = foundRaw is num
        ? foundRaw.toInt()
        : int.tryParse(foundRaw?.toString().trim() ?? '');

    if (parsedFound == 0) return true;

    final message = _leakCheckResponseMessage(data)
        .toLowerCase()
        .replaceAll(RegExp(r'\s+'), ' ')
        .trim();

    if (message.isEmpty) return false;

    const noMatchMessages = <String>{
      'not found',
      'no entry found',
      'no entries found',
      'no record found',
      'no records found',
      'no result found',
      'no results found',
      'nothing found',
      '0 results',
      'zero results',
    };

    if (noMatchMessages.contains(message)) return true;

    return message.startsWith('not found') ||
        message.contains('no entries found') ||
        message.contains('no records found') ||
        message.contains('no results found') ||
        message.contains('nothing found');
  }

  Future<void> _checkLeakCheck(String query, BreachCheckType type) async {
    final historyType =
        type == BreachCheckType.email ? 'Breach Email' : 'Breach Username';

    final cached =
        await HistoryManager.getCachedDataBreachResult(query, historyType);
    if (cached != null) {
      if (!mounted) return;
      setState(() {
        _result = Map<String, dynamic>.from(cached.fullData ?? {});
        _usedCache = true;
      });
      return;
    }

    await _respectLeakCheckRateLimit();
    final uri = Uri.https('leakcheck.io', '/api/public', {'check': query});
    final response = await http.get(
      uri,
      headers: const {
        'Accept': 'application/json',
        'User-Agent': 'CybersecurityToolkit-Mobile/2.0',
      },
    ).timeout(const Duration(seconds: 30));

    Map<String, dynamic>? data;
    if (response.body.trim().isNotEmpty) {
      try {
        final decoded = json.decode(response.body);
        if (decoded is Map) {
          data = Map<String, dynamic>.from(decoded);
        }
      } on FormatException {
        // A readable status-specific error is shown below when JSON parsing
        // is impossible, rather than exposing a raw decoder exception.
      }
    }

    if (response.statusCode == 429) {
      throw const FormatException(
          'LeakCheck rate limit reached. Please wait a moment and try again.');
    }

    // A "Not found" reply is a successful clean result. LeakCheck has
    // historically returned it as success:false, so handle it before the
    // general HTTP/API error checks.
    final noMatch = data != null && _isLeakCheckNoMatch(data);

    if (!noMatch && (response.statusCode < 200 || response.statusCode >= 300)) {
      final apiMessage = data == null ? '' : _leakCheckResponseMessage(data);
      throw FormatException(apiMessage.isNotEmpty
          ? 'LeakCheck: $apiMessage'
          : 'LeakCheck returned error ${response.statusCode}.');
    }

    if (data == null) {
      throw const FormatException('LeakCheck returned an unexpected response.');
    }

    if (data['success'] == false && !noMatch) {
      final apiMessage = _leakCheckResponseMessage(data);
      throw FormatException(apiMessage.isNotEmpty
          ? 'LeakCheck: $apiMessage'
          : 'LeakCheck could not process the query.');
    }

    final foundRaw = data['found'];
    final found = noMatch
        ? 0
        : foundRaw is num
            ? foundRaw.toInt()
            : int.tryParse(foundRaw?.toString() ?? '') ?? 0;

    final fields = (data['fields'] is List)
        ? List<String>.from(
            (data['fields'] as List).map((value) => value.toString()))
        : <String>[];
    final sources = (data['sources'] is List)
        ? (data['sources'] as List)
            .whereType<Map>()
            .map((source) => <String, dynamic>{
                  'name': source['name']?.toString() ?? 'Unknown source',
                  'date': source['date']?.toString() ?? 'Unknown date',
                })
            .toList()
        : <Map<String, dynamic>>[];

    final result = <String, dynamic>{
      'feature': 'data_breach',
      'provider': 'LeakCheck',
      'query_type': _typeTitle(type),
      'query_display': query,
      'found': found,
      'fields': fields,
      'sources': sources,
      'privacy_note':
          'This identifier was sent to LeakCheck for the requested lookup.',
    };

    final isBreached = found > 0;
    await HistoryManager.saveHistoryItem(
      HistoryItem(
        id: DateTime.now().microsecondsSinceEpoch.toString(),
        type: historyType,
        name: query,
        verdict: isBreached ? 'Breached' : 'Not Breached',
        detectionStats: isBreached
            ? '$found matching breach record${found == 1 ? '' : 's'} found'
            : 'No matching breach records found',
        timestamp: DateTime.now(),
        cacheUntil: DateTime.now().add(const Duration(hours: 8)),
        fullData: result,
      ),
    );

    if (!mounted) return;
    ScaffoldMessenger.of(context).hideCurrentSnackBar();
    setState(() => _result = result);
  }

  Future<void> _checkPassword(String password) async {
    // HIBP k-anonymity: hash locally and send only the first five SHA-1 chars.
    final fullHash =
        sha1.convert(utf8.encode(password)).toString().toUpperCase();
    final prefix = fullHash.substring(0, 5);
    final suffix = fullHash.substring(5);

    final response = await http.get(
      Uri.parse('https://api.pwnedpasswords.com/range/$prefix'),
      headers: const {
        'Add-Padding': 'true',
        'User-Agent': 'CybersecurityToolkit-Mobile/2.0',
      },
    ).timeout(const Duration(seconds: 30));

    if (response.statusCode != 200) {
      throw FormatException(
          'Have I Been Pwned returned error ${response.statusCode}.');
    }

    int occurrenceCount = 0;
    for (final line in const LineSplitter().convert(response.body)) {
      final separator = line.indexOf(':');
      if (separator <= 0) continue;
      final returnedSuffix = line.substring(0, separator).trim().toUpperCase();
      if (returnedSuffix == suffix) {
        occurrenceCount =
            int.tryParse(line.substring(separator + 1).trim()) ?? 0;
        break;
      }
    }

    final result = <String, dynamic>{
      'feature': 'data_breach',
      'provider': 'Have I Been Pwned',
      'query_type': 'Password',
      'query_display': 'Password (not stored)',
      'found': occurrenceCount > 0 ? 1 : 0,
      'occurrence_count': occurrenceCount,
      'fields': <String>['password'],
      'sources': <Map<String, dynamic>>[],
      'k_anonymity': true,
      'privacy_note':
          'The password stayed on this device. Only the first five characters of its SHA-1 hash were sent.',
    };

    final isBreached = occurrenceCount > 0;
    await HistoryManager.saveHistoryItem(
      HistoryItem(
        id: DateTime.now().microsecondsSinceEpoch.toString(),
        type: 'Breach Password',
        name: 'Password (not stored)',
        verdict: isBreached ? 'Breached' : 'Not Breached',
        detectionStats: isBreached
            ? 'Seen $occurrenceCount time${occurrenceCount == 1 ? '' : 's'} in breach data'
            : 'Password not found in the HIBP corpus',
        timestamp: DateTime.now(),
        // No useful password cache is retained on purpose.
        cacheUntil: DateTime.now(),
        fullData: result,
      ),
    );

    _queryController.clear();
    if (!mounted) return;
    setState(() => _result = result);
  }

  void _showMessage(String message, Color color) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(message),
        backgroundColor: color,
        duration: const Duration(seconds: 5),
      ),
    );
  }

  Color _resultColor(bool breached) => breached ? Colors.red : Colors.green;

  @override
  Widget build(BuildContext context) {
    final selectedType = _selectedType;
    final result = _result;
    final found = result?['found'] is int
        ? result!['found'] as int
        : int.tryParse(result?['found']?.toString() ?? '') ?? 0;
    final breached = found > 0;

    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(
        backgroundColor: CyberPalette.surface,
        title: const Text('Data Breach', style: TextStyle(color: Colors.white)),
        leading: IconButton(
          icon: const Icon(Icons.arrow_back, color: Colors.white),
          onPressed: () => Navigator.pop(context),
        ),
      ),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(20),
                decoration: BoxDecoration(
                  color: CyberPalette.surfaceRaised,
                  borderRadius: BorderRadius.circular(14),
                  border: Border.all(color: CyberPalette.outline, width: 2),
                ),
                child: const Column(
                  children: [
                    Icon(Icons.manage_search, color: Colors.white, size: 48),
                    SizedBox(height: 12),
                    Text(
                      'Check whether your data was exposed',
                      style: TextStyle(
                        color: Colors.white,
                        fontSize: 18,
                        fontWeight: FontWeight.w600,
                      ),
                      textAlign: TextAlign.center,
                    ),
                    SizedBox(height: 8),
                    Text(
                      'Choose what you want to check, then enter the required information below.',
                      style: TextStyle(color: Colors.white, fontSize: 14),
                      textAlign: TextAlign.center,
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 28),
              const Text(
                'What do you want to check?',
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 17,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 12),
              LayoutBuilder(
                builder: (context, constraints) {
                  final itemWidth = (constraints.maxWidth - 20) / 3;
                  return Wrap(
                    spacing: 10,
                    runSpacing: 10,
                    children: BreachCheckType.values.map((type) {
                      final selected = selectedType == type;
                      return SizedBox(
                        width: itemWidth,
                        child: InkWell(
                          onTap: _isChecking ? null : () => _selectType(type),
                          borderRadius: BorderRadius.circular(14),
                          child: Container(
                            padding: const EdgeInsets.symmetric(
                                horizontal: 8, vertical: 16),
                            decoration: BoxDecoration(
                              color: selected
                                  ? CyberPalette.accent
                                  : CyberPalette.surface,
                              borderRadius: BorderRadius.circular(14),
                              border: Border.all(
                                color: selected
                                    ? CyberPalette.accentSoft
                                    : Colors.white24,
                              ),
                            ),
                            child: Column(
                              children: [
                                Icon(_typeIcon(type),
                                    color: Colors.white, size: 27),
                                const SizedBox(height: 8),
                                FittedBox(
                                  fit: BoxFit.scaleDown,
                                  child: Text(
                                    _typeTitle(type),
                                    style: const TextStyle(
                                      color: Colors.white,
                                      fontSize: 13,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      );
                    }).toList(),
                  );
                },
              ),
              if (selectedType != null) ...[
                const SizedBox(height: 28),
                Text(
                  'Enter ${_typeTitle(selectedType)}',
                  style: const TextStyle(
                    color: Colors.white,
                    fontSize: 16,
                    fontWeight: FontWeight.w500,
                  ),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _queryController,
                  enabled: !_isChecking,
                  obscureText: selectedType == BreachCheckType.password &&
                      !_isPasswordVisible,
                  keyboardType: _keyboardType(selectedType),
                  autocorrect: false,
                  enableSuggestions: selectedType != BreachCheckType.password,
                  smartDashesType: SmartDashesType.disabled,
                  smartQuotesType: SmartQuotesType.disabled,
                  style: const TextStyle(color: Colors.white),
                  decoration: InputDecoration(
                    hintText: _inputHint(selectedType),
                    hintStyle: const TextStyle(color: Colors.white38),
                    filled: true,
                    fillColor: CyberPalette.surface,
                    prefixIcon:
                        Icon(_typeIcon(selectedType), color: Colors.white70),
                    suffixIcon: selectedType == BreachCheckType.password
                        ? IconButton(
                            icon: Icon(
                              _isPasswordVisible
                                  ? Icons.visibility
                                  : Icons.visibility_off,
                              color: Colors.white54,
                            ),
                            onPressed: () => setState(() {
                              _isPasswordVisible = !_isPasswordVisible;
                            }),
                          )
                        : null,
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(14),
                      borderSide: BorderSide.none,
                    ),
                  ),
                  onSubmitted: (_) {
                    if (!_isChecking) _checkData();
                  },
                ),
                const SizedBox(height: 12),
                Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: CyberPalette.surface,
                    borderRadius: BorderRadius.circular(14),
                  ),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Icon(Icons.privacy_tip_outlined,
                          color: CyberPalette.accent, size: 20),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          selectedType == BreachCheckType.password
                              ? 'Your password is hashed locally. The password and its complete hash are never sent or saved.'
                              : 'Your ${_typeTitle(selectedType).toLowerCase()} is sent to LeakCheck for this lookup and the result is saved locally in app history.',
                          style: const TextStyle(
                            color: Colors.white70,
                            fontSize: 12,
                            height: 1.4,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 20),
                SizedBox(
                  width: double.infinity,
                  height: 54,
                  child: ElevatedButton.icon(
                    onPressed: _isChecking ? null : _checkData,
                    icon: _isChecking
                        ? const SizedBox(
                            width: 20,
                            height: 20,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: Colors.white,
                            ),
                          )
                        : const Icon(Icons.search, color: Colors.white),
                    label: Text(
                      _isChecking ? 'Checking...' : 'Check for Breaches',
                      style: const TextStyle(
                        color: Colors.white,
                        fontSize: 16,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    style: ElevatedButton.styleFrom(
                      backgroundColor: CyberPalette.accent,
                      disabledBackgroundColor: CyberPalette.surfaceAlt,
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(14),
                      ),
                    ),
                  ),
                ),
              ],
              if (result != null) ...[
                const SizedBox(height: 28),
                if (_usedCache)
                  const Padding(
                    padding: EdgeInsets.only(bottom: 10),
                    child: Row(
                      children: [
                        Icon(Icons.history,
                            color: CyberPalette.accent, size: 16),
                        SizedBox(width: 6),
                        Text('Showing a recent cached result',
                            style: TextStyle(
                                color: CyberPalette.accentSoft, fontSize: 12)),
                      ],
                    ),
                  ),
                _buildResultCard(result, breached),
              ],
              const SizedBox(height: 24),
              Center(
                child: Text(
                  selectedType == BreachCheckType.password
                      ? 'Password data: Have I Been Pwned'
                      : 'Powered by LeakCheck',
                  style: const TextStyle(
                    color: Colors.white38,
                    fontSize: 11,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildResultCard(Map<String, dynamic> result, bool breached) {
    final color = _resultColor(breached);
    final queryType = result['query_type']?.toString() ?? 'Data';
    final provider = result['provider']?.toString() ?? 'Unknown';
    final occurrenceCount = result['occurrence_count'] is int
        ? result['occurrence_count'] as int
        : int.tryParse(result['occurrence_count']?.toString() ?? '') ?? 0;
    final found = result['found'] is int
        ? result['found'] as int
        : int.tryParse(result['found']?.toString() ?? '') ?? 0;
    final fields = result['fields'] is List
        ? List<String>.from(
            (result['fields'] as List).map((value) => value.toString()))
        : <String>[];
    final sources = result['sources'] is List
        ? (result['sources'] as List).whereType<Map>().toList()
        : <Map>[];

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: color.withOpacity(0.12),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: color, width: 1.5),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                breached ? Icons.warning_amber_rounded : Icons.check_circle,
                color: color,
                size: 38,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      breached ? 'BREACHED' : 'NOT FOUND IN BREACH DATA',
                      style: TextStyle(
                        color: color,
                        fontSize: 18,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      queryType == 'Password'
                          ? (breached
                              ? 'Seen $occurrenceCount time${occurrenceCount == 1 ? '' : 's'} in known breach data'
                              : 'No matching password hash was found')
                          : (breached
                              ? '$found matching breach record${found == 1 ? '' : 's'} found'
                              : 'No matching breach records were returned'),
                      style: const TextStyle(color: Colors.white, fontSize: 13),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          Text(
            breached
                ? 'Change affected passwords immediately, use a unique password for every account, and enable two-factor authentication.'
                : 'This is a good sign, but it does not prove the data is completely safe or absent from every breach database.',
            style: const TextStyle(
              color: Colors.white70,
              fontSize: 13,
              height: 1.45,
            ),
          ),
          if (fields.isNotEmpty && queryType != 'Password') ...[
            const SizedBox(height: 18),
            const Text(
              'Exposed data categories',
              style: TextStyle(
                color: Colors.white,
                fontSize: 14,
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: fields
                  .map((field) => Container(
                        padding: const EdgeInsets.symmetric(
                            horizontal: 10, vertical: 6),
                        decoration: BoxDecoration(
                          color: Colors.white.withOpacity(0.08),
                          borderRadius: BorderRadius.circular(16),
                          border: Border.all(color: Colors.white24),
                        ),
                        child: Text(
                          field.replaceAll('_', ' '),
                          style: const TextStyle(
                              color: Colors.white70, fontSize: 11),
                        ),
                      ))
                  .toList(),
            ),
          ],
          if (sources.isNotEmpty) ...[
            const SizedBox(height: 20),
            Text(
              'Breach sources (${sources.length})',
              style: const TextStyle(
                color: Colors.white,
                fontSize: 14,
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 10),
            ...sources.map((source) {
              final name = source['name']?.toString() ?? 'Unknown source';
              final date = source['date']?.toString() ?? 'Unknown date';
              return Container(
                margin: const EdgeInsets.only(bottom: 8),
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: CyberPalette.surface,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: Row(
                  children: [
                    const Icon(Icons.storage, color: Colors.white54, size: 18),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(name,
                          style: const TextStyle(
                              color: Colors.white, fontSize: 13)),
                    ),
                    Text(date,
                        style: const TextStyle(
                            color: Colors.white54, fontSize: 11)),
                  ],
                ),
              );
            }),
          ],
          const SizedBox(height: 14),
          Text(
            'Source: $provider',
            style: const TextStyle(color: Colors.white38, fontSize: 11),
          ),
        ],
      ),
    );
  }
}
