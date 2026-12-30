part of cybersecurity_toolkit;

class ScanHistoryPage extends StatefulWidget {
  const ScanHistoryPage({super.key});

  @override
  State<ScanHistoryPage> createState() => _ScanHistoryPageState();
}

class _ScanHistoryPageState extends State<ScanHistoryPage> {
  List<HistoryItem> _historyItems = [];
  bool _isLoading = true;
  bool _isSelectionMode = false;
  Set<String> _selectedIds = {};

  @override
  void initState() {
    super.initState();
    _loadHistory();
  }

  Future<void> _loadHistory() async {
    final items = await HistoryManager.loadHistory();
    setState(() {
      _historyItems = items;
      _isLoading = false;
    });
  }

  void _toggleItemSelection(String id) {
    setState(() {
      if (_selectedIds.contains(id)) {
        _selectedIds.remove(id);
        // Exit selection mode if no items are selected
        if (_selectedIds.isEmpty) {
          _isSelectionMode = false;
        }
      } else {
        _selectedIds.add(id);
      }
    });
  }

  void _selectAll() {
    setState(() {
      _selectedIds = _historyItems.map((item) => item.id).toSet();
    });
  }

  void _deselectAll() {
    setState(() {
      _selectedIds.clear();
      _isSelectionMode = false;
    });
  }

  Future<void> _deleteSelected() async {
    if (_selectedIds.isEmpty) return;

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        backgroundColor: CyberPalette.surface,
        title: const Text(
          'Delete History',
          style: TextStyle(color: Colors.white),
        ),
        content: Text(
          'Are you sure you want to delete ${_selectedIds.length} item(s)?',
          style: const TextStyle(color: Colors.white70),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          ElevatedButton(
            onPressed: () => Navigator.pop(context, true),
            style: ElevatedButton.styleFrom(
              backgroundColor: Colors.red,
            ),
            child: const Text('Delete'),
          ),
        ],
      ),
    );

    if (confirmed == true) {
      await HistoryManager.deleteHistoryItems(_selectedIds.toList());
      setState(() {
        _historyItems.removeWhere((item) => _selectedIds.contains(item.id));
        _selectedIds.clear();
        _isSelectionMode = false;
      });

      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('History deleted successfully'),
            backgroundColor: Colors.green,
            duration: Duration(seconds: 2),
          ),
        );
      }
    }
  }

  Future<void> _deleteAll() async {
    if (_historyItems.isEmpty) return;

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        backgroundColor: CyberPalette.surface,
        title: const Text(
          'Delete All History',
          style: TextStyle(color: Colors.white),
        ),
        content: const Text(
          'Are you sure you want to delete all scan history? This action cannot be undone.',
          style: TextStyle(color: Colors.white70),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          ElevatedButton(
            onPressed: () => Navigator.pop(context, true),
            style: ElevatedButton.styleFrom(
              backgroundColor: Colors.red,
            ),
            child: const Text('Delete All'),
          ),
        ],
      ),
    );

    if (confirmed == true) {
      await HistoryManager.deleteAllHistory();
      setState(() {
        _historyItems.clear();
        _selectedIds.clear();
        _isSelectionMode = false;
      });

      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('All history deleted successfully'),
            backgroundColor: Colors.green,
            duration: Duration(seconds: 2),
          ),
        );
      }
    }
  }

  String _formatTimestamp(DateTime timestamp) {
    final now = DateTime.now();
    final difference = now.difference(timestamp);

    if (difference.inMinutes < 1) {
      return 'Just now';
    } else if (difference.inHours < 1) {
      return '${difference.inMinutes}m ago';
    } else if (difference.inDays < 1) {
      return '${difference.inHours}h ago';
    } else if (difference.inDays < 7) {
      return '${difference.inDays}d ago';
    } else {
      return DateFormat('MMM d, y').format(timestamp);
    }
  }

  Color _getVerdictColor(String verdict) {
    switch (verdict.toLowerCase()) {
      case 'safe':
      case 'not breached':
      case 'strong':
      case 'sent':
      case 'received':
      case 'verified':
        return Colors.green;
      case 'moderate':
        return Colors.orange;
      case 'weak':
        return Colors.deepOrange;
      case 'malicious':
      case 'breached':
      case 'critical':
        return Colors.red;
      case 'unknown':
        return Colors.grey;
      default:
        return Colors.orange;
    }
  }

  IconData _getVerdictIcon(String verdict) {
    switch (verdict.toLowerCase()) {
      case 'safe':
      case 'not breached':
      case 'strong':
      case 'verified':
        return Icons.check_circle;
      case 'sent':
        return Icons.upload_rounded;
      case 'received':
        return Icons.download_rounded;
      case 'moderate':
        return Icons.shield_outlined;
      case 'weak':
      case 'critical':
      case 'malicious':
      case 'breached':
        return Icons.warning;
      default:
        return Icons.help_outline;
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: CyberPalette.background,
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(24.0),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const SizedBox(height: 20),
              // Header with back button and title
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  Row(
                    children: [
                      Container(
                        decoration: BoxDecoration(
                          border: Border.all(
                            color: CyberPalette.accent,
                            width: 2,
                          ),
                          borderRadius: BorderRadius.circular(14),
                        ),
                        child: IconButton(
                          icon: const Icon(
                            Icons.arrow_back,
                            color: CyberPalette.accent,
                          ),
                          onPressed: () {
                            Navigator.pop(context);
                          },
                          padding: const EdgeInsets.all(8),
                          constraints: const BoxConstraints(),
                        ),
                      ),
                      const SizedBox(width: 12),
                      Text(
                        _isSelectionMode
                            ? '${_selectedIds.length} selected'
                            : 'Scan History',
                        style: const TextStyle(
                          color: Colors.white,
                          fontSize: 24,
                          fontWeight: FontWeight.w500,
                        ),
                      ),
                    ],
                  ),
                  Container(
                    decoration: BoxDecoration(
                      border: Border.all(
                        color: _isSelectionMode ? Colors.red : Colors.white,
                        width: 2,
                      ),
                      borderRadius: BorderRadius.circular(14),
                    ),
                    child: IconButton(
                      icon: Icon(
                        _isSelectionMode ? Icons.delete : Icons.delete_outline,
                        color: _isSelectionMode ? Colors.red : Colors.white,
                      ),
                      onPressed:
                          _isSelectionMode ? _deleteSelected : _deleteAll,
                      padding: const EdgeInsets.all(8),
                      constraints: const BoxConstraints(),
                    ),
                  ),
                ],
              ),

              // Selection mode actions
              if (_isSelectionMode) ...[
                const SizedBox(height: 16),
                Row(
                  children: [
                    TextButton.icon(
                      onPressed: _selectAll,
                      icon: const Icon(Icons.select_all,
                          color: CyberPalette.accent),
                      label: const Text(
                        'Select All',
                        style: TextStyle(color: CyberPalette.accent),
                      ),
                    ),
                    const SizedBox(width: 16),
                    TextButton.icon(
                      onPressed: _deselectAll,
                      icon: const Icon(Icons.clear, color: Colors.grey),
                      label: const Text(
                        'Cancel',
                        style: TextStyle(color: Colors.grey),
                      ),
                    ),
                  ],
                ),
              ],

              const SizedBox(height: 32),

              // History Items
              Expanded(
                child: _isLoading
                    ? const Center(
                        child: CircularProgressIndicator(
                          color: CyberPalette.accent,
                        ),
                      )
                    : _historyItems.isEmpty
                        ? Center(
                            child: Column(
                              mainAxisAlignment: MainAxisAlignment.center,
                              children: [
                                Icon(
                                  Icons.history,
                                  size: 64,
                                  color: Colors.white.withOpacity(0.3),
                                ),
                                const SizedBox(height: 16),
                                Text(
                                  'No scan history yet',
                                  style: TextStyle(
                                    color: Colors.white.withOpacity(0.5),
                                    fontSize: 18,
                                  ),
                                ),
                                const SizedBox(height: 8),
                                Text(
                                  'Your scans will appear here',
                                  style: TextStyle(
                                    color: Colors.white.withOpacity(0.3),
                                    fontSize: 14,
                                  ),
                                ),
                              ],
                            ),
                          )
                        : ListView.builder(
                            itemCount: _historyItems.length,
                            itemBuilder: (context, index) {
                              final item = _historyItems[index];
                              final isSelected = _selectedIds.contains(item.id);

                              return Padding(
                                padding: const EdgeInsets.only(bottom: 16),
                                child: GestureDetector(
                                  onTap: () {
                                    if (_isSelectionMode) {
                                      _toggleItemSelection(item.id);
                                    } else {
                                      // Navigate to detail page
                                      Navigator.push(
                                        context,
                                        MaterialPageRoute(
                                          builder: (context) =>
                                              HistoryDetailPage(
                                            item: item,
                                          ),
                                        ),
                                      );
                                    }
                                  },
                                  onLongPress: () {
                                    if (!_isSelectionMode) {
                                      setState(() {
                                        _isSelectionMode = true;
                                        _selectedIds.add(item.id);
                                      });
                                    }
                                  },
                                  child: Container(
                                    padding: const EdgeInsets.all(20),
                                    decoration: BoxDecoration(
                                      color: isSelected
                                          ? CyberPalette.outline
                                          : CyberPalette.surfaceRaised,
                                      borderRadius: BorderRadius.circular(14),
                                      border: isSelected
                                          ? Border.all(
                                              color: CyberPalette.accent,
                                              width: 2,
                                            )
                                          : null,
                                    ),
                                    child: Row(
                                      children: [
                                        if (_isSelectionMode)
                                          Padding(
                                            padding: const EdgeInsets.only(
                                                right: 12),
                                            child: Icon(
                                              isSelected
                                                  ? Icons.check_circle
                                                  : Icons.circle_outlined,
                                              color: isSelected
                                                  ? CyberPalette.accent
                                                  : Colors.white
                                                      .withOpacity(0.5),
                                              size: 24,
                                            ),
                                          ),
                                        Expanded(
                                          child: Column(
                                            crossAxisAlignment:
                                                CrossAxisAlignment.start,
                                            children: [
                                              Row(
                                                children: [
                                                  Container(
                                                    padding: const EdgeInsets
                                                        .symmetric(
                                                      horizontal: 8,
                                                      vertical: 4,
                                                    ),
                                                    decoration: BoxDecoration(
                                                      color: _getVerdictColor(
                                                              item.verdict)
                                                          .withOpacity(0.2),
                                                      borderRadius:
                                                          BorderRadius.circular(
                                                              4),
                                                      border: Border.all(
                                                        color: _getVerdictColor(
                                                            item.verdict),
                                                        width: 1,
                                                      ),
                                                    ),
                                                    child: Text(
                                                      item.type,
                                                      style: TextStyle(
                                                        color: _getVerdictColor(
                                                            item.verdict),
                                                        fontSize: 12,
                                                        fontWeight:
                                                            FontWeight.bold,
                                                      ),
                                                    ),
                                                  ),
                                                  const SizedBox(width: 8),
                                                  Icon(
                                                    _getVerdictIcon(
                                                        item.verdict),
                                                    size: 16,
                                                    color: _getVerdictColor(
                                                        item.verdict),
                                                  ),
                                                  const SizedBox(width: 6),
                                                  Text(
                                                    item.verdict,
                                                    style: TextStyle(
                                                      color: _getVerdictColor(
                                                          item.verdict),
                                                      fontSize: 14,
                                                      fontWeight:
                                                          FontWeight.w600,
                                                    ),
                                                  ),
                                                ],
                                              ),
                                              const SizedBox(height: 8),
                                              // URL/File with copy button
                                              Row(
                                                children: [
                                                  Expanded(
                                                    child: SelectableText(
                                                      // Show filename for files, URL for URLs
                                                      (item.type == 'File' ||
                                                                  item.type ==
                                                                      'Hash') &&
                                                              (item.fullData
                                                                      ?.containsKey(
                                                                          'display_name') ??
                                                                  false)
                                                          ? item.fullData![
                                                              'display_name']
                                                          : item.name,
                                                      style: const TextStyle(
                                                        color: Colors.white,
                                                        fontSize: 13,
                                                      ),
                                                      maxLines: 2,
                                                    ),
                                                  ),
                                                  const SizedBox(width: 8),
                                                  GestureDetector(
                                                    onTap: () {
                                                      // Copy filename for files, URL/hash for others
                                                      final copyText = (item
                                                                          .type ==
                                                                      'File' ||
                                                                  item.type ==
                                                                      'Hash') &&
                                                              (item.fullData
                                                                      ?.containsKey(
                                                                          'display_name') ??
                                                                  false)
                                                          ? item.fullData![
                                                              'display_name']
                                                          : item.name;
                                                      Clipboard.setData(
                                                          ClipboardData(
                                                              text: copyText));
                                                      ScaffoldMessenger.of(
                                                              context)
                                                          .showSnackBar(
                                                        SnackBar(
                                                          content: Text(
                                                            item.type == 'URL'
                                                                ? 'URL copied to clipboard'
                                                                : item.type ==
                                                                        'WiFi Security'
                                                                    ? 'Network name copied to clipboard'
                                                                    : item.type.startsWith(
                                                                            'Breach')
                                                                        ? 'Search value copied to clipboard'
                                                                        : 'File name copied to clipboard',
                                                          ),
                                                          duration:
                                                              const Duration(
                                                                  seconds: 2),
                                                        ),
                                                      );
                                                    },
                                                    child: Container(
                                                      padding:
                                                          const EdgeInsets.all(
                                                              6),
                                                      decoration: BoxDecoration(
                                                        color: const Color(
                                                                0xFF4a9eff)
                                                            .withOpacity(0.2),
                                                        borderRadius:
                                                            BorderRadius
                                                                .circular(4),
                                                      ),
                                                      child: const Icon(
                                                        Icons.copy,
                                                        size: 16,
                                                        color:
                                                            CyberPalette.accent,
                                                      ),
                                                    ),
                                                  ),
                                                ],
                                              ),
                                              const SizedBox(height: 6),
                                              Row(
                                                mainAxisAlignment:
                                                    MainAxisAlignment
                                                        .spaceBetween,
                                                children: [
                                                  Expanded(
                                                    child: Text(
                                                      item.detectionStats,
                                                      style: const TextStyle(
                                                        color: Colors.white70,
                                                        fontSize: 12,
                                                      ),
                                                    ),
                                                  ),
                                                  Text(
                                                    _formatTimestamp(
                                                        item.timestamp),
                                                    style: const TextStyle(
                                                      color: Colors.white60,
                                                      fontSize: 11,
                                                    ),
                                                  ),
                                                ],
                                              ),
                                              const SizedBox(height: 4),
                                              // Expiry countdown
                                              Row(
                                                children: [
                                                  Icon(
                                                    Icons.timer_outlined,
                                                    size: 12,
                                                    color:
                                                        item.daysUntilDeletion <=
                                                                2
                                                            ? Colors.orange
                                                            : Colors.white60,
                                                  ),
                                                  const SizedBox(width: 4),
                                                  Text(
                                                    item.daysUntilDeletion == 0
                                                        ? 'Expires today'
                                                        : 'Expires in ${item.daysUntilDeletion} ${item.daysUntilDeletion == 1 ? 'day' : 'days'}',
                                                    style: TextStyle(
                                                      color:
                                                          item.daysUntilDeletion <=
                                                                  2
                                                              ? Colors.orange
                                                              : Colors.white60,
                                                      fontSize: 11,
                                                      fontStyle:
                                                          FontStyle.italic,
                                                    ),
                                                  ),
                                                ],
                                              ),
                                            ],
                                          ),
                                        ),
                                        if (!_isSelectionMode)
                                          const Icon(
                                            Icons.chevron_right,
                                            color: Colors.white,
                                            size: 28,
                                          ),
                                      ],
                                    ),
                                  ),
                                ),
                              );
                            },
                          ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

// History Detail Page - Shows full scan details
class HistoryDetailPage extends StatelessWidget {
  final HistoryItem item;

  const HistoryDetailPage({
    super.key,
    required this.item,
  });

  Color _getVerdictColor(String verdict) {
    switch (verdict.toLowerCase()) {
      case 'safe':
        return Colors.green;
      case 'malicious':
        return Colors.red;
      default:
        return Colors.orange;
    }
  }

  @override
  Widget build(BuildContext context) {
    if (item.fullData?['feature'] == 'file_share') {
      return FileShareHistoryDetailPage(item: item);
    }
    if (item.fullData?['feature'] == 'data_breach') {
      return DataBreachHistoryDetailPage(item: item);
    }
    if (item.fullData?['feature'] == 'wifi_security') {
      return WiFiSecurityHistoryDetailPage(item: item);
    }

    Map<String, dynamic> scanResults = {};
    final bool isFileOrHash =
        item.type.toLowerCase() == 'file' || item.type.toLowerCase() == 'hash';
    bool isNotFound = item.verdict.toLowerCase() == 'unknown' ||
        (isFileOrHash && !_virusTotalHasUsableAnalysis(item.fullData));

    // Parse full data if available
    if (item.fullData != null &&
        item.fullData!['data'] != null &&
        item.fullData!['data']['attributes'] != null) {
      try {
        final data = item.fullData!['data'] as Map<String, dynamic>?;
        final attributes = data?['attributes'] as Map<String, dynamic>?;

        if (attributes != null) {
          final results = attributes['last_analysis_results'];
          if (results != null) {
            scanResults = Map<String, dynamic>.from(results as Map);
          }
        }
      } catch (e) {
        
      }
    }

    Color verdictColor = _getVerdictColor(item.verdict);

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
                color: verdictColor,
              ),
              child: Column(
                children: [
                  Row(
                    children: [
                      Container(
                        decoration: BoxDecoration(
                          color: Colors.white.withOpacity(0.2),
                          borderRadius: BorderRadius.circular(14),
                        ),
                        child: IconButton(
                          icon: const Icon(
                            Icons.arrow_back,
                            color: Colors.white,
                          ),
                          onPressed: () {
                            Navigator.pop(context);
                          },
                          padding: const EdgeInsets.all(8),
                          constraints: const BoxConstraints(),
                        ),
                      ),
                      const Spacer(),
                      Icon(
                        item.verdict.toLowerCase() == 'safe'
                            ? Icons.check_circle
                            : item.verdict.toLowerCase() == 'malicious'
                                ? Icons.warning
                                : Icons.help_outline,
                        color: Colors.white,
                        size: 48,
                      ),
                      const Spacer(),
                      const SizedBox(width: 48), // Balance for back button
                    ],
                  ),
                  const SizedBox(height: 16),
                  Text(
                    item.verdict,
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 28,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    item.detectionStats,
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 16,
                    ),
                  ),
                  const SizedBox(height: 16),
                  Container(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                    decoration: BoxDecoration(
                      color: Colors.white.withOpacity(0.2),
                      borderRadius: BorderRadius.circular(6),
                    ),
                    child: Text(
                      item.type,
                      style: const TextStyle(
                        color: Colors.white,
                        fontSize: 14,
                        fontWeight: FontWeight.w600,
                      ),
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
                    // File/Hash Name
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(16),
                      decoration: BoxDecoration(
                        color: CyberPalette.surface,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            item.type == 'URL' ? 'URL' : 'File Name',
                            style: const TextStyle(
                              color: Colors.white60,
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          const SizedBox(height: 8),
                          Text(
                            // Show filename for files, URL for URLs
                            (item.type == 'File' || item.type == 'Hash') &&
                                    (item.fullData
                                            ?.containsKey('display_name') ??
                                        false)
                                ? item.fullData!['display_name']
                                : item.name,
                            style: const TextStyle(
                              color: Colors.white,
                              fontSize: 14,
                              fontFamily: 'monospace',
                            ),
                          ),
                          // Show hash below filename for files
                          if ((item.type == 'File' || item.type == 'Hash') &&
                              (item.fullData?.containsKey('display_name') ??
                                  false)) ...[
                            const SizedBox(height: 12),
                            const Text(
                              'SHA-256 Hash',
                              style: TextStyle(
                                color: Colors.white60,
                                fontSize: 12,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 8),
                            SelectableText(
                              item.name,
                              style: const TextStyle(
                                color: Colors.white70,
                                fontSize: 12,
                                fontFamily: 'monospace',
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),

                    const SizedBox(height: 16),

                    // Timestamp
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(16),
                      decoration: BoxDecoration(
                        color: CyberPalette.surface,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text(
                            'Scanned',
                            style: TextStyle(
                              color: Colors.white60,
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          const SizedBox(height: 8),
                          Text(
                            DateFormat('MMMM d, y - h:mm a')
                                .format(item.timestamp),
                            style: const TextStyle(
                              color: Colors.white,
                              fontSize: 14,
                            ),
                          ),
                        ],
                      ),
                    ),

                    if (!isNotFound && scanResults.isNotEmpty) ...[
                      const SizedBox(height: 24),
                      const Text(
                        'Detection Details',
                        style: TextStyle(
                          color: Colors.white,
                          fontSize: 20,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 16),

                      // Vendor Results
                      ...scanResults.entries.map((entry) {
                        final vendor = entry.key;
                        final result = entry.value as Map<String, dynamic>;
                        final category = result['category'] as String?;
                        final detected =
                            category == 'malicious' || category == 'suspicious';

                        return Padding(
                          padding: const EdgeInsets.only(bottom: 12),
                          child: Container(
                            padding: const EdgeInsets.all(16),
                            decoration: BoxDecoration(
                              color: CyberPalette.surface,
                              borderRadius: BorderRadius.circular(14),
                              border: detected
                                  ? Border.all(
                                      color: Colors.red.withOpacity(0.5),
                                      width: 1,
                                    )
                                  : null,
                            ),
                            child: Row(
                              children: [
                                Icon(
                                  detected ? Icons.warning : Icons.check_circle,
                                  color: detected ? Colors.red : Colors.green,
                                  size: 20,
                                ),
                                const SizedBox(width: 12),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        vendor,
                                        style: const TextStyle(
                                          color: Colors.white,
                                          fontSize: 14,
                                          fontWeight: FontWeight.w600,
                                        ),
                                      ),
                                      const SizedBox(height: 4),
                                      Text(
                                        result['result']?.toString() ??
                                            category ??
                                            'clean',
                                        style: TextStyle(
                                          color: detected
                                              ? Colors.red
                                              : Colors.green,
                                          fontSize: 13,
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                              ],
                            ),
                          ),
                        );
                      }).toList(),
                    ],

                    if (isNotFound)
                      Padding(
                        padding: const EdgeInsets.only(top: 24),
                        child: Container(
                          width: double.infinity,
                          padding: const EdgeInsets.all(20),
                          decoration: BoxDecoration(
                            color: Colors.orange.withOpacity(0.1),
                            borderRadius: BorderRadius.circular(14),
                            border: Border.all(
                              color: Colors.orange,
                              width: 1,
                            ),
                          ),
                          child: const Column(
                            children: [
                              Icon(
                                Icons.info_outline,
                                color: Colors.orange,
                                size: 48,
                              ),
                              SizedBox(height: 12),
                              Text(
                                'No data found in VirusTotal database',
                                style: TextStyle(
                                  color: Colors.white,
                                  fontSize: 16,
                                ),
                                textAlign: TextAlign.center,
                              ),
                              SizedBox(height: 8),
                              Text(
                                'This item has not been scanned before',
                                style: TextStyle(
                                  color: Colors.white70,
                                  fontSize: 14,
                                ),
                                textAlign: TextAlign.center,
                              ),
                            ],
                          ),
                        ),
                      ),

                    const SizedBox(height: 40),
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

class DataBreachHistoryDetailPage extends StatelessWidget {
  final HistoryItem item;

  const DataBreachHistoryDetailPage({super.key, required this.item});

  @override
  Widget build(BuildContext context) {
    final data = item.fullData ?? <String, dynamic>{};
    final breached = item.verdict.toLowerCase() == 'breached';
    final color = breached ? Colors.red : Colors.green;
    final queryType = data['query_type']?.toString() ?? item.type;
    final provider = data['provider']?.toString() ?? 'Unknown';
    final queryDisplay = data['query_display']?.toString() ?? item.name;
    final occurrenceCount = data['occurrence_count'] is int
        ? data['occurrence_count'] as int
        : int.tryParse(data['occurrence_count']?.toString() ?? '') ?? 0;
    final found = data['found'] is int
        ? data['found'] as int
        : int.tryParse(data['found']?.toString() ?? '') ?? 0;
    final fields = data['fields'] is List
        ? List<String>.from(
            (data['fields'] as List).map((value) => value.toString()))
        : <String>[];
    final sources = data['sources'] is List
        ? (data['sources'] as List).whereType<Map>().toList()
        : <Map>[];

    return Scaffold(
      backgroundColor: CyberPalette.background,
      body: SafeArea(
        child: Column(
          children: [
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(20),
              color: color,
              child: Column(
                children: [
                  Row(
                    children: [
                      IconButton(
                        icon: const Icon(Icons.arrow_back, color: Colors.white),
                        onPressed: () => Navigator.pop(context),
                      ),
                      const Spacer(),
                      Icon(
                        breached
                            ? Icons.warning_amber_rounded
                            : Icons.check_circle,
                        color: Colors.white,
                        size: 48,
                      ),
                      const Spacer(),
                      const SizedBox(width: 48),
                    ],
                  ),
                  const SizedBox(height: 10),
                  Text(
                    item.verdict,
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 28,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    item.detectionStats,
                    style: const TextStyle(color: Colors.white, fontSize: 15),
                    textAlign: TextAlign.center,
                  ),
                  const SizedBox(height: 14),
                  Container(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                    decoration: BoxDecoration(
                      color: Colors.white.withOpacity(0.2),
                      borderRadius: BorderRadius.circular(6),
                    ),
                    child: Text(
                      queryType,
                      style: const TextStyle(
                        color: Colors.white,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            Expanded(
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(24),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    _detailCard(
                      title: queryType == 'Password' ? 'Search' : queryType,
                      child: SelectableText(
                        queryDisplay,
                        style: const TextStyle(
                          color: Colors.white,
                          fontSize: 14,
                          fontFamily: 'monospace',
                        ),
                      ),
                    ),
                    const SizedBox(height: 16),
                    _detailCard(
                      title: 'Checked',
                      child: Text(
                        DateFormat('MMMM d, y - h:mm a').format(item.timestamp),
                        style:
                            const TextStyle(color: Colors.white, fontSize: 14),
                      ),
                    ),
                    const SizedBox(height: 16),
                    _detailCard(
                      title: 'Result summary',
                      child: Text(
                        queryType == 'Password'
                            ? (breached
                                ? 'This password appeared $occurrenceCount time${occurrenceCount == 1 ? '' : 's'} in the HIBP password corpus.'
                                : 'This password was not found in the HIBP password corpus.')
                            : (breached
                                ? '$found matching breach record${found == 1 ? '' : 's'} were reported.'
                                : 'No matching breach records were reported.'),
                        style: const TextStyle(
                            color: Colors.white, fontSize: 14, height: 1.45),
                      ),
                    ),
                    if (fields.isNotEmpty && queryType != 'Password') ...[
                      const SizedBox(height: 24),
                      const Text(
                        'Exposed Data Categories',
                        style: TextStyle(
                          color: Colors.white,
                          fontSize: 18,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 12),
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: fields
                            .map((field) => Container(
                                  padding: const EdgeInsets.symmetric(
                                      horizontal: 10, vertical: 7),
                                  decoration: BoxDecoration(
                                    color: CyberPalette.surface,
                                    borderRadius: BorderRadius.circular(16),
                                    border: Border.all(color: Colors.white24),
                                  ),
                                  child: Text(
                                    field.replaceAll('_', ' '),
                                    style: const TextStyle(
                                        color: Colors.white70, fontSize: 12),
                                  ),
                                ))
                            .toList(),
                      ),
                    ],
                    if (sources.isNotEmpty) ...[
                      const SizedBox(height: 24),
                      Text(
                        'Breach Sources (${sources.length})',
                        style: const TextStyle(
                          color: Colors.white,
                          fontSize: 18,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 12),
                      ...sources.map((source) => Container(
                            margin: const EdgeInsets.only(bottom: 10),
                            padding: const EdgeInsets.all(16),
                            decoration: BoxDecoration(
                              color: CyberPalette.surface,
                              borderRadius: BorderRadius.circular(14),
                            ),
                            child: Row(
                              children: [
                                const Icon(Icons.storage,
                                    color: Colors.white54, size: 20),
                                const SizedBox(width: 12),
                                Expanded(
                                  child: Text(
                                    source['name']?.toString() ??
                                        'Unknown source',
                                    style: const TextStyle(
                                        color: Colors.white, fontSize: 14),
                                  ),
                                ),
                                Text(
                                  source['date']?.toString() ?? 'Unknown date',
                                  style: const TextStyle(
                                      color: Colors.white54, fontSize: 12),
                                ),
                              ],
                            ),
                          )),
                    ],
                    const SizedBox(height: 24),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(16),
                      decoration: BoxDecoration(
                        color: breached
                            ? Colors.red.withOpacity(0.1)
                            : Colors.green.withOpacity(0.1),
                        borderRadius: BorderRadius.circular(14),
                        border: Border.all(color: color.withOpacity(0.6)),
                      ),
                      child: Text(
                        breached
                            ? 'Recommended action: change affected passwords, avoid password reuse, and enable two-factor authentication.'
                            : 'No match is reassuring, but it cannot guarantee that the data has never been exposed elsewhere.',
                        style:
                            TextStyle(color: color, fontSize: 13, height: 1.45),
                      ),
                    ),
                    const SizedBox(height: 16),
                    Center(
                      child: Text(
                        'Source: $provider',
                        style: const TextStyle(
                            color: Colors.white38, fontSize: 11),
                      ),
                    ),
                    const SizedBox(height: 30),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _detailCard({required String title, required Widget child}) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(14),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            title,
            style: const TextStyle(
              color: Colors.white60,
              fontSize: 12,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 8),
          child,
        ],
      ),
    );
  }
}

