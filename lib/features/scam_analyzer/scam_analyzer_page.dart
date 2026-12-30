part of cybersecurity_toolkit;

class ScamAnalyzerPage extends StatefulWidget {
  final String? initialText;

  const ScamAnalyzerPage({super.key, this.initialText});

  @override
  State<ScamAnalyzerPage> createState() => _ScamAnalyzerPageState();
}

class _ScamAnalyzerPageState extends State<ScamAnalyzerPage> {
  final TextEditingController _controller = TextEditingController();
  ScamAnalysisReport? _report;

  @override
  void initState() {
    super.initState();
    final initial = widget.initialText?.trim() ?? '';
    if (initial.isNotEmpty) {
      _controller.text = initial;
      _report = ScamAnalyzerHelpers.analyze(initial);
    }
    _controller.addListener(() {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Future<void> _paste() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final text = data?.text?.trim() ?? '';
    if (text.isEmpty) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Clipboard is empty.')),
      );
      return;
    }
    _controller.text = text;
    _analyze();
  }

  void _analyze() {
    final text = _controller.text.trim();
    if (text.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Paste a suspicious message or command first.'),
          backgroundColor: Colors.orange,
        ),
      );
      return;
    }
    FocusScope.of(context).unfocus();
    setState(() {
      _report = ScamAnalyzerHelpers.analyze(text);
    });
  }

  Color _levelColor(ScamVerdictLevel level) {
    switch (level) {
      case ScamVerdictLevel.highRisk:
        return CyberPalette.danger;
      case ScamVerdictLevel.caution:
        return CyberPalette.amber;
      case ScamVerdictLevel.likelySafe:
        return CyberPalette.success;
    }
  }

  @override
  Widget build(BuildContext context) {
    final report = _report;
    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(
        title: const Text('Scam & Message Check'),
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(18),
          children: [
            Container(
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                color: CyberPalette.surfaceRaised,
                borderRadius: BorderRadius.circular(14),
                border: Border.all(color: CyberPalette.outline),
              ),
              child: const Row(
                children: [
                  Icon(Icons.mark_chat_read_outlined,
                      color: CyberPalette.accent, size: 34),
                  SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      'Paste (or Share) any SMS, WhatsApp, email, or "fake fix" command to spot scam clues offline — no SMS permission required.',
                      style: TextStyle(
                        color: CyberPalette.textSecondary,
                        fontSize: 12.5,
                        height: 1.38,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 16),
            TextField(
              controller: _controller,
              maxLines: 6,
              minLines: 4,
              style: const TextStyle(color: CyberPalette.textPrimary, fontSize: 13.5),
              decoration: InputDecoration(
                hintText:
                    'Example: "DHL: Your parcel is held. Pay \$2 fee within 24h at hxxp://dhl-track[.]top"',
                suffixIcon: _controller.text.isNotEmpty
                    ? IconButton(
                        tooltip: 'Clear',
                        icon: const Icon(Icons.close_rounded),
                        onPressed: () {
                          _controller.clear();
                          setState(() => _report = null);
                        },
                      )
                    : null,
              ),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                OutlinedButton.icon(
                  onPressed: _paste,
                  icon: const Icon(Icons.content_paste_rounded, size: 17),
                  label: const Text('Paste'),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: ElevatedButton.icon(
                    onPressed: _analyze,
                    icon: const Icon(Icons.search_rounded),
                    label: const Text('Analyze Message'),
                  ),
                ),
              ],
            ),
            if (report != null) ...[
              const SizedBox(height: 22),
              _buildReport(report),
            ],
            const SizedBox(height: 18),
            const Text(
              'Tip: From SMS or WhatsApp, tap Share → Cybersecurity Toolkit to inspect a message directly.',
              style: TextStyle(color: CyberPalette.textSecondary, fontSize: 11.5),
              textAlign: TextAlign.center,
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildReport(ScamAnalysisReport report) {
    final color = _levelColor(report.level);
    return Container(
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
                report.level == ScamVerdictLevel.likelySafe
                    ? Icons.check_circle_rounded
                    : Icons.warning_amber_rounded,
                color: color,
                size: 34,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      report.verdictLabel,
                      style: TextStyle(
                        color: color,
                        fontSize: 16,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    Text(
                      'Offline risk score: ${report.riskScore}/100',
                      style: const TextStyle(
                        color: CyberPalette.textSecondary,
                        fontSize: 12,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          if (report.signals.isNotEmpty) ...[
            const SizedBox(height: 14),
            const Text(
              'Clues found',
              style: TextStyle(
                color: CyberPalette.textPrimary,
                fontSize: 13.5,
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 8),
            ...report.signals.map((s) {
              final sc = s.severity == 'high'
                  ? CyberPalette.danger
                  : CyberPalette.amber;
              return Container(
                margin: const EdgeInsets.only(bottom: 7),
                padding: const EdgeInsets.all(11),
                decoration: BoxDecoration(
                  color: CyberPalette.surface,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: sc.withOpacity(0.5)),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      s.title,
                      style: TextStyle(
                        color: sc,
                        fontSize: 12.5,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 3),
                    Text(
                      s.explanation,
                      style: const TextStyle(
                        color: CyberPalette.textSecondary,
                        fontSize: 11.5,
                        height: 1.35,
                      ),
                    ),
                  ],
                ),
              );
            }),
          ],
          if (report.extractedUrls.isNotEmpty) ...[
            const SizedBox(height: 12),
            const Text(
              'Links found in message',
              style: TextStyle(
                color: CyberPalette.textPrimary,
                fontSize: 13.5,
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 8),
            ...report.extractedUrls.map(
              (url) => Container(
                margin: const EdgeInsets.only(bottom: 7),
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                decoration: BoxDecoration(
                  color: CyberPalette.surface,
                  borderRadius: BorderRadius.circular(11),
                  border: Border.all(color: CyberPalette.outline),
                ),
                child: Row(
                  children: [
                    Expanded(
                      child: SelectableText(
                        url,
                        style: const TextStyle(
                          color: CyberPalette.textPrimary,
                          fontSize: 11.5,
                          fontFamily: 'monospace',
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    OutlinedButton(
                      onPressed: () {
                        Navigator.push(
                          context,
                          MaterialPageRoute(
                            builder: (_) => CheckURLPage(initialUrl: url),
                          ),
                        );
                      },
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size(0, 34),
                        padding: const EdgeInsets.symmetric(horizontal: 10),
                      ),
                      child: const Text('Scan URL', style: TextStyle(fontSize: 11.5)),
                    ),
                  ],
                ),
              ),
            ),
          ],
          const SizedBox(height: 12),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: CyberPalette.surface,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'What to do next',
                  style: TextStyle(
                    color: CyberPalette.textPrimary,
                    fontSize: 12.5,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                const SizedBox(height: 6),
                ...report.advice.map(
                  (a) => Padding(
                    padding: const EdgeInsets.only(bottom: 4),
                    child: Text(
                      '• $a',
                      style: const TextStyle(
                        color: CyberPalette.textSecondary,
                        fontSize: 12,
                        height: 1.38,
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
