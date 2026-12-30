part of cybersecurity_toolkit;

class FileShareHistoryDetailPage extends StatelessWidget {
  final HistoryItem item;

  const FileShareHistoryDetailPage({
    super.key,
    required this.item,
  });

  @override
  Widget build(BuildContext context) {
    final data = item.fullData ?? const <String, dynamic>{};
    final direction = data['direction']?.toString() ?? 'received';
    final isSent = direction == 'sent';
    final size = data['file_size'] is int ? data['file_size'] as int : 0;
    final durationMs = data['duration_ms'] is int ? data['duration_ms'] as int : 0;
    final speed = data['average_bytes_per_second'] is num
        ? (data['average_bytes_per_second'] as num).toDouble()
        : 0.0;
    final resumedBytes = data['resumed_bytes'] is int ? data['resumed_bytes'] as int : 0;
    final hash = data['sha256']?.toString() ?? '';

    return Scaffold(
      appBar: AppBar(title: const Text('File Share details')),
      body: Container(
        decoration: const BoxDecoration(
          gradient: LinearGradient(
            begin: Alignment.topCenter,
            end: Alignment.bottomCenter,
            colors: [CyberPalette.backgroundAlt, CyberPalette.background],
          ),
        ),
        child: ListView(
          padding: const EdgeInsets.all(18),
          children: [
            Container(
              padding: const EdgeInsets.all(20),
              decoration: BoxDecoration(
                gradient: LinearGradient(
                  colors: isSent
                      ? const [Color(0xFF173A50), Color(0xFF10253B)]
                      : const [Color(0xFF123F39), Color(0xFF102A32)],
                ),
                borderRadius: BorderRadius.circular(22),
                border: Border.all(color: CyberPalette.success.withOpacity(0.42)),
              ),
              child: Column(
                children: [
                  Icon(
                    isSent ? Icons.upload_rounded : Icons.download_done_rounded,
                    color: CyberPalette.success,
                    size: 48,
                  ),
                  const SizedBox(height: 12),
                  Text(
                    isSent ? 'Sent and verified' : 'Received and verified',
                    style: const TextStyle(
                      color: CyberPalette.textPrimary,
                      fontSize: 21,
                      fontWeight: FontWeight.w800,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    item.name,
                    textAlign: TextAlign.center,
                    style: const TextStyle(
                      color: CyberPalette.textSecondary,
                      fontSize: 13,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 16),
            _AirHistoryInfoCard(
              children: [
                _AirHistoryRow(label: 'Direction', value: isSent ? 'Sent' : 'Received'),
                _AirHistoryRow(label: 'Size', value: _airFormatBytes(size)),
                _AirHistoryRow(
                  label: 'Duration',
                  value: _airFormatDuration(Duration(milliseconds: durationMs)),
                ),
                _AirHistoryRow(label: 'Average speed', value: _airFormatSpeed(speed)),
                _AirHistoryRow(
                  label: 'Resumed',
                  value: resumedBytes > 0 ? _airFormatBytes(resumedBytes) : 'No',
                ),
                _AirHistoryRow(
                  label: 'Network',
                  value: data['connection_path']?.toString() ??
                      (data['internet_used'] == true
                          ? 'Direct P2P (Internet)'
                          : 'Offline LAN'),
                ),
                _AirHistoryRow(
                  label: 'Encryption',
                  value: data['encryption']?.toString() ?? 'ChaCha20-Poly1305',
                ),
                const _AirHistoryRow(label: 'Integrity', value: 'SHA-256 verified'),
              ],
            ),
            const SizedBox(height: 16),
            _AirHistoryInfoCard(
              children: [
                const Text(
                  'SHA-256 fingerprint',
                  style: TextStyle(
                    color: CyberPalette.textPrimary,
                    fontSize: 14,
                    fontWeight: FontWeight.w800,
                  ),
                ),
                const SizedBox(height: 10),
                SelectableText(
                  hash,
                  style: const TextStyle(
                    color: CyberPalette.accentSoft,
                    fontSize: 12,
                    height: 1.45,
                    fontFamily: 'monospace',
                  ),
                ),
                const SizedBox(height: 10),
                const Text(
                  'No session token, encryption key, local IP address or saved path is kept in History.',
                  style: TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 12,
                    height: 1.4,
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _AirShareIntroCard extends StatelessWidget {
  const _AirShareIntroCard();

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(22),
        gradient: const LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [Color(0xFF153B4A), Color(0xFF11233A)],
        ),
        border: Border.all(color: CyberPalette.success.withOpacity(0.35)),
      ),
      child: const Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _AirShareIconBox(
            icon: Icons.swap_horiz_rounded,
            color: CyberPalette.success,
          ),
          SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Live P2P encrypted file sharing — zero cloud storage',
                  style: TextStyle(
                    color: CyberPalette.textPrimary,
                    fontSize: 16.5,
                    fontWeight: FontWeight.w800,
                  ),
                ),
                SizedBox(height: 7),
                Text(
                  'Works on the same Wi-Fi, different Wi-Fi, or mobile data. Files stream directly between phones with double-layer encryption (DTLS 1.3 + X25519 + ChaCha20-Poly1305) and real-time SHA-256 verification.',
                  style: TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 12.5,
                    height: 1.45,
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

class _AirSharePrivacyCard extends StatelessWidget {
  const _AirSharePrivacyCard();

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.7)),
      ),
      child: const Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.privacy_tip_outlined, color: CyberPalette.cyan),
          SizedBox(width: 12),
          Expanded(
            child: Text(
              'History stores only successful transfer metadata: file name, size, direction, speed and verification result. It never stores the session key, token, IP address or file path.',
              style: TextStyle(
                color: CyberPalette.textSecondary,
                fontSize: 12,
                height: 1.45,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _AirModeButton extends StatelessWidget {
  final bool selected;
  final IconData icon;
  final String label;
  final VoidCallback? onTap;

  const _AirModeButton({
    required this.selected,
    required this.icon,
    required this.label,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return Material(
      color: selected ? CyberPalette.surfaceRaised : Colors.transparent,
      borderRadius: BorderRadius.circular(12),
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(12),
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: 13),
          child: Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Icon(
                icon,
                size: 20,
                color: selected ? CyberPalette.accent : CyberPalette.textSecondary,
              ),
              const SizedBox(width: 8),
              Text(
                label,
                style: TextStyle(
                  color: selected ? CyberPalette.textPrimary : CyberPalette.textSecondary,
                  fontSize: 14,
                  fontWeight: FontWeight.w800,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _AirSharePanel extends StatelessWidget {
  final String step;
  final String title;
  final String subtitle;
  final Widget child;

  const _AirSharePanel({
    required this.step,
    required this.title,
    required this.subtitle,
    required this.child,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.72)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Container(
                width: 34,
                height: 34,
                decoration: BoxDecoration(
                  color: CyberPalette.accent.withOpacity(0.12),
                  borderRadius: BorderRadius.circular(11),
                ),
                alignment: Alignment.center,
                child: Text(
                  step,
                  style: const TextStyle(
                    color: CyberPalette.accent,
                    fontWeight: FontWeight.w900,
                  ),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      title,
                      style: const TextStyle(
                        color: CyberPalette.textPrimary,
                        fontSize: 16,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      subtitle,
                      style: const TextStyle(
                        color: CyberPalette.textSecondary,
                        fontSize: 12,
                        height: 1.4,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          child,
        ],
      ),
    );
  }
}

class _AirShareIconBox extends StatelessWidget {
  final IconData icon;
  final Color color;

  const _AirShareIconBox({required this.icon, required this.color});

  @override
  Widget build(BuildContext context) {
    return Container(
      width: 48,
      height: 48,
      decoration: BoxDecoration(
        color: color.withOpacity(0.12),
        borderRadius: BorderRadius.circular(15),
        border: Border.all(color: color.withOpacity(0.35)),
      ),
      child: Icon(icon, color: color),
    );
  }
}

class _AirFileSummary extends StatelessWidget {
  final IconData icon;
  final String fileName;
  final int fileSize;
  final String? hash;

  const _AirFileSummary({
    required this.icon,
    required this.fileName,
    required this.fileSize,
    required this.hash,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: CyberPalette.surfaceAlt,
        borderRadius: BorderRadius.circular(15),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.65)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, color: CyberPalette.success, size: 29),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  fileName,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    color: CyberPalette.textPrimary,
                    fontSize: 14,
                    fontWeight: FontWeight.w800,
                  ),
                ),
                const SizedBox(height: 5),
                Text(
                  _airFormatBytes(fileSize),
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 12,
                  ),
                ),
                if (hash != null) ...[
                  const SizedBox(height: 7),
                  Text(
                    'SHA-256  ${hash!.substring(0, 12)}…${hash!.substring(hash!.length - 8)}',
                    style: const TextStyle(
                      color: CyberPalette.accentSoft,
                      fontSize: 11,
                      fontFamily: 'monospace',
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _AirApprovalCard extends StatelessWidget {
  final String code;
  final bool isSender;
  final VoidCallback? onApprove;
  final VoidCallback? onReject;

  const _AirApprovalCard({
    required this.code,
    required this.isSender,
    this.onApprove,
    this.onReject,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: CyberPalette.amber.withOpacity(0.08),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: CyberPalette.amber.withOpacity(0.55)),
      ),
      child: Column(
        children: [
          Text(
            isSender ? 'VERIFY RECEIVER CODE' : 'VERIFY WITH SENDER',
            style: const TextStyle(
              color: CyberPalette.amber,
              fontSize: 11,
              fontWeight: FontWeight.w900,
              letterSpacing: 1,
            ),
          ),
          const SizedBox(height: 8),
          Text(
            '${code.substring(0, 3)} ${code.substring(3)}',
            style: const TextStyle(
              color: CyberPalette.textPrimary,
              fontSize: 30,
              fontWeight: FontWeight.w900,
              letterSpacing: 4,
              fontFamily: 'monospace',
            ),
          ),
          const SizedBox(height: 7),
          Text(
            isSender
                ? 'Approve only if the receiver phone shows this exact code.'
                : 'Tell the sender this code. Wait until the sender approves it.',
            textAlign: TextAlign.center,
            style: const TextStyle(
              color: CyberPalette.textSecondary,
              fontSize: 12,
              height: 1.4,
            ),
          ),
          if (isSender) ...[
            const SizedBox(height: 13),
            Row(
              children: [
                Expanded(
                  child: OutlinedButton.icon(
                    onPressed: onReject,
                    icon: const Icon(Icons.close_rounded),
                    label: const Text('Reject'),
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: ElevatedButton.icon(
                    onPressed: onApprove,
                    icon: const Icon(Icons.check_rounded),
                    label: const Text('Approve'),
                  ),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}

class _AirTransferProgress extends StatelessWidget {
  final String title;
  final double progress;
  final int currentBytes;
  final int totalBytes;
  final double speed;
  final bool complete;
  final int resumedBytes;

  const _AirTransferProgress({
    required this.title,
    required this.progress,
    required this.currentBytes,
    required this.totalBytes,
    required this.speed,
    required this.complete,
    this.resumedBytes = 0,
  });

  @override
  Widget build(BuildContext context) {
    final safeProgress = progress.isFinite
        ? progress.clamp(0.0, 1.0).toDouble()
        : 0.0;
    return Container(
      padding: const EdgeInsets.all(15),
      decoration: BoxDecoration(
        color: complete
            ? CyberPalette.success.withOpacity(0.08)
            : CyberPalette.surfaceAlt,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: complete
              ? CyberPalette.success.withOpacity(0.5)
              : CyberPalette.outline.withOpacity(0.65),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                complete ? Icons.verified_rounded : Icons.sync_rounded,
                color: complete ? CyberPalette.success : CyberPalette.cyan,
                size: 20,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  title,
                  style: const TextStyle(
                    color: CyberPalette.textPrimary,
                    fontSize: 13,
                    fontWeight: FontWeight.w800,
                  ),
                ),
              ),
              Text(
                '${(safeProgress * 100).toStringAsFixed(0)}%',
                style: TextStyle(
                  color: complete ? CyberPalette.success : CyberPalette.accentSoft,
                  fontSize: 13,
                  fontWeight: FontWeight.w900,
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          LinearProgressIndicator(value: safeProgress),
          const SizedBox(height: 9),
          Row(
            children: [
              Expanded(
                child: Text(
                  '${_airFormatBytes(currentBytes)} / ${_airFormatBytes(totalBytes)}',
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 11.5,
                  ),
                ),
              ),
              Text(
                complete ? 'Verified' : _airFormatSpeed(speed),
                style: TextStyle(
                  color: complete ? CyberPalette.success : CyberPalette.textSecondary,
                  fontSize: 11.5,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ],
          ),
          if (resumedBytes > 0) ...[
            const SizedBox(height: 7),
            Text(
              'Resumed after ${_airFormatBytes(resumedBytes)}',
              style: const TextStyle(
                color: CyberPalette.amber,
                fontSize: 11,
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _AirSavedPath extends StatelessWidget {
  final String path;

  const _AirSavedPath({required this.path});

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(13),
      decoration: BoxDecoration(
        color: CyberPalette.surfaceAlt,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.65)),
      ),
      child: Row(
        children: [
          const Icon(Icons.folder_rounded, color: CyberPalette.cyan, size: 21),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              path,
              maxLines: 3,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(
                color: CyberPalette.textSecondary,
                fontSize: 11,
                height: 1.35,
              ),
            ),
          ),
          IconButton(
            tooltip: 'Copy saved location',
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: path));
              if (context.mounted) {
                ScaffoldMessenger.of(context).showSnackBar(
                  const SnackBar(content: Text('Saved location copied')),
                );
              }
            },
            icon: const Icon(Icons.copy_rounded, size: 19),
          ),
        ],
      ),
    );
  }
}

class _AirInfoRow extends StatelessWidget {
  final IconData icon;
  final String title;
  final String text;

  const _AirInfoRow({
    required this.icon,
    required this.title,
    required this.text,
  });

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 14),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: 38,
            height: 38,
            decoration: BoxDecoration(
              color: CyberPalette.accent.withOpacity(0.1),
              borderRadius: BorderRadius.circular(12),
            ),
            child: Icon(icon, color: CyberPalette.accent, size: 20),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: const TextStyle(
                    color: CyberPalette.textPrimary,
                    fontSize: 13,
                    fontWeight: FontWeight.w800,
                  ),
                ),
                const SizedBox(height: 3),
                Text(
                  text,
                  style: const TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 12,
                    height: 1.4,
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

class _AirHistoryInfoCard extends StatelessWidget {
  final List<Widget> children;

  const _AirHistoryInfoCard({required this.children});

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(17),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.7)),
      ),
      child: Column(children: children),
    );
  }
}

class _AirHistoryRow extends StatelessWidget {
  final String label;
  final String value;

  const _AirHistoryRow({required this.label, required this.value});

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 7),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Expanded(
            child: Text(
              label,
              style: const TextStyle(
                color: CyberPalette.textSecondary,
                fontSize: 12,
              ),
            ),
          ),
          const SizedBox(width: 14),
          Flexible(
            child: Text(
              value,
              textAlign: TextAlign.right,
              style: const TextStyle(
                color: CyberPalette.textPrimary,
                fontSize: 12,
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
