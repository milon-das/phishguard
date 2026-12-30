part of cybersecurity_toolkit;

class _ProtectedAccount {
  final String id;
  final String title;
  final IconData icon;
  final String tip;

  const _ProtectedAccount({
    required this.id,
    required this.title,
    required this.icon,
    required this.tip,
  });
}

const List<_ProtectedAccount> _topAccounts = <_ProtectedAccount>[
  _ProtectedAccount(
    id: 'email',
    title: 'Primary Email (Google / Outlook)',
    icon: Icons.email_outlined,
    tip: 'If someone owns your email, they can reset almost every other account.',
  ),
  _ProtectedAccount(
    id: 'bank',
    title: 'Banking & Mobile Money',
    icon: Icons.account_balance_outlined,
    tip: 'Enable login alerts, transaction limits, and app-based 2FA where offered.',
  ),
  _ProtectedAccount(
    id: 'messaging',
    title: 'Messaging (WhatsApp / Telegram)',
    icon: Icons.chat_bubble_outline_rounded,
    tip: 'Turn on Two-Step Verification PIN inside the app so a SIM swap cannot hijack it.',
  ),
  _ProtectedAccount(
    id: 'social',
    title: 'Social Media Accounts',
    icon: Icons.people_outline_rounded,
    tip: 'Protect against impersonation scams targeting your friends and family.',
  ),
  _ProtectedAccount(
    id: 'gov_work',
    title: 'Government / Work / Cloud',
    icon: Icons.badge_outlined,
    tip: 'Store recovery codes offline so losing your phone never locks you out.',
  ),
];

const List<(String key, String label)> _accountPillars = <(String, String)>[
  ('passkey', 'Unique password or Passkey'),
  ('twofa', 'App-based 2FA (not SMS)'),
  ('recovery', 'Backup / recovery codes saved'),
  ('sim_pin', 'Phone / SIM PIN set'),
];

class AccountChecklistPage extends StatefulWidget {
  const AccountChecklistPage({super.key});

  @override
  State<AccountChecklistPage> createState() => _AccountChecklistPageState();
}

class _AccountChecklistPageState extends State<AccountChecklistPage> {
  static const String _prefsKey = 'account_protection_checklist_v1';
  Map<String, bool> _checked = <String, bool>{};

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final prefs = await SharedPreferences.getInstance();
    final raw = prefs.getString(_prefsKey);
    if (raw == null || raw.isEmpty) return;
    try {
      final decoded = json.decode(raw);
      if (decoded is Map && mounted) {
        setState(() {
          _checked = decoded.map((k, v) => MapEntry('$k', v == true));
        });
      }
    } catch (_) {}
  }

  Future<void> _toggle(String key) async {
    setState(() => _checked[key] = !(_checked[key] ?? false));
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_prefsKey, json.encode(_checked));
  }

  @override
  Widget build(BuildContext context) {
    final total = _topAccounts.length * _accountPillars.length;
    final done = _checked.values.where((v) => v).length;
    final pct = total == 0 ? 0.0 : done / total;
    final color = pct >= 0.8
        ? CyberPalette.success
        : pct >= 0.4
            ? CyberPalette.amber
            : CyberPalette.cyan;

    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(title: const Text('Account Checklist')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(18),
          children: [
            Container(
              padding: const EdgeInsets.all(18),
              decoration: BoxDecoration(
                color: color.withOpacity(0.11),
                borderRadius: BorderRadius.circular(16),
                border: Border.all(color: color.withOpacity(0.6)),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    '$done / $total safeguards complete',
                    style: TextStyle(
                      color: color,
                      fontSize: 18,
                      fontWeight: FontWeight.w800,
                    ),
                  ),
                  const SizedBox(height: 8),
                  ClipRRect(
                    borderRadius: BorderRadius.circular(6),
                    child: LinearProgressIndicator(
                      value: pct,
                      minHeight: 8,
                      color: color,
                      backgroundColor: CyberPalette.surfaceAlt,
                    ),
                  ),
                  const SizedBox(height: 8),
                  const Text(
                    'No passwords are stored here — this is a private offline readiness tracker for your most important accounts.',
                    style: TextStyle(
                      color: CyberPalette.textSecondary,
                      fontSize: 11.5,
                      height: 1.35,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 16),
            ..._topAccounts.map((acc) {
              return Container(
                margin: const EdgeInsets.only(bottom: 12),
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: CyberPalette.surface,
                  borderRadius: BorderRadius.circular(14),
                  border: Border.all(color: CyberPalette.outline.withOpacity(0.6)),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Icon(acc.icon, color: CyberPalette.accent, size: 22),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Text(
                            acc.title,
                            style: const TextStyle(
                              color: CyberPalette.textPrimary,
                              fontSize: 14,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 4),
                    Text(
                      acc.tip,
                      style: const TextStyle(
                        color: CyberPalette.textSecondary,
                        fontSize: 11.5,
                        height: 1.35,
                      ),
                    ),
                    const SizedBox(height: 6),
                    ..._accountPillars.map((pillar) {
                      final key = '${acc.id}:${pillar.$1}';
                      final val = _checked[key] ?? false;
                      return CheckboxListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        controlAffinity: ListTileControlAffinity.leading,
                        value: val,
                        activeColor: CyberPalette.success,
                        checkColor: const Color(0xFF002A22),
                        onChanged: (_) => _toggle(key),
                        title: Text(
                          pillar.$2,
                          style: TextStyle(
                            color: val
                                ? CyberPalette.textSecondary
                                : CyberPalette.textPrimary,
                            fontSize: 12.5,
                            decoration: val ? TextDecoration.lineThrough : null,
                          ),
                        ),
                      );
                    }),
                  ],
                ),
              );
            }),
            Container(
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: CyberPalette.surfaceRaised,
                borderRadius: BorderRadius.circular(13),
              ),
              child: const Text(
                'Recommended free & open-source tools:\n'
                '• Password manager: Bitwarden or KeePassDX\n'
                '• Authenticator (2FA): Aegis or Ente Auth\n'
                '• Passkeys: Built into Google Password Manager / Bitwarden',
                style: TextStyle(
                  color: CyberPalette.textSecondary,
                  fontSize: 11.5,
                  height: 1.48,
                ),
              ),
            ),
            const SizedBox(height: 20),
          ],
        ),
      ),
    );
  }
}
