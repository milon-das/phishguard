part of cybersecurity_toolkit;

class _EmergencyScenario {
  final String id;
  final String title;
  final String subtitle;
  final IconData icon;
  final Color color;
  final List<String> steps;

  const _EmergencyScenario({
    required this.id,
    required this.title,
    required this.subtitle,
    required this.icon,
    required this.color,
    required this.steps,
  });
}

const List<_EmergencyScenario> _emergencyScenarios = <_EmergencyScenario>[
  _EmergencyScenario(
    id: 'clicked_link',
    title: 'Clicked a fake link or entered a password',
    subtitle: 'Phishing SMS, WhatsApp, email, or QR code',
    icon: Icons.link_off_rounded,
    color: CyberPalette.amber,
    steps: [
      'Close the browser tab immediately. Do not enter any more info.',
      'Change the password for that account right away (using the official app).',
      'Change any OTHER account where you reused the same password.',
      'Sign out of all active sessions/devices in that account’s security settings.',
      'Turn on app-based 2FA or a Passkey if it is not already enabled.',
      'Watch your email and SMS for unexpected login or password-reset alerts.',
    ],
  ),
  _EmergencyScenario(
    id: 'bad_apk',
    title: 'Installed a shady APK or allowed Accessibility',
    subtitle: 'Fake courier, bank, or PDF app installed outside Play Store',
    icon: Icons.android_rounded,
    color: CyberPalette.danger,
    steps: [
      'Turn ON Airplane Mode right now (cuts the attacker off remotely).',
      'Go to Settings → Accessibility and turn OFF any unfamiliar service.',
      'Go to Settings → Security → Device admin apps and deactivate unknown apps.',
      'Uninstall the suspicious app (check App Permissions → Outside Play).',
      'From a DIFFERENT clean phone/PC, change passwords for email and banking.',
      'Call your bank to review recent transfers and freeze cards if needed.',
    ],
  ),
  _EmergencyScenario(
    id: 'shared_otp',
    title: 'Shared an OTP, PIN, or lost money',
    subtitle: 'Fake bank support, delivery fee, or UPI/card fraud',
    icon: Icons.credit_card_off_rounded,
    color: CyberPalette.danger,
    steps: [
      'Call your bank’s OFFICIAL fraud helpline immediately (number on back of card).',
      'Freeze or block compromised debit/credit cards and mobile wallets.',
      'Take screenshots of the chat, SMS, phone number, and transaction ID.',
      'Change your banking/email passwords and revoke active sessions.',
      'Report the fraud to your local cybercrime helpline / national portal.',
      'Beware of "recovery scammers" promising to get your stolen money back for a fee.',
    ],
  ),
  _EmergencyScenario(
    id: 'voice_clone',
    title: 'Possible AI voice-clone / emergency call scam',
    subtitle: 'Urgent call from a "relative" or "bank" asking for money',
    icon: Icons.record_voice_over_rounded,
    color: CyberPalette.purple,
    steps: [
      'Hang up calmly — urgent panic is the scammer’s main weapon.',
      'Call the person back directly using their SAVED number in your contacts.',
      'Ask your family secret code word (agree on one offline with close family).',
      'Never buy gift cards, send crypto, or wire money based only on a voice call.',
      'Remember: AI can clone a voice from just a few seconds of social-media video.',
    ],
  ),
  _EmergencyScenario(
    id: 'stolen_phone',
    title: 'Phone was lost or stolen',
    subtitle: 'Act fast to lock accounts, banking, and your SIM card',
    icon: Icons.phonelink_erase_rounded,
    color: CyberPalette.cyan,
    steps: [
      'From another device, open Google Find Hub / Find My Device and lock or erase it.',
      'Call your mobile carrier immediately to block/suspend your SIM (stops OTP theft).',
      'Change your primary Google/email password and sign out of all sessions.',
      'Notify your bank and mobile-money apps to unlink the stolen device.',
      'File a police report with the phone’s IMEI number (saved in box/receipt).',
    ],
  ),
];

class EmergencyPlaybookPage extends StatelessWidget {
  const EmergencyPlaybookPage({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(title: const Text('I Was Scammed')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(18),
          children: [
            Container(
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                color: CyberPalette.danger.withOpacity(0.10),
                borderRadius: BorderRadius.circular(14),
                border: Border.all(color: CyberPalette.danger.withOpacity(0.5)),
              ),
              child: const Row(
                children: [
                  Icon(Icons.support_agent_rounded,
                      color: CyberPalette.danger, size: 32),
                  SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      'Stay calm. Pick what happened below for a clear, offline step-by-step recovery checklist.',
                      style: TextStyle(
                        color: CyberPalette.textPrimary,
                        fontSize: 13,
                        height: 1.38,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 16),
            ..._emergencyScenarios.map(
              (scenario) => Card(
                color: CyberPalette.surface,
                elevation: 0,
                margin: const EdgeInsets.only(bottom: 10),
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(14),
                  side: BorderSide(color: scenario.color.withOpacity(0.5)),
                ),
                child: ListTile(
                  contentPadding:
                      const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
                  leading: Container(
                    width: 44,
                    height: 44,
                    decoration: BoxDecoration(
                      color: scenario.color.withOpacity(0.14),
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Icon(scenario.icon, color: scenario.color),
                  ),
                  title: Text(
                    scenario.title,
                    style: const TextStyle(
                      color: CyberPalette.textPrimary,
                      fontSize: 13.5,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  subtitle: Padding(
                    padding: const EdgeInsets.only(top: 3),
                    child: Text(
                      scenario.subtitle,
                      style: const TextStyle(
                        color: CyberPalette.textSecondary,
                        fontSize: 11.5,
                      ),
                    ),
                  ),
                  trailing: const Icon(
                    Icons.chevron_right_rounded,
                    color: CyberPalette.textSecondary,
                  ),
                  onTap: () => Navigator.push(
                    context,
                    MaterialPageRoute(
                      builder: (_) =>
                          _EmergencyChecklistDetailPage(scenario: scenario),
                    ),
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

class _EmergencyChecklistDetailPage extends StatefulWidget {
  final _EmergencyScenario scenario;

  const _EmergencyChecklistDetailPage({required this.scenario});

  @override
  State<_EmergencyChecklistDetailPage> createState() =>
      _EmergencyChecklistDetailPageState();
}

class _EmergencyChecklistDetailPageState
    extends State<_EmergencyChecklistDetailPage> {
  Set<int> _done = <int>{};

  String get _prefsKey => 'emergency_playbook_${widget.scenario.id}';

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final prefs = await SharedPreferences.getInstance();
    final saved = prefs.getStringList(_prefsKey) ?? const [];
    if (!mounted) return;
    setState(() {
      _done = saved.map((s) => int.tryParse(s) ?? -1).where((i) => i >= 0).toSet();
    });
  }

  Future<void> _toggle(int index) async {
    setState(() {
      if (_done.contains(index)) {
        _done.remove(index);
      } else {
        _done.add(index);
      }
    });
    final prefs = await SharedPreferences.getInstance();
    await prefs.setStringList(_prefsKey, _done.map((i) => '$i').toList());
  }

  Future<void> _reset() async {
    setState(() => _done.clear());
    final prefs = await SharedPreferences.getInstance();
    await prefs.remove(_prefsKey);
  }

  @override
  Widget build(BuildContext context) {
    final s = widget.scenario;
    final progress = s.steps.isEmpty ? 0.0 : _done.length / s.steps.length;

    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(
        title: const Text('Recovery Steps'),
        actions: [
          TextButton(
            onPressed: _done.isEmpty ? null : _reset,
            child: const Text('Reset'),
          ),
        ],
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(18),
          children: [
            Container(
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                color: s.color.withOpacity(0.11),
                borderRadius: BorderRadius.circular(14),
                border: Border.all(color: s.color.withOpacity(0.6)),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    s.title,
                    style: TextStyle(
                      color: s.color,
                      fontSize: 16,
                      fontWeight: FontWeight.w800,
                    ),
                  ),
                  const SizedBox(height: 8),
                  ClipRRect(
                    borderRadius: BorderRadius.circular(6),
                    child: LinearProgressIndicator(
                      value: progress,
                      minHeight: 7,
                      color: s.color,
                      backgroundColor: CyberPalette.surfaceAlt,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    '${_done.length} of ${s.steps.length} steps completed',
                    style: const TextStyle(
                      color: CyberPalette.textSecondary,
                      fontSize: 11.5,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 16),
            ...List.generate(s.steps.length, (i) {
              final checked = _done.contains(i);
              return Container(
                margin: const EdgeInsets.only(bottom: 9),
                decoration: BoxDecoration(
                  color: CyberPalette.surface,
                  borderRadius: BorderRadius.circular(13),
                  border: Border.all(
                    color: checked
                        ? CyberPalette.success.withOpacity(0.5)
                        : CyberPalette.outline.withOpacity(0.55),
                  ),
                ),
                child: CheckboxListTile(
                  value: checked,
                  onChanged: (_) => _toggle(i),
                  activeColor: CyberPalette.success,
                  checkColor: const Color(0xFF002A22),
                  controlAffinity: ListTileControlAffinity.leading,
                  title: Text(
                    '${i + 1}. ${s.steps[i]}',
                    style: TextStyle(
                      color: checked
                          ? CyberPalette.textSecondary
                          : CyberPalette.textPrimary,
                      fontSize: 13,
                      height: 1.38,
                      decoration: checked ? TextDecoration.lineThrough : null,
                    ),
                  ),
                ),
              );
            }),
            if (s.id == 'bad_apk') ...[
              const SizedBox(height: 8),
              OutlinedButton.icon(
                onPressed: () => Navigator.push(
                  context,
                  MaterialPageRoute(builder: (_) => const AppPermissionsPage()),
                ),
                icon: const Icon(Icons.admin_panel_settings_outlined),
                label: const Text('Open App Permissions'),
              ),
            ],
            if (s.id == 'clicked_link' || s.id == 'shared_otp') ...[
              const SizedBox(height: 8),
              OutlinedButton.icon(
                onPressed: () => Navigator.push(
                  context,
                  MaterialPageRoute(builder: (_) => const DataBreachPage()),
                ),
                icon: const Icon(Icons.manage_search_rounded),
                label: const Text('Check Data Breaches'),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
