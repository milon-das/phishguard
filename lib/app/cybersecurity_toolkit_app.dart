part of cybersecurity_toolkit;

void bootstrapCybersecurityToolkit() {
  WidgetsFlutterBinding.ensureInitialized();
  SystemChrome.setSystemUIOverlayStyle(const SystemUiOverlayStyle(
    statusBarColor: Colors.transparent,
    statusBarIconBrightness: Brightness.light,
    systemNavigationBarColor: CyberPalette.background,
    systemNavigationBarIconBrightness: Brightness.light,
  ));
  runApp(const CybersecurityToolkitApp());
}

final GlobalKey<NavigatorState> navigatorKey = GlobalKey<NavigatorState>();

class CybersecurityToolkitApp extends StatefulWidget {
  const CybersecurityToolkitApp({super.key});

  @override
  State<CybersecurityToolkitApp> createState() => _CybersecurityToolkitAppState();
}

class _CybersecurityToolkitAppState extends State<CybersecurityToolkitApp> {
  static const MethodChannel _sharedIntakeChannel =
      MethodChannel('cybersecurity_toolkit/shared_intake');
  late AppLinks _appLinks;
  StreamSubscription<Uri>? _linkSubscription;
  String? _lastHandledUri;
  DateTime? _lastHandledAt;

  @override
  void initState() {
    super.initState();
    _initDeepLinks();
    _initSharedTextIntake();
  }

  Future<void> _initSharedTextIntake() async {
    _sharedIntakeChannel.setMethodCallHandler((call) async {
      if (call.method == 'onSharedText' && call.arguments is String) {
        final text = (call.arguments as String).trim();
        if (text.isNotEmpty) _openSharedText(text);
      }
    });
    if (!Platform.isAndroid) return;
    try {
      final initial =
          await _sharedIntakeChannel.invokeMethod<String>('consumeSharedText');
      if (initial != null && initial.trim().isNotEmpty) {
        _openSharedText(initial.trim());
      }
    } catch (_) {
      // Ignore gracefully when no shared text is queued.
    }
  }

  Future<void> _openSharedText(String text) async {
    await Future.delayed(const Duration(milliseconds: 350));
    final navigator = navigatorKey.currentState;
    if (navigator == null) return;
    navigator.push(
      MaterialPageRoute(
        builder: (_) => ScamAnalyzerPage(initialText: text),
      ),
    );
  }

  @override
  void dispose() {
    _linkSubscription?.cancel();
    super.dispose();
  }

  Future<void> _initDeepLinks() async {
    _appLinks = AppLinks();

    try {
      final initialUri = await _appLinks.getInitialAppLink();
      if (initialUri != null) await _handleIncomingLink(initialUri);
    } catch (_) {
      // The app remains usable even when Android provides no initial link.
    }

    _linkSubscription = _appLinks.uriLinkStream.listen(
      _handleIncomingLink,
      onError: (_) {
        // Link errors must not interrupt the rest of the application.
      },
    );
  }

  bool _isDuplicateLink(Uri uri) {
    final now = DateTime.now();
    final text = uri.toString();
    final duplicate = _lastHandledUri == text &&
        _lastHandledAt != null &&
        now.difference(_lastHandledAt!) < const Duration(seconds: 2);
    _lastHandledUri = text;
    _lastHandledAt = now;
    return duplicate;
  }

  Future<void> _handleIncomingLink(Uri uri) async {
    if (_isDuplicateLink(uri)) return;

    if (uri.scheme != 'http' && uri.scheme != 'https') return;
    final expandedUrl = await URLExpander.expandURL(uri.toString());

    await Future.delayed(const Duration(milliseconds: 350));
    final navigator = navigatorKey.currentState;
    if (navigator == null) return;
    navigator.push(
      MaterialPageRoute(
        builder: (_) => CheckURLPage(initialUrl: expandedUrl),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Cybersecurity Toolkit',
      debugShowCheckedModeBanner: false,
      navigatorKey: navigatorKey,
      theme: CyberTheme.dark,
      home: const CybersecurityToolkitHomePage(),
    );
  }
}
