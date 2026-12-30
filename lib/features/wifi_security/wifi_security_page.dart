part of cybersecurity_toolkit;

enum WiFiSecurityStrength { strong, moderate, weak, critical, unknown }

class WiFiSecurityAssessment {
  final String ssid;
  final String bssid;
  final String securityProtocol;
  final String authentication;
  final String encryption;
  final String capabilities;
  final String pmfStatus;
  final String wpsStatus;
  final String wifiStandard;
  final String band;
  final int channel;
  final int frequency;
  final int signalLevel;
  final String signalQuality;
  final String localIp;
  final String gatewayIp;
  final int score;
  final WiFiSecurityStrength strength;
  final List<String> strengths;
  final List<String> warnings;
  final List<String> recommendations;

  const WiFiSecurityAssessment({
    required this.ssid,
    required this.bssid,
    required this.securityProtocol,
    required this.authentication,
    required this.encryption,
    required this.capabilities,
    required this.pmfStatus,
    required this.wpsStatus,
    required this.wifiStandard,
    required this.band,
    required this.channel,
    required this.frequency,
    required this.signalLevel,
    required this.signalQuality,
    required this.localIp,
    required this.gatewayIp,
    required this.score,
    required this.strength,
    required this.strengths,
    required this.warnings,
    required this.recommendations,
  });

  String get strengthLabel {
    switch (strength) {
      case WiFiSecurityStrength.strong:
        return 'Strong';
      case WiFiSecurityStrength.moderate:
        return 'Moderate';
      case WiFiSecurityStrength.weak:
        return 'Weak';
      case WiFiSecurityStrength.critical:
        return 'Critical';
      case WiFiSecurityStrength.unknown:
        return 'Unknown';
    }
  }

  Map<String, dynamic> toJson() => {
        'feature': 'wifi_security',
        'ssid': ssid,
        'bssid': bssid,
        'security_protocol': securityProtocol,
        'authentication': authentication,
        'encryption': encryption,
        'capabilities': capabilities,
        'pmf_status': pmfStatus,
        'wps_status': wpsStatus,
        'wifi_standard': wifiStandard,
        'band': band,
        'channel': channel,
        'frequency': frequency,
        'signal_level': signalLevel,
        'signal_quality': signalQuality,
        'local_ip': localIp,
        'gateway_ip': gatewayIp,
        'score': score,
        'strength': strengthLabel,
        'strengths': strengths,
        'warnings': warnings,
        'recommendations': recommendations,
        'privacy_note':
            'Wi-Fi details were analyzed locally on this device and were not uploaded.',
      };

  factory WiFiSecurityAssessment.fromJson(Map<String, dynamic> json) {
    final strengthName = json['strength']?.toString().toLowerCase() ?? '';
    final strength = switch (strengthName) {
      'strong' => WiFiSecurityStrength.strong,
      'moderate' => WiFiSecurityStrength.moderate,
      'weak' => WiFiSecurityStrength.weak,
      'critical' => WiFiSecurityStrength.critical,
      _ => WiFiSecurityStrength.unknown,
    };

    List<String> readList(String key) => json[key] is List
        ? List<String>.from(
            (json[key] as List).map((value) => value.toString()))
        : <String>[];

    int readInt(String key, [int fallback = 0]) {
      final value = json[key];
      if (value is num) return value.toInt();
      return int.tryParse(value?.toString() ?? '') ?? fallback;
    }

    return WiFiSecurityAssessment(
      ssid: json['ssid']?.toString() ?? 'Unknown network',
      bssid: json['bssid']?.toString() ?? 'Unavailable',
      securityProtocol: json['security_protocol']?.toString() ?? 'Unknown',
      authentication: json['authentication']?.toString() ?? 'Unknown',
      encryption: json['encryption']?.toString() ?? 'Unknown',
      capabilities: json['capabilities']?.toString() ?? '',
      pmfStatus: json['pmf_status']?.toString() ?? 'Not advertised',
      wpsStatus: json['wps_status']?.toString() ?? 'Not advertised',
      wifiStandard: json['wifi_standard']?.toString() ?? 'Unknown',
      band: json['band']?.toString() ?? 'Unknown',
      channel: readInt('channel'),
      frequency: readInt('frequency'),
      signalLevel: readInt('signal_level', -127),
      signalQuality: json['signal_quality']?.toString() ?? 'Unknown',
      localIp: json['local_ip']?.toString() ?? 'Unavailable',
      gatewayIp: json['gateway_ip']?.toString() ?? 'Unavailable',
      score: readInt('score'),
      strength: strength,
      strengths: readList('strengths'),
      warnings: readList('warnings'),
      recommendations: readList('recommendations'),
    );
  }
}

class WiFiSecurityAnalyzer {
  static WiFiSecurityAssessment analyze({
    required String ssid,
    required String bssid,
    required String capabilities,
    required int signalLevel,
    required int frequency,
    required String wifiStandard,
    required String localIp,
    required String gatewayIp,
  }) {
    final caps = capabilities.toUpperCase();
    final strengths = <String>[];
    final warnings = <String>[];
    final recommendations = <String>[];

    bool containsAny(Iterable<String> values) =>
        values.any((value) => caps.contains(value));

    final hasWep = caps.contains('WEP');
    final hasSae = caps.contains('SAE');
    final hasPsk = caps.contains('PSK');
    final hasEap = caps.contains('EAP');
    final hasOwe = caps.contains('OWE');
    final hasDpp = caps.contains('DPP');
    final hasWpa2 = caps.contains('WPA2') || caps.contains('RSN');
    final hasWpa3Enterprise = hasEap &&
        containsAny(const [
          'WPA3',
          'EAP/SHA256',
          'EAP-SHA256',
          'EAP_SHA256',
          'FT/EAP-SHA384',
        ]);
    final hasWpa1 = RegExp(r'(^|\[|-)WPA(-|\])').hasMatch(caps) &&
        !caps.contains('WPA2') &&
        !caps.contains('WPA3');
    final hasTkip = caps.contains('TKIP');
    final hasCcmp = caps.contains('CCMP') || caps.contains('AES');
    final hasGcmp = caps.contains('GCMP');
    final hasSuiteB192 =
        containsAny(const ['SUITE_B_192', 'SUITE-B-192', 'EAP_SUITE_B_192']);
    final hasWps = caps.contains('WPS');
    final pmfRequired = containsAny(const ['MFPR', 'PMF_REQUIRED']);
    final pmfCapable = pmfRequired ||
        containsAny(const ['MFPC', 'PMF_CAPABLE', 'MFP_CAPABLE']);

    String protocol;
    String authentication;
    int score;

    if (hasSuiteB192) {
      protocol = 'WPA3-Enterprise 192-bit';
      authentication = 'Enterprise (802.1X / EAP)';
      score = 100;
      strengths.add('WPA3-Enterprise 192-bit security is advertised.');
    } else if (hasWpa3Enterprise) {
      protocol = 'WPA3-Enterprise';
      authentication = 'Enterprise (802.1X / EAP)';
      score = 96;
      strengths.add('WPA3 enterprise authentication is advertised.');
    } else if (hasSae && hasPsk) {
      protocol = 'WPA2/WPA3 Transitional';
      authentication = 'Personal (PSK / SAE)';
      score = 82;
      strengths.add('WPA3 SAE is available for compatible devices.');
      warnings.add(
          'Transition mode also permits WPA2 connections for older devices.');
      recommendations.add(
          'Use WPA3-only mode after all devices on the network support it.');
    } else if (hasSae) {
      protocol = 'WPA3-Personal';
      authentication = 'Personal (SAE)';
      score = 95;
      strengths.add(
          'WPA3 SAE provides stronger password authentication than legacy PSK modes.');
    } else if (hasOwe) {
      protocol = caps.contains('OWE_TRANSITION')
          ? 'Enhanced Open Transitional'
          : 'Enhanced Open (OWE)';
      authentication = 'Open access with encrypted traffic';
      score = caps.contains('OWE_TRANSITION') ? 62 : 70;
      strengths
          .add('OWE encrypts wireless traffic without requiring a password.');
      warnings.add(
          'Enhanced Open does not authenticate the network owner, so look-alike hotspots remain possible.');
      recommendations.add(
          'Confirm the network name with its owner and use HTTPS or a trusted VPN for sensitive activity.');
    } else if (hasEap && hasWpa2) {
      protocol = 'WPA2-Enterprise';
      authentication = 'Enterprise (802.1X / EAP)';
      score = 88;
      strengths.add('Enterprise authentication is enabled.');
    } else if (hasPsk && hasWpa2) {
      protocol = 'WPA2-Personal';
      authentication = 'Personal (Pre-Shared Key)';
      score = 80;
      strengths.add('WPA2 protection is enabled.');
      recommendations.add(
          'Upgrade to WPA3-Personal when the router and connected devices support it.');
    } else if (hasWpa2) {
      protocol = 'WPA2';
      authentication = 'Protected authentication (type not clearly advertised)';
      score = 72;
      strengths.add('WPA2/RSN protection is advertised.');
      recommendations.add(
          'Confirm in the router settings that AES/CCMP is used and upgrade to WPA3 when possible.');
    } else if (hasWpa1 || (hasPsk && !hasWpa2)) {
      protocol = 'WPA (Legacy)';
      authentication = hasEap ? 'Enterprise (EAP)' : 'Personal (PSK)';
      score = 38;
      warnings.add('Legacy WPA is outdated and should no longer be used.');
      recommendations.add(
          'Change the router security mode to WPA2-AES or, preferably, WPA3.');
    } else if (hasWep) {
      protocol = 'WEP';
      authentication = 'Legacy shared/open authentication';
      score = 10;
      warnings.add('WEP is obsolete and can be broken quickly.');
      recommendations.add(
          'Stop using this network until the router is changed to WPA2-AES or WPA3.');
    } else if (caps.trim().isEmpty) {
      protocol = 'Unknown';
      authentication = 'Unknown';
      score = 40;
      warnings.add(
          "Android did not provide the connected access point's capability data, so the security mode could not be verified.");
      recommendations.add(
          'Check the router settings directly and confirm that WPA2-AES or WPA3 is enabled.');
    } else {
      protocol = 'Open';
      authentication = 'None';
      score = 0;
      warnings
          .add('The network does not advertise password-based authentication.');
      warnings.add(
          'Nearby users may be able to observe unprotected local traffic.');
      recommendations.add(
          'Avoid sensitive activity. Use a trusted VPN, or connect to a WPA2/WPA3 protected network.');
    }

    if (hasDpp) {
      strengths.add(
          'Wi-Fi Easy Connect (DPP) is advertised for modern device onboarding.');
      score += 1;
    }

    String encryption;
    if (hasGcmp) {
      encryption = 'GCMP';
      strengths.add('Modern GCMP data encryption is advertised.');
      score += 3;
    } else if (hasCcmp) {
      encryption = 'AES/CCMP';
      strengths.add('AES/CCMP encryption is advertised.');
      score += 2;
    } else if (hasTkip) {
      encryption = 'TKIP';
      warnings.add('TKIP is a legacy cipher and weakens the network.');
      recommendations.add('Configure the router to use AES/CCMP only.');
      score = score > 45 ? 45 : score;
    } else if (hasWep) {
      encryption = 'WEP/RC4';
    } else if (hasOwe) {
      encryption = 'Individual wireless encryption (OWE)';
    } else if (protocol == 'Open') {
      encryption = 'None';
    } else {
      encryption = 'Not clearly advertised';
    }

    String pmfStatus;
    if (pmfRequired) {
      pmfStatus = 'Required';
      strengths.add('Protected Management Frames are advertised as required.');
      score += 3;
    } else if (pmfCapable) {
      pmfStatus = 'Capable / Optional';
      strengths.add('Protected Management Frames are supported.');
      score += 1;
    } else {
      pmfStatus = 'Not advertised';
      if (protocol.startsWith('WPA2')) {
        recommendations.add(
            'Enable Protected Management Frames (PMF/802.11w) if the router supports it.');
      }
    }

    final wpsStatus = hasWps ? 'Advertised' : 'Not advertised';
    if (hasWps) {
      warnings.add('Wi-Fi Protected Setup (WPS) is advertised by the router.');
      recommendations.add('Disable WPS if it is not needed.');
      score -= 5;
    } else if (protocol != 'Unknown' && protocol != 'Open') {
      strengths.add('WPS was not advertised in the scan result.');
    }

    score = score.clamp(0, 100).toInt();

    final strength = protocol == 'Unknown'
        ? WiFiSecurityStrength.unknown
        : score >= 85
            ? WiFiSecurityStrength.strong
            : score >= 60
                ? WiFiSecurityStrength.moderate
                : score >= 25
                    ? WiFiSecurityStrength.weak
                    : WiFiSecurityStrength.critical;

    if (strength == WiFiSecurityStrength.strong && warnings.isEmpty) {
      recommendations.add(
          'Keep the router firmware updated and continue using a long, unique Wi-Fi password.');
    }
    if (strength == WiFiSecurityStrength.moderate &&
        !recommendations.any((item) => item.contains('WPA3'))) {
      recommendations
          .add('Use WPA3 where possible and keep the router firmware updated.');
    }
    if (strength == WiFiSecurityStrength.weak ||
        strength == WiFiSecurityStrength.critical) {
      recommendations.add(
          'Use a long, unique router administrator password and install current firmware updates.');
    }

    final signalQuality = _signalQuality(signalLevel);
    final band = _bandFromFrequency(frequency);
    final channel = _channelFromFrequency(frequency);

    return WiFiSecurityAssessment(
      ssid: ssid,
      bssid: bssid,
      securityProtocol: protocol,
      authentication: authentication,
      encryption: encryption,
      capabilities: capabilities,
      pmfStatus: pmfStatus,
      wpsStatus: wpsStatus,
      wifiStandard: wifiStandard,
      band: band,
      channel: channel,
      frequency: frequency,
      signalLevel: signalLevel,
      signalQuality: signalQuality,
      localIp: localIp,
      gatewayIp: gatewayIp,
      score: score,
      strength: strength,
      strengths: _unique(strengths),
      warnings: _unique(warnings),
      recommendations: _unique(recommendations),
    );
  }

  static List<String> _unique(List<String> values) =>
      values.toSet().toList(growable: false);

  static String _signalQuality(int rssi) {
    if (rssi == -127 || rssi == 0) return 'Unknown';
    if (rssi >= -50) return 'Excellent';
    if (rssi >= -60) return 'Good';
    if (rssi >= -70) return 'Fair';
    return 'Weak';
  }

  static String _bandFromFrequency(int frequency) {
    if (frequency >= 2400 && frequency <= 2500) return '2.4 GHz';
    if (frequency >= 4900 && frequency <= 5900) return '5 GHz';
    if (frequency >= 5925 && frequency <= 7125) return '6 GHz';
    if (frequency >= 57000 && frequency <= 71000) return '60 GHz';
    return 'Unknown';
  }

  static int _channelFromFrequency(int frequency) {
    if (frequency == 2484) return 14;
    if (frequency >= 2412 && frequency <= 2472) {
      return ((frequency - 2407) / 5).round();
    }
    if (frequency >= 5000 && frequency <= 5900) {
      return ((frequency - 5000) / 5).round();
    }
    if (frequency == 5935) return 2;
    if (frequency >= 5955 && frequency <= 7115) {
      return ((frequency - 5950) / 5).round();
    }
    return 0;
  }
}

class WiFiSecurityPage extends StatefulWidget {
  const WiFiSecurityPage({super.key});

  @override
  State<WiFiSecurityPage> createState() => _WiFiSecurityPageState();
}

class _WiFiSecurityPageState extends State<WiFiSecurityPage>
    with WidgetsBindingObserver {
  bool _isLoading = true;
  bool _permissionPermanentlyDenied = false;
  bool _locationServiceDisabled = false;
  String? _errorMessage;
  WiFiSecurityAssessment? _assessment;
  final TextEditingController _wifiPasswordController = TextEditingController();
  final FlutterSecureStorage _secureStorage = FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
  );
  bool _showWifiPassword = false;
  bool _rememberWifiPassword = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _analyzeCurrentWiFi();
    });
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _wifiPasswordController.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed &&
        (_permissionPermanentlyDenied || _locationServiceDisabled)) {
      _analyzeCurrentWiFi();
    }
  }

  String _cleanSsid(String? value) {
    if (value == null) return '';
    var result = value.trim();
    if (result.length >= 2 && result.startsWith('"') && result.endsWith('"')) {
      result = result.substring(1, result.length - 1);
    }
    if (result.toLowerCase() == '<unknown ssid>') return '';
    return result;
  }

  bool _isUsableBssid(String? value) {
    if (value == null || value.trim().isEmpty) return false;
    final normalized = value.trim().toLowerCase();
    return normalized != '02:00:00:00:00:00' &&
        normalized != '00:00:00:00:00:00';
  }

  String _wifiStandardLabel(WiFiStandards standard) {
    switch (standard) {
      case WiFiStandards.legacy:
        return 'Wi-Fi Legacy (802.11a/b/g)';
      case WiFiStandards.n:
        return 'Wi-Fi 4 (802.11n)';
      case WiFiStandards.ac:
        return 'Wi-Fi 5 (802.11ac)';
      case WiFiStandards.ax:
        return 'Wi-Fi 6/6E (802.11ax)';
      case WiFiStandards.ad:
        return 'WiGig (802.11ad)';
      case WiFiStandards.unkown:
        return 'Unknown';
    }
  }

  String _wifiPasswordStorageKey(String ssid) {
    final digest = sha256.convert(utf8.encode(ssid)).toString();
    return 'wifi_password_$digest';
  }

  Future<String?> _readRememberedWifiPassword(String ssid) async {
    if (ssid.trim().isEmpty) return null;
    return _secureStorage.read(key: _wifiPasswordStorageKey(ssid));
  }

  Future<void> _saveWifiPasswordChoice() async {
    final assessment = _assessment;
    if (assessment == null) return;
    final password = _wifiPasswordController.text;
    final key = _wifiPasswordStorageKey(assessment.ssid);
    if (_rememberWifiPassword && password.isNotEmpty) {
      await _secureStorage.write(key: key, value: password);
    } else {
      await _secureStorage.delete(key: key);
    }
    if (!mounted) return;
    FocusScope.of(context).unfocus();
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          _rememberWifiPassword && password.isNotEmpty
              ? 'Password saved securely on this device.'
              : 'Password will only stay on this screen.',
        ),
      ),
    );
  }

  String _escapeWifiQrValue(String value) {
    return value
        .replaceAll('\\', '\\\\')
        .replaceAll(';', '\\;')
        .replaceAll(',', '\\,')
        .replaceAll(':', '\\:')
        .replaceAll('"', '\\"');
  }

  String _wifiQrType(WiFiSecurityAssessment assessment) {
    final protocol = assessment.securityProtocol.toUpperCase();
    if (protocol.contains('OPEN') || protocol.contains('NONE')) return 'nopass';
    if (protocol.contains('WEP')) return 'WEP';
    return 'WPA';
  }

  String _wifiQrData(WiFiSecurityAssessment assessment) {
    final type = _wifiQrType(assessment);
    final ssid = _escapeWifiQrValue(assessment.ssid);
    final password = _escapeWifiQrValue(_wifiPasswordController.text);
    if (type == 'nopass') return 'WIFI:T:nopass;S:$ssid;H:false;;';
    return 'WIFI:T:$type;S:$ssid;P:$password;H:false;;';
  }

  Future<bool> _requestRequiredPermissions() async {
    if (!Platform.isAndroid) return false;

    _permissionPermanentlyDenied = false;
    _locationServiceDisabled = false;

    var locationStatus = await Permission.locationWhenInUse.status;
    if (!locationStatus.isGranted) {
      locationStatus = await Permission.locationWhenInUse.request();
    }

    // Android 13+ exposes a dedicated nearby Wi-Fi permission. The location
    // permission is still requested because Android Wi-Fi scan results and
    // SSID/BSSID access can continue to require it on current Android builds.
    try {
      var nearbyStatus = await Permission.nearbyWifiDevices.status;
      if (!nearbyStatus.isGranted) {
        nearbyStatus = await Permission.nearbyWifiDevices.request();
      }
      if (nearbyStatus.isPermanentlyDenied) {
        _permissionPermanentlyDenied = true;
        return false;
      }
    } catch (_) {
      // Older Android versions do not expose this runtime permission.
    }

    if (locationStatus.isPermanentlyDenied) {
      _permissionPermanentlyDenied = true;
      return false;
    }
    if (!locationStatus.isGranted) return false;

    final serviceStatus = await Permission.locationWhenInUse.serviceStatus;
    if (!serviceStatus.isEnabled) {
      _locationServiceDisabled = true;
      return false;
    }

    return true;
  }

  Future<void> _analyzeCurrentWiFi() async {
    if (!mounted) return;
    setState(() {
      _isLoading = true;
      _errorMessage = null;
      _assessment = null;
    });

    try {
      if (!Platform.isAndroid) {
        throw const FormatException(
            'WiFi Security currently supports Android devices only.');
      }

      final permissionGranted = await _requestRequiredPermissions();
      if (!permissionGranted) {
        if (_permissionPermanentlyDenied) {
          throw const FormatException(
              'Wi-Fi details permission is permanently denied. Open app settings and allow Location and Nearby Wi-Fi access.');
        }
        if (_locationServiceDisabled) {
          throw const FormatException(
              'Location services are turned off. Android requires Location to be enabled before apps can read Wi-Fi scan details.');
        }
        throw const FormatException(
            'Location permission is required to identify the connected Wi-Fi network and inspect its advertised security settings.');
      }

      final networkInfo = NetworkInfo();
      final ssid = _cleanSsid(await networkInfo.getWifiName());
      final rawBssid = await networkInfo.getWifiBSSID();
      final bssid = _isUsableBssid(rawBssid) ? rawBssid!.trim() : '';
      final localIp = (await networkInfo.getWifiIP())?.trim() ?? '';
      final gatewayIp = (await networkInfo.getWifiGatewayIP())?.trim() ?? '';

      if (ssid.isEmpty && bssid.isEmpty) {
        throw const FormatException(
            'No active Wi-Fi connection was detected. Connect to a Wi-Fi network and try again.');
      }

      // Ask Android for a fresh scan when possible. If scanning is throttled,
      // getScannedResults still provides the latest results cached by Android.
      final canStart =
          await WiFiScan.instance.canStartScan(askPermissions: true);
      if (canStart == CanStartScan.yes) {
        await WiFiScan.instance.startScan();
        await Future.delayed(const Duration(seconds: 2));
      }

      final canGet =
          await WiFiScan.instance.canGetScannedResults(askPermissions: true);
      if (canGet != CanGetScannedResults.yes) {
        throw FormatException(
            'Android could not provide Wi-Fi scan results (${canGet.name}). Make sure Wi-Fi and Location are enabled, then try again.');
      }

      final accessPoints = await WiFiScan.instance.getScannedResults();
      WiFiAccessPoint? currentAccessPoint;

      if (bssid.isNotEmpty) {
        final targetBssid = bssid.toLowerCase();
        for (final accessPoint in accessPoints) {
          if (accessPoint.bssid.toLowerCase() == targetBssid) {
            currentAccessPoint = accessPoint;
            break;
          }
        }
      }

      if (currentAccessPoint == null && ssid.isNotEmpty) {
        final sameName = accessPoints
            .where((accessPoint) => _cleanSsid(accessPoint.ssid) == ssid)
            .toList();
        // Only use an SSID fallback when it identifies exactly one access
        // point. Choosing the strongest of several same-name networks could
        // accidentally analyze a different AP or an evil-twin hotspot.
        if (sameName.length == 1) {
          currentAccessPoint = sameName.first;
        }
      }

      final assessment = WiFiSecurityAnalyzer.analyze(
        ssid: ssid.isNotEmpty
            ? ssid
            : _cleanSsid(currentAccessPoint?.ssid).isNotEmpty
                ? _cleanSsid(currentAccessPoint?.ssid)
                : 'Connected Wi-Fi',
        bssid: bssid.isNotEmpty
            ? bssid
            : currentAccessPoint?.bssid ?? 'Unavailable',
        capabilities: currentAccessPoint?.capabilities ?? '',
        signalLevel: currentAccessPoint?.level ?? -127,
        frequency: currentAccessPoint?.frequency ?? 0,
        wifiStandard: currentAccessPoint == null
            ? 'Unknown'
            : _wifiStandardLabel(currentAccessPoint.standard),
        localIp: localIp.isNotEmpty ? localIp : 'Unavailable',
        gatewayIp: gatewayIp.isNotEmpty ? gatewayIp : 'Unavailable',
      );

      await HistoryManager.saveHistoryItem(
        HistoryItem(
          id: DateTime.now().microsecondsSinceEpoch.toString(),
          type: 'WiFi Security',
          name: assessment.ssid,
          verdict: assessment.strengthLabel,
          detectionStats:
              '${assessment.securityProtocol} • Security rating ${assessment.score}/100',
          timestamp: DateTime.now(),
          cacheUntil: DateTime.now(),
          fullData: assessment.toJson(),
        ),
      );

      final rememberedPassword =
          await _readRememberedWifiPassword(assessment.ssid);
      if (!mounted) return;
      setState(() {
        _assessment = assessment;
        _wifiPasswordController.text = rememberedPassword ?? '';
        _rememberWifiPassword = rememberedPassword?.isNotEmpty ?? false;
        _showWifiPassword = false;
        _isLoading = false;
      });
    } on FormatException catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = e.message;
        _isLoading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _errorMessage = 'Could not analyze the current Wi-Fi: ${e.toString()}';
        _isLoading = false;
      });
    }
  }

  Color _strengthColor(WiFiSecurityStrength strength) {
    switch (strength) {
      case WiFiSecurityStrength.strong:
        return Colors.green;
      case WiFiSecurityStrength.moderate:
        return Colors.orange;
      case WiFiSecurityStrength.weak:
        return Colors.deepOrange;
      case WiFiSecurityStrength.critical:
        return Colors.red;
      case WiFiSecurityStrength.unknown:
        return Colors.grey;
    }
  }

  IconData _strengthIcon(WiFiSecurityStrength strength) {
    switch (strength) {
      case WiFiSecurityStrength.strong:
        return Icons.verified_user;
      case WiFiSecurityStrength.moderate:
        return Icons.shield_outlined;
      case WiFiSecurityStrength.weak:
        return Icons.warning_amber_rounded;
      case WiFiSecurityStrength.critical:
        return Icons.gpp_bad;
      case WiFiSecurityStrength.unknown:
        return Icons.help_outline;
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: CyberPalette.background,
      appBar: AppBar(
        backgroundColor: CyberPalette.surface,
        title:
            const Text('WiFi Security', style: TextStyle(color: Colors.white)),
        leading: IconButton(
          icon: const Icon(Icons.arrow_back, color: Colors.white),
          onPressed: () => Navigator.pop(context),
        ),
        actions: [
          IconButton(
            tooltip: 'Analyze again',
            onPressed: _isLoading ? null : _analyzeCurrentWiFi,
            icon: const Icon(Icons.refresh, color: Colors.white),
          ),
        ],
      ),
      body: SafeArea(
        child: _isLoading
            ? _buildLoading()
            : _errorMessage != null
                ? _buildError()
                : _buildAssessment(_assessment!),
      ),
    );
  }

  Widget _buildLoading() {
    return const Center(
      child: Padding(
        padding: EdgeInsets.all(32),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            CircularProgressIndicator(color: CyberPalette.accent),
            SizedBox(height: 18),
            Text(
              'Analyzing the connected Wi-Fi...',
              style: TextStyle(color: Colors.white, fontSize: 16),
              textAlign: TextAlign.center,
            ),
            SizedBox(height: 8),
            Text(
              'Reading the network identity, signal and advertised security capabilities.',
              style: TextStyle(color: Colors.white60, fontSize: 13),
              textAlign: TextAlign.center,
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildError() {
    return SingleChildScrollView(
      padding: const EdgeInsets.all(24),
      child: Column(
        children: [
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(24),
            decoration: BoxDecoration(
              color: Colors.orange.withOpacity(0.1),
              borderRadius: BorderRadius.circular(16),
              border: Border.all(color: Colors.orange),
            ),
            child: Column(
              children: [
                const Icon(Icons.wifi_off, color: Colors.orange, size: 54),
                const SizedBox(height: 16),
                const Text(
                  'Wi-Fi analysis unavailable',
                  style: TextStyle(
                    color: Colors.white,
                    fontSize: 20,
                    fontWeight: FontWeight.bold,
                  ),
                ),
                const SizedBox(height: 10),
                Text(
                  _errorMessage!,
                  style: const TextStyle(
                      color: Colors.white70, fontSize: 14, height: 1.45),
                  textAlign: TextAlign.center,
                ),
              ],
            ),
          ),
          const SizedBox(height: 20),
          if (_permissionPermanentlyDenied)
            SizedBox(
              width: double.infinity,
              child: ElevatedButton.icon(
                onPressed: openAppSettings,
                icon: const Icon(Icons.settings, color: Colors.white),
                label: const Text('Open App Settings',
                    style: TextStyle(color: Colors.white)),
                style: ElevatedButton.styleFrom(
                  backgroundColor: CyberPalette.accent,
                  padding: const EdgeInsets.symmetric(vertical: 14),
                ),
              ),
            ),
          if (_permissionPermanentlyDenied) const SizedBox(height: 12),
          SizedBox(
            width: double.infinity,
            child: OutlinedButton.icon(
              onPressed: _analyzeCurrentWiFi,
              icon: const Icon(Icons.refresh),
              label: const Text('Try Again'),
              style: OutlinedButton.styleFrom(
                foregroundColor: Colors.white,
                side: const BorderSide(color: Colors.white30),
                padding: const EdgeInsets.symmetric(vertical: 14),
              ),
            ),
          ),
          if (_locationServiceDisabled) ...[
            const SizedBox(height: 16),
            const Text(
              'Turn on Location from Android Quick Settings or Settings, then return and tap Try Again.',
              style: TextStyle(color: Colors.white54, fontSize: 12),
              textAlign: TextAlign.center,
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildAssessment(WiFiSecurityAssessment assessment) {
    final color = _strengthColor(assessment.strength);
    return RefreshIndicator(
      onRefresh: _analyzeCurrentWiFi,
      color: CyberPalette.accent,
      child: ListView(
        physics: const AlwaysScrollableScrollPhysics(),
        padding: const EdgeInsets.all(24),
        children: [
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(22),
            decoration: BoxDecoration(
              color: color.withOpacity(0.13),
              borderRadius: BorderRadius.circular(16),
              border: Border.all(color: color, width: 1.5),
            ),
            child: Column(
              children: [
                Icon(_strengthIcon(assessment.strength),
                    color: color, size: 58),
                const SizedBox(height: 12),
                Text(
                  '${assessment.strengthLabel} Wi-Fi Security',
                  style: TextStyle(
                    color: color,
                    fontSize: 22,
                    fontWeight: FontWeight.bold,
                  ),
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: 8),
                Text(
                  'Security rating: ${assessment.score}/100',
                  style: const TextStyle(color: Colors.white, fontSize: 16),
                ),
                const SizedBox(height: 6),
                Text(
                  assessment.securityProtocol,
                  style: const TextStyle(color: Colors.white70, fontSize: 14),
                ),
              ],
            ),
          ),
          const SizedBox(height: 24),
          _sectionTitle('Current Network'),
          const SizedBox(height: 12),
          _card(
            children: [
              _infoRow(Icons.wifi, 'Network name', assessment.ssid),
              _divider(),
              _infoRow(Icons.router_outlined, 'Access point (BSSID)',
                  assessment.bssid),
              _divider(),
              _infoRow(Icons.lan_outlined, 'Local IP', assessment.localIp),
              _divider(),
              _infoRow(Icons.alt_route, 'Gateway', assessment.gatewayIp),
            ],
          ),
          const SizedBox(height: 24),
          _sectionTitle('Share this Wi-Fi'),
          const SizedBox(height: 12),
          _buildWifiSharingCard(assessment),
          const SizedBox(height: 24),
          _sectionTitle('Wireless Details'),
          const SizedBox(height: 12),
          _card(
            children: [
              _infoRow(Icons.security, 'Security protocol',
                  assessment.securityProtocol),
              _divider(),
              _infoRow(Icons.key, 'Authentication', assessment.authentication),
              _divider(),
              _infoRow(Icons.enhanced_encryption, 'Encryption',
                  assessment.encryption),
              _divider(),
              _infoRow(Icons.shield_outlined, 'Protected management frames',
                  assessment.pmfStatus),
              _divider(),
              _infoRow(
                  Icons.settings_input_antenna, 'WPS', assessment.wpsStatus),
              _divider(),
              _infoRow(Icons.network_wifi, 'Wi-Fi standard',
                  assessment.wifiStandard),
              _divider(),
              _infoRow(
                  Icons.cell_tower,
                  'Band and channel',
                  assessment.channel > 0
                      ? '${assessment.band} • Channel ${assessment.channel}'
                      : assessment.band),
              _divider(),
              _infoRow(
                  Icons.signal_wifi_4_bar,
                  'Signal',
                  assessment.signalLevel == -127
                      ? 'Unknown'
                      : '${assessment.signalQuality} (${assessment.signalLevel} dBm)'),
            ],
          ),
          if (assessment.strengths.isNotEmpty) ...[
            const SizedBox(height: 24),
            _sectionTitle('What is protecting this network'),
            const SizedBox(height: 12),
            _messageList(
              assessment.strengths,
              color: Colors.green,
              icon: Icons.check_circle_outline,
            ),
          ],
          if (assessment.warnings.isNotEmpty) ...[
            const SizedBox(height: 24),
            _sectionTitle('Security concerns'),
            const SizedBox(height: 12),
            _messageList(
              assessment.warnings,
              color: assessment.strength == WiFiSecurityStrength.critical
                  ? Colors.red
                  : Colors.orange,
              icon: Icons.warning_amber_rounded,
            ),
          ],
          if (assessment.recommendations.isNotEmpty) ...[
            const SizedBox(height: 24),
            _sectionTitle('How to improve security'),
            const SizedBox(height: 12),
            _messageList(
              assessment.recommendations,
              color: CyberPalette.accent,
              icon: Icons.tips_and_updates_outlined,
            ),
          ],
          const SizedBox(height: 24),
          Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: CyberPalette.surface,
              borderRadius: BorderRadius.circular(14),
            ),
            child: const Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(Icons.info_outline, color: CyberPalette.accent, size: 20),
                SizedBox(width: 10),
                Expanded(
                  child: Text(
                    'This assessment uses information advertised by the access point. Android cannot reliably reveal the router firmware status, administrator password, client isolation, DNS configuration or every PMF/WPS setting. A strong result reduces risk but does not guarantee that the router or local network is completely secure.',
                    style: TextStyle(
                        color: Colors.white60, fontSize: 12, height: 1.45),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          const Center(
            child: Text(
              'Analyzed locally • Wi-Fi details are not uploaded',
              style: TextStyle(color: Colors.white38, fontSize: 11),
            ),
          ),
          const SizedBox(height: 24),
        ],
      ),
    );
  }

  Widget _buildWifiSharingCard(WiFiSecurityAssessment assessment) {
    final isOpenNetwork = _wifiQrType(assessment) == 'nopass';
    final canShowQr = isOpenNetwork || _wifiPasswordController.text.isNotEmpty;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(17),
      decoration: BoxDecoration(
        color: CyberPalette.surface,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: CyberPalette.outline.withOpacity(0.6)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(
                Icons.info_outline_rounded,
                color: CyberPalette.cyan,
                size: 20,
              ),
              SizedBox(width: 10),
              Expanded(
                child: Text(
                  'Android does not let normal apps read a saved Wi-Fi password. Enter it once here to show it and create a QR code. The password is not uploaded or added to history.',
                  style: TextStyle(
                    color: CyberPalette.textSecondary,
                    fontSize: 12,
                    height: 1.45,
                  ),
                ),
              ),
            ],
          ),
          if (!isOpenNetwork) ...[
            const SizedBox(height: 16),
            TextField(
              controller: _wifiPasswordController,
              obscureText: !_showWifiPassword,
              enableSuggestions: false,
              autocorrect: false,
              keyboardType: TextInputType.visiblePassword,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                labelText: 'Wi-Fi password',
                hintText: 'Enter the password for ${assessment.ssid}',
                prefixIcon: const Icon(Icons.key_rounded),
                suffixIcon: IconButton(
                  tooltip:
                      _showWifiPassword ? 'Hide password' : 'Show password',
                  onPressed: () => setState(
                    () => _showWifiPassword = !_showWifiPassword,
                  ),
                  icon: Icon(
                    _showWifiPassword
                        ? Icons.visibility_off_outlined
                        : Icons.visibility_outlined,
                  ),
                ),
              ),
            ),
            const SizedBox(height: 8),
            SwitchListTile.adaptive(
              contentPadding: EdgeInsets.zero,
              value: _rememberWifiPassword,
              onChanged: (value) => setState(
                () => _rememberWifiPassword = value,
              ),
              title: const Text(
                'Remember on this device',
                style: TextStyle(
                  color: CyberPalette.textPrimary,
                  fontSize: 13,
                  fontWeight: FontWeight.w700,
                ),
              ),
              subtitle: const Text(
                'Stored using Android encrypted storage. Leave this off on a shared phone.',
                style: TextStyle(
                  color: CyberPalette.textSecondary,
                  fontSize: 11,
                  height: 1.35,
                ),
              ),
            ),
            const SizedBox(height: 4),
            SizedBox(
              width: double.infinity,
              child: OutlinedButton.icon(
                onPressed: _saveWifiPasswordChoice,
                icon: const Icon(Icons.lock_outline_rounded),
                label: const Text('Apply privacy choice'),
              ),
            ),
          ],
          const SizedBox(height: 16),
          if (canShowQr)
            Center(
              child: Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: Colors.white,
                  borderRadius: BorderRadius.circular(16),
                ),
                child: QrImageView(
                  data: _wifiQrData(assessment),
                  version: QrVersions.auto,
                  size: 184,
                  backgroundColor: Colors.white,
                  errorCorrectionLevel: QrErrorCorrectLevel.M,
                ),
              ),
            )
          else
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(15),
              decoration: BoxDecoration(
                color: CyberPalette.backgroundAlt,
                borderRadius: BorderRadius.circular(14),
              ),
              child: const Text(
                'Enter the Wi-Fi password to create a scannable connection QR code.',
                textAlign: TextAlign.center,
                style: TextStyle(
                  color: CyberPalette.textSecondary,
                  fontSize: 12,
                ),
              ),
            ),
          const SizedBox(height: 12),
          SizedBox(
            width: double.infinity,
            child: TextButton.icon(
              onPressed: DeviceInspectionService.openWifiSettings,
              icon: const Icon(Icons.settings_outlined),
              label: const Text('Open Android Wi-Fi settings'),
            ),
          ),
        ],
      ),
    );
  }

  Widget _sectionTitle(String title) => Text(
        title,
        style: const TextStyle(
          color: Colors.white,
          fontSize: 18,
          fontWeight: FontWeight.w600,
        ),
      );

  Widget _card({required List<Widget> children}) => Container(
        width: double.infinity,
        padding: const EdgeInsets.all(16),
        decoration: BoxDecoration(
          color: CyberPalette.surface,
          borderRadius: BorderRadius.circular(14),
        ),
        child: Column(children: children),
      );

  Widget _divider() => const Divider(color: Colors.white12, height: 24);

  Widget _infoRow(IconData icon, String label, String value) => Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, color: Colors.white54, size: 20),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(label,
                    style:
                        const TextStyle(color: Colors.white54, fontSize: 11)),
                const SizedBox(height: 4),
                SelectableText(
                  value,
                  style: const TextStyle(color: Colors.white, fontSize: 14),
                ),
              ],
            ),
          ),
        ],
      );

  Widget _messageList(List<String> messages,
      {required Color color, required IconData icon}) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: color.withOpacity(0.08),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: color.withOpacity(0.45)),
      ),
      child: Column(
        children: messages
            .map((message) => Padding(
                  padding: const EdgeInsets.symmetric(vertical: 6),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(icon, color: color, size: 19),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          message,
                          style: const TextStyle(
                              color: Colors.white70, fontSize: 13, height: 1.4),
                        ),
                      ),
                    ],
                  ),
                ))
            .toList(),
      ),
    );
  }
}

class WiFiSecurityHistoryDetailPage extends StatelessWidget {
  final HistoryItem item;

  const WiFiSecurityHistoryDetailPage({super.key, required this.item});

  Color _strengthColor(WiFiSecurityStrength strength) {
    switch (strength) {
      case WiFiSecurityStrength.strong:
        return Colors.green;
      case WiFiSecurityStrength.moderate:
        return Colors.orange;
      case WiFiSecurityStrength.weak:
        return Colors.deepOrange;
      case WiFiSecurityStrength.critical:
        return Colors.red;
      case WiFiSecurityStrength.unknown:
        return Colors.grey;
    }
  }

  @override
  Widget build(BuildContext context) {
    final assessment = WiFiSecurityAssessment.fromJson(
        Map<String, dynamic>.from(item.fullData ?? <String, dynamic>{}));
    final color = _strengthColor(assessment.strength);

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
                      const Icon(Icons.wifi_lock,
                          color: Colors.white, size: 48),
                      const Spacer(),
                      const SizedBox(width: 48),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Text(
                    '${assessment.strengthLabel} Wi-Fi Security',
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 25,
                      fontWeight: FontWeight.bold,
                    ),
                    textAlign: TextAlign.center,
                  ),
                  const SizedBox(height: 6),
                  Text(
                    '${assessment.securityProtocol} • ${assessment.score}/100',
                    style: const TextStyle(color: Colors.white, fontSize: 14),
                    textAlign: TextAlign.center,
                  ),
                ],
              ),
            ),
            Expanded(
              child: ListView(
                padding: const EdgeInsets.all(24),
                children: [
                  _detailCard('Network name', assessment.ssid),
                  const SizedBox(height: 12),
                  _detailCard('Access point (BSSID)', assessment.bssid),
                  const SizedBox(height: 12),
                  _detailCard('Security protocol', assessment.securityProtocol),
                  const SizedBox(height: 12),
                  _detailCard('Authentication', assessment.authentication),
                  const SizedBox(height: 12),
                  _detailCard('Encryption', assessment.encryption),
                  const SizedBox(height: 12),
                  _detailCard(
                      'Protected management frames', assessment.pmfStatus),
                  const SizedBox(height: 12),
                  _detailCard('WPS', assessment.wpsStatus),
                  const SizedBox(height: 12),
                  _detailCard('Wireless connection',
                      '${assessment.wifiStandard}\n${assessment.band}${assessment.channel > 0 ? ' • Channel ${assessment.channel}' : ''}\nSignal: ${assessment.signalQuality}${assessment.signalLevel == -127 ? '' : ' (${assessment.signalLevel} dBm)'}'),
                  const SizedBox(height: 12),
                  _detailCard('Local network',
                      'IP: ${assessment.localIp}\nGateway: ${assessment.gatewayIp}'),
                  const SizedBox(height: 12),
                  _detailCard('Analyzed',
                      DateFormat('MMMM d, y - h:mm a').format(item.timestamp)),
                  if (assessment.strengths.isNotEmpty) ...[
                    const SizedBox(height: 24),
                    _listSection('Security strengths', assessment.strengths,
                        Colors.green, Icons.check_circle_outline),
                  ],
                  if (assessment.warnings.isNotEmpty) ...[
                    const SizedBox(height: 24),
                    _listSection('Security concerns', assessment.warnings,
                        Colors.orange, Icons.warning_amber_rounded),
                  ],
                  if (assessment.recommendations.isNotEmpty) ...[
                    const SizedBox(height: 24),
                    _listSection('Recommendations', assessment.recommendations,
                        CyberPalette.accent, Icons.tips_and_updates_outlined),
                  ],
                  const SizedBox(height: 24),
                  const Text(
                    'This result was generated from access-point information available to Android and saved only in local app history.',
                    style: TextStyle(
                        color: Colors.white38, fontSize: 11, height: 1.4),
                    textAlign: TextAlign.center,
                  ),
                  const SizedBox(height: 30),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _detailCard(String title, String value) => Container(
        width: double.infinity,
        padding: const EdgeInsets.all(16),
        decoration: BoxDecoration(
          color: CyberPalette.surface,
          borderRadius: BorderRadius.circular(14),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(title,
                style: const TextStyle(
                    color: Colors.white54,
                    fontSize: 11,
                    fontWeight: FontWeight.w600)),
            const SizedBox(height: 7),
            SelectableText(value,
                style: const TextStyle(
                    color: Colors.white, fontSize: 14, height: 1.4)),
          ],
        ),
      );

  Widget _listSection(
          String title, List<String> values, Color color, IconData icon) =>
      Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(title,
              style: const TextStyle(
                  color: Colors.white,
                  fontSize: 18,
                  fontWeight: FontWeight.w600)),
          const SizedBox(height: 12),
          Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: color.withOpacity(0.08),
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: color.withOpacity(0.45)),
            ),
            child: Column(
              children: values
                  .map((value) => Padding(
                        padding: const EdgeInsets.symmetric(vertical: 5),
                        child: Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Icon(icon, color: color, size: 18),
                            const SizedBox(width: 9),
                            Expanded(
                              child: Text(value,
                                  style: const TextStyle(
                                      color: Colors.white70,
                                      fontSize: 13,
                                      height: 1.4)),
                            ),
                          ],
                        ),
                      ))
                  .toList(),
            ),
          ),
        ],
      );
}
