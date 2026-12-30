part of cybersecurity_toolkit;

class NetworkConnectionSecurity {
  final bool vpnActive;
  final bool wifiConnected;
  final bool captivePortal;
  final bool validated;
  final bool metered;
  final bool privateDnsActive;
  final String privateDnsServerName;
  final List<String> dnsServers;
  final String httpProxyHost;
  final int httpProxyPort;
  final String httpProxyPac;
  final String routeGateway;
  final String localLinkIp;
  final int wifiStandardInt;
  final int linkSpeedMbps;
  final int frequencyMhz;

  const NetworkConnectionSecurity({
    this.vpnActive = false,
    this.wifiConnected = false,
    this.captivePortal = false,
    this.validated = true,
    this.metered = false,
    this.privateDnsActive = false,
    this.privateDnsServerName = '',
    this.dnsServers = const <String>[],
    this.httpProxyHost = '',
    this.httpProxyPort = -1,
    this.httpProxyPac = '',
    this.routeGateway = '',
    this.localLinkIp = '',
    this.wifiStandardInt = 0,
    this.linkSpeedMbps = -1,
    this.frequencyMhz = 0,
  });

  bool get hasHttpProxy =>
      httpProxyHost.trim().isNotEmpty || httpProxyPac.trim().isNotEmpty;

  factory NetworkConnectionSecurity.fromMap(Map<dynamic, dynamic> map) {
    int asInt(dynamic v, [int fallback = 0]) =>
        v is num ? v.toInt() : int.tryParse('$v') ?? fallback;
    final rawDns = map['dnsServers'];
    final dns = rawDns is List
        ? rawDns.map((e) => '$e'.trim()).where((e) => e.isNotEmpty).toList()
        : <String>[];
    return NetworkConnectionSecurity(
      vpnActive: map['vpnActive'] == true,
      wifiConnected: map['wifiConnected'] == true,
      captivePortal: map['captivePortal'] == true,
      validated: map['validated'] != false,
      metered: map['metered'] == true,
      privateDnsActive: map['privateDnsActive'] == true,
      privateDnsServerName: '${map['privateDnsServerName'] ?? ''}'.trim(),
      dnsServers: dns,
      httpProxyHost: '${map['httpProxyHost'] ?? ''}'.trim(),
      httpProxyPort: asInt(map['httpProxyPort'], -1),
      httpProxyPac: '${map['httpProxyPac'] ?? ''}'.trim(),
      routeGateway: '${map['routeGateway'] ?? ''}'.trim(),
      localLinkIp: '${map['localLinkIp'] ?? ''}'.trim(),
      wifiStandardInt: asInt(map['wifiStandardInt']),
      linkSpeedMbps: asInt(map['linkSpeedMbps'], -1),
      frequencyMhz: asInt(map['frequencyMhz']),
    );
  }

  Map<String, dynamic> toJson() => {
        'vpn_active': vpnActive,
        'wifi_connected': wifiConnected,
        'captive_portal': captivePortal,
        'validated': validated,
        'metered': metered,
        'private_dns_active': privateDnsActive,
        'private_dns_server_name': privateDnsServerName,
        'dns_servers': dnsServers,
        'http_proxy_host': httpProxyHost,
        'http_proxy_port': httpProxyPort,
        'http_proxy_pac': httpProxyPac,
        'route_gateway': routeGateway,
        'local_link_ip': localLinkIp,
        'wifi_standard_int': wifiStandardInt,
        'link_speed_mbps': linkSpeedMbps,
        'frequency_mhz': frequencyMhz,
      };
}

class NearbyWiFiEntry {
  final String ssid;
  final String bssid;
  final String capabilities;
  final int level;
  final int frequency;
  final String protocol;
  final int score;
  final bool isConnected;
  final bool possibleEvilTwin;

  const NearbyWiFiEntry({
    required this.ssid,
    required this.bssid,
    required this.capabilities,
    required this.level,
    required this.frequency,
    required this.protocol,
    required this.score,
    required this.isConnected,
    required this.possibleEvilTwin,
  });
}

class TwinAnalysisResult {
  final int matchingApCount;
  final bool likelyMesh;
  final bool possibleEvilTwin;
  final List<String> findings;

  const TwinAnalysisResult({
    this.matchingApCount = 1,
    this.likelyMesh = false,
    this.possibleEvilTwin = false,
    this.findings = const <String>[],
  });
}

class DnsServerInfo {
  final String address;
  final String classification; // local, known_public, unknown_custom
  final String label;

  const DnsServerInfo({
    required this.address,
    required this.classification,
    required this.label,
  });
}

class ActiveProbeResult {
  final bool tlsOk;
  final bool tlsIntercepted;
  final bool captiveRedirectDetected;
  final String tlsDetail;

  final bool dnsChecked;
  final bool dnsMismatch;
  final bool dnsReturnedPrivateIp;
  final String dnsDetail;

  final bool gatewayChecked;
  final bool gatewayTelnetOpen;
  final bool gatewayHttpOpen;
  final bool gatewayHttpsOpen;
  final String gatewayDetail;

  const ActiveProbeResult({
    required this.tlsOk,
    required this.tlsIntercepted,
    required this.captiveRedirectDetected,
    required this.tlsDetail,
    required this.dnsChecked,
    required this.dnsMismatch,
    required this.dnsReturnedPrivateIp,
    required this.dnsDetail,
    required this.gatewayChecked,
    required this.gatewayTelnetOpen,
    required this.gatewayHttpOpen,
    required this.gatewayHttpsOpen,
    required this.gatewayDetail,
  });

  bool get hasWarning =>
      tlsIntercepted ||
      captiveRedirectDetected ||
      dnsMismatch ||
      dnsReturnedPrivateIp ||
      gatewayTelnetOpen ||
      gatewayHttpOpen;
}

class PlainEnglishWiFiVerdict {
  final String bankingLabel;
  final String bankingTone; // good, caution, danger
  final String browsingLabel;
  final String browsingTone;
  final String snoopingLabel;
  final String snoopingTone;

  const PlainEnglishWiFiVerdict({
    required this.bankingLabel,
    required this.bankingTone,
    required this.browsingLabel,
    required this.browsingTone,
    required this.snoopingLabel,
    required this.snoopingTone,
  });
}

class WiFiSecurityHelpers {
  static const String _pinnedNetworksKey = 'wifi_trusted_pins_v1';

  static const Map<String, String> _knownPublicDns = <String, String>{
    '1.1.1.1': 'Cloudflare DNS',
    '1.0.0.1': 'Cloudflare DNS',
    '1.1.1.2': 'Cloudflare Security DNS',
    '1.0.0.2': 'Cloudflare Security DNS',
    '8.8.8.8': 'Google DNS',
    '8.8.4.4': 'Google DNS',
    '9.9.9.9': 'Quad9 Security DNS',
    '149.112.112.112': 'Quad9 Security DNS',
    '208.67.222.222': 'OpenDNS',
    '208.67.220.220': 'OpenDNS',
    '94.140.14.14': 'AdGuard DNS',
    '94.140.15.15': 'AdGuard DNS',
    '76.76.2.0': 'Control D DNS',
    '76.76.10.0': 'Control D DNS',
    '2606:4700:4700::1111': 'Cloudflare DNS (IPv6)',
    '2606:4700:4700::1001': 'Cloudflare DNS (IPv6)',
    '2001:4860:4860::8888': 'Google DNS (IPv6)',
    '2001:4860:4860::8844': 'Google DNS (IPv6)',
    '2620:fe::fe': 'Quad9 DNS (IPv6)',
    '2620:fe::9': 'Quad9 DNS (IPv6)',
  };

  /// Maps Android WifiInfo.getWifiStandard() integers, including Wi-Fi 7 (8).
  static String wifiStandardFromAndroidInt(int standardInt, String fallback) {
    switch (standardInt) {
      case 1:
        return 'Wi-Fi Legacy (802.11a/b/g)';
      case 4:
        return 'Wi-Fi 4 (802.11n)';
      case 5:
        return 'Wi-Fi 5 (802.11ac)';
      case 6:
        return 'Wi-Fi 6 / 6E (802.11ax)';
      case 7:
        return 'WiGig (802.11ad)';
      case 8:
        return 'Wi-Fi 7 (802.11be)';
      default:
        return fallback;
    }
  }

  static bool isPrivateOrReservedIpv4(String ip) {
    final parts = ip.trim().split('.');
    if (parts.length != 4) return false;
    final octets = parts.map(int.tryParse).toList();
    if (octets.any((o) => o == null || o < 0 || o > 255)) return false;
    final a = octets[0]!;
    final b = octets[1]!;
    if (a == 10 || a == 127 || a == 0) return true;
    if (a == 192 && b == 168) return true;
    if (a == 172 && b >= 16 && b <= 31) return true;
    if (a == 169 && b == 254) return true;
    if (a == 100 && b >= 64 && b <= 127) return true; // CGNAT
    return false;
  }

  static bool _isLocalIpv6(String ip) {
    final lower = ip.trim().toLowerCase();
    return lower.startsWith('fe80:') ||
        lower.startsWith('fc') ||
        lower.startsWith('fd') ||
        lower == '::1';
  }

  static List<DnsServerInfo> classifyDnsServers(List<String> servers) {
    final out = <DnsServerInfo>[];
    final seen = <String>{};
    for (final raw in servers) {
      final ip = raw.trim();
      if (ip.isEmpty || !seen.add(ip.toLowerCase())) continue;
      final lower = ip.toLowerCase();
      if (_knownPublicDns.containsKey(lower)) {
        out.add(DnsServerInfo(
          address: ip,
          classification: 'known_public',
          label: _knownPublicDns[lower]!,
        ));
      } else if (isPrivateOrReservedIpv4(ip) || _isLocalIpv6(ip)) {
        out.add(DnsServerInfo(
          address: ip,
          classification: 'local',
          label: 'Router / local network DNS',
        ));
      } else {
        out.add(DnsServerInfo(
          address: ip,
          classification: 'unknown_custom',
          label: 'ISP or unrecognized custom DNS',
        ));
      }
    }
    return out;
  }

  /// Compares all nearby APs sharing the connected SSID to distinguish normal
  /// mesh routers from suspicious security-mismatch Evil Twin hotspots.
  static TwinAnalysisResult analyzeNearbyTwins({
    required String connectedSsid,
    required String connectedBssid,
    required String connectedProtocol,
    required List<NearbyWiFiEntry> allNearby,
  }) {
    final targetSsid = connectedSsid.trim();
    if (targetSsid.isEmpty) return const TwinAnalysisResult();

    final matches = allNearby
        .where((ap) => ap.ssid.trim() == targetSsid)
        .toList();
    if (matches.length <= 1) {
      return TwinAnalysisResult(matchingApCount: matches.length);
    }

    String securityFamily(String protocol) {
      final p = protocol.toUpperCase();
      if (p.contains('WPA3-ENTERPRISE') || p.contains('WPA2-ENTERPRISE')) {
        return 'ENTERPRISE';
      }
      if (p.contains('WPA3') || p.contains('SAE')) return 'WPA3';
      if (p.contains('WPA2')) return 'WPA2';
      if (p.contains('OWE')) return 'OWE';
      if (p.contains('WPA ')) return 'WPA1';
      if (p.contains('WEP')) return 'WEP';
      if (p.contains('OPEN')) return 'OPEN';
      return 'UNKNOWN';
    }

    final baseFamily = securityFamily(connectedProtocol);
    final families = matches.map((ap) => securityFamily(ap.protocol)).toSet();
    final hasDowngradeTwin = matches.any((ap) {
      final f = securityFamily(ap.protocol);
      if (f == baseFamily || f == 'UNKNOWN' || baseFamily == 'UNKNOWN') {
        return false;
      }
      // WPA2 + WPA3 with the same name is sometimes dual-band/transition,
      // but Open/WEP/WPA1 paired with WPA2/WPA3 is a major Evil Twin indicator.
      if ((f == 'OPEN' || f == 'WEP' || f == 'WPA1') &&
          (baseFamily == 'WPA2' ||
              baseFamily == 'WPA3' ||
              baseFamily == 'ENTERPRISE')) {
        return true;
      }
      if ((baseFamily == 'OPEN' || baseFamily == 'WEP' || baseFamily == 'WPA1') &&
          (f == 'WPA2' || f == 'WPA3' || f == 'ENTERPRISE')) {
        return true;
      }
      return false;
    });

    if (hasDowngradeTwin) {
      return TwinAnalysisResult(
        matchingApCount: matches.length,
        likelyMesh: false,
        possibleEvilTwin: true,
        findings: [
          'Detected ${matches.length} nearby access points named "$targetSsid" using mismatched security modes (${families.join(', ')}). This is a common Evil Twin / downgrade trap.',
        ],
      );
    }

    final mixedModern = families.length > 1;
    return TwinAnalysisResult(
      matchingApCount: matches.length,
      likelyMesh: true,
      possibleEvilTwin: false,
      findings: [
        mixedModern
            ? '${matches.length} access points share "$targetSsid" (${families.join(', ')}). Often a multi-band router or mixed mesh — verify if unexpected.'
            : '${matches.length} access points share "$targetSsid" with matching security. Typical of a mesh or office Wi-Fi.',
      ],
    );
  }

  static int _protocolRank(String protocol) {
    final p = protocol.toUpperCase();
    if (p.contains('192-BIT')) return 6;
    if (p.contains('WPA3-ENTERPRISE')) return 5;
    if (p.contains('WPA3-PERSONAL')) return 5;
    if (p.contains('TRANSITIONAL') && p.contains('WPA3')) return 4;
    if (p.contains('WPA2-ENTERPRISE')) return 4;
    if (p.contains('WPA2')) return 3;
    if (p.contains('OWE')) return 2;
    if (p.contains('WPA ')) return 1;
    return 0;
  }

  /// Compares the current scan against a trusted pin or previous scan to detect
  /// silent protocol downgrades, cipher weakening, or changed gateway/MAC.
  static List<String> compareWithBaseline({
    required WiFiSecurityAssessment current,
    required Map<String, dynamic> baseline,
    required bool isTrustedPin,
  }) {
    final warnings = <String>[];
    final label = isTrustedPin ? 'pinned trusted network' : 'previous scan';

    final prevProtocol = baseline['security_protocol']?.toString() ?? '';
    if (prevProtocol.isNotEmpty &&
        prevProtocol != 'Unknown' &&
        current.securityProtocol != 'Unknown') {
      if (_protocolRank(current.securityProtocol) <
          _protocolRank(prevProtocol)) {
        warnings.add(
          'Security downgrade vs $label: dropped from $prevProtocol to ${current.securityProtocol}.',
        );
      }
    }

    final prevEnc = baseline['encryption']?.toString().toUpperCase() ?? '';
    final curEnc = current.encryption.toUpperCase();
    if ((prevEnc.contains('AES') || prevEnc.contains('GCMP')) &&
        (curEnc.contains('TKIP') || curEnc.contains('WEP') || curEnc == 'NONE')) {
      warnings.add(
        'Encryption weakened vs $label: changed from ${baseline['encryption']} to ${current.encryption}.',
      );
    }

    final prevGateway = baseline['gateway_ip']?.toString() ?? '';
    if (prevGateway.isNotEmpty &&
        prevGateway != 'Unavailable' &&
        current.gatewayIp != 'Unavailable' &&
        current.gatewayIp != prevGateway) {
      warnings.add(
        'Router gateway changed vs $label: was $prevGateway, now ${current.gatewayIp}.',
      );
    }

    if (isTrustedPin) {
      final prevBssid = baseline['bssid']?.toString().toLowerCase() ?? '';
      final curBssid = current.bssid.toLowerCase();
      if (prevBssid.isNotEmpty &&
          prevBssid != 'unavailable' &&
          curBssid != 'unavailable' &&
          prevBssid != curBssid) {
        warnings.add(
          'Different access point MAC (BSSID) than your pinned router ($prevBssid → $curBssid). Expected only if you added a mesh node or replaced your router.',
        );
      }
    }

    return warnings;
  }

  static PlainEnglishWiFiVerdict computePlainEnglishVerdict({
    required WiFiSecurityAssessment assessment,
    required NetworkConnectionSecurity connection,
    required TwinAnalysisResult twinAnalysis,
    required List<String> downgradeWarnings,
  }) {
    final hasCriticalProblem =
        assessment.strength == WiFiSecurityStrength.critical ||
            assessment.strength == WiFiSecurityStrength.weak ||
            twinAnalysis.possibleEvilTwin ||
            connection.hasHttpProxy ||
            downgradeWarnings.any((w) => w.startsWith('Security downgrade'));

    final String bankingLabel;
    final String bankingTone;
    if (connection.vpnActive && !twinAnalysis.possibleEvilTwin && !connection.hasHttpProxy) {
      bankingLabel = 'Protected by VPN';
      bankingTone = 'good';
    } else if (hasCriticalProblem) {
      bankingLabel = connection.vpnActive ? 'Use caution (VPN on)' : 'Avoid — use mobile data';
      bankingTone = connection.vpnActive ? 'caution' : 'danger';
    } else if (connection.captivePortal ||
        assessment.strength == WiFiSecurityStrength.moderate ||
        assessment.strength == WiFiSecurityStrength.unknown) {
      bankingLabel = 'OK with HTTPS / VPN safer';
      bankingTone = 'caution';
    } else {
      bankingLabel = 'Yes (normal banking safe)';
      bankingTone = 'good';
    }

    final String browsingLabel;
    final String browsingTone;
    if (connection.vpnActive) {
      browsingLabel = 'Hidden from Wi-Fi owner (VPN)';
      browsingTone = 'good';
    } else if (connection.hasHttpProxy) {
      browsingLabel = 'Visible — HTTP proxy active';
      browsingTone = 'danger';
    } else if (connection.privateDnsActive) {
      browsingLabel = 'DNS hidden (domain SNI still visible)';
      browsingTone = 'caution';
    } else {
      browsingLabel = 'Site names visible to Wi-Fi owner';
      browsingTone = 'caution';
    }

    final String snoopingLabel;
    final String snoopingTone;
    if (twinAnalysis.possibleEvilTwin) {
      snoopingLabel = 'No — possible fake hotspot';
      snoopingTone = 'danger';
    } else if (assessment.securityProtocol == 'Open' ||
        assessment.securityProtocol == 'WEP') {
      snoopingLabel = 'No — unencrypted Wi-Fi';
      snoopingTone = 'danger';
    } else if (assessment.securityProtocol.contains('WPA3')) {
      snoopingLabel = 'Very well protected (WPA3)';
      snoopingTone = 'good';
    } else if (assessment.securityProtocol.contains('WPA2') ||
        assessment.securityProtocol.contains('OWE')) {
      snoopingLabel = 'Encrypted against passersby';
      snoopingTone = 'good';
    } else {
      snoopingLabel = 'Could not verify encryption';
      snoopingTone = 'caution';
    }

    return PlainEnglishWiFiVerdict(
      bankingLabel: bankingLabel,
      bankingTone: bankingTone,
      browsingLabel: browsingLabel,
      browsingTone: browsingTone,
      snoopingLabel: snoopingLabel,
      snoopingTone: snoopingTone,
    );
  }

  static String _pinKeyForSsid(String ssid) {
    return sha256.convert(utf8.encode(ssid.trim().toLowerCase())).toString();
  }

  static Future<Map<String, dynamic>?> getTrustedPin(String ssid) async {
    if (ssid.trim().isEmpty) return null;
    try {
      final prefs = await SharedPreferences.getInstance();
      final raw = prefs.getString(_pinnedNetworksKey);
      if (raw == null || raw.isEmpty) return null;
      final decoded = json.decode(raw);
      if (decoded is! Map) return null;
      final entry = decoded[_pinKeyForSsid(ssid)];
      if (entry is Map) return Map<String, dynamic>.from(entry);
    } catch (_) {
      // Ignore corrupt local preferences cleanly.
    }
    return null;
  }

  static Future<void> setTrustedPin(WiFiSecurityAssessment assessment) async {
    final prefs = await SharedPreferences.getInstance();
    final map = <String, dynamic>{};
    try {
      final raw = prefs.getString(_pinnedNetworksKey);
      if (raw != null && raw.isNotEmpty) {
        final decoded = json.decode(raw);
        if (decoded is Map) map.addAll(Map<String, dynamic>.from(decoded));
      }
    } catch (_) {}
    map[_pinKeyForSsid(assessment.ssid)] = {
      'ssid': assessment.ssid,
      'bssid': assessment.bssid,
      'security_protocol': assessment.securityProtocol,
      'encryption': assessment.encryption,
      'gateway_ip': assessment.gatewayIp,
      'pinned_at': DateTime.now().toIso8601String(),
    };
    await prefs.setString(_pinnedNetworksKey, json.encode(map));
  }

  static Future<void> removeTrustedPin(String ssid) async {
    final prefs = await SharedPreferences.getInstance();
    try {
      final raw = prefs.getString(_pinnedNetworksKey);
      if (raw == null || raw.isEmpty) return;
      final decoded = json.decode(raw);
      if (decoded is! Map) return;
      final map = Map<String, dynamic>.from(decoded);
      map.remove(_pinKeyForSsid(ssid));
      await prefs.setString(_pinnedNetworksKey, json.encode(map));
    } catch (_) {}
  }

  /// Safe, opt-in on-demand active interception checks:
  /// 1. Strict TLS certificate / captive-portal redirect probe.
  /// 2. System DNS vs Cloudflare DoH hijack sanity check.
  /// 3. Local-only router Telnet (23) / HTTP (80) / HTTPS (443) admin probe.
  static Future<ActiveProbeResult> runActiveNetworkProbes({
    required String gatewayIp,
  }) async {
    final results = await Future.wait<Map<String, dynamic>>([
      _probeTlsIntegrity(),
      _probeDnsHijack(),
      _probeGatewayAdminPorts(gatewayIp),
    ]);

    final tls = results[0];
    final dns = results[1];
    final gw = results[2];

    return ActiveProbeResult(
      tlsOk: tls['ok'] == true,
      tlsIntercepted: tls['intercepted'] == true,
      captiveRedirectDetected: tls['captive_redirect'] == true,
      tlsDetail: tls['detail']?.toString() ?? 'Skipped',
      dnsChecked: dns['checked'] == true,
      dnsMismatch: dns['mismatch'] == true,
      dnsReturnedPrivateIp: dns['private_ip'] == true,
      dnsDetail: dns['detail']?.toString() ?? 'Skipped',
      gatewayChecked: gw['checked'] == true,
      gatewayTelnetOpen: gw['telnet'] == true,
      gatewayHttpOpen: gw['http'] == true,
      gatewayHttpsOpen: gw['https'] == true,
      gatewayDetail: gw['detail']?.toString() ?? 'Skipped',
    );
  }

  static Future<Map<String, dynamic>> _probeTlsIntegrity() async {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 4);
    try {
      final request = await client
          .getUrl(Uri.parse('https://connectivitycheck.gstatic.com/generate_204'))
          .timeout(const Duration(seconds: 4));
      request.followRedirects = false;
      final response = await request.close().timeout(const Duration(seconds: 4));
      await response.drain<void>();
      if (response.statusCode == 204) {
        return {
          'ok': true,
          'intercepted': false,
          'captive_redirect': false,
          'detail': 'Verified valid HTTPS certificate with no redirect or captive hijack.',
        };
      }
      if (response.statusCode >= 300 && response.statusCode < 400) {
        return {
          'ok': false,
          'intercepted': false,
          'captive_redirect': true,
          'detail': 'Unexpected redirect (HTTP ${response.statusCode}) — possible captive portal or traffic interception.',
        };
      }
      return {
        'ok': false,
        'intercepted': false,
        'captive_redirect': true,
        'detail': 'Expected HTTP 204 but got ${response.statusCode} — network may be modifying web responses.',
      };
    } on HandshakeException {
      return {
        'ok': false,
        'intercepted': true,
        'captive_redirect': false,
        'detail': 'TLS certificate verification FAILED — possible HTTPS interception or rogue captive portal!',
      };
    } on SocketException {
      return {
        'ok': false,
        'intercepted': false,
        'captive_redirect': false,
        'detail': 'Could not reach test server (offline or blocked).',
      };
    } catch (_) {
      return {
        'ok': false,
        'intercepted': false,
        'captive_redirect': false,
        'detail': 'HTTPS probe timed out.',
      };
    } finally {
      client.close(force: true);
    }
  }

  static Future<Map<String, dynamic>> _probeDnsHijack() async {
    try {
      final systemLookups = await InternetAddress.lookup(
        'example.com',
        type: InternetAddressType.IPv4,
      ).timeout(const Duration(seconds: 4));
      final systemIps = systemLookups.map((a) => a.address).toSet();
      if (systemIps.isEmpty) {
        return {'checked': false, 'detail': 'System DNS returned no IPv4 records.'};
      }

      final privateIp = systemIps.any(isPrivateOrReservedIpv4);
      if (privateIp) {
        return {
          'checked': true,
          'mismatch': true,
          'private_ip': true,
          'detail': 'System DNS mapped example.com to a private/local IP (${systemIps.join(', ')}) — strong sign of DNS hijacking or captive portal.',
        };
      }

      // Compare against Cloudflare DNS-over-HTTPS (strict TLS).
      final response = await http.get(
        Uri.parse('https://cloudflare-dns.com/dns-query?name=example.com&type=A'),
        headers: const {'Accept': 'application/dns-json'},
      ).timeout(const Duration(seconds: 4));
      if (response.statusCode != 200) {
        return {
          'checked': true,
          'mismatch': false,
          'private_ip': false,
          'detail': 'System DNS returned public IP(s): ${systemIps.join(', ')} (DoH cross-check unavailable).',
        };
      }

      final decoded = json.decode(response.body);
      final dohIps = <String>{};
      if (decoded is Map && decoded['Answer'] is List) {
        for (final ans in decoded['Answer'] as List) {
          if (ans is Map && ans['type'] == 1 && ans['data'] != null) {
            dohIps.add(ans['data'].toString().trim());
          }
        }
      }
      if (dohIps.isEmpty) {
        return {
          'checked': true,
          'mismatch': false,
          'private_ip': false,
          'detail': 'System DNS returned public IP(s): ${systemIps.join(', ')}.',
        };
      }

      final overlap = systemIps.intersection(dohIps);
      if (overlap.isEmpty) {
        return {
          'checked': true,
          'mismatch': true,
          'private_ip': false,
          'detail': 'System DNS (${systemIps.join(', ')}) differs from Cloudflare DoH (${dohIps.join(', ')}). This can indicate CDN routing or DNS interception.',
        };
      }

      return {
        'checked': true,
        'mismatch': false,
        'private_ip': false,
        'detail': 'System DNS matches encrypted DoH (${overlap.first}).',
      };
    } catch (_) {
      return {'checked': false, 'detail': 'DNS hijack check could not complete (offline or timed out).'};
    }
  }

  static Future<bool> _isPortOpen(String host, int port) async {
    Socket? socket;
    try {
      socket = await Socket.connect(
        host,
        port,
        timeout: const Duration(milliseconds: 800),
      );
      return true;
    } catch (_) {
      return false;
    } finally {
      socket?.destroy();
    }
  }

  static Future<Map<String, dynamic>> _probeGatewayAdminPorts(String gatewayIp) async {
    final ip = gatewayIp.trim();
    if (ip.isEmpty || ip == 'Unavailable' || !isPrivateOrReservedIpv4(ip)) {
      return {
        'checked': false,
        'telnet': false,
        'http': false,
        'https': false,
        'detail': 'Gateway IP unavailable or non-local — skipped LAN router check.',
      };
    }

    final ports = await Future.wait<bool>([
      _isPortOpen(ip, 23),
      _isPortOpen(ip, 80),
      _isPortOpen(ip, 443),
    ]);
    final telnet = ports[0];
    final httpOpen = ports[1];
    final httpsOpen = ports[2];

    if (telnet) {
      return {
        'checked': true,
        'telnet': true,
        'http': httpOpen,
        'https': httpsOpen,
        'detail': 'Router gateway ($ip) has insecure Telnet (port 23) open — disable Telnet in router settings.',
      };
    }
    if (httpOpen && !httpsOpen) {
      return {
        'checked': true,
        'telnet': false,
        'http': true,
        'https': false,
        'detail': 'Router admin responds on unencrypted HTTP (port 80) without HTTPS (443). Change the default admin password and avoid managing it over untrusted Wi-Fi.',
      };
    }
    if (httpOpen && httpsOpen) {
      return {
        'checked': true,
        'telnet': false,
        'http': true,
        'https': true,
        'detail': 'Router responds on both HTTP (80) and HTTPS (443). Prefer HTTPS when opening router settings.',
      };
    }
    if (httpsOpen) {
      return {
        'checked': true,
        'telnet': false,
        'http': false,
        'https': true,
        'detail': 'Router admin uses encrypted HTTPS (port 443).',
      };
    }
    return {
      'checked': true,
      'telnet': false,
      'http': false,
      'https': false,
      'detail': 'No open HTTP, HTTPS, or Telnet admin ports detected on $ip.',
    };
  }
}
