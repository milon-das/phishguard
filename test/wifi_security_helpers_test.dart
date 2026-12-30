import 'package:flutter_test/flutter_test.dart';
import 'package:cybersecurity_toolkit/app.dart';

void main() {
  group('WiFiSecurityHelpers network classification', () {
    test('maps Android Wi-Fi standard integers including Wi-Fi 7 (802.11be)', () {
      expect(
        WiFiSecurityHelpers.wifiStandardFromAndroidInt(8, 'Unknown'),
        'Wi-Fi 7 (802.11be)',
      );
      expect(
        WiFiSecurityHelpers.wifiStandardFromAndroidInt(6, 'Unknown'),
        'Wi-Fi 6 / 6E (802.11ax)',
      );
      expect(
        WiFiSecurityHelpers.wifiStandardFromAndroidInt(0, 'Wi-Fi 5 (802.11ac)'),
        'Wi-Fi 5 (802.11ac)',
      );
    });

    test('detects private/reserved IPv4 accurately', () {
      expect(WiFiSecurityHelpers.isPrivateOrReservedIpv4('192.168.1.1'), isTrue);
      expect(WiFiSecurityHelpers.isPrivateOrReservedIpv4('10.0.0.5'), isTrue);
      expect(WiFiSecurityHelpers.isPrivateOrReservedIpv4('172.16.0.1'), isTrue);
      expect(WiFiSecurityHelpers.isPrivateOrReservedIpv4('127.0.0.1'), isTrue);
      expect(WiFiSecurityHelpers.isPrivateOrReservedIpv4('100.64.0.1'), isTrue);
      expect(WiFiSecurityHelpers.isPrivateOrReservedIpv4('1.1.1.1'), isFalse);
      expect(WiFiSecurityHelpers.isPrivateOrReservedIpv4('8.8.8.8'), isFalse);
      expect(WiFiSecurityHelpers.isPrivateOrReservedIpv4('999.1.1.1'), isFalse);
      expect(WiFiSecurityHelpers.isPrivateOrReservedIpv4('not-an-ip'), isFalse);
    });

    test('classifies DNS servers into known public, local, and custom', () {
      final result = WiFiSecurityHelpers.classifyDnsServers([
        '192.168.1.1',
        '1.1.1.1',
        '203.0.113.55',
        '1.1.1.1', // duplicate ignored
        '',
      ]);
      expect(result.length, 3);
      expect(result[0].classification, 'local');
      expect(result[1].classification, 'known_public');
      expect(result[1].label, 'Cloudflare DNS');
      expect(result[2].classification, 'unknown_custom');
    });
  });

  group('WiFiSecurityHelpers Evil Twin & baseline downgrade detection', () {
    test('flags Evil Twin when same SSID mixes WPA2/WPA3 with Open', () {
      final twin = WiFiSecurityHelpers.analyzeNearbyTwins(
        connectedSsid: 'CoffeeShop',
        connectedBssid: 'aa:bb:cc:11:22:33',
        connectedProtocol: 'WPA3-Personal',
        allNearby: const [
          NearbyWiFiEntry(
            ssid: 'CoffeeShop',
            bssid: 'aa:bb:cc:11:22:33',
            capabilities: '[WPA3-SAE][CCMP]',
            level: -50,
            frequency: 5180,
            protocol: 'WPA3-Personal',
            score: 95,
            isConnected: true,
            possibleEvilTwin: false,
          ),
          NearbyWiFiEntry(
            ssid: 'CoffeeShop',
            bssid: 'de:ad:be:ef:00:01',
            capabilities: '[ESS]',
            level: -40,
            frequency: 2412,
            protocol: 'Open',
            score: 0,
            isConnected: false,
            possibleEvilTwin: false,
          ),
        ],
      );
      expect(twin.possibleEvilTwin, isTrue);
      expect(twin.likelyMesh, isFalse);
      expect(twin.findings.first, contains('Evil Twin'));
    });

    test('treats matching-security same-SSID APs as normal mesh', () {
      final twin = WiFiSecurityHelpers.analyzeNearbyTwins(
        connectedSsid: 'HomeMesh',
        connectedBssid: 'aa:bb:cc:11:22:33',
        connectedProtocol: 'WPA2-Personal',
        allNearby: const [
          NearbyWiFiEntry(
            ssid: 'HomeMesh',
            bssid: 'aa:bb:cc:11:22:33',
            capabilities: '[WPA2-PSK-CCMP]',
            level: -45,
            frequency: 5180,
            protocol: 'WPA2-Personal',
            score: 82,
            isConnected: true,
            possibleEvilTwin: false,
          ),
          NearbyWiFiEntry(
            ssid: 'HomeMesh',
            bssid: 'aa:bb:cc:11:22:44',
            capabilities: '[WPA2-PSK-CCMP]',
            level: -65,
            frequency: 2437,
            protocol: 'WPA2-Personal',
            score: 82,
            isConnected: false,
            possibleEvilTwin: false,
          ),
        ],
      );
      expect(twin.possibleEvilTwin, isFalse);
      expect(twin.likelyMesh, isTrue);
    });

    test('detects protocol downgrade, TKIP weakening, gateway and BSSID change', () {
      final downgraded = WiFiSecurityAnalyzer.analyze(
        ssid: 'HomeWiFi',
        bssid: '11:22:33:44:55:99',
        capabilities: '[WPA-PSK-TKIP]',
        signalLevel: -55,
        frequency: 2412,
        wifiStandard: 'Wi-Fi 4 (802.11n)',
        localIp: '192.168.10.20',
        gatewayIp: '192.168.10.1',
      );
      final warnings = WiFiSecurityHelpers.compareWithBaseline(
        current: downgraded,
        baseline: {
          'security_protocol': 'WPA3-Personal',
          'encryption': 'AES/CCMP',
          'gateway_ip': '192.168.1.1',
          'bssid': 'aa:bb:cc:dd:ee:ff',
        },
        isTrustedPin: true,
      );
      expect(warnings.any((w) => w.contains('Security downgrade')), isTrue);
      expect(warnings.any((w) => w.contains('Encryption weakened')), isTrue);
      expect(warnings.any((w) => w.contains('gateway changed')), isTrue);
      expect(warnings.any((w) => w.contains('BSSID')), isTrue);
    });

    test('computes plain-English verdict honestly (VPN vs Private DNS vs proxy)', () {
      final open = WiFiSecurityAnalyzer.analyze(
        ssid: 'AirportFree',
        bssid: '00:11:22:33:44:55',
        capabilities: '[ESS]',
        signalLevel: -60,
        frequency: 2437,
        wifiStandard: 'Wi-Fi 5 (802.11ac)',
        localIp: '10.0.0.5',
        gatewayIp: '10.0.0.1',
      );

      final unsafeVerdict = WiFiSecurityHelpers.computePlainEnglishVerdict(
        assessment: open,
        connection: const NetworkConnectionSecurity(vpnActive: false),
        twinAnalysis: const TwinAnalysisResult(),
        downgradeWarnings: const [],
      );
      expect(unsafeVerdict.bankingTone, 'danger');
      expect(unsafeVerdict.snoopingTone, 'danger');
      expect(unsafeVerdict.snoopingLabel, 'No — unencrypted Wi-Fi');

      final vpnVerdict = WiFiSecurityHelpers.computePlainEnglishVerdict(
        assessment: open,
        connection: const NetworkConnectionSecurity(vpnActive: true),
        twinAnalysis: const TwinAnalysisResult(),
        downgradeWarnings: const [],
      );
      expect(vpnVerdict.bankingTone, 'good');
      expect(vpnVerdict.browsingTone, 'good');

      final proxyVerdict = WiFiSecurityHelpers.computePlainEnglishVerdict(
        assessment: open,
        connection: const NetworkConnectionSecurity(
          httpProxyHost: '10.0.0.99',
          httpProxyPort: 8080,
        ),
        twinAnalysis: const TwinAnalysisResult(),
        downgradeWarnings: const [],
      );
      expect(proxyVerdict.browsingTone, 'danger');

      final dotVerdict = WiFiSecurityHelpers.computePlainEnglishVerdict(
        assessment: WiFiSecurityAnalyzer.analyze(
          ssid: 'Home',
          bssid: 'aa:bb:cc:dd:ee:ff',
          capabilities: '[WPA3-SAE][CCMP][MFPR]',
          signalLevel: -45,
          frequency: 5180,
          wifiStandard: 'Wi-Fi 6 / 6E (802.11ax)',
          localIp: '192.168.1.10',
          gatewayIp: '192.168.1.1',
        ),
        connection: const NetworkConnectionSecurity(
          privateDnsActive: true,
          privateDnsServerName: 'dns.google',
        ),
        twinAnalysis: const TwinAnalysisResult(),
        downgradeWarnings: const [],
      );
      expect(dotVerdict.bankingTone, 'good');
      expect(dotVerdict.browsingLabel, contains('SNI still visible'));
    });

    test('handles empty capabilities / legacy JSON backwards-compatibility', () {
      final legacy = WiFiSecurityAssessment.fromJson({
        'ssid': 'OldNet',
        'security_protocol': 'WPA2-Personal',
        'strength': 'Strong',
        'score': 82,
      });
      expect(legacy.connectionJson, isNull);
      expect(legacy.downgradeWarnings, isEmpty);
      expect(legacy.possibleEvilTwin, isFalse);

      final parsed = NetworkConnectionSecurity.fromMap(const {});
      expect(parsed.hasHttpProxy, isFalse);
      expect(parsed.dnsServers, isEmpty);
      expect(parsed.vpnActive, isFalse);
    });
  });
}
