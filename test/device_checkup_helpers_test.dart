import 'package:flutter_test/flutter_test.dart';
import 'package:cybersecurity_toolkit/app.dart';

void main() {
  group('DeviceCheckupHelpers.securityPatchAgeDays', () {
    test('calculates valid patch age and handles invalid/blank strings', () {
      final ref = DateTime(2026, 12, 31);
      expect(
        DeviceCheckupHelpers.securityPatchAgeDays('2026-12-01', now: ref),
        30,
      );
      expect(
        DeviceCheckupHelpers.securityPatchAgeDays('2026-01-01', now: ref),
        364,
      );
      expect(DeviceCheckupHelpers.securityPatchAgeDays('', now: ref), isNull);
      expect(DeviceCheckupHelpers.securityPatchAgeDays('unknown', now: ref), isNull);
    });
  });

  group('DeviceCheckupHelpers.evaluate', () {
    test('reports Healthy score on well-configured device', () {
      final report = DeviceCheckupHelpers.evaluate(
        nativeCheckup: {
          'manufacturer': 'Google',
          'model': 'Pixel 9',
          'release': '16',
          'sdkInt': 36,
          'securityPatch': '2026-12-05',
          'screenLockEnabled': true,
          'developerOptionsEnabled': false,
          'usbDebuggingEnabled': false,
          'nfcSupported': true,
          'nfcEnabled': false,
          'testKeysBuild': false,
          'suBinaryPresent': false,
          'vpnActive': true,
          'privateDnsActive': true,
          'advancedProtectionSupported': true,
          'advancedProtectionEnabled': true,
        },
        highControlAppsCount: 0,
        sideloadedAppsCount: 0,
        now: DateTime(2026, 12, 31),
      );
      expect(report.score, 100);
      expect(report.overallLabel, 'Healthy');
      expect(report.attentionCount, 0);
    });

    test('flags missing screen lock, old patch, ADB, NFC ON, root, and high-control apps', () {
      final report = DeviceCheckupHelpers.evaluate(
        nativeCheckup: {
          'manufacturer': 'Acme',
          'model': 'Phone X',
          'release': '13',
          'sdkInt': 33,
          'securityPatch': '2025-01-01',
          'screenLockEnabled': false,
          'developerOptionsEnabled': true,
          'usbDebuggingEnabled': true,
          'nfcSupported': true,
          'nfcEnabled': true,
          'testKeysBuild': true,
          'suBinaryPresent': true,
          'vpnActive': false,
          'privateDnsActive': false,
        },
        highControlAppsCount: 2,
        sideloadedAppsCount: 3,
        now: DateTime(2026, 12, 31),
      );
      expect(report.score < 40, isTrue);
      expect(report.attentionCount >= 4, isTrue);
      expect(report.items.first.id, 'screen_lock');
      expect(report.items.first.status, CheckupItemStatus.critical);
      expect(report.items.any((i) => i.id == 'usb_debugging'), isTrue);
      expect(report.items.any((i) => i.id == 'nfc'), isTrue);
      expect(report.items.any((i) => i.id == 'integrity'), isTrue);
    });
  });

  group('DeviceCheckupHelpers.inspectClipboardText', () {
    test('detects empty, ClickFix command, crypto address, URL, secret token, and plain text', () {
      expect(DeviceCheckupHelpers.inspectClipboardText('').empty, isTrue);

      final cf = DeviceCheckupHelpers.inspectClipboardText(
        'powershell -enc ZQBjAGgAbwA= | iex',
      );
      expect(cf.suspicious, isTrue);
      expect(cf.category, 'clickfix');

      final btc = DeviceCheckupHelpers.inspectClipboardText(
        'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080',
      );
      expect(btc.category, 'crypto');

      final url = DeviceCheckupHelpers.inspectClipboardText('https://example.com');
      expect(url.category, 'url');

      final secret = DeviceCheckupHelpers.inspectClipboardText('AbCdEfGhIjKlMnOpQrSt');
      expect(secret.category, 'long_secret');
      expect(secret.preview.contains('••••••'), isTrue);

      final plain = DeviceCheckupHelpers.inspectClipboardText('hello world');
      expect(plain.category, 'safe_text');
    });
  });
}
