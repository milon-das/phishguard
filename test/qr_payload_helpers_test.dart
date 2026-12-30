import 'package:flutter_test/flutter_test.dart';
import 'package:cybersecurity_toolkit/app.dart';

void main() {
  group('QrPayloadHelpers.inspect', () {
    test('blocks javascript, vbscript, data, intent, content, smb, and file QR schemes', () {
      for (final payload in [
        'javascript:alert(1)',
        'vbscript:msgbox(1)',
        'data:text/html;base64,PHNjcmlwdD4=',
        'intent://scan/#Intent;scheme=app;end',
        'content://com.android.contacts/data',
        'smb://evil.local/share',
        'file:///etc/passwd',
      ]) {
        final parsed = QrPayloadHelpers.inspect(payload);
        expect(parsed.type, QrPayloadType.dangerousScheme, reason: payload);
        expect(parsed.riskLevel, 'danger', reason: payload);
        expect(parsed.allowDirectOpen, isFalse, reason: payload);
      }
    });

    test('blocks USSD and call-forwarding tel: codes', () {
      for (final payload in [
        'tel:*21*1234567890#',
        'tel:%2A67%2A1234567890%23',
        'tel:#31#5551234',
      ]) {
        final parsed = QrPayloadHelpers.inspect(payload);
        expect(parsed.type, QrPayloadType.dangerousScheme, reason: payload);
        expect(parsed.riskLevel, 'danger', reason: payload);
        expect(parsed.allowDirectOpen, isFalse, reason: payload);
      }
    });

    test('parses escaped WIFI QR and warns on Open/WEP', () {
      final wpa = QrPayloadHelpers.inspect(
        r'WIFI:T:WPA;S:Cafe\;WiFi;P:Secret\:123;;',
      );
      expect(wpa.type, QrPayloadType.wifi);
      expect(wpa.riskLevel, 'safe');
      expect(wpa.details['Network'], 'Cafe;WiFi');
      expect(wpa.details['Password'], 'Secret:123');

      final open = QrPayloadHelpers.inspect('WIFI:T:nopass;S:FreeAirport;;');
      expect(open.riskLevel, 'danger');
      expect(open.warnings.first, contains('OPEN'));

      final wep = QrPayloadHelpers.inspect('WIFI:T:WEP;S:OldRouter;P:12345;;');
      expect(wep.riskLevel, 'danger');
    });

    test('parses UPI payment QR and highlights pre-filled amount', () {
      final upi = QrPayloadHelpers.inspect(
        'upi://pay?pa=shop@upi&pn=CoffeeShop&am=450&cu=INR',
      );
      expect(upi.type, QrPayloadType.upiPayment);
      expect(upi.riskLevel, 'caution');
      expect(upi.details['Payee ID'], 'shop@upi');
      expect(upi.details['Amount'], '450 INR');
      expect(upi.warnings.any((w) => w.contains('450 INR')), isTrue);
    });

    test('parses crypto payment QR cleanly', () {
      final btc = QrPayloadHelpers.inspect(
        'bitcoin:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa?amount=0.5',
      );
      expect(btc.type, QrPayloadType.cryptoPayment);
      expect(btc.details['Network'], 'Bitcoin');
      expect(btc.details['Amount'], '0.5');
    });

    test('flags dangerous URL QR patterns (APK, @ trick, Punycode, shortener)', () {
      final apk = QrPayloadHelpers.inspect('https://bad.top/update.apk');
      expect(apk.riskLevel, 'danger');

      final at = QrPayloadHelpers.inspect('https://google.com@evil.xyz/login');
      expect(at.riskLevel, 'danger');

      final puny = QrPayloadHelpers.inspect('https://xn--pple-43d.com/');
      expect(puny.riskLevel, 'danger');

      final short = QrPayloadHelpers.inspect('https://bit.ly/3xyz');
      expect(short.warnings.any((w) => w.contains('Shortened')), isTrue);
    });

    test('detects ClickFix text embedded inside plain-text QR', () {
      final qr = QrPayloadHelpers.inspect(
        'Verify human: press Win+R and run powershell -enc AAA',
      );
      expect(qr.type, QrPayloadType.plainText);
      expect(qr.riskLevel, 'danger');
    });
  });
}
