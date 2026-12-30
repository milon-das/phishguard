import 'package:flutter_test/flutter_test.dart';
import 'package:cybersecurity_toolkit/app.dart';

void main() {
  group('EmberNativeEngine.inspectFileDeception', () {
    test('flags classic double extension (.pdf.exe)', () {
      final res = EmberNativeEngine.inspectFileDeception(
        fileName: 'invoice.pdf.exe',
        realFileType: 'PE',
      );
      expect(res['double_extension_detected'], isTrue);
      expect(res['deception_detected'], isTrue);
    });

    test('flags triple extension (.doc.pdf.apk)', () {
      final res = EmberNativeEngine.inspectFileDeception(
        fileName: 'salary.doc.pdf.apk',
        realFileType: 'APK',
      );
      expect(res['double_extension_detected'], isTrue);
      expect(res['deception_detected'], isTrue);
    });

    test('flags uppercase double extension (.PDF.EXE)', () {
      final res = EmberNativeEngine.inspectFileDeception(
        fileName: 'TAX_RETURN.PDF.EXE',
        realFileType: 'PE',
      );
      expect(res['double_extension_detected'], isTrue);
      expect(res['deception_detected'], isTrue);
    });

    test('flags trailing dot/space double extension (.pdf.exe. )', () {
      final res = EmberNativeEngine.inspectFileDeception(
        fileName: 'invoice.pdf.exe. ',
        realFileType: 'PE',
      );
      expect(res['trailing_dot_or_space'], isTrue);
      expect(res['double_extension_detected'], isTrue);
      expect(res['deception_detected'], isTrue);
    });

    test('flags RTLO Unicode spoofing', () {
      final res = EmberNativeEngine.inspectFileDeception(
        fileName: 'bonus_\u202Efdp.apk',
        realFileType: 'APK',
      );
      expect(res['rtlo_detected'], isTrue);
      expect(res['deception_detected'], isTrue);
    });

    test('flags magic-byte extension mismatch (PE as .jpg)', () {
      final res = EmberNativeEngine.inspectFileDeception(
        fileName: 'fake_pic_pe.jpg',
        realFileType: 'PE',
      );
      expect(res['extension_spoofed'], isTrue);
      expect(res['deception_detected'], isTrue);
    });

    test('flags magic-byte mismatch (APK as .jpg)', () {
      final res = EmberNativeEngine.inspectFileDeception(
        fileName: 'large_disguised.jpg',
        realFileType: 'APK',
      );
      expect(res['extension_spoofed'], isTrue);
      expect(res['deception_detected'], isTrue);
    });

    test('flags magic-byte mismatch (ELF as .pdf)', () {
      final res = EmberNativeEngine.inspectFileDeception(
        fileName: 'statement.pdf',
        realFileType: 'ELF',
      );
      expect(res['extension_spoofed'], isTrue);
      expect(res['deception_detected'], isTrue);
    });

    test('does NOT false-positive on normal benign filenames', () {
      for (final (name, type) in [
        ('my.vacation.photo.jpg', 'Unknown'),
        ('report.v2.final.pdf', 'PDF'),
        ('app-release-1.0.2.apk', 'APK'),
        ('libember_engine.so', 'ELF'),
        ('setup.exe', 'PE'),
        ('backup.tar.gz', 'Unknown'),
      ]) {
        final res = EmberNativeEngine.inspectFileDeception(
          fileName: name,
          realFileType: type,
        );
        expect(res['deception_detected'], isFalse, reason: 'False positive on $name');
        expect(res['deception_warnings'], isEmpty, reason: 'Unexpected warning on $name');
      }
    });

    test('cache re-check escalates renamed Safe file to Suspicious', () {
      final cachedSafe = <String, dynamic>{
        'file_type': 'PDF',
        'verdict': 'Safe',
        'is_supported_format': true,
        'malicious_probability': 0.02,
        'signals': <dynamic>[],
      };
      final updated = EmberFileService.attachDeceptionCheck(
        cachedSafe,
        'invoice.jpg',
      );
      expect(updated['extension_spoofed'], isTrue);
      expect(updated['verdict'], 'Suspicious');
    });

    test('attachDeceptionCheck prevents false Malicious alarm on Unsupported .bin', () {
      final raw = <String, dynamic>{
        'file_type': 'Unknown',
        'verdict': 'Malicious',
        'malicious_probability': 0.8328,
        'signals': <dynamic>[],
      };
      final updated = EmberFileService.attachDeceptionCheck(
        raw,
        'p2p_security_test.bin',
      );
      expect(updated['is_supported_format'], isFalse);
      expect(updated['verdict'], 'Unsupported');
      expect(updated['deception_detected'], isFalse);
    });
  });

  group('UrlIntelligenceService.inspectLocally', () {
    test('blocks private IPv4 and localhost SSRF targets', () {
      for (final u in [
        'http://127.0.0.1/admin',
        'http://192.168.1.1',
        'http://10.0.0.5:8080',
        'http://172.16.0.1/router',
        'http://localhost:3000',
      ]) {
        final res = UrlIntelligenceService.inspectLocally(u);
        expect(res['is_private'], isTrue, reason: 'Expected private for $u');
      }
    });

    test('flags @ credential trick, punycode, direct APK download, and sensitive tokens', () {
      expect(
        UrlIntelligenceService.inspectLocally('https://bank.com@evil.example/login')['has_at_trick'],
        isTrue,
      );
      expect(
        UrlIntelligenceService.inspectLocally('https://xn--pple-43d.com/')['is_punycode'],
        isTrue,
      );
      expect(
        UrlIntelligenceService.inspectLocally('https://example.com/update.apk')['is_direct_download'],
        isTrue,
      );
      expect(
        UrlIntelligenceService.inspectLocally('https://example.com/auth?reset=abc123')['is_sensitive'],
        isTrue,
      );
    });
  });
}
