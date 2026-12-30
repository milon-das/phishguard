import 'package:flutter_test/flutter_test.dart';
import 'package:cybersecurity_toolkit/app.dart';

void main() {
  group('ScamAnalyzerHelpers.extractUrls', () {
    test('extracts standard, defanged, and bare domains cleanly', () {
      final urls = ScamAnalyzerHelpers.extractUrls(
        'Pay at hxxps://dhl-track[.]top/fee or visit bit.ly/3abc123.',
      );
      expect(urls, [
        'https://dhl-track.top/fee',
        'https://bit.ly/3abc123',
      ]);
    });
  });

  group('ScamAnalyzerHelpers.analyze', () {
    test('flags ClickFix fake-verification command as HIGH SCAM RISK', () {
      final report = ScamAnalyzerHelpers.analyze(
        'Verify you are human: press Win+R, paste powershell -EncodedCommand ABC and hit enter.',
      );
      expect(report.level, ScamVerdictLevel.highRisk);
      expect(report.signals.any((s) => s.category == 'clickfix'), isTrue);
    });

    test('flags DHL brand-mismatch + urgency + risky TLD smishing', () {
      final report = ScamAnalyzerHelpers.analyze(
        'DHL: Final notice! Pay customs fee within 24 hours at https://dhl-parcel-pay.top/verify',
      );
      expect(report.level, ScamVerdictLevel.highRisk);
      expect(report.signals.any((s) => s.category == 'brand_mismatch'), isTrue);
      expect(report.signals.any((s) => s.category == 'urgency'), isTrue);
      expect(report.signals.any((s) => s.category == 'risky_tld'), isTrue);
    });

    test('flags APK + Accessibility / AnyDesk banking lure', () {
      final report = ScamAnalyzerHelpers.analyze(
        'Download our update.apk and enable Accessibility settings or install AnyDesk for refund.',
      );
      expect(report.level, ScamVerdictLevel.highRisk);
      expect(report.signals.any((s) => s.category == 'malware_lure'), isTrue);
    });

    test('flags OTP theft request', () {
      final report = ScamAnalyzerHelpers.analyze(
        'Bank security: Please share your OTP code immediately to stop transfer.',
      );
      expect(report.level, ScamVerdictLevel.highRisk);
      expect(report.signals.any((s) => s.category == 'otp_theft'), isTrue);
    });

    test('flags urgent bank-locked + Verify OTP phishing SMS as HIGH SCAM RISK', () {
      final report = ScamAnalyzerHelpers.analyze(
        'URGENT: Your bank account is locked. Verify OTP at hxxp://secure-bank-alert[.]top/login',
      );
      expect(report.level, ScamVerdictLevel.highRisk);
      expect(report.signals.any((s) => s.category == 'otp_theft'), isTrue);
      expect(report.signals.any((s) => s.category == 'urgency'), isTrue);
      expect(report.signals.any((s) => s.category == 'risky_tld'), isTrue);
    });

    test('does NOT false-positive on normal benign chat message', () {
      final report = ScamAnalyzerHelpers.analyze(
        'Hey, are we still meeting for coffee at 5 PM? Let me know when you leave.',
      );
      expect(report.level, ScamVerdictLevel.likelySafe);
      expect(report.signals, isEmpty);
      expect(report.riskScore, 0);
    });

    test('allows official brand domain without mismatch warning', () {
      final report = ScamAnalyzerHelpers.analyze(
        'Track your package on https://www.dhl.com/track/12345',
      );
      expect(report.signals.any((s) => s.category == 'brand_mismatch'), isFalse);
      expect(report.level, ScamVerdictLevel.likelySafe);
    });
  });
}
