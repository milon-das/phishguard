import 'package:flutter_test/flutter_test.dart';
import 'package:cybersecurity_toolkit/app.dart';

void main() {
  group('DataBreachHelpers normalization & validation', () {
    test('normalizes emails to lowercase trimmed', () {
      expect(
        DataBreachHelpers.normalizeEmail('  Test.User@Example.COM '),
        'test.user@example.com',
      );
      expect(
        DataBreachHelpers.validateInput('Test@Example.com', BreachCheckType.email),
        isNull,
      );
      expect(
        DataBreachHelpers.validateInput('not-an-email', BreachCheckType.email),
        isNotNull,
      );
    });

    test('normalizes and validates phone numbers', () {
      expect(
        DataBreachHelpers.normalizePhoneForQuery('+1 (555) 123-4567'),
        '15551234567',
      );
      expect(
        DataBreachHelpers.normalizePhoneForQuery('00880-1712-345678'),
        '8801712345678',
      );
      expect(
        DataBreachHelpers.validateInput('+880 1712 345678', BreachCheckType.phone),
        isNull,
      );
      expect(
        DataBreachHelpers.validateInput('12345', BreachCheckType.phone),
        isNotNull,
      );
      expect(
        DataBreachHelpers.validateInput('+1-555-ABC-4567', BreachCheckType.phone),
        isNotNull,
      );
    });

    test('rejects username with whitespace or <3 chars', () {
      expect(
        DataBreachHelpers.validateInput('john doe', BreachCheckType.username),
        isNotNull,
      );
      expect(
        DataBreachHelpers.validateInput('ab', BreachCheckType.username),
        isNotNull,
      );
      expect(
        DataBreachHelpers.validateInput('milon_das', BreachCheckType.username),
        isNull,
      );
    });

    test('normalizes and validates website domains', () {
      expect(
        DataBreachHelpers.normalizeDomain('https://www.Adobe.com/account/login?x=1'),
        'adobe.com',
      );
      expect(
        DataBreachHelpers.normalizeDomain('http://example.org:8080/path'),
        'example.org',
      );
      expect(
        DataBreachHelpers.validateInput('https://www.adobe.com/', BreachCheckType.domain),
        isNull,
      );
      expect(
        DataBreachHelpers.validateInput('not a domain', BreachCheckType.domain),
        isNotNull,
      );
    });
  });

  group('DataBreachHelpers privacy masking & cache key', () {
    test('masks emails, phones, usernames, passwords without masking public domains', () {
      expect(
        DataBreachHelpers.maskIdentifier('milon.das@gmail.com', BreachCheckType.email),
        'm***s@gmail.com',
      );
      expect(
        DataBreachHelpers.maskIdentifier('ab@x.com', BreachCheckType.email),
        'a***@x.com',
      );
      expect(
        DataBreachHelpers.maskIdentifier('+8801712345678', BreachCheckType.phone),
        '***5678',
      );
      expect(
        DataBreachHelpers.maskIdentifier('milondas', BreachCheckType.username),
        'm***s',
      );
      expect(
        DataBreachHelpers.maskIdentifier('superSecret123!', BreachCheckType.password),
        'Password (not stored)',
      );
      expect(
        DataBreachHelpers.maskIdentifier('https://www.Adobe.com', BreachCheckType.domain),
        'adobe.com',
      );
    });

    test('produces case-insensitive SHA-256 cache keys for emails', () {
      final a = DataBreachHelpers.cacheKeyFor('Test@Example.com', BreachCheckType.email);
      final b = DataBreachHelpers.cacheKeyFor('test@example.com', BreachCheckType.email);
      expect(a, b);
      expect(a.length, 64);
      expect(a.contains('example'), isFalse);
    });

    test('identifies reserved email domains', () {
      expect(DataBreachHelpers.isReservedEmailDomain('test@example.com'), isTrue);
      expect(DataBreachHelpers.isReservedEmailDomain('user@gmail.com'), isFalse);
    });
  });

  group('DataBreachHelpers parsing, sorting, merging, and grouping', () {
    test('handles empty string and null dates/names cleanly', () {
      expect(DataBreachHelpers.formatBreachDate(''), 'Unknown date');
      expect(DataBreachHelpers.formatBreachDate('   '), 'Unknown date');
      expect(DataBreachHelpers.formatBreachDate(null), 'Unknown date');
      expect(DataBreachHelpers.formatBreachDate('2026-06'), '2026-06');
      expect(DataBreachHelpers.formatBreachDate('2026-12-30T00:00:00.000Z'), '2026-12-30');
      expect(DataBreachHelpers.formatBreachName(''), 'Unknown source');
      expect(DataBreachHelpers.formatBreachName(null), 'Unknown source');
    });

    test('sorts newest first with unknown dates last and stealer logs prioritized', () {
      final sorted = DataBreachHelpers.sortBreachSources([
        {'name': 'OldSite', 'date': '2018-03'},
        {'name': 'Stealer Logs', 'date': ''},
        {'name': 'NewSite', 'date': '2026-06'},
        {'name': 'AnotherOld', 'date': ''},
      ]);
      expect(sorted.map((s) => s['name']).toList(), [
        'NewSite',
        'OldSite',
        'Stealer Logs',
        'AnotherOld',
      ]);
      expect(sorted[2]['date'], 'Unknown date');
    });

    test('detects stealer log source names', () {
      expect(DataBreachHelpers.isStealerLogSource('Stealer Logs'), isTrue);
      expect(DataBreachHelpers.isStealerLogSource('AlienStealerLogs'), isTrue);
      expect(DataBreachHelpers.isStealerLogSource('RedLine Stealer'), isTrue);
      expect(DataBreachHelpers.isStealerLogSource('Adobe'), isFalse);
    });

    test('merges LeakCheck and XposedOrNot sources without duplicate domains', () {
      final merged = DataBreachHelpers.mergeBreachSources(
        leakCheckSources: [
          {'name': 'Adobe.com', 'date': '2013-10'},
          {'name': 'Stealer Logs', 'date': ''},
        ],
        xposedBreaches: ['Adobe', 'Doordash-2026'],
      );
      expect(merged.length, 3);
      final adobe = merged.firstWhere((e) => e['name'] == 'Adobe.com');
      expect(adobe['origin'], 'Both');
      final doordash = merged.firstWhere((e) => e['name'] == 'Doordash-2026');
      expect(doordash['date'], '2026');
      expect(doordash['origin'], 'XposedOrNot');
    });

    test('groups and deduplicates exposed fields by risk level', () {
      final grouped = DataBreachHelpers.groupExposedFields([
        'password',
        'pwd',
        'ip',
        'ip1',
        'ip2',
        'ssn',
        'phone',
        'dob',
        'city',
        'gender',
      ]);
      expect(grouped[BreachRiskLevel.critical], [
        'date of birth',
        'national ID / SSN',
        'password',
        'phone number',
      ]);
      expect(grouped[BreachRiskLevel.medium], ['IP address']);
      expect(grouped[BreachRiskLevel.low], ['city', 'gender']);
    });

    test('formats large integer counts with commas', () {
      expect(DataBreachHelpers.formatCount(0), '0');
      expect(DataBreachHelpers.formatCount(999), '999');
      expect(DataBreachHelpers.formatCount(1785), '1,785');
      expect(DataBreachHelpers.formatCount(152445165), '152,445,165');
    });

    test('evaluates local password strength accurately', () {
      final weak = DataBreachHelpers.evaluateLocalPasswordStrength('123456');
      expect(weak['score'], 0);
      expect(weak['label'], 'Very Weak');

      final strong = DataBreachHelpers.evaluateLocalPasswordStrength('T9!vQ2#mL8@pX4&z');
      expect((strong['score'] as int) >= 3, isTrue);
    });

    test('builds urgent stealer log action checklist', () {
      final steps = DataBreachHelpers.buildActionChecklist(
        queryType: 'Email',
        breached: true,
        stealerDetected: true,
        rawFields: const ['password', 'phone'],
      );
      expect(steps.first.toLowerCase(), contains('infostealer'));
      expect(steps.any((s) => s.toLowerCase().contains('sim-lock')), isTrue);
    });

    test('handles Retry-After, HTML stripping, and LeakCheck no-match', () {
      expect(DataBreachHelpers.parseRetryAfterSeconds('15'), 15);
      expect(DataBreachHelpers.parseRetryAfterSeconds('999'), 300);
      expect(DataBreachHelpers.parseRetryAfterSeconds('invalid'), isNull);
      expect(
        DataBreachHelpers.stripHtmlTags('Exposed <em>encrypted</em> &amp; <a href="x">hints</a>.'),
        'Exposed encrypted & hints.',
      );
      expect(
        DataBreachHelpers.isLeakCheckNoMatch({'success': false, 'error': 'Not found'}),
        isTrue,
      );
      expect(
        DataBreachHelpers.isLeakCheckNoMatch({'success': true, 'found': 0}),
        isTrue,
      );
      expect(
        DataBreachHelpers.isLeakCheckNoMatch({'success': true, 'found': 4}),
        isFalse,
      );
    });
  });
}
