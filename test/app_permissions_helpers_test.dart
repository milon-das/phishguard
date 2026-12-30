import 'package:flutter_test/flutter_test.dart';
import 'package:cybersecurity_toolkit/app.dart';

void main() {
  group('AppPermissionsHelpers.classifyInstaller', () {
    test('classifies system, Play Store, OEM stores, sideloaded, and unknown', () {
      expect(
        AppPermissionsHelpers.classifyInstaller(
          installerPackage: 'com.android.vending',
          isSystem: true,
        ),
        InstallerCategory.system,
      );
      expect(
        AppPermissionsHelpers.classifyInstaller(
          installerPackage: 'com.android.vending',
          isSystem: false,
        ),
        InstallerCategory.playStore,
      );
      expect(
        AppPermissionsHelpers.classifyInstaller(
          installerPackage: 'com.sec.android.app.samsungapps',
          isSystem: false,
        ),
        InstallerCategory.oemStore,
      );
      expect(
        AppPermissionsHelpers.classifyInstaller(
          installerPackage: 'com.xiaomi.discover',
          isSystem: false,
        ),
        InstallerCategory.oemStore,
      );
      expect(
        AppPermissionsHelpers.classifyInstaller(
          installerPackage: 'com.google.android.packageinstaller',
          isSystem: false,
        ),
        InstallerCategory.sideloaded,
      );
      expect(
        AppPermissionsHelpers.classifyInstaller(
          installerPackage: 'org.telegram.messenger',
          isSystem: false,
        ),
        InstallerCategory.sideloaded,
      );
      expect(
        AppPermissionsHelpers.classifyInstaller(
          installerPackage: '',
          isSystem: false,
        ),
        InstallerCategory.unknownSource,
      );
    });
  });

  group('AppPermissionsHelpers.classifyPermission', () {
    test('maps critical, sensitive, info, and background permissions clearly', () {
      final sms = AppPermissionsHelpers.classifyPermission(
        name: 'android.permission.READ_SMS',
      );
      expect(sms.tier, PermissionRiskTier.critical);
      expect(sms.canonicalKey, 'sms');

      final bgLoc = AppPermissionsHelpers.classifyPermission(
        name: 'android.permission.ACCESS_BACKGROUND_LOCATION',
      );
      expect(bgLoc.tier, PermissionRiskTier.critical);
      expect(bgLoc.friendlyTitle, contains('all the time'));

      final cam = AppPermissionsHelpers.classifyPermission(
        name: 'android.permission.CAMERA',
      );
      expect(cam.tier, PermissionRiskTier.sensitive);
      expect(cam.friendlyTitle, 'Camera');

      final mic = AppPermissionsHelpers.classifyPermission(
        name: 'android.permission.RECORD_AUDIO',
      );
      expect(mic.tier, PermissionRiskTier.sensitive);
      expect(mic.friendlyTitle, 'Microphone');

      final dyn = AppPermissionsHelpers.classifyPermission(
        name: 'com.example.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION',
      );
      expect(dyn.tier, PermissionRiskTier.background);

      final internet = AppPermissionsHelpers.classifyPermission(
        name: 'android.permission.INTERNET',
        protection: 'normal',
      );
      expect(internet.tier, PermissionRiskTier.background);
    });

    test('distinguishes Android 14+ selected-photos-only from full gallery access', () {
      final partial = AppPermissionsHelpers.classifyPermission(
        name: 'android.permission.READ_MEDIA_IMAGES',
        hasPartialPhotosOnly: true,
      );
      expect(partial.canonicalKey, 'photos_selected');
      expect(partial.tier, PermissionRiskTier.info);

      final full = AppPermissionsHelpers.classifyPermission(
        name: 'android.permission.READ_MEDIA_IMAGES',
        hasPartialPhotosOnly: false,
      );
      expect(full.canonicalKey, 'photos_full');
      expect(full.tier, PermissionRiskTier.sensitive);
    });

    test('classifies QUERY_ALL_PACKAGES as info (worth knowing)', () {
      final q = AppPermissionsHelpers.classifyPermission(
        name: 'android.permission.QUERY_ALL_PACKAGES',
      );
      expect(q.tier, PermissionRiskTier.info);
      expect(q.canonicalKey, 'query_all_packages');
    });
  });

  group('AppPermissionsHelpers.evaluateComboWarnings & summarizeApp', () {
    test('flags banking trojan combo (sideloaded + accessibility + overlay + OTP)', () {
      final app = InstalledAppInfo(
        packageName: 'com.fake.bankhelper',
        appName: 'PDF Viewer Pro',
        versionName: '1.0',
        versionCode: 1,
        isSystem: false,
        enabled: true,
        launchable: true,
        targetSdk: 30,
        firstInstallTime: 0,
        lastUpdateTime: 0,
        installer: 'Package Installer',
        installerPackage: 'com.google.android.packageinstaller',
        grantedPermissions: const [
          'android.permission.READ_SMS',
          'android.permission.QUERY_ALL_PACKAGES',
          'android.permission.REQUEST_INSTALL_PACKAGES',
        ],
        activePrivileges: const [
          'accessibility_service',
          'display_over_other_apps',
          'notification_listener',
          'device_admin',
        ],
      );

      final summary = AppPermissionsHelpers.summarizeApp(app);
      expect(summary.isSideloaded, isTrue);
      expect(summary.hasHighControl, isTrue);
      expect(summary.hasHighWarning, isTrue);
      expect(summary.needsReview, isTrue);
      expect(summary.sortPriority, 0);

      final titles = summary.warnings.map((w) => w.title).toList();
      expect(titles, contains('Screen control + overlay enabled'));
      expect(titles, contains('Screen control + OTP/message access'));
      expect(
        titles,
        contains('Installed outside Google Play with high-control access'),
      );
      expect(titles, contains('Can list all apps + read SMS/OTP'));
      expect(titles, contains('Can list all apps + install new apps'));
      expect(titles, contains('Active Device Administrator'));
      expect(
        titles.any((t) => t.contains('older Android version')),
        isTrue,
      );
    });

    test('does NOT trigger scary warnings on normal Play Store app or system app', () {
      const normalPlayApp = InstalledAppInfo(
        packageName: 'com.example.calculator',
        appName: 'Calculator',
        versionName: '2.0',
        versionCode: 20,
        isSystem: false,
        enabled: true,
        launchable: true,
        targetSdk: 35,
        firstInstallTime: 0,
        lastUpdateTime: 0,
        installer: 'Google Play Store',
        installerPackage: 'com.android.vending',
        grantedPermissions: ['android.permission.VIBRATE'],
      );
      final s1 = AppPermissionsHelpers.summarizeApp(normalPlayApp);
      expect(s1.isSideloaded, isFalse);
      expect(s1.needsReview, isFalse);
      expect(s1.warnings, isEmpty);
      expect(s1.highlightBadges, isEmpty);

      const sysApp = InstalledAppInfo(
        packageName: 'com.android.phone',
        appName: 'Phone Services',
        versionName: '14',
        versionCode: 34,
        isSystem: true,
        enabled: true,
        launchable: false,
        targetSdk: 34,
        firstInstallTime: 0,
        lastUpdateTime: 0,
        installer: 'Unknown',
        installerPackage: '',
        grantedPermissions: ['android.permission.READ_SMS'],
        activePrivileges: ['device_admin'],
      );
      final s2 = AppPermissionsHelpers.summarizeApp(sysApp);
      expect(s2.warnings, isEmpty);
      expect(s2.isSideloaded, isFalse);
    });

    test('flags sideloaded app with Camera/Microphone as needsReview', () {
      const app = InstalledAppInfo(
        packageName: 'com.unknown.cam',
        appName: 'FreeCam',
        versionName: '1.0',
        versionCode: 1,
        isSystem: false,
        enabled: true,
        launchable: true,
        targetSdk: 34,
        firstInstallTime: 0,
        lastUpdateTime: 0,
        installer: 'Chrome',
        installerPackage: 'com.android.chrome',
        grantedPermissions: [
          'android.permission.CAMERA',
          'android.permission.RECORD_AUDIO',
        ],
      );
      final summary = AppPermissionsHelpers.summarizeApp(app);
      expect(summary.isSideloaded, isTrue);
      expect(summary.needsReview, isTrue);
      expect(summary.highlightBadges, containsAll(['Camera', 'Mic']));
    });

    test('handles empty app details edge case cleanly', () {
      const app = InstalledAppInfo(
        packageName: 'com.empty.app',
        appName: 'Empty',
        versionName: '1.0',
        versionCode: 1,
        isSystem: false,
        enabled: true,
        launchable: false,
        targetSdk: 0,
        firstInstallTime: 0,
        lastUpdateTime: 0,
        installer: 'Google Play Store',
        installerPackage: 'com.android.vending',
      );
      final summary = AppPermissionsHelpers.summarizeApp(app);
      expect(summary.warnings, isEmpty);
      expect(summary.needsReview, isFalse);
      expect(summary.grantedKeys, isEmpty);
      expect(summary.activeHighControlKeys, isEmpty);
    });
  });
}
